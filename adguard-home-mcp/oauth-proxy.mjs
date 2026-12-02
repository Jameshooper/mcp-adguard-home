// OAuth 2.1 front for the AdGuard Home MCP server (zero dependencies).
// Implements what Claude's custom connectors need: protected-resource + authorization-server
// metadata, dynamic client registration, an authorization page that asks for username/password,
// PKCE (S256) token exchange, refresh tokens. Every other request must carry a valid bearer token
// and is proxied to the MCP server listening on loopback.
import http from "node:http";
import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";

const env = process.env;
const PORT = Number(env.OAUTH_LISTEN_PORT) || 3000;
const UPSTREAM_HOST = env.OAUTH_UPSTREAM_HOST || "127.0.0.1";
const UPSTREAM_PORT = Number(env.OAUTH_UPSTREAM_PORT) || 3001;
const DATA_FILE = `${env.DATA_DIR || "/data"}/oauth.json`;
const ISSUER = (env.PUBLIC_URL || "").replace(/\/+$/, "");
const USERNAME = env.OAUTH_USERNAME || "";
const PASSWORD = env.OAUTH_PASSWORD || "";
const ACCESS_TTL = 3600, REFRESH_TTL = 30 * 86400, CODE_TTL = 300;
const MAX_CLIENTS = 50, MAX_BODY = 16 * 1024;
const MAX_FAILS = 5, LOCK_MS = 15 * 60_000, GLOBAL_MIN_GAP_MS = 2_000;
// Only these redirect URIs may be registered (Claude's callback + loopback for local clients).
const REDIRECT_ALLOW = (env.OAUTH_REDIRECT_ALLOWLIST ||
  "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback")
  .split(",").map((s) => s.trim()).filter(Boolean);

if (!ISSUER || !USERNAME || !PASSWORD) {
  console.error("oauth-proxy: PUBLIC_URL, OAUTH_USERNAME and OAUTH_PASSWORD are required");
  process.exit(1);
}
// Strip control characters so client-supplied values (client_name, IPs) can't forge log lines.
const unsafeLogChar = (c) => c < 32 || (c >= 127 && c <= 159) || c === 0x2028 || c === 0x2029;
const log = (m) => console.error(`oauth-proxy: ${Array.from(String(m), (ch) => (unsafeLogChar(ch.codePointAt(0)) ? " " : ch)).join("")}`);
const sha = (s) => createHash("sha256").update(s).digest("hex");
const rand = (n = 32) => randomBytes(n).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);

// Credentials: compare scrypt digests in constant time.
const SALT = randomBytes(16);
const digest = (s) => scryptSync(s, SALT, 32, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
const USER_D = digest(USERNAME), PASS_D = digest(PASSWORD);
const credsOk = (u, p) => {
  const a = timingSafeEqual(digest(String(u)), USER_D);
  const b = timingSafeEqual(digest(String(p)), PASS_D);
  return a && b;
};

// ---- persistence (clients, hashed tokens) ----
let db = { clients: {}, access: {}, refresh: {} };
if (existsSync(DATA_FILE)) { try { db = { ...db, ...JSON.parse(readFileSync(DATA_FILE, "utf8")) }; } catch { log("could not read oauth.json, starting empty"); } }
// Tokens issued under an old username/password are revoked when either changes.
// The fingerprint is a salted, memory-hard scrypt hash (oauth.json is in HA backups,
// so a fast hash here would allow offline guessing of the password).
const SCRYPT_OPTS = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const fpSalt = typeof db.cred_salt === "string" && db.cred_salt ? Buffer.from(db.cred_salt, "base64") : randomBytes(16);
const CRED_FP = scryptSync(`${USERNAME}\0${PASSWORD}`, fpSalt, 32, SCRYPT_OPTS).toString("base64");
const fpMatches = typeof db.cred_fp === "string" && db.cred_fp.length === CRED_FP.length &&
  timingSafeEqual(Buffer.from(db.cred_fp), Buffer.from(CRED_FP));
if (!fpMatches) {
  if (db.cred_fp) log("OAuth credentials changed: revoking all issued tokens");
  db.access = {}; db.refresh = {}; db.cred_fp = CRED_FP; db.cred_salt = fpSalt.toString("base64");
}
const codes = new Map(); // code hash -> grant (memory only, single use)
function save() {
  const t = now();
  for (const k of Object.keys(db.access)) if (db.access[k].exp < t) delete db.access[k];
  for (const k of Object.keys(db.refresh)) if (db.refresh[k].exp < t) delete db.refresh[k];
  writeFileSync(`${DATA_FILE}.tmp`, JSON.stringify(db), { mode: 0o600 });
  renameSync(`${DATA_FILE}.tmp`, DATA_FILE);
}

// ---- brute-force protection ----
const fails = new Map(); // ip -> {n, until}
let lastGlobalAttempt = 0;
// tailscaled (userspace) connects from loopback and appends the real client to
// X-Forwarded-For, so only the LAST hop is trustworthy, and only from loopback.
const clientIp = (req) => {
  const peer = req.socket.remoteAddress || "?";
  const loop = peer === "127.0.0.1" || peer === "::1" || peer === "::ffff:127.0.0.1";
  const hops = String(req.headers["x-forwarded-for"] || "").split(",").map((s) => s.trim()).filter(Boolean);
  return loop && hops.length ? hops[hops.length - 1] : peer;
};
function locked(ip) {
  const t = Date.now();
  if ((fails.get(ip)?.until || 0) > t) return true;
  // Global throttle: at most one password check every 2 s from anyone. Slows
  // distributed guessing without letting an attacker lock the owner out.
  if (t - lastGlobalAttempt < GLOBAL_MIN_GAP_MS) return true;
  lastGlobalAttempt = t;
  return false;
}
function noteFail(ip) {
  const f = fails.get(ip) || { n: 0, until: 0 };
  if (++f.n >= MAX_FAILS) { f.n = 0; f.until = Date.now() + LOCK_MS; log(`locked ${ip} for 15 min after repeated failed logins`); }
  fails.set(ip, f);
}

// ---- helpers ----
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", (c) => { size += c.length; if (size > MAX_BODY) { reject(new Error("too large")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}
async function params(req) {
  const raw = await readBody(req);
  const type = String(req.headers["content-type"] || "");
  if (type.includes("application/json")) return JSON.parse(raw || "{}");
  return Object.fromEntries(new URLSearchParams(raw));
}
function send(res, status, body, headers = {}) {
  const isObj = typeof body === "object";
  res.writeHead(status, { "Content-Type": isObj ? "application/json" : "text/html; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(isObj ? JSON.stringify(body) : body);
}
const oauthError = (res, status, error, description) => send(res, status, { error, error_description: description });
const redirectOk = (u) => {
  try {
    const x = new URL(u);
    if (x.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(x.hostname)) return true;
    return REDIRECT_ALLOW.includes(`${x.origin}${x.pathname}`);
  } catch { return false; }
};
const redirectTo = (res, base, q) => { const u = new URL(base); for (const [k, v] of Object.entries(q)) if (v !== undefined) u.searchParams.set(k, v); res.writeHead(302, { Location: u.toString(), "Cache-Control": "no-store" }); res.end(); };

const resourceMeta = { resource: ISSUER, authorization_servers: [ISSUER], bearer_methods_supported: ["header"] };
const serverMeta = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/authorize`,
  token_endpoint: `${ISSUER}/token`,
  registration_endpoint: `${ISSUER}/register`,
  response_types_supported: ["code"],
  grant_types_supported: ["authorization_code", "refresh_token"],
  code_challenge_methods_supported: ["S256"],
  token_endpoint_auth_methods_supported: ["none"],
};

function loginPage(q, error) {
  const client = db.clients[q.client_id];
  let dest = "?"; try { dest = new URL(q.redirect_uri).host; } catch {}
  const who = `<p><b>${esc(client?.name || "Unnamed client")}</b> will receive access and be sent to <b>${esc(dest)}</b>. Only continue if you started this from Claude.</p>`;
  const hidden = ["client_id", "redirect_uri", "state", "code_challenge", "response_type"].map((k) => `<input type="hidden" name="${k}" value="${esc(q[k] ?? "")}">`).join("");
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AdGuard MCP sign in</title>
<style>body{font-family:system-ui,sans-serif;max-width:22rem;margin:4rem auto;padding:0 1rem}input{display:block;width:100%;box-sizing:border-box;margin:.4rem 0 1rem;padding:.6rem}button{padding:.6rem 1rem}.e{color:#b00020}</style></head>
<body><h1>AdGuard Home MCP</h1><p>Sign in to let this client manage your AdGuard Home.</p>${who}${error ? `<p class="e">${esc(error)}</p>` : ""}
<form method="post" action="/authorize">${hidden}<label>Username<input name="username" autocomplete="username" required></label><label>Password<input type="password" name="password" autocomplete="current-password" required></label><button type="submit">Authorize</button></form></body></html>`;
}

function validateAuthRequest(q) {
  const client = db.clients[q.client_id];
  if (!client) return "unknown client_id";
  if (!client.redirect_uris.includes(q.redirect_uri)) return "redirect_uri does not match the registered one";
  if (q.response_type !== "code") return "response_type must be code";
  if (!q.code_challenge) return "PKCE code_challenge is required";
  return null;
}

async function handleAuthorize(req, res, url) {
  const ip = clientIp(req);
  if (req.method === "GET") {
    const q = Object.fromEntries(url.searchParams);
    if (q.code_challenge_method && q.code_challenge_method !== "S256") return send(res, 400, "Only S256 PKCE is supported");
    const err = validateAuthRequest(q);
    if (err) return send(res, 400, `Invalid request: ${esc(err)}`);
    return send(res, 200, loginPage(q), { "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'", "X-Frame-Options": "DENY" });
  }
  if (req.method !== "POST") return send(res, 405, "Method not allowed");
  const q = await params(req);
  const err = validateAuthRequest(q);
  if (err) return send(res, 400, `Invalid request: ${esc(err)}`);
  const sec = { "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'", "X-Frame-Options": "DENY" };
  if (locked(ip)) return send(res, 429, loginPage(q, "Too many attempts. Wait a few seconds and try again."), sec);
  if (!credsOk(q.username ?? "", q.password ?? "")) {
    noteFail(ip);
    log(`failed login from ${ip}`);
    return send(res, 401, loginPage(q, "Wrong username or password."), sec);
  }
  const code = rand();
  codes.set(sha(code), { client_id: q.client_id, redirect_uri: q.redirect_uri, challenge: q.code_challenge, exp: now() + CODE_TTL });
  log(`authorized client ${q.client_id} from ${ip}`);
  redirectTo(res, q.redirect_uri, { code, state: q.state });
}

function issueTokens(client_id) {
  const access = rand(), refresh = rand(), t = now();
  db.access[sha(access)] = { client_id, exp: t + ACCESS_TTL };
  db.refresh[sha(refresh)] = { client_id, exp: t + REFRESH_TTL };
  save();
  return { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL, refresh_token: refresh };
}

async function handleToken(req, res) {
  if (req.method !== "POST") return send(res, 405, { error: "invalid_request" });
  const q = await params(req);
  if (q.grant_type === "authorization_code") {
    const grant = codes.get(sha(q.code ?? ""));
    codes.delete(sha(q.code ?? "")); // single use, whatever happens next
    if (!grant || grant.exp < now()) return oauthError(res, 400, "invalid_grant", "code expired or unknown");
    if (grant.client_id !== q.client_id || grant.redirect_uri !== q.redirect_uri) return oauthError(res, 400, "invalid_grant", "client or redirect_uri mismatch");
    if (!q.code_verifier || sha64(q.code_verifier) !== grant.challenge) return oauthError(res, 400, "invalid_grant", "PKCE verification failed");
    return send(res, 200, issueTokens(grant.client_id));
  }
  if (q.grant_type === "refresh_token") {
    const h = sha(q.refresh_token ?? ""), r = db.refresh[h];
    if (!r || r.exp < now() || (q.client_id && q.client_id !== r.client_id)) return oauthError(res, 400, "invalid_grant", "refresh token invalid or expired");
    delete db.refresh[h]; // rotate
    return send(res, 200, issueTokens(r.client_id));
  }
  oauthError(res, 400, "unsupported_grant_type", "use authorization_code or refresh_token");
}
const sha64 = (s) => createHash("sha256").update(s).digest("base64url");

async function handleRegister(req, res) {
  if (req.method !== "POST") return send(res, 405, { error: "invalid_request" });
  let q;
  try { q = await params(req); } catch { return oauthError(res, 400, "invalid_client_metadata", "bad JSON"); }
  const uris = Array.isArray(q.redirect_uris) ? q.redirect_uris : [];
  if (!uris.length || !uris.every(redirectOk)) return oauthError(res, 400, "invalid_redirect_uri", "redirect_uri not allowed (see OAUTH_REDIRECT_ALLOWLIST)");
  if (Object.keys(db.clients).length >= MAX_CLIENTS) {
    return oauthError(res, 400, "invalid_client_metadata", "client registry is full; remove /data/oauth.json to reset");
  }
  const client_id = rand(16);
  db.clients[client_id] = { redirect_uris: uris, name: String(q.client_name ?? "").slice(0, 80), created: now() };
  save();
  log(`registered client ${client_id} (${db.clients[client_id].name || "unnamed"})`);
  send(res, 201, { client_id, client_id_issued_at: now(), redirect_uris: uris, token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] });
}

function authorized(req) {
  const m = /^Bearer (.+)$/i.exec(String(req.headers.authorization || ""));
  if (!m) return false;
  const t = db.access[sha(m[1])];
  return !!t && t.exp >= now();
}

function proxy(req, res) {
  const headers = { ...req.headers, host: `${UPSTREAM_HOST}:${UPSTREAM_PORT}` };
  delete headers.authorization; delete headers.origin; delete headers["x-forwarded-for"];
  const up = http.request({ host: UPSTREAM_HOST, port: UPSTREAM_PORT, path: req.url, method: req.method, headers }, (ur) => {
    res.writeHead(ur.statusCode, ur.headers);
    ur.pipe(res);
  });
  up.on("error", () => { if (!res.headersSent) send(res, 502, { error: "upstream unavailable" }); else res.destroy(); });
  res.on("close", () => up.destroy());
  req.pipe(up);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, ISSUER);
    const p = url.pathname;
    if (p.startsWith("/.well-known/oauth-protected-resource")) return send(res, 200, resourceMeta);
    if (p.startsWith("/.well-known/oauth-authorization-server") || p.startsWith("/.well-known/openid-configuration")) return send(res, 200, serverMeta);
    if (p === "/register") return await handleRegister(req, res);
    if (p === "/authorize") return await handleAuthorize(req, res, url);
    if (p === "/token") return await handleToken(req, res);
    if (p === "/health") return send(res, 200, { status: "ok" });
    if (!authorized(req)) {
      return send(res, 401, { error: "unauthorized" }, { "WWW-Authenticate": `Bearer resource_metadata="${ISSUER}/.well-known/oauth-protected-resource"` });
    }
    proxy(req, res);
  } catch (e) {
    if (!res.headersSent) send(res, 400, { error: "invalid_request" });
    else res.destroy();
  }
});
server.requestTimeout = 0; // MCP streams stay open
server.listen(PORT, "0.0.0.0", () => log(`listening on :${PORT}, issuer ${ISSUER}, upstream ${UPSTREAM_HOST}:${UPSTREAM_PORT}`));
