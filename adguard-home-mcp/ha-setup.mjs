// Installs the adguard_mcp custom integration into HA's config dir and creates its config entry,
// so the MCP endpoint is reachable through the Nabu Casa webhook. Retries until HA has loaded it
// (a one-time HA restart is needed after the files are first copied).
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";

const HA = process.env.HA_API_URL || "http://supervisor/core/api";
const CONFIG_DIR = process.env.HA_CONFIG_DIR || "/homeassistant";
const DATA_DIR = process.env.DATA_DIR || "/data";
const SRC = process.env.INTEGRATION_SRC || "/ha_integration/adguard_mcp";
const DEST = `${CONFIG_DIR}/custom_components/adguard_mcp`;
const DOMAIN = "adguard_mcp";
const PORT = process.env.MCP_PORT || "3000";
const log = (m) => console.error(`ha-setup: ${m}`);

async function api(url, body) {
  const r = await fetch(url, {
    method: body ? "POST" : "GET",
    headers: { Authorization: `Bearer ${process.env.SUPERVISOR_TOKEN}`, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`${url} -> ${r.status} ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : {};
}
const ha = (path, body) => api(`${HA}${path}`, body);

function webhookId() {
  const f = `${DATA_DIR}/webhook_id`;
  if (existsSync(f)) return readFileSync(f, "utf8").trim();
  const id = `adguard_${randomBytes(16).toString("hex")}`;
  writeFileSync(f, id);
  return id;
}

// Hostname other containers use to reach this add-on, e.g. "<hash>-adguard-home-mcp".
async function selfHostname() {
  if (process.env.HOSTNAME_DNS) return process.env.HOSTNAME_DNS;
  const info = await api("http://supervisor/addons/self/info");
  return info.data.hostname;
}

if (!process.env.SUPERVISOR_TOKEN || !existsSync(CONFIG_DIR)) {
  log("homeassistant_api / config mapping not available, skipping integration install");
  process.exit(0);
}

const before = existsSync(`${DEST}/manifest.json`) ? readFileSync(`${DEST}/manifest.json`, "utf8") : "";
mkdirSync(DEST, { recursive: true });
cpSync(SRC, DEST, { recursive: true });
if (before !== readFileSync(`${DEST}/manifest.json`, "utf8"))
  log("installed/updated custom_components/adguard_mcp. Restart Home Assistant to load it.");

let warned = false;
for (;;) {
  try {
    const entries = await ha("/config/config_entries/entry");
    const mine = Array.isArray(entries) ? entries.find((e) => e.domain === DOMAIN) : null;
    if (mine) {
      if (mine.state !== "loaded") {
        await ha(`/config/config_entries/entry/${mine.entry_id}/reload`, {});
        log(`adguard_mcp was ${mine.state}; reloaded`);
      } else log("adguard_mcp already configured");
      break;
    }
    const flow = await ha("/config/config_entries/flow", { handler: DOMAIN });
    const res = await ha(`/config/config_entries/flow/${flow.flow_id}`, {
      url: `http://${await selfHostname()}:${PORT}/`,
      webhook_id: webhookId(),
    });
    if (res.type === "create_entry") {
      log("adguard_mcp configured; see the Home Assistant notification for the Claude URL");
      break;
    }
    log(`unexpected flow result ${res.type}`);
  } catch (e) {
    if (!warned) { warned = true; log(`waiting for Home Assistant to load the integration (restart HA once): ${String(e.message).slice(0, 120)}`); }
  }
  await new Promise((r) => setTimeout(r, Number(process.env.SETUP_RETRY_MS) || 60_000));
}
