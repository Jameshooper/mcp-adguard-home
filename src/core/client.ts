/**
 * HTTP client for AdGuard Home API.
 * Uses native fetch (Node 18+) with optional Basic Auth, /control/ base path,
 * credential sanitization, and JSON+text response handling.
 */

import type { AppConfig } from "../types/index.js";
import { createAuthHeader } from "./auth.js";
import { AdGuardError, sanitizeMessage } from "./errors.js";

/** Request timeout in milliseconds. */
const REQUEST_TIMEOUT_MS = 30_000;

/** Largest response body accepted from AdGuard Home (bytes). */
export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

/** Reads a response body as text, refusing bodies over MAX_RESPONSE_BYTES. */
async function readCapped(response: Response): Promise<string> {
  const declared = Number(response.headers.get("content-length") ?? "0");
  if (declared > MAX_RESPONSE_BYTES) {
    await response.body?.cancel();
    throw new AdGuardError(`Response too large (${declared} bytes)`);
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new AdGuardError(
        `Response too large (over ${MAX_RESPONSE_BYTES} bytes)`,
      );
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export class AdGuardClient {
  private readonly config: AppConfig;
  private readonly authHeader: string | null;
  private readonly baseUrl: string;

  constructor(config: AppConfig) {
    this.config = config;
    this.authHeader =
      config.username && config.password
        ? createAuthHeader(config.username, config.password)
        : null;
    this.baseUrl = `${config.url}/control`;
  }

  /**
   * Send a GET request and return parsed JSON or text.
   * JSON responses (Content-Type includes 'json') are parsed; others returned as text.
   */
  async get(path: string): Promise<unknown> {
    const url = `${this.baseUrl}/${path}`;
    try {
      const response = await fetch(url, {
        method: "GET",
        headers: this.authHeaders(),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        redirect: "error",
      });

      if (!response.ok) {
        throw new AdGuardError(
          sanitizeMessage(
            `GET ${path} failed: ${response.status} ${response.statusText}`,
            this.config,
          ),
          response.status,
        );
      }

      return await this.parseResponse(response);
    } catch (err) {
      if (err instanceof AdGuardError) throw err;
      throw new AdGuardError(
        sanitizeMessage(
          err instanceof Error ? err.message : String(err),
          this.config,
        ),
      );
    }
  }

  /**
   * Send a POST request with optional JSON body.
   * Returns parsed JSON, text, or empty string for empty responses.
   */
  async post(path: string, body?: unknown): Promise<unknown> {
    return this.send("POST", path, body);
  }

  /** Send a PUT request (AdGuard Home uses PUT for several *update endpoints). */
  async put(path: string, body?: unknown): Promise<unknown> {
    return this.send("PUT", path, body);
  }

  private async send(
    method: "POST" | "PUT",
    path: string,
    body?: unknown,
  ): Promise<unknown> {
    const url = `${this.baseUrl}/${path}`;
    const headers = this.authHeaders();

    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    try {
      const response = await fetch(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        redirect: "error",
      });

      if (!response.ok) {
        throw new AdGuardError(
          sanitizeMessage(
            `${method} ${path} failed: ${response.status} ${response.statusText}`,
            this.config,
          ),
          response.status,
        );
      }

      // Some AdGuard POST endpoints return empty 200
      const contentLength = response.headers.get("content-length");
      if (contentLength === "0") {
        return "";
      }

      // Try to parse response body; return empty string if no body
      const text = await readCapped(response);
      if (!text) return "";

      // Attempt JSON parse if content type suggests it
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("json")) {
        try {
          return JSON.parse(text);
        } catch {
          return text;
        }
      }

      return text;
    } catch (err) {
      if (err instanceof AdGuardError) throw err;
      throw new AdGuardError(
        sanitizeMessage(
          err instanceof Error ? err.message : String(err),
          this.config,
        ),
      );
    }
  }

  /**
   * Send a GET request and always return raw text response.
   * Used for endpoints that return non-JSON data (e.g., mobile config profiles).
   */
  async getRaw(path: string, opts: { root?: boolean } = {}): Promise<string> {
    const url = opts.root
      ? `${this.config.url}/${path}`
      : `${this.baseUrl}/${path}`;
    try {
      const response = await fetch(url, {
        method: "GET",
        headers: this.authHeaders(),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        redirect: "error",
      });

      if (!response.ok) {
        throw new AdGuardError(
          sanitizeMessage(
            `GET ${path} failed: ${response.status} ${response.statusText}`,
            this.config,
          ),
          response.status,
        );
      }

      return await readCapped(response);
    } catch (err) {
      if (err instanceof AdGuardError) throw err;
      throw new AdGuardError(
        sanitizeMessage(
          err instanceof Error ? err.message : String(err),
          this.config,
        ),
      );
    }
  }

  /**
   * Validate the connection to AdGuard Home by calling GET /control/status.
   * Throws a sanitized, descriptive error on failure.
   */
  async validateConnection(): Promise<"ready" | "unconfigured"> {
    const url = `${this.baseUrl}/status`;
    try {
      const response = await fetch(url, {
        method: "GET",
        headers: this.authHeaders(),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        redirect: "manual",
      });

      // Before first-run setup AdGuard Home redirects every /control call to
      // its install wizard; only the install/* endpoints work then.
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location") ?? "";
        if (location.includes("install.html")) return "unconfigured";
        throw new AdGuardError(
          sanitizeMessage(
            `Connection check failed: unexpected redirect (${response.status}) -- check ADGUARD_URL`,
            this.config,
          ),
          response.status,
        );
      }

      if (response.status === 401 || response.status === 403) {
        throw new AdGuardError(
          this.authHeader
            ? "Authentication failed -- check ADGUARD_USERNAME and ADGUARD_PASSWORD"
            : "AdGuard Home requires authentication -- set ADGUARD_USERNAME and ADGUARD_PASSWORD",
          response.status,
        );
      }

      if (!response.ok) {
        throw new AdGuardError(
          sanitizeMessage(
            `Connection check failed: ${response.status} ${response.statusText}`,
            this.config,
          ),
          response.status,
        );
      }
      return "ready";
    } catch (err) {
      if (err instanceof AdGuardError) throw err;
      // fetch() hides the real reason (ECONNREFUSED, ENOTFOUND, ...) in cause.
      const cause =
        err instanceof Error && err.cause instanceof Error
          ? ` (${err.cause.message})`
          : "";
      throw new AdGuardError(
        sanitizeMessage(
          `Cannot connect to AdGuard Home at ${this.config.url}: ${err instanceof Error ? err.message : String(err)}${cause}`,
          this.config,
        ),
      );
    }
  }

  /** Basic Auth header, or none when no credentials are configured. */
  private authHeaders(): Record<string, string> {
    return this.authHeader ? { Authorization: this.authHeader } : {};
  }

  /**
   * Parse response based on Content-Type: JSON for 'json' types, text otherwise.
   */
  private async parseResponse(response: Response): Promise<unknown> {
    const contentType = response.headers.get("content-type") || "";

    const text = await readCapped(response);
    if (contentType.includes("json")) {
      return JSON.parse(text);
    }
    return text;
  }
}
