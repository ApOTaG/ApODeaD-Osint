// @part W10 export/report/diff/security headers | author: writer-10
/**
 * Host-header validation (anti DNS-rebinding), Edge-safe and pure.
 *
 * After a rebinding attack the victim's browser sends `Host: evil.example`, `Origin: http://evil.example` and
 * `Sec-Fetch-Site: same-origin` to the locally hosted app, so the cross-site checks in csrf.ts all line up. The
 * only reliable signal left is the Host itself, which this guard checks on EVERY request (pages and API).
 *
 * Environment (read by the middleware via literal `process.env.X` accesses):
 * - ALLOWED_HOSTS  comma-separated hostnames, each with an optional port (`app.example`, `192.168.1.5:3000`,
 *                  `[2001:db8::1]:3000`). A port-less entry matches any port. When set it is authoritative:
 *                  only loopback names, these entries and the APP_URL host are served.
 * - APP_URL        the public URL of the deployment (`https://osint.example.com`); its host is always allowed.
 * - TRUSTED_PROXY  when set and ALLOWED_HOSTS is unset, any Host is accepted (the proxy you control owns host routing).
 *
 * Loopback names (`localhost`, `127.0.0.1`, `[::1]`, any port) are always allowed, so a default local
 * `npm run dev` / `docker compose up` reached through http://localhost:3000 works with no configuration.
 * Reaching a container by LAN IP or hostname (e.g. http://192.168.1.5:3000) needs ALLOWED_HOSTS or APP_URL.
 * Anything else gets 421 Misdirected Request.
 */
import type { ApiError } from "@/server/core/types";

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export interface ParsedHost {
  name: string;
  port: string | null;
}

/** Parses `host[:port]` strictly (lowercased, trailing dot removed); null for anything malformed. */
export function parseHostPort(input: string): ParsedHost | null {
  const text = input.trim().toLowerCase();
  const m = /^(\[[0-9a-f:.]+\]|[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.?)(?::(\d{1,5}))?$/.exec(text);
  if (!m?.[1]) return null;
  return { name: m[1].replace(/\.$/, ""), port: m[2] ?? null };
}

export function parseAllowedHosts(raw: string | undefined): ParsedHost[] {
  return (raw ?? "")
    .split(",")
    .map((entry) => parseHostPort(entry))
    .filter((p): p is ParsedHost => p !== null);
}

function appUrlHost(appUrl: string | undefined): ParsedHost | null {
  if (!appUrl?.trim()) return null;
  try {
    return parseHostPort(new URL(appUrl.trim()).host);
  } catch {
    return null;
  }
}

export interface HostGuardInput {
  /** Value of the Host header (or the request URL's host when absent). */
  host: string | null | undefined;
  allowedHosts?: string | undefined;
  appUrl?: string | undefined;
  /** Truthy TRUSTED_PROXY flag (already parsed). */
  trustedProxy: boolean;
}

export function isAllowedHost({ host, allowedHosts, appUrl, trustedProxy }: HostGuardInput): boolean {
  const parsed = host ? parseHostPort(host) : null;
  if (!parsed) return false;
  if (LOOPBACK.has(parsed.name)) return true;

  const configured = [...parseAllowedHosts(allowedHosts)];
  const app = appUrlHost(appUrl);
  if (app) configured.push(app);
  if (configured.some((c) => c.name === parsed.name && (c.port === null || c.port === parsed.port))) return true;

  // No explicit list: a trusted reverse proxy owns host routing.
  return parseAllowedHosts(allowedHosts).length === 0 && trustedProxy;
}

export function misdirectedBody(): ApiError {
  return { error: { code: "misdirected_request", message: "Unrecognised Host. Set ALLOWED_HOSTS or APP_URL." } };
}
