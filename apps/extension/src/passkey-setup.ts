// Site passkeys are off until the person adds a site in the options page.
// 監査 T-35: adding a site asks the browser for access to that one host only
// (https://<host>/*) and registers two content scripts for top frames of the
// added sites: the MAIN-world shim and the bridge. There is no "all https
// pages" mode. Removing a site unregisters it from both scripts.
import { type RegisteredScript, ext } from "./ext.ts";

/** storage.local key: the hosts the person allowed passkeys on (lowercase, no scheme). */
export const PASSKEY_SITES_KEY = "passkeySites";
/** The v0.6 on/off flag for "all https pages". No longer honoured; removed on the next sync. */
const LEGACY_FLAG = "passkeys";
/** At most this many sites, so the registered match list stays small. */
export const MAX_PASSKEY_SITES = 200;
const IDS = ["cap-pk-page", "cap-pk-bridge"];

const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * What the person typed ("example.com", "https://login.example.com/path") as
 * a host, or null. Wildcards, IP addresses, ports and other schemes are refused;
 * "localhost" is kept for development (http://localhost).
 */
export function normalizePasskeyHost(input: string): string | null {
  let s = input.trim().toLowerCase();
  if (!s || s.includes("*")) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = `https://${s}`;
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  const host = u.hostname.replace(/\.$/, "");
  if (u.username || u.password || u.port) return null;
  if (host === "localhost") return u.protocol === "http:" || u.protocol === "https:" ? host : null;
  if (u.protocol !== "https:") return null;
  if (!HOST_RE.test(host) || !host.includes(".")) return null;
  if (/^\d+(\.\d+){3}$/.test(host)) return null; // IPv4
  return host;
}

/** The single match pattern for one allowed host. */
export const passkeyOrigin = (host: string): string => (host === "localhost" ? "http://localhost/*" : `https://${host}/*`);

/** The match patterns for the allowed hosts (never a wildcard host). */
export const passkeyOrigins = (hosts: readonly string[]): string[] => [...new Set(hosts.map(passkeyOrigin))];

/** The scripts to register for the allowed hosts; none when no host is allowed. */
export const passkeyScripts = (hosts: readonly string[]): RegisteredScript[] => {
  const matches = passkeyOrigins(hosts);
  if (!matches.length) return [];
  return [
    { id: IDS[0]!, js: ["passkey-page.js"], matches, runAt: "document_start", allFrames: false, world: "MAIN" },
    { id: IDS[1]!, js: ["passkey-bridge.js"], matches, runAt: "document_start", allFrames: false, world: "ISOLATED" },
  ];
};

/** The hosts the person added (whether or not the browser still grants them). */
export async function passkeySites(): Promise<string[]> {
  const v = (await ext.storage.local.get([PASSKEY_SITES_KEY]))[PASSKEY_SITES_KEY];
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const h of v) if (typeof h === "string" && normalizePasskeyHost(h) === h && !out.includes(h)) out.push(h);
  return out.slice(0, MAX_PASSKEY_SITES);
}

/** The added hosts the browser still grants access to (the person can revoke it in the browser). */
export async function grantedPasskeySites(): Promise<string[]> {
  const out: string[] = [];
  for (const h of await passkeySites()) if (await ext.permissions.contains({ origins: [passkeyOrigin(h)] })) out.push(h);
  return out;
}

/** Whether a page origin (as passkeySenderOrigin returns it) is on an added, granted host. */
export async function passkeySiteAllowed(origin: string): Promise<boolean> {
  let host: string;
  try {
    const u = new URL(origin);
    if (u.protocol !== "https:" && !(u.protocol === "http:" && u.hostname === "localhost")) return false;
    host = u.hostname;
  } catch {
    return false;
  }
  return (await passkeySites()).includes(host) && (await ext.permissions.contains({ origins: [passkeyOrigin(host)] }));
}

export async function addPasskeySite(host: string): Promise<string[]> {
  const sites = await passkeySites();
  if (!sites.includes(host)) {
    if (sites.length >= MAX_PASSKEY_SITES) throw new Error(`at most ${MAX_PASSKEY_SITES} sites`);
    sites.push(host);
  }
  await ext.storage.local.set({ [PASSKEY_SITES_KEY]: sites });
  await syncPasskeyScripts();
  return sites;
}

export async function removePasskeySite(host: string): Promise<string[]> {
  const sites = (await passkeySites()).filter((h) => h !== host);
  await ext.storage.local.set({ [PASSKEY_SITES_KEY]: sites });
  await syncPasskeyScripts();
  return sites;
}

/** Makes the registered scripts match the allowed sites (idempotent). Returns the hosts registered. */
export async function syncPasskeyScripts(): Promise<string[]> {
  // the old "all https pages" switch does not carry over: sites are added one by one
  if ((await ext.storage.local.get([LEGACY_FLAG]))[LEGACY_FLAG] !== undefined) await ext.storage.local.remove(LEGACY_FLAG);
  const hosts = await grantedPasskeySites();
  const have = (await ext.scripting.getRegisteredContentScripts({ ids: IDS })).map((s) => s.id);
  if (have.length) await ext.scripting.unregisterContentScripts({ ids: have });
  const scripts = passkeyScripts(hosts);
  if (scripts.length) await ext.scripting.registerContentScripts(scripts);
  return hosts;
}
