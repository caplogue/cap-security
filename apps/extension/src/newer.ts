// ---------- #3367: is there a newer extension in this browser's store? ----------
// The server's /api/health lists the newest version people can get of each app
// (apps/server/src/appversion.ts LATEST_APP; "" = nothing published in that store). Once a day
// the background reads it and keeps the number for this browser's store; the popup then shows
// one line while this extension is older. Nothing is sent but a plain GET with no credentials,
// and nothing is refused or locked because of it (the red "!" of integrity.ts is another matter).

export type Store = "chrome" | "firefox" | "edge" | "safari";

/** Which store this copy updates from: by the extension's own address, and the manifest's update_url (set by the store). */
export function storeOf(baseUrl: string, updateUrl?: string): Store {
  if (baseUrl.startsWith("moz-extension:")) return "firefox";
  if (baseUrl.startsWith("safari-web-extension:")) return "safari";
  if (typeof updateUrl === "string" && /^https:\/\/edge\.microsoft\.com\//.test(updateUrl)) return "edge";
  return "chrome";
}

const VERSION_RE = /^\d{1,6}(\.\d{1,6}){0,3}$/;

/** Compares "1.2.3" style versions (missing parts are 0). */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 4; i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

/** The newest extension version /api/health names for a store; "" when it names none or is not well formed. */
export function latestFor(health: unknown, store: Store): string {
  const ext = (health as { latest?: { extension?: Record<string, unknown> } } | null)?.latest?.extension;
  const v = ext && typeof ext === "object" ? ext[store] : undefined;
  return typeof v === "string" && VERSION_RE.test(v) ? v : "";
}

export const NEWER_KEY = "latestExtension";
export const NEWER_EVERY_MS = 24 * 60 * 60 * 1000;
/** after a look that failed, the next one waits this long */
export const NEWER_RETRY_MS = 30 * 60 * 1000;

interface Kept {
  at: number;
  ok: boolean;
  store: Store;
  version: string;
}
type Storage = { get(keys: string[]): Promise<Record<string, unknown>>; set(items: Record<string, unknown>): Promise<void> };

const kept = async (storage: Storage): Promise<Kept | null> => {
  const k = (await storage.get([NEWER_KEY]).catch(() => ({}) as Record<string, unknown>))[NEWER_KEY] as Partial<Kept> | undefined;
  return k && typeof k === "object" && typeof k.at === "number" && typeof k.version === "string" && typeof k.store === "string" ? (k as Kept) : null;
};

/** The newer version to tell about, from what the last look kept; null when this copy is not older (or nothing is known). */
export async function newerSeen(storage: Storage, store: Store, own: string): Promise<string | null> {
  const k = await kept(storage);
  if (!k || k.store !== store || !VERSION_RE.test(k.version) || !VERSION_RE.test(own)) return null;
  return compareVersions(own, k.version) < 0 ? k.version : null;
}

/** Looks at the instance's /api/health at most once a day (a failed look: again after 30 minutes). Never throws. */
export async function lookForNewer(d: { fetch: (url: string, init: RequestInit) => Promise<Response>; storage: Storage; instance: string; store: Store; now?: number }): Promise<void> {
  const now = d.now ?? Date.now();
  try {
    const k = await kept(d.storage);
    if (k && k.store === d.store && now - k.at < (k.ok ? NEWER_EVERY_MS : NEWER_RETRY_MS)) return;
    let version = k?.store === d.store ? k.version : "";
    let ok = false;
    try {
      const r = await d.fetch(`${d.instance}/api/health`, { method: "GET", credentials: "omit", cache: "no-store" });
      if (r.ok) {
        version = latestFor(await r.json(), d.store);
        ok = true;
      }
    } catch {
      // offline or not JSON: keep what was known, look again later
    }
    await d.storage.set({ [NEWER_KEY]: { at: now, ok, store: d.store, version } satisfies Kept });
  } catch {
    // storage refused: nothing to tell
  }
}
