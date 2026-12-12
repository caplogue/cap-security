// 監査 T-13: does the vault's web page run the code of a signed release?
//
// The web vault's JavaScript comes from the server each time it opens, so a
// server could hand one user a changed script. Every release signs the hashes
// of the web vault (.github/workflows/release.yml: build.json for the open
// build, build-hosted.json for what the hosted instance served). When a tab of
// the instance finishes loading, the background downloads its index.html and
// app.js, hashes them, and looks them up in:
//
//   - the lists shipped inside the extension (src/release-hashes.json, written
//     at build time by scripts/release-hashes.mjs after checking the Sigstore
//     signature), and
//   - when the user allowed it in the options, the lists of the latest releases
//     on GitHub (a newer server than this extension).
//
// No match → the toolbar badge turns red and the popup says so. Nothing here
// blocks the page: the extension cannot vouch for what a page already ran.
import bundled from "./release-hashes.json";

export const RELEASE_REPO = "caplogue/cap-security";
/** The files whose hashes are compared: the page and the script that handles the master password. */
export const CHECKED = ["index.html", "app.js"] as const;
/** Origins the release lists come from (asked for in the options; GitHub redirects downloads to its asset hosts). */
export const RELEASE_ORIGINS = [
  "https://api.github.com/*",
  "https://github.com/*",
  "https://objects.githubusercontent.com/*",
  "https://release-assets.githubusercontent.com/*",
];
export const CODE_WARNING = "The vault's code differs from every signed release. Do not enter your master password on that page; tell the server's operator.";

export type HashList = Record<string, string>;
/** file → hashes of that file in any known release */
export type Known = { files: Map<string, Set<string>>; lists: number };
export type Verdict = { state: "match" } | { state: "differs"; files: string[] } | { state: "unknown"; why: string };

const isHash = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);

/** A build.json as the release carries it; null when it is not one. */
export function parseList(v: unknown): HashList | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const out: HashList = {};
  for (const [k, h] of Object.entries(v)) {
    if (!/^[A-Za-z0-9._-]+$/.test(k) || !isHash(h)) return null;
    out[k] = h;
  }
  return CHECKED.every((f) => f in out) ? out : null;
}

export function knownFrom(lists: HashList[]): Known {
  const files = new Map<string, Set<string>>();
  for (const l of lists) for (const f of CHECKED) (files.get(f) ?? files.set(f, new Set()).get(f)!).add(l[f]!);
  return { files, lists: lists.length };
}

/** The lists shipped inside this extension. */
export function bundledLists(): HashList[] {
  const rel = (bundled as { releases?: { lists?: unknown[] }[] }).releases ?? [];
  return rel.flatMap((r) => (r.lists ?? []).map(parseList).filter((l): l is HashList => !!l));
}

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** build.json and build-hosted.json of the latest published releases on GitHub. */
export async function releaseLists(fetchFn: Fetch, repo = RELEASE_REPO, count = 10): Promise<HashList[]> {
  const r = await fetchFn(`https://api.github.com/repos/${repo}/releases?per_page=${count}`, { headers: { accept: "application/vnd.github+json" }, credentials: "omit" });
  if (!r.ok) throw new Error(`GitHub answered ${r.status}`);
  const releases = (await r.json()) as { draft?: boolean; assets?: { name?: string; browser_download_url?: string }[] }[];
  const out: HashList[] = [];
  for (const rel of Array.isArray(releases) ? releases : []) {
    if (rel.draft) continue;
    for (const a of rel.assets ?? []) {
      if ((a.name !== "build.json" && a.name !== "build-hosted.json") || !a.browser_download_url?.startsWith(`https://github.com/${repo}/releases/download/`)) continue;
      const res = await fetchFn(a.browser_download_url, { credentials: "omit" });
      if (!res.ok) continue;
      const l = parseList(await res.json().catch(() => null));
      if (l) out.push(l);
    }
  }
  return out;
}

async function sha256Hex(b: ArrayBuffer): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", b));
  return [...d].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** Downloads the instance's page and script and looks their hashes up. */
export async function checkVaultCode(fetchFn: Fetch, instance: string, known: Known): Promise<Verdict> {
  if (!known.lists) return { state: "unknown", why: "no signed release is known yet" };
  const differs: string[] = [];
  for (const f of CHECKED) {
    let h: string;
    try {
      const r = await fetchFn(`${instance}${f === "index.html" ? "/" : `/${f}`}`, { cache: "no-store", credentials: "omit", redirect: "error" });
      if (!r.ok) return { state: "unknown", why: `${f}: the instance answered ${r.status}` };
      h = await sha256Hex(await r.arrayBuffer());
    } catch {
      return { state: "unknown", why: `${f} could not be downloaded` };
    }
    if (!known.files.get(f)?.has(h)) differs.push(f);
  }
  return differs.length ? { state: "differs", files: differs } : { state: "match" };
}
