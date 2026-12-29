// ---------- which build this page is, and a band when the server serves a newer one (#3366) ----------
// D-1: every way in shows its build, so "which version is this?" has an answer (click to copy).
// D-5: a tab left open kept the old page until someone reloaded it. In the browser, /build.json
// (the hashes scripts/build.mjs writes) is asked every 30 minutes and when the tab is looked at
// again; when it lists another app.js or app.css than this page runs, a band offers "Update".
// The page is never reloaded on its own: what is being typed stays until the person presses it.
// A check that fails (no connection, not JSON) says nothing and changes nothing.

import { h } from "./dom.ts";
import { translateTree } from "../i18n/index.ts";
import { type NewerApp, type OwnBuild, entryOf, isNewer, versionText } from "./buildcmp.ts";

const CHECK_EVERY_MS = 30 * 60 * 1000;
/** looking at the tab again asks at most this often */
const MIN_GAP_MS = 60 * 1000;
const CHECK_TIMEOUT_MS = 10_000;
const BAND_ID = "version-band";

const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

/**
 * sha256 of the file a tag of this page loaded. The tag's integrity value goes with the request, so the
 * bytes are the ones this page runs or the request fails (a newer file is never taken for this page's).
 */
async function hashOf(selector: string, attr: "src" | "href"): Promise<string | null> {
  const el = document.querySelector(selector);
  const integrity = el?.getAttribute("integrity") ?? "";
  const url = el?.getAttribute(attr) ?? "";
  if (!url || !/^sha(256|384|512)-/.test(integrity) || !globalThis.crypto?.subtle) return null;
  try {
    const r = await fetch(url, { integrity, cache: "force-cache" });
    if (!r.ok) return null;
    return hex(await crypto.subtle.digest("SHA-256", await r.arrayBuffer()));
  } catch {
    return null;
  }
}

const mine: OwnBuild = { js: null, css: null };
let asking: Promise<OwnBuild> | null = null;
/** This page's own hashes; asked once (soon after the page opens, while the server still serves this build), a miss is asked again. */
export function ownBuild(): Promise<OwnBuild> {
  asking ??= (async () => {
    // #4344: the links carry ?v=<version> (scripts/build.mjs); without it in an older page or another edition's
    mine.js ??= await hashOf('script[src="/app.js"], script[src^="/app.js?v="]', "src");
    mine.css ??= await hashOf('link[rel="stylesheet"][href="/app.css"], link[rel="stylesheet"][href^="/app.css?v="]', "href");
    asking = null;
    return mine;
  })();
  return asking;
}

/** "Version 1a2b3c4 · Browser": a quiet line; pressing it copies the text. */
export function versionLine(): HTMLElement {
  const entry = entryOf(navigator.userAgent);
  const id = h("span", { translate: "no", "data-testid": "version-hash" }, "…");
  const label = h("span", {}, "Version");
  const gap = document.createTextNode(" ");
  const dot = document.createTextNode(" · ");
  const btn = h(
    "button",
    { type: "button", class: "version-line", title: "Copy", "data-testid": "version-line" },
    label,
    gap,
    id,
    dot,
    h("span", {}, entry.name),
    entry.version ? h("span", { translate: "no" }, ` ${entry.version}`) : null,
  ) as HTMLButtonElement;
  let full = "";
  void ownBuild().then((b) => {
    const v = versionText(b.js, entry);
    full = v.full;
    if (v.hash) id.textContent = v.hash;
    else for (const n of [label, gap, id, dot]) n.remove();   // #4930: no number (the iPhone app): the app's name and version only
  });
  btn.addEventListener("click", async () => {
    if (!full || btn.dataset.busy) return;
    // not a secret: the plain clipboard (clip.ts clears what it copies after a while)
    const kids = [...btn.childNodes];
    btn.dataset.busy = "1";
    try {
      await navigator.clipboard.writeText(full);
      btn.replaceChildren(h("span", {}, "Copied"));
    } catch {
      btn.replaceChildren(h("span", {}, "Copy failed"));
    }
    translateTree(btn);
    setTimeout(() => {
      btn.replaceChildren(...kids);
      delete btn.dataset.busy;
    }, 1500);
  });
  return btn;
}

let shown = false;
let checking = false;
let lastAsked = 0;

/** Puts the band at the bottom (one at a time). `action` is its button or link, if there is one. */
function putBand(text: string, action: HTMLElement | null, extra: Record<string, string> = {}) {
  if (shown || document.getElementById(BAND_ID)) return;
  shown = true;
  const el = h("div", { id: BAND_ID, class: "version-band", role: "status", "data-testid": "version-band", ...extra }, h("span", {}, text), action);
  translateTree(el);
  document.body.append(el);
  const root = document.documentElement;
  root.classList.add("has-version-band");
  // the band is fixed at the bottom: the page ends that much higher, so nothing hides under it
  const fit = () => root.style.setProperty("--vbh", `${el.offsetHeight}px`);
  fit();
  if (typeof ResizeObserver === "function") new ResizeObserver(fit).observe(el);
}

function showBand() {
  const update = h("button", { type: "button", "data-testid": "version-update" }, "Update");
  // the only reload: the person asked for it
  update.addEventListener("click", () => location.reload());
  putBand("A new version is available.", update);
}

/**
 * #3367: this app (Android, iPhone, desktop: the page is inside it) is older than the newest one people can
 * get. One line and, when there is a page for it, one button to it. Nothing is closed or refused: the gate
 * for apps too old to serve is apart (ui/update.ts).
 */
export function showNewerApp(n: NewerApp) {
  const get = n.get ? h("a", { class: "button", href: n.get, target: "_blank", rel: "noopener", "data-testid": "version-get" }, "Update") : null;
  putBand("A newer version of this app is available.", get, { "data-latest": n.latest, "data-platform": n.platform });
}

/** Asks /build.json once. Never throws, never reloads; shows the band when the server lists another build. */
export async function checkVersion(): Promise<void> {
  if (shown || checking || Date.now() - lastAsked < MIN_GAP_MS) return;
  checking = true;
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), CHECK_TIMEOUT_MS);
  try {
    const r = await fetch("/build.json", { cache: "no-store", signal: stop.signal });
    if (!r.ok) return;
    const manifest: unknown = await r.json();
    lastAsked = Date.now();
    if (isNewer(await ownBuild(), manifest)) showBand();
  } catch {
    // no connection, cut off, or not JSON: the next round asks again
  } finally {
    clearTimeout(timer);
    checking = false;
  }
}

/** Starts the watch (the browser only: the apps carry their page inside them and are told another way). */
export function watchVersion() {
  if (entryOf(navigator.userAgent).name !== "Browser") return;
  // this page's own hashes, off the first paint, while the server still serves this build
  setTimeout(() => void ownBuild(), 5000);
  setInterval(() => void checkVersion(), CHECK_EVERY_MS);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") void checkVersion();
  });
}
