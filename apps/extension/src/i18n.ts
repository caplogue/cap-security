// Screen language of the extension (popup, settings, passkey window).
// Same design as the web vault (apps/web/src/i18n): the code writes every label
// in English and this module translates what reaches the page. The catalog of a
// language is the web vault's (most labels are the same) with the extension's
// own entries (src/locales) on top. `npm run i18n` lists what is missing.
//
// It never touches anything inside [translate="no"] (titles, usernames, sites,
// emails: user data) nor the content of inputs.
//
// The choice is kept in localStorage "cap.lang", shared by all the extension's
// pages (same origin). Without a choice, the browser's language is used.

import webJa from "../../web/src/i18n/locales/ja.json";
import webRu from "../../web/src/i18n/locales/ru.json";
import webFa from "../../web/src/i18n/locales/fa.json";
import extJa from "./locales/ja.json";
import extRu from "./locales/ru.json";
import extFa from "./locales/fa.json";

export type Locale = {
  name?: string;
  strings: Record<string, string>;
  /** [regular expression on the English text, translation]: $1 as is, $t1 translated, $l1 a ", " list translated part by part. */
  patterns: [string, string][];
  listSep?: string;
  dir?: "ltr" | "rtl";
};

const merge = (web: unknown, own: unknown): Locale => {
  const w = web as Locale;
  const o = own as Locale;
  return {
    ...w,
    strings: { ...w.strings, ...o.strings },
    // the extension's patterns first: they are more specific than the vault's
    patterns: [...(o.patterns ?? []), ...(w.patterns ?? [])],
  };
};

export const LOCALES: Record<string, { name: string; locale?: Locale }> = {
  en: { name: "English" },
  ja: { name: "日本語", locale: merge(webJa, extJa) },
  ru: { name: "Русский", locale: merge(webRu, extRu) },
  fa: { name: "فارسی", locale: merge(webFa, extFa) },
};

const STORE = "cap.lang";
let lang = "en";
let strings = new Map<string, string>();
let patterns: [RegExp, string][] = [];
let listSep = ", ";
const origText = new WeakMap<Text, string>();
const origAttr = new WeakMap<Element, Map<string, string>>();
const misses = new Set<string>();

export const currentLang = () => lang;

function pick(): string {
  try {
    const saved = localStorage.getItem(STORE);
    if (saved && LOCALES[saved]) return saved;
  } catch {
    /* storage blocked */
  }
  for (const l of navigator.languages ?? [navigator.language]) {
    const base = l.toLowerCase().split("-")[0];
    if (LOCALES[base]) return base;
  }
  return "en";
}

function load(code: string) {
  lang = code;
  const loc = LOCALES[code]?.locale;
  strings = new Map(Object.entries(loc?.strings ?? {}).map(([k, v]) => [k.trim(), v]));
  patterns = (loc?.patterns ?? []).map(([re, to]) => [new RegExp(re), to]);
  listSep = loc?.listSep ?? ", ";
  document.documentElement.lang = code;
  document.documentElement.dir = loc?.dir ?? "ltr";
}

/** Translates one piece of English text (whitespace around it is kept). */
export function t(text: string): string {
  if (lang === "en" || !text) return text;
  const core = text.trim();
  if (!core) return text;
  const out = tCore(core);
  if (out === undefined) {
    if (/[A-Za-z]{3,}/.test(core)) misses.add(core);
    return text;
  }
  const lead = text.slice(0, text.indexOf(core));
  return lead + out + text.slice(lead.length + core.length);
}

function tCore(core: string): string | undefined {
  const hit = strings.get(core);
  if (hit !== undefined) return hit;
  for (const [re, to] of patterns) {
    const m = re.exec(core);
    if (!m) continue;
    return to.replace(/\$([tl]?)(\d)/g, (_, mode: string, n: string) => {
      const v = m[Number(n)] ?? "";
      if (mode === "t") return t(v);
      if (mode === "l") return v.split(", ").map((p) => t(p)).join(listSep);
      return v;
    });
  }
  if (core.includes(" · ")) {
    const parts = core.split(" · ");
    const outs = parts.map((p) => tCore(p.trim()));
    if (outs.every((o, i) => o !== undefined || !/[A-Za-z]{3,}/.test(parts[i]))) return outs.map((o, i) => o ?? parts[i]).join(" · ");
  }
  return undefined;
}

const ATTRS = ["placeholder", "aria-label", "title"];
const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEXTAREA", "CODE", "PRE"]);

function skipped(el: Element | null): boolean {
  for (let e = el; e; e = e.parentElement) {
    if (SKIP.has(e.tagName)) return true;
    if (e.getAttribute("translate") === "no") return true;
  }
  return false;
}

const tryT = (s: string) => (lang === "en" ? s : t(s));

function doText(n: Text) {
  if (skipped(n.parentElement)) return;
  const cur = n.data;
  const before = origText.get(n);
  const english = before !== undefined && cur === tryT(before) ? before : cur;
  const out = t(english);
  if (out !== english) origText.set(n, english);
  else origText.delete(n);
  if (out !== cur) n.data = out;
}

function doAttrs(el: Element) {
  if (skipped(el)) return;
  for (const a of ATTRS) {
    const cur = el.getAttribute(a);
    if (cur === null) continue;
    const map = origAttr.get(el) ?? new Map<string, string>();
    const before = map.get(a);
    const english = before !== undefined && cur === tryT(before) ? before : cur;
    const out = t(english);
    if (out !== english) map.set(a, english);
    else map.delete(a);
    origAttr.set(el, map);
    if (out !== cur) el.setAttribute(a, out);
  }
}

export function translateTree(root: Node) {
  if (root.nodeType === Node.TEXT_NODE) return doText(root as Text);
  if (!(root instanceof Element) && !(root instanceof DocumentFragment)) return;
  if (root instanceof Element) doAttrs(root);
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    if (n.nodeType === Node.TEXT_NODE) doText(n as Text);
    else doAttrs(n as Element);
  }
}

let observer: MutationObserver | undefined;
const OBSERVE: MutationObserverInit = { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS };
let englishTitle = "";

function retitle() {
  document.title = tryT(englishTitle);
}

/**
 * Picks the language and starts translating. Call once, when the page starts.
 * `switcher`: where to put the language menu (the settings page has one).
 */
export function startI18n(switcher?: Element | null) {
  load(pick());
  englishTitle = document.title;
  const { confirm, alert } = window;
  window.confirm = (m?: string) => confirm.call(window, t(String(m ?? "")));
  window.alert = (m?: string) => alert.call(window, t(String(m ?? "")));
  (window as unknown as { __i18nMisses: () => string[] }).__i18nMisses = () => [...misses];
  observer = new MutationObserver((list) => {
    for (const r of list) {
      if (r.type === "characterData") doText(r.target as Text);
      else if (r.type === "attributes") doAttrs(r.target as Element);
      else r.addedNodes.forEach((n) => translateTree(n));
    }
  });
  observer.observe(document.body, OBSERVE);
  translateTree(document.body);
  retitle();
  if (switcher) switcher.append(langSwitch());
}

/** Switches the language in place. */
export function setLang(code: string) {
  if (!LOCALES[code] || code === lang) return;
  try {
    localStorage.setItem(STORE, code);
  } catch {
    /* storage blocked */
  }
  const restore = (root: Node) => {
    const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    for (let n = walk.nextNode(); n; n = walk.nextNode()) {
      if (n.nodeType === Node.TEXT_NODE) {
        const o = origText.get(n as Text);
        if (o !== undefined) (n as Text).data = o;
        origText.delete(n as Text);
      } else {
        const map = origAttr.get(n as Element);
        map?.forEach((v, a) => (n as Element).setAttribute(a, v));
        origAttr.delete(n as Element);
      }
    }
  };
  observer?.disconnect();
  restore(document.body);
  load(code);
  translateTree(document.body);
  observer?.observe(document.body, OBSERVE);
  retitle();
}

function langSwitch(): HTMLElement {
  const sel = document.createElement("select");
  sel.name = "lang";
  sel.setAttribute("aria-label", "Language / 言語");
  sel.setAttribute("translate", "no");
  for (const [code, { name }] of Object.entries(LOCALES)) {
    const o = document.createElement("option");
    o.value = code;
    o.lang = code;
    o.dir = LOCALES[code]?.locale?.dir ?? "ltr";
    o.textContent = name;
    o.selected = code === lang;
    sel.append(o);
  }
  sel.addEventListener("change", () => setLang(sel.value));
  const box = document.createElement("label");
  box.className = "lang";
  box.setAttribute("translate", "no");
  box.append("Language / 言語 ", sel);
  return box;
}
