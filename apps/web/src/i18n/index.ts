// Screen language. The source code writes every label in English; this module
// translates what reaches the page, so no screen needs to know about languages.
//
// How it works: a MutationObserver watches the page and replaces each text node
// (and the placeholder / aria-label / title attributes) with the entry of the
// chosen locale. Exact strings come from `strings`; text built from values
// (counts, domains, emails) is matched by the `patterns` of the locale.
//
// What it never touches: anything inside [translate="no"] (item titles,
// usernames, file names, emails: user data), and the content of inputs and
// textareas (notes are data; translating them would change what is saved).
//
// Adding a language: copy locales/ja.json to locales/<code>.json, translate the
// values, add one line to LOCALES below. `npm run i18n` lists what is missing.
// A right-to-left language sets "dir": "rtl" in its file; style.css uses logical
// properties (margin-inline-start…) so the layout mirrors by itself.

import ja from "./locales/ja.json";
import ru from "./locales/ru.json";
import fa from "./locales/fa.json";

export type Locale = {
  /** Name of the language in that language, shown in the switch. */
  name: string;
  /** English text (trimmed) → translation. */
  strings: Record<string, string>;
  /**
   * [regular expression on the English text, translation]. In the translation,
   * $1…$9 insert a capture as is, $t1…$t9 insert it translated, and $l1…$l9
   * split it on ", " and translate each part (lists like "3 added, 1 skipped").
   */
  patterns: [string, string][];
  /** Separator for $l lists. */
  listSep?: string;
  /** "rtl" for a language written right to left (the whole page is mirrored: <html dir="rtl">). */
  dir?: "ltr" | "rtl";
};

/** English is the source: it has no catalog. */
export const LOCALES: Record<string, { name: string; locale?: Locale }> = {
  en: { name: "English" },
  ja: { name: "日本語", locale: ja as unknown as Locale },
  ru: { name: "Русский", locale: ru as unknown as Locale },
  fa: { name: "فارسی", locale: fa as unknown as Locale },
};

const STORE = "cap.lang";
let lang = "en";
let strings = new Map<string, string>();
let patterns: [RegExp, string][] = [];
let listSep = ", ";
/** Original English of every text node and attribute we changed, so the language can be switched back without a reload (a reload locks the vault). */
const origText = new WeakMap<Text, string>();
const origAttr = new WeakMap<Element, Map<string, string>>();
/** Text with Latin words that had no translation (read by the tests through window.__i18nMisses). */
const misses = new Set<string>();

export const currentLang = () => lang;

/** Adds translations to the locales ({code: {English: translation}}): the hosted edition keeps its operator's text with its own code. */
export function addStrings(extra: Record<string, Record<string, string>>): void {
  for (const [code, map] of Object.entries(extra)) {
    const loc = LOCALES[code]?.locale;
    if (!loc) continue;
    Object.assign(loc.strings, map);
    if (code === lang) for (const [k, v] of Object.entries(map)) strings.set(k.trim(), v);
  }
}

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
  // "3 passwords · 1 leaked · 0 weak": each part on its own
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

function doText(n: Text) {
  if (skipped(n.parentElement)) return;
  const cur = n.data;
  // a node we changed earlier keeps its English; anything else written into it since is new English
  const before = origText.get(n);
  const english = before !== undefined && cur === tryT(before) ? before : cur;
  const out = t(english);
  if (out !== english) origText.set(n, english);
  else origText.delete(n);
  if (out !== cur) n.data = out;
}
const tryT = (s: string) => (lang === "en" ? s : t(s));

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

/** Translates a subtree now (show() calls this before it reads the heading). */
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

/** Picks the language and starts translating. Call once, before the first screen. */
export function startI18n() {
  load(pick());
  // dialogs show text the observer cannot see
  const { confirm, alert, prompt } = window;
  window.confirm = (m?: string) => confirm.call(window, t(String(m ?? "")));
  window.alert = (m?: string) => alert.call(window, t(String(m ?? "")));
  window.prompt = (m?: string, d?: string) => prompt.call(window, t(String(m ?? "")), d);
  (window as unknown as { __i18nMisses: () => string[] }).__i18nMisses = () => [...misses];
  observer = new MutationObserver((list) => {
    for (const r of list) {
      if (r.type === "characterData") doText(r.target as Text);
      else if (r.type === "attributes") doAttrs(r.target as Element);
      else r.addedNodes.forEach((n) => translateTree(n));
    }
  });
  observer.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  translateTree(document.body);
  document.body.append(langSwitch());
}

/** Switches the language in place (no reload: a reload would lock the vault). */
export function setLang(code: string) {
  if (!LOCALES[code] || code === lang) return;
  try {
    localStorage.setItem(STORE, code);
  } catch {
    /* storage blocked: the choice lasts until the page closes */
  }
  // back to English first, from what we remembered, then into the new language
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
  observer?.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  const heading = document.querySelector("#app h1");
  if (heading?.textContent) document.title = document.title.replace(/^[^·]*·/, `${heading.textContent.trim()} ·`);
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
  const box = document.createElement("footer");
  box.className = "lang";
  box.setAttribute("translate", "no");
  box.append(sel);
  return box;
}
