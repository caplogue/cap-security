// #2176: the CAP SECURITY icon in login fields (the Keeper shape).
//
// Registered by inline-setup.ts only while the setting is on and the browser
// grants https pages; runs in the extension's isolated world of every frame.
// The icon opens a small list, and a click on one login asks the background to
// fill it, through the same fill() as the popup (which probes the tab, picks
// the frame and re-checks its origin). #5169: when a sign-in form appears, this
// script tells the background so once per field ("auto"); the background alone
// decides whether one saved login fits and fills it. No value passes through here.
//
// What a page can learn: nothing of the vault. The icon and the list live in
// closed shadow roots (the page gets no handle on them), the titles and
// usernames are asked for only after a click on the icon, and passwords never
// come here at all. The background decides from what the browser says about
// this frame (never from what it sends) and answers { show: false } to frames
// of another site than the tab and to plain-http pages. The page can only see
// that an element is there; clicks it fakes (isTrusted false) or a list it
// covers, fades or moves out from under the pointer are ignored.
import { collect } from "./collect.ts";
import { ext } from "./ext.ts";
import { pickFillTargets } from "./fields.ts";
import { INLINE_PORT, type InlineEntry } from "./protocol.ts";

type Answer = { show?: boolean; locked?: boolean; items?: InlineEntry[]; ok?: boolean; reason?: string; opened?: boolean };

const TEXT = {
  en: {
    icon: "Fill with CAP SECURITY",
    locked: "The vault is locked.",
    unlock: "Unlock CAP SECURITY",
    toolbar: "Open CAP SECURITY from the toolbar button to unlock.",
    none: "No login for this site.",
    failed: "Not filled: ",
    other: "Other address of this site (used on the whole site once picked)",
  },
  ja: {
    icon: "CAP SECURITY で入れる",
    locked: "保管庫はロック中です。",
    unlock: "CAP SECURITY のロックを解く",
    toolbar: "ツールバーの CAP SECURITY のボタンから解いてください。",
    none: "このサイトのログインはありません。",
    failed: "入れられませんでした：",
    other: "このサイトの別のアドレス（選ぶとサイト全体で使います）",
  },
  ru: {
    icon: "Заполнить с CAP SECURITY",
    locked: "Хранилище заблокировано.",
    unlock: "Разблокировать CAP SECURITY",
    toolbar: "Откройте CAP SECURITY кнопкой на панели, чтобы разблокировать.",
    none: "Для этого сайта нет входа.",
    failed: "Не заполнено: ",
    other: "Другой адрес этого сайта (после выбора — для всего сайта)",
  },
  fa: {
    icon: "پر کردن با CAP SECURITY",
    locked: "گاوصندوق قفل است.",
    unlock: "باز کردن قفل CAP SECURITY",
    toolbar: "برای باز کردن قفل، CAP SECURITY را از دکمهٔ نوار ابزار باز کنید.",
    none: "برای این سایت ورودی نیست.",
    failed: "پر نشد: ",
    other: "نشانی دیگری از این سایت (پس از انتخاب برای کل سایت)",
  },
} as const;
const lang = (navigator.language || "en").slice(0, 2).toLowerCase();
const T = TEXT[(lang in TEXT ? lang : "en") as keyof typeof TEXT];
const RTL = lang === "fa";

const ICON = 18;
const MIN_FIELD_WIDTH = 60;
/** status answers are reused this long (a focus on a field asks again). */
const STATUS_TTL = 10_000;

let seq = 0;
/** One short-lived port per question: the background reads the frame from the browser, not from the message. */
function ask(req: { op: "status" | "list" | "unlock" | "auto" } | { op: "pick"; id: string } | { op: "offer"; username: string; password: string }): Promise<Answer> {
  return new Promise((resolve) => {
    let port: ReturnType<typeof ext.runtime.connect>;
    try {
      port = ext.runtime.connect({ name: INLINE_PORT });
    } catch {
      return resolve({ show: false });
    }
    const n = ++seq;
    const done = (a: Answer) => {
      clearTimeout(timer);
      try {
        port.disconnect();
      } catch {
        /* gone */
      }
      resolve(a);
    };
    // #5169: status waits too: after a restart of the browser the background first brings the kept session back
    // (a sync over the network); a 5-second give-up was cached as "no icon" and the opening page was never filled
    const timer = setTimeout(() => done({ show: false }), req.op === "pick" || req.op === "auto" || req.op === "status" ? 20_000 : 5_000);
    port.onMessage.addListener((m) => {
      const r = m as { seq?: number; result?: Answer };
      if (r?.seq === n) done(r.result ?? {});
    });
    port.onDisconnect.addListener(() => done({ show: false }));
    port.postMessage({ seq: n, ...req });
  });
}

function css(el: HTMLElement | SVGElement, props: Record<string, string>) {
  // CSSOM, not <style>: a page's style-src CSP does not apply, and !important beats the page's rules on the host
  for (const [k, v] of Object.entries(props)) el.style.setProperty(k, v, "important");
}

/** A fixed-position host with a closed shadow root: the page gets the host only, never what is inside. */
function makeHost(): { host: HTMLElement; root: ShadowRoot } {
  const host = document.createElement("div");
  css(host, { all: "initial", position: "fixed", "z-index": "2147483647", display: "block", opacity: "1", visibility: "visible", margin: "0", padding: "0", border: "0", "pointer-events": "auto" });
  const root = host.attachShadow({ mode: "closed" });
  return { host, root };
}

// ---------- does the person really see what they click? ----------

const seen = new WeakMap<Element, boolean>();
const canTrack = typeof IntersectionObserver !== "undefined" && "isVisible" in IntersectionObserverEntry.prototype;
const visObserver = canTrack
  ? new IntersectionObserver(
      (entries) => {
        for (const e of entries) seen.set(e.target, (e as IntersectionObserverEntry & { isVisible?: boolean }).isVisible === true);
      },
      { trackVisibility: true, delay: 100 } as IntersectionObserverInit,
    )
  : null;

function opacityChain(el: Element | null): number {
  let o = 1;
  for (let n = el; n; n = n.parentElement) o *= Number.parseFloat(getComputedStyle(n).opacity || "1");
  return o;
}

/** A trusted click on `host`, at a point where the host is on top, fully opaque and (where the browser can tell) not covered. */
function genuine(e: MouseEvent, host: HTMLElement): boolean {
  if (!e.isTrusted) return false;
  const cs = getComputedStyle(host);
  if (cs.display === "none" || cs.visibility !== "visible" || opacityChain(host) < 0.99) return false;
  if (document.elementFromPoint(e.clientX, e.clientY) !== host) return false;
  if (visObserver && seen.get(host) !== true) return false;
  return true;
}

// ---------- the icons ----------

interface Icon {
  host: HTMLElement;
  field: HTMLInputElement;
}
const icons = new Map<HTMLInputElement, Icon>();
let status: { at: number; show: boolean; locked: boolean } | null = null;

function iconSvg(): SVGSVGElement {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(ICON));
  svg.setAttribute("height", String(ICON));
  svg.setAttribute("aria-hidden", "true");
  const bg = document.createElementNS(NS, "rect");
  for (const [k, v] of Object.entries({ x: "0", y: "0", width: "24", height: "24", rx: "6", fill: "#0f172a" })) bg.setAttribute(k, v);
  const shield = document.createElementNS(NS, "path");
  shield.setAttribute("d", "M12 4.5 18 7v4.6c0 3.7-2.5 6.6-6 7.9-3.5-1.3-6-4.2-6-7.9V7z");
  shield.setAttribute("fill", "#38bdf8");
  const hole = document.createElementNS(NS, "path");
  hole.setAttribute("d", "M12 9.2a1.9 1.9 0 0 0-1 3.5V15h2v-2.3a1.9 1.9 0 0 0-1-3.5z");
  hole.setAttribute("fill", "#0f172a");
  svg.append(bg, shield, hole);
  return svg;
}

function makeIcon(field: HTMLInputElement): Icon {
  const { host, root } = makeHost();
  const btn = document.createElement("button");
  btn.type = "button";
  btn.title = T.icon;
  btn.setAttribute("aria-label", T.icon);
  css(btn, { all: "initial", display: "block", width: `${ICON}px`, height: `${ICON}px`, cursor: "pointer", "border-radius": "6px", padding: "0", margin: "0", "line-height": "0" });
  btn.append(iconSvg());
  root.append(btn);
  // keep the field's focus while pressing the icon
  btn.addEventListener("mousedown", (e) => e.preventDefault());
  btn.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (!genuine(e, host)) return;
    void openPanel(field);
  });
  visObserver?.observe(host);
  return { host, field };
}

function place(icon: Icon) {
  const r = icon.field.getBoundingClientRect();
  css(icon.host, { left: `${Math.round(RTL ? r.left + 6 : r.right - ICON - 6)}px`, top: `${Math.round(r.top + (r.height - ICON) / 2)}px`, width: `${ICON}px`, height: `${ICON}px` });
}

function removeIcon(field: HTMLInputElement) {
  const i = icons.get(field);
  if (!i) return;
  visObserver?.unobserve(i.host);
  i.host.remove();
  icons.delete(field);
}

function clearIcons() {
  for (const f of [...icons.keys()]) removeIcon(f);
  closePanel();
}

/** The visible login fields of this frame (the ones a fill would write), wide enough for an icon. */
function loginFields(): HTMLInputElement[] {
  const { inputs, fields } = collect();
  const t = pickFillTargets(fields);
  return [t.username, t.password]
    .filter((i): i is number => i !== null)
    .map((i) => inputs[i]!)
    .filter((el) => el instanceof HTMLInputElement && el.getBoundingClientRect().width >= MIN_FIELD_WIDTH);
}

/** #5169: the fields a fill was already asked for: what the person clears stays empty */
const asked = new WeakSet<HTMLInputElement>();

let scanning = false;
async function scan(force = false) {
  // the open list covers fields of the page: they would look hidden; look again once it closes
  if (scanning || panel) return;
  scanning = true;
  try {
    const targets = loginFields();
    if (!targets.length) return clearIcons();
    if (force || !status || Date.now() - status.at > STATUS_TTL) {
      const a = await ask({ op: "status" });
      status = { at: Date.now(), show: a.show === true, locked: a.locked === true };
    }
    if (!status.show) return clearIcons();
    for (const f of [...icons.keys()]) if (!targets.includes(f)) removeIcon(f);
    for (const f of targets) {
      let i = icons.get(f);
      if (!i) {
        i = makeIcon(f);
        icons.set(f, i);
      }
      if (!i.host.isConnected) document.documentElement.append(i.host);
      place(i);
    }
    if (!status.locked && targets.some((f) => !asked.has(f))) {
      for (const f of targets) asked.add(f);
      void ask({ op: "auto" });
    }
  } finally {
    scanning = false;
  }
}

// ---------- the list ----------

let panel: { host: HTMLElement; root: ShadowRoot; field: HTMLInputElement } | null = null;

function closePanel() {
  if (!panel) return;
  visObserver?.unobserve(panel.host);
  panel.host.remove();
  panel = null;
  setTimeout(() => void scan(), 0);
}

function placePanel() {
  if (!panel) return;
  const r = panel.field.getBoundingClientRect();
  const w = Math.min(Math.max(r.width, 240), 320, window.innerWidth - 8);
  const left = Math.max(4, Math.min(RTL ? r.right - w : r.left, window.innerWidth - w - 4));
  // below the field, or above it when the frame has more room there (a short iframe)
  const below = window.innerHeight - r.bottom - 8;
  const above = r.top - 8;
  const box = panel.root.firstElementChild as HTMLElement;
  css(box, { "max-height": `${Math.round(Math.max(80, Math.min(280, Math.max(below, above))))}px` });
  css(panel.host, { left: `${Math.round(left)}px`, width: `${Math.round(w)}px` });
  const h = panel.host.getBoundingClientRect().height;
  const top = h <= below || below >= above ? r.bottom + 4 : Math.max(4, r.top - 4 - h);
  css(panel.host, { top: `${Math.round(top)}px` });
}

function text(tag: string, s: string, props: Record<string, string> = {}): HTMLElement {
  const el = document.createElement(tag);
  el.textContent = s;
  css(el, { all: "initial", display: "block", font: "13px/1.4 system-ui, -apple-system, 'Segoe UI', sans-serif", color: "#0f172a", ...props });
  return el;
}

function row(label: string, sub: string, onPick: () => void): HTMLElement {
  const b = document.createElement("button");
  b.type = "button";
  css(b, { all: "initial", display: "block", width: "100%", "box-sizing": "border-box", padding: "8px 10px", cursor: "pointer", "border-radius": "6px", "text-align": RTL ? "right" : "left", background: "transparent" });
  b.setAttribute("translate", "no");
  b.append(text("span", label || sub || "—", { "font-weight": "600", overflow: "hidden", "text-overflow": "ellipsis", "white-space": "nowrap" }));
  if (sub && label) b.append(text("span", sub, { color: "#475569", "font-size": "12px", overflow: "hidden", "text-overflow": "ellipsis", "white-space": "nowrap" }));
  b.addEventListener("mouseenter", () => css(b, { background: "#e0f2fe" }));
  b.addEventListener("mouseleave", () => css(b, { background: "transparent" }));
  b.addEventListener("mousedown", (e) => e.preventDefault());
  b.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (!panel || !genuine(e, panel.host)) return;
    onPick();
  });
  return b;
}

function fillBody(content: HTMLElement[]) {
  if (!panel) return;
  const box = panel.root.firstElementChild as HTMLElement;
  box.replaceChildren(text("div", "CAP SECURITY", { "font-size": "11px", "font-weight": "700", color: "#0369a1", padding: "2px 10px 6px", "letter-spacing": ".04em" }), ...content);
  placePanel();
}

async function openPanel(field: HTMLInputElement, message?: string) {
  closePanel();
  const { host, root } = makeHost();
  const box = document.createElement("div");
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-label", "CAP SECURITY");
  if (RTL) box.setAttribute("dir", "rtl");
  css(box, { all: "initial", display: "block", background: "#ffffff", border: "1px solid #cbd5e1", "border-radius": "10px", "box-shadow": "0 8px 24px rgba(15,23,42,.18)", padding: "6px", "overflow-y": "auto", "box-sizing": "border-box" });
  root.append(box);
  panel = { host, root, field };
  document.documentElement.append(host);
  visObserver?.observe(host);
  fillBody([text("div", message ?? "…", { padding: "8px 10px", color: message ? "#b00012" : "#475569" })]);
  if (message) return;

  // the names are asked for only now, after the click on the icon
  const a = await ask({ op: "list" });
  if (!panel || panel.host !== host) return;
  if (a.show === false && !a.locked) return clearIcons();
  if (a.locked) {
    const note = text("div", T.locked, { padding: "4px 10px", color: "#475569" });
    const unlock = row(T.unlock, "", () => {
      void ask({ op: "unlock" }).then((r) => {
        if (panel?.host === host && !r.opened) fillBody([note, text("div", T.toolbar, { padding: "4px 10px" })]);
        else closePanel();
        status = null;
      });
    });
    return fillBody([note, unlock]);
  }
  const list = a.items ?? [];
  if (!list.length) return fillBody([text("div", T.none, { padding: "8px 10px", color: "#475569" })]);
  // #2533: logins of other hosts of this site come last, under a note, each with its host
  const firstOther = list.findIndex((it) => it.other !== undefined);
  const rows = list.map((it) =>
      row(it.title, it.other ? [it.username, it.other].filter(Boolean).join(" · ") : it.username, () => {
        // the list goes first: the filler writes only into fields nothing covers
        closePanel();
        void ask({ op: "pick", id: it.id }).then((r) => {
          if (!r.ok) void openPanel(field, `${T.failed}${r.reason ?? ""}`);
          void scan(true);
        });
      }),
  );
  if (firstOther >= 0) rows.splice(firstOther, 0, text("div", T.other, { padding: "6px 10px 2px", color: "#475569", "font-size": "12px" }));
  fillBody(rows);
}

// ---------- #2175: a sign-in form was sent ----------
//
// Only events the person made (isTrusted): a form's submit, Enter in a login
// field, a click on a button while a password field holds a value. The
// username and password of this frame's login fields go to the background,
// which keeps them for this tab only and asks in the popup ("+" on the toolbar
// button). Nothing is saved here and nothing comes back to the page.

let lastSent = "";
let lastSentAt = 0;
function reportSignIn(e: Event) {
  if (!e.isTrusted) return;
  const { inputs, fields } = collect();
  const t = pickFillTargets(fields);
  if (t.password === null) return;
  const pw = (inputs[t.password] as HTMLInputElement | undefined)?.value ?? "";
  if (!pw || pw.length > 1024) return;
  const user = t.username !== null ? ((inputs[t.username] as HTMLInputElement | undefined)?.value ?? "").trim().slice(0, 512) : "";
  // one report per sign-in (submit, then the click that caused it)
  const key = `${user}\u0000${pw}`;
  if (key === lastSent && Date.now() - lastSentAt < 3_000) return;
  lastSent = key;
  lastSentAt = Date.now();
  void ask({ op: "offer", username: user, password: pw });
}

const isButton = (n: EventTarget | null): boolean => {
  const el = n instanceof Element ? n.closest("button, input[type=submit], input[type=button], input[type=image], [role=button]") : null;
  return !!el && !(el instanceof HTMLButtonElement && el.type === "reset");
};

// ---------- when to look ----------

const g = globalThis as unknown as { __capInline?: boolean };
if (!g.__capInline && document.documentElement) {
  g.__capInline = true;
  let timer: ReturnType<typeof setTimeout> | null = null;
  const later = (force = false) => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => void scan(force), 250);
  };
  const ours = (n: Node) => [...icons.values()].some((i) => i.host === n) || panel?.host === n;
  new MutationObserver((records) => {
    if (records.every((r) => [...r.addedNodes, ...r.removedNodes].every(ours) && r.type === "childList")) return;
    later();
  }).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["type", "style", "class", "hidden", "disabled"] });
  // a focus on a login field asks again (the vault may have been unlocked meanwhile)
  document.addEventListener("focusin", (e) => {
    if (e.target instanceof HTMLInputElement && (e.target.type === "password" || icons.has(e.target) || !icons.size)) later(true);
  }, true);
  // back from the toolbar popup or another window: the vault may be open now
  window.addEventListener("focus", () => {
    if (status?.locked) later(true);
  });
  const reposition = () => {
    for (const i of icons.values()) place(i);
    placePanel();
  };
  window.addEventListener("scroll", reposition, { capture: true, passive: true });
  window.addEventListener("resize", reposition, { passive: true });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closePanel();
    if (e.key === "Enter" && e.target instanceof HTMLInputElement && !e.isComposing) reportSignIn(e);
  }, true);
  document.addEventListener("submit", reportSignIn, true);
  document.addEventListener("click", (e) => {
    if (isButton(e.target) && ![...icons.values()].some((i) => i.host === e.target) && panel?.host !== e.target) reportSignIn(e);
  }, true);
  document.addEventListener("mousedown", (e) => {
    if (panel && e.target !== panel.host && !icons.has(e.target as HTMLInputElement) && ![...icons.values()].some((i) => i.host === e.target)) closePanel();
  }, true);
  void scan();
}
