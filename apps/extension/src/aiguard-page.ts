// AI guard (#2905): the watcher on the AI sites of aiguard.ts (ChatGPT, Gemini, Claude,
// Copilot). Registered only while the setting is on and the browser grants the site; runs
// in the extension's isolated world of the top frame.
//
// A paste or a drop of text into the prompt box is read in the event, checked with
// @cap/core/redact on the device, and when something is found the browser's own insertion
// is stopped and a small box asks: paste with placeholders ([電話1]), paste as is, or not
// at all. Nothing is sent anywhere: the text and the findings stay in this script; the only
// message is one question to the background for the vault's words (usernames, names)
// while the vault is open. The box lives in a closed shadow root and takes only trusted
// clicks and keys, so the page can neither read what was found nor press a button.
import { REDACT_KINDS, type RedactKind, redact } from "@cap/core/redact";
import { AIGUARD_PORT, type AiGuardRules, type Outcomes, aiSiteOf, decide, outcomesOf, parseRules } from "./aiguard.ts";
import { ext } from "./ext.ts";

const TEXT = {
  en: {
    title: "CAP SECURITY AI guard",
    found: "Found in what you are pasting:",
    masked: "Paste with placeholders",
    blocked: "Your company does not allow pasting this as it is.",
    asis: "Paste as is",
    cancel: "Don't paste",
    note: "Checked on this device only. Nothing was sent.",
    kinds: { apikey: "key", email: "email", card: "card", mynumber: "My Number", corpnumber: "corporate number", phone: "phone", vault: "vault word" },
  },
  ja: {
    title: "CAP SECURITY AI ガード",
    found: "貼ろうとしている文に見つかったもの：",
    masked: "伏せて貼る",
    blocked: "会社の決まりで、このままでは貼れません。",
    asis: "そのまま貼る",
    cancel: "貼らない",
    note: "この端末の中だけで調べました。どこにも送っていません。",
    kinds: { apikey: "鍵", email: "メール", card: "カード", mynumber: "マイナンバー", corpnumber: "法人番号", phone: "電話", vault: "金庫の語" },
  },
  ru: {
    title: "CAP SECURITY: защита для ИИ",
    found: "В вставляемом тексте найдено:",
    masked: "Вставить со скрытыми данными",
    blocked: "Правила вашей компании не позволяют вставить это как есть.",
    asis: "Вставить как есть",
    cancel: "Не вставлять",
    note: "Проверено только на этом устройстве. Ничего не отправлено.",
    kinds: { apikey: "ключ", email: "почта", card: "карта", mynumber: "My Number", corpnumber: "номер компании", phone: "телефон", vault: "слово из хранилища" },
  },
  fa: {
    title: "نگهبان هوش مصنوعی CAP SECURITY",
    found: "در متنی که می‌چسبانید پیدا شد:",
    masked: "چسباندن با جای‌نگه‌دار",
    blocked: "قاعدهٔ شرکت شما اجازهٔ چسباندن همین متن را نمی‌دهد.",
    asis: "چسباندن همان‌طور",
    cancel: "نچسبان",
    note: "فقط روی همین دستگاه بررسی شد. چیزی فرستاده نشد.",
    kinds: { apikey: "کلید", email: "ایمیل", card: "کارت", mynumber: "My Number", corpnumber: "شمارهٔ شرکت", phone: "تلفن", vault: "واژهٔ گاوصندوق" },
  },
} as const;
const lang = (navigator.language || "en").slice(0, 2).toLowerCase();
const T = TEXT[(lang in TEXT ? lang : "en") as keyof typeof TEXT];
const RTL = lang === "fa";

const site = aiSiteOf(location.hostname);

// ---------- the vault's words (asked again at most every WORDS_TTL) ----------
const WORDS_TTL = 30_000;
let words: string[] = [];
/** #2906: the company's rules (the browser's policy or the vault's server), from the background */
let rules: AiGuardRules = {};
let wordsAt = 0;
function refreshWords() {
  if (Date.now() - wordsAt < WORDS_TTL) return;
  wordsAt = Date.now();
  let port: ReturnType<typeof ext.runtime.connect>;
  try {
    port = ext.runtime.connect({ name: AIGUARD_PORT });
  } catch {
    return;
  }
  const done = () => {
    clearTimeout(timer);
    try {
      port.disconnect();
    } catch {
      /* gone */
    }
  };
  const timer = setTimeout(done, 5_000);
  port.onMessage.addListener((m) => {
    const w = (m as { words?: unknown } | null)?.words;
    words = Array.isArray(w) ? w.filter((x): x is string => typeof x === "string") : [];
    rules = parseRules((m as { rules?: unknown } | null)?.rules) ?? {};
    done();
  });
  port.onDisconnect.addListener(done);
  port.postMessage({ op: "words" });
}

/** #2906: tells the background how many of each kind one paste had (numbers only, never the text). */
function count(counts: Partial<Record<RedactKind, number>>) {
  tell({ op: "count", counts });
}
/** #3103: tells the background what the person did with the paste, per kind (numbers only). */
function outcome(outcomes: Outcomes) {
  if (Object.keys(outcomes).length) tell({ op: "outcome", outcomes });
}
function tell(msg: { op: "count"; counts: Partial<Record<RedactKind, number>> } | { op: "outcome"; outcomes: Outcomes }) {
  try {
    const port = ext.runtime.connect({ name: AIGUARD_PORT });
    port.postMessage(msg);
    setTimeout(() => {
      try {
        port.disconnect();
      } catch {
        /* gone */
      }
    }, 1000);
  } catch {
    /* the extension was updated or turned off */
  }
}

// ---------- the prompt box ----------
type Box = HTMLTextAreaElement | HTMLInputElement | HTMLElement;

function editorOf(target: EventTarget | null): Box | null {
  const el = target instanceof Element ? target : target instanceof Node ? target.parentElement : null;
  if (!el) return null;
  const mine = site ? el.closest<HTMLElement>(site.editor) : null;
  if (mine) return mine;
  const ta = el.closest("textarea");
  if (ta) return ta;
  if (el instanceof HTMLInputElement && (el.type === "text" || el.type === "search")) return el;
  const ce = el.closest<HTMLElement>("[contenteditable]:not([contenteditable='false'])");
  return ce?.isContentEditable ? ce : null;
}

const isField = (b: Box): b is HTMLTextAreaElement | HTMLInputElement => b instanceof HTMLTextAreaElement || b instanceof HTMLInputElement;

type Caret = { field: [number, number] } | { range: Range } | null;

function saveCaret(b: Box): Caret {
  if (isField(b)) return { field: [b.selectionStart ?? b.value.length, b.selectionEnd ?? b.value.length] };
  const sel = getSelection();
  return sel && sel.rangeCount && b.contains(sel.anchorNode) ? { range: sel.getRangeAt(0).cloneRange() } : null;
}

function restoreCaret(b: Box, c: Caret) {
  b.focus();
  if (!c) return;
  if ("field" in c && isField(b)) b.setSelectionRange(c.field[0], c.field[1]);
  else if ("range" in c) {
    const sel = getSelection();
    sel?.removeAllRanges();
    sel?.addRange(c.range);
  }
}

/**
 * Puts text where the caret was, the way the site's editor expects. A rich editor
 * (ProseMirror, Quill, Lexical) gets a paste event of its own with the text (it turns line
 * breaks into paragraphs itself); this script ignores that event because it is not trusted.
 * A textarea gets insertText, which fires the input event frameworks listen to.
 */
function insert(b: Box, c: Caret, text: string) {
  restoreCaret(b, c);
  if (!isField(b)) {
    try {
      const dt = new DataTransfer();
      dt.setData("text/plain", text);
      const ev = new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true });
      (getSelection()?.anchorNode?.parentElement ?? b).dispatchEvent(ev);
      if (ev.defaultPrevented) return;
    } catch {
      /* fall through */
    }
  }
  if (document.execCommand("insertText", false, text)) return;
  if (isField(b)) {
    const [s, e] = c && "field" in c ? c.field : [b.value.length, b.value.length];
    b.setRangeText(text, s, e, "end");
    b.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: text }));
  }
}

// ---------- the box that asks ----------
function css(el: HTMLElement, props: Record<string, string>) {
  for (const [k, v] of Object.entries(props)) el.style.setProperty(k, v, "important");
}

let open: { host: HTMLElement; close: () => void } | null = null;

function summary(counts: Partial<Record<RedactKind, number>>): string {
  return REDACT_KINDS.filter((k) => counts[k])
    .map((k) => `${T.kinds[k]} ${counts[k]}`)
    .join(RTL ? "، " : lang === "ja" ? "・" : ", ");
}

function ask(b: Box, counts: Partial<Record<RedactKind, number>>, preview: string, asIs: boolean): Promise<"masked" | "asis" | "cancel"> {
  open?.close();
  return new Promise((resolve) => {
    const host = document.createElement("div");
    css(host, { all: "initial", position: "fixed", "z-index": "2147483647", display: "block", opacity: "1", visibility: "visible" });
    const root = host.attachShadow({ mode: "closed" });
    const panel = document.createElement("div");
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-label", T.title);
    if (RTL) panel.dir = "rtl";
    css(panel, {
      "box-sizing": "border-box", width: "min(360px, calc(100vw - 16px))", padding: "12px 14px", background: "#fff", color: "#1a1a1a",
      border: "1px solid #c9ced6", "border-radius": "10px", "box-shadow": "0 6px 24px rgba(0,0,0,.18)", font: "13px/1.5 system-ui, sans-serif",
    });
    const h = document.createElement("div");
    h.textContent = T.title;
    css(h, { "font-weight": "600", "margin-bottom": "4px" });
    const p = document.createElement("div");
    p.textContent = `${T.found} ${summary(counts)}`;
    const pre = document.createElement("div");
    pre.textContent = preview.length > 160 ? `${preview.slice(0, 160)}…` : preview;
    css(pre, { margin: "6px 0", padding: "6px 8px", background: "#f3f5f8", "border-radius": "6px", "white-space": "pre-wrap", "word-break": "break-all", "max-height": "84px", overflow: "hidden", color: "#333" });
    const row = document.createElement("div");
    css(row, { display: "flex", gap: "8px", "flex-wrap": "wrap", "margin-top": "8px" });
    const btn = (label: string, primary: boolean, v: "masked" | "asis" | "cancel") => {
      const x = document.createElement("button");
      x.type = "button";
      x.textContent = label;
      css(x, {
        font: "inherit", padding: "6px 12px", "border-radius": "6px", cursor: "pointer", border: primary ? "1px solid #1d4ed8" : "1px solid #c9ced6",
        background: primary ? "#1d4ed8" : "#fff", color: primary ? "#fff" : "#1a1a1a", "min-height": "32px",
      });
      x.addEventListener("click", (e) => {
        if (!e.isTrusted) return;
        finish(v);
      });
      return x;
    };
    const masked = btn(T.masked, true, "masked");
    if (asIs) row.append(masked, btn(T.asis, false, "asis"), btn(T.cancel, false, "cancel"));
    else row.append(masked, btn(T.cancel, false, "cancel"));
    const blocked = document.createElement("div");
    blocked.textContent = asIs ? "" : T.blocked;
    css(blocked, { "margin-top": "6px", color: "#b42318", display: asIs ? "none" : "block" });
    const note = document.createElement("div");
    note.textContent = T.note;
    css(note, { "margin-top": "6px", color: "#666", "font-size": "12px" });
    panel.append(h, p, pre, row, blocked, note);
    root.append(panel);

    const r = b.getBoundingClientRect();
    const top = r.top > 200 ? r.top - 8 : r.bottom + 8;
    css(host, { left: `${Math.max(8, Math.min(r.left, innerWidth - 368))}px`, top: `${Math.max(8, Math.min(top, innerHeight - 8))}px`, transform: r.top > 200 ? "translateY(-100%)" : "none" });

    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && e.isTrusted) {
        e.stopPropagation();
        finish("cancel");
      }
    };
    let settled = false;
    const finish = (v: "masked" | "asis" | "cancel") => {
      if (settled) return;
      settled = true;
      root.removeEventListener("keydown", onKey as EventListener, true);
      host.remove();
      if (open?.host === host) open = null;
      resolve(v);
    };
    root.addEventListener("keydown", onKey as EventListener, true);
    (document.body ?? document.documentElement).append(host);
    open = { host, close: () => finish("cancel") };
    masked.focus();
  });
}

// ---------- paste and drop ----------
async function guard(e: ClipboardEvent | DragEvent, data: DataTransfer | null) {
  if (!e.isTrusted || !data) return;
  const b = editorOf(e.target);
  if (!b) return;
  if (data.files && data.files.length) return; // files are not text: left to the site
  const text = data.getData("text/plain");
  if (!text) return;
  const all = redact(text, { words });
  if (!all.findings.length) return;
  count(all.counts);
  const d = decide(Object.keys(all.counts), rules);
  if (d.mode === "pass") return outcome(outcomesOf(all.counts, d, null)); // only kinds the company counts without asking
  const r = d.hide.length === Object.keys(all.counts).length ? all : redact(text, { words, kinds: d.hide as RedactKind[] });
  e.preventDefault();
  e.stopImmediatePropagation();
  if (e instanceof DragEvent && !isField(b)) {
    const at = (document as Document & { caretRangeFromPoint?: (x: number, y: number) => Range | null }).caretRangeFromPoint?.(e.clientX, e.clientY);
    if (at && b.contains(at.startContainer)) {
      const sel = getSelection();
      sel?.removeAllRanges();
      sel?.addRange(at);
    }
  }
  const caret = saveCaret(b);
  const choice = await ask(b, all.counts, r.text, d.asIs);
  outcome(outcomesOf(all.counts, d, choice));
  if (choice === "cancel" || (choice === "asis" && !d.asIs)) return restoreCaret(b, caret);
  insert(b, caret, choice === "masked" ? r.text : text);
}

if (site && !(globalThis as { __capAiGuard?: boolean }).__capAiGuard) {
  (globalThis as { __capAiGuard?: boolean }).__capAiGuard = true;
  refreshWords();
  addEventListener("focusin", (e) => {
    if (editorOf(e.target)) refreshWords();
  }, true);
  addEventListener("paste", (e) => void guard(e, e.clipboardData), true);
  addEventListener("drop", (e) => void guard(e, e.dataTransfer), true);
}
