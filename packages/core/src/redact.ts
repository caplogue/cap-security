// AI guard (#2865): find personal data, company words and keys in text that is about to be
// pasted into an AI chat (ChatGPT, Gemini, Claude…) and replace them with placeholders such as
// [電話1], on the device only. Pure functions: no I/O, no network, nothing is logged. The
// extension calls redact() on paste/submit and sends only the counts (never the text) to the
// organization's server.
//
// Numbers with a check digit (My Number, corporate number, card) are taken only when the check
// digit is right, so ordinary long numbers (order numbers, amounts) are left alone. Full-width
// digits and dashes are read as their ASCII forms (one character each, so positions hold).

export type RedactKind = "apikey" | "email" | "card" | "mynumber" | "corpnumber" | "phone" | "vault";

/** Placeholder labels (Japanese first: the people who use it write Japanese). */
export const REDACT_LABELS: Record<RedactKind, string> = {
  apikey: "鍵",
  email: "メール",
  card: "カード",
  mynumber: "マイナンバー",
  corpnumber: "法人番号",
  phone: "電話",
  vault: "金庫の語",
};

/** All kinds, in the order that wins when two findings overlap. */
export const REDACT_KINDS: readonly RedactKind[] = ["apikey", "email", "card", "mynumber", "corpnumber", "phone", "vault"];

export interface RedactFinding {
  kind: RedactKind;
  start: number;
  end: number;
  /** The text as found (stays on the device). */
  value: string;
}

export interface RedactOptions {
  /** Kinds to look for (default: all). */
  kinds?: readonly RedactKind[];
  /** Words from the vault or the company's list (customer names, project code names). */
  words?: readonly string[];
}

export interface RedactResult {
  text: string;
  findings: RedactFinding[];
  /** Count per kind: the only thing that may leave the device. */
  counts: Partial<Record<RedactKind, number>>;
}

/** Full-width digits, dashes, plus and parentheses → ASCII, one char for one char. */
export function normalizeForDetect(s: string): string {
  return s.replace(/[０-９＋（）]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0)).replace(/[－‐‑–—−ー]/g, (c, i, all) => {
    // "ー" is the long vowel mark in katakana; read it as a dash only between digits.
    if (c === "ー") return /[0-9０-９]/.test(all[i - 1] ?? "") && /[0-9０-９]/.test(all[i + 1] ?? "") ? "-" : c;
    return "-";
  });
}

const digitsOf = (s: string) => s.replace(/\D/g, "");

/** My Number (個人番号, 12 digits): check digit by the method in the ministry ordinance. */
export function isMyNumber(raw: string): boolean {
  const d = digitsOf(raw);
  if (!/^\d{12}$/.test(d)) return false;
  let sum = 0;
  for (let n = 1; n <= 11; n++) {
    const p = Number(d[11 - n]);
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const r = sum % 11;
  const check = r <= 1 ? 0 : 11 - r;
  return check === Number(d[11]);
}

/** Corporate number (法人番号, 13 digits): the first digit is the check digit. */
export function isCorporateNumber(raw: string): boolean {
  const d = digitsOf(raw);
  if (!/^\d{13}$/.test(d)) return false;
  let sum = 0;
  for (let n = 1; n <= 12; n++) sum += Number(d[13 - n]) * (n % 2 === 1 ? 1 : 2);
  return 9 - (sum % 9) === Number(d[0]);
}

/** Luhn check for card numbers. */
export function luhn(raw: string): boolean {
  const d = digitsOf(raw);
  if (d.length < 2) return false;
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let x = Number(d[d.length - 1 - i]);
    if (i % 2 === 1) {
      x *= 2;
      if (x > 9) x -= 9;
    }
    sum += x;
  }
  return sum % 10 === 0;
}

const ND = "(?<![0-9])";
const NA = "(?![0-9])";

/** Keys: vendor prefixes whose shape is distinctive enough to need no context. */
const APIKEY_RES: RegExp[] = [
  /(?<![A-Za-z0-9_-])sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/g,
  /(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])/g,
  /(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,}/g,
  /(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}/g,
  /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}/g,
  /(?<![A-Za-z0-9-])xox[abprs]-[A-Za-z0-9-]{10,}/g,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
];

const EMAIL_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9-])/g;
// 14–19 digits, in groups split by one space or dash (or none). Starts 3–6 (the card brands).
const CARD_RE = new RegExp(`${ND}[3-6][0-9](?:[ -]?[0-9]){12,17}${NA}`, "g");
const MYNUMBER_RE = new RegExp(`${ND}[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}${NA}`, "g");
const CORP_RE = new RegExp(`${ND}[1-9][ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}${NA}`, "g");
const PHONE_RES: RegExp[] = [
  // mobile, IP phone, free dial (with or without dashes)
  new RegExp(`${ND}0[5789]0[ -]?[0-9]{4}[ -]?[0-9]{4}${NA}`, "g"),
  new RegExp(`${ND}0(?:120|800)[ -]?[0-9]{3}[ -]?[0-9]{3}${NA}`, "g"),
  // landline: 0 + area + local + 4 digits, written with separators, 10 digits in all
  new RegExp(`${ND}\\(?0[1-9][0-9]{0,3}\\)?[ -]?\\(?[0-9]{1,4}\\)?[ -][0-9]{4}${NA}`, "g"),
  new RegExp(`${ND}\\(0[1-9][0-9]{0,3}\\)[0-9]{1,4}-?[0-9]{4}${NA}`, "g"),
  new RegExp(`${ND}0[1-9][0-9]{0,3}\\([0-9]{1,4}\\)[0-9]{4}${NA}`, "g"),
  // +81 international form
  new RegExp(`\\+81[ -]?\\(?0?\\)?[1-9][0-9]{0,3}[ -]?[0-9]{1,4}[ -]?[0-9]{4}${NA}`, "g"),
];

/** PEM private key blocks, header to footer. One pass over each marker: a text full of headers stays linear. */
function scanPem(text: string, out: RedactFinding[], orig: string): void {
  const begin = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/g;
  const end = /-----END (?:[A-Z]+ )?PRIVATE KEY-----/g;
  for (let b = begin.exec(text); b; b = begin.exec(text)) {
    end.lastIndex = begin.lastIndex;
    if (!end.exec(text)) return; // no footer after this header, so none after a later one
    out.push({ kind: "apikey", start: b.index, end: end.lastIndex, value: orig.slice(b.index, end.lastIndex) });
    begin.lastIndex = end.lastIndex;
  }
}

function scan(re: RegExp, text: string, kind: RedactKind, ok: (v: string) => boolean, out: RedactFinding[], orig: string): void {
  re.lastIndex = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    if (ok(m[0])) out.push({ kind, start: m.index, end: m.index + m[0].length, value: orig.slice(m.index, m.index + m[0].length) });
    if (m[0].length === 0) re.lastIndex++;
  }
}

const phoneDigitsOk = (v: string) => {
  const d = digitsOf(v);
  if (v.startsWith("+81")) return d.length >= 11 && d.length <= 12;
  return d.length === 10 || d.length === 11;
};

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Find everything; overlapping findings are settled by REDACT_KINDS order, then the longer one. */
export function detect(text: string, opts: RedactOptions = {}): RedactFinding[] {
  const want = new Set(opts.kinds ?? REDACT_KINDS);
  const t = normalizeForDetect(text);
  const all: RedactFinding[] = [];
  if (want.has("apikey")) {
    scanPem(t, all, text);
    for (const re of APIKEY_RES) scan(re, t, "apikey", () => true, all, text);
  }
  if (want.has("email")) scan(EMAIL_RE, t, "email", () => true, all, text);
  if (want.has("card")) scan(CARD_RE, t, "card", (v) => luhn(v) && !isMyNumber(v), all, text);
  if (want.has("mynumber")) scan(MYNUMBER_RE, t, "mynumber", isMyNumber, all, text);
  if (want.has("corpnumber")) scan(CORP_RE, t, "corpnumber", isCorporateNumber, all, text);
  if (want.has("phone")) for (const re of PHONE_RES) scan(re, t, "phone", phoneDigitsOk, all, text);
  if (want.has("vault")) {
    const words = [...new Set((opts.words ?? []).map((w) => w.trim()).filter((w) => (/^[\x00-\x7f]+$/.test(w) ? w.length >= 4 : w.length >= 2)))];
    words.sort((a, b) => b.length - a.length);
    for (const w of words) {
      const ascii = /^[\x00-\x7f]+$/.test(w);
      const re = ascii ? new RegExp(`(?<![A-Za-z0-9])${escapeRe(w)}(?![A-Za-z0-9])`, "gi") : new RegExp(escapeRe(w), "g");
      scan(re, text, "vault", () => true, all, text);
    }
  }
  const rank = (k: RedactKind) => REDACT_KINDS.indexOf(k);
  all.sort((a, b) => rank(a.kind) - rank(b.kind) || b.end - b.start - (a.end - a.start) || a.start - b.start);
  const kept: RedactFinding[] = [];
  for (const f of all) if (!kept.some((k) => f.start < k.end && k.start < f.end)) kept.push(f);
  return kept.sort((a, b) => a.start - b.start);
}

/** Key used to give the same value the same placeholder number ([電話1] twice for one number). */
const sameKey = (f: RedactFinding) =>
  f.kind === "email" || f.kind === "vault" ? f.value.toLowerCase() : f.kind === "apikey" ? f.value : digitsOf(normalizeForDetect(f.value)) || f.value;

/** Replace each finding with [label n]; the counts are the only output meant to leave the device. */
export function redact(text: string, opts: RedactOptions = {}): RedactResult {
  const findings = detect(text, opts);
  const counts: Partial<Record<RedactKind, number>> = {};
  const numbers = new Map<string, number>();
  const perKind: Partial<Record<RedactKind, number>> = {};
  let out = "";
  let at = 0;
  for (const f of findings) {
    counts[f.kind] = (counts[f.kind] ?? 0) + 1;
    const key = `${f.kind}\u0000${sameKey(f)}`;
    let n = numbers.get(key);
    if (n === undefined) {
      n = (perKind[f.kind] ?? 0) + 1;
      perKind[f.kind] = n;
      numbers.set(key, n);
    }
    out += text.slice(at, f.start) + `[${REDACT_LABELS[f.kind]}${n}]`;
    at = f.end;
  }
  out += text.slice(at);
  return { text: out, findings, counts };
}
