// Login-form detection and fill-target selection. Pure functions over plain
// data: content.ts measures the DOM and hands the numbers in. Tested in
// test/fields.test.ts.

/** What content.ts measures for one `<input>`. */
export interface FieldInfo {
  /** position in document order (index into the list content.ts collected) */
  index: number;
  /** lower-cased `type` attribute as the browser normalised it */
  type: string;
  autocomplete: string;
  name: string;
  id: string;
  /** index of the owning `<form>` in document order, -1 when none */
  form: number;
  disabled: boolean;
  readOnly: boolean;
  /** getBoundingClientRect() size */
  width: number;
  height: number;
  /** position in document coordinates (rect + scroll offset) */
  left: number;
  top: number;
  /** computed `display` / `visibility` of the input */
  display: string;
  visibility: string;
  /** product of `opacity` of the input and every ancestor */
  opacity: number;
  /** element at the centre point is the input (or inside it); null when the centre is outside the viewport */
  onTop: boolean | null;
  /** `aria-hidden="true"` on the input or an ancestor, or `inert` */
  hidden: boolean;
  /** "select" for a `<select>` (card expiry, prefecture, country); absent = `<input>` (v0.17) */
  tag?: "input" | "select";
  /** the `maxlength` attribute, when set (v0.17) */
  maxLength?: number;
  /** the `placeholder` attribute (v0.17) */
  placeholder?: string;
  /** aria-label, or the text of the first <label> (at most 80 characters) — #2446 "read from the page" */
  label?: string;
}

/** Smallest box a person can see and click (CSS pixels). */
export const MIN_SIZE = 4;
/** Below this combined opacity a field counts as invisible. */
export const MIN_OPACITY = 0.2;

const USERNAME_TYPES = new Set(["text", "email", "tel", ""]);
const USERNAME_HINT = /user|login|email|e-mail|mail|account|identifier|signin|sign-in|uid/i;

/**
 * A field may be filled only if a person could see it: not hidden, not
 * zero-sized, not transparent, not scrolled to negative coordinates, and
 * (when the browser can tell) not covered by another element. This stops a
 * page from collecting credentials through invisible inputs or an input
 * placed under an innocent-looking overlay (clickjacking).
 */
export function isVisibleField(f: FieldInfo): boolean {
  if (f.disabled || f.readOnly || f.hidden) return false;
  if (f.type === "hidden") return false;
  if (f.display === "none" || f.visibility === "hidden" || f.visibility === "collapse") return false;
  if (!(f.width >= MIN_SIZE && f.height >= MIN_SIZE)) return false;
  if (!(f.opacity >= MIN_OPACITY)) return false;
  // Pushed off the page to the left or top, where nobody can scroll to it.
  if (f.left + f.width <= 0 || f.top + f.height <= 0) return false;
  if (f.onTop === false) return false;
  return true;
}

const isPassword = (f: FieldInfo) => f.type === "password";

function isUsernameLike(f: FieldInfo): boolean {
  if (!USERNAME_TYPES.has(f.type)) return false;
  const ac = f.autocomplete.toLowerCase();
  if (ac.includes("username") || ac.includes("email")) return true;
  if (ac.includes("one-time-code") || ac.includes("new-password") || ac.includes("current-password")) return false;
  return f.type === "email" || USERNAME_HINT.test(`${f.name} ${f.id}`) || f.type === "text" || f.type === "tel" || f.type === "";
}

const CODE_TYPES = new Set(["text", "tel", "number", ""]);
const CODE_HINT = /otp|totp|2fa|mfa|one.?time|verif|passcode|security.?code|auth.?code|token|\bcode\b|_code|code_|-code|code-|pin/i;

/**
 * The field for a two-step (TOTP) code: a visible text / tel / number input
 * marked `autocomplete="one-time-code"`, or else one whose name or id says so
 * (otp, 2fa, verification code, …). Never a password, email or username field.
 */
export function pickCodeTarget(fields: readonly FieldInfo[]): number | null {
  const visible = fields.filter((f) => isVisibleField(f) && CODE_TYPES.has(f.type));
  const ac = (f: FieldInfo) => f.autocomplete.toLowerCase();
  const strong = visible.find((f) => ac(f).includes("one-time-code"));
  if (strong) return strong.index;
  const hinted = visible.find(
    (f) => !/username|email|current-password|new-password/.test(ac(f)) && CODE_HINT.test(`${f.name} ${f.id}`),
  );
  return hinted?.index ?? null;
}

export interface FillTargets {
  /** index of the username field, or null */
  username: number | null;
  /** index of the password field, or null */
  password: number | null;
}

/**
 * Chooses where a username and a password go. Only visible fields count.
 *
 * - Password: the first visible password field, preferring one marked
 *   `autocomplete="current-password"`; a `new-password` field is used only if
 *   there is nothing else (sign-up and change-password forms).
 * - Username: the visible username-like field closest before the password
 *   field, in the same form when there is one; with no password field (the
 *   first step of a two-step login) the first visible username-like field,
 *   preferring `autocomplete="username"` / `type="email"`.
 */
export function pickFillTargets(fields: readonly FieldInfo[]): FillTargets {
  const visible = fields.filter(isVisibleField);
  const pws = visible.filter(isPassword);
  const pw =
    pws.find((f) => f.autocomplete.toLowerCase().includes("current-password")) ??
    pws.find((f) => !f.autocomplete.toLowerCase().includes("new-password")) ??
    pws[0] ??
    null;
  const users = visible.filter(isUsernameLike);
  let user: FieldInfo | null = null;
  if (pw) {
    const before = users.filter((f) => f.index < pw.index);
    const sameForm = pw.form >= 0 ? before.filter((f) => f.form === pw.form) : [];
    user = (sameForm.length ? sameForm : pw.form >= 0 ? [] : before).at(-1) ?? null;
  } else {
    const strong = (f: FieldInfo) => /username|email/i.test(f.autocomplete) || f.type === "email";
    user = users.find(strong) ?? users.find((f) => USERNAME_HINT.test(`${f.name} ${f.id}`)) ?? null;
  }
  return { username: user?.index ?? null, password: pw?.index ?? null };
}

/** A password-type box that does not take the saved password: a new or repeated one, a card's code, a PIN, a one-time code. */
const NOT_LOGIN = /new|confirm|repeat|again|regist|sign.?up|create|cvc|cvv|csc|card|security.?code|one-time|otp|\bpin\b/i;
const LOGIN_HINT = /user|login|log.?in|sign.?in|account|identifier/i;

/**
 * #5169: where a login goes when its page opens, with no click. Narrower than pickFillTargets: only a page that is
 * plainly a sign-in. Nothing on a page with several password fields or with a new-password one (sign-up, change of
 * password), and with no password field only a box that says it takes the user name (not a newsletter's email box).
 */
export function pickAutofillTargets(fields: readonly FieldInfo[]): FillTargets {
  const none: FillTargets = { username: null, password: null };
  const visible = fields.filter(isVisibleField);
  const pws = visible.filter(isPassword);
  if (pws.length > 1 || pws.some((f) => NOT_LOGIN.test(`${f.autocomplete} ${f.name} ${f.id}`))) return none;
  const t = pickFillTargets(fields);
  if (t.password !== null || t.username === null) return t;
  const u = fields.find((f) => f.index === t.username)!;
  return /username/i.test(u.autocomplete) || LOGIN_HINT.test(`${u.name} ${u.id}`) ? t : none;
}

const READ_PW_HINT = /pass|pwd|パスワード|暗証/i;
const READ_USER_HINT = /user|login|email|e-mail|mail|account|identifier|principal|upn|signin|sign-in|uid|ユーザー|メール|アカウント|ログイン/i;

/**
 * #2446: which fields "Read from page" takes a username and a password from.
 * Unlike pickFillTargets nothing is written, so a read-only field counts (a
 * sign-up page that shows a generated password in a read-only text box), and a
 * text field labelled "password" counts as the password when the page has no
 * password-type field. Only fields a person can see, and only the ones handed
 * in (content.ts passes the fields that hold a value).
 */
export function pickReadTargets(fields: readonly FieldInfo[]): FillTargets {
  const visible = fields.filter((f) => f.tag !== "select" && isVisibleField({ ...f, readOnly: false, disabled: false }));
  const words = (f: FieldInfo) => `${f.name} ${f.id} ${f.placeholder ?? ""} ${f.label ?? ""} ${f.autocomplete}`;
  const pws = visible.filter(isPassword);
  const pw =
    pws.find((f) => f.autocomplete.toLowerCase().includes("new-password")) ??
    pws[0] ??
    visible.find((f) => USERNAME_TYPES.has(f.type) && READ_PW_HINT.test(words(f)) && !/username|email/i.test(f.autocomplete)) ??
    null;
  const users = visible.filter((f) => f !== pw && USERNAME_TYPES.has(f.type) && !/one-time-code|new-password|current-password/i.test(f.autocomplete));
  const strong = (f: FieldInfo) => /username|email/i.test(f.autocomplete) || f.type === "email";
  const hinted = (f: FieldInfo) => READ_USER_HINT.test(words(f));
  const near = (list: FieldInfo[]) => {
    if (!pw) return list[0];
    const before = list.filter((f) => f.index < pw.index);
    const same = pw.form >= 0 ? before.filter((f) => f.form === pw.form) : before;
    return (same.length ? same : before).at(-1) ?? list[0];
  };
  const user = near(users.filter(strong)) ?? near(users.filter(hinted)) ?? (pw ? near(users) : undefined) ?? null;
  return { username: user?.index ?? null, password: pw?.index ?? null };
}

/** Counts for the probe: how many visible fields of each kind a frame has. */
export function countLoginFields(fields: readonly FieldInfo[]): { passwords: number; usernames: number; codes: number } {
  const t = pickFillTargets(fields);
  const visible = fields.filter(isVisibleField);
  return {
    passwords: visible.filter(isPassword).length,
    usernames: t.username === null ? 0 : 1,
    codes: pickCodeTarget(fields) === null ? 0 : 1,
  };
}

// ---------- payment cards and addresses (v0.17) ----------
// Same rules as logins: visible fields only, one form, written only on a
// click. A field is recognised by its HTML autocomplete token first (cc-number,
// address-line1, …, with any section-* / shipping / billing prefix), and by
// its name, id or placeholder only when the page set no usable token.

export interface CardData {
  holder: string;
  number: string;
  /** "MM/YY" (or "MM/YYYY") as the vault stores it */
  expiry: string;
  cvc: string;
}

export interface AddressData {
  full_name: string;
  address1: string;
  address2: string;
  city: string;
  region: string;
  postal_code: string;
  country: string;
  phone: string;
  email: string;
}

/** One write: the field and the values to try (an input takes the first; a select the first option that matches any). */
export interface FillStep {
  index: number;
  values: string[];
}

/** The field-name token of an autocomplete attribute ("section-x shipping address-line1" → "address-line1"). */
function acToken(f: FieldInfo): string {
  const t = f.autocomplete.toLowerCase().trim().split(/\s+/).filter((x) => x && x !== "webauthn");
  return t.at(-1) ?? "";
}

const isSelect = (f: FieldInfo) => f.tag === "select" || f.type === "select-one";
const CARD_TYPES = new Set(["text", "tel", "number", "password", ""]);
const ADDRESS_TYPES = new Set(["text", "tel", "email", "search", ""]);
const LOGIN_AC = /username|current-password|new-password|one-time-code/;

type CardSlot = "number" | "exp" | "month" | "year" | "csc" | "name" | "given" | "family";
const CARD_AC: Record<string, CardSlot> = {
  "cc-number": "number",
  "cc-exp": "exp",
  "cc-exp-month": "month",
  "cc-exp-year": "year",
  "cc-csc": "csc",
  "cc-name": "name",
  "cc-given-name": "given",
  "cc-family-name": "family",
};
const CARD_HINTS: [CardSlot, RegExp][] = [
  ["number", /card.?num|cc.?num|cardnumber|card.?no\b|cc.?no\b|kartennummer|numero.?carte/i],
  ["csc", /\bcvc|cvv|\bcsc|cvn|security.?code|card.?code|card.?verification/i],
  // "MM / YY", "exp-date": one field for both (checked before the month and year rules)
  ["exp", /mm.{0,3}yy|exp(iry|iration)?.?date|valid.?thru/i],
  ["month", /(exp|expiry|expiration|valid).{0,12}(month|\bmm\b|_m\b)|cc.?month|card.?month/i],
  ["year", /(exp|expiry|expiration|valid).{0,12}(year|\byy|_y\b)|cc.?year|card.?year/i],
  ["exp", /exp(iry|iration)?|mm.?\/?.?yy|valid.?thru/i],
  ["name", /(card|cc).?(holder|name|owner)|name.?on.?card|holder/i],
];

type AddrSlot = "name" | "given" | "family" | "line1" | "line2" | "street" | "city" | "region" | "postal" | "country" | "phone" | "email";
const ADDR_AC: Record<string, AddrSlot> = {
  name: "name",
  "given-name": "given",
  "family-name": "family",
  "address-line1": "line1",
  "address-line2": "line2",
  "street-address": "street",
  "address-level2": "city",
  "address-level1": "region",
  "postal-code": "postal",
  country: "country",
  "country-name": "country",
  tel: "phone",
  "tel-national": "phone",
  email: "email",
};
const ADDR_HINTS: [AddrSlot, RegExp][] = [
  ["postal", /zip|postal|post.?code|postcode|yubin/i],
  ["line2", /address.?2|addr.?2|address.?line.?2|\bapt|suite|building/i],
  ["line1", /address.?1|addr.?1|address.?line.?1|street|^address$/i],
  ["city", /city|town|locality/i],
  ["region", /state|province|prefecture|region|\bpref\b/i],
  ["country", /country/i],
  ["phone", /phone|\btel\b|mobile/i],
  ["email", /e.?mail/i],
  ["name", /full.?name|^name$/i],
];
/** Parts that make a form an address form (a name or email box alone is not one). */
const ADDR_CORE = new Set<AddrSlot>(["line1", "street", "city", "region", "postal"]);

function hintText(f: FieldInfo): string {
  return `${f.name} ${f.id} ${f.placeholder ?? ""}`.trim();
}

/** Slots of visible, fillable fields; the first field wins each slot. */
function slots<S extends string>(
  fields: readonly FieldInfo[],
  types: Set<string>,
  byAc: Record<string, S>,
  hints: [S, RegExp][],
): Map<S, FieldInfo> {
  const out = new Map<S, FieldInfo>();
  for (const f of fields) {
    if (!isVisibleField(f)) continue;
    if (!isSelect(f) && !types.has(f.type)) continue;
    const tok = acToken(f);
    if (LOGIN_AC.test(tok)) continue;
    let slot: S | undefined = byAc[tok];
    if (!slot && (!tok || tok === "off" || tok === "on" || !(tok in CARD_AC || tok in ADDR_AC))) {
      const text = hintText(f);
      if (text) slot = hints.find(([, re]) => re.test(text))?.[0];
    }
    if (slot && !out.has(slot)) out.set(slot, f);
  }
  return out;
}

/** Fields of the given form only (or every field when the anchor is outside any form). */
const inFormOf = (fields: readonly FieldInfo[], anchor: FieldInfo) => (anchor.form >= 0 ? fields.filter((f) => f.form === anchor.form) : fields);

function splitExpiry(exp: string): { mm: string; yy: string; yyyy: string } | null {
  const m = /^\s*(\d{1,2})\s*[/\-.]\s*(\d{2}|\d{4})\s*$/.exec(exp);
  if (!m) return null;
  const month = Number(m[1]);
  if (month < 1 || month > 12) return null;
  const yyyy = m[2]!.length === 4 ? m[2]! : `20${m[2]}`;
  return { mm: String(month).padStart(2, "0"), yy: yyyy.slice(2), yyyy };
}

/** Family name first for names written in CJK, given name first otherwise. */
function splitName(full: string): { given: string; family: string } {
  const parts = full.trim().split(/\s+/).filter(Boolean);
  if (parts.length < 2) return { given: full.trim(), family: "" };
  if (/[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]/.test(full)) return { family: parts[0]!, given: parts.slice(1).join(" ") };
  return { given: parts[0]!, family: parts.slice(1).join(" ") };
}

/** Where each part of a card goes. Nothing at all without a visible card-number field. */
export function planCardFill(fields: readonly FieldInfo[], card: CardData): FillStep[] {
  const first = slots(fields, CARD_TYPES, CARD_AC, CARD_HINTS).get("number");
  if (!first) return [];
  // the number field may not be a password box; CVC may
  if (first.type === "password") return [];
  const s = slots(inFormOf(fields, first), CARD_TYPES, CARD_AC, CARD_HINTS);
  const steps: FillStep[] = [];
  const put = (slot: CardSlot, values: (string | undefined)[]) => {
    const f = s.get(slot);
    const v = [...new Set(values.filter((x): x is string => !!x))];
    if (f && v.length && !steps.some((x) => x.index === f.index)) steps.push({ index: f.index, values: v });
  };
  const number = card.number.replace(/[\s-]/g, "");
  if (/^\d{12,19}$/.test(number)) put("number", [number]);
  const e = splitExpiry(card.expiry);
  if (e) {
    const exp = s.get("exp");
    if (exp) {
      const ml = exp.maxLength ?? -1;
      const pref = ml === 4 ? `${e.mm}${e.yy}` : ml === 7 ? `${e.mm}/${e.yyyy}` : `${e.mm}/${e.yy}`;
      put("exp", [pref, `${e.mm}/${e.yy}`, `${e.mm}/${e.yyyy}`, `${e.mm}${e.yy}`]);
    }
    put("month", [e.mm, String(Number(e.mm))]);
    const y = s.get("year");
    if (y) put("year", isSelect(y) ? [e.yyyy, e.yy] : y.maxLength === 2 ? [e.yy] : [e.yyyy]);
  }
  if (/^\d{3,4}$/.test(card.cvc.trim())) put("csc", [card.cvc.trim()]);
  if (card.holder.trim()) {
    put("name", [card.holder.trim()]);
    const n = splitName(card.holder);
    put("given", [n.given]);
    put("family", [n.family]);
  }
  return steps;
}

/** Where each part of an address goes. Needs at least two address parts (street, city, region, postal code) in one form. */
export function planAddressFill(fields: readonly FieldInfo[], a: AddressData): FillStep[] {
  const all = slots(fields, ADDRESS_TYPES, ADDR_AC, ADDR_HINTS);
  const anchor = [...all].find(([k]) => ADDR_CORE.has(k))?.[1];
  if (!anchor) return [];
  const s = slots(inFormOf(fields, anchor), ADDRESS_TYPES, ADDR_AC, ADDR_HINTS);
  if ([...s.keys()].filter((k) => ADDR_CORE.has(k)).length < 2) return [];
  const steps: FillStep[] = [];
  const put = (slot: AddrSlot, value: string) => {
    const f = s.get(slot);
    if (f && value.trim()) steps.push({ index: f.index, values: [value.trim()] });
  };
  const n = splitName(a.full_name);
  put("name", a.full_name);
  put("given", n.given);
  put("family", n.family);
  put("line1", a.address1);
  put("line2", a.address2);
  put("street", [a.address1, a.address2].filter((x) => x.trim()).join(" "));
  put("city", a.city);
  put("region", a.region);
  put("postal", a.postal_code);
  put("country", a.country);
  put("phone", a.phone);
  put("email", a.email);
  return steps;
}

/** Counts for the probe: whether a frame has a card form and an address form. */
export function countFormFields(fields: readonly FieldInfo[]): { cards: number; addresses: number } {
  const probeCard: CardData = { holder: "", number: "4111111111111111", expiry: "", cvc: "" };
  const probeAddr: AddressData = { full_name: "", address1: "x", address2: "", city: "x", region: "x", postal_code: "x", country: "", phone: "", email: "" };
  return { cards: planCardFill(fields, probeCard).length ? 1 : 0, addresses: planAddressFill(fields, probeAddr).length ? 1 : 0 };
}
