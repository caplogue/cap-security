// The only channel into the background: a runtime Port named "cap-ui" opened
// by the extension's own popup or options page. Pure validation, tested in
// test/sender.test.ts.
//
// Web pages cannot reach it: the manifest has no `externally_connectable`,
// the background registers no onMessageExternal / onConnectExternal listener,
// and the content code injected into pages opens no port and sends no message
// (it only returns values to `scripting.executeScript`). Even if a page's
// renderer were compromised and forged a message from the content-script
// world, `isTrustedUiSender` rejects any sender that is in a tab or whose URL
// is not one of the extension's own pages.
import type { CreateExtensions, GetExtensions, PasskeySignal, PrfValues } from "@cap/core";
import { type PasskeyAssertion, assertionOf, isPrf } from "./unlock-support.ts";

export const UI_PORT = "cap-ui";

/** Minimal shape of chrome.runtime.MessageSender / browser.runtime.MessageSender. */
export interface SenderLike {
  id?: string;
  url?: string;
  origin?: string;
  tab?: unknown;
  frameId?: number;
}

// URL.origin is "null" for non-special schemes (chrome-extension:,
// moz-extension:) in some runtimes, so build it from protocol and host.
function originOfUrl(u: string): string | null {
  try {
    const x = new URL(u);
    return x.host ? `${x.protocol}//${x.host}` : null;
  } catch {
    return null;
  }
}

function stripUrl(u: string): string | null {
  try {
    const x = new URL(u);
    const o = originOfUrl(u);
    return o ? o + x.pathname : null;
  } catch {
    return null;
  }
}

/**
 * True only for a port opened by one of this extension's own pages (popup,
 * options): same extension id, not in a tab (content scripts always carry
 * `sender.tab`), URL exactly one of `pageUrls` (query and fragment ignored),
 * and, where the browser reports it, origin equal to the extension origin.
 */
export function isTrustedUiSender(sender: SenderLike | undefined, extensionId: string, pageUrls: readonly string[]): boolean {
  if (!sender || !extensionId || sender.id !== extensionId) return false;
  if (sender.tab !== undefined && sender.tab !== null) return false;
  if (typeof sender.frameId === "number" && sender.frameId !== 0) return false;
  if (typeof sender.url !== "string") return false;
  const url = stripUrl(sender.url);
  if (!url) return false;
  const allowed = pageUrls.map(stripUrl).filter((x): x is string => !!x);
  if (!allowed.includes(url)) return false;
  const extOrigin = pageUrls.length ? originOfUrl(pageUrls[0]!) : null;
  if (!extOrigin || originOfUrl(sender.url) !== extOrigin) return false;
  if (sender.origin !== undefined && sender.origin !== extOrigin) return false;
  return true;
}

/**
 * The passkey approval window is opened by the background with
 * windows.create, so its page lives in a tab and carries `sender.tab`. It is
 * trusted only when it is exactly the extension's passkey page, top frame, its
 * fragment names a request the background is waiting on, and (once known) the
 * tab sits in the window the background opened for that request. A web page
 * cannot meet this: its URL is set by the browser, not by the page.
 */
export function isTrustedPasskeyWindow(
  sender: SenderLike | undefined,
  extensionId: string,
  pageUrl: string,
  windowOf: (requestId: string) => number | undefined | null,
): boolean {
  if (!sender || !extensionId || sender.id !== extensionId) return false;
  if (typeof sender.frameId === "number" && sender.frameId !== 0) return false;
  if (typeof sender.url !== "string") return false;
  const page = stripUrl(pageUrl);
  if (!page || stripUrl(sender.url) !== page) return false;
  const extOrigin = originOfUrl(pageUrl);
  if (!extOrigin || originOfUrl(sender.url) !== extOrigin) return false;
  if (sender.origin !== undefined && sender.origin !== extOrigin) return false;
  let id: string;
  try {
    id = new URL(sender.url).hash.slice(1);
  } catch {
    return false;
  }
  if (!id) return false;
  const win = windowOf(id);
  if (win === null) return false; // no such request
  const tab = sender.tab as { windowId?: unknown } | undefined | null;
  if (tab && win !== undefined && tab.windowId !== win) return false;
  return true;
}

/** #3396: what the unlock window (unlock.html) may ask the background; anything else from it is refused. */
export const UNLOCK_WINDOW_OPS: readonly string[] = ["state", "pkUnlockOptions", "pkUnlock"];

export type Request =
  | { op: "state" }
  | { op: "unlock"; password: string; deviceKey?: string }
  | { op: "lock" }
  /** #5169: the four digits open the locked vault; set, change or drop them while it is open */
  | { op: "passcode"; pin: string }
  | { op: "passcodeSet"; pin: string }
  | { op: "passcodeOff" }
  | { op: "page" }
  | { op: "search"; query: string }
  | { op: "secret"; id: string; field: "username" | "password" | "alias" }
  | { op: "copied" }
  | { op: "fill"; id: string }
  | { op: "totp"; id: string }
  | { op: "fillCode"; id: string }
  | { op: "fillForm"; id: string }
  /** #2446: the username and password typed in the active tab, for the popup's new login */
  | { op: "readPage" }
  | { op: "generate"; length: number }
  | { op: "create"; title: string; username: string; password: string; alias: boolean; fill: boolean }
  | { op: "alias"; id: string }
  | { op: "setMatch"; id: string; match: "host" | "domain" }
  /** #2175: the answer to "save this login?" for the active tab (no password travels: the background kept it) */
  | { op: "saveDecide"; decision: "save" | "later" | "never" }
  | { op: "pkPending"; id: string }
  // #3396: the vault's own passkey, asked for in a small window of the extension (unlock.html)
  | { op: "pkUnlockOpen" }
  | { op: "pkUnlockOptions" }
  | { op: "pkUnlock"; challengeId: string; credential: PasskeyAssertion; prf: string }
  | { op: "pkDecide"; id: string; decision: "approve" | "deny" | "browser"; item?: string; vault?: string };

export interface Envelope {
  /** correlation id chosen by the UI */
  seq: number;
  req: Request;
}

const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** An item reference: itemKey() = "<vault id>/<item id>" (lists are keyed by both, never by item id alone). */
const ITEM_RE = /^[A-Za-z0-9_-]{1,64}\/[A-Za-z0-9_-]{1,64}$/;
const isItemRef = (v: unknown): v is string => isStr(v, 129) && ITEM_RE.test(v);
const isStr = (v: unknown, max: number): v is string => typeof v === "string" && v.length <= max;

/** Parses one message from the UI port. Anything unexpected → null (dropped). */
export function parseEnvelope(msg: unknown): Envelope | null {
  if (!msg || typeof msg !== "object") return null;
  const m = msg as Record<string, unknown>;
  if (typeof m.seq !== "number" || !Number.isSafeInteger(m.seq) || m.seq < 0) return null;
  const r = m.req as Record<string, unknown> | null;
  if (!r || typeof r !== "object" || typeof r.op !== "string") return null;
  const keys = Object.keys(r);
  const only = (...k: string[]) => keys.every((x) => x === "op" || k.includes(x));
  let req: Request | null = null;
  switch (r.op) {
    case "state":
    case "lock":
    case "page":
    case "copied":
    case "readPage":
    case "passcodeOff":
      if (only()) req = { op: r.op };
      break;
    case "passcode":
    case "passcodeSet":
      if (only("pin") && isStr(r.pin, 4) && /^\d{4}$/.test(r.pin)) req = { op: r.op, pin: r.pin };
      break;
    case "unlock":
      if (only("password", "deviceKey") && isStr(r.password, 1024) && r.password.length > 0) {
        if (r.deviceKey === undefined) req = { op: "unlock", password: r.password };
        else if (isStr(r.deviceKey, 80)) req = { op: "unlock", password: r.password, deviceKey: r.deviceKey };
      }
      break;
    case "search":
      if (only("query") && isStr(r.query, 256)) req = { op: "search", query: r.query };
      break;
    case "secret":
      if (only("id", "field") && isItemRef(r.id) && (r.field === "username" || r.field === "password" || r.field === "alias"))
        req = { op: "secret", id: r.id, field: r.field };
      break;
    case "fill":
    case "alias":
    case "totp":
    case "fillCode":
    case "fillForm":
      if (only("id") && isItemRef(r.id)) req = { op: r.op, id: r.id };
      break;
    case "setMatch":
      if (only("id", "match") && isItemRef(r.id) && (r.match === "host" || r.match === "domain")) req = { op: "setMatch", id: r.id, match: r.match };
      break;
    case "pkUnlockOpen":
    case "pkUnlockOptions":
      if (only()) req = { op: r.op };
      break;
    case "pkUnlock": {
      const credential = assertionOf(r.credential);
      if (only("challengeId", "credential", "prf") && isStr(r.challengeId, 128) && r.challengeId.length > 0 && credential && isPrf(r.prf)) req = { op: "pkUnlock", challengeId: r.challengeId, credential, prf: r.prf };
      break;
    }
    case "pkPending":
      if (only("id") && isStr(r.id, 64) && ID_RE.test(r.id)) req = { op: "pkPending", id: r.id };
      break;
    case "pkDecide":
      if (
        only("id", "decision", "item", "vault") &&
        isStr(r.id, 64) &&
        ID_RE.test(r.id) &&
        (r.decision === "approve" || r.decision === "deny" || r.decision === "browser") &&
        (r.item === undefined || isItemRef(r.item)) &&
        (r.vault === undefined || (isStr(r.vault, 64) && ID_RE.test(r.vault)))
      )
        req = { op: "pkDecide", id: r.id, decision: r.decision, ...(r.item ? { item: r.item } : {}), ...(r.vault ? { vault: r.vault } : {}) };
      break;
    case "saveDecide":
      if (only("decision") && (r.decision === "save" || r.decision === "later" || r.decision === "never")) req = { op: "saveDecide", decision: r.decision };
      break;
    case "generate":
      if (only("length") && typeof r.length === "number" && Number.isInteger(r.length) && r.length >= 8 && r.length <= 128)
        req = { op: "generate", length: r.length };
      break;
    case "create":
      if (
        only("title", "username", "password", "alias", "fill") &&
        isStr(r.title, 256) &&
        isStr(r.username, 512) &&
        isStr(r.password, 1024) &&
        r.password.length > 0 &&
        typeof r.alias === "boolean" &&
        typeof r.fill === "boolean"
      )
        req = { op: "create", title: r.title, username: r.username, password: r.password, alias: r.alias, fill: r.fill };
      break;
  }
  return req ? { seq: m.seq, req } : null;
}

/** Item metadata shown in the popup. Never contains a password. */
export interface ItemMeta {
  id: string;
  title: string;
  username: string;
  site: string | null;
  /** the item's site is the current tab's site (by the item's match mode) */
  matches: boolean;
  /** 監査 T-35: "host" (default: the exact host, www. aside) or "domain" (every host of the registrable domain) */
  match: "host" | "domain";
  /** the item's exact host (www. aside), shown next to the toggle */
  host: string | null;
  hasAlias: boolean;
  /** the item has a TOTP secret (the secret itself never reaches the popup; only codes do) */
  hasTotp: boolean;
  /** item kind (v0.16); absent = login */
  kind?: "login" | "card" | "address" | "note" | "ssh" | "env";
  /** a short label for cards and addresses: "Visa •••• 4242", "Chiyoda-ku" (never the full number or the CVC) */
  hint?: string;
}

export interface StateInfo {
  configured: boolean;
  server: string | null;
  email: string | null;
  unlocked: boolean;
  /** #5169: locked: four digits open it. Unlocked: a passcode is set. */
  passcode?: boolean;
  /** #5169: the vault was left open, but its first sync got no answer yet (no connection): it opens by itself */
  waiting?: boolean;
  /** 監査 T-10: the server returned an older copy of a vault; the vault was locked (the text to show) */
  rollback?: string;
  /** 監査 T-13: the instance's page or script matched no signed release (the text to show) */
  code?: string;
  /** #3395: grey line while the code is being checked again (not yet a warning) */
  codeChecking?: string;
  /** #3395: the code differs and the browser's store has a newer copy of this extension: the update line instead of the red one */
  codeOld?: string;
  /** 監査 T-29: a sign-in waits for approval in a tab; the number to pick on that page */
  approveMatch?: number;
  /** #3367: a newer version of the extension is in this browser's store (the version) */
  update?: string;
  /** #3396: this browser can open the vault with its passkey from the extension (unlock-support.ts); absent = no */
  passkey?: boolean;
}

/** #3396: what the unlock window needs for navigator.credentials.get (the server's options and a PRF salt per passkey). */
export interface PasskeyUnlockOptions {
  challenge_id: string;
  options: Record<string, unknown>;
  prf_salts: Record<string, string>;
  email: string;
}

export interface PageInfo {
  url: string | null;
  site: string | null;
  fillable: boolean;
  items: ItemMeta[];
  /** payment cards and addresses (v0.17): fill into this tab's top frame, https only */
  forms: ItemMeta[];
  /** #2533: logins of other hosts of this site (registrable domain): shown below, used after "Use on all of …" */
  related?: ItemMeta[];
  /** #2175: a sign-in just sent in this tab that is not in the vault yet (or has a new password); never the password itself */
  save?: SaveOffer;
}

export interface SaveOffer {
  /** the origin the form was sent from (the item's website) */
  origin: string;
  username: string;
  /** true: an item for this site and username exists, its password would be replaced */
  update: boolean;
}

export type Response = { seq: number; ok: true; result: unknown } | { seq: number; ok: false; error: string };

// ---------- site passkeys (v0.6) ----------
// A second, separate channel: the port "cap-passkey", opened by the bridge
// content script that is registered only after the person turns passkeys on in
// the options page. It carries exactly two request shapes, parsed below; the
// background takes the origin from the sender's tab URL (never from the page),
// accepts only the top frame, and does nothing until the person approves in
// the extension's own window.

export const PASSKEY_PORT = "cap-passkey";

export type PasskeyRequest =
  | {
      kind: "create";
      challenge: string;
      rpId?: string;
      rpName: string;
      userId: string;
      userName: string;
      userDisplayName: string;
      algs: number[];
      exclude: string[];
      /** #1667: credProps / prf / largeBlob, as the page asked */
      ext?: CreateExtensions;
    }
  /** conditional: the page asked with mediation "conditional" (autofill). No window opens until the person picks the suggestion (#1666). */
  | { kind: "get"; challenge: string; rpId?: string; allow: string[]; conditional?: true; ext?: GetExtensions };

const B64 = /^[A-Za-z0-9_-]+$/;
const isB64 = (v: unknown, min: number, max: number): v is string => typeof v === "string" && v.length >= min && v.length <= max && B64.test(v);
const isHostLike = (v: unknown): v is string => typeof v === "string" && v.length <= 253 && /^[A-Za-z0-9.-]+$/.test(v);
const b64List = (v: unknown): string[] | null =>
  Array.isArray(v) && v.length <= 64 && v.every((x) => isB64(x, 1, 1366)) ? (v as string[]) : null;

/** base64url length of LARGE_BLOB_MAX (2048) bytes, kept here so this file pulls no code from @cap/core */
const LARGE_BLOB_B64_MAX = 2731;
const plain = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const keysIn = (o: Record<string, unknown>, ...k: string[]) => Object.keys(o).every((x) => k.includes(x));

function prfValues(v: unknown): PrfValues | null {
  if (!plain(v) || !keysIn(v, "first", "second") || !isB64(v.first, 0, 1366)) return null;
  if (v.second !== undefined && !isB64(v.second, 0, 1366)) return null;
  return { first: v.first, ...(v.second !== undefined ? { second: v.second as string } : {}) };
}

/** #1667: the registration extensions the vault answers. undefined = none asked; null = malformed (dropped). */
function createExt(v: unknown): CreateExtensions | undefined | null {
  if (v === undefined) return undefined;
  if (!plain(v) || !keysIn(v, "credProps", "prf", "largeBlob")) return null;
  const out: CreateExtensions = {};
  if (v.credProps !== undefined) {
    if (v.credProps !== true) return null;
    out.credProps = true;
  }
  if (v.prf !== undefined) {
    if (!plain(v.prf) || !keysIn(v.prf, "eval")) return null;
    if (v.prf.eval === undefined) out.prf = {};
    else {
      const e = prfValues(v.prf.eval);
      if (!e) return null;
      out.prf = { eval: e };
    }
  }
  if (v.largeBlob !== undefined) {
    if (!plain(v.largeBlob) || !keysIn(v.largeBlob, "support") || (v.largeBlob.support !== "required" && v.largeBlob.support !== "preferred")) return null;
    out.largeBlob = { support: v.largeBlob.support };
  }
  return out;
}

/** #1667: the sign-in extensions the vault answers. undefined = none asked; null = malformed (dropped). */
function getExt(v: unknown): GetExtensions | undefined | null {
  if (v === undefined) return undefined;
  if (!plain(v) || !keysIn(v, "prf", "largeBlob")) return null;
  const out: GetExtensions = {};
  if (v.prf !== undefined) {
    if (!plain(v.prf) || !keysIn(v.prf, "eval", "evalByCredential")) return null;
    const prf: NonNullable<GetExtensions["prf"]> = {};
    if (v.prf.eval !== undefined) {
      const e = prfValues(v.prf.eval);
      if (!e) return null;
      prf.eval = e;
    }
    if (v.prf.evalByCredential !== undefined) {
      const by = v.prf.evalByCredential;
      if (!plain(by) || Object.keys(by).length > 16) return null;
      const m: Record<string, PrfValues> = Object.create(null);
      for (const [k, x] of Object.entries(by)) {
        const e = prfValues(x);
        if (!isB64(k, 1, 1366) || !e) return null;
        m[k] = e;
      }
      prf.evalByCredential = m;
    }
    out.prf = prf;
  }
  if (v.largeBlob !== undefined) {
    const lb = v.largeBlob;
    if (!plain(lb) || !keysIn(lb, "read", "write")) return null;
    if (lb.read !== undefined && lb.read !== true) return null;
    if (lb.write !== undefined && !isB64(lb.write, 0, LARGE_BLOB_B64_MAX)) return null;
    if (lb.read && lb.write !== undefined) return null; // WebAuthn: not both
    out.largeBlob = { ...(lb.read ? { read: true } : {}), ...(lb.write !== undefined ? { write: lb.write as string } : {}) };
  }
  return out;
}

/**
 * #1668: a WebAuthn Signal API call relayed by the page, `{seq, req: {kind: "signal", op, rpId, …}}`, in fixed
 * shapes; anything else → null. The background still checks rpId against the tab's origin.
 */
export function parsePasskeySignal(msg: unknown): { seq: number; signal: PasskeySignal } | null {
  if (!msg || typeof msg !== "object") return null;
  const m = msg as Record<string, unknown>;
  if (typeof m.seq !== "number" || !Number.isSafeInteger(m.seq) || m.seq < 0) return null;
  const r = m.req as Record<string, unknown> | null;
  if (!r || typeof r !== "object" || r.kind !== "signal") return null;
  const sig = parseSignal(r);
  return sig ? { seq: m.seq, signal: sig } : null;
}

function parseSignal(r: Record<string, unknown>): PasskeySignal | null {
  const keys = Object.keys(r);
  const only = (...k: string[]) => keys.every((x) => x === "kind" || x === "op" || x === "rpId" || k.includes(x));
  if (typeof r.rpId !== "string" || !r.rpId || !isHostLike(r.rpId)) return null;
  const rpId = r.rpId;
  if (r.op === "unknown") {
    if (!only("credentialId") || !isB64(r.credentialId, 1, 1366)) return null;
    return { kind: "unknown", rpId, credentialId: r.credentialId };
  }
  if (r.op === "accepted") {
    const ids = b64List(r.ids);
    if (!only("userId", "ids") || !isB64(r.userId, 1, 86) || !ids) return null;
    return { kind: "accepted", rpId, userHandle: r.userId, ids };
  }
  if (r.op === "user") {
    if (!only("userId", "name", "displayName") || !isB64(r.userId, 1, 86) || !isStr(r.name, 256) || !isStr(r.displayName, 256)) return null;
    return { kind: "user", rpId, userHandle: r.userId, name: r.name, displayName: r.displayName };
  }
  return null;
}

/** Parses one message from the passkey port. Anything unexpected → null (dropped). */
export function parsePasskeyMessage(msg: unknown): { seq: number; req: PasskeyRequest } | null {
  if (!msg || typeof msg !== "object") return null;
  const m = msg as Record<string, unknown>;
  if (typeof m.seq !== "number" || !Number.isSafeInteger(m.seq) || m.seq < 0) return null;
  const r = m.req as Record<string, unknown> | null;
  if (!r || typeof r !== "object") return null;
  const keys = Object.keys(r);
  const only = (...k: string[]) => keys.every((x) => x === "kind" || k.includes(x));
  if (r.rpId !== undefined && !isHostLike(r.rpId)) return null;
  if (!isB64(r.challenge, 16, 1366)) return null;
  if (r.kind === "create") {
    const exclude = b64List(r.exclude);
    if (
      !only("challenge", "rpId", "rpName", "userId", "userName", "userDisplayName", "algs", "exclude", "ext") ||
      !isStr(r.rpName, 256) ||
      !isB64(r.userId, 1, 86) ||
      !isStr(r.userName, 256) ||
      !isStr(r.userDisplayName, 256) ||
      createExt(r.ext) === null ||
      !Array.isArray(r.algs) ||
      r.algs.length > 16 ||
      !r.algs.every((a) => Number.isSafeInteger(a)) ||
      !exclude
    )
      return null;
    return {
      seq: m.seq,
      req: {
        kind: "create", challenge: r.challenge, ...(r.rpId ? { rpId: r.rpId } : {}), rpName: r.rpName, userId: r.userId,
        userName: r.userName, userDisplayName: r.userDisplayName, algs: r.algs as number[], exclude,
        ...(r.ext !== undefined ? { ext: createExt(r.ext)! } : {}),
      },
    };
  }
  if (r.kind === "get") {
    const allow = b64List(r.allow);
    if (!only("challenge", "rpId", "allow", "conditional", "ext") || !allow) return null;
    if (r.conditional !== undefined && r.conditional !== true) return null;
    const ext = getExt(r.ext);
    if (ext === null) return null;
    return {
      seq: m.seq,
      req: { kind: "get", challenge: r.challenge, ...(r.rpId ? { rpId: r.rpId } : {}), allow, ...(r.conditional ? { conditional: true as const } : {}), ...(ext ? { ext } : {}) },
    };
  }
  return null;
}

/**
 * A control message on the passkey port for a conditional request already sent (#1666):
 * "pick" = the person clicked the suggestion under the username field (opens the approval window),
 * "cancel" = the page no longer waits (the browser's own passkey won, or the page aborted).
 */
export function parsePasskeyControl(msg: unknown): { seq: number; op: "pick" | "cancel" } | null {
  if (!msg || typeof msg !== "object") return null;
  const m = msg as Record<string, unknown>;
  if (typeof m.seq !== "number" || !Number.isSafeInteger(m.seq) || m.seq < 0) return null;
  if (Object.keys(m).length !== 2) return null;
  if (m.pick === true) return { seq: m.seq, op: "pick" };
  if (m.cancel === true) return { seq: m.seq, op: "cancel" };
  return null;
}

/**
 * The passkey port must come from a content script in the top frame of a tab
 * whose page is https (or http://localhost). Returns that page's origin, which
 * is the only origin the background will put into the client data.
 */
export function passkeySenderOrigin(sender: SenderLike | undefined, extensionId: string): string | null {
  if (!sender || sender.id !== extensionId) return null;
  if (!sender.tab || sender.frameId !== 0 || typeof sender.url !== "string") return null;
  const tabUrl = (sender.tab as { url?: unknown }).url;
  let u: URL;
  try {
    u = new URL(sender.url);
  } catch {
    return null;
  }
  const ok = u.protocol === "https:" || (u.protocol === "http:" && u.hostname === "localhost");
  if (!ok) return null;
  // the tab's URL, as the browser reports it, must be there and be the same origin
  // (監査 T-35: a sender without it is refused, not let through unchecked)
  if (typeof tabUrl !== "string") return null;
  try {
    if (new URL(tabUrl).origin !== u.origin) return null;
  } catch {
    return null;
  }
  return u.origin;
}

/** What the approval window shows. */
export interface PasskeyPending {
  kind: "create" | "get";
  origin: string;
  rpId: string;
  rpName: string;
  userName: string;
  unlocked: boolean;
  /** get: passkeys in the vault for this rpId (and the site's allow-list), with the vault each is in (#1669) */
  candidates: { id: string; title: string; userName: string; vault: string }[];
  /** create: the vaults this account may write to (personal first); the new passkey goes to one of them (#1669) */
  vaults: { id: string; label: string }[];
}

// ---------- #2176: the icon in login fields (inline.ts) ----------

/** One short-lived port per question from a frame's inline.ts. */
export const INLINE_PORT = "cap-inline";

/**
 * What a frame may ask. Nothing here carries a secret back: `status` answers
 * whether to show the icon, `list` the titles and usernames after a click on
 * it, `pick` fills one through the background's fill() (the page gets no
 * value back), `unlock` opens the popup.
 */
export type InlineRequest =
  | { op: "status" }
  | { op: "list" }
  | { op: "pick"; id: string }
  | { op: "unlock" }
  /** #5169: a login form is on the page; the background fills it when one login fits. Only { ok } comes back. */
  | { op: "auto" }
  /** #2175: a sign-in form of this frame was sent (a trusted submit); the background may offer to save it. Nothing comes back but { ok }. */
  | { op: "offer"; username: string; password: string };

export function parseInlineRequest(msg: unknown): InlineRequest | null {
  if (!msg || typeof msg !== "object") return null;
  const m = msg as { op?: unknown; id?: unknown };
  if (m.op === "status" || m.op === "list" || m.op === "unlock" || m.op === "auto") return { op: m.op };
  if (m.op === "pick" && typeof m.id === "string" && m.id.length > 0 && m.id.length <= 200) return { op: "pick", id: m.id };
  const o = msg as { username?: unknown; password?: unknown };
  if (m.op === "offer" && typeof o.username === "string" && o.username.length <= 512 && typeof o.password === "string" && o.password.length > 0 && o.password.length <= 1024)
    return { op: "offer", username: o.username, password: o.password };
  return null;
}

/** An entry of the list the icon shows (no password, no site key). */
export interface InlineEntry {
  id: string;
  title: string;
  username: string;
  /** #2533: saved for another host of this site (that host): picking it uses the item on the whole domain */
  other?: string;
}

export interface InlineFrame {
  tabId: number;
  frameId: number;
  /** the frame's URL as the browser reports it */
  url: string;
  /** the tab's top-level URL as the browser reports it */
  tabUrl: string;
}

/**
 * The frame an inline.ts port comes from, from what the browser says about
 * the sender (never from the message). Refused: other extensions, the
 * extension's own pages, senders without a tab, frame id or URLs.
 */
export function inlineSender(sender: SenderLike | undefined, extensionId: string): InlineFrame | null {
  if (!sender || !extensionId || sender.id !== extensionId) return null;
  const tab = sender.tab as { id?: unknown; url?: unknown } | undefined | null;
  if (!tab || typeof tab.id !== "number" || typeof tab.url !== "string") return null;
  if (typeof sender.frameId !== "number" || sender.frameId < 0 || typeof sender.url !== "string") return null;
  if (!/^https?:/i.test(sender.url) || !/^https?:/i.test(tab.url)) return null;
  return { tabId: tab.id, frameId: sender.frameId, url: sender.url, tabUrl: tab.url };
}
