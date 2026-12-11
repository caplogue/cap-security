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

export type Request =
  | { op: "state" }
  | { op: "unlock"; password: string; deviceKey?: string }
  | { op: "lock" }
  | { op: "page" }
  | { op: "search"; query: string }
  | { op: "secret"; id: string; field: "username" | "password" | "alias" }
  | { op: "copied" }
  | { op: "fill"; id: string }
  | { op: "totp"; id: string }
  | { op: "fillCode"; id: string }
  | { op: "fillForm"; id: string }
  | { op: "generate"; length: number }
  | { op: "create"; title: string; username: string; password: string; alias: boolean; fill: boolean }
  | { op: "alias"; id: string }
  | { op: "pkPending"; id: string }
  | { op: "pkDecide"; id: string; decision: "approve" | "deny" | "browser"; item?: string };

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
      if (only()) req = { op: r.op };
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
    case "pkPending":
      if (only("id") && isStr(r.id, 64) && ID_RE.test(r.id)) req = { op: "pkPending", id: r.id };
      break;
    case "pkDecide":
      if (
        only("id", "decision", "item") &&
        isStr(r.id, 64) &&
        ID_RE.test(r.id) &&
        (r.decision === "approve" || r.decision === "deny" || r.decision === "browser") &&
        (r.item === undefined || isItemRef(r.item))
      )
        req = { op: "pkDecide", id: r.id, decision: r.decision, ...(r.item ? { item: r.item } : {}) };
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
  /** the item's site is the current tab's site */
  matches: boolean;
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
  /** 監査 T-10: the server returned an older copy of a vault; the vault was locked (the text to show) */
  rollback?: string;
}

export interface PageInfo {
  url: string | null;
  site: string | null;
  fillable: boolean;
  items: ItemMeta[];
  /** payment cards and addresses (v0.17): fill into this tab's top frame, https only */
  forms: ItemMeta[];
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
    }
  | { kind: "get"; challenge: string; rpId?: string; allow: string[] };

const B64 = /^[A-Za-z0-9_-]+$/;
const isB64 = (v: unknown, min: number, max: number): v is string => typeof v === "string" && v.length >= min && v.length <= max && B64.test(v);
const isHostLike = (v: unknown): v is string => typeof v === "string" && v.length <= 253 && /^[A-Za-z0-9.-]+$/.test(v);
const b64List = (v: unknown): string[] | null =>
  Array.isArray(v) && v.length <= 64 && v.every((x) => isB64(x, 1, 1366)) ? (v as string[]) : null;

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
      !only("challenge", "rpId", "rpName", "userId", "userName", "userDisplayName", "algs", "exclude") ||
      !isStr(r.rpName, 256) ||
      !isB64(r.userId, 1, 86) ||
      !isStr(r.userName, 256) ||
      !isStr(r.userDisplayName, 256) ||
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
      },
    };
  }
  if (r.kind === "get") {
    const allow = b64List(r.allow);
    if (!only("challenge", "rpId", "allow") || !allow) return null;
    return { seq: m.seq, req: { kind: "get", challenge: r.challenge, ...(r.rpId ? { rpId: r.rpId } : {}), allow } };
  }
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
  // the tab's URL, as the browser reports it, must be the same origin
  if (typeof tabUrl === "string") {
    try {
      if (new URL(tabUrl).origin !== u.origin) return null;
    } catch {
      return null;
    }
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
  /** get: passkeys in the vault for this rpId (and the site's allow-list) */
  candidates: { id: string; title: string; userName: string }[];
}
