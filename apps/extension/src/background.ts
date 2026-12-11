// Background (Chrome: service worker; Firefox: event page). The only place
// that holds the session token, the vault key and decrypted items, and only
// in memory. Nothing decrypted is ever written to extension storage; storage
// holds the instance URL, the email address and, if the account uses one, the
// device key (useless without the master password), nothing else.
//
// If the browser stops the background (Chrome suspends an idle MV3 service
// worker; it also restarts on update or crash), everything in memory is gone
// and the vault is simply locked again. Keys are never persisted to survive
// that. While unlocked, a light API call every KEEPALIVE_MS keeps the worker
// alive so the 15-minute auto-lock, not the browser, decides when to lock.
import {
  ApiError, CapClient, type ItemBody, type StoredPasskey, type SyncCursors, type VaultItem, allowedRpId, checkServerUrl, createPasskey,
  applySync, cardBrand, generatePassword, getAssertion, hasTotp, itemKind, itemKey, newId, registrableDomain, siteOf, totpCode,
  type SecondFactorHandler, DeviceKeyRequired, type DeviceKeyStore, RollbackDetected,
} from "@cap/core";
import { ROLLBACK_TEXT, manifestSeqsIn } from "./rollback.ts";
import { AUTO_LOCK_MS, CLIPBOARD_CLEAR_MS, IDLE_DETECTION_SECONDS, KEEPALIVE_MS } from "./config.ts";
import { type Port, type Tab, ext, uiPages } from "./ext.ts";
import {
  type ItemMeta, PASSKEY_PORT, type PageInfo, type PasskeyPending, type PasskeyRequest, type Request, type StateInfo, UI_PORT, isTrustedPasskeyWindow, isTrustedUiSender,
  parseEnvelope, parsePasskeyMessage, passkeySenderOrigin,
} from "./protocol.ts";
import { syncPasskeyScripts } from "./passkey-setup.ts";
import { type FrameReport, chooseFillFrame, hostPattern, isFillableOrigin, itemsForPage, originOf, searchItems, siteKey, siteMatches } from "./site.ts";

interface Settings {
  server: string | null;
  email: string | null;
}

let client: CapClient | null = null;
let clientFor = "";
let unlocked = false;
const items = new Map<string, VaultItem>();
let cursors: SyncCursors = {};
let lastSync = 0;
let lastActivity = 0;
let keepalive: ReturnType<typeof setInterval> | null = null;
/**
 * Bumped by every lock(). A request that was on the network when the vault
 * locked (an unlock, a sync, a save) must not bring decrypted items back into
 * memory or reopen the vault: it checks the epoch after each await.
 */
let epoch = 0;
/** 監査 T-10: the last unlock or sync met an older copy of a vault (shown by the popup until an unlock goes through). */
let rollbackSeen = false;

/** Throws when the vault was locked since `since` was read. */
function stillOpen(since: number) {
  if (since !== epoch) throw new Error("locked");
}

async function settings(): Promise<Settings> {
  const s = await ext.storage.local.get(["server", "email"]);
  return {
    server: typeof s.server === "string" ? s.server : null,
    email: typeof s.email === "string" ? s.email : null,
  };
}

function lock() {
  epoch++;
  unlocked = false;
  client?.lock();
  items.clear();
  cursors = {};
  lastSync = 0;
  if (keepalive) clearInterval(keepalive);
  keepalive = null;
  void ext.alarms.clear("autolock");
}

function touch() {
  lastActivity = Date.now();
}

async function activeTab(): Promise<Tab | null> {
  const [tab] = await ext.tabs.query({ active: true, lastFocusedWindow: true });
  return tab ?? null;
}

function meta(it: VaultItem, pageUrl: string | null): ItemMeta {
  const b = it.body as ItemBody;
  return {
    id: itemKey(it),
    title: String(b.title ?? ""),
    username: typeof b.username === "string" ? b.username : "",
    site: siteKey(b.url),
    matches: siteMatches(b.url, pageUrl),
    hasAlias: typeof b.alias === "string" && b.alias.length > 0,
    hasTotp: hasTotp(b),
    ...formMeta(b),
  };
}

const str = (v: unknown) => (typeof v === "string" ? v : "");

/** kind and a short label for cards and addresses (last four digits only; never the CVC). */
function formMeta(b: ItemBody): { kind?: ItemMeta["kind"]; hint?: string } {
  const kind = itemKind(b);
  if (kind === "card") {
    const digits = str(b.card_number).replace(/\D/g, "");
    return { kind, hint: [cardBrand(digits), digits.length >= 4 ? `•••• ${digits.slice(-4)}` : "", str(b.card_expiry)].filter(Boolean).join(" ") };
  }
  if (kind === "address") return { kind, hint: [str(b.city), str(b.region), str(b.country)].filter(Boolean).join(", ") };
  return kind === "login" ? {} : { kind };
}

const isFormItem = (it: VaultItem) => !!it.body && (itemKind(it.body) === "card" || itemKind(it.body) === "address");

async function sync(full = false) {
  if (!client) return;
  const since = epoch;
  let r: Awaited<ReturnType<CapClient["sync"]>>;
  try {
    r = await client.sync(full ? {} : cursors);
  } catch (e) {
    // an older or incomplete copy: lock at once, so nothing from it is shown, filled or written over
    if (e instanceof RollbackDetected && since === epoch) {
      rollbackSeen = true;
      lock();
    }
    throw e;
  }
  stillOpen(since);
  if (full) items.clear();
  applySync(items, r.items);
  cursors = r.cursors;
  lastSync = Date.now();
}

/** Device keys (v0.22) in the extension's local storage, per account email. */
const extDeviceKeys: DeviceKeyStore = {
  get: async (email) => {
    const k = `dk:${email.trim().toLowerCase()}`;
    const v = (await ext.storage.local.get([k]))[k];
    return typeof v === "string" ? v : null;
  },
  set: async (email, key) => void (await ext.storage.local.set({ [`dk:${email.trim().toLowerCase()}`]: key })),
  remove: async (email) => void (await ext.storage.local.remove(`dk:${email.trim().toLowerCase()}`)),
};

async function unlock(password: string, deviceKey?: string) {
  const s = await settings();
  if (!s.server || !s.email) throw new Error("set the instance URL and email in the extension options first");
  const server = checkServerUrl(s.server);
  if (!(await ext.permissions.contains({ origins: [hostPattern(server)] }))) throw new Error("allow access to the instance in the extension options first");
  const since = epoch;
  try {
    await openVault(server, s.email, password, since, deviceKey);
  } catch (e) {
    // Locked while unlocking: the client may hold keys again by now, drop them.
    if (since !== epoch) client?.lock();
    throw e;
  }
}

/** The security key belongs to the vault's web page: open the approve page in a tab and wait. */
const approveInTab: SecondFactorHandler = async (step) => {
  await ext.tabs.create({ url: step.approveUrl });
  return step.poll();
};

async function openVault(server: string, email: string, password: string, since: number, deviceKey?: string) {
  if (!client || clientFor !== `${server} ${email}`) {
    client = new CapClient(server);
    clientFor = `${server} ${email}`;
  }
  client.deviceKeys = extDeviceKeys;
  client.manifestSeqs = manifestSeqsIn(ext.storage.local, server);
  if (deviceKey?.trim()) await client.rememberDeviceKey(email, deviceKey);
  try {
    if (client.token) await client.unlock(email, password);
    else await client.login(email, password, { secondFactor: approveInTab });
  } catch (e) {
    // The kept session expired or was revoked: sign in again.
    if (e instanceof ApiError && e.status === 401 && client.token) {
      client.token = null;
      await client.login(email, password, { secondFactor: approveInTab });
    } else throw e;
  }
  stillOpen(since);
  await sync(true);
  stillOpen(since);
  unlocked = true;
  rollbackSeen = false;
  touch();
  if (keepalive) clearInterval(keepalive);
  keepalive = setInterval(() => void ext.runtime.getPlatformInfo(), KEEPALIVE_MS);
  ext.alarms.create("autolock", { periodInMinutes: 1 });
}

function need(): CapClient {
  if (!unlocked || !client) throw new Error("locked");
  return client;
}

/** id: itemKey(), "<vault id>/<item id>" */
function item(id: string): VaultItem {
  const it = items.get(id);
  if (!it || !it.body) throw new Error("item not found");
  return it;
}

// ---------- fill ----------

interface FillOutcome {
  ok: boolean;
  filled?: number;
  reason?: string;
}

interface ProbeResult {
  url: string;
  top: boolean;
  passwords: number;
  usernames: number;
  codes: number;
  cards: number;
  addresses: number;
}

/**
 * Fills one item into the active tab. Runs only on an explicit request (popup
 * button or keyboard shortcut), never on page load. The browser's tab URL
 * decides the site, every reachable frame is probed, and the credentials go
 * to one frame only: the one chooseFillFrame picked, whose origin the filler
 * re-checks right before it writes. With `activeTab`, frames of other origins
 * than the top page are not even reachable.
 */
async function fill(id: string, tab: Tab | null, kind: "login" | "code" = "login"): Promise<FillOutcome> {
  need();
  const it = item(id);
  const b = it.body as ItemBody;
  if (!tab || tab.id === undefined || !tab.url) return { ok: false, reason: "no active page" };
  if (!isFillableOrigin(tab.url)) return { ok: false, reason: "this page is not served over https" };
  if (!siteMatches(b.url, tab.url)) return { ok: false, reason: "this item belongs to a different site" };
  const tabId = tab.id;
  try {
    await ext.scripting.executeScript({ target: { tabId, allFrames: true }, files: ["content.js"] });
  } catch {
    return { ok: false, reason: "the browser does not allow filling on this page" };
  }
  const probes = await ext.scripting.executeScript<ProbeResult | null>({
    target: { tabId, allFrames: true },
    func: () => (globalThis as unknown as { __capSecurity?: { probe(): ProbeResult } }).__capSecurity?.probe() ?? null,
  });
  const frames: FrameReport[] = [];
  for (const p of probes) if (p.result) frames.push({ frameId: p.frameId, ...p.result });
  const current = await ext.tabs.get(tabId);
  const choice = chooseFillFrame(b.url, current.url, frames, kind);
  if (!choice.ok) return { ok: false, reason: choice.reason };
  const origin = originOf(choice.url);
  if (!origin) return { ok: false, reason: "the page changed; try again" };
  if (kind === "code") {
    // the code is computed here, right before the write; the secret never leaves the background
    const code = (await totpCode(String(b.totp ?? ""))).code;
    const [r] = await ext.scripting.executeScript<FillOutcome>({
      target: { tabId, frameIds: [choice.frameId] },
      func: ((c: string, o: string) =>
        (globalThis as unknown as { __capSecurity?: { fillCode(c: string, o: string): FillOutcome } }).__capSecurity?.fillCode(c, o) ?? {
          ok: false,
          reason: "the page changed; try again",
        }) as (...args: never[]) => FillOutcome,
      args: [code, origin],
    });
    return r?.result ?? { ok: false, reason: "the page changed; try again" };
  }
  const [res] = await ext.scripting.executeScript<FillOutcome>({
    target: { tabId, frameIds: [choice.frameId] },
    func: ((u: string, p: string, o: string) =>
      (globalThis as unknown as { __capSecurity?: { fill(u: string, p: string, o: string): FillOutcome } }).__capSecurity?.fill(u, p, o) ?? {
        ok: false,
        reason: "the page changed; try again",
      }) as (...args: never[]) => FillOutcome,
    args: [typeof b.username === "string" ? b.username : "", typeof b.password === "string" ? b.password : "", origin],
  });
  return res?.result ?? { ok: false, reason: "the page changed; try again" };
}

/**
 * Fills a payment card or an address (v0.17) into the active tab. Only on a
 * click in the popup; only an https page; only the tab's top frame (a card
 * form inside a third-party iframe is not filled: the person copies by hand
 * there). The frame re-checks its origin and visibility right before writing.
 */
async function fillForm(id: string, tab: Tab | null): Promise<FillOutcome> {
  need();
  const b = item(id).body as ItemBody;
  const kind = itemKind(b);
  if (kind !== "card" && kind !== "address") return { ok: false, reason: "this item is not a card or an address" };
  if (!tab || tab.id === undefined || !tab.url) return { ok: false, reason: "no active page" };
  if (!isFillableOrigin(tab.url)) return { ok: false, reason: "this page is not served over https" };
  const tabId = tab.id;
  try {
    await ext.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] });
  } catch {
    return { ok: false, reason: "the browser does not allow filling on this page" };
  }
  const [probe] = await ext.scripting.executeScript<ProbeResult | null>({
    target: { tabId, frameIds: [0] },
    func: () => (globalThis as unknown as { __capSecurity?: { probe(): ProbeResult } }).__capSecurity?.probe() ?? null,
  });
  const p = probe?.result;
  const current = await ext.tabs.get(tabId);
  if (!p || !p.top || !current.url || originOf(p.url) !== originOf(current.url) || !isFillableOrigin(p.url)) return { ok: false, reason: "the page changed; try again" };
  if (kind === "card" ? !p.cards : !p.addresses) return { ok: false, reason: kind === "card" ? "no card form on this page (forms inside a payment provider's frame cannot be filled)" : "no address form on this page" };
  const origin = originOf(p.url)!;
  const data =
    kind === "card"
      ? { holder: str(b.card_holder), number: str(b.card_number), expiry: str(b.card_expiry), cvc: str(b.card_cvc) }
      : {
          full_name: str(b.full_name), address1: str(b.address1), address2: str(b.address2), city: str(b.city), region: str(b.region),
          postal_code: str(b.postal_code), country: str(b.country), phone: str(b.phone), email: str(b.email),
        };
  const [res] = await ext.scripting.executeScript<FillOutcome>({
    target: { tabId, frameIds: [0] },
    func: ((k: string, d: unknown, o: string) =>
      (globalThis as unknown as { __capSecurity?: { fillForm(k: string, d: unknown, o: string): FillOutcome } }).__capSecurity?.fillForm(k, d, o) ?? {
        ok: false,
        reason: "the page changed; try again",
      }) as (...args: never[]) => FillOutcome,
    args: [kind, data, origin],
  });
  return res?.result ?? { ok: false, reason: "the page changed; try again" };
}

// ---------- clipboard ----------

/**
 * Empties the clipboard. Chrome's service worker has no DOM, so a short-lived
 * offscreen document does it; Firefox's background page can do it directly.
 * The extension cannot read the clipboard (no clipboardRead permission), so
 * it clears it even if something else was copied since.
 */
async function clearClipboard() {
  if (ext.offscreen) {
    try {
      await ext.offscreen.createDocument({ url: "offscreen.html", reasons: ["CLIPBOARD"], justification: "Clear a copied password from the clipboard" });
    } catch {
      /* already open */
    }
    setTimeout(() => void ext.offscreen!.closeDocument().catch(() => {}), 2000);
    return;
  }
  try {
    await navigator.clipboard.writeText("");
  } catch {
    const d = (globalThis as unknown as { document?: Document }).document;
    if (d?.body) {
      const ta = d.createElement("textarea");
      ta.value = " ";
      d.body.append(ta);
      ta.select();
      d.execCommand("copy");
      ta.remove();
    }
  }
}

// ---------- site passkeys (v0.6) ----------
// A request from a page waits here until the person decides in the approval
// window (passkey.html). Origin and rpId were fixed from the tab URL when the
// request arrived; the page's own claims are only used where WebAuthn lets a
// page choose (an rpId that is its host or a parent domain of it).

interface Pending {
  req: PasskeyRequest;
  origin: string;
  rpId: string;
  windowId?: number;
  /** the requesting tab, refocused before a "use another passkey" hand-back */
  tab?: { id?: number; windowId?: number };
  timer: ReturnType<typeof setTimeout>;
  /** an approval is being carried out: a second click must not run it again */
  deciding?: boolean;
  answer(a: { ok: boolean; fallback?: boolean; error?: string; result?: unknown }): void;
}
const pending = new Map<string, Pending>();
const PASSKEY_TIMEOUT_MS = 3 * 60_000;
/** Approval windows open at once. A page asking for more gets the browser's own passkey prompt. */
const MAX_PENDING_PASSKEYS = 3;

const passkeyOf = (it: VaultItem): StoredPasskey | null => {
  const p = (it.body as ItemBody | null)?.passkey as StoredPasskey | undefined;
  return p && typeof p === "object" && typeof p.credentialId === "string" && typeof p.privateKey === "string" ? p : null;
};

function candidates(p: Pending) {
  if (p.req.kind !== "get") return [];
  const allow = p.req.allow;
  return [...items.values()]
    .map((it) => ({ it, pk: passkeyOf(it) }))
    .filter((x): x is { it: VaultItem; pk: StoredPasskey } => !!x.pk && x.pk.rpId === p.rpId && (!allow.length || allow.includes(x.pk.credentialId)));
}

function finish(id: string, a: Parameters<Pending["answer"]>[0]) {
  const p = pending.get(id);
  if (!p) return;
  pending.delete(id);
  clearTimeout(p.timer);
  if (a.fallback && p.windowId !== undefined) {
    // The browser's own WebAuthn refuses an unfocused page (Firefox: NotAllowedError),
    // so close the approval window and refocus the requesting tab before handing back.
    void handBack(p, a);
    return;
  }
  p.answer(a);
  if (p.windowId !== undefined) void ext.windows.remove(p.windowId).catch(() => {});
}

async function handBack(p: Pending, a: Parameters<Pending["answer"]>[0]) {
  await ext.windows.remove(p.windowId!).catch(() => {});
  if (p.tab?.windowId !== undefined) await ext.windows.update(p.tab.windowId, { focused: true }).catch(() => {});
  if (p.tab?.id !== undefined) await ext.tabs.update(p.tab.id, { active: true }).catch(() => {});
  p.answer(a);
}

async function startPasskey(req: PasskeyRequest, origin: string, answer: Pending["answer"], track: (id: string) => void, tab?: Pending["tab"]) {
  const host = new URL(origin).hostname;
  const rpId = allowedRpId(origin, req.rpId, registrableDomain(host));
  if (!rpId) return answer({ ok: false, error: "SecurityError" });
  if (req.kind === "create" && !req.algs.includes(-7)) return answer({ ok: false, fallback: true });
  if (pending.size >= MAX_PENDING_PASSKEYS) return answer({ ok: false, fallback: true });
  const id = newId();
  const p: Pending = { req, origin, rpId, answer, tab, timer: setTimeout(() => finish(id, { ok: false, error: "NotAllowedError" }), PASSKEY_TIMEOUT_MS) };
  pending.set(id, p);
  track(id);
  const w = await ext.windows.create({ url: ext.runtime.getURL(`passkey.html#${id}`), type: "popup", width: 420, height: 560, focused: true });
  p.windowId = w.id;
}

ext.windows.onRemoved.addListener((windowId) => {
  for (const [id, p] of pending) if (p.windowId === windowId) finish(id, { ok: false, error: "NotAllowedError" });
});

function pendingInfo(id: string): PasskeyPending {
  const p = pending.get(id);
  if (!p) throw new Error("this request is no longer waiting");
  return {
    kind: p.req.kind,
    origin: p.origin,
    rpId: p.rpId,
    rpName: p.req.kind === "create" ? p.req.rpName : "",
    userName: p.req.kind === "create" ? p.req.userName : "",
    unlocked,
    candidates: unlocked ? candidates(p).map(({ it, pk }) => ({ id: itemKey(it), title: String((it.body as ItemBody).title ?? ""), userName: pk.userName })) : [],
  };
}

async function decide(id: string, decision: "approve" | "deny" | "browser", itemId?: string) {
  const p = pending.get(id);
  if (!p) throw new Error("this request is no longer waiting");
  if (decision === "deny") return finish(id, { ok: false, error: "NotAllowedError" });
  if (decision === "browser") return finish(id, { ok: false, fallback: true });
  if (p.deciding) return;
  p.deciding = true;
  try {
    return await approve(id, p, itemId);
  } finally {
    p.deciding = false;
  }
}

async function approve(id: string, p: Pending, itemId?: string) {
  const c = need();
  const since = epoch;
  if (p.req.kind === "create") {
    const r = p.req;
    const known = [...items.values()].some((it) => {
      const pk = passkeyOf(it);
      return !!pk && pk.rpId === p.rpId && r.exclude.includes(pk.credentialId);
    });
    if (known) return finish(id, { ok: false, error: "InvalidStateError" });
    const made = await createPasskey({
      origin: p.origin, rpId: p.rpId, challenge: r.challenge, userHandle: r.userId, userName: r.userName, userDisplayName: r.userDisplayName, algs: r.algs,
    });
    const body: ItemBody = { title: r.rpName || p.rpId, url: `https://${p.rpId}`, username: r.userName, passkey: made.stored };
    const itemId2 = newId();
    const rev = await c.putItem(itemId2, 0, body);
    const made2: VaultItem = { vault_id: c.personalVaultId!, id: itemId2, revision: rev, deleted: false, updated_at: Date.now(), body };
    // Saved on the server; keep it in memory only while the vault is still open.
    if (since === epoch) items.set(itemKey(made2), made2);
    return finish(id, { ok: true, result: made.response });
  }
  const hit = candidates(p).find((x) => itemKey(x.it) === itemId);
  if (!hit) throw new Error("choose one of the passkeys for this site");
  const a = await getAssertion(hit.pk, { origin: p.origin, rpId: p.rpId, challenge: p.req.challenge });
  return finish(id, { ok: true, result: a });
}

ext.runtime.onConnect.addListener((port: Port) => {
  if (port.name !== PASSKEY_PORT) return;
  const origin = passkeySenderOrigin(port.sender, ext.runtime.id);
  if (!origin) {
    port.disconnect();
    return;
  }
  const mine = new Set<string>();
  const st = port.sender?.tab as { id?: number; windowId?: number } | undefined;
  const tab = st ? { id: st.id, windowId: st.windowId } : undefined;
  port.onMessage.addListener((msg) => {
    const m = parsePasskeyMessage(msg);
    if (!m) {
      // A request this extension does not understand goes back to the browser's own passkey prompt
      // (dropping it would leave the page's promise pending forever).
      const seq = (msg as { seq?: unknown } | null)?.seq;
      if (typeof seq === "number" && Number.isSafeInteger(seq) && seq >= 0) {
        try {
          port.postMessage({ seq, ok: false, fallback: true });
        } catch {
          /* the page went away */
        }
      }
      return;
    }
    void startPasskey(m.req, origin, (a) => {
      try {
        port.postMessage({ seq: m.seq, ...a });
      } catch {
        /* the page went away */
      }
    }, (id) => mine.add(id), tab).catch(() => port.postMessage({ seq: m.seq, ok: false, fallback: true }));
  });
  // the page navigated or closed: its pending requests end
  port.onDisconnect.addListener(() => {
    for (const id of mine) finish(id, { ok: false, error: "NotAllowedError" });
  });
});

// ---------- requests from the popup ----------

async function handle(req: Request): Promise<unknown> {
  switch (req.op) {
    case "state": {
      const s = await settings();
      const st: StateInfo = { configured: !!(s.server && s.email), server: s.server, email: s.email, unlocked, ...(rollbackSeen ? { rollback: ROLLBACK_TEXT } : {}) };
      return st;
    }
    case "unlock":
      await unlock(req.password, req.deviceKey);
      return true;
    case "lock":
      lock();
      return true;
    case "page": {
      need();
      const since = epoch;
      if (Date.now() - lastSync > 30_000)
        await sync().catch((e) => {
          if (e instanceof RollbackDetected) throw e; // the vault was locked: say why
        });
      const tab = await activeTab();
      stillOpen(since);
      const url = tab?.url ?? null;
      const info: PageInfo = {
        url: url && /^https?:/.test(url) ? originOf(url) : null,
        site: siteKey(url),
        fillable: isFillableOrigin(url),
        items: itemsForPage(items.values(), url).map((it) => meta(it, url)),
        forms: isFillableOrigin(url)
          ? [...items.values()]
              .filter(isFormItem)
              .sort((a, b) => String(a.body!.title ?? "").localeCompare(String(b.body!.title ?? "")))
              .map((it) => meta(it, url))
          : [],
      };
      return info;
    }
    case "search": {
      need();
      const tab = await activeTab();
      return searchItems(items.values(), req.query)
        .slice(0, 50)
        .map((it) => meta(it, tab?.url ?? null));
    }
    case "secret": {
      need();
      const b = item(req.id).body as ItemBody;
      const v = b[req.field];
      return typeof v === "string" ? v : "";
    }
    case "copied":
      ext.alarms.create("clipboard", { delayInMinutes: CLIPBOARD_CLEAR_MS / 60_000 });
      return true;
    case "fill":
      return fill(req.id, await activeTab());
    case "fillCode":
      if (!hasTotp(item(req.id).body)) throw new Error("this item has no TOTP secret");
      return fill(req.id, await activeTab(), "code");
    case "fillForm":
      return fillForm(req.id, await activeTab());
    case "totp": {
      need();
      const t = (item(req.id).body as ItemBody).totp;
      if (typeof t !== "string" || !t) throw new Error("this item has no TOTP secret");
      const r = await totpCode(t);
      return { code: r.code, remaining: r.remaining };
    }
    case "generate":
      return generatePassword({ length: req.length });
    case "pkPending":
      return pendingInfo(req.id);
    case "pkDecide":
      await decide(req.id, req.decision, req.item);
      return true;
    case "create": {
      const c = need();
      const since = epoch;
      const tab = await activeTab();
      const url = tab?.url ?? null;
      const origin = url ? originOf(url) : null;
      if (!url || !origin || !isFillableOrigin(url) || !siteKey(url)) throw new Error("open the site's page over https first");
      const body: ItemBody = { title: req.title.trim() || (siteOf(url) ?? origin), url: origin, password: req.password };
      if (req.alias) {
        const a = await c.createAlias(origin);
        body.username = a.address;
        body.alias = a.address;
        if (a.alias_nonce) body.alias_nonce = a.alias_nonce;
      } else if (req.username) body.username = req.username;
      const id = newId();
      const rev = await c.putItem(id, 0, body);
      const made: VaultItem = { vault_id: c.personalVaultId!, id, revision: rev, deleted: false, updated_at: Date.now(), body };
      if (since !== epoch) throw new Error("saved, but the vault locked meanwhile; unlock to use it");
      items.set(itemKey(made), made);
      const filled = req.fill ? await fill(itemKey(made), tab) : null;
      return { id: itemKey(made), username: body.username ?? "", filled };
    }
    case "alias": {
      const c = need();
      const since = epoch;
      const it = item(req.id);
      const b = it.body as ItemBody;
      if (b.alias) throw new Error("this item already has an alias");
      if (!siteKey(b.url)) throw new Error("the item has no website");
      // Same binding as the web vault's attachAlias: address and nonce go
      // into the encrypted item, the server only sees the commitment.
      const a = await c.createAlias(b.url);
      const body: ItemBody = { ...b, alias: a.address };
      if (a.alias_nonce) body.alias_nonce = a.alias_nonce;
      const rev = await c.putItem(it.id, it.revision, body, it.vault_id);
      if (since !== epoch) throw new Error("saved, but the vault locked meanwhile; unlock to use it");
      items.set(itemKey(it), { ...it, revision: rev, updated_at: Date.now(), body });
      return a.address;
    }
  }
}

function explain(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 401) return "wrong email or master password";
    if (e.status === 404 && /alias/.test(e.message)) return "email aliases are not enabled on this instance";
    if (e.status === 409) return "the item changed elsewhere; reopen the popup";
    if (e.status === 429) return "too many attempts; wait a moment";
    return `the instance answered ${e.status}`;
  }
  if (e instanceof RollbackDetected) return ROLLBACK_TEXT;
  if (e instanceof DeviceKeyRequired) return "this account uses a device key: enter it below";
  if (e instanceof TypeError) return "cannot reach the instance";
  return e instanceof Error ? e.message : String(e);
}

ext.runtime.onConnect.addListener((port: Port) => {
  // Only the extension's own popup. Content code opens no ports; a page has
  // no way to reach this (no externally_connectable, no external listeners).
  if (port.name === PASSKEY_PORT) return; // handled above
  // The approval window (windows.create) is a tab, so it is checked against the pending requests.
  const trusted =
    isTrustedUiSender(port.sender, ext.runtime.id, uiPages()) ||
    isTrustedPasskeyWindow(port.sender, ext.runtime.id, ext.runtime.getURL("passkey.html"), (id) => {
      const p = pending.get(id);
      return p ? p.windowId : null;
    });
  if (port.name !== UI_PORT || !trusted) {
    port.disconnect();
    return;
  }
  port.onMessage.addListener(async (msg) => {
    const env = parseEnvelope(msg);
    if (!env) return;
    if (unlocked) touch();
    try {
      const result = await handle(env.req);
      port.postMessage({ seq: env.seq, ok: true, result });
    } catch (e) {
      port.postMessage({ seq: env.seq, ok: false, error: explain(e) });
    }
  });
});

// ---------- keyboard shortcut ----------

ext.commands?.onCommand.addListener(async (command, tab) => {
  if (command !== "fill-login") return;
  const t = tab ?? (await activeTab());
  if (unlocked && t?.url) {
    touch();
    const matches = itemsForPage(items.values(), t.url);
    if (matches.length === 1) {
      const r = await fill(itemKey(matches[0]!), t).catch(() => ({ ok: false }));
      if (r.ok) return;
    }
  }
  // Locked, no match, several matches or nothing to fill: let the person pick.
  try {
    await ext.action?.openPopup?.();
  } catch {
    /* not supported here */
  }
});

// ---------- passkey scripts: keep them in line with the setting ----------
void syncPasskeyScripts().catch(() => {});

// ---------- auto-lock ----------

// Safari has no idle API: the auto-lock alarm below still locks after 15 minutes.
ext.idle?.setDetectionInterval(IDLE_DETECTION_SECONDS);
ext.idle?.onStateChanged.addListener((state) => {
  if (state === "idle" || state === "locked") lock();
});

ext.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "autolock") {
    if (!unlocked || Date.now() - lastActivity >= AUTO_LOCK_MS) lock();
  } else if (alarm.name === "clipboard") void clearClipboard();
});

ext.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if ("server" in changes || "email" in changes) {
    // A different instance or account: forget the session entirely.
    lock();
    void client?.logout().catch(() => {});
    client = null;
    clientFor = "";
  }
});
