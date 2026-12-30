// Background (Chrome: service worker; Firefox: event page). The only place
// that uses the session token, the vault key and decrypted items. Decrypted
// items stay in memory. Extension storage holds the instance URL, the email
// address and, if the account uses one, the device key (useless without the
// master password).
//
// #5169: the vault stays open until the person locks it, or until the time away
// from the computer they chose. For that the open session is kept in IndexedDB,
// sealed under a key that cannot be read out (@cap/core quicklock.ts), and opened
// again after the browser stops the background or restarts (ready()). Locked, it
// is sealed under the four-digit passcode, or dropped when there is none. The
// master password is never kept, and an account that opens only with a security
// key keeps nothing here.
import {
  ApiError, CapClient, KeyOnlyRequired, type ItemBody, type StoredPasskey, type SyncCursors, type VaultItem, allowedRpId, checkServerUrl, createPasskey, getAssertionWith,
  applySync, cardBrand, fromB64url, generatePassword, hasTotp, itemKind, itemKey, newId, registrableDomain, siteOf, totpCode,
  type SecondFactorHandler, DeviceKeyRequired, type DeviceKeyStore, QuickLock, RollbackDetected, idbQuickStore, quickSlot,
} from "@cap/core";
import { ROLLBACK_TEXT, manifestSeqsIn } from "./rollback.ts";
import { explain } from "./explain.ts";
import { lookForNewer, newerSeen, storeOf } from "./newer.ts";
import { CODE_CHECKING, CODE_OLD, CODE_RECHECK_MS, CODE_WARNING, RELEASE_ORIGINS, type CodeView, type HashList, type Verdict, bundledLists, checkVaultCode, codeView, knownFrom, releaseLists } from "./integrity.ts";
import { CLIPBOARD_CLEAR_MS, CREATE_REPEAT_MS, IDLE_DETECTION_SECONDS, KEEPALIVE_MS, LOCK_AFTER_KEY, NEW_LOGIN_DRAFT_KEY, lockAfterOf } from "./config.ts";
import { type Port, type Tab, ext, uiPages } from "./ext.ts";
import { type PasskeyAssertion, passkeyUnlockSupported } from "./unlock-support.ts";
import {
  INLINE_PORT, type InlineEntry, type InlineFrame, inlineSender, parseInlineRequest,
  type ItemMeta, PASSKEY_PORT, type PageInfo, type PasskeyPending, type PasskeyRequest, type PasskeyUnlockOptions, type Request, type StateInfo, UI_PORT, UNLOCK_WINDOW_OPS, isTrustedPasskeyWindow, isTrustedUiSender,
  parseEnvelope, parsePasskeyControl, parsePasskeyMessage, parsePasskeySignal, passkeySenderOrigin,
} from "./protocol.ts";
import { idbWrapKey, sealedDeviceKeys } from "./device-keys.ts";
import { passkeySiteAllowed, syncPasskeyScripts } from "./passkey-setup.ts";
import { type ConditionalOffer, conditionalOffer, matchPasskeys } from "./passkey-offer.ts";
import { applySignal } from "./passkey-signal.ts";
import { canWrite, saveTarget, vaultLabel, writableVaults } from "./passkey-vaults.ts";
import { recordPasskeyUse } from "./passkey-use.ts";
import {
  AIGUARD_KEY, AIGUARD_OUTCOME_KEY, AIGUARD_PENDING_KEY, AIGUARD_PORT, AIGUARD_RULES_KEY, type Pending as AiPending, type PendingOutcomes as AiPendingOutcomes, addOutcomes, addPending, aiSiteOf, aiguardSetting, countBodies, currentRules, isAiPage, syncAiGuardScript, utcDay, vaultWords,
} from "./aiguard.ts";
import { autofillChoice, autofillSetting, inlineActive, INLINE_KEY, injectInline, notePicked, pickedIds, SAVE_KEY, SAVE_NEVER_KEY, saveActive, saveNeverSites, syncInlineScript } from "./inline-setup.ts";
import { type PendingSave, addNever, existingLogin, pendingFrom, saveVerdict } from "./save-offer.ts";
import { type FrameReport, chooseFillFrame, hostKey, inlineFrameAllowed, inlineItems, inlineRelated, relatedForPage, hostPattern, isFillableOrigin, itemsForPage, matchModeOf, originOf, searchItems, siteKey, siteMatches } from "./site.ts";
import { keepTiming, unlockTiming } from "./timing.ts";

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
/** 監査 T-29: the number to pick on the approve page while a sign-in waits for it (also on the toolbar button) */
let approveMatch: number | null = null;

// ---------- #5169: staying open, and the four-digit passcode ----------
let quick: QuickLock | null = null;
/** this account may keep its session on the device (it does not open only with a security key) */
let mayKeep = false;
/** the open session is being brought back, or waits for the network */
let kept: "unknown" | "waiting" | "done" = "unknown";
let bringing: Promise<void> | null = null;
/** the last lock left something the four digits open */
let pinOpens: Promise<boolean> = Promise.resolve(false);
let lockMinutes = 0;

/** when the vault locks by itself; null: never */
const lockAt = () => (lockMinutes ? lastActivity + lockMinutes * 60_000 : null);

/** Keeps the open session as it is now. Nothing is kept until the server said the account may. */
async function keep() {
  const c = client;
  const q = quick;
  if (!unlocked || !c || !q) return;
  if (!mayKeep) {
    if ((await c.accountStatus()).keyOnly) return q.forget(true);
    if (!unlocked || c !== client) return;
    mayKeep = true;
  }
  // #5221: false means the vault was locked elsewhere on this storage since this session opened: lock here too
  if ((await q.save(lockAt())) === false && unlocked && c === client && c.exportSession()?.bound) await lock();
}
const keepSoon = () => void keep().catch(() => {});

/** Everything that looks at the vault waits for this: after a restart of the background the open session comes back first. */
function ready(): Promise<void> {
  if (unlocked || kept === "done") return Promise.resolve();
  return (bringing ??= bringBack().finally(() => (bringing = null)));
}

async function bringBack() {
  const since = epoch;
  try {
    const s = await ext.storage.local.get(["server", "email", LOCK_AFTER_KEY]);
    lockMinutes = lockAfterOf(s[LOCK_AFTER_KEY]);
    if (typeof s.server !== "string" || typeof s.email !== "string" || !s.server || !s.email) return void (kept = "done");
    const c = clientOf(checkServerUrl(s.server), s.email);
    if (kept === "unknown") {
      const q = quick!;
      const state = await q.restore();
      if (since !== epoch) {
        // locked while it came back: what is kept is locked too
        if (state === "open") pinOpens = sealed(q);
        return c.lock();
      }
      pinOpens = Promise.resolve(state === "passcode");
      if (state !== "open") return void (kept = "done");
      kept = "waiting";
    }
    await opened(c, since);
  } catch (e) {
    if (since !== epoch) return;
    if (e instanceof ApiError && e.status === 401) {
      // the session ended (signed out elsewhere, or its time was up): the master password makes a new one
      await quick?.forget().catch(() => {});
      client?.lock();
      if (client) client.token = null;
      kept = "done";
    } else if (kept === "unknown") kept = "done"; // no storage here: as before, the master password opens it
    // no connection: "waiting" stays, and the next look tries again
  }
}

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

/** Seals the kept session under the passcode, or drops it. Never throws: whatever happens here, the vault still locks. */
function sealed(q: QuickLock): Promise<boolean> {
  try {
    return (rollbackSeen ? q.forget().then(() => false) : q.lock()).catch(() => false);
  } catch {
    return Promise.resolve(false);
  }
}

function lock() {
  epoch++;
  // the session is taken from the client at once and sealed while the rest goes on
  if (quick && (unlocked || kept === "waiting")) pinOpens = sealed(quick);
  kept = "done";
  unlocked = false;
  client?.lock();
  items.clear();
  cursors = {};
  lastSync = 0;
  if (keepalive) clearInterval(keepalive);
  keepalive = null;
  void ext.alarms.clear("autolock");
  // #2446: the popup's unsaved new login holds a password: it goes with the lock
  void ext.storage.session?.remove(NEW_LOGIN_DRAFT_KEY).catch(() => {});
  lastCreate = null;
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
    matches: siteMatches(b.url, pageUrl, matchModeOf(b)),
    match: matchModeOf(b),
    host: hostKey(b.url),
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
  keepSoon();
}

/** Device keys (v0.22), per account email: sealed under a non-extractable key in IndexedDB (監査 T-35). */
const extDeviceKeys: DeviceKeyStore = sealedDeviceKeys(ext.storage.local, idbWrapKey);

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

/**
 * The security key belongs to the vault's web page: open the approve page in a tab and wait.
 * 監査 T-29: that page asks for the number this sign-in got. The popup closes when the tab
 * opens, so the number goes on the toolbar button (and in the popup when it is opened again).
 */
export const approveInTab: SecondFactorHandler = async (step) => {
  approveMatch = step.match;
  if (step.match !== null) {
    await ext.action?.setBadgeText({ text: String(step.match) }).catch(() => {});
    await ext.action?.setBadgeBackgroundColor?.({ color: "#1d4ed8" }).catch(() => {});
    await ext.action?.setTitle?.({ title: `CAP SECURITY — on the approve page, pick ${step.match}` }).catch(() => {});
  }
  try {
    await ext.tabs.create({ url: step.approveUrl });
    return await step.poll();
  } finally {
    approveMatch = null;
    await showCodeVerdict();
  }
};

/** The client for this instance and account (kept while they stay the same, so a kept session is renewed, not replaced). */
function clientOf(server: string, email: string): CapClient {
  if (!client || clientFor !== `${server} ${email}`) {
    client = new CapClient(server);
    // 監査 T-59: the session is bound to a key made here that cannot be read out; like the token it lives
    // only in this background's memory, so a copied token is useless anywhere else
    client.bindSessions = true;
    clientFor = `${server} ${email}`;
    quick = new QuickLock(idbQuickStore(), client, quickSlot(server, email));
    mayKeep = false;
  }
  client.deviceKeys = extDeviceKeys;
  client.manifestSeqs = manifestSeqsIn(ext.storage.local, server);
  return client;
}

async function openVault(server: string, email: string, password: string, since: number, deviceKey?: string) {
  const client = clientOf(server, email);
  if (deviceKey?.trim()) await client.rememberDeviceKey(email, deviceKey);
  // #3355: this unlock's steps, kept in this browser (settings → Unlock times)
  const timing = unlockTiming(client.token ? "unlock" : "signin");
  client.onStage = timing.onStage;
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
  await opened(client, since, timing);
}

/** After the keys are in the client (master password or passkey): the first sync, then the vault counts as open. */
async function opened(client: CapClient, since: number, timing?: ReturnType<typeof unlockTiming>) {
  stillOpen(since);
  await sync(true);
  stillOpen(since);
  client.onStage = null;
  if (timing) void keepTiming(ext.storage.local, timing.line());
  // #3353 (P7): a shared vault due a rotation is rotated once the list is there (best effort, in the background)
  void client.rotateDue();
  unlocked = true;
  kept = "done";
  rollbackSeen = false;
  aiguardPolicyAt = 0;
  void flushAiCounts().catch(() => {}); // #2906: the company's rules, and counts kept while locked
  void checkCode().catch(() => {}); // 監査 T-13
  touch();
  keepSoon();
  if (keepalive) clearInterval(keepalive);
  keepalive = setInterval(() => void ext.runtime.getPlatformInfo(), KEEPALIVE_MS);
  ext.alarms.create("autolock", { periodInMinutes: 1 });
}

/** #5169: the four digits instead of the master password. left: tries that remain; 0: the master password is needed. */
async function unlockWithPasscode(pin: string): Promise<{ ok: boolean; left?: number }> {
  const s = await settings();
  if (!s.server || !s.email) throw new Error("set the instance URL and email in the extension options first");
  const c = clientOf(checkServerUrl(s.server), s.email);
  const since = epoch;
  await pinOpens;
  touch();
  const r = await quick!.openWithPasscode(pin, lockAt());
  if (!r.ok) {
    if (!r.left) pinOpens = Promise.resolve(false);
    return r;
  }
  try {
    await opened(c, since);
  } catch (e) {
    // locked meanwhile, or no list yet: sealed again (a copy that went backwards is dropped)
    if (!unlocked) {
      pinOpens = sealed(quick!);
      c.lock();
    }
    throw e;
  }
  return { ok: true };
}

// ---------- #3396: the vault's own passkey, from a small window of the extension ----------
// The window (unlock.html) asks the browser for the passkey with the vault as the relying party; the PRF output it
// gets opens the vault key here. The server sees the assertion alone (assertionOf drops everything else), and
// accepts the extension's origin only on the passkey sign-in and only for the project's extension id.

const passkeyUnlockOk = () => passkeyUnlockSupported(ext.runtime.getURL(""), navigator.userAgent);
/** The one unlock window: its id (the page's fragment), the window, and the tab to go back to. */
let unlockWin: { id: string; windowId?: number; tab?: { id?: number; windowId?: number } } | null = null;

async function openUnlockWindow() {
  if (!passkeyUnlockOk()) throw new Error("this browser cannot open the vault with a passkey from the extension: use the master password");
  if (unlockWin?.windowId !== undefined) {
    try {
      await ext.windows.update(unlockWin.windowId, { focused: true });
      return;
    } catch {
      unlockWin = null; // it was closed
    }
  }
  const [tab] = await ext.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => [] as Tab[]);
  const mine = { id: newId(), tab: tab ? { id: tab.id, windowId: tab.windowId } : undefined } as NonNullable<typeof unlockWin>;
  unlockWin = mine;
  const w = await ext.windows.create({ url: ext.runtime.getURL(`unlock.html#${mine.id}`), type: "popup", width: 420, height: 420, focused: true });
  if (unlockWin === mine) mine.windowId = w.id;
}

/** The server's options for the passkey of the account in the settings (the same call the vault's page makes). */
async function passkeyUnlockOptions(): Promise<PasskeyUnlockOptions> {
  if (!passkeyUnlockOk()) throw new Error("this browser cannot open the vault with a passkey from the extension: use the master password");
  const s = await settings();
  if (!s.server || !s.email) throw new Error("set the instance URL and email in the extension options first");
  const server = checkServerUrl(s.server);
  if (!(await ext.permissions.contains({ origins: [hostPattern(server)] }))) throw new Error("allow access to the instance in the extension options first");
  const ch = await clientOf(server, s.email).passkeyLoginOptions(s.email);
  return { challenge_id: ch.challenge_id, options: ch.options as Record<string, unknown>, prf_salts: ch.prf_salts, email: s.email };
}

async function unlockWithPasskey(challengeId: string, credential: PasskeyAssertion, prf: string) {
  const s = await settings();
  if (!s.server || !s.email) throw new Error("set the instance URL and email in the extension options first");
  const c = clientOf(checkServerUrl(s.server), s.email);
  const since = epoch;
  const secret = fromB64url(prf);
  try {
    // a kept (locked) session is ended first: the passkey makes a new one
    if (c.token) await c.logout().catch(() => {});
    const timing = unlockTiming("signin");
    c.onStage = timing.onStage;
    // credential: the assertion and nothing else. The PRF output is used here and is not part of any request
    if (!(await c.loginWithPasskey(challengeId, credential, secret))) throw new Error("this passkey cannot open the vault: use the master password");
    await opened(c, since, timing);
  } catch (e) {
    c.onStage = null;
    if (since !== epoch || !unlocked) c.lock();
    throw e;
  } finally {
    secret.fill(0);
  }
  // back to where the person was: the window closes itself, the tab it came from gets the focus again
  const w = unlockWin;
  unlockWin = null;
  if (w?.tab?.windowId !== undefined) await ext.windows.update(w.tab.windowId, { focused: true }).catch(() => {});
  if (w?.tab?.id !== undefined) await ext.tabs.update(w.tab.id, { active: true }).catch(() => {});
  if (w?.windowId !== undefined) void ext.windows.remove(w.windowId).catch(() => {});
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
 * Fills one item into a tab. Runs on an explicit request (popup button, or a
 * login picked from the field icon's list, #2176), and with kind "auto" when a
 * sign-in form of the item's site appears (#5169): then only into the frame that
 * has the form, only into empty boxes, and never into a sign-up form.
 * The browser's tab URL decides the site, every reachable frame is probed, and
 * the credentials go to one frame only: the one chooseFillFrame picked, whose
 * origin the filler re-checks right before it writes. Frames of another site
 * are never candidates (with only `activeTab` they are not even reachable;
 * with the field icon's website access they are, and still refused).
 */
async function fill(id: string, tab: Tab | null, kind: "login" | "code" | "auto" = "login", preferFrame?: number): Promise<FillOutcome> {
  need();
  const it = item(id);
  const b = it.body as ItemBody;
  if (!tab || tab.id === undefined || !tab.url) return { ok: false, reason: "no active page" };
  if (!isFillableOrigin(tab.url)) return { ok: false, reason: "this page is not served over https" };
  if (!siteMatches(b.url, tab.url, matchModeOf(b))) return { ok: false, reason: "this item belongs to a different site" };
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
  const choice = chooseFillFrame(b.url, current.url, frames, kind === "code" ? "code" : "login", matchModeOf(b), preferFrame);
  if (!choice.ok) return { ok: false, reason: choice.reason };
  if (kind === "auto" && choice.frameId !== preferFrame) return { ok: false, reason: "the page changed; try again" };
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
    func: ((u: string, p: string, o: string, how: "fill" | "fillEmpty") =>
      (globalThis as unknown as { __capSecurity?: Record<"fill" | "fillEmpty", (u: string, p: string, o: string) => FillOutcome> }).__capSecurity?.[how](u, p, o) ?? {
        ok: false,
        reason: "the page changed; try again",
      }) as (...args: never[]) => FillOutcome,
    args: [typeof b.username === "string" ? b.username : "", typeof b.password === "string" ? b.password : "", origin, kind === "auto" ? "fillEmpty" : "fill"],
  });
  return res?.result ?? { ok: false, reason: "the page changed; try again" };
}

/**
 * Fills a payment card or an address (v0.17) into the active tab. Only on a
 * click in the popup; only an https page; only the tab's top frame (a card
 * form inside a third-party iframe is not filled: the person copies by hand
 * there). The frame re-checks its origin and visibility right before writing.
 */
/**
 * #2446: "Read from page" in the popup's new login. Only on that click; reads
 * the username and password the person typed in the active tab (every frame the
 * browser lets us reach; the top frame first). Nothing is written, nothing is
 * kept here: the values go back to the popup's form, where the person sees them
 * before saving.
 */
async function readPage(tab: Tab | null): Promise<{ username: string; password: string }> {
  need();
  if (!tab || tab.id === undefined || !tab.url) throw new Error("no active page");
  if (!isFillableOrigin(tab.url)) throw new Error("this page is not served over https");
  const tabId = tab.id;
  try {
    await ext.scripting.executeScript({ target: { tabId, allFrames: true }, files: ["content.js"] });
  } catch {
    throw new Error("the browser does not allow reading this page");
  }
  type Read = { top: boolean; username: string; password: string };
  const got = await ext.scripting.executeScript<Read | null>({
    target: { tabId, allFrames: true },
    func: () => (globalThis as unknown as { __capSecurity?: { read(): Read } }).__capSecurity?.read() ?? null,
  });
  const frames = got.map((g) => g.result).filter((r): r is Read => !!r && (!!r.username || !!r.password));
  frames.sort((a, b) => Number(!!b.password) - Number(!!a.password) || Number(b.top) - Number(a.top));
  const best = frames[0];
  if (!best) throw new Error("no filled-in username or password on this page");
  return { username: best.username, password: best.password };
}

/** #2446: the last new login saved, so a second click with the same values does not make a second item. */
let lastCreate: { key: string; at: number; result: Promise<{ id: string; username: string; filled: FillOutcome | null }> } | null = null;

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
  /** #1666: a conditional (autofill) request: no window until the person picks the suggestion */
  conditional?: boolean;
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

/** #1669: the vaults open now (personal and shared); [] while locked. */
const openVaults = () => (unlocked && client ? client.vaults() : []);
const vaultInfo = (id: string) => openVaults().find((v) => v.id === id);

function candidates(p: Pending): { it: VaultItem; pk: StoredPasskey }[] {
  if (p.req.kind !== "get") return [];
  return matchPasskeys([...items.values()].map((it) => ({ it, pk: passkeyOf(it) })), p.rpId, p.req.allow);
}

/** approval windows open now (a conditional request without a window does not count) */
const openWindows = () => [...pending.values()].filter((p) => !p.conditional || p.windowId !== undefined).length;

function finish(id: string, a: Parameters<Pending["answer"]>[0]) {
  const p = pending.get(id);
  if (!p) return;
  pending.delete(id);
  clearTimeout(p.timer);
  if (p.windowId === -1) p.windowId = undefined;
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

/** A conditional request waits (without a window) at most this long; the page asks again if it still wants it. */
const CONDITIONAL_TIMEOUT_MS = 30 * 60_000;

async function startPasskey(
  req: PasskeyRequest, origin: string, answer: Pending["answer"], track: (id: string) => void, tab?: Pending["tab"], offer?: (o: ConditionalOffer) => void,
) {
  const host = new URL(origin).hostname;
  const rpId = allowedRpId(origin, req.rpId, registrableDomain(host));
  if (!rpId) return answer({ ok: false, error: "SecurityError" });
  if (req.kind === "create" && !req.algs.includes(-7)) return answer({ ok: false, fallback: true });
  if (req.kind === "get" && req.conditional) {
    // #1666: opening the page must not pop a window. Tell the page whether to show the
    // suggestion under its username field; the window opens only when the person picks it.
    const count = unlocked ? matchPasskeys([...items.values()].map((it) => ({ it, pk: passkeyOf(it) })), rpId, req.allow).length : 0;
    const o = conditionalOffer(unlocked, count);
    if (!o || !offer) return answer({ ok: false, fallback: true });
    const id = newId();
    const timer = setTimeout(() => finish(id, { ok: false, fallback: true }), CONDITIONAL_TIMEOUT_MS);
    pending.set(id, { req, origin, rpId, answer, tab, conditional: true, timer });
    track(id);
    offer(o);
    return;
  }
  if (openWindows() >= MAX_PENDING_PASSKEYS) return answer({ ok: false, fallback: true });
  const id = newId();
  const p: Pending = { req, origin, rpId, answer, tab, timer: setTimeout(() => finish(id, { ok: false, error: "NotAllowedError" }), PASSKEY_TIMEOUT_MS) };
  pending.set(id, p);
  track(id);
  const w = await ext.windows.create({ url: ext.runtime.getURL(`passkey.html#${id}`), type: "popup", width: 420, height: 560, focused: true });
  p.windowId = w.id;
}

/** The person picked the suggestion under the username field: now the approval window opens (#1666). */
async function pickConditional(id: string) {
  const p = pending.get(id);
  if (!p?.conditional || p.windowId !== undefined) return;
  if (openWindows() >= MAX_PENDING_PASSKEYS) return finish(id, { ok: false, fallback: true });
  p.windowId = -1; // opening: a second pick must not open another window
  clearTimeout(p.timer);
  p.timer = setTimeout(() => finish(id, { ok: false, error: "NotAllowedError" }), PASSKEY_TIMEOUT_MS);
  try {
    const w = await ext.windows.create({ url: ext.runtime.getURL(`passkey.html#${id}`), type: "popup", width: 420, height: 560, focused: true });
    if (pending.get(id) === p) p.windowId = w.id;
    else if (w.id !== undefined) void ext.windows.remove(w.id).catch(() => {});
  } catch {
    p.windowId = undefined;
    finish(id, { ok: false, fallback: true });
  }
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
    candidates: unlocked
      ? candidates(p).map(({ it, pk }) => ({ id: itemKey(it), title: String((it.body as ItemBody).title ?? ""), userName: pk.userName, vault: vaultLabel(vaultInfo(it.vault_id), it.vault_id) }))
      : [],
    vaults: unlocked && p.req.kind === "create" ? writableVaults(openVaults()).map((v) => ({ id: v.id, label: vaultLabel(v) })) : [],
  };
}

async function decide(id: string, decision: "approve" | "deny" | "browser", itemId?: string, vaultId?: string) {
  const p = pending.get(id);
  if (!p) throw new Error("this request is no longer waiting");
  if (decision === "deny") return finish(id, { ok: false, error: "NotAllowedError" });
  if (decision === "browser") return finish(id, { ok: false, fallback: true });
  if (p.deciding) return;
  p.deciding = true;
  try {
    return await approve(id, p, itemId, vaultId);
  } finally {
    p.deciding = false;
  }
}

async function approve(id: string, p: Pending, itemId?: string, vaultId?: string) {
  const c = need();
  const since = epoch;
  if (p.req.kind === "create") {
    const r = p.req;
    const known = [...items.values()].some((it) => {
      const pk = passkeyOf(it);
      return !!pk && pk.rpId === p.rpId && r.exclude.includes(pk.credentialId);
    });
    if (known) return finish(id, { ok: false, error: "InvalidStateError" });
    // #1669: the vault chosen in the window, only when this account may write to it (personal by default)
    const target = saveTarget(openVaults(), vaultId);
    if (!target) throw new Error("you cannot save a passkey to that vault");
    const made = await createPasskey({
      origin: p.origin, rpId: p.rpId, challenge: r.challenge, userHandle: r.userId, userName: r.userName, userDisplayName: r.userDisplayName, algs: r.algs,
    }, r.ext);
    const body: ItemBody = { title: r.rpName || p.rpId, url: `https://${p.rpId}`, username: r.userName, passkey: made.stored };
    const itemId2 = newId();
    const rev = await c.putItem(itemId2, 0, body, target);
    const made2: VaultItem = { vault_id: target, id: itemId2, revision: rev, deleted: false, updated_at: Date.now(), body };
    // Saved on the server; keep it in memory only while the vault is still open.
    if (since === epoch) items.set(itemKey(made2), made2);
    return finish(id, { ok: true, result: made.response });
  }
  const hit = candidates(p).find((x) => itemKey(x.it) === itemId);
  if (!hit) throw new Error("choose one of the passkeys for this site");
  const { assertion: a, passkey, changed } = await getAssertionWith(hit.pk, { origin: p.origin, rpId: p.rpId, challenge: p.req.challenge }, p.req.ext);
  if (changed) {
    // A read-only vault cannot keep the new PRF secret / largeBlob: refuse rather than give a value it cannot give again (#1669).
    if (!canWrite(vaultInfo(hit.it.vault_id))) return finish(id, { ok: false, error: "NotAllowedError" });
    // #1667: a PRF secret made for an older passkey, or a largeBlob written: saved before the site
    // gets the answer (a PRF value the vault could not give again would lock the site's data away).
    const body: ItemBody = { ...(hit.it.body as ItemBody), passkey: { ...passkey, last_used_at: Date.now() } };
    let rev: number;
    try {
      rev = await c.putItem(hit.it.id, hit.it.revision, body, hit.it.vault_id);
    } catch {
      return finish(id, { ok: false, error: "NotAllowedError" });
    }
    if (since === epoch) items.set(itemKey(hit.it), { ...hit.it, revision: rev, updated_at: Date.now(), body });
    return finish(id, { ok: true, result: a });
  }
  finish(id, { ok: true, result: a });
  // the signature is already on its way: now record the use (a failure does not matter), only where this account may write (#1669)
  if (!canWrite(vaultInfo(hit.it.vault_id))) return;
  const used = await recordPasskeyUse(c, hit.it);
  if (used && since === epoch && items.get(itemKey(hit.it))?.revision === hit.it.revision) items.set(itemKey(used), used);
}

ext.runtime.onConnect.addListener((port: Port) => {
  if (port.name !== PASSKEY_PORT) return;
  const origin = passkeySenderOrigin(port.sender, ext.runtime.id);
  if (!origin) {
    port.disconnect();
    return;
  }
  // 監査 T-35: only sites the person added in the options page (the scripts are registered there only; checked again here)
  const siteOk = passkeySiteAllowed(origin).catch(() => false);
  const mine = new Set<string>();
  const st = port.sender?.tab as { id?: number; windowId?: number } | undefined;
  const tab = st ? { id: st.id, windowId: st.windowId } : undefined;
  /** port seq → pending id, for the control messages of a conditional request */
  const bySeq = new Map<number, string>();
  port.onMessage.addListener((msg) => {
    const ctl = parsePasskeyControl(msg);
    if (ctl) {
      const id = bySeq.get(ctl.seq);
      if (!id || !pending.has(id)) return;
      if (ctl.op === "cancel") return finish(id, { ok: false, error: "AbortError" });
      void pickConditional(id);
      return;
    }
    const sig = parsePasskeySignal(msg);
    if (sig) {
      // #1668: the site's Signal API call. Applied only on an added site, with the vault open; the page
      // gets no answer about what (or whether anything) was in the vault.
      const reply = () => {
        try {
          port.postMessage({ seq: sig.seq, ok: true });
        } catch {
          /* the page went away */
        }
      };
      void siteOk
        .then((ok) => {
          if (!ok || !unlocked || !client) return;
          const host = new URL(origin).hostname;
          const rpId = allowedRpId(origin, sig.signal.rpId, registrableDomain(host));
          if (!rpId || rpId !== sig.signal.rpId.toLowerCase()) return; // another site's rpId: dropped
          return applySignal(client, items, { ...sig.signal, rpId }, epoch, () => epoch, Date.now(), (vid) => canWrite(vaultInfo(vid)));
        })
        .catch(() => {})
        .finally(reply);
      return;
    }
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
    const fallback = () => {
      try {
        port.postMessage({ seq: m.seq, ok: false, fallback: true });
      } catch {
        /* the page went away */
      }
    };
    // #5169: the vault that was open before the background stopped is back first; one wait, so requests keep their order
    void siteOk.then(async (ok) => ok && (await ready(), true)).then((ok) => {
      if (!ok) return fallback();
      if (m.req.kind === "get" && m.req.conditional) {
        // one conditional request per page: a new one replaces the old (as WebAuthn does)
        for (const id of mine) if (pending.get(id)?.conditional && pending.get(id)?.windowId === undefined) finish(id, { ok: false, error: "AbortError" });
      }
      return startPasskey(m.req, origin, (a) => {
        bySeq.delete(m.seq);
        try {
          port.postMessage({ seq: m.seq, ...a });
        } catch {
          /* the page went away */
        }
      }, (id) => {
        mine.add(id);
        bySeq.set(m.seq, id);
      }, tab, (o) => {
        try {
          port.postMessage({ seq: m.seq, offer: o });
        } catch {
          /* the page went away */
        }
      });
    }).catch(fallback);
  });
  // the page navigated or closed: its pending requests end
  port.onDisconnect.addListener(() => {
    for (const id of mine) finish(id, { ok: false, error: "NotAllowedError" });
  });
});

// ---------- #2176: the icon in login fields (inline.ts) ----------

/** The logins the icon of `f` may list: same items fill() accepts for that tab and frame. */
function inlineLogins(f: InlineFrame): VaultItem[] {
  return inlineItems(items.values(), f.url, f.tabUrl).filter((it) => itemKind(it.body as ItemBody) === "login");
}

/** #2533: logins of other hosts of the tab's site, for the same frame (listed after inlineLogins, marked). */
function inlineRelatedLogins(f: InlineFrame): VaultItem[] {
  return inlineRelated(items.values(), f.url, f.tabUrl).filter((it) => itemKind(it.body as ItemBody) === "login");
}

/** 監査 T-35: an item is used on its exact host unless the person widens it to the whole domain. */
async function setItemMatch(id: string, match: "host" | "domain"): Promise<"host" | "domain"> {
  const c = need();
  const since = epoch;
  const it = item(id);
  const b = it.body as ItemBody;
  if (!siteKey(b.url)) throw new Error("the item has no website");
  if (!canWrite(vaultInfo(it.vault_id))) throw new Error("this item is in a vault you cannot change");
  const body: ItemBody = { ...b };
  if (match === "domain") body.match = "domain";
  else delete body.match;
  const rev = await c.putItem(it.id, it.revision, body, it.vault_id);
  if (since !== epoch) throw new Error("saved, but the vault locked meanwhile; unlock to use it");
  items.set(itemKey(it), { ...it, revision: rev, updated_at: Date.now(), body });
  return matchModeOf(body);
}

// ---------- #2175: "save this login?" after a sign-in form is sent ----------

/** Per tab, in memory only (never in storage): the last sign-in a frame of that tab sent. Gone on lock? No: kept for its 5 minutes, so the person can unlock and save. */
const pendingSaves = new Map<number, PendingSave>();

/** The sign-in waiting in `tabId` that is worth asking about (stale, already saved or "never" sites drop it). */
async function saveOfferFor(tabId: number | undefined): Promise<{ p: PendingSave; update: boolean } | null> {
  if (tabId === undefined) return null;
  const p = pendingSaves.get(tabId);
  if (!p) return null;
  const v = saveVerdict(items.values(), p, await saveNeverSites(), Date.now());
  if (!v.ask) {
    pendingSaves.delete(tabId);
    await showSaveBadge(tabId);
    return null;
  }
  return { p, update: v.update };
}

/** "+" on the toolbar button of that tab while a sign-in waits; the warnings ("!" and the approve number) win. */
async function showSaveBadge(tabId: number) {
  if (approveMatch !== null || codeShown.badge) return;
  const on = pendingSaves.has(tabId);
  await ext.action?.setBadgeText({ tabId, text: on ? "+" : "" }).catch(() => {});
  if (on) await ext.action?.setBadgeBackgroundColor?.({ tabId, color: "#0369a1" }).catch(() => {});
  await ext.action?.setTitle?.({ tabId, title: on ? "CAP SECURITY — Save this login?" : "CAP SECURITY" }).catch(() => {});
}

/** A frame sent a sign-in form. Kept only for a frame of the tab's own site over https, while the setting is on. */
async function offerSave(f: InlineFrame, username: string, password: string): Promise<{ ok: boolean }> {
  if (!(await saveActive()) || !inlineFrameAllowed(f.url, f.tabUrl)) return { ok: false };
  const p = pendingFrom(f.url, username, password, Date.now());
  if (!p) return { ok: false };
  await ready();
  // while unlocked, a login saved with this very password asks nothing
  if (unlocked && !saveVerdict(items.values(), p, await saveNeverSites(), p.at).ask) return { ok: true };
  pendingSaves.set(f.tabId, p);
  await showSaveBadge(f.tabId);
  return { ok: true };
}

ext.tabs.onRemoved?.addListener((tabId) => {
  pendingSaves.delete(tabId);
});
// #5169: the first pages after the browser starts miss the registered script (see injectInline)
const STARTUP_INJECT_MS = 60_000;
/** storage.session key (memory only, emptied when the browser quits): the background already ran in this browser session. */
const STARTED_KEY = "browserStarted";
let browserStartedAt = 0;
let startupDone = false;
/** Puts the script into the tabs open right now, and into each tab that finishes loading in the next minute. */
function startupInject(): void {
  if (startupDone) return;
  startupDone = true;
  browserStartedAt = Date.now();
  void Promise.resolve()
    .then(() => ext.storage.session?.set({ [STARTED_KEY]: true }))
    .catch(() => {});
  void ext.tabs.query({}).then((tabs) => {
    for (const t of tabs) if (typeof t.id === "number") void injectInline(t.id, t.url).catch(() => {});
  }, () => {});
}
ext.runtime.onStartup?.addListener(startupInject);
// #5422: onStartup alone missed the first page (seen in test/quick-lock-ext-browser.mjs: no icon, 12 s later still
// none): the browser can load that page before it starts the background, and does not always send onStartup (an
// extension loaded from the command line). So the first start of the background in a browser session counts as the
// browser's start too; storage.session tells a later start of the background (it stops when idle) from that one.
void Promise.resolve()
  .then(() => ext.storage.session?.get([STARTED_KEY]))
  .then((s) => {
    if (s && !s[STARTED_KEY]) startupInject();
  })
  .catch(() => {});
ext.tabs.onUpdated?.addListener((tabId, info, tab) => {
  if (info.status === "complete" && Date.now() - browserStartedAt < STARTUP_INJECT_MS) void injectInline(tabId, tab?.url).catch(() => {});
});
// the browser clears a tab's badge when it navigates (a sign-in usually does): put the "+" back
ext.tabs.onUpdated?.addListener((tabId, info) => {
  if (info.status === "complete" && pendingSaves.has(tabId)) void showSaveBadge(tabId);
});

/** The popup's answer for the active tab. "save" adds the login, or replaces the password of the one saved for that username. */
async function decideSave(decision: "save" | "later" | "never"): Promise<{ saved: boolean; updated?: boolean }> {
  const tab = await activeTab();
  const offer = await saveOfferFor(tab?.id);
  if (!tab?.id || !offer) throw new Error("nothing to save in this tab");
  const { p } = offer;
  pendingSaves.delete(tab.id);
  await showSaveBadge(tab.id);
  if (decision === "later") return { saved: false };
  if (decision === "never") {
    await ext.storage.local.set({ [SAVE_NEVER_KEY]: addNever(await saveNeverSites(), p.origin) });
    return { saved: false };
  }
  const c = need();
  const since = epoch;
  // a login in a vault this account cannot change (read-only share, emergency access) is left as is: a new one goes to the personal vault
  const it = existingLogin([...items.values()].filter((x) => canWrite(vaultInfo(x.vault_id))), p);
  if (it) {
    const body: ItemBody = { ...(it.body as ItemBody), password: p.password };
    const rev = await c.putItem(it.id, it.revision, body, it.vault_id);
    if (since !== epoch) throw new Error("saved, but the vault locked meanwhile; unlock to use it");
    items.set(itemKey(it), { ...it, revision: rev, updated_at: Date.now(), body });
    return { saved: true, updated: true };
  }
  const body: ItemBody = { title: siteOf(p.origin) ?? p.origin, url: p.origin, password: p.password };
  if (p.username) body.username = p.username;
  const id = newId();
  const rev = await c.putItem(id, 0, body);
  if (since !== epoch) throw new Error("saved, but the vault locked meanwhile; unlock to use it");
  const made: VaultItem = { vault_id: c.personalVaultId!, id, revision: rev, deleted: false, updated_at: Date.now(), body };
  items.set(itemKey(made), made);
  return { saved: true, updated: false };
}

/**
 * Answers one question of a frame's inline.ts. The frame is what the browser
 * says about the sender; a frame of another site than its tab, or a plain-http
 * page, gets { show: false } and nothing else. Titles and usernames go out only
 * for `list` (after a click on the icon), never a password: `pick` fills through
 * fill(), which probes the tab, picks the frame and re-checks its origin itself.
 */
/** #5169: a sign-in form appeared in this frame. A page that opens is not a sign that the person is there: no touch(). */
async function autofill(f: InlineFrame): Promise<boolean> {
  if (!(await autofillSetting())) return false;
  const id = autofillChoice(inlineLogins(f).map(itemKey), await pickedIds());
  const tab = id ? await ext.tabs.get(f.tabId).catch(() => null) : null;
  if (!id || !tab?.url || !inlineFrameAllowed(f.url, tab.url)) return false;
  return fill(id, tab, "auto", f.frameId).then((r) => r.ok, () => false);
}

async function inlineAnswer(f: InlineFrame, req: NonNullable<ReturnType<typeof parseInlineRequest>>): Promise<unknown> {
  if (req.op === "offer") return offerSave(f, req.username, req.password);
  if (!(await inlineActive()) || !inlineFrameAllowed(f.url, f.tabUrl)) return { show: false };
  if (req.op === "unlock") {
    try {
      await ext.action?.openPopup?.();
      return { opened: true };
    } catch {
      return { opened: false };
    }
  }
  await ready();
  if (!unlocked) return { show: true, locked: true };
  if (req.op === "auto") return { ok: await autofill(f) };
  if (req.op === "status") {
    if (Date.now() - lastSync > 30_000) await sync().catch(() => {});
    // #2533: a login saved for another address of the site shows the icon too (it is listed after a note)
    return { show: unlocked && (inlineLogins(f).length > 0 || inlineRelatedLogins(f).length > 0), locked: !unlocked };
  }
  touch();
  if (req.op === "list") {
    const entry = (it: VaultItem, other?: string): InlineEntry => {
      const b = it.body as ItemBody;
      const e: InlineEntry = { id: itemKey(it), title: String(b.title ?? ""), username: typeof b.username === "string" ? b.username : "" };
      if (other) e.other = other;
      return e;
    };
    // #2533: logins of other hosts of the same site come after, marked with their host
    const list: InlineEntry[] = [...inlineLogins(f).map((it) => entry(it)), ...inlineRelatedLogins(f).map((it) => entry(it, hostKey((it.body as ItemBody).url) ?? ""))];
    return { show: list.length > 0, locked: false, items: list };
  }
  // pick: only an item this frame was offered; one of another host of the site is widened to the domain first (#2533)
  if (!inlineLogins(f).some((it) => itemKey(it) === req.id)) {
    if (!inlineRelatedLogins(f).some((it) => itemKey(it) === req.id)) return { ok: false, reason: "this item belongs to a different site" };
    try {
      await setItemMatch(req.id, "domain");
    } catch (e) {
      return { ok: false, reason: explain(e) };
    }
  }
  const tab = await ext.tabs.get(f.tabId).catch(() => null);
  if (!tab?.url || !inlineFrameAllowed(f.url, tab.url)) return { ok: false, reason: "the page changed; try again" };
  try {
    void notePicked(req.id).catch(() => {});
    return await fill(req.id, tab, "login", f.frameId);
  } catch (e) {
    return { ok: false, reason: explain(e) };
  }
}

ext.runtime.onConnect.addListener((port: Port) => {
  if (port.name !== INLINE_PORT) return;
  const f = inlineSender(port.sender, ext.runtime.id);
  if (!f) {
    port.disconnect();
    return;
  }
  port.onMessage.addListener((msg) => {
    const req = parseInlineRequest(msg);
    const seq = (msg as { seq?: unknown } | null)?.seq;
    if (!req || typeof seq !== "number") return;
    void inlineAnswer(f, req)
      .catch(() => ({ show: false }))
      .then((result) => {
        try {
          port.postMessage({ seq, result });
        } catch {
          /* the frame went away */
        }
      });
  });
});

// ---------- #2905/#2906: the AI guard's questions ----------
// Only the top frame of an https page of an AI site of the table, while the guard is on.
// "words": the vault's words (only while the vault is open) and the rules in force.
// "count": how many findings of each kind one paste had (numbers only; the text never comes here).

/** When the server's rules were last read (once per unlock, again after AIGUARD_POLICY_MS). */
let aiguardPolicyAt = 0;
const AIGUARD_POLICY_MS = 10 * 60_000;
/** The server is not a cloud one, or the account is in no company: nothing to send counts to. */
let aiguardCompany = false;

async function refreshAiPolicy(): Promise<void> {
  if (!unlocked || !client || Date.now() - aiguardPolicyAt < AIGUARD_POLICY_MS) return;
  aiguardPolicyAt = Date.now();
  try {
    // asked for directly: the same extension is built from the hosted and the open source, and only one has a client for it
    const p = await client.request<{ company: boolean; rules: Record<string, "redact" | "block" | "notify"> }>("GET", "/api/aiguard/policy");
    aiguardCompany = p.company === true;
    await ext.storage.local.set({ [AIGUARD_RULES_KEY]: p.company ? p.rules : null });
  } catch (e) {
    // 404: a self-hosted server (no companies). Anything else: try again next time.
    if (e instanceof ApiError && e.status === 404) {
      aiguardCompany = false;
      await ext.storage.local.set({ [AIGUARD_RULES_KEY]: null });
    } else aiguardPolicyAt = 0;
  }
}

let flushing: Promise<void> = Promise.resolve();
/** Sends the waiting counts while the vault is open and the account is in a company; keeps what failed. */
function flushAiCounts(): Promise<void> {
  flushing = flushing.catch(() => {}).then(async () => {
    await refreshAiPolicy();
    if (!unlocked || !client) return;
    const got = await ext.storage.local.get([AIGUARD_PENDING_KEY, AIGUARD_OUTCOME_KEY]);
    const pending = (got[AIGUARD_PENDING_KEY] ?? {}) as AiPending;
    const outcomes = (got[AIGUARD_OUTCOME_KEY] ?? {}) as AiPendingOutcomes;
    if (!aiguardCompany) {
      if (Object.keys(pending).length || Object.keys(outcomes).length) await ext.storage.local.remove([AIGUARD_PENDING_KEY, AIGUARD_OUTCOME_KEY]);
      return;
    }
    const left: AiPending = {};
    const leftOut: AiPendingOutcomes = {};
    // #3103: one body per day and site with the counts and what the person did (numbers only)
    for (const { key, body } of countBodies(pending, outcomes)) {
      try {
        await client.request("POST", "/api/aiguard/counts", body);
      } catch (e) {
        // 400 (too old, unknown) or 403 (left the company): drop it; anything else: keep for the next try
        if (!(e instanceof ApiError && (e.status === 400 || e.status === 403))) {
          if (pending[key]) left[key] = pending[key];
          if (outcomes[key]) leftOut[key] = outcomes[key];
        }
      }
    }
    await ext.storage.local.set({ [AIGUARD_PENDING_KEY]: left, [AIGUARD_OUTCOME_KEY]: leftOut });
  });
  return flushing;
}

ext.runtime.onConnect.addListener((port: Port) => {
  if (port.name !== AIGUARD_PORT) return;
  const f = inlineSender(port.sender, ext.runtime.id);
  if (!f || f.frameId !== 0 || !isAiPage(f.url) || !isAiPage(f.tabUrl)) {
    port.disconnect();
    return;
  }
  const site = aiSiteOf(new URL(f.tabUrl).hostname)!.id;
  port.onMessage.addListener((msg) => {
    const m = msg as { op?: unknown; counts?: unknown; outcomes?: unknown } | null;
    if (m?.op === "outcome") {
      void aiguardSetting().then(async (on) => {
        if (!on) return;
        const p = ((await ext.storage.local.get([AIGUARD_OUTCOME_KEY]))[AIGUARD_OUTCOME_KEY] ?? {}) as AiPendingOutcomes;
        await ext.storage.local.set({ [AIGUARD_OUTCOME_KEY]: addOutcomes(p, utcDay(), site, m.outcomes) });
        void flushAiCounts().catch(() => {});
      });
      return;
    }
    if (m?.op === "count") {
      void aiguardSetting().then(async (on) => {
        if (!on) return;
        const p = ((await ext.storage.local.get([AIGUARD_PENDING_KEY]))[AIGUARD_PENDING_KEY] ?? {}) as AiPending;
        await ext.storage.local.set({ [AIGUARD_PENDING_KEY]: addPending(p, utcDay(), site, m.counts) });
        void flushAiCounts().catch(() => {});
      });
      return;
    }
    if (m?.op !== "words") return;
    void (async () => {
      if (!(await aiguardSetting())) return { words: [], rules: {} };
      await refreshAiPolicy().catch(() => {});
      return { words: unlocked ? vaultWords(items.values()) : [], rules: await currentRules() };
    })()
      .catch(() => ({ words: [], rules: {} }))
      .then((answer) => {
        try {
          port.postMessage(answer);
        } catch {
          /* the page went away */
        }
      });
  });
});

// ---------- requests from the popup ----------

/** The new login of the popup (case "create"). */
async function createLogin(req: Extract<Request, { op: "create" }>): Promise<{ id: string; username: string; filled: FillOutcome | null }> {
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

async function handle(req: Request): Promise<unknown> {
  switch (req.op) {
    case "state": {
      const s = await settings();
      const st: StateInfo = {
        configured: !!(s.server && s.email), server: s.server, email: s.email, unlocked,
        ...(rollbackSeen ? { rollback: ROLLBACK_TEXT } : {}), ...(codeShown.level === "danger" ? { code: CODE_WARNING } : codeShown.level === "checking" ? { codeChecking: CODE_CHECKING } : codeShown.level === "old" ? { codeOld: CODE_OLD } : {}),
        ...(approveMatch !== null ? { approveMatch } : {}),
        // #3396: the locked screen offers the passkey only where it can work (Chrome 122+)
        ...((unlocked ? await quick?.hasPasscode().catch(() => false) : await pinOpens) ? { passcode: true } : {}),
        ...(!unlocked && kept === "waiting" ? { waiting: true } : {}),
        ...(!unlocked && s.server && s.email && passkeyUnlockOk() ? { passkey: true } : {}),
      };
      // #3367: one line in the popup while this copy is older than its store's; the look itself is once a day
      const newer = await newerSeen(ext.storage.local, extStore(), ownVersion()).catch(() => null);
      if (newer) st.update = newer;
      const instance = s.server ? originOf(s.server) : null;
      if (instance) void lookForNewer({ fetch: (u, i) => fetch(u, i), storage: ext.storage.local, instance, store: extStore() });
      return st;
    }
    case "unlock":
      await unlock(req.password, req.deviceKey);
      return true;
    case "lock":
      lock();
      return true;
    case "passcode":
      return unlockWithPasscode(req.pin);
    case "passcodeSet":
      need();
      await keep();
      if (!mayKeep) throw new Error("this account opens only with its security key, so it cannot have a passcode");
      await quick!.setPasscode(req.pin);
      return true;
    case "passcodeOff":
      need();
      await quick!.clearPasscode();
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
        related: relatedForPage(items.values(), url)
          .filter((it) => itemKind(it.body as ItemBody) === "login")
          .map((it) => meta(it, url)),
        forms: isFillableOrigin(url)
          ? [...items.values()]
              .filter(isFormItem)
              .sort((a, b) => String(a.body!.title ?? "").localeCompare(String(b.body!.title ?? "")))
              .map((it) => meta(it, url))
          : [],
      };
      const offer = await saveOfferFor(tab?.id);
      if (offer) info.save = { origin: offer.p.origin, username: offer.p.username, update: offer.update };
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
    case "readPage":
      return readPage(await activeTab());
    case "totp": {
      need();
      const t = (item(req.id).body as ItemBody).totp;
      if (typeof t !== "string" || !t) throw new Error("this item has no TOTP secret");
      const r = await totpCode(t);
      return { code: r.code, remaining: r.remaining };
    }
    case "generate":
      return generatePassword({ length: req.length });
    case "saveDecide":
      if (req.decision === "save") need();
      return decideSave(req.decision);
    case "pkUnlockOpen":
      await openUnlockWindow();
      return true;
    case "pkUnlockOptions":
      return passkeyUnlockOptions();
    case "pkUnlock":
      await unlockWithPasskey(req.challengeId, req.credential, req.prf);
      return true;
    case "pkPending":
      return pendingInfo(req.id);
    case "pkDecide":
      await decide(req.id, req.decision, req.item, req.vault);
      return true;
    case "create": {
      need();
      if (!req.alias && !req.username.trim()) throw new Error("enter a username or choose an email alias");
      // #2446: a double click (or a second popup) with the same values gets the first save back
      const tab0 = await activeTab();
      const key = JSON.stringify([siteKey(tab0?.url ?? null), req.alias ? "\u0000alias" : req.username.trim(), req.password]);
      if (lastCreate && lastCreate.key === key && Date.now() - lastCreate.at < CREATE_REPEAT_MS) {
        const r = await lastCreate.result;
        return { ...r, filled: req.fill ? await fill(r.id, await activeTab()) : null };
      }
      const result = createLogin(req);
      lastCreate = { key, at: Date.now(), result };
      result.catch(() => {
        if (lastCreate?.result === result) lastCreate = null;
      });
      const r = await result;
      void ext.storage.session?.remove(NEW_LOGIN_DRAFT_KEY).catch(() => {});
      return r;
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
    case "setMatch":
      return setItemMatch(req.id, req.match);
  }
}


ext.runtime.onConnect.addListener((port: Port) => {
  // Only the extension's own popup. The content scripts' ports (passkey bridge,
  // field icon) are answered above and never reach handle(); a page has
  // no way to reach this (no externally_connectable, no external listeners).
  if (port.name === PASSKEY_PORT || port.name === INLINE_PORT || port.name === AIGUARD_PORT) return; // handled above
  // The approval window (windows.create) is a tab, so it is checked against the pending requests.
  // #3396: the unlock window is a tab too: trusted the same way (the extension's own page, the fragment names the
  // window the background opened), and it may ask only what it needs
  const fromUnlock =
    !isTrustedUiSender(port.sender, ext.runtime.id, uiPages()) &&
    isTrustedPasskeyWindow(port.sender, ext.runtime.id, ext.runtime.getURL("unlock.html"), (id) => (unlockWin?.id === id ? unlockWin.windowId : null));
  const trusted =
    fromUnlock ||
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
    if (fromUnlock && !UNLOCK_WINDOW_OPS.includes(env.req.op)) return void port.postMessage({ seq: env.seq, ok: false, error: "not allowed from this window" });
    await ready();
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

// 監査 T-35: the shortcut never fills by itself, even with one match. It opens the popup, where a single
// matching login is already selected and Enter fills it (popup.ts): a page cannot get a fill from a keypress it faked.
ext.commands?.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  if (unlocked) touch();
  try {
    await ext.action?.openPopup?.();
  } catch {
    /* not supported here */
  }
});

// ---------- #3367: a newer extension in this browser's store (newer.ts) ----------
const ownVersion = () => ext.runtime.getManifest?.().version ?? "";
const extStore = () => storeOf(ext.runtime.getURL(""), ext.runtime.getManifest?.().update_url);

// ---------- 監査 T-13: the vault page's code against signed releases (integrity.ts) ----------

let codeVerdict: Verdict | null = null;
let codeCheckedAt = 0;
let remoteLists: { at: number; lists: HashList[] } | null = null;

/** Shipped lists, and the latest releases' when the user allowed GitHub in the options (kept an hour). */
async function knownLists(maxAge = 3_600_000) {
  const lists = bundledLists();
  if (await ext.permissions.contains({ origins: RELEASE_ORIGINS }).catch(() => false)) {
    if (!remoteLists || Date.now() - remoteLists.at > maxAge) {
      const got = await releaseLists((u, i) => fetch(u, i)).catch(() => null);
      if (got) remoteLists = { at: Date.now(), lists: got };
    }
    lists.push(...(remoteLists?.lists ?? []));
  }
  return knownFrom(lists);
}

/** Checks the instance's index.html and app.js (at most once a minute) and shows the result on the toolbar button. */
export async function checkCode(again = false): Promise<Verdict | null> {
  const s = await settings();
  const instance = s.server ? originOf(s.server) : null;
  if (!instance) return null;
  if (!again && Date.now() - codeCheckedAt < 60_000 && codeVerdict) return codeVerdict;
  codeCheckedAt = Date.now();
  // #3395: while it is "checking", the latest releases are read again too (not the hour-old copy)
  const v = await checkVaultCode((u, i) => fetch(u, i), instance, await knownLists(codeShown.level === "checking" ? CODE_RECHECK_MS : 3_600_000));
  // an unknown result (offline, no release known yet) keeps the last answer
  if (v.state !== "unknown" || !codeVerdict) codeVerdict = v;
  await noteCodeSince(codeVerdict);
  await showCodeVerdict();
  return codeVerdict;
}

// #3395: when the code was first seen differing (kept across restarts of the background, so the 30 minutes run on)
const CODE_SINCE_KEY = "codeDiffersSince";
let codeSince: number | null | undefined;
async function noteCodeSince(v: Verdict | null) {
  if (codeSince === undefined) {
    const k = (await ext.storage.local.get([CODE_SINCE_KEY]).catch(() => ({}) as Record<string, unknown>))[CODE_SINCE_KEY];
    codeSince = typeof k === "number" && k <= Date.now() ? k : null;
  }
  const next = v?.state === "differs" ? (codeSince ?? Date.now()) : v?.state === "match" ? null : codeSince;
  if (next !== codeSince) {
    codeSince = next;
    await ext.storage.local.set({ [CODE_SINCE_KEY]: next }).catch(() => {});
  }
}

// #3395: the browser's own store has a newer copy of this extension (asked at most once an hour; "throttled" keeps the last answer)
let storeAnswer: { at: number; yes: boolean } | null = null;
async function storeHasNewer(): Promise<boolean> {
  const ask = ext.runtime.requestUpdateCheck;
  if (typeof ask !== "function") return false;
  if (storeAnswer && Date.now() - storeAnswer.at < 3_600_000) return storeAnswer.yes;
  try {
    const r = await ask.call(ext.runtime);
    if (r?.status === "update_available" || r?.status === "no_update") storeAnswer = { at: Date.now(), yes: r.status === "update_available" };
  } catch {
    /* refused: as before */
  }
  return storeAnswer?.yes ?? false;
}

let codeShown: CodeView = { level: "ok", badge: "" };
/** The toolbar button: the number to pick while a sign-in waits for approval, else the code's state (#3395: grey "…" checking, red "!" only after checking again). */
async function showCodeVerdict() {
  const store = codeVerdict?.state === "differs" ? await storeHasNewer() : false;
  codeShown = codeView(codeVerdict, codeSince ?? null, Date.now(), { store });
  // looked at again by itself while it is checking (also after a restart of the background: the alarm stays)
  if (codeShown.level === "checking") ext.alarms.create("codecheck", { delayInMinutes: CODE_RECHECK_MS / 60_000 });
  else void ext.alarms.clear("codecheck");
  if (approveMatch !== null) return;
  await ext.action?.setBadgeText({ text: codeShown.badge }).catch(() => {});
  if (codeShown.color) await ext.action?.setBadgeBackgroundColor?.({ color: codeShown.color }).catch(() => {});
  await ext.action?.setTitle?.({ title: codeShown.line ? `CAP SECURITY — ${codeShown.line}` : "CAP SECURITY" }).catch(() => {});
}

ext.tabs.onUpdated?.addListener((_id, info, tab) => {
  if (info.status !== "complete" || !tab.url) return;
  void settings().then((s) => {
    if (s.server && originOf(tab.url!) === originOf(s.server)) void checkCode().catch(() => {});
  });
});

// ---------- passkey scripts: keep them in line with the setting ----------
void syncPasskeyScripts().catch(() => {});
// #2176: the field icon follows its setting and the browser's grant
void syncInlineScript().catch(() => {});
// #2905: the AI guard's watcher follows its setting and the grant of the AI sites
void syncAiGuardScript().catch(() => {});
ext.permissions.onAdded?.addListener(() => {
  void syncInlineScript().catch(() => {});
  void syncAiGuardScript().catch(() => {});
});
ext.permissions.onRemoved?.addListener(() => {
  void syncInlineScript().catch(() => {});
  void syncAiGuardScript().catch(() => {});
});
// #2205: right after install, open the settings with the recommended-setting card on top
ext.runtime.onInstalled?.addListener((d) => {
  if (d.reason === "install") void ext.tabs.create({ url: ext.runtime.getURL("options.html#recommended") }).catch(() => {});
});

// ---------- auto-lock ----------

/**
 * #5169: once a minute. Input anywhere on the computer counts as "still here", so the vault locks only after the
 * chosen time away from it (Safari has no idle API: there, use of the extension counts). Never chosen: never locks.
 */
async function autoLock() {
  await ready();
  if (!unlocked) return void ext.alarms.clear("autolock");
  if (!lockMinutes) return;
  // the time that passed while the computer slept counts: looked at before the input that woke it
  if (Date.now() - lastActivity >= lockMinutes * 60_000) return lock();
  if ((await ext.idle?.queryState(IDLE_DETECTION_SECONDS).catch(() => null)) === "active") touch();
  await quick?.touch(lockAt()).catch(() => {});
}
void ready();

ext.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "autolock") void autoLock();
  else if (alarm.name === "clipboard") void clearClipboard();
  else if (alarm.name === "codecheck") void checkCode(true).catch(() => {}); // #3395
});

ext.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (INLINE_KEY in changes || SAVE_KEY in changes) void syncInlineScript().catch(() => {});
  if (AIGUARD_KEY in changes) void syncAiGuardScript().catch(() => {});
  if (LOCK_AFTER_KEY in changes) {
    lockMinutes = lockAfterOf((changes[LOCK_AFTER_KEY] as { newValue?: unknown } | undefined)?.newValue);
    touch();
    keepSoon();
  }
  if ("server" in changes || "email" in changes) {
    // A different instance or account: forget the session entirely, here and on the server.
    const c = client;
    const q = quick;
    lock();
    client = null;
    quick = null;
    clientFor = "";
    pinOpens = Promise.resolve(false);
    void (q?.forget(true) ?? Promise.resolve()).catch(() => {}).then(() => c?.logout()).catch(() => {});
  }
});
