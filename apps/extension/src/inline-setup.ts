// #2176: the CAP SECURITY icon in login fields (the Keeper shape). The icon
// itself fills nothing: a click opens a small list, and only picking one login
// fills it, through the same fill() the popup uses (background.ts).
//
// The icon needs a content script on the pages the person visits, so it is
// registered at run time, never in the manifest: only while the setting is on
// (default on) and only for the origins the browser has granted (the options
// page asks for them when the person turns it on). Without that grant the
// extension stays activeTab-only, as before.
import { type RegisteredScript, ext } from "./ext.ts";

/** storage.local key: false turns the field icon off. Absent = on (the default). */
export const INLINE_KEY = "inlineIcons";
/** The origins the icon may appear on: https everywhere, plain http only on this machine. */
export const INLINE_ORIGINS = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"] as const;
const ID = "cap-inline";

export const inlineEnabled = (v: unknown): boolean => v !== false;

/**
 * #2175: storage.local key: false stops the "save this login?" offer after a
 * sign-in form is sent. Absent = on. It rides on the same content script and
 * the same grant as the icon (either setting keeps the script registered).
 */
export const SAVE_KEY = "askSave";
/** storage.local key: sites (siteKey) where the person chose "never for this site". */
export const SAVE_NEVER_KEY = "askSaveNever";

/**
 * #5169: storage.local key: false stops filling a login form by itself when its page opens. Absent = on.
 * It rides on the icon: with the icon off, nothing looks at the page.
 */
export const AUTOFILL_KEY = "autofill";
/** storage.local key: ids of the logins the person picked, newest first (ids only: no site, no name). */
export const PICKED_KEY = "picked";
const PICKED_MAX = 200;

export async function autofillSetting(): Promise<boolean> {
  return inlineEnabled((await ext.storage.local.get([AUTOFILL_KEY]))[AUTOFILL_KEY]);
}

export async function pickedIds(): Promise<string[]> {
  const v = (await ext.storage.local.get([PICKED_KEY]))[PICKED_KEY];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

/** The login the person picked last comes first the next time a site has several. */
export async function notePicked(id: string): Promise<void> {
  const have = await pickedIds();
  if (have[0] !== id) await ext.storage.local.set({ [PICKED_KEY]: [id, ...have.filter((x) => x !== id)].slice(0, PICKED_MAX) });
}

/** Which login fills by itself: the only one, or of several the one picked last; none was ever picked: null. */
export function autofillChoice(ids: readonly string[], picked: readonly string[]): string | null {
  if (ids.length <= 1) return ids[0] ?? null;
  return picked.find((id) => ids.includes(id)) ?? null;
}

/** The script to register for the granted origins; none when the setting is off or nothing is granted. */
export function inlineScripts(on: boolean, granted: readonly string[], save = false): RegisteredScript[] {
  const matches = INLINE_ORIGINS.filter((o) => granted.includes(o));
  if ((!on && !save) || !matches.length) return [];
  // every frame: inline.js itself asks the background, which refuses frames of another site than the tab
  return [{ id: ID, js: ["inline.js"], matches, runAt: "document_idle", allFrames: true, world: "ISOLATED" }];
}

export async function inlineSetting(): Promise<boolean> {
  return inlineEnabled((await ext.storage.local.get([INLINE_KEY]))[INLINE_KEY]);
}

export async function saveSetting(): Promise<boolean> {
  return inlineEnabled((await ext.storage.local.get([SAVE_KEY]))[SAVE_KEY]);
}

/** The sites where the person said "never" (siteKey values). */
export async function saveNeverSites(): Promise<string[]> {
  const v = (await ext.storage.local.get([SAVE_NEVER_KEY]))[SAVE_NEVER_KEY];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

/** The inline origins the browser grants right now (the person can revoke them in the browser). */
export async function grantedInlineOrigins(): Promise<string[]> {
  const out: string[] = [];
  for (const o of INLINE_ORIGINS) if (await ext.permissions.contains({ origins: [o] }).catch(() => false)) out.push(o);
  return out;
}

/** True when the icon is on and https pages are granted: what the background checks before answering a frame. */
export async function inlineActive(): Promise<boolean> {
  return (await inlineSetting()) && (await grantedInlineOrigins()).includes(INLINE_ORIGINS[0]);
}

/** True when the save offer is on and https pages are granted. */
export async function saveActive(): Promise<boolean> {
  return (await saveSetting()) && (await grantedInlineOrigins()).includes(INLINE_ORIGINS[0]);
}

let syncing: Promise<boolean> = Promise.resolve(false);
/**
 * Makes the registered script match the settings and the grant (idempotent).
 * One at a time: at start-up the install, the grant and a setting can ask
 * together, and two unregister/register pairs interleaved leave no script.
 */
export function syncInlineScript(): Promise<boolean> {
  const next = syncing.catch(() => false).then(syncOnce);
  syncing = next;
  return next;
}

/** True when the browser already has exactly this script registered (it keeps registrations across restarts). */
function sameScript(have: Partial<RegisteredScript>, want: RegisteredScript): boolean {
  const list = (v: readonly string[] | undefined) => JSON.stringify([...(v ?? [])].sort());
  return have.id === want.id && list(have.js) === list(want.js) && list(have.matches) === list(want.matches) && have.runAt === want.runAt && have.allFrames === want.allFrames && have.world === want.world;
}

async function syncOnce(): Promise<boolean> {
  const scripts = inlineScripts(await inlineSetting(), await grantedInlineOrigins(), await saveSetting());
  const registered: Partial<RegisteredScript>[] = await ext.scripting.getRegisteredContentScripts({ ids: [ID] });
  // #5169: nothing to change: leave it. The background starts many times a day (and with the browser), and taking the
  // script out and putting it back each time left a moment without it: a sign-in page that loaded just then (the
  // tab open when the browser starts) got no icon and was not filled until it was opened again.
  if (scripts.length === 1 && registered.length === 1 && sameScript(registered[0]!, scripts[0]!)) return true;
  const have = registered.map((s) => s.id).filter((id): id is string => typeof id === "string");
  if (have.length) await ext.scripting.unregisterContentScripts({ ids: have });
  if (scripts.length) await ext.scripting.registerContentScripts(scripts);
  return scripts.length > 0;
}

/** True when `url` is covered by one of the match patterns of INLINE_ORIGINS (a port is not part of them). */
export function inlinePatternCovers(patterns: readonly string[], url: string): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  return patterns.some((p) => {
    const m = /^(https?):\/\/([^/]+)\/\*$/.exec(p);
    return !!m && u.protocol === `${m[1]}:` && (m[2] === "*" || u.hostname === m[2]);
  });
}

/**
 * #5169: right after the browser starts, Chrome loads the first pages before the registered script is in force:
 * the sign-in page open at the start got no icon and was not filled until it was opened again (seen in
 * test/quick-lock-ext-browser.mjs: no frame of that page ever asked the background). For a short while after the
 * start the background puts the same script into each tab that finishes loading; inline.ts runs only once per frame.
 */
export async function injectInline(tabId: number, url: string | undefined): Promise<boolean> {
  if (!url) return false;
  const scripts = inlineScripts(await inlineSetting(), await grantedInlineOrigins(), await saveSetting());
  if (!scripts.length || !inlinePatternCovers(scripts[0]!.matches, url)) return false;
  await ext.scripting.executeScript({ target: { tabId, allFrames: true }, files: ["inline.js"] });
  return true;
}

// ---------- #2205: "recommended setting" — ask once to turn the icon on ----------
// ?696: the icon still needs the person's grant (the manifest keeps the origins
// optional). Right after install the options page opens with a card, and the
// popup shows the same card while nothing is granted. After a refusal the popup
// keeps one small line instead; closing that line three times hides it for good.

/** storage.local key: { asked, closed } of the recommended-setting card. */
export const OFFER_KEY = "inlineOffer";
/** Closing the small line this many times hides it. */
export const OFFER_CLOSE_LIMIT = 3;
export type InlineOffer = { asked: boolean; closed: number };
export type OfferView = "card" | "line" | "none";

export function parseOffer(v: unknown): InlineOffer {
  const o = (v && typeof v === "object" ? v : {}) as Record<string, unknown>;
  const closed = typeof o.closed === "number" && Number.isFinite(o.closed) ? Math.max(0, Math.floor(o.closed)) : 0;
  return { asked: o.asked === true, closed };
}

/** What the popup shows: nothing once granted or turned off; the card until asked; then one line until closed 3 times. */
export function offerView(on: boolean, granted: boolean, offer: InlineOffer): OfferView {
  if (!on || granted || offer.closed >= OFFER_CLOSE_LIMIT) return "none";
  return offer.asked ? "line" : "card";
}

async function readOffer(): Promise<InlineOffer> {
  return parseOffer((await ext.storage.local.get([OFFER_KEY]))[OFFER_KEY]);
}

export async function inlineOfferView(): Promise<OfferView> {
  return offerView(await inlineSetting(), (await grantedInlineOrigins()).includes(INLINE_ORIGINS[0]), await readOffer());
}

/** Marks the card as answered ("Not now" or the browser's dialog was shown): the popup then keeps only the small line. */
export async function markOfferAsked(): Promise<void> {
  await ext.storage.local.set({ [OFFER_KEY]: { ...(await readOffer()), asked: true } });
}

/** The person closed the small line once more. */
export async function noteOfferClosed(): Promise<void> {
  const o = await readOffer();
  await ext.storage.local.set({ [OFFER_KEY]: { asked: true, closed: o.closed + 1 } });
}

/**
 * "Turn on": asks the browser for the icon's origins. Call it straight from the
 * click (the request needs the user gesture: nothing is awaited before it). The
 * card is marked as asked first, because the popup may close while the
 * browser's dialog is open; a grant hides everything anyway.
 */
export function requestInline(): Promise<boolean> {
  const asked = markOfferAsked().catch(() => {});
  const req = ext.permissions.request({ origins: [...INLINE_ORIGINS] }).catch(() => false);
  // the background registers the script on permissions.onAdded (one place, no race between pages)
  return Promise.all([asked, req]).then(([, ok]) => ok);
}
