// ---------- state ----------

import { sealedDeviceKeys } from "./dkstore.ts";
import { CapClient, type DeviceKeyStore, itemKey, type LoginDevice, type PlanInfo, type SyncCursors, type VaultItem } from "@cap/core";
import { browserManifestSeqs } from "../manifests.ts";

/** An invite code handed over in the link (#invite=… keeps it out of server logs; ?invite= also accepted). */
export const linkInvite = (() => {
  const v = new URLSearchParams(location.hash.slice(1)).get("invite") ?? new URLSearchParams(location.search).get("invite");
  if (v) history.replaceState(null, "", location.pathname);
  return v ?? "";
})();
/**
 * Back from the company's identity provider (src/routes/sso.ts on the server), in the fragment:
 * #sso=<ticket> (signing in here), #sso-code=<ticket> (a code to paste into the command line or
 * the extension) or #sso-error=<why>. Taken out of the address bar at once.
 */
export const ssoReturn = (() => {
  const m = /^#(sso|sso-code|sso-error)=([A-Za-z0-9_-]{1,64})$/.exec(location.hash);
  if (m) history.replaceState(null, "", location.pathname);
  return m ? { kind: m[1] as "sso" | "sso-code" | "sso-error", value: m[2]! } : null;
})();
/**
 * Values that several parts of the screen read and change. One object, because
 * a module cannot assign to a binding it imports.
 */
const LAST_EMAIL = "cap.lastEmail";
/** v0.36: the account last opened on this device, so the sign-in screen (and Windows Hello) needs one click. Not a secret. */
export const rememberedEmail = {
  get: (): string => {
    try {
      return localStorage.getItem(LAST_EMAIL) ?? "";
    } catch {
      return "";
    }
  },
  set: (email: string) => {
    try {
      if (email) localStorage.setItem(LAST_EMAIL, email.trim().toLowerCase());
    } catch {}
  },
  forget: () => {
    try {
      localStorage.removeItem(LAST_EMAIL);
    } catch {}
  },
};

export const state = {
  appName: "CAP SECURITY",
  /** Server signup policy from /api/health: "open" | "invite" | "closed" | "sso". */
  signup: "open",
  /** whether this server has email aliases turned on (ALIAS_DOMAIN set) */
  aliasesOn: false,
  /** whether this server sells plans / own domains (from /api/plan after sign-in): the menu shows those pages */
  plansOn: false,
  domainsOn: false,
  /**
   * What the account's plan includes (from /api/plan after sign-in). Where plans are sold a free
   * account sees no paid feature at all: not in the menu, not in the item editor. Until the plan
   * is read the last value on this device counts, and on a first visit nothing paid is shown.
   */
  can: { aliases: false, files: false, free: false },
  /** company sign-in (/api/health sso): on = offered, required = no sign-in or sign-up without it */
  sso: { on: false, required: false },
  /** the identity provider's ticket for state.email, spent by the next sign-up or sign-in */
  ssoTicket: "",
  email: rememberedEmail.get(),
  /** open sign-up asks for a Turnstile check (v0.28) */
  turnstile: false,
  /** "" = the check (/turnstile) is on this origin; otherwise its own origin */
  turnstileOrigin: "",
  /** this server checks new addresses; emailUnverified = the signed-in account has not yet */
  emailVerify: false,
  emailUnverified: false,
  /** #1656/#1657: the account opens only with a security key (read after each unlock; the lock screen shows no password field) */
  keyOnly: false,
  cursors: {} as SyncCursors,
  query: "",
};
export const client = new CapClient(location.origin);
// 監査 T-59: every session of the web vault is bound to a key made in this browser (its private half cannot be
// read out). quick.ts keeps that key in IndexedDB with the rest of a kept session (packages/core quicklock.ts).
client.bindSessions = typeof crypto !== "undefined" && !!crypto.subtle;

type Can = typeof state.can;
const canSlot = (email: string) => `cap.can:${email.trim().toLowerCase()}`;
/** What a plan includes, as state.can holds it. Without plans (the open edition) everything is included. */
export function canOf(p: PlanInfo): Can {
  if (!p.cloud) return { aliases: true, files: true, free: false };
  return { aliases: p.limits.relayAliases > 0, files: p.limits.attachments > 0, free: p.plan === "free" };
}
/** The last plan seen on this device for this account (null = none yet). */
export function rememberedCan(email: string): Can | null {
  try {
    const v = JSON.parse(localStorage.getItem(canSlot(email)) ?? "null");
    return v && typeof v.aliases === "boolean" && typeof v.files === "boolean" && typeof v.free === "boolean" ? v : null;
  } catch {
    return null;
  }
}
/** Sets state.can from a plan; true when it changed. */
export function setCan(p: PlanInfo): boolean {
  const next = canOf(p);
  const same = next.aliases === state.can.aliases && next.files === state.can.files && next.free === state.can.free;
  state.can = next;
  try {
    localStorage.setItem(canSlot(state.email), JSON.stringify(next));
  } catch {}
  return !same;
}

/**
 * #5430: the plan answer of the account signed in, asked once per sign-in and shared by whoever needs it
 * (resume() asks it fresh; the hosted edition's screens wait on the same request instead of a second one).
 */
let planAsk: { id: string | null; p: Promise<PlanInfo | null> } | null = null;
export function planOnce(fresh = false): Promise<PlanInfo | null> {
  if (fresh || !planAsk || planAsk.id !== client.accountId) {
    const p = client.planInfo().then(
      (r) => {
        rememberHosted(!!r?.cloud);
        return r;
      },
      () => null,
    );
    planAsk = { id: client.accountId, p };
  }
  return planAsk.p;
}
const HOSTED = "cap.hosted";
function rememberHosted(on: boolean) {
  try {
    localStorage.setItem(HOSTED, on ? "1" : "0");
  } catch {}
}
/**
 * #5430: whether this server is the hosted service (its plan answer says cloud). This repository builds the
 * hosted edition of the page, and the same build is run against an open-edition server (apps/web/test/e2e.mjs,
 * anyone serving this repository): there the hosted-only endpoints (/api/forms, /api/oauth/mcp/apps) are not
 * found, and asking them anyway gives a 404 in the console. Where this device already saw the hosted answer it
 * says so at once (no wait added to the list after unlock, #4814); otherwise it waits for the plan answer.
 */
export async function hostedServer(): Promise<boolean> {
  let seen: string | null = null;
  try {
    seen = localStorage.getItem(HOSTED);
  } catch {}
  if (seen === "1") {
    void planOnce();
    return true;
  }
  return (await planOnce())?.cloud === true;
}

/** Device keys (v0.22) kept in this browser, per account email: sealed in IndexedDB under a non-extractable key (監査 T-24, dkstore.ts). */
export const browserDeviceKeys: DeviceKeyStore = sealedDeviceKeys;
/**
 * 監査 T-37 / T-38: in the Android app the device key lives in the app (Keystore, fingerprint or PIN), in the
 * iOS app in the Keychain (Face ID or passcode, this phone only); never in the web view's storage. A key the
 * iOS web view kept before (browserDeviceKeys) moves into the Keychain on the first read.
 */
// The app's store comes from the edition (the hosted apps): main.ts hands it over with useAppDeviceKeys
// before anything runs. This file does not import the edition: the edition's modules import the screens,
// which read this file's state as they load. The store is made right there, not at first use: the Android
// store moves keys an older app left in localStorage as it is made, and after a reload nothing may read a
// device key until the owner unlocks with one (#1802).
let chosenKeys: DeviceKeyStore | null = null;
let appKeys: ((before: DeviceKeyStore) => DeviceKeyStore | null) | null = null;
export function useAppDeviceKeys(f: ((before: DeviceKeyStore) => DeviceKeyStore | null) | undefined) {
  appKeys = f ?? null;
  chosenKeys = null;
  keyStore();
}
const keyStore = (): DeviceKeyStore => (chosenKeys ??= appKeys?.(browserDeviceKeys) ?? browserDeviceKeys);
export const deviceKeys: DeviceKeyStore = {
  get: (email) => keyStore().get(email),
  set: (email, key) => keyStore().set(email, key),
  remove: (email) => keyStore().remove(email),
};
client.deviceKeys = deviceKeys;
// #5584: this device's sign-in key in the operator's own app (Android Keystore); null in a browser. Handed over
// by main.ts like the device key store above.
let appLogin: (() => LoginDevice | null) | null = null;
export function useAppLoginDevice(f: (() => LoginDevice | null) | undefined) {
  appLogin = f ?? null;
}
export const loginDevice = (): LoginDevice | null => appLogin?.() ?? null;
// 監査 T-10: the manifest seqs this browser verified survive a reload
client.manifestSeqs = browserManifestSeqs;
/** Decrypted items, keyed by itemKey() = "<vault id>/<item id>". */
export const items = new Map<string, VaultItem>();
/** v0.29: items in the trash (body kept for restoring), keyed like items. */
export const trash = new Map<string, VaultItem>();
