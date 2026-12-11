// ---------- state ----------

import { CapClient, type DeviceKeyStore, itemKey, type PlanInfo, type SyncCursors, type VaultItem } from "@cap/core";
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
  /** this server checks new addresses; emailUnverified = the signed-in account has not yet */
  emailVerify: false,
  emailUnverified: false,
  cursors: {} as SyncCursors,
  query: "",
};
export const client = new CapClient(location.origin);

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

const dkSlot = (email: string) => `cap.dk:${email.trim().toLowerCase()}`;
/** Device keys (v0.22) kept in this browser, per account email. */
export const browserDeviceKeys: DeviceKeyStore = {
  get: (email) => localStorage.getItem(dkSlot(email)),
  set: (email, key) => localStorage.setItem(dkSlot(email), key),
  remove: (email) => localStorage.removeItem(dkSlot(email)),
};
client.deviceKeys = browserDeviceKeys;
// 監査 T-10: the manifest seqs this browser verified survive a reload
client.manifestSeqs = browserManifestSeqs;
/** Decrypted items, keyed by itemKey() = "<vault id>/<item id>". */
export const items = new Map<string, VaultItem>();
/** v0.29: items in the trash (body kept for restoring), keyed like items. */
export const trash = new Map<string, VaultItem>();
