// ---------- installable app (v0.17): a service worker keeps the page for offline use ----------

import { ApiError } from "@cap/core";
import { sendWaiting } from "./offline.ts";
import { loadEmailStatus } from "./emailcheck.ts";
import { getPasskey } from "../webauthn.ts";
import { client, rememberedEmail, state } from "./state.ts";
import { armAutoLock, disarmAutoLock, load, lockVault } from "./autolock.ts";
import { renderList, resume, renderLocked } from "./screens.ts";
import { keyPullOff, unlockedWith } from "./keypull.ts";
import { startApprovals } from "./approvals.ts";

export function registerServiceWorker() {
  if (!("serviceWorker" in navigator)) return;
  // the desktop, Android and iOS apps carry the vault's code inside themselves and refuse /sw.js (apps/desktop, apps/android, apps/ios)
  if (/CAPSecurity(Desktop|Android|iOS)\//.test(navigator.userAgent)) return;
  // Trusted Types (CSP require-trusted-types-for): this policy allows exactly one script URL.
  const tt = (globalThis as { trustedTypes?: { createPolicy(n: string, p: { createScriptURL(u: string): string }): { createScriptURL(u: string): unknown } } }).trustedTypes;
  const swUrl = tt
    ? tt.createPolicy("cap-sw", {
        createScriptURL: (u: string) => {
          if (u !== "/sw.js") throw new TypeError("blocked script URL");
          return u;
        },
      }).createScriptURL("/sw.js")
    : "/sw.js";
  navigator.serviceWorker.register(swUrl as string, { scope: "/", updateViaCache: "none" }).catch(() => {});
}

export async function afterUnlock() {
  // The keys are in memory from here on: the timer runs even if the first sync fails.
  armAutoLock();
  // #1658: only a security-key unlock (passkeySignIn) arms the desktop app's pull-out lock
  keyPullOff();
  rememberedEmail.set(state.email);
  try {
    // #2462: the account's status (address proven, key-only) in one call, asked alongside the sync instead
    // of two calls after it
    const status = client.isOffline ? null : client.accountStatus().catch(() => null);
    // changes made in this account's offline copy go first (v0.23)
    await sendWaiting();
    await load(true);
    await loadEmailStatus(status ?? undefined);
    // #1657: the lock screen of a key-only account offers only the key
    const st = await status;
    if (st) state.keyOnly = st.keyOnly;
  } catch (e) {
    disarmAutoLock();
    client.lock();
    throw e;
  }
  // #1811 (PQ_SHARING.md §3.4): this account's post-quantum key goes into the roster of its shared vaults
  // and is offered to the accounts that named it a trusted contact. In the background: a failure only
  // means it is tried again at the next unlock.
  if (!client.isOffline) void upgradeKeysQuietly();
  // #2697: a computer's cap-mcp may ask this device to approve an unlock or a copy
  if (!client.isOffline) startApprovals();
}

/** #1811: own X-Wing key into the shared vaults' rosters and offered to grantors; never stops the screen. */
export async function upgradeKeysQuietly(): Promise<void> {
  try {
    await client.upgradeMyRosterKeys();
  } catch {
    /* next time */
  }
  try {
    await client.offerEmergencyUpgrades();
  } catch {
    /* next time */
  }
}

export const refresh = () => load(false);

/** Any call that fails with 401 means the session is gone: back to sign-in. */
export async function guarded<T>(f: () => Promise<T>): Promise<T | undefined> {
  try {
    return await f();
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      client.token = null;
      lockVault("Your session ended. Sign in again.");
      return undefined;
    }
    throw e;
  }
}

const NO_PRF =
  "This passkey signed you in, but it cannot unlock the vault on this device (the authenticator does not support PRF). Enter your master password.";

/** Passkey sign-in. Unlocks the vault when the authenticator gives a PRF output; otherwise falls back to the password. */
export async function passkeySignIn(em: string) {
  const ch = await client.passkeyLoginOptions(em);
  const { credential, prf } = await getPasskey(ch);
  const unlocked = await client.loginWithPasskey(ch.challenge_id, credential, prf);
  prf?.fill(0);
  state.email = em;
  if (!unlocked) return renderLocked(NO_PRF);
  await afterUnlock();
  // #1658: opened with a removable key (YubiKey over USB): the desktop app locks when it is pulled out
  unlockedWith(credential.authenticatorAttachment);
  resume();
}
