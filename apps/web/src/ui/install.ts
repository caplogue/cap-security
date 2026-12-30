// ---------- installable app (v0.17): a service worker keeps the page for offline use ----------

import { ApiError, PinWrapRefused } from "@cap/core";
import { pinWraps } from "./dkstore.ts";
import { sendWaiting } from "./offline.ts";
import { loadEmailStatus } from "./emailcheck.ts";
import { getPasskey, pinlessOffered } from "../webauthn.ts";
import { client, rememberedEmail, state } from "./state.ts";
import { armAutoLock, disarmAutoLock, load, lockVault } from "./autolock.ts";
import { renderList, resume, renderLocked } from "./screens.ts";
import { keyPullOff, unlockedWith } from "./keypull.ts";
import { startApprovals } from "./approvals.ts";
import { dropTiming, finishTiming, timedOpen } from "./timing.ts";
import { keeper, tellTabs } from "./quick.ts";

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
    if (st) {
      state.keyOnly = st.keyOnly;
      // #5169: now that the account is known: its lock time (a key-only account keeps its 15 minutes), and the open
      // session is kept on this device so a reload or a restart finds the vault open (key-only: nothing is kept)
      armAutoLock();
      void keeper
        .account(st.keyOnly)
        .then(() => keeper.keepsOpen() && tellTabs("open"))
        .catch(() => {});
    }
    // #3355: the list is ready: this unlock's steps are kept on this device (and in the Windows app's passkey.log)
    finishTiming();
  } catch (e) {
    dropTiming();
    disarmAutoLock();
    client.lock();
    throw e;
  }
  // #1811 (PQ_SHARING.md §3.4): this account's post-quantum key goes into the roster of its shared vaults
  // and is offered to the accounts that named it a trusted contact. In the background: a failure only
  // means it is tried again at the next unlock.
  // #3353 (P7): a shared vault due a rotation (a loan of it ended) is rotated now that the list is up, then the
  // keys are upgraded; in the background, as before a failure only means it is tried at the next unlock
  if (!client.isOffline) void client.rotateDue().then(upgradeKeysQuietly);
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

/**
 * #3506: a device holding a wrap for "security key PIN not required" first asks for a touch without the PIN.
 * false when it cannot (no wrap, the iOS app, the key or the server refused): the caller asks with the PIN.
 * A wrap the server no longer honours (setting back to required, device removed) is dropped here.
 */
async function pinlessSignIn(em: string): Promise<{ authenticatorAttachment?: unknown } | null> {
  if (!pinlessOffered()) return null;
  const w = await pinWraps.get(em).catch(() => null);
  if (!w) return null;
  try {
    const ch = await client.passkeyLoginOptions(em, { pinless: true });
    const { credential } = await getPasskey(ch, { pinless: true });
    await timedOpen("passkey", () => client.loginWithPinWrap(ch.challenge_id, credential, w));
    return credential;
  } catch (e) {
    dropTiming();
    if (e instanceof PinWrapRefused || (e instanceof ApiError && e.status === 401)) await pinWraps.remove(em).catch(() => undefined);
    return null;
  }
}

/** Passkey sign-in. Unlocks the vault when the authenticator gives a PRF output; otherwise falls back to the password. */
export async function passkeySignIn(em: string) {
  const quick = await pinlessSignIn(em);
  if (quick) {
    state.email = em;
    await afterUnlock();
    unlockedWith(quick.authenticatorAttachment);
    return resume();
  }
  const ch = await client.passkeyLoginOptions(em);
  const { credential, prf } = await getPasskey(ch);
  // #3355: timed from the passkey's answer (the person's touch is not part of it)
  // #3506: asks the server for this device's wrap, made only when the account has "PIN not required" on
  const unlocked = await timedOpen("passkey", () => client.loginWithPasskey(ch.challenge_id, credential, prf, { offerPinWrap: pinlessOffered() }));
  prf?.fill(0);
  state.email = em;
  if (!unlocked) {
    dropTiming();
    return renderLocked(NO_PRF);
  }
  const made = client.takePinWrap();
  if (made) await pinWraps.set(em, made).catch(() => undefined);
  await afterUnlock();
  // #1658: opened with a removable key (YubiKey over USB): the desktop app locks when it is pulled out
  unlockedWith(credential.authenticatorAttachment);
  resume();
}
