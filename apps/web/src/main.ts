// CAP SECURITY web vault. All crypto happens here, in the browser, through
// packages/core. The server only ever receives ciphertext, AK and the session
// token. Keys and decrypted items live in memory and are dropped on lock. #5169: a
// reload or a restart reopens the vault from the session kept on this device under a
// non-extractable key (src/ui/quick.ts; not for key-only accounts), until it is locked. The opt-in offline copy (v0.17, src/offline.ts) keeps
// ciphertext only, as the server holds it.
// The screens are in src/ui/, one file per part; this file starts the app.

import { startI18n } from "./i18n/index.ts";
import { syncRollbackBand } from "./ui/rollback.ts";
import { edition } from "./edition.ts";
import { loadSnapshot } from "./offline.ts";
import { client, linkInvite, ssoReturn, state, useAppDeviceKeys, useAppLoginDevice } from "./ui/state.ts";
import { ApiError, type QuickState } from "@cap/core";
import { isArmed, lockVault } from "./ui/autolock.ts";
import { renderOffline } from "./ui/offline.ts";
import { afterUnlock, registerServiceWorker } from "./ui/install.ts";
import { timedOpen } from "./ui/timing.ts";
import { showNewerApp, watchVersion } from "./ui/version.ts";
import { newerFrom, newerToShow } from "./ui/buildcmp.ts";
import { forcedLock, keeper } from "./ui/quick.ts";
import { authShown, refreshAuth, renderAuth, renderLocked, renderSsoCode, resume } from "./ui/screens.ts";
import { applyHealth, applyRemembered, authLook, type HealthAnswer, healthSettled, rememberHealth } from "./ui/health.ts";
import { renderApprove } from "./ui/seckeys.ts";
import { copy } from "./ui/pwcheck.ts";
import { installReauth } from "./ui/reauth.ts";
import { browserCheck, renderUnsupported, warnWeak } from "./ui/unsupported.ts";
import { renderUpdateRequired, type UpdateNeeded, updateFrom } from "./ui/update.ts";
// the Android app's autofill picker (/fill, 監査 T-37): a screen only where the app gives the page its bridge
import "./ui/appfill.ts";
// #1660: the Android app as the phone's passkey provider (/passkey): likewise only where the app gives its bridge
import "./ui/apppasskey.ts";
// #2187: "save this login?" after a sign-in in another app or a browser (/save): likewise only where the app gives its bridge
import "./ui/appsave.ts";

const SSO_ERRORS: Record<string, string> = {
  expired: "The company sign-in took too long or was already used. Try again.",
  denied: "The company sign-in was cancelled.",
  provider: "Your company's sign-in service did not confirm your account. Try again, or ask your administrator.",
};

// ---------- start ----------

// #2536: in the desktop app, each start-up step goes to its passkey.log with the time since the load began (no data)
const mark = (step: string) => (globalThis as { capDesktop?: { mark?: (s: string) => void } }).capDesktop?.mark?.(step);
mark("app.js");
// #2536: a step of the first screen that reads this device's storage (IndexedDB) and never answers (the PC going into
// standby) would leave "Loading…" for good: after a few seconds it counts as "nothing kept here"
// (a kept session that opens after it was given up is closed again: the screen already asks for the password)
const within = <T>(p: Promise<T>, ms: number, none: T, step: string, late?: (v: T) => void): Promise<T> =>
  new Promise<T>((done) => {
    const t = setTimeout(() => {
      mark(step + " timeout");
      done(none);
      if (late) p.then(late, () => {});
    }, ms);
    p.then(
      (v) => (clearTimeout(t), done(v)),
      () => (clearTimeout(t), done(none)),
    );
  });

// where the device key is kept in the operator's own apps (Keystore, Keychain), before anything asks for it
useAppDeviceKeys(edition.deviceKeys ? (before) => edition.deviceKeys!(before) : undefined);
useAppLoginDevice(edition.loginDevice ? () => edition.loginDevice!() : undefined);

// v0.34: in the desktop app (apps/desktop adds CAPSecurityDesktop/<version> to its user agent) the
// screens fill the window like other software instead of a centred page column (style.css html.desktop).
if (/CAPSecurityDesktop\//.test(navigator.userAgent)) document.documentElement.classList.add("desktop");

// the operator's site bar (the hosted edition only), above <main>, so no screen redraws it
const bar = document.documentElement.classList.contains("desktop") ? null : edition.siteBar?.();
if (bar) document.body.prepend(bar);
// the legal pages, after <main> (the desktop app shows them on the plan screen only)
const legal = document.documentElement.classList.contains("desktop") ? null : edition.legalBar?.();
if (legal) document.getElementById("app")?.after(legal);

startI18n();

addEventListener("pagehide", () => client.lock());
// 監査 T-10: an action failed on a rollback (dom.ts explain): the band at the top
document.addEventListener("cap-rollback", (ev) => syncRollbackBand((ev as CustomEvent).detail ?? true));
// A page restored from the back/forward cache still has decrypted text in its DOM: load the page
// again (it reopens from the session kept on this device), or lock it.
addEventListener("pageshow", (e) => {
  if (!e.persisted || !isArmed()) return;
  if (keeper.keepsOpen()) {
    document.getElementById("app")?.replaceChildren();
    location.reload();
  } else lockVault();
});

registerServiceWorker();
// #3366: a tab left open learns of a new build (a band; never a reload on its own)
watchVersion();
installReauth();
let reachable = false;
let updateNeeded: UpdateNeeded | null = null;
// #2531: with no time limit, a request that never comes back (the desktop app after a day of sleeps and network
// changes) left the window on "Loading…" for good: after 10 s it counts as no connection.
const HEALTH_MS = 10_000;
const healthStop = new AbortController();
const healthTimer = setTimeout(() => healthStop.abort(), HEALTH_MS);
const health: Promise<void> = fetch("/api/health", { signal: healthStop.signal })
  .then((r) => r.json() as Promise<HealthAnswer>)
  .then((r) => {
    reachable = true;
    mark("health ok");
    updateNeeded = updateFrom(r.update);
    // #3367: an app older than the newest one people can get: one line at the bottom (unless it is too old to serve)
    // #5782: not in the Microsoft Store package (the Store brings its own versions)
    const newer = updateNeeded ? null : newerToShow(newerFrom((r as { newer?: unknown }).newer), (globalThis as { capDesktop?: { store?: unknown } }).capDesktop);
    if (newer) showNewerApp(newer);
    applyHealth(r);
    rememberHealth(r);
  })
  .catch(() => {})
  .then(() => {
    clearTimeout(healthTimer);
    mark(reachable ? "health done" : "health failed");
    healthSettled();
  });

// #3349: the first screen used to wait for the answer above (0.3 to 0.7 s, up to 10 s). Now the sign-in screen is
// drawn at once, with the server's settings as this device saw them last, and the answer is put in when it comes:
// an app too old for the server gets the update page, no connection with an offline copy gets the offline screen,
// other settings draw the sign-in screen anew (what was typed stays). Sending waits for the answer (screens.ts).
// The starts that need the answer first wait for it as before: a sign-in to approve, the way back from the
// company's sign-in, a session kept on this device (it opens the vault, with no sign-in screen in between), and a
// browser without a connection.
void (async () => {
  const approve = /^#approve=([A-Za-z0-9_-]{43})$/.exec(location.hash);
  // (a browser that says it is offline gets its answer, a failure, at once: nothing to gain, and the offline screen comes first)
  const early = !approve && !ssoReturn && !keeper.mayHave() && navigator.onLine !== false;
  // docs/BROWSER.md: missing required features stop here; missing protections open with a warning band
  const browser = await browserCheck();
  mark("browser checked");
  let look = "";
  if (early && !browser.missing.length) {
    applyRemembered();
    look = authLook();
    warnWeak(browser.weak);
    mark("auth");
    renderAuth(linkInvite && state.signup !== "closed" ? "register" : "signin");
  }
  // #3652: a reload while signed in (a session kept on this device) used to wait for the answer above, then open the
  // kept session, then ask for the vault list: two round trips in a row before the sync. Now the kept session is
  // opened and the vault list asked for while the answer is on its way. Nothing is drawn and nothing is sent
  // (afterUnlock: the offline changes, the sync) until the answer says this app may open the vault: an app too old
  // for the server, or no connection, drops the keys again here (the kept copy stays for the next load, as before).
  // #5169: "passcode" = the vault was locked on this device and four digits open it (the lock screen, below).
  // "ended" = the server no longer knows the kept session; "failed" = it did not answer (the kept session stays).
  const keptFirst = !early && !approve && !ssoReturn && !linkInvite && !browser.missing.length && keeper.mayHave() && navigator.onLine !== false;
  const kept: Promise<QuickState | "failed" | "ended"> | null = keptFirst
    ? within<QuickState>(keeper.restore(forcedLock), 5000, "none", "kept", (st) => st === "open" && client.lock()).then(async (st) => {
        if (st !== "open") return st;
        mark("kept restored");
        try {
          // the kept copy may hold a shared vault key that was rotated since (a member or service account taken away)
          await timedOpen("kept", () => client.reloadVaults());
          return "open";
        } catch (e) {
          return e instanceof ApiError && e.status === 401 ? "ended" : "failed";
        }
      })
    : null;
  await health;
  const keptState = kept ? await kept : "none";
  if (keptState !== "none" && keptState !== "passcode" && (updateNeeded || !reachable)) client.lock();
  if (!early) document.title = state.appName;
  // MASVS-CODE-2 (#1518): an app older than the server serves does not open the vault
  if (updateNeeded) return renderUpdateRequired(updateNeeded);
  if (browser.missing.length) return renderUnsupported(browser.missing);
  if (early) {
    // no connection and an offline copy on this device: offer it (unless the person already went on to another screen)
    if (!reachable && !linkInvite && authShown() && (await within(loadSnapshot(), 5000, null, "snapshot")) && authShown()) {
      mark("offline copy");
      return renderOffline("No connection to the server. You can open the offline copy kept on this device.");
    }
    // the server's settings differ from what the screen was drawn with
    const redrawn = authLook() !== look && refreshAuth();
    mark(redrawn ? "auth redrawn" : "auth kept");
    return;
  }
  warnWeak(browser.weak);
  // a sign-in from the command line or the extension, waiting for the security key
  if (approve) return void renderApprove(approve[1]!);
  // no connection and an offline copy on this device: offer it first
  if (!reachable && !linkInvite && (await within(loadSnapshot(), 5000, null, "snapshot"))) {
    mark("offline copy");
    return renderOffline("No connection to the server. You can open the offline copy kept on this device.");
  }
  if (ssoReturn?.kind === "sso-code") return renderSsoCode(ssoReturn.value);
  if (ssoReturn?.kind === "sso-error") return renderAuth("signin", SSO_ERRORS[ssoReturn.value] ?? SSO_ERRORS.provider!);
  if (ssoReturn?.kind === "sso") {
    try {
      state.email = await client.ssoTicketEmail(ssoReturn.value);
      state.ssoTicket = ssoReturn.value;
      return renderAuth("signin", "Your company account was confirmed. Enter your master password to unlock. New here? Create your account below.");
    } catch {
      return renderAuth("signin", SSO_ERRORS.expired!);
    }
  }
  // locked on this device with a passcode: the lock screen asks for the four digits
  if (keptState === "passcode") {
    mark("passcode");
    return renderLocked();
  }
  // kept on this device and not locked: the vault opens again without signing in (opened above, #3652)
  if (reachable && keptState !== "none") {
    let ended = keptState === "ended";
    try {
      if (keptState !== "open") throw new Error("kept vaults");
      await afterUnlock();
      mark("resume");
      return resume();
    } catch (e) {
      ended ||= e instanceof ApiError && e.status === 401;
      client.lock();
      client.token = null;
      // the session ended: nothing is left to keep. The server did not answer: the next start tries again
      if (ended) await keeper.forget();
    }
  }
  mark("auth");
  renderAuth(linkInvite && state.signup !== "closed" ? "register" : "signin");
})();
