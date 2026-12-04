// CAP SECURITY web vault. All crypto happens here, in the browser, through
// packages/core. The server only ever receives ciphertext, AK and the session
// token. Keys and decrypted items live in memory only (never in storage) and
// are dropped on lock. The opt-in offline copy (v0.17, src/offline.ts) keeps
// ciphertext only, as the server holds it.
// The screens are in src/ui/, one file per part; this file starts the app.

import { startI18n } from "./i18n/index.ts";
import { edition } from "./edition.ts";
import { loadSnapshot } from "./offline.ts";
import { client, linkInvite, ssoReturn, state } from "./ui/state.ts";
import { lockTimer, lockVault } from "./ui/autolock.ts";
import { renderOffline } from "./ui/offline.ts";
import { registerServiceWorker } from "./ui/install.ts";
import { renderAuth, renderSsoCode } from "./ui/screens.ts";
import { renderApprove } from "./ui/seckeys.ts";
import { copy } from "./ui/pwcheck.ts";
import { cryptoReady, renderUnsupported } from "./ui/unsupported.ts";

const SSO_ERRORS: Record<string, string> = {
  expired: "The company sign-in took too long or was already used. Try again.",
  denied: "The company sign-in was cancelled.",
  provider: "Your company's sign-in service did not confirm your account. Try again, or ask your administrator.",
};

// ---------- start ----------

// v0.34: in the desktop app (apps/desktop adds CAPSecurityDesktop/<version> to its user agent) the
// screens fill the window like other software instead of a centred page column (style.css html.desktop).
if (/CAPSecurityDesktop\//.test(navigator.userAgent)) document.documentElement.classList.add("desktop");

// the operator's site bar (the hosted edition only), above <main>, so no screen redraws it
const bar = document.documentElement.classList.contains("desktop") ? null : edition.siteBar?.();
if (bar) document.body.prepend(bar);

startI18n();

addEventListener("pagehide", () => client.lock());
// A page restored from the back/forward cache still has decrypted text in its DOM: replace it with the lock screen.
addEventListener("pageshow", (e) => {
  if (e.persisted && lockTimer !== undefined) lockVault();
});

registerServiceWorker();
let reachable = false;
fetch("/api/health")
  .then((r) => r.json() as Promise<{ name?: string; signup?: string; aliases?: boolean; turnstile?: boolean; email_verify?: boolean; sso?: { on?: boolean; required?: boolean } }>)
  .then((r) => {
    reachable = true;
    if (r.name) state.appName = r.name;
    state.aliasesOn = r.aliases === true;
    state.turnstile = r.turnstile === true;
    state.emailVerify = r.email_verify === true;
    if (r.signup === "open" || r.signup === "invite" || r.signup === "closed" || r.signup === "sso") state.signup = r.signup;
    state.sso = { on: r.sso?.on === true, required: r.sso?.required === true };
  })
  .catch(() => {})
  .finally(async () => {
    document.title = state.appName;
    if (!(await cryptoReady())) return renderUnsupported();
    // a sign-in from the command line or the extension, waiting for the security key
    const approve = /^#approve=([A-Za-z0-9_-]{43})$/.exec(location.hash);
    if (approve) return void renderApprove(approve[1]!);
    // no connection and an offline copy on this device: offer it first
    if (!reachable && !linkInvite && (await loadSnapshot())) return renderOffline("No connection to the server. You can open the offline copy kept on this device.");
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
    renderAuth(linkInvite && state.signup !== "closed" ? "register" : "signin");
  });
