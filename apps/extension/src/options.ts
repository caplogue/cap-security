// Options: the instance URL and the email address. Stored in
// storage.local; nothing secret is entered or kept here. Saving asks the
// browser for access to that one instance origin (optional host permission).
import { checkServerUrl } from "@cap/core";
import { ext } from "./ext.ts";
import { addPasskeySite, normalizePasskeyHost, passkeyOrigin, passkeySites, removePasskeySite } from "./passkey-setup.ts";
import { hostPattern } from "./site.ts";
import { checkInstance } from "./instance-check.ts";
import { LOCK_AFTER_CHOICES, LOCK_AFTER_KEY, lockAfterOf } from "./config.ts";
import { AUTOFILL_KEY, autofillSetting, INLINE_KEY, INLINE_ORIGINS, SAVE_KEY, grantedInlineOrigins, inlineSetting, requestInline, saveSetting } from "./inline-setup.ts";
import { AI_SITES, aiguardSetting, grantedAiOrigins, requestAiGuard, turnOffAiGuard } from "./aiguard.ts";
import { RELEASE_ORIGINS } from "./integrity.ts";
import { startI18n } from "./i18n.ts";
import { recentTimings, TIMING_KEY } from "./timing.ts";

/** Set by scripts/build.mjs from CAP_DEFAULT_SERVER (absent when the source runs unbundled, as in the tests). */
declare const __CAP_DEFAULT_SERVER__: string | undefined;
/**
 * Prefilled instance. The source carries no operator's address: a store build gets its vault from
 * CAP_DEFAULT_SERVER at build time (release.yml: the repository variable), the open build keeps the
 * placeholder. Self-hosted users replace it.
 */
export const DEFAULT_SERVER: string = typeof __CAP_DEFAULT_SERVER__ === "string" ? __CAP_DEFAULT_SERVER__ : "https://vault.example.com";

startI18n(document.getElementById("lang-slot") ?? undefined);

const form = document.getElementById("settings") as HTMLFormElement;
const server = form.elements.namedItem("server") as HTMLInputElement;
const email = form.elements.namedItem("email") as HTMLInputElement;
const msg = document.getElementById("msg")!;

void ext.storage.local.get(["server", "email"]).then((s) => {
  server.value = typeof s.server === "string" && s.server ? s.server : DEFAULT_SERVER;
  if (typeof s.email === "string") email.value = s.email;
});

form.addEventListener("submit", (e) => {
  e.preventDefault();
  msg.textContent = "";
  let url: string;
  try {
    url = checkServerUrl(server.value.trim());
  } catch (err) {
    msg.textContent = err instanceof Error ? err.message : String(err);
    return;
  }
  const mail = email.value.trim();
  if (!mail.includes("@")) {
    msg.textContent = "enter the email address of your account";
    return;
  }
  // permissions.request must run in the click's user gesture: no await before it.
  void ext.permissions.request({ origins: [hostPattern(url)] }).then(async (granted) => {
    if (!granted) {
      msg.textContent = "the extension needs access to the instance to sign in";
      return;
    }
    // #3371 (G-3): ask the address before keeping it, so a wrong URL shows here and not at the first unlock
    msg.textContent = "Checking the server…";
    const why = await checkInstance(url);
    if (why) {
      msg.textContent = why;
      server.focus();
      return;
    }
    await ext.storage.local.set({ server: url, email: mail });
    msg.textContent = "Saved. Open the toolbar button to unlock.";
  });
});


// #3371 (G-2): "Use another account" on the locked popup opens this page at the email
if (location.hash === "#account") {
  history.replaceState(null, "", location.pathname);
  setTimeout(() => {
    email.focus();
    email.select();
  }, 0);
}

// ---------- 監査 T-13: the latest signed releases from GitHub ----------
const cc = document.getElementById("codecheck") as HTMLInputElement;
const ccMsg = document.getElementById("cc-msg")!;
void ext.permissions.contains({ origins: RELEASE_ORIGINS }).then((on) => (cc.checked = on));
cc.addEventListener("change", () => {
  ccMsg.textContent = "";
  // in the click's user gesture: no await before it
  const p = cc.checked ? ext.permissions.request({ origins: RELEASE_ORIGINS }) : ext.permissions.remove({ origins: RELEASE_ORIGINS });
  void p.then((ok) => {
    if (cc.checked && !ok) {
      cc.checked = false;
      ccMsg.textContent = "not allowed: only the releases inside the extension are used";
    }
  });
});

// ---------- #2176: the icon in login fields (default on) ----------
const inl = document.getElementById("inline") as HTMLInputElement;
const inlAllow = document.getElementById("inline-allow") as HTMLButtonElement;
const inlMsg = document.getElementById("inline-msg")!;

// #2205: the recommended-setting card on top (opened right after install), shown while the icon is on but not granted
const rec = document.getElementById("recommended")!;
const recMsg = document.getElementById("recommended-msg")!;
document.getElementById("recommended-on")!.addEventListener("click", () => {
  recMsg.textContent = "";
  void requestInline().then((ok) => {
    if (!ok) recMsg.textContent = "Not allowed. You can turn it on later from the toolbar button or below.";
    return Promise.all([showInline(), showAskSave()]);
  });
});

async function showInline() {
  const on = await inlineSetting();
  const granted = (await grantedInlineOrigins()).includes(INLINE_ORIGINS[0]);
  rec.hidden = !on || granted;
  inl.checked = on;
  inlAllow.hidden = !on || granted;
  inlMsg.textContent = !on ? "" : granted ? "The icon is on. Reload open tabs to see it there." : "Not shown yet: the browser has not allowed access to websites.";
}
void showInline();

/** In the click's user gesture: no await before the request. */
function allowInline() {
  void ext.permissions.request({ origins: [...INLINE_ORIGINS] }).then(() => showInline());
}
inl.addEventListener("change", () => {
  inlMsg.textContent = "";
  if (inl.checked) allowInline();
  void ext.storage.local.set({ [INLINE_KEY]: inl.checked }).then(() => showInline());
});
inlAllow.addEventListener("click", allowInline);

// ---------- #5169: automatic fill, and the time until the vault locks ----------
const auto = document.getElementById("autofill") as HTMLInputElement;
void autofillSetting().then((on) => (auto.checked = on));
auto.addEventListener("change", () => void ext.storage.local.set({ [AUTOFILL_KEY]: auto.checked }));

const lockSel = document.getElementById("lock-after") as HTMLSelectElement;
const lockLabel = (m: number) => (m === 0 ? "Never" : m < 60 ? `${m} minutes` : m === 60 ? "1 hour" : `${m / 60} hours`);
for (const m of LOCK_AFTER_CHOICES) {
  const o = document.createElement("option");
  o.value = String(m);
  o.textContent = lockLabel(m);
  lockSel.append(o);
}
void ext.storage.local.get([LOCK_AFTER_KEY]).then((s) => (lockSel.value = String(lockAfterOf(s[LOCK_AFTER_KEY]))));
lockSel.addEventListener("change", () => void ext.storage.local.set({ [LOCK_AFTER_KEY]: Number(lockSel.value) }));

// ---------- #2175: offer to save after a sign-in (default on) ----------
const ask = document.getElementById("asksave") as HTMLInputElement;
const askAllow = document.getElementById("asksave-allow") as HTMLButtonElement;
const askMsg = document.getElementById("asksave-msg")!;

async function showAskSave() {
  const on = await saveSetting();
  const granted = (await grantedInlineOrigins()).includes(INLINE_ORIGINS[0]);
  ask.checked = on;
  askAllow.hidden = !on || granted;
  askMsg.textContent = !on ? "" : granted ? "On. Reload open tabs to use it there." : "Not working yet: the browser has not allowed access to websites.";
}
void showAskSave();

function allowAskSave() {
  void ext.permissions.request({ origins: [...INLINE_ORIGINS] }).then(() => Promise.all([showAskSave(), showInline()]));
}
ask.addEventListener("change", () => {
  askMsg.textContent = "";
  if (ask.checked) allowAskSave();
  void ext.storage.local.set({ [SAVE_KEY]: ask.checked }).then(() => showAskSave());
});
askAllow.addEventListener("click", allowAskSave);

// ---------- #2905: AI guard (default off) ----------
const aig = document.getElementById("aiguard") as HTMLInputElement;
const aigMsg = document.getElementById("aiguard-msg")!;
document.getElementById("aiguard-sites")!.textContent = AI_SITES.map((s) => s.name).join(", ");

async function showAiGuard() {
  const on = await aiguardSetting();
  const granted = (await grantedAiOrigins()).length;
  aig.checked = on && granted > 0;
  aigMsg.textContent = !on ? "" : granted ? "On. Reload open tabs of these sites to use it there." : "Off: the browser has not allowed access to the AI sites.";
}
void showAiGuard();

aig.addEventListener("change", () => {
  aigMsg.textContent = "";
  if (aig.checked) {
    // in the click's user gesture: no await before the request
    void requestAiGuard().then((ok) => {
      void showAiGuard().then(() => {
        if (!ok) aigMsg.textContent = "Not allowed: no page is watched.";
      });
    });
  } else void turnOffAiGuard().then(showAiGuard);
});

// ---------- site passkeys (監査 T-35: one site at a time) ----------
const pkForm = document.getElementById("pk-add") as HTMLFormElement;
const pkHost = document.getElementById("pk-host") as HTMLInputElement;
const pkList = document.getElementById("pk-sites")!;
const pkMsg = document.getElementById("pk-msg")!;

function renderSites(hosts: string[]) {
  pkList.replaceChildren(
    ...hosts.map((h) => {
      const li = document.createElement("li");
      const name = document.createElement("span");
      name.textContent = h;
      const rm = document.createElement("button");
      rm.type = "button";
      rm.className = "ghost";
      rm.textContent = "Remove";
      rm.setAttribute("aria-label", `Remove ${h}`);
      rm.addEventListener("click", () => {
        pkMsg.textContent = "";
        void removePasskeySite(h).then((list) => {
          renderSites(list);
          pkMsg.textContent = `Passkeys turned off on ${h}. Site access can also be removed in the browser's extension settings.`;
        });
      });
      li.append(name, rm);
      return li;
    }),
  );
  if (!hosts.length) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "No sites yet: passkeys are off.";
    pkList.append(li);
  }
}
void passkeySites().then(renderSites);

pkForm.addEventListener("submit", (e) => {
  e.preventDefault();
  pkMsg.textContent = "";
  const host = normalizePasskeyHost(pkHost.value);
  if (!host) {
    pkMsg.textContent = "Enter one website's address, like login.example.com (https only, no * or IP address).";
    return;
  }
  // in the submit's user gesture: no await before it
  void ext.permissions.request({ origins: [passkeyOrigin(host)] }).then(async (granted) => {
    if (!granted) {
      pkMsg.textContent = `Passkeys need access to ${host}.`;
      return;
    }
    try {
      renderSites(await addPasskeySite(host));
    } catch (err) {
      pkMsg.textContent = err instanceof Error ? err.message : String(err);
      return;
    }
    pkHost.value = "";
    pkMsg.textContent = `Passkeys turned on for ${host}. Reload its open tabs to use them there.`;
  });
});

// #3355: the last unlocks' times (kept by the background in storage.local, never sent)
const timingsPre = document.getElementById("timings")!;
const timingsNone = document.getElementById("timings-none")!;
const timingsClear = document.getElementById("timings-clear") as HTMLButtonElement;
async function showTimings() {
  const lines = await recentTimings(ext.storage.local);
  timingsPre.textContent = lines.join("\n");
  timingsPre.hidden = lines.length === 0;
  timingsNone.hidden = lines.length > 0;
  timingsClear.hidden = lines.length === 0;
}
timingsClear.addEventListener("click", () => void ext.storage.local.remove(TIMING_KEY).then(showTimings));
void showTimings();
