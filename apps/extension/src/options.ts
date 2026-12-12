// Options: the instance URL and the email address. Stored in
// storage.local; nothing secret is entered or kept here. Saving asks the
// browser for access to that one instance origin (optional host permission).
import { checkServerUrl } from "@cap/core";
import { ext } from "./ext.ts";
import { addPasskeySite, normalizePasskeyHost, passkeyOrigin, passkeySites, removePasskeySite } from "./passkey-setup.ts";
import { hostPattern } from "./site.ts";
import { RELEASE_ORIGINS } from "./integrity.ts";
import { startI18n } from "./i18n.ts";

/** Prefilled instance: the vault run by CAP SECURITY. Self-hosted users replace it. */
export const DEFAULT_SERVER = "https://vault.example.com";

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
    await ext.storage.local.set({ server: url, email: mail });
    msg.textContent = "Saved. Open the toolbar button to unlock.";
  });
});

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
