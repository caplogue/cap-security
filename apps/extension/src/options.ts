// Options: the instance URL and the email address. Stored in
// storage.local; nothing secret is entered or kept here. Saving asks the
// browser for access to that one instance origin (optional host permission).
import { checkServerUrl } from "@cap/core";
import { ext } from "./ext.ts";
import { PASSKEY_ORIGINS, passkeysEnabled, syncPasskeyScripts } from "./passkey-setup.ts";
import { hostPattern } from "./site.ts";

const form = document.getElementById("settings") as HTMLFormElement;
const server = form.elements.namedItem("server") as HTMLInputElement;
const email = form.elements.namedItem("email") as HTMLInputElement;
const msg = document.getElementById("msg")!;

void ext.storage.local.get(["server", "email"]).then((s) => {
  if (typeof s.server === "string") server.value = s.server;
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

// ---------- site passkeys ----------
const pk = document.getElementById("passkeys") as HTMLInputElement;
const pkMsg = document.getElementById("pk-msg")!;
void passkeysEnabled().then((on) => (pk.checked = on));
pk.addEventListener("change", () => {
  pkMsg.textContent = "";
  if (!pk.checked) {
    void ext.storage.local
      .set({ passkeys: false })
      .then(syncPasskeyScripts)
      .then(() => (pkMsg.textContent = "Passkeys turned off. Site access can also be removed in the browser's extension settings."));
    return;
  }
  // in the click's user gesture: no await before it
  void ext.permissions.request({ origins: PASSKEY_ORIGINS }).then(async (granted) => {
    if (!granted) {
      pk.checked = false;
      pkMsg.textContent = "Passkeys need access to the websites you sign in to.";
      return;
    }
    await ext.storage.local.set({ passkeys: true });
    await syncPasskeyScripts();
    pkMsg.textContent = "Passkeys turned on. Reload open tabs to use them there.";
  });
});
