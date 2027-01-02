// #1658: the vault page can tell the app "opened with a removable security key" (or not); #1672 adds the passkey bridge.
// Sandboxed preload (CommonJS, no Node.js in the page): one function and one flag, nothing else.
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("capDesktop", {
  keyWatch: true,
  // #5782: true in the Microsoft Store package (main.mjs passes --cap-store): the Store brings the updates, so the
  // page shows no "newer version" band there, and says that Windows is not offered the vault's passkeys
  store: process.argv.includes("--cap-store"),
  keyUnlocked: (on) => ipcRenderer.send("cap:key-unlocked", on === true),
  // #1672: ids and names of the vault's passkeys (no private key), so Windows lists them in its sign-in window
  passkeySync: (list) => ipcRenderer.invoke("cap:passkey-sync", Array.isArray(list) ? list : []),
  // #2536: the start-up steps of the page (a short fixed word each), so a start that hangs shows where in passkey.log
  mark: (step) => ipcRenderer.send("cap:mark", String(step).slice(0, 40)),
  // #3355: one unlock's times (`unlock signin total=… kdf=… …`), written into passkey.log
  timing: (line) => ipcRenderer.send("cap:timing", String(line).slice(0, 400)),
});

// #1672: the Windows passkey provider, with the same messages as the Android app's bridge
// (apps/web/src/ui/apppasskey.ts): postMessage(json) and the answer as a message event (a JSON string).
const listeners = [];
contextBridge.exposeInMainWorld("CAPPasskey", {
  postMessage: (json) => {
    let m;
    try {
      m = JSON.parse(String(json));
    } catch {
      return;
    }
    void ipcRenderer.invoke("cap:passkey", m).then((a) => {
      for (const f of listeners) f({ data: JSON.stringify(a) });
    });
  },
  addEventListener: (type, f) => type === "message" && typeof f === "function" && listeners.push(f),
});
