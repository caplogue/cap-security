// #1658: the only thing the vault page can tell the app: "opened with a removable security key" (or not).
// Sandboxed preload (CommonJS, no Node.js in the page): one function and one flag, nothing else.
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("capDesktop", {
  keyWatch: true,
  keyUnlocked: (on) => ipcRenderer.send("cap:key-unlocked", on === true),
});
