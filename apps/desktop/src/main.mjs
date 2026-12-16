// CAP SECURITY desktop app (v0.36): Windows, macOS and Linux.
//
// One window that shows the web vault. The vault's code ships inside the app
// (see serve.mjs): it is checked against its build hashes at start-up and is
// never fetched from the server, so updating the vault's code means installing
// a new app. The window runs sandboxed with no Node.js, can only show the
// vault's own origin, opens every other link in the system browser, and is
// reloaded (which wipes the keys from memory) when the computer locks or sleeps.
// v0.35: it lives in the tray (or the menu bar on a Mac). Closing the window locks
// the vault and hides the window; Ctrl+Alt+K brings it back; it can start when you
// sign in to the computer; Quit is in the tray menu.
// v0.36: Windows Hello (Touch ID on a Mac) opens the vault: the page remembers the last email
// and names the button after the computer's own authenticator.
// v0.41 (#1672): on Windows 11 the app is a passkey provider: the plugin exe (native/passkey-plugin) asks over a
// named pipe, the vault page picks or saves the passkey at /passkey (window.CAPPasskey from preload.cjs), ospasskey.mjs signs.
// v0.40 (#1658): opened with a YubiKey over USB, the vault locks when no Yubico key is plugged in any more
// (keywatch.mjs; the page says how it was opened through preload.cjs; the switch is on the Security › Passkeys page).
import { app, BrowserWindow, globalShortcut, ipcMain, Menu, nativeImage, net, powerMonitor, protocol, session, shell, Tray } from "electron";
import { appendFileSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadBundle, respond, route } from "./serve.mjs";
import { SHORTCUT, shortcutLabel, wordsFor } from "./words.mjs";
import { keyWatch } from "./keywatch.mjs";
import { ensurePlugin, passkeyBroker, servePipe } from "./ospasskey.mjs";
import { execFile } from "node:child_process";
import { syncPasskeyList } from "./ospasskey.mjs";

const here = dirname(fileURLToPath(import.meta.url));
/** The CAP_* switches (test server, log, test hooks) work only when running from source: a packaged app
 *  ignores them, so nothing on the computer can point the installed app at another server or turn on its test hooks. */
const devEnv = (name) => (app.isPackaged ? undefined : process.env[name]);
/** The server the app talks to: written into the app when it is built (scripts/copy-web.mjs); CAP_VAULT_ORIGIN overrides it for the tests. */
function serverOrigin() {
  if (devEnv("CAP_VAULT_ORIGIN")) return new URL(devEnv("CAP_VAULT_ORIGIN")).origin;
  return new URL(readFileSync(join(here, "..", "web", "origin.txt"), "utf8").trim()).origin;
}
let ORIGIN;
try {
  ORIGIN = serverOrigin();
} catch {
  console.error("this copy of the app does not say which server to use (web/origin.txt)");
  app.exit(3);
  ORIGIN = "https://invalid.invalid";
}
const SCHEME = new URL(ORIGIN).protocol.slice(0, -1);
const LOG = devEnv("CAP_DESKTOP_LOG") === "1";
const log = (...a) => LOG && console.log("[cap-desktop]", ...a);

// A second start brings the open window forward instead of opening another vault.
if (!app.requestSingleInstanceLock()) app.exit(0);

let bundle;
try {
  bundle = loadBundle(join(here, "..", "web"));
} catch (e) {
  console.error(String(e?.message ?? e));
  app.exit(3);
}

app.setAppUserModelId("com.caplogue.capsecurity");
// The vault does not need these Chromium features.
app.commandLine.appendSwitch("disable-features", "Autofill,AutofillServerCommunication,PasswordManagerOnboarding,SpareRendererForSitePerProcess");

let win = null;
let tray = null;
let quitting = false;
const TEST = devEnv("CAP_DESKTOP_TEST") === "1";
// started by the computer at sign-in: stay in the tray until asked
const HIDDEN = process.argv.includes("--hidden") || app.getLoginItemSettings().wasOpenedAsHidden;

// ---------- #1658: the USB key ----------
// The test feeds a fake device list through the control file instead of the computer's USB devices.
let fakeUsb = null;
let usbNative = null;
async function usbDevices() {
  if (TEST && fakeUsb) return fakeUsb;
  if (!usbNative) {
    // node-usb v3 (Rust, N-API): the device list and hot-plug events without opening any device
    const { createRequire } = await import("node:module");
    usbNative = createRequire(import.meta.url)("usb/index.js");
  }
  return usbNative.nativeGetDevices();
}
const keys = keyWatch({ list: usbDevices, lock: () => lockNow("security key removed") });
let keyPoll = null;
async function armKey(on) {
  const armed = await keys.arm(on);
  log("key watch", armed);
  clearInterval(keyPoll);
  keyPoll = null;
  // the hot-plug event is the quick path; the poll covers a missed event (sleep, driver reload)
  if (armed) keyPoll = setInterval(() => void keys.changed(), 1500);
}
async function startUsbEvents() {
  if (TEST) return;
  try {
    await usbDevices();
    const em = new usbNative.Emitter();
    await em.addDetach(() => setTimeout(() => void keys.changed(), 200));
    log("usb events on");
  } catch (e) {
    // no hot-plug on this computer: the poll alone watches while armed
    log("usb events off", String(e?.message ?? e));
  }
}

// ---------- #1672: Windows passkey provider ----------
// The passkey steps (op, rpId, caller, error name only: no keys, no user names) also go to
// <userData>/passkey.log, so a failed save on someone's PC can be read afterwards. Capped at 256 KB.
const passkeyLog = (...a) => {
  log(...a);
  try {
    const f = join(app.getPath("userData"), "passkey.log");
    let size = 0;
    try {
      size = statSync(f).size;
    } catch {}
    if (size > 256 * 1024) writeFileSync(f, "");
    appendFileSync(f, `${new Date().toISOString()} ${a.map(String).join(" ")}\n`);
  } catch {}
};
const passkeys = passkeyBroker({
  log: passkeyLog,
  show: () => {
    showWindow();
    win?.webContents.executeJavaScript('history.pushState(null, "", "/passkey"); dispatchEvent(new PopStateEvent("popstate"))', true).catch(() => {});
  },
});
const fromVault = (e) => {
  try {
    return new URL(e.senderFrame?.url ?? "").origin === ORIGIN && e.sender === win?.webContents;
  } catch {
    return false;
  }
};

function lockNow(reason) {
  if (!win || win.isDestroyed()) return;
  log("lock", reason);
  void armKey(false);
  // a reload drops everything the page holds in memory, keys included; the offline copy stays encrypted
  win.webContents.reloadIgnoringCache();
}

function showWindow() {
  if (!win) createWindow(true);
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
}

function createWindow(show = !HIDDEN) {
  win = new BrowserWindow({
    show,
    width: 1100,
    height: 780,
    minWidth: 360,
    minHeight: 500,
    title: "CAP SECURITY",
    icon: join(here, "..", "web", "icon-512.png"),
    autoHideMenuBar: true,
    backgroundColor: "#ffffff",
    webPreferences: {
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      spellcheck: false,
      devTools: !app.isPackaged || LOG,
      // #1658: capDesktop.keyUnlocked only (sandboxed, contextBridge)
      preload: join(here, "preload.cjs"),
    },
  });
  // other apps (screen recorders, screen sharing, screenshots) see a blank window instead of the vault
  win.setContentProtection(true);
  win.on("closed", () => (win = null));
  // closing the window locks the vault and keeps the app in the tray; Quit (tray menu) ends it
  win.on("close", (e) => {
    if (quitting || !tray) return;
    e.preventDefault();
    win.hide();
    lockNow("window closed");
    if (process.platform === "darwin") app.dock?.hide();
  });
  win.on("show", () => process.platform === "darwin" && app.dock?.show());
  // the vault page lays itself out for a window, not a browser tab (apps/web style.css html.desktop):
  // set on every load, so it holds after a lock reload too
  win.webContents.on("dom-ready", () => {
    win?.webContents.executeJavaScript('document.documentElement.classList.add("desktop")', true).catch(() => {});
  });
  win.loadURL(ORIGIN + "/");
}

app.on("second-instance", () => showWindow());

/** Starting with the computer: the OS keeps this setting, so the menu reads it back each time. */
function openAtLogin() {
  if (TEST) return testLogin;
  return app.getLoginItemSettings().openAtLogin;
}
let testLogin = false;
function setOpenAtLogin(on) {
  log("open at login", on);
  // the test must not change the tester's computer
  if (TEST) testLogin = on;
  else app.setLoginItemSettings({ openAtLogin: on, openAsHidden: true, args: ["--hidden"] });
  buildTrayMenu();
}

function buildTrayMenu() {
  if (!tray) return;
  const w = wordsFor(app.getLocale());
  const items = [
    { label: w.open, click: () => showWindow() },
    { label: w.lock, click: () => lockNow("tray") },
    { type: "separator" },
    { label: w.login, type: "checkbox", checked: openAtLogin(), click: (i) => setOpenAtLogin(i.checked) },
    { label: w.shortcut.replace("{key}", shortcutLabel(process.platform)), enabled: false },
    { type: "separator" },
    { label: w.quit, click: () => quit() },
  ];
  tray.setContextMenu(Menu.buildFromTemplate(items));
  trayLabels = items.filter((i) => i.label).map((i) => i.label);
}
let trayLabels = [];

function quit() {
  quitting = true;
  app.quit();
}

function createTray() {
  const png = nativeImage.createFromPath(join(here, "..", "web", "icon-192.png"));
  const icon = png.resize({ width: process.platform === "darwin" ? 18 : 16, quality: "best" });
  tray = new Tray(icon);
  tray.setToolTip(wordsFor(app.getLocale()).tip);
  // Windows and Linux: a click opens the window; the menu is on the right click (on a Mac the click opens the menu)
  if (process.platform !== "darwin") tray.on("click", () => showWindow());
  buildTrayMenu();
}

app.on("web-contents-created", (_e, wc) => {
  const external = (url) => {
    try {
      const u = new URL(url);
      if (u.protocol !== "https:" && u.protocol !== "mailto:") log("blocked link", url);
      // the test must not open the tester's browser
      else if (TEST) log("external", u.toString());
      else void shell.openExternal(u.toString());
    } catch {}
  };
  // window.open and target=_blank: never a second app window
  wc.setWindowOpenHandler(({ url }) => {
    external(url);
    return { action: "deny" };
  });
  // the window only ever shows the vault's own origin
  const stay = (e, url) => {
    let same = false;
    try {
      same = new URL(url).origin === ORIGIN;
    } catch {}
    if (!same) {
      e.preventDefault();
      external(url);
    }
  };
  wc.on("will-navigate", stay);
  wc.on("will-redirect", stay);
  wc.on("will-attach-webview", (e) => e.preventDefault());
});

app.whenReady().then(async () => {
  const ses = session.defaultSession;
  // the vault page lays itself out for a window, not a browser tab (apps/web html.desktop)
  ses.setUserAgent(`${ses.getUserAgent()} CAPSecurityDesktop/${app.getVersion()}`);
  // Only what the vault uses: writing to the clipboard (copy buttons) and security keys / passkeys.
  const ALLOWED = new Set(["clipboard-sanitized-write"]);
  ses.setPermissionRequestHandler((wc, permission, done, details) => {
    const ok = ALLOWED.has(permission) && new URL(details.requestingUrl || wc.getURL()).origin === ORIGIN;
    log("permission", permission, ok);
    done(ok);
  });
  ses.setPermissionCheckHandler((_wc, permission, origin) => ALLOWED.has(permission) && origin === ORIGIN);

  // No service worker in the app: the vault's code is inside the app already, and a worker's own
  // fetches could reach the server's copy of the code instead of the app's. Old ones are wiped.
  await ses.clearStorageData({ storages: ["serviceworkers", "cachestorage"] }).catch(() => {});

  // The vault's files come from inside the app; everything else (API, other sites) goes out as usual.
  protocol.handle(SCHEME, (req) => {
    if (new URL(req.url).origin === ORIGIN && new URL(req.url).pathname === "/sw.js") {
      log("no service worker");
      return new Response("", { status: 404, headers: { "cache-control": "no-store" } });
    }
    const r = route(bundle, ORIGIN, { url: req.url, method: req.method, navigate: req.headers.get("sec-fetch-mode") === "navigate" || req.destination === "document" });
    if (r.local) {
      log("bundle", new URL(req.url).pathname);
      return respond(bundle, r.local, req.method);
    }
    return net.fetch(req, { bypassCustomProtocolHandlers: true });
  });

  Menu.setApplicationMenu(
    Menu.buildFromTemplate([
      ...(process.platform === "darwin" ? [{ role: "appMenu" }] : []),
      { role: "editMenu" },
      {
        label: "View",
        submenu: [{ role: "resetZoom" }, { role: "zoomIn" }, { role: "zoomOut" }, { type: "separator" }, { role: "togglefullscreen" }],
      },
      { role: "windowMenu" },
    ]),
  );

  // #1658: only the vault's own page can arm the pull-out lock
  ipcMain.on("cap:key-unlocked", (e, on) => {
    let same = false;
    try {
      same = new URL(e.senderFrame?.url ?? "").origin === ORIGIN && e.sender === win?.webContents;
    } catch {}
    if (same) void armKey(on === true);
  });
  void startUsbEvents();
  // #1672: the vault page's side of a Windows passkey request (same messages as the Android bridge)
  ipcMain.handle("cap:passkey", (e, m) => (fromVault(e) ? passkeys.handle(m) : { ok: false }));
  if (process.platform === "win32" && !TEST) {
    servePipe(passkeys, { log });
    // the exe runs from the install folder; packaged builds only (dev runs have no resources/passkey)
    const run = (exe, args) => new Promise((res) => execFile(exe, args, { timeout: 60_000, windowsHide: true }, (e, out) => res({ code: e ? (e.code ?? 1) : 0, out })));
    // the vault page sends the ids and names of its passkeys after each unlock (never a private key): Windows lists
    // only the passkeys a plugin added in its sign-in window
    ipcMain.handle("cap:passkey-sync", (e, list) =>
      fromVault(e) && app.isPackaged ? syncPasskeyList({ exe: join(process.resourcesPath, "passkey", "cap-passkey-plugin.exe"), list, log }) : false);
    if (app.isPackaged) ensurePlugin({ dir: join(process.resourcesPath, "passkey"), appExe: process.execPath, run, log }).catch((e) => log("passkey plugin", String(e)));
  }

  powerMonitor.on("lock-screen", () => lockNow("lock-screen"));
  powerMonitor.on("suspend", () => lockNow("suspend"));

  createTray();
  createWindow();
  if (HIDDEN) log("started hidden");
  const key = globalShortcut.register(SHORTCUT, () => {
    log("shortcut");
    showWindow();
  });
  log("shortcut registered", key);
  log("ready", ORIGIN, "build", bundle.build);
  app.on("activate", () => showWindow());
});

app.on("before-quit", () => (quitting = true));
app.on("will-quit", () => globalShortcut.unregisterAll());
app.on("window-all-closed", () => app.quit());

// test hook: the test drives the app through a control file (lock without locking the machine,
// resize, report). Electron's main process has no readable stdin on Windows.
if (TEST && devEnv("CAP_DESKTOP_CTL")) {
  const ctl = devEnv("CAP_DESKTOP_CTL");
  setInterval(() => {
    let text = "";
    try {
      text = readFileSync(ctl, "utf8");
      if (text) writeFileSync(ctl, "");
    } catch {}
    for (const line of text.split("\n")) {
      const [cmd, ...args] = line.trim().split(/\s+/);
      if (cmd === "lock") lockNow("test");
      else if (cmd === "size" && win) win.setContentSize(Number(args[0]), Number(args[1]));
      else if (cmd === "close" && win) win.close();
      else if (cmd === "show") showWindow();
      else if (cmd === "login") setOpenAtLogin(args[0] === "on");
      else if (cmd === "quit") quit();
      // #1658: "usb 1050 046d" = these vendor ids are plugged in; "usb none" = nothing; each is a hot-plug event
      else if (cmd === "usb") {
        fakeUsb = args.filter((a) => a !== "none").map((a) => ({ vendorId: parseInt(a, 16) }));
        void keys.changed();
      }
      // #1672: a fake request from the plugin, as one JSON line; the answer is logged
      else if (cmd === "passkey") passkeys.request(line.trim().slice(8), (a) => console.log("[cap-desktop] passkey-answer " + JSON.stringify(a)));
      else if (cmd === "traymenu") tray?.popUpContextMenu();
      else if (cmd === "report") {
        const p = win?.webContents.getLastWebPreferences() ?? {};
        console.log("[cap-desktop] report " + JSON.stringify({ windows: BrowserWindow.getAllWindows().length, title: win?.getTitle(), sandbox: p.sandbox, contextIsolation: p.contextIsolation, nodeIntegration: p.nodeIntegration, contentProtected: !!win?.isContentProtected(), visible: !!win?.isVisible(), tray: !!tray && !tray.isDestroyed(), trayLabels, login: openAtLogin(), shortcut: globalShortcut.isRegistered(SHORTCUT), keyArmed: keys.armed }));
      }
    }
  }, 100);
}
