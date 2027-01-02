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
import { app, BrowserWindow, dialog, globalShortcut, ipcMain, Menu, nativeImage, net, Notification, powerMonitor, protocol, session, shell, Tray } from "electron";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadBundle, notFound, pageLine, respond, route, turnstileOriginOf } from "./serve.mjs";
import { appendLogLine, unlockLine } from "./timinglog.mjs";
import { SHORTCUT, shortcutLabel, wordsFor } from "./words.mjs";
import { keyWatch } from "./keywatch.mjs";
import { passkeyBroker, pluginPlan, startProvider } from "./ospasskey.mjs";
import { relaunchPlan } from "./relaunch.mjs";
import { lockGate } from "./lockgate.mjs";
import { execFile, spawn, spawnSync } from "node:child_process";
import { deElevate } from "./elevate.mjs";
import { CHECK_EVERY_MS, FIRST_CHECK_MS, LINUX_RELEASES, WIN as UPDATE_WIN, channel as updateChannel, checkAuthenticode, checkOnce, install as installUpdate, loadSettings as loadUpdateSettings, saveSettings as saveUpdateSettings } from "./updater.mjs";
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
// #3258: started as administrator, Windows' security windows can open behind the app: start again through Explorer,
// which runs with the usual rights. Installed app only (not the portable or the Store build, which Explorer cannot
// start the same way). CAP_KEEP_ELEVATION=1: a test that starts the packaged exe with its own --user-data-dir from an
// elevated shell (test/packaged-look.mjs) - the copy Explorer starts would lose those switches and the test its window.
else if (process.platform === "win32" && app.isPackaged && !process.windowsStore && !process.env.PORTABLE_EXECUTABLE_FILE && process.env.CAP_KEEP_ELEVATION !== "1" && leaveElevation()) app.exit(0);

function leaveElevation() {
  const system = (name) => join(process.env.SystemRoot ?? "C:\\Windows", name);
  const file = join(app.getPath("userData"), "deelevate.json");
  return deElevate({
    groups: () => spawnSync(system("System32\\whoami.exe"), ["/groups"], { encoding: "latin1", windowsHide: true, timeout: 5000 }).stdout ?? "",
    past: () => {
      try {
        return JSON.parse(readFileSync(file, "utf8"));
      } catch {
        return [];
      }
    },
    now: Date.now(),
    save: (times) => writeFileSync(file, JSON.stringify(times)),
    release: () => app.releaseSingleInstanceLock(),
    reclaim: () => app.requestSingleInstanceLock(),
    // explorer.exe returns 1 even when it worked: only a failure to run it counts
    launch: () => spawnSync(system("explorer.exe"), [process.execPath], { timeout: 10_000 }).error,
    log: (...a) => {
      try {
        appendLogLine(join(app.getPath("userData"), "passkey.log"), a.join(" "));
      } catch {}
    },
  });
}

let bundle;
try {
  bundle = loadBundle(join(here, "..", "web"));
  // tests from source may point the app at another server (CAP_VAULT_ORIGIN): its Turnstile origin with it
  if (devEnv("CAP_TURNSTILE_ORIGIN") !== undefined) bundle.turnstileOrigin = turnstileOriginOf(devEnv("CAP_TURNSTILE_ORIGIN"));
  // …and whether that server has World ID (its page may then reach World's bridge)
  if (devEnv("CAP_WORLDID") !== undefined) bundle.worldId = devEnv("CAP_WORLDID") === "1";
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
let stallHealth = false;
let stallAppJs = false;
// the answers the test never gives are kept: one that is garbage collected fails the request instead of hanging it
const stalled = [];
const never = () => new Promise((r) => stalled.push(r));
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
const keys = keyWatch({ list: usbDevices, lock: () => void userLock("security key removed") });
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
    appendLogLine(join(app.getPath("userData"), "passkey.log"), a.map(String).join(" "));
  } catch {}
};
const passkeys = passkeyBroker({
  log: passkeyLog,
  show: () => {
    showWindow();
    // #2468: the plugin exe has no window of its own (#2447), so Windows may not let the app take the foreground
    // from the browser; topmost for a moment puts the passkey screen above the browser anyway (no focus steal needed)
    if (win && !win.isFocused()) {
      win.setAlwaysOnTop(true, "screen-saver");
      win.moveTop();
      win.focus();
      win.flashFrame(true);
      setTimeout(() => win?.setAlwaysOnTop(false), 1500);
      win.once("focus", () => win?.flashFrame(false));
    }
    toPasskey();
  },
});
// #2531: the address /passkey is what makes the page draw the passkey screen (after the unlock, if locked). A request that
// came while the page was being reloaded (a lock reload, or a page still starting) lost it with the old page: so it is set
// again on every load for as long as a request waits (dom-ready below).
const TO_PASSKEY = 'if (location.pathname !== "/passkey") { history.pushState(null, "", "/passkey"); dispatchEvent(new PopStateEvent("popstate")); }';
function toPasskey() {
  if (win && !win.isDestroyed() && passkeys.pending) win.webContents.executeJavaScript(TO_PASSKEY, true).catch(() => {});
}
// #2531: the page shows "Loading…" until its first screen is drawn. If that is still all it shows well after the load, the
// page is stuck (a request that never came back): it is reloaded (no vault is open on that page, nothing is lost), at most
// a few times in a row, and the passkey log says so.
const STUCK_MS = 25_000;
const IS_STUCK = '(() => { const a = document.getElementById("app"); return !!a && a.children.length === 1 && a.textContent.trim() === "Loading…"; })()';
let stuckTimer = null;
let loadStarted = 0;
let stuckReloads = 0;
// #3220: what became of app.js in the current load: asked for (protocol.handle), answered, and run (its cap:mark).
let appJs = { asked: false, answered: false, ran: false };
const appJsState = () => `app.js asked=${appJs.asked ? "yes" : "no"} answered=${appJs.answered ? "yes" : "no"} ran=${appJs.ran ? "yes" : "no"}`;
// a page whose load hangs does not answer executeJavaScript either: no answer in 5 s counts as stuck
const isStuck = (wc) => Promise.race([wc.executeJavaScript(IS_STUCK, true).catch(() => true), new Promise((r) => setTimeout(r, 5000, true))]);
async function checkStuck(wc) {
  if (!win || win.isDestroyed() || win.webContents !== wc) return;
  if (!(await isStuck(wc))) return void (stuckReloads = 0);
  if (!win || win.isDestroyed() || win.webContents !== wc) return;
  if (stuckReloads < 3) {
    stuckReloads++;
    passkeyLog("page stuck loading", "reload", appJsState());
    appJs = { asked: false, answered: false, ran: false };
    wc.reloadIgnoringCache();
    // a reload of a load that is still hanging raises no did-start-loading: book the next look here
    watchStart();
    return;
  }
  // #3220: reloading does not bring app.js back: start the whole app again. Only this case (the page is still the bare
  // "Loading…", so no vault is open on it and no key is in its memory).
  if (!appJs.ran) return relaunchStuck();
  passkeyLog("page stuck loading", "gave up", appJsState());
}
function watchStart() {
  clearTimeout(stuckTimer);
  const wc = win?.webContents;
  stuckTimer = setTimeout(() => void checkStuck(wc), TEST && devEnv("CAP_STUCK_MS") ? Number(devEnv("CAP_STUCK_MS")) : STUCK_MS);
}
function relaunchStuck() {
  const file = join(app.getPath("userData"), "relaunch.json");
  let past = [];
  try {
    past = JSON.parse(readFileSync(file, "utf8"));
  } catch {}
  const plan = relaunchPlan(past, Date.now());
  if (!plan.allowed) return passkeyLog("page stuck loading", "gave up (restart limit)", appJsState());
  try {
    writeFileSync(file, JSON.stringify(plan.times));
  } catch (e) {
    // without the count the limit cannot hold: do not restart
    return passkeyLog("page stuck loading", "gave up (restart count not saved)", String(e?.code ?? e));
  }
  passkeyLog("app restart", `${plan.times.length} within 1h`, "page stuck loading after 3 reloads", appJsState());
  passkeys.abort("app restarting");
  quitting = true;
  const args = process.argv.slice(1).filter((a) => a !== "--hidden");
  if (!win?.isVisible()) args.push("--hidden");
  // a moment for the answer to leave the pipe before the process ends
  setTimeout(() => {
    app.relaunch({ args });
    app.exit(0);
  }, 500);
}
// #2536: a lock reload that starts as the PC goes into standby (screen locked, idle) can stay on "Loading…" until the PC
// wakes, and the watch above reloads it at most every 25 s (or has given up): the person who unlocks the PC waited ~50 s.
// So when the screen is unlocked, the PC wakes or the window is shown, a page still on "Loading…" (started more than
// 3 s ago) is loaded anew at once, and the watch starts over.
async function unstick(why) {
  const wc = win?.webContents;
  if (!wc || win.isDestroyed() || wc.isLoading() || Date.now() - loadStarted < 3000) return;
  const stuck = await isStuck(wc);
  if (!stuck || !win || win.isDestroyed() || win.webContents !== wc) return;
  passkeyLog("page stuck loading", why, "reload", appJsState());
  stuckReloads = 0;
  wc.reloadIgnoringCache();
}
const fromVault = (e) => {
  try {
    return new URL(e.senderFrame?.url ?? "").origin === ORIGIN && e.sender === win?.webContents;
  } catch {
    return false;
  }
};

const lockReload = lockGate();
/**
 * Loads the page anew: everything it holds in memory is dropped, keys included (the offline copy stays encrypted).
 * #5169: the page keeps its session on this device (apps/web/src/ui/quick.ts), so a plain reload opens the vault
 * again unless the account keeps nothing (key-only). `forced`: the page locks the kept session before anything
 * opens (?caplock=1, read by quick.ts): four digits or the master password open it.
 */
function lockNow(reason, forced = false) {
  if (!win || win.isDestroyed()) return;
  log("lock", reason);
  // #3348: a second lock while the lock reload is under way (Windows raises lock-screen twice, 30 ms apart) reloads nothing
  if (!lockReload.begin()) return passkeyLog("lock", reason, "(reload already under way)");
  passkeyLog("lock", reason);
  void armKey(false);
  const wc = win.webContents;
  let at = null;
  try {
    at = forced ? new URL(wc.getURL()) : null;
  } catch {}
  if (at && at.origin === ORIGIN) {
    at.searchParams.set("caplock", "1");
    void wc.loadURL(at.href).catch(() => {});
  } else wc.reloadIgnoringCache();
}

/** What the page answers to a line of script, or undefined when it does not answer in time (still loading, stuck). */
function askPage(js, ms) {
  if (!win || win.isDestroyed()) return Promise.resolve(undefined);
  return Promise.race([
    win.webContents.executeJavaScript(js, false).catch(() => undefined),
    new Promise((res) => setTimeout(() => res(undefined), ms)),
  ]);
}

/**
 * #5169: the screen lock, sleep and a closed window no longer lock a vault that stays open on this device
 * (the page says so: capKeepOpen, false for a key-only account and while nothing is open). The time the
 * person chose is the page's own timer; it reads the clock when the computer wakes.
 */
async function osLock(reason) {
  if ((await askPage("globalThis.capKeepOpen === true", 1000)) === true) return passkeyLog("lock", reason, "(the vault stays open)");
  lockNow(reason);
}

/**
 * #5169: "Lock now" in the tray and a security key pulled out go through the page (capLock, autolock.ts): it
 * seals the session under the passcode first, so four digits open the vault again. A page that does not
 * answer is loaded anew with the lock forced.
 */
async function userLock(reason) {
  const did = await askPage("typeof globalThis.capLock === 'function' ? globalThis.capLock() === true : null", 2000);
  if (did !== true && did !== false) return lockNow(reason, true);
  passkeyLog("lock", reason, did ? "(by the page)" : "(nothing open)");
  void armKey(false);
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
      // #5782: the page learns it runs in the Microsoft Store package (capDesktop.store)
      additionalArguments: process.windowsStore ? ["--cap-store"] : [],
    },
  });
  // other apps (screen recorders, screen sharing, screenshots) see a blank window instead of the vault
  win.setContentProtection(true);
  win.on("closed", () => (win = null));
  // closing the window keeps the app in the tray; Quit (tray menu) ends it. #5169: the vault is locked only
  // when it does not stay open on this device (osLock)
  win.on("close", (e) => {
    if (quitting || !tray) return;
    e.preventDefault();
    win.hide();
    void osLock("window closed");
    if (process.platform === "darwin") app.dock?.hide();
  });
  win.on("show", () => {
    if (process.platform === "darwin") app.dock?.show();
    void unstick("show");
  });
  // the vault page lays itself out for a window, not a browser tab (apps/web style.css html.desktop):
  // set on every load, so it holds after a lock reload too
  win.webContents.on("dom-ready", () => {
    // #3348: the reloaded page is there: from here a lock reloads again
    lockReload.done();
    win?.webContents.executeJavaScript('document.documentElement.classList.add("desktop")', true).catch(() => {});
    toPasskey();
  });
  win.webContents.on("did-start-loading", () => {
    loadStarted = Date.now();
    appJs = { asked: false, answered: false, ran: false };
    // #3220: watched from the start too: a load whose app.js never comes may never finish
    watchStart();
  });
  win.webContents.on("did-finish-load", () => {
    lockReload.done();
    watchStart();
  });
  win.webContents.on("did-fail-load", () => lockReload.done());
  // #2531: a renderer that died or stopped answering leaves a window that never draws again: load the vault page anew
  win.webContents.on("render-process-gone", (_e, d) => {
    passkeyLog("page process gone", d?.reason ?? "");
    lockReload.done();
    if (!quitting && win && !win.isDestroyed()) win.webContents.reload();
  });
  win.on("unresponsive", () => {
    passkeyLog("page unresponsive");
    if (!quitting && win && !win.isDestroyed()) win.webContents.forcefullyCrashRenderer();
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

// ---------- #5728: automatic updates (EU CRA Annex I (2)(c); src/updater.mjs) ----------
const UPDATE_CH = TEST ? null : updateChannel({ platform: process.platform, packaged: app.isPackaged, windowsStore: !!process.windowsStore, env: process.env });
/** a checked download the person put off: installed when the app quits */
let pendingUpdate = null;
function setAutoUpdate(on) {
  const dir = app.getPath("userData");
  saveUpdateSettings(dir, { ...loadUpdateSettings(dir), auto: on });
  log("auto update", on);
  buildTrayMenu();
}
const fetchBytes = async (url) => {
  const r = await net.fetch(url, { cache: "no-store" });
  if (!r.ok) throw new Error(`${new URL(url).host} answered ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
};
const readRelease = () => {
  try {
    const dir = join(here, "..", "web");
    return { repository: JSON.parse(readFileSync(join(dir, "release.json"), "utf8")).repository, trustedRoot: JSON.parse(readFileSync(join(dir, "trusted_root.json"), "utf8")) };
  } catch {
    return null;
  }
};
const runOut = (cmd, args) =>
  new Promise((ok, no) => execFile(cmd, args, { windowsHide: true, timeout: 60_000 }, (e, out) => (e ? no(e) : ok(out))));
let checking = false;
async function checkUpdates(byHand = false) {
  if (!UPDATE_CH || checking) return;
  checking = true;
  const w = wordsFor(app.getLocale());
  const dir = app.getPath("userData");
  const settings = loadUpdateSettings(dir);
  try {
    const r = await checkOnce({
      ch: UPDATE_CH,
      current: app.getVersion(),
      settings: byHand ? { ...settings, laterUntil: 0 } : settings,
      now: Date.now(),
      saveSettings: (x) => saveUpdateSettings(dir, x),
      fetchBytes,
      release: readRelease(),
      dir: app.getPath("temp"),
      checkSignature: UPDATE_CH === "win" ? (p) => checkAuthenticode(p, runOut) : null,
      env: process.env,
      spawn: (cmd, args, o) => spawn(cmd, args, o),
      openPath: (p) => void shell.openPath(p),
      tell: (u) => {
        const n = new Notification({ title: w.updateTitle, body: w.updateTold.replace("{version}", u.version) });
        n.on("click", () => void shell.openExternal(UPDATE_CH === "win" ? UPDATE_WIN.page : LINUX_RELEASES));
        n.show();
      },
      ask: async (u) => {
        const { response } = await dialog.showMessageBox({
          type: "info",
          title: w.updateTitle,
          message: w.updateReady.replace("{version}", u.version),
          buttons: [w.updateNow, w.updateLater],
          defaultId: 0,
          cancelId: 1,
        });
        return response === 0 ? "now" : "later";
      },
    });
    log("update check", JSON.stringify({ done: r.done, version: r.version }));
    if (r.done === "later" || r.done === "waiting") pendingUpdate = r.path;
    if (r.done === "quit") quit();
    if (r.done === "relaunch") {
      app.relaunch();
      quit();
    }
    if (r.done === "opened") new Notification({ title: w.updateTitle, body: w.updateDeb.replace("{version}", r.version) }).show();
    if (r.done === "current" && byHand) new Notification({ title: w.updateTitle, body: w.updateCurrent }).show();
  } catch (e) {
    log("update check failed", String(e?.message ?? e));
    if (byHand) new Notification({ title: w.updateTitle, body: w.updateFailed.replace("{error}", String(e?.message ?? e)) }).show();
  } finally {
    checking = false;
  }
}
function startUpdates() {
  if (!UPDATE_CH) return;
  setTimeout(() => void checkUpdates(), FIRST_CHECK_MS);
  setInterval(() => void checkUpdates(), CHECK_EVERY_MS);
}
/** "Later": the checked installer is put in place when the app quits (a .deb is not: it needs the installer window). */
function installPendingOnQuit() {
  if (!pendingUpdate || UPDATE_CH === "deb" || !loadUpdateSettings(app.getPath("userData")).auto) return;
  const path = pendingUpdate;
  pendingUpdate = null;
  try {
    // quietly: no restart on quit (the person chose to close the app)
    installUpdate({ ch: UPDATE_CH, path, env: process.env, spawn: (cmd, args, o) => spawn(cmd, args.filter((a) => a !== "--force-run"), o), openPath: () => {} });
    log("update installed on quit");
  } catch (e) {
    log("update on quit failed", String(e?.message ?? e));
  }
}

function buildTrayMenu() {
  if (!tray) return;
  const w = wordsFor(app.getLocale());
  const items = [
    { label: w.open, click: () => showWindow() },
    { label: w.lock, click: () => void userLock("tray") },
    { type: "separator" },
    { label: w.login, type: "checkbox", checked: openAtLogin(), click: (i) => setOpenAtLogin(i.checked) },
    // #5728: automatic updates of the copy downloaded from the publisher's page / GitHub (src/updater.mjs)
    ...(UPDATE_CH
      ? [
          { label: w.autoUpdate, type: "checkbox", checked: loadUpdateSettings(app.getPath("userData")).auto, click: (i) => setAutoUpdate(i.checked) },
          { label: w.checkUpdate, click: () => void checkUpdates(true) },
        ]
      : []),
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
  const png = nativeImage.createFromPath(join(here, "tray.png")) /* cropped to the face so the bar still reads at 16px */;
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
    // #2531 test hook: the server's health answer never comes back (what left the window on "Loading…")
    if (TEST && stallHealth && new URL(req.url).pathname === "/api/health") {
      log("health stalled");
      return never();
    }
    // #3348: by the path alone (no "is this a navigation?" guess): a page or file of the vault's origin never comes from the server
    const r = route(bundle, ORIGIN, { url: req.url, method: req.method });
    const page = pageLine(ORIGIN, { url: req.url, method: req.method }, r);
    if (page) passkeyLog(page);
    if (r.missing) {
      log("not in the bundle", new URL(req.url).pathname);
      return notFound(bundle);
    }
    if (r.local) {
      log("bundle", new URL(req.url).pathname);
      const isAppJs = r.local === "app.js";
      if (isAppJs) appJs.asked = true;
      // #3220 test hook: app.js never comes back
      if (TEST && stallAppJs && isAppJs) return never();
      try {
        const res = respond(bundle, r.local, req.method);
        if (isAppJs) appJs.answered = true;
        return res;
      } catch (e) {
        passkeyLog("bundle answer failed", r.local, String(e?.message ?? e).slice(0, 120));
        throw e;
      }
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
  // #2536: the page's start-up steps (app.js, health, browserCheck, snapshot, kept, auth) with the time since the load began
  ipcMain.on("cap:mark", (e, step) => {
    if (!fromVault(e) || typeof step !== "string" || !/^[a-z][a-z0-9 .=-]{0,39}$/.test(step)) return;
    if (step === "app.js") appJs.ran = true;
    passkeyLog("start", step, `${loadStarted ? Date.now() - loadStarted : -1}ms`);
  });
  // #3355: one line per unlock with the time of each step (apps/web/src/ui/timing.ts); anything else is dropped
  ipcMain.on("cap:timing", (e, line) => {
    const ok = fromVault(e) ? unlockLine(line) : null;
    if (ok) passkeyLog(ok);
  });
  // #1672: the vault page's side of a Windows passkey request (same messages as the Android bridge)
  ipcMain.handle("cap:passkey", (e, m) => (fromVault(e) ? passkeys.handle(m) : { ok: false }));
  // #5782: the provider's state, the install and the register steps go to passkey.log at every start; the Store
  // package does not set the provider up (ospasskey.mjs pluginPlan)
  const providerPlan = pluginPlan({ platform: process.platform, packaged: app.isPackaged, windowsStore: !!process.windowsStore, test: TEST });
  if (providerPlan !== "none") {
    // the exe runs from the install folder; packaged builds only (dev runs have no resources/passkey)
    const run = (exe, args) => new Promise((res) => execFile(exe, args, { timeout: 60_000, windowsHide: true }, (e, out) => res({ code: e ? (e.code ?? 1) : 0, out })));
    // the vault page sends the ids and names of its passkeys after each unlock (never a private key): Windows lists
    // only the passkeys a plugin added in its sign-in window
    ipcMain.handle("cap:passkey-sync", (e, list) =>
      fromVault(e) && providerPlan === "prepare" ? syncPasskeyList({ exe: join(process.resourcesPath, "passkey", "cap-passkey-plugin.exe"), list, log }) : false);
    startProvider({ plan: providerPlan, broker: passkeys, dir: join(process.resourcesPath ?? "", "passkey"), appExe: process.execPath, run, log: passkeyLog });
  }

  powerMonitor.on("lock-screen", () => void osLock("lock-screen"));
  powerMonitor.on("suspend", () => void osLock("suspend"));
  powerMonitor.on("unlock-screen", () => void unstick("unlock-screen"));
  powerMonitor.on("resume", () => void unstick("resume"));

  createTray();
  createWindow();
  if (HIDDEN) log("started hidden");
  const key = globalShortcut.register(SHORTCUT, () => {
    log("shortcut");
    showWindow();
  });
  log("shortcut registered", key);
  log("ready", ORIGIN, "build", bundle.build);
  startUpdates();
  app.on("activate", () => showWindow());
});

app.on("before-quit", () => {
  quitting = true;
  installPendingOnQuit();
});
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
      // (forced: the kept session is locked too, as after a key pulled out with a page that does not answer)
      if (cmd === "lock") lockNow("test", true);
      // #5169: the computer's screen lock, and the tray's "Lock now"
      else if (cmd === "oslock") void osLock("lock-screen");
      else if (cmd === "traylock") void userLock("tray");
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
      // #2531: "stall on" = /api/health never answers; "stall off" = as usual
      else if (cmd === "stall") stallHealth = args[0] === "on";
      else if (cmd === "stallappjs") stallAppJs = args[0] === "on";
      // #3220: the watch's last step on demand (3 reloads used up, no app.js mark): it must leave an open vault alone
      else if (cmd === "watch" && win) {
        stuckReloads = 3;
        appJs.ran = false;
        void checkStuck(win.webContents);
      }
      // #2536: the screen unlocked (the powerMonitor event)
      else if (cmd === "unlock") void unstick("unlock-screen");
      // #2531: the lock reload and a passkey request in the same moment
      else if (cmd === "lockpasskey") {
        lockNow("test", true);
        passkeys.request(line.trim().slice(12), (a) => console.log("[cap-desktop] passkey-answer " + JSON.stringify(a)));
      }
      else if (cmd === "report") {
        const p = win?.webContents.getLastWebPreferences() ?? {};
        console.log("[cap-desktop] report " + JSON.stringify({ windows: BrowserWindow.getAllWindows().length, title: win?.getTitle(), sandbox: p.sandbox, contextIsolation: p.contextIsolation, nodeIntegration: p.nodeIntegration, contentProtected: !!win?.isContentProtected(), visible: !!win?.isVisible(), tray: !!tray && !tray.isDestroyed(), trayLabels, login: openAtLogin(), shortcut: globalShortcut.isRegistered(SHORTCUT), keyArmed: keys.armed }));
      }
    }
  }, 100);
}
