// End-to-end check of the Android app (v0.37): the real app on an Android emulator against the
// real Worker on this computer (wrangler dev, temporary local D1), reached from the phone through
// adb reverse.
//
//   npm run build -w @cap/web && node apps/android/scripts/copy-web.mjs --test
//   (build the debug APK: gradle assembleDebug in apps/android)
//   ANDROID_HOME=... node apps/android/test/android.mjs [--shots DIR]
//
// Checks: the vault's code comes from inside the app; it opens on the page's lock screen without asking
// anything; the master password is used only after the fingerprint (a finger the phone does not know
// is refused), a security key opens without it; register, add an item, it is saved on the server; the
// device key lives in the Keystore, not in localStorage (an old copy there is moved); the store bridge
// answers the top frame only; the plan page opens; going to the background and the screen turning off
// lock the vault (the lock screen again); the app never leaves the vault's origin; the
// screen cannot be captured outside the test; the autofill service is listed in the phone's settings,
// fills a login in Chrome on the site it is saved for, and fills nothing on another site.
// The phone needs a screen lock and an enrolled fingerprint (audit T-37): on an emulator the test sets
// PIN 1111 and enrolls finger 1 itself (see ensureFingerprint); a real phone must have both already.
// The emulator must already be running (or set CAP_AVD to start one); nothing is installed on a real phone
// unless ANDROID_SERIAL points at it.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { TEST_PORT } from "../scripts/port.mjs";

const require = createRequire(import.meta.url);
const { _android } = require("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const appDir = join(here, "..");
const serverDir = join(appDir, "..", "server");
const wrangler = join(appDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const sdk = process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT;
if (!sdk) throw new Error("set ANDROID_HOME to the Android SDK");
const exe = process.platform === "win32" ? ".exe" : "";
const adbPath = join(sdk, "platform-tools", "adb" + exe);
const apk = join(appDir, "app", "build", "outputs", "apk", "debug", "app-debug.apk");
if (!existsSync(apk)) throw new Error("build the debug APK first (gradle assembleDebug)");
const PKG = "com.caplogue.capsecurity";
/** #1659: the NFC time limit in the test (the app uses minutes: 5, 15 or 60) */
const KEY_SECONDS = 20;
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";
if (shots) mkdirSync(shots, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};
const adb = (...a) => execFileSync(adbPath, a, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
const shot = (name) => {
  if (!shots) return;
  // on the emulator the phone's own screencap aborts (hasReadColorBufferDma) and can take the system down with it:
  // ask the emulator for the picture straight away (#2195)
  if (/^emulator-/.test(adb("get-serialno"))) return void adb("emu", "screenrecord", "screenshot", join(shots, name));
  const png = execFileSync(adbPath, ["exec-out", "screencap", "-p"], { maxBuffer: 64 << 20 });
  // screencap aborts on some emulator images (the same RegionSampling bug, see below): ask the emulator itself
  if (png.subarray(0, 4).toString("hex") === "89504e47") writeFileSync(join(shots, name), png);
  else adb("emu", "screenrecord", "screenshot", join(shots, name));
};

// ---------- the phone ----------
let emu = null;
if (process.env.CAP_AVD && !adb("devices").split("\n").slice(1).some((l) => /\tdevice$/.test(l))) {
  emu = spawn(join(sdk, "emulator", "emulator" + exe), ["-avd", process.env.CAP_AVD, "-no-window", "-no-audio", "-no-boot-anim", "-no-snapshot", "-gpu", "swiftshader_indirect"], { stdio: "ignore" });
}
for (const deadline = Date.now() + 300_000; ; ) {
  try {
    // boot_completed comes before every system service is up: wait for the ones the test uses
    if (adb("shell", "getprop", "sys.boot_completed") === "1" && ["input", "package", "window"].every((s) => /found/.test(adb("shell", "service", "check", s)) && !/not found/.test(adb("shell", "service", "check", s)))) break;
  } catch {}
  if (Date.now() > deadline) throw new Error("no Android device came up");
  await sleep(2000);
}
// a cold-booted emulator keeps restarting services for a while after boot_completed: let it settle
// On emulator 37 with the Android 16/17 images, surfaceflinger aborts in RegionSampling
// (hasReadColorBufferDma) as soon as the Pixel launcher samples the screen, and the whole system
// restarts. The test needs no launcher: turn it off on an emulator (never on a real phone).
if (adb("shell", "getprop", "ro.kernel.qemu") === "1" || /^emulator-/.test(adb("get-serialno"))) {
  for (let i = 0; i < 10; i++) {
    try {
      if (/disabled/.test(adb("shell", "pm", "disable-user", "--user", "0", "com.google.android.apps.nexuslauncher"))) break;
    } catch {}
    await sleep(3000);
  }
}
// (and, on some emulator images, system_server restarts again and again: wait until it has stayed up 30 s)
for (const deadline = Date.now() + 300_000; ; ) {
  const up = Number(adb("shell", "cat", "/proc/uptime").split(/\s+/)[0]);
  const before = adb("shell", "getprop", "sys.system_server.start_count");
  await sleep(30_000);
  let after = "";
  try {
    after = adb("shell", "getprop", "sys.system_server.start_count");
  } catch {}
  if (up >= 120 && before === after && adb("shell", "getprop", "sys.boot_completed") === "1") break;
  if (Date.now() > deadline) throw new Error(`the Android system keeps restarting (system_server started ${after} times)`);
}
adb("shell", "settings", "put", "system", "screen_off_timeout", "1800000");

// ---------- the screen lock and a fingerprint (the app opens the vault only after one of them) ----------
const PIN = "1111";
const isEmulator = adb("shell", "getprop", "ro.kernel.qemu") === "1" || /^emulator-/.test(adb("get-serialno"));
const fingers = () => Number(/"count":(\d+)/.exec(adb("shell", "dumpsys", "fingerprint"))?.[1] ?? 0);
const keyguardUp = () => /isKeyguardShowing=true/.test(adb("shell", "dumpsys", "window"));
/** system_server's pid: it changes when the emulator's system dies under the test (the task snapshot abort). */
const systemPid = () => {
  try {
    return adb("shell", "pidof", "system_server");
  } catch {
    return "";
  }
};
/** Wake the phone and get past its lock screen: finger 1, or the PIN (the first unlock after a boot needs the PIN). */
const wakeOnce = async () => {
  adb("shell", "input", "keyevent", "KEYCODE_WAKEUP");
  adb("shell", "wm", "dismiss-keyguard");
  await sleep(800);
  if (!keyguardUp()) return;
  adb("emu", "finger", "touch", "1");
  await sleep(1500);
  if (!keyguardUp()) return;
  adb("shell", "input", "swipe", "540", "1800", "540", "300", "300");
  await sleep(1000);
  // already past the lock screen: keys would go to the app (Enter on a focused link leaves it, #3259)
  if (!keyguardUp()) return;
  adb("shell", "input", "text", PIN);
  adb("shell", "input", "keyevent", "KEYCODE_ENTER");
  await sleep(2000);
};
/** Until it is really open: right after a boot a slow emulator takes the keys before the PIN pad is there (#3260). */
const wakeUnlock = async () => {
  for (let i = 0; i < 5; i++) {
    await wakeOnce();
    await sleep(1500);
    if (!keyguardUp()) return;
    // digits typed too early must not stay in the PIN box
    for (let d = 0; d < PIN.length; d++) adb("shell", "input", "keyevent", "KEYCODE_DEL");
    await sleep(i * 3000);
  }
  throw new Error("the phone's lock screen did not open with the finger or the PIN");
};
let hasLock = true;
try {
  adb("shell", "locksettings", "verify", "--old", PIN);
} catch {
  hasLock = false;
}
if (!hasLock) {
  if (!isEmulator) throw new Error(`set the screen lock PIN ${PIN} on this phone and enroll a fingerprint first`);
  adb("shell", "locksettings", "set-pin", PIN);
  // an emulator killed before this reaches the disk keeps a PIN without its id: no Keystore key can be made then
  adb("shell", "sync");
}
// Enrolling through Settings takes the emulator's system down (the task snapshot hits the same
// hasReadColorBufferDma abort as RegionSampling), so on an emulator the enrollment is written where
// the fingerprint HAL (ranchu: /data/vendor_de/0/fpdata/sensor0.bin = "arPF", 16 bytes of ids, a count,
// the enrollment ids) and the framework (settings_fingerprint_0.xml, binary XML) keep it, and the phone restarts.
const ensureFingerprint = async () => {
  if (fingers() > 0) return;
  if (!isEmulator) throw new Error("enroll a fingerprint on this phone first (Settings > Security)");
  console.log("note  enrolling finger 1 on the emulator");
  execFileSync(adbPath, ["root"], { stdio: "ignore" });
  await sleep(3000);
  const sh = (cmd) => adb("shell", cmd);
  // a new emulator has no file yet: the same head, with the PIN's own id (bytes 1-8 of the password handle)
  sh(`F=/data/vendor_de/0/fpdata/sensor0.bin; if [ ! -s $F ]; then S=$(ls /data/system_de/0/spblob/*.handle | head -1); { printf 'arPF\\001\\000\\000\\000\\000\\000\\000\\000'; tail -c +2 $S | head -c 8; } > $F; chown system:system $F; chmod 600 $F; restorecon $F; fi`);
  sh("head -c 20 /data/vendor_de/0/fpdata/sensor0.bin > /data/local/tmp/fp.bin && printf '\\001\\001\\000\\000\\000' >> /data/local/tmp/fp.bin && cat /data/local/tmp/fp.bin > /data/vendor_de/0/fpdata/sensor0.bin");
  sh(`echo '<?xml version="1.0" encoding="utf-8" standalone="yes" ?><authenticatorIdInvalidation_tag authenticatorIdInvalidation_attr="false" /><fingerprints><fingerprint fingerId="1" name="Finger 1" groupId="0" deviceId="0" /></fingerprints>' > /data/local/tmp/fp.xml`);
  sh("xml2abx /data/local/tmp/fp.xml /data/system/users/0/settings_fingerprint_0.xml && chown system:system /data/system/users/0/settings_fingerprint_0.xml && chmod 600 /data/system/users/0/settings_fingerprint_0.xml && rm -f /data/system/users/0/settings_fingerprint_0.xml.new");
  adb("reboot");
  await sleep(20_000);
  for (const deadline = Date.now() + 300_000; ; ) {
    try {
      if (adb("shell", "getprop", "sys.boot_completed") === "1") break;
    } catch {}
    if (Date.now() > deadline) throw new Error("the emulator did not come back after enrolling the fingerprint");
    await sleep(5000);
  }
  await sleep(40_000);
  adb("shell", "settings", "put", "system", "screen_off_timeout", "1800000");
  if (fingers() < 1) throw new Error("the emulator did not take the fingerprint");
};
await ensureFingerprint();
await wakeUnlock();
// CAP_PREPARE_ONLY=1: only the PIN and the fingerprint (a new emulator restarts for them, and what
// android-emu/prep.sh sets up does not survive a restart: prepare, prep.sh, then the test; fleet/capandroid.py)
if (process.env.CAP_PREPARE_ONLY === "1") process.exit(0);

// ---------- Chrome, for the autofill check (audit T-37; emulator only) ----------
// Chrome hands its forms to an autofill service only with "Autofill using another service" on
// (the pref autofill.using_virtual_view_structure). On the emulator the test sets it in Chrome's
// Preferences as root (adb root restarts adbd: done here, before the reverse ports and Playwright),
// and skips Chrome's first-run screens through its debug command line. On a real phone set it by hand
// (Chrome > Settings > Autofill services) or the browser part of the check is skipped.
const CHROME = "com.android.chrome";
let chromeReady = false;
const hasChrome = (() => {
  try {
    return /package:/.test(adb("shell", "pm", "path", CHROME));
  } catch {
    return false;
  }
})();
if (isEmulator && hasChrome) {
  execFileSync(adbPath, ["root"], { stdio: "ignore" });
  await sleep(3000);
  execFileSync(adbPath, ["wait-for-device"], { stdio: "ignore" });
  const sh = (cmd) => adb("shell", cmd);
  sh("echo '_ --disable-fre --no-default-browser-check --no-first-run --enable-features=AutofillVirtualViewStructureAndroid' > /data/local/tmp/chrome-command-line");
  adb("shell", "am", "set-debug-app", "--persistent", CHROME);
  const prefsPath = "/data/data/com.android.chrome/app_chrome/Default/Preferences";
  const hasPrefs = () => /Preferences/.test(sh(`ls ${prefsPath} 2>/dev/null || true`));
  if (!hasPrefs()) {
    adb("shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", "about:blank", CHROME);
    for (let i = 0; i < 30 && !hasPrefs(); i++) await sleep(1000);
  }
  adb("shell", "am", "force-stop", CHROME);
  if (hasPrefs()) {
    const prefs = JSON.parse(sh(`cat ${prefsPath}`));
    prefs.autofill = { ...(prefs.autofill ?? {}), using_virtual_view_structure: true };
    const local = join(mkdtempSync(join(tmpdir(), "cap-chrome-")), "Preferences");
    writeFileSync(local, JSON.stringify(prefs));
    adb("push", local, "/data/local/tmp/chrome-prefs.json");
    sh(`owner=$(stat -c %u:%g ${prefsPath}) && cp /data/local/tmp/chrome-prefs.json ${prefsPath} && chown $owner ${prefsPath} && rm /data/local/tmp/chrome-prefs.json`);
    chromeReady = /"using_virtual_view_structure":true/.test(sh(`cat ${prefsPath}`));
  }
  if (!chromeReady) console.log("note  Chrome could not be set to use the autofill service: the browser part is skipped");
}

// ---------- the server on this computer ----------
const persist = mkdtempSync(join(tmpdir(), "cap-android-e2e-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const base = `http://localhost:${TEST_PORT}`;
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(TEST_PORT), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `PUBLIC_ORIGIN:${base}`,
    "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let wlog = "";
child.stdout.on("data", (d) => (wlog += d));
child.stderr.on("data", (d) => (wlog += d));
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${wlog}`);
  await sleep(500);
}
// the phone's localhost:PORT is this computer's (a secure context, like the real https server)
adb("reverse", `tcp:${TEST_PORT}`, `tcp:${TEST_PORT}`);

// a sign-in page of "another site" for the autofill check: the phone reaches it as localhost and as
// 127.0.0.1 (two different sites); the page writes what was filled where uiautomator can read it
const loginPage = `<!doctype html><html><head><meta name="viewport" content="width=device-width"><title>Sign in</title></head><body>
<form onsubmit="return false"><label>Email <input id="user" name="username" type="email" autocomplete="username"></label><br>
<label>Password <input id="pass" name="password" type="password" autocomplete="current-password"></label><br><button>Sign in</button></form>
<p id="out">filled: none</p><script>const o=()=>{const u=document.getElementById("user").value,p=document.getElementById("pass").value;document.getElementById("out").textContent=u||p?"filled: user="+u+" pass="+p.length:"filled: none"};addEventListener("input",o,true);addEventListener("change",o,true);setInterval(o,500)</script></body></html>`;
// #2187: a sign-in form that is really sent (POST to /done, a new page): Android asks to save it
const signinPage = `<!doctype html><html><head><meta name="viewport" content="width=device-width"><title>Sign in</title></head><body>
<form action="/done" method="post"><label>User <input id="suser" name="username" type="text" autocomplete="username"></label><br>
<label>Password <input id="spass" name="password" type="password" autocomplete="current-password"></label><br><button id="sgo">Sign in</button></form>
<p id="sout">typed: none</p><script>setInterval(()=>{const u=document.getElementById("suser").value,p=document.getElementById("spass").value;document.getElementById("sout").textContent="typed: user="+u+" pass="+p.length},300)</script></body></html>`;
const fillServer = createServer((req, res) => {
  res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
  if (req.url?.startsWith("/signin")) res.end(signinPage);
  else if (req.url?.startsWith("/done")) (req.resume(), res.end(`<!doctype html><html><body><p id="done">signed in</p></body></html>`));
  else res.end(loginPage);
});
await new Promise((r) => fillServer.listen(0, "127.0.0.1", r));
const FILL_PORT = fillServer.address().port;
adb("reverse", `tcp:${FILL_PORT}`, `tcp:${FILL_PORT}`);

let browser;
try {
  // a freshly booted emulator can refuse an install while its storage service is still starting
  for (let i = 1; ; i++) {
    try {
      adb("install", "-r", "-t", apk);
      break;
    } catch (e) {
      if (i >= 12) throw e;
      await sleep(5000);
    }
  }
  adb("shell", "pm", "clear", PKG);

  // the lock screen can come up late after a boot: the app would start behind it and never be drawn (#3260).
  // A "System UI isn't responding" dialog left from the boot kills System UI when Home closes it: do that now.
  for (let i = 0; isEmulator && i < 5 && /Application Not Responding/.test(adb("shell", "dumpsys", "window", "windows")); i++) {
    console.log("note  closing a \"not responding\" dialog left from the boot");
    adb("shell", "input", "keyevent", "KEYCODE_HOME");
    await sleep(20_000);
  }
  if (keyguardUp()) await wakeUnlock();

  // ---------- outside the test the screen cannot be captured ----------
  adb("shell", "am", "start", "-W", "-n", `${PKG}/.MainActivity`);
  // on a busy PC the first start's window can take longer than a fixed wait: read until it is there (#3259)
  let mine = "";
  for (const deadline = Date.now() + 60_000; !/\bfl=/.test(mine) && Date.now() < deadline; ) {
    await sleep(2500);
    const win = adb("shell", "dumpsys", "window", "windows");
    mine = win.split(/\n(?=\s*Window #)/).find((b) => b.includes(`${PKG}/${PKG}.MainActivity`)) ?? "";
  }
  ok(/\bSECURE\b/.test(mine), "the app's window is marked secure (no screenshots, blank in recent apps)");
  // MASVS-PLATFORM-3: other apps' overlays are hidden over the vault (Android 12+)
  if (Number(adb("shell", "getprop", "ro.build.version.sdk")) >= 31)
    ok(/HIDE_NON_SYSTEM_OVERLAY_WINDOWS/.test(mine), "other apps cannot draw over the app's window (tapjacking)");
  adb("shell", "am", "force-stop", PKG);

  // ---------- start the app the way the test does (screenshots allowed, no browser opens) ----------
  const logMark = Date.now();
  adb("logcat", "-c");
  // #1659: the YubiKey bridge answers with the fake key, and the NFC time limit is 20 s instead of minutes
  adb("shell", "am", "start", "-W", "-n", `${PKG}/.MainActivity`, "--ez", "cap.test", "true", "--ez", "cap.test.fakekey", "true", "--ei", "cap.test.keySeconds", String(KEY_SECONDS));
  let pid = "";
  for (let i = 0; i < 50 && !pid; i++) {
    try {
      pid = adb("shell", "pidof", PKG);
    } catch {}
    if (!pid) await sleep(200);
  }
  if (!pid) throw new Error("the app did not start");
  const appLog = () => adb("logcat", "-d", "-s", "cap-android");
  const keysLog = () => adb("logcat", "-d", "-s", "cap-keys");
  const waitLog = async (re, ms = 20_000, read = appLog) => {
    for (const deadline = Date.now() + ms; Date.now() < deadline; await sleep(300)) if (re.test(read())) return true;
    return false;
  };
  /** The app is on the page's lock screen (#3259: nothing is asked for to get there). */
  /**
   * #5169: the screen going off and the app leaving the screen no longer lock the vault. Where the test needs the
   * lock screen it locks on the page (capLock: what the page's own Lock button does). True when the page is locked.
   */
  const closeKept = async () => {
    try {
      const st = await Promise.race([
        page.evaluate(() => ({
          keep: globalThis.capKeepOpen === true,
          locked: !!document.querySelector('[data-testid="locked"], [data-testid="passcode"]') || (!document.querySelector('[data-testid="account-menu"]') && !!document.querySelector('input[type="password"]')),
        })),
        sleep(5000).then(() => null),
      ]);
      if (!st) return false;
      if (st.locked) return true;
      if (!st.keep) return false;
      console.log("note  the vault stayed open (#5169): the test locks it on the page");
      if ((await page.evaluate(() => globalThis.capLock())) !== true) return false;
      // before #5169 the app loaded the page again here; the tests after this wait on a freshly loaded page
      // (a navigation an earlier check refused stays "in flight" for the test's locators otherwise)
      {
        const asked = (keysLog().match(/asks for the owner again/g) ?? []).length;
        await Promise.race([page.reload({ waitUntil: "commit" }).catch(() => {}), sleep(20_000)]);
        await fingerIfAsked(asked);
      }
      // the lock screen is drawn (a reload the app started at the same moment is waited out)
      for (const deadline = Date.now() + 60_000; Date.now() < deadline; await sleep(500)) {
        const up = await Promise.race([
          page.evaluate(() => !document.querySelector('[data-testid="account-menu"]') && !!document.querySelector('input[type="password"], [data-testid="passcode"]')).catch(() => false),
          sleep(4000).then(() => false),
        ]);
        if (up) return true;
      }
      console.log(`note  the page locked but its lock screen did not come:\n${appLog()}`);
      return true;
    } catch {
      return false;
    }
  };
  /** `keep`: the screen that opens is another one (the autofill picker, the save screen): the vault's own page is left as it is. */
  const passGate = async ({ keep = false } = {}) => {
    for (let i = 0; i < 3; i++) {
      if (await waitLog(/shows the lock screen/, keep ? 20_000 : 4000)) return;
      if (!keep) {
        if (await closeKept()) return;
        if (await waitLog(/shows the lock screen/, 16_000)) return;
      }
      // the system can come back locked under the test (RegionSampling): unlock the phone and bring the app up again
      if (keyguardUp()) await wakeUnlock();
      adb("shell", "am", "start", "-n", `${PKG}/.MainActivity`);
    }
    throw new Error(`the app did not show its lock screen:\n${appLog()}`);
  };
  const logged = (re) => (appLog().match(re) ?? []).length;
  /** The master password was sent: the app asks for the owner, finger 1 answers. `since` = logged(/gate: asking/g) before. */
  const approve = async (since) => {
    for (const deadline = Date.now() + 30_000; Date.now() < deadline && logged(/gate: asking/g) <= since; ) await sleep(300);
    if (logged(/gate: asking/g) <= since) throw new Error(`the app did not ask for the fingerprint:\n${appLog()}`);
    const opened = logged(/gate: open/g);
    await sleep(1500);
    adb("emu", "finger", "touch", "1");
    for (const deadline = Date.now() + 10_000; Date.now() < deadline; await sleep(300)) if (logged(/gate: open/g) > opened) return;
    throw new Error(`the fingerprint was not taken:\n${appLog()}`);
  };
  /** When the Keystore asks for the owner again (the minute after the gate is over), give it finger 1. */
  const fingerIfAsked = async (since) => {
    for (let i = 0; i < 20; i++) {
      if ((keysLog().match(/asks for the owner again/g) ?? []).length > since) {
        await sleep(1500);
        adb("emu", "finger", "touch", "1");
        return true;
      }
      await sleep(300);
    }
    return false;
  };
  ok(/ready http:\/\/localhost/.test(appLog()), "the app checked the vault inside it and started");
  // the WebView can be driven over DevTools in debug builds only (Playwright's Android support, through adb)
  [browser] = await _android.devices();
  if (!browser) throw new Error("Playwright sees no Android device");
  const webview = await browser.webView({ pkg: PKG }, { timeout: 60_000 });
  let page = await webview.page();
  for (let i = 0; i < 100 && !page.url().startsWith(base); i++) await sleep(200);
  if (!page.url().startsWith(base)) throw new Error(`no vault page: ${page.url()}`);
  const problems = [];
  page.on("pageerror", (e) => problems.push(String(e)));
  // what the page says in its dialogs (#3370: where a file was saved)
  const said = [];
  // #5701: `answer.yes = false` says no to the next questions; `answer.shot` takes a picture of the next question
  // #5774: `answer.byHand = true` leaves the next question and notices open, for the test to press OK with a tap like a
  // finger (a dialog answered over CDP can leave its frame on the screen: that is the test's doing, not the app's)
  const answer = { yes: true, shot: "", byHand: false };
  page.on("dialog", async (d) => {
    said.push(d.message());
    if (d.type() === "confirm" && answer.shot) {
      await sleep(1200);
      shot(answer.shot);
      answer.shot = "";
    }
    if (answer.byHand) return;
    return answer.yes || d.type() !== "confirm" ? d.accept() : d.dismiss();
  });
  const asks = (re) => said.filter((m) => re.test(m)).length;
  /**
   * #5774: a dialog answered over CDP is over for the page, but the WebView leaves its Android frame on the screen
   * (seen on the emulator: the frame of an earlier notice behind the next question). A finger never gets there, so
   * before a picture or a check of the screen the test presses OK on what CDP left. Call it with no dialog pending.
   */
  const pressLeftOver = async () => {
    let n = 0;
    for (; n < 6; n++) {
      let xml = "";
      try {
        adb("shell", "uiautomator", "dump", "/data/local/tmp/ui.xml");
        xml = adb("shell", "cat", "/data/local/tmp/ui.xml");
      } catch {}
      const m = /<node [^>]*resource-id="android:id\/button1"[^>]*>/.exec(xml);
      if (!m) break;
      const [x1, y1, x2, y2] = /bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/.exec(m[0]).slice(1).map(Number);
      adb("shell", "input", "tap", String((x1 + x2) >> 1), String((y1 + y2) >> 1));
      await sleep(1000);
    }
    if (n) console.log(`note  ${n} frame(s) of dialogs answered over CDP were still on the screen: pressed OK by hand`);
    return n;
  };
  /** #3370: the names in the phone's Downloads folder. */
  const downloads = () => {
    try {
      return adb("shell", "ls -1 /sdcard/Download/ 2>/dev/null || true").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    } catch {
      return [];
    }
  };

  /** #5731: the files this test put into the phone's Downloads (the emulator keeps them between runs) are removed. */
  const sweepDownloads = () => {
    try {
      // through the phone's media index (a bare rm leaves the rows behind, and the next save with that name fails)
      for (const like of ["cap-export-%", "cap-security-recovery-code%", "receipt-5731%"]) adb("shell", `content delete --uri content://media/external/downloads --where "_display_name LIKE '${like}'"`);
    } catch (e) {
      console.log("note  could not clear the test's files from Downloads:", String(e?.message ?? e).split("\n")[0]);
    }
  };
  if (/^emulator-/.test(adb("get-serialno"))) sweepDownloads();

  // ---------- the app opens on the lock screen; the master password needs the fingerprint (T-37, #3259) ----------
  ok(await waitLog(/shows the lock screen/), "the app opens on the page's lock screen");
  await sleep(1500);
  ok(!/gate: asking/.test(appLog()), "opening the app asks for no fingerprint");
  try {
    await page.getByRole("button", { name: "Create an account" }).or(page.getByTestId("unsupported")).waitFor({ timeout: 60_000 });
  } catch (e) {
    shot("android-fail.png");
    console.log("url:", page.url(), "\ntext:", (await page.locator("body").innerText().catch(() => "")).slice(0, 600), "\nproblems:", problems, "\napp:", appLog());
    throw e;
  }

  // ---------- a phone whose WebView is too old (no X25519 before Chrome 133) is told to update it ----------
  if (await page.getByTestId("unsupported").isVisible()) {
    ok(/Android System WebView/.test(await page.getByTestId("unsupported").innerText()), "an old WebView: the app asks to update Android System WebView");
    shot("android-old-webview.png");
    throw new Error("this emulator's WebView is too old to run the vault (X25519 needs Chrome 133+): use a newer system image");
  }

  // ---------- the code comes from inside the app ----------
  ok(!/GET \/app\.js|GET \/ 200|GET \/\s/.test(wlog), "the server is not asked for the vault's code");
  ok(/CAPSecurityAndroid\//.test(await page.evaluate(() => navigator.userAgent)), "the page knows it is in the Android app");
  ok(!(await page.evaluate(async () => (await navigator.serviceWorker?.getRegistrations())?.length ?? 0)), "no service worker runs in the app");
  ok(await page.evaluate(() => isSecureContext), "the vault runs in a secure context");
  shot("android-start.png");

  // ---------- register, add an item ----------
  const email = `android-${Date.now()}@example.test`;
  const master = "android app walnut ferry harbor 2026"; // no context words alone (#1467 refuses "<app> app master password")
  await page.getByRole("button", { name: "Create an account" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByLabel("Repeat master password").fill(master);
  // audit T-12: a new vault gets a device key by default; this flow uses the password alone
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.getByRole("button", { name: "Create account" }).click();
  ok(await waitLog(/gate: asking/), "sending the master password asks for the fingerprint");
  await sleep(1500);
  shot("android-gate.png");
  adb("emu", "finger", "touch", "2");
  // the emulator sometimes drops a touch sent while the prompt is still coming up: once more then (#3411)
  if (!(await waitLog(/gate: not recognized/, 10_000))) adb("emu", "finger", "touch", "2");
  ok(await waitLog(/gate: not recognized/), "a finger the phone does not know is refused");
  await sleep(1000);
  ok(!/gate: open/.test(appLog()) && !(await page.getByTestId("recovery-code").count()), "a refused finger sends nothing");
  adb("emu", "finger", "touch", "1");
  ok(await waitLog(/gate: open/), "the enrolled finger lets the master password be used");
  await page.getByTestId("recovery-code").waitFor({ timeout: 120_000 });
  // #3370 (点検書 F-2): a WebView cannot follow a blob: download; the app writes the file into Downloads and says so
  const dlBefore = downloads();
  // #5701 (MASA 1.1.1.1): a file in clear is asked about first; "no" hands nothing to the app
  {
    const savedThen = (appLog().match(/save: saved \d+ bytes/g) ?? []).length;
    answer.yes = false;
    answer.shot = "android-plain-ask-recovery.png";
    await page.getByTestId("recovery-download").click();
    for (const until = Date.now() + 15_000; !asks(/recovery code goes into Downloads on this phone, not encrypted/) && Date.now() < until; ) await sleep(200);
    ok(asks(/recovery code goes into Downloads on this phone, not encrypted/) === 1, "the recovery code's Download asks first, saying the file lands in Downloads unencrypted");
    await sleep(2500);
    answer.yes = true;
    ok((appLog().match(/save: saved \d+ bytes/g) ?? []).length === savedThen && downloads().length === dlBefore.length, `"no": nothing is saved (Downloads has ${downloads().length} file(s), ${dlBefore.length} before)`);
  }
  await page.getByTestId("recovery-download").click();
  ok(await waitLog(/save: saved \d+ bytes/), "the recovery code's Download hands the file to the app, which saves it");
  for (const until = Date.now() + 10_000; !said.some((m) => /Saved in Downloads/.test(m)) && Date.now() < until; ) await sleep(200);
  ok(said.some((m) => /Saved in Downloads: cap-security-recovery-code\.txt/.test(m)), `the screen says the file is in Downloads (${said.at(-1) ?? "nothing said"})`);
  const codeFile = downloads().find((n) => !dlBefore.includes(n) && /^cap-security-recovery-code.*\.txt$/.test(n));
  const codeText = codeFile ? adb("shell", `cat '/sdcard/Download/${codeFile}'`) : "";
  ok(!!codeFile && codeText.includes((await page.getByTestId("recovery-code").textContent()).trim()), `the file is in the phone's Downloads with the code in it (${codeFile ?? "no new file"})`);
  ok(!/save: saved[^\n]*[A-Z0-9]{4}-[A-Z0-9]{4}/.test(appLog()), "the log has the size only, not the code");
  await page.getByRole("button", { name: "Continue" }).click();
  try {
    // a new account is asked a few questions first (every answer is optional): skip them
    const skip = page.getByRole("button", { name: "Skip", exact: true });
    await skip.or(page.getByRole("button", { name: "New item" })).first().waitFor({ timeout: 30_000 });
    if (await skip.isVisible()) await skip.click();
    await page.getByRole("button", { name: "New item" }).click({ timeout: 30_000 });
  } catch (e) {
    console.log("text:", (await page.locator("body").innerText().catch(() => "")).slice(0, 800), "\nproblems:", problems, "\napp:", appLog());
    throw e;
  }
  await page.getByLabel("Title").fill("Android Bank");
  await page.getByLabel("Website").fill("https://bank.example"); // #3370: the import below finds it again by site and user name
  await page.getByLabel("Username").fill("dave");
  await page.locator('input[name="item-password"]').fill("a-long-android-password");
  await page.getByRole("button", { name: "Save" }).click();
  try {
    await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 60_000 });
  } catch (e) {
    console.log("text:", (await page.locator("body").innerText().catch(() => "")).slice(0, 800), "\nproblems:", problems, "\nserver:", wlog.slice(-1500));
    throw e;
  }
  ok(true, "register and save an item through the server");
  const fits = await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1);
  ok(fits, "the page fits the phone's width (no sideways scrolling)");
  shot("android-list.png");

  // ---------- #5707 (MASA 1.1.2.1, MASTG-TEST-0006): the keyboard is told a hidden card number is a number password ----------
  {
    /** The inputType values the phone's input method service holds for this app's focused field (dumpsys input_method). */
    const imeDump = () => adb("shell", "dumpsys", "input_method");
    const inputTypes = (dump) => [...dump.matchAll(/inputType=0x([0-9a-f]+)/g)].map((m) => parseInt(m[1], 16));
    const excerpt = (dump) => dump.split("\n").filter((l) => /inputType=|packageName=|fieldId=|mCurFocusedWindow|mInputShown|mCurClient/.test(l)).join("\n");
    const NUMBER_PASSWORD = 0x12; // TYPE_CLASS_NUMBER | TYPE_NUMBER_VARIATION_PASSWORD
    const focusAndRead = async (want) => {
      let dump = "";
      for (const until = Date.now() + 20_000; Date.now() < until; await sleep(700)) {
        await page.getByLabel("Card number").click();
        await sleep(800);
        dump = imeDump();
        if (dump.includes(PKG) && want(inputTypes(dump))) break;
      }
      return dump;
    };
    // the notices answered over CDP above can leave their frame on the screen (#5774); a window over the page
    // keeps the keyboard from hearing about the field: press OK by hand until none is left
    await pressLeftOver();
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Type").selectOption("card");
    await page.getByLabel("Card number").waitFor();
    await page.getByLabel("Card number").fill("4242 4242 4242 4242");
    const hiddenDump = await focusAndRead((t) => t.length > 0 && t[0] === NUMBER_PASSWORD);
    const hiddenTypes = inputTypes(hiddenDump);
    ok(hiddenTypes[0] === NUMBER_PASSWORD, `the hidden card number reaches the keyboard as numberPassword (inputType 0x${(hiddenTypes[0] ?? 0).toString(16)}, all: ${hiddenTypes.map((t) => "0x" + t.toString(16)).join(" ")})`);
    await sleep(2000);
    shot("android-card-number-hidden.png");
    await page.locator('label.field:has(input[name="card_number"])').getByRole("button", { name: /^(Show|Hide)$/ }).click();
    const shownDump = await focusAndRead((t) => t.length > 0 && t[0] !== NUMBER_PASSWORD);
    const shownTypes = inputTypes(shownDump);
    const shownAttrs = await page.getByLabel("Card number").evaluate((el) => ({ type: el.type, inputmode: el.inputMode, focused: document.activeElement === el }));
    ok(shownAttrs.type === "text" && (await page.getByLabel("Card number").inputValue()) === "4242 4242 4242 4242", `"Show" makes it a text field again and keeps the number (${JSON.stringify(shownAttrs)})`);
    await sleep(2000);
    shot("android-card-number-shown.png");
    const settledDump = imeDump();
    console.log(`note  after "Show" the phone's input method service lists inputType ${inputTypes(shownDump).slice(0, 3).map((t) => "0x" + t.toString(16)).join(" ")} … (2 s later: ${inputTypes(settledDump).slice(0, 3).map((t) => "0x" + t.toString(16)).join(" ")}); ${shownTypes.length} entries`);
    if (shots) {
      writeFileSync(join(shots, "android-card-inputtype.txt"), `# dumpsys input_method, card number hidden\n${excerpt(hiddenDump)}\n\n# after "Show"\n${excerpt(shownDump)}\n`);
      writeFileSync(join(shots, "android-card-ime-hidden-full.txt"), hiddenDump);
      writeFileSync(join(shots, "android-card-ime-shown-full.txt"), settledDump);
    }
    // leave the form without saving: the sections below count on the list as it was
    await page.evaluate(() => {
      history.pushState(null, "", "/");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await page.getByRole("button", { name: "New item" }).waitFor({ timeout: 30_000 });
  }

  // ---------- #3370 (点検書 F-2・F-3): an export goes into Downloads; the system's file picker opens for an import ----------
  {
    const go = async (path, testid) => {
      await page.evaluate((p) => {
        history.pushState(null, "", p);
        dispatchEvent(new PopStateEvent("popstate"));
      }, path);
      await page.getByTestId(testid).waitFor({ timeout: 60_000 });
    };
    const uiDump = () => {
      try {
        adb("shell", "uiautomator", "dump", "/data/local/tmp/ui.xml");
        return adb("shell", "cat", "/data/local/tmp/ui.xml");
      } catch {
        return "";
      }
    };
    const uiTap = (re, xml) => {
      for (const m of xml.matchAll(/<node [^>]*>/g)) {
        if (!re.test(m[0])) continue;
        const [a, b, c, d] = /bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/.exec(m[0]).slice(1).map(Number);
        adb("shell", "input", "tap", String((a + c) >> 1), String((b + d) >> 1));
        return true;
      }
      return false;
    };
    // the export (in clear, so the import needs no password): written by the app, said on the screen
    await go("/account/export", "export");
    const expBefore = downloads();
    const savedBefore = logged(/save: saved \d+ bytes/g);
    const askedBefore = logged(/gate: asking/g);
    // #5701: the encrypted export is the default and is saved with no question about a file in clear
    {
      const clearAsks = asks(/in clear|not encrypted|decrypted/);
      ok((await page.locator('select[name="export-format"]').inputValue()) === "encrypted", "the export is encrypted by default");
      await page.locator('input[name="export-master"]').fill(master);
      await page.locator('input[name="export-password"]').fill("export file password 5731");
      await page.locator('input[name="export-password2"]').fill("export file password 5731");
      await page.getByRole("button", { name: "Export", exact: true }).click();
      for (const until = Date.now() + 60_000; Date.now() < until && logged(/save: saved \d+ bytes/g) <= savedBefore; await sleep(300)) {
        if (logged(/gate: asking/g) > askedBefore && !/gate: open[\s\S]*$/.test(appLog().split("gate: asking").at(-1))) {
          await sleep(1500);
          adb("emu", "finger", "touch", "1");
          await sleep(2000);
        }
      }
      for (const until = Date.now() + 10_000; !said.some((m) => /Saved in Downloads: cap-export-.*encrypted/.test(m)) && Date.now() < until; ) await sleep(200);
      const encFile = downloads().find((n) => !expBefore.includes(n) && /^cap-export-.*\.encrypted.*\.json$/.test(n)); // a second run on the same phone: "….encrypted (1).json"
      ok(!!encFile && asks(/in clear|not encrypted|decrypted/) === clearAsks, `the encrypted export lands in Downloads with no question (${encFile ?? "no new file"})`);
      ok(!/Android Bank|a-long-android-password/.test(encFile ? adb("shell", `cat '/sdcard/Download/${encFile}'`) : "Android Bank"), "the encrypted file shows no item in clear");
      shot("android-export-encrypted.png");
    }
    const savedMid = logged(/save: saved \d+ bytes/g);
    const askedMid = logged(/gate: asking/g);
    const clearBefore = asks(/Export every password in clear/);
    const plainBefore = downloads();
    // what CDP answered so far is cleared first: from here on only a finger answers, and nothing may be left
    await pressLeftOver();
    answer.shot = "android-plain-ask-export.png";
    answer.byHand = true;
    const saidMid = said.length;
    await page.locator('select[name="export-format"]').selectOption("json");
    await page.locator('input[name="export-master"]').fill(master);
    // #5774: the question is answered with a tap on OK too (the click only returns once the question is closed)
    const clicking = page.getByRole("button", { name: "Export", exact: true }).click().catch((e) => console.log("note  the click on Export:", String(e?.message ?? e).split("\n")[0]));
    let askTapped = false;
    for (const until = Date.now() + 40_000; Date.now() < until && !askTapped; await sleep(700)) {
      if (answer.shot) continue; // the picture of the question comes first
      const xml = uiDump();
      if (/Export every password in clear/.test(xml) && uiTap(/resource-id="android:id\/button1"/, xml)) askTapped = true;
    }
    ok(askTapped, "the question before the export in clear is answered with a tap on OK");
    await clicking;
    for (const until = Date.now() + 60_000; Date.now() < until && logged(/save: saved \d+ bytes/g) <= savedMid; await sleep(300)) {
      // the master password is sent again: the app may ask for the owner
      if (logged(/gate: asking/g) > askedMid && !/gate: open[\s\S]*$/.test(appLog().split("gate: asking").at(-1))) {
        await sleep(1500);
        adb("emu", "finger", "touch", "1");
        await sleep(2000);
      }
    }
    ok(logged(/save: saved \d+ bytes/g) > savedMid, "an export is handed to the app, which saves it");
    ok(asks(/Export every password in clear/) === clearBefore + 1, `the export in clear asks once (${asks(/Export every password in clear/) - clearBefore})`);
    for (const until = Date.now() + 10_000; !said.some((m) => /Saved in Downloads: cap-export-/.test(m)) && Date.now() < until; ) await sleep(200);
    const expFile = downloads().find((n) => !plainBefore.includes(n) && /^cap-export-.*\.json$/.test(n) && !/encrypted/.test(n));
    ok(said.some((m) => /Saved in Downloads: cap-export-/.test(m)) && !!expFile, `the screen says so and the file is in the phone's Downloads (${expFile ?? "no new file"})`);
    ok(/Android Bank/.test(expFile ? adb("shell", `cat '/sdcard/Download/${expFile}'`) : ""), "the saved file is the export (the item is in it)");
    // #5774: the two notices after the save ("Saved in Downloads" and "Delete the file…") are closed with a tap on OK,
    // as a finger would: no frame of them is left on the screen (#5731 saw a grey frame behind the next question)
    {
      const dialogUp = (xml) => /resource-id="android:id\/(message|button1)"/.test(xml);
      let tapped = 0;
      for (const until = Date.now() + 30_000; Date.now() < until && tapped < 2; await sleep(700)) {
        const xml = uiDump();
        if (dialogUp(xml) && uiTap(/resource-id="android:id\/button1"/, xml)) {
          tapped++;
          await sleep(1500);
        }
      }
      answer.byHand = false;
      const notices = said.slice(saidMid).filter((m) => /Saved in Downloads: cap-export-|Delete the file from Downloads/.test(m)).length;
      ok(tapped === 2 && notices === 2, `both notices after the save are closed with a tap on OK (${tapped} tapped, ${notices} said)`);
      await sleep(1500);
      const after = uiDump();
      shot("android-save-after-ok.png");
      ok(!!after && !dialogUp(after) && !/text="(Saved in Downloads|Delete the file from Downloads)/.test(after), "no notice or frame of one is left on the screen once OK is tapped");
      ok((await page.locator('select[name="export-format"]').count()) === 1, "the export screen is back under the finger once the notices are closed");
    }
    shot("android-export-saved.png");

    // the import: "Choose file" opens the phone's own picker; the vault stays open behind it
    await go("/account/import", "import");
    const startsThen = logged(/ready http/g);
    const locksThen = logged(/shows the lock screen/g);
    const stopsThen = logged(/stop behind the file picker: not locking/g);
    const pickedThen = logged(/file picker: \d+ file\(s\)/g);
    await page.locator('input[name="import-file"]').click();
    let xml = "";
    for (const until = Date.now() + 30_000; Date.now() < until; await sleep(700)) {
      xml = uiDump();
      if (/package="com\.(google\.)?android\.documentsui"/.test(xml)) break;
    }
    const pickerUp = /package="com\.(google\.)?android\.documentsui"/.test(xml);
    ok(pickerUp, "tapping the file box opens the phone's file picker");
    if (!pickerUp) console.log("note  no picker:", adb("shell", "pm list packages -d; pm list packages | grep -i documentsui; cmd package query-activities -a android.intent.action.OPEN_DOCUMENT -c android.intent.category.OPENABLE -t '*/*' | head -30; true"), "\n", adb("logcat", "-d", "-t", "400").split("\n").filter((l) => /AndroidRuntime|ActivityTaskManager|cap-android|Exception/.test(l)).slice(-40).join("\n"));
    ok(await waitLog(/stop behind the file picker: not locking/, 15_000) && logged(/stop behind the file picker: not locking/g) > stopsThen, "the app does not lock while a file is being chosen");
    await sleep(1500);
    shot("android-file-picker.png");
    // the exported file: in the list shown (Recent), else through the Downloads root
    const nameRe = new RegExp(`text="${(expFile ?? "cap-export-").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`);
    let tapped = false;
    for (let i = 0; i < 12 && !tapped && pickerUp; i++) {
      xml = uiDump();
      tapped = uiTap(nameRe, xml);
      if (tapped) break;
      if (i === 2) uiTap(/content-desc="Show roots"/, xml);
      else if (i === 3) uiTap(/text="Downloads"/, xml);
      await sleep(1500);
    }
    ok(tapped, `the exported file is offered in the picker (${expFile})`);
    ok(await waitLog(/file picker: 1 file\(s\)/, 20_000) && logged(/file picker: \d+ file\(s\)/g) > pickedThen, "the chosen file comes back to the page");
    await sleep(1500);
    ok(logged(/ready http/g) === startsThen && logged(/shows the lock screen/g) === locksThen && (await page.getByTestId("import").isVisible().catch(() => false)), "back from the picker the vault is still open on the import page");
    ok((await page.locator('input[name="import-file"]').evaluate((el) => el.files?.[0]?.name ?? "")) === (expFile ?? "?"), "the file box holds the chosen file");
    await page.locator('select[name="import-duplicates"]').selectOption("replace");
    await page.getByRole("button", { name: "Import", exact: true }).click();
    const doneText = await page.getByTestId("import").locator('p.notice[role="status"]:not([hidden])').innerText({ timeout: 90_000 }).catch(() => "");
    ok(/CAP SECURITY[^:]*: 0 added, 1 replaced/.test(doneText), `the chosen file is imported (${doneText || (await page.getByTestId("import").innerText().catch(() => "")).slice(-200)})`);
    if (!doneText) console.log("note  the import did not finish; server:", wlog.slice(-1200), "\nproblems:", problems, "\napp:", appLog().slice(-600));
    shot("android-import-done.png");
    await page.evaluate(() => {
      history.pushState(null, "", "/");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 30_000 });
    // #5701: an attachment is decrypted into Downloads only after the question; "no" saves nothing
    {
      const body = `receipt ${randomBytes(8).toString("hex")}`;
      // attachments are a paid feature on the cloud edition: the plan row is written here and taken away after
      const sql = (q) => JSON.parse(execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "--local", "--persist-to", persist, "--json", "--command", q], { cwd: serverDir, env, encoding: "utf8" }))[0].results;
      const acctId = sql(`SELECT id FROM account WHERE email = '${email}'`)[0].id;
      sql(`INSERT INTO account_plan (account_id, plan, status, period_end, created_at, updated_at) VALUES ('${acctId}', 'plus', 'active', ${Date.now() + 30 * 864e5}, 0, 0)`);
      await go("/account/plan", "plan");
      await page.evaluate(() => {
        history.pushState(null, "", "/");
        dispatchEvent(new PopStateEvent("popstate"));
      });
      await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 30_000 });
      await page.getByTestId("items").getByText("Android Bank").click();
      await page.getByRole("button", { name: "Add file" }).waitFor({ state: "visible", timeout: 30_000 });
      await page.locator('input[name="attachment"]').setInputFiles({ name: "receipt-5731.txt", mimeType: "text/plain", buffer: Buffer.from(body) });
      await page.getByTestId("attachments").getByText("receipt-5731.txt").waitFor({ timeout: 60_000 });
      await page.getByRole("button", { name: "Save" }).click();
      await page.getByTestId("items").getByText("Android Bank").click();
      const dl = page.getByTestId("attachments").getByRole("button", { name: "Download" });
      await dl.waitFor({ timeout: 30_000 });
      const attBefore = downloads();
      const savedThen = logged(/save: saved \d+ bytes/g);
      const asksThen = asks(/attachment is saved decrypted in Downloads on this phone/);
      await pressLeftOver();
      answer.yes = false;
      answer.shot = "android-plain-ask-attachment.png";
      await dl.click();
      for (const until = Date.now() + 30_000; asks(/attachment is saved decrypted in Downloads on this phone/) === asksThen && Date.now() < until; ) await sleep(200);
      ok(asks(/attachment is saved decrypted in Downloads on this phone/) === asksThen + 1, "an attachment's Download asks first, saying it is saved decrypted in Downloads");
      await sleep(2500);
      answer.yes = true;
      ok(logged(/save: saved \d+ bytes/g) === savedThen && downloads().length === attBefore.length, `"no": the attachment is not saved (${downloads().length} file(s), ${attBefore.length} before)`);
      await dl.click();
      for (const until = Date.now() + 30_000; logged(/save: saved \d+ bytes/g) === savedThen && Date.now() < until; ) await sleep(300);
      await sleep(1000);
      const attFile = downloads().find((n) => !attBefore.includes(n) && /^receipt-5731.*\.txt$/.test(n));
      ok(!!attFile && adb("shell", `cat '/sdcard/Download/${attFile}'`).includes(body), `"yes": the attachment is in Downloads with the same bytes (${attFile ?? "no new file"})`);
      sql(`DELETE FROM attachment WHERE account_id = '${acctId}'`);
      sql(`DELETE FROM account_plan WHERE account_id = '${acctId}'`);
      await page.evaluate(() => {
        history.pushState(null, "", "/");
        dispatchEvent(new PopStateEvent("popstate"));
      });
      await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 30_000 });
    }
    if (/^emulator-/.test(adb("get-serialno"))) {
      sweepDownloads();
      ok(!downloads().some((n) => /^(cap-export-|cap-security-recovery-code|receipt-5731)/.test(n)), `the test's files are gone from Downloads (${downloads().length} left)`);
    }
    if (process.env.CAP_ONLY_SAVE === "1") throw new Error(`stopped after the save and file picker checks (#3370):\n${appLog()}`);
  }

  // ---------- the web build in the app gives the v2 contact code with its QR (#1763, #1813) ----------
  await page.evaluate(() => {
    history.pushState(null, "", "/sharing");
    dispatchEvent(new PopStateEvent("popstate"));
  });
  await page.locator('[data-testid="my-contact-code"]', { hasText: "." }).waitFor({ timeout: 60_000 });
  const myCode = (await page.getByTestId("my-contact-code").textContent()) ?? "";
  ok(/^c2\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{43}$/.test(myCode), "the app's sharing screen gives a v2 contact code (c2.<id>.<key hash>)");
  await page.getByRole("button", { name: "Show QR code" }).click();
  ok((await page.getByTestId("my-contact-qr").locator("svg.qr path").count()) === 1, "the contact code is shown as a QR code");
  ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), "the contact code and QR fit the phone's width");
  await page.getByTestId("my-contact-qr").scrollIntoViewIfNeeded();
  shot("android-contact-qr.png");
  await page.evaluate(() => {
    history.pushState(null, "", "/");
    dispatchEvent(new PopStateEvent("popstate"));
  });
  await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 30_000 });

  // ---------- #3260: a USB keyboard comes and goes (a YubiKey plugged in is one too): the vault stays open ----------
  // A made-up keyboard with a YubiKey's USB numbers, through Android's own hid command (it lives while stdin is open).
  // 1050:0403 (OTP+FIDO): Android 16 itself calls 1050:0407 (a YubiKey 5 as it comes) no alphabetic keyboard and changes
  // nothing for it. The emulator always has a keyboard of its own: as root it is taken away for this check.
  const root = isEmulator && adb("shell", "id", "-u") === "0";
  const ownKeyboard = (way) => root && adb("shell", `cd /sys/bus/serio/drivers/atkbd && echo -n serio0 > ${way} 2>/dev/null; true`);
  const keyboardNow = () => /-(nokeys|qwerty|12key)\b/.exec(adb("shell", "am", "get-config"))?.[1] ?? "?";
  const starts = () => logged(/ready http/g);
  const kbWait = async (want) => {
    for (let i = 0; i < 40 && (keyboardNow() === "qwerty") !== want; i++) await sleep(500);
    await sleep(2500);
    return keyboardNow();
  };
  ownKeyboard("unbind");
  const kbBefore = await kbWait(false);
  // (taking it away is such a change already)
  const startsBefore = starts();
  if (startsBefore > 1) {
    ok(false, `the screen was started over when the emulator's own keyboard went (${startsBefore} starts)`);
    if (process.env.CAP_ONLY_KEYBOARD !== "1") throw new Error(appLog());
  }
  const hid = spawn(adbPath, ["shell", "hid", "-"], { stdio: ["pipe", "ignore", "pipe"] });
  let hidLog = "";
  hid.stderr.on("data", (d) => (hidLog += d));
  // the standard boot keyboard report descriptor (USB HID 1.11, appendix B.1, without the LEDs)
  const descriptor = [5, 1, 9, 6, 161, 1, 5, 7, 25, 224, 41, 231, 21, 0, 37, 1, 117, 1, 149, 8, 129, 2, 149, 1, 117, 8, 129, 1, 149, 6, 117, 8, 21, 0, 37, 101, 5, 7, 25, 0, 41, 101, 129, 0, 192];
  hid.stdin.write(JSON.stringify({ id: 1, command: "register", name: "CAP test YubiKey", vid: 0x1050, pid: 0x0403, bus: "usb", descriptor }) + "\n");
  const kbIn = await kbWait(true);
  const inOk = starts() === startsBefore && (await page.getByText("Android Bank").count().catch(() => 0)) > 0;
  hid.stdin.end();
  const kbOut = await kbWait(false);
  hid.kill();
  ownKeyboard("bind");
  await sleep(2000);
  const outOk = starts() === startsBefore && (await page.getByText("Android Bank").count().catch(() => 0)) > 0;
  ok(kbBefore === "nokeys" && kbIn === "qwerty" && kbOut === "nokeys", `a USB keyboard really came and went (${kbBefore} > ${kbIn} > ${kbOut})${hidLog ? ": " + hidLog.slice(0, 300) : ""}`);
  ok(inOk, "plugging in a USB keyboard (a YubiKey) does not start the app's screen over: the vault stays open");
  ok(outOk, "pulling it out does not either");
  if (process.env.CAP_ONLY_KEYBOARD === "1") throw new Error(`stopped after the keyboard check:\n${appLog()}`);
  if (!inOk || !outOk) throw new Error(`the screen was started over (${startsBefore} > ${starts()} starts):\n${appLog()}`);

  // CAP_ONLY_YUBIKEY=1: after register-and-save, go straight to the #1659 section (the emulator falls over
  // in the autofill and lock sections often enough that the YubiKey section is otherwise never reached; #1802)
  const onlyKey = process.env.CAP_ONLY_YUBIKEY === "1";
  if (onlyKey) console.log("note  CAP_ONLY_YUBIKEY=1: only register/save and the #1659 section run");
  if (!onlyKey) {
  // ---------- the device key lives in the Keystore, not in the page's storage (audit T-37) ----------
  const prefs = () => {
    try {
      return adb("shell", "run-as", PKG, "cat", "shared_prefs/cap.devicekeys.xml");
    } catch {
      return "";
    }
  };
  const dkInPage = () => page.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith("cap.dk:")));
  await page.evaluate(() => {
    history.pushState(null, "", "/security/device-key");
    dispatchEvent(new PopStateEvent("popstate"));
  });
  const dks = page.getByTestId("device-key-section");
  await dks.getByLabel("Master password").fill(master);
  const asked0 = (keysLog().match(/asks for the owner again/g) ?? []).length;
  await dks.getByRole("button", { name: "Turn on the device key" }).click();
  await fingerIfAsked(asked0);
  const dk = (await dks.getByTestId("device-key").textContent({ timeout: 60_000 })).trim();
  ok(/^CAPK(-[A-Z2-7]{1,5}){6}$/.test(dk), "the device key is turned on in the app");
  ok(/made the Keystore key \(user authentication required\)/.test(keysLog()) && /stored \(wrapped by the Keystore\)/.test(keysLog()), "the device key is wrapped by a Keystore key that needs the fingerprint or PIN");
  ok((await dkInPage()).length === 0, "the device key is not in the WebView's localStorage");
  const p1 = prefs();
  const plain = dk.replace(/-/g, "");
  ok(/name="dk\.[0-9a-f]{64}"/.test(p1) && !p1.includes(dk) && !p1.includes(plain) && !p1.includes(email.toLowerCase()), "the app keeps the device key encrypted, under a hash of the email");
  // an older app left a device key in localStorage: it moves into the Keystore and leaves the page
  await page.evaluate(() => localStorage.setItem("cap.dk:old@example.test", "CAPK-OLDKE-YOLDK-EYOLD-KEYOL-DKEYO-LDKEY"));
  const asked1 = (keysLog().match(/asks for the owner again/g) ?? []).length;
  await page.reload();
  await fingerIfAsked(asked1);
  for (let i = 0; i < 40 && (await dkInPage().catch(() => ["?"])).length; i++) await sleep(250);
  ok((await dkInPage()).length === 0 && (prefs().match(/name="dk\./g) ?? []).length === 2, "a device key an older app kept in localStorage is moved into the Keystore");
  // (#5169: the vault is kept open on this phone, so the reload comes back to this page with no sign-in screen;
  //  the page's own "Master password" box is not the lock screen's)
  const signBtn = page.getByRole("button", { name: /^(Sign in|Unlock)$/ });
  await signBtn.or(page.getByTestId("account-menu")).first().waitFor({ timeout: 60_000 });
  if (await signBtn.isVisible()) {
    await page.getByLabel("Master password", { exact: true }).fill(master);
    const asked2 = (keysLog().match(/asks for the owner again/g) ?? []).length;
    const g2 = logged(/gate: asking/g);
    await signBtn.click();
    await approve(g2);
    await fingerIfAsked(asked2);
  }
  await page.evaluate(() => {
    history.pushState(null, "", "/");
    dispatchEvent(new PopStateEvent("popstate"));
  });
  await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 60_000 });
  await page.locator("footer.lang select").selectOption("ja");
  await page.getByText("すべてのフォルダ").first().waitFor({ state: "attached" });
  await sleep(300);
  shot("android-list-ja.png");
  await page.locator("footer.lang select").selectOption("en");
  await page.getByRole("button", { name: "New item" }).waitFor();

  // ---------- the Google Play bridge (plans are bought through the store inside the app) ----------
  // An emulator without Play (or without the plans listed) must still answer: the page shows the
  // store's error instead of waiting forever.
  const storeCall = (m) =>
    page.evaluate(
      (msg) =>
        new Promise((resolve) => {
          const id = "t" + Math.random().toString(36).slice(2);
          const timer = setTimeout(() => resolve({ timeout: true }), 20_000);
          const on = (e) => {
            const r = JSON.parse(String(e.data));
            if (r.id !== id) return;
            clearTimeout(timer);
            window.CAPStore.removeEventListener("message", on);
            resolve(r);
          };
          window.CAPStore.addEventListener("message", on);
          window.CAPStore.postMessage(JSON.stringify({ ...msg, id }));
        }),
      m,
    );
  const storeLog = () => adb("logcat", "-d", "-s", "cap-store");
  ok(await page.evaluate(() => typeof window.CAPStore?.postMessage === "function" && typeof window.CAPStore?.call !== "function"), "the app gives the vault page its store bridge (a message listener, no JavascriptInterface)");
  const listed = await storeCall({ op: "products", ids: ["cap.premium.month", "cap.family.year"] });
  ok(!listed.timeout && (listed.ok === true ? Array.isArray(listed.products) : typeof listed.error === "string"), `the store bridge answers a product request (${JSON.stringify(listed)})`);
  const odd = await storeCall({ op: "nothing" });
  ok(odd.ok === false && !odd.timeout, `an unknown request is refused (${JSON.stringify(odd)})`);
  const blind = await storeCall({ op: "buy", product: "cap.unknown", token: "x" });
  ok(blind.ok === false, `buying a plan the store did not list is refused (${JSON.stringify(blind)})`);
  // a frame inside the vault page (about:blank, same origin; srcdoc is refused by Trusted Types) is not the
  // top frame: if the bridge is there at all, its message is dropped, unanswered
  const framed = await page.evaluate(
    () =>
      new Promise((resolve) => {
        const f = document.createElement("iframe");
        document.body.append(f);
        setTimeout(() => {
          const bridge = f.contentWindow?.CAPStore;
          if (!bridge || typeof bridge.postMessage !== "function") return resolve({ bridge: false }), f.remove();
          const timer = setTimeout(() => (resolve({ bridge: true, answered: false }), f.remove()), 4000);
          bridge.addEventListener("message", () => (clearTimeout(timer), resolve({ bridge: true, answered: true }), f.remove()));
          bridge.postMessage(JSON.stringify({ op: "products", ids: ["cap.premium.month"], id: "frame" }));
        }, 500);
      }),
  );
  ok(!framed.answered && (!framed.bridge || /not the top frame/.test(storeLog())), `a frame below the top does not get the store (${JSON.stringify(framed)})`);

  // ---------- the plan page (where plans are bought) opens in the app ----------
  await page.evaluate(() => {
    history.pushState(null, "", "/account/plan");
    dispatchEvent(new PopStateEvent("popstate"));
  });
  await page.getByTestId("plan").waitFor({ timeout: 30_000 });
  ok((await page.getByTestId("store-offers").count()) === 1, "the plan page opens in the app, with its place for the store's offers");
  shot("android-plan.png");
  await page.evaluate(() => {
    history.pushState(null, "", "/");
    dispatchEvent(new PopStateEvent("popstate"));
  });
  await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 30_000 });

  // ---------- the app stays on the vault ----------
  await page.evaluate(() => {
    const a = document.createElement("a");
    a.href = "https://example.com/elsewhere";
    document.body.append(a);
    a.click();
  });
  await sleep(1000);
  ok(new URL(page.url()).origin === base && /external https:\/\/example\.com\/elsewhere/.test(appLog()), "a link to another site does not leave the vault (it would open in the browser)");
  await page.evaluate(() => window.open("https://example.com/popup", "_blank"));
  await sleep(800);
  ok(new URL(page.url()).origin === base && (await page.getByTestId("items").getByText("Android Bank").isVisible()), "window.open does not replace the vault");
  } // CAP_ONLY_YUBIKEY (#1802)

  // ---------- locking (the screen turning off, going to the background) ----------
  // On the emulator the RegionSampling abort (see above) can still take the whole system down right after
  // the screen goes off or a screenshot is taken; the app is killed with it. Then: wait for the system,
  // start the app again, take its page again and unlock there (the vault must come back all the same).
  const recover = async () => {
    console.log("note  the emulator's system restarted under the test (RegionSampling): starting the app again");
    for (const deadline = Date.now() + 180_000; ; ) {
      await sleep(5000);
      try {
        if (adb("shell", "getprop", "sys.boot_completed") === "1") break;
      } catch {}
      if (Date.now() > deadline) throw new Error("the emulator did not come back");
    }
    await sleep(10_000);
    await wakeUnlock();
    adb("reverse", `tcp:${TEST_PORT}`, `tcp:${TEST_PORT}`);
    adb("reverse", `tcp:${FILL_PORT}`, `tcp:${FILL_PORT}`);
    adb("logcat", "-c");
    adb("shell", "am", "start", "-n", `${PKG}/.MainActivity`);
    await passGate();
    page = await (await browser.webView({ pkg: PKG }, { timeout: 120_000 })).page();
    page.on("pageerror", (e) => problems.push(String(e)));
    page.on("dialog", (d) => d.accept());
    // (#5169: the app started again finds the vault open when it was kept on this phone)
    await page.getByLabel("Master password", { exact: true }).or(page.getByTestId("items").getByText("Android Bank")).first().waitFor({ timeout: 60_000 });
    if (!(await page.getByLabel("Master password", { exact: true }).isVisible())) await closeKept();
    await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 60_000 });
  };
  const unlock = async () => {
    try {
      await unlockOnce();
    } catch (e) {
      if (!/has been closed/.test(String(e))) throw e;
      await recover();
      await unlockOnce();
    }
  };
  const unlockOnce = async () => {
    const emailBox = page.getByLabel("Email");
    if (await emailBox.isVisible()) await emailBox.fill(email);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    const asked = (keysLog().match(/asks for the owner again/g) ?? []).length;
    const gates = logged(/gate: asking/g);
    await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
    await approve(gates);
    // the device key comes out of the Keystore (within a minute of the fingerprint, or after another one)
    await fingerIfAsked(asked);
    await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 120_000 });
  };
  const masterBox = () => page.getByLabel("Master password", { exact: true });
  const pinBox = () => page.getByTestId("passcode");
  const bank = () => page.getByTestId("items").getByText("Android Bank");
  /** #5435: the session is kept a moment after the list is drawn (keeper.ts sets "cap.quick"). */
  const keptMark = () => page.waitForFunction(() => localStorage.getItem("cap.quick") === "1", null, { timeout: 60_000 });
  const toPath = (path) =>
    page.evaluate((to) => {
      history.pushState(null, "", to);
      dispatchEvent(new PopStateEvent("popstate"));
    }, path);
  /** The app is closed for good and started again (the same start as at the top), and its page is taken anew. */
  const startAgain = async () => {
    adb("shell", "am", "force-stop", PKG);
    adb("logcat", "-c");
    adb("shell", "am", "start", "-W", "-n", `${PKG}/.MainActivity`, "--ez", "cap.test", "true", "--ez", "cap.test.fakekey", "true", "--ei", "cap.test.keySeconds", String(KEY_SECONDS));
    if (!(await waitLog(/shows the lock screen/, 60_000))) throw new Error(`the app did not come up again:\n${appLog()}`);
    // the WebView of the new process, by its own socket: { pkg } can still answer with the one of the process just stopped
    let now = "";
    for (const deadline = Date.now() + 30_000; Date.now() < deadline && !now; await sleep(300)) {
      try {
        now = adb("shell", "pidof", PKG).trim().split(/\s+/)[0] ?? "";
      } catch {}
    }
    if (!now) throw new Error("the app did not start again");
    const asked = (keysLog().match(/asks for the owner again/g) ?? []).length;
    page = await (await browser.webView({ socketName: `webview_devtools_remote_${now}` }, { timeout: 120_000 })).page();
    page.on("pageerror", (e) => problems.push(String(e)));
    page.on("dialog", (d) => d.accept());
    for (let i = 0; i < 100 && !page.url().startsWith(base); i++) await sleep(200);
    // the kept vault opens with the device key: the Keystore can ask for the owner again
    await fingerIfAsked(asked);
  };
  /** How often the autofill picker and the save screen asked for the master password. */
  const askedMaster = { pick: 0, save: 0 };

  if (!onlyKey) {
  // ---------- the autofill service (audit T-37) ----------
  // The service sees only the form's structure and offers one entry; choosing it opens the picker (the
  // vault again, behind the fingerprint), which fills the chosen login's user name and password only,
  // and only on the site it is saved for.
  const fillUser = "fill-user";
  const fillPass = "fill-password-2026";
  // the refused link and window.open above leave a navigation that never finishes in Playwright's view:
  // go home and back (the app locks and reloads), then unlock
  adb("logcat", "-c");
  const sysBeforeHome = systemPid();
  adb("shell", "input", "keyevent", "KEYCODE_HOME");
  await sleep(2000);
  adb("shell", "am", "start", "-n", `${PKG}/.MainActivity`);
  try {
    await passGate();
  } catch (e) {
    // the task snapshot taken on Home can take the emulator's whole system down (it comes back locked,
    // or still on FallbackHome): start over from there; anything else is a real failure
    if (!isEmulator || (!keyguardUp() && systemPid() === sysBeforeHome)) throw e;
    await recover();
  }
  try {
    await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 30_000 });
  } catch (e) {
    // the system can also go down just after the gate opened: the page is gone with the app's process (#1802)
    if (!isEmulator || !/has been closed/.test(String(e))) throw e;
    await recover();
  }
  await unlock();
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByLabel("Title").fill("Fill Site");
  await page.getByLabel("Website").fill(`http://localhost:${FILL_PORT}/login`);
  await page.getByLabel("Username").fill(fillUser);
  await page.locator('input[name="item-password"]').fill(fillPass);
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("Fill Site").waitFor({ timeout: 60_000 });

  /** uiautomator's view of the screen; tap(re) taps the first node whose attributes match. */
  const ui = () => {
    try {
      adb("shell", "uiautomator", "dump", "/data/local/tmp/ui.xml");
      return adb("shell", "cat", "/data/local/tmp/ui.xml");
    } catch {
      return "";
    }
  };
  const tap = (re, xml = ui()) => {
    for (const m of xml.matchAll(/<node [^>]*>/g)) {
      if (!re.test(m[0])) continue;
      const [a, b, c, d] = /bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/.exec(m[0]).slice(1).map(Number);
      adb("shell", "input", "tap", String((a + c) >> 1), String((b + d) >> 1));
      return true;
    }
    return false;
  };
  const waitUi = async (re, ms = 15_000) => {
    for (const deadline = Date.now() + ms; Date.now() < deadline; await sleep(500)) if (re.test(ui())) return true;
    return false;
  };
  const fillLog = () => adb("logcat", "-d", "-s", "cap-fill");
  const service = `${PKG}/${PKG}.CapAutofillService`;
  const before = adb("shell", "settings", "get", "secure", "autofill_service");

  // the system lists the app among the autofill services (the screen Settings opens to pick one)
  let inSettings = false;
  for (let i = 0; i < 2 && !inSettings; i++) {
    // a second try: right after the emulator's system restarts, Settings may not come up the first time
    adb("shell", "am", "start", "-W", "-a", "android.settings.REQUEST_SET_AUTOFILL_SERVICE", "-d", `package:${PKG}`);
    inSettings = await waitUi(/text="CAP SECURITY"/);
  }
  ok(inSettings, "the phone's autofill settings list CAP SECURITY");
  shot("android-autofill-settings.png");
  if (inSettings && tap(/text="CAP SECURITY"/)) {
    // "Change your preferred service to CAP SECURITY?" (Android 14+), or an older "Make sure you trust this app"
    if (await waitUi(/text="(Change|OK)"/, 5000)) tap(/text="(Change|OK)"/);
  }
  await sleep(1500);
  if (adb("shell", "settings", "get", "secure", "autofill_service") !== service) adb("shell", "settings", "put", "secure", "autofill_service", service);
  ok(adb("shell", "settings", "get", "secure", "autofill_service") === service, "CAP SECURITY is the phone's autofill service");
  adb("shell", "input", "keyevent", "KEYCODE_BACK");

  if (!chromeReady || process.env.CAP_SKIP_BROWSER_FILL === "1") {
    // CAP_SKIP_BROWSER_FILL=1: an emulator whose system goes down each time the picker opens over Chrome
    // (hasReadColorBufferDma) can still check the rest, the YubiKey among it (#1802). Said in the log, never silent.
    console.log(chromeReady ? "note  CAP_SKIP_BROWSER_FILL=1: the browser fill is NOT checked in this run" : "note  no Chrome set up for autofill on this phone: the browser fill is not checked");
  } else {
    const context = page.context();
    /** Open a page in Chrome, tap its user name box and pick "Fill with CAP SECURITY"; returns the picker's page. */
    const pickInOnce = async (url) => {
      adb("shell", "am", "force-stop", CHROME);
      // after a system restart under the test (RegionSampling) the lock screen is up and Chrome would open behind it
      await wakeUnlock();
      // the system drops the chosen service when the app's process is restarted: choose it again before each page
      if (adb("shell", "settings", "get", "secure", "autofill_service") !== service) adb("shell", "settings", "put", "secure", "autofill_service", service);
      adb("logcat", "-c");
      // starting Chrome can take the emulator's system down too (am answers "Broken pipe"): wait for it
      // to come back, unlock, choose the service again and start Chrome once more
      for (let attempt = 0; ; attempt++) {
        try {
          adb("shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", url, CHROME);
          break;
        } catch (e) {
          if (!isEmulator || attempt >= 2) throw e;
          console.log("note  the emulator's system restarted while Chrome started: trying again");
          for (const deadline = Date.now() + 180_000; ; ) {
            await sleep(5000);
            try {
              if (adb("shell", "getprop", "sys.boot_completed") === "1" && /package:/.test(adb("shell", "pm", "path", CHROME))) break;
            } catch {}
            if (Date.now() > deadline) throw new Error("the emulator did not come back");
          }
          await sleep(10_000);
          await wakeUnlock();
          if (adb("shell", "settings", "get", "secure", "autofill_service") !== service) adb("shell", "settings", "put", "secure", "autofill_service", service);
          adb("logcat", "-c");
        }
      }
      for (let i = 0; i < 20; i++) {
        // the system can also go down just after Chrome started (am answered): the lock screen comes back
        // over Chrome and the page's field never shows. Unlock, choose the service again, open the page again (#1802)
        if (isEmulator && i % 5 === 4 && keyguardUp()) {
          console.log("note  the lock screen came back over Chrome (the emulator's system restarted): opening the page again");
          await wakeUnlock();
          if (adb("shell", "settings", "get", "secure", "autofill_service") !== service) adb("shell", "settings", "put", "secure", "autofill_service", service);
          adb("logcat", "-c");
          adb("shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", url, CHROME);
        }
        const x = ui();
        if (/resource-id="user"/.test(x)) break;
        // Chrome's first questions (notifications, sign-in): say no
        tap(/text="(No thanks|No, thanks|Not now)"|resource-id="com.android.chrome:id\/negative_button"/, x);
        await sleep(1000);
      }
      const known = new Set(context.pages());
      for (let i = 0; i < 3; i++) {
        tap(/resource-id="user"/);
        if (await waitUi(/text="(Fill with CAP SECURITY|CAP SECURITY で入力)"/, 8000)) break;
        // BACK would close Chrome's tab when no keyboard is up, and the app's gate comes to the front (#2195):
        // leave the box by tapping the page's text instead, then tap the box again
        adb("shell", "input", "keyevent", "KEYCODE_ESCAPE");
        tap(/resource-id="out"/);
        await sleep(1500);
      }
      const offered = /fill: offered for web /.test(fillLog()) && tap(/text="(Fill with CAP SECURITY|CAP SECURITY で入力)"/);
      ok(offered, `Chrome offers "Fill with CAP SECURITY" on ${url}`);
      shot("android-autofill-offer.png");
      if (!offered) throw new Error(`Chrome did not offer the fill on ${url}:\n${fillLog()}`);
      await passGate({ keep: true });
      let picker = null;
      for (let i = 0; i < 120 && !picker; i++) {
        picker = context.pages().find((p) => !known.has(p) && !p.isClosed() && /\/fill$/.test(new URL(p.url()).pathname)) ?? null;
        // after a system restart the app runs in a new process: its WebViews are not in the old context
        if (!picker && i % 10 === 9) {
          for (const wv of browser.webViews()) {
            if (wv.pkg() !== PKG) continue;
            try {
              const p = await wv.page();
              if (!known.has(p) && !p.isClosed() && /\/fill$/.test(new URL(p.url()).pathname)) picker = p;
            } catch {}
          }
        }
        if (!picker) await sleep(500);
      }
      if (!picker) throw new Error(`the picker's page did not appear:\n${appLog()}\n${fillLog()}`);
      picker.on("pageerror", (e) => problems.push(String(e)));
      // the picker's vault starts locked, like the app after the fingerprint: unlock it there
      await picker.getByLabel("Master password", { exact: true }).or(picker.getByTestId("fill")).first().waitFor({ timeout: 60_000 });
      if (await picker.getByLabel("Master password", { exact: true }).isVisible()) {
        askedMaster.pick++;
        const emailBox = picker.getByLabel("Email");
        if (await emailBox.isVisible()) await emailBox.fill(email);
        await picker.getByLabel("Master password", { exact: true }).fill(master);
        const asked = (keysLog().match(/asks for the owner again/g) ?? []).length;
        const gates = logged(/gate: asking/g);
        await picker.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
        await approve(gates);
        await fingerIfAsked(asked);
      }
      await picker.getByTestId("fill").waitFor({ timeout: 120_000 });
      return picker;
    };
    // The emulator's system can go down between Chrome's offer and the picker (the picker's process dies with it):
    // when it restarted under one try, take the page from the start again; the checks of the lost try do not count (#1802)
    const pickIn = async (url) => {
      for (let attempt = 0; ; attempt++) {
        const pid = systemPid();
        const failed = failures;
        try {
          return await pickInOnce(url);
        } catch (e) {
          if (!isEmulator || attempt >= 2 || systemPid() === pid) throw e;
          failures = failed;
          console.log(`note  the emulator's system restarted while filling on ${url}: trying the page again`);
          for (const deadline = Date.now() + 180_000; ; ) {
            await sleep(5000);
            try {
              if (adb("shell", "getprop", "sys.boot_completed") === "1" && /package:/.test(adb("shell", "pm", "path", CHROME))) break;
            } catch {}
            if (Date.now() > deadline) throw new Error("the emulator did not come back");
          }
          await sleep(10_000);
        }
      }
    };

    // the site the login is saved for: listed, and the chosen login is filled
    await keptMark();
    const p1 = await pickIn(`http://localhost:${FILL_PORT}/login`);
    ok(askedMaster.pick === 0, "#5217: the vault is open on this phone: the autofill picker lists the logins without asking for the master password");
    const shown = await p1.getByTestId("fill").innerText();
    ok((await p1.getByTestId("fill-site").innerText()) === "localhost" && /Fill Site/.test(shown) && !/Android Bank/.test(shown), "the picker lists only the logins saved for this site");
    shot("android-autofill-pick.png");
    await p1.getByTestId("fill-item").first().click();
    ok(await waitLog(/pick: filled 2 field\(s\) for localhost/, 20_000, fillLog), "the picker fills the user name and the password");
    ok(await waitUi(new RegExp(`filled: user=${fillUser} pass=${fillPass.length}`)), "Chrome's form holds the chosen login");
    shot("android-autofill-filled.png");

    // another site (127.0.0.1 is not localhost): nothing to pick, and the app refuses the login even if asked
    const p2 = await pickIn(`http://127.0.0.1:${FILL_PORT}/login`);
    ok((await p2.getByTestId("fill-site").innerText()) === "127.0.0.1" && (await p2.getByTestId("fill-none").isVisible()) && !(await p2.getByTestId("fill-item").count()), "on another site the picker lists no login");
    const forced = await p2.evaluate(
      (m) =>
        new Promise((resolve) => {
          const id = "forced";
          const timer = setTimeout(() => resolve({ timeout: true }), 10_000);
          window.CAPFill.addEventListener("message", (e) => {
            const r = JSON.parse(String(e.data));
            if (r.id === id) clearTimeout(timer), resolve(r);
          });
          window.CAPFill.postMessage(JSON.stringify({ ...m, id }));
        }),
      { op: "fill", username: fillUser, password: fillPass, url: `http://localhost:${FILL_PORT}/login`, match: "", domain: "" },
    );
    ok(forced.ok === false && /not saved for this site/.test(forced.error ?? "") && /pick: refused an item that is not for 127\.0\.0\.1/.test(fillLog()), `the app refuses a login saved for another site (${JSON.stringify(forced)})`);
    await p2.getByTestId("fill-cancel").click();
    ok(await waitLog(/pick: cancelled/, 10_000, fillLog), "cancel closes the picker");
    await sleep(1500);
    ok(/filled: none/.test(ui()) && !/pick: filled/.test(fillLog()), "nothing is filled on another site");
    shot("android-autofill-other.png");
    // ---------- #2187: save after signing in ----------
    // A sign-in sent in Chrome: Android asks "Save to CAP SECURITY?"; Save opens the vault at /save behind the
    // fingerprint, which asks once more and saves (or updates the password of the login saved for that user).
    const saveIn = async (user, pass) => {
      adb("shell", "am", "force-stop", CHROME);
      await wakeUnlock();
      if (adb("shell", "settings", "get", "secure", "autofill_service") !== service) adb("shell", "settings", "put", "secure", "autofill_service", service);
      adb("logcat", "-c");
      // the fill offer is a popup that can take the typed keys (one box then stays empty): the page says what it
      // holds, so open it again until both boxes hold what was typed (#2195)
      const want = `typed: user=${user} pass=${pass.length}`;
      for (let attempt = 0; ; attempt++) {
        adb("shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", `http://localhost:${FILL_PORT}/signin?t=${attempt}`, CHROME);
        for (let i = 0; i < 20 && !/resource-id="suser"/.test(ui()); i++) await sleep(1000);
        for (const [id, value] of [["suser", user], ["spass", pass]]) {
          tap(new RegExp(`resource-id="${id}"`));
          await sleep(1500);
          // ESC closes the fill offer and with it the box's focus: tap the box again before typing
          adb("shell", "input", "keyevent", "KEYCODE_ESCAPE");
          await sleep(500);
          tap(new RegExp(`resource-id="${id}"`));
          await sleep(700);
          adb("shell", "input", "text", value);
        }
        if (await waitUi(new RegExp(want.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), 3000)) break;
        if (attempt >= 3) throw new Error(`the sign-in form did not take the typed login:\n${ui()}`);
        console.log("note  a box of the sign-in form missed the typed keys (the fill offer took them): opening it again");
        // a fresh Chrome: leaving the half-typed form by navigating could itself ask to save it
        adb("shell", "am", "force-stop", CHROME);
        await wakeUnlock();
        adb("logcat", "-c");
      }
      const known = new Set(context.pages());
      tap(/resource-id="sgo"/);
      const asked = await waitUi(/text="(Save|保存)"/, 20_000);
      shot("android-save-prompt.png");
      ok(asked && /save: plain http/.test(fillLog()) === false, "after the sign-in is sent Android asks to save it to CAP SECURITY");
      if (!asked) throw new Error(`no save prompt:\n${fillLog()}`);
      tap(/text="(Save|保存)"/);
      ok(await waitLog(/save: asked for web localhost/, 20_000, fillLog), "Save starts the vault's save screen for this site");
      await passGate({ keep: true });
      let saver = null;
      for (let i = 0; i < 120 && !saver; i++) {
        saver = context.pages().find((p) => !known.has(p) && !p.isClosed() && /\/save$/.test(new URL(p.url()).pathname)) ?? null;
        if (!saver) await sleep(500);
      }
      if (!saver) throw new Error(`the save screen did not appear:\n${appLog()}\n${fillLog()}`);
      saver.on("pageerror", (e) => problems.push(String(e)));
      await saver.getByLabel("Master password", { exact: true }).or(saver.getByTestId("save")).first().waitFor({ timeout: 60_000 });
      // #5169: with the vault open on this phone the save screen comes at once; locked, it shows nothing before the unlock
      if (await saver.getByLabel("Master password", { exact: true }).isVisible()) ok(!(await saver.getByTestId("save").isVisible()), "the save screen shows nothing before the vault is unlocked");
      if (await saver.getByLabel("Master password", { exact: true }).isVisible()) {
        askedMaster.save++;
        const emailBox = saver.getByLabel("Email");
        if (await emailBox.isVisible()) await emailBox.fill(email);
        await saver.getByLabel("Master password", { exact: true }).fill(master);
        const before = (keysLog().match(/asks for the owner again/g) ?? []).length;
        const gates = logged(/gate: asking/g);
        await saver.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
        await approve(gates);
        await fingerIfAsked(before);
      }
      await saver.getByTestId("save").waitFor({ timeout: 120_000 });
      return saver;
    };
    // a new user name on the site: "Save this login?"
    const s1 = await saveIn("new-user", "new-password-2187");
    ok(askedMaster.save === 0, "#5217: the vault is open on this phone: the save screen opens without asking for the master password");
    ok((await s1.getByTestId("save-site").innerText()) === "localhost" && (await s1.getByTestId("save-user").innerText()) === "new-user" && (await s1.getByTestId("save-save").innerText()) === "Save", "the save screen asks to save a new login for localhost with the sent user name");
    ok(!(await s1.getByTestId("save").innerText()).includes("new-password-2187"), "the save screen never shows the password");
    shot("android-save-ask.png");
    await s1.getByTestId("save-save").click();
    ok(await waitLog(/save: saved for localhost/, 20_000, fillLog), "Save puts the new login in the vault and closes");
    // the user name saved before (Fill Site) with a new password: "Update the saved password?"
    const s2 = await saveIn(fillUser, "changed-password-2187");
    ok((await s2.getByTestId("save-save").innerText()) === "Update" && (await s2.getByTestId("save-update").isVisible()), "the same site and user name asks to update the saved password");
    shot("android-save-update.png");
    await s2.getByTestId("save-save").click();
    ok(await waitLog(/save: updated for localhost/, 20_000, fillLog), "Update changes the saved password and closes");
    // the same login again: nothing to save
    const s3 = await saveIn(fillUser, "changed-password-2187");
    ok(await s3.getByTestId("save-same").isVisible(), "a login already saved with this password asks nothing more");
    await s3.getByTestId("save-cancel").click();
    ok(await waitLog(/save: cancelled/, 10_000, fillLog), "closing the save screen saves nothing");
    ok(!/new-password-2187|changed-password-2187|new-user/.test(fillLog() + appLog()), "neither the user name nor the password is in the log");

    // closing Chrome brings the app back to the front, and it asks for the fingerprint at once:
    // clear the log before, not after, or that line is lost and `am start` below only finds it on top (#1802)
    adb("logcat", "-c");
    adb("shell", "am", "force-stop", CHROME);
  }
  if (before && before !== "null" && before !== service) adb("shell", "settings", "put", "secure", "autofill_service", before);
  else if (before !== service) adb("shell", "settings", "delete", "secure", "autofill_service");

  // back to the app: it was locked behind Chrome and the picker; unlock it for the checks below
  if (!chromeReady || process.env.CAP_SKIP_BROWSER_FILL === "1") adb("logcat", "-c");
  adb("shell", "am", "start", "-n", `${PKG}/.MainActivity`);
  try {
    await passGate();
  } catch (e) {
    if (!keyguardUp()) throw e;
    await recover();
  }
  await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 30_000 });
  await unlock();

  // ---------- #5169: the screen turning off leaves the vault open ----------
  await keptMark();
  adb("logcat", "-c");
  adb("shell", "input", "keyevent", "KEYCODE_SLEEP");
  await sleep(1500);
  await wakeUnlock();
  ok(await waitLog(/lock (screen off|background) \(the vault stays open\)/, 15_000), "the screen went off: the app asks the page and leaves the vault open");
  await sleep(1500);
  ok(await bank().isVisible(), "after the screen was off the items are still on the screen: nothing is asked");
  ok(!appLog().split("\n").some((l) => /lock (screen off|background)/.test(l) && !/stays open/.test(l)) && !/shows the lock screen/.test(appLog()), "no lock and no reload were logged");
  shot("android-stays-open.png");

  // ---------- #5169: going to the background leaves the vault open ----------
  adb("logcat", "-c");
  adb("shell", "input", "keyevent", "KEYCODE_HOME");
  await sleep(2000);
  adb("shell", "am", "start", "-n", `${PKG}/.MainActivity`);
  ok(await waitLog(/lock background \(the vault stays open\)/, 15_000), "home: the app leaves the vault open");
  await sleep(1500);
  ok((await bank().isVisible()) && !(await masterBox().isVisible()), "home and back again: the items are on the screen, nothing is asked");

  // ---------- #5217: the app closed and started again; the four-digit passcode ----------
  await startAgain();
  ok(await bank().waitFor({ timeout: 120_000 }).then(() => true, () => false) && (await masterBox().count()) === 0 && (await pinBox().count()) === 0, "the app closed and started again: the vault is open, with no master password and no passcode asked");
  await toPath("/security/lock");
  await page.getByTestId("passcode-new").fill("2580");
  await page.getByTestId("passcode-again").fill("2580");
  await page.getByTestId("passcode-save").click();
  ok(await page.getByTestId("passcode-saved").filter({ hasText: "The passcode is set." }).waitFor({ timeout: 60_000 }).then(() => true, () => false), "a passcode is set in the app (Security > Lock and passcode)");
  await toPath("/items");
  await bank().waitFor({ timeout: 60_000 });
  ok((await page.evaluate(() => globalThis.capLock())) === true, "the page's Lock locks the vault");
  await pinBox().waitFor({ timeout: 30_000 });
  ok(!(await page.getByText("Android Bank").count()) && !(await masterBox().isVisible().catch(() => false)), "locked with a passcode: the app asks for 4 digits, not for the master password");
  await sleep(2000); // the emulator's picture is the last frame drawn: give the lock screen time to be on it
  shot("android-locked-passcode.png");
  await startAgain();
  ok(await pinBox().waitFor({ timeout: 120_000 }).then(() => true, () => false) && !(await page.getByText("Android Bank").count()), "started again after that lock: still locked, 4 digits are asked for");
  {
    const asked = (keysLog().match(/asks for the owner again/g) ?? []).length;
    await pinBox().fill("2580");
    await fingerIfAsked(asked);
    ok(await bank().waitFor({ timeout: 120_000 }).then(() => true, () => false), "the 4 digits open the vault");
  }
  // five wrong passcodes: only the master password is left
  await keptMark();
  await page.evaluate(() => globalThis.capLock());
  for (const left of [4, 3, 2]) {
    await pinBox().waitFor({ timeout: 30_000 });
    await pinBox().fill("1111");
    await page.getByText(`Wrong passcode. ${left} tries left.`).waitFor({ timeout: 30_000 });
  }
  await pinBox().fill("1111");
  await page.getByText("Wrong passcode. 1 try left, then the master password is needed.").waitFor({ timeout: 30_000 });
  await pinBox().fill("1111");
  await masterBox().waitFor({ timeout: 30_000 });
  ok((await pinBox().count()) === 0 && (await page.getByTestId("use-passcode").count()) === 0, "five wrong passcodes: the app asks for the master password and offers the passcode no more");
  await unlock();
  ok(true, "the master password opens the vault after that");
  } // CAP_ONLY_YUBIKEY (#1802)

  // ---------- #1659: a YubiKey opens the vault through the app (the fake key), the NFC time limit locks it ----------
  const yubiLog = () => adb("logcat", "-d", "-s", "cap-yubikey");
  const screen = () => {
    adb("shell", "uiautomator", "dump", "/data/local/tmp/ui.xml");
    return adb("shell", "cat", "/data/local/tmp/ui.xml");
  };
  /** Taps the middle of the node with this content description; false when it is not on the screen. */
  const tapDesc = (desc, ui = screen()) => {
    const m = new RegExp(`content-desc="${desc}"[^>]*bounds="\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]"`).exec(ui);
    if (!m) return false;
    adb("shell", "input", "tap", String((+m[1] + +m[3]) >> 1), String((+m[2] + +m[4]) >> 1));
    return true;
  };
  /** The app's own key screen: the PIN, then Continue (the fake key answers as a key held to the phone). */
  const useKey = async (what) => {
    let ui = "";
    for (let i = 0; i < 60 && !/content-desc="cap-key-pin"/.test(ui); i++) {
      await sleep(300);
      ui = screen();
    }
    if (!/content-desc="cap-key-pin"/.test(ui)) throw new Error(`the app did not show its security key screen (${what}):\n${yubiLog()}`);
    tapDesc("cap-key-pin", ui);
    await sleep(400);
    adb("shell", "input", "text", "123456");
    await sleep(400);
    if (!tapDesc("cap-key-use")) throw new Error("no Continue button on the key screen");
  };
  adb("logcat", "-c");
  await page.evaluate(() => {
    history.pushState(null, "", "/security/passkeys");
    dispatchEvent(new PopStateEvent("popstate"));
  });
  ok(await page.getByText("When the key was held to the phone (NFC), lock the vault after").isVisible({ timeout: 15_000 }).catch(() => false), "the passkeys page offers the NFC time limit in the Android app");
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByRole("button", { name: "Add a security key (YubiKey)" }).click();
  // the PIN field is the app's own (not the page's), and Continue without the PIN is refused
  let keyUi = "";
  for (let i = 0; i < 60 && !/content-desc="cap-key-pin"/.test(keyUi); i++) {
    await sleep(300);
    keyUi = screen();
  }
  const pinNode = /<node [^>]*content-desc="cap-key-pin"[^>]*>/.exec(keyUi)?.[0] ?? "(no node)";
  ok(/password="true"/.test(pinNode), `the app shows its own PIN field for the security key (hidden as a password)${/password="true"/.test(pinNode) ? "" : ": " + pinNode}`);
  shot("android-key-pin.png");
  tapDesc("cap-key-use", keyUi);
  await sleep(800);
  ok(/(Enter the security key's PIN first|先にセキュリティキーの PIN)/.test(screen()), "Continue without the PIN asks for the PIN first");
  await useKey("register");
  ok(await waitLog(/fake key created/, 20_000, yubiLog), "the key registers through the app (CTAP2 makeCredential)");
  // the PRF output comes from one get() right after (as in a browser whose key gives none at create)
  await useKey("PRF after register");
  ok(await waitLog(/signed in over nfc with PRF/, 20_000, yubiLog), "the key gives the PRF output for the new credential");
  await page.getByText("No security keys yet.").waitFor({ state: "detached", timeout: 30_000 }).catch(() => {});
  ok(!(await page.getByText("No security keys yet.").count()), "the security key is listed on the passkeys page");

  // lock (the screen off), then open with the key instead of the master password
  adb("logcat", "-c");
  adb("shell", "input", "keyevent", "KEYCODE_SLEEP");
  await sleep(1500);
  await wakeUnlock();
  await passGate();
  await page.getByRole("button", { name: /^(Unlock|Sign in) with a passkey$/ }).waitFor({ timeout: 30_000 });
  await page.getByRole("button", { name: /^(Unlock|Sign in) with a passkey$/ }).click();
  await useKey("unlock");
  ok(!/gate: asking/.test(appLog()), "a security key opens without the fingerprint");
  try {
    // the app comes back to the page it was on (the passkeys page): open the list (#1802)
    await page.getByText("Passkeys").first().waitFor({ timeout: 30_000 });
    await page.evaluate(() => {
      history.pushState(null, "", "/items");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 15_000 });
    ok(true, "the security key opens the vault in the app (the server accepted the app's assertion, the PRF opened the vault)");
  } catch {
    ok(false, `the security key opens the vault in the app: ${(await page.locator("body").innerText().catch(() => "")).slice(0, 400)}\n${yubiLog()}`);
  }
  ok(await waitLog(new RegExp(`locks in ${KEY_SECONDS} s \\(NFC\\)`), 10_000, yubiLog), "opened over NFC: the time limit is set");
  // #3260: the reader is kept while the key lies on the phone (the fake one: 3 s), then given back, and the vault stays open
  const heldThenFreed = () => /signed in over nfc[\s\S]*gives NFC back \(the key was lifted\)/.test(yubiLog()) && /keeps NFC until the key is lifted/.test(yubiLog());
  {
    // the line of an earlier hold may still be in the log: wait for the one after this sign-in
    const freed = (await waitLog(/signed in over nfc[\s\S]*gives NFC back \(the key was lifted\)/, 15_000, yubiLog)) && heldThenFreed();
    ok(freed, `after the key opened the vault the app keeps NFC until the key is lifted${freed ? "" : "\n" + yubiLog()}`);
  }
  ok(!(appLog().split(/shows the lock screen/).at(-1) ?? "").split("\n").some((l) => /: lock /.test(l) && !/stays open/.test(l)), "lifting the key does not lock the vault");
  shot("android-key-open.png");
  // the time limit passes: the vault locks by itself
  ok(await waitLog(/lock security key time limit/, (KEY_SECONDS + 15) * 1000), "the time limit locks the vault");
  await page.getByLabel("Master password", { exact: true }).or(page.getByRole("button", { name: /^(Unlock|Sign in) with a passkey$/ })).first().waitFor({ timeout: 30_000 });
  ok(!(await page.getByText("Android Bank").count()), "after the time limit the items are gone from the screen");
  ok(!/content-desc="cap-gate"/.test(screen()), "after the time limit the app shows the lock screen, not a gate");
  // open again for the rest of the run: the master password (and the fingerprint)
  await passGate();
  await unlock();
  ok(true, "after the time limit the vault opens again");

  // ---------- #3262: "security key PIN not required": this device opens with a touch, without the PIN ----------
  // the setting itself is changed in a browser (the app's switch is off): set it in the local database
  const keyPinOptional = (on) =>
    execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "--local", "--persist-to", persist, "--command", `UPDATE account SET key_pin_optional = ${on ? 1 : 0}`], { cwd: serverDir, env, stdio: "pipe" });
  const passkeyButton = () => page.getByRole("button", { name: /^(Unlock|Sign in) with a passkey$/ });
  /** Screen off and on: the vault must be closed; then the passkey button on the lock screen is pressed. */
  const relockAndAsk = async () => {
    adb("logcat", "-c");
    adb("shell", "input", "keyevent", "KEYCODE_SLEEP");
    await sleep(1500);
    await wakeUnlock();
    await passGate();
    await passkeyButton().waitFor({ timeout: 30_000 });
    ok(!(await page.getByText("Android Bank").count()), "after the screen went off the vault is closed");
    await passkeyButton().click();
  };
  const itemsOpen = async () => {
    await passkeyButton().waitFor({ state: "detached", timeout: 30_000 });
    await page.evaluate(() => {
      history.pushState(null, "", "/items");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 15_000 });
  };
  /** The key screen of a touch without the PIN: Continue is there, the PIN field is not. */
  const touchWithoutPin = async (what) => {
    let ui = "";
    for (let i = 0; i < 60 && !/content-desc="cap-key-use"/.test(ui); i++) {
      await sleep(300);
      ui = screen();
    }
    if (!/content-desc="cap-key-use"/.test(ui)) throw new Error(`the app did not show its security key screen (${what}):\n${yubiLog()}`);
    ok(!/content-desc="cap-key-pin"/.test(ui), `${what}: the key screen has no PIN field`);
    shot("android-key-nopin.png");
    tapDesc("cap-key-use", ui);
  };

  keyPinOptional(true);
  // the first opening still needs the PIN (this device has no half of its own yet); it gets one then
  await relockAndAsk();
  await useKey("first unlock with the PIN not required");
  await itemsOpen();
  await sleep(1500); // the page stores this device's wrap
  await relockAndAsk();
  await touchWithoutPin("PIN not required");
  ok(await waitLog(/fake key answered without the PIN/, 20_000, yubiLog), "the key is asked without the PIN and without hmac-secret");
  try {
    await itemsOpen();
    ok(true, "PIN not required: a touch of the security key opens the vault in the app");
  } catch {
    ok(false, `PIN not required: a touch opens the vault: ${(await page.locator("body").innerText().catch(() => "")).slice(0, 400)}\n${yubiLog()}`);
  }
  ok(!/with PRF/.test(yubiLog()), "no PRF output goes to the page for a touch without the PIN");
  ok(await waitLog(/lock security key time limit/, (KEY_SECONDS + 15) * 1000), "opened without the PIN: the NFC time limit still locks");
  // the setting goes back to required: the touch is refused by the server and the PIN is asked as before
  keyPinOptional(false);
  await relockAndAsk();
  await touchWithoutPin("required again, the old wrap still here");
  await useKey("required again");
  await itemsOpen();
  ok(true, "PIN required again: the server refuses the touch and the vault opens with the PIN");
  await relockAndAsk();
  await useKey("required, the wrap is gone");
  await itemsOpen();
  ok(true, "PIN required: the PIN field is there from the start");

  // ---------- #4076: master password + a security key as the second step, both inside the app ----------
  // The second step used to call the WebView's own WebAuthn (Play build: "error connecting ..."). Last in the
  // run: the fake key holds one credential, so registering here replaces the one that opened the vault.
  const goTo = (path) =>
    page.evaluate((p) => {
      history.pushState(null, "", p);
      dispatchEvent(new PopStateEvent("popstate"));
    }, path);
  adb("logcat", "-c");
  await goTo("/security/keys");
  const addKey = page.getByRole("button", { name: "Add a security key", exact: true });
  await addKey.waitFor({ timeout: 30_000 });
  await page.locator('input[name="key-name"]').fill("Fake key");
  await page.locator('input[name="key-master"]').fill(master);
  await addKey.click();
  await useKey("second step: register");
  ok(await waitLog(/fake key created/, 20_000, yubiLog), "the second-step key registers through the app's bridge");
  await page.getByText("Fake key", { exact: true }).waitFor({ timeout: 30_000 });
  await page.getByTestId("account-menu").click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).waitFor({ timeout: 30_000 });
  adb("logcat", "-c");
  const emailBox = page.getByLabel("Email");
  if (await emailBox.isVisible()) await emailBox.fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  const gatesBefore = logged(/gate: asking/g);
  await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
  await approve(gatesBefore);
  // a key is the account's only second step: the page asks for it right away (seckeys.ts webSecondFactor).
  // The sign-in derives the keys first, which is slow on the emulator: wait for the key screen before the touch.
  for (const until = Date.now() + 120_000; Date.now() < until && !/content-desc="cap-key-use"/.test(screen()); ) await sleep(500);
  await touchWithoutPin("second step");
  ok(true, "after the master password the app asks for the second-step key");
  ok(await waitLog(/fake key answered without the PIN/, 20_000, yubiLog), "the second step asks the key through the app's bridge");
  try {
    await page.getByLabel("Master password", { exact: true }).waitFor({ state: "detached", timeout: 120_000 });
    await goTo("/items");
    await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 120_000 });
    ok(true, "master password + second-step security key opens the vault in the app");
  } catch {
    ok(false, `master password + second-step key: ${(await page.locator("body").innerText().catch(() => "")).slice(0, 400)}\n${yubiLog()}`);
  }

  // ---------- #5584: the phone is registered now: master password + fingerprint, and the key is not asked for ----------
  // The sign-in above passed the key in this app, so the app made its sign-in key (Android Keystore, usable only
  // after the fingerprint) and the server registered it with that answer.
  ok(await waitLog(/login key: made/, 30_000, keysLog) && (await waitLog(/login key: registered with the server/, 30_000, keysLog)), "the sign-in that passed the key registered this phone's sign-in key (Keystore)");
  await goTo("/security/keys");
  const phones = page.getByTestId("login-devices").locator("li");
  await phones.first().waitFor({ timeout: 30_000 });
  ok((await phones.count()) === 1, "the registered phone is listed on the second-step screen");
  /** Sign out, then the master password and the fingerprint (again when the Keystore's minute ran out while the keys were derived). */
  const passwordSignIn = async () => {
    await page.getByTestId("account-menu").click();
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).waitFor({ timeout: 30_000 });
    adb("logcat", "-c");
    const box = page.getByLabel("Email");
    if (await box.isVisible()) await box.fill(email);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    const gates = logged(/gate: asking/g);
    await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
    await approve(gates);
  };
  await passwordSignIn();
  try {
    // no key screen may come: wait for the vault, giving the finger again if the Keystore asks (slow emulator)
    let again = 0;
    for (const until = Date.now() + 180_000; Date.now() < until && (await page.getByLabel("Master password", { exact: true }).count()); await sleep(500)) {
      if (/content-desc="cap-key-use"/.test(screen())) throw new Error("the app asked for the security key");
      if ((keysLog().match(/asks for the owner again/g) ?? []).length > again) {
        again++;
        await sleep(1500);
        adb("emu", "finger", "touch", "1");
      }
    }
    await goTo("/items");
    await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 120_000 });
    ok(true, "a registered phone: master password + fingerprint opens the vault");
  } catch (e) {
    ok(false, `a registered phone: master password + fingerprint: ${String(e?.message ?? e).slice(0, 200)} ${(await page.locator("body").innerText().catch(() => "")).slice(0, 300)}\n${keysLog()}`);
  }
  ok(/login key: signed/.test(keysLog()), "the phone signed the server's challenge with its Keystore key");
  ok(!/fake key answered|fake key created/.test(yubiLog()) && !/content-desc="cap-key-use"/.test(screen()), "the security key was not asked for");
  // the owner removes the phone: the next master-password sign-in asks for the key again (and registers it anew)
  await goTo("/security/keys");
  await phones.first().waitFor({ timeout: 30_000 });
  // the page asks "Remove this phone?": the dialog handler above accepts
  await phones.first().getByRole("button", { name: "Remove", exact: true }).click();
  await phones.first().waitFor({ state: "detached", timeout: 30_000 });
  ok(true, "the phone is removed from the list");
  await passwordSignIn();
  for (const until = Date.now() + 180_000; Date.now() < until && !/content-desc="cap-key-use"/.test(screen()); ) await sleep(500);
  await touchWithoutPin("a removed phone");
  ok(true, "a removed phone is asked for the security key again");
  try {
    await page.getByLabel("Master password", { exact: true }).waitFor({ state: "detached", timeout: 120_000 });
    await goTo("/items");
    await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 120_000 });
    ok(true, "the removed phone signs in with the key");
  } catch {
    ok(false, `the removed phone signs in with the key: ${(await page.locator("body").innerText().catch(() => "")).slice(0, 400)}\n${yubiLog()}`);
  }

  ok(!problems.length, `no errors on the page${problems.length ? ": " + problems.join(" | ") : ""}`);
  void logMark;
} catch (e) {
  try {
    shot("android-fail.png");
  } catch {}
  throw e;
} finally {
  await browser?.close().catch(() => {});
  try {
    adb("shell", "am", "force-stop", PKG);
    adb("reverse", "--remove-all");
  } catch {}
  child.kill();
  fillServer.close();
  if (emu) {
    try {
      adb("emu", "kill");
    } catch {}
  }
}
console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
