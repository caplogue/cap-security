// End-to-end check of the Android app (v0.37): the real app on an Android emulator against the
// real Worker on this computer (wrangler dev, temporary local D1), reached from the phone through
// adb reverse.
//
//   npm run build -w @cap/web && node apps/android/scripts/copy-web.mjs --test
//   (build the debug APK: gradle assembleDebug in apps/android)
//   ANDROID_HOME=... node apps/android/test/android.mjs [--shots DIR]
//
// Checks: the vault's code comes from inside the app; register, add an item, it is saved on the
// server; the store bridge answers the top frame only; the plan page opens; going to the background
// and the screen turning off lock the vault; the app never leaves the vault's origin; the
// screen cannot be captured outside the test.
// The emulator must already be running (or set CAP_AVD to start one); nothing is installed on a real phone
// unless ANDROID_SERIAL points at it.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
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
adb("shell", "input", "keyevent", "KEYCODE_WAKEUP");
adb("shell", "wm", "dismiss-keyguard");
adb("shell", "settings", "put", "system", "screen_off_timeout", "1800000");

// ---------- the server on this computer ----------
const persist = mkdtempSync(join(tmpdir(), "cap-android-e2e-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe" });
const base = `http://localhost:${TEST_PORT}`;
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--port", String(TEST_PORT), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "ONION_ORIGIN"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `PUBLIC_ORIGIN:${base}`,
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

  // ---------- outside the test the screen cannot be captured ----------
  adb("shell", "am", "start", "-W", "-n", `${PKG}/.MainActivity`);
  await sleep(2500);
  const win = adb("shell", "dumpsys", "window", "windows");
  const mine = win.split(/\n(?=\s*Window #)/).find((b) => b.includes(`${PKG}/${PKG}.MainActivity`)) ?? "";
  ok(/\bSECURE\b/.test(mine), "the app's window is marked secure (no screenshots, blank in recent apps)");
  adb("shell", "am", "force-stop", PKG);

  // ---------- start the app the way the test does (screenshots allowed, no browser opens) ----------
  const logMark = Date.now();
  adb("logcat", "-c");
  adb("shell", "am", "start", "-W", "-n", `${PKG}/.MainActivity`, "--ez", "cap.test", "true");
  let pid = "";
  for (let i = 0; i < 50 && !pid; i++) {
    try {
      pid = adb("shell", "pidof", PKG);
    } catch {}
    if (!pid) await sleep(200);
  }
  if (!pid) throw new Error("the app did not start");
  const appLog = () => adb("logcat", "-d", "-s", "cap-android");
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
  page.on("dialog", (d) => d.accept());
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
  const master = "android app master password 2026";
  await page.getByRole("button", { name: "Create an account" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByLabel("Repeat master password").fill(master);
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 120_000 });
  await page.getByTestId("recovery-download").click();
  await page.getByRole("button", { name: "Continue" }).click();
  try {
    await page.getByRole("button", { name: "New item" }).click({ timeout: 30_000 });
  } catch (e) {
    console.log("text:", (await page.locator("body").innerText().catch(() => "")).slice(0, 800), "\nproblems:", problems, "\napp:", appLog());
    throw e;
  }
  await page.getByLabel("Title").fill("Android Bank");
  await page.getByLabel("Username").fill("dave");
  await page.locator('input[name="item-password"]').fill("a-long-android-password");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 60_000 });
  ok(true, "register and save an item through the server");
  const fits = await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1);
  ok(fits, "the page fits the phone's width (no sideways scrolling)");
  shot("android-list.png");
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
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP");
    adb("shell", "wm", "dismiss-keyguard");
    adb("reverse", `tcp:${TEST_PORT}`, `tcp:${TEST_PORT}`);
    adb("shell", "am", "start", "-n", `${PKG}/.MainActivity`);
    page = await (await browser.webView({ pkg: PKG }, { timeout: 120_000 })).page();
    page.on("pageerror", (e) => problems.push(String(e)));
    page.on("dialog", (d) => d.accept());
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
    await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
    await page.getByTestId("items").getByText("Android Bank").waitFor({ timeout: 120_000 });
  };

  // ---------- the screen turning off locks the vault ----------
  adb("logcat", "-c");
  adb("shell", "input", "keyevent", "KEYCODE_SLEEP");
  await sleep(1500);
  adb("shell", "input", "keyevent", "KEYCODE_WAKEUP");
  adb("shell", "wm", "dismiss-keyguard");
  // the reload makes a new page in the same WebView
  await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 30_000 });
  ok(!(await page.getByText("Android Bank").count()), "turning the screen off reloads the vault: the items are gone from the screen");
  ok(/lock (screen off|background)/.test(appLog()), "the lock was logged");
  ok((appLog().match(/lock (screen off|background)(?! \(already)/g) ?? []).length === 1, "screen off and background lock once, not twice");
  ok((await page.getByLabel("Email").inputValue().catch(() => email.toLowerCase())) === email.toLowerCase(), "the app remembers the email after the lock");
  shot("android-locked.png");

  await unlock();
  ok(true, "sign in again after the lock: the item comes back");

  // ---------- going to the background locks the vault ----------
  adb("logcat", "-c");
  adb("shell", "input", "keyevent", "KEYCODE_HOME");
  await sleep(2000);
  adb("shell", "am", "start", "-n", `${PKG}/.MainActivity`);
  await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 30_000 });
  ok(!(await page.getByText("Android Bank").count()), "home and back again: the vault is locked (the unlock screen, no items)");
  ok(/lock background/.test(appLog()), "the background lock was logged");
  shot("android-locked-background.png");
  await unlock();
  ok(true, "unlock after the background lock: the item comes back");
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
  if (emu) {
    try {
      adb("emu", "kill");
    } catch {}
  }
}
console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
