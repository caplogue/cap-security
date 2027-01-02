// #5153: the app's notification of a computer's approval request through the real FCM (docs/PHONE_APPROVAL.md
// "Notifications", "The Android app"), on an emulator, against a deployed server that has FCM_SA.
//
//   CAP_LIVE_ORIGIN=https://vault.example.com CAP_LIVE_INVITE=<an invite code> node apps/android/test/fcm-live.mjs --shots DIR
//
// The debug APK must be built for that server (copy-web.mjs with CAP_VAULT_ORIGIN) and with the Firebase project's
// google-services.json (CAP_ANDROID_FCM). The emulator needs Google Play services (a "google_apis" image): checked
// first. Run by fleet/capandroid.py after test/android.mjs prepared the phone (CAP_PREPARE_ONLY: PIN 1111, finger 1).
//
// A throwaway account (@example.test) is registered in the app from the invite; Security → Signed-in devices →
// "Notify me on this device"; the app is put away and its process ended; this script plays the computer with core's
// CapClient (what cap-mcp sends: an unlock request); the notification comes, its text is read (the kind and the
// computer's name only), it is tapped, the app opens and after the unlock the card shows. Nothing is approved.
// The account deletes itself at the end and the app's data on the emulator is cleared.
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { CapClient, approvalCode, newApprovalRequest, newDeviceIdentity } from "@cap/core";

const require = createRequire(import.meta.url);
const { _android } = require("playwright");

const base = (process.env.CAP_LIVE_ORIGIN ?? "").replace(/\/$/, "");
const invite = process.env.CAP_LIVE_INVITE ?? "";
if (!/^https:\/\//.test(base) || !invite) throw new Error("set CAP_LIVE_ORIGIN (https) and CAP_LIVE_INVITE");
const sdk = process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT;
if (!sdk) throw new Error("set ANDROID_HOME to the Android SDK");
const adbPath = join(sdk, "platform-tools", process.platform === "win32" ? "adb.exe" : "adb");
const here = import.meta.dirname;
const apk = join(here, "..", "app", "build", "outputs", "apk", "debug", "app-debug.apk");
const PKG = "com.caplogue.capsecurity";
const PIN = "1111";
const DEVICE = "office-pc";
const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";
if (shots) mkdirSync(shots, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
  return cond;
};
const adb = (...a) => execFileSync(adbPath, a, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 << 20 }).trim();
const tryAdb = (...a) => {
  try {
    return adb(...a);
  } catch {
    return "";
  }
};
/** The emulator's own picture (the phone's screencap aborts there, #2195). It gives the last frame drawn: wait first. */
const shot = async (name) => {
  if (!shots) return;
  await sleep(2500);
  try {
    adb("emu", "screenrecord", "screenshot", join(shots, name));
  } catch (e) {
    console.log(`note  no picture ${name}: ${String(e).slice(0, 200)}`);
  }
};
const keyguardUp = () => /isKeyguardShowing=true/.test(adb("shell", "dumpsys", "window"));
const wakeUnlock = async () => {
  for (let i = 0; i < 5; i++) {
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP");
    adb("shell", "wm", "dismiss-keyguard");
    await sleep(800);
    if (!keyguardUp()) return;
    adb("emu", "finger", "touch", "1");
    await sleep(1500);
    if (!keyguardUp()) return;
    adb("shell", "input", "swipe", "540", "1800", "540", "300", "300");
    await sleep(1000);
    if (!keyguardUp()) return;
    adb("shell", "input", "text", PIN);
    adb("shell", "input", "keyevent", "KEYCODE_ENTER");
    await sleep(2000 + i * 3000);
    if (!keyguardUp()) return;
    for (let d = 0; d < PIN.length; d++) adb("shell", "input", "keyevent", "KEYCODE_DEL");
  }
  throw new Error("the phone's lock screen did not open");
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
    const b = /bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/.exec(m[0]);
    if (!b) continue;
    const [x1, y1, x2, y2] = b.slice(1).map(Number);
    adb("shell", "input", "tap", String((x1 + x2) >> 1), String((y1 + y2) >> 1));
    return true;
  }
  return false;
};
const appLog = () => adb("logcat", "-d", "-s", "cap-android");
const keysLog = () => adb("logcat", "-d", "-s", "cap-keys");
const logged = (re) => (appLog().match(re) ?? []).length;
const waitLog = async (re, ms = 20_000) => {
  for (const deadline = Date.now() + ms; Date.now() < deadline; await sleep(300)) if (re.test(appLog())) return true;
  return false;
};
const pidOf = () => tryAdb("shell", "pidof", PKG).split(/\s+/)[0] ?? "";
/** The master password was sent: the app asks for the owner, finger 1 answers. */
const gate = async (since) => {
  for (const deadline = Date.now() + 40_000; Date.now() < deadline && logged(/gate: asking/g) <= since; ) await sleep(300);
  if (logged(/gate: asking/g) <= since) throw new Error(`the app did not ask for the fingerprint:\n${appLog().slice(-1500)}`);
  const opened = logged(/gate: open/g);
  for (let i = 0; i < 3; i++) {
    await sleep(1500);
    adb("emu", "finger", "touch", "1");
    for (const deadline = Date.now() + 8000; Date.now() < deadline; await sleep(300)) if (logged(/gate: open/g) > opened) return;
  }
  throw new Error(`the fingerprint was not taken:\n${appLog().slice(-1500)}`);
};
const fingerIfAsked = async (since) => {
  for (let i = 0; i < 20; i++) {
    if ((keysLog().match(/asks for the owner again/g) ?? []).length > since) {
      await sleep(1500);
      adb("emu", "finger", "touch", "1");
      return;
    }
    await sleep(300);
  }
};
/** The notification the app has up now, as the system holds it (title, text, big text), or null. */
const notification = () => {
  const all = tryAdb("shell", "dumpsys", "notification", "--noredact");
  const block = all.split(/\n(?=\s*NotificationRecord\()/).find((b) => /^\s*NotificationRecord\(/.test(b) && b.includes(`pkg=${PKG}`));
  if (!block) return null;
  const get = (k) => new RegExp(`android\\.${k}=\\w+ \\((.*)\\)\\s*$`, "m").exec(block)?.[1] ?? "";
  return { title: get("title"), text: get("text"), big: get("bigText"), block };
};

const result = { origin: base, device: DEVICE };
let browser;
let pc = null;
const email = `fcm-live-${Date.now()}@example.test`;
const rnd = () => crypto.randomUUID().replaceAll("-", "").slice(0, 8);
/** Text matched literally inside a regular expression. */
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const master = `run ${rnd()} ${rnd()} ${rnd()} ${Date.now()}`;
let registered = false;
try {
  // ---------- the image: FCM needs Google Play services ----------
  const image = `${tryAdb("shell", "getprop", "ro.product.model")} / Android ${tryAdb("shell", "getprop", "ro.build.version.release")} (API ${tryAdb("shell", "getprop", "ro.build.version.sdk")}) / ${tryAdb("shell", "getprop", "ro.build.flavor")}`;
  const gms = /versionName=(\S+)/.exec(tryAdb("shell", "dumpsys", "package", "com.google.android.gms"))?.[1] ?? "";
  result.image = image;
  result.gms = gms;
  console.log(`note  the emulator: ${image}; Google Play services ${gms || "NOT INSTALLED"}`);
  if (!ok(!!gms, "the emulator's image has Google Play services (FCM cannot arrive without)")) throw new Error("no Google Play services on this image");
  const net = tryAdb("shell", "ping", "-c", "1", "-W", "5", "fcm.googleapis.com");
  console.log(`note  the emulator's network: ${/1 received|1 packets received/.test(net) ? "fcm.googleapis.com answers a ping" : `no ping answer (${net.split("\n").at(-1) ?? ""})`}`);

  // ---------- the app, started as the test does (screenshots allowed) ----------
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
  for (let i = 0; i < 5 && /Application Not Responding/.test(adb("shell", "dumpsys", "window", "windows")); i++) {
    adb("shell", "input", "keyevent", "KEYCODE_HOME");
    await sleep(20_000);
  }
  if (keyguardUp()) await wakeUnlock();
  result.app = /versionName=(\S+)/.exec(adb("shell", "dumpsys", "package", PKG))?.[1] ?? "";
  adb("logcat", "-c");
  adb("shell", "am", "start", "-W", "-n", `${PKG}/.MainActivity`, "--ez", "cap.test", "true");
  ok(await waitLog(new RegExp(`ready ${reEsc(base)}`), 60_000), `the app (${result.app}) checked the vault inside it and started for ${base}`);
  [browser] = await _android.devices();
  if (!browser) throw new Error("Playwright sees no Android device");
  let page = await (await browser.webView({ pkg: PKG }, { timeout: 60_000 })).page();
  for (let i = 0; i < 100 && !page.url().startsWith(base); i++) await sleep(200);
  if (!page.url().startsWith(base)) throw new Error(`no vault page: ${page.url()}`);
  page.on("dialog", (d) => d.accept());
  const toPath = (path) =>
    page.evaluate((to) => {
      history.pushState(null, "", to);
      dispatchEvent(new PopStateEvent("popstate"));
    }, path);
  const fail = async (what, e) => {
    await shot("android-fcm-fail.png");
    console.log(`at "${what}": url ${page.url()}\ntext: ${(await page.locator("body").innerText().catch(() => "")).slice(0, 800).replace(/(?:[A-Z0-9]{4}-){5,}[A-Z0-9]{4}/g, "<recovery code>")}\napp: ${appLog().slice(-2500)}`);
    throw e;
  };

  // ---------- a throwaway account from the invite (the link's #invite=…, read when the page loads) ----------
  await page.getByRole("button", { name: "Create an account" }).waitFor({ timeout: 90_000 }).catch((e) => fail("the first screen", e));
  await page.evaluate((code) => {
    location.hash = `invite=${code}`;
  }, invite);
  await Promise.race([page.reload({ waitUntil: "commit" }).catch(() => {}), sleep(20_000)]);
  try {
    const inviteBox = page.getByLabel("Invite code");
    const create = page.getByRole("button", { name: "Create an account" });
    await inviteBox.or(create).first().waitFor({ timeout: 90_000 });
    if (!(await inviteBox.isVisible())) await create.click();
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    await page.getByLabel("Repeat master password").fill(master);
    await inviteBox.waitFor({ timeout: 10_000 });
    await inviteBox.fill(invite);
    await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
    const gates = logged(/gate: asking/g);
    registered = true; // from here an account may exist: the end deletes it
    await page.getByRole("button", { name: "Create account" }).click();
    await gate(gates);
    await page.getByTestId("recovery-code").waitFor({ timeout: 120_000 });
    // Continue comes after the code is kept: the app writes the file into the phone's Downloads (removed at the end)
    await page.getByTestId("recovery-download").click();
    // the page's "Saved in Downloads" box: Playwright answers it for the page, Android's own box is closed by its OK
    await sleep(1500);
    uiTap(/text="OK"/, uiDump());
    await page.getByRole("button", { name: "Continue" }).click();
    const skip = page.getByRole("button", { name: "Skip", exact: true });
    await skip.or(page.getByRole("button", { name: "New item" })).first().waitFor({ timeout: 60_000 });
    if (await skip.isVisible()) await skip.click();
    await page.getByRole("button", { name: "New item" }).waitFor({ timeout: 60_000 });
  } catch (e) {
    await fail("register", e);
  }
  ok(true, `a throwaway account is registered in the app (${email})`);

  // ---------- 1: signed in, GET /api/push/app says on ----------
  pc = new CapClient(base);
  await pc.login(email, master);
  {
    const r = await fetch(`${base}/api/push/app`, { headers: { authorization: `Bearer ${pc.token}` } });
    const body = await r.text();
    result.push_app = { status: r.status, body: body.slice(0, 200) };
    let on = r.status === 200 && JSON.parse(body).on === true;
    if (r.status !== 200) {
      on = await pc.pushAppOn();
      result.push_app.client = on;
    }
    ok(on, `signed in, GET /api/push/app answers ${r.status} ${body.slice(0, 80)}`);
  }

  // ---------- Security → Signed-in devices → Notify me on this device ----------
  await toPath("/security/devices");
  const section = page.getByTestId("push-section");
  await section.waitFor({ state: "visible", timeout: 60_000 }).catch((e) => fail("the switch on Signed-in devices", e));
  ok((await page.evaluate(() => typeof globalThis.CAPPush?.postMessage)) === "function", "this build has the app's bridge (CAPPush: built with the Firebase project)");
  await section.scrollIntoViewIfNeeded();
  await shot("android-fcm-switch-off.png");
  const status = page.getByTestId("push-status");
  let turnedOn = false;
  let allowTapped = false;
  for (let attempt = 1; attempt <= 5 && !turnedOn; attempt++) {
    await page.getByTestId("push-toggle").click();
    for (const deadline = Date.now() + 60_000; Date.now() < deadline; await sleep(1000)) {
      if (/^On for this device/.test((await status.textContent().catch(() => "")) ?? "")) {
        turnedOn = true;
        break;
      }
      // Android 13+ asks for the notification permission once
      if (!allowTapped && tryAdb("shell", "dumpsys", "window", "windows").includes("permissioncontroller")) {
        await shot("android-fcm-permission.png");
        allowTapped = uiTap(/permission_allow_button/, uiDump());
        if (!allowTapped) {
          console.log("note  the permission question could not be tapped: granted with pm grant");
          tryAdb("shell", "pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS");
          adb("shell", "input", "keyevent", "KEYCODE_BACK");
          allowTapped = true;
        }
        continue;
      }
      const said = (await section.locator('[role="alert"], .error').allTextContents().catch(() => [])).map((t) => t.trim()).filter(Boolean).join(" | ");
      if (said) {
        console.log(`note  try ${attempt}: the switch said: ${said}`);
        await sleep(20_000); // Google Play services may still be registering the phone
        break;
      }
    }
  }
  ok(allowTapped, "Android asked for the notification permission, and it was allowed");
  if (!ok(turnedOn, "the switch is on: \"On for this device.\"")) {
    console.log(tryAdb("logcat", "-d", "-t", "400").split("\n").filter((l) => /Firebase|FCM|GmsCore|cap-android|InstanceID|Fis/i.test(l)).slice(-60).join("\n"));
    throw new Error("the phone gave no notification token");
  }
  await section.scrollIntoViewIfNeeded();
  await shot("android-fcm-switch-on.png");

  // ---------- the app is closed: put away and its process ended (not "force stop": Android delivers nothing then) ----------
  // (the launcher is turned off on this emulator for the test, so Home shows "Pixel is starting…": Settings comes in front)
  adb("shell", "input", "keyevent", "KEYCODE_HOME");
  await sleep(1500);
  adb("shell", "am", "start", "-a", "android.settings.SETTINGS");
  await sleep(4000);
  await browser.close().catch(() => {});
  browser = null;
  adb("shell", "am", "kill", PKG);
  await sleep(2000);
  if (pidOf()) {
    tryAdb("shell", "kill", pidOf());
    await sleep(2000);
  }
  if (pidOf()) {
    // the system started it again in front: away once more
    adb("shell", "am", "start", "-a", "android.settings.SETTINGS");
    await sleep(3000);
    adb("shell", "am", "kill", PKG);
    await sleep(2000);
  }
  const stopped = /stopped=true/.test(/User 0:[^\n]*/.exec(adb("shell", "dumpsys", "package", PKG))?.[0] ?? "");
  ok(!pidOf() && !stopped, `the app is closed: no process${stopped ? " (but Android holds it as force-stopped)" : ""}`);
  ok(notification() === null, "no notification of the app is up before the request");
  adb("logcat", "-c");

  // ---------- the computer asks (what cap-mcp's unlock sends: POST /api/approvals) ----------
  const identity = await newDeviceIdentity();
  const req = await newApprovalRequest(identity, { kind: "unlock", device: DEVICE, email });
  const code = await approvalCode(req.request);
  const t0 = Date.now();
  const { id } = await pc.createApproval(req.request);
  ok(typeof id === "string" && id.length > 0, "the server takes the computer's unlock request");
  let note = null;
  for (const deadline = Date.now() + 120_000; Date.now() < deadline && !note; await sleep(500)) note = notification();
  result.delay_ms = note ? Date.now() - t0 : null;
  if (!ok(!!note, `the notification came while the app was closed${note ? ` (${((Date.now() - t0) / 1000).toFixed(1)} s after the request)` : ""}`)) {
    console.log(tryAdb("logcat", "-d", "-t", "400").split("\n").filter((l) => /Firebase|FCM|GCM|cap-android|capsecurity/i.test(l)).slice(-60).join("\n"));
    throw new Error("no notification within 2 minutes");
  }
  result.notification = { title: note.title, text: note.text, big: note.big };
  if (shots) writeFileSync(join(shots, "android-fcm-notification.txt"), note.block);
  console.log(`note  the notification: title "${note.title}" / text "${note.text}"`);
  const want = `The computer "${DEVICE}" asks to unlock your vault. Open to check.`;
  ok(note.title === "CAP SECURITY: please confirm" && note.text === want && (!note.big || note.big === want), "the notification says the kind (unlock) and the computer's name, nothing else");
  ok(![email, email.split("@")[0], code, code.replace(" ", ""), id].some((s) => note.block.includes(s)), "what the system holds of it has no email, no code and no request id");
  // as it came (heads-up over the other screen), then in the opened shade. The emulator gives the last frame it drew,
  // which can be an older one: taken more than once
  await shot("android-fcm-notification-came.png");
  adb("shell", "cmd", "statusbar", "expand-notifications");
  await sleep(3000);
  await shot("android-fcm-notification.png");
  await sleep(3000);
  await shot("android-fcm-notification-2.png");

  // ---------- tap it: the app opens; after the unlock the card shows ----------
  let tapped = false;
  for (let i = 0; i < 5 && !tapped; i++) {
    tapped = uiTap(/text="CAP SECURITY: please confirm"/, uiDump());
    if (!tapped) await sleep(2000);
  }
  ok(tapped, "the notification is tapped");
  let pid = "";
  for (const deadline = Date.now() + 60_000; Date.now() < deadline; await sleep(500)) {
    pid = pidOf();
    if (pid && new RegExp(`mCurrentFocus=.*${reEsc(PKG)}`).test(adb("shell", "dumpsys", "window"))) break;
  }
  ok(!!pid && new RegExp(`mCurrentFocus=.*${reEsc(PKG)}`).test(adb("shell", "dumpsys", "window")), "tapping it opens the app");
  tryAdb("shell", "cmd", "statusbar", "collapse");
  [browser] = await _android.devices();
  const asked = (keysLog().match(/asks for the owner again/g) ?? []).length;
  page = await (await browser.webView({ socketName: `webview_devtools_remote_${pid}` }, { timeout: 120_000 })).page();
  page.on("dialog", (d) => d.accept());
  for (let i = 0; i < 100 && !page.url().startsWith(base); i++) await sleep(200);
  await fingerIfAsked(asked);
  const card = page.getByTestId("approval-card");
  const masterBox = page.getByLabel("Master password", { exact: true });
  try {
    await card.or(masterBox).first().waitFor({ timeout: 90_000 });
    if (!(await card.isVisible())) {
      result.unlock = "master password and fingerprint";
      await shot("android-fcm-opened-locked.png");
      const emailBox = page.getByLabel("Email");
      if (await emailBox.isVisible()) await emailBox.fill(email);
      await masterBox.fill(master);
      const gates = logged(/gate: asking/g);
      const again = (keysLog().match(/asks for the owner again/g) ?? []).length;
      await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
      await gate(gates);
      await fingerIfAsked(again);
    } else result.unlock = "the vault was kept open on this phone (#5169): nothing asked";
    await card.waitFor({ timeout: 120_000 });
  } catch (e) {
    await fail("the card after the notification", e);
  }
  ok((await card.getAttribute("data-kind")) === "unlock", "after the unlock the request shows as a card (unlock)");
  ok(((await page.getByTestId("approval-device").textContent()) ?? "").trim() === DEVICE, "the card names the computer");
  ok(((await page.getByTestId("approval-code").textContent()) ?? "").trim() === code, "the card shows the same code as the computer");
  await card.scrollIntoViewIfNeeded().catch(() => {});
  await shot("android-fcm-card.png");
  // the window opened from the notification is the real one (FLAG_SECURE): the page's own picture too, over DevTools
  if (shots) await page.screenshot({ path: join(shots, "android-fcm-card-page.png") }).catch((e) => console.log(`note  no page picture: ${String(e).slice(0, 160)}`));
  // nothing is approved: the computer takes its request back
  const st = await pc.approvalStatus(id);
  ok(st.status === "pending", "the request is still waiting (nobody approved it)");
} catch (e) {
  ok(false, `stopped: ${String(e?.stack ?? e).slice(0, 900)}`);
} finally {
  // ---------- what the run made is removed ----------
  if (registered) {
    try {
      if (!pc?.token) {
        pc = new CapClient(base);
        await pc.login(email, master);
      }
      const d = await pc.deleteAccount(email, master, email);
      result.deleted = true;
      ok(true, `the throwaway account deleted itself (vaults ${d.vaults}, files ${d.files})`);
    } catch (e) {
      result.deleted = false;
      console.log(`LEFT BEHIND?  ${email}: ${String(e).slice(0, 300)} (the admin's test- key removes it by the invite)`);
    }
  }
  await browser?.close().catch(() => {});
  tryAdb("shell", "am", "force-stop", PKG);
  tryAdb("shell", "pm", "clear", PKG); // the FCM token's keys and the switch go with the app's data
  tryAdb("shell", "am", "force-stop", "com.android.settings");
  tryAdb("shell", "rm -f /sdcard/Download/cap-security-recovery-code*.txt");
  result.email = email;
  result.failures = failures;
  if (shots) writeFileSync(join(shots, "android-fcm-result.json"), JSON.stringify(result, null, 2));
  console.log(`RESULT ${JSON.stringify(result)}`);
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
