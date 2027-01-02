// #5134 Does Chrome on Android hide our approval notification behind its "suspicious notification" warning?
// Shows each wording on a real phone's Chrome (through adb) and reads back what Android actually displays.
//
//   node apps/web/test/push-warn-device.mjs --adb <port of the adb server> [--n 5] [--device <name>[,<name>…]]
//        [--only now-ja,new-ja] [--words file.json] [--push] [--keep] [--origin https://vault.example.com] [--out file.json]
//
//   --device  the computer's name in the text; several names are used in turn (the verdict depends on the name)
//   --words   {name: {title, unlock, fill?}} with {d} for the computer, tried in place of WORDINGS
//   --push    deliver a push to the page's service worker (DevTools, as the push service would) and expect the
//             words of the deployed sw.js (new-ja / new-en by the phone's language): checks what is in production
//   --keep    leave the last notification in the shade (to look at the warning itself)
//
// The adb server may be a relayed one (fleet/usbrelay.py: 127.0.0.1:27200+N), so this speaks the adb protocol itself
// (`localabstract:chrome_devtools_remote` for DevTools, `shell:` for dumpsys) instead of `adb forward`.
// Every notification is shown by the page's service worker registration with the same options as sw.js
// (persistent notification, tag cap-approval, the icon), so only the title and the body differ between runs.
// The site gets no signal when Chrome replaces a notification; the notification shade (dumpsys) is the only place to see it.
// A fresh Chrome profile has no model yet and shows everything for the first minute: show `now-ja` with the name
// office-pc first and go on only once that is replaced. A phone where "Always allow" was pressed shows everything.
import net from "node:net";
import { readFileSync, writeFileSync } from "node:fs";
/** A value as a JavaScript literal safe to put inside code run in the page (also escapes < > and the line separators). */
const jsLit = (v) => JSON.stringify(v).replace(/[<>\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
const ADB = Number(arg("--adb", "5037"));
const N = Number(arg("--n", "5"));
const ORIGIN = arg("--origin", "https://vault.example.com");
const OUT = arg("--out", "");
const DEVICES = arg("--device", "CAPLANETES-TWO").split(",");
const PUSH = process.argv.includes("--push");
const ONLY = arg("--only", "");
const WORDS = arg("--words", ""); // a JSON file {name: {title, unlock, fill}} with {d} for the computer: tried in place of WORDINGS

// the wordings: `now` is what sw.js had until #5134; a/b/c are the candidates
export const WORDINGS = {
  "now-ja": { title: "CAP SECURITY の確認の依頼", unlock: (d) => `パソコン「${d}」から、金庫を開く確認の依頼があります。開いて確かめてください。`, fill: (d) => `パソコン「${d}」から、項目をコピーする確認の依頼があります。開いて確かめてください。` },
  "now-en": { title: "CAP SECURITY: please confirm", unlock: (d) => `The computer "${d}" asks to unlock your vault. Open to check.`, fill: (d) => `The computer "${d}" asks to copy from your vault. Open to check.` },
  "a-ja": { title: "CAP SECURITY", unlock: (d) => `${d} から、金庫を開く承認待ちが 1 件あります`, fill: (d) => `${d} から、項目をコピーする承認待ちが 1 件あります` },
  "a-en": { title: "CAP SECURITY", unlock: (d) => `1 request from ${d} is waiting: unlock the vault`, fill: (d) => `1 request from ${d} is waiting: copy an item` },
  "b-ja": { title: "承認待ち 1 件", unlock: (d) => `${d}：金庫を開く`, fill: (d) => `${d}：項目をコピーする` },
  "b-en": { title: "1 request waiting", unlock: (d) => `${d}: unlock the vault`, fill: (d) => `${d}: copy an item` },
  "c-ja": { title: "CAP SECURITY：承認待ち", unlock: (d) => `金庫を開く（${d}）`, fill: (d) => `項目をコピーする（${d}）` },
  // what sw.js has since #5134 (the title says the kind, the body is the name)
  "new-ja": { title: (k) => (k === "fill" ? "CAP SECURITY：コピー" : "CAP SECURITY：保管庫を開く"), unlock: (d) => d, fill: (d) => d },
  "new-en": { title: "CAP SECURITY", unlock: (d) => `${d}: unlock`, fill: (d) => `${d}: copy` },
  "c-en": { title: "CAP SECURITY: waiting for approval", unlock: (d) => `Unlock the vault (${d})`, fill: (d) => `Copy an item (${d})` },
};

const fromFile = WORDS ? Object.fromEntries(Object.entries(JSON.parse(readFileSync(WORDS, "utf8"))).map(([k, v]) => [k, { title: v.title, unlock: (d) => v.unlock.replaceAll("{d}", d), fill: (d) => (v.fill ?? v.unlock).replaceAll("{d}", d) }])) : null;

// ---------- adb ----------
function adbStream(service) {
  return new Promise((resolve, reject) => {
    const s = net.connect(ADB, "127.0.0.1");
    const steps = ["host:transport-any", service];
    let buf = Buffer.alloc(0), i = 0;
    const send = () => s.write(steps[i].length.toString(16).padStart(4, "0") + steps[i]);
    const onData = (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 4 && i < steps.length) {
        const st = buf.subarray(0, 4).toString();
        if (st !== "OKAY") return reject(new Error(`adb ${steps[i]}: ${buf.toString()}`));
        buf = buf.subarray(4);
        if (++i < steps.length) send();
      }
      if (i === steps.length) { s.off("data", onData); resolve({ s, rest: buf }); }
    };
    s.on("data", onData); s.on("error", reject); s.on("connect", send);
  });
}
async function shell(cmd) {
  const { s, rest } = await adbStream("shell:" + cmd);
  const parts = [rest];
  return new Promise((resolve) => { s.on("data", (d) => parts.push(d)); s.on("close", () => resolve(Buffer.concat(parts).toString("utf8"))); });
}
// a local port that reaches Chrome's DevTools socket on the phone
const proxy = net.createServer(async (c) => {
  c.pause();
  try {
    const { s, rest } = await adbStream("localabstract:chrome_devtools_remote");
    if (rest.length) c.write(rest);
    c.pipe(s); s.pipe(c); c.resume();
    s.on("error", () => c.destroy()); c.on("error", () => s.destroy());
  } catch { c.destroy(); }
});
await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
const dt = `http://127.0.0.1:${proxy.address().port}`;

// ---------- DevTools ----------
function cdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  let id = 0; const wait = new Map();
  const events = [];
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (!d.id) events.push(d); if (d.id && wait.has(d.id)) { const [ok, no] = wait.get(d.id); wait.delete(d.id); d.error ? no(new Error(d.error.message)) : ok(d.result); } };
  // a page in the background (screen off, keyguard) never answers: fail instead of waiting for ever
  const send = (method, params = {}) => new Promise((ok, no) => { const me = ++id; wait.set(me, [ok, no]); ws.send(JSON.stringify({ id: me, method, params })); setTimeout(() => wait.delete(me) && no(new Error(`${method}: no answer in 20 s (is Chrome in front and the screen on?)`)), 20_000); });
  return new Promise((r, j) => { ws.onopen = () => r({ send, events, close: () => ws.close() }); ws.onerror = () => j(new Error("devtools socket")); });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// the screen on, no keyguard, Chrome in front (a phone with no screen lock)
const front = async () => { await shell("svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; am start -n com.android.chrome/com.google.android.apps.chrome.Main >/dev/null 2>&1"); await sleep(2500); };
await front();
const version = await (await fetch(`${dt}/json/version`)).json();
const tabOf = async () => (await (await fetch(`${dt}/json/list`)).json()).find((p) => p.type === "page" && p.url.startsWith(ORIGIN));
let page = await tabOf();
if (!page) { // Chrome on Android refuses /json/new: open the page with an intent
  await shell(`am start -a android.intent.action.VIEW -d ${ORIGIN}/ com.android.chrome >/dev/null 2>&1`);
  for (let k = 0; k < 20 && !page; k++) { await sleep(1000); page = await tabOf(); }
  if (!page) { console.log("could not open the page in Chrome on the phone"); process.exit(2); }
  await sleep(4000);
}
await fetch(`${dt}/json/activate/${page.id}`).catch(() => {}); // a tab in the background is frozen
const browser = await cdp(version.webSocketDebuggerUrl);
await browser.send("Browser.grantPermissions", { origin: ORIGIN, permissions: ["notifications"] }).catch((e) => console.log("grantPermissions:", e.message));
const tab = await cdp(page.webSocketDebuggerUrl.replace(/^ws:\/\/[^/]+/, dt.replace("http", "ws")));
const evalJs = async (expression) => {
  const ask = () => tab.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  const r = await ask().catch(async () => (await front(), ask())); // the phone dozed off: bring Chrome back once
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r.result.value;
};
const perm = await evalJs("Notification.permission");
console.log(`Chrome ${version.Browser} · ${await evalJs("location.href")} · notifications: ${perm} · language: ${await evalJs("navigator.language")}`);
if (perm !== "granted") { console.log("the site has no notification permission on this phone: allow it first"); process.exit(2); }
console.log("service worker:", await evalJs("navigator.serviceWorker.getRegistrations().then((l) => l.map((r) => (r.active ? 'active ' : 'not active ') + r.scope).join(', ') || 'none')"));
await evalJs("navigator.serviceWorker.ready.then(() => true)");

// what Android shows for Chrome right now: [{title, text}]
async function shade() {
  const t = await shell("dumpsys notification --noredact");
  const out = [];
  for (const rec of t.split(/(?=NotificationRecord\()/)) {
    if (!/pkg=com\.android\.chrome/.test(rec)) continue;
    const g = (k) => (rec.match(new RegExp(`android\\.${k}=\\w+ \\((.*)\\)`)) ?? [])[1] ?? "";
    out.push({ title: g("title"), text: g("text") || g("bigText"), sub: g("subText"), actions: [...rec.matchAll(/\[\d+\] "(.*?)" ->/g)].map((m) => m[1]) });
  }
  return out;
}
const clear = () => evalJs("navigator.serviceWorker.ready.then((r) => r.getNotifications()).then((l) => (l.forEach((n) => n.close()), l.length))");

// People work next to this phone: never make it ring. Silence it, read it back, and show nothing if it can still sound.
const quiet = async () => /ringer=0/.test(await shell("for s in 2 5; do cmd media_session volume --stream $s --set 0; done >/dev/null 2>&1; cmd audio set-ringer-mode SILENT >/dev/null 2>&1; sleep 1; echo ringer=$(settings get global mode_ringer)"));
if (!(await quiet())) { console.log("the phone could not be silenced: no notification was shown"); process.exit(2); }
// stopped half way (error, Ctrl+C): do not leave the last notification on the phone
const bail = async (e) => { console.log("stopped:", e?.message ?? e); await Promise.race([clear().catch(() => {}), sleep(5000)]); process.exit(1); };
for (const ev of ["SIGINT", "SIGTERM", "uncaughtException", "unhandledRejection"]) process.on(ev, bail);

let registrationId = "";
if (PUSH) {
  // the newest sw.js of the origin first (it takes over at once: skipWaiting and clients.claim)
  await evalJs("navigator.serviceWorker.ready.then((r) => r.update()).then(() => true)").catch(() => {});
  await sleep(5000);
  await tab.send("ServiceWorker.enable");
  for (let k = 0; k < 50 && !registrationId; k++) { await sleep(100); registrationId = tab.events.flatMap((e) => (e.method === "ServiceWorker.workerRegistrationUpdated" ? e.params.registrations : [])).find((r) => !r.isDeleted && r.scopeURL.startsWith(ORIGIN))?.registrationId ?? ""; }
  if (!registrationId) { console.log("no service worker registration to push to"); process.exit(2); }
}
const lang = (await evalJs("navigator.language")).toLowerCase().startsWith("ja") ? "ja" : "en";
const list = PUSH ? [[`new-${lang}`, WORDINGS[`new-${lang}`]]] : Object.entries(fromFile ?? WORDINGS).filter(([name]) => !ONLY || ONLY.split(",").includes(name));
const rows = [];
for (const [name, w] of list) {
  let warned = 0, shownAsIs = 0; const seen = [];
  for (let i = 0; i < N; i++) {
    const kind = i % 2 ? "fill" : "unlock"; // both kinds of every wording
    const device = DEVICES[Math.floor(i / 2) % DEVICES.length];
    const title = typeof w.title === "function" ? w.title(kind) : w.title, body = w[kind](device);
    await clear(); await sleep(400);
    if (PUSH) await tab.send("ServiceWorker.deliverPushMessage", { origin: ORIGIN, registrationId, data: JSON.stringify({ t: "approval", kind, device }) });
    else await evalJs(`navigator.serviceWorker.ready.then((r) => r.showNotification(${jsLit(title)}, { body: ${jsLit(body)}, tag: "cap-approval", renotify: true, icon: "/icon-192.png", data: { url: "/" } })).then(() => true)`);
    let s = [];
    for (let k = 0; k < 16 && !s.length; k++) { await sleep(500); s = await shade(); } // Chrome judges before it shows: what appears is final
    const asIs = s.some((n) => n.title === title && n.text === body);
    if (asIs) shownAsIs++; else warned++;
    seen.push({ kind, device, asIs, shade: s });
    console.log(`${name} ${i + 1}/${N} ${kind} ${device}: ${asIs ? "shown as written" : "NOT shown as written → " + JSON.stringify(s)}`);
  }
  rows.push({ name, n: N, shownAsIs, warned, seen });
}
if (!process.argv.includes("--keep")) await clear(); // --keep leaves the last one in the shade (to look at the warning itself)
console.log("\nwording   shown  hidden/warned");
for (const r of rows) console.log(`${r.name.padEnd(8)}  ${String(r.shownAsIs).padStart(2)}/${r.n}  ${String(r.warned).padStart(2)}/${r.n}`);
if (OUT) writeFileSync(OUT, JSON.stringify({ at: new Date().toISOString(), chrome: version.Browser, origin: ORIGIN, devices: DEVICES, push: PUSH, rows }, null, 1));
tab.close(); browser.close(); proxy.close();
process.exit(0);
