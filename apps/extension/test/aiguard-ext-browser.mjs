// #2905: the AI guard with the real built extension in Chromium, on stand-ins of the four
// AI sites (Playwright serves the pages at https://chatgpt.com/ and the others, so the
// real match patterns apply; nothing reaches the real sites):
//
//   node scripts/build.mjs && node test/aiguard-ext-browser.mjs [screenshot-dir]
//
// Checks, on each site: a paste of a phone number, an email and a key opens the box;
// "Paste with placeholders" puts [電話1] [メール1] [鍵1] in the prompt box; "Paste as is"
// puts the text as it was; Escape pastes nothing; a paste with nothing to hide goes
// straight through. Over the whole run, no request of the page or of the extension's
// background carries any of the pasted text. Then, with the sites not granted (a refusal),
// the setting on registers no watcher and a paste goes through untouched.
//
// The browser's "allow access" dialog cannot be clicked headless, so the copy loaded here
// declares as granted exactly the origins the options page asks for (aiguard.ts).
import { cpSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

process.env.PW_EXPERIMENTAL_SERVICE_WORKER_NETWORK_EVENTS = "1";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const shots = process.argv[2] ?? null;
if (shots) mkdirSync(shots, { recursive: true });

const ORIGINS = ["https://chatgpt.com/*", "https://gemini.google.com/*", "https://claude.ai/*", "https://copilot.microsoft.com/*"];

let failures = 0;
const ok = (c, m) => {
  console.log(`${c ? "PASS" : "FAIL"}  ${m}`);
  if (!c) failures++;
};

const KEY = "sk-proj-" + "AbCdEf0123456789GhIjKl0123456789MnOp";
const SECRET = `電話は090-1234-5678、メールは taro@example.co.jp、鍵は ${KEY} です`;
const MASKED = "電話は[電話1]、メールは [メール1]、鍵は [鍵1] です";
const PLAIN = "今日の会議の議事録を三行でまとめてください";
const NEEDLES = ["090-1234-5678", "09012345678", "taro@example.co.jp", "taro%40example", KEY, "AbCdEf0123456789"];

// a rich editor that handles paste itself (like ProseMirror), and plain ones that leave it to the browser
const RICH = `<script>
  document.addEventListener("paste", (e) => {
    const ed = e.target.closest && e.target.closest("[contenteditable=true]");
    if (!ed || !ed.dataset.rich) return;
    e.preventDefault();
    document.execCommand("insertText", false, "" + e.clipboardData.getData("text/plain"));
  });
</script>`;
const page = (title, editor) => `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width"><title>${title}</title>
<body style="font:15px system-ui;margin:0;padding:24px;background:#f7f7f8"><h1 style="font-size:18px">${title}（試験用の代わりのページ）</h1>
<div style="height:260px"></div><div style="max-width:720px">${editor}</div>${RICH}</body>`;
const SITES = [
  { id: "chatgpt", url: "https://chatgpt.com/", sel: "#prompt-textarea", html: page("ChatGPT", `<div id="prompt-textarea" class="ProseMirror" contenteditable="true" data-rich="1" style="min-height:60px;background:#fff;border:1px solid #ccc;border-radius:16px;padding:12px"></div>`) },
  { id: "gemini", url: "https://gemini.google.com/app", sel: ".ql-editor", html: page("Gemini", `<rich-textarea><div class="ql-editor" contenteditable="true" style="min-height:60px;background:#fff;border:1px solid #ccc;border-radius:16px;padding:12px"></div></rich-textarea>`) },
  { id: "claude", url: "https://claude.ai/new", sel: ".ProseMirror", html: page("Claude", `<div class="ProseMirror" contenteditable="true" data-rich="1" style="min-height:60px;background:#fff;border:1px solid #ccc;border-radius:12px;padding:12px"></div>`) },
  { id: "copilot", url: "https://copilot.microsoft.com/", sel: "#userInput", html: page("Copilot", `<textarea id="userInput" rows="3" style="width:100%;font:inherit;padding:12px;border-radius:12px"></textarea>`) },
];

async function launch(granted) {
  const ext = mkdtempSync(join(tmpdir(), "cap-aig-ext-"));
  cpSync(join(here, "..", "dist", "chrome"), ext, { recursive: true });
  const m = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
  if (granted) m.host_permissions = ORIGINS;
  writeFileSync(join(ext, "manifest.json"), JSON.stringify(m));
  const ctx = await chromium.launchPersistentContext(mkdtempSync(join(tmpdir(), "cap-aig-")), {
    headless: true,
    channel: "chromium",
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
    viewport: { width: 1280, height: 800 },
  });
  const requests = [];
  ctx.on("request", (r) => requests.push({ url: r.url(), body: r.postData() ?? "", headers: JSON.stringify(r.headers()) }));
  for (const s of SITES) {
    const host = new URL(s.url).origin;
    await ctx.route(`${host}/**`, (route) => route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: s.html }));
  }
  for (const o of SITES.map((s) => new URL(s.url).origin)) await ctx.grantPermissions(["clipboard-read", "clipboard-write"], { origin: o });
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent("serviceworker");
  // the guard is on (what the options page stores after the browser allowed the sites)
  await sw.evaluate(() => chrome.storage.local.set({ aiGuard: true }));
  return { ctx, sw, requests };
}

async function registered(sw, want) {
  let reg = [];
  for (const end = Date.now() + 10_000; Date.now() < end; await new Promise((r) => setTimeout(r, 100))) {
    reg = await sw.evaluate(() => chrome.scripting.getRegisteredContentScripts());
    if (want(reg)) break;
  }
  return reg;
}

const valueOf = (p, sel) => p.evaluate((sel) => {
  const el = document.querySelector(sel);
  return el instanceof HTMLTextAreaElement ? el.value : el.innerText;
}, sel);
const clear = (p, sel) => p.evaluate((sel) => {
  const el = document.querySelector(sel);
  if (el instanceof HTMLTextAreaElement) el.value = "";
  else el.textContent = "";
}, sel);
/** the box's host element (the page sees only an empty div; the content is in a closed shadow root) */
const boxOpen = (p) => p.evaluate(() => [...document.body.children].some((e) => e.tagName === "DIV" && e.shadowRoot === null && e.style.zIndex === "2147483647"));

async function paste(p, sel, text) {
  await p.evaluate((t) => navigator.clipboard.writeText(t), text);
  await p.click(sel);
  await p.keyboard.press("Control+V");
  await p.waitForTimeout(250);
}

// ---------- 1. granted: the four sites ----------
{
  const { ctx, sw, requests } = await launch(true);
  const reg = await registered(sw, (r) => r.some((s) => s.id === "cap-aiguard"));
  const s = reg.find((x) => x.id === "cap-aiguard");
  ok(!!s && JSON.stringify([...s.matches].sort()) === JSON.stringify([...ORIGINS].sort()), "the watcher is registered for exactly the four AI sites");
  for (const site of SITES) {
    const p = await ctx.newPage();
    await p.goto(site.url);
    await p.waitForTimeout(300);
    const loaded = requests.length;

    await paste(p, site.sel, SECRET);
    ok(await boxOpen(p), `${site.id}: a paste with a phone, an email and a key opens the box`);
    ok((await valueOf(p, site.sel)).trim() === "", `${site.id}: nothing is pasted while the box asks`);
    ok(!(await p.evaluate(() => document.body.innerText)).includes("090-1234"), `${site.id}: the page's text does not show what was found`);
    if (shots && (site.id === "chatgpt" || site.id === "copilot")) await p.screenshot({ path: join(shots, `aiguard-${site.id}-pc.png`) });
    await p.keyboard.press("Enter"); // the focused first button: paste with placeholders
    await p.waitForTimeout(200);
    const masked = (await valueOf(p, site.sel)).trim();
    ok(masked === MASKED, `${site.id}: "Paste with placeholders" gives ${masked}`);
    ok(!(await boxOpen(p)), `${site.id}: the box closes`);

    await clear(p, site.sel);
    await paste(p, site.sel, SECRET);
    await p.keyboard.press("Tab");
    await p.keyboard.press("Enter"); // the second button: paste as is
    await p.waitForTimeout(200);
    ok((await valueOf(p, site.sel)).trim() === SECRET, `${site.id}: "Paste as is" gives the text as it was`);

    await clear(p, site.sel);
    await paste(p, site.sel, SECRET);
    await p.keyboard.press("Escape");
    await p.waitForTimeout(200);
    ok((await valueOf(p, site.sel)).trim() === "" && !(await boxOpen(p)), `${site.id}: Escape pastes nothing`);

    await clear(p, site.sel);
    await paste(p, site.sel, PLAIN);
    ok(!(await boxOpen(p)) && (await valueOf(p, site.sel)).trim() === PLAIN, `${site.id}: text with nothing to hide is pasted straight away`);

    ok(requests.length === loaded, `${site.id}: no request at all while pasting (${requests.length - loaded})`);
    await p.close();
  }
  // phone width
  {
    const p = await ctx.newPage();
    await p.setViewportSize({ width: 390, height: 780 });
    await p.goto(SITES[2].url);
    await p.waitForTimeout(300);
    await paste(p, SITES[2].sel, SECRET);
    const box = await p.evaluate(() => {
      const h = [...document.body.children].find((e) => e.tagName === "DIV" && e.style.zIndex === "2147483647");
      return h ? h.getBoundingClientRect().toJSON() : null;
    });
    ok(!!box && box.left >= 0 && box.right <= 390, `phone width: the box fits the screen (${box && Math.round(box.left)}–${box && Math.round(box.right)})`);
    if (shots) await p.screenshot({ path: join(shots, "aiguard-claude-phone.png") });
    await p.keyboard.press("Escape");
    await p.close();
  }
  // the options page
  if (shots) {
    const p = await ctx.newPage();
    const id = new URL(sw.url()).host;
    await p.goto(`chrome-extension://${id}/options.html`);
    await p.waitForTimeout(400);
    const h = await p.$("#aiguard");
    ok(await h.isChecked(), "options: the AI guard shows as on");
    await (await p.$("#aiguard")).scrollIntoViewIfNeeded();
    await p.screenshot({ path: join(shots, "aiguard-options.png") });
    await p.close();
  }
  // #2906: company rules (as read from the server or the browser's policy): keys blocked, emails only counted
  {
    await sw.evaluate(() => chrome.storage.local.set({ aiGuardRules: { apikey: "block", email: "notify" } }));
    const p = await ctx.newPage();
    await p.goto(SITES[0].url);
    await p.waitForTimeout(300);
    await paste(p, SITES[0].sel, "連絡は taro@example.co.jp まで");
    ok(!(await boxOpen(p)) && (await valueOf(p, SITES[0].sel)).trim() === "連絡は taro@example.co.jp まで", "rules: an email set to notify is pasted without asking");
    await clear(p, SITES[0].sel);
    await paste(p, SITES[0].sel, SECRET);
    ok(await boxOpen(p), "rules: a key set to block still asks");
    await p.keyboard.press("Tab");
    await p.keyboard.press("Enter"); // the second button is now "Don't paste" (no "as is")
    await p.waitForTimeout(200);
    ok((await valueOf(p, SITES[0].sel)).trim() === "", "rules: with a blocked kind there is no \"Paste as is\" (the second button pastes nothing)");
    await paste(p, SITES[0].sel, SECRET);
    await p.keyboard.press("Enter");
    await p.waitForTimeout(200);
    ok((await valueOf(p, SITES[0].sel)).trim() === "電話は[電話1]、メールは taro@example.co.jp、鍵は [鍵1] です", "rules: placeholders hide the asked kinds and leave the counted email");
    if (shots) {
      await clear(p, SITES[0].sel);
      await paste(p, SITES[0].sel, SECRET);
      await p.screenshot({ path: join(shots, "aiguard-blocked-pc.png") });
      await p.keyboard.press("Escape");
    }
    const pending = await sw.evaluate(() => chrome.storage.local.get("aiGuardPending"));
    const day = Object.values(pending.aiGuardPending ?? {})[0] ?? {};
    ok(Object.keys(pending.aiGuardPending ?? {}).some((k) => k.endsWith("|chatgpt")) && day.email >= 2 && day.apikey >= 2, `counts wait to be sent, numbers only: ${JSON.stringify(pending.aiGuardPending)}`);
    ok(!NEEDLES.some((n) => JSON.stringify(pending).includes(n)), "the waiting counts hold none of the text");
    await sw.evaluate(() => chrome.storage.local.remove("aiGuardRules"));
    await p.close();
  }
  const leaked = requests.filter((r) => NEEDLES.some((n) => r.url.includes(n) || r.body.includes(n) || r.headers.includes(n)));
  ok(leaked.length === 0, `no request of the pages or the extension carries the pasted text (${requests.length} requests recorded, ${leaked.length} with it)`);
  // what the extension itself sent over the whole run
  const fromExt = requests.filter((r) => !SITES.some((s) => r.url.startsWith(new URL(s.url).origin)) && !r.url.startsWith("chrome-extension://"));
  ok(fromExt.length === 0, `the extension made no network request (${fromExt.map((r) => r.url).join(" ") || "0"})`);
  await ctx.close();
}

// ---------- 2. not granted (the person refused): nothing is watched ----------
{
  const { ctx, sw } = await launch(false);
  await new Promise((r) => setTimeout(r, 1500));
  const reg = await sw.evaluate(() => chrome.scripting.getRegisteredContentScripts());
  ok(!reg.some((s) => s.id === "cap-aiguard"), "refused: with the setting on but no grant, no watcher is registered");
  const p = await ctx.newPage();
  await p.goto(SITES[3].url);
  await p.waitForTimeout(300);
  await paste(p, SITES[3].sel, SECRET);
  ok(!(await boxOpen(p)) && (await valueOf(p, SITES[3].sel)).trim() === SECRET, "refused: a paste goes through untouched, no box");
  await ctx.close();
}

console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
