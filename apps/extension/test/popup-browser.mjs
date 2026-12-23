// 監査 T-35: the popup in a real Chromium, against a fake background (the port protocol of
// protocol.ts). The keyboard shortcut only opens the popup (background.ts); here one matching
// login is selected and Enter fills it, nothing is filled before the keypress, a login of
// another host is not offered, and the per-item "Use on all of …" switch sends setMatch.
//
//   node scripts/build.mjs && node test/popup-browser.mjs
import { dirname, join } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const popup = pathToFileURL(join(here, "..", "dist", "chrome", "popup.html")).href;

let failures = 0;
const ok = (c, m) => {
  console.log(`${c ? "PASS" : "FAIL"}  ${m}`);
  if (!c) failures++;
};

const login = (over) => ({ id: "i1", title: "Example", username: "alice", site: "example.com", host: "example.com", matches: true, match: "host", hasAlias: true, hasTotp: false, ...over });

/** Opens the popup with `page` as the background's answer to {op:"page"}; returns the page and the requests it sent. */
async function open(browser, pageInfo) {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.addInitScript((info) => {
    window.__sent = [];
    const listeners = [];
    const answer = (req) => {
      switch (req.op) {
        case "state":
          return { configured: true, server: "https://vault.example.test", email: "a@example.test", unlocked: true };
        case "page":
          return info;
        case "fill":
          return { ok: true };
        case "setMatch":
          return req.match;
        case "search":
          return info.search ?? [];
        case "generate":
          return "Gen-Pass-1234567890";
        case "readPage":
          return { username: "breakglass@example.com", password: "Read-Pass-1!" };
        case "create":
          return { id: "new1", username: req.username, filled: null };
        default:
          return null;
      }
    };
    window.chrome = {
      runtime: {
        id: "test",
        getURL: (p) => p,
        openOptionsPage: () => {},
        connect: () => ({
          name: "cap-ui",
          postMessage: (m) => {
            window.__sent.push(m.req);
            // a save takes a while on a real server: a double click lands while the first is still running
            setTimeout(() => listeners.forEach((l) => l({ seq: m.seq, ok: true, result: answer(m.req) })), m.req.op === "create" ? 300 : 0);
          },
          disconnect: () => {},
          onMessage: { addListener: (l) => listeners.push(l) },
          onDisconnect: { addListener: () => {} },
        }),
      },
    };
    // what the popup reads besides the port (the icon-in-login-fields offer, #2176): storage and permissions
    const store = {};
    window.chrome.storage = {
      local: {
        get: async (keys) => Object.fromEntries([].concat(keys).filter((k) => k in store).map((k) => [k, store[k]])),
        set: async (o) => void Object.assign(store, o),
      },
    };
    // #2446: storage.session, kept in the tab's sessionStorage so a reload stands for closing and reopening the popup
    const ss = (k) => JSON.parse(sessionStorage.getItem("fake-session") ?? "{}")[k];
    window.chrome.storage.session = {
      get: async (keys) => Object.fromEntries([].concat(keys).filter((k) => ss(k) !== undefined).map((k) => [k, ss(k)])),
      set: async (o) => sessionStorage.setItem("fake-session", JSON.stringify({ ...JSON.parse(sessionStorage.getItem("fake-session") ?? "{}"), ...o })),
      remove: async (keys) => {
        const all = JSON.parse(sessionStorage.getItem("fake-session") ?? "{}");
        for (const k of [].concat(keys)) delete all[k];
        sessionStorage.setItem("fake-session", JSON.stringify(all));
      },
    };
    // #2532: a test may grant host access (window.__grant); scripting keeps what the popup registers
    const granted = new Set();
    window.chrome.permissions = {
      contains: async (p) => (p.origins ?? []).every((o) => granted.has(o)),
      request: async (p) => (window.__grant ? ((p.origins ?? []).forEach((o) => granted.add(o)), true) : false),
      onAdded: { addListener: () => {} },
    };
    window.__scripts = [];
    window.chrome.scripting = {
      getRegisteredContentScripts: async (f) => window.__scripts.filter((x) => !f?.ids || f.ids.includes(x.id)),
      unregisterContentScripts: async (f) => void (window.__scripts = window.__scripts.filter((x) => f?.ids && !f.ids.includes(x.id))),
      registerContentScripts: async (a) => void window.__scripts.push(...a),
    };
    window.close = () => (window.__closed = true);
  }, pageInfo);
  await page.goto(popup);
  await page.waitForSelector("header .site");
  return { page, errors, sent: () => page.evaluate(() => window.__sent.map((r) => r.op + (r.id ? `:${r.id}` : "") + (r.match ? `:${r.match}` : ""))) };
}

const browser = await chromium.launch();
try {
  // one matching login: selected and focused, nothing filled until Enter
  {
    const { page, errors, sent } = await open(browser, { url: "https://www.example.com", site: "example.com", fillable: true, items: [login()], forms: [] });
    await page.waitForSelector("[data-testid=selected-fill]");
    const focused = await page.evaluate(() => document.activeElement?.getAttribute("data-testid"));
    ok(focused === "selected-fill", `the single matching login's Fill button has the focus (${focused})`);
    ok(await page.isVisible("[data-testid=inline-offer]"), "the recommended-setting card shows (icon in login fields not granted) without taking the focus");
    ok(!(await sent()).includes("fill:i1"), "nothing is filled before a key is pressed");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => window.__sent.some((r) => r.op === "fill"));
    ok((await sent()).includes("fill:i1"), "Enter fills the selected login");
    ok(errors.length === 0, `no page errors (${errors.join("; ")})`);
    await page.close();
  }
  // two matches: nothing selected
  {
    const { page } = await open(browser, { url: "https://example.com", site: "example.com", fillable: true, items: [login(), login({ id: "i2", title: "Second" })], forms: [] });
    await page.waitForSelector(".items li");
    ok((await page.$("[data-testid=selected-fill]")) === null, "with two matching logins none is preselected");
    await page.close();
  }
  // a login of another host is not on the page list: the empty list says why, the item offers the switch
  {
    const other = login({ id: "i3", host: "login.example.com", matches: false });
    const { page, sent } = await open(browser, { url: "https://www.example.com", site: "example.com", fillable: true, items: [], forms: [], search: [other] });
    await page.waitForSelector("[data-testid=exact-host-note]");
    ok(true, "an empty list explains that logins match the exact address");
    ok((await page.$("[data-testid=selected-fill]")) === null, "no login is selected on a host without its own login");
    // search finds the other host's item: its Fill is off, the switch widens it to the domain
    await page.fill("input[type=search]", "Example");
    await page.waitForSelector("[data-testid=match-toggle]");
    const fillOff = await page.$eval("ul.items:last-of-type li button", (b) => b.disabled);
    ok(fillOff, "the other host's login cannot be filled here");
    const label = await page.$eval("[data-testid=match-toggle]", (b) => b.textContent);
    ok(label === "Use on all of example.com", `the switch offers the whole domain (${label})`);
    await page.click("[data-testid=match-toggle]");
    await page.waitForFunction(() => window.__sent.some((r) => r.op === "setMatch"));
    ok((await sent()).includes("setMatch:i3:domain"), "the switch sends setMatch domain for that item");
    await page.close();
  }
  // #2446: the new login — Save needs a username and a password, a double click saves once,
  // the typed values survive closing the popup, and "Read from page" fills both
  {
    const info = { url: "https://entra.microsoft.com", site: "microsoft.com", fillable: true, items: [], forms: [] };
    const { page, errors } = await open(browser, info);
    await page.click("[data-testid=new-login] summary");
    await page.waitForFunction(() => document.querySelector("[data-testid=new-login] input[name=password]").value !== "");
    const disabled = () => page.$eval("[data-testid=new-save]", (b) => b.disabled);
    ok(await disabled(), "with an empty username Save cannot be pressed");
    ok((await page.textContent("[data-testid=new-hint]")) === "Enter the username or email", "the form says what is missing");
    await page.fill("[data-testid=new-login] input[name=username]", "breakglass@example.com");
    ok(!(await disabled()), "with a username and a password Save can be pressed");
    await page.fill("[data-testid=new-login] input[name=password]", "");
    ok(await disabled(), "with an empty password Save cannot be pressed");
    await page.fill("[data-testid=new-login] input[name=password]", "Typed-Pass-9!");
    // closing and reopening the popup keeps what was typed
    await page.reload();
    await page.waitForSelector("[data-testid=new-login][open]");
    const kept = await page.evaluate(() => ["username", "password"].map((n) => document.querySelector(`[data-testid=new-login] input[name=${n}]`).value));
    ok(kept[0] === "breakglass@example.com" && kept[1] === "Typed-Pass-9!", `the draft is back after reopening (${kept.join(" / ")})`);
    // a double (triple) click makes one item
    await page.evaluate(() => {
      const b = document.querySelector("[data-testid=new-save]");
      b.click();
      b.click();
      b.click();
    });
    await page.waitForTimeout(800);
    const creates = await page.evaluate(() => window.__sent.filter((r) => r.op === "create"));
    ok(creates.length === 1, `three clicks on Save send one create (${creates.length})`);
    ok(creates[0]?.username === "breakglass@example.com" && creates[0]?.password === "Typed-Pass-9!", "the item is saved with the username");
    const left = await page.evaluate(() => sessionStorage.getItem("fake-session"));
    ok(!left || !left.includes("Typed-Pass"), "the draft is gone after the save");
    ok(errors.length === 0, `no page errors (${errors.join("; ")})`);
    await page.close();
  }
  {
    const info = { url: "https://entra.microsoft.com", site: "microsoft.com", fillable: true, items: [], forms: [] };
    const { page } = await open(browser, info);
    await page.click("[data-testid=new-login] summary");
    await page.click("[data-testid=new-read]");
    await page.waitForFunction(() => document.querySelector("[data-testid=new-login] input[name=username]").value !== "");
    const got = await page.evaluate(() => ["username", "password"].map((n) => document.querySelector(`[data-testid=new-login] input[name=${n}]`).value));
    ok(got[0] === "breakglass@example.com" && got[1] === "Read-Pass-1!", `Read from page fills the username and the password (${got.join(" / ")})`);
    ok(!(await page.$eval("[data-testid=new-save]", (b) => b.disabled)), "after reading, Save can be pressed");
    await page.screenshot({ path: process.env.SHOT_DIR ? `${process.env.SHOT_DIR}/popup-new-login.png` : "/dev/null" }).catch(() => {});
    await page.close();
  }
  // #2533: a login saved for member.rakuten-sec.co.jp, seen on www.rakuten-sec.co.jp: listed under a note, not filled as it is
  {
    const rel = login({ id: "r1", title: "楽天証券", site: "rakuten-sec.co.jp", host: "member.rakuten-sec.co.jp", matches: false });
    const info = { url: "https://www.rakuten-sec.co.jp", site: "rakuten-sec.co.jp", fillable: true, items: [], related: [rel], forms: [] };
    const { page, errors, sent } = await open(browser, info);
    ok(!!(await page.$("[data-testid=related-note]")), "the other-address logins are listed under a note");
    ok(!(await page.$("[data-testid=exact-host-note]")), "no 'no saved login' line when one of another address exists");
    const row = await page.$("[data-testid=related-item]");
    ok(!!row && (await row.textContent()).includes("member.rakuten-sec.co.jp"), "the row shows the address it was saved for");
    ok(await row.$eval(".actions button", (b) => b.disabled), "it is not filled as it is");
    await (await row.$("[data-testid=match-toggle]")).click();
    await page.waitForFunction(() => window.__sent.some((r) => r.op === "setMatch"));
    ok((await sent()).includes("setMatch:r1:domain"), "“Use on all of rakuten-sec.co.jp” widens that item");
    ok(errors.length === 0, `no page errors (${errors.join("; ")})`);
    await page.close();
  }
  // #2532: Chrome/Edge put their own passkey dialog first; one click here makes CAP SECURITY answer this site first
  {
    const info = { url: "https://webauthn.io/", site: "webauthn.io", fillable: true, items: [], forms: [] };
    const { page, errors } = await open(browser, info);
    await page.waitForSelector("[data-testid=pk-site-add]");
    await page.click("[data-testid=pk-site-add]");
    await page.waitForFunction(() => /webauthn\.io/.test(document.querySelector(".status")?.textContent ?? ""));
    ok((await page.textContent(".status")).includes("need access"), "declined access: nothing is turned on");
    ok((await page.evaluate(() => window.__scripts.length)) === 0, "declined access: no script registered");
    await page.evaluate(() => (window.__grant = true));
    await page.click("[data-testid=pk-site-add]");
    await page.waitForSelector("[data-testid=pk-site-on]");
    const sc = await page.evaluate(() => window.__scripts.map((x) => `${x.id}:${x.world}:${x.matches.join(",")}`));
    ok(sc.length === 2 && sc.every((x) => x.endsWith(":https://webauthn.io/*")) && sc.some((x) => x.includes(":MAIN:")), `the passkey scripts are registered for this host only (${sc.join(" ")})`);
    const st = await page.textContent(".status");
    ok(st.includes("Reload its open tabs"), `it says to reload the tab (${st})`);
    ok(errors.length === 0, `no page errors (${errors.join("; ")})`);
    await page.close();
  }
  {
    const { page } = await open(browser, { url: "http://example.com/", site: "example.com", fillable: false, items: [], forms: [] });
    ok(!(await page.$("[data-testid=pk-site-add]")), "no passkey button on a page that is not https");
    await page.close();
  }
} finally {
  await browser.close();
}
console.log(failures ? `popup: ${failures} failed` : "popup: all passed");
process.exit(failures ? 1 : 0);
