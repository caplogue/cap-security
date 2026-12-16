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
            setTimeout(() => listeners.forEach((l) => l({ seq: m.seq, ok: true, result: answer(m.req) })), 0);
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
    window.chrome.permissions = { contains: async () => false, request: async () => false, onAdded: { addListener: () => {} } };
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
} finally {
  await browser.close();
}
console.log(failures ? `popup: ${failures} failed` : "popup: all passed");
process.exit(failures ? 1 : 0);
