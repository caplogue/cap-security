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
          return { configured: true, server: "https://vault.example.test", email: "a@example.test", unlocked: true, ...(info.state ?? {}) };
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
        // #3367: Chrome and Edge can be asked to look for an update now (info.updateCheck: the answer; undefined: no such API, as in Firefox)
        ...(info.updateCheck
          ? {
              requestUpdateCheck: async () => ((window.__asked = (window.__asked ?? 0) + 1), { status: info.updateCheck }),
              onUpdateAvailable: { addListener: (l) => info.updateCheck === "update_available" && setTimeout(() => l({ version: "9.9.9" }), 50) },
              reload: () => (window.__reloaded = true),
            }
          : {}),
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
  // #3367: a newer version in the store: one line, and (where the browser can be asked) one button
  const base = { url: "https://www.example.com", site: "example.com", fillable: true, items: [login()], forms: [] };
  {
    const { page, errors } = await open(browser, base);
    ok(!(await page.$("[data-testid=newer]")), "up to date: no line about a newer version");
    ok(errors.length === 0, `no page errors (${errors.join("; ")})`);
    await page.close();
  }
  {
    const { page, errors } = await open(browser, { ...base, state: { update: "0.11.0" }, updateCheck: "update_available" });
    const line = (await page.textContent("[data-testid=newer]")) ?? "";
    ok(line.includes("A new version is available.") && line.includes("0.11.0"), `older than the store: one line with the version (${line.trim()})`);
    ok((await page.$$("[data-testid=newer]")).length === 1 && !!(await page.$("header .site")) && !!(await page.$("ul.items li")), "the rest of the popup is as before");
    await page.click("[data-testid=newer-update]");
    await page.waitForFunction(() => window.__reloaded === true, null, { timeout: 5000 }).catch(() => {});
    ok(await page.evaluate(() => window.__asked === 1 && window.__reloaded === true), "Update asks the browser once and starts the new version when it has arrived");
    ok(errors.length === 0, `no page errors (${errors.join("; ")})`);
    await page.close();
  }
  {
    const { page } = await open(browser, { ...base, state: { update: "0.11.0" }, updateCheck: "no_update" });
    await page.click("[data-testid=newer-update]");
    await page.waitForFunction(() => /not received it yet/.test(document.querySelector("[data-testid=newer]")?.textContent ?? ""), null, { timeout: 5000 }).catch(() => {});
    ok(/not received it yet/.test((await page.textContent("[data-testid=newer]")) ?? "") && !(await page.evaluate(() => window.__reloaded)), "the browser has no update yet: it says so and restarts nothing");
    await page.close();
  }
  {
    const { page } = await open(browser, { ...base, state: { update: "0.11.0" } });
    ok(!!(await page.$("[data-testid=newer]")) && !(await page.$("[data-testid=newer-update]")), "a browser that cannot be asked (Firefox, Safari): the line without a button");
    await page.close();
  }
  {
    const { page } = await open(browser, { ...base, state: { update: "<img src=x onerror=1>" } });
    ok(!(await page.$("[data-testid=newer]")) && !(await page.$("img")), "something that is not a version: no line");
    await page.close();
  }
  {
    // Japanese, locked: the line is above the unlock form
    const page = await browser.newPage();
    await page.addInitScript(() => {
      localStorage.setItem("cap.lang", "ja");
      const listeners = [];
      window.chrome = { runtime: { id: "test", getURL: (p) => p, openOptionsPage: () => {}, connect: () => ({ name: "cap-ui", postMessage: (m) => setTimeout(() => listeners.forEach((l) => l({ seq: m.seq, ok: true, result: m.req.op === "state" ? { configured: true, server: "https://vault.example.test", email: "a@example.test", unlocked: false, update: "0.11.0" } : null })), 0), disconnect: () => {}, onMessage: { addListener: (l) => listeners.push(l) }, onDisconnect: { addListener: () => {} } }) }, storage: { local: { get: async () => ({}), set: async () => {} } }, permissions: { contains: async () => false, request: async () => false, onAdded: { addListener: () => {} } }, scripting: { getRegisteredContentScripts: async () => [] } };
    });
    const lockedErrors = [];
    page.on("pageerror", (e) => lockedErrors.push(String(e)));
    await page.goto(popup);
    await page.waitForSelector("[data-testid=newer]", { timeout: 8000 }).catch(() => {});
    const ja = (await page.textContent("[data-testid=newer]")) ?? "";
    ok(ja.includes("新しい版があります") && ja.includes("0.11.0") && !!(await page.$('input[type="password"]')), `locked, Japanese: the line above the unlock form (${ja.trim()})`);
    ok(lockedErrors.length === 0, `locked: no page errors (${lockedErrors.join("; ")})`);
    if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, "popup-newer-ja.png") });
    await page.close();
  }
  // #3395: three states of the vault's code — checking (grey), only this extension is old (update now), still differs (red)
  {
    const WARN = "The vault's code still differs from every signed release after checking again for 30 minutes. Do not enter your master password on that page. Tell the server's operator, and update this extension if a newer one is offered.";
    const CHECK = "Checking the vault's code against the signed releases. The extension looks again by itself.";
    const OLD = "This extension is older than the vault's code. Update the extension: it then knows the newer release.";
    {
      const { page, errors } = await open(browser, { ...base, state: { codeChecking: CHECK } });
      ok(!!(await page.$("[data-testid=code-checking]")) && !(await page.$("[data-testid=code-danger]")) && !(await page.$("[role=alert].rollback")), "checking: a grey line, no red warning");
      ok(errors.length === 0, `checking: no page errors (${errors.join("; ")})`);
      await page.close();
    }
    {
      const { page, errors } = await open(browser, { ...base, state: { codeOld: OLD }, updateCheck: "update_available" });
      const line = (await page.textContent("[data-testid=newer]")) ?? "";
      ok(line.includes(OLD) && (await page.textContent("[data-testid=newer-update]")) === "Update now" && !(await page.$("[data-testid=code-danger]")), `only old: the update line and "Update now", no red (${line.trim().slice(0, 60)})`);
      await page.click("[data-testid=newer-update]");
      await page.waitForFunction(() => window.__reloaded === true, null, { timeout: 5000 }).catch(() => {});
      ok(await page.evaluate(() => window.__asked === 1 && window.__reloaded === true), "Update now asks the browser and starts the new version (no file to download)");
      ok(errors.length === 0, `old: no page errors (${errors.join("; ")})`);
      await page.close();
    }
    {
      const { page, errors } = await open(browser, { ...base, state: { code: WARN, update: "0.12.0" } });
      ok(!!(await page.$("[data-testid=code-danger]")) && !!(await page.$("[data-testid=newer]")), "still differs: the red warning stays even when the server says a newer extension exists");
      ok(errors.length === 0, `danger: no page errors (${errors.join("; ")})`);
      await page.close();
    }
    for (const [st, id, want] of [[{ code: WARN }, "code-danger", "マスターパスワードを入れないでください"], [{ codeChecking: CHECK }, "code-checking", "自動で確かめ直します"]]) {
      const page = await browser.newPage({ viewport: { width: 360, height: 600 } });
      await page.addInitScript((st) => {
        localStorage.setItem("cap.lang", "ja");
        const listeners = [];
        window.chrome = { runtime: { id: "test", getURL: (p) => p, openOptionsPage: () => {}, connect: () => ({ name: "cap-ui", postMessage: (m) => setTimeout(() => listeners.forEach((l) => l({ seq: m.seq, ok: true, result: m.req.op === "state" ? { configured: true, server: "https://vault.example.test", email: "a@example.test", unlocked: false, ...st } : null })), 0), disconnect: () => {}, onMessage: { addListener: (l) => listeners.push(l) }, onDisconnect: { addListener: () => {} } }) }, storage: { local: { get: async () => ({}), set: async () => {} } }, permissions: { contains: async () => false, request: async () => false, onAdded: { addListener: () => {} } }, scripting: { getRegisteredContentScripts: async () => [] } };
      }, st);
      await page.goto(popup);
      await page.waitForSelector(`[data-testid=${id}]`, { timeout: 8000 }).catch(() => {});
      const t = (await page.textContent(`[data-testid=${id}]`).catch(() => "")) ?? "";
      ok(t.includes(want), `locked, Japanese: ${id} in Japanese (${t.slice(0, 40)})`);
      if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, `popup-${id}-ja.png`) });
      await page.close();
    }
  }
  // #3371 (G-2, G-3): the locked popup has ways out, and the reason of a failed unlock is right under the field
  for (const lang of ["en", "ja"]) {
    const page = await browser.newPage({ viewport: { width: 360, height: 600 } });
    await page.addInitScript((lang) => {
      if (lang === "ja") localStorage.setItem("cap.lang", "ja");
      window.__tabs = [];
      window.__options = 0;
      const listeners = [];
      const reply = (m) => {
        if (m.req.op === "state") return { seq: m.seq, ok: true, result: { configured: true, server: "https://vault.example.test", email: "a@example.test", unlocked: false } };
        // what background.ts explain() makes of a 403 read-only member (the unit test pins it)
        if (m.req.op === "unlock") return { seq: m.seq, ok: false, error: "You can only read this vault. Ask its owner for permission to edit." };
        return { seq: m.seq, ok: true, result: null };
      };
      window.chrome = {
        runtime: { id: "test", getURL: (p) => p, openOptionsPage: () => window.__options++, connect: () => ({ name: "cap-ui", postMessage: (m) => setTimeout(() => listeners.forEach((l) => l(reply(m))), m.req.op === "unlock" ? 400 : 0), disconnect: () => {}, onMessage: { addListener: (l) => listeners.push(l) }, onDisconnect: { addListener: () => {} } }) },
        tabs: { create: async (p) => void window.__tabs.push(p.url) },
        storage: { local: { get: async () => ({}), set: async () => {} } },
        permissions: { contains: async () => false, request: async () => false, onAdded: { addListener: () => {} } },
        scripting: { getRegisteredContentScripts: async () => [] },
      };
    }, lang);
    const errs = [];
    page.on("pageerror", (e) => errs.push(String(e)));
    await page.goto(popup);
    await page.waitForSelector("[data-testid=locked-exits]", { timeout: 8000 });
    const exits = await page.$$eval("[data-testid=locked-exits] button:not([hidden])", (bs) => bs.map((b) => b.textContent));
    ok(exits.length === 3, `${lang} locked: three ways out (${exits.join(" / ")})`);
    await page.click("[data-testid=locked-settings]");
    await page.click("[data-testid=locked-vault]");
    await page.click("[data-testid=locked-other]");
    const opened = await page.evaluate(() => ({ tabs: window.__tabs, options: window.__options }));
    ok(opened.options === 1 && opened.tabs[0] === "https://vault.example.test" && opened.tabs[1] === "options.html#account", `${lang} locked: settings, the vault in a tab, another account (${JSON.stringify(opened)})`);
    await page.fill('input[type="password"]', "not it");
    await page.press('input[type="password"]', "Enter");
    const at = await page.evaluate(() => {
      const st = document.querySelector("p.status");
      const pw = document.querySelector('input[type="password"]');
      const r = st.getBoundingClientRect(), p = pw.getBoundingClientRect();
      return { text: st.textContent, gap: r.top - p.bottom, inForm: !!st.closest("form"), visible: r.bottom <= innerHeight };
    });
    ok(lang === "ja" ? /開いています/.test(at.text) : /unlocking/.test(at.text), `${lang} locked: something shows at once while unlocking (${at.text})`);
    await page.waitForFunction(() => document.querySelector("p.status")?.classList.contains("bad"), null, { timeout: 5000 });
    const after = await page.evaluate(() => {
      const st = document.querySelector("p.status");
      const pw = document.querySelector('input[type="password"]');
      return { text: st.textContent, gap: st.getBoundingClientRect().top - pw.getBoundingClientRect().bottom, visible: st.getBoundingClientRect().bottom <= innerHeight };
    });
    const want = lang === "ja" ? /読むことしかできません/ : /You can only read this vault/;
    ok(want.test(after.text) && !/instance answered/.test(after.text), `${lang} locked: the reason is in words (${after.text})`);
    ok(at.inForm && after.gap >= 0 && after.gap < 80 && after.visible, `${lang} locked: the reason is right under the field (${Math.round(after.gap)} px below, visible)`);
    ok(errs.length === 0, `${lang} locked: no page errors (${errs.join("; ")})`);
    if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, `popup-locked-${lang}.png`) });
    await page.close();
  }
  // #3396: "Unlock with a passkey" on the locked screen, only where the background says it can work (state.passkey:
  // Chrome 122+; absent on Chrome 121 and before, Firefox, Safari); the master password stays either way
  for (const [lang, passkey] of [["en", false], ["en", true], ["ja", false], ["ja", true]]) {
    const page = await browser.newPage({ viewport: { width: 360, height: 600 } });
    await page.addInitScript(([lang, passkey]) => {
      if (lang === "ja") localStorage.setItem("cap.lang", "ja");
      window.__ops = [];
      const listeners = [];
      const reply = (m) => {
        window.__ops.push(m.req.op);
        if (m.req.op === "state") return { seq: m.seq, ok: true, result: { configured: true, server: "https://vault.example.test", email: "a@example.test", unlocked: false, ...(passkey ? { passkey: true } : {}) } };
        return { seq: m.seq, ok: true, result: true };
      };
      window.close = () => void (window.__closed = true);
      window.chrome = {
        runtime: { id: "test", getURL: (p) => p, openOptionsPage: () => {}, connect: () => ({ name: "cap-ui", postMessage: (m) => setTimeout(() => listeners.forEach((l) => l(reply(m))), 0), disconnect: () => {}, onMessage: { addListener: (l) => listeners.push(l) }, onDisconnect: { addListener: () => {} } }) },
        tabs: { create: async () => {} },
        storage: { local: { get: async () => ({}), set: async () => {} } },
        permissions: { contains: async () => false, request: async () => false, onAdded: { addListener: () => {} } },
        scripting: { getRegisteredContentScripts: async () => [] },
      };
    }, [lang, passkey]);
    const errs = [];
    page.on("pageerror", (e) => errs.push(String(e)));
    await page.goto(popup);
    await page.waitForSelector("[data-testid=locked-exits]", { timeout: 8000 });
    const seen = await page.evaluate(() => {
      const pk = document.querySelector("[data-testid=locked-passkey]");
      const r = pk.getBoundingClientRect();
      return { shown: !pk.hidden && r.width > 0, text: pk.textContent, pw: !!document.querySelector("input[type=password][name=password]"), wide: document.documentElement.scrollWidth > innerWidth };
    });
    ok(seen.shown === passkey && seen.pw, `${lang} locked, passkey ${passkey ? "possible" : "not possible"}: the button is ${passkey ? "shown" : "not shown"}, the master password field is there`);
    if (passkey) {
      ok(lang === "ja" ? /パスキー/.test(seen.text) : seen.text === "Unlock with a passkey", `${lang}: the button's label (“${seen.text}”)`);
      ok(!seen.wide, `${lang}: nothing runs past the popup's width`);
      if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, `popup-locked-passkey-${lang}.png`) });
      await page.click("[data-testid=locked-passkey]");
      await page.waitForFunction(() => window.__closed === true, null, { timeout: 5000 }).catch(() => {});
      const after = await page.evaluate(() => ({ ops: window.__ops, closed: window.__closed === true }));
      ok(after.ops.includes("pkUnlockOpen") && !after.ops.includes("unlock") && after.closed, `${lang}: a click asks the background for the unlock window and closes the popup (${after.ops.join(",")})`);
    }
    ok(errs.length === 0, `${lang} locked, passkey ${passkey}: no page errors (${errs.join("; ")})`);
    await page.close();
  }
} finally {
  await browser.close();
}
console.log(failures ? `popup: ${failures} failed` : "popup: all passed");
process.exit(failures ? 1 : 0);
