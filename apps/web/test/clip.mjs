// MASVS-STORAGE-2 (#1512): a copied secret is cleared after 30 s even across the lock (a reload) and the background,
// and the Android app's bridge (window.CAPClip) is used when it is there. node test/clip.mjs
import { build } from "esbuild";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const js = (await build({ entryPoints: [join(here, "..", "src", "ui", "clip.ts")], bundle: true, write: false, format: "esm", globalName: "x" })).outputFiles[0].text;
const html = `<!doctype html><meta charset="utf-8"><button id=b>b</button><script type="module">${js.replace(/export\s*{[^}]*}\s*;?\s*$/, "")}\nwindow.copySecret = copySecret;</script>`;
const srv = createServer((_, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end(html); }).listen(0);
const url = `http://localhost:${srv.address().port}/`;
const b = await chromium.launch();
const ctx = await b.newContext();
await ctx.grantPermissions(["clipboard-read", "clipboard-write"], { origin: url.slice(0, -1) });
let fail = 0;
const ok = (c, m) => { console.log((c ? "ok  " : "NG  ") + m); if (!c) fail++; };
const p = await ctx.newPage();
const read = () => p.evaluate(() => navigator.clipboard.readText());

await p.goto(url);
await p.evaluate(() => window.copySecret("s3cret-1"));
ok((await read()) === "s3cret-1", "browser: copied");
const at = await p.evaluate(() => Number(sessionStorage.getItem("cap.clip.clearAt")));
ok(at > Date.now() + 25_000, "browser: deadline kept in sessionStorage (~30 s)");
// the lock is a reload: the in-page timer is gone, the deadline is not
await p.evaluate(() => sessionStorage.setItem("cap.clip.clearAt", String(Date.now() - 1)));
await p.reload();
await p.waitForTimeout(300);
ok((await read()) === "", "browser: an overdue clear runs on the reloaded (locked) page");
ok(await p.evaluate(() => !sessionStorage.getItem("cap.clip.clearAt")), "browser: deadline removed after clearing");

// a pending clear survives the reload and fires at its time
await p.evaluate(() => window.copySecret("s3cret-2"));
await p.evaluate(() => sessionStorage.setItem("cap.clip.clearAt", String(Date.now() + 1500)));
await p.reload();
await p.waitForTimeout(300);
ok((await read()) === "s3cret-2", "browser: still there before its time after the reload");
await p.waitForTimeout(1800);
ok((await read()) === "", "browser: cleared at its time after the reload");

// the Android app: the bridge takes the copy, the page does not touch the clipboard itself
const q = await ctx.newPage();
await q.addInitScript(() => {
  const ls = [];
  window.__posted = [];
  window.CAPClip = { postMessage: (m) => { window.__posted.push(m); setTimeout(() => ls.forEach((f) => f({ data: "ok" })), 10); }, addEventListener: (_t, f) => ls.push(f) };
});
await q.goto(url);
await q.evaluate(() => navigator.clipboard.writeText("before"));
await q.evaluate(() => window.copySecret("s3cret-3"));
await q.evaluate(() => window.copySecret("s3cret-4"));
ok(JSON.stringify(await q.evaluate(() => window.__posted)) === JSON.stringify([JSON.stringify({ copy: "s3cret-3" }), JSON.stringify({ copy: "s3cret-4" })]), "app: both copies went to window.CAPClip");
ok((await q.evaluate(() => navigator.clipboard.readText())) === "before", "app: the page did not write the clipboard itself");
ok(await q.evaluate(() => !sessionStorage.getItem("cap.clip.clearAt")), "app: no browser deadline (the app clears)");

// the iOS app: the message handler takes the copy
const r = await ctx.newPage();
await r.addInitScript(() => {
  window.__ios = [];
  window.webkit = { messageHandlers: { capClip: { postMessage: async (m) => { window.__ios.push(m); return "ok"; } } } };
});
await r.goto(url);
await r.evaluate(() => navigator.clipboard.writeText("before"));
await r.evaluate(() => window.copySecret("s3cret-5"));
ok(JSON.stringify(await r.evaluate(() => window.__ios)) === JSON.stringify([{ copy: "s3cret-5" }]), "ios: the copy went to webkit.messageHandlers.capClip");
ok((await r.evaluate(() => navigator.clipboard.readText())) === "before", "ios: the page did not write the clipboard itself");

await b.close();
srv.close();
console.log(fail ? `${fail} failed` : "all passed");
process.exit(fail ? 1 : 0);
