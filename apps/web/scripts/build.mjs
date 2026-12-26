// Builds the static web vault into dist/ with Subresource Integrity hashes.
// The output is deterministic: the same source gives the same files and the
// same hashes, which are written to dist/build.json so anyone can compare a
// running instance with their own build.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { mdPath, renderHtml, renderMarkdown } from "../../../docs/comparison/render.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(root, "dist");
rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

const out = await build({
  entryPoints: [join(root, "src", "main.ts")],
  bundle: true,
  format: "esm",
  target: "es2022",
  minify: true,
  legalComments: "none",
  write: false,
  charset: "utf8",
});
const js = out.outputFiles[0].contents;
// Text sources are read with LF line endings so a Windows checkout (autocrlf) and Linux build the
// same bytes and the same SRI / build.json (2026-12-20 #2688: a PC build served CRLF app.css, so the
// login-page watcher saw a different skeleton from the repository build)
const lf = (s) => s.replace(/\r\n/g, "\n");
const text = (p) => lf(readFileSync(p, "utf8"));
const css = text(join(root, "src", "style.css"));

const sri = (b) => "sha384-" + createHash("sha384").update(b).digest("base64");
const sha256 = (b) => createHash("sha256").update(b).digest("hex");

// #4344: the version mark in index.html's links (the start of the sha256 that build.json names): the server sends
// these names as kept for good (apps/server/src/routes/web.ts pinned), so a reload makes no 304 round trip for them
const ver = (b) => sha256(b).slice(0, 16);
const html = text(join(root, "src", "index.html"))
  .replace("%APP_JS_SRI%", sri(js))
  .replace("%APP_CSS_SRI%", sri(css))
  .replace("%APP_JS_V%", ver(js))
  .replace("%APP_CSS_V%", ver(css));

// public comparison page, from the same data as docs/COMPARISON.md
// (line endings aside: a Windows checkout turns the file into CRLF, which is not a change of content)
if (lf(readFileSync(mdPath, "utf8")) !== lf(renderMarkdown())) {
  throw new Error("docs/COMPARISON.md is out of date with docs/comparison/data.json: run node docs/comparison/render.mjs");
}
const compare = renderHtml().replace("%APP_CSS_SRI%", sri(css));

writeFileSync(join(dist, "app.js"), js);
writeFileSync(join(dist, "compare.html"), compare);
writeFileSync(join(dist, "app.css"), css);
writeFileSync(join(dist, "index.html"), html);
// icons: /favicon.ico is what browsers ask for on their own; the SVG is the sharp one
const icoSrc = readFileSync(join(root, "src", "favicon.ico"));
const svgSrc = text(join(root, "src", "favicon.svg"));
writeFileSync(join(dist, "favicon.ico"), icoSrc);
writeFileSync(join(dist, "favicon.svg"), svgSrc);
// installable app (v0.17): web app manifest, icons, and the service worker that keeps the page offline
const pwa = {};
for (const f of ["manifest.webmanifest", "icon-192.png", "icon-512.png", "apple-touch-icon.png"]) {
  pwa[f] = f.endsWith(".webmanifest") ? text(join(root, "src", f)) : readFileSync(join(root, "src", f));
  writeFileSync(join(dist, f), pwa[f]);
}
const shell = [html, js, css, icoSrc, svgSrc, ...Object.values(pwa)].map((b) => sha256(b)).join("");
const sw = text(join(root, "src", "sw.js")).replace("%BUILD%", sha256(shell).slice(0, 16));
writeFileSync(join(dist, "sw.js"), sw);
const manifest = {
  "index.html": sha256(html),
  "app.js": sha256(js),
  "app.css": sha256(css),
  "compare.html": sha256(compare),
  "favicon.ico": sha256(icoSrc),
  "favicon.svg": sha256(svgSrc),
  ...Object.fromEntries(Object.entries(pwa).map(([f, b]) => [f, sha256(b)])),
  "sw.js": sha256(sw),
};
// Extra stand-alone pages of this edition (src/cloud/pages/<name>.html + <name>.ts → /<name>), if any:
// each its own small script, outside the vault and its service worker.
const pagesDir = join(root, "src", "cloud", "pages");
if (existsSync(pagesDir)) {
  for (const f of readdirSync(pagesDir).filter((f) => f.endsWith(".html")).sort()) {
    const name = f.slice(0, -5);
    const built = await build({ entryPoints: [join(pagesDir, `${name}.ts`)], bundle: true, format: "esm", target: "es2022", minify: true, legalComments: "none", write: false, charset: "utf8" });
    const pjs = built.outputFiles[0].contents;
    const phtml = text(join(pagesDir, f)).replace("%APP_CSS_SRI%", sri(css)).replace("%PAGE_JS_SRI%", sri(pjs));
    writeFileSync(join(dist, `${name}.js`), pjs);
    writeFileSync(join(dist, `${name}.html`), phtml);
    manifest[`${name}.js`] = sha256(pjs);
    manifest[`${name}.html`] = sha256(phtml);
  }
}
writeFileSync(join(dist, "build.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log("web vault built:", manifest);
