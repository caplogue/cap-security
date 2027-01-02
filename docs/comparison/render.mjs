// One source (data.json) for the comparison table: docs/COMPARISON.md and the
// public page /compare.html (built into the web vault's dist by apps/web/scripts/build.mjs).
//   node docs/comparison/render.mjs   rewrites docs/COMPARISON.md after editing data.json
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const mdPath = join(here, "..", "COMPARISON.md");
export const data = () => JSON.parse(readFileSync(join(here, "data.json"), "utf8"));

const MARK = { yes: "Yes", no: "No", limited: "Limited", paid: "Paid add-on", planned: "Planned", unconfirmed: "Unconfirmed" };
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const mdCell = (s) => String(s).replace(/\\/g, "\\\\").replace(/\|/g, "\\|");

function check(d) {
  for (const r of d.rows) {
    for (const [k] of d.features) {
      const c = r.cells[k];
      if (!c || !MARK[c[0]]) throw new Error(`${r.product} ${r.plan}: bad or missing "${k}"`);
      if (r.product !== "CAP SECURITY" && c[0] !== "unconfirmed" && !(c[2] ?? r.src)) throw new Error(`${r.product} ${r.plan} ${k}: no source`);
      if (r.product === "CAP SECURITY" && c[0] === "unconfirmed") throw new Error("CAP values are known: yes / no / planned");
      const s = c[2] ?? r.src;
      if (s && !d.sources[s]) throw new Error(`unknown source ${s}`);
    }
  }
  return d;
}

export function renderMarkdown(d = check(data())) {
  const foot = Object.keys(d.sources);
  const ref = (s) => (s ? `[${foot.indexOf(s) + 1}]` : "");
  const lines = [
    "# CAP SECURITY compared with other password managers",
    "",
    "<!-- generated from docs/comparison/data.json by docs/comparison/render.mjs; edit the JSON, not this file -->",
    "",
    `Checked on ${d.checked}. ${d.review}`,
    "",
    "## What is different",
    "",
    ...d.differentiators.map((x) => `- ${x}`),
    "",
    "## Table",
    "",
    `| Product | Plan | Price | ${d.features.map((f) => f[1]).join(" | ")} |`,
    `|---|---|---|${d.features.map(() => "---").join("|")}|`,
  ];
  for (const r of d.rows) {
    const cells = d.features.map(([k]) => {
      const [v, note, s] = r.cells[k];
      return mdCell(`${MARK[v]}${note ? ` (${note})` : ""}${v === "unconfirmed" ? "" : ref(s ?? r.src)}`);
    });
    lines.push(`| ${mdCell(r.product)} | ${mdCell(r.plan)} | ${mdCell(r.price)}${ref(r.src)} | ${cells.join(" | ")} |`);
  }
  lines.push("", "CAP SECURITY shows only what is implemented; anything still being built says Planned.", "", "## Sources", "");
  foot.forEach((s, i) => lines.push(`${i + 1}. [${d.sources[s][0]}](${d.sources[s][1]}) (checked ${d.checked})`));
  return lines.join("\n") + "\n";
}

export function renderHtml(d = check(data())) {
  const foot = Object.keys(d.sources);
  const ref = (s) => (s ? `<sup><a href="#s${foot.indexOf(s) + 1}">${foot.indexOf(s) + 1}</a></sup>` : "");
  const rows = d.rows
    .map((r) => {
      const cells = d.features
        .map(([k]) => {
          const [v, note, s] = r.cells[k];
          return `<td class="v-${v}">${MARK[v]}${note ? `<br><small>${esc(note)}</small>` : ""}${v === "unconfirmed" ? "" : ref(s ?? r.src)}</td>`;
        })
        .join("");
      return `<tr${r.product === "CAP SECURITY" ? ' class="us"' : ""}><th scope="row">${esc(r.product)}<br><small>${esc(r.plan)}</small></th><td>${esc(r.price)}${ref(r.src)}</td>${cells}</tr>`;
    })
    .join("\n");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>CAP SECURITY compared</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48">
<link rel="stylesheet" href="/app.css" integrity="%APP_CSS_SRI%" crossorigin="anonymous">
</head>
<body>
<main class="compare">
<h1>CAP SECURITY compared with other password managers</h1>
<p class="muted">Checked on ${esc(d.checked)}. ${esc(d.review)}</p>
<h2>What is different</h2>
<ul>${d.differentiators.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
<div class="table-wrap"><table>
<thead><tr><th scope="col">Product</th><th scope="col">Price</th>${d.features.map((f) => `<th scope="col">${esc(f[1])}</th>`).join("")}</tr></thead>
<tbody>
${rows}
</tbody></table></div>
<p class="muted">CAP SECURITY shows only what is implemented; anything still being built says Planned.</p>
<h2>Sources</h2>
<ol>${foot.map((s, i) => `<li id="s${i + 1}"><a href="${esc(d.sources[s][1])}" rel="noopener noreferrer">${esc(d.sources[s][0])}</a> (checked ${esc(d.checked)})</li>`).join("")}</ol>
<p><a href="/">Open the vault</a></p>
</main>
</body>
</html>
`;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  writeFileSync(mdPath, renderMarkdown());
  console.log("wrote", mdPath);
}
