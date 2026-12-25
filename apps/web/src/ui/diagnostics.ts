// ---------- #3355: Support → Diagnostics: how long the last unlocks on this device took ----------
// Read from this browser only (ui/timing.ts); nothing here is sent anywhere. The lines can be copied into a support request.

import { h, show } from "./dom.ts";
import { at } from "./router.ts";
import { navOn } from "./shell.ts";
import { clearTimings, recentTimings, timingLine, type TimingRecord } from "./timing.ts";

const sec = (ms: number) => `${(ms / 1000).toFixed(1)} s`;

/** The steps of one record, e.g. "prelogin 0.2 s · kdf 1.1 s · …" (step names are the same in every language). */
function stepsText(r: TimingRecord): string {
  return r.steps.map(([n, ms]) => `${n} ${ms < 1000 ? `${ms} ms` : sec(ms)}`).join(" · ");
}

export function renderDiagnostics(): void {
  navOn("support/diagnostics");
  at("/support/diagnostics");
  const recs = recentTimings();
  const rows = recs.map((r) =>
    h(
      "tr",
      { "data-testid": "timing-row" },
      h("td", {}, new Date(r.at).toLocaleString()),
      h("td", { translate: "no" }, r.entry),
      h("td", { class: "num" }, sec(r.total)),
      h("td", { translate: "no", class: "muted" }, stepsText(r), r.place ? ` · ${r.place}` : ""),
    ),
  );
  const table = recs.length
    ? h(
        "table",
        { class: "timings", "data-testid": "timings" },
        h("thead", {}, h("tr", {}, h("th", {}, "When"), h("th", {}, "Way in"), h("th", {}, "Total"), h("th", {}, "Steps"))),
        h("tbody", {}, ...rows),
      )
    : h("p", { class: "muted", "data-testid": "timings-none" }, "No unlock has been timed on this device yet.");
  const lines = h("textarea", { readonly: true, rows: "6", class: "mono", "aria-label": "Lines to copy", "data-testid": "timing-lines", translate: "no" });
  lines.value = recs.map(timingLine).join("\n");
  const clear = h("button", { type: "button", class: "ghost", "data-testid": "timings-clear" }, "Clear");
  clear.addEventListener("click", () => {
    clearTimings();
    renderDiagnostics();
  });
  show(
    h(
      "section",
      { class: "card wide" },
      h("h1", {}, "Diagnostics"),
      h("h2", {}, "Unlock times"),
      h(
        "p",
        { class: "muted" },
        "How long the last 20 unlocks on this device took, step by step. They are kept on this device only and never sent. Your own time in the second step is not counted.",
      ),
      table,
      recs.length ? lines : null,
      recs.length ? h("div", { class: "row end" }, clear) : null,
    ),
  );
}
