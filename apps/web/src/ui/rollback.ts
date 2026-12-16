// ---------- 監査 T-10: the server served an older or incomplete copy of a vault ----------
//
// core's CapClient throws RollbackDetected from sync (and from a write that
// catches up first) and refuses every item write for the rest of the session.
// This puts a red band at the top of the page, outside #app so no screen
// replaces it, until the vault is locked.

import { RollbackDetected } from "@cap/core";
import { h } from "./dom.ts";
import { client } from "./state.ts";

const BAND_ID = "rollback-band";

export const ROLLBACK_TEXT = "The server returned an older state. Writing is stopped.";
const ROLLBACK_MORE = "What is shown may be out of date. Do not change anything; lock the vault and tell the server's operator.";

/** Shows the band when this session saw a rollback (or `e` is one); removes it otherwise. */
export function syncRollbackBand(e?: unknown) {
  const on = e === true || e instanceof RollbackDetected || !!client.rollback;
  const band = document.getElementById(BAND_ID);
  const root = document.documentElement;
  if (!on) {
    band?.remove();
    resize?.disconnect();
    resize = null;
    root.classList.remove("has-rollback");
    root.style.removeProperty("--rbh");
    return;
  }
  // which check tripped (seq / missing / mac / items), for whoever reads the page's DOM when tracking it down
  const reason = e instanceof RollbackDetected ? e.reason : (client.rollback?.reason ?? "");
  if (band) return;
  const el = h("div", { id: BAND_ID, class: "rollback-band", role: "alert", "data-testid": "rollback-band", "data-reason": reason, "data-vault": (e instanceof RollbackDetected ? e.vaultId : client.rollback?.vaultId) ?? "" }, h("strong", {}, ROLLBACK_TEXT), " ", h("span", {}, ROLLBACK_MORE));
  document.body.prepend(el);
  root.classList.add("has-rollback");
  // the band is fixed: the page moves down by its height (it changes with the width and the language)
  const fit = () => root.style.setProperty("--rbh", `${el.offsetHeight}px`);
  fit();
  resize = typeof ResizeObserver === "function" ? new ResizeObserver(fit) : null;
  resize?.observe(el);
}

let resize: ResizeObserver | null = null;

export const isRollback = (e: unknown): e is RollbackDetected => e instanceof RollbackDetected;
