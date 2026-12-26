// ---------- the move to post-quantum seals (Security screen, #3640) ----------
// Where each shared vault this account owns stands (PQ_MIGRATION.md §2): 1. every member holds both
// key pairs, 2. the owner re-protected it (every copy of its key is an X-Wing seal), 3. it takes no old
// seal any more. And how many of this account's service accounts were made before they had an X-Wing
// key. This page only shows the way: re-protecting is done on the vault's own page, by the owner's
// device (the server has no vault key). Wording: plan-cloud-w25-w33.md §2 (no claim of safety against
// quantum computers: the shared keys use both methods; signatures do not).

import { type PqProgress, type PqStage } from "@cap/core";
import { errorBox, explain, h } from "./dom.ts";
import { client } from "./state.ts";
import { go } from "./router.ts";
import { vaultLabel, vaultOf } from "./vaults.ts";

/** What a vault at each stage still needs, in the owner's words. */
export const STAGE_TEXT: Record<PqStage, string> = {
  waiting: "Step 1 of 3: some members' apps have no post-quantum key yet. They update the app and unlock once.",
  keys: "Step 2 of 3: every member has both keys. Open the vault and press Re-protect.",
  rotated: "Step 3 of 3: re-protected. It stops taking old keys once two or more people share it.",
  v1_off: "Done: it takes only keys sealed both ways.",
};
const STAGE_ORDER: readonly PqStage[] = ["waiting", "keys", "rotated", "v1_off"];
const STAGE_NAME: Record<PqStage, string> = {
  waiting: "Waiting for members' apps",
  keys: "Ready to re-protect",
  rotated: "Re-protected",
  v1_off: "Old keys shut out",
};

export function pqSection(): { el: HTMLElement; load: () => Promise<void> } {
  const err = errorBox();
  const box = h("div", { "data-testid": "pq-progress" });
  const el = h(
    "div",
    {},
    h("h2", {}, "Post-quantum keys"),
    h(
      "p",
      { class: "muted" },
      "The keys of shared vaults are sealed so that opening them takes breaking both the current method and a post-quantum method. Signatures still use the current method.",
    ),
    err,
    box,
  );

  const render = (p: PqProgress) => {
    const parts: (HTMLElement | string)[] = [];
    if (!p.my_key_v2) parts.push(h("p", { class: "notice" }, "This account has no post-quantum key yet. Update the app and unlock once."));
    if (!p.vaults.length) parts.push(h("p", { class: "muted" }, "You own no shared vault."));
    else {
      parts.push(
        h(
          "ul",
          { class: "plain", "data-testid": "pq-stages" },
          ...STAGE_ORDER.map((s) => h("li", {}, h("span", {}, STAGE_NAME[s]), h("strong", { "data-stage": s }, String(p.stages[s] ?? 0)))),
        ),
      );
      const open = p.vaults.filter((v) => v.stage !== "v1_off");
      if (!open.length) parts.push(h("p", { class: "muted" }, "Every shared vault you own is done."));
      else
        parts.push(
          h(
            "ul",
            { class: "plain", "data-testid": "pq-vaults" },
            ...open.map((v) =>
              h(
                "li",
                { "data-stage": v.stage },
                h("strong", {}, vaultLabel(vaultOf(v.id))),
                h("span", { class: "sub" }, STAGE_TEXT[v.stage]),
                v.stage === "keys" ? h("button", { type: "button", class: "ghost", onclick: () => go(`/sharing/vaults/${v.id}`) }, "Open the vault") : null,
              ),
            ),
          ),
        );
    }
    if (p.old_service_accounts > 0)
      parts.push(
        h(
          "p",
          { class: "notice", "data-testid": "pq-old-sa" },
          h("span", {}, "Service accounts made before they had a post-quantum key: "),
          h("strong", {}, String(p.old_service_accounts)),
          h("span", {}, " — "),
          h("span", {}, "Make a new one, then delete the old one."),
          " ",
          h("button", { type: "button", class: "ghost", onclick: () => go("/security/service-accounts") }, "Service accounts"),
        ),
      );
    box.replaceChildren(...parts);
  };

  const load = async () => {
    err.set("");
    if (client.isOffline) return void box.replaceChildren(h("p", { class: "muted" }, "Shown when online."));
    try {
      render(await client.pqProgress());
    } catch (e) {
      err.set(explain(e));
    }
  };
  return { el, load };
}
