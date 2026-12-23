// ---------- World ID (#568): one more second step, only next to a security key ----------
// - worldIdBox: shows the QR code and the World App link for a request the server signed, waits for
//   World App and hands back its result (the server checks it with the verify API)
// - worldIdSection: Security › Second step: turn World ID on (master password again, a key already there)
//   and off (master password again)
// The proof only finishes the second step: the vault is still opened by the master password alone.

import { ApiError, type WorldIdRequest } from "@cap/core";
import { CredentialRequest, IDKit, any } from "@worldcoin/idkit-core";
import { busy, errorBox, explain, field, h } from "./dom.ts";
import { client, state } from "./state.ts";
import { guarded } from "./install.ts";
import { qrSvg } from "./qr.ts";

/** Orb (with the older Orb proofs) or Selfie Check: either counts (the server checks which one it was). */
const credentials = (signal: string) => any(CredentialRequest("proof_of_human", { signal }), CredentialRequest("selfie", { signal }));

export function worldIdError(e: unknown): string {
  if (e instanceof ApiError && e.message.endsWith("add a security key first")) return "Add a security key first. World ID works only next to a security key.";
  if (e instanceof ApiError && e.message.endsWith("world id already on")) return "World ID is already on.";
  if (e instanceof ApiError && e.message.endsWith("challenge expired")) return "This request has expired. Start again.";
  if (e instanceof ApiError && e.message.endsWith("verification failed")) return "World ID could not be verified. Try again.";
  if (e instanceof ApiError && e.status === 401) return "World ID did not match the one turned on for this account. Use the same World App and the same kind of check (Orb or Selfie Check) you turned it on with.";
  if (e instanceof ApiError && e.status === 403) return "Wrong master password.";
  if (e instanceof Error && e.message === "world-app-failed") return "World App did not finish the check. Try again.";
  return explain(e);
}

/**
 * The QR code and the World App link for `req`. Resolves with World App's result; rejects when World App
 * says no or the request times out (`stop` cancels).
 */
export async function worldIdBox(req: WorldIdRequest, stop: AbortSignal): Promise<{ el: HTMLElement; result: Promise<unknown> }> {
  const r = await IDKit.request({
    app_id: req.app_id as `app_${string}`,
    action: req.action,
    rp_context: req.rp_context,
    allow_legacy_proofs: true,
    environment: req.environment as "production",
  }).constraints(credentials(req.signal));
  const el = h(
    "div",
    { class: "worldid", "data-testid": "world-id-box" },
    h("p", {}, "Scan this code with World App, or open the link on the phone that has World App."),
    h("div", { class: "qr" }, qrSvg(r.connectorURI, 200, "World ID QR code")),
    h("a", { class: "button full", href: r.connectorURI, target: "_blank", rel: "noopener noreferrer" }, "Open World App"),
    h("p", { class: "muted", "aria-live": "polite" }, "Waiting for World App…"),
  );
  const result = r.pollUntilCompletion({ signal: stop, timeout: 5 * 60 * 1000 }).then((x) => {
    if (!x.success) throw new Error("world-app-failed");
    return x.result as unknown;
  });
  return { el, result };
}

export function worldIdSection(): { el: HTMLElement; load(): Promise<void> } {
  const err = errorBox();
  const status = h("p", { "data-testid": "world-id-status" });
  const master = h("input", { type: "password", name: "worldid-master", autocomplete: "current-password" });
  const on = h("button", { type: "submit", class: "primary" }, "Turn on World ID");
  const off = h("button", { type: "button", class: "danger" }, "Turn off World ID");
  const box = h("div", {});
  let stop: AbortController | null = null;
  const el = h("div", { class: "section", "data-testid": "world-id" });

  const load = async () => {
    const s = await guarded(() => client.worldId());
    if (!s) return;
    el.hidden = !s.available;
    box.replaceChildren();
    status.replaceChildren(
      s.enabled ? h("strong", {}, "On") : h("span", {}, "Off"),
      s.enabled ? h("span", { translate: "no" }, ` · ${s.kind === "selfie" ? "Selfie Check" : "Orb"}`) : "",
    );
    on.hidden = s.enabled;
    off.hidden = !s.enabled;
  };

  off.addEventListener("click", async () => {
    err.set("");
    if (!master.value) return err.set("Enter your master password to turn World ID off.");
    try {
      await guarded(() => client.disableWorldId(state.email, master.value));
      master.value = "";
      await load();
    } catch (e) {
      err.set(worldIdError(e));
    }
  });

  const form = h(
    "form",
    {
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        if (!master.value) return err.set("Enter your master password to turn World ID on.");
        const done = busy(on, "Waiting for World App…");
        stop?.abort();
        stop = new AbortController();
        try {
          const o = await guarded(() => client.worldIdOptions(state.email, master.value));
          if (!o) return done();
          master.value = "";
          const w = await worldIdBox(o.request, stop.signal);
          box.replaceChildren(w.el);
          const result = await w.result;
          await guarded(() => client.enableWorldId(o.challengeId, result));
          done();
          await load();
        } catch (e2) {
          done();
          box.replaceChildren();
          err.set(worldIdError(e2));
        }
      },
    },
    field("Master password", master),
    on,
    off,
  );

  el.append(
    h("h2", {}, "World ID (second step)"),
    h(
      "p",
      { class: "muted" },
      "With World ID on, signing in with the master password can finish with World App (Orb or Selfie Check) instead of touching the key. It works only next to a security key: keep at least one key. World ID never opens the vault; the master password does.",
    ),
    h("p", { class: "muted" }, "Sign in with the same kind of check you turned it on with: an Orb and a Selfie Check may not count as the same."),
    status,
    form,
    box,
    err,
  );
  return { el, load };
}
