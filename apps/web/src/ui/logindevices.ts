// ---------- registered phones (#5584): master password + fingerprint, no second step ----------
// The list of the account's registered devices on the second-step screen, each with Remove. A phone is
// registered by the app itself when a sign-in there passes the second step (packages/core client.ts login,
// apps/server/src/logindevice.ts); nothing is added from this screen. Nothing registered: the section is not shown.

import type { LoginDeviceInfo } from "@cap/core";
import { busy, errorBox, explain, h } from "./dom.ts";
import { client } from "./state.ts";
import { guarded } from "./install.ts";

export function loginDevicesSection(): { el: HTMLElement; load(): Promise<void> } {
  const err = errorBox();
  const list = h("ul", { class: "items", "data-testid": "login-devices" });
  const el = h(
    "div",
    { class: "section", hidden: true },
    h("h2", {}, "Phones that sign in with the fingerprint"),
    h(
      "p",
      { class: "muted" },
      "A phone registered here signs in with the master password and its fingerprint, and is not asked for the second step. A phone is registered when it passes the second step in the app. Remove one and it is asked for the second step again.",
    ),
    list,
    err,
  );
  const load = async () => {
    // a server from before this list: nothing to show
    const devices = await guarded(() => client.loginDevices()).catch(() => null);
    el.hidden = !devices?.length;
    list.replaceChildren(...(devices ?? []).map(row));
  };
  const row = (d: LoginDeviceInfo) =>
    h(
      "li",
      { class: "pk" },
      h(
        "span",
        { class: "dev" },
        h("strong", { translate: "no" }, d.name),
        h("span", { class: "sub" }, d.last_used_at ? `last used ${new Date(d.last_used_at).toLocaleString()}` : `added ${new Date(d.created_at).toLocaleString()}`),
      ),
      h(
        "button",
        {
          type: "button",
          class: "danger",
          onclick: async (ev: Event) => {
            err.set("");
            if (!confirm("Remove this phone? It will be asked for the second step again.")) return;
            const done = busy(ev.currentTarget as HTMLButtonElement, "Removing…");
            try {
              await guarded(() => client.removeLoginDevice(d.id));
              await load();
            } catch (e) {
              done();
              err.set(explain(e));
            }
          },
        },
        "Remove",
      ),
    );
  return { el, load };
}
