// ---------- device key (Security screen, v0.22) ----------
// An optional second secret kept only on the user's devices and mixed into the
// master key: a copy of the server's database then cannot be used to guess the
// master password. Turning it on shows the key once (to write down, like the
// recovery code); every new device asks for it once at sign-in.

import { busy, errorBox, explain, field, h } from "./dom.ts";
import { client, deviceKeys, state } from "./state.ts";
import { copy } from "./pwcheck.ts";
import { passwordAgainGate } from "./pwagain.ts";

/** The key shown once after turning it on, with a copy button. */
function keyBox(key: string): HTMLElement {
  const btn = h("button", { type: "button", class: "ghost" }, "Copy") as HTMLButtonElement;
  btn.addEventListener("click", () => void copy(key, btn));
  return h(
    "div",
    { class: "notice" },
    h("p", {}, "Write this device key down and keep it with your recovery code. Every new device asks for it once, together with the master password."),
    h("code", { class: "recovery", translate: "no", "data-testid": "device-key" }, key),
    btn,
  );
}

export function deviceKeySection(): { el: HTMLElement; load: () => void } {
  const el = h("div", { class: "section", "data-testid": "device-key-section" });
  // `typed`: the master password just entered in the gate below (#5431), so the form does not ask for it twice
  const load = (typed = "") => {
    if (!client.unlockedByPassword) {
      el.replaceChildren(
        passwordAgainGate(
          "dk-password",
          "Lock the vault and unlock it with your master password to see or change the device key.",
          "Enter your master password to see or change the device key.",
          (password) => load(password),
        ),
      );
      return;
    }
    const on = client.usesDeviceKey;
    const err = errorBox();
    const master = h("input", { type: "password", name: "dk-master", autocomplete: "current-password", required: true });
    master.value = typed;
    const go = h("button", { type: "submit", class: on ? "ghost" : "primary" }, on ? "Turn off the device key" : "Turn on the device key");
    const shown = h("div", {});
    const form = h(
      "form",
      {
        onsubmit: async (e: Event) => {
          e.preventDefault();
          err.set("");
          const stop = busy(go, on ? "Turning off…" : "Turning on…");
          try {
            if (on) {
              if (!confirm("Turn off the device key? The master password alone will open the vault again.")) return stop();
              await client.disableDeviceKey(state.email, master.value);
              load();
            } else {
              const key = await client.enableDeviceKey(state.email, master.value);
              load();
              el.append(keyBox(key));
            }
          } catch (e2) {
            stop();
            master.value = "";
            err.set(explain(e2));
          }
        },
      },
      field("Master password", master),
      err,
      go,
    );
    const showKey = on
      ? h(
          "button",
          {
            type: "button",
            class: "link",
            onclick: async () => {
              let k: string | null = null;
              try {
                k = await deviceKeys.get(state.email);
              } catch (e) {
                shown.replaceChildren(h("p", { class: "notice" }, explain(e)));
                return;
              }
              shown.replaceChildren(k ? keyBox(k) : h("p", { class: "notice" }, "This device does not keep the device key."));
            },
          },
          "Show the device key",
        )
      : null;
    el.replaceChildren(
      ...[
      h(
        "p",
        { class: "muted" },
        "Adds a second secret, kept only on your devices, to the master password. Even someone with a copy of the server's data cannot try passwords without it. Your recovery code still works without it, and turns it off.",
      ),
      h("p", { "data-testid": "device-key-state" }, on ? "On: this device has the device key." : "Off."),
      h("p", { class: "muted" }, "Turning it on or off changes the master password wrapping: your MCP tokens are removed, make them again afterwards."),
      showKey,
      shown,
      form,
      ].filter((n) => n !== null) as HTMLElement[],
    );
  };
  return { el, load: () => load() };
}
