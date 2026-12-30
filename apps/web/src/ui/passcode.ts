// ---------- #5169: Security → Lock and passcode, and the hint to set a passcode ----------
//
// When the vault locks by itself (never, unless a time is chosen) and the 4-digit passcode that opens a locked
// vault on this device instead of the master password. The rules are in keeper.ts, the lock screen in screens.ts.

import { ApiError, PASSCODE } from "@cap/core";
import { NO_FILL, busy, errorBox, explain, field, h } from "./dom.ts";
import { state } from "./state.ts";
import { armAutoLock, isArmed } from "./autolock.ts";
import { hint, keeper } from "./quick.ts";
import { KEY_ONLY_MINUTES, LOCK_MINUTES } from "./keeper.ts";
import { renderSecurity } from "./security.ts";

const timeLabel = (m: number): string => (m === 0 ? "Never" : m === 60 ? "1 hour" : m === 240 ? "4 hours" : `${m} minutes`);

/** The account's key-only mode was read or changed: the timer and what is kept on this device follow it. */
export function keyOnlyChanged(): void {
  if (!isArmed()) return;
  armAutoLock();
  void keeper.account(state.keyOnly).catch(() => {});
}

/** The four digits: masked, and the phone shows its number pad. */
export function passcodeInput(name: string, testid = name): HTMLInputElement {
  return h("input", { type: "password", name, inputmode: "numeric", pattern: "[0-9]{4}", maxlength: "4", "data-testid": testid, ...NO_FILL }) as HTMLInputElement;
}

/** What the server said to a passcode request, in words. */
export const passcodeError = (e: unknown): string =>
  e instanceof ApiError && e.status === 404 ? "This server does not offer the passcode yet. Update the server and try again." : explain(e);

// ---------- the hint, once per device ----------

/** A line above the list after an unlock on a device without a passcode (shown on one unlock only). */
export function passcodeHint(): HTMLElement | null {
  if (!hint.open) {
    if (!keeper.hintDue()) return null;
    keeper.hintShown();
    hint.open = true;
  }
  const box = h(
    "div",
    { class: "notice", role: "status", "data-testid": "passcode-hint" },
    h("p", {}, "Your vault stays open on this device until you lock it. Set a 4-digit passcode to open it quickly after a lock, without the master password."),
    h(
      "div",
      { class: "row end" },
      h(
        "button",
        {
          type: "button",
          class: "ghost",
          "data-testid": "passcode-hint-later",
          onclick: () => {
            hint.open = false;
            box.remove();
          },
        },
        "Not now",
      ),
      h(
        "button",
        {
          type: "button",
          class: "primary",
          "data-testid": "passcode-hint-set",
          onclick: () => {
            hint.open = false;
            void renderSecurity("lock");
          },
        },
        "Set a passcode",
      ),
    ),
  );
  return box;
}

// ---------- the page ----------

export function lockPage(): { el: HTMLElement; load: () => Promise<void> } {
  // --- when it locks ---
  const keyOnly = state.keyOnly;
  const time = h(
    "select",
    { name: "auto-lock", "data-testid": "auto-lock", disabled: keyOnly },
    ...(keyOnly ? [KEY_ONLY_MINUTES] : LOCK_MINUTES).map((m) => h("option", { value: String(m), selected: m === keeper.minutes() }, timeLabel(m))),
  ) as HTMLSelectElement;
  const saved = h("p", { class: "muted", role: "status", "data-testid": "auto-lock-saved" });
  time.addEventListener("change", () => {
    keeper.setMinutes(Number(time.value));
    // the timer starts anew with the new time (and the kept session locks at the same time)
    if (isArmed()) armAutoLock();
    saved.textContent = "Saved.";
  });
  const timePart = h(
    "div",
    {},
    h("h2", {}, "Lock by itself"),
    h("label", {}, h("span", {}, "Lock the vault after this long without activity"), time),
    keyOnly
      ? h("p", { class: "muted" }, "A vault that opens only with a security key locks after 15 minutes without activity, and nothing is kept on this device.")
      : h(
          "p",
          { class: "muted" },
          "Never: the vault stays open on this device until you lock it, also after the page is loaded again, the browser or the app is started again, the screen locks or the device sleeps. With a time, it locks only after that long without activity. This setting is for this device.",
        ),
    saved,
  );

  // --- the passcode ---
  const status = h("p", { "data-testid": "passcode-status" });
  const code = passcodeInput("passcode-new");
  const again = passcodeInput("passcode-again");
  const err = errorBox();
  const done = h("p", { class: "muted", role: "status", "data-testid": "passcode-saved" });
  const set = h("button", { type: "submit", class: "primary", "data-testid": "passcode-save" }, "Set passcode");
  const remove = h("button", { type: "button", class: "ghost", "data-testid": "passcode-remove" }, "Remove passcode");
  const paint = () => {
    const has = keeper.hasPasscode();
    status.textContent = has ? "On. A passcode is set on this device." : "Off. After a lock, the master password opens this vault.";
    set.textContent = has ? "Change passcode" : "Set passcode";
    remove.hidden = !has;
  };
  remove.addEventListener("click", async () => {
    err.set("");
    done.textContent = "";
    const stop = busy(remove, "Removing…");
    try {
      await keeper.clearPasscode();
      done.textContent = "The passcode was removed from this device.";
    } catch (e) {
      err.set(passcodeError(e));
    } finally {
      stop();
      paint();
    }
  });
  const form = h(
    "form",
    {
      "data-testid": "passcode-form",
      // the page's own words ("The passcode is 4 digits.") instead of the browser's bubble for the input's pattern
      novalidate: "",
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        done.textContent = "";
        if (!PASSCODE.test(code.value)) {
          code.focus();
          return err.set("The passcode is 4 digits.");
        }
        if (code.value !== again.value) {
          again.focus();
          return err.set("The two passcodes are not the same.");
        }
        const stop = busy(set, "Saving…");
        try {
          await keeper.setPasscode(code.value);
          done.textContent = "The passcode is set. After a lock, it opens the vault on this device.";
        } catch (e2) {
          err.set(passcodeError(e2));
        } finally {
          code.value = "";
          again.value = "";
          stop();
          paint();
        }
      },
    },
    field("New passcode (4 digits)", code),
    field("New passcode again", again),
    err,
    done,
    h("div", { class: "row" }, set, remove),
  );
  const can = keeper.keepsOpen();
  const codePart = h(
    "div",
    { "data-testid": "passcode-set" },
    h("h2", {}, "Passcode"),
    h(
      "p",
      { class: "muted" },
      "After you lock the vault, 4 digits open it on this device instead of the master password. After 5 wrong tries in a row the passcode is turned off and the master password is needed. The passcode is for this device only; signing out removes it.",
    ),
    ...(can
      ? [status, form]
      : [
          h(
            "p",
            { class: "notice", "data-testid": "passcode-unavailable" },
            keyOnly
              ? "A vault that opens only with a security key has no passcode."
              : "A passcode cannot be set right now: this device is not keeping the session (an offline copy, or the browser does not allow it). Sign in again online and try once more.",
          ),
        ]),
  );
  paint();
  return { el: h("div", {}, timePart, codePart), load: async () => paint() };
}
