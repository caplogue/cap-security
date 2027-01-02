// ---------- Security and account pages: one page per feature ----------
// What protects the vault (how it is unlocked, who and what can reach it) has its own page under
// /security/<page>, shown as a group in the side menu. What is about the account and its data
// (plan, export and import, the offline copy, deleting the account) is under /account/<page>, in
// the account menu at the top right. A feature's section keeps its own content; on its page the
// page title (h1) replaces the section's own heading.

import { keyOnlyChanged, lockPage } from "./passcode.ts";
import { captureSection } from "./capture.ts";
import { createPasskey, passkeysAvailable, touchSecurityKey } from "../webauthn.ts";
import { appKey } from "../appkey.ts";
import { pinWraps, sealedUsable } from "./dkstore.ts";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { ApiError, type PasskeyKind, parseRecoveryCode } from "@cap/core";
import { client, state } from "./state.ts";
import { guarded } from "./install.ts";
import { offlineSection } from "./offline.ts";
import { edition } from "../edition.ts";
import { exportSection } from "./transfer.ts";
import { deleteAccountSection } from "./account.ts";
import { emergencySection, mcpSection } from "./mcp.ts";
import { serviceSection } from "./service.ts";
import { pqSection } from "./pqprogress.ts";
import { aiConnectSection } from "./aiconnect.ts";
import { versionLine } from "./version.ts";
import { pushSection } from "./approvalpush.ts";
import { auditLogSection } from "./auditlog.ts";
import { secondStepPage } from "./second.ts";
import { deviceKeySection } from "./devicekey.ts";
import { masterPasswordSection } from "./masterpw.ts";
import { recoveryCodeSection } from "./recoverycode.ts";
import { deviceName, header, renderList } from "./screens.ts";
import { at } from "./router.ts";
import { navOn } from "./shell.ts";
import { NFC_MINUTES, keyPullAvailable, keyPullOn, nfcLimitAvailable, nfcMinutes, setKeyPull, setNfcMinutes } from "./keypull.ts";

export const SECURITY_PAGES = [
  ["master-password", "Master password"],
  ["recovery-code", "Recovery code"],
  ["passkeys", "Passkeys"],
  ["keys", "Second step"],
  ["device-key", "Device key"],
  ["lock", "Lock and passcode"],
  ["devices", "Signed-in devices"],
  ["emergency", "Emergency access"],
  ["ai", "Connect an AI"],
  ["agents", "AI agent access"],
  ["service-accounts", "Service accounts"],
  ["post-quantum", "Post-quantum keys"],
] as const;
/** the account menu: the account's data, then the account itself */
export const DATA_PAGES = [
  ["export", "Export"],
  ["import", "Import"],
  ["offline", "Offline copy"],
] as const;
export const ACCOUNT_PAGES = [
  ["plan", "Plan"],
  ["delete", "Delete account"],
] as const;
const ALL_PAGES = [...SECURITY_PAGES, ...DATA_PAGES, ...ACCOUNT_PAGES];
export type SecurityPage = (typeof ALL_PAGES)[number][0];
export const isSecurityPage = (p: string): p is SecurityPage => ALL_PAGES.some(([k]) => k === p);
/** whether the page is under /account (in the account menu) rather than /security */
export const isAccountPage = (p: string): boolean => [...DATA_PAGES, ...ACCOUNT_PAGES].some(([k]) => k === p);
export const pagePath = (p: SecurityPage): string => `/${isAccountPage(p) ? "account" : "security"}/${p}`;

/** The section's own first heading goes: the page title says it already. */
function bare(el: HTMLElement): HTMLElement {
  el.querySelector(":scope > h2")?.remove();
  return el;
}

/** A 403 from a passkey change: the re-entered master password was wrong. A 409 with key_only: the last-but-one key. */
const passkeyError = (e: unknown) =>
  e instanceof ApiError && e.status === 409 && e.body.key_only
    ? "Key-only mode needs two security keys. Add another key first, then remove this one."
    : e instanceof ApiError && e.status === 403
      ? "Wrong master password."
      : explain(e);

/** #1657: why turning key-only mode on was refused, in the owner's words. */
const keyOnlyError = (e: unknown) =>
  e instanceof ApiError && e.status === 403 && /recovery code/.test(e.message)
    ? "The recovery code is not right. Type it exactly as written on your paper."
    : e instanceof ApiError && e.status === 409 && /security keys/.test(e.message)
      ? "Register two security keys first."
      : e instanceof ApiError && e.status === 409 && /recovery code/.test(e.message)
        ? "This account has no recovery code. Make one first."
        : passkeyError(e);

const REREGISTER =
  "This security key asks for its PIN on every touch (it was added with the PIN made compulsory), so the PIN stays required. Remove the key and add it again, then try once more.";

/**
 * #3506: the security key's PIN — required (the default) or not on devices opened with it once. Turning it off
 * asks for the master password, a touch with the PIN and a try without it; a key that refuses the try keeps the
 * PIN required and says the key has to be added again.
 */
function keyPinSection(master: HTMLInputElement) {
  const err = errorBox();
  const stateLine = h("p", { "data-testid": "keypin-state" });
  const devices = h("ul", { class: "items", "data-testid": "keypin-devices" });
  const btn = h("button", { type: "button", "data-testid": "keypin-toggle" });
  let optional = false;
  let keys = 0;
  const needMaster = (what: string) => {
    if (master.value) return true;
    master.focus();
    err.set(what);
    return false;
  };
  const reload = async () => {
    const st = await guarded(() => client.keyPinStatus());
    if (!st) return;
    optional = st.optional;
    const mine = await pinWraps.get(state.email).catch(() => null);
    // this device's copy is dropped when the server no longer has it (turned back on elsewhere, removed)
    if (mine && !st.devices.some((d) => d.id === mine.id)) await pinWraps.remove(state.email).catch(() => undefined);
    stateLine.textContent = optional
      ? "Not required: a device that was opened with the key and its PIN once opens with a touch alone."
      : "Required (the default): the PIN is asked at every touch.";
    btn.textContent = optional ? "Ask for the PIN again" : "Stop asking for the PIN";
    btn.className = optional ? "" : "ghost";
    btn.disabled = !optional && (!keys || !passkeysAvailable() || !!appKey());
    devices.hidden = !optional;
    devices.replaceChildren(
      ...st.devices.map((d) =>
        h(
          "li",
          { class: "pk" },
          h(
            "span",
            { class: "dev" },
            h("strong", {}, deviceName(d.label)),
            mine?.id === d.id ? h("span", { class: "tag" }, "This device") : null,
            h("span", { class: "sub" }, `last opened ${new Date(d.last_used_at ?? d.created_at).toLocaleString()}`),
          ),
          h(
            "button",
            {
              type: "button",
              class: "danger",
              onclick: async () => {
                err.set("");
                if (!needMaster("Enter your master password to remove a device.")) return;
                try {
                  await guarded(() => client.removeKeyPinDevice(d.id, state.email, master.value));
                  master.value = "";
                } catch (e) {
                  return err.set(passkeyError(e));
                }
                if (mine?.id === d.id) await pinWraps.remove(state.email).catch(() => undefined);
                await reload();
              },
            },
            "Remove",
          ),
        ),
      ),
    );
    if (optional && !st.devices.length) devices.append(h("li", { class: "muted pk" }, "No device opens without the PIN yet. Open the vault with the key and its PIN once on a device."));
  };
  btn.addEventListener("click", async () => {
    err.set("");
    if (optional) {
      if (!needMaster("Enter your master password to change this setting.")) return;
      const done = busy(btn, "Saving…");
      try {
        await guarded(() => client.requireKeyPin(state.email, master.value));
        master.value = "";
        await pinWraps.remove(state.email).catch(() => undefined);
      } catch (e) {
        done();
        return err.set(passkeyError(e));
      }
      done();
      return reload();
    }
    if (!needMaster("Enter your master password to change this setting.")) return;
    if (!(await sealedUsable())) return err.set("This browser cannot keep the device's half safely, so the PIN stays required here.");
    if (!confirm("Stop asking for the PIN? Whoever has both your security key and a device opened with it can open the vault without the PIN.")) return;
    let done = busy(btn, "Touch your security key and enter its PIN…");
    try {
      const ch = await guarded(() => client.keyPinOptions(state.email, master.value));
      if (!ch) return done();
      const withPin = await touchSecurityKey(ch.pin.options);
      done();
      done = busy(btn, "Touch your security key again, without the PIN…");
      let trial;
      try {
        trial = await touchSecurityKey(ch.trial.options);
      } catch {
        done();
        return err.set(REREGISTER);
      }
      const wrap = await guarded(() => client.allowKeyWithoutPin(ch, withPin, trial));
      master.value = "";
      if (wrap) await pinWraps.set(state.email, wrap).catch(() => undefined);
    } catch (e) {
      done();
      return err.set(e instanceof ApiError && e.status === 409 && e.body.reregister ? REREGISTER : e instanceof ApiError && e.status === 400 ? "The key's PIN was not confirmed. Try again and enter the PIN when asked." : passkeyError(e));
    }
    done();
    await reload();
  });
  const el = h(
    "div",
    { "data-testid": "keypin" },
    h("h3", {}, "Security key PIN"),
    stateLine,
    h(
      "p",
      { class: "muted" },
      "If the PIN is not required, whoever has both the key and one of these devices can open the vault without the PIN. A device you have not opened with the PIN yet still asks for it once. Devices that are passkeys of their own (Windows Hello and the like) always ask.",
    ),
    devices,
    err,
    h("div", { class: "row" }, btn),
  );
  return {
    el,
    update: async (keyCount: number) => {
      keys = keyCount;
      await reload();
    },
  };
}

/**
 * #1657: key-only mode — the vault opens only with a security key (or the recovery code). Three steps,
 * each with its mark, before the switch can be pressed: a first key, a spare key, and the recovery code
 * typed back from the paper (checked by the server when the mode is turned on).
 */
function keyOnlySection(master: HTMLInputElement, reload: () => Promise<void>) {
  const err = errorBox();
  const step = (testid: string, text: string) => h("li", { "data-testid": testid }, h("span", { class: "mark", "aria-hidden": "true" }), h("span", {}, text));
  const s1 = step("ko-step-1", "Register a first security key");
  const s2 = step("ko-step-2", "Register a spare security key (a second one)");
  const s3 = step("ko-step-3", "Write the recovery code on paper and type it here");
  const code = h("input", { type: "text", name: "ko-recovery", autocomplete: "off", spellcheck: false, placeholder: "XXXX-XXXX-…" });
  const on = h("button", { type: "button", class: "primary", disabled: true, "data-testid": "ko-on" }, "Turn on");
  const off = h("button", { type: "button", class: "danger", "data-testid": "ko-off" }, "Turn off and use the master password again");
  const status = h("p", { "data-testid": "ko-state" });
  const offPart = h("div", {}, h("ol", { class: "ko-steps" }, s1, s2, s3), field("Recovery code", code), on);
  const onPart = h(
    "div",
    { hidden: true },
    h("p", { class: "muted" }, "Keep at least two keys, the spare included."),
    h("p", { class: "muted" }, "Lost a key? Add a new key first, then remove the lost one."),
    off,
  );
  let keys = 0;
  const codeOk = () => {
    try {
      parseRecoveryCode(code.value.trim());
      return true;
    } catch {
      return false;
    }
  };
  const mark = (li: HTMLElement, done: boolean) => {
    li.classList.toggle("done", done);
    (li.firstElementChild as HTMLElement).textContent = done ? "✓" : "○";
  };
  const paint = () => {
    mark(s1, keys >= 1);
    mark(s2, keys >= 2);
    mark(s3, codeOk());
    on.disabled = !(keys >= 2 && codeOk());
    status.textContent = state.keyOnly
      ? "On. This vault opens only with a security key or the recovery code."
      : "Off. The master password also opens this vault.";
    offPart.hidden = state.keyOnly;
    onPart.hidden = !state.keyOnly;
  };
  code.addEventListener("input", paint);
  on.addEventListener("click", async () => {
    err.set("");
    if (!master.value) {
      master.focus();
      return err.set("Enter your master password to turn on key-only mode.");
    }
    if (!confirm("Turn on key-only mode? From now on the master password alone does not open this vault. Keep both keys and the paper with the recovery code.")) return;
    const done = busy(on, "Turning on…");
    try {
      await guarded(() => client.enableKeyOnly(state.email, master.value, code.value.trim()));
      state.keyOnly = true;
      keyOnlyChanged();
      master.value = "";
      code.value = "";
    } catch (e) {
      err.set(keyOnlyError(e));
    } finally {
      done();
      paint();
    }
  });
  off.addEventListener("click", async () => {
    err.set("");
    if (!master.value) {
      master.focus();
      return err.set("Enter your master password to turn off key-only mode.");
    }
    const done = busy(off, "Turning off…");
    try {
      await guarded(() => client.disableKeyOnly(state.email, master.value));
      state.keyOnly = false;
      keyOnlyChanged();
      master.value = "";
    } catch (e) {
      err.set(passkeyError(e));
    } finally {
      done();
      paint();
      await reload();
    }
  });
  const el = h(
    "div",
    { class: "keyonly", "data-testid": "key-only" },
    h("h3", {}, "Open only with a security key"),
    h(
      "p",
      { class: "muted" },
      "Then the master password alone opens nothing, even with a copy of the server's data. The vault opens with one of your security keys; if you lose every key, the paper recovery code resets the account.",
    ),
    status,
    offPart,
    onPart,
    err,
  );
  return {
    el,
    update: (securityKeys: number, keyOnly: boolean) => {
      keys = securityKeys;
      const changed = state.keyOnly !== keyOnly;
      state.keyOnly = keyOnly;
      if (changed) keyOnlyChanged();
      paint();
    },
  };
}

function passkeysPage(): { el: HTMLElement; load: () => Promise<void> } {
  const err = errorBox();
  // Adding or removing a passkey asks for the master password again (audit T-04)
  const master = h("input", { type: "password", name: "passkey-master", autocomplete: "current-password" });
  // #1655: this device's own authenticator and removable security keys (YubiKey) are listed apart
  const list = h("ul", { class: "items", "data-testid": "passkeys" });
  const keyList = h("ul", { class: "items", "data-testid": "unlock-keys" });
  const row = (p: { id: string; created_at: number; kind: PasskeyKind }) =>
    h(
      "li",
      { class: "pk" },
      h(
        "span",
        {},
        p.kind === "security_key"
          ? `Security key added ${new Date(p.created_at).toLocaleString()}`
          : `Passkey added ${new Date(p.created_at).toLocaleString()}`,
      ),
      h(
        "button",
        {
          type: "button",
          class: "danger",
          onclick: async () => {
            err.set("");
            if (!master.value) {
              master.focus();
              return err.set("Enter your master password to remove a passkey.");
            }
            if (!confirm("Remove this passkey? It will no longer unlock the vault.")) return;
            try {
              await guarded(() => client.deletePasskey(p.id, state.email, master.value));
              master.value = "";
            } catch (e) {
              return err.set(passkeyError(e));
            }
            await load();
          },
        },
        "Remove",
      ),
    );
  const ko = keyOnlySection(master, () => load());
  const kp = keyPinSection(master);
  const load = async () => {
    const r = await guarded(() => client.listPasskeys());
    if (!r) return;
    const keyOnly = await guarded(() => client.keyOnly());
    ko.update(r.passkeys.filter((p) => p.kind === "security_key").length, keyOnly ?? state.keyOnly);
    const own = r.passkeys.filter((p) => p.kind !== "security_key");
    const keys = r.passkeys.filter((p) => p.kind === "security_key");
    list.replaceChildren(...own.map(row));
    if (!own.length) list.append(h("li", { class: "muted pk" }, "No passkeys yet."));
    keyList.replaceChildren(...keys.map(row));
    if (!keys.length) keyList.append(h("li", { class: "muted pk" }, "No security keys yet."));
    await kp.update(keys.length);
  };
  const adder = (kind: PasskeyKind) => {
    const label = kind === "security_key" ? "Add a security key (YubiKey)" : "Add a passkey";
    const btn = h("button", { type: "button", class: kind === "security_key" ? "" : "primary", disabled: !passkeysAvailable() }, label);
    btn.addEventListener("click", async () => {
      err.set("");
      if (!master.value) {
        master.focus();
        return err.set(kind === "security_key" ? "Enter your master password to add a security key." : "Enter your master password to add a passkey.");
      }
      const done = busy(btn, kind === "security_key" ? "Touch your security key…" : "Waiting for passkey…");
      try {
        const ch = await guarded(() => client.passkeyRegistrationOptions(state.email, master.value, kind));
        if (!ch) return done();
        const created = await createPasskey(ch);
        if (!created.prf) {
          done();
          return err.set(
            kind === "security_key"
              ? "This key cannot unlock the vault, so it was not added. It needs FIDO2 with the hmac-secret extension and a PIN set on the key (a YubiKey 5 with a FIDO2 PIN works)."
              : "This authenticator cannot unlock the vault (it does not support the PRF extension), so it was not added. Keep using your master password, or try another passkey provider.",
          );
        }
        await guarded(() => client.addPasskey(ch.challenge_id, created.credential, created.prf!));
        created.prf.fill(0);
        master.value = "";
        done();
        await load();
      } catch (e) {
        done();
        err.set(passkeyError(e));
      }
    });
    return btn;
  };
  const el = h(
    "div",
    {},
    h(
      "p",
      { class: "muted" },
      "A passkey can unlock this vault instead of the master password. Only passkeys whose authenticator supports the PRF extension can be added. Your master password and recovery code keep working.",
    ),
    passkeysAvailable() ? null : h("p", { class: "notice" }, "This browser does not support passkeys."),
    h("h3", {}, "This device (Windows Hello and the like)"),
    list,
    h("h3", {}, "Security keys"),
    h(
      "p",
      { class: "muted" },
      "A security key such as a YubiKey, over USB or NFC. Register a spare key too: either one opens the vault, and it is the only place you need to register them.",
    ),
    keyList,
    keyPullField(),
    field("Master password", master),
    h("p", { class: "muted" }, "Asked again to add or remove a passkey."),
    err,
    h("div", { class: "row" }, adder("platform"), adder("security_key")),
    kp.el,
    ko.el,
    // #5782: the Store package does not set the Windows passkey provider up (apps/desktop/src/ospasskey.mjs pluginPlan)
    (globalThis as { capDesktop?: { store?: unknown } }).capDesktop?.store === true
      ? h("p", { class: "muted", "data-testid": "store-passkey-note" }, "The Microsoft Store version of this app does not hand the passkeys saved in the vault to Windows, so other apps and browsers do not list them.")
      : null,
  );
  return { el, load };
}

/** #1658: the desktop app and (#1659) the Android app only (a browser cannot see the key being pulled out) */
function keyPullField(): HTMLElement | null {
  if (!keyPullAvailable()) return null;
  const box = h("input", { type: "checkbox", name: "key-pull-lock", checked: keyPullOn() }) as HTMLInputElement;
  // #1659: a key held to the phone (NFC) cannot be pulled out: the vault locks this long after it opened
  const nfc = nfcLimitAvailable()
    ? (h(
        "select",
        { name: "key-nfc-minutes", "aria-label": "Lock after (NFC)" },
        ...NFC_MINUTES.map((m) => h("option", { value: String(m), selected: m === nfcMinutes() }, `${m} minutes`)),
      ) as HTMLSelectElement)
    : null;
  nfc?.addEventListener("change", () => setNfcMinutes(Number(nfc.value)));
  const sync = () => {
    if (nfc) nfc.disabled = !box.checked;
  };
  box.addEventListener("change", () => {
    setKeyPull(box.checked);
    sync();
  });
  sync();
  return h(
    "div",
    { "data-testid": "key-pull" },
    h("label", { class: "check" }, box, h("span", {}, "Lock the vault when the security key is pulled out")),
    h("p", { class: "muted" }, "When the vault was opened with a security key over USB, it locks as soon as no key is plugged in."),
    ...(nfc
      ? [
          h("label", {}, h("span", {}, "When the key was held to the phone (NFC), lock the vault after"), nfc),
          h("p", { class: "muted" }, "Hold the key to the phone again to open it."),
        ]
      : []),
  );
}

function devicesPage(): { el: HTMLElement; load: () => Promise<void> } {
  const devList = h("ul", { class: "items", "data-testid": "sessions" });
  const devErr = errorBox();
  const revokeOthers = h("button", { type: "button", class: "ghost full" }, "Sign out all other devices");
  // ASVS V7.5.2: signing a device out asks for the master password first
  const master = h("input", { type: "password", name: "devices-master", autocomplete: "current-password" });
  const needMaster = () => {
    if (master.value) return true;
    devErr.set("Enter your master password first.");
    master.focus();
    return false;
  };
  const revokeError = (e: unknown) => (e instanceof ApiError && e.status === 403 ? "Wrong master password." : explain(e));
  const load = async () => {
    devErr.set("");
    const r = await guarded(() => client.listSessions());
    if (!r) return;
    devList.replaceChildren(
      ...r.sessions.map((s) =>
        h(
          "li",
          { class: "pk" },
          h(
            "span",
            { class: "dev" },
            h("strong", {}, deviceName(s.ua)),
            s.current ? h("span", { class: "tag" }, "This device") : null,
            h("span", { class: "sub" }, [s.ip ?? "", `last used ${new Date(s.last_seen_at).toLocaleString()}`].filter(Boolean).join(" · ")),
          ),
          s.current
            ? null
            : h(
                "button",
                {
                  type: "button",
                  class: "danger",
                  onclick: async () => {
                    devErr.set("");
                    if (!needMaster()) return;
                    try {
                      await guarded(() => client.revokeSessions(state.email, master.value, s.id));
                      master.value = "";
                    } catch (e) {
                      return devErr.set(revokeError(e));
                    }
                    await load();
                  },
                },
                "Sign out",
              ),
        ),
      ),
    );
    revokeOthers.hidden = masterField.hidden = r.sessions.length < 2;
  };
  revokeOthers.addEventListener("click", async () => {
    devErr.set("");
    if (!needMaster()) return;
    if (!confirm("Sign out every other device? They will need the master password or a passkey again.")) return;
    try {
      await guarded(() => client.revokeSessions(state.email, master.value));
      master.value = "";
    } catch (e) {
      return devErr.set(revokeError(e));
    }
    await load();
  });
  const masterField = field("Master password (asked to sign a device out)", master);
  const el = h(
    "div",
    {},
    h("p", { class: "muted" }, "Signing a device out ends its session. It cannot read the vault without the master password or a passkey anyway."),
    devList,
    masterField,
    devErr,
    revokeOthers,
  );
  return { el, load };
}

/** One Security or account page (/security/<page>, /account/<page>). A notice shows at the top (e.g. after a payment). */
export async function renderSecurity(page: SecurityPage = "passkeys", notice = "") {
  const path = pagePath(page);
  navOn(path.slice(1));
  at(path);
  const title = ALL_PAGES.find(([k]) => k === page)![1];
  let body: HTMLElement | null = null;
  let load: () => unknown = () => undefined;
  switch (page) {
    case "passkeys": {
      const p = passkeysPage();
      body = p.el;
      load = p.load;
      break;
    }
    case "devices": {
      // #2704: below the list, the switch for notifications of a computer's approval request on this device
      // #5728: then the account's activity log (audit log), on unless the person turned it off
      const p = devicesPage();
      const n = pushSection();
      const a = auditLogSection();
      body = h("div", {}, p.el, n.el, a.el);
      load = () => Promise.all([p.load(), n.load(), a.load()]);
      break;
    }
    case "keys": {
      const p = secondStepPage();
      body = p.el;
      load = p.load;
      break;
    }
    case "master-password": {
      const p = masterPasswordSection();
      body = p.el;
      load = p.load;
      break;
    }
    case "recovery-code": {
      const p = recoveryCodeSection();
      body = p.el;
      load = p.load;
      break;
    }
    case "device-key": {
      const p = deviceKeySection();
      body = p.el;
      load = p.load;
      break;
    }
    case "lock": {
      // #5585: below it, the iOS app's "Allow screen recording" on this device (hidden elsewhere)
      const p = lockPage();
      const c = captureSection();
      body = h("div", {}, p.el, c.el);
      load = () => Promise.all([p.load(), c.load()]);
      break;
    }
    case "plan": {
      const el = await edition.planSection();
      body = el ? bare(el) : h("p", { class: "muted" }, "This server has no plans.");
      break;
    }
    case "export":
    case "import":
      body = bare(exportSection(page));
      break;
    case "offline": {
      const p = offlineSection();
      body = bare(p.el);
      load = p.load;
      break;
    }
    case "emergency":
    case "agents": {
      const p = page === "emergency" ? emergencySection() : mcpSection();
      body = bare(p.el);
      load = p.load;
      break;
    }
    case "ai": {
      const p = aiConnectSection();
      body = bare(p.el);
      load = p.load;
      break;
    }
    case "service-accounts": {
      const p = serviceSection();
      body = bare(p.el);
      load = p.load;
      break;
    }
    case "post-quantum": {
      const p = pqSection();
      body = bare(p.el);
      load = p.load;
      break;
    }
    case "delete":
      body = bare(deleteAccountSection());
      break;
  }
  show(
    header(h("button", { type: "button", class: "ghost", onclick: () => renderList() }, "Back")),
    h("section", { class: "card wide", "data-testid": `security-${page}` }, h("h1", {}, title), notice ? h("p", { class: "notice", role: "status" }, notice) : null, body, versionLine()),
  );
  await load();
}
