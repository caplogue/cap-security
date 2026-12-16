// ---------- tiny DOM helpers (no innerHTML anywhere: item data is untrusted) ----------

import { ApiError, DeviceKeyRequired, KeyOnlyRequired, MemberKeyChanged, OldKeyMembers, RollbackDetected, UncheckedMembers } from "@cap/core";
import { state } from "./state.ts";
import { translateTree } from "../i18n/index.ts";
import { refreshBand, syncShell } from "./shell.ts";

type Attrs = Record<string, string | boolean | ((e: Event) => void)>;
export type Child = Node | string | null | undefined | false;

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (typeof v === "function") el.addEventListener(k.replace(/^on/, ""), v);
    else if (v === true) el.setAttribute(k, "");
    else if (v !== false) el.setAttribute(k, v);
  }
  for (const c of children) if (c) el.append(c);
  return el;
}

const root = document.getElementById("app")!;
/** Polite status region outside #app: says which screen opened (the screen itself is not a live region). */
const screenStatus = document.getElementById("screen-status");
let lastScreen = "";

/**
 * Replaces the screen. Focus goes to the field marked autofocus, else to the
 * screen's heading, so keyboard and screen-reader users are not dropped on
 * <body> when the old screen disappears. The status region announces the new
 * screen once (not again when the same screen redraws).
 */
export function show(...nodes: Node[]) {
  syncShell(root);
  root.replaceChildren(...nodes);
  refreshBand(root);
  translateTree(root);
  const heading = root.querySelector<HTMLElement>("h1");
  const title = heading?.textContent?.trim() ?? "";
  if (title) document.title = `${title} · ${state.appName}`;
  if (screenStatus && title && title !== lastScreen) screenStatus.textContent = title;
  lastScreen = title;
  const first = root.querySelector<HTMLElement>("[autofocus]");
  if (first) return first.focus();
  if (heading) {
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
  }
}

/**
 * Attributes that keep the browser and password managers (Chrome, 1Password, LastPass,
 * Bitwarden, Keeper and the like) out of a field: the vault's own item fields hold the
 * secret being stored, so offering a saved password there is wrong.
 */
export const NO_FILL: Record<string, string> = {
  autocomplete: "off",
  "data-1p-ignore": "",
  "data-lpignore": "true",
  "data-bwignore": "",
  "data-form-type": "other",
  "data-keeper-ignore": "true",
};

const CAN_MASK = typeof CSS !== "undefined" && CSS.supports?.("-webkit-text-security", "disc");

/**
 * A secret field of an item (password, TOTP secret, card number…). Where the browser can
 * mask a text field it is type=text with a mask, so browsers and password managers do not
 * treat it as a sign-in password; elsewhere it stays type=password.
 */
export function secretInput(attrs: Record<string, string> = {}): HTMLInputElement {
  const el = h("input", { ...attrs, ...NO_FILL, spellcheck: "false", autocapitalize: "off" });
  setMasked(el, true);
  return el;
}
export function setMasked(el: HTMLInputElement, masked: boolean) {
  if (CAN_MASK) {
    el.type = "text";
    el.classList.toggle("masked", masked);
  } else el.type = masked ? "password" : "text";
}
export function isMasked(el: HTMLInputElement): boolean {
  return CAN_MASK ? el.classList.contains("masked") : el.type === "password";
}

export function field(label: string, input: HTMLElement, extra?: Node): HTMLElement {
  return h("label", { class: "field" }, h("span", {}, label), h("div", { class: "row" }, input, extra));
}

export function errorBox(): HTMLElement & { set(msg: string): void } {
  const el = h("p", { class: "error", role: "alert", hidden: true }) as unknown as HTMLElement & { set(msg: string): void };
  el.set = (msg: string) => {
    el.textContent = msg;
    el.hidden = !msg;
  };
  return el;
}

export function busy(btn: HTMLButtonElement, label: string): () => void {
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  return () => {
    btn.disabled = false;
    btn.textContent = old;
  };
}

export function explain(e: unknown): string {
  // #1656: key-only mode — the master password opens nothing
  if (e instanceof KeyOnlyRequired) return "This account opens only with a security key. Sign in with a passkey using your key, or use the recovery code.";
  if (e instanceof ApiError) {
    if (e.status === 401) return "Wrong email or master password.";
    if (e.status === 429) return "Too many attempts. Wait 15 minutes and try again.";
    if (e.status === 403 && e.message.endsWith("invalid invite")) return "This invite code is not valid, has expired or was already used.";
    if (e.status === 403 && e.message.endsWith("sso required")) return "Sign in with your company account first.";
    if (e.status === 403 && e.message.endsWith("not provisioned")) return "Your company has not given you access to this server yet. Ask your administrator.";
    if (e.status === 403 && e.message.endsWith("account disabled")) return "This account was turned off by your company. Ask your administrator.";
    if (e.status === 403 && e.message.endsWith("turnstile failed")) return "The security check did not pass. Complete it again.";
    if (e.status === 403 && e.message.endsWith("second factor setup required")) return "Set up a security key or an authenticator app first, then sign in again.";
    if (e.status === 403 && e.message.endsWith("email not verified")) return "Confirm your email address first. Use the link we mailed you.";
    if (e.status === 403) return "Creating accounts is turned off on this server.";
    if (e.status === 409) return "An account with this email already exists.";
    return `Server error (${e.status}).`;
  }
  if (e instanceof RollbackDetected) {
    // the band at the top says it too (rollback.ts); shown here as well where the action failed
    document.dispatchEvent(new CustomEvent("cap-rollback", { detail: e }));
    return "The server returned an older state. Writing is stopped.";
  }
  // 監査 T-60: a rotation refused before anything was sent
  if (e instanceof MemberKeyChanged || e instanceof UncheckedMembers) {
    const who = e.members.map((m) => m.email || m.accountId).join(", ");
    return e instanceof MemberKeyChanged
      ? `Nothing was changed: the key of ${who} changed on the server since it was checked. Compare fingerprints again (Sharing → the vault's members) before continuing.`
      : `Nothing was changed: nobody has checked the key of ${who} yet. Compare fingerprints in the vault's member list first.`;
  }
  // #1765 (phase 3): a vault whose people all use the new keys takes no old-key seal
  if (e instanceof OldKeyMembers) {
    const who = e.members.map((m) => m.email || m.accountId).join(", ");
    return `Nothing was changed: ${who} still uses an old key, and this vault takes only new keys. Ask them to update the app and open it once.`;
  }
  if (e instanceof DeviceKeyRequired) return "This account uses a device key. Enter it from where you wrote it down.";
  if (e instanceof Error && e.message === "decryption failed") return "Wrong master password or device key.";
  if (e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError")) return "The passkey request was cancelled or timed out.";
  if (e instanceof DOMException && e.name === "InvalidStateError") return "This passkey is already registered.";
  return e instanceof Error ? e.message : String(e);
}

/**
 * The grey line under a list entry: parts joined with " · ". A part marked as
 * data (username, host, card summary) is kept out of translation; a label part
 * ("2FA", "Personal vault") is translated.
 */
export function subLine(parts: [string, boolean][]): HTMLElement {
  const box = h("span", { class: "sub" });
  for (const [text, data] of parts.filter(([t]) => t)) {
    if (box.childNodes.length) box.append(" · ");
    box.append(data ? h("span", { translate: "no" }, text) : h("span", {}, text));
  }
  return box;
}

/** Hands a file made on this device to the browser to save (attachments, exports). */
export function download(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = h("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
