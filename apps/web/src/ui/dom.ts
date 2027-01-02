// ---------- tiny DOM helpers (no innerHTML anywhere: item data is untrusted) ----------

import { DeviceKeyRequired, KeyOnlyRequired, MemberKeyChanged, OldKeyMembers, RollbackDetected, UncheckedMembers } from "@cap/core";
import { state } from "./state.ts";
import { explainServer } from "./explain.ts";
import { t, translateTree } from "../i18n/index.ts";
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
/**
 * #5707 (MASA 1.1.2.1, MASTG-TEST-0006): in the Android app a numeric secret (card number, CVC: inputmode=numeric)
 * shown as masked text becomes TYPE_CLASS_NUMBER, and Chromium drops NO_SUGGESTIONS for it (ImeUtils.java), so the
 * keyboard may learn it. While it is hidden it is type=password + inputmode=numeric there (= numberPassword, never
 * learnt); "Show" makes it text again. Browsers keep the masked text field (no sign-in password for them to save).
 */
const IN_ANDROID_APP = typeof navigator !== "undefined" && /CAPSecurityAndroid\//.test(navigator.userAgent);
const numberPassword = (el: HTMLInputElement) => IN_ANDROID_APP && el.inputMode === "numeric";
export function setMasked(el: HTMLInputElement, masked: boolean) {
  if (numberPassword(el)) {
    el.type = masked ? "password" : "text";
    el.classList.remove("masked");
  } else if (CAN_MASK) {
    el.type = "text";
    el.classList.toggle("masked", masked);
  } else el.type = masked ? "password" : "text";
}
export function isMasked(el: HTMLInputElement): boolean {
  return CAN_MASK && !numberPassword(el) ? el.classList.contains("masked") : el.type === "password";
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
  const said = explainServer(e);
  if (said) return said;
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
type SaveBridge = { postMessage(m: string): void; addEventListener(t: "message", f: (e: { data: unknown }) => void): void };
const saveBridge = (): SaveBridge | null => {
  const b = (window as unknown as { CAPSave?: SaveBridge }).CAPSave;
  return b && typeof b.postMessage === "function" && typeof b.addEventListener === "function" ? b : null;
};
let saveWaiting: ((ok: boolean) => void) | null = null;
let saveListening = false;

/**
 * #3370 (点検書 F-2): in the Android app a WebView cannot follow a blob: download, so the file goes to the app
 * (window.CAPSave, SaveBridge.java), which writes it into Downloads. true = saved.
 */
async function saveThroughApp(b: SaveBridge, blob: Blob, filename: string): Promise<boolean> {
  if (!saveListening) {
    saveListening = true;
    b.addEventListener("message", (e) => {
      const done = saveWaiting;
      saveWaiting = null;
      done?.(e.data === "ok");
    });
  }
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return new Promise<boolean>((resolve) => {
    saveWaiting?.(false);
    const t = setTimeout(() => {
      saveWaiting = null;
      resolve(false);
    }, 30_000);
    saveWaiting = (v) => {
      clearTimeout(t);
      resolve(v);
    };
    b.postMessage(JSON.stringify({ name: filename, type: blob.type || "application/octet-stream", data: btoa(bin) }));
  });
}

/**
 * #5701 (MASA 1.1.1.1): files the vault writes IN CLEAR. In the Android app they land in Downloads, the phone's
 * shared storage, which other apps and a computer on USB can read — so the app asks first and says so. A browser
 * keeps its own download prompt. The encrypted export passes no kind and is saved without this question.
 *   export      a JSON / CSV / CXF export in clear (the user chose it over "Encrypted (recommended)")
 *   recovery    the recovery code / emergency kit: to be printed, then the file deleted
 *   attachment  a file attachment, decrypted so the user can open it in another app
 */
export type PlainFile = "export" | "recovery" | "attachment";
export const PLAIN_ASK: Record<PlainFile, string> = {
  export: "Export every password in clear? The file is not encrypted and goes into Downloads on this phone, where other apps and a computer connected by USB can read them all.",
  recovery: "The recovery code goes into Downloads on this phone, not encrypted: other apps and a computer connected by USB can read it. Save it anyway? Print it, then delete the file.",
  attachment: "The attachment is saved decrypted in Downloads on this phone, so other apps can open it (and read it). Save it?",
};
const PLAIN_AFTER: Partial<Record<PlainFile, string>> = {
  recovery: "Print it or write it down, then delete the file from Downloads.",
  export: "Delete the file from Downloads once you have imported it.",
};

/** Whether files go to the Android app (window.CAPSave) rather than a browser download. */
export const savesInApp = (): boolean => saveBridge() !== null;

/**
 * Saves a file the page made. In the Android app it goes into Downloads; a failure there is said on the screen.
 * `plain` marks a file in clear: in the app the user is asked first (PLAIN_ASK) unless the caller already asked
 * with that text (`asked`). Resolves to false when the user said no or the save failed.
 */
export async function download(blob: Blob, filename: string, plain?: PlainFile, asked = false): Promise<boolean> {
  const b = saveBridge();
  if (b) {
    if (plain && !asked && !confirm(PLAIN_ASK[plain])) return false;
    const ok = await saveThroughApp(b, blob, filename);
    alert(ok ? `${t("Saved in Downloads:")} ${filename}` : t("This file could not be saved on this phone. Try again, or copy the text instead."));
    const after = plain && PLAIN_AFTER[plain];
    if (ok && after) alert(after);
    return ok;
  }
  const url = URL.createObjectURL(blob);
  const a = h("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return true;
}
