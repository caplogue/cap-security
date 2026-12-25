// #3396: the window that opens the vault with its own passkey. Opened only by the background (windows.create,
// "Unlock with a passkey" on the locked screen), because the browser's passkey sheet (Windows Hello, Touch ID)
// takes the focus and would close the toolbar popup. It asks the browser for the passkey with the vault as the
// relying party (Chrome 122+, the vault's host permission), hands the assertion and the PRF output to the
// background over the trusted UI port, and closes itself. The PRF output goes to the background only: what the
// server is sent is the assertion (the background rebuilds it field by field, unlock-support.ts assertionOf).
import { type Bytes, fromB64url, toB64url } from "@cap/core";
import { ext } from "./ext.ts";
import type { PasskeyUnlockOptions, Request, Response, StateInfo } from "./protocol.ts";
import { UI_PORT } from "./protocol.ts";
import { startI18n } from "./i18n.ts";

startI18n();

const port = ext.runtime.connect({ name: UI_PORT });
let seq = 0;
const waiting = new Map<number, { resolve(v: unknown): void; reject(e: Error): void }>();
port.onMessage.addListener((msg) => {
  const r = msg as Response;
  const w = waiting.get(r.seq);
  if (!w) return;
  waiting.delete(r.seq);
  if (r.ok) w.resolve(r.result);
  else w.reject(new Error(r.error));
});
function call<T>(req: Request): Promise<T> {
  const n = ++seq;
  return new Promise<T>((resolve, reject) => {
    waiting.set(n, { resolve: resolve as (v: unknown) => void, reject });
    port.postMessage({ seq: n, req });
  });
}

function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Record<string, string | boolean> = {}, ...kids: (Node | string)[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== false) el.setAttribute(k, v === true ? "" : v);
  el.append(...kids);
  return el;
}

const buf = (s: string) => fromB64url(s) as Bytes;
const b64 = (b: ArrayBuffer | ArrayBufferView) => toB64url(b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength));
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const root = document.getElementById("app")!;
const status = h("p", { class: "status", role: "status", "data-testid": "unlock-status" });
const say = (t: string, bad = false) => {
  status.textContent = t;
  status.classList.toggle("bad", bad);
};
const go = h("button", { type: "button", "data-testid": "unlock-passkey" }, "Unlock with a passkey");
const cancel = h("button", { type: "button", class: "ghost", "data-testid": "unlock-cancel" }, "Use the master password instead");
cancel.addEventListener("click", () => window.close());

/** The browser's passkey sheet for the vault's passkey; the PRF salt of each passkey rides along. */
async function ask(ch: PasskeyUnlockOptions): Promise<{ credential: Json; prf: string }> {
  const o = ch.options as Json;
  const ids = Object.keys(ch.prf_salts);
  const evalByCredential: Record<string, { first: Bytes }> = {};
  for (const id of ids) evalByCredential[id] = { first: buf(ch.prf_salts[id]!) };
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: buf(o.challenge),
      rpId: o.rpId,
      timeout: o.timeout,
      userVerification: o.userVerification ?? "required",
      allowCredentials: ids.map((id) => ({ type: "public-key", id: buf(id) })),
      extensions: { prf: { evalByCredential } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was used.");
  const first = (cred.getClientExtensionResults() as Json).prf?.results?.first as ArrayBuffer | ArrayBufferView | undefined;
  const out = first ? (first instanceof ArrayBuffer ? new Uint8Array(first) : new Uint8Array(first.buffer, first.byteOffset, first.byteLength)) : null;
  if (!out || out.length < 32) throw new Error("This passkey cannot open the vault from here. Use the master password.");
  const r = cred.response as AuthenticatorAssertionResponse;
  const prf = toB64url(out.subarray(0, 32));
  out.fill(0);
  return {
    // only what the server checks: no extension results leave this window in the credential
    credential: {
      id: cred.id,
      rawId: b64(cred.rawId),
      type: cred.type,
      response: { clientDataJSON: b64(r.clientDataJSON), authenticatorData: b64(r.authenticatorData), signature: b64(r.signature), ...(r.userHandle ? { userHandle: b64(r.userHandle) } : {}) },
      clientExtensionResults: {},
    },
    prf,
  };
}

let busy = false;
async function unlock() {
  if (busy) return;
  busy = true;
  go.disabled = true;
  say("Waiting for your passkey…");
  try {
    const ch = await call<PasskeyUnlockOptions>({ op: "pkUnlockOptions" });
    const a = await ask(ch);
    say("Opening the vault…");
    await call({ op: "pkUnlock", challengeId: ch.challenge_id, credential: a.credential as never, prf: a.prf });
    window.close(); // the background also closes this window and brings the tab back
  } catch (e) {
    const name = e instanceof DOMException ? e.name : "";
    if (name === "NotAllowedError" || name === "AbortError") say("The passkey was not used. Try again, or use the master password.", true);
    else if (name === "SecurityError") say("This browser does not let the extension use the vault's passkey. Use the master password.", true);
    else if (/invalid credentials/.test(e instanceof Error ? e.message : "")) say("The server did not accept this passkey from the extension. Use the master password.", true);
    else say(e instanceof Error ? e.message : String(e), true);
  } finally {
    busy = false;
    go.disabled = false;
  }
}
go.addEventListener("click", () => void unlock());

async function render() {
  let st: StateInfo;
  try {
    st = await call<StateInfo>({ op: "state" });
  } catch (e) {
    root.replaceChildren(h("h1", {}, "CAP SECURITY"), h("p", { class: "status bad" }, e instanceof Error ? e.message : String(e)));
    return;
  }
  if (st.unlocked) return window.close();
  root.replaceChildren(
    h("h1", {}, "CAP SECURITY"),
    h("p", { class: "muted", translate: "no" }, st.email ?? ""),
    h("p", {}, "Use the passkey of your vault to open it."),
    go,
    status,
    h("div", { class: "row" }, cancel),
  );
  go.focus();
  // once by itself: the person already chose "Unlock with a passkey" on the locked screen
  void unlock();
}
void render();
