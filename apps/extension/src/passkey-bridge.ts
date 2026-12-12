// Isolated-world content script, registered together with passkey-page.js
// (top frame only, after the person opted in). It relays a passkey request
// from this window to the background over the "cap-passkey" port and the
// answer back. It is the only content code that opens a port; the background
// re-parses every message and takes the origin from the tab URL, not from
// anything said here.
//
// #1666: for a conditional (autofill) request the background first answers with
// an offer; then this script shows one suggestion under the page's username
// field (an input whose autocomplete has "webauthn"), in a closed shadow root.
// It reads nothing from the page but that attribute and the field's position.
// Only a real click (isTrusted) asks the background to open its approval window.
import { ext } from "./ext.ts";
import { type ConditionalOffer, offerLabel, wantsWebauthn } from "./passkey-offer.ts";
import { PASSKEY_PORT } from "./protocol.ts";

const TAG = "cap-security-passkey";
let port: ReturnType<typeof ext.runtime.connect> | null = null;
let seq = 0;
const waiting = new Map<number, string>();

function connect() {
  if (port) return port;
  port = ext.runtime.connect({ name: PASSKEY_PORT });
  port.onMessage.addListener((msg) => {
    const m = msg as { seq?: number; ok?: boolean; fallback?: boolean; error?: string; result?: unknown; offer?: ConditionalOffer };
    if (typeof m.seq !== "number") return;
    const id = waiting.get(m.seq);
    if (!id) return;
    if (m.offer && typeof m.offer === "object") {
      offerFor(m.seq, { locked: !!m.offer.locked, count: Number(m.offer.count) || 0 });
      return;
    }
    waiting.delete(m.seq);
    if (offered?.seq === m.seq) withdraw();
    window.postMessage({ tag: TAG, dir: "res", id, ok: !!m.ok, fallback: !!m.fallback, error: m.error, result: m.result }, location.origin);
  });
  port.onDisconnect.addListener(() => {
    // background restarted or refused: answer every waiting request with "use the browser"
    for (const [, id] of waiting) window.postMessage({ tag: TAG, dir: "res", id, ok: false, fallback: true }, location.origin);
    waiting.clear();
    withdraw();
    port = null;
  });
  return port;
}

window.addEventListener("message", (e: MessageEvent) => {
  if (e.source !== window || e.origin !== location.origin) return;
  const d = e.data as { tag?: string; dir?: string; id?: unknown; req?: unknown };
  if (!d || d.tag !== TAG || typeof d.id !== "string" || d.id.length > 100) return;
  if (d.dir === "cancel") {
    for (const [n, id] of waiting) {
      if (id !== d.id) continue;
      waiting.delete(n);
      if (offered?.seq === n) withdraw();
      port?.postMessage({ seq: n, cancel: true });
    }
    return;
  }
  if (d.dir !== "req") return;
  const n = ++seq;
  waiting.set(n, d.id);
  connect().postMessage({ seq: n, req: d.req });
});

// ---------- the suggestion under the username field (#1666) ----------

let offered: { seq: number; offer: ConditionalOffer } | null = null;
let host: HTMLElement | null = null;
let button: HTMLButtonElement | null = null;
let anchor: HTMLInputElement | null = null;

const isWebauthnField = (el: EventTarget | Element | null): el is HTMLInputElement =>
  el instanceof HTMLInputElement && wantsWebauthn(el.getAttribute("autocomplete"));

function offerFor(n: number, offer: ConditionalOffer) {
  offered = { seq: n, offer };
  if (isWebauthnField(document.activeElement)) show(document.activeElement);
}

function withdraw() {
  offered = null;
  hide();
}

function build() {
  host = document.createElement("cap-security-suggestion");
  host.style.cssText = "all:initial;position:fixed;z-index:2147483647;display:none;";
  const root = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `button{all:initial;box-sizing:border-box;display:flex;align-items:center;gap:8px;width:100%;min-height:40px;padding:8px 12px;
    font:14px/1.3 system-ui,-apple-system,"Segoe UI",sans-serif;color:#111;background:#fff;border:1px solid #c8ccd2;border-radius:8px;
    box-shadow:0 4px 16px rgba(0,0,0,.18);cursor:pointer}
    button:hover,button:focus-visible{background:#eef3ff;outline:none}
    .k{flex:none;width:18px;height:18px;border-radius:4px;background:#1f4fd1;color:#fff;font-size:11px;font-weight:700;display:grid;place-items:center}
    .t{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
    @media (prefers-color-scheme:dark){button{color:#eee;background:#22252b;border-color:#444a55}button:hover,button:focus-visible{background:#2c3442}}`;
  button = document.createElement("button");
  button.type = "button";
  button.setAttribute("data-cap-passkey", "suggestion");
  const k = document.createElement("span");
  k.className = "k";
  k.textContent = "C";
  const label = document.createElement("span");
  label.className = "t";
  button.append(k, label);
  // keep the focus in the username field (a blur would hide the suggestion before the click)
  button.addEventListener("mousedown", (e) => e.preventDefault());
  button.addEventListener("click", (e) => {
    if (!e.isTrusted || !offered) return; // a page script cannot click it for the person
    const n = offered.seq;
    hide();
    port?.postMessage({ seq: n, pick: true });
  });
  root.append(style, button);
  document.documentElement.append(host);
}

function show(field: HTMLInputElement) {
  if (!offered) return;
  if (!host || !host.isConnected) build();
  anchor = field;
  (button!.lastChild as HTMLElement).textContent = offerLabel(offered.offer, document.documentElement.lang || navigator.language || "en");
  place();
  host!.style.display = "block";
}

function place() {
  if (!host || !anchor) return;
  const r = anchor.getBoundingClientRect();
  const w = Math.min(Math.max(360, Math.min(r.width, 440)), window.innerWidth - 8);
  host.style.left = `${Math.max(4, Math.min(r.left, window.innerWidth - w - 4))}px`;
  host.style.top = `${r.bottom + 4}px`;
  host.style.width = `${w}px`;
}

function hide() {
  anchor = null;
  if (host) host.style.display = "none";
}

document.addEventListener("focusin", (e) => {
  if (offered && isWebauthnField(e.target)) show(e.target);
}, true);
document.addEventListener("focusout", (e) => {
  if (e.target === anchor) hide();
}, true);
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && anchor) hide();
}, true);
window.addEventListener("scroll", place, true);
window.addEventListener("resize", place);
