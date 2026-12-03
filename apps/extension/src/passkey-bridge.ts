// Isolated-world content script, registered together with passkey-page.js
// (top frame only, after the person opted in). It relays a passkey request
// from this window to the background over the "cap-passkey" port and the
// answer back. It never reads the page, and it is the only content code that
// opens a port; the background re-parses every message and takes the origin
// from the tab URL, not from anything said here.
import { ext } from "./ext.ts";
import { PASSKEY_PORT } from "./protocol.ts";

const TAG = "cap-security-passkey";
let port: ReturnType<typeof ext.runtime.connect> | null = null;
let seq = 0;
const waiting = new Map<number, string>();

function connect() {
  if (port) return port;
  port = ext.runtime.connect({ name: PASSKEY_PORT });
  port.onMessage.addListener((msg) => {
    const m = msg as { seq?: number; ok?: boolean; fallback?: boolean; error?: string; result?: unknown };
    if (typeof m.seq !== "number") return;
    const id = waiting.get(m.seq);
    if (!id) return;
    waiting.delete(m.seq);
    window.postMessage({ tag: TAG, dir: "res", id, ok: !!m.ok, fallback: !!m.fallback, error: m.error, result: m.result }, location.origin);
  });
  port.onDisconnect.addListener(() => {
    // background restarted or refused: answer every waiting request with "use the browser"
    for (const [, id] of waiting) window.postMessage({ tag: TAG, dir: "res", id, ok: false, fallback: true }, location.origin);
    waiting.clear();
    port = null;
  });
  return port;
}

window.addEventListener("message", (e: MessageEvent) => {
  if (e.source !== window || e.origin !== location.origin) return;
  const d = e.data as { tag?: string; dir?: string; id?: unknown; req?: unknown };
  if (!d || d.tag !== TAG || d.dir !== "req" || typeof d.id !== "string" || d.id.length > 100) return;
  const n = ++seq;
  waiting.set(n, d.id);
  connect().postMessage({ seq: n, req: d.req });
});
