// The Windows desktop app is itself a passkey provider (#1672), and Windows handles one passkey request at a time:
// while a site's request waits for the vault, the vault's own request for the security key that opens it is refused at
// once (0x800706ff, "a remote procedure call is already in progress"), which the page only sees as NotAllowedError.
// So before the vault asks Windows for a key, the app gives the waiting site's request back ("release"), and the
// person chooses the passkey again in the browser once the vault is open (ui/apppasskey.ts says so).

type Bridge = { postMessage(json: string): void; addEventListener(t: "message", f: (e: { data: unknown }) => void): void };

/** Refused this fast, nobody has seen a window yet: Windows was still busy with the request just given back. */
export const BUSY_MS = 3000;
const PAUSE_MS = 400;
const TRIES = 4;

export const WINDOWS_BUSY = "Windows is still busy with the browser's passkey request. Close the passkey window in the browser, then try again.";

function bridge(): Bridge | null {
  if (typeof window === "undefined" || !/CAPSecurityDesktop\//.test(navigator.userAgent)) return null;
  const b = (window as unknown as { CAPPasskey?: Bridge }).CAPPasskey;
  return b && typeof b.postMessage === "function" ? b : null;
}

let heard: Bridge | null = null;
const waiting = new Map<string, (released: boolean) => void>();

/** Asks the app to give back a site's waiting request. true when there was one. An older app answers ok: false. */
function release(): Promise<boolean> {
  const b = bridge();
  if (!b) return Promise.resolve(false);
  if (heard !== b) {
    heard = b;
    b.addEventListener("message", (e) => {
      try {
        const a = JSON.parse(String(e.data)) as { id?: unknown; released?: unknown };
        const done = typeof a.id === "string" ? waiting.get(a.id) : undefined;
        if (!done) return;
        waiting.delete(a.id as string);
        done(a.released === true);
      } catch {
        /* not for us */
      }
    });
  }
  return new Promise((resolve) => {
    const id = crypto.randomUUID();
    waiting.set(id, resolve);
    // no answer must not keep the person from the key
    setTimeout(() => waiting.delete(id) && resolve(false), 2000);
    b.postMessage(JSON.stringify({ op: "release", id }));
  });
}

/** Runs one navigator.credentials call with Windows free for it. Outside the desktop app it is just the call. */
export async function withWindowsFree<T>(call: () => Promise<T>, pause = PAUSE_MS): Promise<T> {
  if (!(await release())) return call();
  for (let i = 1; ; i++) {
    const at = Date.now();
    try {
      return await call();
    } catch (e) {
      const busy = e instanceof DOMException && e.name === "NotAllowedError" && Date.now() - at < BUSY_MS;
      if (!busy) throw e;
      if (i >= TRIES) throw new Error(WINDOWS_BUSY);
      await new Promise((r) => setTimeout(r, pause));
    }
  }
}
