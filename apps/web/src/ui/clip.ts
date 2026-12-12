// Copying a secret (MASVS-STORAGE-2, #1512).
// In the Android app: window.CAPClip (ClipBridge.java) marks the clip sensitive and clears it after 30 s
// with a timer that the lock (a reload) and the background do not cancel.
// In the iOS app: webkit.messageHandlers.capClip (ClipBridge.swift) puts it on this device only (no Universal
// Clipboard) with a 30 s expiry that iOS enforces.
// In a browser: the clipboard API has no "sensitive" mark, and a page cannot write while it is not focused.
// The deadline is kept in sessionStorage, so a reload (the lock) or coming back to the tab clears an overdue clip
// at once, and a pending one at its time; locking (pagehide) clears it right away when the page still can.
import { CLIPBOARD_CLEAR_MS } from "../config.ts";

type Bridge = { postMessage(m: string): void; addEventListener(t: "message", f: (e: { data: unknown }) => void): void };
const KEY = "cap.clip.clearAt";
let timer: ReturnType<typeof setTimeout> | undefined;
let listening = false;
let waiting: ((ok: boolean) => void) | null = null;

const bridge = () => {
  const b = (window as unknown as { CAPClip?: Bridge }).CAPClip;
  return b && typeof b.postMessage === "function" ? b : null;
};
const deadline = () => {
  try {
    return Number(sessionStorage.getItem(KEY)) || 0;
  } catch {
    return 0;
  }
};
const setDeadline = (t: number) => {
  try {
    if (t) sessionStorage.setItem(KEY, String(t));
    else sessionStorage.removeItem(KEY);
  } catch {
    /* private mode: the in-page timer still runs */
  }
};

async function clearNow() {
  clearTimeout(timer);
  try {
    await navigator.clipboard.writeText("");
    setDeadline(0);
  } catch {
    /* not focused: tried again when the page is shown or loaded */
  }
}

function schedule() {
  const at = deadline();
  if (!at) return;
  clearTimeout(timer);
  const left = at - Date.now();
  if (left <= 0) void clearNow();
  else timer = setTimeout(() => void clearNow(), left);
}

/** Puts text on the clipboard; cleared after CLIPBOARD_CLEAR_MS. */
export async function copySecret(text: string): Promise<void> {
  const ios = (window as unknown as { webkit?: { messageHandlers?: { capClip?: { postMessage(m: unknown): Promise<unknown> } } } }).webkit?.messageHandlers?.capClip;
  if (ios && typeof ios.postMessage === "function") {
    if ((await Promise.resolve(ios.postMessage({ copy: text })).catch(() => null)) === "ok") return;
  }
  const b = bridge();
  if (b) {
    if (!listening) {
      listening = true;
      b.addEventListener("message", (e) => {
        const done = waiting;
        waiting = null;
        done?.(e.data === "ok");
      });
    }
    const ok = await new Promise<boolean>((resolve) => {
      waiting?.(false);
      const t = setTimeout(() => {
        waiting = null;
        resolve(false);
      }, 3000);
      waiting = (v) => {
        clearTimeout(t);
        resolve(v);
      };
      b.postMessage(JSON.stringify({ copy: text }));
    });
    if (ok) return;
  }
  await navigator.clipboard.writeText(text);
  setDeadline(Date.now() + CLIPBOARD_CLEAR_MS);
  schedule();
}

// a reload (the lock) or a return to the tab finishes a clear that was due
schedule();
addEventListener("focus", schedule);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") schedule();
});
// locking: clear now if the page can still write (it usually can when the user pressed Lock)
addEventListener("pagehide", () => {
  if (deadline()) void clearNow();
});
