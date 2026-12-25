// The Android app's owner check before the master password is used (#3259, audit T-37).
//
// The app (apps/android MainActivity) opens on this page's lock screen without asking anything. A
// security key or passkey opens the vault with its own check; before the master password is used
// the page asks the app for the phone's fingerprint or PIN:
//   window.CAPGate.postMessage(json {id, op: "prove"})
//   answered by a "message" event on window.CAPGate: a JSON string {id, ok}
// Outside the Android app (no such bridge) there is nothing to ask.

type Bridge = { postMessage(json: string): void; addEventListener(t: "message", f: (e: { data: unknown }) => void): void };

const waiting = new Map<string, (ok: boolean) => void>();
let listening: Bridge | null = null;

/** Resolves when the phone's owner has proved themselves; throws when they did not. */
export async function appOwner(): Promise<void> {
  const bridge = (window as unknown as { CAPGate?: Bridge }).CAPGate;
  if (!bridge || typeof bridge.postMessage !== "function") return;
  if (listening !== bridge) {
    listening = bridge;
    bridge.addEventListener("message", (e) => {
      try {
        const a = JSON.parse(String(e.data)) as { id?: unknown; ok?: unknown };
        const done = typeof a.id === "string" ? waiting.get(a.id) : undefined;
        if (!done) return;
        waiting.delete(a.id as string);
        done(a.ok === true);
      } catch {}
    });
  }
  const ok = await new Promise<boolean>((resolve) => {
    const id = crypto.randomUUID();
    waiting.set(id, resolve);
    bridge.postMessage(JSON.stringify({ id, op: "prove" }));
  });
  if (!ok) throw new Error("Confirm with your fingerprint or PIN to continue.");
}
