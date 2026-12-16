// #2187 (#2175 on Android): "save this login?" after a sign-in form was sent in another app or a browser.
//
// The phone's autofill service gives the system a SaveInfo with each sign-in form it sees (apps/android
// CapAutofillService.java); when the form is sent, Android asks "Save to CAP SECURITY?". Only a tap on
// Save there starts AutofillSaveActivity, which opens the vault behind the fingerprint at /save. The user
// name and password came with that start (in the Intent only, never on disk) and reach this page through
// window.CAPSave (an androidx.webkit WebMessageListener for the vault's origin, top frame only):
//   {id, op: "target"}  → {id, ok, web, scheme, app, label, username, password}: where the form was and what was sent
//   {id, op: "saved", updated}  the vault has it: the app closes
//   {id, op: "cancel"}  closes without saving
// What to ask and what to write is savelogin.ts (shared with the iOS AutoFill extension, #2188): nothing is
// saved without a tap on Save / Update there, after the vault was unlocked.
import { route } from "./router.ts";
import { header } from "./screens.ts";
import { renderSaveLogin, type SaveTarget } from "./savelogin.ts";

type Bridge = {
  postMessage(json: string): void;
  addEventListener(t: "message", f: (e: { data: unknown }) => void): void;
};

const str = (v: unknown) => (typeof v === "string" ? v : "");

function bridge(): Bridge | null {
  if (!/CAPSecurityAndroid\//.test(navigator.userAgent)) return null;
  const b = (window as unknown as { CAPSave?: Bridge }).CAPSave;
  return b && typeof b.postMessage === "function" ? b : null;
}

function asker(b: Bridge) {
  const waiting = new Map<string, (a: Record<string, unknown>) => void>();
  b.addEventListener("message", (e) => {
    let a: Record<string, unknown>;
    try {
      a = JSON.parse(String(e.data)) as Record<string, unknown>;
    } catch {
      return;
    }
    const done = typeof a.id === "string" ? waiting.get(a.id) : undefined;
    if (!done) return;
    waiting.delete(a.id as string);
    done(a);
  });
  return (m: Record<string, string | boolean>) =>
    new Promise<Record<string, unknown>>((resolve) => {
      const id = crypto.randomUUID();
      waiting.set(id, resolve);
      b.postMessage(JSON.stringify({ ...m, id }));
    });
}

let ask: ReturnType<typeof asker> | null = null;

async function renderSave() {
  const b = bridge();
  if (!b) return;
  ask ??= asker(b);
  const got = await ask({ op: "target" });
  const cancel = () => void ask!({ op: "cancel" });
  if (got.ok !== true) return cancel();
  const s: SaveTarget = { web: str(got.web), scheme: str(got.scheme), app: str(got.app), label: str(got.label), username: str(got.username), password: str(got.password) };
  renderSaveLogin(s, header, (updated) => ask!({ op: "saved", updated }), cancel);
}

// only inside the Android app's save screen (the bridge exists there alone)
if (bridge()) route(/^\/save$/, () => renderSave());
