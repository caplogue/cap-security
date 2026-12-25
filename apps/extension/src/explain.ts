// #3371 (G-1): what the popup says when unlocking or another request fails. Before, every refusal
// the extension did not know was "the instance answered 403". The server's error word now picks
// the same line as the web vault (apps/web/src/ui/explain.ts), translated by the same catalog.
// No DOM and no extension API here, so the test can load it.
import { ApiError, DeviceKeyRequired, KeyOnlyRequired, RollbackDetected } from "@cap/core";
import { explainServer } from "../../web/src/ui/explain.ts";
import { ROLLBACK_TEXT } from "./rollback.ts";

export function explain(e: unknown): string {
  if (e instanceof KeyOnlyRequired) return "this account opens only with a security key: open it with your security key in the web vault";
  if (e instanceof ApiError) {
    const word = e.message.slice(String(e.status).length + 1);
    // the lines the extension had for these stay (the sign-in says no more about whether the email exists)
    if (e.status === 401 && explainServer(e) === "Wrong email or master password.") return "wrong email or master password";
    if (e.status === 404 && /alias/.test(word)) return "email aliases are not enabled on this instance";
    if (e.status === 409 && word === "revision mismatch") return "the item changed elsewhere; reopen the popup";
    return explainServer(e) ?? `Server error (${e.status}).`;
  }
  if (e instanceof RollbackDetected) return ROLLBACK_TEXT;
  if (e instanceof DeviceKeyRequired) return "this account uses a device key: enter it below";
  if (e instanceof TypeError) return explainServer(e) ?? "cannot reach the instance";
  return e instanceof Error ? e.message : String(e);
}
