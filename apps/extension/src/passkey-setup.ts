// Site passkeys are off until the person turns them on in the options page.
// Turning them on asks the browser for access to https pages and registers two
// content scripts for top frames only: the MAIN-world shim and the bridge.
// Turning them off unregisters both.
import { type RegisteredScript, ext } from "./ext.ts";

export const PASSKEY_ORIGINS = ["https://*/*", "http://localhost/*"];
const IDS = ["cap-pk-page", "cap-pk-bridge"];

export const passkeyScripts = (): RegisteredScript[] => [
  { id: IDS[0]!, js: ["passkey-page.js"], matches: PASSKEY_ORIGINS, runAt: "document_start", allFrames: false, world: "MAIN" },
  { id: IDS[1]!, js: ["passkey-bridge.js"], matches: PASSKEY_ORIGINS, runAt: "document_start", allFrames: false, world: "ISOLATED" },
];

export async function passkeysEnabled(): Promise<boolean> {
  const s = await ext.storage.local.get(["passkeys"]);
  return s.passkeys === true && (await ext.permissions.contains({ origins: PASSKEY_ORIGINS }));
}

/** Makes the registered scripts match the setting (idempotent). */
export async function syncPasskeyScripts(): Promise<boolean> {
  const on = await passkeysEnabled();
  const have = (await ext.scripting.getRegisteredContentScripts({ ids: IDS })).map((s) => s.id);
  if (have.length) await ext.scripting.unregisterContentScripts({ ids: have });
  if (on) await ext.scripting.registerContentScripts(passkeyScripts());
  return on;
}
