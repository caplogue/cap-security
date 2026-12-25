// ---------- what /api/health says about this server (#3349) ----------
// The first screen no longer waits for this answer: it is drawn at once with what this device saw
// last time (or the defaults), and what the answer changes is put in when it comes. Nothing here is
// a secret: the server's name, its sign-up policy and which checks it has.

import { state } from "./state.ts";

export interface HealthAnswer {
  update?: unknown;
  name?: unknown;
  signup?: unknown;
  aliases?: unknown;
  turnstile?: unknown;
  turnstile_origin?: unknown;
  email_verify?: unknown;
  sso?: { on?: unknown; required?: unknown } | null;
}

/** Writes the server's settings into state. Anything not well formed counts as "not set". */
export function applyHealth(r: HealthAnswer): void {
  if (typeof r.name === "string" && r.name) state.appName = r.name;
  state.aliasesOn = r.aliases === true;
  state.turnstile = r.turnstile === true;
  // the check on its own https origin (MASVS-PLATFORM-2); anything else = this origin
  state.turnstileOrigin = typeof r.turnstile_origin === "string" && /^https:\/\/[^/]+$/.test(r.turnstile_origin) ? r.turnstile_origin : "";
  state.emailVerify = r.email_verify === true;
  if (r.signup === "open" || r.signup === "invite" || r.signup === "closed" || r.signup === "sso") state.signup = r.signup;
  state.sso = { on: r.sso?.on === true, required: r.sso?.required === true };
}

/** What of the server's settings the sign-in screen shows: when this changes, the screen is drawn anew. */
export const authLook = (): string =>
  JSON.stringify([state.appName, state.signup, state.turnstile, state.turnstileOrigin, state.emailVerify, state.sso.on, state.sso.required]);

const LS = "cap.health";
/** Keeps the settings for the next start on this device (only the fields above; never the "update" part). */
export function rememberHealth(r: HealthAnswer): void {
  try {
    localStorage.setItem(
      LS,
      JSON.stringify({ name: r.name, signup: r.signup, aliases: r.aliases, turnstile: r.turnstile, turnstile_origin: r.turnstile_origin, email_verify: r.email_verify, sso: { on: r.sso?.on, required: r.sso?.required } }),
    );
  } catch {}
}
/** The settings seen at the last start, until the server answers. true: there were some. */
export function applyRemembered(): boolean {
  try {
    const v = JSON.parse(localStorage.getItem(LS) ?? "null") as HealthAnswer | null;
    if (!v || typeof v !== "object") return false;
    applyHealth(v);
    return true;
  } catch {
    return false;
  }
}

let settled = false;
let settle: () => void = () => {};
const done = new Promise<void>((r) => (settle = r));
/** main.ts: the answer came, or it is clear that none will. */
export function healthSettled(): void {
  settled = true;
  settle();
}
/** Whether the server's answer is in (or it is clear that none will come). */
export const serverIsKnown = (): boolean => settled;
/**
 * For what sends something to the server from the first screen (sign in, create account, passkey):
 * resolves once the server's answer is in. `waited` = the caller had to wait (the screen may have
 * been drawn anew meanwhile). After the answer this never waits again.
 */
export async function serverKnown(): Promise<{ waited: boolean }> {
  if (settled) return { waited: false };
  await done;
  return { waited: true };
}
