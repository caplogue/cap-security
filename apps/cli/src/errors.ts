// The one line `cap` prints when a command fails. Anything can be thrown
// (a library may throw a string, a number, null or a plain object), so this
// never assumes an Error and never prints "undefined" or "[object Object]".
import { ApiError } from "@cap/core";

function rawMessage(e: unknown): string {
  try {
    if (e instanceof Error) return e.message || e.name || "Error";
    if (typeof e === "string") return e || "unknown error (empty string)";
    if (typeof e === "number" || typeof e === "boolean" || typeof e === "bigint") return String(e);
    if (e === null || e === undefined) return `unknown error (${String(e)})`;
    if (typeof e === "object") {
      const m = (e as { message?: unknown }).message;
      if (typeof m === "string" && m) return m;
      return `unknown error (${JSON.stringify(e)})`;
    }
    return `unknown error (${typeof e})`;
  } catch {
    // a getter that throws, a cyclic object, …
    return `unknown error (${typeof e})`;
  }
}

export function describeError(e: unknown): string {
  const raw = rawMessage(e);
  if (e instanceof ApiError && e.status === 401) return `${raw} (session expired or wrong password? try \`cap login\`)`;
  if (raw === "decryption failed") return "wrong master password";
  return raw;
}
