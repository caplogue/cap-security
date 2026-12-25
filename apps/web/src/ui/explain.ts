// #3360: what the screen says when the server refuses, or cannot be reached.
// Kept apart from dom.ts (no DOM here) so the test can load it. The words are the
// server's error text (apps/server/src/http.ts, routes/*.ts); the server's answers are unchanged.

import { ApiError } from "@cap/core";

/** #3360: 401 words that mean the session is gone, not a wrong password (apps/server/src/http.ts) */
const SESSION_GONE_401 = new Set(["session expired", "unauthorized", "session not bound", "unknown token", "proof expired", "proof required", "service account expired"]);

/** #3360: one line per 403 word the server sends (apps/server/src/http.ts, routes/*.ts). Anything else is "not allowed". */
const WORD_403: Record<string, string> = {
  "signup is closed": "Creating accounts is turned off on this server.",
  "invalid invite": "This invite code is not valid, has expired or was already used.",
  "sso required": "Sign in with your company account first.",
  "not provisioned": "Your company has not given you access to this server yet. Ask your administrator.",
  "account disabled": "This account was turned off by your company. Ask your administrator.",
  "turnstile failed": "The security check did not pass. Complete it again.",
  "second factor setup required": "Set up a security key or an authenticator app first, then sign in again.",
  "set up two-step verification first": "Set up a security key or an authenticator app first, then sign in again.",
  "email not verified": "Confirm your email address first. Use the link we mailed you.",
  "read-only member": "You can only read this vault. Ask its owner for permission to edit.",
  "invalid credentials": "Wrong master password.",
  "second factor required": "Enter the code from your authenticator app or a backup code.",
  "reauth required": "Enter your master password again to continue.",
  "not allowed for a service account": "A service account cannot do this.",
  "you cannot approve your own request": "You cannot approve your own request. Another admin has to approve it.",
};

/** #3360: 409 words that mean someone else changed it first */
const CHANGED_409 = new Set(["revision mismatch", "vault changed", "vault key changed", "account changed, try again", "busy, try again"]);

/** The line for a server refusal or a failed request; undefined when e is neither. */
export function explainServer(e: unknown): string | undefined {
  if (e instanceof ApiError) {
    // #3360: the error word the server sent ("403 read-only member" → "read-only member")
    const word = e.message.slice(String(e.status).length + 1);
    if (e.status === 401) {
      if (SESSION_GONE_401.has(word)) return "Your sign-in has expired. Sign in again.";
      // the sign-in screens: the text stays as it was (it says no more about whether the email exists)
      return "Wrong email or master password.";
    }
    if (e.status === 429) return "Too many attempts. Wait 15 minutes and try again.";
    if (e.status === 403) {
      const line = WORD_403[word];
      if (line) return line;
      if (word.startsWith("only ")) return "Only the owner or the admin can do this.";
      if (word.startsWith("approval ")) return "The approval has expired or does not match. Ask for a new approval.";
      return "This action is not allowed.";
    }
    if (e.status === 409) {
      if (word === "account already exists") return "An account with this email already exists.";
      if (word === "passkey already registered" || word === "security key already registered") return "This passkey is already registered.";
      if (CHANGED_409.has(word)) return "This was changed somewhere else first. Open it again and try again.";
      return "This cannot be done in the current state. Open it again and check.";
    }
    return `Server error (${e.status}).`;
  }
  // #3360 (B-4): the request never reached the server (Chrome / Firefox / Safari words)
  if (e instanceof TypeError && /^(Failed to fetch|NetworkError when attempting to fetch resource\.?|Load failed)$/.test(e.message)) {
    return "Cannot reach the server. Check your connection and try again.";
  }
  return undefined;
}

/** The error word of a server refusal ("403 read-only member" → "read-only member"). */
const wordOf = (e: ApiError) => e.message.slice(String(e.status).length + 1);

/**
 * #3363: Security → Connect an AI. The lines only this screen has, by the server's word
 * (apps/server/src/routes/service.ts); undefined for everything else, which explain() then says.
 * A 403 is "Wrong master password." only when the word is invalid credentials (WORD_403).
 */
export function explainAiConnect(e: unknown): string | undefined {
  if (!(e instanceof ApiError)) return undefined;
  const word = wordOf(e);
  if (e.status === 429 && word === "too many service accounts") return "Too many service accounts. Delete one on the Service accounts page first.";
  if (e.status === 409 && (word === "vault key changed" || word === "vault changed")) return "A vault's key changed meanwhile. Try again.";
  return undefined;
}

/** #3363: Security → AI agent access (remote MCP tokens, apps/server/src/routes/mcp-tokens.ts). */
export function explainMcpToken(e: unknown): string | undefined {
  if (e instanceof ApiError && e.status === 429 && wordOf(e) === "too many tokens") return "Too many tokens. Revoke one first.";
  return undefined;
}
