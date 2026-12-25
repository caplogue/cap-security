// #3360: the screen's fallback lines say only what happened (apps/web/src/ui/dom.ts explain()).
import { describe, expect, it } from "vitest";
import { ApiError } from "@cap/core";
import { explainAiConnect, explainMcpToken, explainServer as explain } from "../src/ui/explain.ts";

const SIGNUP_CLOSED = "Creating accounts is turned off on this server.";
const EXISTS = "An account with this email already exists.";
const WRONG = "Wrong email or master password.";
const say = (status: number, word: string) => explain(new ApiError(status, word));

describe("explain: 403", () => {
  it("says the sign-up is closed only for signup is closed", () => {
    expect(say(403, "signup is closed")).toBe(SIGNUP_CLOSED);
    for (const w of ["read-only member", "forbidden", "forbidden origin", "invalid credentials", "second factor required", "approval expired", "approval already used", "only an owner can change members", "domain not available", "reauth required", "not allowed for a service account", "", "something new"]) {
      expect(say(403, w), w).not.toBe(SIGNUP_CLOSED);
    }
  });
  it("has a line per word and a plain fallback", () => {
    expect(say(403, "read-only member")).toMatch(/only read this vault/);
    expect(say(403, "invalid credentials")).toBe("Wrong master password.");
    expect(say(403, "only an owner can change members")).toBe("Only the owner or the admin can do this.");
    expect(say(403, "approval does not match this call")).toMatch(/approval/);
    expect(say(403, "forbidden")).toBe("This action is not allowed.");
    expect(say(403, "something new")).toBe("This action is not allowed.");
  });
  it("keeps the lines that were already there", () => {
    expect(say(403, "email not verified")).toMatch(/Confirm your email/);
    expect(say(403, "second factor setup required")).toMatch(/Set up a security key/);
    expect(say(403, "account disabled")).toMatch(/turned off by your company/);
    expect(say(403, "invalid invite")).toMatch(/invite code/);
  });
});

describe("explain: 409", () => {
  it("says the account exists only for account already exists", () => {
    expect(say(409, "account already exists")).toBe(EXISTS);
    for (const w of ["revision mismatch", "vault changed", "too many members", "alias already exists", "busy, try again", ""]) {
      expect(say(409, w), w).not.toBe(EXISTS);
    }
    expect(say(409, "revision mismatch")).toBe("This was changed somewhere else first. Open it again and try again.");
    expect(say(409, "vault changed")).toBe("This was changed somewhere else first. Open it again and try again.");
    expect(say(409, "too many members")).toBe("This cannot be done in the current state. Open it again and check.");
  });
});

describe("explain: 401", () => {
  it("sends an expired session back to sign-in", () => {
    for (const w of ["session expired", "unauthorized", "session not bound"]) expect(say(401, w), w).toBe("Your sign-in has expired. Sign in again.");
  });
  it("keeps the sign-in screen's line as it was", () => {
    expect(say(401, "invalid credentials")).toBe(WRONG);
    expect(say(401, "invalid second factor")).toBe(WRONG);
  });
});

describe("explain: no connection", () => {
  it("says the server cannot be reached", () => {
    for (const m of ["Failed to fetch", "NetworkError when attempting to fetch resource.", "Load failed"]) {
      expect(explain(new TypeError(m)), m).toBe("Cannot reach the server. Check your connection and try again.");
    }
  });
});

// #3363: Security → Connect an AI and the remote MCP tokens say "Wrong master password." only for invalid credentials
describe("explain: Connect an AI / remote MCP tokens (#3363)", () => {
  const WRONG_MASTER = "Wrong master password.";
  const ai = (status: number, word: string) => explainAiConnect(new ApiError(status, word)) ?? say(status, word);
  const mcp = (status: number, word: string) => explainMcpToken(new ApiError(status, word)) ?? say(status, word);
  it("403: wrong master password only for invalid credentials", () => {
    expect(ai(403, "invalid credentials")).toBe(WRONG_MASTER);
    expect(mcp(403, "invalid credentials")).toBe(WRONG_MASTER);
    for (const w of ["not allowed for a service account", "read-only member", "forbidden", "forbidden origin", "reauth required", "second factor required", "account disabled", "email not verified", "approval expired", "only an owner can change members", "", "something new"]) {
      expect(ai(403, w), w).not.toBe(WRONG_MASTER);
      expect(mcp(403, w), w).not.toBe(WRONG_MASTER);
    }
    expect(ai(403, "not allowed for a service account")).toBe("A service account cannot do this.");
    expect(mcp(403, "reauth required")).toBe("Enter your master password again to continue.");
  });
  it("429 and 409: this screen's own line only for its own word", () => {
    expect(ai(429, "too many service accounts")).toMatch(/Too many service accounts/);
    expect(ai(429, "too many requests")).toBe("Too many attempts. Wait 15 minutes and try again.");
    expect(ai(409, "vault key changed")).toBe("A vault's key changed meanwhile. Try again.");
    expect(ai(409, "id taken")).not.toMatch(/key changed/);
    expect(mcp(429, "too many tokens")).toBe("Too many tokens. Revoke one first.");
    expect(mcp(429, "too many requests")).toBe("Too many attempts. Wait 15 minutes and try again.");
  });
});
