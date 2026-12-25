// #3371 (G-1, G-3): the popup says the server's reason, never "the instance answered 403"; the settings
// page asks the address before keeping it.
import { describe, expect, it } from "vitest";
import { ApiError, DeviceKeyRequired } from "@cap/core";
import { explain } from "../src/explain.ts";
import { checkInstance } from "../src/instance-check.ts";

describe("explain (#3371 G-1)", () => {
  const cases: [ApiError | Error, string][] = [
    [new ApiError(403, "read-only member"), "You can only read this vault. Ask its owner for permission to edit."],
    [new ApiError(403, "email not verified"), "Confirm your email address first. Use the link we mailed you."],
    [new ApiError(403, "account disabled"), "This account was turned off by your company. Ask your administrator."],
    [new ApiError(403, "something new"), "This action is not allowed."],
    [new ApiError(401, "invalid credentials"), "wrong email or master password"],
    [new ApiError(401, "session expired"), "Your sign-in has expired. Sign in again."],
    [new ApiError(409, "revision mismatch"), "the item changed elsewhere; reopen the popup"],
    [new ApiError(409, "vault changed"), "This was changed somewhere else first. Open it again and try again."],
    [new ApiError(429, "too many attempts"), "Too many attempts. Wait 15 minutes and try again."],
    [new ApiError(500, "internal"), "Server error (500)."],
    [new ApiError(404, "aliases off"), "email aliases are not enabled on this instance"],
    [new TypeError("Failed to fetch"), "Cannot reach the server. Check your connection and try again."],
    [new DeviceKeyRequired(), "this account uses a device key: enter it below"],
  ];
  for (const [e, want] of cases) it(`${e.message} → ${want}`, () => expect(explain(e)).toBe(want));
  it("never says 'the instance answered'", () => {
    for (const s of [400, 401, 402, 403, 404, 405, 409, 410, 413, 422, 429, 500, 502, 503]) expect(explain(new ApiError(s, "x"))).not.toMatch(/instance answered/);
  });
});

describe("checkInstance (#3371 G-3)", () => {
  const answer = (status: number, body: string) => (async () => new Response(body, { status, headers: { "content-type": "application/json" } })) as unknown as typeof fetch;
  it("a CAP SECURITY server: nothing to say", async () => expect(await checkInstance("https://vault.example.test", answer(200, '{"ok":true,"version":"0.30.0"}'))).toBe(""));
  it("another site (HTML, 200): says so before saving", async () => expect(await checkInstance("https://example.test", answer(200, "<!doctype html>"))).toMatch(/No CAP SECURITY server answered/));
  it("404: says so", async () => expect(await checkInstance("https://example.test", answer(404, "{}"))).toMatch(/No CAP SECURITY server answered/));
  it("JSON without the health fields: says so", async () => expect(await checkInstance("https://example.test", answer(200, '{"ok":true}'))).toMatch(/No CAP SECURITY server answered/));
  it("no connection: says so", async () => {
    const f = (async () => {
      throw new TypeError("Failed to fetch");
    }) as unknown as typeof fetch;
    expect(await checkInstance("https://nowhere.test", f)).toMatch(/Cannot reach this address/);
  });
});
