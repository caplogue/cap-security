// TOTP (two-step codes) against the real Worker: an account stores and uses it,
// and the secret never appears in a request, in the Worker's log or in the database.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, inject, it } from "vitest";
import { CapClient, newId, totpCode } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const pw = "totp test master password, long enough";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const secret = () => Array.from(crypto.getRandomValues(new Uint8Array(20)), (x) => B32[x & 31]).join("");

function filesUnder(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? filesUnder(p) : [p];
  });
}

async function account(url: string) {
  const c = new CapClient(url);
  const email = `totp-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  await c.register(email, pw);
  await c.login(email, pw);
  return c;
}

describe("TOTP", () => {
  it("an account stores and reads it", async () => {
    const c = await account(inject("baseUrl"));
    const s = secret();
    const id = newId();
    await c.putItem(id, 0, { title: "2FA on free", totp: `otpauth://totp/x?secret=${s}` });
    const got = (await c.sync()).items.find((i) => i.id === id)!;
    expect(got.body!.totp).toBe(`otpauth://totp/x?secret=${s}`);
    expect((await totpCode(String(got.body!.totp))).code).toMatch(/^\d{6}$/);
  });

  it("the secret is never in a request, the Worker log or the database", async () => {
    const c = await account(inject("baseUrl"));
    const s = secret();
    const sent: string[] = [];
    const real = globalThis.fetch;
    globalThis.fetch = (input: RequestInfo | URL, init: RequestInit = {}) => {
      sent.push(`${String(input)} ${typeof init.body === "string" ? init.body : ""}`);
      return real(input, init);
    };
    try {
      const id = newId();
      await c.putItem(id, 0, { title: "With TOTP", totp: `otpauth://totp/Example:me?secret=${s}&issuer=Example` });
      await c.sync();
    } finally {
      globalThis.fetch = real;
    }
    expect(sent.join("\n")).not.toContain(s);
    await new Promise((r) => setTimeout(r, 500));
    const log = readFileSync(inject("baseLog"), "utf8");
    expect(log).toContain("/api/items/");
    expect(log).not.toContain(s);
    const db = filesUnder(inject("persist")).map((f) => readFileSync(f).toString("latin1")).join("\n");
    expect(db).not.toContain(s);
  });
});
