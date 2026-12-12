// ASVS V8.2.4 (#1483): a sensitive call from another country (cf-ipcountry) or browser (User-Agent) than the
// session signed in from asks for the master password again (src/http.ts stepUp); the same place and browser do not.
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { ApiError, CapClient } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();

const pw = "step-up test master password, long enough";

/** A client whose requests say they come from `where.country` with `where.ua`; change `where` to move it. */
async function account(tag: string, where: { country: string; ua: string }) {
  const email = `stepup-${tag}-${Date.now()}@example.test`;
  const c = new CapClient(baseUrl);
  c.fetch = (input, init = {}) => {
    const headers = new Headers(init.headers);
    headers.set("cf-ipcountry", where.country);
    headers.set("user-agent", where.ua);
    return globalThis.fetch(input, { ...init, headers });
  };
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

const statusOf = async (p: Promise<unknown>) => {
  try {
    await p;
    return "ok";
  } catch (e) {
    return e instanceof ApiError ? `${e.status} ${e.message.replace(/^\d+ /, "")}` : String(e);
  }
};

describe("step-up on a changed country or browser (ASVS V8.2.4)", () => {
  it("same country and browser: no question", async () => {
    const here = { country: "JP", ua: "step-up test browser 1" };
    const a = await account("same", here);
    const b = await account("same-b", { country: "JP", ua: "other" });
    let asked = 0;
    a.c.reauthPrompt = async () => (asked++, { email: a.email, password: pw });
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(), "read");
    expect(asked).toBe(0);
  });

  it("another country: 403 reauth required, a wrong password 403, the right one passes and the session moves", async () => {
    const where = { country: "JP", ua: "step-up test browser 2" };
    const a = await account("country", where);
    const b = await account("country-b", { country: "JP", ua: "other" });
    const vault = await a.c.createSharedVault();
    where.country = "US";
    // reading is not sensitive: no question
    expect(await statusOf(a.c.sync())).toBe("ok");
    // no prompt on this client: the 403 comes back as it is
    expect(await statusOf(a.c.addVaultMember(vault, await b.c.myContactCode(), "write"))).toBe("403 reauth required");
    a.c.reauthPrompt = async () => ({ email: a.email, password: "not the master password at all" });
    expect(await statusOf(a.c.addVaultMember(vault, await b.c.myContactCode(), "write"))).toBe("403 invalid credentials");
    let asked = 0;
    a.c.reauthPrompt = async () => (asked++, { email: a.email, password: pw });
    expect(await statusOf(a.c.addVaultMember(vault, await b.c.myContactCode(), "write"))).toBe("ok");
    expect(asked).toBe(1);
    // the session is now at US: the next sensitive call from there is not asked again
    expect(await statusOf(a.c.setVaultMemberRole(vault, b.c.accountId, "read"))).toBe("ok");
    expect(asked).toBe(1);
    // a raw call without the header from yet another country is refused
    where.country = "DE";
    a.c.reauthPrompt = null;
    expect(await statusOf(a.c.setVaultMemberRole(vault, b.c.accountId, "write"))).toBe("403 reauth required");
  });

  it("another browser in the same country is asked too", async () => {
    const where = { country: "JP", ua: "step-up test browser 3" };
    const a = await account("ua", where);
    const b = await account("ua-b", { country: "JP", ua: "other" });
    const vault = await a.c.createSharedVault();
    where.ua = "a different browser";
    expect(await statusOf(a.c.addVaultMember(vault, await b.c.myContactCode(), "read"))).toBe("403 reauth required");
  });
});
