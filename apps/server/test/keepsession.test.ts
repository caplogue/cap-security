// Keeping an unlocked session across a page reload (web vault, apps/web/src/ui/keepopen.ts):
// CapClient.exportSession() / restoreSession() carry the token and keys, and a restored
// client reads and writes the personal and shared vaults like the one that unlocked.
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, type ItemBody, newId } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();

const pw = "keep session test master password, long enough";

describe("kept session", () => {
  it("a restored client opens every vault and writes, with the same session token", async () => {
    const email = `keep-${Date.now()}@example.test`;
    const a = new CapClient(baseUrl);
    await a.register(email, pw);
    await a.login(email, pw);
    await a.putItem(newId(), 0, { title: "Personal one", password: "p1" } satisfies ItemBody);
    const shared = await a.createSharedVault();
    await a.putItem(newId(), 0, { title: "Shared one", password: "s1" } satisfies ItemBody, shared);
    await a.sync();

    const kept = a.exportSession()!;
    expect(kept).toMatchObject({ v: 1, origin: a.baseUrl, token: a.token, accountId: a.accountId });
    // what is written out is JSON (the web vault seals it as text)
    const json = JSON.parse(JSON.stringify(kept));

    a.lock(); // the old page's memory is wiped on pagehide
    expect(a.exportSession()).toBeNull();

    const b = new CapClient(baseUrl);
    expect(b.restoreSession(json)).toBe(true);
    expect(b.accountId).toBe(json.accountId);
    const titles = (await b.sync()).items.filter((i) => !i.deleted).map((i) => i.body?.title).sort();
    expect(titles).toEqual(["Personal one", "Shared one"]);
    await b.putItem(newId(), 0, { title: "After reload" } satisfies ItemBody, shared);
    await b.putItem(newId(), 0, { title: "After reload personal" } satisfies ItemBody);
    expect((await b.sync()).items.filter((i) => !i.deleted)).toHaveLength(4);
  });

  it("refuses a session for another server or a damaged one, and stays locked", async () => {
    const email = `keep2-${Date.now()}@example.test`;
    const a = new CapClient(baseUrl);
    await a.register(email, pw);
    await a.login(email, pw);
    const kept = a.exportSession()!;
    const b = new CapClient(baseUrl);
    expect(b.restoreSession({ ...kept, origin: "https://other.example" })).toBe(false);
    expect(b.restoreSession({ ...kept, v: 2 } as never)).toBe(false);
    expect(b.restoreSession({ ...kept, vaults: "x" } as never)).toBe(false);
    expect(b.accountId).toBeNull();
    expect(b.exportSession()).toBeNull();
  });

  it("a signed-out session cannot be reused after a restore", async () => {
    const email = `keep3-${Date.now()}@example.test`;
    const a = new CapClient(baseUrl);
    await a.register(email, pw);
    await a.login(email, pw);
    const kept = JSON.parse(JSON.stringify(a.exportSession()));
    await a.logout();
    const b = new CapClient(baseUrl);
    expect(b.restoreSession(kept)).toBe(true);
    await expect(b.sync()).rejects.toMatchObject({ status: 401 });
  });
});
