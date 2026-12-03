// Export and import against the real Worker: master password asked again,
// every vault exported, the encrypted file imports into another account, and
// no request carries an item in clear.
import { describe, expect, inject, it } from "vitest";
import { CapClient, buildExport, newId, readExport } from "@cap/core";
import { spreadIps } from "./ip.ts";

const baseUrl = inject("baseUrl");
spreadIps();
const pw = "export test master password, long enough";

async function account(tag: string) {
  const email = `export-${tag}-${Date.now()}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

describe("export and import", () => {
  it("needs the master password again, covers every vault, round-trips into another account, sends nothing in clear", async () => {
    const a = await account("a");
    const secret = `secret-${newId()}`;
    await a.c.putItem(newId(), 0, { title: "Personal login", username: "me@example.com", password: secret, url: "https://example.com" });
    const shared = await a.c.createSharedVault();
    await a.c.putItem(newId(), 0, { title: "Shared login", password: "shared-pass" }, shared);
    const gone = newId();
    await a.c.putItem(gone, 0, { title: "Deleted" });
    await a.c.deleteItem(gone, 1);

    // record every request body from here on
    const sent: string[] = [];
    const real = globalThis.fetch;
    globalThis.fetch = (input: RequestInfo | URL, init: RequestInit = {}) => {
      sent.push(`${String(input)} ${typeof init.body === "string" ? init.body : ""}`);
      return real(input, init);
    };
    try {
      await expect(a.c.exportItems(a.email, "not the master password")).rejects.toThrow("wrong master password");
      const items = await a.c.exportItems(a.email, pw);
      expect(items.map((i) => [i.vault_id, i.body.title]).sort()).toEqual(
        [[a.c.accountId, "Personal login"], [shared, "Shared login"]].sort(),
      );
      const enc = await buildExport(items, "encrypted", "export file password, long");
      const csv = await buildExport(items, "csv");
      expect(csv.text).toContain(secret);
      expect(enc.text).not.toContain(secret);
      expect(sent.join("\n")).not.toContain(secret);
      expect(sent.join("\n")).not.toContain("Personal login");

      const b = await account("b");
      const back = await readExport(enc.text, "export file password, long");
      expect(await b.c.importItems(back)).toBe(2);
      const got = (await b.c.sync()).items.filter((i) => !i.deleted);
      expect(got.every((i) => i.vault_id === b.c.accountId)).toBe(true);
      expect(got.map((i) => i.body).sort((x, y) => x!.title.localeCompare(y!.title))).toEqual(
        items.map((i) => i.body).sort((x, y) => x.title.localeCompare(y.title)),
      );
      // the import upload is ciphertext only
      expect(sent.join("\n")).not.toContain(secret);
    } finally {
      globalThis.fetch = real;
    }
  });
});
