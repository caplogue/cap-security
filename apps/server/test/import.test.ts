// Import from other password managers against the real Worker: the file is
// parsed on the client, duplicates follow the chosen mode, and the secret
// values never appear in a request, in the Worker's log or in the database.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, inject, it } from "vitest";
import { CapClient, newId, readImport } from "@cap/core";
import { spreadIps } from "./ip.ts";

const baseUrl = inject("baseUrl");
const persist = inject("persist");
const baseLog = inject("baseLog");
spreadIps();
const pw = "import test master password, long enough";

function filesUnder(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? filesUnder(p) : [p];
  });
}

describe("import from other password managers", () => {
  it("Bitwarden CSV and Chrome CSV import encrypted, with skip / replace / keep for duplicates", async () => {
    const email = `import-${Date.now()}@example.test`;
    const c = new CapClient(baseUrl);
    await c.register(email, pw);
    await c.login(email, pw);
    const oldSecret = `old-${newId()}`;
    await c.putItem(newId(), 0, { title: "Already here", url: "https://dup.example.com", username: "me", password: oldSecret });

    const s1 = `bw-secret-${newId()}`;
    const s2 = `chrome-secret-${newId()}`;
    const sUser = `user-${newId()}@example.test`;
    const bw =
      "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" +
      `,,login,Imported title ${s1.slice(-6)},,,,https://site.example.com,${sUser},${s1},\n` +
      `,,login,Dup,,,,https://www.dup.example.com/,ME,${s2},\n` +
      ",,identity,Someone,,,,,,,\n";

    const sent: string[] = [];
    const real = globalThis.fetch;
    globalThis.fetch = (input: RequestInfo | URL, init: RequestInit = {}) => {
      sent.push(`${String(input)} ${typeof init.body === "string" ? init.body : ""}`);
      return real(input, init);
    };
    try {
      const r = await readImport(new TextEncoder().encode(bw));
      expect(r.source).toBe("bitwarden-csv");
      expect(r.skipped).toHaveLength(1);

      // skip: the duplicate stays as it was
      expect(await c.importWithDuplicates(r.items, "skip")).toEqual({ added: 1, replaced: 0, duplicates: 1 });
      let live = (await c.sync()).items.filter((i) => !i.deleted);
      expect(live.map((i) => i.body!.password).sort()).toEqual([oldSecret, s1].sort());

      // replace: the duplicate is overwritten in place (same item id)
      const dupId = live.find((i) => i.body!.title === "Already here")!.id;
      const chrome = await readImport(`name,url,username,password,note\nDup,https://dup.example.com,me,${s2},\n`);
      expect(await c.importWithDuplicates(chrome.items, "replace")).toEqual({ added: 0, replaced: 1, duplicates: 0 });
      live = (await c.sync()).items.filter((i) => !i.deleted);
      expect(live.find((i) => i.id === dupId)!.body!.password).toBe(s2);
      expect(live).toHaveLength(2);

      // keep: both
      expect(await c.importWithDuplicates(chrome.items, "keep")).toEqual({ added: 1, replaced: 0, duplicates: 0 });
      expect((await c.sync()).items.filter((i) => !i.deleted)).toHaveLength(3);
    } finally {
      globalThis.fetch = real;
    }

    const all = sent.join("\n");
    for (const v of [s1, s2, sUser, "Imported title"]) expect(all).not.toContain(v);
    // give the Worker a moment to flush its log, then check it and the local D1 files
    await new Promise((r) => setTimeout(r, 500));
    const log = readFileSync(baseLog, "utf8");
    expect(log).toContain("/api/items/"); // the log is really being captured
    for (const v of [s1, s2, sUser]) expect(log).not.toContain(v);
    const db = filesUnder(persist).map((f) => readFileSync(f).toString("latin1")).join("\n");
    for (const v of [s1, s2, sUser]) expect(db).not.toContain(v);
  });
});
