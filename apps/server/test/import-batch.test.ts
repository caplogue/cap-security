// #2321: a big import goes through POST /api/items/batch (100 at a time) with one signed manifest per batch,
// so 1,500 items take a few dozen requests; what went in before a stop stays listed and verified.
import { describe, expect, inject, it } from "vitest";
import { CapClient, memoryManifestSeqs, newId, readImport } from "@cap/core";
import { toB64url } from "@cap/core/encoding";
import { spreadIps } from "./ip.ts";

const baseUrl = inject("baseUrl");
spreadIps();
const pw = "import batch test master password, long enough";

const enc = (s: string) => new TextEncoder().encode(s);
function bitwardenCsv(n: number): string {
  let out = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n";
  for (let i = 0; i < n; i++) out += `,,login,Site ${i},,,,https://s${i}.example.com,user${i}@example.test,pw-${i}-${newId()},\n`;
  return out;
}

async function fresh(): Promise<{ c: CapClient; email: string }> {
  const email = `import-batch-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  c.manifestSeqs = memoryManifestSeqs();
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

describe("big import (#2321)", () => {
  it("1,500 Bitwarden CSV rows: batched requests, every item listed, progress n / all, verified on a second device", async () => {
    const { c, email } = await fresh();
    const r = await readImport(enc(bitwardenCsv(1500)));
    expect(r.items).toHaveLength(1500);
    const calls: string[] = [];
    const orig = c.fetch;
    c.fetch = (u, init) => {
      calls.push(`${init?.method ?? "GET"} ${new URL(String(u)).pathname}`);
      return orig(u, init);
    };
    const seen: [number, number][] = [];
    const t0 = Date.now();
    const n = await c.importWithDuplicates(r.items, "keep", undefined, (d, all) => seen.push([d, all]));
    const ms = Date.now() - t0;
    c.fetch = orig;
    expect(n).toEqual({ added: 1500, replaced: 0, duplicates: 0 });
    // 3 first (the page estimates the time left from it), then 100 at a time: 3 + 14×100 + 97
    expect(calls.filter((x) => x === "POST /api/items/batch")).toHaveLength(16);
    expect(calls.filter((x) => x.startsWith("PUT /api/items/"))).toHaveLength(0);
    expect(calls.filter((x) => x === "PUT /api/manifest")).toHaveLength(16);
    expect(seen[0]).toEqual([0, 1500]);
    expect(seen.at(-1)).toEqual([1500, 1500]);
    expect(seen).toHaveLength(17);
    expect(seen[1]).toEqual([3, 1500]);
    expect(ms).toBeLessThan(5 * 60_000);
    console.log(`imported 1500 in ${ms} ms`);

    const b = new CapClient(baseUrl);
    b.manifestSeqs = memoryManifestSeqs();
    await b.login(email, pw);
    const live = (await b.sync()).items.filter((i) => !i.deleted);
    expect(live).toHaveLength(1500);
    expect(new Set(live.map((i) => (i.body as { title: string }).title)).size).toBe(1500);
  });

  it("stopped part way (a closed tab): the batches already in are listed and the manifest checks", async () => {
    const { c, email } = await fresh();
    const r = await readImport(enc(bitwardenCsv(250)));
    let posts = 0;
    const orig = c.fetch;
    c.fetch = async (u, init) => {
      if (new URL(String(u)).pathname === "/api/items/batch" && ++posts === 3) throw new Error("tab closed");
      return orig(u, init);
    };
    await expect(c.importWithDuplicates(r.items, "keep")).rejects.toThrow("tab closed");
    const b = new CapClient(baseUrl);
    b.manifestSeqs = memoryManifestSeqs();
    await b.login(email, pw);
    expect((await b.sync()).items.filter((i) => !i.deleted)).toHaveLength(103); // the first two batches: 3 + 100
  });

  it("the endpoint checks its input", async () => {
    const { c } = await fresh();
    const post = (body: unknown, q = "") =>
      fetch(`${baseUrl}/api/items/batch?vault=${c.accountId}${q}`, {
        method: "POST",
        headers: { authorization: `Bearer ${c.token}`, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    const blob = (n: number) => toB64url(Uint8Array.from({ length: n }, (_, i) => (i === 0 ? 1 : i & 255)));
    const item = () => ({ id: newId(), wrapped_ik: blob(60), body: blob(150) });
    expect((await post({ items: [] })).status).toBe(400);
    expect((await post({ items: Array.from({ length: 101 }, item) })).status).toBe(400);
    const one = item();
    expect((await post({ items: [one, { ...one }] })).status).toBe(400);
    expect((await post({ items: [{ ...item(), id: "../x" }] })).status).toBe(400);
    // a key generation that is not the vault's: nothing goes in, 409 like PUT
    const kg = await post({ items: [item()] }, "&key_gen=7");
    expect(kg.status).toBe(409);
    // an id already taken comes back with seq null, the others go in
    const ok = (await (await post({ items: [one] })).json()) as { items: { id: string; seq: number | null }[] };
    expect(ok.items[0]!.seq).toBeGreaterThan(0);
    const again = (await (await post({ items: [one, item()] })).json()) as { items: { id: string; seq: number | null }[] };
    expect(again.items[0]!.seq).toBeNull();
    expect(again.items[1]!.seq).toBe(ok.items[0]!.seq! + 1);
  });
});
