// #1759 (audit T-60, docs/PQ_SHARING.md §4 task 3): the server side of the X-Wing keys.
// The v2 key pair is stored once (409 afterwards), a v2 contact code's hash fetches the
// key only when it matches, and v2 seals (~1,580 chars) pass the seal shape check,
// including a rotation body for the largest vault (50 members).
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import {
  CapClient,
  VAULT_LABEL_V2,
  contactKeyHash,
  fromB64url,
  generateAccountKeyPair,
  newVaultKey,
  sealVaultKey,
  sealVaultKeyV2,
  sealVersion,
  toB64url,
  wrapPrivateKeyV2,
  xwingKeyPair,
} from "@cap/core";
import { contactKeyHashOf } from "../src/routes/members.ts";
import { isPublicKeyV2, isSealed, SEALED_MAX } from "../src/routes/vaults.ts";

const baseUrl = inject("baseUrl");
spreadIps();

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const api = (token: string, method: string, path: string, body?: unknown) =>
  fetch(baseUrl + path, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

const pw = "keys v2 test master password, long enough";

/** An account as it was before #1761: the device made only the v1 pair (the v2 pair is cleared here). */
async function account(tag: string) {
  const email = `kv2-${tag}-${Date.now()}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  sql(`UPDATE account SET public_key_v2 = NULL, wrapped_private_key_v2 = NULL WHERE id = '${c.accountId}'`);
  return { c, email };
}

/** Makes an X-Wing pair and uploads it as the account's v2 keys (as the device will at unlock, task 4). */
async function putV2(c: CapClient) {
  const kp = xwingKeyPair();
  const body = { public_key_v2: toB64url(kp.publicKey), wrapped_private_key_v2: await wrapPrivateKeyV2(newVaultKey(), kp.seed, c.accountId!) };
  return { kp, body, res: await api(c.token!, "PUT", "/api/account/keys/v2", body) };
}

describe("seal and key shapes (unit)", () => {
  it("accepts v1 and v2 seals, refuses malformed ones", async () => {
    const svk = newVaultKey();
    const v1 = await sealVaultKey((await generateAccountKeyPair()).publicKey, svk, "vault-id-0000000000", "member-id-00000000");
    const kp = xwingKeyPair();
    const v2 = await sealVaultKeyV2(kp.publicKey, svk, "vault-id-0000000000", "member-id-00000000");
    expect(sealVersion(v2)).toBe(2);
    expect(v2.length).toBeLessThanOrEqual(SEALED_MAX);
    expect(v2.length).toBeGreaterThan(1500);
    expect(isSealed(v2)).toBe(true);
    expect(sealVersion(v1)).toBe(1);
    expect(isSealed(v1)).toBe(true);
    expect(isSealed(`${"A".repeat(43)}.${"B".repeat(82)}`)).toBe(true);
    // a v2 seal with a ciphertext of the wrong length, an empty wrap, or too long a wrap
    expect(isSealed(`x2.${v2.slice(4)}`)).toBe(false);
    expect(isSealed(v2.slice(0, v2.lastIndexOf(".") + 1))).toBe(false);
    expect(isSealed(`${v2}${"A".repeat(200)}`)).toBe(false);
    expect(isSealed(`x3.${v2.slice(3)}`)).toBe(false);
    expect(isSealed(`${"A".repeat(43)}.${"B".repeat(300)}`)).toBe(false);
  });

  it("checks the X-Wing public key is exactly 1,216 bytes, and hashes it as core does", async () => {
    const pk = xwingKeyPair().publicKey;
    const b = toB64url(pk);
    expect(b).toHaveLength(1622);
    expect(isPublicKeyV2(b)).toBe(true);
    expect(isPublicKeyV2(b.slice(1))).toBe(false);
    expect(isPublicKeyV2(toB64url(pk.slice(0, 1215)))).toBe(false);
    expect(isPublicKeyV2(toB64url(new Uint8Array(32)))).toBe(false);
    // stray bits in the last character: same bytes, not the canonical text
    const last = b.at(-1)!;
    const alt = "AQgw".includes(last) ? String.fromCharCode(last.charCodeAt(0) + 1) : last;
    if (alt !== last) expect(isPublicKeyV2(b.slice(0, -1) + alt)).toBe(false);
    expect(await contactKeyHashOf(b)).toBe(toB64url(await contactKeyHash(pk)));
    expect(VAULT_LABEL_V2.contact).toBe("cap/v2/contact|");
  });
});

describe("account keys v2 (T-60 task 3)", () => {
  it("stores the X-Wing pair once: 201, then 409; bad shapes are 400", async () => {
    const { c } = await account("once");
    const id = c.accountId!;
    // shapes
    const bad = xwingKeyPair();
    const wrapped = await wrapPrivateKeyV2(newVaultKey(), bad.seed, id);
    for (const body of [
      {},
      { public_key_v2: toB64url(bad.publicKey) },
      { public_key_v2: toB64url(bad.publicKey.slice(0, 1184)), wrapped_private_key_v2: wrapped },
      { public_key_v2: toB64url(new Uint8Array(32)), wrapped_private_key_v2: wrapped },
      { public_key_v2: toB64url(bad.publicKey), wrapped_private_key_v2: "not a blob" },
      { public_key_v2: toB64url(bad.publicKey), wrapped_private_key_v2: toB64url(new Uint8Array(400).fill(1)) },
    ]) {
      expect((await api(c.token!, "PUT", "/api/account/keys/v2", body)).status).toBe(400);
    }
    expect(sql(`SELECT public_key_v2, wrapped_private_key_v2 FROM account WHERE id = '${id}'`)).toEqual([{ public_key_v2: null, wrapped_private_key_v2: null }]);

    const first = await putV2(c);
    expect(first.res.status).toBe(201);
    const [row] = sql<{ public_key_v2: string; wrapped_private_key_v2: string }>(
      `SELECT public_key_v2, wrapped_private_key_v2 FROM account WHERE id = '${id}'`,
    );
    expect(fromB64url(row!.public_key_v2)).toHaveLength(1216);
    expect(row).toEqual(first.body);

    // a session token cannot replace it
    const second = await putV2(c);
    expect(second.res.status).toBe(409);
    expect(sql(`SELECT public_key_v2 FROM account WHERE id = '${id}'`)).toEqual([{ public_key_v2: first.body.public_key_v2 }]);

    // the device reads both pairs back with its vaults
    const v = (await (await api(c.token!, "GET", "/api/vaults")).json()) as Record<string, unknown>;
    expect(v.public_key_v2).toBe(first.body.public_key_v2);
    expect(v.wrapped_private_key_v2).toBe(first.body.wrapped_private_key_v2);
    expect(typeof v.public_key).toBe("string");
  });

  it("refuses the v2 pair before the v1 pair exists", async () => {
    const { c } = await account("nov1");
    sql(`UPDATE account SET public_key = NULL, wrapped_private_key = NULL WHERE id = '${c.accountId}'`);
    const r = await putV2(c);
    expect(r.res.status).toBe(409);
    expect(((await r.res.json()) as { error: string }).error).toMatch(/key pair first/);
  });
});

describe("contact lookup by key hash (v2 contact code)", () => {
  it("answers only with the key the hash commits to; anything else is 404", async () => {
    const a = await account("look");
    const b = await account("them");
    const tok = a.c.token!;
    const bid = b.c.accountId!;

    // no v2 key yet: 404 even for a well-formed hash
    expect((await api(tok, "GET", `/api/contacts/${bid}?key_hash=${"A".repeat(43)}`)).status).toBe(404);

    const { kp } = await putV2(b.c);
    const hash = toB64url(await contactKeyHash(kp.publicKey));
    const ok = await api(tok, "GET", `/api/contacts/${bid}?key_hash=${hash}`);
    expect(ok.status).toBe(200);
    const body = (await ok.json()) as { account_id: string; email: string; public_key_v2: string; public_key: string };
    expect(body).toMatchObject({ account_id: bid, email: b.email, public_key_v2: toB64url(kp.publicKey) });
    expect(fromB64url(body.public_key)).toHaveLength(32);

    // another key's hash, the hash of the v1 key, the hash for another account: 404
    const other = toB64url(await contactKeyHash(xwingKeyPair().publicKey));
    expect((await api(tok, "GET", `/api/contacts/${bid}?key_hash=${other}`)).status).toBe(404);
    expect((await api(tok, "GET", `/api/contacts/${a.c.accountId}?key_hash=${hash}`)).status).toBe(404);
    const flip = (hash[0] === "A" ? "B" : "A") + hash.slice(1);
    expect((await api(tok, "GET", `/api/contacts/${bid}?key_hash=${flip}`)).status).toBe(404);

    // shapes: too short, both parameters, neither
    expect((await api(tok, "GET", `/api/contacts/${bid}?key_hash=${hash.slice(1)}`)).status).toBe(400);
    expect((await api(tok, "GET", `/api/contacts/${bid}?key_hash=${hash}&public_key=${body.public_key}`)).status).toBe(400);
    expect((await api(tok, "GET", `/api/contacts/${bid}`)).status).toBe(400);

    // v1 lookup unchanged
    expect((await api(tok, "GET", `/api/contacts/${bid}?public_key=${body.public_key}`)).status).toBe(200);

    // the member list carries the v2 key too (the device compares it with the roster pin)
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "read", { how: "code+voice" });
    const m = (await (await api(tok, "GET", `/api/vaults/${vault}/members`)).json()) as { members: { account_id: string; public_key_v2: string | null }[] };
    expect(m.members.find((x) => x.account_id === bid)!.public_key_v2).toBe(toB64url(kp.publicKey));
    expect(m.members.find((x) => x.account_id === a.c.accountId)!.public_key_v2).toBeNull();
  });
});

describe("v2 seals through the vault routes", () => {
  it("a member is added with a v2 seal, and a rotation with v2 seals goes through", async () => {
    const a = await account("rot-a");
    const b = await account("rot-b");
    const x = await account("rot-x");
    const kb = (await putV2(b.c)).kp;
    const vault = await a.c.createSharedVault();
    const list = async () => ((await (await api(a.c.token!, "GET", `/api/vaults/${vault}/members`)).json()) as { key_gen: number; members: { account_id: string; public_key: string }[] });
    const gen = (await list()).key_gen;
    const svk = newVaultKey();

    // X joins with a v1 seal, then B with the SVK sealed to its X-Wing key (X first: once the owner and B
    // both hold v2 seals the vault is v1-off and a v1 seal for a person is refused — #1765, test/v1-off.test.ts)
    const pubOf = (id: string) => sql<{ public_key: string }>(`SELECT public_key FROM account WHERE id = '${id}'`)[0]!.public_key;
    const xPub = pubOf(x.c.accountId!);
    const sealedX = await sealVaultKey(fromB64url(xPub), svk, vault, x.c.accountId!);
    expect((await api(a.c.token!, "POST", `/api/vaults/${vault}/members`, { account_id: x.c.accountId, public_key: xPub, role: "read", wrapped_vault_key: sealedX, key_gen: gen })).status).toBe(201);
    const sealedB = await sealVaultKeyV2(kb.publicKey, svk, vault, b.c.accountId!);
    const bPub = pubOf(b.c.accountId!);
    const addB = await api(a.c.token!, "POST", `/api/vaults/${vault}/members`, { account_id: b.c.accountId, public_key: bPub, role: "write", wrapped_vault_key: sealedB, key_gen: gen });
    expect(addB.status).toBe(201);
    expect(sql(`SELECT wrapped_vault_key FROM vault_member WHERE vault_id = '${vault}' AND account_id = '${b.c.accountId}'`)).toEqual([{ wrapped_vault_key: sealedB }]);

    // a seal of the v2 shape with a broken ciphertext length is refused
    const broken = `x2.${sealedB.slice(5)}`;
    const y = await account("rot-y");
    const yPub = pubOf(y.c.accountId!);
    expect((await api(a.c.token!, "POST", `/api/vaults/${vault}/members`, { account_id: y.c.accountId, public_key: yPub, role: "read", wrapped_vault_key: broken, key_gen: gen })).status).toBe(400);

    // remove X: the new SVK goes to A (v1, its own key) and B (v2) — the server stores both shapes
    const svk2 = newVaultKey();
    const aPub = pubOf(a.c.accountId!);
    const members = {
      [a.c.accountId!]: await sealVaultKey(fromB64url(aPub), svk2, vault, a.c.accountId!),
      [b.c.accountId!]: await sealVaultKeyV2(kb.publicKey, svk2, vault, b.c.accountId!),
    };
    const del = await api(a.c.token!, "DELETE", `/api/vaults/${vault}/members/${x.c.accountId}`, { key_gen: gen, members, items: [] });
    expect(del.status).toBe(200);
    const rows = sql<{ account_id: string; wrapped_vault_key: string }>(`SELECT account_id, wrapped_vault_key FROM vault_member WHERE vault_id = '${vault}' ORDER BY account_id`);
    expect(Object.fromEntries(rows.map((r) => [r.account_id, r.wrapped_vault_key]))).toEqual(members);
  });

  it("a rotation body for 50 members, all v2, passes the shape and size checks", async () => {
    const a = await account("fifty");
    const vault = await a.c.createSharedVault();
    const kp = xwingKeyPair();
    const svk = newVaultKey();
    const seal = await sealVaultKeyV2(kp.publicKey, svk, vault, "member-id-00000000");
    const members: Record<string, string> = {};
    for (let i = 0; i < 50; i++) members[`member${String(i).padStart(12, "0")}xx`] = seal;
    const body = { key_gen: 0, members, items: [] };
    expect(JSON.stringify(body).length).toBeGreaterThan(50 * 1500);
    // a well-formed body that does not match the vault as it is now: 409 (vault changed), not 400 or 413
    const r = await api(a.c.token!, "DELETE", `/api/vaults/${vault}/members/${"z".repeat(20)}`, body);
    expect(r.status).toBe(409);
    // 51 members is over the limit: 400
    members[`member${"9".repeat(12)}xx`] = seal;
    expect((await api(a.c.token!, "DELETE", `/api/vaults/${vault}/members/${"z".repeat(20)}`, body)).status).toBe(400);
  });
});
