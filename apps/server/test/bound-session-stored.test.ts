// Sessions bound to the device for the command line and the local MCP (監査 T-59, #1385).
// `cap login` makes a storable session key, keeps its private half in the OS credential store next to the
// token (securestore.ts, proof.ts sessionKeyToStore) and every later command signs with it. A token copied
// to another home without that key gets 401.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, type ItemBody, newId } from "@cap/core";
import { newSessionKey, sessionKeyFromStore, sessionKeyToStore } from "@cap/core/proof";
import { capStore, memoryBackend } from "@cap/core/securestore";

const baseUrl = inject("baseUrl");
spreadIps();

const pw = "stored bound session test master password, long enough";
const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
const home = () => {
  const d = mkdtempSync(join(tmpdir(), "cap-home-"));
  dirs.push(d);
  return capStore({ dir: join(d, ".cap"), backend: memoryBackend() });
};

/** What `cap` does: bindSessions + storableSessionKeys, and the kept key loaded back for a saved token. */
async function cliClient(token?: string, proof?: string): Promise<CapClient> {
  const c = new CapClient(baseUrl, token);
  c.bindSessions = true;
  c.storableSessionKeys = true;
  if (token && proof) c.sessionKey = await sessionKeyFromStore(proof);
  return c;
}

async function loginAndSave(store: ReturnType<typeof home>) {
  const email = `stored-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
  const a = await cliClient();
  await a.register(email, pw);
  await a.login(email, pw);
  expect(a.sessionKey).not.toBeNull();
  const proof = await sessionKeyToStore(a.sessionKey!);
  store.save({ server: baseUrl, email, token: a.token!, proof });
  a.lock();
  return { email };
}

describe("bound session kept in the OS credential store (CLI / local MCP)", () => {
  it("the next command signs with the stored key: unlock, write and sync go through", async () => {
    const store = home();
    const { email } = await loginAndSave(store);
    const saved = store.load()!;
    expect(saved.proof).toBeTruthy();
    const c = await cliClient(saved.token, saved.proof);
    expect(c.sessionKey!.privateKey.extractable).toBe(false);
    await c.unlock(email, pw);
    await c.putItem(newId(), 0, { title: "from the command line" } satisfies ItemBody);
    expect((await c.sync()).items.filter((i) => !i.deleted)).toHaveLength(1);
    await expect(c.listSessions()).resolves.toBeTruthy();
  });

  it("only the token copied to another home gets 401 (no key, or a key made there)", async () => {
    const store = home();
    const { email } = await loginAndSave(store);
    const saved = store.load()!;
    // another home: the token without the key
    const other = home();
    other.save({ server: saved.server, email, token: saved.token });
    expect(other.load()!.proof).toBeUndefined();
    const bare = await cliClient(other.load()!.token, other.load()!.proof);
    await expect(bare.listSessions()).rejects.toMatchObject({ status: 401 });
    // another home that made a key of its own
    const own = await newSessionKey();
    const forged = await cliClient(saved.token);
    forged.sessionKey = own.keys;
    await expect(forged.listSessions()).rejects.toMatchObject({ status: 401 });
    // the home with the key still works
    const ok = await cliClient(saved.token, saved.proof);
    await expect(ok.listSessions()).resolves.toBeTruthy();
  });

  it("logout removes the key with the token; a malformed stored key reads as none", async () => {
    const store = home();
    await loginAndSave(store);
    store.remove();
    expect(store.load()).toBeNull();
    expect(await sessionKeyFromStore("not json")).toBeNull();
    expect(await sessionKeyFromStore(JSON.stringify({ kty: "EC", crv: "P-256", x: "a", y: "b", d: "c" }))).toBeNull();
  });
});
