// v1.1: the local MCP signed in with a service account token (CAP_SERVICE_TOKEN).
// No confirmation page for adding, changing and fill (the owner's grant is the approval), only the
// vaults given, writes only where the role is write, ai:never still invisible, every use audited.
// #4298: reveal is not available at all, and delete_item waits on the local page for the token.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { CapClient, type ItemBody, newId } from "@cap/core";
import { type CapMcp, createCapMcp } from "../src/server.ts";
import type { Session } from "../src/vault.ts";

const baseUrl = inject("baseUrl");
const email = `mcp-sa-${Date.now()}@example.test`;
const master = "a long master password for the service mcp test";
const DB_PW = "db-Secret-Password-7Hq2";
const NEVER_PW = "never-Secret-Password-3Lp9";

let owner: CapClient;
let team: string;
let ro: string;
let other: string;
let token: string;
let saId: string;
const ids = { db: newId(), ro: newId(), other: newId(), never: newId(), personal: newId() };
let capDir: string;
let cap: CapMcp;
let client: Client;
const clip: string[] = [];

const call = async (name: string, args: Record<string, unknown> = {}) => {
  const r = (await client.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean };
  return { text: r.content.map((c) => c.text).join("\n"), isError: r.isError === true };
};
/** The person's answer on the local confirmation page. */
function post(url: string, body: string) {
  const u = new URL(url);
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const r = request({ host: u.hostname, port: u.port, path: u.pathname, method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" } }, (res) => {
      let b = "";
      res.setEncoding("utf8");
      res.on("data", (c) => (b += c));
      res.on("end", () => resolve({ status: res.statusCode!, body: b }));
    });
    r.on("error", reject);
    r.end(body);
  });
}
const auditLines = () => readFileSync(join(capDir, "audit.log"), "utf8").trim().split("\n");
const titles = async (vaultId: string) =>
  (await owner.sync()).items.filter((i) => i.vault_id === vaultId && !i.deleted).map((i) => i.body?.title).sort();

beforeAll(async () => {
  owner = new CapClient(baseUrl);
  await owner.register(email, master);
  await owner.login(email, master);
  team = await owner.createSharedVault();
  ro = await owner.createSharedVault();
  other = await owner.createSharedVault();
  await owner.putItem(ids.db, 0, { title: "Prod DB", username: "app", password: DB_PW } satisfies ItemBody, team);
  await owner.putItem(ids.never, 0, { title: "Never for AI", password: NEVER_PW, ai: "never" } satisfies ItemBody, team);
  await owner.putItem(ids.ro, 0, { title: "Read only key", password: "ro-Secret-1234" } satisfies ItemBody, ro);
  await owner.putItem(ids.other, 0, { title: "Other vault" } satisfies ItemBody, other);
  await owner.putItem(ids.personal, 0, { title: "Personal" } satisfies ItemBody);
  const made = await owner.createServiceAccount("mcp", email, master, {
    vaults: [
      { vaultId: team, role: "write" },
      { vaultId: ro, role: "read" },
    ],
  });
  token = made.token;
  saId = made.id;

  capDir = mkdtempSync(join(tmpdir(), "cap-mcp-sa-"));
  const session: Session = { server: baseUrl, email: "service account", token: "", serviceToken: token };
  cap = createCapMcp({
    loadSession: () => session,
    capDir,
    clipboard: { write: async (t) => void clip.push(t) },
    clipboardClearMs: 50,
    log: () => {},
    // what a person could set does not help a service account (index.ts never passes it with CAP_SERVICE_TOKEN either)
    allowReveal: true,
    // no testOnlyConfirm: any confirmation page would leave the call pending and fail the test
  });
  const [a, b] = InMemoryTransport.createLinkedPair();
  client = new Client({ name: "test", version: "0" });
  await Promise.all([cap.server.connect(a), client.connect(b)]);
});

afterAll(async () => {
  await cap?.close();
  rmSync(capDir, { recursive: true, force: true });
});

describe("local MCP with a service account token", () => {
  it("opens by itself and shows only the vaults given, with their role", async () => {
    const s = JSON.parse((await call("status")).text);
    expect(s).toMatchObject({ service_account: true, unlocked: true });
    expect(s.vaults.map((v: { id: string; role: string }) => [v.id, v.role]).sort()).toEqual([[ro, "read"], [team, "write"]].sort());
    expect(await call("unlock")).toEqual({ text: "unlocked", isError: false });
  });

  it("#1818: the token opens X-Wing (v2) seals: every vault key it was given is sealed x2.", async () => {
    const sa = new CapClient(baseUrl);
    await sa.loginService(token);
    const v = (sa as unknown as { keys: { vaults: Map<string, { seal2?: boolean }>; seed2: Uint8Array | null } }).keys;
    expect(v.seed2).not.toBeNull();
    expect([...v.vaults.keys()].sort()).toEqual([ro, team].sort());
    expect([...v.vaults.values()].every((x) => x.seal2 === true)).toBe(true);
    sa.lock();
  });

  it("search sees the given vaults only and never ai:never", async () => {
    const r = await call("search");
    const got = JSON.parse(r.text).items.map((x: { title: string }) => x.title).sort();
    expect(got).toEqual(["Prod DB", "Read only key"]);
    expect(r.text).not.toContain(NEVER_PW);
    expect(r.text).not.toContain(DB_PW);
    expect(await call("get_meta", { id: `${other}/${ids.other}` })).toEqual({ text: "item not found", isError: true });
    expect(await call("get_meta", { id: `${team}/${ids.never}` })).toEqual({ text: "item not found", isError: true });
  });

  it("#4298: reveal is refused (even with allowReveal); fill needs no page and is audited", async () => {
    const r = await call("reveal", { id: `${team}/${ids.db}` });
    expect(r.isError).toBe(true);
    expect(r.text).toContain("a service account cannot");
    expect(r.text).not.toContain(DB_PW);
    expect(await call("fill", { id: `${team}/${ids.db}` })).toEqual({ text: "copied", isError: false });
    expect(clip).toContain(DB_PW); // the 50 ms auto-clear may already have written "" after it
    expect((await call("reveal", { id: `${team}/${ids.never}` })).isError).toBe(true);
    const lines = auditLines();
    expect(lines.some((l) => l.includes("\treveal\t"))).toBe(false);
    expect(lines.some((l) => l.includes("\tfill\t") && l.includes(ids.db))).toBe(true);
    expect(lines.join("\n")).not.toContain(DB_PW);
  });

  it("add_item stores a given value in a writable vault, never in a read-only one", async () => {
    const r = await call("add_item", { title: "Stripe key", password: "sk_test_given_value_123", vault: team });
    expect(r.isError).toBe(false);
    const out = JSON.parse(r.text);
    expect(out).toMatchObject({ title: "Stripe key", password_stored: true });
    expect(r.text).not.toContain("sk_test_given_value_123");
    expect(out.id.startsWith(`${team}/`)).toBe(true);
    expect(await titles(team)).toEqual(["Never for AI", "Prod DB", "Stripe key"]);
    // no vault named: the first it may write
    // #4298: a generated password is not handed back to a service account, even when asked
    const g = JSON.parse((await call("add_item", { title: "Generated", return_password: true })).text);
    expect(g).toMatchObject({ password_generated: true });
    expect(g.password).toBeUndefined();
    expect(g.password_not_returned).toBeTruthy();
    expect(g.id.startsWith(`${team}/`)).toBe(true);
    const no = await call("add_item", { title: "nope", password: "x-value-123456", vault: ro });
    expect(no).toEqual({ text: "this vault is read only for this account", isError: true });
    expect(await call("add_item", { title: "nope", vault: other })).toEqual({ text: "unknown vault", isError: true });
    expect(auditLines().filter((l) => l.includes("\tadd\t")).length).toBe(2);
  });

  it("update_item changes fields and keeps the old password in history; read-only vaults refuse", async () => {
    const id = `${team}/${ids.db}`;
    const r = await call("update_item", { id, password: "db-New-Password-8Zt4", url: "https://db.example.test" });
    expect(JSON.parse(r.text)).toEqual({ id, changed: ["url", "password"] });
    const it = (await owner.sync()).items.find((i) => i.id === ids.db)!;
    expect(it.body).toMatchObject({ title: "Prod DB", password: "db-New-Password-8Zt4", url: "https://db.example.test" });
    expect((it.body as ItemBody).password_history?.[0]?.password).toBe(DB_PW);
    expect(await call("update_item", { id: `${ro}/${ids.ro}`, title: "x" })).toEqual({ text: "this vault is read only for this account", isError: true });
    // #2329: a vault the token was not given (another shared vault, the personal vault) cannot change
    expect((await call("update_item", { id: `${other}/${ids.other}`, title: "x" })).isError).toBe(true);
    expect((await call("update_item", { id: ids.personal, title: "x" })).isError).toBe(true);
    expect((await owner.sync()).items.find((i) => i.id === ids.other)!.body).toMatchObject({ title: "Other vault" });
    expect(await call("update_item", { id })).toEqual({ text: "nothing to change", isError: true });
    expect(auditLines().some((l) => l.includes("\tupdate\t") && l.includes("url,password"))).toBe(true);
  });

  it("#4298: delete_item never runs on the grant alone: it waits on the local page for the token, then moves to the trash", async () => {
    const added = JSON.parse((await call("add_item", { title: "Temp", password: "temp-value-123456" })).text);
    const p = JSON.parse((await call("delete_item", { id: added.id })).text);
    expect(p.status).toBe("pending");
    expect(p.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/c\//);
    expect(await titles(team)).toContain("Temp");
    // calling again without the person changes nothing
    expect(JSON.parse((await call("delete_item", { id: added.id })).text).status).toBe("pending");
    // a wrong token on the page does not approve
    const wrong = await post(p.url, `action=approve&password=${encodeURIComponent("capsa_not-the-token")}`);
    expect(wrong.body).toContain("not the token");
    expect(JSON.parse((await call("delete_item", { id: added.id })).text).status).toBe("pending");
    expect(await titles(team)).toContain("Temp");
    expect(auditLines().some((l) => l.includes("\tdelete\t"))).toBe(false);
    // the person pastes the token: the next call moves it to the trash (restorable), not for good
    await post(p.url, `action=approve&password=${encodeURIComponent(token)}`);
    expect(await call("delete_item", { id: added.id })).toEqual({ text: "moved to the trash", isError: false });
    expect(await titles(team)).not.toContain("Temp");
    const row = (await owner.sync<ItemBody>()).items.find((i) => i.body?.title === "Temp");
    expect(row?.trashed).toBe(true);
    // a denial on the page
    const again = JSON.parse((await call("add_item", { title: "Temp2", password: "temp-value-654321" })).text);
    const p2 = JSON.parse((await call("delete_item", { id: again.id })).text);
    await post(p2.url, "action=deny");
    expect((await call("delete_item", { id: again.id })).isError).toBe(true);
    expect(await titles(team)).toContain("Temp2");
    expect(await call("delete_item", { id: `${ro}/${ids.ro}` })).toEqual({ text: "this vault is read only for this account", isError: true });
    expect(await titles(ro)).toEqual(["Read only key"]);
    expect(auditLines().some((l) => l.includes("\tdelete\t"))).toBe(true);
  });

  it("lock forgets the keys; the next call signs in again; a revoked token is refused", async () => {
    expect((await call("lock")).text).toBe("locked");
    // Calls arriving together after the lock share one sign-in (a second sign-in once replaced the first's client).
    const together = await Promise.all([call("status"), call("search", { query: "prod" }), call("search", { query: "prod" })]);
    expect(together.map((r) => r.isError)).toEqual([false, false, false]);
    expect(JSON.parse(together[1]!.text).total).toBe(1);
    expect(JSON.parse((await call("search", { query: "prod" })).text).total).toBe(1);
    await owner.deleteServiceAccount(saId);
    await call("lock");
    const r = await call("search");
    expect(r.isError).toBe(true);
    expect(r.text).toContain("refused");
  });
});
