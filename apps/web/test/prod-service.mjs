// Production check for v1.1 service accounts (the same walk as the local check, on the real server).
//   BASE=https://vault.example.com ADMIN_TOKEN=... node apps/web/test/prod-service.mjs
// With ADMIN_TWO_PERSON=1 on the server (#1639), give a test- ADMIN_TOKENS key: only it deletes the test accounts (made in the last 24 hours) without a second approval.
// ADMIN_TOKEN needs the "invites" and "accounts" scopes. Behind Cloudflare Access give CF_ACCESS_CLIENT_ID and
// CF_ACCESS_CLIENT_SECRET as for prod-check.
// Makes one invite and a throwaway owner (@example.test) with two shared vaults, then:
//   create a service account (write on one vault, read on the other) -> the CLI with CAP_SERVICE_TOKEN lists
//   only those vaults, adds/reads/trashes an item in the write vault, and is refused in the read vault ->
//   switch the write vault to read: writing is refused -> take a vault away: its items are gone for the token
//   -> delete the service account: the token gets 401 -> the owner still opens every item.
// Last, the owner and the service account are removed (DELETE /api/admin/accounts/:id), so nothing stays on
// the server. A run that stops half way prints what it left behind.
// #3369 / #4126: this run's own refusals (the 401s and 403s it asks for on purpose) are not counted into the
// operator's refusal_spike alert: selftest.mjs marks every request to BASE (the server checks the mark against a test- key)
import { randomBytes } from "node:crypto";
import "./selftest.mjs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { ApiError, CapClient, newId } from "@cap/core";

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
const access = process.env.CF_ACCESS_CLIENT_ID
  ? { "CF-Access-Client-Id": process.env.CF_ACCESS_CLIENT_ID, "CF-Access-Client-Secret": process.env.CF_ACCESS_CLIENT_SECRET ?? "" }
  : {};
const adminHeaders = { authorization: `Bearer ${admin}`, "content-type": "application/json", ...access };
const cli = join(import.meta.dirname, "..", "..", "cli", "src", "cap.ts");

let failed = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failed++;
};
const status = (p) => p.then(() => 200, (e) => (e instanceof ApiError ? e.status : String(e?.message ?? e)));

/** Runs the CLI with the service token only: no saved session, no master password. */
const cap = (token, ...args) => {
  const r = spawnSync(process.execPath, [cli, ...args], {
    env: { ...process.env, CAP_SERVICE_TOKEN: token, CAP_PASSWORD: "", CAP_SERVER: "" },
    encoding: "utf8",
    timeout: 120_000,
  });
  return { code: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
};

const left = []; // account ids still on the server
const removeAccount = async (id) => {
  const r = await fetch(`${base}/api/admin/accounts/${id}`, { method: "DELETE", headers: adminHeaders });
  return r.status;
};

const health = await (await fetch(base + "/api/health")).json();
let invite;
if (health.signup === "invite" || (health.signup === "open" && health.turnstile === true)) {
  const r = await fetch(base + "/api/admin/invites", { method: "POST", headers: adminHeaders, body: JSON.stringify({ ttl_seconds: 3600, note: "prod-service (deleted with its account)" }) });
  ok(r.status === 201, `invite created (${r.status})`);
  invite = (await r.json()).code;
}

const email = `prodservice-${Date.now()}@example.test`;
const pw = `prod service check ${randomBytes(8).toString("base64url")} walnut harbor`;
const owner = new CapClient(base);
let sa = null;
try {
  await owner.register(email, pw, undefined, invite);
  await owner.login(email, pw);
  left.push(owner.accountId);
  const team = await owner.createSharedVault();
  const ro = await owner.createSharedVault();
  await owner.putItem(newId(), 0, { title: "prod team item" }, team);
  await owner.putItem(newId(), 0, { title: "prod readonly item" }, ro);
  await owner.putItem(newId(), 0, { title: "prod personal item" });

  sa = await owner.createServiceAccount("prodcheck", email, pw, {
    days: 1,
    vaults: [
      { vaultId: team, role: "write" },
      { vaultId: ro, role: "read" },
    ],
  });
  left.push(sa.id);
  ok(/^capsa_/.test(sa.token), "service account created, token shown once");

  const vaults = cap(sa.token, "vaults");
  ok(vaults.code === 0 && vaults.out.includes(team) && vaults.out.includes(ro), "cli: vaults lists the two vaults given");
  const ls = cap(sa.token, "ls");
  ok(ls.code === 0 && ls.out.includes("prod team item") && ls.out.includes("prod readonly item"), "cli: ls shows the items of both vaults");
  ok(!ls.out.includes("prod personal item"), "cli: ls does not show the owner's personal vault");

  const add = cap(sa.token, "add", "prod cli item", "--user", "ci", "--generate", "24", "--vault", team);
  ok(add.code === 0, `cli: add into the write vault (${add.code})`);
  const get = cap(sa.token, "get", "prod cli item");
  ok(get.code === 0 && get.out.includes("ci"), "cli: get reads the item back");
  const denied = cap(sa.token, "add", "prod refused item", "--generate", "24", "--vault", ro);
  ok(denied.code !== 0, `cli: add into the read vault is refused (${denied.code})`);
  const rm = cap(sa.token, "rm", "prod cli item");
  ok(rm.code === 0, `cli: rm moves the item to the trash (${rm.code})`);

  await owner.grantServiceAccount(sa.id, team, "read");
  const nowRead = cap(sa.token, "add", "prod after read", "--generate", "24", "--vault", team);
  ok(nowRead.code !== 0, "after switching to read, cli: add is refused");

  await owner.revokeServiceVault(sa.id, ro, { allowUnchecked: true });
  const afterRevoke = cap(sa.token, "ls");
  ok(afterRevoke.code === 0 && !afterRevoke.out.includes("prod readonly item"), "after taking a vault away, its items are gone for the token");

  await owner.deleteServiceAccount(sa.id, { allowUnchecked: true });
  left.splice(left.indexOf(sa.id), 1);
  const gone = cap(sa.token, "ls");
  ok(gone.code !== 0 && /401|deleted|expired/i.test(gone.out), "after delete, the token is refused (401)");
  const probe = new CapClient(base);
  ok((await status(probe.loginService(sa.token))) === 401, "after delete, signing in with the token is 401");

  const mine = (await owner.sync()).items.filter((i) => !i.deleted).map((i) => i.body?.title);
  ok(
    ["prod team item", "prod readonly item", "prod personal item"].every((t) => mine.includes(t)) && (await owner.sync()).items.every((i) => i.body !== undefined),
    "the owner still opens every item after the key rotations",
  );
} catch (e) {
  ok(false, `stopped: ${e?.stack ?? e}`);
} finally {
  for (const id of [...left].reverse()) {
    const s = await removeAccount(id);
    ok(s === 200 || s === 204, `throwaway account removed (${s})`);
    if (s === 200 || s === 204) left.splice(left.indexOf(id), 1);
  }
  for (const id of left) console.log(`LEFT BEHIND  ${id} (delete it with DELETE /api/admin/accounts/:id)`);
}
console.log(failed ? `${failed} FAILED` : "ALL PASSED");
process.exit(failed ? 1 : 0);
