// Check of lending a privileged account (#3113, design plan-cloud-w02-w03.md §1.2) against a running cloud server.
// Two people of one Business company walk the whole loan with the core client the vault's screens use:
//   the owner marks a shared vault lendable -> the borrower finds it, asks -> the owner refuses;
//   asks again -> withdraws; asks again -> the owner approves with the borrower's contact code ->
//   the borrower reads the item -> returns it -> reads nothing -> the owner marks "I changed the password".
//
// Where (BASE, default the local dev server http://127.0.0.1:8787):
//   local dev server (wrangler dev --local, CLOUD=1, SIGNUP=open):
//     BASE=http://127.0.0.1:8787 PERSIST=<its --persist-to dir> [ADMIN_TOKEN=…] node apps/web/test/prod-loan.mjs
//     Makes two throwaway accounts (@example.test), puts them in one Business company in the local D1
//     (wrangler d1 execute --local, as the server tests do: there is no admin call that grants Business),
//     and at the end deletes them (DELETE /api/admin/accounts/:id with ADMIN_TOKEN, or in the local D1).
//   a deployed server (dev or production):
//     BASE=https://… OWNER_EMAIL=… OWNER_PASSWORD=… BORROWER_EMAIL=… BORROWER_PASSWORD=… node apps/web/test/prod-loan.mjs
//     Two existing test accounts of one Business company (the borrower a member of the owner's company).
//     Only the throwaway vault made here is lent; the owner takes the lending mark off at the end.
// #3369 / #4126: this run's own refusals (the 401s and 403s it asks for on purpose) are not counted into the
// operator's refusal_spike alert: selftest.mjs marks every request to BASE (the server checks the mark against a test- key)
import { randomBytes } from "node:crypto";
import "./selftest.mjs";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { ApiError, CapClient, newId } from "@cap/core";

const base = (process.env.BASE ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const persist = process.env.PERSIST ?? "";
const admin = process.env.ADMIN_TOKEN ?? "";
const given = process.env.OWNER_EMAIL && process.env.BORROWER_EMAIL;
if (!persist && !given) throw new Error("set PERSIST (a local dev server's D1) or OWNER_EMAIL/OWNER_PASSWORD/BORROWER_EMAIL/BORROWER_PASSWORD");
const serverDir = join(import.meta.dirname, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const config = process.env.WRANGLER_CONFIG ?? join(serverDir, "wrangler.test.local.jsonc");

// Local dev server only (as the server tests do, apps/server/test/ip.ts): signing up is limited per IP, and every
// local request comes from 127.0.0.1, so each one says it comes from its own made-up address. Never on a deployed server.
const local = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(base);
if (persist && !local) throw new Error("PERSIST is for a local dev server (http://127.0.0.1:…) only");
if (local) {
  const real = globalThis.fetch;
  globalThis.fetch = (input, init = {}) => {
    const headers = new Headers(init.headers);
    const b = crypto.getRandomValues(new Uint8Array(3));
    if (!headers.has("cf-connecting-ip")) headers.set("cf-connecting-ip", `10.${b[0]}.${b[1]}.${b[2]}`);
    return real(input, { ...init, headers });
  };
}

let failed = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failed++;
};
const status = (p) => p.then(() => 200, (e) => (e instanceof ApiError ? e.status : String(e?.message ?? e)));

/** The local dev server's D1 (only with PERSIST). Values here are ids made by the server, not typed in. */
const sql = (q) =>
  execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "-c", config, "--local", "--persist-to", persist, "--json", "--command", q], {
    cwd: serverDir,
    env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" },
    encoding: "utf8",
  });

const made = []; // throwaway accounts made here (local only)
const pw = () => `loan check ${randomBytes(8).toString("base64url")} walnut harbor lantern`;
async function signIn(email, password) {
  const c = new CapClient(base);
  await c.login(email, password);
  return c;
}
async function throwaway(tag) {
  const email = `prodloan-${tag}-${Date.now()}@example.test`;
  const password = pw();
  const c = new CapClient(base);
  await c.register(email, password);
  await c.login(email, password);
  made.push(c.accountId);
  return c;
}

// asking is held to a person's pace (POLICY.humanBurstMax per humanGapMs = 5 a second): wait between asks
const pause = () => new Promise((r) => setTimeout(r, 1100));
const titles = async (c, vaultId) => (await c.sync()).items.filter((i) => i.vault_id === vaultId && !i.deleted && !String(i.id).startsWith("_")).map((i) => i.body?.title);
const stateOf = async (c, loanId, of) => (await c.listLoans(of)).find((l) => l.id === loanId);

let owner;
let borrower;
let vault;
try {
  if (given) {
    owner = await signIn(process.env.OWNER_EMAIL, process.env.OWNER_PASSWORD ?? "");
    borrower = await signIn(process.env.BORROWER_EMAIL, process.env.BORROWER_PASSWORD ?? "");
  } else {
    owner = await throwaway("owner");
    borrower = await throwaway("staff");
    const now = Date.now();
    sql(
      `INSERT INTO account_plan (account_id, plan, status, period_end, customer_id, seats, created_at, updated_at) VALUES ('${owner.accountId}', 'business', 'active', ${now + 30 * 864e5}, 'cus_prodloan', 5, ${now}, ${now})`,
    );
    sql(`INSERT INTO family_member (member_id, owner_id, joined_at) VALUES ('${borrower.accountId}', '${owner.accountId}', ${now})`);
  }
  ok(true, `signed in: owner and borrower on ${base}`);

  vault = await owner.createSharedVault();
  ok((await owner.lendMark(vault)) === null, "before marking, the owner reads no lending mark (lendable:false)");
  await owner.putItem(newId(), 0, { title: "prod-loan root", password: `before-${randomBytes(8).toString("base64url")}` }, vault);
  await owner.setLendable(vault, "prod-loan: test server root", 30);
  const mark = await owner.lendMark(vault);
  ok(mark?.label === "prod-loan: test server root" && mark?.max_minutes === 30, "the owner reads the lending mark back (label and longest time, #3234)");
  ok((await status(borrower.lendMark(vault))) === 404, "someone who is not the owner cannot read the mark (404)");
  const lendable = await borrower.listLendable();
  ok(lendable.vaults.some((v) => v.vault_id === vault && v.label === "prod-loan: test server root" && v.max_minutes === 30), "the borrower finds the lendable vault with its label and longest time");
  ok((await titles(borrower, vault)).length === 0, "before a loan, the borrower reads nothing of the vault");
  ok((await status(borrower.requestLoan(vault, "", 10))) === 400, "asking without a reason is refused (400)");
  ok((await status(borrower.requestLoan(vault, "too long", 31))) === 400, "asking for more than the longest time is refused (400)");

  // ask -> refuse
  await pause();
  const r1 = await borrower.requestLoan(vault, "prod-loan: refused", 10);
  ok((await stateOf(owner, r1.id, { vault }))?.state === "requested", "the owner sees the request (requested)");
  await pause();
  ok((await status(borrower.requestLoan(vault, "a second one", 10))) === 409, "a second open request for the same vault is refused (409)");
  await owner.denyLoan(r1.id);
  ok((await stateOf(borrower, r1.id, { mine: true }))?.state === "denied", "refuse: the borrower sees it refused");

  // ask -> withdraw
  await pause();
  const r2 = await borrower.requestLoan(vault, "prod-loan: withdrawn", 10);
  await borrower.cancelLoan(r2.id);
  ok((await stateOf(owner, r2.id, { vault }))?.state === "cancelled", "withdraw: the owner sees it withdrawn");

  // ask -> approve -> read
  await pause();
  const r3 = await borrower.requestLoan(vault, "prod-loan: approved", 10);
  ok((await status(owner.approveLoan(vault, r3.id, await owner.myContactCode()))) !== 200, "approving with a contact code that is not the borrower's is refused");
  const approved = await owner.approveLoan(vault, r3.id, await borrower.myContactCode());
  ok(approved.expiresAt > Date.now() && approved.expiresAt <= Date.now() + 10 * 60_000 + 5_000, "approve: the loan ends within the 10 minutes asked");
  await borrower.reloadVaults();
  ok(borrower.vaults().some((v) => v.id === vault && v.role === "read"), "the borrower has the vault, read only");
  await borrower.sync();
  const got = await borrower.sync();
  const lent = got.items.some((i) => i.vault_id === vault && i.body?.title === "prod-loan root");
  // say what came instead: nothing at all, a row that does not open, or a vault that is gone (#3318)
  ok(lent, `the borrower decrypts the lent item${lent ? "" : ` (rows ${got.items.filter((i) => i.vault_id === vault).length}, unreadable ${JSON.stringify(got.unreadable.filter((u) => u.vault_id === vault))}, vault ${JSON.stringify(borrower.vaults().find((v) => v.id === vault) ?? null)}, now ${Date.now()} expires ${approved.expiresAt})`}`);
  ok((await status(borrower.putItem(newId(), 0, { title: "prod-loan write" }, vault))) !== 200, "the borrower cannot write into the lent vault");

  // return -> read nothing -> "I changed the password"
  await borrower.returnLoan(r3.id);
  await borrower.reloadVaults();
  ok(!borrower.vaults().some((v) => v.id === vault), "return: the vault is gone from the borrower's list");
  ok((await titles(borrower, vault)).length === 0, "after the return, the borrower reads nothing of the vault");
  const back = await stateOf(owner, r3.id, { vault });
  ok(back?.state === "returned" && !back.pw_changed_at, "the owner sees it returned, password not marked changed yet");
  await owner.markLoanChanged(r3.id);
  ok(!!(await stateOf(owner, r3.id, { vault }))?.pw_changed_at, "the owner marks the lent password changed");
} catch (e) {
  ok(false, `stopped: ${e?.stack ?? e}`);
} finally {
  if (owner && vault) {
    const s = await status(owner.setLendable(vault, null));
    ok(s === 200, `lending mark taken off the test vault (${s})`);
  }
  for (const id of [...made].reverse()) {
    let gone = false;
    if (admin) {
      const r = await fetch(`${base}/api/admin/accounts/${id}`, { method: "DELETE", headers: { authorization: `Bearer ${admin}` } });
      gone = r.status === 200 || r.status === 204;
    }
    if (!gone && persist) {
      try {
        sql(`DELETE FROM family_member WHERE member_id = '${id}' OR owner_id = '${id}'; DELETE FROM account_plan WHERE account_id = '${id}'; DELETE FROM session WHERE account_id = '${id}'; DELETE FROM account WHERE id = '${id}'`);
        gone = true;
      } catch (e) {
        console.log(String(e?.message ?? e).slice(0, 300));
      }
    }
    ok(gone, `throwaway account removed (${id})`);
    if (!gone) console.log(`LEFT BEHIND  ${id}`);
  }
}
console.log(failed ? `${failed} FAILED` : "ALL PASSED");
process.exit(failed ? 1 : 0);
