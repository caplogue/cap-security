// Production check: when do new forwarding aliases open (RELAY_OPENS_AT)?
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key> node apps/web/test/prod-relay-open.mjs closed|open
//
// A throwaway free account asks for a forwarding alias with the apps' own client: before the opening the
// answer is 403 with the day, after it 402 (the plan limit); no alias is made either way. The account
// deletes itself; if that fails, the next prod-suite sweep removes it (the invite's note).
import { randomBytes } from "node:crypto";
import { CapClient } from "../../../packages/core/src/index.ts";
import { base, finish, makeInvite, ok } from "./prod-lib.mjs";

const want = process.argv[2];
if (want !== "closed" && want !== "open") throw new Error("say closed or open");
const rnd = () => randomBytes(8).toString("base64url").slice(0, 10);
const c = new CapClient(base);
const email = `prodrelay-${Date.now()}@example.test`;
const master = `Xq7!${rnd()}-${rnd()}-${rnd()}`;
let made = false;
try {
  const inv = await makeInvite("prodrelay (deleted with its account)");
  await c.register(email, master, undefined, inv?.code);
  made = true;
  await c.login(email, master);
  const e = await c.createAlias().then(() => ({ status: 200, message: "an alias was made" }), (x) => x);
  if (want === "closed") ok(e.status === 403 && /Forwarding aliases open on /.test(e.message), `relay: not open yet (${e.message})`);
  else ok(e.status === 402 && /plan limit/.test(e.message), `relay: open, a free account meets the plan limit (${e.message})`);
} catch (e) {
  ok(false, `relay: ${String(e?.message ?? e).split("\n")[0]}`);
} finally {
  if (made) ok(await c.deleteAccount(email, master, email).then(() => true, (e) => (console.log(String(e)), false)), "relay: the throwaway account deleted itself");
}
finish();
