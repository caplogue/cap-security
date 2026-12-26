// #3905: phone approval (cap-approval-v2, #3638) against a deployed server, in a real browser.
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<a test- key> node apps/web/test/prod-approval.mjs [--shots DIR]
//
// A throwaway account (@example.test) is the phone: signed in and unlocked in the browser. This script plays
// the computer with core's CapClient:
//   PC width (1280): a v2 request (pq_pub + sig2) -> the card -> Approve -> a v2 answer (v:2, ct) opens the vault.
//   phone width (390): a v1 request (as an old computer sends) -> the card -> Approve -> a v1 answer opens the vault.
// The account deletes itself at the end (the admin's test- key removes what a failed step leaves).
import "./selftest.mjs";
import { join } from "node:path";
import { CapClient, newDeviceIdentity, newApprovalRequest, approvalCode, openUnlockAnswer } from "@cap/core";
import { base, chromium, ok, finish, register, deleteSelf, cleanup } from "./prod-lib.mjs";

const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";
const problems = [];
const browser = await chromium.launch();
const acct = {};
const waitAnswer = async (pc, id) => {
  for (let i = 0; i < 300; i++) {
    const st = await pc.approvalStatus(id);
    if (st.status !== "pending") return st;
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error("no answer");
};
try {
  await register(browser, "prod-approval", problems, acct);
  const page = acct.page;
  const identity = await newDeviceIdentity();
  const pc = new CapClient(base);
  await pc.login(acct.email, acct.master);
  const token = pc.token;
  pc.lock();

  for (const [width, height, v1] of [[1280, 860, false], [390, 844, true]]) {
    const tag = `${width} ${v1 ? "v1" : "v2"}`;
    await page.setViewportSize({ width, height });
    const asker = new CapClient(base, token);
    const req = await newApprovalRequest(identity, { kind: "unlock", device: "office-pc", email: acct.email }, { v1 });
    const isV2 = typeof req.request.pq_pub === "string" && typeof req.request.sig2 === "string";
    ok(isV2 === !v1, `${tag} the request ${v1 ? "has no pq_pub / sig2 (old computer)" : "carries pq_pub and sig2"}`);
    const { id } = await asker.createApproval(req.request);
    ok(typeof id === "string" && id.length > 0, `${tag} the server takes the request`);
    const card = page.getByTestId("approval-card");
    await card.waitFor({ timeout: 30_000 });
    ok((await card.getAttribute("data-kind")) === "unlock", `${tag} the unlock request shows up as a card`);
    ok((await page.getByTestId("approval-code").textContent()) === (await approvalCode(req.request)), `${tag} the card shows the same code as the computer`);
    const box = await card.boundingBox();
    ok(!!box && box.x >= 0 && box.x + box.width <= width + 1, `${tag} the card fits the width`);
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${tag} no sideways scrolling`);
    if (shots) await page.screenshot({ path: join(shots, `prod-approval-${width}.png`) });
    await card.getByTestId("approval-approve").click();
    const st = await waitAnswer(asker, id);
    const a = st.answer ?? {};
    ok(st.status === "approved" && typeof a.sealed === "string", `${tag} the computer gets a sealed answer`);
    ok(v1 ? a.v === undefined && a.ct === undefined : a.v === 2 && typeof a.ct === "string", `${tag} the answer is ${v1 ? "v1 (no v, no ct)" : "v2 (v:2 and ct)"}`);
    const keys = await openUnlockAnswer(id, req.request, req.ecdh, a, { pq: req.pq, v1Off: false });
    await asker.unlockWithApproval(keys);
    const { items } = await asker.sync();
    ok(items.some((x) => x.body?.title === acct.item), `${tag} the computer opened the vault without the master password`);
    await card.waitFor({ state: "detached", timeout: 30_000 }).catch(() => {});
  }
  await page.setViewportSize({ width: 1280, height: 860 });
  await deleteSelf(acct);
  ok(true, "the throwaway account deleted itself");
} catch (e) {
  ok(false, `stopped: ${String(e?.stack ?? e).slice(0, 600)}`);
} finally {
  await cleanup(acct).catch((e) => console.log(`cleanup: ${e}`));
  await browser.close();
}
for (const p of problems) ok(false, p);
finish();
