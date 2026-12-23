// #2697 phone approval: the protocol pieces (approve.ts), without a server.
import { describe, expect, it } from "vitest";
import {
  DEFAULT_KDF,
  approvalCode,
  checkFillAnswer,
  fillAnswer,
  newApprovalRequest,
  newDeviceIdentity,
  openUnlockAnswer,
  randomBytes,
  sealUnlockAnswer,
  verifyApprovalRequest,
} from "../src/index.ts";

const unlockDetail = { kind: "unlock" as const, device: "PC", email: "a@example.test" };
const fillDetail = { kind: "fill" as const, device: "PC", email: "a@example.test", item_id: "item1234567890abcd", title: "GitHub", field: "password" };

describe("phone approval protocol", () => {
  it("a signed request verifies; any change to what the phone shows breaks the signature", async () => {
    const id = await newDeviceIdentity();
    const { request } = await newApprovalRequest(id, fillDetail);
    expect(await verifyApprovalRequest(request)).toBe(true);
    expect(await verifyApprovalRequest({ ...request, detail: { ...request.detail, title: "Bank" } })).toBe(false);
    expect(await verifyApprovalRequest({ ...request, detail: { ...request.detail, kind: "unlock" } })).toBe(false);
    const other = await newApprovalRequest(id, fillDetail);
    // a relay swapping in its own ECDH key cannot re-sign
    expect(await verifyApprovalRequest({ ...request, pc_pub: other.request.pc_pub })).toBe(false);
  });

  it("the code changes when a relay swaps the identity key and re-signs with its own", async () => {
    const mine = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    const relay = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    expect(await verifyApprovalRequest(relay.request)).toBe(true);
    expect(await approvalCode(mine.request)).toMatch(/^\d{3} \d{3}$/);
    expect(await approvalCode(mine.request)).not.toBe(await approvalCode(relay.request));
  });

  it("unlock: the vault key opens only with this request's key and id; the answer holds no plaintext", async () => {
    const vk = randomBytes(32);
    const { request, ecdh } = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    const answer = await sealUnlockAnswer("req-1", request, { account_id: "acct", vk, kdf: DEFAULT_KDF });
    expect(JSON.stringify(answer)).not.toContain(Buffer.from(vk).toString("base64url"));
    const keys = await openUnlockAnswer("req-1", request, ecdh, answer);
    expect(Buffer.from(keys.vk).equals(Buffer.from(vk))).toBe(true);
    expect(keys.account_id).toBe("acct");
    await expect(openUnlockAnswer("req-2", request, ecdh, answer)).rejects.toThrow();
    const stranger = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    await expect(openUnlockAnswer("req-1", request, stranger.ecdh, answer)).rejects.toThrow();
  });

  it("fill: only the vault key makes an approval, bound to the request", async () => {
    const vk = randomBytes(32);
    const { request } = await newApprovalRequest(await newDeviceIdentity(), fillDetail);
    const a = await fillAnswer("req-1", request, vk);
    expect(await checkFillAnswer("req-1", request, vk, a)).toBe(true);
    expect(await checkFillAnswer("req-2", request, vk, a)).toBe(false);
    expect(await checkFillAnswer("req-1", request, randomBytes(32), a)).toBe(false);
    expect(await checkFillAnswer("req-1", request, vk, { approve: true, tag: Buffer.from(randomBytes(32)).toString("base64url") })).toBe(false);
    expect(await checkFillAnswer("req-1", request, vk, { approve: false })).toBe(false);
  });
});
