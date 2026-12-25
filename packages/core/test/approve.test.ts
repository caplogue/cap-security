// #2697 phone approval: the protocol pieces (approve.ts), without a server.
import { XWing } from "@hpke/hybridkem-x-wing";
import { describe, expect, it } from "vitest";
import {
  APPROVAL_V1_OFF,
  DEFAULT_KDF,
  XWING,
  approvalVersion,
  approvalCode,
  checkFillAnswer,
  fillAnswer,
  newApprovalRequest,
  newDeviceIdentity,
  openUnlockAnswer,
  randomBytes,
  sealUnlockAnswer,
  toHex,
  verifyApprovalRequest,
  xwingDecapsulate,
  xwingPublicKey,
  type ApprovalAnswer,
  type ApprovalRequest,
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
    const { request, ecdh, pq } = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    const answer = await sealUnlockAnswer("req-1", request, { account_id: "acct", vk, kdf: DEFAULT_KDF });
    expect(JSON.stringify(answer)).not.toContain(Buffer.from(vk).toString("base64url"));
    const keys = await openUnlockAnswer("req-1", request, ecdh, answer, { pq });
    expect(Buffer.from(keys.vk).equals(Buffer.from(vk))).toBe(true);
    expect(keys.account_id).toBe("acct");
    await expect(openUnlockAnswer("req-2", request, ecdh, answer, { pq })).rejects.toThrow();
    const stranger = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    await expect(openUnlockAnswer("req-1", request, stranger.ecdh, answer, { pq })).rejects.toThrow();
    await expect(openUnlockAnswer("req-1", request, ecdh, answer, { pq: stranger.pq })).rejects.toThrow();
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

// #3638 cap-approval-v2 (docs/PQ_MIGRATION.md): X-Wing next to the P-256 ECDH, old devices keep working
describe("phone approval v2 (X-Wing + P-256)", () => {
  const keysOf = () => ({ account_id: "acct", vk: randomBytes(32), kdf: DEFAULT_KDF });
  const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64url");
  const flip = (s: string, at: number) => { const u = Buffer.from(s, "base64url"); u[at]! ^= 1; return u.toString("base64url"); };
  /** what an old computer sends / what an old phone reads: the request without the v2 half */
  const v1Of = (r: ApprovalRequest): ApprovalRequest => { const { pq_pub: _p, sig2: _s, ...rest } = r; return rest; };

  it("a new computer sends both halves, signed; a missing or changed half is refused", async () => {
    const id = await newDeviceIdentity();
    const { request, pq } = await newApprovalRequest(id, unlockDetail);
    expect(approvalVersion(request)).toBe(2);
    expect(Buffer.from(request.pq_pub!, "base64url").length).toBe(XWING.publicKey);
    expect(request.pq_pub).toBe(b64(xwingPublicKey(pq!)));
    expect(await verifyApprovalRequest(request)).toBe(true);
    expect(await verifyApprovalRequest({ ...request, sig2: undefined })).toBe(false);
    expect(await verifyApprovalRequest({ ...request, pq_pub: undefined })).toBe(false);
    const other = await newApprovalRequest(id, unlockDetail);
    // a relay swapping in its own X-Wing key cannot re-sign sig2
    expect(await verifyApprovalRequest({ ...request, pq_pub: other.request.pq_pub })).toBe(false);
    // stripping both halves leaves a valid v1 request (the downgrade the plan names; v1Off refuses its answer)
    expect(await verifyApprovalRequest(v1Of(request))).toBe(true);
    // the shown code is the same for both forms (it covers id_pub and pc_pub)
    expect(await approvalCode(request)).toBe(await approvalCode(v1Of(request)));
  });

  it("v2 with v2: the answer is v2 and opens only with this request's X-Wing seed and ECDH key", async () => {
    const k = keysOf();
    const { request, ecdh, pq } = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    const a = await sealUnlockAnswer("r1", request, k);
    expect(a).toMatchObject({ approve: true, v: 2 });
    if (!("ct" in a)) throw new Error("expected v2");
    expect(Buffer.from(a.ct, "base64url").length).toBe(XWING.cipherText);
    const got = await openUnlockAnswer("r1", request, ecdh, a, { pq });
    expect(Buffer.from(got.vk).equals(Buffer.from(k.vk))).toBe(true);
    await expect(openUnlockAnswer("r1", request, ecdh, a)).rejects.toThrow(/X-Wing/);
    const other = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    await expect(openUnlockAnswer("r1", request, ecdh, a, { pq: other.pq })).rejects.toThrow();
    await expect(openUnlockAnswer("r1", request, other.ecdh, a, { pq })).rejects.toThrow();
    // a v2 answer is bound to the v2 half: it does not open against the stripped request
    await expect(openUnlockAnswer("r1", v1Of(request), ecdh, a, { pq })).rejects.toThrow();
  });

  it("one changed bit in the sealed body, the X-Wing ciphertext or the phone's key: it does not open", async () => {
    const { request, ecdh, pq } = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    const a = (await sealUnlockAnswer("r1", request, keysOf())) as Extract<ApprovalAnswer, { v: 2 }>;
    for (const at of [0, 12, 40]) await expect(openUnlockAnswer("r1", request, ecdh, { ...a, sealed: flip(a.sealed, at) }, { pq })).rejects.toThrow();
    for (const at of [0, 500, 1100]) await expect(openUnlockAnswer("r1", request, ecdh, { ...a, ct: flip(a.ct, at) }, { pq })).rejects.toThrow();
    await expect(openUnlockAnswer("r1", request, ecdh, { ...a, phone_pub: flip(a.phone_pub, 10) }, { pq })).rejects.toThrow();
  });

  it("v2 computer with an old phone: the old phone reads v1 and answers v1, the computer still opens it (no lock-out)", async () => {
    const k = keysOf();
    const { request, ecdh, pq } = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
    const old = await sealUnlockAnswer("r1", v1Of(request), k); // what a v1 phone makes (it ignores the new fields)
    expect("ct" in old).toBe(false);
    const got = await openUnlockAnswer("r1", request, ecdh, old, { pq });
    expect(Buffer.from(got.vk).equals(Buffer.from(k.vk))).toBe(true);
    // the switch the plan keeps for later: refuse v1 answers
    expect(APPROVAL_V1_OFF).toBe(false);
    await expect(openUnlockAnswer("r1", request, ecdh, old, { pq, v1Off: true })).rejects.toThrow(/switched off/);
  });

  it("old computer with a new phone: a v1 request gets a v1 answer, opened without any X-Wing seed", async () => {
    const k = keysOf();
    const { request, ecdh, pq } = await newApprovalRequest(await newDeviceIdentity(), unlockDetail, { v1: true });
    expect(pq).toBeUndefined();
    expect(approvalVersion(request)).toBe(1);
    expect(await verifyApprovalRequest(request)).toBe(true);
    const a = await sealUnlockAnswer("r1", request, k);
    expect("ct" in a).toBe(false);
    const got = await openUnlockAnswer("r1", request, ecdh, a);
    expect(Buffer.from(got.vk).equals(Buffer.from(k.vk))).toBe(true);
  });

  it("fill answers are the same HMAC for both request forms", async () => {
    const vk = randomBytes(32);
    const { request } = await newApprovalRequest(await newDeviceIdentity(), fillDetail);
    const a = await fillAnswer("r1", request, vk);
    expect(await checkFillAnswer("r1", request, vk, a)).toBe(true);
    expect(await checkFillAnswer("r1", v1Of(request), vk, a)).toBe(true);
  });

  it("cross-check with @hpke/hybridkem-x-wing: same public key from the seed, the answer's ciphertext decapsulates to the same secret", async () => {
    const other = new XWing();
    for (let i = 0; i < 3; i++) {
      const { request, pq } = await newApprovalRequest(await newDeviceIdentity(), unlockDetail);
      const theirs = await other.generateKeyPairDerand(pq!);
      expect(toHex(new Uint8Array(await other.serializePublicKey(theirs.publicKey)))).toBe(toHex(Buffer.from(request.pq_pub!, "base64url")));
      const a = (await sealUnlockAnswer("r1", request, keysOf())) as Extract<ApprovalAnswer, { v: 2 }>;
      const ct = new Uint8Array(Buffer.from(a.ct, "base64url"));
      const ssTheirs = new Uint8Array(await other.decap({ recipientKey: theirs, enc: ct }));
      expect(toHex(ssTheirs)).toBe(toHex(xwingDecapsulate(ct, pq!)));
    }
  });
});
