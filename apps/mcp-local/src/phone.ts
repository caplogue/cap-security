// Approval on the owner's phone (#2697, docs/PHONE_APPROVAL.md): next to the 127.0.0.1 page, an unlock or a fill
// is also put on the server for the owner's phone (the CAP SECURITY app or the web vault, signed in to the
// same account and unlocked there). The master password is typed on the phone only and never reaches this
// computer or the server: an unlock answer is the vault key sealed to a key made for this request; a fill answer
// is an HMAC only the vault key can make, checked here. The identity key that signs our requests is kept in
// ~/.cap/approval-id.json (0600); the phone pins it after the owner compared the 6-digit code once.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { type ApprovalDetail, type CapClient, approvalCode, newApprovalRequest, newDeviceIdentity, openUnlockAnswer } from "@cap/core";
import type { ConfirmBroker, ConfirmRequest } from "./confirm.ts";
import { type Vault, serverRefusal } from "./vault.ts";

/** #3362: what came of asking the phone: the code to compare, or why the phone was not asked. */
export type PhoneAsk = { code: string } | { why: string };

export interface PhoneOptions {
  /** How often the request's state is read. Default 2 s. */
  pollMs?: number;
  /** The name the phone shows. Default: this computer's hostname. */
  deviceName?: string;
}

type Identity = { privateJwk: JsonWebKey; publicJwk: JsonWebKey };

async function identity(capDir: string): Promise<Identity> {
  const p = join(capDir, "approval-id.json");
  if (existsSync(p)) {
    const o = JSON.parse(readFileSync(p, "utf8")) as Identity;
    if (o?.privateJwk && o?.publicJwk) return o;
  }
  const id = await newDeviceIdentity();
  mkdirSync(capDir, { recursive: true, mode: 0o700 });
  writeFileSync(p, JSON.stringify(id), { mode: 0o600 });
  return id;
}

export class PhoneApprover {
  private id: Promise<Identity> | null = null;
  private readonly pollMs: number;
  /** the name the phone shows for this computer */
  readonly device: string;
  private readonly capDir: string;
  private readonly broker: ConfirmBroker;
  private readonly log: (m: string) => void;

  constructor(capDir: string, broker: ConfirmBroker, log: (m: string) => void, opts: PhoneOptions = {}) {
    this.capDir = capDir;
    this.broker = broker;
    this.log = log;
    this.pollMs = opts.pollMs ?? 2000;
    this.device = (opts.deviceName ?? hostname()).slice(0, 64) || "computer";
  }

  /**
   * Asks the phone for the pending approval `key` (unlock or fill). Returns the code to show, or why the
   * phone cannot be asked (the session expired, the server refused, no network): the local page still works.
   */
  async ask(v: Vault, key: string, req: ConfirmRequest): Promise<PhoneAsk | null> {
    if (req.kind !== "unlock" && req.kind !== "fill") return null;
    const existing = this.broker.phoneCode(key);
    if (existing) return { code: existing };
    const detail: ApprovalDetail =
      req.kind === "unlock"
        ? { kind: "unlock", device: this.device, email: req.email }
        : { kind: "fill", device: this.device, email: req.email, item_id: req.itemId, title: req.title, field: req.field };
    let c: CapClient;
    let made: Awaited<ReturnType<typeof newApprovalRequest>>;
    let rid: string;
    try {
      this.id ??= identity(this.capDir);
      made = await newApprovalRequest(await this.id, detail);
      c = await v.approvalClient();
      rid = (await c.createApproval(made.request)).id;
    } catch (e) {
      this.log(`CAP SECURITY: the phone could not be asked (${(e as Error).message}); the local page still works`);
      return { why: serverRefusal(e) };
    }
    const code = await approvalCode(made.request);
    let stopped = false;
    const cancel = () => {
      if (stopped) return;
      stopped = true;
      void c.cancelApproval(rid);
    };
    if (!this.broker.attachPhone(key, { code, cancel })) {
      cancel();
      return { why: "The request ended before the phone could be asked." };
    }
    const poll = async () => {
      if (stopped) return;
      let st: Awaited<ReturnType<CapClient["approvalStatus"]>>;
      try {
        st = await c.approvalStatus(rid);
      } catch {
        // a dropped connection: ask again (the request lapses on the server after 5 minutes)
        if (!stopped) setTimeout(poll, this.pollMs * 2).unref();
        return;
      }
      try {
        if (stopped) return;
        if (st.status === "pending") return void setTimeout(poll, this.pollMs).unref();
        stopped = true;
        if (st.status !== "approved" || !st.answer) {
          this.broker.settle(key, "denied");
          return;
        }
        if (req.kind === "unlock") {
          const keys = await openUnlockAnswer(rid, made.request, made.ecdh, st.answer, { pq: made.pq });
          const err = await v.unlockWithKeys(keys);
          keys.vk.fill(0);
          if (err) this.log(`CAP SECURITY: ${err}`);
          this.broker.settle(key, err ? "denied" : "approved");
        } else {
          const ok = await v.approvalTagOk(rid, made.request, st.answer);
          if (!ok) this.log("CAP SECURITY: a phone approval did not match this vault's key and was refused");
          this.broker.settle(key, ok ? "approved" : "denied");
        }
      } catch (e) {
        if (stopped) return;
        stopped = true;
        this.log(`CAP SECURITY: the phone's answer could not be used (${(e as Error).message})`);
        this.broker.settle(key, "denied");
      }
    };
    setTimeout(poll, this.pollMs).unref();
    return { code };
  }
}
