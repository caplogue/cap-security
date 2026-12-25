// #3351: the last steps of POST /api/login in fewer round trips to D1. A sign-in sent about 14 statements one
// after the other, each waiting for the one before: about 0.9 s in the Worker alone. The statements, their
// order and their results are the same; the ones whose result the next one does not need go in one batch:
//
//   1. limitWait                                            (http.ts claimAttemptWith)
//   2. count the try + read the account                     (http.ts claimAttemptWith)
//   3. signInReads: security keys, code settings, is it a service account, is this device known
//   4. finishSignIn: forget the failures, audit row, write the device down, the session, end the sessions
//      over the limit, take the claimed try back off the counts
//
// Anything that needs more than that (a second step, a new device to mail, a session ended by the limit)
// goes on from there as before. If a batch fails nothing of it was written (D1 runs a batch as one
// transaction): the caller then takes the old path, statement by statement.
import { auditStatement, audited, audit, type C, releaseWith, sessionStatements } from "./http.ts";
import { isNewDevice, type Known, notifyAccount, signInDevice } from "./notify.ts";
import { codeKindsOfRow, codeRowStatement } from "./second.ts";
import { keysStatement, kindsOf } from "./routes/seckeys.ts";

export interface SignInReads {
  /** the second steps the account has without counting World ID ([] = none: the session is handed out now) */
  kinds: string[];
  device: Awaited<ReturnType<typeof signInDevice>>;
  service: boolean;
  known: Known | null;
}

/** What the sign-in reads once the password is right, in one round trip. */
export async function signInReads(c: C, accountId: string, now: number): Promise<SignInReads> {
  const device = await signInDevice(c, accountId, now);
  const [keys, codes, service, known] = await c.env.DB.batch([keysStatement(c, accountId), codeRowStatement(c, accountId), device.service, device.known]);
  const n = keys?.results?.length ?? 0;
  return {
    // World ID is a second step only next to a key, and a key alone already makes this list non-empty
    kinds: kindsOf(c, n, codeKindsOfRow(codes?.results?.[0] ?? null), false),
    device,
    service: !!service?.results?.length,
    known: (known?.results?.[0] as Known | undefined) ?? null,
  };
}

/**
 * The session of a sign-in whose password was right and that has no second step: in one batch, in the order
 * the statements had one by one. null: the batch failed and nothing was written (the caller takes the old path).
 * `limitKey` = the failure count to forget; `keys` = the keys claimAttempt counted this try under.
 */
export async function finishSignIn(
  c: C,
  o: { accountId: string; now: number; pubJwk: string | null; enrollOnly: boolean; auditKind: string; limitKey: string; keys: [string, number][]; reads: SignInReads },
) {
  const s = await sessionStatements(c, o.accountId, o.now, o.pubJwk, o.enrollOnly);
  const claim = releaseWith(c, o.keys);
  const head = [
    c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(o.limitKey),
    auditStatement(c, o.accountId, o.auditKind),
    // audit T-06: the device is written down before the session's row (a service account has no device list)
    ...(o.reads.service ? [] : o.reads.device.record),
    s.insert,
  ];
  let res: D1Result[];
  try {
    res = await c.env.DB.batch([...head, s.trim, ...claim.statements]);
  } catch (e) {
    console.error("sign-in batch", String((e as Error)?.message ?? e).slice(0, 200));
    return null;
  }
  claim.settled();
  audited(c);
  // a new device mails the owner (read before this session's row was there)
  if (!o.reads.service && isNewDevice(o.reads.known)) {
    try {
      await notifyAccount(c, o.accountId, "new_device");
    } catch (e) {
      console.error("sign-in notice", String((e as Error)?.message ?? e).slice(0, 200));
    }
  }
  // ASVS V7.1.2: sessions past POLICY.maxSessions ended
  if (res[head.length]?.meta.changes) await audit(c, o.accountId, "session_limit_end");
  return s.answer;
}

