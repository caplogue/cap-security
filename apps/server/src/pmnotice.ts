// #5396: keep a "new way into the account" notice (src/notify.ts) of the operator's own accounts, so that the
// hosted edition can hand it to the operator's task list and close it with "it was me" (src/cloud/pmlink.ts).
// Only accounts listed in PM_ACCOUNTS, and only with PM and PM_SVC_KEY set: a self-hosted server keeps nothing.
// The row holds the kind and the time; no address, no device.
import { toB64url, utf8 } from "@cap/core/encoding";
import type { Env } from "./config.ts";

type PmEnv = Pick<Env, "PM" | "PM_SVC_KEY" | "PM_ACCOUNTS">;

export const pmAccounts = (v: string | undefined): string[] =>
  String(v ?? "").split(",").map((s) => s.trim()).filter(Boolean);

/** On when the task list is reachable and `accountId` is one of the operator's own accounts. */
export const pmWatches = (env: PmEnv, accountId: string): boolean =>
  !!env.PM && !!env.PM_SVC_KEY && pmAccounts(env.PM_ACCOUNTS).includes(accountId);

/** The token of the "it was me" link of notice `id`: HMAC-SHA-256 under PM_SVC_KEY (nothing to store). */
export async function noticeToken(key: string, id: number): Promise<string> {
  const k = await crypto.subtle.importKey("raw", utf8(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toB64url(new Uint8Array(await crypto.subtle.sign("HMAC", k, utf8(`pm_notice:${id}`))));
}

/** Writes the notice down when the account is watched. Returns the row id, or null. Never throws. */
export async function notePmNotice(env: Pick<Env, "DB"> & PmEnv, accountId: string, kind: string, now = Date.now()): Promise<number | null> {
  try {
    if (!pmWatches(env, accountId)) return null;
    const row = await env.DB.prepare("INSERT INTO pm_notice (account_id, kind, created_at) VALUES (?, ?, ?) RETURNING id")
      .bind(accountId, kind, now)
      .first<{ id: number }>();
    return row ? Number(row.id) : null;
  } catch (e) {
    console.error("pm notice", String((e as Error)?.message ?? e).slice(0, 200));
    return null;
  }
}
