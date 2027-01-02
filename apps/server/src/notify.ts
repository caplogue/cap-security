// Audit T-06: when a new way into the account appears, its owner gets one short mail.
//
// Passkey added or removed, a remote MCP token made, the second step changed (authenticator
// app on/off, security key added/removed, new backup codes), or a sign-in from a device the
// account has not used in the last 90 days. The mail says what, when, from which address and
// device, and what to do if it was not them. It never stops the operation: a failed send is
// written to the audit log (notice_fail). Without mail (no ALIAS_SENDER relay and no
// MAIL_API_KEY, the plain self-hosted setup) nothing is sent.
import { utf8 } from "@cap/core/encoding";
import { sendNotice } from "./emailcheck.ts";
import { notePmNotice } from "./pmnotice.ts";
import { audit, type C, ipOf, ONION_IP } from "./http.ts";
import { sha256Hex } from "./util.ts";

export type NoticeKind =
  | "passkey_add"
  | "passkey_remove"
  | "mcp_token_create"
  | "mcp_oauth_connect"
  | "totp_enable"
  | "totp_remove"
  | "backup_codes_new"
  | "security_key_add"
  | "security_key_remove"
  | "login_device_add"
  | "world_id_add"
  | "world_id_remove"
  | "new_device"
  | "recovery_reset"
  | "recovery_code_replaced"
  | "key_only_on"
  | "key_only_off"
  | "key_only_reset"
  | "key_pin_off"
  | "key_pin_on"
  | "audit_off"
  | "audit_on";

/** What happened, in English and Japanese. */
const WORDS: Record<NoticeKind, [string, string]> = {
  passkey_add: ["A passkey was added to your account.", "アカウントにパスキーが追加されました。"],
  passkey_remove: ["A passkey was removed from your account.", "アカウントからパスキーが外されました。"],
  mcp_token_create: ["A remote MCP token (access for an AI agent) was made.", "リモート MCP のトークン（AI エージェント用の入口）が作られました。"],
  mcp_oauth_connect: ["An AI app was connected to your account (remote MCP, through its \"Add connector\" box).", "AI のアプリがアカウントにつながりました（リモート MCP・アプリの「コネクタを追加」から）。"],
  totp_enable: ["Sign-in with an authenticator app was turned on.", "認証アプリによる 2 段階目のサインインが有効になりました。"],
  totp_remove: ["Sign-in with an authenticator app was turned off.", "認証アプリによる 2 段階目のサインインが解除されました。"],
  backup_codes_new: ["New backup codes were made (the old ones no longer work).", "回復用コードが作り直されました（前のコードは使えなくなりました）。"],
  security_key_add: ["A security key was added to your account.", "アカウントにセキュリティキーが追加されました。"],
  security_key_remove: ["A security key was removed from your account.", "アカウントからセキュリティキーが外されました。"],
  // #5584: from now on that phone signs in with the master password and its fingerprint, without the second step
  login_device_add: [
    "A phone was registered to sign in with the master password and its fingerprint, without the second step. You can remove it under Security in the vault.",
    "スマホが登録され、マスターパスワードと指紋だけ（2 段階目なし）でサインインできるようになりました。保管庫の「セキュリティ」から取り消せます。",
  ],
  world_id_add: ["World ID was turned on as a second step for your account.", "アカウントの 2 段階目に World ID が加わりました。"],
  world_id_remove: ["World ID was turned off as a second step for your account.", "アカウントの 2 段階目から World ID が外されました。"],
  key_only_on: [
    "Key-only mode was turned on: the vault now opens only with a security key or the recovery code.",
    "キー必須モードが有効になりました。保管庫はセキュリティキーか回復コードでしか開きません。",
  ],
  key_pin_off: [
    "Your security key's PIN is no longer asked on devices that were opened with it once. Whoever holds both the key and such a device can open the vault without the PIN.",
    "一度 PIN で開いた端末では、セキュリティキーの PIN を聞かないようになりました。キーとその端末の両方を手にした人は、PIN なしで保管庫を開けられます。",
  ],
  key_pin_on: ["Your security key's PIN is asked again on every device.", "どの端末でも、セキュリティキーの PIN を再び聞くようになりました。"],
  // #5728: the person's own audit log (routes/auditoff.ts)
  audit_off: [
    "The activity log of your account was turned off: sign-ins, vault reads and changes are no longer recorded (failures and refusals still are).",
    "アカウントの記録（監査ログ）が止められました。サインイン・保管庫の読み出し・変更は記録されません（失敗や断ったものは引き続き記録します）。",
  ],
  audit_on: ["The activity log of your account was turned back on.", "アカウントの記録（監査ログ）が再び有効になりました。"],
  key_only_off: ["Key-only mode was turned off: the master password opens the vault again.", "キー必須モードが解除されました。マスターパスワードで保管庫を開けるようになりました。"],
  key_only_reset: [
    "Your account was reset with the recovery code, which ended key-only mode. Register your security keys again.",
    "回復コードでアカウントが作り直され、キー必須モードが解除されました。セキュリティキーを登録し直してください。",
  ],
  // #5864: the recovery code was made again while signed in (routes/recovery.ts)
  recovery_code_replaced: [
    "A new recovery code was made for your account. The old one no longer works. Nothing else changed: your password, passkeys, security keys and devices stay as they were. If this was not you, sign in and change your master password.",
    "アカウントの回復コードが作り直されました。前の回復コードはもう使えません。ほかは何も変わっていません（パスワード・パスキー・セキュリティキー・端末はそのまま）。覚えがなければ、サインインしてマスターパスワードを変えてください。",
  ],
  new_device: ["Someone signed in to your account from a new device.", "新しい端末からアカウントにサインインがありました。"],
  // #1694 (ASVS V6.1.3, THREAT_MODEL C18): the moment a recovery code replaced the master password
  recovery_reset: [
    "Your master password was reset with your recovery code. Every device was signed out, and passkeys, security keys and the authenticator app were removed.",
    "回復コードでマスターパスワードが作り直されました。すべての端末がサインアウトされ、パスキー・セキュリティキー・認証アプリは外されました。",
  ],
};

/** A device counts as known for this long after its last sign-in. */
export const DEVICE_KNOWN_MS = 90 * 24 * 3600_000;

/** "Chrome on Windows" from a User-Agent; the first 60 characters when it is not recognised. */
export function shortUa(ua: string): string {
  if (!ua) return "unknown";
  const app = /\bEdg(?:e|A|iOS)?\//.test(ua)
    ? "Edge"
    : /\bOPR\//.test(ua)
      ? "Opera"
      : /\bFirefox\/|\bFxiOS\//.test(ua)
        ? "Firefox"
        : /\bElectron\//.test(ua)
          ? "CAP SECURITY desktop"
          : /\bChrome\/|\bCriOS\//.test(ua)
            ? "Chrome"
            : /\bSafari\//.test(ua)
              ? "Safari"
              : null;
  const os = /iPhone|iPad|iPod/.test(ua)
    ? "iOS"
    : /Android/.test(ua)
      ? "Android"
      : /Windows/.test(ua)
        ? "Windows"
        : /Mac OS X|Macintosh/.test(ua)
          ? "macOS"
          : /CrOS/.test(ua)
            ? "ChromeOS"
            : /Linux/.test(ua)
              ? "Linux"
              : null;
  if (app && os) return `${app} on ${os}`;
  return (app ?? os ?? ua.replace(/[\r\n]+/g, " ").slice(0, 60)) || "unknown";
}

const uaOf = (c: C) => (c.req.header("user-agent") ?? "").slice(0, 200);

/** Mails the owner of `accountId` about `kind`. Never throws; a failed send is audited as notice_fail. */
export async function notifyAccount(c: C, accountId: string, kind: NoticeKind): Promise<void> {
  // #5396: the operator's own accounts also get a task in the operator's task list (nothing without PM_*; never throws)
  await notePmNotice(c.env, accountId, kind);
  try {
    const cfg = c.get("cfg");
    if (!cfg.relay && !cfg.mail) return;
    // a service account (v1.1) has no mailbox: its owner sees it on the vault's service account list
    const row = await c.env.DB.prepare("SELECT email FROM account WHERE id = ? AND service_owner IS NULL").bind(accountId).first<{ email: string }>();
    if (!row) return;
    const app = cfg.appName;
    const now = new Date();
    const utc = now.toISOString().replace("T", " ").slice(0, 16) + " UTC";
    const jst = new Date(now.getTime() + 9 * 3600_000).toISOString().replace("T", " ").slice(0, 16) + " JST";
    const ip = ipOf(c);
    const where = ip === ONION_IP ? "Tor (onion)" : ip;
    const device = shortUa(uaOf(c));
    const vault = new URL(cfg.publicOrigin || c.req.url).origin + "/";
    const [en, ja] = WORDS[kind];
    const ok = await sendNotice(
      c.env,
      cfg,
      row.email,
      `${app}: ${en.replace(/\.$/, "")} / ${ja.replace(/。$/, "")}`,
      [
        en,
        "",
        `When:    ${utc}`,
        `Address: ${where}`,
        `Device:  ${device}`,
        "",
        "If this was you, there is nothing to do.",
        'If it was not, open your vault now, change your master password and use "Sign out all other devices".',
        vault,
        "",
        "----",
        "",
        ja,
        "",
        `日時：${jst}`,
        `IP：${where}`,
        `端末：${device}`,
        "",
        "ご自身の操作なら、何もする必要はありません。",
        "覚えがなければ、すぐに金庫を開いてマスターパスワードを変え、「ほかの端末をすべてサインアウト」でセッションを全部切ってください。",
        vault,
        "",
      ].join("\n"),
    );
    if (!ok) await audit(c, accountId, "notice_fail");
  } catch (e) {
    console.error("account notice", String((e as Error)?.message ?? e).slice(0, 200));
    try {
      await audit(c, accountId, "notice_fail");
    } catch {}
  }
}

/**
 * Called as a session is made, before its row is written. Records the device and mails the owner
 * when it is new: no session of the account and no sign-in in the last 90 days from the same
 * address and User-Agent. The very first device of an account (just signed up, or the first
 * sign-in after this check was added) is only recorded, so nobody is mailed about their own sign-up.
 */
export async function noteSignIn(c: C, accountId: string, now: number): Promise<void> {
  try {
    const d = await signInDevice(c, accountId, now);
    // a service account signs in from wherever it runs (CI, servers): no device list, no mail
    if (await d.service.first()) return;
    const r = await d.known.first<Known>();
    await c.env.DB.batch(d.record);
    if (isNewDevice(r)) await notifyAccount(c, accountId, "new_device");
  } catch (e) {
    console.error("sign-in notice", String((e as Error)?.message ?? e).slice(0, 200));
  }
}

export type Known = { in_session: number; seen: number; any_known: number };
/** New: no session of the account and no sign-in in the last 90 days from this address and User-Agent, and not the account's first device. */
export const isNewDevice = (r: Known | null | undefined): boolean => !!r && !r.in_session && !r.seen && !!r.any_known;

/**
 * The statements of noteSignIn (it runs them one by one; #3351: the sign-in sends the two reads in one batch
 * and the two writes with its other last statements, src/signin.ts): `service` = is it a service account,
 * `known` = what is known of this device, `record` = write the device down.
 */
export async function signInDevice(c: C, accountId: string, now: number) {
  const ip = ipOf(c);
  const ua = uaOf(c);
  const fp = await sha256Hex(utf8(`${ip}\n${ua}`));
  const since = now - DEVICE_KNOWN_MS;
  return {
    service: c.env.DB.prepare("SELECT 1 FROM account WHERE id = ? AND service_owner IS NOT NULL").bind(accountId),
    known: c.env.DB.prepare(
      `SELECT
         EXISTS (SELECT 1 FROM session WHERE account_id = ?1 AND ip = ?2 AND ua = ?3) AS in_session,
         EXISTS (SELECT 1 FROM device_seen WHERE account_id = ?1 AND fp = ?4 AND last_at >= ?5) AS seen,
         EXISTS (SELECT 1 FROM device_seen WHERE account_id = ?1) OR EXISTS (SELECT 1 FROM session WHERE account_id = ?1) AS any_known`,
    ).bind(accountId, ip, ua, fp, since),
    record: [
      c.env.DB.prepare(
        "INSERT INTO device_seen (account_id, fp, first_at, last_at) VALUES (?, ?, ?, ?) ON CONFLICT (account_id, fp) DO UPDATE SET last_at = excluded.last_at",
      ).bind(accountId, fp, now, now),
      c.env.DB.prepare("DELETE FROM device_seen WHERE account_id = ? AND last_at < ?").bind(accountId, since),
    ],
  };
}
