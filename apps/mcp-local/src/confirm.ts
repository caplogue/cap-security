// Out-of-band confirmation: the user, not the AI, types the master password.
//
// Production: a one-time page on 127.0.0.1 with a random 256-bit path. The page
// asks for the master password (to unlock, or to approve one reveal). Knowing the
// URL is not enough to approve anything: approval needs the master password, which
// the AI never receives. Tests: an explicit constructor option replaces the page.
import { execFile } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { type IncomingMessage, type Server, type ServerResponse, createServer } from "node:http";
import type { AddressInfo } from "node:net";

export type ConfirmRequest =
  | { kind: "unlock"; email: string }
  | { kind: "reveal"; email: string; itemId: string; title: string; field: string }
  /** copy one field to the OS clipboard (audit T-30): the value is never shown to the assistant */
  | { kind: "fill"; email: string; itemId: string; title: string; field: string }
  /** create a new item (audit T-31): what the assistant wants to write, shown before anything is stored */
  | { kind: "add"; email: string; title: string; username: string | null; url: string | null }
  /** change an item (v1.1): which fields change is shown, never the new secret values */
  | { kind: "update"; email: string; itemId: string; title: string; changes: string[] }
  /** delete an item for good (v1.1) */
  | { kind: "delete"; email: string; itemId: string; title: string; secret?: "service-token" };

/** A service account has no master password: its delete is approved by pasting the token itself (#4298). */
const viaToken = (r: ConfirmRequest): boolean => r.kind === "delete" && r.secret === "service-token";

/** What the user decided. `password` is checked by the verifier, never stored. */
export type Decision = { approve: false } | { approve: true; password: string };

/**
 * TEST ONLY. Answers confirmations in-process instead of opening the local page.
 * Can only be set through the `testOnlyConfirm` constructor option of the MCP
 * server — never from an environment variable or a tool argument.
 */
export type TestConfirmHook = (req: ConfirmRequest) => Decision | Promise<Decision>;

/** Checks the master password typed by the user. Returns an error message, or null when accepted. */
export type Verifier = (password: string) => Promise<string | null>;

export type PendingState = "pending" | "approved" | "denied" | "expired";

export interface Pending {
  key: string;
  req: ConfirmRequest;
  url: string | null;
  state: PendingState;
  expiresAt: number;
  attempts: number;
  /** Resolves when the request leaves the "pending" state. */
  settled: Promise<void>;
}

interface Entry extends Pending {
  /** a request to the owner's phone made for the same approval (#2697, phone.ts) */
  phone?: { code: string; cancel: () => void };
  token: string;
  verify: Verifier;
  settle: () => void;
}

const MAX_ATTEMPTS = 5;
const MAX_BODY = 4096;

export interface BrokerOptions {
  appName: string;
  now: () => number;
  ttlMs?: number;
  openBrowser?: boolean;
  log?: (msg: string) => void;
  testOnlyConfirm?: TestConfirmHook;
}

export class ConfirmBroker {
  private readonly entries = new Map<string, Entry>();
  private server: Server | null = null;
  private port = 0;
  private readonly ttlMs: number;
  private readonly opts: BrokerOptions;

  constructor(opts: BrokerOptions) {
    this.opts = opts;
    this.ttlMs = opts.ttlMs ?? 5 * 60_000;
  }

  /** Latest request for this key (e.g. "reveal:<id>:password"), after expiry checks. */
  find(key: string): Pending | null {
    const e = this.entries.get(key);
    if (!e) return null;
    this.expire(e);
    return e;
  }

  /** Remove a request (after its result has been used once). */
  consume(key: string): void {
    const e = this.entries.get(key);
    if (!e) return;
    e.phone?.cancel();
    if (e.state === "pending") {
      e.state = "denied";
      e.settle();
    }
    this.entries.delete(key);
  }

  /** Cancel everything (on lock). */
  clear(): void {
    for (const k of [...this.entries.keys()]) this.consume(k);
  }

  /** Ties a phone request (#2697) to the pending approval: it is taken back when the approval ends here. */
  attachPhone(key: string, phone: { code: string; cancel: () => void }): boolean {
    const e = this.entries.get(key);
    if (!e || e.state !== "pending") return false;
    e.phone = phone;
    return true;
  }

  /** The code the phone shows for this approval, when one was asked. */
  phoneCode(key: string): string | null {
    return this.entries.get(key)?.phone?.code ?? null;
  }

  /** The owner's phone answered (#2697): approved only after the answer was checked by the caller. */
  settle(key: string, state: "approved" | "denied"): void {
    const e = this.entries.get(key);
    if (e) this.finish(e, state);
  }

  pending(): { kind: string; url: string | null; item_id?: string; field?: string; phone_code?: string }[] {
    const out = [];
    for (const e of this.entries.values()) {
      this.expire(e);
      if (e.state !== "pending") continue;
      out.push({
        kind: e.req.kind,
        url: e.url,
        ...(e.phone ? { phone_code: e.phone.code } : {}),
        ...(e.req.kind === "reveal" || e.req.kind === "fill" ? { item_id: e.req.itemId, field: e.req.field } : {}),
      });
    }
    return out;
  }

  async open(key: string, req: ConfirmRequest, verify: Verifier): Promise<Pending> {
    this.consume(key);
    let settle!: () => void;
    const settled = new Promise<void>((r) => (settle = r));
    const e: Entry = {
      key,
      req,
      url: null,
      state: "pending",
      expiresAt: this.opts.now() + this.ttlMs,
      attempts: 0,
      settled,
      token: randomBytes(32).toString("base64url"),
      verify,
      settle,
    };
    this.entries.set(key, e);

    const hook = this.opts.testOnlyConfirm;
    if (hook) {
      const d = await hook(req);
      if (!d.approve) this.finish(e, "denied");
      else this.finish(e, (await verify(d.password)) === null ? "approved" : "denied");
      return e;
    }

    await this.listen();
    e.url = `http://127.0.0.1:${this.port}/c/${e.token}`;
    this.opts.log?.(`${this.opts.appName}: confirmation needed (${req.kind}) — open ${e.url}`);
    if (this.opts.openBrowser) openUrl(e.url);
    return e;
  }

  async close(): Promise<void> {
    this.clear();
    const s = this.server;
    this.server = null;
    if (s) await new Promise<void>((r) => s.close(() => r()));
  }

  private finish(e: Entry, state: PendingState) {
    if (e.state !== "pending") return;
    e.state = state;
    e.settle();
  }

  private expire(e: Entry) {
    if (e.state === "pending" && this.opts.now() > e.expiresAt) this.finish(e, "expired");
  }

  private listen(): Promise<void> {
    if (this.server) return Promise.resolve();
    const server = createServer((req, res) => {
      this.handle(req, res).catch(() => {
        if (!res.headersSent) res.writeHead(500);
        res.end();
      });
    });
    this.server = server;
    server.unref();
    return new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        this.port = (server.address() as AddressInfo).port;
        resolve();
      });
    });
  }

  private byToken(token: string): Entry | null {
    const want = Buffer.from(token);
    for (const e of this.entries.values()) {
      const have = Buffer.from(e.token);
      if (have.length === want.length && timingSafeEqual(have, want)) return e;
    }
    return null;
  }

  private async handle(req: IncomingMessage, res: ServerResponse) {
    const origin = `http://127.0.0.1:${this.port}`;
    // DNS rebinding / cross-site protection: only our exact host, only same-origin posts.
    if (req.headers.host !== `127.0.0.1:${this.port}`) return this.deny(res, 421, "host");
    const m = /^\/c\/([A-Za-z0-9_-]{43})$/.exec(req.url ?? "");
    const e = m ? this.byToken(m[1]!) : null;
    if (!e) return this.deny(res, 404, "notfound");
    this.expire(e);
    if (e.state !== "pending") return this.deny(res, 410, "closed", e.state);

    if (req.method === "GET") return send(res, 200, this.form(e));
    if (req.method !== "POST") return this.deny(res, 405, "method");
    if (req.headers.origin && req.headers.origin !== origin) return this.deny(res, 403, "origin");
    const sfs = req.headers["sec-fetch-site"];
    if (sfs && sfs !== "same-origin" && sfs !== "none") return this.deny(res, 403, "origin");

    const body = await readBody(req);
    if (body === null) return this.deny(res, 413, "large");
    const f = new URLSearchParams(body);
    if (f.get("action") === "deny") {
      this.finish(e, "denied");
      return send(res, 200, page(this.opts.appName, "断りました / Denied", "<p>断りました。何も渡していません。このタブは閉じてかまいません。</p><p class=\"muted\" lang=\"en\">Denied. Nothing was disclosed. You can close this tab.</p>"));
    }
    const pw = f.get("password") ?? "";
    if (!pw) return send(res, 200, this.form(e, viaToken(e.req) ? "サービスアカウントのトークンを入れてください。 / Enter the service account token." : "マスターパスワードを入れてください。 / Enter your master password."));
    // Counted before the check runs: parallel submissions cannot each get a free guess.
    if (++e.attempts > MAX_ATTEMPTS) {
      this.finish(e, "denied");
      return this.deny(res, 403, "toomany");
    }
    const err = await e.verify(pw);
    if (e.state !== "pending") return this.deny(res, 410, "closed", e.state);
    if (err === null) {
      this.finish(e, "approved");
      const [ja, en] = {
        unlock: ["金庫を開きました。", "The vault is unlocked."],
        add: ["承認しました。項目を作ります。", "Approved: the item will be created."],
        update: ["承認しました。項目を変えます。", "Approved: the item will be changed."],
        delete: ["承認しました。項目をごみ箱へ移します。", "Approved: the item will be moved to the trash."],
        fill: ["この 1 件だけ承認しました。", "Approved for this one item."],
        reveal: ["この 1 件だけ承認しました。", "Approved for this one item."],
      }[e.req.kind];
      return send(res, 200, page(this.opts.appName, "済みました / Done", `<p>${ja}このタブを閉じて、AI のアプリに戻ってください。</p><p class="muted" lang="en">${en} You can close this tab and return to your assistant.</p>`));
    }
    if (e.attempts >= MAX_ATTEMPTS) {
      this.finish(e, "denied");
      return this.deny(res, 403, "toomany");
    }
    return send(res, 200, this.form(e, err));
  }

  /**
   * #3361: every refusal says what happened, why, and what to do next, in Japanese and English
   * (both, so nothing depends on the OS language). Only the words change: the checks and status codes are as before.
   */
  private deny(res: ServerResponse, status: number, kind: DenyKind, state?: PendingState) {
    const [title, ja, en] = DENY[kind](state);
    return send(res, status, page(this.opts.appName, title, `<p>${ja}</p><p class="muted" lang="en">${en}</p>`));
  }

  private form(e: Entry, error?: string): string {
    const r = e.req;
    const what =
      r.kind === "unlock"
        ? `<p>Your AI assistant asks to <b>unlock</b> the vault of <b>${esc(r.email)}</b> for this session.</p>`
        : r.kind === "add"
          ? `<p>Your AI assistant asks to <b>create a new item</b> in the vault of <b>${esc(r.email)}</b>:</p>` +
            `<p class="item">${esc(r.title)}</p>` +
            `<p>Username: <b>${esc(r.username ?? "(none)")}</b><br>URL: <b>${esc(r.url ?? "(none)")}</b></p>` +
            `<p class="muted">A new random password is made on this computer after you approve. Check the URL: an item with a look-alike address would later fill your password into that site.</p>`
        : r.kind === "update"
          ? `<p>Your AI assistant asks to <b>change</b> this item in the vault of <b>${esc(r.email)}</b>:</p><p class="item">${esc(r.title)}</p>` +
            `<p>Fields that change: <b>${esc(r.changes.join(", "))}</b></p>` +
            `<p class="muted">item ${esc(r.itemId)} · the old password stays in the item's history. Check a changed URL: a look-alike address would later fill your password into that site.</p>`
        : r.kind === "delete"
          ? `<p>Your AI assistant asks to <b>delete</b> this item from the vault of <b>${esc(r.email)}</b>:</p><p class="item">${esc(r.title)}</p>` +
            `<p class="muted">item ${esc(r.itemId)} · it goes to the trash: you can put it back in the app for 30 days.</p>`
        : r.kind === "fill"
          ? `<p>Your AI assistant asks to <b>copy the ${esc(r.field)}</b> of this item to the clipboard:</p><p class="item">${esc(r.title)}</p>` +
            `<p class="muted">item ${esc(r.itemId)} · the value goes to this computer's clipboard only (cleared after a short time), is not shown to the assistant, and the copy is recorded in the audit log.</p>`
          : `<p>Your AI assistant asks to <b>see the ${esc(r.field)}</b> of:</p><p class="item">${esc(r.title)}</p>` +
            `<p class="muted">item ${esc(r.itemId)} · the value will be shown to the assistant once and recorded in the audit log.</p>`;
    const err = error ? `<p class="err">${esc(error)}</p>` : "";
    const approve = { unlock: "開く（Unlock）", add: "この項目を作る（Create）", update: "この項目を変える（Change）", delete: "ごみ箱へ移す（Move to trash）", fill: "クリップボードに写す（Copy）", reveal: "見せるのを承認する（Approve）" }[r.kind];
    return page(
      this.opts.appName,
      { unlock: "金庫を開く / Unlock", add: "新しい項目の承認 / Approve new item", update: "変更の承認 / Approve change", delete: "削除の承認 / Approve delete", fill: "クリップボードへの写しの承認 / Approve copy", reveal: "表示の承認 / Approve reveal" }[r.kind],
      `${what}${err}
<form method="post" autocomplete="off">
  <label>${viaToken(r) ? "サービスアカウントのトークン（Service account token, capsa_…）" : "マスターパスワード（Master password）"}<input type="password" name="password" autofocus required></label>
  <div class="row"><button name="action" value="approve">${approve}</button>
  <button name="action" value="deny" formnovalidate class="secondary">断る（Deny）</button></div>
</form>
<p class="muted">自分で頼んだものだけ承認してください。AI がこのページに代わりに答えることはできません。<br><span lang="en">Only approve requests you started. The assistant cannot answer this page for you.</span></p>`,
    );
  }
}

type DenyKind = "host" | "notfound" | "closed" | "method" | "origin" | "large" | "toomany";
const ASK_AGAIN_JA = "AI にもう一度「金庫を開いて」などと頼み、新しく出た URL を開いてください。";
const ASK_AGAIN_EN = "Ask your assistant again and open the new URL it gives.";
const STATE_JA: Record<string, string> = { approved: "承認済み", denied: "断り済み", expired: "期限切れ（5 分）", pending: "待ち" };
/** [title, Japanese line, English line] for each refusal (#3361) */
const DENY: Record<DenyKind, (state?: PendingState) => [string, string, string]> = {
  host: () => ["開けません / Wrong address", `このページは 127.0.0.1 のアドレスでしか開けないため、安全のために止めました。${ASK_AGAIN_JA}`, `Stopped for safety: this page opens only at its 127.0.0.1 address. ${ASK_AGAIN_EN}`],
  notfound: () => ["見つかりません / Not found", `この確認ページは使い終わったか、5 分の期限が切れました。${ASK_AGAIN_JA}`, `This link is not valid: it was already used or its 5 minutes ran out. ${ASK_AGAIN_EN}`],
  closed: (st) => ["終わっています / Closed", `この確認は終わっています（${STATE_JA[st ?? ""] ?? st}）。このタブは閉じてかまいません。続けるときは、${ASK_AGAIN_JA}`, `This request is ${st}. You can close this tab. To go on, ${ASK_AGAIN_EN.charAt(0).toLowerCase()}${ASK_AGAIN_EN.slice(1)}`],
  method: () => ["受け付けません / Not allowed", `このページへの送り方が違うため受け付けませんでした。開いたページのボタンから送ってください。`, `This kind of request is not accepted. Use the buttons on the page.`],
  origin: () => ["止めました / Stopped", `このページの外から送られた形になったため、安全のために止めました。${ASK_AGAIN_JA}続く場合は AI のアプリを開き直してください（cap-mcp が古いままの可能性があります）。`, `Stopped for safety: the form looked as if it came from outside this page. ${ASK_AGAIN_EN} If it keeps happening, restart the AI app (cap-mcp may be an old version).`],
  large: () => ["大きすぎます / Too large", `送られた内容が大きすぎるため受け付けませんでした。開き直して、もう一度入れてください。`, `What was sent is too large. Reload the page and try again.`],
  toomany: () => ["止めました / Denied", `5 回続けて違ったため、この確認は止めました。${ASK_AGAIN_JA}`, `Too many wrong attempts (5): this request is stopped. ${ASK_AGAIN_EN}`],
};

function readBody(req: IncomingMessage): Promise<string | null> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        resolve(null);
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function send(res: ServerResponse, status: number, html: string) {
  res.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    // Not "no-referrer": with it a browser posts the form with "Origin: null", which the origin check refuses (every approval ended in 403).
    "referrer-policy": "same-origin",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  });
  res.end(html);
}

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

function page(app: string, title: string, body: string) {
  return `<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · ${esc(app)}</title><style>
body{font:16px/1.5 system-ui,sans-serif;max-width:30rem;margin:3rem auto;padding:0 1rem;color:#111}
h1{font-size:1.25rem}label{display:block;margin:1rem 0}input{display:block;width:100%;padding:.5rem;font-size:1rem;margin-top:.25rem;box-sizing:border-box}
.row{display:flex;gap:.5rem}button{padding:.5rem 1rem;font-size:1rem;cursor:pointer}.secondary{background:#eee}
.item{font-weight:600;font-size:1.1rem}.muted{color:#666;font-size:.875rem}.err{color:#b00}
</style></head><body><h1>${esc(app)} — ${esc(title)}</h1>${body}</body></html>`;
}

/** Open a URL in the default browser without a shell (and without PowerShell on Windows). */
function openUrl(url: string) {
  const [cmd, args] =
    process.platform === "win32"
      ? ["rundll32", ["url.dll,FileProtocolHandler", url]]
      : process.platform === "darwin"
        ? ["open", [url]]
        : ["xdg-open", [url]];
  try {
    execFile(cmd, args, { windowsHide: true }, () => {}).unref();
  } catch {
    // The URL is also returned by the tool, so the user can open it by hand.
  }
}
