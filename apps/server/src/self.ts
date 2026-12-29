// The open edition: everything a person or a company needs to run their own vault.
// No plans, no limits beyond POLICY, no billing. src/edition.ts chooses the edition;
// the hosted service plugs its own in at the same seams (the Edition interface).
import type { Hono } from "hono";
import { type Config, type Env, POLICY } from "./config.ts";
import { type App, type C, requireSession } from "./http.ts";
import { countOf } from "./attachments.ts";

/** 402/413 answers about adding a file; null = allowed. */
export type AddCheck =
  | null
  | { status: 402; body: { error: string; [k: string]: unknown } }
  | { status: 413; body: { error: "file too large"; max_bytes: number } };

export interface AttachRule {
  /** the answer for one more file of `size` bytes when the uploader already has `count` (count is 0 when !counted) */
  verdict(size: number, count: number, acceptCharge: boolean): AddCheck;
  /** how many files the uploader may hold after this upload (the INSERT's ceiling) */
  ceiling(acceptCharge: boolean): number;
  /** false = the rule never looks at the count, so it is not read */
  counted: boolean;
}

/**
 * May a relayed alias of this account still forward mail? "full" = as usual; "lapsed" = the paid plan
 * ended at `since`: only senders known before then, a few per month, until `until`; "stopped" = no more.
 */
export type RelayGate = { state: "full" } | { state: "lapsed"; since: number; until: number; perMonth: number } | { state: "stopped" };

export interface Edition {
  /** how far relayed aliases of an account still forward (absent = always "full") */
  relayGate?(db: D1Database, cfg: Config, accountId: string, now: number): Promise<RelayGate>;
  /** null = one more is allowed; otherwise the 402 body. `current` is the count before the addition. */
  overLimit(db: D1Database, cfg: Config, accountId: string, key: "sharedVaultMembers" | "relayAliases", current: number): Promise<Record<string, unknown> | null>;
  attachRule(db: D1Database, cfg: Config, accountId: string): Promise<AttachRule>;
  /** true = users may add their own alias domains here (rows in user_domain) */
  userDomains(cfg: Config): boolean;
  /** extra routes (GET /api/plan at least) */
  routes(app: Hono<App>): void;
  /** daily cron work of the edition */
  scheduled(env: Env, cfg: Config, ctx: ExecutionContext): void;
  /** a cron of the edition's own (not the daily one): true = handled, the daily work is skipped */
  ownCron?(cron: string, env: Env, cfg: Config, ctx: ExecutionContext): boolean;
  /** after an account is deleted: the Cloudflare zones of its own alias domains (rows already gone) */
  afterAccountDelete?(cfg: Config, zoneIds: string[]): Promise<void>;
  /** a call passed ADMIN_TOKEN (requireAdmin): the operator's alert, if the edition has one */
  onAdmin?(c: C): void | Promise<void>;
  /** right after an account is created (any sign-up path) */
  afterRegister?(db: D1Database, cfg: Config, accountId: string, now: number): Promise<void>;
  /** #3101: ends loans past their end (deletes the read rows); the number ended. Absent = no loans in this edition */
  expireLoans?(db: D1Database, now: number): Promise<number>;
  /** #3493: a first pass over a new support request (run in waitUntil, never throws). Absent = only the operator answers */
  supportAnswer?(env: Env, x: { ticketId: string; accountId: string; body: string }): Promise<unknown>;
  /** #4442: checks a new support request against the edition's form (the kind, required there): an error, or null. Absent = no kind asked */
  supportCheck?(c: C, b: Record<string, unknown> | null): string | null;
  /** #4442: after a new support request was saved: the edition's record of the form (never the text; never throws) */
  supportSent?(c: C, b: Record<string, unknown> | null, accountId: string): void;
  /** #4379: POST /mcp with a Bearer value that is not a capmcp_ token: the connection it opens, or null. Absent = capmcp_ only */
  mcpBearer?(db: D1Database, cfg: Config, token: string): Promise<McpGrant | null>;
  /** #4379: the WWW-Authenticate of a 401 from POST /mcp (where to sign in). Absent / null = Bearer realm="mcp" */
  mcpChallenge?(c: C, cfg: Config, err?: string): string | null;
}

/** A connection that may call the remote MCP: whose account, with which scope; touch = the last_used_at write. */
export type McpGrant = {
  id: string;
  account_id: string;
  scope: "read" | "alias";
  last_used_at: number | null;
  expires_at: number | null;
  touch(now: number): D1PreparedStatement;
};

const NO_LIMIT: AttachRule = { verdict: () => null, ceiling: () => Number.MAX_SAFE_INTEGER, counted: false };

/** GET /api/plan of a server without plans: Infinity serializes as null (no limit). */
export async function selfPlan(db: D1Database, files: boolean, accountId: string) {
  return {
    cloud: false,
    domains: false,
    plan: "self",
    limits: { sharedVaultMembers: POLICY.maxVaultMembers, relayAliases: null, customDomains: 0, attachments: null, attachmentBytes: null },
    attachments: files ? { count: await countOf(db, accountId), included: null, extra_jpy_per_month: null } : null,
  };
}

export const selfEdition: Edition = {
  overLimit: async () => null,
  attachRule: async () => NO_LIMIT,
  userDomains: () => false,
  routes(app) {
    app.get("/api/plan", requireSession, async (c) => c.json(await selfPlan(c.env.DB, !!c.env.FILES, c.get("session").accountId)));
  },
  scheduled: () => {},
};
