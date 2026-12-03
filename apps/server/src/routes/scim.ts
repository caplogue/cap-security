// ---------- user provisioning (SCIM 2.0, RFC 7643 / 7644) ----------
//
// The company's directory (Microsoft Entra ID, Okta, Google, ...) says who may use this
// server. Only /Users is offered. A SCIM user is a permission, not an account: the person
// still creates their account (and master password) themselves, and only then can it be
// used. Turning someone off (active=false, or DELETE) ends their sessions and stops every
// sign-in; nothing in their vault is deleted, and turning them on again lets them back in.
// Off (404) unless SCIM_TOKEN is set.

import { type Hono, type MiddlewareHandler } from "hono";
import { newId, utf8 } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { constantTimeEqual, normEmail, sha256Hex } from "../util.ts";
import { type App, audit, type C, ipOf, isLimited, recordFailure } from "../http.ts";

const USER = "urn:ietf:params:scim:schemas:core:2.0:User";
const LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERR = "urn:ietf:params:scim:api:messages:2.0:Error";
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const BASE = "/api/scim/v2";

interface Row {
  id: string;
  user_name: string;
  external_id: string | null;
  display_name: string | null;
  active: number;
  created_at: number;
  updated_at: number;
}

const scimJson = (c: C, body: unknown, status = 200) =>
  c.body(JSON.stringify(body), status as 200, { "content-type": "application/scim+json; charset=utf-8" });
const scimError = (c: C, status: number, detail: string, scimType?: string) =>
  scimJson(c, { schemas: [ERR], status: String(status), ...(scimType ? { scimType } : {}), detail }, status);

function resource(c: C, r: Row) {
  return {
    schemas: [USER],
    id: r.id,
    userName: r.user_name,
    ...(r.external_id ? { externalId: r.external_id } : {}),
    ...(r.display_name ? { displayName: r.display_name } : {}),
    active: r.active === 1,
    emails: [{ value: r.user_name, primary: true, type: "work" }],
    meta: {
      resourceType: "User",
      created: new Date(r.created_at).toISOString(),
      lastModified: new Date(r.updated_at).toISOString(),
      location: new URL(`${BASE}/Users/${r.id}`, c.req.url).toString(),
    },
  };
}

const requireScim: MiddlewareHandler<App> = async (c, next) => {
  const token = c.get("cfg").scimToken;
  if (!token) return c.json({ error: "not found" }, 404);
  const ip = ipOf(c);
  const now = Date.now();
  const keys: [string, number][] = [
    [`scim:${ip}`, POLICY.scimMaxPerIp],
    [`ip:${ip}`, POLICY.loginMaxPerIp],
  ];
  if (await isLimited(c.env.DB, keys, now)) return scimError(c as C, 429, "too many attempts");
  const given = /^Bearer (\S{1,512})$/.exec(c.req.header("authorization") ?? "")?.[1] ?? "";
  if (!constantTimeEqual(await sha256Hex(utf8(given)), await sha256Hex(utf8(token)))) {
    await recordFailure(c.env.DB, keys, now);
    await audit(c as C, null, "scim_auth_fail");
    return scimError(c as C, 401, "unauthorized");
  }
  await next();
};

/** SCIM booleans arrive as true, "true" or "True" (Entra ID). */
function bool(v: unknown): boolean | null {
  if (typeof v === "boolean") return v;
  if (typeof v === "string" && /^(true|false)$/i.test(v)) return v.toLowerCase() === "true";
  return null;
}
const optText = (v: unknown, max: number): string | null | undefined =>
  v === undefined ? undefined : v === null ? null : typeof v === "string" && v.length <= max ? v : undefined;

/** userName, or the primary (else first) email. Must be an email: it is what the person signs in with. */
function userNameOf(b: Record<string, unknown>): string | null {
  const direct = normEmail(b.userName);
  if (direct) return direct;
  const emails = Array.isArray(b.emails) ? (b.emails as { value?: unknown; primary?: unknown }[]) : [];
  return normEmail((emails.find((e) => e?.primary === true) ?? emails[0])?.value);
}

async function body(c: C): Promise<Record<string, unknown> | null> {
  try {
    const v = JSON.parse(await c.req.text());
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

const byId = (c: C, id: string) => c.env.DB.prepare("SELECT * FROM scim_user WHERE id = ?").bind(id).first<Row>();

/** The account for this email follows the directory: off = no sign-in and no sessions, on = back. */
function follow(c: C, email: string, active: boolean, now: number) {
  return active
    ? [c.env.DB.prepare("UPDATE account SET disabled_at = NULL WHERE email = ?").bind(email)]
    : [
        c.env.DB.prepare("UPDATE account SET disabled_at = COALESCE(disabled_at, ?) WHERE email = ?").bind(now, email),
        c.env.DB.prepare("DELETE FROM session WHERE account_id IN (SELECT id FROM account WHERE email = ?)").bind(email),
      ];
}

/** Writes the new state of one user. Refuses a rename once the person has an account (their keys are tied to it). */
async function save(c: C, before: Row, next: { userName: string; externalId: string | null; displayName: string | null; active: boolean }) {
  const now = Date.now();
  if (next.userName !== before.user_name) {
    if (await c.env.DB.prepare("SELECT 1 AS x FROM account WHERE email = ?").bind(before.user_name).first()) {
      return scimError(c, 409, "userName cannot change once the person has an account", "mutability");
    }
    if (await c.env.DB.prepare("SELECT 1 AS x FROM scim_user WHERE user_name = ? AND id != ?").bind(next.userName, before.id).first()) {
      return scimError(c, 409, "userName is already in use", "uniqueness");
    }
  }
  await c.env.DB.batch([
    c.env.DB.prepare("UPDATE scim_user SET user_name = ?, external_id = ?, display_name = ?, active = ?, updated_at = ? WHERE id = ?").bind(
      next.userName,
      next.externalId,
      next.displayName,
      next.active ? 1 : 0,
      now,
      before.id,
    ),
    ...follow(c, next.userName, next.active, now),
  ]);
  if (before.active === 1 && !next.active) await audit(c, null, "scim_deactivate");
  return scimJson(c, resource(c, (await byId(c, before.id))!));
}

export function scimRoutes(app: Hono<App>) {
  app.use(`${BASE}/*`, requireScim);

  app.get(`${BASE}/ServiceProviderConfig`, (c) =>
    scimJson(c, {
      schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
      patch: { supported: true },
      bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: POLICY.scimMaxPage },
      changePassword: { supported: false },
      sort: { supported: false },
      etag: { supported: false },
      authenticationSchemes: [{ type: "oauthbearertoken", name: "Bearer token", description: "SCIM_TOKEN of this server", primary: true }],
    }),
  );
  app.get(`${BASE}/ResourceTypes`, (c) =>
    scimJson(c, {
      schemas: [LIST],
      totalResults: 1,
      Resources: [
        { schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "User", name: "User", endpoint: "/Users", schema: USER },
      ],
    }),
  );
  app.get(`${BASE}/Schemas`, (c) => {
    const attr = (name: string, type: string, extra: Record<string, unknown> = {}) => ({
      name,
      type,
      multiValued: false,
      required: false,
      caseExact: false,
      mutability: "readWrite",
      returned: "default",
      uniqueness: "none",
      ...extra,
    });
    return scimJson(c, {
      schemas: [LIST],
      totalResults: 1,
      Resources: [
        {
          schemas: ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
          id: USER,
          name: "User",
          attributes: [
            attr("userName", "string", { required: true, uniqueness: "server" }),
            attr("externalId", "string", { caseExact: true }),
            attr("displayName", "string"),
            attr("active", "boolean"),
          ],
        },
      ],
    });
  });

  app.get(`${BASE}/Users`, async (c) => {
    const startIndex = Math.max(1, Number.parseInt(c.req.query("startIndex") ?? "1", 10) || 1);
    const count = Math.min(POLICY.scimMaxPage, Math.max(0, Number.parseInt(c.req.query("count") ?? String(POLICY.scimMaxPage), 10) || 0));
    const filter = c.req.query("filter");
    let where = "";
    let args: unknown[] = [];
    if (filter) {
      const m = /^\s*(userName|externalId)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$/i.exec(filter);
      if (!m) return scimError(c, 400, "only `userName eq \"...\"` and `externalId eq \"...\"` filters are supported", "invalidFilter");
      const value = m[2]!.replace(/\\(.)/g, "$1");
      if (m[1]!.toLowerCase() === "username") {
        where = "WHERE user_name = ?";
        args = [normEmail(value) ?? value.toLowerCase()];
      } else {
        where = "WHERE external_id = ?";
        args = [value];
      }
    }
    const total = await c.env.DB.prepare(`SELECT COUNT(*) AS n FROM scim_user ${where}`).bind(...args).first<{ n: number }>();
    const { results } = await c.env.DB.prepare(`SELECT * FROM scim_user ${where} ORDER BY created_at, id LIMIT ? OFFSET ?`)
      .bind(...args, count, startIndex - 1)
      .all<Row>();
    return scimJson(c, {
      schemas: [LIST],
      totalResults: total?.n ?? 0,
      startIndex,
      itemsPerPage: results.length,
      Resources: results.map((r) => resource(c, r)),
    });
  });

  app.post(`${BASE}/Users`, async (c) => {
    const b = await body(c);
    if (!b) return scimError(c, 400, "invalid request", "invalidSyntax");
    const userName = userNameOf(b);
    if (!userName) return scimError(c, 400, "userName must be an email address", "invalidValue");
    const externalId = optText(b.externalId, 512);
    const displayName = optText(b.displayName, 200);
    const active = b.active === undefined ? true : bool(b.active);
    if (externalId === undefined && b.externalId !== undefined) return scimError(c, 400, "invalid externalId", "invalidValue");
    if (displayName === undefined && b.displayName !== undefined) return scimError(c, 400, "invalid displayName", "invalidValue");
    if (active === null) return scimError(c, 400, "invalid active", "invalidValue");
    const now = Date.now();
    const id = newId();
    const [ins] = await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO scim_user (id, user_name, external_id, display_name, active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_name) DO NOTHING`,
      ).bind(id, userName, externalId ?? null, displayName ?? null, active ? 1 : 0, now, now),
    ]);
    if (!ins!.meta.changes) return scimError(c, 409, "userName is already in use", "uniqueness");
    await c.env.DB.batch(follow(c, userName, active, now));
    await audit(c, null, "scim_create");
    return scimJson(c, resource(c, (await byId(c, id))!), 201);
  });

  app.get(`${BASE}/Users/:id`, async (c) => {
    const r = await byId(c, c.req.param("id"));
    return r ? scimJson(c, resource(c, r)) : scimError(c, 404, "not found");
  });

  app.put(`${BASE}/Users/:id`, async (c) => {
    const before = await byId(c, c.req.param("id"));
    if (!before) return scimError(c, 404, "not found");
    const b = await body(c);
    if (!b) return scimError(c, 400, "invalid request", "invalidSyntax");
    const userName = userNameOf(b);
    const externalId = optText(b.externalId, 512);
    const displayName = optText(b.displayName, 200);
    const active = b.active === undefined ? true : bool(b.active);
    if (!userName || active === null || (externalId === undefined && b.externalId !== undefined) || (displayName === undefined && b.displayName !== undefined)) {
      return scimError(c, 400, "invalid request", "invalidValue");
    }
    return save(c, before, { userName, externalId: externalId ?? null, displayName: displayName ?? null, active });
  });

  app.patch(`${BASE}/Users/:id`, async (c) => {
    const before = await byId(c, c.req.param("id"));
    if (!before) return scimError(c, 404, "not found");
    const b = await body(c);
    const ops = b?.Operations;
    if (!b || !Array.isArray(ops) || ops.length === 0 || ops.length > 20) return scimError(c, 400, "invalid request", "invalidSyntax");
    if (Array.isArray(b.schemas) && !b.schemas.includes(PATCH)) return scimError(c, 400, "invalid request", "invalidSyntax");
    const next = { userName: before.user_name, externalId: before.external_id, displayName: before.display_name, active: before.active === 1 };
    const set = (path: string, value: unknown, remove: boolean): boolean => {
      switch (path.toLowerCase()) {
        case "active": {
          const v = remove ? null : bool(value);
          if (v === null) return false;
          next.active = v;
          return true;
        }
        case "username":
        case 'emails[type eq "work"].value':
        case "emails[primary eq true].value": {
          const v = remove ? null : normEmail(value);
          if (!v) return false;
          next.userName = v;
          return true;
        }
        case "externalid": {
          const v = remove ? null : optText(value, 512);
          if (v === undefined) return false;
          next.externalId = v;
          return true;
        }
        case "displayname": {
          const v = remove ? null : optText(value, 200);
          if (v === undefined) return false;
          next.displayName = v;
          return true;
        }
        default:
          // Attributes this server does not keep (name.givenName, title, ...) are accepted and ignored.
          return true;
      }
    };
    for (const raw of ops) {
      const op = String((raw as { op?: unknown })?.op ?? "").toLowerCase();
      const path = (raw as { path?: unknown }).path;
      const value = (raw as { value?: unknown }).value;
      if (!["add", "replace", "remove"].includes(op)) return scimError(c, 400, "invalid op", "invalidSyntax");
      if (typeof path === "string") {
        if (!set(path, value, op === "remove")) return scimError(c, 400, `invalid value for ${path}`, "invalidValue");
      } else if (op !== "remove" && value && typeof value === "object" && !Array.isArray(value)) {
        for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
          if (!set(k, v, false)) return scimError(c, 400, `invalid value for ${k}`, "invalidValue");
        }
      } else {
        return scimError(c, 400, "invalid request", "noTarget");
      }
    }
    return save(c, before, next);
  });

  app.delete(`${BASE}/Users/:id`, async (c) => {
    const r = await byId(c, c.req.param("id"));
    if (!r) return scimError(c, 404, "not found");
    const now = Date.now();
    await c.env.DB.batch([c.env.DB.prepare("DELETE FROM scim_user WHERE id = ?").bind(r.id), ...follow(c, r.user_name, false, now)]);
    await audit(c, null, "scim_delete");
    return c.body(null, 204);
  });
}

/** When SCIM is on, only people the directory lists (and has on) may create an account. */
export async function scimAllows(c: C, email: string): Promise<boolean> {
  if (!c.get("cfg").scimToken) return true;
  return !!(await c.env.DB.prepare("SELECT 1 AS x FROM scim_user WHERE user_name = ? AND active = 1").bind(email).first());
}
