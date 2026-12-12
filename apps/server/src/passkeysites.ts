// #1671: the list of sites that accept passkeys, for the security check's "can switch to a passkey".
// Once a day (the 18:00 UTC cron) the server fetches 2factorauth/passkeys (CC BY 4.0), keeps only what the
// check needs (packages/core normalizePasskeySites) and stores it when it changed. A failed fetch keeps
// the version already stored. GET /api/passkey-sites hands the whole list to anyone: the client matches
// its items' URLs on the device, so no item URL is ever sent here.
import type { Hono } from "hono";
import { PASSKEY_SITES_URL, normalizePasskeySites } from "@cap/core/passkeysites";
import type { App } from "./http.ts";
import { outFetch } from "./outbound.ts";

const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

export type RefreshResult = "updated" | "same" | "kept";

/** Fetches the upstream list and stores it when it changed. Never throws: a failure keeps what is stored ("kept"). */
export async function refreshPasskeySites(db: D1Database, url = PASSKEY_SITES_URL, now = Date.now()): Promise<{ result: RefreshResult; sites?: number; error?: string }> {
  try {
    const r = await outFetch("passkeys", url, { headers: { accept: "application/json" } });
    if (!r.ok) return { result: "kept", error: `HTTP ${r.status}` };
    const sites = normalizePasskeySites(await r.json());
    const n = Object.keys(sites).length;
    if (!n) return { result: "kept", error: "empty list" };
    const body = JSON.stringify(sites);
    const sha = hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)));
    const old = await db.prepare("SELECT sha FROM passkey_sites WHERE id = 1").first<{ sha: string }>();
    if (old?.sha === sha) return { result: "same", sites: n };
    await db
      .prepare("INSERT INTO passkey_sites (id, sha, updated_at, body) VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET sha = excluded.sha, updated_at = excluded.updated_at, body = excluded.body")
      .bind(sha, now, body)
      .run();
    return { result: "updated", sites: n };
  } catch (e) {
    return { result: "kept", error: String((e as Error).message).slice(0, 200) };
  }
}

export function passkeySiteRoutes(app: Hono<App>) {
  app.get("/api/passkey-sites", async (c) => {
    const row = await c.env.DB.prepare("SELECT sha, updated_at, body FROM passkey_sites WHERE id = 1").first<{ sha: string; updated_at: number; body: string }>();
    const etag = row ? `"${row.sha.slice(0, 32)}"` : '"none"';
    if (c.req.header("if-none-match") === etag) return c.body(null, 304, { etag });
    // the body is already JSON: wrap it without parsing it again
    const text = `{"updated_at":${row ? row.updated_at : "null"},"sites":${row ? row.body : "{}"}}`;
    return c.body(text, 200, { "content-type": "application/json; charset=utf-8", etag });
  });
}
