// ---------- email aliases (v0.3) and leak monitoring (v0.4) ----------
// Off (404) unless ALIAS_DOMAIN is set. The server stores alias addresses, a
// commitment to the site and per-message sender domains. It never learns the
// site: that link lives in the encrypted item.

import { type Hono, type MiddlewareHandler } from "hono";
import { COMMITMENT_RE } from "@cap/core/alias";
import { insertAlias, insertOwnAlias, insertStockAlias, listAliases, relayCount } from "../aliases.ts";
import { giveBackStock, takeStock, topUpStock } from "../aliasstock.ts";
import { POLICY, relayNotOpen } from "../config.ts";
import { aliasDomainFor, isActiveUserDomain } from "../userdomain.ts";
import { aliasBases, isServerAliasDomain, onServerAliasDomain, pickAliasDomain } from "../aliaspool.ts";
import { normEmail } from "../util.ts";
import { edition } from "../edition.ts";
import { sendDestLink } from "../destcheck.ts";
import { type App, audit, type C, idParam, json, overLimit, requireSession, stepUp, tooFast } from "../http.ts";

const requireAliases: MiddlewareHandler<App> = async (c, next) => {
  // An edition that adds users' own domains turns aliases on even without a server alias domain.
  if (!c.get("cfg").aliasDomain && !edition.userDomains(c.get("cfg"))) return c.json({ error: "not found" }, 404);
  await next();
};
const aliasIdOf = (c: C) => idParam(c);

export function aliasRoutes(app: Hono<App>) {
  // Relayed aliases (mail reaches this server) need an alias domain; the list, "own" aliases
  // (the user's own mail; a paid plan where plans are sold) and enable/disable work everywhere.
  app.get("/api/aliases/settings", requireAliases, requireSession, async (c) => {
    const row = await c.env.DB.prepare(
      "SELECT alias_destination, alias_destination_verified_at AS v, alias_dest_token_hash AS t, alias_dest_sent_at AS s FROM account WHERE id = ?",
    )
      .bind(c.get("session").accountId)
      .first<{ alias_destination: string | null; v: number | null; t: string | null; s: number | null }>();
    const relay = c.get("cfg").relay !== null;
    // The app reads the settings just before making an alias: keep the ready-made addresses filled.
    topUpStock(c.executionCtx, c.env.DB, c.get("cfg"));
    return c.json({
      enabled: true,
      domain: c.get("cfg").aliasDomain,
      destination: row?.alias_destination ?? null,
      // relay mode: mail is delivered only once the destination is proven (src/destcheck.ts)
      relay,
      destination_verified: relay ? !!row?.v : null,
      link_sent_at: relay && row?.t ? row.s : null,
    });
  });

  app.put("/api/aliases/settings", requireAliases, requireSession, async (c) => {
    const s = c.get("session");
    const up = await stepUp(c, "alias_destination");
    if (up) return up;
    const b = await json(c);
    const destination = b?.destination === null ? null : normEmail(b?.destination);
    if (destination === null && b?.destination !== null) return c.json({ error: "invalid destination" }, 400);
    // Forwarding to another alias would loop.
    if (destination && onServerAliasDomain(c.get("cfg"), destination)) return c.json({ error: "invalid destination" }, 400);
    // …and so would forwarding to a user's own alias domain (cloud edition).
    if (destination && (await isActiveUserDomain(c.env.DB, destination.slice(destination.lastIndexOf("@") + 1)))) {
      return c.json({ error: "invalid destination" }, 400);
    }
    const prev = await c.env.DB.prepare("SELECT alias_destination AS d FROM account WHERE id = ?").bind(s.accountId).first<{ d: string | null }>();
    const changed = (prev?.d ?? null) !== destination;
    if (changed) {
      // A new address has to be proven again; an old pending link must not prove it.
      await c.env.DB.prepare(
        "UPDATE account SET alias_destination = ?, alias_destination_verified_at = NULL, alias_dest_token_hash = NULL, alias_dest_sent_at = NULL WHERE id = ?",
      )
        .bind(destination, s.accountId)
        .run();
      await audit(c, s.accountId, "alias_destination");
    }
    const link = changed && destination ? await sendDestLink(c, s.accountId, true) : null;
    return c.json({ destination, link });
  });

  // Relay mode: mail the confirmation link again (60 s apart, a few per window).
  app.post("/api/aliases/settings/resend", requireAliases, requireSession, async (c) => {
    const r = await sendDestLink(c, c.get("session").accountId);
    const status = r === "sent" ? 200 : r === "wait" || r === "limit" ? 429 : r === "failed" ? 502 : r === "off" ? 404 : 409;
    return c.json(r === "sent" ? { ok: true } : { error: r }, status);
  });

  app.get("/api/aliases", requireSession, async (c) => {
    return c.json({ aliases: await listAliases(c.env.DB, c.get("session").accountId) });
  });

  app.post("/api/aliases", requireAliases, requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    // Optional `domain`: the server's alias domain (default) or an active domain this account owns (cloud edition).
    const cfg = c.get("cfg");
    // No domain (or one of the server's own) = the server's alias domain: with a pool, the next subdomain with room.
    const ours = !b?.domain || (typeof b.domain === "string" && isServerAliasDomain(cfg, b.domain));
    if (ours && !cfg.aliasDomain) return c.json({ error: "not found" }, 404);
    const closed = relayNotOpen(cfg);
    if (closed) return c.json({ error: closed }, 403);
    // Fast path: a ready-made address (its rule exists). The client binds the site afterwards with
    // PUT /commitment, because the address is only known now; a commitment sent up front was made
    // for the client's own `local`, so that request takes the slow path below.
    // The limits and the stock are read at the same time (D1 round trips are most of the wait);
    // a refused request puts the address back.
    const fast = ours && (b?.commitment === undefined || b?.commitment === null);
    const [limited, over, stock] = await Promise.all([
      Promise.all([tooFast(c, "alias", s.accountId, POLICY.humanBurstMax), overLimit(c, `alias:${s.accountId}`, POLICY.aliasCreateMaxPerWindow)]).then(([a, b]) => a || b),
      relayCount(c.env.DB, s.accountId).then((n) => edition.overLimit(c.env.DB, cfg, s.accountId, "relayAliases", n)),
      fast ? takeStock(c.env.DB, cfg) : Promise.resolve(null),
    ]);
    if (fast) topUpStock(c.executionCtx, c.env.DB, cfg);
    if (limited || over) {
      if (stock) await giveBackStock(c.env.DB, stock);
      return limited ? c.json({ error: "too many requests" }, 429) : c.json(over, 402);
    }
    if (stock) {
      const r = await insertStockAlias(c.env.DB, s.accountId, null, stock);
      if (r.ok) {
        await audit(c, s.accountId, "alias_create");
        return c.json({ id: r.id, address: r.address, bound: r.bound });
      }
      if (r.status !== 409) return c.json({ error: r.error }, r.status);
    }
    const domain = ours ? await pickAliasDomain(c.env.DB, cfg) : await aliasDomainFor(c.env.DB, "", s.accountId, b?.domain);
    if (!domain) return ours ? c.json({ error: "alias pool full" }, 502) : c.json({ error: "domain not available" }, 403);
    // Per-alias rules belong to the server's own domains; a user's domain has a catch-all.
    const routing = ours ? cfg.aliasRouting : null;
    const r = await insertAlias(c.env.DB, s.accountId, b?.local, b?.commitment, domain, routing);
    if (!r.ok) return c.json({ error: r.error }, r.status);
    await audit(c, s.accountId, "alias_create"); // no address: the audit log does not list aliases
    return c.json({ id: r.id, address: r.address, bound: r.bound });
  });

  // An "own" alias: an address on the user's own mail (base+tag@ or a catch-all), made in the app.
  // Nothing is routed; the server only remembers it so the list and the site link work.
  app.post("/api/aliases/own", requireSession, async (c) => {
    const s = c.get("session");
    if (await tooFast(c, "alias", s.accountId, POLICY.humanBurstMax)) return c.json({ error: "too many requests" }, 429);
    if (await overLimit(c, `alias:${s.accountId}`, POLICY.aliasCreateMaxPerWindow)) return c.json({ error: "too many requests" }, 429);
    const cfg = c.get("cfg");
    // Aliases of every kind belong to the paid plans where an edition sells plans (the open edition: no limit).
    const over = await edition.overLimit(c.env.DB, cfg, s.accountId, "relayAliases", 0);
    if (over) return c.json(over, 402);
    const b = await json(c);
    const r = await insertOwnAlias(c.env.DB, s.accountId, b?.address, b?.commitment, async (d) =>
      isServerAliasDomain(cfg, d) || aliasBases(cfg).includes(d) || (await isActiveUserDomain(c.env.DB, d)),
    );
    if (!r.ok) return c.json({ error: r.error }, r.status);
    await audit(c, s.accountId, "alias_create");
    return c.json({ id: r.id, address: r.address, bound: r.bound, kind: "own" });
  });

  // An alias created without a commitment (e.g. by the remote MCP) can be bound to a site once.
  app.put("/api/aliases/:id/commitment", requireSession, async (c) => {
    const s = c.get("session");
    const id = aliasIdOf(c);
    const commitment = (await json(c))?.commitment;
    if (!id || typeof commitment !== "string" || !COMMITMENT_RE.test(commitment)) return c.json({ error: "invalid request" }, 400);
    const res = await c.env.DB.prepare("UPDATE alias SET commitment = ?, bound = 1 WHERE id = ? AND account_id = ? AND bound = 0")
      .bind(commitment, id, s.accountId)
      .run();
    if (!res.meta.changes) return c.json({ error: "not found or already bound" }, 409);
    await audit(c, s.accountId, "alias_bind");
    return c.json({ ok: true });
  });

  for (const action of ["disable", "enable"] as const) {
    app.post(`/api/aliases/:id/${action}`, requireSession, async (c) => {
      const s = c.get("session");
      const id = aliasIdOf(c);
      if (!id) return c.json({ error: "invalid alias id" }, 400);
      const exists = await c.env.DB.prepare("SELECT 1 AS x FROM alias WHERE id = ? AND account_id = ?").bind(id, s.accountId).first();
      if (!exists) return c.json({ error: "not found" }, 404);
      await c.env.DB.prepare(
        action === "disable"
          ? "UPDATE alias SET disabled_at = COALESCE(disabled_at, ?) WHERE id = ? AND account_id = ?"
          : "UPDATE alias SET disabled_at = NULL WHERE id = ? AND account_id = ?",
      )
        .bind(...(action === "disable" ? [Date.now(), id, s.accountId] : [id, s.accountId]))
        .run();
      await audit(c, s.accountId, `alias_${action}`);
      return c.json({ ok: true, disabled: action === "disable" });
    });
  }
}
