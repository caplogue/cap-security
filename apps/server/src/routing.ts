// Per-alias Email Routing rules, for alias domains that cannot use a catch-all.
//
// Cloudflare Email Routing offers a catch-all rule only on a zone's apex.
// When ALIAS_DOMAIN is a subdomain (or the operator prefers explicit rules),
// every alias needs its own "literal address -> this Worker" rule. Set
// ALIAS_ROUTE_ZONE_ID + ALIAS_ROUTE_WORKER (vars) and the secret
// ALIAS_ROUTE_TOKEN (API token with Zone > Email Routing Rules: Edit), and the
// server creates the rule when it creates the alias. Leave all three unset when
// a catch-all on the apex already sends the domain's mail to this Worker.
//
// A zone holds a limited number of routing rules, so per-alias rules suit small
// deployments; larger ones should use an apex alias domain with a catch-all.

import { out } from "./outbound.ts";

export interface RoutingConfig {
  /** zone of the first (or only) alias domain */
  zoneId: string;
  worker: string;
  token: string;
  /** Several alias domains (ALIAS_DOMAIN and ALIAS_ROUTE_ZONE_ID comma-separated): each base domain and its zone. */
  zones?: { base: string; zoneId: string }[];
}

/** Pure: the zone that holds `name` (a domain, or an address): the zone of the base it is on, else rc.zoneId. */
export function zoneFor(rc: RoutingConfig, name: string): string {
  const d = name.slice(name.lastIndexOf("@") + 1).trim().toLowerCase();
  for (const z of rc.zones ?? []) if (d === z.base || d.endsWith(`.${z.base}`)) return z.zoneId;
  return rc.zoneId;
}

/** Every zone the rules may be in, without repeats. */
const allZones = (rc: RoutingConfig) => [...new Set([rc.zoneId, ...(rc.zones ?? []).map((z) => z.zoneId)])];

const API = "https://api.cloudflare.com/client/v4";

/** Creates the rule; returns its id, or throws with the API's error text. */
export async function addAliasRoute(rc: RoutingConfig, address: string, fetchFn: typeof fetch = fetch): Promise<string> {
  const res = await out("cloudflare", { fetch: fetchFn })(`${API}/zones/${zoneFor(rc, address)}/email/routing/rules`, {
    method: "POST",
    headers: { authorization: `Bearer ${rc.token}`, "content-type": "application/json" },
    body: JSON.stringify({
      name: "cap-alias",
      enabled: true,
      matchers: [{ type: "literal", field: "to", value: address }],
      actions: [{ type: "worker", value: [rc.worker] }],
    }),
  });
  let body: { success?: boolean; result?: { id?: string }; errors?: { message?: string }[] } = {};
  try {
    body = await res.json();
  } catch {
    /* non-JSON error page */
  }
  const id = body.result?.id;
  if (!res.ok || !body.success || typeof id !== "string") {
    const why = (body.errors ?? []).map((e) => e.message).join("; ");
    throw new Error(`email routing rule: HTTP ${res.status} ${why}`.trim());
  }
  return id;
}

/**
 * Deletes a rule (the alias is gone). A rule that no longer exists counts as removed.
 * With `address` the rule is looked for in that address's zone; without it, in each zone in turn.
 */
export async function removeAliasRoute(rc: RoutingConfig, ruleId: string, fetchFn: typeof fetch = fetch, address?: string): Promise<void> {
  for (const zone of address ? [zoneFor(rc, address)] : allZones(rc)) {
    const res = await out("cloudflare", { fetch: fetchFn })(`${API}/zones/${zone}/email/routing/rules/${encodeURIComponent(ruleId)}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${rc.token}` },
    });
    if (res.ok) return;
    if (res.status !== 404) throw new Error(`email routing rule delete: HTTP ${res.status}`);
  }
}

/**
 * Turns on Email Routing for a subdomain of the zone (adds its MX/SPF records).
 * Idempotent: an already enabled subdomain answers the same. Needs a token that may
 * edit the zone's Email Routing settings, not only its rules.
 */
export async function enableRoutingSubdomain(rc: RoutingConfig, name: string, fetchFn: typeof fetch = fetch): Promise<void> {
  const res = await out("cloudflare", { fetch: fetchFn })(`${API}/zones/${zoneFor(rc, name)}/email/routing/dns`, {
    method: "POST",
    headers: { authorization: `Bearer ${rc.token}`, "content-type": "application/json" },
    body: JSON.stringify({ name }),
  });
  let body: { success?: boolean; errors?: { message?: string }[] } = {};
  try {
    body = await res.json();
  } catch {
    /* non-JSON error page */
  }
  if (!res.ok || !body.success) {
    const why = (body.errors ?? []).map((e) => e.message).join("; ");
    throw new Error(`email routing subdomain: HTTP ${res.status} ${why}`.trim());
  }
}
