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

export interface RoutingConfig {
  zoneId: string;
  worker: string;
  token: string;
}

const API = "https://api.cloudflare.com/client/v4";

/** Creates the rule; returns its id, or throws with the API's error text. */
export async function addAliasRoute(rc: RoutingConfig, address: string, fetchFn: typeof fetch = fetch): Promise<string> {
  const res = await fetchFn(`${API}/zones/${rc.zoneId}/email/routing/rules`, {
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

/** Deletes a rule (the alias is gone). A rule that no longer exists counts as removed. */
export async function removeAliasRoute(rc: RoutingConfig, ruleId: string, fetchFn: typeof fetch = fetch): Promise<void> {
  const res = await fetchFn(`${API}/zones/${rc.zoneId}/email/routing/rules/${encodeURIComponent(ruleId)}`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${rc.token}` },
  });
  if (!res.ok && res.status !== 404) throw new Error(`email routing rule delete: HTTP ${res.status}`);
}
