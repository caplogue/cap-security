// #3371 (G-3): the settings page asks the address before keeping it (no DOM here, so the test can load it).

/** #3371: "" when a CAP SECURITY server answers /api/health at url, else the line to show. */
export async function checkInstance(url: string, f: typeof fetch = fetch): Promise<string> {
  try {
    const r = await f(`${url}/api/health`, { method: "GET", credentials: "omit", cache: "no-store", signal: AbortSignal.timeout(10_000) });
    const j: unknown = r.ok ? await r.json().catch(() => null) : null;
    if (j && typeof j === "object" && (j as { ok?: unknown }).ok === true && typeof (j as { version?: unknown }).version === "string") return "";
    return "No CAP SECURITY server answered at this address. Check the URL (for example https://vault.example.com).";
  } catch {
    return "Cannot reach this address. Check the URL and your connection.";
  }
}
