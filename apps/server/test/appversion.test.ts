// MASVS-CODE-2 (#1518): the server refuses phone apps older than MIN_APP; /api/health tells them why.
import { describe, expect, inject, it } from "vitest";
import { MIN_APP } from "../src/appversion.ts";

const baseUrl = inject("baseUrl");
const old = "Mozilla/5.0 (Linux; Android 14; wv) AppleWebKit/537.36 CAPSecurityAndroid/0.1.0";
const current = `Mozilla/5.0 (Linux; Android 14; wv) AppleWebKit/537.36 CAPSecurityAndroid/${MIN_APP.android}`;

describe("minimum app version", () => {
  it("health answers an old app and says what to update", async () => {
    const r = await fetch(`${baseUrl}/api/health`, { headers: { "user-agent": old } });
    expect(r.status).toBe(200);
    const h = (await r.json()) as { update: { platform: string; min: string } | null; min_app: Record<string, string> };
    expect(h.update).toMatchObject({ platform: "android", version: "0.1.0", min: MIN_APP.android });
    expect(h.min_app).toEqual(MIN_APP);
  });
  it("every other call from an old app gets 426", async () => {
    const r = await fetch(`${baseUrl}/api/prelogin`, { method: "POST", headers: { "user-agent": old, "content-type": "application/json" }, body: "{}" });
    expect(r.status).toBe(426);
    expect(((await r.json()) as { error: string }).error).toBe("update required");
  });
  it("the current app and browsers are served", async () => {
    const h = (await (await fetch(`${baseUrl}/api/health`, { headers: { "user-agent": current } })).json()) as { update: unknown };
    expect(h.update).toBeNull();
    const r = await fetch(`${baseUrl}/api/prelogin`, { method: "POST", headers: { "user-agent": current, "content-type": "application/json" }, body: "{}" });
    expect(r.status).not.toBe(426);
  });
});
