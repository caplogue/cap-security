// #1862 the Access service token goes only to our own test host, and only where the Secret is set
import { describe, expect, it } from "vitest";
import { labAccessOf, labFetch } from "../src/cloud/wplabfetch.ts";

const spy = () => {
  const seen: { url: string; headers: Headers }[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push({ url: String(input), headers: new Headers(init?.headers) });
    return new Response("ok");
  }) as typeof fetch;
  return { f, seen };
};

describe("labFetch", () => {
  it("without the Secret returns the same fetch (production)", () => {
    const { f } = spy();
    expect(labFetch({}, f)).toBe(f);
    expect(labFetch({ WP_LAB_ACCESS: "lab.example|id" }, f)).toBe(f);
    expect(labAccessOf("no-dot|id|secret")).toBeNull();
  });
  it("adds the service token to the lab host and its subdomains only, keeping the other headers", async () => {
    const { f, seen } = spy();
    const g = labFetch({ WP_LAB_ACCESS: "lab.example|the-id|the-secret" }, f);
    await g("https://php83.lab.example/wp-login.php", { headers: { accept: "text/html" } });
    await g("https://lab.example/");
    await g("https://shop.example.com/wp-login.php", { headers: { accept: "text/html" } });
    await g("https://evil-lab.example/wp-login.php");
    await g("https://lab.example.evil.test/");
    expect(seen[0].headers.get("cf-access-client-id")).toBe("the-id");
    expect(seen[0].headers.get("cf-access-client-secret")).toBe("the-secret");
    expect(seen[0].headers.get("accept")).toBe("text/html");
    expect(seen[1].headers.get("cf-access-client-id")).toBe("the-id");
    for (const i of [2, 3, 4]) {
      expect(seen[i].headers.get("cf-access-client-id")).toBeNull();
      expect(seen[i].headers.get("cf-access-client-secret")).toBeNull();
    }
  });
});
