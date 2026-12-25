// #3361: every refusal of the local approval page says what happened, why and what to do next
// (Japanese and English), with the same status codes and the same checks as before.
import { request } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { ConfirmBroker } from "../src/confirm.ts";

const MASTER = "correct horse battery staple";
const verify = async (p: string) => (p === MASTER ? null : "Wrong master password");

function http(url: string, method: string, body = "", headers: Record<string, string> = {}): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const r = request({ host: u.hostname, port: u.port, path: u.pathname, method, headers: { "content-type": "application/x-www-form-urlencoded", ...headers } }, (res) => {
      let b = "";
      res.on("data", (c) => (b += c));
      res.on("end", () => resolve({ status: res.statusCode!, body: b }));
    });
    r.on("error", reject);
    r.end(body);
  });
}

/** a refusal is a page with a heading and both lines, not a single word */
function isExplained(body: string) {
  expect(body).toMatch(/^<!doctype html>/);
  expect(body).toMatch(/<h1>/);
  expect(body).toMatch(/[ぁ-ん]/);
  expect(body).toContain('lang="en"');
  expect(body.replace(/<[^>]+>/g, " ").trim().split(/\s+/).length).toBeGreaterThan(8);
}

let b: ConfirmBroker;
afterEach(async () => b?.close());

async function open(now = () => Date.now()) {
  b = new ConfirmBroker({ appName: "CAP", now });
  const e = await b.open("unlock", { kind: "unlock", email: "a@b.test" }, verify);
  return { e, url: e.url!, origin: new URL(e.url!).origin };
}

describe("approval page refusals", () => {
  it("cross-site Origin: 403 with the reason and the next step", async () => {
    const { url, e } = await open();
    for (const o of ["http://evil.example", "null"]) {
      const r = await http(url, "POST", `action=approve&password=${encodeURIComponent(MASTER)}`, { origin: o });
      expect(r.status).toBe(403);
      isExplained(r.body);
      expect(r.body).toContain("安全のために止めました");
      expect(r.body).toContain("新しく出た URL");
    }
    const s = await http(url, "POST", "action=approve&password=x", { "sec-fetch-site": "cross-site" });
    expect(s.status).toBe(403);
    expect(s.body).toContain("安全のために止めました");
    expect(e.state).toBe("pending");
  });

  it("wrong host 421, unknown link 404, wrong method 405", async () => {
    const { url } = await open();
    const h = await http(url, "POST", "", { host: "evil.example:80" });
    expect(h.status).toBe(421);
    isExplained(h.body);
    const n = await http(url.replace(/\/c\/.+$/, "/c/" + "A".repeat(43)), "GET");
    expect(n.status).toBe(404);
    isExplained(n.body);
    expect(n.body).toContain("5 分の期限");
    const m = await http(url, "PUT");
    expect(m.status).toBe(405);
    isExplained(m.body);
  });

  it("five wrong passwords: 403 that says to ask again; then 410 closed", async () => {
    const { url, origin, e } = await open();
    let last = { status: 0, body: "" };
    for (let i = 0; i < 5; i++) last = await http(url, "POST", "action=approve&password=wrong", { origin });
    expect(last.status).toBe(403);
    isExplained(last.body);
    expect(last.body).toContain("5 回続けて違った");
    expect(e.state).toBe("denied");
    const c = await http(url, "GET");
    expect(c.status).toBe(410);
    isExplained(c.body);
    expect(c.body).toContain("断り済み");
  });

  it("an expired request says it ran out", async () => {
    let t = 0;
    const { url } = await open(() => t);
    t = 6 * 60_000;
    const r = await http(url, "GET");
    expect(r.status).toBe(410);
    expect(r.body).toContain("期限切れ");
  });

  it("the form is in Japanese (with the English beside it)", async () => {
    const { url } = await open();
    const r = await http(url, "GET");
    expect(r.status).toBe(200);
    expect(r.body).toContain('<html lang="ja">');
    expect(r.body).toContain("<h1>CAP — 金庫を開く / Unlock</h1>");
    expect(r.body).toContain("マスターパスワード");
    expect(r.body).toMatch(/value="approve">開く/);
    expect(r.body).toMatch(/value="deny"[^>]*>断る/);
  });
});
