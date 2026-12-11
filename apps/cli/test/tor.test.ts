// v0.40 `cap --tor`: the command line reaches the server only through Tor's SOCKS port.
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { deadPort, type DummySocks, startDummySocks } from "../../../packages/core/test/dummy-socks.ts";

const CAP = join(import.meta.dirname, "..", "src", "cap.ts");
const ONION = "caplog" + "c".repeat(50) + ".onion";
const hits: { url: string; host: string }[] = [];
let web: Server;
let webPort = 0;
let socks: DummySocks;
let home: string;

/** Runs cap with a clean HOME; resolves with its exit code and output. */
function cap(args: string[], env: Record<string, string> = {}): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [CAP, ...args], {
      env: { ...process.env, HOME: home, USERPROFILE: home, CAP_SERVER: "", CAP_TOR: "", CAP_TOR_SOCKS: "", ...env },
    });
    let stdout = "";
    let stderr = "";
    p.stdout.on("data", (d) => (stdout += d));
    p.stderr.on("data", (d) => (stderr += d));
    p.stdin.end();
    p.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

function saveSession(s: Record<string, unknown>) {
  mkdirSync(join(home, ".cap"), { recursive: true });
  writeFileSync(join(home, ".cap", "session.json"), JSON.stringify(s));
}

beforeAll(async () => {
  web = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      hits.push({ url: req.url!, host: req.headers.host! });
      res.writeHead(req.url === "/api/prelogin" ? 404 : 200, { "content-type": "application/json" });
      res.end(req.url === "/api/prelogin" ? '{"error":"no such account"}' : "{}");
    });
  });
  await new Promise<void>((r) => web.listen(0, "127.0.0.1", r));
  webPort = (web.address() as AddressInfo).port;
  // every name goes to the local server, so a request that went around Tor would be seen there without an ask
  socks = await startDummySocks(() => ({ host: "127.0.0.1", port: webPort }));
});

afterAll(async () => {
  await socks.close();
  await new Promise<void>((r) => web.close(() => r()));
});

describe("cap --tor", () => {
  it("logs in through the SOCKS port with the name resolved by Tor (--tor and CAP_TOR=1)", async () => {
    home = mkdtempSync(join(tmpdir(), "cap-tor-"));
    try {
      for (const how of [["--tor"], []]) {
        const before = socks.asks.length;
        // "--tor" before the email must not swallow it
        const r = await cap(["login", ...how, "me@example.test", "--server", `http://127.0.0.1:${webPort}`], {
          CAP_TOR_SOCKS: socks.address,
          CAP_PASSWORD: "a long master password",
          ...(how.length ? {} : { CAP_TOR: "1" }),
        });
        expect(r.stderr).toMatch(/no such account/); // the server's answer came back through Tor
        expect(r.status).toBe(1);
        expect(socks.asks.slice(before)).toEqual([{ atyp: 3, host: "127.0.0.1", port: webPort }]);
      }
      // https: Tor is asked for the name (not an address); TLS then runs inside the tunnel
      const before = socks.asks.length;
      const r = await cap(["login", "--tor", "me@example.test", "--server", "https://vault.example.com"], { CAP_TOR_SOCKS: socks.address, CAP_PASSWORD: "a long master password" });
      expect(r.status).toBe(1); // the dummy Tor leads to a plain http server, so the handshake fails
      expect(socks.asks.slice(before)).toEqual([{ atyp: 3, host: "vault.example.com", port: 443 }]);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("accepts an http .onion server, uses Tor for it without --tor, and rejects other http", async () => {
    home = mkdtempSync(join(tmpdir(), "cap-tor-"));
    try {
      const before = socks.asks.length;
      const r = await cap(["login", "me@example.test", "--server", `http://${ONION}`], { CAP_TOR_SOCKS: socks.address, CAP_PASSWORD: "a long master password" });
      expect(r.stderr).toMatch(/no such account/);
      expect(socks.asks.slice(before)).toEqual([{ atyp: 3, host: ONION, port: 80 }]);
      expect(hits.at(-1)).toEqual({ url: "/api/prelogin", host: ONION });
      const bad = await cap(["login", "me@example.test", "--tor", "--server", "http://vault.example.com"], { CAP_TOR_SOCKS: socks.address, CAP_PASSWORD: "x" });
      expect(bad.status).toBe(1);
      expect(bad.stderr).toMatch(/refusing insecure server URL/);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("keeps using Tor for a session that logged in through Tor", async () => {
    home = mkdtempSync(join(tmpdir(), "cap-tor-"));
    try {
      const server = `http://127.0.0.1:${webPort}`;
      saveSession({ server, email: "me@example.test", token: "t", tor: true });
      const before = socks.asks.length;
      const hitsBefore = hits.length;
      const r = await cap(["logout"], { CAP_TOR_SOCKS: socks.address });
      expect(r.status).toBe(0);
      expect(socks.asks.slice(before)).toEqual([{ atyp: 3, host: "127.0.0.1", port: webPort }]);
      expect(hits.slice(hitsBefore)).toEqual([{ url: "/api/logout", host: `127.0.0.1:${webPort}` }]);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("stops with an error when Tor is not running, and sends nothing directly", async () => {
    home = mkdtempSync(join(tmpdir(), "cap-tor-"));
    try {
      const hitsBefore = hits.length;
      const dead = await deadPort();
      // the server is reachable directly: a fallback would show up in `hits`
      const r = await cap(["login", "--tor", "me@example.test", "--server", `http://127.0.0.1:${webPort}`], { CAP_TOR_SOCKS: dead, CAP_PASSWORD: "a long master password" });
      expect(r.status).toBe(1);
      expect(r.stderr).toMatch(/^cap: cannot reach Tor at 127\.0\.0\.1:\d+ .*Nothing was sent outside Tor/);
      // a saved Tor session too
      saveSession({ server: `http://127.0.0.1:${webPort}`, email: "me@example.test", token: "t", tor: true });
      const ls = await cap(["ls"], { CAP_TOR_SOCKS: dead, CAP_PASSWORD: "a long master password" });
      expect(ls.status).toBe(1);
      expect(ls.stderr).toMatch(/cannot reach Tor/);
      expect(hits.length).toBe(hitsBefore);
      expect(JSON.parse(readFileSync(join(home, ".cap", "session.json"), "utf8")).tor).toBe(true);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});
