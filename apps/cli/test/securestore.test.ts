// Audit T-32: the session token and device keys live in the OS credential store.
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SecureStoreUnavailable, type SecretBackend, capStore, keyringBackend, memoryBackend } from "@cap/core/securestore";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "cap-store-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const TOKEN = "tok_0123456789abcdefghijklmnopqrstuvwxyz";
const DK = "dk_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const read = (f: string) => readFileSync(join(dir, f), "utf8");

describe("capStore (audit T-32)", () => {
  it("save (as `cap login` does) writes no token into session.json; load gets it from the store", () => {
    const backend = memoryBackend();
    const store = capStore({ dir, backend });
    store.save({ server: "https://vault.example.test", email: "Me@Example.test", token: TOKEN, tor: true });
    expect(read("session.json")).not.toContain(TOKEN);
    expect(JSON.parse(read("session.json"))).toEqual({ server: "https://vault.example.test", email: "Me@Example.test", tor: true });
    expect(store.load()).toEqual({ server: "https://vault.example.test", email: "Me@Example.test", token: TOKEN, tor: true });
    store.remove();
    expect(existsSync(join(dir, "session.json"))).toBe(false);
    expect(backend.values.size).toBe(0);
    expect(store.load()).toBeNull();
  });

  it("device keys go to the store, never to devicekeys.json", () => {
    const backend = memoryBackend();
    const store = capStore({ dir, backend });
    store.deviceKeys.set(" Me@Example.test ", DK);
    expect(store.deviceKeys.get("me@example.test")).toBe(DK);
    expect(existsSync(join(dir, "devicekeys.json"))).toBe(false);
    store.deviceKeys.remove("ME@example.test");
    expect(store.deviceKeys.get("me@example.test")).toBeNull();
  });

  it("migrates an old session.json token and devicekeys.json into the store and removes them from the files", () => {
    writeFileSync(join(dir, "session.json"), JSON.stringify({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN }));
    writeFileSync(join(dir, "devicekeys.json"), JSON.stringify({ "me@example.test": DK, "other@example.test": DK + "2" }));
    const backend = memoryBackend();
    const store = capStore({ dir, backend });
    expect(store.migrateLegacy()).toEqual({ token: true, deviceKeys: 2 });
    expect(read("session.json")).not.toContain(TOKEN);
    expect(existsSync(join(dir, "devicekeys.json"))).toBe(false);
    expect(store.load()?.token).toBe(TOKEN);
    expect(store.deviceKeys.get("other@example.test")).toBe(DK + "2");
    // a second run has nothing left to move
    expect(store.migrateLegacy()).toEqual({ token: false, deviceKeys: 0 });
  });

  it("when the store is unavailable: saving is refused, nothing is written in plain text, old files are left as they were", () => {
    const store = capStore({ dir, backend: memoryBackend({ unavailable: "no Secret Service" }) });
    expect(() => store.save({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN })).toThrow(SecureStoreUnavailable);
    expect(existsSync(join(dir, "session.json"))).toBe(false);
    expect(() => store.deviceKeys.set("me@example.test", DK)).toThrow(SecureStoreUnavailable);
    expect(existsSync(join(dir, "devicekeys.json"))).toBe(false);

    const legacy = JSON.stringify({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN });
    writeFileSync(join(dir, "session.json"), legacy);
    expect(() => store.migrateLegacy()).toThrow(SecureStoreUnavailable);
    expect(read("session.json")).toBe(legacy);
    // an old token is still usable (read only), with one warning
    const warnings: string[] = [];
    const reader = capStore({ dir, backend: memoryBackend({ unavailable: "no Secret Service" }), warn: (m) => warnings.push(m) });
    expect(reader.load()?.token).toBe(TOKEN);
    reader.load();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).not.toContain(TOKEN);
  });

  it("a store that drops what it is given is treated as unavailable, and the old file keeps the token", () => {
    const lossy: SecretBackend = { get: () => null, set: () => {}, delete: () => {} };
    const legacy = JSON.stringify({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN });
    writeFileSync(join(dir, "session.json"), legacy);
    expect(() => capStore({ dir, backend: lossy }).migrateLegacy()).toThrow(SecureStoreUnavailable);
    expect(read("session.json")).toBe(legacy);
  });

  it.skipIf(process.platform !== "linux" || !!process.env.DBUS_SESSION_BUS_ADDRESS)(
    "the real keyring on Linux without a Secret Service refuses (no kernel-keyring or file fallback)",
    () => {
      const real = keyringBackend("CAP SECURITY test");
      expect(() => real.set("probe", "x")).toThrow(SecureStoreUnavailable);
      const store = capStore({ dir, backend: real });
      expect(() => store.save({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN })).toThrow(/OS credential store is not available/);
      expect(existsSync(join(dir, "session.json"))).toBe(false);
    },
  );

  it("the CLI and the local MCP no longer write devicekeys.json or a token file", () => {
    const cli = readFileSync(new URL("../src/cap.ts", import.meta.url), "utf8");
    const mcp = readFileSync(new URL("../../mcp-local/src/index.ts", import.meta.url), "utf8");
    for (const src of [cli, mcp]) {
      expect(src).not.toContain("devicekeys.json");
      expect(src).toContain("@cap/core/securestore");
    }
  });
});

describe("capStore keeps the bound session's key (監査 T-59)", () => {
  it("save with a proof keeps it in the store, never in session.json; saving without one clears it; remove clears it", () => {
    const backend = memoryBackend();
    const store = capStore({ dir, backend });
    const PROOF = '{"kty":"EC","crv":"P-256","x":"x","y":"y","d":"secret-d-value"}';
    store.save({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN, proof: PROOF });
    expect(read("session.json")).not.toContain("secret-d-value");
    expect(store.load()).toEqual({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN, proof: PROOF });
    store.save({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN });
    expect(store.load()).toEqual({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN });
    store.save({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN, proof: PROOF });
    store.remove();
    expect(backend.values.size).toBe(0);
  });

  it("saving without a proof works on a store that throws for a missing entry (the OS keyring does)", () => {
    const inner = memoryBackend();
    const backend: SecretBackend = {
      get: inner.get,
      set: inner.set,
      delete: (a) => {
        if (!inner.values.has(a)) throw new Error("No matching entry found in secure storage");
        inner.delete(a);
      },
    };
    const store = capStore({ dir, backend });
    store.save({ server: "https://vault.example.test", email: "me@example.test", token: TOKEN });
    expect(store.load()?.token).toBe(TOKEN);
    store.remove();
    expect(store.load()).toBeNull();
  });
});
