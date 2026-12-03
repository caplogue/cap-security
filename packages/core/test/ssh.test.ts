// SSH key formats against the real ssh-keygen: what it writes we read, and what
// we write it reads (public key and fingerprint agree both ways).
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  describeSshPrivateKey,
  formatSshPrivateKey,
  formatSshPublicKey,
  generateSshKey,
  parseSshPrivateKey,
  parseSshPublicKey,
  sshFingerprint,
  sshPublicBlobOf,
} from "../src/ssh.ts";
import { itemKind, itemSummary } from "../src/kinds.ts";

const dir = mkdtempSync(join(tmpdir(), "cap-ssh-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

let keygen = true;
try {
  execFileSync("ssh-keygen", ["-?"], { stdio: "ignore" });
} catch (e) {
  keygen = (e as { status?: number }).status !== undefined && (e as { code?: string }).code !== "ENOENT";
}

function make(type: string, extra: string[] = [], pass = ""): { priv: string; pub: string; fp: string } {
  const f = join(dir, `${type}-${Math.random().toString(36).slice(2)}`);
  execFileSync("ssh-keygen", ["-q", "-t", type, ...extra, "-N", pass, "-C", `test ${type}`, "-f", f]);
  const fp = execFileSync("ssh-keygen", ["-l", "-E", "sha256", "-f", `${f}.pub`], { encoding: "utf8" }).split(" ")[1]!;
  return { priv: readFileSync(f, "utf8"), pub: readFileSync(`${f}.pub`, "utf8").trim(), fp };
}

/** What ssh-keygen says the public key of our private key file is. */
function publicOf(privateText: string): string {
  const f = join(dir, `ours-${Math.random().toString(36).slice(2)}`);
  writeFileSync(f, privateText, { mode: 0o600 });
  chmodSync(f, 0o600);
  // newer ssh-keygen also prints the comment: compare type and key only
  return execFileSync("ssh-keygen", ["-y", "-f", f], { encoding: "utf8" }).trim().split(" ").slice(0, 2).join(" ");
}

describe.skipIf(!keygen)("ssh keys and ssh-keygen", () => {
  for (const [type, extra] of [
    ["ed25519", []],
    ["rsa", ["-b", "2048"]],
    ["ecdsa", ["-b", "256"]],
    ["ecdsa", ["-b", "384"]],
    ["ecdsa", ["-b", "521"]],
  ] as const) {
    it(`reads ${type} ${extra.join(" ")} and writes it back the same`, async () => {
      const k = make(type, [...extra]);
      const parsed = parseSshPrivateKey(k.priv);
      expect(parsed.comment).toBe(`test ${type}`);
      expect(sshPublicBlobOf(parsed.parts)).toEqual(parsed.publicBlob);
      expect(formatSshPublicKey(parsed.publicBlob, parsed.comment)).toBe(k.pub);
      const d = await describeSshPrivateKey(k.priv);
      expect(d.fingerprint).toBe(k.fp);
      expect(await sshFingerprint(parseSshPublicKey(k.pub).blob)).toBe(k.fp);
      // our own file of the same key is accepted by ssh-keygen
      const ours = formatSshPrivateKey(parsed.parts, parsed.comment);
      expect(publicOf(ours)).toBe(k.pub.split(" ").slice(0, 2).join(" "));
    });
  }

  it("a key made here is a key ssh-keygen accepts", async () => {
    const k = await generateSshKey("made here");
    expect(k.publicKey).toMatch(/^ssh-ed25519 [A-Za-z0-9+/]+=* made here$/);
    expect(publicOf(k.privateKey)).toBe(k.publicKey.replace(/ made here$/, ""));
    const f = join(dir, "made.pub");
    writeFileSync(f, k.publicKey + "\n");
    expect(execFileSync("ssh-keygen", ["-l", "-E", "sha256", "-f", f], { encoding: "utf8" }).split(" ")[1]).toBe(k.fingerprint);
  });

  it("refuses a key with a passphrase, a PEM key and other text, with a way out", async () => {
    expect(() => parseSshPrivateKey(make("ed25519", [], "secret passphrase").priv)).toThrow(/passphrase.*ssh-keygen -p/);
    const pem = make("rsa", ["-b", "2048", "-m", "PEM"]).priv;
    expect(pem).toMatch(/BEGIN RSA PRIVATE KEY/);
    expect(() => parseSshPrivateKey(pem)).toThrow(/PEM form/);
    expect(() => parseSshPrivateKey("hello")).toThrow(/not an OpenSSH private key/);
    expect(() => parseSshPublicKey("ssh-ed25519 AAAAC3NzaC1yc2EAAAADAQAB")).toThrow(/damaged/);
  });
});

describe("ssh item kind", () => {
  it("is a kind of its own, and its summary never shows the key", () => {
    const b = { title: "server", kind: "ssh", ssh_private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz", ssh_public_key: "ssh-ed25519 AAAA x", ssh_fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG" };
    expect(itemKind(b)).toBe("ssh");
    expect(itemSummary(b)).toBe("ED25519 SHA256:abcdefghijkl…");
    expect(itemSummary(b)).not.toContain("BEGIN");
  });
});
