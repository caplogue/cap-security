// The email handler's decisions, without a mail server.
import { describe, expect, it } from "vitest";
import { REJECT_REASON, aliasAddressOf, assessSender, fromDomain, parseAuthResults, planEmail } from "../src/email.ts";
import { decodeWords, relayDisplayName, rewriteForRelay } from "../src/relay.ts";

const CF = "mx.cloudflare.net";

describe("parseAuthResults", () => {
  it("reads the header Email Routing prepends", () => {
    const r = parseAuthResults(
      `${CF}; dkim=pass header.d=example.com header.s=s1 header.b=abc; dmarc=pass header.from=example.com policy.dmarc=reject; spf=pass (${CF}: domain of bounce@mail.example.com designates 192.0.2.1 as permitted sender) smtp.mailfrom=bounce@mail.example.com`,
    );
    expect(r).toEqual({
      spf: "pass",
      spfDomain: "mail.example.com",
      dkim: "pass",
      dkimDomains: ["example.com"],
      dmarc: "pass",
      dmarcFrom: "example.com",
    });
  });

  it("ignores headers written by anyone else", () => {
    expect(parseAuthResults("mx.example.net; dkim=pass header.d=example.com; dmarc=pass")).toBeNull();
    expect(parseAuthResults(null)).toBeNull();
    expect(parseAuthResults("")).toBeNull();
  });

  it("reads only the first of several joined headers", () => {
    // A sender can add its own "dmarc=pass" header further down; Headers.get() joins them with ", ".
    const r = parseAuthResults(`${CF}; dkim=none; spf=softfail smtp.mailfrom=x@example.org; dmarc=none, ${CF}; dkim=pass header.d=example.org; dmarc=pass`);
    expect(r).toMatchObject({ dkim: "none", dmarc: "none", spf: "softfail", dkimDomains: [] });
  });

  it("collects every passing DKIM signature", () => {
    const r = parseAuthResults(`${CF}; dkim=fail header.d=example.com; dkim=pass header.d=example.com; dkim=pass header.i=@sendgrid.net`);
    expect(r).toMatchObject({ dkim: "pass", dkimDomains: ["example.com", "sendgrid.net"] });
  });
});

describe("fromDomain", () => {
  it("takes the address in angle brackets", () => {
    expect(fromDomain('"Shop" <news@Mail.Example.COM>')).toBe("mail.example.com");
    expect(fromDomain("news@example.org")).toBe("example.org");
  });
  it("is not fooled by a display name", () => {
    expect(fromDomain('"support@example.com" <x@example.net>')).toBe("example.net");
    expect(fromDomain('"<a@example.com>" <x@example.net>')).toBe("example.net");
  });
  it("returns null for garbage", () => {
    expect(fromDomain("undisclosed-recipients:;")).toBeNull();
    expect(fromDomain(null)).toBeNull();
  });
});

describe("assessSender", () => {
  const auth = (h: string) => parseAuthResults(`${CF}; ${h}`);
  it("DMARC pass verifies the From domain", () => {
    expect(assessSender("news.example.com", auth("dmarc=pass header.from=news.example.com"))).toEqual({ auth: "verified", via: null });
  });
  it("aligned DKIM or SPF verifies", () => {
    expect(assessSender("example.com", auth("dkim=pass header.d=mail.example.com; dmarc=none")).auth).toBe("verified");
    expect(assessSender("example.com", auth("spf=pass smtp.mailfrom=b@bounce.example.com")).auth).toBe("verified");
  });
  it("ESP-only signature → esp, with the ESP's name", () => {
    expect(assessSender("example.com", auth("dkim=pass header.d=sendgrid.net; dmarc=none"))).toEqual({ auth: "esp", via: "SendGrid" });
    expect(assessSender("example.com", auth("spf=pass smtp.mailfrom=x@eu-west-1.amazonses.com"))).toEqual({ auth: "esp", via: "Amazon SES" });
  });
  it("ESP that also aligns → verified, via kept", () => {
    expect(assessSender("example.com", auth("dkim=pass header.d=example.com; dkim=pass header.d=sendgrid.net"))).toEqual({
      auth: "verified",
      via: "SendGrid",
    });
  });
  it("unrelated signature or nothing → none", () => {
    expect(assessSender("example.com", auth("dkim=pass header.d=example.net; spf=pass smtp.mailfrom=a@example.net")).auth).toBe("none");
    expect(assessSender("example.com", null).auth).toBe("none");
    expect(assessSender(null, auth("dmarc=pass")).auth).toBe("none");
  });
  it("DMARC pass for a different header.from does not verify", () => {
    expect(assessSender("example.com", auth("dmarc=pass header.from=example.net")).auth).toBe("none");
  });
});

describe("aliasAddressOf", () => {
  it("accepts our format on our domain only", () => {
    expect(aliasAddressOf("Maple.Otter.k3x9@Alias.Example.com", "alias.example.com")).toBe("maple.otter.k3x9@alias.example.com");
    expect(aliasAddressOf("maple.otter.k3x9@example.com", "alias.example.com")).toBeNull();
    expect(aliasAddressOf("postmaster@alias.example.com", "alias.example.com")).toBeNull();
    expect(aliasAddressOf("maple.otter.k3x9@alias.example.com", "")).toBeNull();
  });
});

describe("planEmail", () => {
  const route = { id: "a1", disabled_at: null, destination: "me@example.org" };
  const from = "Shop <news@example.com>";
  const authOk = `${CF}; dkim=pass header.d=example.com; spf=pass smtp.mailfrom=b@example.com; dmarc=pass header.from=example.com`;

  it("forwards an active alias and records the sender domain", () => {
    const p = planEmail(route, from, authOk);
    expect(p).toEqual({
      action: "forward",
      to: "me@example.org",
      record: { domain: "example.com", auth: "verified", via: null, spf: "pass", dkim: "pass", dmarc: "pass" },
      headers: { "X-CAP-Alias": "1", "X-CAP-Sender-Auth": "verified" },
    });
  });

  it("unknown, disabled and destination-less aliases are rejected alike", () => {
    const unknown = planEmail(null, from, authOk);
    const disabled = planEmail({ ...route, disabled_at: 5 }, from, authOk);
    const nowhere = planEmail({ ...route, destination: null }, from, authOk);
    expect(unknown).toEqual({ action: "reject", reason: REJECT_REASON, record: null });
    for (const p of [disabled, nowhere]) {
      expect(p.action).toBe("reject");
      expect(p.action === "reject" && p.reason).toBe(REJECT_REASON);
      expect(p.record?.domain).toBe("example.com"); // still counted for leak signals
    }
  });

  it("a forged From is forwarded but marked unauthenticated", () => {
    const p = planEmail(route, "Bank <alerts@example.net>", `${CF}; dkim=none; spf=pass smtp.mailfrom=x@example.com; dmarc=none`);
    expect(p.action === "forward" && p.record).toMatchObject({ domain: "example.net", auth: "none" });
  });
});

describe("relay (v0.27)", () => {
  const route = { id: "a1", disabled_at: null, destination: "me@example.org" };
  const from = "Shop <news@example.com>";

  it("relay mode only delivers to a confirmed destination", () => {
    expect(planEmail(route, from, null, true).action).toBe("reject");
    expect(planEmail({ ...route, verified: 0 }, from, null, true).action).toBe("reject");
    expect(planEmail({ ...route, verified: 123 }, from, null, true).action).toBe("forward");
    // without a relay the proof is not needed (forward() has Email Routing's own)
    expect(planEmail(route, from, null, false).action).toBe("forward");
  });

  it("decodes RFC 2047 words it can show, refuses other charsets", () => {
    expect(decodeWords("=?UTF-8?B?44K344On44OD44OX?=")).toBe("ショップ");
    expect(decodeWords("=?utf-8?q?Caf=C3=A9_Bleu?=")).toBe("Café Bleu");
    expect(decodeWords("=?UTF-8?B?44K3?= =?UTF-8?B?44On?=")).toBe("ショ");
    expect(decodeWords("=?ISO-2022-JP?B?GyRCJTclZyVDJVcbKEI=?=")).toBeNull();
    expect(decodeWords("plain")).toBe("plain");
  });

  it("names the real sender in the display name", () => {
    expect(relayDisplayName("Shop <news@example.com>")).toBe("Shop (news@example.com) via alias");
    expect(relayDisplayName("news@example.com")).toBe("news@example.com via alias");
    expect(relayDisplayName('"a\\"b" <x@y.z>')).toBe('a"b (x@y.z) via alias');
    expect(relayDisplayName("Evil\r\nBcc: x@y.z <a@b.c>")).not.toMatch(/[\r\n]/);
    expect(relayDisplayName(null)).toBe("(unknown sender) via alias");
  });

  it("rewrites From, keeps Reply-To and body bytes, drops signatures and traces", () => {
    const body = new Uint8Array([0x68, 0x69, 0xe3, 0x81, 0x82, 0x0d, 0x0a, 0x0d, 0x0a, 0xff]);
    const head = [
      "Received: from mx by x; Mon, 1 Dec 2025",
      "DKIM-Signature: v=1; a=rsa-sha256; d=example.com;",
      "\tb=abc",
      "ARC-Seal: i=1",
      "Authentication-Results: mx; dkim=pass",
      "From: =?UTF-8?B?44K344On44OD44OX?= <news@example.com>",
      "To: x@relay.example.com",
      "Subject: =?UTF-8?B?44GT44KT44Gr44Gh44Gv?=",
      "X-CAP-Sender-Auth: forged",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "",
    ].join("\r\n");
    const raw = new Uint8Array([...new TextEncoder().encode(head), ...body]);
    const out = rewriteForRelay(raw, { sender: "relay@mail.example.test", senderAuth: "verified" })!;
    const text = new TextDecoder("latin1").decode(out);
    const [h] = text.split("\r\n\r\n");
    expect(h).toMatch(/^From: =\?UTF-8\?B\?[^\r\n]+\?=(\r\n [^\r\n]+)* <relay@mail\.example\.test>\r\n/);
    expect(h).toContain("Reply-To: =?UTF-8?B?44K344On44OD44OX?= <news@example.com>");
    expect(h).toContain("Subject: =?UTF-8?B?44GT44KT44Gr44Gh44Gv?=");
    expect(h).toContain("X-CAP-Sender-Auth: verified");
    expect(h).not.toMatch(/forged|DKIM-Signature|ARC-Seal|Received:|Authentication-Results|b=abc/i);
    // the decoded display name reads back as the sender
    const words = /^From: (.+?) <relay/s.exec(h!)![1]!.replace(/\r\n /g, " ");
    expect(decodeWords(words)).toBe("ショップ (news@example.com) via alias");
    // body untouched, byte for byte
    expect([...out.slice(out.length - body.length)]).toEqual([...body]);
    expect(rewriteForRelay(new TextEncoder().encode("no header end"), { sender: "a@b.c", senderAuth: "none" })).toBeNull();
  });

  it("keeps an explicit Reply-To and works with bare LF", () => {
    const raw = new TextEncoder().encode("From: a@b.c\nReply-To: help@b.c\nSubject: s\n\nbody\n");
    const t = new TextDecoder().decode(rewriteForRelay(raw, { sender: "r@m.t", senderAuth: "none" })!);
    expect(t).toContain("Reply-To: help@b.c\r\n");
    expect(t.endsWith("\r\n\r\nbody\n")).toBe(true);
  });
});
