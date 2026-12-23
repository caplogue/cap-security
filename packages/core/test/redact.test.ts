import { describe, expect, it } from "vitest";
import { type RedactKind, detect, isCorporateNumber, isMyNumber, luhn, normalizeForDetect, redact } from "../src/redact.ts";

const kinds = (s: string, words?: string[]) => detect(s, { words }).map((f) => f.kind);
const one = (s: string, k: RedactKind) => {
  const f = detect(s);
  expect(f.map((x) => x.kind)).toEqual([k]);
  return f[0];
};

describe("check digits", () => {
  it.each(["123456789018", "987654321093", "111122223333", "500000000011", "1234 5678 9018", "1234-5678-9018"])("My Number %s is valid", (n) => {
    expect(isMyNumber(n)).toBe(true);
  });
  it.each(["123456789012", "987654321090", "111122223334", "000000000001", "12345678901", "1234567890181"])("My Number %s is not", (n) => {
    expect(isMyNumber(n)).toBe(false);
  });
  // 7000012050002 is the National Tax Agency's own corporate number (published)
  it.each(["7000012050002", "8700110005901", "7123456789012", "8000000000001"])("corporate number %s is valid", (n) => {
    expect(isCorporateNumber(n)).toBe(true);
  });
  it.each(["1000012050002", "7000012050003", "700001205000", "70000120500021"])("corporate number %s is not", (n) => {
    expect(isCorporateNumber(n)).toBe(false);
  });
  it.each(["4111111111111111", "5555555555554444", "378282246310005", "6011111111111117", "3530111333300000", "4242 4242 4242 4242"])("Luhn %s is valid", (n) => {
    expect(luhn(n)).toBe(true);
  });
  it.each(["4111111111111112", "5555555555554440", "1234567812345678", "3782822463100051"])("Luhn %s is not", (n) => {
    expect(luhn(n)).toBe(false);
  });
});

describe("normalizeForDetect", () => {
  it("reads full-width digits and dashes, keeping the length", () => {
    const s = "０９０－１２３４－５６７８";
    const n = normalizeForDetect(s);
    expect(n).toBe("090-1234-5678");
    expect(n.length).toBe(s.length);
  });
  it("keeps the katakana long vowel mark between letters", () => {
    expect(normalizeForDetect("コーヒー 03ー1234ー5678")).toBe("コーヒー 03-1234-5678");
  });
});

describe("phone", () => {
  it.each([
    "090-1234-5678",
    "080 1234 5678",
    "07012345678",
    "050-1234-5678",
    "0120-123-456",
    "0800-123-456",
    "03-1234-5678",
    "06-6123-4567",
    "0721-80-3400",
    "075-123-4567",
    "(03)1234-5678",
    "03(1234)5678",
    "+81-90-1234-5678",
    "+81 3 1234 5678",
    "０９０－１２３４－５６７８",
    "電話：0721-80-3400 まで",
  ])("finds %s", (s) => {
    expect(kinds(s)).toEqual(["phone"]);
  });
});

describe("email", () => {
  it.each(["taro@example.co.jp", "a.b+tag@mail.example.com", "info@xn--eckwd4c7c.jp", "連絡は hanako_y@example.org へ", "TARO@EXAMPLE.COM"])("finds %s", (s) => {
    expect(kinds(s)).toEqual(["email"]);
  });
  it("keeps the address as found", () => {
    expect(one("送り先 taro@example.co.jp です", "email").value).toBe("taro@example.co.jp");
  });
});

describe("My Number, corporate number and cards", () => {
  it.each(["123456789018", "1234 5678 9018", "個人番号は 1234-5678-9018 です", "１２３４５６７８９０１８"])("My Number in %s", (s) => {
    expect(kinds(s)).toEqual(["mynumber"]);
  });
  it.each(["7000012050002", "法人番号 8700110005901", "7-0000-1205-0002"])("corporate number in %s", (s) => {
    expect(kinds(s)).toEqual(["corpnumber"]);
  });
  it.each(["4111111111111111", "4111 1111 1111 1111", "5555-5555-5555-4444", "378282246310005", "6011111111111117", "3530111333300000", "カード 4242 4242 4242 4242 期限 12/28"])(
    "card in %s",
    (s) => {
      expect(kinds(s)).toEqual(["card"]);
    },
  );
});

describe("keys", () => {
  const k = {
    openai: "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0kLmN",
    anthropic: "sk-ant-api03-" + "abcdefghijklmnopqrstuvwxyz012345",
    stripe: "sk_live_" + "51HabcdefGHIJKLmnopqrs",
    aws: "AKIA" + "IOSFODNN7EXAMPLE",
    github: "ghp_" + "a".repeat(36),
    githubPat: "github_pat_" + "11ABCDEFG0123456789_abcdefghij",
    google: "AIza" + "SyD-abcdefghijklmnopqrstuvwxyz01234",
    slack: "xoxb-" + "1234567890-abcdefghij",
    jwt: "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    pem: "-----BEGIN PRIVATE " + "KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE " + "KEY-----",
    rsa: "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE " + "KEY-----",
  };
  it.each(Object.entries(k))("finds %s", (_name, key) => {
    expect(kinds(`設定: KEY=${key}\n`)).toEqual(["apikey"]);
  });
  it("takes the whole PEM block as one finding", () => {
    const f = one(k.pem, "apikey");
    expect(f.value).toBe(k.pem);
  });
  it("finds two PEM blocks separately, and none without a footer", () => {
    const two = detect(`${k.pem}\n--\n${k.pem}`, { kinds: ["apikey"] });
    expect(two.map((f) => f.value)).toEqual([k.pem, k.pem]);
    expect(detect(k.pem.slice(0, k.pem.indexOf("-----END")), { kinds: ["apikey"] })).toEqual([]);
  });
  it("stays fast on a text full of PEM headers with no footer", () => {
    const text = `${"-----BEGIN "}${"PRIVATE KEY-----"}\n`.repeat(40_000);
    const t0 = performance.now();
    expect(detect(text, { kinds: ["apikey"] })).toEqual([]);
    expect(performance.now() - t0).toBeLessThan(1500);
  });
});

describe("vault words", () => {
  it("finds customer names and code names given by the vault", () => {
    expect(kinds("山田工務店さんの見積です", ["山田工務店"])).toEqual(["vault"]);
    expect(kinds("Project Falcon launch", ["Falcon"])).toEqual(["vault"]);
    expect(kinds("project falcon launch", ["Falcon"])).toEqual(["vault"]);
  });
  it("does not take an ASCII word inside a longer word", () => {
    expect(kinds("Falconry is old", ["Falcon"])).toEqual([]);
  });
  it("ignores words too short to mean anything", () => {
    expect(kinds("a b c 山 abc", ["a", "山", "abc"])).toEqual([]);
  });
  it("prefers the longer word", () => {
    const f = detect("山田工務店本社", { words: ["山田", "山田工務店本社"] });
    expect(f.map((x) => x.value)).toEqual(["山田工務店本社"]);
  });
});

describe("leaves ordinary text alone", () => {
  it.each([
    "2026-12-22 の会議",
    "2026/12/22 10:30",
    "金額は 1,234,567 円です",
    "合計 12345678 円",
    "〒583-0995 大阪府南河内郡太子町春日99-1",
    "〒100-0001",
    "注文番号 123456789012",
    "伝票 1234-5678-9012",
    "受付番号 4111111111111112",
    "バージョン 1.2.3-beta",
    "ISBN 978-4-06-519981-7",
    "第3四半期の売上は前年比 112%",
    "コーヒーとケーキ",
    "sk-short",
    "AKIA123",
    "mail@localhost",
    "IP 192.168.10.200",
    "時刻 12:34:56",
    "0721",
    "3-1-1",
  ])("%s", (s) => {
    expect(kinds(s)).toEqual([]);
  });
  it("leaves everything when no kind is wanted", () => {
    expect(detect("090-1234-5678 taro@example.com", { kinds: [] })).toEqual([]);
  });
  it("looks only for the kinds asked for", () => {
    expect(detect("090-1234-5678 taro@example.com", { kinds: ["email"] }).map((f) => f.kind)).toEqual(["email"]);
  });
});

describe("redact", () => {
  it("replaces with numbered placeholders and counts per kind", () => {
    const r = redact("山田様 090-1234-5678 / taro@example.co.jp / 03-1234-5678", { words: ["山田"] });
    expect(r.text).toBe("[金庫の語1]様 [電話1] / [メール1] / [電話2]");
    expect(r.counts).toEqual({ vault: 1, phone: 2, email: 1 });
  });
  it("gives the same value the same number, however it is written", () => {
    const r = redact("090-1234-5678 と 09012345678 と ０９０－１２３４－５６７８");
    expect(r.text).toBe("[電話1] と [電話1] と [電話1]");
    expect(r.counts.phone).toBe(3);
  });
  it("same e-mail in other case is the same placeholder", () => {
    expect(redact("Taro@Example.com taro@example.com").text).toBe("[メール1] [メール1]");
  });
  it("redacts a pasted customer list", () => {
    const list = [
      "氏名,電話,メール,カード",
      "佐藤,090-1111-2222,sato@example.jp,4111 1111 1111 1111",
      "鈴木,06-6123-4567,suzuki@example.jp,5555555555554444",
    ].join("\n");
    const r = redact(list);
    expect(r.counts).toEqual({ phone: 2, email: 2, card: 2 });
    expect(r.text).not.toMatch(/090-1111|sato@|4111|5555/);
    expect(r.text.split("\n")[0]).toBe("氏名,電話,メール,カード");
  });
  it("redacts keys in a pasted .env", () => {
    const env = `OPENAI_API_KEY=sk-proj-${"x".repeat(30)}\nAWS_ACCESS_KEY_ID=${"AKIA" + "IOSFODNN7EXAMPLE"}\nPORT=8080\n`;
    const r = redact(env);
    expect(r.text).toBe("OPENAI_API_KEY=[鍵1]\nAWS_ACCESS_KEY_ID=[鍵2]\nPORT=8080\n");
    expect(r.counts).toEqual({ apikey: 2 });
  });
  it("an e-mail is not also read as a vault word or a phone", () => {
    const r = redact("taro.0901234567@example.com", { words: ["taro"] });
    expect(r.counts).toEqual({ email: 1 });
  });
  it("returns the text unchanged when there is nothing", () => {
    const s = "今日の議題：来期の方針について";
    expect(redact(s)).toEqual({ text: s, findings: [], counts: {} });
  });
  it("keeps positions in the original text", () => {
    const s = "ＴＥＬ ０３－１２３４－５６７８ 迄";
    const f = one(s, "phone");
    expect(s.slice(f.start, f.end)).toBe("０３－１２３４－５６７８");
  });
});
