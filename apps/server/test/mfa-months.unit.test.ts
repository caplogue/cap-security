// #5699: the operator's monthly share of people with a second step or a passkey (GET /api/admin/mfa).
import { describe, expect, it } from "vitest";
import { mfaMonths } from "../src/second.ts";

const JST = 9 * 3600 * 1000;
const at = (s: string) => Date.parse(s + "T00:00:00Z") - JST; // midnight in Japan
const NONE = 9e15;

describe("mfaMonths", () => {
  const now = at("2026-12-31");
  const rows = [
    { created_at: at("2026-01-05"), first_at: at("2026-03-10"), totp: 1, keys: 0, passkeys: 0 },
    { created_at: at("2026-02-01"), first_at: NONE, totp: 0, keys: 0, passkeys: 0 },
    { created_at: at("2026-11-20"), first_at: at("2026-12-01"), totp: 0, keys: 1, passkeys: 1 },
    { created_at: at("2026-12-02"), first_at: null, totp: 0, keys: 0, passkeys: 0 },
  ];
  const r = mfaMonths(rows, now);
  it("covers the last 12 months in Japan time, oldest first", () => {
    expect(r.months).toHaveLength(12);
    expect(r.months[0]!.month).toBe("2026-01");
    expect(r.months[11]!.month).toBe("2026-12");
  });
  it("counts people who existed by the month's end and who had set a step up by then", () => {
    const by = Object.fromEntries(r.months.map((m) => [m.month, m]));
    expect(by["2026-01"]).toMatchObject({ people: 1, with_second_step: 0, percent: 0 });
    expect(by["2026-03"]).toMatchObject({ people: 2, with_second_step: 1, percent: 50 });
    expect(by["2026-11"]).toMatchObject({ people: 3, with_second_step: 1, percent: 33.3 });
    expect(by["2026-12"]).toMatchObject({ people: 4, with_second_step: 2, percent: 50 });
  });
  it("gives today's totals by kind, and never an account", () => {
    expect(r.now).toEqual({ people: 4, with_second_step: 2, percent: 50, authenticator_app: 1, security_key: 1, passkey: 1 });
    expect(JSON.stringify(r)).not.toMatch(/created_at|first_at|@/);
  });
});
