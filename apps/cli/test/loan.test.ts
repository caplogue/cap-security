// #3106: cap loan — list, request, approve, return (src/loan.ts) against a fake client.
import { describe, expect, it } from "vitest";
import type { Lendable, Loan } from "@cap/core";
import { type LoanClient, LOAN_USAGE, loanCommand } from "../src/loan.ts";

const VAULT = "VVVVVVVVVVVVVVVVVVVVVV";
const LOAN = "LLLLLLLLLLLLLLLLLLLLLL";
const CODE = "BBBBBBBBBBBBBBBBBBBBBB.contact";

function fake() {
  const calls: unknown[][] = [];
  const loans: Loan[] = [
    { id: LOAN, vault_id: VAULT, label: "本番の root", reason: "障害の調査", minutes: 30, state: "active", requested_at: 0, decided_at: 1, expires_at: Date.UTC(2026, 11, 24, 3, 0), ended_at: null, borrower_email: "b@example.test" },
  ];
  const lendable: Lendable[] = [{ vault_id: VAULT, label: "本番の root", max_minutes: 120 }];
  const client: LoanClient = {
    listLendable: async () => (calls.push(["listLendable"]), { vaults: lendable, defaultMinutes: 60 }),
    listLoans: async (of) => (calls.push(["listLoans", of]), loans),
    requestLoan: async (v, reason, minutes) => (calls.push(["requestLoan", v, reason, minutes]), { id: LOAN, minutes: minutes ?? 60 }),
    approveLoan: async (v, id, code) => (calls.push(["approveLoan", v, id, code]), { expiresAt: Date.UTC(2026, 11, 24, 3, 0) }),
    returnLoan: async (id) => void calls.push(["returnLoan", id]),
    previewContact: async (code) => (calls.push(["previewContact", code]), { accountId: "B", email: "b@example.test", fingerprint: "12345 67890" }),
  };
  let text = "";
  return { calls, deps: { client, out: (s: string) => void (text += s) }, text: () => text };
}

describe("cap loan (#3106)", () => {
  it("list: one's own loans and what the company lends; --vault: one vault's requests", async () => {
    const f = fake();
    await loanCommand(["list"], {}, f.deps);
    expect(f.calls).toEqual([["listLoans", { mine: true }], ["listLendable"]]);
    expect(f.text()).toContain(`${LOAN}  active  本番の root  30 min  until 2026-12-24 03:00Z`);
    expect(f.text()).toContain(`${VAULT}  本番の root  (up to 120 min)`);
    const g = fake();
    await loanCommand([], { vault: VAULT }, g.deps);
    expect(g.calls).toEqual([["listLoans", { vault: VAULT }]]);
    expect(g.text()).toContain("b@example.test");
  });

  it("request: a reason is required, --min a whole number", async () => {
    const f = fake();
    await loanCommand(["request", VAULT], { reason: "障害の調査", min: "30" }, f.deps);
    expect(f.calls).toEqual([["requestLoan", VAULT, "障害の調査", 30]]);
    expect(f.text()).toMatch(/Requested .* \(30 min/);
    await loanCommand(["request", VAULT], { reason: "既定の長さ" }, f.deps);
    expect(f.calls.at(-1)).toEqual(["requestLoan", VAULT, "既定の長さ", undefined]);
    await expect(loanCommand(["request", VAULT], {}, f.deps)).rejects.toThrow(LOAN_USAGE);
    await expect(loanCommand(["request", VAULT], { reason: "x", min: "0" }, f.deps)).rejects.toThrow(/--min/);
    await expect(loanCommand(["request", VAULT], { reason: "x", min: "1.5" }, f.deps)).rejects.toThrow(/--min/);
  });

  it("approve: shows the borrower's fingerprint, then seals to the code", async () => {
    const f = fake();
    await loanCommand(["approve", LOAN], { vault: VAULT, code: CODE }, f.deps);
    expect(f.calls).toEqual([["previewContact", CODE], ["approveLoan", VAULT, LOAN, CODE]]);
    expect(f.text()).toContain("fingerprint 12345 67890");
    expect(f.text()).toContain("read only until 2026-12-24 03:00Z");
    await expect(loanCommand(["approve", LOAN], { vault: VAULT }, f.deps)).rejects.toThrow(LOAN_USAGE);
    await expect(loanCommand(["approve", LOAN], { code: CODE }, f.deps)).rejects.toThrow(LOAN_USAGE);
  });

  it("return: ends the loan now", async () => {
    const f = fake();
    await loanCommand(["return", LOAN], {}, f.deps);
    expect(f.calls).toEqual([["returnLoan", LOAN]]);
    expect(f.text()).toContain(`Returned ${LOAN}`);
    await expect(loanCommand(["return"], {}, f.deps)).rejects.toThrow(LOAN_USAGE);
    await expect(loanCommand(["lend"], {}, f.deps)).rejects.toThrow(LOAN_USAGE);
  });
});
