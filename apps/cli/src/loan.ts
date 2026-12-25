// #3101 / #3106: cap loan — lending a privileged account (a shared vault, read only, for a while).
//   cap loan list                                         your requests and loans, and the vaults your company lends
//   cap loan list --vault <id>                            (an owner) one vault's requests and loans
//   cap loan request <vault> --reason <text> [--min <minutes>]
//   cap loan approve <id> --vault <vault> --code <contact code>
//                                                         (an owner) the vault key is sealed to the key in the code
//   cap loan return <id>                                  end a loan now (borrower or owner)
// The screens are in the web vault; the server is apps/server/src/cloud/routes/loans.ts (Business companies only).
import { type Lendable, type Loan } from "@cap/core";

/** The part of CapClient this command uses (a fake in the tests). */
export interface LoanClient {
  listLendable(): Promise<{ vaults: Lendable[]; defaultMinutes: number }>;
  listLoans(of?: { vault: string } | { mine: true }): Promise<Loan[]>;
  requestLoan(vaultId: string, reason: string, minutes?: number): Promise<{ id: string; minutes: number }>;
  approveLoan(vaultId: string, loanId: string, code: string): Promise<{ expiresAt: number }>;
  returnLoan(loanId: string): Promise<void>;
  previewContact(code: string): Promise<{ accountId: string; email: string; fingerprint: string }>;
}

export interface LoanDeps {
  client: LoanClient;
  out: (s: string) => void;
}

export const LOAN_USAGE = `usage:
  cap loan list [--vault ID]
  cap loan request <vault> --reason TEXT [--min MINUTES]
  cap loan approve <id> --vault ID --code CONTACT_CODE
  cap loan return <id>`;

const when = (ms: number | null | undefined) => (ms ? new Date(ms).toISOString().slice(0, 16).replace("T", " ") + "Z" : "-");
const str = (v: string | true | undefined) => (typeof v === "string" && v.trim() ? v.trim() : null);

export async function loanCommand(pos: string[], flags: Record<string, string | true>, d: LoanDeps): Promise<void> {
  const [sub, arg] = pos;
  const { client, out } = d;
  switch (sub ?? "list") {
    case "list": {
      const vault = str(flags.vault);
      if (vault) {
        const loans = await client.listLoans({ vault });
        if (!loans.length) out("no requests for this vault\n");
        for (const l of loans) out(`${l.id}  ${l.state}  ${l.borrower_email ?? ""}  ${l.minutes} min  until ${when(l.expires_at)}  ${l.reason}\n`);
        return;
      }
      const mine = await client.listLoans({ mine: true });
      out(mine.length ? "your requests and loans:\n" : "no requests or loans of yours\n");
      for (const l of mine) out(`  ${l.id}  ${l.state}  ${l.label ?? l.vault_id}  ${l.minutes} min  until ${when(l.expires_at)}\n`);
      const { vaults } = await client.listLendable();
      out(vaults.length ? "vaults your company lends:\n" : "your company lends no vault you are not in\n");
      for (const v of vaults) out(`  ${v.vault_id}  ${v.label}  (up to ${v.max_minutes} min)\n`);
      return;
    }
    case "request": {
      const reason = str(flags.reason);
      if (!arg || !reason) throw new Error(LOAN_USAGE);
      let minutes: number | undefined;
      if (flags.min !== undefined) {
        minutes = Number(flags.min);
        if (!Number.isInteger(minutes) || minutes < 1) throw new Error("--min is a whole number of minutes, 1 or more");
      }
      const r = await client.requestLoan(arg, reason, minutes);
      out(`Requested ${r.id}  (${r.minutes} min, waiting for the owner)\n`);
      return;
    }
    case "approve": {
      const vault = str(flags.vault);
      const code = str(flags.code);
      if (!arg || !vault || !code) throw new Error(LOAN_USAGE);
      // the same check as adding a member: the fingerprint is shown, the key sealed to is the code's
      const p = await client.previewContact(code);
      out(`Borrower ${p.email}  fingerprint ${p.fingerprint}\n`);
      const r = await client.approveLoan(vault, arg, code);
      out(`Approved ${arg}  (read only until ${when(r.expiresAt)})\n`);
      return;
    }
    case "return": {
      if (!arg) throw new Error(LOAN_USAGE);
      await client.returnLoan(arg);
      out(`Returned ${arg}  (the owner's device rotates the vault key at its next unlock)\n`);
      return;
    }
    default:
      throw new Error(LOAN_USAGE);
  }
}
