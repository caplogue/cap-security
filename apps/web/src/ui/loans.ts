// ---------- lending a privileged account (#3113, cloud edition, Business; design plan-cloud-w02-w03.md §1.2) ----------
// The owner of a shared vault marks it lendable with a label the operator can read (the vault's own
// name is encrypted and the server cannot read it). Someone in the same company asks for it with a
// reason and a length; the owner compares the asker's fingerprint and approves, which seals the vault
// key to the asker's key and adds them read only until the loan ends. After it ends the owner is asked
// to change the lent password and to say so.
// The server answers 404 (not the cloud edition) or 402 (no Business plan): then nothing is shown.

import { ApiError, type ContactPreview, type Lendable, type Loan } from "@cap/core";
import { busy, errorBox, explain, field, h } from "./dom.ts";
import { client } from "./state.ts";
import { guarded } from "./install.ts";
import { contactError } from "./contact.ts";
import { timeLeft } from "./loantime.ts";

/** Lending is not offered here (self-hosted, or the company has no Business plan). */
const notOffered = (e: unknown) => e instanceof ApiError && (e.status === 404 || e.status === 402);

/** A self-hosted server has no lending: it says so in the plan answer, and is then not asked at all
 * (a 404 would show as an error in the browser console). If that answer fails, the calls decide. */
const offered = () => client.planInfo().then((p) => !!p?.cloud, () => true);

const STATE_LABEL: Record<Loan["state"], string> = {
  requested: "Waiting for approval",
  active: "Lent",
  returned: "Returned",
  expired: "Time is up",
  denied: "Refused",
  cancelled: "Withdrawn",
};

function failure(e: unknown): string {
  if (e instanceof ApiError && e.status === 409) return "This request changed meanwhile. The list was read again.";
  if (e instanceof ApiError && e.status === 429) return "Too many requests. Wait a moment and try again.";
  if (e instanceof ApiError && e.status === 403) return "Wrong master password.";
  return explain(e);
}

/**
 * Shows the time left on each [data-expires] inside `box` every second and calls `expired` once when
 * one runs out (the list is then read again: the server has ended the loan). Stops when `box` leaves the page.
 */
function ticking(box: HTMLElement, expired: () => void): void {
  let fired = false;
  const t = setInterval(() => {
    if (!box.isConnected) return clearInterval(t);
    for (const el of box.querySelectorAll<HTMLElement>("[data-expires]")) {
      const left = timeLeft(Number(el.dataset.expires));
      el.textContent = left || "Time is up";
      if (!left && !fired) {
        fired = true;
        clearInterval(t);
        expired();
      }
    }
  }, 1000);
}

const when = (ms: number | null) => (ms ? new Date(ms).toLocaleString() : "");

const leftTag = (l: Loan) =>
  l.state === "active" && l.expires_at ? h("span", { class: "tag", "data-expires": String(l.expires_at), "data-testid": "loan-left" }, timeLeft(l.expires_at) || "Time is up") : null;

/** The owner's part of one shared vault's page: the lendable mark, requests, loans and "I changed the password". */
export function ownerLoans(vaultId: string): HTMLElement {
  const box = h("div", { class: "section loans", "data-testid": "owner-loans", hidden: true });
  const err = errorBox();
  const mark = h("div", { "data-testid": "lend-mark" });
  const list = h("ul", { class: "items", "data-testid": "owner-loan-list" });

  const reload = async () => {
    if (!(await offered())) return void (box.hidden = true);
    err.set("");
    let lent: Loan[];
    let lend: Lendable | null = null;
    try {
      const [ls, mk] = await Promise.all([guarded(() => client.listLoans({ vault: vaultId })), guarded(() => client.lendMark(vaultId))]);
      lent = ls ?? [];
      lend = mk ?? null;
    } catch (e) {
      if (notOffered(e)) return void (box.hidden = true);
      box.hidden = false;
      return err.set(failure(e));
    }
    box.hidden = false;
    mark.replaceChildren(markForm(lend));
    const open = lent.filter((l) => l.state === "requested" || l.state === "active" || ((l.state === "returned" || l.state === "expired") && !l.pw_changed_at));
    const done = lent.filter((l) => !open.includes(l)).slice(0, 20);
    list.replaceChildren(...open.map(ownerRow), ...done.map(ownerRow));
    if (!lent.length) list.replaceChildren(h("li", { class: "muted" }, "No requests yet."));
    ticking(list, () => void reload());
  };

  const markForm = (lend: Lendable | null) => {
    const label = h("input", { type: "text", name: "lend-label", maxlength: "80", autocomplete: "off", value: lend?.label ?? "", placeholder: "e.g. Production server root" });
    const max = h("input", { type: "number", name: "lend-max", min: "1", max: "1440", step: "1", value: String(lend?.max_minutes ?? 60), "aria-label": "Longest loan in minutes" });
    const save = h("button", { type: "button", class: "primary", "data-testid": "lend-save" }, lend ? "Save" : "Allow lending");
    if (lend) save.dataset.saved = "1";
    const off = h("button", { type: "button", class: "danger", "data-testid": "lend-off" }, "Stop lending");
    save.addEventListener("click", async () => {
      err.set("");
      const name = label.value.trim();
      const m = Number(max.value);
      if (!name) return err.set("Give the vault a name people in your company will recognise.");
      if (!Number.isInteger(m) || m < 1 || m > 1440) return err.set("The longest loan is 1 to 1440 minutes.");
      const restore = busy(save, "Saving…");
      try {
        await guarded(() => client.setLendable(vaultId, name, m));
      } catch (e) {
        restore();
        return err.set(failure(e));
      }
      await reload();
    });
    off.addEventListener("click", async () => {
      if (!confirm("Stop lending this vault? Open requests are refused. Loans already running keep going until they end.")) return;
      err.set("");
      const restore = busy(off, "Stopping…");
      try {
        await guarded(() => client.setLendable(vaultId, null));
      } catch (e) {
        restore();
        return err.set(failure(e));
      }
      await reload();
    });
    return h(
      "div",
      { class: "add-member" },
      h("p", { class: "muted" }, lend ? "People in your company can ask to borrow this vault (read only, for a limited time)." : "Let people in your company ask to borrow this vault: read only, for a limited time, after you approve."),
      field("Name the operator can see", label),
      h("p", { class: "muted", "data-testid": "lend-label-notice" }, "The vault's contents stay hidden from the operator, but this name is visible to the operator."),
      field("Longest loan (minutes)", max),
      h("div", { class: "row end" }, lend ? off : null, save),
    );
  };

  const ownerRow = (l: Loan): HTMLElement => {
    const actions = h("span", { class: "row end" });
    const extra = h("div", { hidden: true, class: "confirm-fp", "data-testid": "loan-approve-box" });
    if (l.state === "requested") {
      const approve = h("button", { type: "button", class: "primary", "data-testid": "loan-approve" }, "Approve");
      const deny = h("button", { type: "button", class: "danger", "data-testid": "loan-deny" }, "Refuse");
      approve.addEventListener("click", () => {
        extra.replaceChildren(approveForm(l));
        extra.hidden = false;
        approve.hidden = true;
      });
      deny.addEventListener("click", async () => {
        err.set("");
        const restore = busy(deny, "Refusing…");
        try {
          await guarded(() => client.denyLoan(l.id));
        } catch (e) {
          restore();
          err.set(failure(e));
        }
        await reload();
      });
      actions.append(approve, deny);
    } else if (l.state === "active") {
      const end = h("button", { type: "button", class: "danger", "data-testid": "loan-end" }, "End now");
      end.addEventListener("click", async () => {
        err.set("");
        const restore = busy(end, "Ending…");
        try {
          await guarded(() => client.returnLoan(l.id));
        } catch (e) {
          restore();
          err.set(failure(e));
        }
        await reload();
      });
      actions.append(end);
    } else if ((l.state === "returned" || l.state === "expired") && !l.pw_changed_at) {
      const changed = h("button", { type: "button", class: "primary", "data-testid": "loan-changed" }, "I changed the password");
      changed.addEventListener("click", async () => {
        err.set("");
        const restore = busy(changed, "Saving…");
        try {
          await guarded(() => client.markLoanChanged(l.id));
        } catch (e) {
          restore();
          err.set(failure(e));
        }
        await reload();
      });
      actions.append(changed);
    }
    const warn =
      (l.state === "returned" || l.state === "expired") && !l.pw_changed_at
        ? h("span", { class: "sub notice", "data-testid": "loan-change-notice" }, "They may have copied what they saw. Change the lent password, then mark it here.")
        : null;
    return h(
      "li",
      { class: "pk wrap", "data-loan": l.id, "data-state": l.state },
      h(
        "span",
        { class: "dev" },
        h("strong", {}, h("span", { translate: "no" }, l.borrower_email ?? "")),
        h("span", { class: "tag", "data-testid": "loan-state" }, STATE_LABEL[l.state]),
        leftTag(l),
        l.pw_changed_at ? h("span", { class: "tag ok" }, "✔ Password changed") : null,
        h("span", { class: "sub" }, `Reason: `, h("span", { translate: "no" }, l.reason)),
        h("span", { class: "sub" }, `${l.minutes} min · asked ${when(l.requested_at)}`),
        warn,
      ),
      actions,
      extra,
    );
  };

  /** Approve = seal the vault key to the asker's key: their contact code, and its fingerprint read aloud. */
  const approveForm = (l: Loan): HTMLElement => {
    const code = h("input", { type: "text", name: "loan-code", "aria-label": "Their contact code", placeholder: "Their contact code", autocomplete: "off", spellcheck: "false" });
    const check = h("button", { type: "button", class: "ghost", "data-testid": "loan-check-code" }, "Check code");
    const confirmBox = h("div", { hidden: true });
    check.addEventListener("click", async () => {
      err.set("");
      confirmBox.hidden = true;
      const checked = code.value.trim();
      if (!checked) return err.set("Paste the contact code of the person who asked (Sharing → Your contact code on their side).");
      let p: ContactPreview | undefined;
      try {
        p = await guarded(() => client.previewContact(checked));
      } catch (e) {
        return err.set(contactError(e, (x) => (x instanceof Error && /contact code/.test(x.message) ? "That is not a valid contact code." : explain(x))));
      }
      if (!p) return;
      const ok = h("input", { type: "checkbox", name: "loan-fingerprint-ok" });
      const go = h("button", { type: "button", class: "primary", disabled: true, "data-testid": "loan-approve-send" }, `Lend for ${l.minutes} min`);
      ok.addEventListener("change", () => (go.disabled = !ok.checked));
      go.addEventListener("click", async () => {
        err.set("");
        const restore = busy(go, "Lending…");
        try {
          await guarded(() => client.approveLoan(vaultId, l.id, checked));
        } catch (e) {
          restore();
          return err.set(e instanceof Error && /not the one of the person who asked/.test(e.message) ? "This contact code belongs to someone else than the person who asked." : failure(e));
        }
        await reload();
      });
      confirmBox.replaceChildren(
        h("p", {}, "This code belongs to ", h("strong", {}, h("span", { translate: "no" }, p.email)), ". Its key fingerprint is:"),
        h("code", { class: "recovery", "data-testid": "loan-fingerprint" }, p.fingerprint),
        h("p", { class: "muted" }, "Ask them to read the fingerprint on their own Sharing screen — in person, by phone or by video. Approve only if every digit matches."),
        h("label", { class: "check" }, ok, h("span", {}, "They read me the same fingerprint")),
        h("div", { class: "row end" }, go),
      );
      confirmBox.hidden = false;
    });
    return h("div", {}, field("Contact code", code), h("div", { class: "row end" }, check), confirmBox);
  };

  box.append(h("h2", {}, "Lending"), err, mark, h("h3", {}, "Requests and loans"), list);
  void reload();
  return box;
}

/** The borrower's part of the Shared vaults page: vaults the company lends, asking, and one's own requests. */
export function borrowerLoans(): HTMLElement {
  const box = h("div", { class: "section loans", "data-testid": "borrower-loans", hidden: true });
  const err = errorBox();
  const lendable = h("ul", { class: "items", "data-testid": "lendable" });
  const mine = h("ul", { class: "items", "data-testid": "my-loans" });

  const reload = async () => {
    let vs: { vaults: Lendable[]; defaultMinutes: number } | undefined;
    let ls: Loan[] | undefined;
    if (!(await offered())) return void (box.hidden = true);
    try {
      [vs, ls] = await Promise.all([guarded(() => client.listLendable()), guarded(() => client.listLoans({ mine: true }))]);
    } catch (e) {
      if (notOffered(e)) return void (box.hidden = true);
      box.hidden = false;
      return err.set(failure(e));
    }
    if (!vs || !ls) return;
    box.hidden = false;
    const openOn = new Set(ls.filter((l) => l.state === "requested").map((l) => l.vault_id));
    lendable.replaceChildren(...vs.vaults.map((v) => askRow(v, vs.defaultMinutes, openOn.has(v.vault_id))));
    if (!vs.vaults.length) lendable.replaceChildren(h("li", { class: "muted" }, "Your company lends no vault to you right now."));
    mine.replaceChildren(...ls.slice(0, 30).map(mineRow));
    if (!ls.length) mine.replaceChildren(h("li", { class: "muted" }, "You have not asked for a vault yet."));
    ticking(mine, () => void reload());
  };

  const askRow = (v: Lendable, defMin: number, pending: boolean): HTMLElement => {
    const reason = h("input", { type: "text", name: "loan-reason", maxlength: "500", autocomplete: "off", placeholder: "e.g. Ticket 123: restart the database" });
    const minutes = h("input", { type: "number", name: "loan-minutes", min: "1", max: String(v.max_minutes), step: "1", value: String(Math.min(defMin, v.max_minutes)), "aria-label": "Minutes" });
    const ask = h("button", { type: "button", class: "primary", "data-testid": "loan-ask" }, "Ask to borrow");
    const form = h("div", { hidden: true, class: "add-member" }, field("Reason", reason), field(`Minutes (up to ${v.max_minutes})`, minutes), h("div", { class: "row end" }, ask));
    const open = h("button", { type: "button", class: "ghost", "data-testid": "loan-open-form", disabled: pending }, pending ? "Asked" : "Ask");
    open.addEventListener("click", () => {
      form.hidden = false;
      open.hidden = true;
      reason.focus();
    });
    ask.addEventListener("click", async () => {
      err.set("");
      const why = reason.value.trim();
      const m = Number(minutes.value);
      if (!why) return err.set("Say why you need it: the owner reads this.");
      if (!Number.isInteger(m) || m < 1 || m > v.max_minutes) return err.set(`Ask for 1 to ${v.max_minutes} minutes.`);
      const restore = busy(ask, "Asking…");
      try {
        await guarded(() => client.requestLoan(v.vault_id, why, m));
      } catch (e) {
        restore();
        return err.set(e instanceof ApiError && e.status === 409 ? "You already asked for this vault." : failure(e));
      }
      await reload();
    });
    return h(
      "li",
      { class: "pk wrap", "data-lendable": v.vault_id },
      h("span", { class: "dev" }, h("strong", {}, h("span", { translate: "no" }, v.label)), h("span", { class: "sub" }, `Read only · up to ${v.max_minutes} min`)),
      h("span", { class: "row end" }, open),
      form,
    );
  };

  const mineRow = (l: Loan): HTMLElement => {
    const actions = h("span", { class: "row end" });
    const act = (label: string, testid: string, f: () => Promise<void>) => {
      const b = h("button", { type: "button", class: "ghost", "data-testid": testid }, label);
      b.addEventListener("click", async () => {
        err.set("");
        const restore = busy(b, "…");
        try {
          await guarded(f);
        } catch (e) {
          restore();
          err.set(failure(e));
        }
        await reload();
      });
      return b;
    };
    if (l.state === "requested") actions.append(act("Withdraw", "loan-cancel", () => client.cancelLoan(l.id)));
    if (l.state === "active") actions.append(act("Return now", "loan-return", () => client.returnLoan(l.id)));
    return h(
      "li",
      { class: "pk wrap", "data-loan": l.id, "data-state": l.state },
      h(
        "span",
        { class: "dev" },
        h("strong", {}, h("span", { translate: "no" }, l.label ?? "")),
        h("span", { class: "tag", "data-testid": "loan-state" }, STATE_LABEL[l.state]),
        leftTag(l),
        h("span", { class: "sub" }, `Reason: `, h("span", { translate: "no" }, l.reason)),
        h("span", { class: "sub" }, `${l.minutes} min · asked ${when(l.requested_at)}`),
      ),
      actions,
    );
  };

  box.append(
    h("h2", {}, "Borrow a vault"),
    h("p", { class: "muted" }, "Vaults your company lends for a limited time, read only, after their owner approves. Give your contact code to the owner and read them your fingerprint."),
    err,
    lendable,
    h("h3", {}, "Your loan requests"),
    mine,
  );
  void reload();
  return box;
}
