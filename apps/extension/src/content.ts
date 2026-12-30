// Injected into the tab (all frames the browser lets us reach) when the
// person asks for a fill (popup, or a login picked from the field icon's list),
// or when a sign-in page of a saved login opens (#5169, fillEmpty), via scripting.executeScript. It runs in the
// extension's isolated world: the page cannot see these functions or the
// values passed to them, and nothing here opens a port or sends a message, so
// a page has no channel back into the extension.
//
// probe() reports what the frame looks like; fill() writes into visible
// fields only after re-checking the frame's origin against the one the
// background chose. No secret ever reaches a frame that was not chosen.
import { collect } from "./collect.ts";
import { type AddressData, type CardData, countFormFields, countLoginFields, isVisibleField, pickAutofillTargets, pickCodeTarget, pickFillTargets, pickReadTargets, planAddressFill, planCardFill } from "./fields.ts";

interface Api {
  probe(): { url: string; top: boolean; passwords: number; usernames: number; codes: number; cards: number; addresses: number };
  fill(username: string, password: string, origin: string): { ok: boolean; filled: number; reason?: string };
  /** #5169: with no click: a plain sign-in form only, empty boxes only, and the focus stays where it is */
  fillEmpty(username: string, password: string, origin: string): { ok: boolean; filled: number; reason?: string };
  fillCode(code: string, origin: string): { ok: boolean; filled: number; reason?: string };
  /** payment card or address (v0.17): top frame only, chosen by the background */
  fillForm(kind: "card" | "address", data: CardData | AddressData, origin: string): { ok: boolean; filled: number; reason?: string };
  /** #2446: what the person typed in this frame's login fields, for the popup's new login ("Read from page") */
  read(): { top: boolean; username: string; password: string };
}

const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;

function setValue(el: HTMLInputElement, v: string, focus = true) {
  if (focus) el.focus();
  // The native setter, so frameworks that track the value property see it.
  if (valueSetter) valueSetter.call(el, v);
  else el.value = v;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

const selectSetter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;

/** Picks the first option whose value or label equals one of the candidates (case and spaces ignored; "07" = "7"). */
function setSelect(el: HTMLSelectElement, candidates: string[]): boolean {
  const norm = (x: string) => x.trim().toLowerCase();
  const opts = [...el.options].filter((o) => !o.disabled);
  const same = (o: HTMLOptionElement, c: string) =>
    norm(o.value) === norm(c) || norm(o.text) === norm(c) || (/^\d+$/.test(c) && /^\d+$/.test(o.value.trim()) && Number(o.value) === Number(c) && o.value.trim().length >= 1 && c.length >= 1);
  for (const c of candidates) {
    const o = opts.find((x) => same(x, c));
    if (!o) continue;
    el.focus();
    if (selectSetter) selectSetter.call(el, o.value);
    else el.value = o.value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  }
  return false;
}

const api: Api = {
  probe() {
    const { fields } = collect();
    const c = countLoginFields(fields);
    return { url: location.href, top: window === window.top, ...c, ...countFormFields(fields) };
  },
  fill(username, password, origin) {
    if (location.origin !== origin) return { ok: false, filled: 0, reason: "the frame navigated away" };
    const { inputs, fields } = collect();
    const t = pickFillTargets(fields);
    let filled = 0;
    // Re-check visibility right before writing each value.
    if (t.username !== null && username && isVisibleField(fields[t.username]!)) {
      setValue(inputs[t.username]!, username);
      filled++;
    }
    if (t.password !== null && password && isVisibleField(fields[t.password]!)) {
      setValue(inputs[t.password]!, password);
      filled++;
    }
    return filled ? { ok: true, filled } : { ok: false, filled: 0, reason: "no visible login form on this page" };
  },
  fillEmpty(username, password, origin) {
    if (location.origin !== origin) return { ok: false, filled: 0, reason: "the frame navigated away" };
    const { inputs, fields } = collect();
    const t = pickAutofillTargets(fields);
    const user = t.username === null ? null : inputs[t.username]!;
    const pw = t.password === null ? null : inputs[t.password]!;
    // another account is typed there already: its password is not this one
    const typed = user?.value.trim().toLowerCase() ?? "";
    if (typed && typed !== username.trim().toLowerCase()) return { ok: false, filled: 0, reason: "another username is filled in" };
    let filled = 0;
    if (user && username && !typed) {
      setValue(user, username, false);
      filled++;
    }
    if (pw && password && !pw.value && isVisibleField(fields[t.password!]!)) {
      setValue(pw, password, false);
      filled++;
    }
    return filled ? { ok: true, filled } : { ok: false, filled: 0, reason: "nothing to fill" };
  },
  fillCode(code, origin) {
    if (location.origin !== origin) return { ok: false, filled: 0, reason: "the frame navigated away" };
    const { inputs, fields } = collect();
    const i = pickCodeTarget(fields);
    if (i === null || !code || !isVisibleField(fields[i]!)) return { ok: false, filled: 0, reason: "no visible code field on this page" };
    setValue(inputs[i]!, code);
    return { ok: true, filled: 1 };
  },
  read() {
    const { inputs, fields } = collect();
    // only fields that hold something: an empty username box does not hide the filled one next to it
    const t = pickReadTargets(fields.filter((f) => f.tag !== "select" && (inputs[f.index]?.value ?? "") !== ""));
    const val = (i: number | null) => (i === null ? "" : String(inputs[i]?.value ?? "").slice(0, 1024));
    return { top: window === window.top, username: val(t.username).trim().slice(0, 512), password: val(t.password) };
  },
  fillForm(kind, data, origin) {
    if (location.origin !== origin || window !== window.top) return { ok: false, filled: 0, reason: "the frame navigated away" };
    const { inputs, fields } = collect();
    const plan = kind === "card" ? planCardFill(fields, data as CardData) : planAddressFill(fields, data as AddressData);
    let filled = 0;
    for (const step of plan) {
      // Re-check visibility right before writing each value.
      if (!isVisibleField(fields[step.index]!)) continue;
      const el = inputs[step.index] as unknown as HTMLInputElement | HTMLSelectElement;
      if (el instanceof HTMLSelectElement) {
        if (setSelect(el, step.values)) filled++;
      } else {
        setValue(el, step.values[0]!);
        filled++;
      }
    }
    return filled
      ? { ok: true, filled }
      : { ok: false, filled: 0, reason: kind === "card" ? "no visible card form on this page" : "no visible address form on this page" };
  },
};

(globalThis as unknown as { __capSecurity?: Api }).__capSecurity = api;
