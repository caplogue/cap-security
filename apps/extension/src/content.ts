// Injected into the active tab (all frames the browser lets us reach) only
// when the person asks for a fill, via scripting.executeScript. It runs in the
// extension's isolated world: the page cannot see these functions or the
// values passed to them, and nothing here opens a port or sends a message, so
// a page has no channel back into the extension.
//
// probe() reports what the frame looks like; fill() writes into visible
// fields only after re-checking the frame's origin against the one the
// background chose. No secret ever reaches a frame that was not chosen.
import { type AddressData, type CardData, type FieldInfo, countFormFields, countLoginFields, isVisibleField, pickCodeTarget, pickFillTargets, planAddressFill, planCardFill } from "./fields.ts";

interface Api {
  probe(): { url: string; top: boolean; passwords: number; usernames: number; codes: number; cards: number; addresses: number };
  fill(username: string, password: string, origin: string): { ok: boolean; filled: number; reason?: string };
  fillCode(code: string, origin: string): { ok: boolean; filled: number; reason?: string };
  /** payment card or address (v0.17): top frame only, chosen by the background */
  fillForm(kind: "card" | "address", data: CardData | AddressData, origin: string): { ok: boolean; filled: number; reason?: string };
}

function collect(): { inputs: HTMLInputElement[]; fields: FieldInfo[] } {
  // <select> too (card expiry, prefecture, country); the login pickers never choose one
  const inputs = [...document.querySelectorAll("input, select")] as HTMLInputElement[];
  const forms = [...document.forms];
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const fields = inputs.map((el, index): FieldInfo => {
    const rect = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    let opacity = 1;
    let hidden = false;
    for (let n: Element | null = el; n; n = n.parentElement) {
      opacity *= Number.parseFloat(getComputedStyle(n).opacity || "1");
      if (n.getAttribute("aria-hidden") === "true" || (n as HTMLElement).inert) hidden = true;
    }
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    let onTop: boolean | null = null;
    if (cx >= 0 && cy >= 0 && cx < vw && cy < vh) {
      const hit = document.elementFromPoint(cx, cy);
      onTop = !!hit && (hit === el || el.contains(hit) || (el.labels ? [...el.labels].some((l) => l === hit || l.contains(hit)) : false));
    }
    return {
      index,
      type: (el.type || "").toLowerCase(),
      autocomplete: el.getAttribute("autocomplete") ?? "",
      name: el.name ?? "",
      id: el.id ?? "",
      form: el.form ? forms.indexOf(el.form) : -1,
      disabled: el.disabled,
      readOnly: el.readOnly,
      width: rect.width,
      height: rect.height,
      left: rect.left + window.scrollX,
      top: rect.top + window.scrollY,
      display: cs.display,
      visibility: cs.visibility,
      opacity,
      onTop,
      hidden,
      ...(el instanceof HTMLSelectElement ? { tag: "select" as const } : {}),
      ...(el instanceof HTMLInputElement && el.maxLength > 0 ? { maxLength: el.maxLength } : {}),
      ...(el.getAttribute("placeholder") ? { placeholder: el.getAttribute("placeholder")! } : {}),
    };
  });
  return { inputs, fields };
}

const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;

function setValue(el: HTMLInputElement, v: string) {
  el.focus();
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
  fillCode(code, origin) {
    if (location.origin !== origin) return { ok: false, filled: 0, reason: "the frame navigated away" };
    const { inputs, fields } = collect();
    const i = pickCodeTarget(fields);
    if (i === null || !code || !isVisibleField(fields[i]!)) return { ok: false, filled: 0, reason: "no visible code field on this page" };
    setValue(inputs[i]!, code);
    return { ok: true, filled: 1 };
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
