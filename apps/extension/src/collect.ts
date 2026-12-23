// The fields of the current frame as fields.ts sees them, read in the
// extension's isolated world. Shared by content.ts (the on-request filler) and
// inline.ts (the icon in login fields), so both judge visibility the same way.
import type { FieldInfo } from "./fields.ts";

export function collect(): { inputs: HTMLInputElement[]; fields: FieldInfo[] } {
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
      ...labelOf(el),
    };
  });
  return { inputs, fields };
}

/** #2446: aria-label, or the first <label>'s text, so "Read from page" can tell a "Password" text box. */
function labelOf(el: HTMLInputElement): { label?: string } {
  const t = (el.getAttribute("aria-label") || el.labels?.[0]?.textContent || "").replace(/\s+/g, " ").trim().slice(0, 80);
  return t ? { label: t } : {};
}
