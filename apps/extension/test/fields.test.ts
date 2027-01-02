import { describe, expect, it } from "vitest";
import { type FieldInfo, countLoginFields, isVisibleField, pickAutofillTargets, pickFillTargets } from "../src/fields.ts";

let n = 0;
function f(over: Partial<FieldInfo> = {}): FieldInfo {
  return {
    index: n++,
    type: "text",
    autocomplete: "",
    name: "",
    id: "",
    form: 0,
    disabled: false,
    readOnly: false,
    width: 200,
    height: 30,
    left: 10,
    top: 10,
    display: "inline-block",
    visibility: "visible",
    opacity: 1,
    onTop: true,
    hidden: false,
    ...over,
  };
}
const user = (o: Partial<FieldInfo> = {}) => f({ type: "email", autocomplete: "username", ...o });
const pass = (o: Partial<FieldInfo> = {}) => f({ type: "password", autocomplete: "current-password", ...o });

const HIDDEN_CASES: [string, Partial<FieldInfo>][] = [
  ["type=hidden", { type: "hidden" }],
  ["display:none", { display: "none" }],
  ["visibility:hidden", { visibility: "hidden" }],
  ["visibility:collapse", { visibility: "collapse" }],
  ["zero size", { width: 0, height: 0 }],
  ["1px", { width: 1, height: 1 }],
  ["transparent", { opacity: 0 }],
  ["nearly transparent", { opacity: 0.05 }],
  ["off-page left", { left: -500, width: 200 }],
  ["off-page top", { top: -100, height: 30 }],
  ["covered by an overlay", { onTop: false }],
  ["aria-hidden", { hidden: true }],
  ["disabled", { disabled: true }],
  ["readonly", { readOnly: true }],
  ["NaN size", { width: Number.NaN }],
];

describe("isVisibleField: hidden fields are never filled", () => {
  it("accepts an ordinary input", () => expect(isVisibleField(f())).toBe(true));
  it.each(HIDDEN_CASES)("rejects %s", (_, o) => expect(isVisibleField(f(o))).toBe(false));
  it("accepts a field below the fold (centre outside viewport)", () => expect(isVisibleField(f({ top: 3000, onTop: null }))).toBe(true));
});

describe("pickFillTargets", () => {
  it("username before password in the same form", () => {
    const u = user();
    const p = pass();
    expect(pickFillTargets([u, p])).toEqual({ username: u.index, password: p.index });
  });
  it("skips a hidden honeypot password and fills the visible one", () => {
    const u = user();
    const trap = pass({ opacity: 0 });
    const p = pass();
    expect(pickFillTargets([u, trap, p])).toEqual({ username: u.index, password: p.index });
  });
  it("never fills a hidden username", () => {
    const hiddenUser = user({ display: "none" });
    const p = pass();
    expect(pickFillTargets([hiddenUser, p])).toEqual({ username: null, password: p.index });
  });
  it("does not take a username from another form", () => {
    const search = f({ form: 0, name: "q" });
    const p = pass({ form: 1 });
    expect(pickFillTargets([search, p])).toEqual({ username: null, password: p.index });
  });
  it("prefers current-password over new-password", () => {
    const u = user();
    const np = pass({ autocomplete: "new-password" });
    const cp = pass();
    expect(pickFillTargets([u, np, cp]).password).toBe(cp.index);
  });
  it("uses a new-password field when it is the only one", () => {
    const np = pass({ autocomplete: "new-password" });
    expect(pickFillTargets([np]).password).toBe(np.index);
  });
  it("first step of a two-step login: username only", () => {
    const search = f({ name: "q", form: -1 });
    const u = f({ type: "email", form: 1 });
    expect(pickFillTargets([search, u])).toEqual({ username: u.index, password: null });
  });
  it("one-time-code fields are not usernames", () => {
    const otp = f({ autocomplete: "one-time-code" });
    const p = pass();
    expect(pickFillTargets([otp, p]).username).toBeNull();
  });
  it("nothing visible, nothing to fill", () => {
    expect(pickFillTargets([pass({ width: 0 })])).toEqual({ username: null, password: null });
  });
  it("counts for the probe", () => {
    expect(countLoginFields([user(), pass(), pass({ hidden: true })])).toEqual({ passwords: 1, usernames: 1, codes: 0 });
    expect(countLoginFields([])).toEqual({ passwords: 0, usernames: 0, codes: 0 });
  });
});

describe("pickCodeTarget (two-step codes)", () => {
  it("prefers autocomplete=one-time-code, then a field named like a code", async () => {
    const { pickCodeTarget } = await import("../src/fields.ts");
    const a = f({ name: "search" });
    const b = f({ name: "otp", type: "tel" });
    const c = f({ autocomplete: "one-time-code", type: "text" });
    expect(pickCodeTarget([a, b, c])).toBe(c.index);
    expect(pickCodeTarget([a, b])).toBe(b.index);
    expect(pickCodeTarget([f({ id: "verification_code", type: "number" })])).not.toBeNull();
  });
  it("never picks a password, username, hidden or invisible field", async () => {
    const { pickCodeTarget } = await import("../src/fields.ts");
    expect(pickCodeTarget([pass({ name: "otp" }), user({ name: "code" })])).toBeNull();
    expect(pickCodeTarget([f({ autocomplete: "one-time-code", opacity: 0 }), f({ name: "otp", type: "hidden" })])).toBeNull();
    expect(pickCodeTarget([f({ name: "username" })])).toBeNull();
  });
  it("is counted by the probe", () => {
    expect(countLoginFields([f({ autocomplete: "one-time-code" })]).codes).toBe(1);
    expect(countLoginFields([user(), pass()]).codes).toBe(0);
  });
});

describe("pickAutofillTargets (#5169: with no click)", () => {
  it("an ordinary sign-in form", () => {
    const [u, p] = [user(), pass()];
    expect(pickAutofillTargets([u, p])).toEqual({ username: u.index, password: p.index });
  });
  it("nothing on a sign-up or change-of-password page", () => {
    expect(pickAutofillTargets([user(), pass({ autocomplete: "new-password" })])).toEqual({ username: null, password: null });
    expect(pickAutofillTargets([user(), pass(), pass({ autocomplete: "new-password" }), pass({ autocomplete: "new-password" })])).toEqual({ username: null, password: null });
    expect(pickAutofillTargets([user(), pass({ autocomplete: "" }), pass({ autocomplete: "" })])).toEqual({ username: null, password: null });
    expect(pickAutofillTargets([user(), pass({ autocomplete: "", name: "register_password" })])).toEqual({ username: null, password: null });
  });
  it("never a card code, a PIN or a one-time code", () => {
    for (const name of ["cvc", "card_security_code", "pin", "otp"]) expect(pickAutofillTargets([pass({ autocomplete: "", name })]).password).toBeNull();
  });
  it("a user name alone only when the box says so, not a newsletter's email", () => {
    const u = user();
    expect(pickAutofillTargets([u]).username).toBe(u.index);
    expect(pickAutofillTargets([f({ type: "email", autocomplete: "email", name: "newsletter" })])).toEqual({ username: null, password: null });
  });
  it("never a hidden password box", () => {
    expect(pickAutofillTargets([user(), pass({ opacity: 0 })]).password).toBeNull();
  });
});
