// Payment-card and address forms (v0.17): which field gets which value.
import { describe, expect, it } from "vitest";
import { type FieldInfo, countFormFields, planAddressFill, planCardFill } from "../src/fields.ts";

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
const card = { holder: "Taro Yamada", number: "4242 4242 4242 4242", expiry: "07/29", cvc: "123" };
const addr = {
  full_name: "山田 太郎",
  address1: "1-2-3 Chiyoda",
  address2: "Room 401",
  city: "Chiyoda-ku",
  region: "Tokyo",
  postal_code: "100-0001",
  country: "Japan",
  phone: "03-1234-5678",
  email: "taro@example.com",
};
/** index → first value, for readable expectations */
const asMap = (steps: { index: number; values: string[] }[]) => Object.fromEntries(steps.map((s) => [s.index, s.values[0]]));

describe("card forms", () => {
  it("fills by autocomplete tokens (cc-number, cc-exp, cc-csc, cc-name)", () => {
    const num = f({ autocomplete: "cc-number", type: "tel" });
    const exp = f({ autocomplete: "cc-exp", maxLength: 5 });
    const csc = f({ autocomplete: "cc-csc" });
    const name = f({ autocomplete: "cc-name" });
    const plan = planCardFill([name, num, exp, csc], card);
    expect(asMap(plan)).toEqual({ [num.index]: "4242424242424242", [exp.index]: "07/29", [csc.index]: "123", [name.index]: "Taro Yamada" });
  });

  it("splits the expiry into month and year fields, inputs or selects", () => {
    const num = f({ autocomplete: "billing cc-number" });
    const mm = f({ autocomplete: "cc-exp-month", tag: "select", type: "select-one" });
    const yy = f({ autocomplete: "cc-exp-year", tag: "select", type: "select-one" });
    const plan = planCardFill([num, mm, yy], card);
    expect(plan.find((s) => s.index === mm.index)!.values).toEqual(expect.arrayContaining(["07", "7"]));
    expect(plan.find((s) => s.index === yy.index)!.values).toEqual(expect.arrayContaining(["2029", "29"]));
    const y2 = f({ autocomplete: "cc-exp-year", maxLength: 2 });
    expect(asMap(planCardFill([num, y2], card))[y2.index]).toBe("29");
    const y4 = f({ autocomplete: "cc-exp-year" });
    expect(asMap(planCardFill([num, y4], card))[y4.index]).toBe("2029");
    const mmyy = f({ autocomplete: "cc-exp", maxLength: 4 });
    expect(asMap(planCardFill([num, mmyy], card))[mmyy.index]).toBe("0729");
  });

  it("falls back to names when autocomplete is off, and takes a CVC in a password field", () => {
    const num = f({ autocomplete: "off", name: "cardnumber" });
    const exp = f({ autocomplete: "off", name: "exp-date", placeholder: "MM / YY" } as Partial<FieldInfo>);
    const cvc = f({ type: "password", autocomplete: "off", name: "cvc" });
    const plan = asMap(planCardFill([num, exp, cvc], card));
    expect(plan).toEqual({ [num.index]: "4242424242424242", [exp.index]: "07/29", [cvc.index]: "123" });
  });

  it("does nothing without a card number field, and never touches login or hidden fields", () => {
    expect(planCardFill([f({ autocomplete: "cc-csc" }), f({ autocomplete: "cc-exp" })], card)).toEqual([]);
    const user = f({ type: "email", autocomplete: "username" });
    const pw = f({ type: "password", autocomplete: "current-password" });
    expect(planCardFill([user, pw], card)).toEqual([]);
    const hiddenNum = f({ autocomplete: "cc-number", opacity: 0 });
    expect(planCardFill([hiddenNum], card)).toEqual([]);
    const num = f({ autocomplete: "cc-number" });
    const coveredCvc = f({ autocomplete: "cc-csc", onTop: false });
    expect(asMap(planCardFill([num, coveredCvc], card))).toEqual({ [num.index]: "4242424242424242" });
  });

  it("keeps to the number field's form", () => {
    const num = f({ autocomplete: "cc-number", form: 1 });
    const otherCsc = f({ autocomplete: "cc-csc", form: 2 });
    const csc = f({ autocomplete: "cc-csc", form: 1 });
    expect(asMap(planCardFill([num, otherCsc, csc], card))).toEqual({ [num.index]: "4242424242424242", [csc.index]: "123" });
  });

  it("skips values the item does not have", () => {
    const num = f({ autocomplete: "cc-number" });
    const csc = f({ autocomplete: "cc-csc" });
    const exp = f({ autocomplete: "cc-exp" });
    expect(asMap(planCardFill([num, csc, exp], { ...card, cvc: "", expiry: "soon" }))).toEqual({ [num.index]: "4242424242424242" });
  });
});

describe("address forms", () => {
  it("fills by autocomplete tokens, with section and shipping/billing prefixes", () => {
    const name = f({ autocomplete: "shipping name" });
    const l1 = f({ autocomplete: "shipping address-line1" });
    const l2 = f({ autocomplete: "shipping address-line2" });
    const city = f({ autocomplete: "section-a shipping address-level2" });
    const region = f({ autocomplete: "address-level1", tag: "select", type: "select-one" });
    const zip = f({ autocomplete: "postal-code" });
    const country = f({ autocomplete: "country-name" });
    const tel = f({ type: "tel", autocomplete: "tel" });
    const email = f({ type: "email", autocomplete: "email" });
    expect(asMap(planAddressFill([name, l1, l2, city, region, zip, country, tel, email], addr))).toEqual({
      [name.index]: "山田 太郎",
      [l1.index]: "1-2-3 Chiyoda",
      [l2.index]: "Room 401",
      [city.index]: "Chiyoda-ku",
      [region.index]: "Tokyo",
      [zip.index]: "100-0001",
      [country.index]: "Japan",
      [tel.index]: "03-1234-5678",
      [email.index]: "taro@example.com",
    });
  });

  it("splits a name for given-name / family-name fields (family first in CJK names)", () => {
    const fam = f({ autocomplete: "family-name" });
    const giv = f({ autocomplete: "given-name" });
    const l1 = f({ autocomplete: "address-line1" });
    const zip = f({ autocomplete: "postal-code" });
    expect(asMap(planAddressFill([fam, giv, l1, zip], addr))).toMatchObject({ [fam.index]: "山田", [giv.index]: "太郎" });
    expect(asMap(planAddressFill([fam, giv, l1, zip], { ...addr, full_name: "Ann Lee Smith" }))).toMatchObject({ [giv.index]: "Ann", [fam.index]: "Lee Smith" });
  });

  it("falls back to names and needs at least two address parts", () => {
    const zip = f({ name: "zip" });
    const city = f({ name: "city" });
    const street = f({ name: "address1" });
    expect(asMap(planAddressFill([zip, city, street], addr))).toEqual({ [zip.index]: "100-0001", [city.index]: "Chiyoda-ku", [street.index]: "1-2-3 Chiyoda" });
    // a lone email / name field (a newsletter box, a sign-up form) is not an address form
    expect(planAddressFill([f({ type: "email", autocomplete: "email" }), f({ autocomplete: "name" })], addr)).toEqual([]);
    expect(planAddressFill([f({ name: "city" })], addr)).toEqual([]);
  });

  it("never fills password, username or invisible fields", () => {
    const l1 = f({ autocomplete: "address-line1" });
    const zip = f({ autocomplete: "postal-code" });
    const pw = f({ type: "password", name: "address2" });
    const user = f({ type: "email", autocomplete: "username" });
    const ghost = f({ autocomplete: "address-level2", display: "none" });
    expect(asMap(planAddressFill([l1, zip, pw, user, ghost], addr))).toEqual({ [l1.index]: "1-2-3 Chiyoda", [zip.index]: "100-0001" });
  });
});

describe("countFormFields", () => {
  it("counts card and address forms for the probe", () => {
    expect(countFormFields([f({ autocomplete: "cc-number" })])).toEqual({ cards: 1, addresses: 0 });
    expect(countFormFields([f({ autocomplete: "address-line1" }), f({ autocomplete: "postal-code" })])).toEqual({ cards: 0, addresses: 1 });
    expect(countFormFields([f({ type: "password" })])).toEqual({ cards: 0, addresses: 0 });
  });
});
