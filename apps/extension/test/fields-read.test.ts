// #2446: "Read from page" in the popup's new login (fields.ts pickReadTargets).
import { describe, expect, it } from "vitest";
import { type FieldInfo, pickReadTargets } from "../src/fields.ts";

let n = 0;
function f(over: Partial<FieldInfo> = {}): FieldInfo {
  return {
    index: n++, type: "text", autocomplete: "", name: "", id: "", form: 0, disabled: false, readOnly: false,
    width: 200, height: 30, left: 10, top: 10, display: "inline-block", visibility: "visible", opacity: 1, onTop: true, hidden: false,
    ...over,
  };
}

describe("pickReadTargets", () => {
  it("takes a sign-in form's username and password", () => {
    const u = f({ type: "email", autocomplete: "username" });
    const p = f({ type: "password", autocomplete: "current-password" });
    expect(pickReadTargets([u, p])).toEqual({ username: u.index, password: p.index });
  });
  it("prefers the new-password field of a sign-up form and the username before it", () => {
    const name = f({ name: "display_name", label: "Display name" });
    const u = f({ name: "upn", label: "User principal name" });
    const old = f({ type: "password", autocomplete: "current-password" });
    const p = f({ type: "password", autocomplete: "new-password" });
    expect(pickReadTargets([name, u, old, p])).toEqual({ username: u.index, password: p.index });
  });
  it("reads a generated password shown in a read-only text box labelled Password (Entra's new user)", () => {
    const u = f({ label: "User principal name" });
    const name = f({ label: "Display name" });
    const p = f({ readOnly: true, label: "Password" });
    expect(pickReadTargets([u, name, p])).toEqual({ username: u.index, password: p.index });
  });
  it("reads a Japanese-labelled form", () => {
    const u = f({ label: "ユーザー名" });
    const p = f({ label: "パスワード" });
    expect(pickReadTargets([u, p])).toEqual({ username: u.index, password: p.index });
  });
  it("ignores fields a person cannot see", () => {
    const u = f({ type: "email", display: "none" });
    const p = f({ type: "password", opacity: 0 });
    expect(pickReadTargets([u, p])).toEqual({ username: null, password: null });
  });
  it("without a password field takes only a username-like field, not any text box", () => {
    const search = f({ name: "q", label: "Search" });
    expect(pickReadTargets([search])).toEqual({ username: null, password: null });
    const u = f({ type: "email" });
    expect(pickReadTargets([search, u])).toEqual({ username: u.index, password: null });
  });
  it("never takes a select or a one-time-code field", () => {
    const sel = f({ tag: "select", name: "user" });
    const code = f({ autocomplete: "one-time-code", name: "user_code" });
    const p = f({ type: "password" });
    expect(pickReadTargets([sel, code, p])).toEqual({ username: null, password: p.index });
  });
});
