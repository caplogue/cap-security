// v0.30: password history kept in the encrypted item body.
import { describe, expect, it } from "vitest";
import { PW_HISTORY_MAX, passwordHistory, readImport, withoutPasswordHistory, withPasswordHistory } from "../src/index.ts";

describe("password history", () => {
  it("a changed password goes to the front; an unchanged one adds nothing", () => {
    const a = withPasswordHistory({ title: "x", password: "one" }, { title: "x", password: "two" }, 100);
    expect(a.password_history).toEqual([{ password: "one", changed_at: 100 }]);
    const b = withPasswordHistory(a, { ...a, title: "renamed" }, 200);
    expect(b.password_history).toEqual([{ password: "one", changed_at: 100 }]);
    const c = withPasswordHistory(b, { ...b, password: "three" }, 300);
    expect(passwordHistory(c).map((e) => e.password)).toEqual(["two", "one"]);
  });

  it("a new item, or no password before, has no history", () => {
    expect(withPasswordHistory(undefined, { title: "x", password: "p" }).password_history).toBeUndefined();
    expect(withPasswordHistory({ title: "x" }, { title: "x", password: "p" }).password_history).toBeUndefined();
  });

  it("removing the password keeps it; a body built without the history keeps the old one", () => {
    const a = withPasswordHistory({ title: "x", password: "gone" }, { title: "x" }, 5);
    expect(a.password_history).toEqual([{ password: "gone", changed_at: 5 }]);
    const b = withPasswordHistory(a, { title: "x", password: "new" }, 6);
    expect(passwordHistory(b).map((e) => e.password)).toEqual(["gone"]);
  });

  it("reusing an old password takes it out of the history (no duplicate of the current one)", () => {
    const a = withPasswordHistory({ title: "x", password: "one" }, { title: "x", password: "two" }, 1);
    const b = withPasswordHistory(a, { ...a, password: "one" }, 2);
    expect(b.password_history).toEqual([{ password: "two", changed_at: 2 }]);
  });

  it("keeps at most PW_HISTORY_MAX entries, newest first, and drops malformed ones", () => {
    let body = { title: "x", password: "p0" } as Parameters<typeof withPasswordHistory>[1];
    for (let i = 1; i <= PW_HISTORY_MAX + 5; i++) body = withPasswordHistory(body, { ...body, password: `p${i}` }, i);
    const h = passwordHistory(body);
    expect(h).toHaveLength(PW_HISTORY_MAX);
    expect(h[0]).toEqual({ password: `p${PW_HISTORY_MAX + 4}`, changed_at: PW_HISTORY_MAX + 5 });
    expect(passwordHistory({ title: "x", password_history: [{ password: "" }, null, { password: "ok" }] as never })).toEqual([{ password: "ok", changed_at: 0 }]);
    expect(withoutPasswordHistory(body).password_history).toBeUndefined();
    expect(withoutPasswordHistory(body).password).toBe(body.password);
  });

  it("Bitwarden JSON: passwordHistory comes along", async () => {
    const j = {
      encrypted: false,
      folders: [],
      items: [
        {
          type: 1,
          name: "Mail",
          login: { username: "u", password: "now" },
          passwordHistory: [
            { password: "older", lastUsedDate: "2025-01-01T00:00:00.000Z" },
            { password: "old", lastUsedDate: "2025-06-01T00:00:00.000Z" },
            { lastUsedDate: "2025-07-01T00:00:00.000Z" },
          ],
        },
      ],
    };
    const r = await readImport(JSON.stringify(j));
    expect(r.items[0]!.body.password_history).toEqual([
      { password: "old", changed_at: Date.parse("2025-06-01T00:00:00.000Z") },
      { password: "older", changed_at: Date.parse("2025-01-01T00:00:00.000Z") },
    ]);
  });
});
