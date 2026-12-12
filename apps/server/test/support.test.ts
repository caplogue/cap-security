// The support desk: a user writes from the app, the operator answers through the
// admin API, the user reads the answer. Nobody else sees the request; the operator is
// told only that one came in (never its text); deleting the account removes it.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, DEFAULT_KDF } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();

const inviteUrl = inject("inviteUrl");
const adminToken = inject("adminToken");
const fakeCfUrl = inject("fakeCfUrl");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("invitePersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const admin = (method: string, path: string, body?: unknown, token: string | null = adminToken) =>
  fetch(inviteUrl + path, {
    method,
    headers: { ...(token === null ? {} : { authorization: `Bearer ${token}` }), ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

const pw = "support desk test master password, long enough";
const status = (p: Promise<unknown>) => p.then(() => 200, (e) => (e instanceof ApiError ? e.status : 0));

async function account(tag: string) {
  const inv = await admin("POST", "/api/admin/invites");
  const { code } = (await inv.json()) as { code: string };
  const email = `sup-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(inviteUrl);
  await c.register(email, pw, DEFAULT_KDF, code);
  await c.login(email, pw);
  return { c, email };
}

const notices = async () =>
  ((await (await fetch(`${fakeCfUrl}/__calls`)).json()) as { path: string; body: Record<string, unknown> }[]).filter((x) => x.path === "/notify");

describe("support desk", () => {
  it("a request goes to the operator and the answer comes back", async () => {
    const { c, email } = await account("flow");
    const before = (await notices()).length;
    const t = await c.supportOpen("  Cannot\tsign in\u0007 on my phone ", "Line one\r\nLine two​\n");
    expect(t.subject).toBe("Cannot sign in on my phone");
    expect(t.status).toBe("open");

    // the operator is told, with the key and the ticket id, never the text
    let n: Awaited<ReturnType<typeof notices>> = [];
    for (let i = 0; i < 50 && n.length <= before; i++) {
      await new Promise((r) => setTimeout(r, 100));
      n = await notices();
    }
    const last = n.at(-1)!;
    expect(last.body.key).toBe("notify-key");
    expect(last.body.ticket).toBe(t.id);
    expect(JSON.stringify(last.body)).not.toContain("Line one");
    expect(JSON.stringify(last.body)).not.toContain("phone");

    const mine = await c.supportGet(t.id);
    expect(mine.messages.map((m) => [m.author, m.body])).toEqual([["user", "Line one\nLine two"]]);

    // the operator lists it (oldest open first) and answers
    const list = (await (await admin("GET", "/api/admin/support")).json()) as { tickets: { id: string; email: string }[] };
    expect(list.tickets.find((x) => x.id === t.id)?.email).toBe(email);
    const ans = await admin("POST", `/api/admin/support/${t.id}`, { body: "Please try the recovery code." });
    expect(ans.status).toBe(200);
    expect(((await ans.json()) as { status: string }).status).toBe("answered");

    const after = await c.supportGet(t.id);
    expect(after.ticket.status).toBe("answered");
    expect(after.messages.map((m) => m.author)).toEqual(["user", "staff"]);
    expect((await c.supportList()).find((x) => x.id === t.id)?.status).toBe("answered");

    // a follow-up reopens it (a person takes more than a second: POLICY.humanGapMs); closing ends it
    await new Promise((r) => setTimeout(r, 1100));
    await c.supportReply(t.id, "That worked, thanks");
    expect((await c.supportGet(t.id)).ticket.status).toBe("open");
    await c.supportClose(t.id);
    expect((await c.supportGet(t.id)).ticket.status).toBe("closed");
    expect(((await (await admin("GET", "/api/admin/support?status=closed")).json()) as { tickets: { id: string }[] }).tickets.some((x) => x.id === t.id)).toBe(
      true,
    );
  });

  it("a second send within a second is refused as too fast (ASVS V2.4.2)", async () => {
    const { c } = await account("fast");
    const t = await c.supportOpen("First", "one");
    expect(await status(c.supportReply(t.id, "two, at once"))).toBe(429);
    await new Promise((r) => setTimeout(r, 1100));
    expect(await status(c.supportReply(t.id, "three, a moment later"))).toBe(200);
  });

  it("nobody else can read, answer or close a request", async () => {
    const a = await account("own");
    const b = await account("other");
    const t = await a.c.supportOpen("Mine", "private text");
    expect(await status(b.c.supportGet(t.id))).toBe(404);
    expect(await status(b.c.supportReply(t.id, "hi"))).toBe(404);
    expect(await status(b.c.supportClose(t.id))).toBe(404);
    expect((await b.c.supportList()).some((x) => x.id === t.id)).toBe(false);
    // without the admin token
    expect((await admin("GET", "/api/admin/support", undefined, null)).status).toBe(401);
    expect((await admin("POST", `/api/admin/support/${t.id}`, { body: "x" }, "wrong")).status).toBe(401);
    // signed out
    expect((await fetch(inviteUrl + "/api/support")).status).toBe(401);
  });

  it("refuses empty or oversized text and too many open requests", async () => {
    const { c } = await account("limits");
    expect(await status(c.supportOpen("", "body"))).toBe(400);
    expect(await status(c.supportOpen("subject", " \u0000 "))).toBe(400);
    expect(await status(c.supportOpen("x".repeat(121), "body"))).toBe(400);
    expect(await status(c.supportOpen("subject", "x".repeat(4001)))).toBe(400);
    // a person's pace (POLICY.humanGapMs), so the 429 below is the open-request limit, not the speed check
    const pause = () => new Promise((r) => setTimeout(r, 1100));
    for (let i = 0; i < 5; i++) {
      await pause();
      await c.supportOpen(`open ${i}`, "body");
    }
    await pause();
    expect(await status(c.supportOpen("one too many", "body"))).toBe(429);
    expect((await admin("GET", "/api/admin/support?status=nope")).status).toBe(400);
  });

  it("deleting the account removes its requests", async () => {
    const { c, email } = await account("delete");
    const t = await c.supportOpen("Bye", "remove me");
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM support_msg WHERE ticket_id = '${t.id}'`)[0]!.n).toBe(1);
    await c.deleteAccount(email, pw, email);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM support_ticket WHERE id = '${t.id}'`)[0]!.n).toBe(0);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM support_msg WHERE ticket_id = '${t.id}'`)[0]!.n).toBe(0);
  });
});
