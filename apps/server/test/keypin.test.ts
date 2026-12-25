// #3506 (#3261): the security key's PIN, required (default) or not.
// - default: a touch without user verification (the PIN) is refused (401), whatever the device says it holds
// - "not required" needs the master password, a touch WITH the PIN and a try WITHOUT it; a key that refuses the try
//   leaves the setting "required" (409 reregister)
// - then a device opened once with the PIN holds a wrap; from the second time on it opens with a touch alone
// - this device's own authenticator (Windows Hello…) keeps needing the PIN; so does an account set to "required"
// - back to "required", removing the device or a wrong half: the old wrap opens nothing, and the PIN way still works
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ApiError, CapClient, newId, PinWrapRefused, type PinWrap, toB64url, unwrapVaultKeyWithPinWrap } from "@cap/core";
import { SoftKey } from "./softkey.ts";
import { inProcess, ORIGIN } from "./sqlite-d1.ts";

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const pw = "key pin test master password, long enough";

/** A soft key whose user verification (the PIN) is switched by `uv`. */
function key(kind: "security_key" | "platform" = "security_key") {
  const k = new SoftKey() as unknown as { authData: (rp: string, flags: number, attested: boolean) => Uint8Array };
  const plain = k.authData.bind(k);
  const st = { uv: true };
  k.authData = (rp, flags, attested) => plain(rp, st.uv ? flags | 0x04 : flags & ~0x04, attested);
  const soft = k as unknown as SoftKey;
  return {
    soft,
    kind,
    prf: crypto.getRandomValues(new Uint8Array(32)),
    /** an assertion for these options, with or without the PIN */
    touch: (options: Json, pin: boolean) => {
      st.uv = pin;
      try {
        return soft.get(options);
      } finally {
        st.uv = true;
      }
    },
  };
}
type Key = ReturnType<typeof key>;

const w = inProcess();
beforeAll(() => w.install());
afterAll(() => w.restore());

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

async function account(tag: string) {
  const email = `keypin-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(ORIGIN);
  await c.register(email, pw);
  await c.login(email, pw);
  const add = async (k: Key) => {
    const ch = await c.passkeyRegistrationOptions(email, pw, k.kind);
    const cred = k.soft.create(ch.options as Json);
    if (k.kind === "platform") {
      cred.authenticatorAttachment = "platform";
      cred.response.transports = ["internal"];
    }
    await c.addPasskey(ch.challenge_id, cred, k.prf);
  };
  const yk = key();
  await add(yk);
  const item = newId();
  await c.putItem(item, 0, { title: "kept", password: "s3cret" });
  return { c, email, yk, add, item };
}

/** The raw sign-in: touch for the options asked (pinless or not), sending `extra`. */
async function rawSignIn(email: string, k: Key, pin: boolean, extra: Json = {}) {
  const post = async (path: string, body: Json) => {
    const r = await w.call(ORIGIN + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    return { status: r.status, body: (await r.json()) as Json };
  };
  const o = (await post("/api/passkey/login/options", { email, pinless: !pin })).body;
  return post("/api/passkey/login", { challenge_id: o.challenge_id, credential: k.touch(o.options as Json, pin), ...extra });
}

/** A new device: opens with the PIN (PRF), asking for a wrap. */
async function withPin(email: string, k: Key): Promise<{ c: CapClient; wrap: PinWrap | null }> {
  const c = new CapClient(ORIGIN);
  const ch = await c.passkeyLoginOptions(email);
  expect(await c.loginWithPasskey(ch.challenge_id, k.touch(ch.options as Json, true), k.prf, { offerPinWrap: true })).toBe(true);
  return { c, wrap: c.takePinWrap() };
}

/** A device holding `wrap`: a touch without the PIN. */
async function withoutPin(email: string, k: Key, wrap: PinWrap): Promise<CapClient> {
  const c = new CapClient(ORIGIN);
  const ch = await c.passkeyLoginOptions(email, { pinless: true });
  expect((ch.options as Json).userVerification).toBe("discouraged");
  await c.loginWithPinWrap(ch.challenge_id, k.touch(ch.options as Json, false), wrap);
  return c;
}

/** Turns "not required" on from `c` (unlocked): a touch with the PIN, a try without it. */
async function allow(c: CapClient, email: string, k: Key, trialPin = false) {
  const ch = await c.keyPinOptions(email, pw);
  return c.allowKeyWithoutPin(ch, k.touch(ch.pin.options as Json, true), k.touch(ch.trial.options as Json, trialPin));
}

const readItem = async (c: CapClient, id: string) => (await c.sync()).items.find((x) => x.id === id)?.body as Json | undefined;

describe("security key PIN: required by default (#3506)", () => {
  it("is required: a touch without the PIN is 401, with or without a wrap id; the PIN way is as before", async () => {
    const a = await account("default");
    expect(await a.c.keyPinStatus()).toEqual({ optional: false, devices: [] });
    expect((await rawSignIn(a.email, a.yk, false)).status).toBe(401);
    expect((await rawSignIn(a.email, a.yk, false, { pin_wrap: toB64url(crypto.getRandomValues(new Uint8Array(32))) })).status).toBe(401);
    const ok = await rawSignIn(a.email, a.yk, true, { pin_wrap: "new" });
    expect(ok.status).toBe(200);
    // nothing for "PIN not required" is made or given while the setting is off
    expect(ok.body.pin_wrap).toBeUndefined();
    expect(ok.body.pin_secret).toBeUndefined();
    const d = await withPin(a.email, a.yk);
    expect(d.wrap).toBeNull();
    expect((await readItem(d.c, a.item))?.password).toBe("s3cret");
    expect(w.store.rows<{ n: number }>("SELECT COUNT(*) AS n FROM key_pin_wrap")[0]!.n).toBe(0);
  });
});

describe("security key PIN: not required (#3506)", () => {
  it("is turned on with the password, a touch with the PIN and a try without; this device's wrap opens with a touch alone", async () => {
    const a = await account("on");
    expect(await status(a.c.keyPinOptions(a.email, "wrong password, but long enough"))).toBe(403);
    const ch = await a.c.keyPinOptions(a.email, pw);
    expect((ch.pin.options as Json).userVerification).toBe("required");
    expect((ch.trial.options as Json).userVerification).toBe("discouraged");
    const wrap = await a.c.allowKeyWithoutPin(ch, a.yk.touch(ch.pin.options as Json, true), a.yk.touch(ch.trial.options as Json, false));
    expect(wrap?.id).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const st = await a.c.keyPinStatus();
    expect(st.optional).toBe(true);
    expect(st.devices.map((d) => d.id)).toEqual([wrap!.id]);
    const audit = w.store.rows<{ kind: string }>("SELECT kind FROM audit WHERE account_id = (SELECT id FROM account WHERE email = ?)", a.email).map((r) => r.kind);
    expect(audit).toContain("key_pin_off");

    const d = await withoutPin(a.email, a.yk, wrap!);
    expect((await readItem(d, a.item))?.password).toBe("s3cret");
    expect(w.store.rows<{ kind: string }>("SELECT kind FROM audit ORDER BY rowid DESC LIMIT 1")[0]!.kind).toBe("login_passkey_nopin");
  });

  it("a new device opens with the PIN the first time and without it from the second time", async () => {
    const a = await account("second");
    await allow(a.c, a.email, a.yk);
    const first = await withPin(a.email, a.yk);
    expect(first.wrap).not.toBeNull();
    const again = await withoutPin(a.email, a.yk, first.wrap!);
    expect((await readItem(again, a.item))?.password).toBe("s3cret");
    expect((await a.c.keyPinStatus()).devices).toHaveLength(2);
  });

  it("this device's own authenticator keeps needing the PIN, even with a live wrap", async () => {
    const a = await account("platform");
    const hello = key("platform");
    await a.add(hello);
    const wrap = await allow(a.c, a.email, a.yk);
    expect((await rawSignIn(a.email, hello, false, { pin_wrap: wrap!.id })).status).toBe(401);
    expect((await rawSignIn(a.email, hello, true)).status).toBe(200);
    // a key of the account touched without the PIN but naming no wrap is refused too
    expect((await rawSignIn(a.email, a.yk, false)).status).toBe(401);
  });

  it("a key that refuses the touch without the PIN leaves the setting required (409 reregister); no PIN in the first touch is 400", async () => {
    const a = await account("refuse");
    // the try came back WITH the PIN only for a different challenge: stands for a key that would not answer
    const ch = await a.c.keyPinOptions(a.email, pw);
    const other = await a.c.keyPinOptions(a.email, pw);
    let e = await a.c.allowKeyWithoutPin(ch, a.yk.touch(ch.pin.options as Json, true), a.yk.touch(other.trial.options as Json, false)).catch((x) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect((e as ApiError).status).toBe(409);
    expect((e as ApiError).body.reregister).toBe(true);
    expect((await a.c.keyPinStatus()).optional).toBe(false);
    const ch2 = await a.c.keyPinOptions(a.email, pw);
    e = await a.c.allowKeyWithoutPin(ch2, a.yk.touch(ch2.pin.options as Json, false), a.yk.touch(ch2.trial.options as Json, false)).catch((x) => x);
    expect((e as ApiError).status).toBe(400);
    expect((await a.c.keyPinStatus()).optional).toBe(false);
    expect(w.store.rows<{ n: number }>("SELECT COUNT(*) AS n FROM key_pin_wrap WHERE account_id = (SELECT id FROM account WHERE email = ?)", a.email)[0]!.n).toBe(0);
  });

  it("needs a security key on the account", async () => {
    const c = new CapClient(ORIGIN);
    const email = `keypin-nokey-${Date.now()}@example.test`;
    await c.register(email, pw);
    await c.login(email, pw);
    expect(await status(c.keyPinOptions(email, pw))).toBe(409);
  });
});

describe("security key PIN: the old wraps go dead (#3506)", () => {
  it("back to required: every wrap stops opening, the PIN way still opens", async () => {
    const a = await account("back");
    const wrap = await allow(a.c, a.email, a.yk);
    await withoutPin(a.email, a.yk, wrap!);
    await a.c.requireKeyPin(a.email, pw);
    expect(await a.c.keyPinStatus()).toEqual({ optional: false, devices: [] });
    await expect(withoutPin(a.email, a.yk, wrap!)).rejects.toBeInstanceOf(ApiError);
    expect((await rawSignIn(a.email, a.yk, false, { pin_wrap: wrap!.id })).status).toBe(401);
    // turned on again: the old wrap is not brought back
    await allow(a.c, a.email, a.yk);
    expect((await rawSignIn(a.email, a.yk, false, { pin_wrap: wrap!.id })).status).toBe(401);
    const d = await withPin(a.email, a.yk);
    expect((await readItem(d.c, a.item))?.password).toBe("s3cret");
  });

  it("a removed device no longer opens without the PIN; the others still do", async () => {
    const a = await account("remove");
    const mine = await allow(a.c, a.email, a.yk);
    const other = (await withPin(a.email, a.yk)).wrap!;
    expect(await status(a.c.removeKeyPinDevice(other.id, a.email, "wrong password, but long enough"))).toBe(403);
    await a.c.removeKeyPinDevice(other.id, a.email, pw);
    expect((await rawSignIn(a.email, a.yk, false, { pin_wrap: other.id })).status).toBe(401);
    await withoutPin(a.email, a.yk, mine!);
  });

  it("either half alone opens nothing: the device's copy needs the server's half, and the server keeps no copy", async () => {
    const a = await account("halves");
    const wrap = (await allow(a.c, a.email, a.yk))!;
    // the server's row has no wrapped key at all (only the half)
    const cols = w.store.rows<{ name: string }>("SELECT name FROM pragma_table_info('key_pin_wrap')").map((r) => r.name);
    expect(cols.sort()).toEqual(["account_id", "created_at", "id", "label", "last_used_at", "secret"]);
    const accountId = w.store.rows<{ id: string }>("SELECT id FROM account WHERE email = ?", a.email)[0]!.id;
    // the device's copy under any other half, or moved to another wrap id, does not open
    await expect(unwrapVaultKeyWithPinWrap(crypto.getRandomValues(new Uint8Array(32)), wrap.wrapped, accountId, wrap.id)).rejects.toThrow();
    const secret = w.store.rows<{ secret: string }>("SELECT secret FROM key_pin_wrap WHERE id = ?", wrap.id)[0]!.secret;
    const half = Uint8Array.from(Buffer.from(secret, "base64url"));
    expect((await unwrapVaultKeyWithPinWrap(half, wrap.wrapped, accountId, wrap.id)).length).toBe(32);
    await expect(unwrapVaultKeyWithPinWrap(half, wrap.wrapped, accountId, toB64url(crypto.getRandomValues(new Uint8Array(32))))).rejects.toThrow();
    // a copy that does not match gives PinWrapRefused (the web then asks for the PIN)
    const bad = { id: wrap.id, wrapped: (await allow(a.c, a.email, a.yk))!.wrapped };
    await expect(withoutPin(a.email, a.yk, bad)).rejects.toBeInstanceOf(PinWrapRefused);
  });
});
