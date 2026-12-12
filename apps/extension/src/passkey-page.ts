// Runs in the page's own JavaScript world (MAIN), registered only after the
// person turns site passkeys on in the options page. It wraps
// navigator.credentials.create/get for publicKey requests and hands a fixed,
// serialisable shape to the bridge content script (window.postMessage, same
// window only). It holds no secrets and decides nothing: the background takes
// the origin from the tab URL, and nothing happens until the person approves in
// the extension's own window. Declining or "use another passkey" falls back to
// the browser's own implementation.
(() => {
  const TAG = "cap-security-passkey";
  const creds = navigator.credentials;
  if (!creds || !(globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential) return;
  const origCreate = creds.create.bind(creds);
  const origGet = creds.get.bind(creds);

  const b64 = (v: BufferSource): string => {
    const u = v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    let s = "";
    for (const b of u) s += String.fromCharCode(b);
    const t = btoa(s).replace(/\+/g, "-").replace(/\//g, "_");
    let n = t.length;
    while (n > 0 && t[n - 1] === "=") n--; // not /=+$/: linear (ASVS V1.3.12)
    return t.slice(0, n);
  };
  const unb64 = (s: string): ArrayBuffer => {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
    const u = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u.buffer;
  };

  type Answer = { ok: boolean; fallback?: boolean; error?: string; result?: Record<string, unknown> };
  let seq = 0;
  const ask = (req: unknown): Promise<Answer> => askAs(`${Date.now()}-${++seq}-${Math.random()}`, req);
  /** tells the bridge this page no longer waits for request `id` (it hides the suggestion and lets the background go) */
  const cancel = (id: string) => window.postMessage({ tag: TAG, dir: "cancel", id }, location.origin);
  function askAs(id: string, req: unknown): Promise<Answer> {
    return new Promise((resolve) => {
      const on = (e: MessageEvent) => {
        if (e.source !== window || e.origin !== location.origin) return;
        const d = e.data as { tag?: string; dir?: string; id?: string };
        if (!d || d.tag !== TAG || d.dir !== "res" || d.id !== id) return;
        window.removeEventListener("message", on);
        resolve(d as never);
      };
      window.addEventListener("message", on);
      window.postMessage({ tag: TAG, dir: "req", id, req }, location.origin);
    });
  }

  function credential(r: Record<string, unknown>, kind: "create" | "get"): PublicKeyCredential {
    const resp = r.response as Record<string, string | number | string[]>;
    const proto = kind === "create" ? AuthenticatorAttestationResponse.prototype : AuthenticatorAssertionResponse.prototype;
    const response = Object.create(proto);
    const own = (o: object, k: string, v: unknown) => Object.defineProperty(o, k, { value: v, enumerable: true });
    own(response, "clientDataJSON", unb64(resp.clientDataJSON as string));
    if (kind === "create") {
      own(response, "attestationObject", unb64(resp.attestationObject as string));
      own(response, "getAuthenticatorData", () => unb64(resp.authenticatorData as string));
      own(response, "getPublicKey", () => unb64(resp.publicKey as string));
      own(response, "getPublicKeyAlgorithm", () => resp.publicKeyAlgorithm);
      own(response, "getTransports", () => [...(resp.transports as string[])]);
    } else {
      own(response, "authenticatorData", unb64(resp.authenticatorData as string));
      own(response, "signature", unb64(resp.signature as string));
      own(response, "userHandle", unb64(resp.userHandle as string));
    }
    const c = Object.create(PublicKeyCredential.prototype);
    own(c, "id", r.id);
    own(c, "rawId", unb64(r.id as string));
    own(c, "type", "public-key");
    own(c, "authenticatorAttachment", "cross-platform"); // 監査 T-35: the vault is not this device's built-in authenticator
    own(c, "response", response);
    own(c, "getClientExtensionResults", () => extResults(r.clientExtensionResults as Record<string, Record<string, unknown>> | undefined));
    own(c, "toJSON", () => JSON.parse(JSON.stringify(r)));
    return c as PublicKeyCredential;
  }

  // ---- #1667: WebAuthn extensions (credProps, prf, largeBlob) ----
  type Ext = Record<string, unknown> | undefined;
  const isBuf = (v: unknown): v is BufferSource => v instanceof ArrayBuffer || ArrayBuffer.isView(v);
  const prfIn = (v: unknown) => {
    const e = v as { first?: unknown; second?: unknown } | undefined;
    if (!e || !isBuf(e.first)) return undefined;
    return { first: b64(e.first), ...(isBuf(e.second) ? { second: b64(e.second) } : {}) };
  };
  /** the registration extensions the vault answers; others are left out (as before) */
  function createExtIn(x: Ext) {
    if (!x) return undefined;
    const out: Record<string, unknown> = {};
    if (x.credProps === true) out.credProps = true;
    const prf = x.prf as { eval?: unknown } | undefined;
    if (prf && typeof prf === "object") {
      const e = prfIn(prf.eval);
      out.prf = e ? { eval: e } : {};
    }
    const lb = x.largeBlob as { support?: unknown } | undefined;
    if (lb && typeof lb === "object") out.largeBlob = { support: lb.support === "required" ? "required" : "preferred" };
    return Object.keys(out).length ? out : undefined;
  }
  /** the sign-in extensions the vault answers */
  function getExtIn(x: Ext) {
    if (!x) return undefined;
    const out: Record<string, unknown> = {};
    const prf = x.prf as { eval?: unknown; evalByCredential?: unknown } | undefined;
    if (prf && typeof prf === "object") {
      const o: Record<string, unknown> = {};
      const e = prfIn(prf.eval);
      if (e) o.eval = e;
      if (prf.evalByCredential && typeof prf.evalByCredential === "object") {
        const by: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(prf.evalByCredential as Record<string, unknown>).slice(0, 16)) {
          const ev = prfIn(v);
          if (ev && /^[A-Za-z0-9_-]+$/.test(k)) by[k] = ev;
        }
        if (Object.keys(by).length) o.evalByCredential = by;
      }
      if (Object.keys(o).length) out.prf = o;
    }
    const lb = x.largeBlob as { read?: unknown; write?: unknown } | undefined;
    if (lb && typeof lb === "object") {
      if (lb.read === true && lb.write !== undefined) throw fail("NotSupportedError", "largeBlob: read and write together");
      if (lb.read === true) out.largeBlob = { read: true };
      else if (isBuf(lb.write)) out.largeBlob = { write: b64(lb.write) };
    }
    return Object.keys(out).length ? out : undefined;
  }
  /** clientExtensionResults as WebAuthn gives them: binary values as ArrayBuffers */
  function extResults(j: Record<string, Record<string, unknown>> | undefined) {
    const out: Record<string, unknown> = {};
    if (!j) return out;
    if (j.credProps) out.credProps = { rk: !!j.credProps.rk };
    if (j.prf) {
      const p: Record<string, unknown> = {};
      if (typeof j.prf.enabled === "boolean") p.enabled = j.prf.enabled;
      const r = j.prf.results as { first?: string; second?: string } | undefined;
      if (r?.first) p.results = { first: unb64(r.first), ...(r.second ? { second: unb64(r.second) } : {}) };
      out.prf = p;
    }
    if (j.largeBlob) {
      const l: Record<string, unknown> = {};
      if (typeof j.largeBlob.supported === "boolean") l.supported = j.largeBlob.supported;
      if (typeof j.largeBlob.blob === "string") l.blob = unb64(j.largeBlob.blob);
      if (typeof j.largeBlob.written === "boolean") l.written = j.largeBlob.written;
      out.largeBlob = l;
    }
    return out;
  }

  // #1667: on the sites the person turned vault passkeys on for (this script runs nowhere else), the vault is a
  // user-verifying authenticator: say so, or sites hide their passkey button on a computer without one.
  const PKC = (globalThis as unknown as { PublicKeyCredential: Record<string, unknown> }).PublicKeyCredential;
  const origCaps = typeof PKC.getClientCapabilities === "function" ? (PKC.getClientCapabilities as () => Promise<Record<string, boolean>>).bind(PKC) : null;
  const define = (k: string, v: unknown) => {
    try {
      Object.defineProperty(PKC, k, { value: v, configurable: true, writable: true });
    } catch {
      /* frozen by the page: leave the browser's own */
    }
  };
  define("isUserVerifyingPlatformAuthenticatorAvailable", () => Promise.resolve(true));
  define("getClientCapabilities", async () => {
    let base: Record<string, boolean> = {};
    try {
      base = origCaps ? { ...(await origCaps()) } : {};
    } catch {
      /* keep ours only */
    }
    // conditionalCreate stays the browser's own answer: the vault's create always asks in its window
    return {
      ...base,
      passkeyPlatformAuthenticator: true,
      userVerifyingPlatformAuthenticator: true,
      conditionalGet: true,
      "extension:credProps": true,
      "extension:prf": true,
      "extension:largeBlob": true,
    };
  });

  // #1668: the WebAuthn Signal API. The site tells the browser a credential is gone, which ones it still
  // accepts, or the user's new name; the browser's own function still runs, and the vault hears it too
  // (the background checks the rpId against the tab and only marks or renames, never deletes).
  const signal = (name: string, build: (o: Record<string, unknown>) => Record<string, unknown> | null) => {
    const orig = typeof PKC[name] === "function" ? (PKC[name] as (o: unknown) => Promise<void>).bind(PKC) : null;
    define(name, async (o: unknown) => {
      const opts = (o && typeof o === "object" ? o : {}) as Record<string, unknown>;
      const req = build(opts);
      if (req) void ask({ kind: "signal", rpId: String(opts.rpId ?? ""), ...req });
      if (orig) return orig(o);
      if (!req) throw new TypeError(`${name}: invalid options`);
      return undefined;
    });
  };
  const str = (v: unknown) => (typeof v === "string" ? v : null);
  signal("signalUnknownCredential", (o) => (str(o.credentialId) ? { op: "unknown", credentialId: o.credentialId } : null));
  signal("signalAllAcceptedCredentials", (o) =>
    str(o.userId) && Array.isArray(o.allAcceptedCredentialIds) && o.allAcceptedCredentialIds.every((x) => typeof x === "string")
      ? { op: "accepted", userId: o.userId, ids: (o.allAcceptedCredentialIds as string[]).slice(0, 64) }
      : null,
  );
  signal("signalCurrentUserDetails", (o) =>
    str(o.userId) && str(o.name) !== null && str(o.displayName) !== null ? { op: "user", userId: o.userId, name: o.name, displayName: o.displayName } : null,
  );

  // The browser's own WebAuthn needs a focused page; after the approval window
  // closes, focus can come back a moment later (Firefox refuses until it does).
  const focused = () =>
    document.hasFocus()
      ? Promise.resolve()
      : new Promise<void>((res) => {
          const done = () => { window.removeEventListener("focus", done); clearTimeout(t); res(); };
          const t = setTimeout(done, 3000);
          window.addEventListener("focus", done);
        });

  const fail = (name: string, msg: string) => new DOMException(msg, name);
  const ifSet = (k: string, v: unknown) => (v === undefined ? {} : { [k]: v });

  creds.create = async function (options?: CredentialCreationOptions) {
    const pk = options?.publicKey;
    // a conditional create (silent upgrade after a password sign-in) stays with the browser: the vault always asks in its window
    if (!pk || (options as { mediation?: string } | undefined)?.mediation === "conditional") return origCreate(options);
    if (options?.signal?.aborted) throw fail("AbortError", "aborted");
    const req = {
      kind: "create",
      challenge: b64(pk.challenge),
      ...(pk.rp?.id ? { rpId: String(pk.rp.id) } : {}),
      rpName: String(pk.rp?.name ?? ""),
      userId: b64(pk.user.id),
      userName: String(pk.user.name ?? ""),
      userDisplayName: String(pk.user.displayName ?? ""),
      algs: (pk.pubKeyCredParams ?? []).map((p) => Number(p.alg)),
      exclude: (pk.excludeCredentials ?? []).map((c) => b64(c.id)),
      ...ifSet("ext", createExtIn(pk.extensions as Ext)),
    };
    const r = await ask(req);
    if (r.fallback) { await focused(); return origCreate(options); }
    if (!r.ok) throw fail(r.error ?? "NotAllowedError", "The request was declined or is not allowed.");
    return credential(r.result!, "create");
  };

  /**
   * #1666: autofill-style (conditional) request. The browser's own conditional get runs as
   * before; side by side, the bridge shows "Sign in with a passkey (CAP SECURITY)" under the
   * page's username field when the vault has one for this site. Nothing opens on page load:
   * the approval window opens only when the person picks the suggestion. Whichever answers
   * first wins and the other is stopped.
   */
  function conditionalGet(options: CredentialRequestOptions, pk: PublicKeyCredentialRequestOptions): Promise<Credential | null> {
    const outer = options.signal;
    if (outer?.aborted) return Promise.reject(outer.reason ?? fail("AbortError", "aborted"));
    const ctl = new AbortController();
    return new Promise((resolve, reject) => {
      let settled = false;
      let current: string | null = null;
      let tries = 0;
      const end = () => {
        settled = true;
        outer?.removeEventListener("abort", onAbort);
        if (current) cancel(current);
        current = null;
      };
      const onAbort = () => {
        if (settled) return;
        end();
        ctl.abort(outer?.reason);
        reject(outer?.reason ?? fail("AbortError", "aborted"));
      };
      outer?.addEventListener("abort", onAbort);
      origGet({ ...options, signal: ctl.signal }).then(
        (c) => { if (!settled) { end(); resolve(c); } },
        (e) => { if (!settled) { end(); reject(e); } },
      );
      const req = {
        kind: "get",
        conditional: true,
        challenge: b64(pk.challenge),
        ...(pk.rpId ? { rpId: String(pk.rpId) } : {}),
        allow: (pk.allowCredentials ?? []).map((c) => b64(c.id)),
        ...ifSet("ext", getExtIn(pk.extensions as Ext)),
      };
      const go = () => {
        const id = `${Date.now()}-${++seq}-${Math.random()}`;
        current = id;
        void askAs(id, req).then((r) => {
          if (settled || current !== id) return;
          current = null;
          if (r.ok) {
            // the vault's passkey won: stop the browser's own request
            end();
            ctl.abort(fail("AbortError", "answered by CAP SECURITY"));
            resolve(credential(r.result!, "get"));
          } else if (r.error === "NotAllowedError" && ++tries < 5) {
            go(); // the person closed the window: offer the suggestion again
          }
          // otherwise (nothing for this site, declined to the browser) the browser's own request carries on
        });
      };
      go();
    });
  }

  creds.get = async function (options?: CredentialRequestOptions) {
    const pk = options?.publicKey;
    if (!pk) return origGet(options);
    if (options?.mediation === "conditional") return conditionalGet(options!, pk);
    if (options?.signal?.aborted) throw fail("AbortError", "aborted");
    const req = {
      kind: "get",
      challenge: b64(pk.challenge),
      ...(pk.rpId ? { rpId: String(pk.rpId) } : {}),
      allow: (pk.allowCredentials ?? []).map((c) => b64(c.id)),
      ...ifSet("ext", getExtIn(pk.extensions as Ext)),
    };
    const r = await ask(req);
    if (r.fallback) { await focused(); return origGet(options); }
    if (!r.ok) throw fail(r.error ?? "NotAllowedError", "The request was declined or is not allowed.");
    return credential(r.result!, "get");
  };
})();
