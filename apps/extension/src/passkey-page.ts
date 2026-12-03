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
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const unb64 = (s: string): ArrayBuffer => {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
    const u = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u.buffer;
  };

  let seq = 0;
  function ask(req: unknown): Promise<{ ok: boolean; fallback?: boolean; error?: string; result?: Record<string, unknown> }> {
    const id = `${Date.now()}-${++seq}-${Math.random()}`;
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
    own(c, "authenticatorAttachment", "platform");
    own(c, "response", response);
    own(c, "getClientExtensionResults", () => ({}));
    own(c, "toJSON", () => JSON.parse(JSON.stringify(r)));
    return c as PublicKeyCredential;
  }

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

  creds.create = async function (options?: CredentialCreationOptions) {
    const pk = options?.publicKey;
    if (!pk) return origCreate(options);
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
    };
    const r = await ask(req);
    if (r.fallback) { await focused(); return origCreate(options); }
    if (!r.ok) throw fail(r.error ?? "NotAllowedError", "The request was declined or is not allowed.");
    return credential(r.result!, "create");
  };

  creds.get = async function (options?: CredentialRequestOptions) {
    const pk = options?.publicKey;
    // Autofill-style (conditional) requests stay with the browser: no window pops up on page load.
    if (!pk || options?.mediation === "conditional") return origGet(options);
    if (options?.signal?.aborted) throw fail("AbortError", "aborted");
    const req = {
      kind: "get",
      challenge: b64(pk.challenge),
      ...(pk.rpId ? { rpId: String(pk.rpId) } : {}),
      allow: (pk.allowCredentials ?? []).map((c) => b64(c.id)),
    };
    const r = await ask(req);
    if (r.fallback) { await focused(); return origGet(options); }
    if (!r.ok) throw fail(r.error ?? "NotAllowedError", "The request was declined or is not allowed.");
    return credential(r.result!, "get");
  };
})();
