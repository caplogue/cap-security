// The server rate-limits /api/prelogin and /api/register per IP (cf-connecting-ip),
// and all test files share the same local Worker. Files that do not test those
// limits call this so each request comes from its own made-up address and they
// neither run into the limits nor use up the budget flow.test.ts checks.
export function spreadIps(): void {
  const real = globalThis.fetch;
  globalThis.fetch = (input: RequestInfo | URL, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    if (!headers.has("cf-connecting-ip")) {
      const b = crypto.getRandomValues(new Uint8Array(3));
      headers.set("cf-connecting-ip", `10.${b[0]}.${b[1]}.${b[2]}`);
    }
    return real(input, { ...init, headers });
  };
}
