// Every test file runs this first (vitest setupFiles).
//
// Tests read rows with `wrangler d1 execute` through execFileSync, which blocks
// the event loop for as long as wrangler takes to start (seconds on Windows).
// Meanwhile the local Worker closes the idle keep-alive socket, but the client
// cannot notice; the next request then goes out on that dead socket and fails
// with "fetch failed" (ECONNRESET / other side closed). That is how
// members.test.ts "a rotation that does not cover the vault…" failed on every
// run on Windows (#372). A fresh connection per request (localhost, cheap)
// removes the race for every test, whichever helper blocks.
const real = globalThis.fetch;
globalThis.fetch = (input: RequestInfo | URL, init: RequestInit = {}) => {
  const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
  headers.set("connection", "close");
  return real(input, { ...init, headers });
};
