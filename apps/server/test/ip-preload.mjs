// For a `cap` process a test starts (node --import): each request from its own made-up address,
// as spreadIps() does inside the test process, so the per-IP limits of other test files are not shared.
const real = globalThis.fetch;
globalThis.fetch = (input, init = {}) => {
  const headers = new Headers(init.headers);
  if (!headers.has("cf-connecting-ip")) {
    const b = crypto.getRandomValues(new Uint8Array(3));
    headers.set("cf-connecting-ip", `10.${b[0]}.${b[1]}.${b[2]}`);
  }
  return real(input, { ...init, headers });
};
