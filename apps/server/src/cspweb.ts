// The Content-Security-Policy sent with the web vault's pages (src/index.ts adds the report location).
// The vault may load only its own SRI-pinned script and stylesheet, compile Argon2id's WebAssembly, and
// call this origin, the breach check's range API and, on a server with World ID, World's bridge.
//
// The apps carry the same policy for the copy of the vault inside them: apps/desktop/src/serve.mjs,
// apps/android/.../Bundle.java, apps/ios/scripts/copy-web.mjs. Change them together.

/**
 * Where IDKit (@worldcoin/idkit-core, apps/web/src/ui/worldid.ts) talks to from the browser: it posts the
 * encrypted request to World's bridge and polls it for World App's answer. Nothing else: the QR code is
 * drawn here and the world.org/verify link is opened by the person. test/csp-worldid.test.ts reads the
 * installed IDKit and fails when it names another place.
 */
export const WORLDID_BRIDGE = "https://bridge.worldcoin.org";

/**
 * frame-src: the Turnstile check, on this origin or on its own (TURNSTILE_ORIGIN, MASVS-PLATFORM-2).
 * connect-src: World's bridge only on a server where World ID is set up (config.ts worldIdConfigured);
 * without it the browser stops IDKit's first request and no QR code appears (#2473).
 */
export const cspWeb = (turnstileOrigin: string, worldId: boolean): string =>
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; " +
  `connect-src 'self' https://api.pwnedpasswords.com${worldId ? ` ${WORLDID_BRIDGE}` : ""}; manifest-src 'self'; frame-src ${turnstileOrigin || "'self'"}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; ` +
  "require-trusted-types-for 'script'";
