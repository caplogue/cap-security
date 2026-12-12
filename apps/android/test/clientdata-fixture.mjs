// #1659: prints the clientDataJSON Chromium itself makes for navigator.credentials.get / create at
// https://vault.example.com, for the challenges test/CtapTest.java uses (a virtual authenticator over DevTools,
// the page answered by Playwright, no network). CtapTest compares Ctap.clientDataJson with these bytes.
//   node apps/android/test/clientdata-fixture.mjs
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const browser = await chromium.launch();
try {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.route("https://vault.example.com/**", (r) => r.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><title>fixture</title>" }));
  await page.goto("https://vault.example.com/");
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true },
  });
  const out = await page.evaluate(async () => {
    const td = new TextDecoder();
    const bin = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    const c = await navigator.credentials.create({
      publicKey: {
        rp: { id: "vault.example.com", name: "CAP SECURITY" },
        user: { id: new Uint8Array([1, 2, 3]), name: "a", displayName: "a" },
        challenge: bin("q83vEjRWeJA_q83vEjRWeA"),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { userVerification: "required" },
      },
    });
    const g = await navigator.credentials.get({
      publicKey: { challenge: bin("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"), rpId: "vault.example.com", userVerification: "required", allowCredentials: [{ type: "public-key", id: c.rawId }] },
    });
    return { create: td.decode(c.response.clientDataJSON), get: td.decode(g.response.clientDataJSON) };
  });
  console.log(`Chromium ${browser.version()}`);
  console.log(`get:    ${out.get}`);
  console.log(`create: ${out.create}`);
} finally {
  await browser.close();
}
