// Compiles Bundle.java and BundleTest.java (and Match.java with MatchTest.java, Ctap.java with CtapTest.java) with the JDK and runs them against the built web vault.
// Needs JAVA_HOME (a JDK 17) or javac on PATH. No phone, no Android SDK.
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const web = join(root, "..", "web", "dist");
if (!existsSync(join(web, "build.json"))) throw new Error("build the web vault first: npm run build -w @cap/web");
const bin = (n) => (process.env.JAVA_HOME ? join(process.env.JAVA_HOME, "bin", n) : n);
const out = mkdtempSync(join(tmpdir(), "cap-android-test-"));
try {
  execFileSync(bin("javac"), ["-encoding", "UTF-8", "-d", out, join(root, "app/src/main/java/com/caplogue/capsecurity/Bundle.java"), join(root, "test/BundleTest.java")], { stdio: "inherit" });
  execFileSync(bin("java"), ["-cp", out, "BundleTest", web], { stdio: "inherit" });
  // which saved login may fill which form (the autofill service, audit T-37)
  execFileSync(bin("javac"), ["-encoding", "UTF-8", "-d", out, join(root, "app/src/main/java/com/caplogue/capsecurity/Match.java"), join(root, "test/MatchTest.java")], { stdio: "inherit" });
  execFileSync(bin("java"), ["-cp", out, "MatchTest"], { stdio: "inherit" });
  // #3370: the names and types the page may save into Downloads (SaveBridge), and the file picker's types
  execFileSync(bin("javac"), ["-encoding", "UTF-8", "-d", out, join(root, "app/src/main/java/com/caplogue/capsecurity/SaveName.java"), join(root, "test/SaveNameAccess.java"), join(root, "test/SaveNameTest.java")], { stdio: "inherit" });
  execFileSync(bin("java"), ["-cp", out, "SaveNameTest"], { stdio: "inherit" });
  // #5707 (MASA 1.5.1.4): the autofill picker opens only for our own service's intent (action and package)
  execFileSync(bin("javac"), ["-encoding", "UTF-8", "-d", out, join(root, "app/src/main/java/com/caplogue/capsecurity/PickIntent.java"), join(root, "test/PickIntentTest.java")], { stdio: "inherit" });
  execFileSync(bin("java"), ["-cp", out, "PickIntentTest"], { stdio: "inherit" });
  // signs of root, a debugger, a hooking tool or another signature (MASVS-RESILIENCE, #1519)
  execFileSync(bin("javac"), ["-encoding", "UTF-8", "-d", out, join(root, "app/src/main/java/com/caplogue/capsecurity/Integrity.java"), join(root, "test/IntegrityTest.java")], { stdio: "inherit" });
  execFileSync(bin("java"), ["-cp", out, "IntegrityTest"], { stdio: "inherit" });
  // #3646: the app opens a notification the server encrypted to it (PushCrypto.java against webpush.ts encrypt,
  // the same bytes fcm.ts hands FCM), and another install's key does not open it
  execFileSync(bin("javac"), ["-encoding", "UTF-8", "-d", out, join(root, "app/src/main/java/com/caplogue/capsecurity/PushCrypto.java"), join(root, "test/PushCryptoAccess.java"), join(root, "test/PushTest.java")], { stdio: "inherit" });
  {
    const { encrypt, b64u } = await import(pathToFileURL(join(root, "..", "server", "src", "webpush.ts")).href);
    const one = mkdtempSync(join(out, "push-"));
    const two = mkdtempSync(join(out, "push-"));
    const keys = JSON.parse(execFileSync(bin("java"), ["-cp", out, "PushTest", "--keys", one], { encoding: "utf8" }));
    execFileSync(bin("java"), ["-cp", out, "PushTest", "--keys", two], { encoding: "utf8" });
    const msg = { t: "approval", kind: "unlock", device: "仕事用 PC" };
    const body = b64u(await encrypt(keys, new TextEncoder().encode(JSON.stringify(msg))));
    const text = execFileSync(bin("java"), ["-cp", out, "PushTest", "--open", one, body], { encoding: "utf8" });
    if (JSON.stringify(JSON.parse(text)) !== JSON.stringify(msg)) throw new Error(`PushCrypto opened something else: ${text}`);
    let opened = true;
    try {
      execFileSync(bin("java"), ["-cp", out, "PushTest", "--open", two, body], { stdio: "pipe" });
    } catch {
      opened = false;
    }
    if (opened) throw new Error("another install's key opened the notification");
    console.log("ok   PushCrypto.java opens what the server encrypts to this install (RFC 8291), not another install's");
  }
  // #1659: the PRF salt and clientDataJSON the app gives a YubiKey (WebAuthn spec vectors, Chromium's own bytes), and the
  // fake key of the e2e: what it signs passes the server's own verifier (@simplewebauthn/server, as passkeys.ts uses it)
  execFileSync(bin("javac"), ["-encoding", "UTF-8", "-d", out, join(root, "app/src/main/java/com/caplogue/capsecurity/Ctap.java"), join(root, "app/src/main/java/com/caplogue/capsecurity/FakeKey.java"), join(root, "test/CtapTest.java")], { stdio: "inherit" });
  execFileSync(bin("java"), ["-cp", out, "CtapTest"], { stdio: "inherit" });
  {
    const challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const origin = "http://localhost:8797";
    const dump = JSON.parse(execFileSync(bin("java"), ["-cp", out, "CtapTest", "--dump", "localhost", origin, challenge], { encoding: "utf8" }));
    const require = createRequire(join(root, "..", "server", "package.json"));
    const { verifyRegistrationResponse, verifyAuthenticationResponse } = await import(pathToFileURL(require.resolve("@simplewebauthn/server")).href);
    const reg = await verifyRegistrationResponse({ response: dump.registration, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: "localhost", requireUserVerification: true });
    if (!reg.verified) throw new Error("the server refused the fake key's registration");
    const auth = await verifyAuthenticationResponse({ response: dump.assertion, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: "localhost", credential: reg.registrationInfo.credential, requireUserVerification: true });
    if (!auth.verified) throw new Error("the server refused the fake key's assertion");
    console.log("ok   the server's verifier accepts the app's registration and assertion (clientDataJSON, authData, ES256)");
  }
  // #1660: the phone's passkey provider (Passkey.java, Caller.java) against fixed values of the core, then with the
  // core and the server's own verifier both ways: a passkey made by the app signs in through the core (the extension,
  // the web vault) and one made by the core signs in through the app, for a web page and for an app's origin
  execFileSync(bin("javac"), ["-encoding", "UTF-8", "-d", out, ...["Json", "Passkey", "Caller"].map((n) => join(root, `app/src/main/java/com/caplogue/capsecurity/${n}.java`)), join(root, "test/PasskeyTest.java")], { stdio: "inherit" });
  execFileSync(bin("java"), ["-cp", out, "PasskeyTest"], { stdio: "inherit" });
  {
    const require = createRequire(join(root, "..", "server", "package.json"));
    const { verifyRegistrationResponse, verifyAuthenticationResponse } = await import(pathToFileURL(require.resolve("@simplewebauthn/server")).href);
    const core = await import(pathToFileURL(join(root, "..", "..", "packages", "core", "src", "passkey.ts")).href);
    const java = (...a) => JSON.parse(execFileSync(bin("java"), ["-cp", out, "PasskeyTest", ...a], { encoding: "utf8" }));
    const challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    for (const origin of ["https://login.example.com", "android:apk-key-hash:" + Buffer.from(new Uint8Array(32).fill(9)).toString("base64url")]) {
      const rp = "example.com";
      const made = java("--make", rp, origin, challenge);
      const reg = await verifyRegistrationResponse({ response: made.response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rp, requireUserVerification: true });
      if (!reg.verified) throw new Error(`the server refused the app's passkey for ${origin}`);
      const flags = reg.registrationInfo;
      if (flags.credentialDeviceType !== "multiDevice" || !flags.credentialBackedUp) throw new Error("the app's passkey is not marked backup eligible and backed up (BE, BS)");
      if (made.response.clientExtensionResults.prf?.results?.first !== (await core.prfEval(made.stored.prfSecret, "AQID"))) throw new Error("the app's PRF at creation differs from the core's");
      // the app's passkey, used by the core (as the extension and the web vault would)
      const a1 = await core.getAssertion(made.stored, { origin, rpId: rp, challenge });
      const v1 = await verifyAuthenticationResponse({ response: a1, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rp, credential: reg.registrationInfo.credential, requireUserVerification: true });
      if (!v1.verified) throw new Error("the core could not sign with a passkey the app made");
      // and signed by the app itself
      const a2 = java("--sign", rp, origin, challenge, JSON.stringify(made.stored));
      const v2 = await verifyAuthenticationResponse({ response: a2, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rp, credential: reg.registrationInfo.credential, requireUserVerification: true });
      if (!v2.verified) throw new Error("the server refused the app's sign-in");
      // a passkey the core made (saved by the extension), signed in through the app
      const c = await core.createPasskey({ origin, rpId: rp, challenge, userHandle: "dXNlci0x", userName: "alice", userDisplayName: "Alice", algs: [-7] });
      const reg2 = await verifyRegistrationResponse({ response: c.response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rp, requireUserVerification: true });
      const a3 = java("--sign", rp, origin, challenge, JSON.stringify(c.stored));
      const v3 = await verifyAuthenticationResponse({ response: a3, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rp, credential: reg2.registrationInfo.credential, requireUserVerification: true });
      if (!v3.verified) throw new Error("the app could not sign with a passkey the core made");
      if (a3.response.clientDataJSON !== (await core.getAssertion(c.stored, { origin, rpId: rp, challenge })).response.clientDataJSON) throw new Error("the app's clientDataJSON differs from the core's");
      if (a3.clientExtensionResults.prf?.results?.first !== (await core.prfEval(c.stored.prfSecret, "AQID"))) throw new Error("the app's PRF at sign-in differs from the core's");
      console.log(`ok   passkeys made by the app and by the core sign in through each other (${origin.split(":")[0]} origin; server verifier, PRF equal)`);
    }
  }
  // the vault's items stay in the WebView: the autofill classes keep no list, map or text of them in a field
  const src = join(root, "app/src/main/java/com/caplogue/capsecurity");
  for (const f of ["CapAutofillService.java", "AutofillPickActivity.java"]) {
    // fields of the class and of its nested classes (not locals: those are inside method bodies, deeper)
    const fields = readFileSync(join(src, f), "utf8")
      .split("\n")
      .filter((l) => /^ {4}( {4})?(private|protected|public|static|final)\b[^(]*[;=]/.test(l) && !/\bstatic final String [A-Z_]+ = "/.test(l));
    // allowed: the form's field ids, the form's host or package (web, app), flags
    const bad = fields.filter(
      (l) =>
        /\b(List|Map|Set|ArrayList|HashMap|JSONArray|JSONObject|Collection|String|char\[\]|byte\[\]|CharSequence|Dataset|AutofillValue)\b/.test(l) &&
        !/\b(ArrayList|List)<AutofillId>/.test(l) &&
        !/\bString (web|app);/.test(l),
    );
    if (bad.length) throw new Error(`${f} keeps vault data in a field:\n${bad.join("\n")}`);
    console.log(`ok   ${f}: no field holds items or secrets (${fields.length} fields)`);
  }
  {
    // #2187: the save screen holds the one sign-in it was started for (from its Intent), nothing else, and drops it on close
    const f = "AutofillSaveActivity.java";
    const code = readFileSync(join(src, f), "utf8");
    const fields = code.split(/\r?\n/).filter((l) => /^ {4}(private|protected|public|static|final)\b[^(]*[;=]/.test(l) && !/\bstatic final String [A-Z_]+ = "/.test(l));
    const bad = fields.filter((l) => !/^ {4}private (String (web|scheme|app|label|username|password)|boolean done);$/.test(l));
    if (bad.length) throw new Error(`${f} keeps more than the sent sign-in in a field:\n${bad.join("\n")}`);
    if (!/username = null;\s*password = null;/.test(code)) throw new Error(`${f} does not drop the sent sign-in when it closes`);
    if (!/removeExtra\(CapAutofillService\.EXTRA_SAVE_PASSWORD\)/.test(code)) throw new Error(`${f} leaves the password in its Intent`);
    if (/Log\.[a-z]\([^;]*(password|username)\b[^;]*\);/.test(code.replace(/"[^"]*"/g, '""'))) throw new Error(`${f} logs the sent sign-in`);
    console.log(`ok   ${f}: holds only the sent sign-in, drops it on close, logs neither value (${fields.length} fields)`);
    const svc = readFileSync(join(src, "CapAutofillService.java"), "utf8");
    if (!/setSaveInfo\(saveInfo\(form\)\)/.test(svc) || !/http && !Match\.loopback\(web\)/.test(svc) || !/pkg\.equals\(c\.getPackageName\(\)\)/.test(svc))
      throw new Error("CapAutofillService.java: the save offer lacks SaveInfo, the http rule or the own-screen rule");
    console.log("ok   CapAutofillService.java: SaveInfo on each offer; no save from plain http pages or the app's own screens");
  }
} finally {
  rmSync(out, { recursive: true, force: true });
}
