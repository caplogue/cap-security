// Compiles Bundle.java and BundleTest.java with the JDK and runs them against the built web vault.
// Needs JAVA_HOME (a JDK 17) or javac on PATH. No phone, no Android SDK.
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const web = join(root, "..", "web", "dist");
if (!existsSync(join(web, "build.json"))) throw new Error("build the web vault first: npm run build -w @cap/web");
const bin = (n) => (process.env.JAVA_HOME ? join(process.env.JAVA_HOME, "bin", n) : n);
const out = mkdtempSync(join(tmpdir(), "cap-android-test-"));
try {
  execFileSync(bin("javac"), ["-d", out, join(root, "app/src/main/java/com/caplogue/capsecurity/Bundle.java"), join(root, "test/BundleTest.java")], { stdio: "inherit" });
  execFileSync(bin("java"), ["-cp", out, "BundleTest", web], { stdio: "inherit" });
} finally {
  rmSync(out, { recursive: true, force: true });
}
