// Signs each Windows exe during electron-builder with Microsoft Artifact Signing (signtool + Dlib).
// Does nothing unless CAP_SIGN_DLIB is set, so a build without the signing account stays unsigned.
//   CAP_SIGN_TOOL      signtool.exe (x64)
//   CAP_SIGN_DLIB      Azure.CodeSigning.Dlib.dll (NuGet Microsoft.ArtifactSigning.Client, bin/x64)
//   CAP_SIGN_ENDPOINT  e.g. https://eus.codesigning.azure.net/
//   CAP_SIGN_ACCOUNT / CAP_SIGN_PROFILE
//   CAP_SIGN_URL       page with the publisher's contact, shown as the signature's "more info" (default: homepage)
//   AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET  (read by the Dlib)
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export default async function sign(configuration) {
  const file = configuration.path;
  const env = process.env;
  if (!env.CAP_SIGN_DLIB) {
    console.log("not signed (CAP_SIGN_DLIB is not set):", file);
    return;
  }
  const need = ["CAP_SIGN_TOOL", "CAP_SIGN_ENDPOINT", "CAP_SIGN_ACCOUNT", "CAP_SIGN_PROFILE", "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"];
  const missing = need.filter((k) => !env[k]);
  if (missing.length) throw new Error(`signing: set ${missing.join(", ")}`);
  const dir = mkdtempSync(join(tmpdir(), "cap-sign-"));
  try {
    const metadata = join(dir, "metadata.json");
    writeFileSync(metadata, JSON.stringify({
      Endpoint: env.CAP_SIGN_ENDPOINT,
      CodeSigningAccountName: env.CAP_SIGN_ACCOUNT,
      CertificateProfileName: env.CAP_SIGN_PROFILE,
      ExcludeCredentials: ["ManagedIdentityCredential", "WorkloadIdentityCredential", "SharedTokenCacheCredential", "VisualStudioCredential", "VisualStudioCodeCredential", "AzureCliCredential", "AzurePowerShellCredential", "AzureDeveloperCliCredential", "InteractiveBrowserCredential"],
    }));
    // The certificate has no e-mail field, so the signature carries the product name and a page that shows the contact.
    const url = env.CAP_SIGN_URL || configuration.site;
    const about = [...(configuration.name ? ["/d", configuration.name] : []), ...(url ? ["/du", url] : [])];
    execFileSync(env.CAP_SIGN_TOOL, ["sign", ...about, "/fd", "SHA256", "/tr", "http://timestamp.acs.microsoft.com", "/td", "SHA256", "/dlib", env.CAP_SIGN_DLIB, "/dmdf", metadata, file], { stdio: "inherit" });
    // A signature that does not verify must stop the build, not ship.
    execFileSync(env.CAP_SIGN_TOOL, ["verify", "/pa", "/q", file], { stdio: "inherit" });
    console.log("signed:", file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
