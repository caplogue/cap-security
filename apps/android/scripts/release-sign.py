"""Build the signed release of CAP SECURITY for Android (audit T-37).

The upload key's two passwords live in the Windows Credential Manager (service "cap-security-android-upload",
names "store_password" and "key_password"), not in the signing JSON. This takes them out with keyring, hands them
to Gradle in the environment only (CAP_ANDROID_STORE_PASSWORD / CAP_ANDROID_KEY_PASSWORD) and runs
assembleRelease bundleRelease. Then it checks the AAB is signed with the upload key the JSON names.

  python cap-security/apps/android/scripts/release-sign.py [--origin https://vault.example.com] [--skip-web]
  python cap-security/apps/android/scripts/release-sign.py --store   # put the passwords in (asks for them, no echo)

Tools: JDK ~/tools/jdk17, Gradle ~/tools/gradle-8.11.1, SDK ~/tools/android-sdk (overridable with
JAVA_HOME / CAP_GRADLE / ANDROID_HOME).
"""
import argparse
import getpass
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import keyring

SERVICE = "cap-security-android-upload"
NAMES = ("store_password", "key_password")
HERE = Path(__file__).resolve().parent
APP = HERE.parent
ROOT = APP.parent.parent
TOOLS = Path.home() / "tools"
SIGNING = os.environ.get("CAP_ANDROID_SIGNING")  # 指定があればそのファイルを読む


def store() -> None:
    for n in NAMES:
        v = getpass.getpass(f"{n}: ")
        if not v:
            sys.exit(f"{n} is empty")
        keyring.set_password(SERVICE, n, v)
        if keyring.get_password(SERVICE, n) != v:
            sys.exit(f"{n} did not read back from the Credential Manager")
    print("stored in the Windows Credential Manager")


def cert_sha256(path: Path, keytool: Path) -> str:
    out = subprocess.run([str(keytool), "-printcert", "-jarfile", str(path)], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    m = re.search(r"SHA256:\s*([0-9A-F:]+)", out)
    return m.group(1) if m else ""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", action="store_true")
    ap.add_argument("--origin", default=os.environ.get("CAP_VAULT_ORIGIN", "https://vault.example.com"))
    ap.add_argument("--skip-web", action="store_true", help="use the web vault already copied into the app")
    a = ap.parse_args()
    if a.store:
        return store()

    # the icons must be the ones made from the brand master (the operator's brand kit, when it sits next to this repository; 2026-12-30: the store shipped an old shield)
    brand = ROOT.parent / "_shared" / "brand-kit" / "brand.py"
    if brand.exists() and subprocess.run([sys.executable, str(brand), "check", "cap-security"]).returncode:
        sys.exit("the icons do not match the brand master: nothing was built")

    if SIGNING:
        signing = json.loads(Path(SIGNING).read_text(encoding="utf-8"))
        left = [k for k in signing if "password" in k]
        if left:
            sys.exit(f"{SIGNING} still holds {left}: move them with --store and take them out of the JSON")
    else:
        signing = json.loads((Path.home() / ".config" / "cap-security" / "android-upload.json").read_text(encoding="utf-8"))
    pw = {n: keyring.get_password(SERVICE, n) for n in NAMES}
    missing = [n for n, v in pw.items() if not v]
    if missing:
        sys.exit(f"not in the Windows Credential Manager: {missing} (python {Path(__file__).name} --store)")

    java_home = Path(os.environ.get("JAVA_HOME") or TOOLS / "jdk17")
    keytool = java_home / "bin" / ("keytool.exe" if os.name == "nt" else "keytool")
    # the keystore opens with the passwords before anything is built
    chk = subprocess.run([str(keytool), "-list", "-keystore", signing["keystore"], "-alias", signing["alias"], "-storepass:env", "CAP_KS_PW"],
                         capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CAP_KS_PW": pw["store_password"]})
    if chk.returncode != 0:
        sys.exit(f"the keystore does not open with the stored password:\n{chk.stdout}{chk.stderr}")
    want = re.search(r"SHA-?256\)?:\s*([0-9A-F:]+)", chk.stdout)
    want = want.group(1) if want else ""

    env = {**os.environ, "JAVA_HOME": str(java_home), "ANDROID_HOME": os.environ.get("ANDROID_HOME") or str(TOOLS / "android-sdk"),
           "CAP_ANDROID_STORE_PASSWORD": pw["store_password"], "CAP_ANDROID_KEY_PASSWORD": pw["key_password"]}
    if not SIGNING:
        # Gradle reads the signing JSON from a file (CAP_ANDROID_SIGNING). Hand it the values read above in a
        # temporary file so the build does not depend on the default path (#2341)
        import atexit, tempfile
        fd, tmp_signing = tempfile.mkstemp(prefix="cap-signing-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({k: v for k, v in signing.items() if "password" not in k}, f)
        atexit.register(lambda: os.path.exists(tmp_signing) and os.remove(tmp_signing))
        env["CAP_ANDROID_SIGNING"] = tmp_signing
    if not a.skip_web:
        # the shipping build: the server, its CA pins (MASVS-NETWORK-2) and the Turnstile frame's origin
        web_env = {**env, "CAP_VAULT_ORIGIN": a.origin,
                   "CAP_VAULT_PINS": os.environ.get("CAP_VAULT_PINS") or "@deploy/cloud/vault-pins.txt",
                   "CAP_TURNSTILE_ORIGIN": os.environ.get("CAP_TURNSTILE_ORIGIN") or "https://check.example.com",
                   # the vault has World ID (#2473): the app's policy lets its page reach World's bridge
                   "CAP_WORLDID": os.environ.get("CAP_WORLDID") or "1"}
        subprocess.run(["node", str(HERE / "copy-web.mjs")], cwd=ROOT, check=True, env=web_env)
    gradle = Path(os.environ.get("CAP_GRADLE") or TOOLS / "gradle-8.11.1" / "bin" / ("gradle.bat" if os.name == "nt" else "gradle"))
    subprocess.run([str(gradle), "--no-daemon", "-q", "assembleRelease", "bundleRelease"], cwd=APP, check=True, env=env, shell=os.name == "nt")

    aab = APP / "app/build/outputs/bundle/release/app-release.aab"
    got = cert_sha256(aab, keytool)
    if not got or (want and got != want):
        sys.exit(f"the AAB is not signed with the upload key: {got or 'no signature'} (want {want})")
    print(f"signed {aab}\nSHA256 {got}")


if __name__ == "__main__":
    main()
