#!/usr/bin/env bash
# Builds and tests the Linux desktop app (AppImage and .deb) inside Docker, from any computer
# (Windows, macOS or Linux) that has Docker. Nothing is installed on this computer.
#
#   bash apps/desktop/scripts/linux.sh test                          # the e2e test on Linux (xvfb)
#   CAP_VAULT_ORIGIN=https://vault.example.com bash apps/desktop/scripts/linux.sh build
#   bash apps/desktop/scripts/linux.sh all                           # both
#   bash apps/desktop/scripts/linux.sh lock [<dir>]                  # only the lock test (#3376); with <dir> (an
#       older apps/desktop/src, path from the repo) it runs once more with that source, to see what the older app does:
#       git archive <commit>:cap-security/apps/desktop/src | tar -x -C .smoke/desktop-src-before
#
# CAP_MAINTAINER (optional) is written into the .deb as its maintainer, e.g. "Name <you@example.com>".
#
# Output: apps/desktop/release/linux/ (the AppImage, the .deb, e2e.log and the screenshots).
# The container runs with seccomp=unconfined because Chromium's sandbox needs namespaces that
# Docker's default profile blocks; on a Linux desktop the app runs with its normal sandbox.
set -euo pipefail
what="${1:-all}"
before="${2:-}"
case "$what" in test | build | all | lock) ;; *) echo "usage: linux.sh test|build|all|lock [<older src dir>]" >&2; exit 2 ;; esac
if [[ -n "$before" && ! -f "$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)/$before/main.mjs" ]]; then
  echo "no main.mjs in $before (path from the repo)" >&2; exit 2
fi
if [[ "$what" != test && "$what" != lock && -z "${CAP_VAULT_ORIGIN:-}" ]]; then
  echo "set CAP_VAULT_ORIGIN to your server, e.g. CAP_VAULT_ORIGIN=https://vault.example.com" >&2
  exit 2
fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
image="mcr.microsoft.com/playwright:v1.65.2-noble"
out="$repo/apps/desktop/release/linux"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# the source without anything built for this computer (node_modules has Windows/macOS binaries)
tar -C "$repo" --exclude=node_modules --exclude=dist --exclude=release --exclude=.wrangler \
  --exclude='apps/android/app/build' --exclude='apps/android/.gradle' --exclude='apps/desktop/web' -czf "$work/src.tgz" .
# a checkout that imports shared code from beside the repo (../_shared) brings it along
if [[ -d "$repo/../_shared" ]]; then tar -C "$repo/.." -czf "$work/shared.tgz" _shared; fi

cat > "$work/run.sh" <<'EOS'
#!/bin/bash
set -euo pipefail
what="$1"
before="${2:-}"
U="runuser -u pwuser --"
apt-get update -qq >/dev/null && apt-get install -y -qq xz-utils binutils >/dev/null 2>&1   # .deb needs xz and ar
chown pwuser /out   # a Linux host keeps its own owner on the mounted folder
cd /home/pwuser
[[ -f /work/shared.tgz ]] && $U tar xzf /work/shared.tgz
[[ -f /work/wp.tgz ]] && $U tar xzf /work/wp.tgz
$U mkdir -p cap && cd cap && $U tar xzf /work/src.tgz
$U ln -s cap ../cap-security   # _shared imports the repo by its folder name
$U npm ci --no-audit --no-fund >/dev/null
$U npm i --no-save --no-audit --no-fund playwright@1.65.2 >/dev/null
$U npm run build -w @cap/web >/dev/null
cd apps/desktop
status=0
if [[ "$what" != build ]]; then
  $U node -e "require('electron')" >/dev/null
  # as the .deb installs it: the sandbox helper owned by root with the setuid bit
  sb=/home/pwuser/cap/node_modules/electron/dist/chrome-sandbox
  chown root:root "$sb" && chmod 4755 "$sb"
  $U node scripts/copy-web.mjs --test
  $U mkdir -p /out/shots
  if [[ "$what" != lock ]]; then
    $U xvfb-run -a -s "-screen 0 1280x900x24" node test/desktop.mjs --shots /out/shots 2>&1 | tee /out/e2e.log || status=1
  fi
  # #3376: the lock reload against a server with another build of the web vault
  $U xvfb-run -a -s "-screen 0 1280x900x24" node test/lock-mismatch.mjs 2>&1 | tee /out/lock-mismatch.log || status=1
  if [[ -n "$before" ]]; then
    # the same test with an older source of the app: what it prints is the record, it does not fail the run
    $U rm -rf src && $U cp -r "/home/pwuser/cap/$before" src
    echo "---- the older source ($before) ----"
    $U xvfb-run -a -s "-screen 0 1280x900x24" node test/lock-mismatch.mjs 2>&1 | tee /out/lock-mismatch-before.log || echo "(the older source: rc=$?)"
  fi
fi
if [[ "$what" != test && "$what" != lock ]]; then
  $U env CAP_VAULT_ORIGIN="$CAP_VAULT_ORIGIN" node scripts/copy-web.mjs
  m=(); [[ -n "${CAP_MAINTAINER:-}" ]] && m=(-c.linux.maintainer="$CAP_MAINTAINER")
  $U npx electron-builder --linux AppImage deb --publish never "${m[@]}" >/out/build.log 2>&1 || { tail -30 /out/build.log; exit 1; }
  cp release/*.AppImage release/*.deb /out/
  # the .deb installs; its sandbox helper is owned by root (the .deb sets the setuid bit only where
  # the system does not let users make namespaces, e.g. Ubuntu 24.04's AppArmor rule)
  apt-get install -y -qq ./release/*.deb >/dev/null 2>&1
  [[ "$(stat -c %U "/opt/CAP SECURITY/chrome-sandbox")" == root && -x /usr/bin/cap-security ]] || { echo "the .deb did not install" >&2; exit 1; }
  echo "      maintainer: $(dpkg-deb -f release/*.deb Maintainer)"
  echo "PASS  the .deb installs (/usr/bin/cap-security, chrome-sandbox $(stat -c %A "/opt/CAP SECURITY/chrome-sandbox"))"
  # the installed app and the AppImage both start
  for app in cap-security "$(ls /out/*.AppImage)"; do
    log=$(mktemp)
    $U env CAP_DESKTOP_LOG=1 APPIMAGE_EXTRACT_AND_RUN=1 timeout 90 xvfb-run -a "$app" >"$log" 2>&1 || true
    if grep -q '\[cap-desktop\] ready' "$log"; then echo "PASS  $(basename "$app") starts"; else echo "FAIL  $(basename "$app") did not start"; tail -20 "$log"; status=1; fi
  done
fi
chown -R pwuser /out
exit $status
EOS

# the server's wrangler.jsonc points at ../capsec-wp's Dockerfile: wrangler refuses to start without the file
if [[ -d "$repo/../capsec-wp" ]]; then tar -C "$repo/.." -czf "$work/wp.tgz" capsec-wp; fi

# on a Linux host the container's test user is another user: let it read what mktemp made private
chmod -R a+rX "$work"

# Docker Desktop on Windows needs C:/ paths (Git Bash gives /tmp/...)
dpath() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }
MSYS_NO_PATHCONV=1 docker run --rm --ipc=host --security-opt seccomp=unconfined \
  -e CAP_VAULT_ORIGIN="${CAP_VAULT_ORIGIN:-}" -e CAP_MAINTAINER="${CAP_MAINTAINER:-}" -v "$(dpath "$work"):/work:ro" -v "$(dpath "$out"):/out" "$image" bash /work/run.sh "$what" "$before"
echo "Linux output: $out"
ls -l "$out"
