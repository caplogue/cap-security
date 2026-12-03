#!/bin/sh
# Wraps the built Safari extension (dist/safari/) in an Xcode project, on a Mac with Xcode 15+.
# Run `npm run build -w @cap/extension` first. Then open the project in Xcode, choose your
# team for signing, and build: Safari > Settings > Extensions shows CAP SECURITY.
# macOS only for now: the passkey approval opens its own window, which iOS Safari cannot do.
# BUNDLE_ID is yours (reverse domain of a domain you control), e.g. BUNDLE_ID=com.example.capsecurity
set -eu
cd "$(dirname "$0")/.."
[ -f dist/safari/manifest.json ] || { echo "build first: npm run build -w @cap/extension" >&2; exit 1; }
: "${BUNDLE_ID:?set BUNDLE_ID, e.g. BUNDLE_ID=com.example.capsecurity}"
xcrun safari-web-extension-converter dist/safari \
  --project-location dist/safari-xcode \
  --app-name "CAP SECURITY" \
  --bundle-identifier "$BUNDLE_ID" \
  --macos-only --swift --copy-resources --no-open --force
echo "Xcode project: dist/safari-xcode/CAP SECURITY/CAP SECURITY.xcodeproj"
