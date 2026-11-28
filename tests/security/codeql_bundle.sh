#!/usr/bin/env bash
# codeql_bundle.sh - download the pinned CodeQL bundle for Linux and check its SHA-256; prints the archive's path.
#   tests/security/codeql_bundle.sh DEST_DIR [linux64|linux-arm64]      # default: linux64
# Used by the CodeQL jobs in .github/workflows/security.yml (passed to the action's "tools" input, so the action uses
# this exact bundle instead of choosing one) and by tests/security/run_codeql.sh. The version is the one the pinned
# action names as its default (src/defaults.json at that commit); the hashes are from the release's own checksum
# files. Network: one download from github.com (the codeql-action release). A file already in DEST_DIR with the
# right hash is reused.
set -u
VERSION=2.27.6
DEST=${1:?usage: codeql_bundle.sh DEST_DIR [linux64|linux-arm64]}
PLATFORM=${2:-linux64}
case "$PLATFORM" in
  linux64)     SHA=89824352b54c92eaff54dfcd27cfada6cb579a4c09d6668eba01a32d5a63745d ;;
  linux-arm64) SHA=b582b902bf31528a2dcb35b6dbdad58287cefb0f02f33dcc0ccdfd1b3f80a581 ;;
  *) echo "unknown platform: $PLATFORM" >&2; exit 2 ;;
esac
FILE="$DEST/codeql-bundle-v$VERSION-$PLATFORM.tar.gz"
URL="https://github.com/github/codeql-action/releases/download/codeql-bundle-v$VERSION/codeql-bundle-$PLATFORM.tar.gz"
sum(){ if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
mkdir -p "$DEST" || exit 2
if [ -f "$FILE" ] && [ "$(sum "$FILE")" = "$SHA" ]; then echo "$FILE"; exit 0; fi
curl -fsSL --proto '=https' --retry 3 -o "$FILE.part" "$URL" || { echo "download failed: $URL" >&2; rm -f "$FILE.part"; exit 1; }
got=$(sum "$FILE.part")
if [ "$got" != "$SHA" ]; then echo "SHA-256 mismatch for $URL: got $got, want $SHA" >&2; rm -f "$FILE.part"; exit 1; fi
mv "$FILE.part" "$FILE" && echo "$FILE"
