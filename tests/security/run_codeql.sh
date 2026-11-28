#!/usr/bin/env bash
# run_codeql.sh - CodeQL on the Python and JavaScript code, locally, with the same pinned bundle, configuration and
# check as the CodeQL jobs in .github/workflows/security.yml. Runs the CodeQL CLI in a throwaway container with no
# network and the tree mounted read-only; fails on any result not accepted in tests/security/codeql-accepted.json
# (check_codeql.py).
#   tests/security/run_codeql.sh [ROOT] [python] [javascript]      # default: both
# The bundle (about 700 MB) is downloaded once by codeql_bundle.sh into ${XDG_CACHE_HOME:-$HOME/.cache}/momus-codeql,
# checked against its SHA-256, and unpacked there; nothing is written into the repository. Network: that one
# download from github.com, only when the cached archive is missing or wrong.
# MOMUS_CODEQL_SARIF=/some/folder/outside/the/repo keeps the SARIF files (each result with its data flow).
# CI runs the pinned CodeQL action (init and analyze, with upload switched off) with the same bundle; this script runs
# the CLI directly, so the extraction is the same but the action adds its own small defaults. A result seen in one
# and not the other is worth a look.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "${1:-$HERE/../..}" && pwd) || exit 2
[ $# -gt 0 ] && shift
LANGS=("$@"); [ ${#LANGS[@]} -gt 0 ] || LANGS=(python javascript)
PY=python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/momus-codeql
case "$(docker version -f '{{.Server.Arch}}' 2>/dev/null)" in
  arm64|aarch64) PLATFORM=linux-arm64 ;;
  *) PLATFORM=linux64 ;;
esac
ARCHIVE=$("$HERE/codeql_bundle.sh" "$CACHE" "$PLATFORM") || { echo "FAIL codeql: the bundle could not be fetched"; exit 2; }
UNPACKED="$CACHE/$(basename "$ARCHIVE" .tar.gz)"
if ! [ -x "$UNPACKED/codeql/codeql" ]; then
  if ! { rm -rf "$UNPACKED.part" && mkdir -p "$UNPACKED.part" && tar -xzf "$ARCHIVE" -C "$UNPACKED.part" \
         && rm -rf "$UNPACKED" && mv "$UNPACKED.part" "$UNPACKED"; }; then
    echo "FAIL codeql: the bundle could not be unpacked"; exit 2
  fi
fi
OUT=$(mktemp -d "${TMPDIR:-/tmp}/momus-codeql.XXXXXX")
trap 'rm -rf "$OUT"' EXIT
fail=0
sarifs=()
for lang in "${LANGS[@]}"; do
  case "$lang" in
    python) suite=codeql/python-queries:codeql-suites/python-security-extended.qls ;;
    javascript) suite=codeql/javascript-queries:codeql-suites/javascript-security-extended.qls ;;
    *) echo "FAIL unknown language: $lang (python or javascript)"; exit 2 ;;
  esac
  echo "== codeql: $lang"
  # the database and the results are written to the temporary folder; the source is read-only
  docker run --rm --network none -v "$UNPACKED/codeql:/opt/codeql:ro" -v "$ROOT:/src:ro" -v "$OUT:/out" -e HOME=/out/home \
    -w /out "$PY" sh -c '
      set -e
      mkdir -p /out/home
      /opt/codeql/codeql database create "/out/db-$1" --language="$1" --build-mode=none --source-root=/src \
        --codescanning-config=/src/tests/security/codeql-config.yml --overwrite --quiet
      /opt/codeql/codeql database analyze "/out/db-$1" "$2" --format=sarif-latest --output="/out/$1.sarif" \
        --sarif-category="/language:$1" --quiet
    ' _ "$lang" "$suite" >"$OUT/$lang.log" 2>&1 || { echo "FAIL codeql $lang did not run: $(tail -5 "$OUT/$lang.log")"; fail=1; continue; }
  sarifs+=("/out/$lang.sarif")
done
if [ -n "${MOMUS_CODEQL_SARIF:-}" ] && [ ${#sarifs[@]} -gt 0 ]; then
  # keep the SARIF files (with each result's data flow) for reading, in a folder outside the repository
  case "$MOMUS_CODEQL_SARIF" in /*) ;; *) echo "MOMUS_CODEQL_SARIF must be an absolute path"; exit 2;; esac
  mkdir -p "$MOMUS_CODEQL_SARIF" && cp "$OUT"/*.sarif "$MOMUS_CODEQL_SARIF/" && echo "SARIF files copied to $MOMUS_CODEQL_SARIF"
fi
if [ ${#sarifs[@]} -gt 0 ]; then
  docker run --rm --network none --read-only -v "$ROOT:/src:ro" -v "$OUT:/out:ro" "$PY" python3 -B /src/tests/security/check_codeql.py \
    /src /src/tests/security/codeql-accepted.json "${sarifs[@]}" || fail=1
fi
if [ $fail -eq 0 ]; then echo "PASS codeql (${LANGS[*]}): no result that is not accepted"; else echo "FAIL codeql"; fi
exit $fail
