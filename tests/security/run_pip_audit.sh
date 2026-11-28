#!/usr/bin/env bash
# run_pip_audit.sh - pip-audit on the pinned Python requirements: exactly the pins in each file, nothing resolved or
# installed (--require-hashes --no-deps --disable-pip). Fails on any known advisory that is not accepted in
# tests/security/pip-audit-accepted.txt, and on an accepted entry whose review-by date has passed (check_pip_audit.py).
#   tests/security/run_pip_audit.sh [ROOT]
# Network: this is one of the two checks allowed to use it. pip-audit asks PyPI's JSON API (https://pypi.org/pypi/
# <package>/<version>/json) for the advisories of each pinned package; that request names the package and the version
# and nothing else. Building the tools image downloads pip-audit's own pinned wheels from PyPI. Nothing else is
# contacted; results are written to a temporary folder outside the repository and removed.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "${1:-$HERE/../..}" && pwd) || exit 2
IMAGE=momus-security-pip-audit
FILES="brain/requirements.txt brain/requirements-dev.txt seeder/requirements.txt tests/browser/requirements.txt tests/security/requirements-bandit.txt tests/security/requirements-pip-audit.txt"
OUT=$(mktemp -d "${TMPDIR:-/tmp}/momus-pip-audit.XXXXXX")
trap 'rm -rf "$OUT"' EXIT
docker build -q --target pip-audit -t "$IMAGE" "$HERE" >/dev/null || { echo "FAIL pip-audit: the tools image did not build"; exit 2; }
fail=0
for f in $FILES; do
  [ -f "$ROOT/$f" ] || { echo "FAIL pip-audit: $f is missing"; fail=1; continue; }
  name=$(echo "$f" | tr '/' '_')
  # requirements-dev.txt includes requirements.txt with "-r", so the whole folder is mounted (read-only)
  docker run --rm --read-only --tmpfs /tmp:size=128m -v "$ROOT:/src:ro" -w "/src/$(dirname "$f")" "$IMAGE" \
    python3 -B -m pip_audit --progress-spinner off --cache-dir /tmp/cache --require-hashes --no-deps --disable-pip \
    -f json -r "$(basename "$f")" >"$OUT/$name.json" 2>"$OUT/$name.err"
  rc=$?
  # pip-audit exits 1 when it finds an advisory; anything else non-zero, or no JSON, is an error of the run itself
  if [ $rc -gt 1 ] || ! [ -s "$OUT/$name.json" ]; then echo "FAIL pip-audit on $f did not run (exit $rc): $(tail -3 "$OUT/$name.err")"; fail=1; fi
done
results=()
for j in "$OUT"/*.json; do [ -e "$j" ] && results+=("/out/$(basename "$j")"); done
# the checker runs as root in the plain Python image: the temporary folder is private to this user (mode 0700) and the
# tools image runs as nobody, who could not read it on a Linux engine
docker run --rm --network none --read-only -v "$ROOT:/src:ro" -v "$OUT:/out:ro" \
  python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50 python3 -B /src/tests/security/check_pip_audit.py \
  /src/tests/security/pip-audit-accepted.txt "$(date -u +%F)" "${results[@]}" || fail=1
if [ $fail -eq 0 ]; then echo "PASS pip-audit: no advisory that is not accepted"; else echo "FAIL pip-audit"; fi
exit $fail
