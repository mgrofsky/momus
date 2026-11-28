#!/usr/bin/env bash
# run_hadolint.sh - hadolint (a Dockerfile linter) on every Dockerfile in the repository, from the pinned hadolint image,
# with no network. The Dockerfiles are discovered (every tracked file named Dockerfile or *.Dockerfile; outside a git
# checkout, the same names found by walking the folder). Configuration: .hadolint.yaml at the root, where every
# ignored rule carries its reason; an inline "# hadolint ignore=" needs its reason on the line above
# (check_annotations.py). Fails on any finding at style level or above.
#   tests/security/run_hadolint.sh [ROOT]
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "${1:-$HERE/../..}" && pwd) || exit 2
IMAGE=hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d
cd "$ROOT" || exit 2
if git -C "$ROOT" rev-parse --show-toplevel >/dev/null 2>&1 && [ "$(git -C "$ROOT" rev-parse --show-toplevel)" = "$ROOT" ]; then
  candidates=$(git ls-files --cached --others --exclude-standard)
else
  candidates=$(find . -path ./.git -prune -o -type f -print | sed 's#^\./##')
fi
files=()
while IFS= read -r f; do
  [ -f "$f" ] || continue
  case "$(basename "$f")" in Dockerfile|*.Dockerfile) files+=("$f") ;; esac
done <<< "$candidates"
echo "hadolint: ${#files[@]} Dockerfiles found"
[ "${#files[@]}" -gt 0 ] || { echo "FAIL hadolint: no Dockerfile found"; exit 1; }
fail=0
docker run --rm --network none -v "$ROOT:/src:ro" -w /src --entrypoint python3 \
  python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50 \
  -B tests/security/check_annotations.py /src || fail=1
docker run --rm --network none -v "$ROOT:/src:ro" -w /src "$IMAGE" hadolint --config /src/.hadolint.yaml \
  --failure-threshold style "${files[@]}" || fail=1
if [ $fail -eq 0 ]; then echo "PASS hadolint: ${#files[@]} Dockerfiles, no finding that is not accepted"; else echo "FAIL hadolint"; fi
exit $fail
