#!/usr/bin/env bash
# run_shellcheck.sh - shellcheck on every shell script in the repository, from the pinned shellcheck image, with no
# network and the tree mounted read-only. The scripts are discovered, not listed: every tracked file named *.sh plus
# every tracked file whose first line starts a POSIX shell or bash (the scanner's test stand-ins in
# scanner/tests/shim/bin have no extension), so a new script is covered without editing this file. Outside a git
# checkout (a scratch copy) it walks the folder instead. Fails on any finding at any severity, and on any
# "# shellcheck disable=" directive without its reason on the line above (check_annotations.py).
#   tests/security/run_shellcheck.sh [ROOT]
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "${1:-$HERE/../..}" && pwd) || exit 2
IMAGE=koalaman/shellcheck:v0.11.0@sha256:61862eba1fcf09a484ebcc6feea46f1782532571a34ed51fedf90dd25f925a8d
cd "$ROOT" || exit 2
if git -C "$ROOT" rev-parse --show-toplevel >/dev/null 2>&1 && [ "$(git -C "$ROOT" rev-parse --show-toplevel)" = "$ROOT" ]; then
  candidates=$(git ls-files --cached --others --exclude-standard)
else
  candidates=$(find . -path ./.git -prune -o -type f -print | sed 's#^\./##')
fi
scripts=()
while IFS= read -r f; do
  [ -f "$f" ] || continue
  case "$f" in
    *.sh) scripts+=("$f") ;;
    *) head -n1 "$f" 2>/dev/null | grep -qE '^#![[:space:]]*[^[:space:]]*/(env[[:space:]]+)?(ba|da)?sh([[:space:]]|$)' && scripts+=("$f") ;;
  esac
done <<< "$candidates"
echo "shellcheck: ${#scripts[@]} scripts found"
[ "${#scripts[@]}" -gt 0 ] || { echo "FAIL shellcheck: no script found"; exit 1; }
fail=0
docker run --rm --network none -v "$ROOT:/src:ro" -w /src --entrypoint python3 \
  python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50 \
  -B tests/security/check_annotations.py /src || fail=1
# -x follows "source" lines; -S style reports every severity (style, info, warning, error)
docker run --rm --network none -v "$ROOT:/src:ro" -w /src "$IMAGE" -x -S style "${scripts[@]}" || fail=1
if [ $fail -eq 0 ]; then echo "PASS shellcheck: ${#scripts[@]} scripts, no finding that is not accepted"; else echo "FAIL shellcheck"; fi
exit $fail
