#!/usr/bin/env bash
# run_bandit.sh - Bandit (static analysis for Python) over the repository's Python code, in a throwaway container with
# no network, the tree mounted read-only. Fails on any finding at low severity or above (any confidence) that is not
# accepted, and on any accepted exception without a rule id and a reason (check_annotations.py).
#   tests/security/run_bandit.sh [ROOT]      # ROOT defaults to this repository; a scratch copy works the same way
# Accepted exceptions: "# nosec BXXX -- reason" on the line itself (docs/security-checks.md). The per-directory rules
# are in tests/security/bandit.yaml, each with its reason.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "${1:-$HERE/../..}" && pwd) || exit 2
IMAGE=momus-security-bandit
docker build -q --target bandit -t "$IMAGE" "$HERE" >/dev/null || { echo "FAIL bandit: the tools image did not build"; exit 2; }
fail=0
docker run --rm --network none --read-only -v "$ROOT:/src:ro" -w /src "$IMAGE" python3 -B tests/security/check_annotations.py /src || fail=1
# Two passes. The application code with every rule on (bandit.yaml), then the test code with the few rules that do
# not apply to tests switched off (bandit-tests.yaml, each with its reason). Both read every Python file under their
# paths; a new file is covered without editing this script.
cd "$ROOT" || exit 2
bandit(){ docker run --rm --network none --read-only --tmpfs /tmp:size=64m -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$ROOT:/src:ro" -w /src "$IMAGE" python3 -B -m bandit -q --severity-level low --confidence-level low "$@" \
  2> >(grep -v 'is not a test name or id, ignoring' >&2); }   # Bandit names each word of a reason it skips; only noise
CODE=(brain/app brain/tools brain/run.py scanner/*.py scanner/pipeline seeder demo)
TESTS=(brain/tests scanner/tests seeder/tests tests scanner/pipeline/test_*.py)
echo "== bandit: application code (every rule)"
bandit -c tests/security/bandit.yaml -x '*/tests/*,*/test_*.py' -r "${CODE[@]}" || fail=1
echo "== bandit: test code (bandit-tests.yaml)"
bandit -c tests/security/bandit-tests.yaml -r "${TESTS[@]}" || fail=1
if [ $fail -eq 0 ]; then echo "PASS bandit: no finding that is not accepted"; else echo "FAIL bandit"; fi
exit $fail
