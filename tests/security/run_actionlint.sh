#!/usr/bin/env bash
# run_actionlint.sh - actionlint on the GitHub Actions workflow files (.github/workflows/*.yml), from the pinned
# actionlint image, with no network and the tree mounted read-only. actionlint checks the workflow syntax, expressions,
# action inputs and job references, and runs the shellcheck bundled in its image on each "run:" block.
#   tests/security/run_actionlint.sh [ROOT]
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "${1:-$HERE/../..}" && pwd) || exit 2
IMAGE=rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667
cd "$ROOT" || exit 2
files=(); for f in .github/workflows/*.yml .github/workflows/*.yaml; do [ -f "$f" ] && files+=("$f"); done
[ ${#files[@]} -gt 0 ] || { echo "FAIL actionlint: no workflow file found"; exit 1; }
# the files are named explicitly, so a copy of the tree without .git works too
if docker run --rm --network none -v "$ROOT:/repo:ro" -w /repo "$IMAGE" -no-color "${files[@]}"; then
  echo "PASS actionlint: no finding"; exit 0
fi
echo "FAIL actionlint"; exit 1
