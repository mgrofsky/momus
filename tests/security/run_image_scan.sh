#!/usr/bin/env bash
# run_image_scan.sh - a vulnerability scan of the three runtime images (brain, seeder, scanner) with Grype, from its
# pinned image. Each image is built from this tree under its own tag (momus-imagescan-<name>, never the tags a running
# stack uses), saved to a temporary archive, and read by Grype from that file (no Docker socket is mounted).
#   tests/security/run_image_scan.sh [ROOT] [brain] [seeder] [scanner]     # default: all three
# Policy (docs/security-checks.md): the brain and the seeder fail on any HIGH or CRITICAL finding that has a fixed
# version and is not accepted. The scanner is Kali rolling with dozens of scan tools and always has findings: it
# fails only on a CRITICAL finding with a fixed version that is not accepted, and every finding is listed in the
# job summary. Accepted findings: tests/security/image-scan-accepted.txt (with a reason and a review-by date).
# Kali's /etc/os-release names a distribution Grype does not track, so Grype would match none of its Debian packages
# (and pass for the wrong reason). Kali rolling is built from Debian testing, so the scanner image is matched as
# Debian testing (KALI_AS, now Debian 14); move it when Debian's testing release changes. The checker fails if no
# Debian package of the scanner image was matched at all.
# Network: this is one of the two checks allowed to use it. Building the images downloads their base images and
# packages, as any build does. Grype downloads its vulnerability database from grype.anchore.io (the listing and the
# database archive, checked against the listed SHA-256); its update check for itself is switched off. Nothing about
# the images is sent anywhere: the matching happens in the container. Results go to a temporary folder outside the
# repository; in CI the summary is appended to the job summary.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "${1:-$HERE/../..}" && pwd) || exit 2
[ $# -gt 0 ] && shift
NAMES=("$@"); [ ${#NAMES[@]} -gt 0 ] || NAMES=(brain seeder scanner)
GRYPE=anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c
PY=python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50
KALI_AS=debian:14
OUT=$(mktemp -d "${TMPDIR:-/tmp}/momus-image-scan.XXXXXX")
trap 'rm -rf "$OUT"' EXIT
SUMMARY=${GITHUB_STEP_SUMMARY:-$OUT/summary.md}
fail=0
for name in "${NAMES[@]}"; do
  case "$name" in
    brain)   build=(-f "$ROOT/brain/Dockerfile" --target runtime "$ROOT"); sev=HIGH,CRITICAL; distro=() ;;
    seeder)  build=(-f "$ROOT/seeder/Dockerfile" "$ROOT"); sev=HIGH,CRITICAL; distro=() ;;
    scanner) build=("$ROOT/scanner"); sev=CRITICAL; distro=(--distro "$KALI_AS") ;;
    *) echo "FAIL unknown image: $name (brain, seeder or scanner)"; exit 2 ;;
  esac
  tag=momus-imagescan-$name
  echo "== $name: build"
  docker build -q -t "$tag" "${build[@]}" >"$OUT/$name.build" 2>&1 || { echo "FAIL $name: the image did not build: $(tail -5 "$OUT/$name.build")"; fail=1; continue; }
  docker save "$tag" -o "$OUT/$name.tar" || { echo "FAIL $name: could not save the image"; fail=1; continue; }
  echo "== $name: grype"
  # the database (about 2 GB unpacked) and Grype's unpacked image layers go to the temporary folder, downloaded once
  # per run of this script and removed with it
  mkdir -p "$OUT/db" "$OUT/tmp"
  docker run --rm --read-only -v "$OUT:/in" -e TMPDIR=/in/tmp -e GRYPE_CHECK_FOR_APP_UPDATE=false \
    -e GRYPE_DB_CACHE_DIR=/in/db -e GRYPE_DB_REQUIRE_UPDATE_CHECK=true "$GRYPE" \
    "docker-archive:/in/$name.tar" ${distro[@]+"${distro[@]}"} -o json --file "/in/$name.json" >"$OUT/$name.log" 2>&1
  rc=$?
  rm -f "$OUT/$name.tar"
  if [ $rc -ne 0 ] || ! [ -s "$OUT/$name.json" ]; then echo "FAIL $name: grype did not run (exit $rc): $(tail -5 "$OUT/$name.log")"; fail=1; continue; fi
  touch "$OUT/$name.md"
  docker run --rm --network none --read-only -v "$ROOT:/src:ro" -v "$OUT:/out" "$PY" python3 -B /src/tests/security/check_image_scan.py \
    "$name" "$sev" /src/tests/security/image-scan-accepted.txt "$(date -u +%F)" "/out/$name.json" "/out/$name.md" || fail=1
  cat "$OUT/$name.md" >>"$SUMMARY"
done
[ -n "${GITHUB_STEP_SUMMARY:-}" ] || echo "(the full list of findings was written to a temporary summary, removed on exit; set GITHUB_STEP_SUMMARY=/some/file to keep it)"
if [ $fail -eq 0 ]; then echo "PASS image scan (${NAMES[*]}): no finding over the bar that is not accepted"; else echo "FAIL image scan"; fi
exit $fail
