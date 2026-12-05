#!/usr/bin/env bash
# run_browser.sh - end-to-end test of the brain's pages in a real browser engine (Chromium, through Playwright), against
# the lab stack: scanner, demo target and brain on internal Docker networks, plus a test-only browser container
# (tests/browser/Dockerfile) that joins only the brain's internal network and opens http://brain:8080. Nothing is
# published on the host. The driver (tests/browser/browser_driver.py) clicks and types through the first account,
# the Scope page (a new domain's DNS proof record must appear without a reload), an inventory, the approval of the lab target it found, a full
# run (with the activity strip watched on Overview, Findings and Scope while it runs and when it ends), the assets, a
# finding's evidence, the analyst's Check connection on Settings (the lab's mock provider), the favicon links and
# files on the first-run page and signed in, and sign-out, then visits every page at desktop and narrow widths in light
# and dark, checking for script errors, failed requests, content-security-policy violations, sideways scrolling,
# the heading and the menu, and (on Assets, Scope and Runs) the design system: type scale, control sizes, sticky
# table headers, identifiers on one line, and text contrast. With MOMUS_NVD_LOOKUPS=1 in the lab brain it then drives
# vulnerability lookups: confirm, a watch and its run, the failed state (no route out), one answer filled from a
# recorded fixture by tests/e2e/nvd_seed.py, the watch and per-version pages, withdraw and confirm again, and sweeps
# those two pages. NVD's host name is pinned to the documentation address 192.0.2.1 in the browser override
# (compose.browser-e2e.yaml, extra_hosts), because Docker's resolver forwards unknown names from the host even on an
# internal network: without the pin, a Linux engine could send a real DNS question for services.nvd.nist.gov. Before
# the NVD pass the script checks, from inside the lab brain, that the name resolves to exactly 192.0.2.1 and that
# nothing answers there. Cleans up everything it created. Run it on its own (not at the same time as run_demo.sh
# or run_demo_ui.sh: all three use the lab range 10.89.47.0/24).
#   tests/e2e/run_browser.sh
#   MOMUS_BROWSER_SHOTS=/some/folder/outside/the/repo tests/e2e/run_browser.sh   # also save a PNG of each page
# check() takes the exit status of a [ ] test as an argument on purpose, as "$([ ... ]; echo $?)"; that $? is the
# test's own status, which is what shellcheck's SC2319 warns about
# shellcheck disable=SC2319
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2
ROOT=$PWD
PROJECT=momus-browser
SHOTS=${MOMUS_BROWSER_SHOTS:-}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/momus-e2e-browser.XXXXXX")
dc(){ docker compose -p "$PROJECT" -f "$ROOT/compose.yaml" -f "$ROOT/compose.lab.yaml" -f "$ROOT/tests/e2e/compose.browser-e2e.yaml" "$@"; }
PASS=0; FAIL=0
check(){ if [ "$2" -eq 0 ]; then PASS=$((PASS+1)); echo "PASS $1"; else FAIL=$((FAIL+1)); echo "FAIL $1${3:+  [$3]}"; fi; }
summary(){ echo "SUMMARY: $PASS passed, $FAIL failed"; }
cleanup(){ dc --profile dev down -v --remove-orphans >/dev/null 2>&1; rm -rf "$WORK"; }
trap cleanup EXIT
T0=$(date +%s)

echo "== 0. clean state"
if [ -n "$SHOTS" ]; then
  case "$SHOTS" in /*) ;; *) echo "MOMUS_BROWSER_SHOTS must be an absolute path"; exit 2;; esac
  mkdir -p "$SHOTS" || exit 2
  real=$(cd "$SHOTS" && pwd -P); rroot=$(cd "$ROOT" && pwd -P)
  case "$real/" in "$rroot"/*) echo "MOMUS_BROWSER_SHOTS must be outside the repository: $real"; exit 2;; esac
fi
cleanup; WORK=$(mktemp -d "${TMPDIR:-/tmp}/momus-e2e-browser.XXXXXX")

echo "== 1. build and start scanner, demo target, brain and the test browser (no browser bridge)"
t0=$(date +%s)
dc build scanner brain demo-target browser >"$WORK/build.log" 2>&1; rc=$?
check "1 images build (scanner, demo target, brain, test browser) in $(( $(date +%s) - t0 ))s" $rc "$(tail -5 "$WORK/build.log")"
[ $rc -eq 0 ] || { summary; exit 1; }
dc up -d scanner brain demo-target browser >"$WORK/up.log" 2>&1; check "1 the lab stack and the test browser start" $? "$(tail -5 "$WORK/up.log")"
BR=$PROJECT-brain-1; SC=$PROJECT-scanner-1; BW=$PROJECT-browser-1
for c in "$BR" "$SC" "$PROJECT-demo-target-1" "$BW"; do
  nets=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$c")
  bad=""; for n in $nets; do [ "$(docker network inspect -f '{{.Internal}}' "$n")" = true ] || bad="$bad $n"; done
  check "1 every network attached to $c is internal ($nets)" "$([ -n "$nets" ] && [ -z "$bad" ]; echo $?)" "not internal:$bad"
done
bwn=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$BW")
check "1 the test browser joins only the brain's lab network" "$([ "$bwn" = "${PROJECT}_brain_lab " ]; echo $?)" "$bwn"
check "1 the test browser does not use host networking" "$([ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$BW")" != host ]; echo $?)"
ports=$(docker ps --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Names}} {{.Ports}}' | grep -- '->')
check "1 no container of this test publishes a host port" "$([ -z "$ports" ]; echo $?)" "$ports"
check "1 the browser bridge is not running" "$(docker ps -q --filter "name=^${PROJECT}-ui-proxy-1$" | grep -q . && echo 1 || echo 0)"
probe=$(docker exec "$BW" python3 -B -c '
import socket
for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("example.com", 80)):
    try:
        socket.create_connection((host, port), timeout=5).close(); print("reached", host)
    except OSError:
        pass' 2>&1)
check "1 the test browser has no route off the machine (1.1.1.1, 8.8.8.8 and example.com unreachable)" "$([ -z "$probe" ]; echo $?)" "$probe"
TOKEN=""; for _ in $(seq 1 60); do TOKEN=$(docker logs "$BR" 2>&1 | sed -n 's/^  BOOTSTRAP TOKEN: //p' | tail -1); [ -n "$TOKEN" ] && break; sleep 1; done
check "1 the brain printed a one-time bootstrap token to its log" "$([ -n "$TOKEN" ]; echo $?)"
for _ in $(seq 1 30); do docker logs "$SC" 2>&1 | grep -q 'runner: started' && break; sleep 1; done
page=$(docker exec "$BW" python3 -B -c 'import urllib.request; r = urllib.request.urlopen("http://brain:8080/bootstrap", timeout=10); assert r.status == 200 and b"First run" in r.read(); print(r.status)' 2>&1); rc=$?
check "1 the test browser reaches the brain at http://brain:8080" "$rc" "$page"
[ "$rc" -eq 0 ] && [ -n "$TOKEN" ] || { summary; exit 1; }

echo "== 2-6. drive the brain in Chromium; then every page at two widths in two themes"
BOOTSTRAP_TOKEN="$TOKEN" docker exec -e BOOTSTRAP_TOKEN "$BW" python3 -B /src/tests/browser/browser_driver.py \
  --base http://brain:8080 ${SHOTS:+--shots /home/pwuser/shots} >"$WORK/driver.log" 2>&1; rc=$?

# vulnerability lookups (MOMUS_NVD_LOOKUPS=1 in compose.browser-e2e.yaml): confirm, define a watch, run it, see the
# lookup fail in words (no route out); then fill one answer from a recorded fixture through the app's own store
# functions (a test-harness step, tests/e2e/nvd_seed.py), and check the pages a person sees, then sweep them
nvdnet=$(docker exec "$BR" python3 -B -c '
import socket
addrs = sorted({a[4][0] for a in socket.getaddrinfo("services.nvd.nist.gov", 443, proto=socket.IPPROTO_TCP)})
print("resolves to", ",".join(addrs))
try:
    socket.create_connection(("services.nvd.nist.gov", 443), timeout=5).close(); print("reached")
except OSError:
    pass' 2>&1)
check "nvd the lab brain resolves services.nvd.nist.gov to exactly 192.0.2.1 (pinned, no DNS question) and cannot reach it" \
  "$([ "$nvdnet" = "resolves to 192.0.2.1" ]; echo $?)" "$nvdnet"
docker exec "$BW" python3 -B /src/tests/browser/browser_driver.py --base http://brain:8080 --nvd confirm \
  >>"$WORK/driver.log" 2>&1 || rc=1
seed=$(docker exec -i "$BR" python3 -B -c "$(cat "$ROOT/tests/e2e/nvd_seed.py")" php 8.2.20 \
  < "$ROOT/brain/tests/nvd_recorded/php_8110.json" 2>&1); src=$?
check "nvd one answered lookup is filled for php 8.2.20 from a recorded fixture ($seed)" $src "$seed"
docker exec "$BW" python3 -B /src/tests/browser/browser_driver.py --base http://brain:8080 --nvd seeded \
  ${SHOTS:+--shots /home/pwuser/shots} >>"$WORK/driver.log" 2>&1 || rc=1
# the brain's own lines about the template index, check outcomes and its scheduler, for the record of this run
docker logs "$BR" 2>&1 | grep -E '^(checks|scheduler|nvd|feeds): ' | tail -40 | sed 's/^/brain log: /' >>"$WORK/driver.log"
cat "$WORK/driver.log"
PASS=$((PASS + $(grep -c '^PASS' "$WORK/driver.log"))); FAIL=$((FAIL + $(grep -c '^FAIL' "$WORK/driver.log")))
if [ $rc -ne 0 ] && ! grep -q '^FAIL' "$WORK/driver.log"; then FAIL=$((FAIL+1)); echo "FAIL browser_driver.py exited $rc"; fi

if [ -n "$SHOTS" ]; then
  echo "== 7. screenshots"
  docker cp "$BW:/home/pwuser/shots/." "$SHOTS/" >"$WORK/cp.log" 2>&1
  want=$(grep -cE '^(PASS|FAIL) sweep .*: the document does not scroll horizontally' "$WORK/driver.log")
  n=0
  # the file names are built from the sweep lines' page, width and theme words, which hold no space
  # shellcheck disable=SC2013
  for f in $(sed -nE 's/^(PASS|FAIL) sweep ([^ ]+) ([^ ]+) ([^ :]+): the document does not scroll.*/\2-\3-\4.png/p' "$WORK/driver.log"); do
    [ -s "$SHOTS/$f" ] && n=$((n+1)); done
  check "7 a full-page screenshot of each page in the sweep is saved to MOMUS_BROWSER_SHOTS ($n of $want)" \
    "$([ "$want" -gt 0 ] && [ "$n" -eq "$want" ]; echo $?)" "$(cat "$WORK/cp.log")"
fi

echo "== 8. tear down"
cleanup; trap - EXIT
left=$(docker ps -a --format '{{.Names}}' | grep -E "^${PROJECT}-"; docker volume ls -q | grep -E "^${PROJECT}_"; docker network ls --format '{{.Name}}' | grep -E "^${PROJECT}_")
check "8 no container, volume or network from this test is left" "$([ -z "$left" ]; echo $?)" "$left"
echo "elapsed: $(( $(date +%s) - T0 ))s"
summary
[ "$FAIL" -eq 0 ]
