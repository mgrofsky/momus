#!/usr/bin/env bash
# run_zap.sh - the ZAP baseline scan (passive only: a spider and the passive rules, no attack) of the lab brain, twice:
# signed out, then signed in. The lab stack is started the way tests/e2e/run_browser.sh starts it (its own Compose
# project, internal networks only), with only the brain and a ZAP container (tests/security/compose.zap.yaml) that
# joins only the brain's internal network and scans http://brain:8080. Nothing is published on the host.
#   tests/security/run_zap.sh
# Fails when either scan reports an alert at WARN or above that tests/security/zap-accepted.tsv does not accept
# (zap-baseline.py exits 1 on FAIL, 2 on WARN, 3 on an error: all three fail this check; -I is never used).
#
# No route off the machine: both containers are on internal networks only, their resolver is a dead address on that
# network (no outside name resolves), and the script proves it from inside each before scanning. ZAP is started with
# -silent ("does not make any unsolicited requests, including check for updates"), which also stops zap-baseline.py
# from asking for add-on updates and installs; only the rules shipped in the pinned image run.
# Signed in: the first account is created with the bootstrap token (zap_session.py), and ZAP sends that session
# cookie on every request through its own environment variables ZAP_AUTH_HEADER and ZAP_AUTH_HEADER_VALUE
# (HttpSenderAuthHeaderListener in the ZAP jar). ZAP_AUTH_HEADER_SITE is left unset (every request gets the header):
# ZAP can reach nothing but the brain. The spider does not submit POST forms
# (spider.postform=false), so it cannot sign out or change anything. The script checks that pages only a signed-in
# person can open were reached, that the session still works after the scan, and that the audit log holds only the
# bootstrap entry (every change the brain makes is audited, so the scans changed nothing).
# Run it on its own (not at the same time as the end-to-end scripts). Cleans up everything it created.
# check() takes the exit status of a [ ] test as an argument on purpose, as "$([ ... ]; echo $?)"; that $? is the
# test's own status, which is what shellcheck's SC2319 warns about
# shellcheck disable=SC2319
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2
ROOT=$PWD
PROJECT=momus-zap
WORK=$(mktemp -d "${TMPDIR:-/tmp}/momus-zap.XXXXXX")
dc(){ docker compose -p "$PROJECT" -f "$ROOT/compose.yaml" -f "$ROOT/compose.lab.yaml" -f "$ROOT/tests/security/compose.zap.yaml" "$@"; }
PASS=0; FAIL=0
check(){ if [ "$2" -eq 0 ]; then PASS=$((PASS+1)); echo "PASS $1"; else FAIL=$((FAIL+1)); echo "FAIL $1${3:+  [$3]}"; fi; }
summary(){ echo "SUMMARY: $PASS passed, $FAIL failed"; }
cleanup(){ dc --profile dev down -v --remove-orphans >/dev/null 2>&1; rm -rf "$WORK"; }
trap cleanup EXIT
T0=$(date +%s)
cleanup; WORK=$(mktemp -d "${TMPDIR:-/tmp}/momus-zap.XXXXXX")

echo "== 1. build and start the lab brain and ZAP"
dc build brain >"$WORK/build.log" 2>&1; rc=$?
check "1 the brain image builds" $rc "$(tail -5 "$WORK/build.log")"
[ $rc -eq 0 ] || { summary; exit 1; }
dc up -d brain zap >"$WORK/up.log" 2>&1; check "1 the lab brain and ZAP start" $? "$(tail -5 "$WORK/up.log")"
BR=$PROJECT-brain-1; ZP=$PROJECT-zap-1
for c in "$BR" "$ZP"; do
  nets=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$c")
  bad=""; for n in $nets; do [ "$(docker network inspect -f '{{.Internal}}' "$n")" = true ] || bad="$bad $n"; done
  check "1 every network attached to $c is internal ($nets)" "$([ -n "$nets" ] && [ -z "$bad" ]; echo $?)" "not internal:$bad"
done
zn=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$ZP")
check "1 ZAP joins only the brain's lab network" "$([ "$zn" = "${PROJECT}_brain_lab " ]; echo $?)" "$zn"
running=$(docker ps --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Names}}' | sort | tr '\n' ' ')
check "1 only the brain and ZAP run in this project" "$([ "$running" = "$BR $ZP " ]; echo $?)" "$running"
ports=$(docker ps --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Names}} {{.Ports}}' | grep -- '->')
check "1 no container of this test publishes a host port" "$([ -z "$ports" ]; echo $?)" "$ports"
PROBE='
import socket
for name in ("example.com", "services.nvd.nist.gov", "www.zaproxy.org"):
    try:
        socket.getaddrinfo(name, 443); print("resolved", name)
    except OSError:
        pass
for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443)):
    try:
        socket.create_connection((host, port), timeout=5).close(); print("reached", host)
    except OSError:
        pass'
for c in "$ZP" "$BR"; do
  probe=$(docker exec "$c" python3 -B -c "$PROBE" 2>&1)
  check "1 $c resolves no outside name and has no route off the machine" "$([ -z "$probe" ]; echo $?)" "$probe"
done
TOKEN=""; for _ in $(seq 1 60); do TOKEN=$(docker logs "$BR" 2>&1 | sed -n 's/^  BOOTSTRAP TOKEN: //p' | tail -1); [ -n "$TOKEN" ] && break; sleep 1; done
check "1 the brain printed a one-time bootstrap token to its log" "$([ -n "$TOKEN" ]; echo $?)"
page=$(docker exec "$ZP" python3 -B -c 'import urllib.request; r = urllib.request.urlopen("http://brain:8080/login", timeout=10); print(r.status)' 2>&1)
check "1 ZAP reaches the brain at http://brain:8080" "$([ "$page" = 200 ]; echo $?)" "$page"
[ "$page" = 200 ] && [ -n "$TOKEN" ] || { summary; exit 1; }

docker exec "$ZP" mkdir -p /zap/wrk && docker cp "$ROOT/tests/security/zap-accepted.tsv" "$ZP:/zap/wrk/rules.tsv" >/dev/null \
  && docker cp "$ROOT/tests/security/zap_hook.py" "$ZP:/zap/wrk/hook.py" >/dev/null
check "1 the accepted-alerts file and the hook are in the ZAP container" $?
# -silent: no unsolicited request (no update check, no add-on download); the spider never submits a POST form
ZOPTS="-silent -config spider.postform=false"
scan(){ # scan NAME TARGET [docker exec options]
  local name=$1 target=$2; shift 2
  # each scan gets its own ZAP home folder: a second ZAP refuses to start in a home the first one locked
  docker exec "$@" "$ZP" zap-baseline.py -t "$target" -c rules.tsv -z "$ZOPTS -dir /home/zap/zap-home-$name" --hook /zap/wrk/hook.py \
    -m 2 -T 5 \
    -J "$name.json" -r "$name.html" >"$WORK/$name.log" 2>&1
  local rc=$?
  docker exec "$ZP" sh -c "mv /zap/wrk/urls.txt /zap/wrk/$name-urls.txt" 2>/dev/null
  return $rc
}
result(){ grep -E '^(WARN-NEW|FAIL-NEW|IGNORE|WARN|FAIL)' "$WORK/$1.log" | sed 's/^/    /'; grep -E 'FAIL-NEW:' "$WORK/$1.log" | tail -1; }

echo "== 2. baseline scan, signed out"
scan unauth http://brain:8080/; rc=$?
result unauth
check "2 signed out: no alert at WARN or above that is not accepted (zap-baseline.py exit $rc)" "$rc" "$(tail -3 "$WORK/unauth.log")"

echo "== 3. baseline scan, signed in"
COOKIE=$(docker exec -i -e BOOTSTRAP_TOKEN="$TOKEN" "$ZP" python3 -B - <"$ROOT/tests/security/zap_session.py" 2>"$WORK/session.err")
check "3 the first account is created and signed in" "$(printf '%s' "$COOKIE" | grep -qE '^momus_session=[A-Za-z0-9_.-]+$'; echo $?)" "$(cat "$WORK/session.err")"
scan auth http://brain:8080/ -e ZAP_AUTH_HEADER=Cookie -e ZAP_AUTH_HEADER_VALUE="$COOKIE"; rc=$?
result auth
check "3 signed in: no alert at WARN or above that is not accepted (zap-baseline.py exit $rc)" "$rc" "$(tail -3 "$WORK/auth.log")"
docker cp "$ZP:/zap/wrk/." "$WORK/zap/" >/dev/null 2>&1
signed_in_only="/settings /findings /assets /runs /audit"
missing=""; for p in $signed_in_only; do grep -qE "^http://brain:8080${p}([?#/]|$)" "$WORK/zap/auth-urls.txt" 2>/dev/null || missing="$missing $p"; done
check "3 the signed-in scan reached pages only a signed-in person can open ($signed_in_only)" "$([ -z "$missing" ]; echo $?)" "not reached:$missing"
me=$(docker exec -e COOKIE="$COOKIE" "$ZP" python3 -B -c '
import os, urllib.request
r = urllib.request.urlopen(urllib.request.Request("http://brain:8080/api/v1/me", headers={"Cookie": os.environ["COOKIE"]}), timeout=10)
print(r.status)' 2>&1)
check "3 the session still works after the scan (the spider did not sign out)" "$([ "$me" = 200 ]; echo $?)" "$me"
audit=$(docker exec -e COOKIE="$COOKIE" "$ZP" python3 -B -c '
import json, os, urllib.request
r = urllib.request.urlopen(urllib.request.Request("http://brain:8080/api/v1/audit", headers={"Cookie": os.environ["COOKIE"]}), timeout=10)
print(" ".join(sorted(e["action"] for e in json.load(r)["entries"])))' 2>&1)
check "3 the scans changed nothing: the audit log holds only the bootstrap entry ($audit)" "$([ "$audit" = bootstrap ]; echo $?)" "$audit"

echo "== 4. alerts (both scans), from the JSON reports"
python3 -B - "$WORK/zap/unauth.json" "$WORK/zap/auth.json" <<'PY'
import json, sys
for path in sys.argv[1:]:
    try:
        d = json.load(open(path))
    except (OSError, ValueError) as e:
        print(f"    {path}: no report ({e})"); continue
    for site in d.get("site", []):
        for a in site.get("alerts", []):
            print(f"    {path.rsplit('/', 1)[-1]}: {a.get('pluginid')} {a.get('riskdesc')} {a.get('name')} ({a.get('count')} URL(s))")
            for i in a.get("instances", [])[:5]:
                print(f"        {i.get('method')} {i.get('uri')} {i.get('param') or ''}")
PY

echo "== 5. tear down"
cleanup; trap - EXIT
left=$(docker ps -a --format '{{.Names}}' | grep -E "^${PROJECT}-"; docker volume ls -q | grep -E "^${PROJECT}_"; docker network ls --format '{{.Name}}' | grep -E "^${PROJECT}_")
check "5 no container, volume or network from this test is left" "$([ -z "$left" ]; echo $?)" "$left"
echo "elapsed: $(( $(date +%s) - T0 ))s"
summary
[ "$FAIL" -eq 0 ]
