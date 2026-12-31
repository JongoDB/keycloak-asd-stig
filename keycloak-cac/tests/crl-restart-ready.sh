#!/usr/bin/env bash
# A restarted container never reports healthy without its CRLs, and with CAC_CRL_CACHE_DIR it has them from the start.
# Hardened online deployment as on the single-VM host: PostgreSQL, user 1000:1000, read-only root, tmpfs data, a cache
# volume, CRLs from a slow mirror sidecar standing in for crl.disa.mil.
#   1. first start, empty cache: health is never "ready" while an expected CRL is missing; the cache fills;
#   2. restart with the CRL source DOWN: the CRLs come from the cache before Keycloak starts - every expected CRL is
#      installed at the first health check that passes, no STIG-CRL-MISSING is logged, and a card still signs in;
#   2b. restart with a SLOW source (every refresh takes minutes): ready as soon as the cache installed every expected
#      CRL and the realm is applied - not after the first refresh, which still runs (and completes) afterwards;
#   2c. the same with CAC_APPLY=false (a new container on the same database): nothing re-rendered the realm's CRL list,
#      so readiness still waits for the first refresh (and its sync-crl-list) - no shortcut;
#   3. restart with an EMPTY cache and the source down: never healthy, health names the missing CRLs; once the source is
#      back the retry (CAC_CRL_RETRY_SECONDS) installs them and it becomes healthy;
#   4. one CRL PERMANENTLY unavailable: not ready during CAC_CRL_READY_GRACE (naming it), then ready DEGRADED (still
#      naming it) - an outage of one CRL does not take every sign-in down - while a card whose issuer's CRL is missing
#      is still refused (fail closed). The missing DoD CRL has no lab card, so the card half uses the lab CA's CRL.
#   keycloak-cac/tests/crl-restart-ready.sh <image> [dir with the DoD CRLs]   (default: download them from crl.disa.mil)
set -euo pipefail
. "$(dirname "$0")/lib/log-filter.sh"        # filter_log_lines: printed container log lines name no credential
# Readiness came before the first refresh completed, judged by the ORDER of the two log lines (stdin: the
# container's log since the restart) -- not by counting refreshes after the readiness poll returns, which a
# slow FIPS start on a loaded runner can outlast: "ready without waiting for the first refresh"
# must appear, and before the first "CRLs refreshed:" line if there is one.
ready_before_refresh() {
  awk '/ready without waiting for the first refresh/ && !r { r = NR } /CRLs refreshed:/ && !c { c = NR }
       END { exit (r && (!c || r < c)) ? 0 : 1 }'
}
# Which of the CRLs the source serves are stale - the rule cac-pki.sh's crl_expired applies when the cache is installed
# (nextUpdate <= now, or none or unreadable): stdin "<name><TAB><nextUpdate as epoch seconds, or empty>" per line,
# $1 = now (epoch seconds); prints the stale names, space-separated (nothing: every CRL is current). Any stale one
# means the restarted container waits for the first refresh by design, so step 2b checks that branch instead.
stale_crls() {
  awk -F '\t' -v now="$1" '{ if ($2 !~ /^[0-9]+$/ || $2 + 0 <= now + 0) out = out (out == "" ? "" : " ") $1 } END { print out }'
}
if [ "${1:-}" = "--self-test" ]; then   # the order rule and the stale-CRL selector on their own, no Docker
  printf 'start\nready without waiting for the first refresh\nCRLs refreshed: 19 ok, 0 failed\n' | ready_before_refresh || { echo "FAIL self-test: ready then refresh"; exit 1; }
  printf 'start\nready without waiting for the first refresh\n' | ready_before_refresh || { echo "FAIL self-test: ready, no refresh yet"; exit 1; }
  ! printf 'start\nCRLs refreshed: 19 ok, 0 failed\nready without waiting for the first refresh\n' | ready_before_refresh || { echo "FAIL self-test: refresh then ready"; exit 1; }
  ! printf 'start\nCRLs refreshed: 19 ok, 0 failed\n' | ready_before_refresh || { echo "FAIL self-test: no shortcut line"; exit 1; }
  f=0
  st() { if [ "$2" = "$3" ]; then echo "PASS self-test: $1"; else f=$((f + 1)); echo "FAIL self-test: $1 (got '$2', want '$3')"; fi; }
  st "every nextUpdate in the future: no stale CRL" "$(printf 'A.crl\t2000\nB.crl\t3000\n' | stale_crls 1000)" ""
  st "one nextUpdate past: stale, naming it" "$(printf 'A.crl\t2000\nB.crl\t500\n' | stale_crls 1000)" "B.crl"
  st "nextUpdate equal to now is stale (cac-pki.sh crl_expired: -le)" "$(printf 'A.crl\t1000\n' | stale_crls 1000)" "A.crl"
  st "no or an unreadable nextUpdate is stale (fail closed, as crl_expired)" "$(printf 'A.crl\t\nB.crl\tx\n' | stale_crls 1000)" "A.crl B.crl"
  st "a nextUpdate with trailing text (2000x) is unreadable, so stale" "$(printf 'A.crl\t2000x\n' | stale_crls 1000)" "A.crl"
  [ "$f" = 0 ] || { echo "FAIL self-test: $f of 5 stale-CRL cases"; exit 1; }
  echo "PASS self-test: 9/9"; exit 0
fi
IMG="${1:?image}"; SRC="${2:-}"; ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; PORT="${CRL_RESTART_PORT:-18474}"
GRACE=180; T="$(mktemp -d)"; N="kcc-crlrst-$$"; NET="$N-net"; VOL="$N-cache"
cleanup() { docker rm -f "$N" "$N-db" "$N-mirror" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true
            docker volume rm "$VOL" >/dev/null 2>&1 || true; rm -rf "$T"; }
trap cleanup EXIT
mkdir -p "$T/mirror" "$T/cards"
docker run --rm --entrypoint bash "$IMG" -c 'mkdir -p /tmp/a /tmp/o && cp /opt/keycloak-cac/pki/anchors/*.pem /tmp/a/ &&
  /opt/keycloak-cac/bin/cac-pki.sh narrow /tmp/a >/dev/null 2>&1 && /opt/keycloak-cac/bin/cac-pki.sh compile /tmp/a /tmp/o >/dev/null 2>&1 && cat /tmp/o/crl-names.txt' > "$T/names.txt" 2> "$T/names.err" \
  || { filter_log_lines < "$T/names.err"; echo "FAIL listing the CRLs the image will ask for"; exit 1; }
if [ -n "$SRC" ]; then cp "$SRC"/*.crl "$T/mirror/"
else
  # SKIP prints $n unfiltered: a CRL file name from $T/names.txt, which the image's cac-pki.sh compile wrote above from its
  # own baked trust anchors (a name such as DODIDCA_70.crl, not log text)
  while read -r n; do curl -fsS --retry 2 -m 180 -o "$T/mirror/$n" "http://crl.disa.mil/crl/$n" || { echo "SKIP crl.disa.mil not reachable ($n); pass a CRL directory instead"; exit 0; }; done < "$T/names.txt"
fi
chmod -R a+rX "$T/mirror"; EXPECTED=$(wc -l < "$T/names.txt" | tr -d " ")
docker network create "$NET" >/dev/null
docker volume create "$VOL" >/dev/null
docker run --rm --user 0 -v "$VOL:/c" --entrypoint bash "$IMG" -c 'chown 1000:1000 /c && chmod 0750 /c' 2>&1 | filter_log_lines
docker run -d --name "$N-db" --network "$NET" -e POSTGRES_DB=keycloak -e POSTGRES_USER=keycloak -e POSTGRES_PASSWORD=crl-restart-db-password docker.io/library/postgres:17 >/dev/null
mirror() { # start the slow mirror (${1:-2} s per file); ${2}: a CRL whose requests wait while the mirror holds .hold
  docker rm -f "$N-mirror" >/dev/null 2>&1 || true
  docker run -d --name "$N-mirror" --network "$NET" -v "$T/mirror:/srv:ro" --entrypoint python3 docker.io/library/python:3.12-slim -c '
import http.server, os, sys, time
DELAY, HOLD = float(sys.argv[1]), sys.argv[2]
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(s, *a, **k): super().__init__(*a, directory="/srv", **k)
    def do_GET(s):
        time.sleep(DELAY)
        while HOLD and s.path == "/" + HOLD and os.path.exists("/srv/.hold"): time.sleep(0.5)
        super().do_GET()
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()' "${1:-2}" "${2:-}" >/dev/null
}
mirror
for i in $(seq 1 30); do docker exec "$N-db" pg_isready -U keycloak >/dev/null 2>&1 && break; sleep 2; done
run_kc() { # [extra docker run args]
docker run -d --name "$N" --network "$NET" --user 1000:1000 --read-only --tmpfs /tmp \
  --tmpfs /opt/keycloak/data:uid=1000,gid=1000,mode=0750 --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$VOL:/crl-cache" -e CAC_CRL_CACHE_DIR=/crl-cache -e CAC_CRL_RETRY_SECONDS=10 -e CAC_CRL_READY_GRACE=$GRACE \
  -p "127.0.0.1:$PORT:8443" -e CAC_LAB_MODE=true -e CAC_LAB_TRUST_DOD=true -e CAC_AUTH_MODE=cac_or_mfa \
  -e CRL_MODE=online -e CRL_BASE="http://$N-mirror:8080" -e CAC_OCSP=false \
  -e KC_DB_URL="jdbc:postgresql://$N-db/keycloak" -e KC_DB_USERNAME=keycloak -e KC_DB_PASSWORD=crl-restart-db-password \
  -e CAC_PUBLIC_URL="https://localhost:$PORT" -e KC_BOOTSTRAP_ADMIN_USERNAME=bootstrap \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD=crl-restart-bootstrap-pw "$@" "$IMG" >/dev/null
}
run_kc

# (no `producer | grep -q` on big output: with pipefail, grep -q exiting first makes the producer's SIGPIPE a failure)
res=(); check() { res+=("$2"); printf '%s %-96s %s\n' "$([ "$2" = 1 ] && echo PASS || echo FAIL)" "$1" "${3:-}"; }
# One exec per sample: health first, then the CRLs present. CRLs are only ever added during these phases, so "ready"
# followed by a count below EXPECTED means the container reported ready while a CRL was missing.
sample() {
  docker exec "$N" bash -c 'h=$(/opt/keycloak-cac/bin/cac-entrypoint.sh health 2>&1); r=$?; c=0
    while read -r n; do [ -s /opt/keycloak/data/cac/crl/$n ] && c=$((c+1)); done < /opt/keycloak/data/cac/crl-names.txt 2>/dev/null
    echo "$r $c $h"' 2>/dev/null || echo "9 0 not running"
}
# watch <seconds>: poll until ready; sets READY_AT (count at the first ready sample, or empty), BAD (ready + missing), LAST
watch() {
  READY_AT=""; BAD=0; LAST=""
  for i in $(seq 1 "$1"); do
    s=$(sample); LAST="$s"; r=${s%% *}; rest=${s#* }; c=${rest%% *}
    if [ "$r" = 0 ]; then READY_AT=$c; [ "$c" -ge "$EXPECTED" ] || BAD=1; return 0; fi
    docker inspect -f '{{.State.Running}}' "$N" 2>/dev/null | grep -q true || { sleep 2; continue; }
    sleep 2
  done
}

# the lab PKI is regenerated on every start: fetch its cards, then "<valid signs in 1|0> <revoked refused 1|0>"
try_cards() {
  local f
  for f in ca/root.crt users/doe.john.crt users/doe.john.key users/revoked.crt users/revoked.key; do
    docker exec "$N" cat "/opt/keycloak/data/cac/lab/$f" > "$T/cards/$(basename "$f")"; done
  python3 - "$ROOT/keycloak-asd-stig/scripts" "$T/cards" "$PORT" <<'PY'
import argparse, sys
sys.path.insert(0, sys.argv[1]); import e2e_check as E
C, PORT = sys.argv[2], sys.argv[3]
BASE = "https://localhost:%s" % PORT; RED = BASE + "/realms/dod-cac/account/"
fl = E.Flow(argparse.Namespace(url=BASE, realm="dod-cac", client="account-console", redirect=RED, admin_url=None, client_secret=None, cacert=C + "/root.crt"))
def signs_in(u):
    b, final, seen, banner, ver = E.cac_login(fl, "%s/%s.crt" % (C, u), "%s/%s.key" % (C, u)); return bool(final and "code=" in final)
print("%d %d" % (signs_in("doe.john"), not signs_in("revoked")))
PY
}

# 1. first start, empty cache
watch 300
check "first start: healthy" "$([ -n "$READY_AT" ] && echo 1 || echo 0)" "$(printf '%s\n' "$LAST" | filter_then_cut 120)"
check "first start: never ready while a CRL was missing ($EXPECTED expected)" "$([ -n "$READY_AT" ] && [ $BAD = 0 ] && echo 1 || echo 0)" "ready with ${READY_AT:-?}"
held=$(docker run --rm -v "$VOL:/c:ro" --entrypoint bash "$IMG" -c 'ls /c/*.crl 2>/dev/null | wc -l' 2> "$T/held.err" | tr -d ' ') \
  || { filter_log_lines < "$T/held.err"; echo "FAIL counting the CRLs in the cache"; exit 1; }
check "first start: the cache holds every expected CRL" "$([ "${held:-0}" -eq "$EXPECTED" ] && echo 1 || echo 0)" "$held of $EXPECTED"

# 2. restart with the CRL source down: CRLs from the cache, before Keycloak starts
docker rm -f "$N-mirror" >/dev/null
# counted over the whole log, not with --since: Docker Desktop's VM clock can lag the host's
M0=$(docker logs "$N" 2>&1 | grep -c STIG-CRL-MISSING || true); docker restart "$N" >/dev/null
watch 300
check "restart, source down: healthy" "$([ -n "$READY_AT" ] && echo 1 || echo 0)" "$(printf '%s\n' "$LAST" | filter_then_cut 120)"
check "restart, source down: every expected CRL installed when first ready" "$([ -n "$READY_AT" ] && [ $BAD = 0 ] && echo 1 || echo 0)" "ready with ${READY_AT:-?}"
L=$(docker logs "$N" 2>&1)
check "restart: the cache was installed before Keycloak started (0 missing)" "$(grep -qF ": 0 of $EXPECTED expected still missing after installing the cache" <<<"$L" && echo 1 || echo 0)"
sleep 40; M1=$(docker logs "$N" 2>&1 | grep -c STIG-CRL-MISSING || true)
check "restart: no STIG-CRL-MISSING (the start-up window does not open)" "$([ "$M1" -eq "$M0" ] && echo 1 || echo 0)" "$((M1 - M0)) new lines"
cards=$(try_cards)
check "restart: a valid card signs in" "${cards%% *}"
check "restart: a revoked card is refused" "${cards##* }"

# 2b. a slow source (8 s per file, ~19 x 8 s per refresh): ready from the cache, before the first refresh completes
mirror 8
R0=$(docker logs "$N" 2>&1 | grep -c "CRLs refreshed:" || true); B=$(docker logs "$N" 2>&1 | wc -l | tr -d ' ')
docker restart "$N" >/dev/null; S0=$(date +%s); K=${#res[@]}
# which of the source's CRLs are past their nextUpdate as the container starts (by the image's own openssl and date):
# any one, and the container waits for the first refresh by design (cac-entrypoint.sh), so that is the branch checked
STALE=$(docker run --rm -v "$T/mirror:/m:ro" --entrypoint bash "$IMG" -c 'for f in /m/*.crl; do
    nu=$( (openssl crl -inform DER -in "$f" -noout -nextupdate || openssl crl -in "$f" -noout -nextupdate) 2>/dev/null | sed -n "s/^nextUpdate=//p")
    e=""; [ -z "$nu" ] || e=$(date -d "$nu" +%s 2>/dev/null || true); printf "%s\t%s\n" "${f##*/}" "$e"; done' 2> "$T/stale.err" | stale_crls "$S0") \
  || { filter_log_lines < "$T/stale.err"; echo "FAIL listing the source's CRLs past nextUpdate"; exit 1; }
watch 300; S1=$(date +%s); R1=$(docker logs "$N" 2>&1 | grep -c "CRLs refreshed:" || true)
check "slow source: healthy, every expected CRL installed when first ready" "$([ -n "$READY_AT" ] && [ $BAD = 0 ] && echo 1 || echo 0)" "after $((S1 - S0))s: $(printf '%s\n' "$LAST" | filter_then_cut 100)"
if [ -z "$STALE" ]; then
  echo "slow source: every CRL from the source is current: checking the shortcut (ready before the first refresh)"
  check "slow source: ready BEFORE the first refresh completed (it does not gate readiness)" \
    "$([ -n "$READY_AT" ] && docker logs --since "$S0" "$N" 2>&1 | ready_before_refresh && echo 1 || echo 0)" "refreshes logged before/at ready: $R0/$R1"
  for i in $(seq 1 150); do R2=$(docker logs "$N" 2>&1 | grep -c "CRLs refreshed:" || true); [ "$R2" -gt "$R1" ] && break; sleep 2; done
  check "slow source: ... and that refresh still completes after ready (0 failed)" \
    "$([ "$R2" -gt "$R1" ] && grep "CRLs refreshed:" <<<"$(docker logs "$N" 2>&1)" | tail -1 | grep -q " 0 failed" && echo 1 || echo 0)" "$(docker logs "$N" 2>&1 | grep "CRLs refreshed:" | tail -1 | filter_log_lines | cut -c1-90)"
else
  echo "slow source: $(wc -w <<<"$STALE" | tr -d ' ') CRL(s) from the source past nextUpdate ($(printf '%s\n' "$STALE" | filter_log_lines)): checking the stale branch (readiness waits for the first refresh, by design)"
  named=$(docker logs "$N" 2>&1 | tail -n +"$((B + 1))" | sed -n 's/.*past nextUpdate .*readiness waits for it): //p' | tail -1)
  check "slow source, stale CRL(s): NOT ready before the first refresh completed (readiness waits for it)" \
    "$([ -n "$READY_AT" ] && ! docker logs --since "$S0" "$N" 2>&1 | ready_before_refresh && [ "$R1" -gt "$R0" ] && echo 1 || echo 0)" "refreshes logged before/at ready: $R0/$R1"
  check "slow source, stale CRL(s): the container names exactly those as past nextUpdate" \
    "$([ "$(tr ' ' '\n' <<<"$named" | grep . | sort | tr '\n' ' ')" = "$(tr ' ' '\n' <<<"$STALE" | sort | tr '\n' ' ')" ] && echo 1 || echo 0)" "named: $(printf '%s\n' "$named" | filter_then_cut 90)"
  check "slow source, stale CRL(s): the first refresh completed (0 failed)" \
    "$(grep "CRLs refreshed:" <<<"$(docker logs "$N" 2>&1 | tail -n +"$((B + 1))")" | head -1 | grep -q " 0 failed" && echo 1 || echo 0)" "$(docker logs "$N" 2>&1 | tail -n +"$((B + 1))" | grep "CRLs refreshed:" | head -1 | filter_log_lines | cut -c1-90)"
fi
s=$(sample)
check "slow source: still ready, every CRL installed, after the refresh" "$([ "${s%% *}" = 0 ] && echo 1 || echo 0)" "$(printf '%s\n' "$s" | filter_then_cut 100)"
# if any 2b check failed, show what the restarted container said about its CRLs (its lines after the restart, by line
# count rather than --since, as above), so the reason is in the log and not only the verdict
for r in "${res[@]:$K}"; do [ "$r" = 1 ] || { echo "slow source: the container's CRL lines after the restart:"
  docker logs "$N" 2>&1 | tail -n +"$((B + 1))" | grep -E "^keycloak-cac|^cac-pki" | filter_log_lines | cut -c1-200 | head -40 || true; break; }; done

# 2c. CAC_APPLY=false, slow source still up, full cache: NOT ready before the first refresh completed
docker rm -f "$N" >/dev/null; run_kc -e CAC_APPLY=false; S0=$(date +%s)
watch 20   # ~60 s: the shortcut made the normal container ready in ~25 s; the refresh takes ~150 s
check "CAC_APPLY=false: no shortcut - not ready while the first refresh runs" \
  "$([ -z "$READY_AT" ] && ! grep -qF "ready without waiting for the first refresh" <<<"$(docker logs "$N" 2>&1)" && echo 1 || echo 0)" "$(printf '%s\n' "$LAST" | filter_then_cut 100)"
watch 300; S1=$(date +%s)
check "CAC_APPLY=false: ready once the first refresh completed" \
  "$([ -n "$READY_AT" ] && [ $BAD = 0 ] && grep -q "CRLs refreshed:" <<<"$(docker logs "$N" 2>&1)" && echo 1 || echo 0)" "after $((S1 - S0))s: $(printf '%s\n' "$LAST" | filter_then_cut 90)"
docker rm -f "$N" >/dev/null; run_kc; watch 300   # back to the normal container (CAC_APPLY=true) for what follows
check "back to CAC_APPLY=true: healthy" "$([ -n "$READY_AT" ] && echo 1 || echo 0)" "$(printf '%s\n' "$LAST" | filter_then_cut 100)"
docker rm -f "$N-mirror" >/dev/null

# 3. restart with an EMPTY cache and the source down: never healthy; source back -> healthy, all CRLs
docker run --rm --user 0 -v "$VOL:/c" --entrypoint bash "$IMG" -c 'rm -f /c/*.crl' 2>&1 | filter_log_lines
docker restart "$N" >/dev/null
watch 20
check "empty cache, source down: NOT healthy" "$([ -z "$READY_AT" ] && echo 1 || echo 0)" "$(printf '%s\n' "$LAST" | filter_then_cut 120)"
check "empty cache, source down: health names the missing CRLs" "$(grep -q "CRLs not installed" <<<"$LAST" && echo 1 || echo 0)"
# The source comes back without the first CRL the container fetches (EARLY), so a full pass ends "1 failed" with every
# other CRL installed. Then EARLY returns and the last one (HOLD) is held: the next pass installs EARLY first - the
# container turns ready mid-pass - and waits on HOLD before that pass writes the cache. Step 4 then deletes from the
# cache while that write is still to come: the order the restart must survive (a write landing after the delete).
EARLY=$(grep -vx DODIDCA_70.crl "$T/names.txt" | head -1); HOLD=$(grep -vx DODIDCA_70.crl "$T/names.txt" | tail -1)
mkdir -p "$T/aside"; mv "$T/mirror/$EARLY" "$T/aside/"
S3=$(date -u +%FT%TZ); mirror 2 "$HOLD"
for i in $(seq 1 150); do docker logs --since "$S3" "$N" 2>&1 | grep -Eq "CRLs refreshed: [0-9]+ replaced, [0-9]+ unchanged, 1 failed" && break; sleep 2; done
touch "$T/mirror/.hold"; mv "$T/aside/$EARLY" "$T/mirror/"
watch 300
check "source back: healthy after the retry" "$([ -n "$READY_AT" ] && echo 1 || echo 0)" "$(printf '%s\n' "$LAST" | filter_then_cut 120)"
check "source back: every expected CRL installed when first ready" "$([ -n "$READY_AT" ] && [ $BAD = 0 ] && echo 1 || echo 0)" "ready with ${READY_AT:-?}"
check "STIG-CRL-INCOMPLETE logged while CRLs were missing" "$(docker logs "$N" 2>&1 | grep -c STIG-CRL-INCOMPLETE | grep -qv '^0$' && echo 1 || echo 0)"

# 4. DODIDCA_70.crl permanently unavailable (gone from the source and the cache). The container is stopped BEFORE the
# cache is changed: a running container writes its installed CRLs back to the cache at the end of every refresh pass,
# so a delete it can still overwrite proves nothing. docker stop + start is the restart docker restart performs.
docker stop "$N" >/dev/null
rm -f "$T/mirror/DODIDCA_70.crl"
docker run --rm --user 0 -v "$VOL:/c" --entrypoint bash "$IMG" -c 'rm -f /c/DODIDCA_70.crl' 2>&1 | filter_log_lines; RM=$(date +%s)
# release the held pass. The container is stopped, so that pass died with it and the container can't write the cache; the wait
# below ends at once (it would wait up to 60 s for the write if the container were still running)
C0=$(docker logs "$N" 2>&1 | grep -c "CRL cache /crl-cache:" || true); rm -f "$T/mirror/.hold"
for i in $(seq 1 30); do docker inspect -f '{{.State.Running}}' "$N" 2>/dev/null | grep -q true || break
  [ "$(docker logs "$N" 2>&1 | grep -c "CRL cache /crl-cache:" || true)" -gt "$C0" ] && break; sleep 2; done
docker start "$N" >/dev/null; S0=$(date +%s); early=""
for i in $(seq 1 40); do s=$(sample); case "$s" in "1 "*DODIDCA_70.crl*) early="$s"; break;; esac; sleep 2; done
check "one CRL unavailable: not ready within the grace, naming it" "$([ -n "$early" ] && echo 1 || echo 0)" "$(printf '%s\n' "$early" | filter_then_cut 120)"
watch 300; S1=$(date +%s)
check "one CRL unavailable: ready DEGRADED after the ${GRACE}s grace (not out of service)" \
  "$([ -n "$READY_AT" ] && [ $((S1 - S0)) -ge $((GRACE - 15)) ] && grep -q "ready DEGRADED: 1 of $EXPECTED CRLs not installed: DODIDCA_70.crl" <<<"$LAST" && echo 1 || echo 0)" "after $((S1 - S0))s: $(printf '%s\n' "$LAST" | filter_then_cut 110)"
[ "${res[-1]}" = 1 ] || { # what that check saw: the cache file's time against the delete, and step 3's refresh and cache lines
  echo "one CRL unavailable: deleted at $RM; DODIDCA_70.crl in the cache now: $(docker run --rm -v "$VOL:/c:ro" --entrypoint bash "$IMG" -c 'stat -c %Y /c/DODIDCA_70.crl 2>/dev/null || echo absent' 2>&1 | filter_log_lines)"
  docker logs --timestamps --since "$S3" "$N" 2>&1 | grep -E "CRLs refreshed:|CRL cache /crl-cache:" | filter_log_lines | cut -c1-160 || true; }
n70=$(docker logs "$N" 2>&1 | grep STIG-CRL-INCOMPLETE | grep -c DODIDCA_70.crl || true)
check "... and keeps naming it while it retries (STIG-CRL-INCOMPLETE ... DODIDCA_70.crl)" "$([ "${n70:-0}" -gt 0 ] && echo 1 || echo 0)" "$n70 lines"
cards=$(try_cards)
check "ready DEGRADED: a valid card still signs in (its issuer's CRL is there)" "${cards%% *}"
# a card whose issuer's CRL is missing is refused: the lab issuing CA's CRL taken away (no DoD test card exists)
docker exec "$N" sh -c 'rm -f /opt/keycloak/data/cac/crl/test-id-ca.crl'; sleep 35
cards=$(try_cards)
check "ready DEGRADED: a card whose issuer's CRL is missing is refused (fail closed)" "$([ "${cards%% *}" = 0 ] && echo 1 || echo 0)"
s=$(sample)
check "... while the container still reports ready" "$([ "${s%% *}" = 0 ] && echo 1 || echo 0)" "$(printf '%s\n' "$s" | filter_then_cut 100)"

for r in "${res[@]}"; do [ "$r" = 1 ] || { docker logs "$N" 2>&1 | grep -E "^keycloak-cac|^cac-pki|ERROR" | tail -15 | filter_log_lines; exit 1; }; done
echo "all ${#res[@]} checks passed"
