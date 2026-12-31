#!/usr/bin/env bash
# Container and Keycloak log text printed by these tests ends up in public CI logs. filter_log_lines (stdin -> stdout)
# prints each line as it is, or "(withheld: names a credential)" for a line naming a token, secret, password or key=
# (any case). Even the tests' own fixed values are withheld.
#   . keycloak-cac/tests/lib/log-filter.sh;  docker logs "$N" 2>&1 | tail -20 | filter_log_lines
#   bash keycloak-cac/tests/lib/log-filter.sh --self-test      # no Docker
filter_log_lines() { awk '{ if (tolower($0) ~ /token|secret|password|key=/) print "(withheld: names a credential)"; else print }'; }
# filter_then_cut N (stdin -> stdout): the first N characters of the filtered text, for a short printout. Cutting first
# could cut off a line's credential word and print the value before it.
filter_then_cut() { local t; t=$(filter_log_lines); printf '%s\n' "${t:0:$1}"; }

if [ "${BASH_SOURCE[0]}" = "$0" ] && [ "${1:-}" = "--self-test" ]; then   # run, not sourced
  f=0; W="(withheld: names a credential)"
  st() { if [ "$2" = "$3" ]; then echo "PASS self-test: $1"; else f=$((f + 1)); echo "FAIL self-test: $1 (got '$2', want '$3')"; fi; }
  st "a plain line is printed as it is" "$(printf 'keycloak-cac: CRLs refreshed: 19 ok\n' | filter_log_lines)" "keycloak-cac: CRLs refreshed: 19 ok"
  st "a line naming a token is withheld" "$(printf 'grant token abc\n' | filter_log_lines)" "$W"
  st "Secret, any case, is withheld" "$(printf 'client Secret: x\n' | filter_log_lines)" "$W"
  st "PASSWORD, any case, is withheld" "$(printf 'KC_DB_PASSWORD=x\n' | filter_log_lines)" "$W"
  st "key= is withheld" "$(printf 'api key=x\n' | filter_log_lines)" "$W"
  st "\"keys\" without = is printed as it is" "$(printf 'two keys here\n' | filter_log_lines)" "two keys here"
  v="VALUE-0123456789-abcdefghijklmnopqrstuvwxyz is the client secret"
  st "a value before its credential word, the word past the cut, isn't printed" "$(printf '%s\n' "$v" | filter_then_cut 40)" "$W"
  st "only the naming line of several is withheld, then the text is cut" "$(printf 'ok\n%s\n' "$v" | filter_then_cut 40)" "$(printf 'ok\n%s' "$W")"
  st "a long plain line is cut to N characters" "$(printf 'keycloak-cac: CRLs refreshed: 19 ok, 0 failed, 0 skipped\n' | filter_then_cut 40)" "keycloak-cac: CRLs refreshed: 19 ok, 0 f"
  # container text (logs, a docker run's output, or a captured exec) that these scripts let reach the job's output -
  # printed directly, substituted into printed text, or captured and printed later - is meant to go through the filter:
  # lib/log-guard.py names each place that doesn't, in the forms it lists, in the test scripts (*.sh) only
  D="$(cd "$(dirname "$0")/.." && pwd)"
  raw=$(python3 -I "$D/lib/log-guard.py" "$D")
  st "the guard, run over the test scripts (*.sh), names nothing" "$raw" ""
  # the guard itself, on a fixture: each way log text reaches the output is named, each quiet use is not
  G=$(mktemp -d); cat > "$G/fixture.sh" <<'FIX'
docker logs "$N" 2>&1 | tail -20
bad "never ready: $($ENGINE logs "$N" 2>&1 | tail -3)"
out=$($ENGINE logs "$N" 2>&1)
bad "refused: $(echo "$out" | tail -2)"
check "x" "$(docker logs "$N" 2>&1 | grep -q ready && echo 1 || echo 0)" "$(docker logs "$N" 2>&1 | grep -c x || true) lines"
n=$(docker logs "$N" 2>&1 | grep -c STIG || true); grep -qF "z" <<<"$(docker logs "$N" 2>&1)"; echo "$out" | grep -q y
docker logs "$N" 2>&1 | tail -20 | filter_log_lines; bad "ok: $(echo "$out" | tail -2 | filter_log_lines)"
out=$(curl -s "$U"); echo "$out"
smp() { docker exec "$N" health 2>&1; }
s=$(smp); LAST="$s"; r=${s%% *}; case "$s" in ok*) :;; esac; grep -q x <<<"$LAST"
check "y" "$([ "$r" = 0 ] && echo 1 || echo 0)" "${LAST:0:100}"
h=$(docker exec "$N" cat /etc/x); bad "h: $h"; docker exec "$N" cat /f > "$T/f"
check "z" "$([ -n "$s" ] && echo 1 || echo 0)" "$(printf '%s\n' "${s:0:100}" | filter_log_lines)"
check "z" "$([ -n "$s" ] && echo 1 || echo 0)" "$(printf '%s\n' "$s" | filter_then_cut 100)"
docker logs "$N" 2>&1 | grep x | cut -c1-90 | filter_log_lines
docker logs "$N" 2>&1 | grep x | filter_log_lines | cut -c1-90
bad "x: $(docker logs "$N" 2>&1 | cut -c1-90 | filter_log_lines)"
bad "x: $(docker logs "$N" 2>&1 | filter_log_lines | cut -c1-90)"
FIX
  got=$(python3 -I "$D/lib/log-guard.py" "$G"); rm -rf "$G"
  st "the guard names direct, substituted and captured printouts (logs and exec) and text cut before it's filtered, and nothing quiet or filtered" "$got" "./fixture.sh:1 ./fixture.sh:2 ./fixture.sh:4 ./fixture.sh:11 ./fixture.sh:12 ./fixture.sh:13 ./fixture.sh:15 ./fixture.sh:17"
  # ... and docker run (captured, printed directly, continued over lines, or captured over several lines), and the cuts
  # ${VAR::N}, head -c, printf %.Ns, and a cut kept in a variable and filtered later; quiet: a capture over several lines
  # printed through the filter, a detached run (-d: only an id), a run sent to a file under $T, a value only tested
  G=$(mktemp -d); cat > "$G/fixture2.sh" <<'FIX'
docker run --rm "$IMG" sh -c 'cat /f'
x=$(docker run --rm "$IMG" ls); echo "x: $x"
docker run --rm "$IMG" true >/dev/null 2>&1
docker run --rm "$IMG" cat /f 2>&1 | filter_log_lines
docker run --rm "$IMG" \
  cat /f 2>&1 | filter_log_lines
docker run --rm "$IMG" \
  cat /f
S=$(docker run --rm "$IMG" -c 'for f in x; do
  echo "$f"; done' 2>&1 | sort)
echo "S: $S"
s=$(docker logs "$N" 2>&1)
bad "a: $(printf '%s\n' "${s::90}" | filter_log_lines)"
bad "b: $(docker logs "$N" 2>&1 | head -c 90 | filter_log_lines)"
bad "c: $(printf '%.90s\n' "$s" | filter_log_lines)"
c=${s:0:90}; bad "d: $(printf '%s\n' "$c" | filter_log_lines)"
bad "e: $(printf '%s\n' "$s" | filter_log_lines)"
T2=$(docker run --rm "$IMG" -c 'for f in x; do
  echo "$f"; done' 2>&1 | sort)
echo "T2: $(printf '%s\n' "$T2" | filter_log_lines)"
docker run -d --name x "$IMG"
docker run --rm "$IMG" cat /f > "$T/f" 2>&1
if [ -z "$S" ]; then :; fi
FIX
  got=$(python3 -I "$D/lib/log-guard.py" "$G"); rm -rf "$G"
  st "the guard names docker run printouts (captured, direct, continued, captured over lines) and the other cuts, and nothing filtered or quiet" "$got" "./fixture2.sh:1 ./fixture2.sh:2 ./fixture2.sh:7 ./fixture2.sh:11 ./fixture2.sh:13 ./fixture2.sh:14 ./fixture2.sh:15 ./fixture2.sh:16"
  # ... the other spellings of a cut (head -c90, head --bytes=N, %.Ns anywhere in printf's format), and a redirect of
  # stderr only, which leaves stdout printed; quiet: stdout and stderr both sent away, or stdout to a file under $T
  G=$(mktemp -d); cat > "$G/fixture3.sh" <<'FIX'
s=$(docker logs "$N" 2>&1)
bad "a: $(printf '%s\n' "$s" | head -c90 | filter_log_lines)"
bad "b: $(printf '%s\n' "$s" | head --bytes=90 | filter_log_lines)"
bad "c: $(printf '%s %.90s\n' x "$s" | filter_log_lines)"
bad "d: $(printf '%-5.90s\n' "$s" | filter_log_lines)"
docker logs "$N" 2>/dev/null
docker logs "$N" 2> "$T/err"
docker logs "$N" >/dev/null 2>&1
docker logs "$N" &>/dev/null
docker logs "$N" > "$T/log" 2>&1
smp2() { docker exec "$N" health 2>/dev/null; }
s2=$(smp2); echo "s2: $s2"
FIX
  got=$(python3 -I "$D/lib/log-guard.py" "$G"); rm -rf "$G"
  st "the guard names the other cut spellings and a stderr-only redirect (a function's exec included), and not stdout sent away" "$got" "./fixture3.sh:2 ./fixture3.sh:3 ./fixture3.sh:4 ./fixture3.sh:5 ./fixture3.sh:6 ./fixture3.sh:7 ./fixture3.sh:12"
  # ... and a redirect of stdout alone, which leaves the container's stderr printed (docker logs replays it, and an
  # attached docker run passes it through)
  G=$(mktemp -d); cat > "$G/fixture4.sh" <<'FIX'
docker logs "$N" >/dev/null
docker logs "$N" 1>/dev/null
docker logs "$N" > "$T/l"
docker logs "$N" 2>&1 >/dev/null
docker run --rm "$IMG" cmd 1>/dev/null
FIX
  got=$(python3 -I "$D/lib/log-guard.py" "$G"); rm -rf "$G"
  st "the guard names a stdout-only redirect of docker logs and docker run" "$got" "./fixture4.sh:1 ./fixture4.sh:2 ./fixture4.sh:3 ./fixture4.sh:4 ./fixture4.sh:5"
  # ... and the stderr of a run or log read whose stdout goes into a test, a count, the filter or a capture: docker logs
  # replays the container's stderr and an attached docker run passes it through, so it reaches the job log unfiltered
  # unless it is sent along (2>&1) or away (2> /dev/null, 2> a file under $T); and 2> X 2>&1, which sends stdout away
  # with it only in appearance, isn't quiet
  G=$(mktemp -d); cat > "$G/fixture5.sh" <<'FIX'
docker logs "$N" | grep -q x && echo y
n=$(docker logs "$N" | grep -c x || true); echo "$n"
B=$(docker logs "$N" | wc -l | tr -d " ")
docker run --rm "$IMG" x | grep -q y
docker logs "$N" | ready_before_refresh
docker logs "$N" | filter_log_lines
echo "n: $(docker logs "$N" | filter_log_lines)"
x=$(docker run --rm "$IMG" x | sort); bad "x: $(printf '%s\n' "$x" | filter_log_lines)"
docker logs "$N" 2>/dev/null 2>&1
docker logs "$N" | grep x 2>&1 | filter_log_lines
x=$(docker logs "$N" >/dev/null)
docker logs "$N" >/dev/null | filter_log_lines
docker logs "$N" 2>&1 | grep -q x && echo y
docker logs "$N" 2>/dev/null | grep -q x && echo y
n=$(docker logs "$N" 2>&1 | grep -c x || true); echo "$n"
docker logs "$N" 2>&1 | filter_log_lines
docker logs "$N" 2> "$T/e" | filter_log_lines
x=$(docker run --rm "$IMG" x 2>&1 | sort); bad "x: $(printf '%s\n' "$x" | filter_log_lines)"
docker logs "$N" >/dev/null 2>&1
FIX
  got=$(python3 -I "$D/lib/log-guard.py" "$G"); rm -rf "$G"
  st "the guard names the stderr of a run or log read piped into a test, a count, the filter or a capture, and 2> X 2>&1" "$got" "./fixture5.sh:1 ./fixture5.sh:2 ./fixture5.sh:3 ./fixture5.sh:4 ./fixture5.sh:5 ./fixture5.sh:6 ./fixture5.sh:7 ./fixture5.sh:8 ./fixture5.sh:9 ./fixture5.sh:10 ./fixture5.sh:11 ./fixture5.sh:12"
  # sourced by a script whose own first argument is --self-test (crl-restart-ready.sh), the lib must only define the
  # filter: running its self-test there would exit before that script's own checks
  if [ -z "${LOG_FILTER_NESTED:-}" ]; then
    out=$(LOG_FILTER_NESTED=1 bash -c '. "$1" --self-test >/dev/null 2>&1; type filter_log_lines >/dev/null && echo sourced-ok' _ "$0")
    st "sourced with --self-test as the caller's argument, it defines the filter and runs nothing" "$out" "sourced-ok"
  fi
  [ "$f" = 0 ] || { echo "FAIL self-test: $f of 16"; exit 1; }
  echo "PASS self-test: 16/16"; exit 0
fi
