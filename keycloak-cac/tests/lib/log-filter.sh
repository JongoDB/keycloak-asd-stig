#!/usr/bin/env bash
# Container and Keycloak log text printed by these tests ends up in public CI logs. filter_log_lines (stdin -> stdout)
# prints each line as it is, or "(withheld: names a credential)" for a line naming a token, secret, password or key=
# (any case). Even the tests' own fixed values are withheld.
#   . keycloak-cac/tests/lib/log-filter.sh;  docker logs "$N" 2>&1 | tail -20 | filter_log_lines
#   bash keycloak-cac/tests/lib/log-filter.sh --self-test      # no Docker
filter_log_lines() { awk '{ if (tolower($0) ~ /token|secret|password|key=/) print "(withheld: names a credential)"; else print }'; }

if [ "${BASH_SOURCE[0]}" = "$0" ] && [ "${1:-}" = "--self-test" ]; then   # run, not sourced
  f=0; W="(withheld: names a credential)"
  st() { if [ "$2" = "$3" ]; then echo "PASS self-test: $1"; else f=$((f + 1)); echo "FAIL self-test: $1 (got '$2', want '$3')"; fi; }
  st "a plain line is printed as it is" "$(printf 'keycloak-cac: CRLs refreshed: 19 ok\n' | filter_log_lines)" "keycloak-cac: CRLs refreshed: 19 ok"
  st "a line naming a token is withheld" "$(printf 'grant token abc\n' | filter_log_lines)" "$W"
  st "Secret, any case, is withheld" "$(printf 'client Secret: x\n' | filter_log_lines)" "$W"
  st "PASSWORD, any case, is withheld" "$(printf 'KC_DB_PASSWORD=x\n' | filter_log_lines)" "$W"
  st "key= is withheld" "$(printf 'api key=x\n' | filter_log_lines)" "$W"
  st "\"keys\" without = is printed as it is" "$(printf 'two keys here\n' | filter_log_lines)" "two keys here"
  # every place these tests print raw container log text (a docker logs pipeline ending in tail/head, not inside $(...))
  # goes through the filter
  D="$(cd "$(dirname "$0")/.." && pwd)"
  raw=$(cd "$D" && grep -nE 'docker logs.*\| *(tail|head) -[0-9]' ./*.sh | grep -vE '\$\(docker logs|=\$\(' | grep -v 'filter_log_lines' | cut -d: -f1,2 | tr '\n' ' ' || true)
  st "every raw docker logs printout in keycloak-cac/tests is filtered" "$raw" ""
  # sourced by a script whose own first argument is --self-test (crl-restart-ready.sh), the lib must only define the
  # filter: running its self-test there would exit before that script's own checks
  if [ -z "${LOG_FILTER_NESTED:-}" ]; then
    out=$(LOG_FILTER_NESTED=1 bash -c '. "$1" --self-test >/dev/null 2>&1; type filter_log_lines >/dev/null && echo sourced-ok' _ "$0")
    st "sourced with --self-test as the caller's argument, it defines the filter and runs nothing" "$out" "sourced-ok"
  fi
  [ "$f" = 0 ] || { echo "FAIL self-test: $f of 8"; exit 1; }
  echo "PASS self-test: 8/8"; exit 0
fi
