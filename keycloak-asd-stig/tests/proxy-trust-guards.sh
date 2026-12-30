#!/usr/bin/env bash
# Keycloak must learn a client's address from its own proxy only. Card claims are capped per client address, and
# Keycloak with proxy-headers=xforwarded takes the address from X-Forwarded-For; a proxy that appends to what the
# client sent ($proxy_add_x_forwarded_for), or a Keycloak that trusts the header from any peer, lets a client name its
# own address and step around the cap. Checks every proxy config and env example in the repository, and the
# keycloak-stig chart's renders. Needs helm. Run from anywhere.
set -uo pipefail
R="$(cd "$(dirname "$0")/../.." && pwd)"
C="$R/keycloak-asd-stig/assets/deploy/helm/keycloak-stig"
fail=0
pass() { echo "PASS $1"; }
bad() { echo "FAIL $1"; fail=1; }

# 1. every nginx config that sets X-Forwarded-For sets it to the proxy's own peer
n=0
while IFS= read -r f; do
  n=$((n + 1))
  rel="${f#$R/}"
  if grep -E '^[[:space:]]*proxy_set_header[[:space:]]+X-Forwarded-For' "$f" | grep -vqE '\$remote_addr;'; then
    bad "$rel: X-Forwarded-For is not overwritten with \$remote_addr"
  else pass "$rel: X-Forwarded-For is the proxy's own peer"; fi
done < <(grep -rlE '^[[:space:]]*proxy_set_header[[:space:]]+X-Forwarded-For' "$R" --include='*.conf' | sort)
[ "$n" -ge 3 ] && pass "found $n proxy configs (at least the 3 known ones)" || bad "found $n proxy configs, expected at least 3"

# 2. every env file or example that names KC_PROXY_HEADERS=xforwarded also names KC_PROXY_TRUSTED_ADDRESSES
m=0
while IFS= read -r f; do
  m=$((m + 1))
  rel="${f#$R/}"
  if grep -qE 'KC_PROXY_TRUSTED_ADDRESSES=' "$f"; then pass "$rel: names KC_PROXY_TRUSTED_ADDRESSES"
  else bad "$rel: sets KC_PROXY_HEADERS=xforwarded without KC_PROXY_TRUSTED_ADDRESSES"; fi
done < <(grep -rlE 'KC_PROXY_HEADERS=xforwarded' "$R" --include='*.env' --include='*.example' | sort)
[ "$m" -ge 3 ] && pass "found $m env files (at least the 3 known ones)" || bad "found $m env files, expected at least 3"

# 3. the chart: card claims are off unless asked for, and never on behind a proxy Keycloak cannot tell from a client
edge=(--set ingress.mode=edge --set ingress.edgeCaSecret=ns/ca)
render() { helm template t "$C" "$@" 2>&1; }
has() { if echo "$2" | grep -q -- "$3"; then pass "$1"; else bad "$1"; fi; }
hasnt() { if echo "$2" | grep -q -- "$3"; then bad "$1"; else pass "$1"; fi; }
d=$(render)
has   "chart default: STIG_CARD_CLAIM_ALLOWED is false" "$d" 'STIG_CARD_CLAIM_ALLOWED, value: "false"'
p=$(render --set stig.cardClaim.enabled=true)
has   "chart passthrough, cardClaim on: STIG_CARD_CLAIM_ALLOWED is true" "$p" 'STIG_CARD_CLAIM_ALLOWED, value: "true"'
e=$(render "${edge[@]}" --set ingress.proxyTrustedAddresses=10.42.0.0/16)
has   "chart edge: KC_PROXY_TRUSTED_ADDRESSES is the value given" "$e" 'KC_PROXY_TRUSTED_ADDRESSES, value: "10.42.0.0/16"'
hasnt "chart passthrough: no KC_PROXY_TRUSTED_ADDRESSES" "$d" 'KC_PROXY_TRUSTED_ADDRESSES'
if out=$(helm template t "$C" "${edge[@]}" --set stig.cardClaim.enabled=true 2>&1); then
  bad "chart edge, cardClaim on, no proxyTrustedAddresses: rendered"
else pass "chart refuses edge with cardClaim on and no proxyTrustedAddresses ($(echo "$out" | grep -o 'proxyTrustedAddresses[^.]*' | head -1))"; fi
if helm template t "$C" "${edge[@]}" >/dev/null 2>&1; then pass "chart edge with cardClaim off and no proxyTrustedAddresses still renders"
else bad "chart edge with cardClaim off and no proxyTrustedAddresses refused"; fi
notes=$(cat "$C/templates/NOTES.txt" 2>/dev/null)
has   "chart NOTES warns when edge mode has no proxyTrustedAddresses" "$notes" 'proxyTrustedAddresses'

[ "$fail" = 0 ] && echo "all passed" || echo "FAILED"
exit "$fail"
