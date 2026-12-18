#!/usr/bin/env bash
# Render guards of the keycloak-stig chart: the scheduled verify waits for Keycloak, and the Jobs' pods are never taken
# for the server (the Service, NetworkPolicy and PodDisruptionBudget select the server only). Needs helm.
set -euo pipefail
C="$(cd "$(dirname "$0")/../../assets/deploy/helm/keycloak-stig" && pwd)"
helm version --short
out=$(helm template t "$C")
fail=0
# one rendered document by kind (the first one)
doc() { echo "$out" | awk -v k="kind: $1" 'BEGIN{RS="---"} {n=split($0, L, "\n"); for (i = 1; i <= n; i++) if (L[i] == k) {print; exit}}'; }
has() { if echo "$2" | grep -qE -- "$3"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
hasnt() { if echo "$2" | grep -qE -- "$3"; then echo "FAIL $1"; fail=1; else echo "PASS $1"; fi; }
SERVER='app.kubernetes.io/component: server'
cj=$(doc CronJob); svc=$(doc Service); np=$(doc NetworkPolicy); pdb=$(doc PodDisruptionBudget); dep=$(doc Deployment)
job=$(doc Job)
for k in cj svc np pdb dep job; do
  if [ -n "${!k}" ]; then echo "PASS rendered: $k"; else echo "FAIL rendered: $k (an empty document makes the guards below vacuous)"; fail=1; fi
done
has   "the scheduled verify waits for Keycloak (--wait)"            "$cj"  'kcstig-tools verify --wait [0-9]+ '
has   "the scheduled verify is tried twice (backoffLimit: 1)"         "$cj"  'backoffLimit: 1$'
has   "the Service selects the server only"                         "$(echo "$svc" | grep 'selector:')" "$SERVER"
has   "the NetworkPolicy applies to the server only"                "$(echo "$np" | grep '^  podSelector:')" "$SERVER"
has   "the PodDisruptionBudget counts the server only"              "$(echo "$pdb" | grep 'selector:')" "$SERVER"
has   "the server's pods carry the component label"                 "$(echo "$dep" | sed -n '/^  template:/,/^    spec:/p')" "$SERVER"
# guards: what must not change
hasnt "the Deployment's selector is unchanged (it is immutable)"    "$(echo "$dep" | grep 'selector:')" 'component'
hasnt "the scheduled verify's pods are not the server"              "$cj"  "$SERVER"
hasnt "the apply Job's pods are not the server"                     "$job" "$SERVER"
hasnt "the Jobs still reach 8443: the peer rule names no component" "$(echo "$np" | grep -- '- from: \[{podSelector')" 'component'
exit $fail
