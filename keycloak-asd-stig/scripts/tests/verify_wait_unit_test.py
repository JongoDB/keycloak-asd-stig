#!/usr/bin/env python3
"""kcstig.py verify --wait: wait for Keycloak to answer before checking, as apply --wait does. No Keycloak, no network.

A verify started in the same second as its pod (a scheduled check in a cluster) can be refused before the network lets
it through; without a wait it fails at once and writes no report.

  python3 verify_wait_unit_test.py
"""
import importlib.machinery, importlib.util, os, sys, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ld = importlib.machinery.SourceFileLoader("kcstig", os.path.join(HERE, "..", "kcstig.py"))
spec = importlib.util.spec_from_loader("kcstig", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)

res = []
def check(n, ok, d=""): res.append(bool(ok)); print("%s  %-90s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

class Reached(Exception):
    """Raised where verify begins its checks."""

clock = {"t": 1000.0}
M.time.time = lambda: clock["t"]
def _sleep(s): clock["t"] += s
M.time.sleep = _sleep
M.load_profile = lambda path, clients_dir=None: {"keycloak": {"url": "https://kc.example:8443", "admin_realm": "master"}}
def _caps(kc): raise Reached()
M.server_capabilities = _caps

def run(argv, refusals):
    """(outcome, calls): outcome 'checks' when verify reached its checks, else the SystemExit; calls to Keycloak."""
    calls = {"n": 0}
    def raw(self, method, path, body=None, headers=None):
        calls["n"] += 1
        if refusals is None or calls["n"] <= refusals:
            raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
        return 200, "{}", {}
    M.KC.raw = raw
    clock["t"] = 1000.0
    sys.argv = ["kcstig.py", "verify", "--profile", "profile.json"] + argv
    try:
        M.main()
        return "returned", calls["n"]
    except Reached:
        return "checks", calls["n"]
    except SystemExit as e:
        return e, calls["n"]

out, n = run(["--wait", "20"], refusals=2)
check("verify --wait 20: refused twice, then answered: the checks run (after 3 tries)", out == "checks" and n == 3, (out, n))
out, n = run(["--wait", "20"], refusals=None)
check("verify --wait 20: never answers: stops with 'not ready', before any check",
      isinstance(out, SystemExit) and "not ready" in str(out), (str(out)[:90], n))
out, n = run([], refusals=None)
check("verify without --wait: no waiting, straight to the checks (as before)", out == "checks" and n == 0, (out, n))

print("\n%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
