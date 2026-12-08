#!/usr/bin/env python3
"""Unit test of kcstig's TOTP algorithm setting - no Keycloak, runs anywhere.

What it proves: the realm's OTP algorithm defaults to HmacSHA256; a profile may choose HmacSHA1 (what Microsoft
Authenticator and most other authenticator apps compute for a third-party account) or HmacSHA512; anything else stops
the load; and the setting is a known profile key, not a misspelling; and it applies to the users' realm only (the
administrators' realm keeps HmacSHA256).

  python3 otp_policy_unit_test.py [--kcstig <keycloak-asd-stig checkout>/keycloak-asd-stig]
"""
import argparse, contextlib, importlib.machinery, importlib.util, io, json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("--kcstig", default=os.path.join(HERE, "..", "..", "..", "..", "keycloak-asd-stig"))
a = ap.parse_args()
ld = importlib.machinery.SourceFileLoader("kcstig", os.path.join(a.kcstig, "scripts", "kcstig.py"))
spec = importlib.util.spec_from_loader("kcstig", ld); K = importlib.util.module_from_spec(spec); ld.exec_module(K)

res = []
def check(n, ok, d=""):
    res.append(bool(ok)); print("%s  %-90s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

WORK = tempfile.mkdtemp(prefix="otp-policy-test-")
def load(extra):
    """(profile or None, warnings printed, exit message or None)"""
    path = os.path.join(WORK, "p.json")
    json.dump(dict({"realm": {"name": "example"}, "auth_mode": "mfa"}, **extra), open(path, "w"))
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            return K.load_profile(path), err.getvalue(), None
    except SystemExit as e:
        return None, err.getvalue(), str(e.code)

def algorithm(p):
    return K.realm_settings(p)["otpPolicyAlgorithm"]

p, warns, _ = load({})
check("default: HmacSHA256", p is not None and algorithm(p) == "HmacSHA256", p and algorithm(p))
for alg in ("HmacSHA1", "HmacSHA512"):
    p, warns, ex = load({"otp_algorithm": alg})
    check("otp_algorithm %s reaches the realm" % alg, p is not None and algorithm(p) == alg, ex or (p and algorithm(p)))
    check("... and is a known profile key (no 'unknown key' warning)", "otp_algorithm" not in warns, warns.strip()[:120])
for bad in ("SHA1", "HmacMD5", "", "hmacsha1", 1):
    p, _, ex = load({"otp_algorithm": bad})
    check("otp_algorithm %r stops the load" % (bad,), p is None and ex and "otp_algorithm" in ex, ex)
p, _, _ = load({"otp_algorithm": "HmacSHA1"})
adm = K.realm_settings(p, admin_realm=True)["otpPolicyAlgorithm"]
check("the administrators' realm keeps HmacSHA256 whatever otp_algorithm says", adm == "HmacSHA256", adm)
rs = K.realm_settings(p)
check("the rest of the OTP policy is unchanged (totp, 6 digits, 30 s, not reusable)",
      (rs["otpPolicyType"], rs["otpPolicyDigits"], rs["otpPolicyPeriod"], rs["otpPolicyCodeReusable"]) == ("totp", 6, 30, False),
      {k: rs[k] for k in ("otpPolicyType", "otpPolicyDigits", "otpPolicyPeriod", "otpPolicyCodeReusable")})

print("%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
