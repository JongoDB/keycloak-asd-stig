#!/usr/bin/env python3
"""Unit test of the `entra` identity provider's representation (entra_provider_rep), no live call.

An application's re-authentication sends prompt=login&max_age=0. Keycloak forwards prompt=login to the provider, which
makes it ask the person to sign in again. With passMaxAge on, Keycloak ALSO forwards max_age=0 and then requires the
provider's auth_time to be within 0 seconds of its own check, which a real interactive sign-in can never meet: every
step-up through the provider ended on "Unexpected error when authenticating with identity provider". So passMaxAge is
off. And prompt is pinned to login: an application that asks only for max_age (no prompt=login) would otherwise be
satisfied by the provider's still-open session, with nobody signing in again.

  python3 entra_provider_unit_test.py [--admin ../host/idp-admin.py]
"""
import argparse, importlib.machinery, importlib.util, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument("--admin", default=os.path.join(HERE, "..", "host", "idp-admin.py"))
args = ap.parse_args()
os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(HERE, "fixtures", "idp-admin.test.json"))
ld = importlib.machinery.SourceFileLoader("idp_admin", args.admin)
spec = importlib.util.spec_from_loader("idp_admin", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)

res = []
def check(n, ok, d=""):
    res.append(bool(ok)); print("%s  %-96s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

base = "https://login.microsoftonline.com/tenant-x"
urls = {"issuer": base + "/v2.0", "authorizationUrl": base + "/oauth2/v2.0/authorize", "tokenUrl": base + "/oauth2/v2.0/token",
        "logoutUrl": base + "/oauth2/v2.0/logout", "jwksUrl": base + "/discovery/v2.0/keys"}
a = argparse.Namespace(enable=True, client_id="client-x")
rep = M.entra_provider_rep(a, urls, "s3cret", "preferred_username", "example.test")
c = rep["config"]
check("max_age is not passed on (an interactive re-sign-in can never be 0 s old)", c.get("passMaxAge") == "false", c.get("passMaxAge"))
check("prompt is pinned to login: every sign-in through the provider is a fresh one, max_age-only step-ups included", c.get("prompt") == "login", repr(c.get("prompt")))
check("the token is still validated against the provider's keys", c.get("validateSignature") == "true" and c.get("useJwksUrl") == "true")
check("PKCE S256 is kept", c.get("pkceEnabled") == "true" and c.get("pkceMethod") == "S256")
check("the provider stays an OIDC broker with the admin-link first-login flow",
      rep["providerId"] == "oidc" and rep["firstBrokerLoginFlowAlias"] == "STIG First Broker Link by Admin")
check("disabled until --enable (and hidden)", M.entra_provider_rep(argparse.Namespace(enable=False, client_id="c"), urls, "s", "upn", "example.test")["enabled"] is False)

print("\n%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
