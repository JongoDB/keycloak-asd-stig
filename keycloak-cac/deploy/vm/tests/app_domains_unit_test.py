#!/usr/bin/env python3
"""Unit test of the operator's commands for an application's own allowed e-mail domains. No Keycloak, no root.

The list lives on the application's root group (stig.accounts.app-email-domains, the switch ...-on, the last change
...-changed); stig-extensions enforces it at every create and lets the application's own user managers edit it. These
commands write the same attributes for the IdP's operator, with the same rules, mirrored in app_domain_refusal:

  domains <app>                      the realm's list (fixed), the application's own entries, the last change
  domain-allow <app> <domain>        add one exact domain (lower-cased first); refused: malformed, a public mail
                                     provider or a domain on the realm's deny list, one the realm's list already allows,
                                     a full list (50), an application that keeps no list
  domain-deny <app> <domain>         remove it, whatever its standing; an absent one changes nothing
  domains-enable / domains-disable   the switch; disable refuses a non-empty list without --force
  guard (app_domain_report)          REPORT: an entry the extension would no longer honour, a list without its switch,
                                     a list on a group that is not an application

  python3 app_domains_unit_test.py
"""
import argparse, contextlib, copy, importlib.machinery, importlib.util, io, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(HERE, "fixtures", "idp-admin.test.json"))
ld = importlib.machinery.SourceFileLoader("idp_admin", os.path.join(HERE, "..", "host", "idp-admin.py"))
spec = importlib.util.spec_from_loader("idp_admin", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)

res = []
def check(n, ok, d=""): res.append(bool(ok)); print("%s  %-96s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

APP = "app-a"
assert APP in M.APP_CLIENTS, "the lab config's application"

class FakeKC:
    """Root groups by path with their attributes, and the realm's attributes; records every write."""
    def __init__(self, groups=None, realm_attrs=None):
        self.groups = {}
        for i, (path, attrs) in enumerate((groups or {}).items()):
            self.groups[path] = {"id": "g%d" % i, "name": path.strip("/").split("/")[-1], "path": path, "attributes": copy.deepcopy(attrs)}
        self.realm = {"attributes": dict(realm_attrs or {})}
        self.writes = []
    def by_id(self, gid):
        return next((g for g in self.groups.values() if g["id"] == gid), None)
    def api(self, method, path, obj=None, ok=(200, 201, 204), ok404=False):
        if method == "GET" and path == "":
            return copy.deepcopy(self.realm)
        if method == "GET" and path.startswith("/group-by-path/"):
            g = self.groups.get("/" + path.split("/group-by-path/", 1)[1])
            return copy.deepcopy(g) if g else None
        if method == "GET" and path.startswith("/groups?"):                           # the root groups, in full
            return [copy.deepcopy(g) for g in self.groups.values() if g["path"].count("/") == 1]
        if method == "GET" and path.startswith("/groups/"):
            return copy.deepcopy(self.by_id(path.split("/")[2]))
        if method == "PUT" and path.startswith("/groups/"):
            self.writes.append((method, path))
            g = self.by_id(path.split("/")[2])
            g["attributes"] = copy.deepcopy((obj or {}).get("attributes") or {})      # Keycloak replaces the whole map
            return None
        raise AssertionError("unexpected call %s %s" % (method, path))

def attrs(kc, path="/" + APP):
    return kc.groups[path]["attributes"]

def run(fn, kc, **kw):
    """(SystemExit or None, output) of a command against kc."""
    M.KC = lambda kc=kc: kc
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            fn(argparse.Namespace(**kw))
        return None, out.getvalue()
    except SystemExit as e:
        return e, out.getvalue()

REALM = {M.REALM_EMAIL_DOMAINS_ATTR: ".mil,example.com"}
ON = {M.APP_EMAIL_DOMAINS_ON_ATTR: ["true"]}

# ---- the rule, mirrored from the extension (AccountsPolicyTest's cases, the same names)
fixed, none = ".mil,example.com", None
R = M.app_domain_refusal
for name, dom, want_ in (
        ("app domain: an exact domain may be added", "partner.example.org", None),
        ("app domain: upper case is lower-cased first and accepted", "Partner.Example.org", None),
        ("app domain: a leading dot (a suffix) is malformed", ".example.org", "malformed"),
        ("app domain: a wildcard is malformed", "*.example.org", "malformed"),
        ("app domain: an address is malformed", "j@example.org", "malformed"),
        ("app domain: a single label is malformed", "localhost", "malformed"),
        ("app domain: an IP literal is malformed", "10.0.0.1", "malformed"),
        ("app domain: a trailing dot is malformed", "example.org.", "malformed"),
        ("app domain: a port or path is malformed", "example.org:443", "malformed"),
        ("app domain: a trailing newline is malformed", "gmail.com\n", "malformed"),
        ("app domain: a label over 63 is malformed", "a" * 64 + ".org", "malformed"),
        ("app domain: over 253 is malformed", ("a" * 60 + ".") * 5 + "org", "malformed"),
        ("app domain: gmail.com is a public mail provider", "gmail.com", "public-mail-provider"),
        ("app domain: outlook.com is a public mail provider", "outlook.com", "public-mail-provider"),
        ("app domain: proton.me is a public mail provider", "proton.me", "public-mail-provider"),
        ("app domain: a public provider in capitals is still refused", "GMAIL.COM", "public-mail-provider"),
        ("app domain: a domain the fixed list's suffix covers", "army.mil", "fixed"),
        ("app domain: a domain the fixed list names exactly", "example.com", "fixed"),
        ("app domain: a subdomain of an exact fixed entry is not covered", "sub.example.com", None)):
    check("[mirror] " + name, R(dom, fixed, none) == want_, R(dom, fixed, none))
check("[mirror] app domain: null or blank is malformed", R(" ", fixed, none) == "malformed" and R(None, fixed, none) == "malformed")
check("[mirror] app domain: the realm's deny list refuses too",
      R("mail.example.net", fixed, "other.example, mail.example.net") == "public-mail-provider")
check("[mirror] app domain: an unset fixed list means the default (.mil)", R("navy.mil", None, none) == "fixed")
check("[mirror] the public providers are the extension's 28", len(M.PUBLIC_MAIL_PROVIDERS) == 28, len(M.PUBLIC_MAIL_PROVIDERS))
# by content: read the extension's own list from its source, so a provider added on one side only shows here
_java = open(os.path.join(HERE, "..", "..", "..", "..", "keycloak-asd-stig", "assets", "extension", "src", "main", "java", "mil",
                          "stig", "keycloak", "AccountsPolicy.java")).read()
_java_set = _java.split("PUBLIC_MAIL_PROVIDERS = java.util.Set.of(", 1)[1].split(");", 1)[0]
_java_providers = set(re.findall(r'"([^"]+)"', _java_set))
check("[mirror] the public providers are the extension's, name for name",
      len(_java_providers) == 28 and set(M.PUBLIC_MAIL_PROVIDERS) == _java_providers,
      sorted(set(M.PUBLIC_MAIL_PROVIDERS) ^ _java_providers))
check("[mirror] at most 50 domains", M.APP_DOMAINS_MAX == 50)
# mutation-killers: the realm's list fails closed on one malformed entry, as the extension's does
# (AccountsPolicyTest, the same names)
for name, lst in (("malformed entry '*.mil': fails closed", "*.mil"),
                  ("one malformed entry refuses the whole list", ".mil,@x.org"),
                  ("entry with a space: fails closed", ".mil,x .org")):
    check("[mirror] " + name, M.email_domain_allowed("army.mil", lst) is False, M.email_domain_allowed("army.mil", lst))

# ---- domains-enable / domains-disable
kc = FakeKC({"/" + APP: {}}, REALM)
r, out = run(M.cmd_domains_enable, kc, app=APP)
check("domains-enable: the switch on the application's root group", r is None and attrs(kc).get(M.APP_EMAIL_DOMAINS_ON_ATTR) == ["true"], (r, attrs(kc)))
r, _ = run(M.cmd_domains_enable, kc, app=APP)
check("domains-enable: again changes nothing", r is None and len(kc.writes) == 1, kc.writes)
for bad in ("app-z", "roles", "operators"):
    k2 = FakeKC({"/" + bad: {}}, REALM)
    r, _ = run(M.cmd_domains_enable, k2, app=bad)
    check("domains-enable %s: REFUSED (not an application), nothing written" % bad, isinstance(r, SystemExit) and not k2.writes, r)
kc = FakeKC({"/" + APP: dict(ON, **{M.APP_EMAIL_DOMAINS_ATTR: ["partner.example.org"]})}, REALM)
r, _ = run(M.cmd_domains_disable, kc, app=APP, force=False)
check("domains-disable a list with entries: REFUSED without --force, nothing written", isinstance(r, SystemExit) and not kc.writes, r)
r, _ = run(M.cmd_domains_disable, kc, app=APP, force=True)
check("domains-disable --force: the switch and the entries removed",
      r is None and M.APP_EMAIL_DOMAINS_ON_ATTR not in attrs(kc) and M.APP_EMAIL_DOMAINS_ATTR not in attrs(kc), (r, attrs(kc)))

# ---- domain-allow
kc = FakeKC({"/" + APP: dict(ON)}, REALM)
r, out = run(M.cmd_domain_allow, kc, app=APP, domain="Partner.Example.org")
check("domain-allow: stored lower-case", r is None and attrs(kc).get(M.APP_EMAIL_DOMAINS_ATTR) == ["partner.example.org"], (r, attrs(kc)))
check("domain-allow: the last change recorded (when, by the operator's tool)", (attrs(kc).get(M.APP_EMAIL_DOMAINS_CHANGED_ATTR) or [""])[0] != "")
n = len(kc.writes)
r, out = run(M.cmd_domain_allow, kc, app=APP, domain="partner.example.org")
check("domain-allow: one already there changes nothing", r is None and len(kc.writes) == n, out.strip()[:80])
for dom, why in (("gmail.com", "public-mail-provider"), ("*.example.org", "malformed"), ("army.mil", "fixed")):
    n = len(kc.writes)
    r, _ = run(M.cmd_domain_allow, kc, app=APP, domain=dom)
    check("domain-allow %s: REFUSED (%s), nothing written" % (dom, why), isinstance(r, SystemExit) and why in str(r) and len(kc.writes) == n, r)
k3 = FakeKC({"/" + APP: dict(ON, **{M.APP_EMAIL_DOMAINS_ATTR: ["d%d.example.org" % i for i in range(50)]})}, REALM)
r, _ = run(M.cmd_domain_allow, k3, app=APP, domain="one-more.example.org")
check("domain-allow on a full list (50): REFUSED, nothing written", isinstance(r, SystemExit) and not k3.writes, r)
k4 = FakeKC({"/" + APP: {}}, REALM)
r, _ = run(M.cmd_domain_allow, k4, app=APP, domain="partner.example.org")
check("domain-allow where the application keeps no list: REFUSED (run domains-enable), nothing written",
      isinstance(r, SystemExit) and "domains-enable" in str(r) and not k4.writes, r)
k5 = FakeKC({"/" + APP: dict(ON)}, dict(REALM, **{M.APP_EMAIL_DOMAINS_DENY_ATTR: "partner.example.org"}))
r, _ = run(M.cmd_domain_allow, k5, app=APP, domain="partner.example.org")
check("domain-allow of a domain on the realm's deny list: REFUSED, nothing written", isinstance(r, SystemExit) and not k5.writes, r)

# ---- domain-deny
kc = FakeKC({"/" + APP: dict(ON, **{M.APP_EMAIL_DOMAINS_ATTR: ["partner.example.org", "gmail.com"]})}, REALM)
r, _ = run(M.cmd_domain_deny, kc, app=APP, domain="Partner.Example.org")
check("domain-deny: removed (lower-cased first)", r is None and attrs(kc).get(M.APP_EMAIL_DOMAINS_ATTR) == ["gmail.com"], (r, attrs(kc)))
r, _ = run(M.cmd_domain_deny, kc, app=APP, domain="gmail.com")
check("domain-deny: removes even an entry no longer allowed (a public provider written by hand)",
      r is None and M.APP_EMAIL_DOMAINS_ATTR not in attrs(kc), (r, attrs(kc)))
n = len(kc.writes)
r, out = run(M.cmd_domain_deny, kc, app=APP, domain="absent.example.org")
check("domain-deny of an absent domain: changes nothing, and says so", r is None and len(kc.writes) == n and "absent.example.org" in out, out.strip()[:80])

# ---- domains
kc = FakeKC({"/" + APP: dict(ON, **{M.APP_EMAIL_DOMAINS_ATTR: ["b.example.org", "a.example.org"],
                                    M.APP_EMAIL_DOMAINS_CHANGED_ATTR: ["2026-12-17T20:00:00Z jane.doe"]})}, REALM)
r, out = run(M.cmd_domains, kc, app=APP)
lines = out.splitlines()
check("domains: the fixed list, then the application's entries sorted, then the last change",
      r is None and ".mil" in out and "example.com" in out and out.index("a.example.org") < out.index("b.example.org")
      and "jane.doe" in out, lines[:6])

# ---- the guard's report
kc = FakeKC({"/" + APP: dict(ON, **{M.APP_EMAIL_DOMAINS_ATTR: ["partner.example.org", "gmail.com", "army.mil", "*.bad", "denied.example.net"]}),
             "/app-b": {M.APP_EMAIL_DOMAINS_ATTR: ["x.example.org"]},
             "/notanapp": dict(ON, **{M.APP_EMAIL_DOMAINS_ATTR: ["y.example.org"]})},
            dict(REALM, **{M.APP_EMAIL_DOMAINS_DENY_ATTR: "denied.example.net"}))
rep = M.app_domain_report(kc)
txt = "\n".join(rep)
for dom in ("gmail.com", "army.mil", "*.bad", "denied.example.net"):
    check("[guard] %s on %s's list: REPORTED" % (dom, APP), dom in txt, rep[:3])
check("[guard] a sound entry is not reported", "partner.example.org" not in txt, rep[:3])
check("[guard] entries without the switch (app-b): REPORTED", "app-b" in txt)
check("[guard] a list on a group that is no application: REPORTED", "notanapp" in txt)
check("[guard] the report changes nothing", not kc.writes)
check("[guard] a realm with sound lists only: clean", M.app_domain_report(FakeKC({"/" + APP: dict(ON, **{M.APP_EMAIL_DOMAINS_ATTR: ["partner.example.org"]})}, REALM)) == [])

# ---- the command line
for argv in (["domains", APP], ["domain-allow", APP, "x.example.org"], ["domain-deny", APP, "x.example.org"],
             ["domains-enable", APP], ["domains-disable", APP, "--force"]):
    a_ = M.parse_cli(argv)
    check("the command line takes %s" % " ".join(argv), a_.app == APP)

print("\n%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
