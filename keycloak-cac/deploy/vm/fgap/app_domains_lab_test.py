#!/usr/bin/env python3
"""An application's own allowed e-mail domains, proved against a real, throwaway Keycloak (stig-extensions at capability 4).

Runs INSIDE the network namespace of a throwaway keycloak-cac container in lab mode, as onboarding_lab_test.py does:
  fgap/onboarding_lab.sh <image> <keycloak-asd-stig checkout> [report] app_domains_lab_test.py
127.0.0.1 is the operator's tooling (idp-admin.py, driven through its own functions); the container's own address is a
browser on the application's page. Nothing outside the container is touched.

  D1  the operator: domains-enable app-a; onboarding-client-setup lists domains-read,domains-write (capability 4).
  D2  app-a's user manager, with their own token: GET the list (fixed = the realm's list; empty); PUT Partner.Example.org
      -> 201 stored lower-case; again -> 200 added false; gmail.com -> 400 public-mail-provider; army.mil -> 409 fixed;
      *.example.org -> 400 malformed; DELETE an absent one -> 200 removed false.
  D3  who may: an ordinary account, the IdP-wide user manager (no app-a manager role) and app-b's user manager get 403 on
      app-a's list; with the client not listing domains-read, even app-a's manager gets 403; app-b, which keeps no list,
      answers 404 to its own manager; an unknown application, 404.
  D4  step-up: a write whose authentication is older than max-auth-age gets 401 + the RFC 9470 challenge.
  D5  creates: an address at the added domain into /app-a/<role> -> 201; the same domain into /app-b/<role> -> 403.
  D6  the realm's deny list revokes at once: deny the domain -> a create at it in app-a -> 403; DELETE it -> 200 removed.
  D7  the guard reports the denied entry while it is there (STIG-APP-DOMAIN-STALE) and nothing once it is gone.
  D8  20 writes per caller per hour: the 21st -> 429 rate.
  D9  audit: each write is a GROUP admin event at stig-accounts/apps/app-a/allowed-domains/<domain> naming the manager.
  Not here: the listener's notice e-mail (the lab container has no SMTP; its STIG-APP-DOMAIN-EVENT log line is in the
  container's log, which onboarding_lab.sh keeps).

  app_domains_lab_test.py --cacert root.crt --skill-scripts <keycloak-asd-stig/scripts> [--realm dod-cac]
  (AUTOMATION_SECRET in the environment: the lab container's stig-automation secret)

Prints no secrets. Exit 0 only if every check passed.
"""
import argparse, base64, contextlib, hashlib, http.client, importlib.machinery, importlib.util, io, json, os, secrets, socket
import ssl, sys, tempfile, time, urllib.parse, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("--cacert", required=True)
ap.add_argument("--skill-scripts", required=True)
ap.add_argument("--admin", default=os.path.join(HERE, "..", "host", "idp-admin.py"))
ap.add_argument("--realm", default="dod-cac")
ap.add_argument("--origin", default="https://portal.lab.example")
a = ap.parse_args()

os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "fixtures", "idp-admin.test.json"))   # the lab/unit config; on a host the real one is used
ld = importlib.machinery.SourceFileLoader("idp_admin", a.admin)
spec = importlib.util.spec_from_loader("idp_admin", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)
# the lab config's application shape (tests/fixtures/idp-admin.test.json)
APP_A_ROLES = tuple(g for g in M.APP_DELEGATIONS["app-a"]["app-a-admin"] if g != "partner-reader")
APP_BC_CLIENTS = tuple(c for c in M.APP_CLIENTS if c != "app-a" and c in M.APP_USER_MANAGERS)
sys.path.insert(0, a.skill_scripts); import e2e_check as E   # noqa: E402

REALM, ORIGIN, PORT, HOST = a.realm, a.origin, 8443, "localhost"
BASE = "https://%s:%d" % (HOST, PORT)
REDIRECT = ORIGIN + "/admin/accounts/callback"
OB = M.ONBOARDING_CLIENT_IDS[0]
CTX = ssl.create_default_context(cafile=a.cacert)
_u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); _u.connect(("192.0.2.1", 9)); NET_IP = _u.getsockname()[0]; _u.close()
TAG = "".join(secrets.choice("abcdefghjkmnpqrstuvwxyz") for _ in range(6))   # letters only: a random digit run would trip the audit-log checks
res = []
def check(n, ok, d=""):
    res.append(bool(ok)); print("%s  %-100s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

def raw(method, path, body=None, headers=None, net=False):
    """(status, lower-case headers, text). net=True: from the container's own address (an ordinary network client)."""
    sock = socket.create_connection((NET_IP if net else "127.0.0.1", PORT), timeout=30)
    con = http.client.HTTPSConnection(HOST, PORT, context=CTX, timeout=60)
    con.sock = CTX.wrap_socket(sock, server_hostname=HOST)
    h = {"Host": "%s:%d" % (HOST, PORT)}; h.update(headers or {})
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    con.request(method, path, body=body, headers=h)
    r = con.getresponse(); text = r.read().decode("utf-8", "replace"); hd = {k.lower(): v for k, v in r.getheaders()}
    con.close()
    return r.status, hd, text

def js(text):
    try:
        return json.loads(text)
    except ValueError:
        return text

class Adapter:
    """idp-admin.py's KC over the trusted source, as the master realm's stig-automation (as on the host)."""
    def __init__(self):
        self.login()
    def login(self):
        st, _, t = raw("POST", "/realms/master/protocol/openid-connect/token", urllib.parse.urlencode({
            "grant_type": "client_credentials", "client_id": "stig-automation", "client_secret": os.environ["AUTOMATION_SECRET"]}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"})
        if st != 200:
            sys.exit("master login failed: HTTP %s" % st)
        self.token, self.at = json.loads(t)["access_token"], time.time()
    def req(self, method, path, body=None, headers=None, auth=True, _retry=True):
        if auth and time.time() - self.at > 40:
            self.login()
        h = dict(headers or {})
        if auth:
            h["Authorization"] = "Bearer " + self.token
        st, _, t = raw(method, path, body, h)
        return st, t
    def api(self, method, path, obj=None, ok=(200, 201, 204), ok404=False):
        st, data = self.req(method, "/admin/realms/%s%s" % (M.REALM, path), json.dumps(obj).encode() if obj is not None else None,
                            {"Content-Type": "application/json"} if obj is not None else {})
        if st == 404 and ok404:
            return None
        if st not in ok:
            sys.exit("%s %s -> HTTP %s %s" % (method, path, st, data[:300]))
        return json.loads(data) if data.strip() else None

TMP = tempfile.mkdtemp(prefix="dom-lab-")
M.REALM = REALM
M.ALLOWLIST, M.STATE, M.ONBOARDING_STATE = (os.path.join(TMP, x) for x in ("admins.json", "state.json", "onboarding.json"))
M.ALLOWLIST_ATTR, M.ALLOWLIST_ROLES_ATTR = "stig.admin-allowlist.%s" % REALM, "stig.admin-allowlist-roles.%s" % REALM
kc = Adapter()
M.KC = lambda: kc
M._write_json(M.ALLOWLIST, {}); M.save_state(M.new_state())

def quiet(fn, *args):
    """(result or the exception, stdout+stderr)."""
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return fn(*args), out.getvalue()
    except (SystemExit, RuntimeError) as e:
        return e, out.getvalue()

# ---- sign-in, OTP and tokens
_last = {}
_totp = E.totp
def totp_once(secret, *x, **k):
    """A fresh TOTP code per 30 s period per secret (the realm refuses a reused code)."""
    while int(time.time()) // 30 == _last.get(secret):
        time.sleep(1)
    _last[secret] = int(time.time()) // 30
    return _totp(secret, *x, **k)
E.totp = totp_once

class Person:
    def __init__(self, username):
        self.username, self.pw, self.ctx, self.b = username, "Lab!9%sQz" % secrets.token_hex(10), {}, None
        kc.api("POST", "/users", {"username": username, "enabled": True, "firstName": "Lab", "lastName": username.split(".")[-1].title(),
                                  "email": "%s@lab.test.mil" % username, "emailVerified": True,
                                  "credentials": [{"type": "password", "value": self.pw, "temporary": False}]})
        self.id = M.user(kc, username)["id"]
    def sign_in(self, client=OB, redirect=REDIRECT, extra=None, fresh=False, dpop=False):
        """A token for `client` (PKCE), through the realm's own browser flow (password, OTP, terms, allowlist gate)."""
        fl = E.Flow(argparse.Namespace(url=BASE, realm=REALM, client=client, redirect=redirect, admin_url=None, client_secret=None, cacert=a.cacert))
        if fresh or self.b is None:
            self.b = E.Browser(a.cacert)
        url, ver = fl.auth_url(extra=extra)
        k, u, p = self.b.go(url, None, redirect)
        if k == "page" and 'id="kc-form-login"' in p:
            act, f = E.form(p, "kc-form-login"); f.update({"username": self.username, "password": self.pw})
            k, u, p = self.b.go(act, f, redirect)
        final, seen = fl.finish(self.b, k, u, p, self.ctx)
        if not final or "code=" not in final:
            return None, seen
        code = urllib.parse.parse_qs(urllib.parse.urlparse(final).query)["code"][0]
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "client_id": client, "code_verifier": ver}
        st, _, t = raw("POST", "/realms/%s/protocol/openid-connect/token" % REALM, urllib.parse.urlencode(form).encode(),
                       {"Content-Type": "application/x-www-form-urlencoded"})
        return (json.loads(t) if st == 200 else None), seen

def claims(tok):
    return E.claims(tok["access_token"])

def call(tok, method, path, body=None, origin=ORIGIN, net=True, query=""):
    """An admin-API call from the network, as a browser on ORIGIN makes it: (status, headers, body)."""
    h = {"Authorization": "Bearer " + tok["access_token"]}
    if origin:
        h["Origin"] = origin
    st, hd, t = raw(method, "/admin/realms/%s/%s%s" % (REALM, path.lstrip("/"), query), body, h, net=net)
    return st, hd, js(t)

def acao(hd):
    return hd.get("access-control-allow-origin")

# ===================================================================== setup: the realm as production shapes it
cap = M.gate_capability(kc, M.GATE_ADMIN_API_PROFILE_KEY)
check("setup: the image under test states capability 4 (the application-domain operations)", cap == 4, "marker %s" % cap)
APP_A, REVIEW = list(APP_A_ROLES), ["partner-reader", "partner-auditor", "partner-lead", "contractor"]
for cid, roles in (("app-a", APP_A + REVIEW), ("app-b", ["owner", "maintainer", "reviewer", "member"])):
    if not M.find_client(kc, cid):
        kc.api("POST", "/clients", {"clientId": cid, "protocol": "openid-connect", "publicClient": False, "standardFlowEnabled": True,
                                    "redirectUris": ["https://%s.lab.example/cb" % cid], "fullScopeAllowed": False})
    cu = M.client_uuid(kc, cid)
    for r in roles:
        kc.req("POST", "/admin/realms/%s/clients/%s/roles" % (REALM, cu), json.dumps({"name": r}).encode(), {"Content-Type": "application/json"})
quiet(M.ensure_delegate_client, kc, "app-a-admin", "app-a account administrator (lab)")   # the server path
r_, out = quiet(M.cmd_roles_setup, argparse.Namespace())
check("setup: roles-setup (idp-admin.py) ran on the lab realm", not isinstance(r_, BaseException), out[-300:] if isinstance(r_, BaseException) else "")
check("setup: roles-setup prints the per-application manager as a writer of each app-a role group (never the root)",
      "membership of /app-a/administrator" in out and "app-a-user-manager" in out.split("membership of /app-a/administrator")[1].splitlines()[0]
      and "app-a-user-manager" not in [l for l in out.splitlines() if l.startswith("membership of /app-a ")][0],
      [l for l in out.splitlines() if l.startswith("membership of /app-a ") or "administrator " in l][:2])

def into(username, path):
    u = Person(username)
    kc.api("PUT", "/users/%s/groups/%s" % (u.id, M.group_by_path(kc, path)["id"]))
    return u


# ===================================================================== D1: the operator turns it on
mgr = Person("lab.dmgr.%s" % TAG)          # app-a user manager + app-a administrator
bmgr = Person("lab.dbmgr.%s" % TAG)        # app-b user manager + app-b owner (its userManagerRole)
um = Person("lab.dum.%s" % TAG)            # all-applications user manager (no app-a manager role)
plain = Person("lab.dplain.%s" % TAG)      # an ordinary app-a member
ACCT = ("account-console", "%s/realms/%s/account/" % (BASE, REALM))
for p in (mgr, bmgr, um, plain):
    tok, seen = p.sign_in(client=ACCT[0], redirect=ACCT[1])
    check("setup: %s signs in once and enrols TOTP" % p.username.split(".")[1], tok is not None, seen)
st0 = M.load_state() or M.new_state()
for p, roles in ((mgr, ["app-a-user-manager", "app-a:administrator"]), (bmgr, ["app-b-user-manager", "app-b:owner"]),
                 (um, ["idp-user-manager"])):
    r_, out = quiet(M.apply_roles, kc, M.user(kc, p.username), roles, st0)
    check("setup: the tooling grants %s %s" % (p.username.split(".")[1], roles), not isinstance(r_, BaseException), out[-200:])
kc.api("PUT", "/users/%s/groups/%s" % (plain.id, M.group_by_path(kc, "/app-a/viewer")["id"]))
ns = lambda **k: argparse.Namespace(**dict({"redirect_uri": REDIRECT, "origin": None, "client_id": OB, "app": ["app-a", "app-b"],
                                            "max_auth_age": 300, "require_dpop": False,
                                            "operations": "create,membership,status,domains-read,domains-write"}, **k))
r_, out = quiet(M.cmd_onboarding_client_setup, ns())
check("[D1] onboarding-client-setup lists domains-read and domains-write on capability 4", not isinstance(r_, BaseException), str(r_)[:120])
r_, out = quiet(M.cmd_domains_enable, argparse.Namespace(app="app-a"))
check("[D1] domains-enable app-a", not isinstance(r_, BaseException) and "keeps its own list" in out, out.strip()[:100])
DOM = "partner-%s.example.org" % TAG
P = "stig-accounts/apps/%s/allowed-domains"

# ===================================================================== D2: app-a's user manager, own token
tm, _ = mgr.sign_in(extra={"max_age": "0"})
st, hd, body = call(tm, "GET", P % "app-a")
check("[D2] GET the list: 200, fixed is the realm's list, no entries yet",
      st == 200 and isinstance(body, dict) and body.get("domains") == [] and body.get("max") == 50 and body.get("fixed"), (st, body))
check("[D2] ... with CORS for the page's origin", acao(hd) == ORIGIN, acao(hd))
st, hd, body = call(tm, "PUT", (P % "app-a") + "/" + DOM.replace("partner", "Partner"))
check("[D2] PUT the domain in capitals: 201, stored lower-case", st == 201 and body == {"domain": DOM, "added": True}, (st, body))
st, hd, body = call(tm, "PUT", (P % "app-a") + "/" + DOM)
check("[D2] PUT it again: 200, added false", st == 200 and body == {"domain": DOM, "added": False}, (st, body))
for dom, code, want_st in (("gmail.com", "public-mail-provider", 400), ("army.mil", "fixed", 409), ("*.example.org", "malformed", 400)):
    st, hd, body = call(tm, "PUT", (P % "app-a") + "/" + urllib.parse.quote(dom, safe=""))
    check("[D2] PUT %s: %d %s, with a sentence to show" % (dom, want_st, code),
          st == want_st and isinstance(body, dict) and body.get("error") == code and body.get("detail"), (st, body))
st, hd, body = call(tm, "DELETE", (P % "app-a") + "/absent-%s.example.org" % TAG)
check("[D2] DELETE an absent domain: 200, removed false", st == 200 and body.get("removed") is False, (st, body))
st, hd, body = call(tm, "GET", P % "app-a")
check("[D2] GET now: the domain listed, and the change named (when, by the manager)",
      st == 200 and body.get("domains") == [DOM] and (body.get("changed") or {}).get("by", "").startswith(mgr.username), (st, body))

# ===================================================================== D3: who may
for who, p in (("an ordinary account", plain), ("the IdP-wide user manager (no app-a manager role)", um),
               ("app-b's user manager", bmgr)):
    t_, _ = p.sign_in(extra={"max_age": "0"})
    st, _, body = call(t_, "GET", P % "app-a") if t_ else (None, None, None)
    check("[D3] %s: GET app-a's list -> 403" % who, st == 403, (st, body))
    st, _, body = call(t_, "PUT", (P % "app-a") + "/other-%s.example.org" % TAG) if t_ else (None, None, None)
    check("[D3] %s: PUT on app-a's list -> 403" % who, st == 403, (st, body))
tb, _ = bmgr.sign_in(extra={"max_age": "0"})
st, _, body = call(tb, "GET", P % "app-b")
check("[D3] app-b keeps no list: its own manager's GET -> 404", st == 404 and isinstance(body, dict) and body.get("error") == "not-found", (st, body))
st, _, body = call(tm, "GET", P % "no-such-app")
check("[D3] an unknown application -> 404", st == 404, (st, body))
r_, out = quiet(M.cmd_onboarding_client_setup, ns(operations="create,membership,status"))
t2, _ = mgr.sign_in(extra={"max_age": "0"})
st, _, body = call(t2, "GET", P % "app-a")
check("[D3] the client without domains-read: the manager's GET -> 403", st == 403, (st, body))
quiet(M.cmd_onboarding_client_setup, ns())

# ===================================================================== D4: step-up
quiet(M.cmd_onboarding_client_setup, ns(max_auth_age=30))
t_old, _ = mgr.sign_in(extra={"max_age": "600"})          # SSO: no new authentication
time.sleep(max(0, 32 - (int(time.time()) - claims(t_old)["auth_time"])))
st, hd, body = call(t_old, "PUT", (P % "app-a") + "/late-%s.example.org" % TAG)
check("[D4] a write older than max-auth-age (30 s): 401 with the RFC 9470 challenge",
      st == 401 and "insufficient_user_authentication" in hd.get("www-authenticate", ""), (st, hd.get("www-authenticate")))
st, _, body = call(t_old, "GET", P % "app-a")
check("[D4] ... while the read with the same token still works", st == 200, st)
quiet(M.cmd_onboarding_client_setup, ns())

# ===================================================================== D5: creates
tm, _ = mgr.sign_in(extra={"max_age": "0"})
A_ROLE = "/app-a/viewer"; B_ROLE = "/app-b/member"
def create(tok, n, dom, group):
    return call(tok, "POST", "stig-accounts/users", {"username": "lab.dnew%d.%s" % (n, TAG), "email": "lab.dnew%d.%s@%s" % (n, TAG, dom),
                                                     "firstName": "New", "lastName": "Domain", "group": group})
st, _, body = create(tm, 1, DOM, A_ROLE)
check("[D5] a create at the added domain into app-a: 201", st == 201, (st, body))
st, _, body = create(tb, 2, DOM, B_ROLE)
check("[D5] the same domain into app-b (which keeps no list), by app-b's manager: 403", st == 403, (st, body))

# ===================================================================== D6, D7: the realm's deny list revokes at once
ra = kc.api("GET", "") or {}; at = dict(ra.get("attributes") or {}); old_deny = at.get(M.APP_EMAIL_DOMAINS_DENY_ATTR)
at[M.APP_EMAIL_DOMAINS_DENY_ATTR] = DOM; kc.api("PUT", "", dict(ra, attributes=at))      # read-modify-write: PUT replaces the map
st, _, body = create(tm, 3, DOM, A_ROLE)
check("[D6] the realm denies the domain: a create at it in app-a -> 403 at once", st == 403, (st, body))
rep = M.app_domain_report(kc)
check("[D7] the guard reports the denied entry (STIG-APP-DOMAIN-STALE), changing nothing",
      any("STIG-APP-DOMAIN-STALE" in l and DOM in l for l in rep), rep)
st, _, body = call(tm, "DELETE", (P % "app-a") + "/" + DOM)
check("[D6] DELETE the denied entry: 200, removed (never refused for what the domain is now)",
      st == 200 and body == {"domain": DOM, "removed": True}, (st, body))
check("[D7] the guard then reports nothing for app-a", not any("app-a" in l for l in M.app_domain_report(kc)), M.app_domain_report(kc))
ra = kc.api("GET", "") or {}; at = dict(ra.get("attributes") or {})
if old_deny is None: at.pop(M.APP_EMAIL_DOMAINS_DENY_ATTR, None)
else: at[M.APP_EMAIL_DOMAINS_DENY_ATTR] = old_deny
kc.api("PUT", "", dict(ra, attributes=at))

# ===================================================================== D8: the write limit
codes = []
for i in range(25):
    st, _, _ = call(tm, "PUT" if i % 2 == 0 else "DELETE", (P % "app-a") + "/rate-%s.example.org" % TAG)
    codes.append(st)
ok_ = [c for c in codes if c in (200, 201)]
check("[D8] 20 writes per caller per hour (PUT and DELETE together, the earlier ones counted): then 429 rate",
      429 in codes and codes.index(429) <= 20 and all(c == 429 for c in codes[codes.index(429):]), codes)

# ===================================================================== D9: audit
evs = kc.api("GET", "/admin-events?max=500&resourceTypes=GROUP") or []
mine = [e for e in evs if "stig-accounts/apps/app-a/allowed-domains/%s" % DOM in (e.get("resourcePath") or "")]
check("[D9] the add and the remove are GROUP admin events at stig-accounts/apps/app-a/allowed-domains/<domain>",
      {e.get("operationType") for e in mine} >= {"CREATE", "DELETE"}, [(e.get("operationType"), e.get("resourcePath")) for e in mine][:4])
check("[D9] ... naming the manager", mine and all(e["authDetails"].get("userId") == mgr.id for e in mine),
      [e["authDetails"].get("userId") for e in mine][:4])

# ---- cleanup of what this test changed in the lab realm (the container is thrown away anyway)
quiet(M.cmd_domains_disable, argparse.Namespace(app="app-a", force=True))
print("\n%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
