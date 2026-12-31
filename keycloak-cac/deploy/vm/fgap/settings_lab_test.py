#!/usr/bin/env python3
"""The email-domains setting (stig-accounts/settings/email-domains), its routes proved against a real, throwaway Keycloak.

Runs exactly as onboarding_lab_test.py does (fgap/onboarding_lab.sh <image> <checkout> <report> settings_lab_test.py):
inside the network namespace of a throwaway keycloak-cac container in lab mode, driving idp-admin.py's own code
(roles-setup, apply_roles, onboarding-client-setup) and the stig-extensions built into the image under test.

  S1  the image states admin-API profile capability 4, and onboarding-client-setup lists email-domains on it.
  S2  a direct member of /roles/idp-email-domains-manager who is an IdP user manager, through the onboarding client:
      GET (the default .mil, the version of the unset value); PUT with that version (200; the realm attribute is
      exactly the stored list; an admin event); PUT with the old version (409, nothing written); a bad entry (400,
      named); a stale sign-in (401 with the step-up challenge); an unknown setting (404).
  S3  who is refused (403): an IdP auditor who is a direct member of the settings group (it holds query-users too),
      and a user manager who is not a member.
  S4  the caller's rate comes first, and a version is written once: a non-member's refused GETs spend its read rate
      (429 within 60 a minute, never more 403s); two PUTs of the same version at once (one 200, one 409, the
      stored value is the winner's); a member's refused PUTs (400) spend its write rate (429 within 20 an hour).

  settings_lab_test.py --cacert root.crt --skill-scripts <keycloak-asd-stig/scripts> [--realm dod-cac]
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

TMP = tempfile.mkdtemp(prefix="onb-lab-")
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
        if k == "page" and 'id="stig-card-other"' in p:   # the card-first page: take "another sign-in method"
            act, f = E.form(p, "stig-card-other"); f["cancel"] = "other"
            k, u, p = self.b.go(act, f, redirect)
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

# ===================================================================== setup
cap = M.gate_capability(kc, M.GATE_ADMIN_API_PROFILE_KEY)
check("[S1] the image under test states the admin-API profile capability 4 (email-domains)", cap == 4, "marker %s" % cap)
for cid, roles in (("app-a", list(APP_A_ROLES) + ["partner-reader", "partner-auditor", "partner-lead", "contractor"]),
                   ("app-b", ["owner", "maintainer", "reviewer", "member"])):
    if not M.find_client(kc, cid):
        kc.api("POST", "/clients", {"clientId": cid, "protocol": "openid-connect", "publicClient": False, "standardFlowEnabled": True,
                                    "redirectUris": ["https://%s.lab.example/cb" % cid], "fullScopeAllowed": False})
    cu = M.client_uuid(kc, cid)
    for r in roles:
        kc.req("POST", "/admin/realms/%s/clients/%s/roles" % (REALM, cu), json.dumps({"name": r}).encode(), {"Content-Type": "application/json"})
r_, out = quiet(M.cmd_roles_setup, argparse.Namespace())
check("setup: roles-setup ran, and created /roles/idp-email-domains-manager", not isinstance(r_, BaseException)
      and M.group_by_path(kc, "/roles/idp-email-domains-manager") is not None, out[-300:] if isinstance(r_, BaseException) else "")
ns = lambda **k: argparse.Namespace(**dict({"redirect_uri": REDIRECT, "origin": None, "client_id": OB, "app": ["app-a"], "max_auth_age": 300,
                                            "require_dpop": False, "operations": "create,setup-email,membership,email-domains"}, **k))
r_, out = quiet(M.cmd_onboarding_client_setup, ns())
check("[S1] onboarding-client-setup lists email-domains on this image", not isinstance(r_, BaseException)
      and "email-domains" in (((M.find_client(kc, OB) or {}).get("attributes") or {}).get(M.ONBOARDING_OPS_ATTR) or ""), out[-300:])

G = "/roles/idp-email-domains-manager"
um = Person("lab.um.%s" % TAG)          # an IdP user manager, a member of the settings group: allowed
aud = Person("lab.aud.%s" % TAG)        # an IdP auditor (holds query-users too), a direct member of it: refused
um2 = Person("lab.umx.%s" % TAG)        # an IdP user manager, not a member: refused
ACCT = ("account-console", "%s/realms/%s/account/" % (BASE, REALM))
for p in (um, aud, um2):
    tok, seen = p.sign_in(client=ACCT[0], redirect=ACCT[1])
    check("setup: %s signs in once as an ordinary account and enrols TOTP" % p.username.split(".")[1],
          tok is not None and "login-login-config-totp" in seen, seen)
st0 = M.load_state() or M.new_state()
for p, roles in ((um, ["idp-user-manager", "idp-email-domains-manager"]), (aud, ["idp-auditor"]), (um2, ["idp-user-manager"])):
    r_, out = quiet(M.apply_roles, kc, M.user(kc, p.username), roles, st0)
    check("setup: the tooling grants %s %s" % (p.username.split(".")[1], roles), not isinstance(r_, BaseException),
          (out[-200:] + (" | %s" % str(r_)[:200] if isinstance(r_, BaseException) else "")).strip())
# the auditor joins the settings group by hand, past the tooling's refusal: the extension must refuse it on its own
kc.api("PUT", "/users/%s/groups/%s" % (aud.id, M.group_by_path(kc, G)["id"]))
check("setup: the auditor is a direct member of %s (added by hand)" % G, G in M.admin_paths(kc, aud.id), M.admin_paths(kc, aud.id))

ATTR = "stig.accounts.email-domains"
def stored():
    return ((kc.api("GET", "") or {}).get("attributes") or {}).get(ATTR)
def sha(s):
    return hashlib.sha256((s or "").encode()).hexdigest()
P = "stig-accounts/settings/email-domains"

# ===================================================================== S2: the member
tm, seen = um.sign_in()
check("[S2] the member signs in through %s (password + OTP)" % OB, tm is not None, seen)
tm = tm or {"access_token": ""}
before = stored()
st, hd, body = call(tm, "GET", P)
check("[S2] GET: 200 (+ CORS), the default .mil, default true, the version of the unset value",
      st == 200 and acao(hd) == ORIGIN and isinstance(body, dict) and body.get("domains") == [".mil"] and body.get("default") is True
      and body.get("version") == sha(before), (st, body, before))
v0 = body.get("version") if isinstance(body, dict) else None
st, hd, body = call(tm, "PUT", P, {"domains": [".mil", ".gov", "Example.ORG"], "version": v0})
now = stored()
check("[S2] PUT with that version: 200, and the realm attribute is exactly the stored list", st == 200 and now == ".mil,.gov,example.org"
      and isinstance(body, dict) and body.get("version") == sha(now), (st, body, now))
st, hd, body = call(tm, "PUT", P, {"domains": [".mil"], "version": v0})
check("[S2] PUT with the version read before that change: 409, nothing written", st == 409 and stored() == now, (st, body, stored()))
st, hd, body = call(tm, "PUT", P, {"domains": [".mil", "*.com"], "version": sha(now)})
check("[S2] PUT with a bad entry: 400, naming it, nothing written", st == 400 and "*.com" in json.dumps(body) and stored() == now, (st, body))
st, hd, body = call(tm, "GET", "stig-accounts/settings/other")
# through an onboarding client the admin-API profile refuses any path outside it before the route (fail closed), so an
# unknown setting is that 403, never the route's 404
check("[S2] an unknown setting: 403 from the admin-API profile (outside it), not the route's 404",
      st == 403 and isinstance(body, dict) and body.get("error") == "not allowed", (st, body))
# a new account is never created into a /roles group: the settings group is one, whatever the caller manages. The 403
# alone cannot tell this rule from "not a group the caller manages", so the launcher's [log] check reads the reason.
UR = "lab.roles.%s" % TAG
st, _, body = call(tm, "POST", "stig-accounts/users", {"username": UR, "email": "%s@lab.example.mil" % UR,
                                                        "firstName": "Roles", "lastName": "Group", "group": G})
check("[S2] create into the settings group (a /roles group): 403, and no such account",
      st == 403 and not kc.api("GET", "/users?exact=true&username=%s" % UR), (st, body))
evs = kc.api("GET", "/admin-events?max=200") or []
ours = [e for e in evs if e.get("operationType") == "UPDATE" and "email-domains" in (e.get("resourcePath") or "")]
rep_ = js(ours[0].get("representation") or "{}") if ours else {}
check("[S2] the change is an admin event naming the caller, with added and removed",
      bool(ours) and (ours[0].get("authDetails") or {}).get("userId") == um.id and isinstance(rep_, dict)
      and sorted(rep_.get("added") or []) == [".gov", "example.org"] and rep_.get("removed") == [], (len(ours), rep_))

# ===================================================================== S3: who is refused
ta, seen = aud.sign_in()
check("[S3] the auditor signs in through %s" % OB, ta is not None, seen)
ta = ta or {"access_token": ""}
st, _, body = call(ta, "GET", P)
st2, _, body2 = call(ta, "PUT", P, {"domains": [".mil"], "version": sha(stored())})
check("[S3] an IdP auditor who is a direct member of the settings group: GET 403 and PUT 403, nothing written",
      st == 403 and st2 == 403 and stored() == now, (st, st2))
tu, seen = um2.sign_in()
tu = tu or {"access_token": ""}
st, _, body = call(tu, "GET", P)
check("[S3] an IdP user manager who is not a member: GET 403", st == 403, (st, body))

# ===================================================================== S2: step-up
quiet(M.cmd_onboarding_client_setup, ns(max_auth_age=30))
time.sleep(35)
st, hd, body = call(tm, "PUT", P, {"domains": [".mil"], "version": sha(stored())})
check("[S2] a PUT whose sign-in is older than max-auth-age (30 s): 401 with the step-up challenge, nothing written",
      st == 401 and "insufficient_user_authentication" in (hd.get("www-authenticate") or "") and stored() == now, (st, hd.get("www-authenticate")))
st, _, body = call(tm, "GET", P)
check("[S2] ... while a GET with the same token still works (200)", st == 200, st)
quiet(M.cmd_onboarding_client_setup, ns())

# ===================================================================== S4: rate first, one write per version
# a non-member's GETs are refused (403), and each one spends its read rate: a 429 comes within the minute's 60
# (it spent one in S3, possibly freed since), and nothing but 403 before it
seen4 = []
for _ in range(62):
    st, _, _ = call(tu, "GET", P)
    seen4.append(st)
    if st == 429:
        break
check("[S4] a non-member's refused GETs spend its read rate: 403s, then 429 within 61 calls",
      seen4[-1:] == [429] and set(seen4[:-1]) <= {403} and len(seen4) <= 61, (len(seen4), sorted(set(seen4))))
# two PUTs carrying the same version at once: one is written, the other 409, and the stored value is the winner's
import threading
v = sha(stored())
lists = [[".mil", "race-a.example"], [".mil", "race-b.example"]]
out4 = [None, None]
go = threading.Barrier(2)
def put(i):
    go.wait()
    out4[i] = call(tm, "PUT", P, {"domains": lists[i], "version": v})[0]
ts = [threading.Thread(target=put, args=(i,)) for i in range(2)]
[t.start() for t in ts]
[t.join(60) for t in ts]
won = [i for i in range(2) if out4[i] == 200]
check("[S4] two PUTs of the same version at once: one 200 and one 409, and the stored value is the 200's",
      sorted(out4, key=str) == [200, 409] and len(won) == 1 and stored() == ",".join(lists[won[0]]), (out4, stored()))
now = stored()
# a member's refused PUTs (a bad entry, 400) spend its write rate: a 429 within the hour's 20, nothing written
seen4 = []
for _ in range(21):
    st, _, _ = call(tm, "PUT", P, {"domains": [".mil", "*.com"], "version": sha(stored())})
    seen4.append(st)
    if st == 429:
        break
check("[S4] a member's refused PUTs (400) spend its write rate: 400s, then 429 within 20 writes, nothing written",
      seen4[-1:] == [429] and set(seen4[:-1]) <= {400} and stored() == now, (len(seen4), sorted(set(seen4))))

# V-222447: one request carrying a Referer with a query, a fragment and digits, for the launcher's server-log gate
st_r, _, _ = raw("GET", "/realms/%s/.well-known/openid-configuration" % REALM, None,
                 {"Referer": "https://portal.lab.example/admin/settings/1234567890?q=x#frag"})
check("[log] a request with a Referer (query, fragment, digits in its path) is served", st_r == 200, st_r)

n = sum(res)
print("\n%d/%d passed" % (n, len(res)))
sys.exit(0 if n == len(res) else 1)
