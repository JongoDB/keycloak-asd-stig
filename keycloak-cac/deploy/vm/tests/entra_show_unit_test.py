#!/usr/bin/env python3
"""Unit test of idp-admin.py entra-show with a fake Keycloak - no live call, no root, runs anywhere.

entra-show is the read the live steps quote before and after a change to the Entra provider or its post-broker flow:

  - it prints the provider (its own fields and an allow-list of non-secret settings; every other setting by NAME only),
    its mappers (name, type, sync mode only) and its post-broker flow (every execution, nested ones included, with its
    configuration's key names only) - as text, and the same as JSON with --json;
  - it never prints a value outside that allow-list: planted secret-looking values in the provider's settings, the
    mappers' configuration and the flow's configuration must not appear anywhere in its output;
  - it is read-only: the admin client it uses refuses any method but GET before sending; it runs without the
    one-at-a-time lock (no lock file is created); it writes no file;
  - a missing provider is one line and a non-zero exit.

  python3 entra_show_unit_test.py [--admin ../host/idp-admin.py]
"""
import argparse, contextlib, importlib.machinery, importlib.util, io, json, os, re, sys, tempfile, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument("--admin", default=os.path.join(HERE, "..", "host", "idp-admin.py"))
args = ap.parse_args()
os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(HERE, "fixtures", "idp-admin.test.json"))
ld = importlib.machinery.SourceFileLoader("idp_admin", args.admin)
spec = importlib.util.spec_from_loader("idp_admin", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)

res = []
def check(n, ok, d=""):
    res.append(bool(ok)); print("%s  %-100s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

# planted values: none may ever be printed
SECRET, OTHER_SECRET, MAPPER_SECRET, FLOW_SECRET = ("planted-%s-9f3c" % w for w in ("client-secret", "other-setting", "mapper-config", "flow-config"))
ISSUER = "https://login.example.test/tenant-0000/v2.0"
CLIENT_ID = "11111111-2222-4333-8444-555555555555"
PB = "STIG Post Broker Login"

class FakeKC:
    """The parts of the admin API entra-show reads: one provider, its mappers, its post-broker flow and configs."""
    def __init__(self, provider=True):
        self.requests = []
        self.provider = {"alias": "entra", "providerId": "oidc", "enabled": True, "hideOnLogin": False,
                         "firstBrokerLoginFlowAlias": "STIG First Broker Login", "postBrokerLoginFlowAlias": PB,
                         "config": {"issuer": ISSUER, "clientId": CLIENT_ID, "clientSecret": SECRET, "clientAuthMethod": "client_secret_post",
                                    "tokenUrl": "https://login.example.test/token", "defaultScope": "openid profile",
                                    "syncMode": "IMPORT", "pkceEnabled": "true", "claimFilterName": "preferred_username",
                                    "someFutureSetting": OTHER_SECRET}} if provider else None
        self.mappers = [{"id": "m%d" % i, "name": n, "identityProviderAlias": "entra", "identityProviderMapper": t,
                         "config": dict(c, syncMode=s)}
                        for i, (n, t, s, c) in enumerate((
                            ("username from UPN", "oidc-username-idp-mapper", "IMPORT", {"template": "${CLAIM.upn | localpart | lowercase}"}),
                            ("entra vouched oid", "oidc-user-attribute-idp-mapper", "IMPORT", {"claim": "oid", "user.attribute": MAPPER_SECRET}),
                            ("amr evidence", "oidc-user-attribute-idp-mapper", "FORCE", {"claim": "amr", "user.attribute": "entra_amr"})))]
        self.execs = [
            {"id": "e1", "level": 0, "index": 0, "requirement": "CONDITIONAL", "displayName": PB + " - MFA when the provider did not vouch", "authenticationFlow": True},
            {"id": "e2", "level": 1, "index": 0, "requirement": "REQUIRED", "displayName": "conditional-stig-idp-mfa-unproven",
             "providerId": "conditional-stig-idp-mfa-unproven", "authenticationConfig": "c1"},
            {"id": "e3", "level": 1, "index": 1, "requirement": "CONDITIONAL", "displayName": PB + " - administrators: a factor already enrolled", "authenticationFlow": True},
            {"id": "e4", "level": 2, "index": 0, "requirement": "REQUIRED", "displayName": "conditional-stig-administrator", "providerId": "conditional-stig-administrator"},
            {"id": "e5", "level": 2, "index": 1, "requirement": "REQUIRED", "displayName": "stig-admin-second-factor-required", "providerId": "stig-admin-second-factor-required"},
            {"id": "e6", "level": 1, "index": 2, "requirement": "REQUIRED", "displayName": "OTP Form", "providerId": "auth-otp-form"},
            {"id": "e7", "level": 0, "index": 1, "requirement": "REQUIRED", "displayName": "idp-require-admin-attribute-match", "providerId": "idp-require-admin-attribute-match"}]
        self.cfgs = {"c1": {"id": "c1", "alias": "idp-mfa", "config": {"stig.idp-mfa.trusted-tenants": FLOW_SECRET, "stig.idp-mfa.accept-amr": "mfa"}}}
    def api(self, method, path, obj=None, ok=(200, 201, 204), ok404=False):
        p = urllib.parse.unquote(urllib.parse.urlparse(path).path)
        self.requests.append((method, p))
        if method != "GET":
            return None
        if p == "/identity-provider/instances/entra":
            r = self.provider
        elif p == "/identity-provider/instances/entra/mappers":
            r = self.mappers if self.provider else None
        elif p == "/authentication/flows/%s/executions" % PB:
            r = self.execs
        elif p.startswith("/authentication/config/"):
            r = self.cfgs.get(p.rsplit("/", 1)[1])
        else:
            r = None
        if r is None:
            if ok404:
                return None
            raise SystemExit("%s %s -> 404" % (method, path))
        return json.loads(json.dumps(r))

CWD = tempfile.mkdtemp(prefix="entra-show-cwd-")           # every run happens here; it must stay empty
def run(argv, kc, lock, split=False):
    """parse + run_command as the host's __main__ does, in the empty CWD; (exit code, combined output), or with split
    (exit code, stdout, stderr). Never raises."""
    # as on the IdP host: a config present, so run_command takes the lock for any command not in READ_ONLY_COMMANDS
    # (with no config it runs every command unlocked, and the lock check below would prove nothing)
    M.KC = lambda: kc; M.LOCK = lock; M.CFG = dict(M.CFG or {}, CAC_PUBLIC_URL="https://idp.example.test")
    out = io.StringIO(); err = io.StringIO() if split else out; code = 0; here = os.getcwd(); os.chdir(CWD)
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            M.run_command(M.parse_cli(argv))
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        except Exception as e:                      # reported as a failure of the assertions below, not a crash
            code = "raised %s: %s" % (type(e).__name__, e)
        finally:
            os.chdir(here)
    return (code, out.getvalue(), err.getvalue()) if split else (code, out.getvalue())

tmp = tempfile.mkdtemp(prefix="entra-show-test-")
lock = os.path.join(tmp, "state", "idp-admin.lock")
before = sorted(os.listdir(tmp))

kc = FakeKC(); code, text = run(["entra-show"], kc, lock)
check("entra-show runs and exits 0", code == 0, (code, text[-300:]))
check("... the provider: alias, type, enabled, hidden or not, both flow aliases",
      all(s in text for s in ("entra", "oidc", PB, "STIG First Broker Login")) and "enabled" in text, text[:300])
check("... the allow-listed settings with their values (issuer, clientId, clientAuthMethod, defaultScope, claimFilterName)",
      all(s in text for s in (ISSUER, CLIENT_ID, "client_secret_post", "openid profile", "preferred_username")))
check("... any other setting by NAME only (clientSecret, someFutureSetting named)", "clientSecret" in text and "someFutureSetting" in text)
check("... every mapper by name, type and sync mode (the retired one too)",
      all(s in text for s in ("username from UPN", "entra vouched oid", "amr evidence", "oidc-username-idp-mapper",
                              "oidc-user-attribute-idp-mapper", "FORCE")))
check("... the post-broker flow: every execution, nested ones included, with its requirement",
      all(s in text for s in ("conditional-stig-idp-mfa-unproven", "conditional-stig-administrator",
                              "stig-admin-second-factor-required", "auth-otp-form", "idp-require-admin-attribute-match", "CONDITIONAL")))
check("... a configuration's key NAMES (stig.idp-mfa.trusted-tenants)", "stig.idp-mfa.trusted-tenants" in text)
leaked = [s for s in (SECRET, OTHER_SECRET, MAPPER_SECRET, FLOW_SECRET, "localpart") if s in text]
check("... NO planted value anywhere: the client secret, an unknown setting, a mapper's config, a flow config", code == 0 and not leaked, leaked)
check("... read-only: every request it made was a GET", kc.requests and all(m == "GET" for m, _ in kc.requests),
      [r for r in kc.requests if r[0] != "GET"][:3])
check("... no lock taken: no lock file, nothing written under the state directory", code == 0 and sorted(os.listdir(tmp)) == before,
      os.listdir(tmp))

kc = FakeKC(); code, js = run(["entra-show", "--json"], kc, lock)
try:
    d = json.loads(js)
except ValueError:
    d = None
check("entra-show --json: one JSON object with provider, mappers and flow", isinstance(d, dict) and {"provider", "mappers", "flow"} <= set(d),
      js[:200])
d = d if isinstance(d, dict) else {}
prov = d.get("provider") or {}
check("... the provider's allow-listed settings as values; every other setting's name listed, never its value",
      (prov.get("settings") or {}).get("issuer") == ISSUER and "clientSecret" not in (prov.get("settings") or {})
      and {"clientSecret", "someFutureSetting"} <= set(prov.get("otherSettingNames") or []), prov)
check("... mappers: name, type and syncMode each, and nothing else",
      [sorted(m) for m in d.get("mappers") or []] == [["name", "syncMode", "type"]] * 3
      and (d.get("mappers") or [{}])[2].get("syncMode") == "FORCE", d.get("mappers"))
ex = (d.get("flow") or {}).get("executions") or []
check("... the flow: all 7 executions in order with their levels; the condition's configuration key names only",
      [e.get("level") for e in ex] == [0, 1, 1, 2, 2, 1, 0]
      and (ex[1:2] or [{}])[0].get("configKeys") == ["stig.idp-mfa.accept-amr", "stig.idp-mfa.trusted-tenants"], ex[:2])
leaked = [s for s in (SECRET, OTHER_SECRET, MAPPER_SECRET, FLOW_SECRET, "localpart") if s in js]
check("... NO planted value anywhere in the JSON", d and not leaked, leaked)
check("... read-only here too: GET only", kc.requests and all(m == "GET" for m, _ in kc.requests))

kc = FakeKC(provider=False); code, text = run(["entra-show"], kc, lock)
check("no such provider: a non-zero exit and one line", code not in (0, None) and len(text.strip().splitlines()) == 1, (code, text[-300:]))
kc = FakeKC(provider=False); code, so, se = run(["entra-show"], kc, lock, split=True)
check("... and that line goes to stderr, nothing to stdout", code not in (0, None) and not so.strip() and len(se.strip().splitlines()) == 1,
      (code, so[-100:], se[-200:]))

# entra-show talks to Keycloak only through the read-only client
built = []
class RecordingReadOnlyKC(getattr(M, "ReadOnlyKC", object)):
    def __init__(self, kc):
        built.append(kc); super().__init__(kc)
real_ro = getattr(M, "ReadOnlyKC", None)
if real_ro:
    M.ReadOnlyKC = RecordingReadOnlyKC
kc = FakeKC(); code, text = run(["entra-show"], kc, lock)
if real_ro:
    M.ReadOnlyKC = real_ro
check("entra-show wraps the admin client it's given in the read-only client", real_ro is not None and code == 0 and built == [kc],
      (code, len(built)))

# no name in the allow-list looks like a secret
names = list(getattr(M, "ENTRA_SHOW_SETTINGS", None) or [])
looks = [n for n in names if re.search(r"secret|password|credential|private|assertion|token(?!url)", n, re.I)]
check("no setting name printed with its value looks like a secret", names and not looks, looks or "no ENTRA_SHOW_SETTINGS")

check("every run left its working directory empty (entra-show writes no file there)", not os.listdir(CWD), os.listdir(CWD))

# the admin client entra-show uses refuses a write itself, before anything is sent
ro = getattr(M, "ReadOnlyKC", None)
def refuses(method):
    """(refused, requests the fake received) for one write through the read-only client."""
    kc = FakeKC()
    if ro is None:
        return False, []
    try:
        ro(kc).api(method, "/identity-provider/instances/entra/mappers", {"name": "x"})
    except SystemExit:
        return True, kc.requests
    return False, kc.requests
for m in ("POST", "PUT", "DELETE"):
    refused, sent = refuses(m)
    check("the read-only admin client refuses a %s before sending it" % m, refused and not sent, (refused, sent))
kc = FakeKC(); got = ro(kc).api("GET", "/identity-provider/instances/entra") if ro else None
check("... and passes a GET through unchanged", ro is not None and (got or {}).get("alias") == "entra" and kc.requests == [
    ("GET", "/identity-provider/instances/entra")], kc.requests)

n = sum(res); print("\n%d/%d passed" % (n, len(res))); sys.exit(0 if n == len(res) else 1)
