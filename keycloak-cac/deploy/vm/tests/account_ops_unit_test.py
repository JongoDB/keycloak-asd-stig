#!/usr/bin/env python3
"""Offline checks of idp-admin.py's account-operator rules: which members the guard removes.
Run: IDP_ADMIN_CONFIG=tests/fixtures/idp-admin.test.json python3 tests/account_ops_unit_test.py"""
import importlib.machinery, importlib.util, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(HERE, "fixtures", "idp-admin.test.json"))
ld = importlib.machinery.SourceFileLoader("idp_admin", os.path.join(HERE, "..", "host", "idp-admin.py"))
spec = importlib.util.spec_from_loader("idp_admin", ld); m = importlib.util.module_from_spec(spec); sys.argv = ["idp-admin.py"]; ld.exec_module(m)
res = []
def t(name, got, want):
    res.append(got == want); print("%s  %-70s got %r" % ("PASS" if got == want else "FAIL", name, got))
U = lambda i, en=True: {"id": i, "username": "u." + i, "enabled": en}
admins, holders = {"adm"}, {"ok", "adm"}
f = lambda ms: sorted(x["id"] for x, _ in m.account_ops_findings(None, "app-b", "MANAGER", ms, lambda u: u in admins, lambda u: u in holders))
t("a holder of the role who is not an administrator stays", f([U("ok")]), [])
t("an administrator is removed", f([U("adm")]), ["adm"])
t("a member without the role is removed", f([U("norole")]), ["norole"])
t("a disabled member is removed", f([U("ok", False)]), ["ok"])
t("the group's path", m.account_ops_path("app-a"), "/operators/app-a-account-ops")
t("account-ops operations are offered to onboarding clients", {"unlink-cac", "replace-cac"} <= set(m.ONBOARDING_PORTAL_OPS), True)
# a pending REPLACE request ("<ms> replace") is a live link request, not an expired one
now_ = 1_800_000_000_000
def links(v):
    real = m.paged
    m.paged = lambda kc, path, page=100: [{"username": "u.x", "attributes": {m.CARD_LINK: [v]}}]
    try:
        return m.card_links(None, now_)
    finally:
        m.paged = real
ex, pe = links("%d replace" % (now_ - 86_400_000))
t("a day-old '<ms> replace' request is PENDING, not expired", (len(ex), len(pe)), (0, 1))
ex, pe = links("%d admin" % (now_ - 86_400_000))
t("a day-old '<ms> admin' request is still pending", (len(ex), len(pe)), (0, 1))
ex, pe = links("%d replace" % (now_ - 8 * 86_400_000))
t("an eight-day-old replace request is expired", (len(ex), len(pe)), (1, 0))
ex, pe = links("%d bogus" % (now_ - 86_400_000))
t("an unknown suffix is unreadable (expired)", (len(ex), len(pe)), (1, 0))
# roles-setup records the role an operator must hold on the group; the extension checks it per call
t("the requires attribute of an app's account-ops group", m.account_ops_requires("app-b"), "app-b:%s" % m.APP_USER_MANAGERS.get("app-b"))
# the guard: a permission over ALL groups or ALL users held by a non-administrator policy is a finding
P = lambda name, rtype, res, pols: {"name": name, "resourceType": rtype, "resources": res, "policies": pols}
perms = [
    P("all groups, a delegate", "Groups", [], ["delegates of /app-b"]),
    P("all users via the type entry, a delegate", "Users", ["Users"], ["delegates of /app-b"]),
    P("all groups, administrators only", "Groups", [], [m.ADMIN_POLICY]),
    P("named groups, a delegate", "Groups", ["6f1d2c3b-4a59-4e68-8b7a-1c2d3e4f5a6b"], ["delegates of /app-b"]),
    P("a client permission", "Clients", [], ["delegates of /app-b"]),
]
t("guard: all-groups / all-users permissions held by non-administrators are findings",
  sorted(m.all_scope_permission_findings(perms)), ["all groups, a delegate", "all users via the type entry, a delegate"])
# the guard: each configured app's account-ops group must name exactly its own manager role
_app = sorted(m.APP_USER_MANAGERS)[0]; _want = m.account_ops_requires(_app)
t("requires: the right value is no finding", m.account_ops_requires_finding(_app, {"attributes": {m.ACCOUNT_OPS_REQUIRES: [_want]}}), None)
t("requires: missing is a finding", m.account_ops_requires_finding(_app, {"attributes": {}}) is not None, True)
t("requires: no attributes at all is a finding", m.account_ops_requires_finding(_app, {}) is not None, True)
t("requires: a weaker role is a finding", m.account_ops_requires_finding(_app, {"attributes": {m.ACCOUNT_OPS_REQUIRES: ["%s:READER" % _app]}}) is not None, True)
t("requires: another client is a finding", m.account_ops_requires_finding(_app, {"attributes": {m.ACCOUNT_OPS_REQUIRES: ["other:%s" % m.APP_USER_MANAGERS[_app]]}}) is not None, True)
t("requires: two values (one right) is a finding", m.account_ops_requires_finding(_app, {"attributes": {m.ACCOUNT_OPS_REQUIRES: [_want, "x:y"]}}) is not None, True)
import json, subprocess, tempfile
base = json.load(open(os.environ["IDP_ADMIN_CONFIG"]))
def loads_with(app_id):
    c = json.loads(json.dumps(base)); apps = c.setdefault("applications", {})
    apps[app_id] = {}
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False); json.dump(c, f); f.close()
    r = subprocess.run([sys.executable, os.path.join(HERE, "..", "host", "idp-admin.py"), "--help"], env=dict(os.environ, IDP_ADMIN_CONFIG=f.name),
                       capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr)[-160:]
for bad in ("operators", "roles", "x-account-ops"):
    ok_, out = loads_with(bad)
    t("an application named %r is refused at load (reserved)" % bad, (ok_, "reserved" in out), (False, True))
ok_, out = loads_with("app-z")
t("an ordinary application name still loads", ok_, True)
print("%d/%d passed" % (sum(res), len(res))); sys.exit(0 if all(res) else 1)
