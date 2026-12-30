#!/usr/bin/env python3
"""Unit test of the settings role groups (/roles/idp-email-domains-manager): who may be granted one, that it carries
no realm-management role, and that the stale-application report never mistakes it for an application's user-manager
group. No Keycloak, no root.

  python3 settings_role_unit_test.py
"""
import importlib.machinery, importlib.util, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(HERE, "fixtures", "idp-admin.test.json"))
ld = importlib.machinery.SourceFileLoader("idp_admin", os.path.join(HERE, "..", "host", "idp-admin.py"))
spec = importlib.util.spec_from_loader("idp_admin", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)

res = []
def check(n, ok, d=""): res.append(bool(ok)); print("%s  %-96s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

G = "idp-email-domains-manager"
check("the email-domains setting's group is /roles/%s" % G, M.SETTINGS_ROLE_GROUPS == {"email-domains": G}, M.SETTINGS_ROLE_GROUPS)
check("it is a role group roles-setup creates, carrying no realm-management role", M.ROLE_GROUPS.get(G) == [], M.ROLE_GROUPS.get(G))
check("granting it is an administrator grant (recorded in the allowlist, like every /roles group)", M.admin_role_args([G]) == [G])

# who may be granted it: an IdP user manager or administrator (held now, or granted in the same command); nobody else
UM, ADM = "/roles/idp-user-manager", "/roles/idp-admin"
for label, roles, held, refused in (
        ("an IdP user manager", [G], [UM], False),
        ("an IdP administrator", [G], [ADM], False),
        ("an account granted idp-user-manager in the same command", [G, "idp-user-manager"], [], False),
        ("an account that is no user manager", [G], [], True),
        ("an IdP auditor only", [G], ["/roles/idp-auditor"], True),
        ("an application's user manager only (app-scoped)", [G], ["/roles/app-a-user-manager"], True)):
    why = M.settings_role_refusal(roles, held)
    check("grant %s to %s: %s" % (G, label, "REFUSED, naming the group" if refused else "allowed"),
          (why is not None and G in why) if refused else why is None, why)
check("a grant naming no settings group: never refused here", M.settings_role_refusal(["idp-auditor"], []) is None)

# the grant command itself refuses before it writes anything (an account that is no user manager)
import argparse
class GK:
    def __init__(self): self.writes = []
    def api(self, method, path, obj=None, ok=(200, 201, 204), ok404=False):
        if method != "GET":
            self.writes.append((method, path)); return None
        return []
gk = GK()
saved = (M.KC, M.user, M.admin_paths, M.load_state)
M.KC = lambda: gk
M.user = lambda kc, name: {"id": "u9", "username": name}
M.admin_paths = lambda kc, uid: []
M.load_state = lambda: {"pending": {}}
try:
    M.cmd_grant(argparse.Namespace(username="someone", roles=[G], reset_credentials=False, email=None, clear_bindings=False))
    r = None
except SystemExit as e:
    r = e
except Exception as e:            # went past the refusal into a Keycloak call the fake does not answer
    r = e
M.KC, M.user, M.admin_paths, M.load_state = saved
check("grant %s to an account that is no user manager: the command is REFUSED before any write" % G,
      isinstance(r, SystemExit) and "REFUSED" in str(r) and G in str(r) and not gk.writes, (str(r)[:100], gk.writes))

# the other ways a /roles group is given (invite, a pending promotion, apply_roles): the same refusal, before any write
def attempt(fn):
    try:
        fn(); return None
    except SystemExit as e:
        return e
    except Exception as e:            # went past the refusal into a Keycloak call the fake does not answer
        return e
saved = (M.KC, M.user, M.admin_paths, M.load_state)
M.admin_paths = lambda kc, uid: []
M.user = lambda kc, name: {"id": "u9", "username": name}
gi = GK(); M.KC = lambda: gi
r = attempt(lambda: M.cmd_invite(argparse.Namespace(username="jane.doe", email="jane.doe@example.org", first=None, last=None,
                                                    groups=G, edipi=None, entra_oid=None, lifespan=3600)))
check("invite with %s, no user-manager role: REFUSED, naming the group, and no account created" % G,
      isinstance(r, SystemExit) and "REFUSED" in str(r) and G in str(r) and not gi.writes, (str(r)[:100], gi.writes))
gp = GK()
r = attempt(lambda: M.promote_or_pend(gp, {"id": "u9", "username": "someone"}, [G], {"pending": {}, "reset_at": {}}, reset=False))
check("a promotion to %s for an account that is no user manager: REFUSED, naming the group, before any write" % G,
      isinstance(r, SystemExit) and "REFUSED" in str(r) and G in str(r) and not gp.writes, (str(r)[:100], gp.writes))
ga = GK()
r = attempt(lambda: M.apply_roles(ga, {"id": "u9", "username": "someone"}, [G], {"pending": {}, "reset_at": {}}))
check("apply_roles with %s for an account that is no user manager: REFUSED, naming the group, before any write" % G,
      isinstance(r, SystemExit) and "REFUSED" in str(r) and G in str(r) and not ga.writes, (str(r)[:100], ga.writes))
M.KC, M.user, M.admin_paths, M.load_state = saved

# the stale-application report (removed_apps) never takes the group, or an allowlist entry naming it, for an application's
class K:
    def api(self, method, path, obj=None, ok=(200, 201, 204), ok404=False):
        if path.endswith("/role-mappings"):
            return {}
        if path.startswith("/clients?clientId="):
            return []
        raise AssertionError("unexpected call %s %s" % (method, path))
M.group_by_path = lambda kc, p: {"id": "roles", "path": "/roles"} if p == "/roles" else None
M.paged = lambda kc, p, page=100: ([{"id": "g1", "path": "/roles/" + G}] if p == "/groups/roles/children"
                                   else [{"id": "u1", "username": "um"}] if p == "/groups/g1/members" else [])
M.load_allowlist = lambda: {"u1": {"username": "um", "roles": [UM, "/roles/" + G], "grants": [{"id": "g1", "path": "/roles/" + G}]}}
left = M.removed_apps(K())
check("removed_apps: the group with a member, and an allowlist entry naming it, report no application", left == {}, left)

print("\n%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
