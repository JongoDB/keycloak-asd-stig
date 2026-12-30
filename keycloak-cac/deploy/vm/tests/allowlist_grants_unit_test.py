#!/usr/bin/env python3
"""Unit test of the allowlist grants an IdP user manager's settings role leaves (/roles/idp-email-domains-manager): the
settings group carries no realm-management role, so it is not a grant the gate needs to vet. A grant naming it must
still publish, the manager stays vetted (the guard leaves them alone), and a real administrator group that has lost its
roles is still refused at publish. No Keycloak, no root.
  python3 allowlist_grants_unit_test.py
"""
import importlib.machinery, importlib.util, json, os
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(HERE, "fixtures", "idp-admin.test.json"))
ld = importlib.machinery.SourceFileLoader("idp_admin", os.path.join(HERE, "..", "host", "idp-admin.py"))
spec = importlib.util.spec_from_loader("idp_admin", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)
res = []
def check(n, ok, d=""): res.append(bool(ok)); print("%s  %-96s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

UM, SET, AUD = "/roles/idp-user-manager", "/roles/idp-email-domains-manager", "/roles/idp-auditor"
IDS = {UM: "11111111-1111-4111-8111-111111111111", SET: "22222222-2222-4222-8222-222222222222",
       AUD: "33333333-3333-4333-8333-333333333333"}
LIVE = {IDS[UM]: {"query-users", "query-groups"}, IDS[SET]: set(), IDS[AUD]: {"view-events", "view-users", "query-users", "query-groups"}}
M.group_by_path = lambda kc, p: {"id": IDS[p], "path": p} if p in IDS else None
M.group_live = lambda kc, gid, cache=None: set(LIVE[gid]) if gid in LIVE else None
M.gate_version = lambda kc: M.GATE_GRANT_ENTRIES

class FakeKC:
    """The master realm's attributes, as publish_allowlist reads and writes them."""
    def __init__(self):
        self.attrs = {}
    def req(self, method, path, body=None, headers=None):
        assert path == "/admin/realms/master", path
        if method == "PUT":
            self.attrs = json.loads(body)["attributes"]
            return 204, ""
        return 200, json.dumps({"attributes": self.attrs})

def entry(paths):
    return {"username": "lab.um", "roles": sorted(paths), "rm_roles": [], "grants": M.make_grants(None, paths)}

def publish(paths):
    """(published roles attribute or the exception, the fake)"""
    kc = FakeKC()
    try:
        M.publish_allowlist(kc, {"u-1": entry(paths)})
        return kc.attrs.get(M.ALLOWLIST_ROLES_ATTR), kc
    except (RuntimeError, SystemExit) as e:
        return e, kc

# a user manager granted the settings group in the same command: the grants it leaves, and what is published
g = M.make_grants(None, [UM, SET])
check("make_grants for idp-user-manager + the settings group: one grant, the user manager's",
      [x["path"] for x in g] == [UM], [x["path"] for x in g])
got, _ = publish([UM, SET])
check("that entry publishes, as the user manager's group and its roles only",
      got == "u-1=group:%s@query-groups+query-users" % IDS[UM], got)

# the guard leaves a properly granted settings manager alone: its effective roles are within its entry
items = M.entry_items(entry([UM, SET]))
check("guard: the granted settings manager (holds query-users, query-groups) is vetted, so it is not demoted",
      M.classify({"query-users", "query-groups"}, items, lambda gid: M.group_live(None, gid)) == M.VETTED, items)
# ... and the settings group given a realm-management role later is not vetted by the grant: over the entry
items = M.entry_items(entry([UM, SET]))        # the entry as granted today, then the group changes
LIVE[IDS[SET]] = {"manage-users"}
check("if the settings group is later given manage-users, its member is over its entry (contained, not vetted)",
      M.classify({"query-users", "query-groups", "manage-users"}, items, lambda gid: M.group_live(None, gid)) == M.OVER_ENTRY, items)
LIVE[IDS[SET]] = set()
# ... and one that already carries a role when it is granted is still left out by name (never vetted by the grant)
LIVE[IDS[SET]] = {"manage-users"}
items = M.entry_items(entry([UM, SET]))
check("a settings group carrying manage-users when granted still leaves no grant: its member is over its entry",
      M.classify({"query-users", "query-groups", "manage-users"}, items, lambda gid: M.group_live(None, gid)) == M.OVER_ENTRY, items)
LIVE[IDS[SET]] = set()

# the rule this keeps: a real administrator group with no roles now is still refused at publish
LIVE[IDS[AUD]] = set()
got, _ = publish([AUD])
check("guard: an administrator group that has lost its roles is still refused at publish",
      isinstance(got, RuntimeError) and "a grant with no realm-management roles" in str(got), got)
LIVE[IDS[AUD]] = {"view-events", "view-users", "query-users", "query-groups"}

# through apply_roles itself (the grant command's path): what the persisted entry records as granted
import tempfile
_d = tempfile.mkdtemp(); M.ALLOWLIST = _d + "/admins.json"; M.STATE = _d + "/state.json"
MEMBER = set()                                           # the account's /roles group paths, as Keycloak would hold them
class FakeAPI:
    def api(self, method, path, obj=None, ok=None, ok404=False):
        if method == "PUT" and path.startswith("/users/u-1/groups/"):
            MEMBER.add([p_ for p_, i in IDS.items() if i == path.rsplit("/", 1)[1]][0])
        if method == "DELETE" and path.startswith("/users/u-1/groups/"):
            MEMBER.discard([p_ for p_, i in IDS.items() if i == path.rsplit("/", 1)[1]][0])
        return None
    def req(self, method, path, body=None, headers=None):
        return 204, ""
M.paged = lambda kc, path, page=100: [{"path": p_, "id": IDS[p_]} for p_ in sorted(MEMBER)] if path == "/users/u-1/groups" else []
M.rm_roles = lambda kc, uid: set().union(*[LIVE[IDS[p_]] for p_ in MEMBER]) if MEMBER else set()
M.client_uuid = lambda kc, cid: "rm-client"
M.is_admin = lambda kc, uid: False
M.publish_allowlist = lambda kc, al=None: False
U = {"id": "u-1", "username": "lab.um"}
def granted(roles):
    r = M.apply_roles(FakeAPI(), U, roles, M.new_state())
    return (M.load_allowlist().get("u-1") or {}).get("roles"), r
got, _ = granted(["idp-user-manager", "idp-email-domains-manager"])
check("apply_roles: the grant records the settings group among what was granted", got == sorted([UM, SET]), got)
check("... and the account is a member of the settings group", SET in MEMBER, sorted(MEMBER))
got, _ = granted(["idp-auditor"])
check("apply_roles: a later grant of another role keeps the settings group in the record", got == sorted([AUD, UM, SET]), got)
MEMBER.discard(SET)                                       # taken out of the group by hand (no tooling path removes it)
got, _ = granted(["idp-auditor"])
check("guard: once the account is no longer in the settings group, the next grant no longer records it",
      SET not in (got or []), got)

# a /roles group the account was put in by hand (here an application's user-manager group, whose roles the grant
# already vets, so the grant goes ahead) is not written into the record as granted
APPUM = "/roles/app-a-user-manager"; IDS[APPUM] = "44444444-4444-4444-8444-444444444444"
LIVE[IDS[APPUM]] = {"query-users", "query-groups"}
MEMBER.add(APPUM)
got, _ = granted(["idp-auditor"])
check("guard: a /roles group the account was put in by hand is not recorded as granted", APPUM not in (got or []), got)
MEMBER.discard(APPUM)

# a settings group put on the account by hand (never granted, not in its entry) is not recorded at the next grant
# of another role, and the grant warns about it so the operator grants it explicitly or removes it
import contextlib, io
MEMBER.add(SET)
before = (M.load_allowlist().get("u-1") or {}).get("roles") or []
out = io.StringIO()
with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
    got, _ = granted(["idp-auditor"])
check("a settings group added by hand (not in the entry) is not recorded at the next grant of another role",
      SET not in before and SET not in (got or []), (before, got))
check("... and the grant warns, naming it (STIG-ADMIN-SETTINGS-UNVETTED)",
      "STIG-ADMIN-SETTINGS-UNVETTED" in out.getvalue() and SET in out.getvalue(), out.getvalue()[-200:])
MEMBER.discard(SET)

n = sum(res)
print("\n%d/%d passed" % (n, len(res)))
raise SystemExit(0 if n == len(res) else 1)
