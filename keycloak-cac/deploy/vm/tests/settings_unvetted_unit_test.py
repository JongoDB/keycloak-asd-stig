#!/usr/bin/env python3
"""Unit test of the guard's report of settings-group members the allowlist does not record (idp-admin.settings_unvetted
and its place in `guard`'s report): a membership of /roles/idp-email-domains-manager added by hand is reported every
run, and nothing is ever removed or changed. No Keycloak, no root.
  python3 settings_unvetted_unit_test.py
"""
import contextlib, importlib.machinery, importlib.util, io, os, types
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(HERE, "fixtures", "idp-admin.test.json"))
ld = importlib.machinery.SourceFileLoader("idp_admin", os.path.join(HERE, "..", "host", "idp-admin.py"))
spec = importlib.util.spec_from_loader("idp_admin", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)
res = []
def check(n, ok, d=""): res.append(bool(ok)); print("%s  %-96s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

SET, UM = "/roles/idp-email-domains-manager", "/roles/idp-user-manager"
GID = "22222222-2222-4222-8222-222222222222"
MEMBERS, ALLOW, WRITES = [], {}, []
M.group_by_path = lambda kc, p: {"id": GID, "path": p} if p == SET else None
M.paged = lambda kc, path, page=100: list(MEMBERS) if path == "/groups/%s/members" % GID else []
M.load_allowlist = lambda: ALLOW
class FakeKC:
    """Anything but a read is recorded: the report must never change anything."""
    def api(self, method, path, obj=None, ok=None, ok404=False):
        if method != "GET": WRITES.append((method, path))
        return None
    def req(self, method, path, body=None, headers=None):
        if method != "GET": WRITES.append((method, path))
        return 200, "{}"
def run():
    return M.settings_unvetted(FakeKC())

# a member put in the settings group by hand, with no allowlist entry at all
MEMBERS[:] = [{"id": "u-1", "username": "hand.added"}]; ALLOW.clear()
got = run()
check("a settings-group member with no allowlist entry is reported, naming the account and the group",
      len(got) == 1 and "STIG-ADMIN-SETTINGS-UNVETTED" in got[0] and "hand.added" in got[0] and SET in got[0], got)
# a vetted user manager whose entry records the user-manager group but not the settings group
ALLOW.update({"u-1": {"username": "hand.added", "roles": [UM]}})
got = run()
check("... and one whose entry records other groups but not the settings group", len(got) == 1 and "hand.added" in (got or [""])[0], got)
# granted through the tooling: the entry records the settings group
ALLOW["u-1"]["roles"] = sorted([UM, SET])
got = run()
check("a member whose entry records the settings group is not reported", got == [], got)
# nobody in the group
MEMBERS[:] = []; ALLOW.clear()
check("no members: nothing reported", run() == [])
# whatever it finds, it changes nothing
MEMBERS[:] = [{"id": "u-1", "username": "hand.added"}, {"id": "u-2", "username": "other.one"}]; WRITES[:] = []
run()
check("the report changes nothing (no write of any kind)", WRITES == [], WRITES)

# `guard` (cmd_guard) reports it and exits 2 - the timer's mail - while guard() itself is unchanged, so a grant (which
# runs guard() and needs OK or FIXED) is never failed by someone else's hand-added membership
quiet = dict(KC=lambda: FakeKC(), guard=lambda kc, fix: M.GUARD_OK, load_delegate_records=lambda: {},
             app_manager_alignment=lambda kc: [], delegate_auth_report=lambda kc: [], test_twins_present=lambda kc, fix: [],
             entra_invites=lambda kc: ([], []), edipi_usernames=lambda kc: [], referer_audit_report=lambda kc: ([], []),
             entra_mfa_report=lambda kc, fix: [], pending_cards=lambda kc: ([], []), card_links=lambda kc: ([], []),
             accounts_without_app_role=lambda kc: [],
             settings_unvetted=lambda kc: ["STIG-ADMIN-SETTINGS-UNVETTED user=hand.added group=%s (test)" % SET])
real = {k: getattr(M, k) for k in quiet}
for k, v in quiet.items(): setattr(M, k, v)
out, code = io.StringIO(), 0
try:
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        M.cmd_guard(types.SimpleNamespace(fix=True))
except SystemExit as e:
    code = e.code
finally:
    for k, v in real.items(): setattr(M, k, v)
check("guard: the report is printed and the run exits 2 (mailed), with --fix too",
      code == 2 and "STIG-ADMIN-SETTINGS-UNVETTED user=hand.added" in out.getvalue(), (code, out.getvalue()[-160:]))

n = sum(res)
print("\n%d/%d passed" % (n, len(res)))
raise SystemExit(0 if n == len(res) else 1)
