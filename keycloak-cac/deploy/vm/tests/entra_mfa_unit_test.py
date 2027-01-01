#!/usr/bin/env python3
"""Unit test of idp-admin.py's tenant-MFA flow handling with a fake Keycloak that models authentication flows - no live
call, no root, runs anywhere.

The post-broker shape under test: ONE conditional sub-flow for every identity-provider sign-in, gated on the
provider-MFA condition (the sign-in's token does not vouch for MFA), holding a nested administrators-only step (the
administrator condition and the refusal of an administrator with no enrolled factor) and then the OTP form - so a
non-administrator meets the OTP form, where only an administrator did before. (That one with no OTP is then offered
enrollment is expected of Keycloak's OTP form; it isn't tested here.)

  - migration: the previous shape (an administrators-only sub-flow), the live shape before it (conditional-user-attribute
    on a stored entra_amr) and an older one (conditional-user-role, no refusal) all become the current shape IN PLACE;
    after EVERY admin-API write an administrator whose token does not vouch still meets a second factor (a REQUIRED
    OTP form), and whenever the new sub-flow runs, its refusal of an administrator with no enrolled factor sits ahead
    of that form - never weaker, never absent;
  - drift (guard, and the re-read after setup): the WHOLE condition configuration (accept-amr exactly mfa, accept-acr
    empty, alias, tenants) and every requirement (both sub-flows, each execution);
  - guard --fix narrows only: requirements restored, the configuration reset to the live tenants the config also
    trusts - never a tenant added, never a stricter requirement lowered; the retired amr mapper removed and entra_amr
    cleared;
  - entra-mfa --remove-condition stays strict: without the condition the sub-flow runs for every such sign-in.

  python3 entra_mfa_unit_test.py [--admin ../host/idp-admin.py]
"""
import argparse, contextlib, importlib.machinery, importlib.util, io, json, os, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument("--admin", default=os.path.join(HERE, "..", "host", "idp-admin.py"))
args = ap.parse_args()
os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(HERE, "fixtures", "idp-admin.test.json"))
ld = importlib.machinery.SourceFileLoader("idp_admin", args.admin)
spec = importlib.util.spec_from_loader("idp_admin", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)

res = []
def check(n, ok, d=""):
    res.append(bool(ok)); print("%s  %-100s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)

T1, T2, T3 = ("00000000-0000-4000-8000-00000000000%d" % i for i in (1, 2, 3))
EVERYONE = "STIG Post Broker Login - MFA when the provider did not vouch"
ADMINS = "STIG Post Broker Login - administrators: a factor already enrolled"
PREVIOUS = "STIG Post Broker Login - administrators prove MFA"           # the administrators-only sub-flow it replaces
SUB = EVERYONE

class FakeKC:
    """Flows as Keycloak keeps them: a flow alias -> its executions (an execution may be a sub-flow, by alias)."""
    def __init__(self):
        self.flows, self.cfgs, self.n, self.mappers, self.users, self.writes = {}, {}, 0, [], {}, []
        self.watch = None                                  # called after every write
    def nid(self):
        self.n += 1; return "x%d" % self.n
    def add_flow(self, alias):
        self.flows.setdefault(alias, [])
    def add_exec(self, flow, provider=None, req="DISABLED", sub=None, cfg=None):
        e = {"id": self.nid(), "providerId": provider, "requirement": req, "sub": sub}
        if cfg is not None:
            cid = self.nid(); self.cfgs[cid] = {"id": cid, "alias": cid, "config": dict(cfg)}; e["cfg"] = cid
        if sub:
            self.add_flow(sub)
        self.flows[flow].append(e); return e
    def listing(self, alias, level=0):
        out = []
        for e in self.flows.get(alias, []):
            r = {"id": e["id"], "level": level, "requirement": e["requirement"], "index": len(out)}
            if e["sub"]:
                r.update(displayName=e["sub"], authenticationFlow=True)
            else:
                r.update(providerId=e["providerId"], displayName=e["providerId"])
            if e.get("cfg"):
                r["authenticationConfig"] = e["cfg"]
            out.append(r)
            if e["sub"]:
                out += self.listing(e["sub"], level + 1)
        return out
    def find(self, eid):
        for f, es in self.flows.items():
            for i, e in enumerate(es):
                if e["id"] == eid:
                    return f, i, e
        raise KeyError(eid)
    def api(self, method, path, obj=None, ok=(200, 201, 204), ok404=False):
        u = urllib.parse.urlparse(path); p = urllib.parse.unquote(u.path); parts = p.strip("/").split("/")
        r = self._api(method, p, parts, obj, u.query)
        if r == 404:
            if ok404:
                return None
            raise SystemExit("%s %s -> 404" % (method, path))
        if method != "GET":
            self.writes.append((method, p))
            if self.watch:
                self.watch(method, p)
        return r
    def _api(self, method, p, parts, obj, query):
        if p == "/authentication/flows" and method == "GET":
            return [{"alias": a, "id": a} for a in self.flows]
        if p == "/authentication/flows" and method == "POST":
            self.add_flow(obj["alias"]); return None
        if parts[:2] == ["authentication", "flows"] and len(parts) >= 4 and parts[3] == "executions":
            alias = parts[2]
            if alias not in self.flows:
                return 404
            if method == "GET" and len(parts) == 4:
                return self.listing(alias)
            if method == "PUT" and len(parts) == 4:
                self.find(obj["id"])[2]["requirement"] = obj["requirement"]; return None
            if method == "POST" and parts[4:] == ["execution"]:
                self.add_exec(alias, obj["provider"]); return None
            if method == "POST" and parts[4:] == ["flow"]:
                self.add_exec(alias, sub=obj["alias"]); return None
        if parts[:2] == ["authentication", "executions"]:
            f, i, e = self.find(parts[2])
            if method == "DELETE" and len(parts) == 3:
                self.flows[f].pop(i); return None
            if parts[3:] == ["raise-priority"]:
                if i > 0:
                    self.flows[f][i - 1], self.flows[f][i] = self.flows[f][i], self.flows[f][i - 1]
                return None
            if parts[3:] == ["config"] and method == "POST":
                cid = self.nid(); self.cfgs[cid] = {"id": cid, "alias": obj["alias"], "config": dict(obj["config"])}; e["cfg"] = cid; return None
        if parts[:2] == ["authentication", "config"]:
            if method == "GET":
                return json.loads(json.dumps(self.cfgs[parts[2]]))
            if method == "PUT":
                self.cfgs[parts[2]] = json.loads(json.dumps(obj)); return None
        if p == "/identity-provider/instances/entra":
            return {"alias": "entra", "config": {}}
        if p == "/identity-provider/instances/entra/mappers":
            return [dict(m) for m in self.mappers]
        if parts[:4] == ["identity-provider", "instances", "entra", "mappers"] and method == "DELETE":
            self.mappers = [m for m in self.mappers if m["id"] != parts[4]]; return None
        if p == "/identity-provider/instances":
            return [{"alias": "entra"}]
        if p == "/users":
            q_ = dict(urllib.parse.parse_qsl(query)); first = int(q_.get("first", 0)); mx = int(q_.get("max", 100))
            return [json.loads(json.dumps(u)) for u in list(self.users.values())[first:first + mx]]
        return 404
    def req(self, method, path, body=None, headers=None):
        if "/stig-bindings/users/" in path:
            uid = path.rsplit("/", 1)[1]; b = json.loads(body)
            if not __import__("re").fullmatch(r"[a-z0-9 _-]{1,40}", b.get("reason", "x")):     # the endpoint's own rule
                return 400, '{"error":"reason must be 1-40 of a-z 0-9 space _ -"}'
            for k in b.get("remove", []):
                (self.users[uid].get("attributes") or {}).pop(k, None)
            self.writes.append(("POST", "stig-bindings")); return 200, "{}"
        return 404, ""

def kids(kc, alias):
    """[(provider or "SUB:<alias>", requirement)] of a flow's own executions"""
    return [(("SUB:" + e["sub"]) if e["sub"] else e["providerId"], e["requirement"]) for e in kc.flows.get(alias, [])]

def admin_still_strict(kc):
    """True if an administrator whose token does not vouch for MFA still meets a second factor (a REQUIRED OTP form):
    through the previous administrators-only sub-flow (an enabled condition and that form), or through the new one (a
    REQUIRED condition or the sub-flow REQUIRED, the nested administrators' step CONDITIONAL with its condition and
    refusal REQUIRED, and that form). The second branch checks that the refusal is there and REQUIRED, not where it
    sits (new_one_complete checks that); the first doesn't look at the refusal, and the older start has none"""
    top = {e["sub"]: e["requirement"] for e in kc.flows.get(M.POST_BROKER, []) if e["sub"]}
    if top.get(PREVIOUS) == "CONDITIONAL":
        k = kids(kc, PREVIOUS)      # as before this change: a condition left (one fewer runs it for MORE sign-ins), the OTP form
        # REQUIRED - the refusal alone asks nobody: it passes an administrator who holds a factor and everyone else
        # (AdminSecondFactorRequiredAuthenticatorFactory.java, authenticate(): success() when !isAdministrator || hasSecondFactor)
        if any(x.startswith("conditional-") and r != "DISABLED" for x, r in k) and ("auth-otp-form", "REQUIRED") in k:
            return True
    if top.get(EVERYONE) in ("CONDITIONAL", "REQUIRED"):
        k = kids(kc, EVERYONE); a = dict(kids(kc, ADMINS))
        own = [x for x, r in k if x.startswith("conditional-") and r == "REQUIRED"]
        if (top[EVERYONE] == "REQUIRED" or own) and ("SUB:" + ADMINS, "CONDITIONAL") in k and ("auth-otp-form", "REQUIRED") in k \
                and a.get("conditional-stig-administrator") == "REQUIRED" and a.get("stig-admin-second-factor-required") == "REQUIRED":
            return True
    return False

def new_one_complete(kc):
    """False if the new sub-flow runs (CONDITIONAL or REQUIRED) before it is complete: its nested administrators'
    sub-flow (the administrator condition and the refusal, each REQUIRED) not yet ahead of the OTP form - an
    administrator with no factor could then enroll one, and a later refusal would pass"""
    top = {e["sub"]: e["requirement"] for e in kc.flows.get(M.POST_BROKER, []) if e["sub"]}
    if top.get(EVERYONE) not in ("CONDITIONAL", "REQUIRED"):
        return True
    k = [x for x, r in kids(kc, EVERYONE)]; a = dict(kids(kc, ADMINS))
    return ("SUB:" + ADMINS in k and dict(kids(kc, EVERYONE))["SUB:" + ADMINS] in ("CONDITIONAL", "REQUIRED")
            and a.get("conditional-stig-administrator") == "REQUIRED" and a.get("stig-admin-second-factor-required") == "REQUIRED"
            and ("auth-otp-form" not in k or k.index("SUB:" + ADMINS) < k.index("auth-otp-form")))

def watched(kc, early=None):
    bad = []
    def w(method, p):
        if not admin_still_strict(kc):
            bad.append((method, p, kids(kc, M.POST_BROKER)))
        if early is not None and not new_one_complete(kc):
            early.append((method, p, kids(kc, EVERYONE)))
    kc.watch = w
    return bad

def base_realm(subkids, sub=PREVIOUS):
    kc = FakeKC(); kc.add_flow(M.POST_BROKER)
    kc.add_exec(M.POST_BROKER, sub=sub, req="CONDITIONAL")
    for prov, req, cfg in subkids:
        kc.add_exec(sub, prov, req, cfg=cfg)
    kc.add_exec(M.POST_BROKER, "idp-require-admin-attribute-match", "REQUIRED", cfg=M.binding_cfg("entra", T1))
    kc.add_exec(M.POST_BROKER, "user-session-limits", "REQUIRED", cfg={"userRealmLimit": "3"})
    return kc

def quiet(fn, *a):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            return fn(*a), out.getvalue()
        except (SystemExit, RuntimeError, KeyError, AttributeError) as e:
            return e, out.getvalue()

WANT_TOP = [("SUB:" + EVERYONE, "CONDITIONAL"), ("idp-require-admin-attribute-match", "REQUIRED"), ("user-session-limits", "REQUIRED")]
WANT_EVERYONE = [(M.IDP_MFA_COND, "REQUIRED"), ("SUB:" + ADMINS, "CONDITIONAL"), ("auth-otp-form", "REQUIRED")]
WANT_ADMINS = [("conditional-stig-administrator", "REQUIRED"), ("stig-admin-second-factor-required", "REQUIRED")]
def is_current(kc):
    return kids(kc, M.POST_BROKER) == WANT_TOP and kids(kc, EVERYONE) == WANT_EVERYONE and kids(kc, ADMINS) == WANT_ADMINS \
        and PREVIOUS not in [e["sub"] for e in kc.flows.get(M.POST_BROKER, [])]

LIVE = [("conditional-stig-administrator", "REQUIRED", None),
        ("conditional-user-attribute", "REQUIRED", {"attribute_name": "entra_amr", "attribute_expected_value": "mfa", "not": "true"}),
        ("stig-admin-second-factor-required", "REQUIRED", None), ("auth-otp-form", "REQUIRED", None)]
OLDER = [("conditional-user-role", "REQUIRED", {"condUserRole": "realm-management.realm-admin"}), ("auth-otp-form", "REQUIRED", None)]
PREV = [("conditional-stig-administrator", "REQUIRED", None), (M.IDP_MFA_COND, "REQUIRED", M.idp_mfa_cfg("entra", [T1])),
        ("stig-admin-second-factor-required", "REQUIRED", None), ("auth-otp-form", "REQUIRED", None)]

check("the post-broker sub-flow is the one for every provider sign-in: %r" % EVERYONE, M.POST_BROKER_SUB == EVERYONE, M.POST_BROKER_SUB)

# ---- migration, never weaker
def partial(kind, outer="CONDITIONAL"):
    """An existing new sub-flow, running (CONDITIONAL, or `outer`), that isn't complete: None = emptied (what a rollback
    with the previous tool leaves); otherwise holding the condition and the OTP form with the nested sub-flow wrong in
    one way."""
    def add(kc):
        kc.add_exec(M.POST_BROKER, sub=EVERYONE, req=outer)
        if kind is None:
            return
        kc.add_exec(EVERYONE, M.IDP_MFA_COND, "REQUIRED", cfg=M.idp_mfa_cfg("entra", [T1]))
        if kind == "after the OTP form":
            kc.add_exec(EVERYONE, "auth-otp-form", "REQUIRED"); kc.add_exec(EVERYONE, sub=ADMINS, req="CONDITIONAL")
        else:
            kc.add_exec(EVERYONE, sub=ADMINS, req="DISABLED" if kind == "DISABLED" else "CONDITIONAL"); kc.add_exec(EVERYONE, "auth-otp-form", "REQUIRED")
        if kind != "without the administrator condition":
            kc.add_exec(ADMINS, "conditional-stig-administrator", "REQUIRED")
        if kind != "without the refusal":
            kc.add_exec(ADMINS, "stig-admin-second-factor-required", "REQUIRED")
    return add
for name, sk, extra in (("the previous shape (an administrators-only sub-flow)", PREV, None),
                        ("the live shape before it (cua on a stored entra_amr)", LIVE, None),
                        ("an older shape (conditional-user-role, no refusal)", OLDER, None),
                        ("the previous shape beside an emptied new sub-flow, still CONDITIONAL (what a rollback with the "
                         "previous tool leaves)", PREV, partial(None)),
                        ("the previous shape beside a new sub-flow whose nested sub-flow is after the OTP form", PREV, partial("after the OTP form")),
                        ("the previous shape beside a new sub-flow whose nested sub-flow is DISABLED", PREV, partial("DISABLED")),
                        ("the previous shape beside a new sub-flow whose nested sub-flow lacks the refusal", PREV, partial("without the refusal")),
                        ("the previous shape beside a new sub-flow whose nested sub-flow lacks the administrator condition", PREV,
                         partial("without the administrator condition")),
                        ("the previous shape beside an incomplete new sub-flow that is REQUIRED (its nested sub-flow DISABLED)", PREV,
                         partial("DISABLED", outer="REQUIRED"))):
    early = []; kc = base_realm(sk)
    if extra:
        extra(kc)
    bad = watched(kc, early)
    r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
    check("migrate %s: ends in the current shape (the condition, the nested administrators' step, the OTP form)" % name,
          not isinstance(r, BaseException) and is_current(kc),
          (repr(r)[:80] if isinstance(r, BaseException) else "", kids(kc, M.POST_BROKER), kids(kc, EVERYONE), kids(kc, ADMINS)))
    check("... after EVERY write an administrator whose token does not vouch still meets a factor (the refusal: the next check)",
          not bad and len(kc.writes) > 0, bad[:2] or "%d writes" % len(kc.writes))
    check("... and the new sub-flow never runs before its nested administrators' refusal sits ahead of the OTP form",
          not early, early[:1])
    check("... and the condition trusts exactly the given tenant, amr mfa, no acr",
          not isinstance(r, BaseException) and M.idp_mfa_drift(kc, "entra", [T1]) == [], quiet(M.idp_mfa_drift, kc, "entra", [T1])[0])
    w0 = len(kc.writes); bad_rerun = watched(kc); quiet(M.post_broker_flow, kc, "entra", T1, [T1])
    check("... and a re-run never weakens it: after every write an administrator still meets a factor", not bad_rerun, bad_rerun[:1])
    check("... a re-run changes nothing structural (no execution added or deleted)",
          not isinstance(r, BaseException) and not any(m in ("DELETE",) or p.endswith("/execution") or p.endswith("/flow") for m, p in kc.writes[w0:]),
          kc.writes[w0:])

# ---- a re-run after the migration, from a console drift: somebody must meet a factor after every write
def somebody_meets_factor(kc):
    """True if a sign-in whose token does not vouch for MFA is still asked for a second factor: a running sub-flow (the
    previous administrators-only one, or the new one) with an enabled condition, or REQUIRED, that holds a REQUIRED OTP
    form. The refusal alone asks nobody: it passes everyone but an administrator with no factor
    (AdminSecondFactorRequiredAuthenticatorFactory.java, authenticate(): context.success() when user == null,
    !isAdministrator or hasSecondFactor), so it is not counted."""
    top = {e["sub"]: e["requirement"] for e in kc.flows.get(M.POST_BROKER, []) if e["sub"]}
    for sub in (PREVIOUS, EVERYONE):
        r = top.get(sub)
        if r not in ("CONDITIONAL", "REQUIRED"):
            continue
        k = kids(kc, sub)
        gated = r == "REQUIRED" or any(x.startswith("conditional-") and q != "DISABLED" for x, q in k)
        if gated and ("auth-otp-form", "REQUIRED") in k:
            return True
    return False

def drop_admin_cond(k):
    k.flows[ADMINS] = [e for e in k.flows[ADMINS] if e["providerId"] != "conditional-stig-administrator"]
def nested_after_otp(k):
    es = k.flows[EVERYONE]; nest = [e for e in es if e["sub"] == ADMINS]
    k.flows[EVERYONE] = [e for e in es if e["sub"] != ADMINS] + nest
for name, mut in (("the administrator condition deleted from the nested sub-flow", drop_admin_cond),
                  ("the nested sub-flow DISABLED", lambda k: [e for e in k.flows[EVERYONE] if e["sub"] == ADMINS][0].update(requirement="DISABLED")),
                  ("the refusal DISABLED", lambda k: [e for e in k.flows[ADMINS] if e["providerId"] == "stig-admin-second-factor-required"][0].update(requirement="DISABLED")),
                  ("the nested sub-flow moved after the OTP form", nested_after_otp)):
    kc = base_realm(PREV); quiet(M.post_broker_flow, kc, "entra", T1, [T1]); mut(kc)
    was = somebody_meets_factor(kc)
    gap = []
    kc.watch = lambda method, p: None if somebody_meets_factor(kc) else gap.append((method, p, kids(kc, M.POST_BROKER)))
    r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
    check("re-run entra-mfa after the migration, %s: somebody still meets a factor after EVERY write, and it ends current" % name,
          was and not gap and not isinstance(r, BaseException) and is_current(kc), (was, len(gap), gap[:1]))

# an interrupted migration: the administrators-only sub-flow still runs beside a COMPLETE new one. The new one keeps
# running through a re-run - disabling it would take the second factor away from everyone but administrators
kc = base_realm(PREV); current_into = base_realm(PREV); quiet(M.post_broker_flow, current_into, "entra", T1, [T1])
kc.flows[EVERYONE] = [dict(e) for e in current_into.flows[EVERYONE]]; kc.flows[ADMINS] = [dict(e) for e in current_into.flows[ADMINS]]
kc.cfgs.update(current_into.cfgs); kc.add_exec(M.POST_BROKER, sub=EVERYONE, req="CONDITIONAL")
off = []
kc.watch = lambda method, p: None if dict(kids(kc, M.POST_BROKER)).get("SUB:" + EVERYONE) in ("CONDITIONAL", "REQUIRED") \
    else off.append((method, p, kids(kc, M.POST_BROKER)))
r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
check("re-run entra-mfa after an interrupted migration (the administrators-only sub-flow beside a complete new one): the new "
      "one is never DISABLED, and it ends current", not off and not isinstance(r, BaseException) and is_current(kc), (len(off), off[:1]))

# the administrators-only sub-flow still present but DISABLED (a console edit), beside an incomplete new sub-flow that
# runs: the new one is then the only one asking for a factor, so the re-run must not disable it either
kc = base_realm(PREV); partial("DISABLED")(kc)
[e for e in kc.flows[M.POST_BROKER] if e["sub"] == PREVIOUS][0]["requirement"] = "DISABLED"
was = somebody_meets_factor(kc); gap = []
kc.watch = lambda method, p: None if somebody_meets_factor(kc) else gap.append((method, p, kids(kc, M.POST_BROKER)))
r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
check("re-run entra-mfa with the administrators-only sub-flow DISABLED beside an incomplete new one: somebody still "
      "meets a factor after EVERY write, and it ends current", was and not gap and not isinstance(r, BaseException) and is_current(kc),
      (was, len(gap), gap[:1]))

# the administrators-only sub-flow present but no longer asking for a factor - ALTERNATIVE (Keycloak ignores an
# ALTERNATIVE sub-flow beside REQUIRED siblings), or CONDITIONAL with its refusal and OTP form DISABLED - beside an
# incomplete new sub-flow that runs: the new one is the only one asking, so the re-run must not disable it
def prev_alternative(k):
    [e for e in k.flows[M.POST_BROKER] if e["sub"] == PREVIOUS][0]["requirement"] = "ALTERNATIVE"
def prev_asks_nothing(k):
    for e in k.flows[PREVIOUS]:
        if e["providerId"] in ("stig-admin-second-factor-required", "auth-otp-form"):
            e["requirement"] = "DISABLED"
def prev_no_condition(k):
    for e in k.flows[PREVIOUS]:
        if (e["providerId"] or "").startswith("conditional-"):
            e["requirement"] = "DISABLED"
for pname, pmut, kinds in (("ALTERNATIVE", prev_alternative, ("after the OTP form", "DISABLED", "without the refusal",
                                                             "without the administrator condition")),
                           ("CONDITIONAL with its refusal and OTP form DISABLED", prev_asks_nothing, ("DISABLED",)),
                           ("CONDITIONAL with every condition DISABLED (so it is skipped)", prev_no_condition, ("DISABLED",))):
    for kind in kinds:
        kc = base_realm(PREV); partial(kind)(kc); pmut(kc)
        was = somebody_meets_factor(kc); gap = []
        kc.watch = lambda method, p: None if somebody_meets_factor(kc) else gap.append((method, p, kids(kc, M.POST_BROKER)))
        r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
        check("re-run entra-mfa with the administrators-only sub-flow %s beside a new sub-flow (%s): somebody still meets a "
              "factor after EVERY write, and it ends current" % (pname, kind),
              was and not gap and not isinstance(r, BaseException) and is_current(kc), (was, len(gap), gap[:1]))

# the administrators-only sub-flow's OTP form DISABLED, deleted or ALTERNATIVE (its refusal kept REQUIRED), beside each
# of four incomplete new sub-flows: the refusal asks nobody, so the new one is the only one asking and must not be
# disabled while it's rebuilt
def prev_otp(how):
    def mut(k):
        if how == "deleted":
            k.flows[PREVIOUS] = [e for e in k.flows[PREVIOUS] if e["providerId"] != "auth-otp-form"]
        else:
            [e for e in k.flows[PREVIOUS] if e["providerId"] == "auth-otp-form"][0]["requirement"] = how
    return mut
for how in ("DISABLED", "deleted", "ALTERNATIVE"):
    for kind in ("after the OTP form", "DISABLED", "without the refusal", "without the administrator condition"):
        kc = base_realm(PREV); partial(kind)(kc); prev_otp(how)(kc)
        was = somebody_meets_factor(kc); gap = []
        kc.watch = lambda method, p: None if somebody_meets_factor(kc) else gap.append((method, p, kids(kc, M.POST_BROKER)))
        r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
        check("re-run entra-mfa with the administrators-only sub-flow's OTP form %s (refusal kept) beside a new sub-flow (%s): "
              "somebody is still asked for a factor after EVERY write, and it ends current" % (how, kind),
              was and not gap and not isinstance(r, BaseException) and is_current(kc), (was, len(gap), gap[:1]))
kc = base_realm(PREV); partial("DISABLED")(kc); prev_otp("DISABLED")(kc)
[e for e in kc.flows[M.POST_BROKER] if e["sub"] == PREVIOUS][0]["requirement"] = "REQUIRED"
was = somebody_meets_factor(kc); gap = []
kc.watch = lambda method, p: None if somebody_meets_factor(kc) else gap.append((method, p, kids(kc, M.POST_BROKER)))
r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
check("re-run entra-mfa with the administrators-only sub-flow REQUIRED but its OTP form DISABLED, beside an incomplete new "
      "one: somebody is still asked for a factor after EVERY write, and it ends current",
      was and not gap and not isinstance(r, BaseException) and is_current(kc), (was, len(gap), gap[:1]))

# the administrators-only sub-flow still asks through its OTP form, beside an incomplete new one - with its refusal
# DISABLED, or REQUIRED with no enabled condition: the new one is disabled while it's rebuilt, and never runs incomplete
for name, mut in (("CONDITIONAL with its refusal DISABLED (the OTP form kept)",
                   lambda k: [e for e in k.flows[PREVIOUS] if e["providerId"] == "stig-admin-second-factor-required"][0].update(requirement="DISABLED")),
                  ("REQUIRED with every condition DISABLED (the OTP form kept)",
                   lambda k: ([e for e in k.flows[M.POST_BROKER] if e["sub"] == PREVIOUS][0].update(requirement="REQUIRED"),
                              [e.update(requirement="DISABLED") for e in k.flows[PREVIOUS] if (e["providerId"] or "").startswith("conditional-")]))):
    kc = base_realm(PREV); partial("DISABLED")(kc); mut(kc)
    early = []; gap = []
    def w(method, p, kc=kc, early=early, gap=gap):
        if not somebody_meets_factor(kc):
            gap.append((method, p))
        if not new_one_complete(kc):
            early.append((method, p, kids(kc, EVERYONE)))
    kc.watch = w
    r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
    check("re-run entra-mfa with the administrators-only sub-flow %s beside an incomplete new one: the new one never runs "
          "incomplete, somebody is always asked for a factor, and it ends current" % name,
          not early and not gap and not isinstance(r, BaseException) and is_current(kc), (len(early), early[:1], len(gap)))

# the administrators-only sub-flow REQUIRED (it still asks) beside an incomplete new sub-flow: the new one is disabled
# while it's rebuilt, as beside a CONDITIONAL one - it never runs incomplete
kc = base_realm(PREV); partial("DISABLED")(kc)
[e for e in kc.flows[M.POST_BROKER] if e["sub"] == PREVIOUS][0]["requirement"] = "REQUIRED"
early = []; gap = []
def w(method, p):
    if not somebody_meets_factor(kc):
        gap.append((method, p))
    if not new_one_complete(kc):
        early.append((method, p, kids(kc, EVERYONE)))
kc.watch = w
r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
check("re-run entra-mfa with the administrators-only sub-flow REQUIRED beside an incomplete new one: the new one never runs "
      "incomplete, somebody always meets a factor, and it ends current",
      not early and not gap and not isinstance(r, BaseException) and is_current(kc), (len(early), early[:1], len(gap)))

# ---- drift: the WHOLE configuration and every requirement
def current(tenants=(T1,)):
    kc = base_realm(PREV); quiet(M.post_broker_flow, kc, "entra", T1, list(tenants)); kc.writes.clear(); return kc
def ex(kc, alias, key):
    return [e for e in kc.flows[alias] if (("SUB:" + e["sub"]) if e["sub"] else e["providerId"]) == key][0]
def cond(kc):
    return ex(kc, EVERYONE, M.IDP_MFA_COND)
def edit_cfg(kc, **kv):
    c = kc.cfgs[cond(kc)["cfg"]]["config"]
    for k, v in kv.items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
kc = current()
check("drift: none for the intended shape and configuration", is_current(kc) and M.idp_mfa_drift(kc, "entra", [T1]) == [],
      quiet(M.idp_mfa_drift, kc, "entra", [T1])[0])
cases = [("accept-amr edited to pwd (one factor would pass)", lambda k: edit_cfg(k, **{"stig.idp-mfa.accept-amr": "pwd"})),
         ("accept-amr widened to mfa,pwd", lambda k: edit_cfg(k, **{"stig.idp-mfa.accept-amr": "mfa,pwd"})),
         ("accept-acr set to c1", lambda k: edit_cfg(k, **{"stig.idp-mfa.accept-acr": "c1"})),
         ("an extra trusted tenant", lambda k: edit_cfg(k, **{"stig.idp-mfa.trusted-tenants": T1 + "##" + T2})),
         ("another provider alias", lambda k: edit_cfg(k, **{"stig.idp-mfa.idp-alias": "corp"})),
         ("the sub-flow DISABLED", lambda k: ex(k, M.POST_BROKER, "SUB:" + EVERYONE).update(requirement="DISABLED")),
         ("the sub-flow REQUIRED instead of CONDITIONAL", lambda k: ex(k, M.POST_BROKER, "SUB:" + EVERYONE).update(requirement="REQUIRED")),
         ("the administrators' step DISABLED", lambda k: ex(k, EVERYONE, "SUB:" + ADMINS).update(requirement="DISABLED")),
         ("conditional-stig-administrator DISABLED", lambda k: ex(k, ADMINS, "conditional-stig-administrator").update(requirement="DISABLED")),
         ("the gate DISABLED", lambda k: ex(k, ADMINS, "stig-admin-second-factor-required").update(requirement="DISABLED")),
         ("the tenant-MFA condition ALTERNATIVE", lambda k: cond(k).update(requirement="ALTERNATIVE")),
         ("the OTP form ALTERNATIVE", lambda k: ex(k, EVERYONE, "auth-otp-form").update(requirement="ALTERNATIVE"))]
for name, mut in cases:
    kc = current()
    try:
        mut(kc); d = M.idp_mfa_drift(kc, "entra", [T1])
    except (IndexError, KeyError, AttributeError) as e:
        d = []; mut_err = e
    check("drift reported: %s" % name, bool(d), d[:1])
kc = current()
try:
    edit_cfg(kc, **{"stig.idp-mfa.accept-amr": None, "stig.idp-mfa.accept-acr": None}); d = M.idp_mfa_drift(kc, "entra", [T1]); ok = d == []
except (IndexError, KeyError) as e:
    ok, d = False, repr(e)
check("drift: absent accept-amr / accept-acr read as the extension's defaults (mfa, none): no drift", ok, d)

# ---- guard --fix narrows only
for name, mut in cases:
    kc = current()
    try:
        mut(kc)
    except (IndexError, KeyError):
        check("fix: %s -> back to intended" % name, False, "the current shape is absent"); continue
    done = M.fix_idp_mfa(kc, "entra", [T1])
    if "REQUIRED instead of CONDITIONAL" in name:
        continue            # stricter than intended: never restored (checked below)
    if "alias" in name:     # trust from another provider's name: narrowed to NOTHING (never re-trusted by the fix)
        check("fix: %s -> trust switched off (alias entra, no tenant); drift left for entra-mfa" % name,
              M.live_idp_mfa(kc) == ("entra", []) and M.idp_mfa_drift(kc, "entra", []) == [], (done, M.live_idp_mfa(kc)))
        continue
    check("fix: %s -> back to intended" % name, M.idp_mfa_drift(kc, "entra", [T1]) == [] and is_current(kc) and done,
          (done, M.idp_mfa_drift(kc, "entra", [T1])))
# the outer sub-flow made REQUIRED: every provider sign-in meets the second factor - stricter, LEFT as it is
kc = current()
try:
    ex(kc, M.POST_BROKER, "SUB:" + EVERYONE).update(requirement="REQUIRED"); done = M.fix_idp_mfa(kc, "entra", [T1])
    ok = ex(kc, M.POST_BROKER, "SUB:" + EVERYONE)["requirement"] == "REQUIRED" and M.idp_mfa_drift(kc, "entra", [T1]) != [] and not done
    d = (done, M.idp_mfa_drift(kc, "entra", [T1])[:1])
except (IndexError, KeyError):
    ok, d = False, "the current shape is absent"
check("fix: the sub-flow REQUIRED (the second factor always) -> LEFT as it is (lowering it would widen), still reported as drift", ok, d)
# the tenant-MFA condition DISABLED (an operator's emergency stop: trust no provider's MFA). It is the outer sub-flow's
# ONLY condition, and a CONDITIONAL sub-flow with no enabled condition is skipped - so left alone it would ask NOBODY
# for a factor. The fix keeps the condition DISABLED (never re-trusts) and makes the sub-flow REQUIRED: every provider
# sign-in meets the OTP form, an administrator without a factor is refused - the stop's meaning, never weaker.
kc = current(); bad = watched(kc)
try:
    cond(kc).update(requirement="DISABLED"); done = M.fix_idp_mfa(kc, "entra", [T1])
    ok = (cond(kc)["requirement"] == "DISABLED" and ex(kc, M.POST_BROKER, "SUB:" + EVERYONE)["requirement"] == "REQUIRED"
          and admin_still_strict(kc) and bool(done) and M.idp_mfa_drift(kc, "entra", [T1]) != [])
    d = (done, kids(kc, M.POST_BROKER)[:1], cond(kc)["requirement"])
except (IndexError, KeyError):
    ok, d = False, "the current shape is absent"
check("fix: the tenant-MFA condition DISABLED (an emergency stop) -> kept DISABLED, the sub-flow raised to REQUIRED (no sign-in skips the factor)", ok, d)
# the provider-MFA condition is the outer sub-flow's ONLY condition: with it gone or DISABLED, a CONDITIONAL sub-flow
# would be skipped and nobody would meet a factor - so --fix raises the sub-flow to REQUIRED, whatever its requirement
# was, and never adds the condition back
def drop_cond(k):
    k.flows[EVERYONE] = [e for e in k.flows[EVERYONE] if e["providerId"] != M.IDP_MFA_COND]
for name, mut in (("the condition deleted (a console edit)", drop_cond),
                  ("the condition deleted and the sub-flow DISABLED", lambda k: (drop_cond(k), ex(k, M.POST_BROKER, "SUB:" + EVERYONE).update(requirement="DISABLED"))),
                  ("the condition DISABLED and the sub-flow DISABLED", lambda k: (cond(k).update(requirement="DISABLED"), ex(k, M.POST_BROKER, "SUB:" + EVERYONE).update(requirement="DISABLED"))),
                  ("the condition DISABLED beside another, enabled condition (the sub-flow would run on that one alone)",
                   lambda k: (cond(k).update(requirement="DISABLED"), k.add_exec(EVERYONE, "conditional-user-role", "REQUIRED")))):
    kc = current(); mut(kc)
    d = M.idp_mfa_drift(kc, "entra", [T1]); done = M.fix_idp_mfa(kc, "entra", [T1])
    kept = [x for x, r in kids(kc, EVERYONE)]
    check("fix: %s -> drift reported, the sub-flow raised to REQUIRED, the condition not re-added or re-enabled" % name,
          bool(d) and ex(kc, M.POST_BROKER, "SUB:" + EVERYONE)["requirement"] == "REQUIRED" and admin_still_strict(kc)
          and (M.IDP_MFA_COND not in kept or dict(kids(kc, EVERYONE))[M.IDP_MFA_COND] == "DISABLED"),
          (done, kids(kc, M.POST_BROKER)[:1], kids(kc, EVERYONE)))

# what --fix reports names the cause it found: deleted, or DISABLED
for name, mut, says, never in (("deleted", drop_cond, "deleted", "is DISABLED"),
                               ("DISABLED", lambda k: cond(k).update(requirement="DISABLED"), "DISABLED", "deleted")):
    kc = current(); mut(kc); done = M.fix_idp_mfa(kc, "entra", [T1])
    line = [d for d in done if d.startswith("the sub-flow")]
    check("fix: the provider-MFA condition %s -> the report line says %s" % (name, says),
          len(line) == 1 and says in line[0] and never not in line[0], done)

kc = current(tenants=(T1, T2))
done = M.fix_idp_mfa(kc, "entra", [T1, T3])
check("fix: live trusts T1+T2, config T1+T3 -> narrowed to T1 (T2 dropped, T3 NOT added)", M.live_idp_mfa(kc) == ("entra", [T1]), (done, M.live_idp_mfa(kc)))
kc = current()
kc.add_exec(M.POST_BROKER, sub=PREVIOUS, req="CONDITIONAL")
for prov, req, cfg in PREV:
    kc.add_exec(PREVIOUS, prov, req, cfg=cfg)
d = M.idp_mfa_drift(kc, "entra", [T1])
check("drift reported: the administrators-only sub-flow still present beside the current shape", any(PREVIOUS in x for x in d), d)
kc = current()
kc.add_exec(EVERYONE, "conditional-user-role", "REQUIRED"); kc.add_exec(ADMINS, "auth-otp-form", "REQUIRED")
r, out = quiet(M.post_broker_flow, kc, "entra", T1, [T1])
check("a re-run removes executions left from an earlier shape, in both sub-flows",
      not isinstance(r, BaseException) and is_current(kc), (repr(r)[:80] if isinstance(r, BaseException) else "", kids(kc, EVERYONE), kids(kc, ADMINS)))
kc = current(tenants=())
done = M.fix_idp_mfa(kc, "entra", [T1])
check("fix: live trusts nobody, config T1 -> left trusting nobody (never widened), drift still reported",
      M.live_idp_mfa(kc) == ("entra", []) and M.idp_mfa_drift(kc, "entra", [T1]) != [], (done, M.live_idp_mfa(kc)))

# ---- guard's report and fix: amr mapper, stale entra_amr
kc = current()
kc.mappers = [{"id": "m1", "name": M.AMR_MAPPER, "config": {"claim": "amr", "user.attribute": "entra_amr"}}]
kc.users = {"u1": {"id": "u1", "username": "a.b", "attributes": {"entra_amr": ["pwd", "mfa"]}}, "u2": {"id": "u2", "username": "c.d", "attributes": {}}}
M._AC = dict(M._AC, entra=dict(M._AC.get("entra") or {}, mfaTrustedTenants=[T1]))
rep = M.entra_mfa_report(kc)
check("report: the retired mapper and a stored entra_amr are each drift", sum("STIG-IDP-MFA-DRIFT" in x for x in rep) == 2, rep)
rep = M.entra_mfa_report(kc, True)
check("--fix: mapper removed, entra_amr cleared (server-side bindings), nothing left",
      not kc.mappers and not kc.users["u1"]["attributes"].get("entra_amr") and not any(x.startswith("STIG-IDP-MFA-DRIFT still") for x in rep), rep)
try:
    kc.cfgs[cond(kc)["cfg"]]["config"]["stig.idp-mfa.accept-amr"] = "pwd"
    rep = M.entra_mfa_report(kc, True); ok = M.idp_mfa_drift(kc, "entra", [T1]) == [] and any("fixed" in x for x in rep)
except (IndexError, KeyError):
    ok, rep = False, "the current shape is absent"
check("--fix: accept-amr pwd reset to mfa and reported as fixed", ok, rep)

# ---- --remove-condition stays strict
kc = current(); bad = watched(kc)
M.KC = lambda: kc
r, out = quiet(M.cmd_entra_mfa, argparse.Namespace(show=False, off=False, trust_tenant=[], remove_condition=True))
check("--remove-condition: the condition gone; the sub-flow REQUIRED (every provider sign-in meets the OTP form), the administrators' step kept",
      kids(kc, M.POST_BROKER)[:1] == [("SUB:" + EVERYONE, "REQUIRED")]
      and kids(kc, EVERYONE) == [("SUB:" + ADMINS, "CONDITIONAL"), ("auth-otp-form", "REQUIRED")] and kids(kc, ADMINS) == WANT_ADMINS
      and not bad, (out.strip()[-120:], kids(kc, M.POST_BROKER)[:1], kids(kc, EVERYONE), bad[:1]))

print("\n%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
