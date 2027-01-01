#!/usr/bin/env python3
"""kcstig.py assess, offline: every check's Admin API call is answered from the export, so a realm export assesses
to the end. Runs assess on four small synthetic realm exports (placeholder names only) and checks that it finishes
and that the two checks reading identity-provider mappers and the account client's manage-account composites see
what each export holds. Keeps going after a failure; prints PASS/FAIL lines and "N/M passed". No Keycloak needed."""
import copy, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
last_err = ""   # the last assess run's last stderr line
KCSTIG = os.path.join(HERE, "..", "scripts", "kcstig.py")
run = failed = 0


def t(name, ok):
    global run, failed
    run += 1
    if not ok:
        failed += 1
    print("%s  %s" % ("PASS" if ok else "FAIL", name))


PROFILE = {"attributes": [
    {"name": "username", "permissions": {"edit": ["admin"], "view": ["admin", "user"]}},
    {"name": "binding_one", "permissions": {"edit": ["admin"], "view": ["admin"]},
     "validations": {"cac-identity-guard": {"unique": "true"}}}], "unmanagedAttributePolicy": "ADMIN_VIEW"}
BASE = {
    "realm": "realm-one", "enabled": True, "sslRequired": "all", "keycloakVersion": "26.8.2",
    "browserFlow": "browser", "directGrantFlow": "direct grant", "resetCredentialsFlow": "reset credentials",
    "authenticationFlows": [
        {"id": "f1", "alias": "browser", "providerId": "basic-flow", "topLevel": True, "builtIn": True,
         "authenticationExecutions": [{"authenticator": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10,
                                       "authenticatorFlow": False}]},
        {"id": "f2", "alias": "direct grant", "providerId": "basic-flow", "topLevel": True, "builtIn": True,
         "authenticationExecutions": []},
        {"id": "f3", "alias": "reset credentials", "providerId": "basic-flow", "topLevel": True, "builtIn": True,
         "authenticationExecutions": []}],
    "authenticatorConfig": [], "requiredActions": [],
    "clients": [{"id": "c-account", "clientId": "account", "protocol": "openid-connect", "publicClient": True,
                 "redirectUris": []}],
    "roles": {"realm": [], "client": {"account": [
        {"name": "manage-account", "composite": True, "composites": {"client": {"account": ["manage-account-links"]}}},
        {"name": "manage-account-links", "composite": False}]}},
    "identityProviders": [{"alias": "idp-one", "providerId": "oidc", "enabled": True, "config": {}}],
    "identityProviderMappers": [{"name": "department", "identityProviderAlias": "idp-one",
                                 "identityProviderMapper": "hardcoded-attribute-idp-mapper",
                                 "config": {"attribute": "department", "attribute.value": "one"}}],
    "components": {"org.keycloak.userprofile.UserProfileProvider": [
        {"name": "declarative-user-profile", "providerId": "declarative-user-profile",
         "config": {"kc.user.profile.config": [json.dumps(PROFILE)]}}]},
    "attributes": {}, "enabledEventTypes": [], "eventsListeners": [],
}


def variant(link=True, mapper_attr="department", idp=True):
    e = copy.deepcopy(BASE)
    if not link:
        e["roles"]["client"]["account"][0].update(composite=False, composites={"client": {"account": []}})
    e["identityProviderMappers"][0]["config"]["attribute"] = mapper_attr
    if not idp:
        e["identityProviders"], e["identityProviderMappers"] = [], []
    return e


def assess(name, export, admin=None):
    d = tempfile.mkdtemp(prefix="assess-offline-")
    path = os.path.join(d, name + ".json")
    with open(path, "w") as f:
        json.dump(export, f)
    extra = []
    if admin is not None:
        apath = os.path.join(d, name + "-admin.json")
        with open(apath, "w") as f:
            json.dump(admin, f)
        extra = ["--admin-export", apath]
    out = os.path.join(d, "out")
    p = subprocess.run([sys.executable, "-I", KCSTIG, "assess", "--export", path] + extra + ["--out", out],
                       capture_output=True, text=True, timeout=120)
    res = os.path.join(out, "realm-one-asd-stig-assessment-results.json")
    checks = json.load(open(res))["checks"] if p.returncode == 0 and os.path.exists(res) else {}
    global last_err
    last_err = (p.stderr.strip().splitlines() or [""])[-1]
    if p.returncode != 0:
        print("      %s: rc %d, %s" % (name, p.returncode, (p.stderr.strip().splitlines() or ["?"])[-1][:160]))
    return p.returncode, checks


def status(checks, cid):
    return (checks.get(cid) or {}).get("status")


rc, linked = assess("with-link", variant(link=True))
t("assess finishes on an export with an identity provider, a mapper and the account client", rc == 0 and bool(linked))
t("the account client's manage-account composites are read: manage-account-links present -> fail",
  status(linked, "realm.no_self_service_idp_link") == "fail")
t("the identity-provider check runs (idp.admin_mfa_trust has a result)", status(linked, "idp.admin_mfa_trust") is not None)

rc, unlinked = assess("no-link", variant(link=False))
t("assess finishes on the same export without manage-account-links", rc == 0 and bool(unlinked))
t("... and the self-service link check passes (an empty answer would not tell the two apart)",
  status(unlinked, "realm.no_self_service_idp_link") == "pass")
t("a mapper writing an ordinary attribute: idp.no_mapper_writes_identity_binding passes",
  status(unlinked, "idp.no_mapper_writes_identity_binding") == "pass")

rc, binding = assess("mapper-writes-binding", variant(link=False, mapper_attr="binding_one"))
t("assess finishes on an export whose mapper writes an identity binding", rc == 0 and bool(binding))
t("the provider's mappers are read: a mapper writing the binding -> idp.no_mapper_writes_identity_binding fails",
  status(binding, "idp.no_mapper_writes_identity_binding") == "fail")

two = variant(link=False, mapper_attr="department")
two["identityProviders"].append({"alias": "idp-two", "providerId": "oidc", "enabled": True, "config": {}})
two["identityProviderMappers"].append({"name": "binding", "identityProviderAlias": "idp-two",
                                       "identityProviderMapper": "hardcoded-attribute-idp-mapper",
                                       "config": {"attribute": "binding_one", "attribute.value": "x"}})
rc, both = assess("two-providers", two)
ev = (both.get("idp.no_mapper_writes_identity_binding") or {}).get("evidence", "")
t("two providers, the binding written only by idp-two's mapper: the check fails and names idp-two's mapper only",
  rc == 0 and status(both, "idp.no_mapper_writes_identity_binding") == "fail" and "idp-two/binding" in ev
  and "idp-one/binding" not in ev)

norole = variant(link=False)
norole["roles"]["client"]["account"] = [r for r in norole["roles"]["client"]["account"] if r["name"] != "manage-account"]
rc, nr = assess("no-manage-account", norole)
t("an account client without a manage-account role: assess finishes and the link check passes",
  rc == 0 and status(nr, "realm.no_self_service_idp_link") == "pass")

noroles = variant(link=False)
del noroles["roles"]
rc, nro = assess("no-roles", noroles)
t("an export without client roles: the self-service link check never passes; assess says the roles are not in the export",
  status(nro, "realm.no_self_service_idp_link") != "pass" and rc != 0 and "not in the export" in last_err)

# a partial export (admin console: Realm settings > Partial export) leaves out what it was not asked for. A check whose
# data the export does not hold must never pass: assess stops and names what is missing.
bare = variant(link=False)
del bare["clients"], bare["roles"]
rc, nb = assess("no-clients-no-roles", bare)
t("an export without clients and roles: neither the self-service link check nor offline_access_removed passes; assess says what is not in the export",
  status(nb, "realm.no_self_service_idp_link") != "pass" and status(nb, "realm.offline_access_removed") != "pass"
  and rc != 0 and "not in the export" in last_err)

noacc = variant(link=False)
noacc["clients"] = [{"id": "c-app", "clientId": "app-one", "protocol": "openid-connect", "publicClient": True, "redirectUris": []}]
del noacc["roles"]
rc, na = assess("clients-without-roles", noacc)
t("an export with clients but without roles: offline_access_removed never passes; assess says the roles are not in the export",
  status(na, "realm.offline_access_removed") != "pass" and rc != 0 and "roles are not in the export" in last_err)

noclients = variant(link=True)
del noclients["clients"]
rc, nc = assess("roles-without-clients", noclients)
t("an export with roles but without clients: the self-service link check never passes; assess says the clients are not in the export",
  status(nc, "realm.no_self_service_idp_link") != "pass" and rc != 0 and "clients are not in the export" in last_err)

legacy = variant(link=False)
del legacy["roles"]
legacy["defaultRoles"] = ["offline_access"]
rc, lg = assess("legacy-default-roles-without-roles", legacy)
t("an export with the older defaultRoles list but without roles: realm.no_default_admin_roles never passes; assess says the roles are not in the export",
  status(lg, "realm.no_default_admin_roles") != "pass" and rc != 0 and "roles are not in the export" in last_err)

rc, plain = assess("plain-no-admin-export", variant(link=False))
masters = {k: v.get("status") for k, v in plain.items() if k.startswith("master.")}
t("a plain export with no admin export: every master.* check is manual, none passes (the stand-in admin realm judges nothing)",
  rc == 0 and bool(masters) and set(masters.values()) == {"manual"} and status(plain, "master.no_bootstrap_admin") == "manual")

nomap = variant(link=False)
del nomap["identityProviderMappers"]
rc, nm = assess("idp-without-mappers-key", nomap)
t("an identity provider, and no identityProviderMappers in the export: assess finishes, and the mapper check is manual, saying the mappers are not in the export",
  rc == 0 and status(nm, "idp.no_mapper_writes_identity_binding") == "manual"
  and "mappers are not in the export" in (nm.get("idp.no_mapper_writes_identity_binding") or {}).get("evidence", ""))

master = copy.deepcopy(BASE)
master["realm"] = "master"
master["clients"] = [{"id": "c-cli", "clientId": "admin-cli", "protocol": "openid-connect", "publicClient": True, "redirectUris": []}]
master["users"] = []
rc, mo = assess("admin-export-with-users", variant(link=False), admin=master)
t("an admin-realm export holding users (none temporary): assess finishes and master.no_bootstrap_admin passes",
  rc == 0 and status(mo, "master.no_bootstrap_admin") == "pass")
tmpadm = copy.deepcopy(master)
tmpadm["users"] = [{"username": "admin", "enabled": True, "attributes": {"is_temporary_admin": ["true"]}}]
rc, mt = assess("admin-export-temporary-admin", variant(link=False), admin=tmpadm)
t("an admin-realm export holding a temporary bootstrap admin: master.no_bootstrap_admin fails",
  rc == 0 and status(mt, "master.no_bootstrap_admin") == "fail")
nousers = copy.deepcopy(master)
del nousers["users"]
rc, mu = assess("admin-export-without-users", variant(link=False), admin=nousers)
t("an admin-realm export without users (the admin console never exports them): master.no_bootstrap_admin never passes; assess says the users are not in the export",
  status(mu, "master.no_bootstrap_admin") != "pass" and rc != 0 and "users are not in the export" in last_err)

# ---- idp.admin_mfa_trust: where the provider-MFA condition sits in the post-broker flow
PB, EVERY, ADM, PREV = ("Post Broker", "Post Broker - MFA when the provider did not vouch",
                        "Post Broker - administrators: a factor already enrolled", "Post Broker - administrators prove MFA")
COND, ACOND, GATE, OTP = ("conditional-stig-idp-mfa-unproven", "conditional-stig-administrator",
                          "stig-admin-second-factor-required", "auth-otp-form")
TID = "00000000-0000-4000-8000-000000000001"


def ex(auth, req, n, cfg=None):
    x = {"authenticator": auth, "requirement": req, "priority": n, "authenticatorFlow": False}
    if cfg:
        x["authenticatorConfig"] = cfg
    return x


def sub(alias, req, n):
    return {"flowAlias": alias, "requirement": req, "priority": n, "authenticatorFlow": True}


def mfa_export(flows, amr="mfa"):
    """variant(link=False), its provider's post-broker flow PB holding `flows` ({alias: [executions]})."""
    e = variant(link=False)
    e["identityProviders"][0]["postBrokerLoginFlowAlias"] = PB
    for alias, xs in flows.items():
        e["authenticationFlows"].append({"id": "pb-" + alias, "alias": alias, "providerId": "basic-flow",
                                         "topLevel": alias == PB, "builtIn": False, "authenticationExecutions": xs})
    e["authenticatorConfig"].append({"id": "cfg-mfa", "alias": "cfg-mfa", "config": {
        "stig.idp-mfa.idp-alias": "idp-one", "stig.idp-mfa.trusted-tenants": TID,
        "stig.idp-mfa.accept-amr": amr, "stig.idp-mfa.accept-acr": ""}})
    return e


def new_shape(outer="CONDITIONAL", cond="REQUIRED", adm="CONDITIONAL", acond="REQUIRED", gate="REQUIRED", otp="REQUIRED",
              amr="mfa", drop=(), adm_after_otp=False, deeper=False):
    every = [ex(COND, cond, 10, "cfg-mfa"), sub(ADM, adm, 40 if adm_after_otp else 20), ex(OTP, otp, 30)]
    admins = [ex(ACOND, acond, 10), ex(GATE, gate, 20)]
    every = [x for x in every if (x.get("authenticator") or x.get("flowAlias")) not in drop]
    admins = [x for x in admins if x.get("authenticator") not in drop]
    flows = {PB: [sub(EVERY, outer, 10), ex("idp-require-admin-attribute-match", "REQUIRED", 20)], EVERY: every, ADM: admins}
    if deeper:      # the administrator condition and the refusal one level further down, not the nested sub-flow's own
        flows[ADM] = [sub(ADM + " - inner", "CONDITIONAL", 10)]
        flows[ADM + " - inner"] = admins
    return mfa_export(flows, amr)


def old_shape(drop=(), cond_first=False, acond="REQUIRED", otp="REQUIRED"):
    xs = [ex(ACOND, acond, 20 if cond_first else 10), ex(COND, "REQUIRED", 10 if cond_first else 20, "cfg-mfa"),
          ex(GATE, "REQUIRED", 30), ex(OTP, otp, 40)]
    return mfa_export({PB: [sub(PREV, "CONDITIONAL", 10), ex("idp-require-admin-attribute-match", "REQUIRED", 20)],
                       PREV: [x for x in xs if x["authenticator"] not in drop]})


def mfa_status(name, export):
    rc, c = assess(name, export)
    return rc, status(c, "idp.admin_mfa_trust"), (c.get("idp.admin_mfa_trust") or {}).get("evidence", "")


rc, st, ev = mfa_status("mfa-new-shape", new_shape())
t("the provider-MFA condition gating a sub-flow for every sign-in, an administrators' refusal nested in it, then the "
  "OTP form: idp.admin_mfa_trust passes", rc == 0 and st == "pass" or print("      " + str((st, ev[:200]))))
rc, st, ev = mfa_status("mfa-old-shape", old_shape())
t("the administrators-only sub-flow (the condition after the administrator condition): idp.admin_mfa_trust passes",
  rc == 0 and st == "pass" or print("      " + str((st, ev[:200]))))
for i, (label, kw) in enumerate((("the nested administrators' sub-flow DISABLED", {"adm": "DISABLED"}),
                  ("the nested sub-flow without the administrator condition", {"drop": (ACOND,)}),
                  ("the nested sub-flow without the refusal", {"drop": (GATE,)}),
                  ("no nested administrators' sub-flow", {"drop": (ADM,)}),
                  ("the administrator condition DISABLED", {"acond": "DISABLED"}),
                  ("the refusal DISABLED", {"gate": "DISABLED"}),
                  ("the OTP form ALTERNATIVE", {"otp": "ALTERNATIVE"}),
                  ("no OTP form", {"drop": (OTP,)}),
                  ("the outer sub-flow DISABLED", {"outer": "DISABLED"}),
                  ("the condition DISABLED", {"cond": "DISABLED"}),
                  ("the condition accepting amr pwd", {"amr": "mfa##pwd"}),
                  ("the nested sub-flow after the OTP form (the form could enroll an administrator first)", {"adm_after_otp": True}),
                  ("the administrator condition and the refusal a level below the nested sub-flow", {"deeper": True}))):
    rc, st, ev = mfa_status("mfa-weak-%d" % i, new_shape(**kw))
    t("the new shape with %s: idp.admin_mfa_trust fails" % label, rc == 0 and st == "fail" or print("      " + str((st, ev[:200]))))

for i, (label, kw) in enumerate((("without the refusal", {"drop": (GATE,)}),
                                 ("with the condition BEFORE the administrator condition", {"cond_first": True}),
                                 ("with the administrator condition DISABLED", {"acond": "DISABLED"}),
                                 ("with the OTP form ALTERNATIVE", {"otp": "ALTERNATIVE"}))):
    rc, st, ev = mfa_status("mfa-old-weak-%d" % i, old_shape(**kw))
    t("the administrators-only sub-flow %s: idp.admin_mfa_trust fails" % label, rc == 0 and st == "fail" or print("      " + str((st, ev[:200]))))

rc, none = assess("no-idp", variant(link=False, idp=False))
t("assess finishes on an export with no identity provider", rc == 0 and bool(none))

print("\n%d/%d passed" % (run - failed, run))
sys.exit(1 if failed else 0)
