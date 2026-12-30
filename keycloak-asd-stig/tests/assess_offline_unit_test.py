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

rc, none = assess("no-idp", variant(link=False, idp=False))
t("assess finishes on an export with no identity provider", rc == 0 and bool(none))

print("\n%d/%d passed" % (run - failed, run))
sys.exit(1 if failed else 0)
