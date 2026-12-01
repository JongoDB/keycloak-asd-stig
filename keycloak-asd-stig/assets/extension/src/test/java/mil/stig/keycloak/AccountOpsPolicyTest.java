package mil.stig.keycloak;

import java.util.List;
import java.util.Set;

/** Unit tests of the application-scoped account-operator capability (/operators/<app>-account-ops).
 *  Run by build.sh. */
public final class AccountOpsPolicyTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean got, boolean want) { run++; boolean ok = got == want; if (!ok) failed++; System.out.printf("%s  %-80s%n", ok ? "PASS" : "FAIL", n); }
    static boolean ok(String why) { return why == null; }
    static List<String> p(String... s) { return List.of(s); }

    public static void main(String[] a) {
        // ---- which group carries it: exactly /operators/<app>-account-ops, nowhere else
        t("/operators/app-a-account-ops names app-a", "app-a".equals(AccountsPolicy.accountOpsApp(p("operators", "app-a-account-ops"))), true);
        t("/operators/x-account-ops/child is not the group", AccountsPolicy.accountOpsApp(p("operators", "x-account-ops", "child")) == null, true);
        t("/roles/app-a-account-ops is not it", AccountsPolicy.accountOpsApp(p("roles", "app-a-account-ops")) == null, true);
        t("/app-a/app-a-account-ops is not it (the delegate writes that tree)",
                AccountsPolicy.accountOpsApp(p("app-a", "app-a-account-ops")) == null, true);
        t("/operators/account-ops (no app) is not it", AccountsPolicy.accountOpsApp(p("operators", "-account-ops")) == null, true);
        t("/operators/app-a-user-manager is not it", AccountsPolicy.accountOpsApp(p("operators", "app-a-user-manager")) == null, true);
        t("/operators/Bad App-account-ops is not it (an app id is a client id)", AccountsPolicy.accountOpsApp(p("operators", "Bad App-account-ops")) == null, true);

        Set<String> L = Set.of("app-a");
        List<List<String>> plain = List.of(p("app-a", "member"));
        // ---- which operations
        for (String op : List.of("reset-otp", "reset-password", "unlock", "logout", "link-cac", "unlink-cac", "replace-cac", "status"))
            t("allowed: " + op, ok(AccountsPolicy.accountOpsRefusal(op, L, plain, false)), true);
        for (String op : List.of("create", "setup-email", "membership", "disable", "anything"))
            t("refused: " + op + " (user-manager authority only)", ok(AccountsPolicy.accountOpsRefusal(op, L, plain, false)), false);
        // ---- whose accounts
        t("no account-ops group: refused", ok(AccountsPolicy.accountOpsRefusal("unlock", Set.of(), plain, false)), false);
        t("a target in two groups of the app: allowed",
                ok(AccountsPolicy.accountOpsRefusal("unlock", L, List.of(p("app-a", "A"), p("app-a", "B")), false)), true);
        t("a target with no groups: refused", ok(AccountsPolicy.accountOpsRefusal("unlock", L, List.of(), false)), false);
        t("a target also in another app's tree: refused",
                ok(AccountsPolicy.accountOpsRefusal("unlock", L, List.of(p("app-a", "A"), p("app-b", "admin")), false)), false);
        t("a target only in another app's tree: refused",
                ok(AccountsPolicy.accountOpsRefusal("unlock", L, List.of(p("app-b", "student")), false)), false);
        t("a target in /roles: refused", ok(AccountsPolicy.accountOpsRefusal("unlock", L, List.of(p("app-a", "A"), p("roles", "idp-auditor")), false)), false);
        t("a target that is itself an account operator (a peer): refused",
                ok(AccountsPolicy.accountOpsRefusal("reset-otp", L, List.of(p("app-a", "A"), p("operators", "app-a-account-ops")), false)), false);
        t("a target that is an IdP administrator: refused", ok(AccountsPolicy.accountOpsRefusal("unlock", L, plain, true)), false);
        t("a target at the app tree's root group: allowed", ok(AccountsPolicy.accountOpsRefusal("unlock", L, List.of(p("app-a")), false)), true);
        t("a target in an app whose name only starts the same: refused",
                ok(AccountsPolicy.accountOpsRefusal("unlock", L, List.of(p("app-a-extra", "A")), false)), false);
        t("an operator of two apps reaches both", ok(AccountsPolicy.accountOpsRefusal("unlock", Set.of("app-a", "app-b"),
                List.of(p("app-a", "A"), p("app-b", "student")), false)), true);

        // ---- the operator's role is re-checked on every call: the group grants only while the caller holds the
        //      application's manager role, named on the group (stig.account-ops.requires = <client>:<ROLE>)
        java.util.function.BiPredicate<String, String> holds = (c, r) -> c.equals("app-a") && r.equals("MANAGER");
        java.util.function.BiPredicate<String, String> lost = (c, r) -> false;
        t("grants: the caller holds app-a:MANAGER", AccountsPolicy.accountOpsGrants("app-a:MANAGER", "app-a", holds), true);
        t("grants: the caller no longer holds it", AccountsPolicy.accountOpsGrants("app-a:MANAGER", "app-a", lost), false);
        t("grants: no attribute on the group (fail closed)", AccountsPolicy.accountOpsGrants(null, "app-a", holds), false);
        t("grants: a malformed attribute", AccountsPolicy.accountOpsGrants("MANAGER", "app-a", holds), false);
        t("grants: an attribute naming another application's client", AccountsPolicy.accountOpsGrants("app-b:MANAGER", "app-a", (c, r) -> true), false);
        t("grants: a blank role", AccountsPolicy.accountOpsGrants("app-a: ", "app-a", (c, r) -> true), false);
        // ---- operators are refused on the application's own administrators (accounts holding its manager role)
        t("refused: the account holds the application's manager role",
                ok(AccountsPolicy.accountOpsRefusal("unlock", L, plain, false, true)), false);
        t("allowed: the account does not", ok(AccountsPolicy.accountOpsRefusal("unlock", L, plain, false, false)), true);

        // ---- off-limits: an administrator of ANY application (the role named on every account-ops group), not only the caller's
        java.util.List<String> reqs = java.util.List.of("app-a:MANAGER", "app-b:ADMIN");
        t("any app manager: holds app-b:ADMIN directly (the caller operates app-a)",
                AccountsPolicy.anyAppManager(reqs, (c, r) -> c.equals("app-b") && r.equals("ADMIN")), true);
        t("any app manager: holds app-a:MANAGER", AccountsPolicy.anyAppManager(reqs, (c, r) -> c.equals("app-a") && r.equals("MANAGER")), true);
        t("any app manager: holds neither", AccountsPolicy.anyAppManager(reqs, (c, r) -> false), false);
        t("any app manager: a malformed attribute names nobody", AccountsPolicy.anyAppManager(java.util.List.of("ADMIN"), (c, r) -> true), false);
        t("any app manager: an empty client names nobody", AccountsPolicy.anyAppManager(java.util.List.of(":ADMIN"), (c, r) -> true), false);
        t("any app manager: an empty role names nobody", AccountsPolicy.anyAppManager(java.util.List.of("app-b: "), (c, r) -> true), false);
        t("any app manager: a null attribute is skipped",
                AccountsPolicy.anyAppManager(java.util.Arrays.asList(null, "app-b:ADMIN"), (c, r) -> c.equals("app-b")), true);

        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
