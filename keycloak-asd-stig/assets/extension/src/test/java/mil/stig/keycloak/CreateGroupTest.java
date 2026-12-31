package mil.stig.keycloak;

import java.util.List;

/** The create route's group check (POST stig-accounts/users), as the pure helper the route calls: a new account goes
 *  only into an existing group that carries no realm-management role, whose membership the caller manages, and that
 *  lies outside the /roles tree (the IdP's own role groups, granted through the tooling). Run by build.sh. */
public final class CreateGroupTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean ok, Object got) {
        run++; if (!ok) failed++;
        System.out.printf("%s  %-92s %s%n", ok ? "PASS" : "FAIL", n, ok ? "" : "got " + got);
    }
    static String r(List<String> path, boolean carriesAdmin, boolean manages) {
        return AccountsPolicy.createGroupRefusal(path, carriesAdmin, manages);
    }

    public static void main(String[] a) {
        String x;
        x = r(List.of("roles", "idp-email-domains-manager"), false, true);
        t("a settings group (/roles, no admin role, membership managed) is refused, as in the /roles tree",
                x != null && x.contains("/roles"), x);
        x = r(List.of("roles", "team", "sub"), false, true);
        t("a group nested anywhere under /roles is refused, as in the /roles tree", x != null && x.contains("/roles"), x);
        x = r(List.of("roles", "x"), false, false);
        t("a /roles group the caller does not manage is refused for the /roles reason (checked first, so the log says why)",
                x != null && x.contains("/roles"), x);
        x = r(List.of("app-a", "class-1"), false, true);
        t("an application's group the caller manages is allowed", x == null, x);
        x = r(List.of("roles-x", "class-1"), false, true);
        t("a top-level group whose name only starts with \"roles\" is not in the /roles tree: allowed", x == null, x);
        x = r(List.of("app-a", "class-1"), true, true);
        t("a group carrying a realm-management role is refused", x != null, x);
        x = r(List.of("app-a", "class-1"), false, false);
        t("a group whose membership the caller does not manage is refused", x != null, x);
        x = r(null, false, true);
        t("no such group is refused", x != null, x);

        System.out.printf("CreateGroupTest: %d/%d passed%n", run - failed, run);
        if (failed > 0) System.exit(1);
    }
}
