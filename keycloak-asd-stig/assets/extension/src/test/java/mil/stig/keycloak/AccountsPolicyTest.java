package mil.stig.keycloak;

/** Unit tests of the stig-accounts endpoint's input rules. Run by build.sh. */
public final class AccountsPolicyTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean got, boolean want) { run++; boolean ok = got == want; if (!ok) failed++; System.out.printf("%s  %-60s%n", ok ? "PASS" : "FAIL", n); }
    public static void main(String[] a) {
        t("jane.doe", AccountsPolicy.validUsername("jane.doe"), true);
        t("mary-ann.o-brien2", AccountsPolicy.validUsername("mary-ann.o-brien2"), true);
        t("no dot", AccountsPolicy.validUsername("janedoe"), false);
        t("upper case", AccountsPolicy.validUsername("Jane.Doe"), false);
        t("trailing dot", AccountsPolicy.validUsername("jane.doe."), false);
        t("double dot", AccountsPolicy.validUsername("jane..doe"), false);
        t("leading digit", AccountsPolicy.validUsername("1jane.doe"), false);
        t("spaces/at", AccountsPolicy.validUsername("jane.doe@x"), false);
        t("null", AccountsPolicy.validUsername(null), false);
        t("too long", AccountsPolicy.validUsername("a." + "b".repeat(70)), false);
        t("jane.doe@example.org", AccountsPolicy.validEmail("jane.doe@example.org"), true);
        t("sub.domain mail", AccountsPolicy.validEmail("j+x@mail.army.mil"), true);
        t("no domain dot", AccountsPolicy.validEmail("jane@localhost"), false);
        t("display name", AccountsPolicy.validEmail("Jane <jane@x.com>"), false);
        t("two @", AccountsPolicy.validEmail("a@b@c.com"), false);
        t("comma list", AccountsPolicy.validEmail("a@b.com,c@d.com"), false);
        t("double dot", AccountsPolicy.validEmail("a..b@c.com"), false);
        t("name ok", AccountsPolicy.validName("Jane"), true);
        t("name blank", AccountsPolicy.validName(" "), false);
        t("name markup", AccountsPolicy.validName("<script>"), false);
        t("name with a URL", AccountsPolicy.validName("click https://evil.example"), false);
        t("name with ://", AccountsPolicy.validName("x://y"), false);
        t("name with www.", AccountsPolicy.validName("www.evil"), false);
        t("name that is a domain", AccountsPolicy.validName("evil.com"), false);
        t("name with an @", AccountsPolicy.validName("a@b"), false);
        t("ordinary name O'Brien-Smith", AccountsPolicy.validName("O'Brien-Smith"), true);
        t("e-mail .mil (default)", AccountsPolicy.emailDomainAllowed("john.doe@army.mil", null), true);
        t("e-mail af.mil (default)", AccountsPolicy.emailDomainAllowed("j@af.mil", null), true);
        t("e-mail example.org refused (default is .mil only)", AccountsPolicy.emailDomainAllowed("j@example.org", null), false);
        t("e-mail gmail.com refused (default)", AccountsPolicy.emailDomainAllowed("j@gmail.com", null), false);
        t("e-mail notmil.com refused", AccountsPolicy.emailDomainAllowed("j@notmil.com", null), false);
        t("configured exact entry allowed", AccountsPolicy.emailDomainAllowed("j@example.org", ".mil,example.org"), true);
        t("e-mail evil-example.org refused", AccountsPolicy.emailDomainAllowed("j@evil-example.org", ".mil,example.org"), false);
        t("e-mail sub.example.org refused (exact entry)", AccountsPolicy.emailDomainAllowed("j@x.example.org", ".mil,example.org"), false);
        t("bare 'mil' domain refused for .mil", AccountsPolicy.emailDomainAllowed("j@mil", null), false);
        t("configured list honoured", AccountsPolicy.emailDomainAllowed("j@notify.example.net", ".mil,notify.example.net"), true);
        t("configured list replaces the default", AccountsPolicy.emailDomainAllowed("j@army.mil", "example.org"), false);
        t("set but empty: fails closed", AccountsPolicy.emailDomainAllowed("j@army.mil", ""), false);
        t("set but blank: fails closed", AccountsPolicy.emailDomainAllowed("j@army.mil", "   "), false);
        t("set to ',': fails closed", AccountsPolicy.emailDomainAllowed("j@army.mil", ","), false);
        t("malformed entry '*.mil': fails closed", AccountsPolicy.emailDomainAllowed("j@army.mil", "*.mil"), false);
        t("one malformed entry refuses the whole list", AccountsPolicy.emailDomainAllowed("j@army.mil", ".mil,@x.org"), false);
        t("entry with a space: fails closed", AccountsPolicy.emailDomainAllowed("j@army.mil", ".mil,x .org"), false);
        t("lifespan default 12 h", AccountsPolicy.lifespan(null) == 43200, true);
        t("lifespan 24 h ok", AccountsPolicy.lifespan(86400) == 86400, true);
        t("lifespan > 24 h refused", AccountsPolicy.lifespan(86401) == -1, true);
        t("lifespan < 5 min refused", AccountsPolicy.lifespan(60) == -1, true);
        // the portal operations' pure rules
        t("/roles is the IdP's role tree", AccountsPolicy.inRolesTree(java.util.List.of("roles")), true);
        t("/roles/idp-admin is in it", AccountsPolicy.inRolesTree(java.util.List.of("roles", "idp-admin")), true);
        t("/roles/app-user-manager/x (any depth) is in it", AccountsPolicy.inRolesTree(java.util.List.of("roles", "app-user-manager", "x")), true);
        t("/app/roles is not", AccountsPolicy.inRolesTree(java.util.List.of("app", "roles")), false);
        t("/rolesx is not", AccountsPolicy.inRolesTree(java.util.List.of("rolesx")), false);
        t("no path is not", AccountsPolicy.inRolesTree(java.util.List.of()), false);
        String U1 = "0b3c7f7e-1d2a-4c55-9a51-2a8f3b2e9c10";
        t("status ids: one", java.util.List.of(U1).equals(AccountsPolicy.statusIds(java.util.List.of(U1))), true);
        t("status ids: duplicates dropped", java.util.List.of(U1).equals(AccountsPolicy.statusIds(java.util.List.of(U1, U1))), true);
        t("status ids: none -> invalid", AccountsPolicy.statusIds(java.util.List.of()) == null, true);
        t("status ids: a malformed id -> invalid", AccountsPolicy.statusIds(java.util.List.of(U1, "a b")) == null, true);
        java.util.List<String> many = new java.util.ArrayList<>();
        for (int i = 0; i < 51; i++) many.add("id-" + i);
        t("status ids: 51 -> invalid", AccountsPolicy.statusIds(many) == null, true);
        t("status ids: 50 -> valid", AccountsPolicy.statusIds(many.subList(0, 50)) != null, true);
        java.util.Map<String, Object> v = AccountsPolicy.statusView(U1, "jane.doe", true, false, true, true, true, false, false, true, 2);
        t("status: exactly id, username, nine booleans and a count",
                v.keySet().equals(new java.util.LinkedHashSet<>(java.util.List.of("id", "username", "enabled", "locked", "passwordSet",
                        "otpEnrolled", "cardBound", "cardPending", "entraLinked", "canSignInWithoutCard", "activeSessions"))), true);
        // canSignInWithoutCard is the card rules' own view (canSignInOtherwise): an Entra BINDING counts even with no federated
        // link yet, which entraLinked does not show -- so a portal can follow the IdP's card-only rule exactly
        t("status: canSignInWithoutCard true for an Entra-bound account with no federated link",
                Boolean.TRUE.equals(AccountsPolicy.statusView(U1, "x.y", true, false, false, false, true, false, false,
                        AccountsPolicy.canSignInOtherwise(false, "1b2c3d4e-0000-0000-0000-000000000000", false), 0).get("canSignInWithoutCard")), true);
        t("status: canSignInWithoutCard false for a card-only account",
                Boolean.FALSE.equals(AccountsPolicy.statusView(U1, "x.y", true, false, false, false, true, false, false,
                        AccountsPolicy.canSignInOtherwise(false, null, false), 0).get("canSignInWithoutCard")), true);
        t("status: every value but id/username/activeSessions is a boolean",
                v.entrySet().stream().filter(e -> !java.util.Set.of("id", "username", "activeSessions").contains(e.getKey()))
                        .allMatch(e -> e.getValue() instanceof Boolean), true);
        t("status: activeSessions is a number", v.get("activeSessions") instanceof Long, true);
        String P = AdminApiStepUp.ACCOUNT_ONBOARDING;
        t("portal: an onboarding client listing the op may", AccountsPolicy.portalRefusal(P, "create,unlock", "unlock") == null, true);
        t("portal: not listed -> refused", AccountsPolicy.portalRefusal(P, "create,logout", "unlock") != null, true);
        t("portal: operations unset -> refused (off unless listed)", AccountsPolicy.portalRefusal(P, null, "unlock") != null, true);
        t("portal: malformed operations -> refused", AccountsPolicy.portalRefusal(P, "unlock,", "unlock") != null, true);
        t("portal: no profile (an admin-console token) -> refused", AccountsPolicy.portalRefusal(null, "unlock", "unlock") != null, true);
        t("portal: another profile -> refused", AccountsPolicy.portalRefusal("other", "unlock", "unlock") != null, true);
        t("link: an ordinary account may", AccountsPolicy.portalLinkRefusal(true, null, false, false, true) == null, true);
        t("link: a disabled account -> refused", AccountsPolicy.portalLinkRefusal(false, null, false, false, true) != null, true);
        t("link: one that has a card -> refused (no replace from the portal)", AccountsPolicy.portalLinkRefusal(true, "1234567890", false, false, true) != null, true);
        t("link: a live request (maybe naming a card) -> refused, never overwritten", AccountsPolicy.portalLinkRefusal(true, null, true, false, true) != null, true);
        t("link: an invitation's live pending card -> refused", AccountsPolicy.portalLinkRefusal(true, null, false, true, true) != null, true);
        t("link: an expired request or invitation card -> replaced (may)", AccountsPolicy.portalLinkRefusal(true, null, false, false, true) == null, true);
        t("link: an account that cannot sign in -> refused", AccountsPolicy.portalLinkRefusal(true, null, false, false, false) != null, true);
        t("link: a refusal never carries the card", String.valueOf(AccountsPolicy.portalLinkRefusal(true, "1234567890", false, false, true)).contains("1234"), false);
        t("reference with ten digits in a row refused (an EDIPI used as an id)", "".equals(AccountsPolicy.reference("REQ-1234567890")), true);
        t("reference with nine digits in a row kept", "REQ-123456789".equals(AccountsPolicy.reference("REQ-123456789")), true);
        t("portal writes: 100 per caller and operation per hour (sized for a class)", AccountsPolicy.PORTAL_OPS_PER_HOUR == 100, true);
        t("status: 60 calls per caller per minute", AccountsPolicy.STATUS_PER_MINUTE == 60, true);
        // an application's own allowed e-mail domains
        String fixed = ".mil,example.com", none = null;
        t("app domain: an exact domain may be added", AccountsPolicy.appDomainRefusal("partner.example.org", fixed, none) == null, true);
        t("app domain: upper case is lower-cased first and accepted", AccountsPolicy.appDomainRefusal("Partner.Example.org", fixed, none) == null, true);
        t("app domain: a public provider in capitals is still refused", "public-mail-provider".equals(AccountsPolicy.appDomainRefusal("GMAIL.COM", fixed, none)), true);
        t("app domain: a leading dot (a suffix) is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal(".example.org", fixed, none)), true);
        t("app domain: a wildcard is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal("*.example.org", fixed, none)), true);
        t("app domain: an address is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal("j@example.org", fixed, none)), true);
        t("app domain: a single label is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal("localhost", fixed, none)), true);
        t("app domain: an IP literal is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal("10.0.0.1", fixed, none)), true);
        t("app domain: a trailing dot is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal("example.org.", fixed, none)), true);
        t("app domain: a port or path is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal("example.org:443", fixed, none)), true);
        // a guard: Matcher.matches() takes the whole input, so the extension never accepted this; the tool's mirror did
        t("app domain: a trailing newline is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal("gmail.com\n", fixed, none)), true);
        t("app domain: a label over 63 is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal("a".repeat(64) + ".org", fixed, none)), true);
        t("app domain: over 253 is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal(("a".repeat(60) + ".").repeat(5) + "org", fixed, none)), true);
        t("app domain: null or blank is malformed", "malformed".equals(AccountsPolicy.appDomainRefusal(" ", fixed, none)) && "malformed".equals(AccountsPolicy.appDomainRefusal(null, fixed, none)), true);
        t("app domain: gmail.com is a public mail provider", "public-mail-provider".equals(AccountsPolicy.appDomainRefusal("gmail.com", fixed, none)), true);
        t("app domain: outlook.com is a public mail provider", "public-mail-provider".equals(AccountsPolicy.appDomainRefusal("outlook.com", fixed, none)), true);
        t("app domain: proton.me is a public mail provider", "public-mail-provider".equals(AccountsPolicy.appDomainRefusal("proton.me", fixed, none)), true);
        t("app domain: the realm's deny list refuses too", "public-mail-provider".equals(AccountsPolicy.appDomainRefusal("mail.example.net", fixed, "other.example, mail.example.net")), true);
        t("app domain: a domain the fixed list's suffix covers", "fixed".equals(AccountsPolicy.appDomainRefusal("army.mil", fixed, none)), true);
        t("app domain: a domain the fixed list names exactly", "fixed".equals(AccountsPolicy.appDomainRefusal("example.com", fixed, none)), true);
        t("app domain: a subdomain of an exact fixed entry is not covered", AccountsPolicy.appDomainRefusal("sub.example.com", fixed, none) == null, true);
        t("app domain: an unset fixed list means the default (.mil)", "fixed".equals(AccountsPolicy.appDomainRefusal("navy.mil", null, none)), true);
        java.util.List<String> app = java.util.List.of("partner.example.org");
        t("app list: its exact domain is allowed", AccountsPolicy.appDomainAllowed("j.doe@partner.example.org", app), true);
        t("app list: case-insensitive on the address", AccountsPolicy.appDomainAllowed("J.Doe@Partner.Example.ORG", app), true);
        t("app list: a subdomain is not", AccountsPolicy.appDomainAllowed("j@x.partner.example.org", app), false);
        t("app list: a look-alike is not", AccountsPolicy.appDomainAllowed("j@evilpartner.example.org", app), false);
        t("app list: an empty list allows nothing", AccountsPolicy.appDomainAllowed("j@partner.example.org", java.util.List.of()), false);
        t("app list: a null list allows nothing", AccountsPolicy.appDomainAllowed("j@partner.example.org", null), false);
        t("app list: no @ allows nothing", AccountsPolicy.appDomainAllowed("partner.example.org", app), false);
        // a create: the caller's list as before, or exactly a domain on the target application's own list
        String callerList = ".mil,example.com";
        t("create: a .mil address, no application list", AccountsPolicy.createDomainAllowed("j.doe@army.mil", callerList, null), true);
        t("create: a domain on the target application's list", AccountsPolicy.createDomainAllowed("j.doe@partner.example.org", callerList, app), true);
        t("create: the same domain into an application with no list", AccountsPolicy.createDomainAllowed("j.doe@partner.example.org", callerList, java.util.List.of()), false);
        t("create: ... or a null list", AccountsPolicy.createDomainAllowed("j.doe@partner.example.org", callerList, null), false);
        t("create: a subdomain of a listed domain", AccountsPolicy.createDomainAllowed("j.doe@x.partner.example.org", callerList, app), false);
        t("create: an application's list never opens a public provider it could not hold", AccountsPolicy.createDomainAllowed("j.doe@gmail.com", callerList, app), false);
        t("create: an entry the realm has since denied opens no create", AccountsPolicy.createDomainAllowed("j.doe@partner.example.org", callerList, app, "partner.example.org"), false);
        t("create: a public provider stored by hand opens no create", AccountsPolicy.createDomainAllowed("j.doe@gmail.com", callerList, java.util.List.of("gmail.com"), null), false);
        t("app list: at most 50 domains", AccountsPolicy.APP_DOMAINS_MAX == 50, true);
        t("app list: 20 writes per caller per hour", AccountsPolicy.APP_DOMAIN_WRITES_PER_HOUR == 20, true);
        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
