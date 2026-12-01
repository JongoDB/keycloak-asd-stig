package mil.stig.keycloak;

/** The sign-in page's "Request access" link: its address comes from the realm (stig.login.request-access-url), never the
 *  repository, and only a plain https address is shown. Run by build.sh. */
public final class LoginRequestAccessTest {
    static int run = 0, failed = 0;
    static void t(String n, Object got, Object want) { run++; boolean ok = java.util.Objects.equals(got, want); if (!ok) failed++; System.out.printf("%s  %-74s%s%n", ok ? "PASS" : "FAIL", n, ok ? "" : " got " + got); }

    public static void main(String[] a) {
        t("an https address is shown", AccountsPolicy.requestAccessUrl("https://apps.example.org/request-access"), "https://apps.example.org/request-access");
        t("surrounding spaces are trimmed", AccountsPolicy.requestAccessUrl("  https://apps.example.org/r  "), "https://apps.example.org/r");
        t("unset: no link", AccountsPolicy.requestAccessUrl(null), null);
        t("blank: no link", AccountsPolicy.requestAccessUrl("   "), null);
        t("http: no link", AccountsPolicy.requestAccessUrl("http://apps.example.org/r"), null);
        t("javascript: no link", AccountsPolicy.requestAccessUrl("javascript:alert(1)"), null);
        t("a relative path: no link", AccountsPolicy.requestAccessUrl("/request-access"), null);
        t("no host: no link", AccountsPolicy.requestAccessUrl("https:///r"), null);
        t("credentials in the address: no link", AccountsPolicy.requestAccessUrl("https://u:p@apps.example.org/r"), null);
        t("a quote or angle bracket: no link", AccountsPolicy.requestAccessUrl("https://apps.example.org/r\"><x"), null);
        t("non-ASCII (a look-alike address): no link", AccountsPolicy.requestAccessUrl("https://apps.example.org/r\u00e9quest"), null);
        t("too long: no link", AccountsPolicy.requestAccessUrl("https://apps.example.org/" + "a".repeat(2100)), null);
        // the note under the link: the realm's own text, plain, short; unset means the theme's default sentence
        t("note: the realm's text", AccountsPolicy.requestAccessNote("Opens without signing in."), "Opens without signing in.");
        t("note: unset", AccountsPolicy.requestAccessNote(null), null);
        t("note: markup refused", AccountsPolicy.requestAccessNote("<b>x</b>"), null);
        t("note: too long refused", AccountsPolicy.requestAccessNote("x".repeat(301)), null);
        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
