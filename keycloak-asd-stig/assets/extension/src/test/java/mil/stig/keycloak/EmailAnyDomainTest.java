package mil.stig.keycloak;

/** The e-mail allow-list's "*" entry: any valid address, when it stands alone. Run by build.sh. */
public final class EmailAnyDomainTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean got, boolean want) { run++; boolean ok = got == want; if (!ok) failed++; System.out.printf("%s  %-70s%s%n", ok ? "PASS" : "FAIL", n, ok ? "" : " got " + got); }

    public static void main(String[] a) {
        t("* allows a gmail address", AccountsPolicy.emailDomainAllowed("ann@gmail.com", "*"), true);
        t("* allows a .gov address", AccountsPolicy.emailDomainAllowed("ann@agency.gov", "*"), true);
        t("* allows a country domain", AccountsPolicy.emailDomainAllowed("ann@x.fr", "*"), true);
        t("* with spaces counts as *", AccountsPolicy.emailDomainAllowed("ann@x.fr", " * "), true);
        t("* still refuses an address without @", AccountsPolicy.emailDomainAllowed("ann.gmail.com", "*"), false);
        t("* still refuses an empty domain", AccountsPolicy.emailDomainAllowed("ann@", "*"), false);
        t("* mixed with entries is malformed (refused)", AccountsPolicy.emailDomainAllowed("ann@x.mil", "*,.mil"), false);
        t("an entry mixed with * is malformed (refused)", AccountsPolicy.emailDomainAllowed("ann@x.mil", ".mil,*"), false);
        t("suffix entries unchanged: .mil allows x.mil", AccountsPolicy.emailDomainAllowed("ann@army.mil", ".mil"), true);
        t("suffix entries unchanged: .mil refuses gmail", AccountsPolicy.emailDomainAllowed("ann@gmail.com", ".mil"), false);
        t("an empty value still refuses everything", AccountsPolicy.emailDomainAllowed("ann@gmail.com", ""), false);
        // the lone * still demands a valid address (defence for any future caller that skips its own check)
        t("* refuses an address with a space", AccountsPolicy.emailDomainAllowed("ann lee@gmail.com", "*"), false);
        t("* refuses a non-ASCII (non-punycode) domain", AccountsPolicy.emailDomainAllowed("ann@b\u00fccher.de", "*"), false);
        t("* allows a punycode domain", AccountsPolicy.emailDomainAllowed("ann@xn--bcher-kva.de", "*"), true);
        t("* refuses an address with two @", AccountsPolicy.emailDomainAllowed("ann@x@gmail.com", "*"), false);
        // fail closed on look-alikes of a lone *
        t("\"*,\" is not a lone * (refused)", AccountsPolicy.emailDomainAllowed("ann@gmail.com", "*,"), false);
        t("* with a non-breaking space is not a lone * (refused)", AccountsPolicy.emailDomainAllowed("ann@gmail.com", "*\u00a0"), false);
        t("* with an ideographic space is not a lone * (refused)", AccountsPolicy.emailDomainAllowed("ann@gmail.com", "\u3000*"), false);

        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
