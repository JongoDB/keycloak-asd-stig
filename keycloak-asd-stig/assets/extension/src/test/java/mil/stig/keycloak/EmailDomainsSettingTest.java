package mil.stig.keycloak;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** The email-domains realm setting (stig-accounts/settings/email-domains): what a PUT may store, its version and diff,
 *  and who may change it. Nothing invalid is ever stored: the reader (emailDomainAllowed) refuses every create when the
 *  stored value is malformed, so the writer refuses it first. Run by build.sh. */
public final class EmailDomainsSettingTest {
    static int run = 0, failed = 0;
    static void t(String n, Object got, Object want) {
        run++; boolean ok = java.util.Objects.equals(got, want); if (!ok) failed++;
        System.out.printf("%s  %-92s %s%n", ok ? "PASS" : "FAIL", n, ok ? "" : "got " + got + ", want " + want);
    }
    static List<Object> l(Object... x) { return Arrays.asList(x); }
    static List<String> domains(List<?> raw) { return AccountsPolicy.emailDomainsSetting(raw).domains(); }
    static String refusal(List<?> raw) { return AccountsPolicy.emailDomainsSetting(raw).refusal(); }
    /** Refused, and the reason names the entry (when one is given). */
    static boolean refusedNaming(List<?> raw, String entry) {
        AccountsPolicy.DomainsSetting r = AccountsPolicy.emailDomainsSetting(raw);
        return r.domains() == null && r.refusal() != null && (entry == null || r.refusal().contains(entry));
    }

    public static void main(String[] a) {
        // the registry: one setting, writing one attribute; any other name is not a setting
        t("the registry knows email-domains", AccountsPolicy.SETTINGS.get("email-domains"), "stig.accounts.email-domains");
        t("the registry knows nothing else", AccountsPolicy.SETTINGS.keySet(), java.util.Set.of("email-domains"));

        // normalisation: trim, lower-case, duplicates dropped, order kept
        t("trimmed and lower-cased", domains(l(" .MIL ", "Example.ORG")), List.of(".mil", "example.org"));
        t("duplicates dropped, first order kept", domains(l("b.org", ".mil", "B.org", ".mil")), List.of("b.org", ".mil"));
        t("an accepted list carries no refusal", refusal(l(".mil")), null);
        t("a typical list (two suffixes, three exact domains) is accepted as is",
                domains(l(".mil", ".gov", "example.com", "example.org", "mail.example.net")),
                List.of(".mil", ".gov", "example.com", "example.org", "mail.example.net"));

        // each malformed form refused, naming the entry
        for (String bad : List.of("*.mil", "@x.org", "x .org", "x.org:443", "exämple.org", "-x.org", "x-.org", "x..org", ".", "..mil"))
            t("refused, naming it: " + bad, refusedNaming(l(".mil", bad), bad), true);
        String label63 = "a".repeat(63), label64 = "a".repeat(64);
        t("a 63-character label accepted", domains(l(label63 + ".org")), List.of(label63 + ".org"));
        t("a 64-character label refused", refusedNaming(l(label64 + ".org"), label64), true);
        String d253 = String.join(".", "a".repeat(61), "b".repeat(61), "c".repeat(61), "d".repeat(61), "eeeee");  // 253
        t("a 253-character domain accepted (length check: " + d253.length() + ")", domains(l(d253)), List.of(d253));
        t("a 254-character domain refused", refusedNaming(l(d253 + "e"), null), true);

        // the list as a whole
        t("an empty list refused", refusedNaming(l(), null), true);
        t("blank entries only: refused", refusedNaming(l(" ", ""), null), true);
        t("a blank entry among good ones: refused (never silently dropped)", refusedNaming(l(".mil", " "), null), true);
        t("no list at all (null): refused", refusedNaming(null, null), true);
        List<Object> hundred = new ArrayList<>(), hundredOne = new ArrayList<>();
        for (int i = 0; i < 101; i++) { if (i < 100) hundred.add("d" + i + ".org"); hundredOne.add("d" + i + ".org"); }
        t("100 entries accepted", domains(hundred) == null ? -1 : domains(hundred).size(), 100);
        t("101 entries refused", refusedNaming(hundredOne, null), true);
        List<Object> dup = new ArrayList<>(hundred); dup.add("D0.org");
        t("101 entries of which one is a duplicate: 100, accepted", domains(dup) == null ? -1 : domains(dup).size(), 100);
        t("a non-string entry refused", refusedNaming(l(".mil", 42), null), true);
        t("a null entry refused", refusedNaming(l(".mil", null), null), true);

        // broad suffixes: one label after the dot is a whole top-level domain; only .mil and .gov are allowed
        for (String broad : List.of(".com", ".org", ".net", ".us", ".io"))
            t("a whole top-level domain refused, naming it: " + broad, refusedNaming(l(".mil", broad), broad), true);
        t(".mil accepted", domains(l(".mil")), List.of(".mil"));
        t(".gov accepted", domains(l(".gov")), List.of(".gov"));
        t("a domain and its subdomains (.army.mil) accepted", domains(l(".army.mil")), List.of(".army.mil"));
        t("exactly one domain (example.com) accepted", domains(l("example.com")), List.of("example.com"));

        // the stored form, read back by the reader: the writer and the reader agree
        List<String> acc = domains(l(".mil", ".gov", "Example.com"));
        String stored = acc == null ? null : AccountsPolicy.emailDomainsStored(acc);
        t("stored as the reader's comma list", stored, ".mil,.gov,example.com");
        t("round trip: a .mil address allowed", AccountsPolicy.emailDomainAllowed("x@lab.test.mil", stored), true);
        t("round trip: a .gov address allowed", AccountsPolicy.emailDomainAllowed("x@agency.gov", stored), true);
        t("round trip: example.com allowed", AccountsPolicy.emailDomainAllowed("x@example.com", stored), true);
        t("round trip: a subdomain of example.com refused (exact entry)", AccountsPolicy.emailDomainAllowed("x@a.example.com", stored), false);
        t("round trip: example.net refused (not listed)", AccountsPolicy.emailDomainAllowed("x@example.net", stored), false);
        t("round trip: the bare suffix mil refused", AccountsPolicy.emailDomainAllowed("x@mil", stored), false);

        // version: sha256 hex of the stored value; unset reads as ""
        t("version of unset = sha256(\"\")", AccountsPolicy.settingVersion(null), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        t("version of \".mil\" (sha256 of the stored text)", AccountsPolicy.settingVersion(".mil"), "be5798f7f3bda6a617e0d79f8612f9b00bf47bd838b5c31a81571bbb7d15987b");
        t("versions differ when the value differs", AccountsPolicy.settingVersion(".mil") != null
                && !AccountsPolicy.settingVersion(".mil").equals(AccountsPolicy.settingVersion(".mil,.gov")), true);

        // the diff written to the admin event and the audit line
        List<String> before = List.of(".mil", "mail.example.net", "example.org"), after = List.of(".mil", ".gov", "example.org");
        t("added: in the new list only, in its order", AccountsPolicy.added(before, after), List.of(".gov"));
        t("removed: in the old list only, in its order", AccountsPolicy.removed(before, after), List.of("mail.example.net"));
        t("added from unset (the .mil default)", AccountsPolicy.added(List.of(".mil"), List.of(".mil", ".gov")), List.of(".gov"));

        // who may change it: an IdP user manager who is a direct member of the setting's group; nobody else
        t("a user manager, a direct member: allowed", AccountsPolicy.settingsAllowed(true, false, true), true);
        t("a user manager, not a member: refused", AccountsPolicy.settingsAllowed(true, false, false), false);
        t("an account operator who is a member: refused", AccountsPolicy.settingsAllowed(false, true, true), false);
        t("a user manager who is also an account operator, a member: refused (an app-scoped token)", AccountsPolicy.settingsAllowed(true, true, true), false);
        t("nobody: refused", AccountsPolicy.settingsAllowed(false, false, false), false);

        // what a refusal shows of an entry: short, one line, no digit run an EDIPI could be (it is logged and answered)
        String nl = refusal(l("x\nSTIG-ACCOUNTS forged.org"));
        t("a refused entry with a newline: the reason holds no newline or carriage return",
                nl != null && nl.indexOf('\n') < 0 && nl.indexOf('\r') < 0, true);
        String dg = refusal(l("x 1234567890.org"));
        t("a refused entry with a ten-digit run: the reason holds no run of ten digits",
                dg != null && !dg.matches("(?s).*[0-9]{10}.*"), true);
        String lng = refusal(l("*" + "a".repeat(300) + ".org"));
        t("a refused 300-character entry: the reason shows at most 64 characters of it",
                lng != null && !lng.contains("a".repeat(64)), true);   // "*" plus 63 of the a's at most
        t("shownEntry: a newline is escaped, not dropped", AccountsPolicy.shownEntry("a\nb"), "a\\nb");
        t("shownEntry: a line separator (U+2028) is escaped", AccountsPolicy.shownEntry("a\u2028b"), "a\\u2028b");
        t("shownEntry: a paragraph separator (U+2029) is escaped", AccountsPolicy.shownEntry("a\u2029b"), "a\\u2029b");
        t("shownEntry: an ordinary entry is shown as is", AccountsPolicy.shownEntry("*.mil"), "*.mil");

        // the prerequisite, by the role catalogue: direct membership of /roles/idp-user-manager or /roles/idp-admin
        t("prerequisite: a direct member of /roles/idp-user-manager", AccountsPolicy.settingsPrerequisite(
                List.of(List.of("roles", "idp-user-manager"), List.of("roles", "idp-email-domains-manager"))), true);
        t("prerequisite: a direct member of /roles/idp-admin", AccountsPolicy.settingsPrerequisite(List.of(List.of("roles", "idp-admin"))), true);
        t("prerequisite: an auditor only (holds query-users too): refused", AccountsPolicy.settingsPrerequisite(
                List.of(List.of("roles", "idp-auditor"), List.of("roles", "idp-email-domains-manager"))), false);
        t("prerequisite: an application's user manager only (holds query-users too): refused",
                AccountsPolicy.settingsPrerequisite(List.of(List.of("roles", "app-a-user-manager"))), false);
        t("prerequisite: a group of that name elsewhere in the tree: refused",
                AccountsPolicy.settingsPrerequisite(List.of(List.of("app-a", "idp-user-manager"))), false);
        t("prerequisite: no groups: refused", AccountsPolicy.settingsPrerequisite(List.of()), false);

        System.out.printf("EmailDomainsSettingTest: %d/%d passed%n", run - failed, run);
        if (failed > 0) System.exit(1);
    }
}
