package mil.stig.keycloak;

/** Account-admin rate limits: sized for a class (100 an hour per caller), and a time-boxed classroom mode an app's
 *  administrator can switch on for that app. Run by build.sh. */
public final class RateLimitTest {
    static int run = 0, failed = 0;
    static void t(String n, Object got, Object want) { run++; boolean ok = java.util.Objects.equals(got, want); if (!ok) failed++; System.out.printf("%s  %-74s%s%n", ok ? "PASS" : "FAIL", n, ok ? "" : " got " + got); }

    public static void main(String[] a) {
        long NOW = 1_800_000_000_000L, MIN = 60_000L;
        // sized for a class: 100 creates and 100 of each portal operation per caller per sliding hour
        t("create: 100 an hour per caller", AccountsPolicy.CREATE_PER_HOUR >= 100, true);
        t("portal operations: 100 an hour per caller", AccountsPolicy.PORTAL_OPS_PER_HOUR >= 100, true);
        t("disable stays tighter than create (the destructive one)", AccountsPolicy.DISABLE_PER_HOUR < AccountsPolicy.CREATE_PER_HOUR, true);
        // classroom mode: ×4 while active, the base otherwise
        t("no classroom mode: the base", AccountsPolicy.rateLimit(100, null, NOW), 100);
        t("classroom mode active: four times", AccountsPolicy.rateLimit(100, NOW + 30 * MIN, NOW), 400);
        t("classroom mode ended: the base again", AccountsPolicy.rateLimit(100, NOW - 1, NOW), 100);
        t("classroom mode ends exactly at its time", AccountsPolicy.rateLimit(100, NOW, NOW), 100);
        // switching it on: 1..240 minutes, never longer
        t("on for 90 minutes", AccountsPolicy.classroomUntil(90, NOW), NOW + 90 * MIN);
        t("on for 240 minutes (the most)", AccountsPolicy.classroomUntil(240, NOW), NOW + 240 * MIN);
        t("241 minutes refused", AccountsPolicy.classroomUntil(241, NOW), null);
        t("0 minutes refused", AccountsPolicy.classroomUntil(0, NOW), null);
        t("negative refused", AccountsPolicy.classroomUntil(-5, NOW), null);
        // a stored value that would run past 4 hours from now is read as capped (a hand-edited group attribute)
        t("a stored time beyond 4 h is capped", AccountsPolicy.rateLimit(100, NOW + 10 * 60 * MIN, NOW), 100);
        t("a stored end more than 4 h ahead reads as not active (the state shown to the app)",
                AccountsPolicy.classroomActiveUntil(String.valueOf(NOW + 10 * 60 * MIN), NOW), null);
        t("a stored value that is not a number: the base", AccountsPolicy.classroomActiveUntil("soon", NOW), null);
        t("a stored number: read", AccountsPolicy.classroomActiveUntil(String.valueOf(NOW + MIN), NOW), NOW + MIN);
        // the classroom switch through the admin-API guard: a listed write (POST) and its state (GET), off unless listed
        String P = AdminApiStepUp.ACCOUNT_ONBOARDING; long T = 2_000_000_000L;
        java.util.List<String> cr = java.util.List.of("stig-accounts", "classroom");
        t("guard: POST stig-accounts/classroom is classroom", AdminApiStepUp.writeOperation("POST", cr), "classroom");
        t("classroom is a portal operation", AdminApiStepUp.PORTAL_OPERATIONS.contains("classroom"), true);
        t("guard: classroom allowed when listed, fresh", AdminApiStepUp.decide(P, null, "classroom", "POST", cr, T - 10, T), AdminApiStepUp.Verdict.ALLOW);
        t("guard: classroom refused when not listed", AdminApiStepUp.decide(P, null, "create", "POST", cr, T - 10, T), AdminApiStepUp.Verdict.REFUSE);
        t("guard: classroom needs a fresh sign-in", AdminApiStepUp.decide(P, null, "classroom", "POST", cr, T - 3600, T), AdminApiStepUp.Verdict.STEP_UP);
        t("guard: GET classroom allowed when listed", AdminApiStepUp.decide(P, null, "classroom", "GET", cr, T - 3600, T), AdminApiStepUp.Verdict.ALLOW);
        t("guard: GET classroom refused when not listed", AdminApiStepUp.decide(P, null, "create", "GET", cr, T - 10, T), AdminApiStepUp.Verdict.REFUSE);

        // inside the extension too (not only the HTTP filter): the client must list classroom, like every portal operation
        t("portal gate: classroom listed", AccountsPolicy.portalRefusal(AdminApiStepUp.ACCOUNT_ONBOARDING, "create,classroom", "classroom"), null);
        t("portal gate: classroom not listed", AccountsPolicy.portalRefusal(AdminApiStepUp.ACCOUNT_ONBOARDING, "create", "classroom") != null, true);
        t("portal gate: a client without the onboarding profile", AccountsPolicy.portalRefusal(null, "classroom", "classroom") != null, true);

        // settings (stig-accounts/settings/email-domains): 20 writes an hour and 60 reads a minute per caller; classroom
        // mode raises neither (it is for a class's account work, not realm settings)
        t("settings: 20 writes an hour per caller", AccountsPolicy.SETTINGS_WRITES_PER_HOUR, 20);
        t("settings: 60 reads a minute per caller", AccountsPolicy.SETTINGS_READS_PER_MINUTE, 60);
        t("settings writes: 20 with no classroom mode", AccountsPolicy.settingsWriteLimit(null, NOW), 20);
        t("settings writes: still 20 while classroom mode is active", AccountsPolicy.settingsWriteLimit(NOW + 30 * MIN, NOW), 20);

        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
