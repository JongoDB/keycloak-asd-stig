package mil.stig.keycloak;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

/** The settings routes' two guards, as pure helpers the routes call (stig-accounts/settings/{name}):
 *  - firstRefusal: the caller's rate is checked first, before who may use the setting and before the body, and the
 *    first refusal answers without running the later checks. So a refused request spends the caller's rate, and a
 *    non-member or a bad body can't write refusal lines without limit.
 *  - claimVersion: one version of a setting can be written once, cluster-wide, so two writes that read the same value
 *    can't both pass the version check before either commits.
 *  The routes' own behaviour is in fgap/settings_lab_test.py. Run by build.sh. */
public final class SettingsGuardsTest {
    static int run = 0, failed = 0;
    static void t(String n, Object got, Object want) {
        run++; boolean ok = java.util.Objects.equals(got, want); if (!ok) failed++;
        System.out.printf("%s  %-92s %s%n", ok ? "PASS" : "FAIL", n, ok ? "" : "got " + got + ", want " + want);
    }

    /** A check that records its name when run and answers `answer` (null lets the request through). */
    static Supplier<String> check(List<String> ran, String name, String answer) {
        return () -> { ran.add(name); return answer; };
    }

    public static void main(String[] a) {
        // firstRefusal: the order, and the first refusal wins
        List<String> ran = new ArrayList<>();
        String r = AccountsPolicy.firstRefusal(check(ran, "rate", null), check(ran, "allowed", null), check(ran, "body", null));
        t("firstRefusal: all three checks run, rate first, then who may, then the body", ran, List.of("rate", "allowed", "body"));
        t("firstRefusal: nothing refused, so the request goes through (null)", r, null);

        ran = new ArrayList<>();
        r = AccountsPolicy.firstRefusal(check(ran, "rate", "429"), check(ran, "allowed", "403"), check(ran, "body", "400"));
        t("firstRefusal: over the rate answers 429, even for a non-member with a bad body", r, "429");
        t("firstRefusal: over the rate runs nothing after it (no refusal line from the later checks)", ran, List.of("rate"));

        ran = new ArrayList<>();
        r = AccountsPolicy.firstRefusal(check(ran, "rate", null), check(ran, "allowed", "403"), check(ran, "body", "400"));
        t("firstRefusal: within the rate, a non-member is answered 403", r, "403");
        t("firstRefusal: the rate was spent first, and the body wasn't read", ran, List.of("rate", "allowed"));

        ran = new ArrayList<>();
        r = AccountsPolicy.firstRefusal(check(ran, "rate", null), check(ran, "allowed", null), check(ran, "body", "400"));
        t("firstRefusal: within the rate and allowed, a bad body is answered 400", r, "400");

        // claimVersion over a fake single-use store: putIfAbsent is true only for a key not yet held
        Set<String> held = new HashSet<>();
        List<String> keys = new ArrayList<>();
        List<Integer> lifespans = new ArrayList<>();
        java.util.function.BiPredicate<String, Integer> store = (k, s) -> { keys.add(k); lifespans.add(s); return held.add(k); };

        t("claimVersion: the first write of a version gets it", AccountsPolicy.claimVersion(store, "realm-1", "email-domains", "v1"), true);
        t("claimVersion: a second write of the same version is refused (the race)",
                AccountsPolicy.claimVersion(store, "realm-1", "email-domains", "v1"), false);
        t("claimVersion: the key names the realm, the setting and the version",
                keys.isEmpty() ? null : keys.get(0), "stig-accounts-setting:realm-1:email-domains:v1");
        t("claimVersion: the claim lasts SETTING_CLAIM_SECONDS (60)", lifespans.isEmpty() ? null : lifespans.get(0), 60);
        t("claimVersion: another version of the same setting is its own claim",
                AccountsPolicy.claimVersion(store, "realm-1", "email-domains", "v2"), true);
        t("claimVersion: the same version in another realm is its own claim",
                AccountsPolicy.claimVersion(store, "realm-2", "email-domains", "v1"), true);

        // claimVersionUntilRollback over the same fake store and a fake transaction manager: a rollback runs what was
        // registered, a commit discards it
        Set<String> held2 = new HashSet<>();
        java.util.function.BiPredicate<String, Integer> store2 = (k, s) -> held2.add(k);
        List<String> removed = new ArrayList<>();
        java.util.function.Consumer<String> remove = k -> { removed.add(k); held2.remove(k); };
        List<Runnable> tx = new ArrayList<>();                     // the open transaction's rollback work
        java.util.function.Consumer<Runnable> onRollback = tx::add;
        Runnable rollback = () -> { List<Runnable> w = new ArrayList<>(tx); tx.clear(); w.forEach(Runnable::run); };
        Runnable commit = tx::clear;

        t("claimVersionUntilRollback: the first write of a version gets it",
                AccountsPolicy.claimVersionUntilRollback(store2, remove, onRollback, "realm-1", "email-domains", "v1"), true);
        t("claimVersionUntilRollback: before the transaction ends, the same version is still refused",
                AccountsPolicy.claimVersionUntilRollback(store2, remove, onRollback, "realm-1", "email-domains", "v1"), false);
        rollback.run();
        t("claimVersionUntilRollback: after a ROLLBACK, the claimed key is released (exactly that key)",
                removed, List.of("stig-accounts-setting:realm-1:email-domains:v1"));
        t("claimVersionUntilRollback: ... so a retry of that version gets it",
                AccountsPolicy.claimVersionUntilRollback(store2, remove, onRollback, "realm-1", "email-domains", "v1"), true);
        commit.run();
        removed.clear();
        t("claimVersionUntilRollback: after a COMMIT, the same version stays refused (the claim is kept)",
                AccountsPolicy.claimVersionUntilRollback(store2, remove, onRollback, "realm-1", "email-domains", "v1"), false);
        rollback.run();                                             // the refused request's own transaction rolls back
        t("claimVersionUntilRollback: a refused claim's rollback releases nothing (never another writer's claim)",
                removed, List.of());
        t("claimVersionUntilRollback: ... and the committed claim still refuses",
                AccountsPolicy.claimVersionUntilRollback(store2, remove, onRollback, "realm-1", "email-domains", "v1"), false);
        tx.clear();

        System.out.printf("SettingsGuardsTest: %d/%d passed%n", run - failed, run);
        if (failed > 0) System.exit(1);
    }
}
