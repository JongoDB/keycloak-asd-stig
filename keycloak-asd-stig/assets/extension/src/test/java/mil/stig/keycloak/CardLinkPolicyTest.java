package mil.stig.keycloak;

/** Unit tests of the card unlink / replace / self-service rules. Run by build.sh. */
public final class CardLinkPolicyTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean got, boolean want) { run++; boolean ok = got == want; if (!ok) failed++; System.out.printf("%s  %-78s%n", ok ? "PASS" : "FAIL", n); }
    static boolean none(String why) { return why == null; }

    public static void main(String[] a) {
        // ---- the link marker: "<ms>", "<ms> admin", and now "<ms> replace"
        t("marker '<ms> replace' has a time", Long.valueOf(1700000000000L).equals(AccountsPolicy.linkTime("1700000000000 replace")), true);
        t("marker '<ms> replace' is a replace request", AccountsPolicy.linkReplace("1700000000000 replace"), true);
        t("marker '<ms>' is not a replace request", AccountsPolicy.linkReplace("1700000000000"), false);
        t("marker '<ms> admin' is not a replace request", AccountsPolicy.linkReplace("1700000000000 admin"), false);
        t("marker '<ms> admin' still has a time", Long.valueOf(17L).equals(AccountsPolicy.linkTime("17 admin")), true);
        t("marker '<ms> replaced' has no time (unknown suffix)", AccountsPolicy.linkTime("17 replaced") == null, true);
        t("marker '<ms> replace admin' has no time (never both)", AccountsPolicy.linkTime("17 replace admin") == null, true);
        t("a replace marker is never an administrator's", AccountsPolicy.linkForAdmin("17 replace"), false);

        // ---- presenting a card: replace binds over the current card, nothing else does
        t("link (not replace): another card already held is refused",
                none(AccountsPolicy.presentRefusal(null, "1111111111", "2222222222", false, false, true, false)), false);
        t("replace: a different card binds over the current one",
                none(AccountsPolicy.presentRefusal(null, "1111111111", "2222222222", false, false, true, true)), true);
        t("replace: presenting the card the account already holds is refused",
                none(AccountsPolicy.presentRefusal(null, "2222222222", "2222222222", false, false, true, true)), false);
        t("replace: the named card must still match",
                none(AccountsPolicy.presentRefusal("3333333333", "1111111111", "2222222222", false, false, true, true)), false);
        t("replace: a card bound to another account is refused",
                none(AccountsPolicy.presentRefusal(null, "1111111111", "2222222222", true, false, true, true)), false);
        t("replace: a card reserved for another account is refused",
                none(AccountsPolicy.presentRefusal(null, "1111111111", "2222222222", false, true, true, true)), false);
        t("replace: a card with no identity is refused",
                none(AccountsPolicy.presentRefusal(null, " ", "2222222222", false, false, true, true)), false);
        t("the old six-argument form is unchanged (holds a card: refused)",
                none(AccountsPolicy.presentRefusal(null, "1111111111", "2222222222", false, false, true)), false);

        // ---- a replace is re-checked at bind time: an account that became an IdP administrator is refused
        t("replace: bind time, the account is now an IdP administrator: refused", none(AccountsPolicy.replaceBindRefusal(true, true)), false);
        t("replace: bind time, not an administrator: allowed", none(AccountsPolicy.replaceBindRefusal(true, false)), true);
        t("a plain link (not replace) is judged by the existing rules", none(AccountsPolicy.replaceBindRefusal(false, true)), true);

        // ---- unlink (portal): (hasCard, liveRequest, idpAdministrator)
        t("unlink: an account with a card (and another way to sign in) may be unlinked", none(AccountsPolicy.portalUnlinkRefusal(true, false, false, true)), true);
        t("unlink: an account with only a pending request may be cleared", none(AccountsPolicy.portalUnlinkRefusal(false, true, false, false)), true);
        t("unlink: nothing to unlink is refused", none(AccountsPolicy.portalUnlinkRefusal(false, false, false, true)), false);
        t("unlink: an IdP administrator is refused (operators only)", none(AccountsPolicy.portalUnlinkRefusal(true, false, true, true)), false);
        t("unlink: a CAC-only account (no other way to sign in) is refused", none(AccountsPolicy.portalUnlinkRefusal(true, false, false, false)), false);
        String cardOnly = AccountsPolicy.portalUnlinkRefusal(true, false, false, false);
        t("unlink: the card-only refusal points to the IdP's operators, not to replace-cac (which cannot work there)",
                cardOnly != null && cardOnly.contains("ask the IdP's operators to replace the card") && !cardOnly.contains("(replace the card,"), true);
        t("unlink: the card-only refusal keeps the words a portal matches on", cardOnly != null && cardOnly.contains("signs in only with this card"), true);

        // ---- another way to sign in: a password, an Entra binding (a NON-BLANK object id), or an identity-provider link
        t("sign-in otherwise: a password", AccountsPolicy.canSignInOtherwise(true, null, false), true);
        t("sign-in otherwise: an Entra object id", AccountsPolicy.canSignInOtherwise(false, "1b2c3d4e-0000-0000-0000-000000000000", false), true);
        t("sign-in otherwise: an identity-provider link", AccountsPolicy.canSignInOtherwise(false, null, true), true);
        t("sign-in otherwise: a BLANK Entra id is no Entra sign-in", AccountsPolicy.canSignInOtherwise(false, " ", false), false);
        t("sign-in otherwise: nothing", AccountsPolicy.canSignInOtherwise(false, null, false), false);

        // ---- replace (portal): (enabled, currentCard, liveLink, liveInvite, canSignIn, idpAdministrator)
        t("replace: an enabled account with a card that can sign in", none(AccountsPolicy.portalReplaceRefusal(true, "2222222222", false, false, true, false)), true);
        t("replace: no card is refused (that is link-cac)", none(AccountsPolicy.portalReplaceRefusal(true, null, false, false, true, false)), false);
        t("replace: a blank card is refused", none(AccountsPolicy.portalReplaceRefusal(true, " ", false, false, true, false)), false);
        t("replace: a disabled account is refused", none(AccountsPolicy.portalReplaceRefusal(false, "2222222222", false, false, true, false)), false);
        t("replace: a request already pending is refused", none(AccountsPolicy.portalReplaceRefusal(true, "2222222222", true, false, true, false)), false);
        t("replace: an invite's pending card is refused", none(AccountsPolicy.portalReplaceRefusal(true, "2222222222", false, true, true, false)), false);
        t("replace: an account that cannot sign in is refused", none(AccountsPolicy.portalReplaceRefusal(true, "2222222222", false, false, false, false)), false);
        t("replace: an IdP administrator is refused", none(AccountsPolicy.portalReplaceRefusal(true, "2222222222", false, false, true, true)), false);

        // ---- self-service (kc_action): (realm switch, currentCard, idpAdministrator)
        t("self-service: on, no card, not an administrator", none(AccountsPolicy.selfLinkRefusal("true", null, false)), true);
        t("self-service: the realm switch unset is refused", none(AccountsPolicy.selfLinkRefusal(null, null, false)), false);
        t("self-service: the realm switch 'false' is refused", none(AccountsPolicy.selfLinkRefusal("false", null, false)), false);
        t("self-service: only exactly 'true' switches it on", none(AccountsPolicy.selfLinkRefusal("yes", null, false)), false);
        t("self-service: an account with a card is refused", none(AccountsPolicy.selfLinkRefusal("true", "2222222222", false)), false);
        t("self-service: an IdP administrator is refused", none(AccountsPolicy.selfLinkRefusal("true", null, true)), false);
        t("self-service: started by kc_action=stig-present-card", AccountsPolicy.selfInitiated(PresentCardRequiredAction.ID), true);
        t("self-service: another kc_action is not this one", AccountsPolicy.selfInitiated("UPDATE_PASSWORD"), false);
        t("self-service: no kc_action", AccountsPolicy.selfInitiated(null), false);

        // ---- the operations: off unless a client lists them
        t("unlink-cac is a portal operation", AdminApiStepUp.PORTAL_OPERATIONS.contains("unlink-cac"), true);
        t("replace-cac is a portal operation", AdminApiStepUp.PORTAL_OPERATIONS.contains("replace-cac"), true);
        t("unlink-cac writes", AdminApiStepUp.PORTAL_WRITES.contains("unlink-cac"), true);
        t("replace-cac writes", AdminApiStepUp.PORTAL_WRITES.contains("replace-cac"), true);
        t("a client may list them", AdminApiStepUp.operations("create,unlink-cac,replace-cac") != null, true);
        t("neither is a legacy (unset-list) operation",
                AdminApiStepUp.operations(null).contains("unlink-cac") || AdminApiStepUp.operations(null).contains("replace-cac"), false);


        // ---- the admin-API guard: which request is which operation (DELETE/PUT stig-accounts/users/{id}/cac)
        String U = "0b3c7f7e-1d2a-4c55-9a51-2a8f3b2e9c10"; long NOW = 2_000_000_000L;
        java.util.List<String> cac = java.util.List.of("stig-accounts", "users", U, "cac");
        String P = AdminApiStepUp.ACCOUNT_ONBOARDING, OPS = "create,unlink-cac,replace-cac";
        t("guard: DELETE users/{id}/cac is unlink-cac", "unlink-cac".equals(AdminApiStepUp.writeOperation("DELETE", cac)), true);
        t("guard: PUT users/{id}/cac is replace-cac", "replace-cac".equals(AdminApiStepUp.writeOperation("PUT", cac)), true);
        t("guard: POST users/{id}/cac is nothing", AdminApiStepUp.writeOperation("POST", cac) == null, true);
        t("guard: POST users/{id}/unlink-cac is nothing (no such endpoint)",
                AdminApiStepUp.writeOperation("POST", java.util.List.of("stig-accounts", "users", U, "unlink-cac")) == null, true);
        t("guard: POST users/{id}/replace-cac is nothing (no such endpoint)",
                AdminApiStepUp.writeOperation("POST", java.util.List.of("stig-accounts", "users", U, "replace-cac")) == null, true);
        t("guard: DELETE users/<not an id>/cac is nothing",
                AdminApiStepUp.writeOperation("DELETE", java.util.List.of("stig-accounts", "users", "x y", "cac")) == null, true);
        t("guard: unlink allowed when listed, with a fresh sign-in",
                AdminApiStepUp.decide(P, null, OPS, "DELETE", cac, NOW - 10, NOW) == AdminApiStepUp.Verdict.ALLOW, true);
        t("guard: unlink refused when not listed",
                AdminApiStepUp.decide(P, null, "create,link-cac", "DELETE", cac, NOW - 10, NOW) == AdminApiStepUp.Verdict.REFUSE, true);
        t("guard: replace needs a fresh sign-in",
                AdminApiStepUp.decide(P, null, OPS, "PUT", cac, NOW - 3600, NOW) == AdminApiStepUp.Verdict.STEP_UP, true);
        t("guard: link-cac listed does not allow replace",
                AdminApiStepUp.decide(P, null, "link-cac", "PUT", cac, NOW - 10, NOW) == AdminApiStepUp.Verdict.REFUSE, true);

        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
