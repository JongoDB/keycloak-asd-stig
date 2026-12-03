package mil.stig.keycloak;

/** The account-admin operations added for the shared identity admin: routing through the admin-API guard and the
 *  pure rules behind them. Run by build.sh. */
public final class AccountAdminOpsTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean got, boolean want) { run++; boolean ok = got == want; if (!ok) failed++; System.out.printf("%s  %-78s%n", ok ? "PASS" : "FAIL", n); }

    public static void main(String[] a) {
        String U = "0b3c7f7e-1d2a-4c55-9a51-2a8f3b2e9c10"; long NOW = 2_000_000_000L;
        String P = AdminApiStepUp.ACCOUNT_ONBOARDING;
        java.util.List<String> enable = java.util.List.of("stig-accounts", "users", U, "enable");

        // ---- enable: the mirror of disable, a portal write, off unless the client lists it
        t("guard: POST users/{id}/enable is enable", "enable".equals(AdminApiStepUp.writeOperation("POST", enable)), true);
        t("guard: GET users/{id}/enable is nothing", AdminApiStepUp.writeOperation("GET", enable) == null, true);
        t("enable is a portal operation", AdminApiStepUp.PORTAL_OPERATIONS.contains("enable"), true);
        t("enable writes", AdminApiStepUp.PORTAL_WRITES.contains("enable"), true);
        t("enable is not a legacy (unset-list) operation", AdminApiStepUp.operations(null).contains("enable"), false);
        t("guard: enable allowed when listed, with a fresh sign-in",
                AdminApiStepUp.decide(P, null, "create,enable", "POST", enable, NOW - 10, NOW) == AdminApiStepUp.Verdict.ALLOW, true);
        t("guard: enable refused when not listed",
                AdminApiStepUp.decide(P, null, "create,disable", "POST", enable, NOW - 10, NOW) == AdminApiStepUp.Verdict.REFUSE, true);
        t("guard: enable needs a fresh sign-in",
                AdminApiStepUp.decide(P, null, "enable", "POST", enable, NOW - 3600, NOW) == AdminApiStepUp.Verdict.STEP_UP, true);

        // ---- require-otp: adds the authenticator set-up at the next sign-in; a listed portal write
        java.util.List<String> otp = java.util.List.of("stig-accounts", "users", U, "require-otp");
        t("guard: POST users/{id}/require-otp is require-otp", "require-otp".equals(AdminApiStepUp.writeOperation("POST", otp)), true);
        t("require-otp is a portal operation", AdminApiStepUp.PORTAL_OPERATIONS.contains("require-otp"), true);
        t("require-otp writes", AdminApiStepUp.PORTAL_WRITES.contains("require-otp"), true);
        t("guard: require-otp refused when not listed",
                AdminApiStepUp.decide(P, null, "enable", "POST", otp, NOW - 10, NOW) == AdminApiStepUp.Verdict.REFUSE, true);
        t("require-otp: an account with no OTP gets CONFIGURE_TOTP", AccountsPolicy.otpRequiredActionNeeded(false, java.util.Set.of()), true);
        t("require-otp: already enrolled, nothing to add", AccountsPolicy.otpRequiredActionNeeded(true, java.util.Set.of()), false);
        t("require-otp: already required, nothing to add", AccountsPolicy.otpRequiredActionNeeded(false, java.util.Set.of("CONFIGURE_TOTP")), false);

        // ---- temp-password: generated server-side, every policy class present, returned once
        java.util.List<String> tp = java.util.List.of("stig-accounts", "users", U, "temp-password");
        t("guard: POST users/{id}/temp-password is temp-password", "temp-password".equals(AdminApiStepUp.writeOperation("POST", tp)), true);
        t("temp-password is a portal write", AdminApiStepUp.PORTAL_WRITES.contains("temp-password"), true);
        t("guard: temp-password needs a fresh sign-in",
                AdminApiStepUp.decide(P, null, "temp-password", "POST", tp, NOW - 3600, NOW) == AdminApiStepUp.Verdict.STEP_UP, true);
        boolean allGood = true; java.util.Set<String> seen = new java.util.HashSet<>();
        java.security.SecureRandom rnd = new java.security.SecureRandom();
        for (int i = 0; i < 500; i++) {
            String pw = AccountsPolicy.tempPassword(rnd);
            seen.add(pw);
            allGood &= pw.length() == AccountsPolicy.TEMP_PASSWORD_LENGTH
                    && pw.chars().anyMatch(Character::isUpperCase) && pw.chars().anyMatch(Character::isLowerCase)
                    && pw.chars().anyMatch(Character::isDigit) && pw.chars().anyMatch(c -> AccountsPolicy.TEMP_PASSWORD_SPECIALS.indexOf(c) >= 0)
                    && pw.chars().allMatch(c -> c > 32 && c < 127);
        }
        t("temp-password: 500 draws, each 20 long with upper, lower, digit and special, printable ASCII", allGood, true);
        t("temp-password: 500 draws, all different", seen.size() == 500, true);
        t("temp-password: at least the realm's 15-character minimum", AccountsPolicy.TEMP_PASSWORD_LENGTH >= 15, true);

        // temp-password REPLACES a password; it never ADDS one (that would add a sign-in method to a card-only or provider-only
        // account - a downgrade - which is a methods change, not a reset). The same gate as reset-password.
        t("temp-password: an enabled account with a password", AccountsPolicy.tempPasswordRefusal(true, true, false) == null, true);
        t("temp-password: no password and not being set up: refused", AccountsPolicy.tempPasswordRefusal(true, false, false) != null, true);
        t("temp-password: a disabled account refused", AccountsPolicy.tempPasswordRefusal(false, true, false) != null, true);
        t("temp-password: a disabled account being set up: still refused", AccountsPolicy.tempPasswordRefusal(false, false, true) != null, true);
        t("temp-password: an invited password account not yet set up: allowed", AccountsPolicy.tempPasswordRefusal(true, false, true) == null, true);
        // still being set up = no stored credential, no bound card, and tied to no provider (args: anyCredential, cardBound,
        // entraBinding, federated, pendingInvite, pendingCard)
        t("setting up: nothing stored, no card, no provider", AccountsPolicy.stillSettingUp(false, false, false, false, false, false, null), true);
        t("setting up: not a card-only account (card bound)", AccountsPolicy.stillSettingUp(false, true, false, false, false, false, null), false);
        t("setting up: not a Microsoft-only account (binding)", AccountsPolicy.stillSettingUp(false, false, true, false, false, false, null), false);
        t("setting up: not with a federated link", AccountsPolicy.stillSettingUp(false, false, false, true, false, false, null), false);
        t("setting up: not with a pending provider invite", AccountsPolicy.stillSettingUp(false, false, false, false, true, false, null), false);
        t("setting up: not with a pending card", AccountsPolicy.stillSettingUp(false, false, false, false, false, true, null), false);
        t("setting up: not with any stored credential (e.g. a passkey)", AccountsPolicy.stillSettingUp(true, false, false, false, false, false, null), false);
        // the account's RECORDED sign-in methods (stig_signin_methods) must allow a password (unset: older accounts, allowed)
        t("recorded: unset allows a password", AccountsPolicy.passwordMethodAllowed(null), true);
        t("recorded: blank allows a password", AccountsPolicy.passwordMethodAllowed("  "), true);
        t("recorded: password", AccountsPolicy.passwordMethodAllowed("password"), true);
        t("recorded: cac,password", AccountsPolicy.passwordMethodAllowed("cac,password"), true);
        t("recorded: entra,password is not a shape create records (refused, fail closed)", AccountsPolicy.passwordMethodAllowed("entra,password"), false);
        t("recorded: cac,entra has no password", AccountsPolicy.passwordMethodAllowed("cac,entra"), false);
        t("recorded: spaces around the entries are ignored", AccountsPolicy.passwordMethodAllowed(" cac , password "), true);
        t("recorded: card-only refuses", AccountsPolicy.passwordMethodAllowed("cac"), false);
        t("recorded: Microsoft-only refuses", AccountsPolicy.passwordMethodAllowed("entra"), false);
        t("recorded: malformed refuses (fail closed)", AccountsPolicy.passwordMethodAllowed("passwordx"), false);
        t("recorded: an unknown method refuses", AccountsPolicy.passwordMethodAllowed("password,sms"), false);
        t("recorded: upper case is not what create writes (refused, fail closed)", AccountsPolicy.passwordMethodAllowed("PASSWORD"), false);
        t("recorded: mixed case is not what create writes (refused, fail closed)", AccountsPolicy.passwordMethodAllowed("Cac,Password"), false);
        t("a card-only account whose card was unlinked is NOT 'still setting up'",
                AccountsPolicy.stillSettingUp(false, false, false, false, false, false, "cac"), false);
        t("an invited password account is still setting up", AccountsPolicy.stillSettingUp(false, false, false, false, false, false, "password"), true);
        t("an account with no recorded methods and nothing held is still setting up",
                AccountsPolicy.stillSettingUp(false, false, false, false, false, false, null), true);

        // ---- update-profile: POST users/{id}/profile with firstName / lastName / email only. A POST, not a PATCH: the admin
        //      REST's CORS preflight allows GET, PUT, POST and DELETE, so a browser PATCH would never arrive
        java.util.List<String> up = java.util.List.of("stig-accounts", "users", U, "profile");
        t("guard: POST users/{id}/profile is update-profile", "update-profile".equals(AdminApiStepUp.writeOperation("POST", up)), true);
        t("guard: PATCH users/{id} is nothing", AdminApiStepUp.writeOperation("PATCH", java.util.List.of("stig-accounts", "users", U)) == null, true);
        t("update-profile is a portal write", AdminApiStepUp.PORTAL_WRITES.contains("update-profile"), true);
        t("guard: update-profile allowed when listed, with a fresh sign-in",
                AdminApiStepUp.decide(P, null, "update-profile", "POST", up, NOW - 10, NOW) == AdminApiStepUp.Verdict.ALLOW, true);
        t("guard: update-profile refused when not listed",
                AdminApiStepUp.decide(P, null, "enable", "POST", up, NOW - 10, NOW) == AdminApiStepUp.Verdict.REFUSE, true);
        t("guard: update-profile needs a fresh sign-in",
                AdminApiStepUp.decide(P, null, "update-profile", "POST", up, NOW - 3600, NOW) == AdminApiStepUp.Verdict.STEP_UP, true);
        java.util.function.Function<java.util.Map<String, Object>, String> why = b -> AccountsPolicy.profileUpdateRefusal(b, "old.address@example.org", false, false);
        t("update: a new first and last name", why.apply(java.util.Map.of("firstName", "Ann", "lastName", "Lee")) == null, true);
        t("update: a new e-mail", why.apply(java.util.Map.of("email", "ann.lee@example.org")) == null, true);
        t("update: username is immutable", why.apply(java.util.Map.of("username", "x.y")) != null, true);
        t("update: an unknown field refused", why.apply(java.util.Map.of("enabled", true)) != null, true);
        t("update: an unknown field holding a string refused", why.apply(java.util.Map.of("nickname", "Annie")) != null, true);
        t("update: a username change says the username cannot change",
                String.valueOf(why.apply(java.util.Map.of("username", "x.y"))).contains("username cannot be changed"), true);
        t("update: an empty body refused", why.apply(java.util.Map.of()) != null, true);
        t("update: a null body refused", AccountsPolicy.profileUpdateRefusal(null, "old.address@example.org", false, false) != null, true);
        t("update: a name with markup refused", why.apply(java.util.Map.of("firstName", "<b>Ann</b>")) != null, true);
        t("update: a blank last name refused", why.apply(java.util.Map.of("lastName", " ")) != null, true);
        t("update: a bad e-mail refused", why.apply(java.util.Map.of("email", "not-an-address")) != null, true);
        t("update: a non-string value refused", why.apply(java.util.Map.of("firstName", 7)) != null, true);
        t("update: e-mail on a provider-linked account refused (the provider owns it)",
                AccountsPolicy.profileUpdateRefusal(java.util.Map.of("email", "ann.lee@example.org"), "old.address@example.org", true, false) != null, true);
        // the e-mail is the account's recovery channel: once the account is in use (a password or an OTP), it changes only
        // through the IdP team - a delegate must not redirect a working account's resets to an address they hold
        t("update: e-mail on an account in use refused",
                AccountsPolicy.profileUpdateRefusal(java.util.Map.of("email", "ann.lee@example.org"), "old.address@example.org", false, true) != null, true);
        t("update: e-mail on an account still being set up (no credentials) is allowed",
                AccountsPolicy.profileUpdateRefusal(java.util.Map.of("email", "ann.lee@example.org"), "old.address@example.org", false, false) == null, true);
        t("update: names on an account in use are fine",
                AccountsPolicy.profileUpdateRefusal(java.util.Map.of("firstName", "Ann", "lastName", "Lee"), "old.address@example.org", false, true) == null, true);
        t("update: a name on a provider-linked account is fine",
                AccountsPolicy.profileUpdateRefusal(java.util.Map.of("firstName", "Ann"), "old.address@example.org", true, false) == null, true);
        // only a CHANGE of address is refused: a form posting every field with the address as it is goes through
        java.util.Map<String, Object> same = java.util.Map.of("firstName", "Ann", "lastName", "Lee", "email", "ann.lee@example.org");
        t("update: the unchanged address on an account in use is allowed",
                AccountsPolicy.profileUpdateRefusal(same, "ann.lee@example.org", false, true) == null, true);
        t("update: the unchanged address on a provider-tied account is allowed",
                AccountsPolicy.profileUpdateRefusal(same, "ann.lee@example.org", true, false) == null, true);
        t("update: the same address in other case and spacing counts as unchanged",
                AccountsPolicy.profileUpdateRefusal(java.util.Map.of("email", "  Ann.Lee@Example.ORG "), "ann.lee@example.org", true, true) == null, true);
        t("update: a different address on an account in use is still refused",
                AccountsPolicy.profileUpdateRefusal(java.util.Map.of("email", "ann.l@example.org"), "ann.lee@example.org", false, true) != null, true);
        t("update: an address added where there was none, on an account in use, is a change (refused)",
                AccountsPolicy.profileUpdateRefusal(java.util.Map.of("email", "ann.lee@example.org"), null, false, true) != null, true);

        // what ties an account to a provider for the e-mail rule: any one of a binding, a federated link, a pending provider
        // invite (bound by e-mail at the first provider sign-in) or a pending card
        t("provider tie: none", AccountsPolicy.providerTied(false, false, false, false), false);
        t("provider tie: an Entra binding", AccountsPolicy.providerTied(true, false, false, false), true);
        t("provider tie: a federated link", AccountsPolicy.providerTied(false, true, false, false), true);
        t("provider tie: a pending provider invite", AccountsPolicy.providerTied(false, false, true, false), true);
        t("provider tie: a pending card", AccountsPolicy.providerTied(false, false, false, true), true);

        // "in use" for the e-mail rule: ANY stored credential (as setup-email judges it: password, OTP, WebAuthn...) or a bound card
        t("in use: nothing stored, no card", AccountsPolicy.accountInUse(false, false), false);
        t("in use: any stored credential", AccountsPolicy.accountInUse(true, false), true);
        t("in use: a bound card (a card-only account)", AccountsPolicy.accountInUse(false, true), true);

        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
