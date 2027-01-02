package mil.stig.keycloak;

import java.util.regex.Pattern;

/** Pure input rules of the stig-accounts endpoint (unit-tested without Keycloak). */
final class AccountsPolicy {
    private AccountsPolicy() { }
    /** first.last, lower case: a letter, letters/digits/hyphens, a dot, then letters/digits/dots/hyphens; at most 64. */
    static final Pattern USERNAME = Pattern.compile("^[a-z][a-z0-9-]*\\.[a-z][a-z0-9.-]*$");
    /** A plain mailbox: no spaces, quotes, angle brackets, commas or semicolons; one @; a dotted domain. */
    static final Pattern EMAIL = Pattern.compile("^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,63}$");
    static final int MAX_LIFESPAN = 86400, DEFAULT_LIFESPAN = 43200, RESEND_INTERVAL = 900;

    static boolean validUsername(String u) { return u != null && u.length() <= 64 && USERNAME.matcher(u).matches() && !u.endsWith(".") && !u.contains(".."); }
    static boolean validEmail(String e) { return e != null && e.length() <= 254 && EMAIL.matcher(e).matches() && !e.contains(".."); }
    static boolean validName(String n) {
        if (n == null || n.isBlank() || n.length() > 255 || n.chars().anyMatch(c -> c < 0x20 || c == '<' || c == '>')) return false;
        String l = n.toLowerCase(java.util.Locale.ROOT);
        return !(l.contains("://") || l.contains("www.") || l.contains("http") || l.contains("@") || l.matches(".*\\.[a-z]{2,}(/.*)?$"));
    }
    /** Default e-mail domains a delegate may create accounts for when nothing is configured: any .mil domain.
     *  Organizations add theirs with the client or realm attribute stig.accounts.email-domains. */
    static final String DEFAULT_EMAIL_DOMAINS = ".mil";
    /** One allowlist entry: ".suffix" (any domain ending in it) or an exact domain. */
    static final Pattern DOMAIN_ENTRY = Pattern.compile("^\\.?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$");
    static final int CREATE_PER_HOUR = 100;
    /** "signIn" value of a create for an account that signs in only through the realm's external identity provider. */
    static final String SIGN_IN_PROVIDER = "entra";
    /** Realm attribute: the one e-mail domain such accounts may have (the provider's own); unset = no such accounts. */
    static final String PROVIDER_DOMAIN = "stig.accounts.entra-domain";
    /** The address is exactly in the realm's provider domain (case-insensitive; no subdomain). Unset or blank: false. */
    static boolean providerDomainMatches(String email, String domain) {
        if (email == null || domain == null || domain.isBlank() || email.indexOf('@') < 0) return false;
        return email.substring(email.lastIndexOf('@') + 1).equalsIgnoreCase(domain.trim());
    }
    /** "signIn" value of a create for an account that signs in only with a card (CAC/PIV), bound at creation. */
    static final String SIGN_IN_CARD = "cac";
    /** Realm attribute: the user attribute the realm's X.509 step maps a card to (e.g. cac_edipi). Unset or malformed:
     *  stig-accounts makes no card accounts (fail closed). */
    static final String CARD_ATTRIBUTE = "stig.accounts.card-attribute";
    static final Pattern ATTR_NAME = Pattern.compile("^[a-z][a-z0-9_]{0,63}$");
    /** A DoD EDIPI: exactly ten digits. */
    static final Pattern EDIPI = Pattern.compile("^[0-9]{10}$");
    static boolean validEdipi(String e) { return e != null && EDIPI.matcher(e).matches(); }
    /** The realm's card attribute, or null (no card accounts) when unset, blank or malformed. */
    static String cardAttribute(String v) { return v != null && ATTR_NAME.matcher(v.trim()).matches() ? v.trim() : null; }
    /** Any EDIPI-like run (10 or more digits) in a text - a certificate subject (CN=LAST.FIRST.MI.<EDIPI>), an exception
     *  message - reduced to its last four digits, for log lines. */
    static String redactEdipis(String s) { return s == null ? null : s.replaceAll("\\d{6,}(\\d{4})", "******$1"); }
    /** Digits in a logged value (any script: \p{Nd}): every run of four or more becomes "####"; and when the value holds
     *  ten or more digits in all (an EDIPI however it is split: 123-456-7890, 12-34-56-78-90), EVERY digit is masked
     *  ("#") except the value's last four. */
    static String maskDigitRuns(String s) {
        if (s == null) return null;
        long total = s.codePoints().filter(Character::isDigit).count();
        if (total < 10) return s.replaceAll("\\p{Nd}{4,}", "####");
        long keepFrom = total - 4, seen = 0;
        StringBuilder b = new StringBuilder(s.length());
        for (int cp : s.codePoints().toArray()) {
            if (Character.isDigit(cp)) b.append(seen++ >= keepFrom ? new String(Character.toChars(cp)) : "#");
            else b.appendCodePoint(cp);
        }
        return b.toString();
    }
    /** An EDIPI for a log line or an admin event: the last four digits at most. */
    static String maskEdipi(String e) { return e == null || e.length() < 4 ? "****" : "******" + e.substring(e.length() - 4); }
    /** Admin-only attribute stig-accounts writes on every create: the sign-in methods the create intended, sorted,
     *  comma-separated (password | cac | entra | cac,entra). */
    static final String SIGNIN_METHODS = "stig_signin_methods";
    /** Suffix of the admin-only (and concealed) attribute holding the card an Entra + card invite NAMED, e.g.
     *  cac_edipi_pending: never bound at create; bound only when the account holder presents that very card after
     *  their first provider sign-in (PresentCardRequiredAction). Reserved while live: no other create may name it. */
    static final String PENDING_SUFFIX = "_pending";
    static final int PENDING_CARD_DAYS = 7;
    /** A pending card is live for 7 days from the account's creation (Keycloak's time and the delegate marker's, the
     *  older counts); after that it is ignored - never bound, and free for another create. */
    static boolean pendingExpired(Long createdMs, Long markerMs, long nowMs) {
        long oldest = Math.min(createdMs == null ? Long.MAX_VALUE : createdMs, markerMs == null ? Long.MAX_VALUE : markerMs);
        return oldest == Long.MAX_VALUE || nowMs - oldest > PENDING_CARD_DAYS * 86_400_000L;
    }
    /** Admin-only (and concealed) attribute an administrator's link request writes (idp-admin.py link-cac): "<epoch-ms>",
     *  the time of the request. It asks the holder of an EXISTING account to present a card at their next sign-in
     *  (PresentCardRequiredAction); with `<card attribute>_pending` set as well, only that card binds. Live for 7 days
     *  from the request - not from the account's creation, as an invite's pending card is. */
    static final String LINK_ATTRIBUTE = "stig_card_link";
    static final int LINK_DAYS = 7;
    /** The time a link request records, or null (absent, or not "<epoch-ms>", "<epoch-ms> admin" or "<epoch-ms> replace"). */
    static Long linkTime(String v) {
        if (v == null || !v.trim().matches("[0-9]{1,15}( admin| replace)?")) return null;
        return Long.parseLong(v.trim().split(" ")[0]);
    }
    /** The request was made while the account was an IdP administrator ("<epoch-ms> admin"). */
    static boolean linkForAdmin(String v) {
        return v != null && v.trim().matches("[0-9]{1,15} admin");
    }
    /** Why a link request must not run for this account (null: it may). An IdP administrator - when the request was
     *  made, or now - gets only a card an administrator NAMED (expected != null), never "any card": whoever could
     *  write the request must not be able to make an administrator's next sign-in bind the card in the reader. */
    static String adminLinkRefusal(String expected, boolean adminAtRequest, boolean adminNow) {
        if (expected == null && (adminAtRequest || adminNow))
            return "an IdP administrator gets only a card an administrator named (link-cac --allow-admin --edipi), never any card";
        return null;
    }
    /** Release a claim (a single-use key) only once the transaction that relied on it has COMMITTED or rolled back:
     *  a release before the commit would let a second writer claim, check and bind before this write is visible. */
    static void releaseAfterCompletion(org.keycloak.models.KeycloakSession session, String key) {
        session.getTransactionManager().enlistAfterCompletion(new org.keycloak.models.AbstractKeycloakTransaction() {
            @Override protected void commitImpl() { session.singleUseObjects().remove(key); }
            @Override protected void rollbackImpl() { session.singleUseObjects().remove(key); }
        });
    }
    /** A REPLACE request ("<epoch-ms> replace", stig-accounts' replace-cac): the card the holder presents may bind over
     *  the card the account holds now. Never an administrator's ("<ms> admin replace" is not a marker at all). */
    static boolean linkReplace(String v) {
        return v != null && v.trim().matches("[0-9]{1,15} replace");
    }
    /** presentRefusal for a request that may REPLACE the account's card: the current card no longer refuses the bind,
     *  but presenting that same card again does (nothing would change, and the request would be spent). */
    static String presentRefusal(String expected, String identity, String current, boolean boundElsewhere,
                                 boolean reservedElsewhere, boolean link, boolean replace) {
        if (!replace) return presentRefusal(expected, identity, current, boundElsewhere, reservedElsewhere, link);
        if (identity != null && !identity.isBlank() && current != null && identity.trim().equals(current.trim()))
            return "the card presented is the one the account already holds";
        return presentRefusal(expected, identity, null, boundElsewhere, reservedElsewhere, link);
    }
    /** The account can sign in without a card: a password, an Entra binding (a non-blank object id), or an identity
     *  provider link. A blank attribute is no binding. */
    static boolean canSignInOtherwise(boolean hasPassword, String entraOid, boolean idpLink) {
        return hasPassword || (entraOid != null && !entraOid.isBlank()) || idpLink;
    }
    /** Why a REPLACE request must not bind now (null: the other rules decide): an account that has become an IdP
     *  administrator since the request was made is refused, whichever card was named - an administrator's card is
     *  changed by the IdP's operators only. */
    static String replaceBindRefusal(boolean replace, boolean idpAdministratorNow) {
        return replace && idpAdministratorNow ? "the account is now an IdP administrator: its card is changed by the IdP's operators only" : null;
    }
    /** Why an application page must not unlink this account's card (null: it may): as the three-argument rule, and
     *  removing the card of an account that has no other way to sign in (canSignInOtherwise) would leave it unable to
     *  sign in at all - refused. Replacing it is for the IdP's operators (link-cac --replace --bind-edipi
     *  --confirm-direct-bind): replace-cac cannot, since the holder cannot sign in to present a new card. */
    static String portalUnlinkRefusal(boolean hasCard, boolean liveRequest, boolean idpAdministrator, boolean canSignInOtherwise) {
        String why = portalUnlinkRefusal(hasCard, liveRequest, idpAdministrator);
        if (why != null) return why;
        if (hasCard && !canSignInOtherwise)
            return "the account signs in only with this card: removing it would leave no way to sign in (ask the IdP's operators to replace the card, or disable the account)";
        return null;
    }
    static String portalUnlinkRefusal(boolean hasCard, boolean liveRequest, boolean idpAdministrator) {
        if (idpAdministrator) return "an IdP administrator's card is changed by the IdP's operators only";
        if (!hasCard && !liveRequest) return "the account has no card and no card link request";
        return null;
    }
    /** Why an application page must not ask this account's holder to REPLACE their card (null: it may). As
     *  portalLinkRefusal, except that the account must already hold a card - one without is link-cac's. */
    static String portalReplaceRefusal(boolean enabled, String currentCard, boolean liveLinkRequest, boolean liveInviteCard,
                                       boolean canSignIn, boolean idpAdministrator) {
        if (idpAdministrator) return "an IdP administrator's card is changed by the IdP's operators only";
        if (!enabled) return "the account is disabled";
        if (currentCard == null || currentCard.isBlank()) return "the account has no card to replace: request a link instead";
        if (liveLinkRequest) return "a card link request is already pending for the account";
        if (liveInviteCard) return "the account's invitation names a card not presented yet";
        if (!canSignIn) return "the account has no password and no identity-provider link, so it cannot sign in to present a card";
        return null;
    }
    /** The realm attribute that lets a signed-in person link their OWN card (kc_action=stig-present-card): exactly
     *  "true" switches it on; anything else, or unset, leaves it off. */
    static final String SELF_SERVICE_ATTRIBUTE = "stig.accounts.card-self-service";
    /** Why a person must not link a card to their own account themselves (null: they may). */
    static String selfLinkRefusal(String realmSwitch, String currentCard, boolean idpAdministrator) {
        if (!"true".equals(realmSwitch)) return "linking your own card is not switched on in this realm";
        if (idpAdministrator) return "an IdP administrator's card is bound by the IdP's operators only";
        if (currentCard != null && !currentCard.isBlank()) return "the account already has a card: ask an administrator to replace it";
        return null;
    }
    /** This sign-in was started by an application asking for the present-card step (kc_action). */
    static boolean selfInitiated(String kcAction) {
        return PresentCardRequiredAction.ID.equals(kcAction);
    }
    /** A link request is live for 7 days from its time; one dated more than five minutes in the future is not. */
    static boolean linkLive(Long requestMs, long nowMs) {
        return requestMs != null && requestMs <= nowMs + 300_000L && nowMs - requestMs <= LINK_DAYS * 86_400_000L;
    }
    /** Why the card a person presented must NOT be bound to their account (null: bind it). `expected` is the card the
     *  invite or the administrator named (null: any card - a link request without one), `identity` the presented card's
     *  identity as the realm maps cards, `current` the card the account holds now. */
    static String presentRefusal(String expected, String identity, String current, boolean boundElsewhere,
                                 boolean reservedElsewhere, boolean link) {
        if (identity == null || identity.isBlank()) return "the card presented carries no identity the realm maps cards by";
        if (expected != null && !identity.trim().equals(expected))
            return link ? "the card presented is not the one the administrator named" : "the card presented is not the one the invite named";
        if (current != null && !current.isBlank() && !current.trim().equals(identity.trim())) return "the account already has another card";
        if (boundElsewhere) return "that card is already bound to another account";
        if (reservedElsewhere) return "that card is reserved for another account";
        return null;
    }
    /** The sign-in methods a create asks for, sorted; null when invalid. "signIn" absent: password (set-up mail); a
     *  string: "password", "entra" or "cac"; a list, in any order, each once: [entra], [cac], [cac, entra] or
     *  [cac, password] (a card AND a password with OTP on one account; the browser flow offers either). Anything else -
     *  an empty list, a duplicate, password alone in a list, password with entra, three methods - is invalid. */
    static java.util.List<String> signInMethods(Object v) {
        java.util.TreeSet<String> m = new java.util.TreeSet<>();
        if (v == null) m.add("password");
        else if (v instanceof String s) m.add(s.trim());
        else if (v instanceof java.util.Collection<?> c && !c.isEmpty() && c.size() <= 2) {
            for (Object x : c) {
                if (!(x instanceof String s) || !m.add(s.trim())) return null;
            }
        } else return null;
        java.util.List<String> out = new java.util.ArrayList<>(m);
        if (v instanceof java.util.Collection<?> && out.equals(java.util.List.of("password"))) return null;   // the string form says it
        if (out.equals(java.util.List.of("password")) || out.equals(java.util.List.of(SIGN_IN_CARD))
                || out.equals(java.util.List.of(SIGN_IN_PROVIDER)) || out.equals(java.util.List.of(SIGN_IN_CARD, SIGN_IN_PROVIDER))
                || out.equals(java.util.List.of(SIGN_IN_CARD, "password"))) return out;
        return null;
    }
    /** The group attribute on /operators/<app>-account-ops holding classroom mode's end (epoch ms); absent: off. */
    static final String CLASSROOM_UNTIL = "stig.accounts.classroom-until";
    /** Classroom mode's longest run, and how much it raises an app's per-caller limits while it runs. */
    static final long CLASSROOM_MAX_MS = 4L * 60 * 60 * 1000;
    static final int CLASSROOM_FACTOR = 4;
    /** The per-caller limit in force: base x CLASSROOM_FACTOR while classroom mode runs (now < until), else base. */
    static int rateLimit(int base, Long classroomUntilMs, long nowMs) {
        return classroomUntilMs != null && nowMs < classroomUntilMs && classroomUntilMs - nowMs <= CLASSROOM_MAX_MS
                ? base * CLASSROOM_FACTOR : base;
    }
    /** Switching classroom mode on: its end for 1..240 minutes from now, or null (refused). */
    static Long classroomUntil(int minutes, long nowMs) {
        if (minutes < 1 || minutes * 60_000L > CLASSROOM_MAX_MS) return null;
        return nowMs + minutes * 60_000L;
    }
    /** The stored end while classroom mode is active, or null: unset, not a number, past, or (a hand-edited value) more
     *  than CLASSROOM_MAX_MS ahead. */
    static Long classroomActiveUntil(String stored, long nowMs) {
        if (stored == null) return null;
        try {
            long u = Long.parseLong(stored.trim());
            return u > nowMs && u - nowMs <= CLASSROOM_MAX_MS ? u : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }
    /** Whether a create with these methods sets up a password (the set-up mail, its lifespan, the password and OTP
     *  required actions): exactly when "password" is among them. */
    static boolean passwordSetup(java.util.List<String> methods) { return methods != null && methods.contains("password"); }
    /** What a create does with the card it names: "bind" (card only: bound now - the accepted card-account case), "invite"
     *  (provider + card: left pending until the holder, after their provider sign-in, presents it), "link" (card + password:
     *  a named link request - bound only when the holder, signed in with their own password and OTP, presents that card;
     *  binding it at create would let a delegate's own card be a hidden second way into a real person's working account),
     *  "none" (no card). */
    static String cardAtCreate(java.util.List<String> methods) {
        if (methods == null || !methods.contains(SIGN_IN_CARD)) return "none";
        if (methods.contains(SIGN_IN_PROVIDER)) return "invite";
        if (methods.contains("password")) return "link";
        return "bind";
    }
    /** require-otp adds CONFIGURE_TOTP only when the account has no OTP credential and does not already have the action. */
    static boolean otpRequiredActionNeeded(boolean otpEnrolled, java.util.Set<String> requiredActions) {
        return !otpEnrolled && (requiredActions == null || !requiredActions.contains("CONFIGURE_TOTP"));
    }
    /** Whether an account's RECORDED sign-in methods (stig_signin_methods, the comma list create writes) allow it a
     *  password: unset or blank (accounts made before the attribute, or by the operator tool) yes; otherwise only a shape
     *  create accepts (signInMethods), spelled exactly as create writes it (lower case), that includes "password". A card-only or provider-only account - even one whose
     *  card was since unlinked - is never given a password this way; anything malformed fails closed. */
    static boolean passwordMethodAllowed(String recorded) {
        if (recorded == null || recorded.isBlank()) return true;
        java.util.List<String> parts = new java.util.ArrayList<>();
        for (String x : recorded.split(",", -1)) parts.add(x.trim());
        java.util.List<String> m = signInMethods(parts.size() == 1 ? parts.get(0) : parts);
        return m != null && m.contains("password");
    }
    /** An account still being set up as a password account: nothing stored (no credential of any kind), no bound card,
     *  tied to no provider (binding, federated link, pending provider invite, pending card), AND recorded as a password
     *  account (passwordMethodAllowed). A temporary password gives it the sign-in method it was created for; it never adds
     *  a method to a card-only or provider-only account, including one whose card was unlinked. */
    static boolean stillSettingUp(boolean anyCredential, boolean cardBound, boolean binding, boolean federated,
                                  boolean pendingInvite, boolean pendingCard, String recordedMethods) {
        return !accountInUse(anyCredential, cardBound) && !providerTied(binding, federated, pendingInvite, pendingCard)
                && passwordMethodAllowed(recordedMethods);
    }
    /** Why a temporary password is refused, or null. It replaces an existing password, or gives one to an account still
     *  being set up as a password account (stillSettingUp); it never adds a password to a card-only or provider-only
     *  account, which would be a methods change, not a reset - the same gate as reset-password. */
    static String tempPasswordRefusal(boolean enabled, boolean hasPassword, boolean stillSettingUp) {
        if (!enabled) return "the account is disabled: enable it first";
        if (!hasPassword && !stillSettingUp)
            return "the account has no password and is card- or provider-only (or holds another credential): not a password account";
        return null;
    }
    /** Whether an account is tied to an identity provider for the e-mail rule: a binding, a federated link, a pending
     *  provider invite (bound BY E-MAIL at the first provider sign-in) or a pending card. Any one is enough. */
    static boolean providerTied(boolean binding, boolean federated, boolean pendingInvite, boolean pendingCard) {
        return binding || federated || pendingInvite || pendingCard;
    }
    /** Whether an account is in use for the e-mail rule: ANY stored credential (as setup-email judges it - password, OTP,
     *  WebAuthn ...) or a bound card (a card-only account signs in with no stored credential at all). */
    static boolean accountInUse(boolean anyStoredCredential, boolean cardBound) { return anyStoredCredential || cardBound; }
    /** The fields update-profile may change. The username is immutable (it is the account's identity everywhere). */
    static final java.util.Set<String> PROFILE_FIELDS = java.util.Set.of("firstName", "lastName", "email");
    /** Why a profile update is refused, or null: only PROFILE_FIELDS, at least one, each a string that passes create's own
     *  validation. The e-mail is the account's recovery channel and, for a provider invite, the key its first sign-in binds
     *  by, so it changes here only for an account still being set up (no password, no OTP: `inUse` false) that is tied to no
     *  identity provider (`providerTied`: a binding, a federated link, a pending provider invite or a pending card).
     *  Otherwise the address changes through the IdP team - a delegate must not redirect resets or an invite to an
     *  address they hold. */
    static String profileUpdateRefusal(java.util.Map<String, Object> body, String currentEmail, boolean providerLinked, boolean inUse) {
        if (body == null || body.isEmpty()) return "the body names at least one of firstName, lastName, email";
        if (body.containsKey("username")) return "the username cannot be changed";
        if (!PROFILE_FIELDS.containsAll(body.keySet())) return "the only fields are firstName, lastName and email";
        for (java.util.Map.Entry<String, Object> e : body.entrySet()) {
            if (!(e.getValue() instanceof String v)) return e.getKey() + " must be a string";
            if (e.getKey().equals("email") ? !validEmail(v.trim()) : !validName(v)) return "invalid " + e.getKey();
        }
        // only a CHANGE of address meets the two rules below: the address as it is (any case, any surrounding spaces) passes, so
        // a form that posts every field works for an account in use
        boolean emailChanges = body.containsKey("email") && !((String) body.get("email")).trim().equalsIgnoreCase(currentEmail == null ? "" : currentEmail.trim());
        if (emailChanges && providerLinked) return "the e-mail address of an account tied to an identity provider (or invited through one) does not change here: ask the IdP team";
        if (emailChanges && inUse) return "the e-mail address of an account in use does not change here (it receives the account's resets): ask the IdP team";
        return null;
    }
    /** A temporary password's length: above the STIG realm's 15-character minimum. */
    static final int TEMP_PASSWORD_LENGTH = 20;
    /** The special characters a temporary password draws from: printable, unambiguous in a monospace font, no quotes. */
    static final String TEMP_PASSWORD_SPECIALS = "!#$%&*+-=?@^_~";
    private static final String TEMP_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ", TEMP_LOWER = "abcdefghijkmnpqrstuvwxyz", TEMP_DIGITS = "23456789";
    /** A temporary password: TEMP_PASSWORD_LENGTH characters with at least one upper case letter, lower case letter, digit and
     *  special (the realm policy's classes), the rest from all four, shuffled; look-alikes (I, l, O, 0, 1) left out. The
     *  caller still checks it against the realm's own password policy before setting it. */
    static String tempPassword(java.security.SecureRandom rnd) {
        String all = TEMP_UPPER + TEMP_LOWER + TEMP_DIGITS + TEMP_PASSWORD_SPECIALS;
        char[] c = new char[TEMP_PASSWORD_LENGTH];
        c[0] = TEMP_UPPER.charAt(rnd.nextInt(TEMP_UPPER.length()));
        c[1] = TEMP_LOWER.charAt(rnd.nextInt(TEMP_LOWER.length()));
        c[2] = TEMP_DIGITS.charAt(rnd.nextInt(TEMP_DIGITS.length()));
        c[3] = TEMP_PASSWORD_SPECIALS.charAt(rnd.nextInt(TEMP_PASSWORD_SPECIALS.length()));
        for (int i = 4; i < c.length; i++) c[i] = all.charAt(rnd.nextInt(all.length()));
        for (int i = c.length - 1; i > 0; i--) { int j = rnd.nextInt(i + 1); char x = c[i]; c[i] = c[j]; c[j] = x; }
        return new String(c);
    }
    /** The realm attribute holding the sign-in page's "Request access" address; unset or invalid: no link. */
    static final String REQUEST_ACCESS_URL = "stig.login.request-access-url";
    /** The realm attribute holding the note under that link; unset: the theme's default sentence. */
    static final String REQUEST_ACCESS_NOTE = "stig.login.request-access-note";
    /** The "Request access" address to show, or null: a plain absolute https URL with a host, no user-info, no quote, angle
     *  bracket, backslash or whitespace inside, at most 2048 characters. Anything else is not shown (fail closed). */
    static String requestAccessUrl(String v) {
        if (v == null) return null;
        String u = v.trim();
        if (u.isEmpty() || u.length() > 2048 || !u.startsWith("https://")) return null;
        for (char c : u.toCharArray()) if (c <= ' ' || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\' || c == '`' || c > '~') return null;
        try {
            java.net.URI x = new java.net.URI(u);
            if (x.getHost() == null || x.getHost().isEmpty() || x.getRawUserInfo() != null) return null;
        } catch (java.net.URISyntaxException e) {
            return null;
        }
        return u;
    }
    /** The note under the link, or null (the theme's default): plain text, no markup, at most 300 characters. */
    static String requestAccessNote(String v) {
        if (v == null) return null;
        String n = v.trim();
        if (n.isEmpty() || n.length() > 300 || n.indexOf('<') >= 0 || n.indexOf('>') >= 0) return null;
        return n;
    }
    /** A create's "cardClaim" (the id a card claim page handed the application, in place of the card's number): why it
     *  is refused, as the 400's text, or null when there is none or it may go on to be redeemed. Only with signIn "cac",
     *  never together with "edipi", and only a well-formed id. */
    static String cardClaimRefusal(Object cardClaim, Object edipi, java.util.List<String> methods) {
        if (cardClaim == null) return null;
        if (!(cardClaim instanceof String id)) return "cardClaim must be a string";
        if (edipi != null) return "cardClaim and edipi are exclusive: give one";
        if (methods == null || !methods.equals(java.util.List.of(SIGN_IN_CARD))) return "cardClaim is only for signIn " + SIGN_IN_CARD;
        if (!CardClaim.wellFormed(id)) return "cardClaim is not a card claim id";
        return null;
    }
    /** The 410 of a create or hold whose claim cannot be used: one message for every cause (expired, unknown, another
     *  realm, a caller that does not redeem for the claim's client, claims off), never saying whether a claim existed. */
    static final String CLAIM_GONE = "the card proof has expired: ask the person to present their card again";
    /** The 409 of a card create: one message whichever of username, e-mail address or card is taken. */
    static final String CARD_CONFLICT = "username, e-mail address or card already in use";
    /** The rate window in seconds: a sliding hour (a slot frees itself this long after it was claimed). */
    static final int RATE_WINDOW = 3600;
    /** At most this many accounts disabled per caller in any 60 minutes (a stolen session cannot empty a tree at once). */
    static final int DISABLE_PER_HOUR = 20;
    /** At most this many of EACH portal write (reset-otp, reset-password, unlock, logout, link-cac) per caller in any
     *  60 minutes: a stolen page session cannot sweep a tree at once. */
    static final int PORTAL_OPS_PER_HOUR = 100;
    /** At most this many card-claim holds per caller in any 60 minutes, refused or not (a leaked id cannot be kept alive
     *  in bulk). */
    static final int CARD_CLAIM_HOLDS_PER_HOUR = 60;
    /** At most this many status calls per caller in any 60 seconds (a page of up to STATUS_MAX counts once). */
    static final int STATUS_PER_MINUTE = 60;
    /** At most this many accounts in one status request (GET stig-accounts/users/status?id=...). */
    static final int STATUS_MAX = 50;
    /** The top-level group whose tree holds the IdP's own role groups (/roles/idp-admin, /roles/<app>-user-manager, ...):
     *  an account in it, or anywhere beneath it, is an IdP administrator for the portal operations. */
    static final String ROLES_TREE = "roles";
    /** The names of a group's path from the top (["roles", "idp-admin"]) lies in the /roles tree. */
    static boolean inRolesTree(java.util.List<String> pathFromTop) {
        return pathFromTop != null && !pathFromTop.isEmpty() && ROLES_TREE.equals(pathFromTop.get(0));
    }
    /** Why a new account may not be created into this group, or null when it may: the group must exist, carry no
     *  realm-management role, be one whose membership the caller manages, and lie outside the /roles tree - the IdP's
     *  own role groups are granted through the tooling, never by creating an account into one (the same rule the
     *  other account routes apply to an existing account). */
    static String createGroupRefusal(java.util.List<String> pathFromTop, boolean carriesAdmin, boolean callerManages) {
        // first, so the log says why even to a caller who could not manage the group anyway
        if (inRolesTree(pathFromTop)) return "in the /roles tree: the IdP's role groups are granted through the tooling";
        if (pathFromTop == null || carriesAdmin || !callerManages) return "not one whose membership the caller manages";
        return null;
    }
    /** The top-level tree of the IdP's operator-granted, application-scoped capabilities: outside /roles (a member
     *  is NOT an IdP administrator) and outside every application's tree (an application's delegate, which can write
     *  /<app>/..., can never grant it). */
    static final String OPERATORS_TREE = "operators";
    static final String ACCOUNT_OPS_SUFFIX = "-account-ops";
    private static final Pattern APP_ID = Pattern.compile("^[a-z0-9][a-z0-9-]{0,62}$");
    /** The operations an account operator may use: help an existing account sign in, never create, move or disable
     *  one (those stay with the user managers). */
    static final java.util.Set<String> ACCOUNT_OPS_OPERATIONS = java.util.Set.of("reset-otp", "reset-password", "unlock", "logout",
            "link-cac", "unlink-cac", "replace-cac", "status");
    /** The application a group grants account operations for: exactly /operators/<app>-account-ops; null otherwise. */
    static String accountOpsApp(java.util.List<String> pathFromTop) {
        if (pathFromTop == null || pathFromTop.size() != 2 || !OPERATORS_TREE.equals(pathFromTop.get(0))) return null;
        String n = pathFromTop.get(1);
        if (n == null || !n.endsWith(ACCOUNT_OPS_SUFFIX)) return null;
        String app = n.substring(0, n.length() - ACCOUNT_OPS_SUFFIX.length());
        return APP_ID.matcher(app).matches() ? app : null;
    }
    /** Why an account operator (holding account-ops for `callerApps`) must not run `op` on an account in
     *  `targetGroups` (each a path from the top); null: they may. The account must sit only in those applications'
     *  trees - no other application's, not /roles, not /operators (no operator acts on another) - and not be an IdP
     *  administrator. */
    static String accountOpsRefusal(String op, java.util.Set<String> callerApps, java.util.List<java.util.List<String>> targetGroups,
                                    boolean targetAdministrator) {
        if (!ACCOUNT_OPS_OPERATIONS.contains(op)) return "an account operator may not " + op + ": that is for the IdP's user managers";
        if (callerApps == null || callerApps.isEmpty()) return "the caller is not an account operator";
        if (targetAdministrator) return "the account is an IdP administrator";
        if (targetGroups == null || targetGroups.isEmpty()) return "the account is in no application's groups";
        for (java.util.List<String> g : targetGroups) {
            String top = g == null || g.isEmpty() ? null : g.get(0);
            if (ROLES_TREE.equals(top)) return "the account holds an IdP role";
            if (OPERATORS_TREE.equals(top)) return "the account is itself an account operator";
            if (top == null || !callerApps.contains(top)) return "the account is also in a group outside the caller's application";
        }
        return null;
    }
    /** The group attribute naming the application's manager role an account operator must hold, as "<client>:<ROLE>"
     *  (written by idp-admin.py roles-setup on /operators/<app>-account-ops). */
    static final String ACCOUNT_OPS_REQUIRES = "stig.account-ops.requires";
    /** An /operators/<app>-account-ops membership grants only while the caller ALSO holds the role its
     *  ACCOUNT_OPS_REQUIRES attribute names - checked at every call, so losing the role ends the authority at once.
     *  No attribute, a malformed one, a blank role, or another application's client: grants nothing (fail closed). */
    static boolean accountOpsGrants(String requiresAttr, String app, java.util.function.BiPredicate<String, String> holdsClientRole) {
        if (requiresAttr == null || app == null) return false;
        int i = requiresAttr.indexOf(':');
        if (i <= 0) return false;
        String client = requiresAttr.substring(0, i).trim(), role = requiresAttr.substring(i + 1).trim();
        if (!client.equals(app) || role.isEmpty()) return false;
        return holdsClientRole.test(client, role);
    }
    /** Whether the account holds the manager role named by ANY of the account-ops groups' ACCOUNT_OPS_REQUIRES values
     *  ("<client>:<ROLE>"): an administrator of any application is off-limits to every account operator, not only to
     *  its own application's. Null and malformed values name nobody. */
    static boolean anyAppManager(java.util.List<String> requiresAttrs, java.util.function.BiPredicate<String, String> holdsClientRole) {
        if (requiresAttrs == null) return false;
        for (String req : requiresAttrs) {
            int i = req == null ? -1 : req.indexOf(':');
            if (i < 0) continue;                         // an empty client or role is caught below
            String client = req.substring(0, i).trim(), role = req.substring(i + 1).trim();
            if (!client.isEmpty() && !role.isEmpty() && holdsClientRole.test(client, role)) return true;
        }
        return false;
    }
    /** As the four-argument rule, and: an account holding the application's manager role (one of its administrators)
     *  is helped by the IdP's user managers or operators only, never by an account operator. */
    static String accountOpsRefusal(String op, java.util.Set<String> callerApps, java.util.List<java.util.List<String>> targetGroups,
                                    boolean targetAdministrator, boolean targetAppManager) {
        String why = accountOpsRefusal(op, callerApps, targetGroups, targetAdministrator);
        if (why != null) return why;
        return targetAppManager ? "the account is an administrator of the application" : null;
    }
    /** The ids of a status request: 1..STATUS_MAX ids, each an id segment, duplicates dropped (order kept); null when
     *  there are none, too many, or any is malformed. */
    static java.util.List<String> statusIds(java.util.List<String> ids) {
        if (ids == null || ids.isEmpty()) return null;
        java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
        for (String i : ids) {
            String x = i == null ? "" : i.trim();
            if (!AdminApiStepUp.id(x)) return null;
            out.add(x);
        }
        return out.size() <= STATUS_MAX ? new java.util.ArrayList<>(out) : null;
    }
    /** One account's status as the portal sees it: the id and username it already shows, booleans, and a session
     *  count - never an identifier (no card number, no e-mail address, no provider id), never a secret.
     *  `canSignInWithoutCard` is the card rules' own view (canSignInOtherwise: a password, a non-blank Entra binding, or
     *  an identity-provider link), so a portal can follow the unlink/replace card-only rule exactly; `entraLinked` still
     *  means a federated link only. */
    static java.util.Map<String, Object> statusView(String id, String username, boolean enabled, boolean locked, boolean passwordSet,
                                                    boolean otpEnrolled, boolean cardBound, boolean cardPending,
                                                    boolean entraLinked, boolean canSignInWithoutCard, long activeSessions) {
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("id", id); m.put("username", username);
        m.put("enabled", enabled); m.put("locked", locked); m.put("passwordSet", passwordSet); m.put("otpEnrolled", otpEnrolled);
        m.put("cardBound", cardBound); m.put("cardPending", cardPending); m.put("entraLinked", entraLinked);
        m.put("canSignInWithoutCard", canSignInWithoutCard);
        m.put("activeSessions", activeSessions);
        return m;
    }
    /** Why a portal operation must not run for this caller's client (null: it may). The portal operations are for an
     *  application page's onboarding client only (the admin-API profile, its operations list naming `op`): never a
     *  token of the admin console or of any other client, whatever its holder's roles. */
    static String portalRefusal(String profile, String opsAttr, String op) {
        if (profile == null || !AdminApiStepUp.ACCOUNT_ONBOARDING.equals(profile.trim()))
            return "not a token of an onboarding client (" + AdminApiStepUp.PROFILE_ATTR + "=" + AdminApiStepUp.ACCOUNT_ONBOARDING + ")";
        java.util.Set<String> ops = AdminApiStepUp.operations(opsAttr);
        if (ops == null) return "the client's " + AdminApiStepUp.OPS_ATTR + " is malformed";
        if (!ops.contains(op)) return "the client's " + AdminApiStepUp.OPS_ATTR + " does not list " + op;
        return null;
    }
    /** Why a link request from the portal must not be written (null: it may). A link request never binds a card
     *  directly and never over the account's card: replacing one is replace-cac (portalReplaceRefusal), and a direct
     *  bind stays with the IdP's operators (idp-admin.py link-cac --bind-edipi). */
    static String portalLinkRefusal(boolean enabled, String currentCard, boolean liveLinkRequest, boolean liveInviteCard,
                                    boolean canSignIn) {
        if (!enabled) return "the account is disabled";
        if (currentCard != null && !currentCard.isBlank()) return "the account already has a card: replacing one is for the IdP's operators";
        // never over a live request (the operators' or an earlier one from the page): it may name a card, and replacing
        // it would drop that card and restart its 7 days; cancelling one is for the IdP's operators
        if (liveLinkRequest) return "a card link request is already pending for the account";
        if (liveInviteCard) return "the account's invitation names a card not presented yet";
        if (!canSignIn) return "the account has no password and no identity-provider link, so it cannot sign in to present a card";
        return null;
    }
    /** An optional caller reference (e.g. the request it fulfils), recorded in the admin event and the audit log. */
    static final Pattern REFERENCE = Pattern.compile("^[A-Za-z0-9._:-]{1,64}$");
    /** null when absent; "" when present but invalid; else the reference. */
    static String reference(String r) {
        if (r == null) return null;
        String x = r.trim();
        // never ten digits in a row: a reference is recorded verbatim (admin event, audit line), and an EDIPI used as a
        // request id would otherwise be written in full
        return REFERENCE.matcher(x).matches() && !x.matches(".*[0-9]{10}.*") ? x : "";
    }
    /** `domains`: comma list; ".mil" matches any domain ending in .mil, "example.org" exactly that domain.
     *  null (nothing configured) means DEFAULT_EMAIL_DOMAINS. A configured value fails closed: one with no entries
     *  (blank, ",") or with any malformed entry ("*.mil", "@x.org", "x .org") allows no domain at all. */
    static boolean emailDomainAllowed(String email, String domains) {
        if (email == null || email.indexOf('@') < 0) return false;
        String d = email.substring(email.lastIndexOf('@') + 1).toLowerCase(java.util.Locale.ROOT);
        java.util.List<String> entries = new java.util.ArrayList<>();
        for (String e : (domains == null ? DEFAULT_EMAIL_DOMAINS : domains).split(",", -1)) {
            String x = e.trim().toLowerCase(java.util.Locale.ROOT);
            if (x.isEmpty()) continue;
            if (!DOMAIN_ENTRY.matcher(x).matches()) return false;      // misconfigured: refuse everything
            entries.add(x);
        }
        for (String x : entries) {
            if (x.startsWith(".") ? d.endsWith(x) && d.length() > x.length() : d.equals(x)) return true;
        }
        return false;
    }
    // ---- realm settings an IdP user manager may change from an application page (stig-accounts/settings/{name})
    /** The settings the endpoint knows, by name: the realm attribute each one writes. Any other name: 404. */
    static final java.util.Map<String, String> SETTINGS = java.util.Map.of("email-domains", "stig.accounts.email-domains");
    /** Each setting's role group under /roles: its DIRECT members may read and change it (no realm-management role). */
    static final java.util.Map<String, String> SETTINGS_GROUPS = java.util.Map.of("email-domains", "idp-email-domains-manager");
    /** The most entries an e-mail domains list may hold. */
    static final int MAX_EMAIL_DOMAINS = 100;
    /** The one-label suffixes allowed as "this domain and below": registrar-vetted government domains only. */
    static final java.util.Set<String> GOVERNMENT_SUFFIXES = java.util.Set.of("mil", "gov");
    /** A PUT of email-domains: the normalised list, or the reason it is refused (exactly one is non-null). */
    record DomainsSetting(java.util.List<String> domains, String refusal) { }
    private static DomainsSetting domainsRefused(String why) { return new DomainsSetting(null, why); }
    /** Every entry trimmed and lower-cased, duplicates dropped (first order kept); one bad entry refuses the whole list,
     *  so nothing emailDomainAllowed would refuse everything for is ever stored. */
    static DomainsSetting emailDomainsSetting(java.util.List<?> raw) {
        if (raw == null || raw.isEmpty()) return domainsRefused("give at least one domain (an empty list would allow no one)");
        java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
        for (Object o : raw) {
            if (!(o instanceof String s)) return domainsRefused("every entry must be a string");
            String x = s.trim().toLowerCase(java.util.Locale.ROOT);
            if (x.isEmpty()) return domainsRefused("an entry is blank");
            String shown = "\"" + shownEntry(s.trim()) + "\"";
            if (!DOMAIN_ENTRY.matcher(x).matches())
                return domainsRefused(shown + " is not a domain: letters, digits, hyphens and dots only, and a leading dot for the domain and everything under it");
            String bare = x.startsWith(".") ? x.substring(1) : x;
            if (bare.length() > 253) return domainsRefused(shown + " is longer than 253 characters");
            for (String label : bare.split("\\.")) {
                if (label.length() > 63) return domainsRefused(shown + " has a label longer than 63 characters");
            }
            if (x.startsWith(".") && !bare.contains(".") && !GOVERNMENT_SUFFIXES.contains(bare))
                return domainsRefused(shown + " is a whole top-level domain; only .mil and .gov may be allowed that way");
            out.add(x);
        }
        if (out.size() > MAX_EMAIL_DOMAINS) return domainsRefused("at most " + MAX_EMAIL_DOMAINS + " entries");
        return new DomainsSetting(java.util.List.copyOf(out), null);
    }
    /** The stored form of an accepted list (what emailDomainAllowed reads). */
    static String emailDomainsStored(java.util.List<String> domains) { return String.join(",", domains); }
    /** A setting's version: sha256 hex of the stored value ("" when unset). */
    static String settingVersion(String stored) {
        try {
            byte[] h = java.security.MessageDigest.getInstance("SHA-256")
                    .digest((stored == null ? "" : stored).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder();
            for (byte x : h) b.append(String.format("%02x", x));
            return b.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
    static java.util.List<String> added(java.util.List<String> before, java.util.List<String> after) {
        return after.stream().filter(x -> !before.contains(x)).toList();
    }
    static java.util.List<String> removed(java.util.List<String> before, java.util.List<String> after) {
        return before.stream().filter(x -> !after.contains(x)).toList();
    }
    /** Who may read or change a setting: an IdP user manager who is a direct member of the setting's role group. Never
     *  an account operator: theirs is an application's scope, and a realm setting is not. */
    static boolean settingsAllowed(boolean userManager, boolean accountOperator, boolean directMember) {
        return userManager && !accountOperator && directMember;
    }
    /** An entry as a refusal shows it (in the answer and the audit line). */
    static String shownEntry(String s) {
        StringBuilder b = new StringBuilder();
        // digit runs are masked first, so the escapes below (whose digits are not the entry's) are never masked
        for (int cp : maskDigitRuns(s).codePoints().toArray()) {
            if (cp == '\n') b.append("\\n");
            else if (cp == '\r') b.append("\\r");
            else if (cp == '\t') b.append("\\t");
            else if (cp == 0x2028 || cp == 0x2029) b.append(String.format("\\u%04x", cp));   // line and paragraph separators
            else if (Character.isISOControl(cp) || Character.getType(cp) == Character.FORMAT) b.append('?');
            else b.appendCodePoint(cp);
        }
        String m = b.toString();
        return m.codePointCount(0, m.length()) <= SHOWN_MAX ? m : m.substring(0, m.offsetByCodePoints(0, SHOWN_MAX)) + "...";
    }
    /** The most characters of an entry a refusal shows. */
    static final int SHOWN_MAX = 64;
    /** The caller is an IdP user manager by the role catalogue: a DIRECT member of /roles/idp-user-manager or
     *  /roles/idp-admin (query-users alone is also an auditor's and an application manager's). */
    static boolean settingsPrerequisite(java.util.List<java.util.List<String>> directGroupPaths) {
        return directGroupPaths.stream().anyMatch(p -> p.equals(java.util.List.of("roles", "idp-user-manager"))
                || p.equals(java.util.List.of("roles", "idp-admin")));
    }
    static final int SETTINGS_WRITES_PER_HOUR = 20, SETTINGS_READS_PER_MINUTE = 60;
    /** The settings write limit: never raised by classroom mode (that is for a class's account work, not realm settings). */
    static int settingsWriteLimit(Long classroomUntilMs, long nowMs) { return SETTINGS_WRITES_PER_HOUR; }
    /** A settings route's checks after the client gate, in order: the caller's rate, then who may use the setting, then
     *  the body. The first that refuses answers, and the later ones aren't run, so a refused request still spends the
     *  caller's rate and can't log without limit. Each supplier answers null to let the request through. */
    static <R> R firstRefusal(java.util.function.Supplier<R> rate, java.util.function.Supplier<R> allowed,
                              java.util.function.Supplier<R> body) {
        R r = rate.get();
        if (r != null) return r;
        r = allowed.get();
        return r != null ? r : body.get();
    }
    static final int SETTING_CLAIM_SECONDS = 60;
    /** Claims one version of a setting for one write, once in the cluster: only the first caller to present `version`
     *  within SETTING_CLAIM_SECONDS gets true, so two writes that read the same value can't both pass the version check.
     *  `putIfAbsent` is the single-use store's (key, lifespan in seconds). */
    static boolean claimVersion(java.util.function.BiPredicate<String, Integer> putIfAbsent, String realmId, String name,
                                String version) {
        return putIfAbsent.test("stig-accounts-setting:" + realmId + ":" + name + ":" + version, SETTING_CLAIM_SECONDS);
    }
    /** claimVersion, held until the request's transaction ends: if it ROLLS BACK (nothing was written) the claim is
     *  released, so a retry of that version is not refused for SETTING_CLAIM_SECONDS; after a COMMIT it is kept for its
     *  full life, because a request that loaded the realm before the commit could otherwise pass the version check on
     *  the old value. A refused claim registers nothing: its rollback must never release another writer's claim.
     *  `remove` is the single-use store's; `onRollback` registers work to run if the transaction rolls back. */
    static boolean claimVersionUntilRollback(java.util.function.BiPredicate<String, Integer> putIfAbsent,
                                             java.util.function.Consumer<String> remove,
                                             java.util.function.Consumer<Runnable> onRollback,
                                             String realmId, String name, String version) {
        if (!claimVersion(putIfAbsent, realmId, name, version)) return false;
        String key = "stig-accounts-setting:" + realmId + ":" + name + ":" + version;
        onRollback.accept(() -> remove.accept(key));
        return true;
    }
    /** The set-up link's lifetime in seconds: the request's, never more than 24 h; default 12 h; invalid -> -1. */
    static int lifespan(Integer requested) {
        if (requested == null) return DEFAULT_LIFESPAN;
        return requested >= 300 && requested <= MAX_LIFESPAN ? requested : -1;
    }
}
