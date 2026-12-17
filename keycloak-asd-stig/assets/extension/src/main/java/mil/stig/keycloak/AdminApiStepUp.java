package mil.stig.keycloak;

import java.util.List;
import java.util.regex.Pattern;

/**
 * The admin-API profile a client can be held to (pure rules, unit-tested without Keycloak; applied by
 * AdminApiGuardFilter to every admin-API request whose token was issued to that client).
 *
 * A client whose attribute {@value #PROFILE_ATTR} is {@value #ACCOUNT_ONBOARDING} is a browser client through which
 * a person who manages accounts (a delegated user manager) works from another application's page. Its tokens may:
 *   - read: users (search), one user, a user's groups, groups, one group, its children and members, group-by-path;
 *   - write, and only with an authentication no older than {@value #MAX_AGE_ATTR} seconds (default 300, 30..900):
 *       POST stig-accounts/users                       create (the stig-accounts endpoint's own rules apply)
 *       POST stig-accounts/users/{id}/setup-email      re-send the set-up mail
 *       POST stig-accounts/users/{id}/disable          disable
 *       PUT | DELETE users/{id}/groups/{groupId}       a membership change (Keycloak's own permissions apply)
 *     and, ONLY when the operations list names them (never by default):
 *       POST stig-accounts/users/{id}/reset-otp        reset-otp
 *       POST stig-accounts/users/{id}/reset-password   reset-password (the set-up mail flow, UPDATE_PASSWORD)
 *       POST stig-accounts/users/{id}/unlock           unlock (a brute-force lockout)
 *       POST stig-accounts/users/{id}/logout           logout (every session)
 *       POST stig-accounts/users/{id}/link-cac         link-cac (a request: the holder presents the card)
 *   - read, only when the operations list names `status` (no step-up: a read, like the reads above):
 *       GET stig-accounts/users/{id}/status | GET stig-accounts/users/status?id=...   status
 *   - nothing else (403), whatever the person's own roles: a token from such a client never reaches the rest of the
 *     admin API, so a page it was issued to cannot be turned against anything but those calls.
 * Optional `stig.admin-api.operations`: the operations the client may use, a comma list of create, setup-email,
 * disable, membership (PUT/DELETE of a group membership), reset-otp, reset-password, unlock, logout, link-cac, status;
 * unset = the first four only (the portal operations are off unless listed); set but blank, or naming anything else,
 * refuses every request (fail closed). Set on a client WITHOUT the profile attribute: every request refused too (it
 * would otherwise confine nothing while looking as if it did).
 * A write with an older authentication (or none recorded in the token) is answered 401 with an RFC 9470 step-up
 * challenge, so the page re-authenticates with max_age and retries. Any other value of the profile attribute (a blank
 * one included), or a malformed or blank max age, refuses every request from that client (fail closed). No attribute:
 * not restricted here. A MASTER-realm client carrying the attribute is refused outright (the master realm is never
 * confined, so a client there must not look as if it were). The profile confines the ADMIN API only.
 */
final class AdminApiStepUp {
    private AdminApiStepUp() { }

    static final String PROFILE_ATTR = "stig.admin-api.profile";
    static final String MAX_AGE_ATTR = "stig.admin-api.max-auth-age";
    /** Optional: the operations the client may use, a comma list of OPERATIONS. Unset: LEGACY_OPERATIONS only. Set
     *  but blank, or naming anything else: every request refused (fail closed). */
    static final String OPS_ATTR = "stig.admin-api.operations";
    /** What an unset operations list allows (all there was before the portal operations). */
    static final java.util.Set<String> LEGACY_OPERATIONS = java.util.Set.of("create", "setup-email", "disable", "membership");
    /** The account operations an application's admin page may offer (stig-accounts): never allowed unless listed. */
    static final java.util.Set<String> PORTAL_OPERATIONS = java.util.Set.of("reset-otp", "reset-password", "unlock", "logout",
            "link-cac", "unlink-cac", "replace-cac", "status", "enable", "require-otp", "temp-password", "update-profile", "classroom",
            "domains-read", "domains-write");
    /** The portal operations that write (a POST on stig-accounts/users/{id}/{op}, or PUT/DELETE on users/{id}/cac for
     *  replace-cac/unlink-cac); `status` is the one read. */
    static final java.util.Set<String> PORTAL_WRITES = java.util.Set.of("reset-otp", "reset-password", "unlock", "logout", "link-cac",
            "unlink-cac", "replace-cac", "enable", "require-otp", "temp-password", "update-profile", "domains-write");
    /** The portal writes that are a POST on stig-accounts/users/{id}/{op} (the others are PUT/DELETE users/{id}/cac). */
    static final java.util.Set<String> POSTED_WRITES = java.util.Set.of("reset-otp", "reset-password", "unlock", "logout", "link-cac", "enable", "require-otp", "temp-password");
    static final java.util.Set<String> OPERATIONS = union(LEGACY_OPERATIONS, PORTAL_OPERATIONS);
    private static java.util.Set<String> union(java.util.Set<String> x, java.util.Set<String> y) {
        java.util.Set<String> out = new java.util.HashSet<>(x); out.addAll(y); return java.util.Set.copyOf(out);
    }
    static final String ACCOUNT_ONBOARDING = "account-onboarding";
    static final int DEFAULT_MAX_AGE = 300, MIN_MAX_AGE = 30, MAX_MAX_AGE = 900;
    /** Tolerated clock skew for an auth_time in the future (seconds). */
    static final int SKEW = 30;
    /** An id segment: Keycloak's ids are UUIDs; a realm may use other plain ids. */
    static final Pattern ID = Pattern.compile("^[A-Za-z0-9-]{1,64}$");

    enum Verdict { NOT_RESTRICTED, ALLOW, STEP_UP, REFUSE }

    /** The max age the client is held to, or -1 when the attribute is malformed (fail closed). */
    static int maxAge(String attr) {
        if (attr == null) return DEFAULT_MAX_AGE;              // unset: the default; set but blank: fail closed
        if (attr.isBlank()) return -1;
        try {
            int v = Integer.parseInt(attr.trim());
            return v >= MIN_MAX_AGE && v <= MAX_MAX_AGE ? v : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * @param profile    the client's {@value #PROFILE_ATTR}
     * @param maxAgeAttr the client's {@value #MAX_AGE_ATTR}
     * @param method     the HTTP method
     * @param segs       the decoded path segments AFTER admin/realms/{realm} (empty: the realm itself)
     * @param authTime   the token's auth_time (seconds), or null when it carries none
     * @param now        the current time (seconds)
     */
    static Verdict decide(String profile, String maxAgeAttr, String method, List<String> segs, Long authTime, long now) {
        return decide(profile, maxAgeAttr, null, method, segs, authTime, now);
    }

    /** The operations a client may write, or null when the attribute is malformed (fail closed). */
    static java.util.Set<String> operations(String attr) {
        if (attr == null) return LEGACY_OPERATIONS;
        java.util.Set<String> out = new java.util.HashSet<>();
        for (String x : attr.split(",", -1)) {
            String t = x.trim();
            if (!OPERATIONS.contains(t)) return null;           // blank, empty entry or unknown: refuse everything
            out.add(t);
        }
        return out;
    }

    static Verdict decide(String profile, String maxAgeAttr, String opsAttr, String method, List<String> segs, Long authTime, long now) {
        if (profile == null) {
            // an operations list without the profile would confine nothing: refuse rather than look confined
            return opsAttr == null ? Verdict.NOT_RESTRICTED : Verdict.REFUSE;
        }                                                        // set but blank fails closed (as stig-accounts' domains)
        if (!ACCOUNT_ONBOARDING.equals(profile.trim())) return Verdict.REFUSE;
        int max = maxAge(maxAgeAttr);
        java.util.Set<String> ops = operations(opsAttr);
        if (max < 0 || ops == null || method == null || segs == null) return Verdict.REFUSE;
        String m = method.toUpperCase(java.util.Locale.ROOT);
        if (m.equals("GET") || m.equals("HEAD")) {
            if (statusRead(segs)) return ops.contains("status") ? Verdict.ALLOW : Verdict.REFUSE;
            if (segs.size() == 2 && segs.get(0).equals("stig-accounts") && segs.get(1).equals("classroom"))
                return ops.contains("classroom") ? Verdict.ALLOW : Verdict.REFUSE;   // the state read: listed like the switch
            if (appDomains(segs, 4)) return ops.contains("domains-read") ? Verdict.ALLOW : Verdict.REFUSE;
            return readAllowed(segs) ? Verdict.ALLOW : Verdict.REFUSE;
        }
        String op = writeOperation(m, segs);
        if (op == null || !ops.contains(op)) return Verdict.REFUSE;
        if (!fresh(authTime, max, now)) return Verdict.STEP_UP;
        return Verdict.ALLOW;
    }

    /** The authentication behind a token (its auth_time, seconds) is recent enough for a write: present, not in the
     *  future beyond the clock skew, and at most `max` seconds old. */
    static boolean fresh(Long authTime, int max, long now) {
        return max >= 0 && authTime != null && authTime > 0 && authTime <= now + SKEW && now - authTime <= max;
    }

    /** GET stig-accounts/users/{id}/status or GET stig-accounts/users/status (the portal's read-only status). */
    static boolean statusRead(List<String> s) {
        int n = s.size();
        if (n < 3 || !s.get(0).equals("stig-accounts") || !s.get(1).equals("users")) return false;
        return (n == 3 && s.get(2).equals("status")) || (n == 4 && id(s.get(2)) && s.get(3).equals("status"));
    }

    static boolean readAllowed(List<String> s) {
        int n = s.size();
        if (n == 0) return false;
        switch (s.get(0)) {
            case "users":
                if (n == 1) return true;                                                     // search
                if (!id(s.get(1))) return false;
                return n == 2 || (n == 3 && s.get(2).equals("groups"));
            case "groups":
                if (n == 1) return true;
                if (!id(s.get(1))) return false;
                return n == 2 || (n == 3 && (s.get(2).equals("children") || s.get(2).equals("members")));
            case "group-by-path":
                return n >= 2 && s.subList(1, n).stream().allMatch(x -> x != null && !x.isEmpty());
            default:
                return false;
        }
    }

    /** The write operation a request is, or null when it is none the profile knows. */
    static String writeOperation(String m, List<String> s) {
        int n = s.size();
        if (m.equals("POST") && n == 2 && s.get(0).equals("stig-accounts") && s.get(1).equals("classroom")) return "classroom";
        if (m.equals("POST") && n >= 2 && s.get(0).equals("stig-accounts") && s.get(1).equals("users")) {
            if (n == 2) return "create";
            if (n == 4 && id(s.get(2)) && s.get(3).equals("setup-email")) return "setup-email";
            if (n == 4 && id(s.get(2)) && s.get(3).equals("disable")) return "disable";
            if (n == 4 && id(s.get(2)) && s.get(3).equals("profile")) return "update-profile";
            if (n == 4 && id(s.get(2)) && POSTED_WRITES.contains(s.get(3))) return s.get(3);
            return null;
        }
        if ((m.equals("PUT") || m.equals("DELETE")) && appDomains(s, 5)) return "domains-write";
        if ((m.equals("PUT") || m.equals("DELETE")) && n == 4 && s.get(0).equals("stig-accounts") && s.get(1).equals("users")
                && id(s.get(2)) && s.get(3).equals("cac")) {
            return m.equals("PUT") ? "replace-cac" : "unlink-cac";
        }
        if ((m.equals("PUT") || m.equals("DELETE")) && n == 4 && s.get(0).equals("users") && id(s.get(1))
                && s.get(2).equals("groups") && id(s.get(3))) {
            return "membership";
        }
        return null;
    }

    static boolean writeAllowed(String m, List<String> s) { return writeOperation(m, s) != null; }

    /** An application's name as a path segment: a root group's name, plain. */
    static final Pattern APP = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");

    /** stig-accounts/apps/{app}/allowed-domains (n = 4: the list) or .../allowed-domains/{domain} (n = 5: one domain).
     *  The domain segment is the resource's to check (malformed: 400); segments reach here non-empty (afterRealm). */
    static boolean appDomains(List<String> s, int n) {
        return s.size() == n && s.get(0).equals("stig-accounts") && s.get(1).equals("apps") && s.get(2) != null
                && APP.matcher(s.get(2)).matches() && s.get(3).equals("allowed-domains");
    }

    static boolean id(String x) { return x != null && ID.matcher(x).matches(); }

    /** The segments after admin/realms/{realm}, or null when the path is not a realm's admin API. */
    static List<String> afterRealm(List<String> segments) {
        List<String> seg = segments.stream().filter(x -> x != null && !x.isEmpty()).toList();
        for (int i = 0; i + 1 < seg.size(); i++) {
            if ("admin".equals(seg.get(i)) && "realms".equals(seg.get(i + 1))) {
                return i + 2 < seg.size() ? seg.subList(i + 3, seg.size()) : null;
            }
        }
        return null;
    }

    /** Exposed to the page on the step-up 401, so its script can read the challenge cross-origin. */
    static final String EXPOSE_HEADERS = "WWW-Authenticate";

    /** The RFC 9470 challenge for a write that needs a fresher authentication. */
    static String challenge(int maxAge) {
        return "Bearer error=\"insufficient_user_authentication\", error_description=\"A more recent authentication is "
                + "required\", max_age=\"" + maxAge + "\"";
    }
}
