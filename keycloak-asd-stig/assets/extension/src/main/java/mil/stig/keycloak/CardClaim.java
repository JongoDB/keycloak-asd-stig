package mil.stig.keycloak;

import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import org.keycloak.models.SingleUseObjectProvider;

/**
 * A "card proven" claim: issued when a card passed every check but no account uses it, redeemed once when an account
 * is created for that card, so the holder never types the number. Kept in Keycloak's single-use store (in memory: a
 * restart drops every unredeemed claim, and the holder presents the card again - it fails closed).
 */
final class CardClaim {
    private CardClaim() { }

    /** The realm attribute that turns claims on. Anything but "true" is off. */
    static final String ENABLED = "stig.card-claim.enabled";
    /** The realm attribute listing the client ids that may receive and redeem claims, comma separated. */
    static final String CLIENTS = "stig.card-claim.clients";
    /** The client attribute holding that client's own request page. */
    static final String REQUEST_URL = "stig.card-claim.request-url";
    /** The query parameter the request page receives. */
    static final String PARAM = "card_claim";

    static final long CLAIM_SECONDS = 1800;
    static final long HOLD_SECONDS = 7L * 24 * 3600;

    /** Notes kept with a claim. The card's number is kept only here, server side. */
    static final String EDIPI = "edipi", CARD = "card", CLIENT = "client", REALM = "realm", SUBJECT = "subject", ISSUER = "issuer";

    static boolean enabled(String realmAttribute) { return realmAttribute != null && "true".equals(realmAttribute.trim()); }

    static boolean clientAllowed(String realmClients, String clientId) {
        if (realmClients == null || clientId == null || clientId.isBlank()) return false;
        for (String c : realmClients.split(",")) if (c.trim().equals(clientId)) return true;
        return false;
    }

    /** The request page to send the holder to, or null: a valid request-access URL whose host is one of the client's
     *  redirect hosts. */
    static String requestUrl(String clientAttribute, Set<String> redirectHosts) {
        String u = AccountsPolicy.requestAccessUrl(clientAttribute);
        if (u == null || redirectHosts == null) return null;
        try {
            String host = new java.net.URI(u).getHost();
            return host != null && redirectHosts.contains(host.toLowerCase(java.util.Locale.ROOT)) ? u : null;
        } catch (java.net.URISyntaxException e) {
            return null;
        }
    }

    /** The request page with the claim id added as {@link #PARAM}. */
    static String link(String requestUrl, String claimId) {
        if (requestUrl == null || !wellFormed(claimId)) return null;
        int hash = requestUrl.indexOf('#');
        String base = hash < 0 ? requestUrl : requestUrl.substring(0, hash);
        return base + (base.indexOf('?') < 0 ? "?" : "&") + PARAM + "=" + claimId;
    }

    /** A claim id is 43 characters of base64url (32 random bytes, no padding). */
    static boolean wellFormed(String id) {
        if (id == null || id.length() != 43) return false;
        for (char c : id.toCharArray())
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
        return true;
    }

    /** A fresh claim id: 32 bytes from SecureRandom, base64url without padding. */
    static String newId() {
        byte[] b = new byte[32];
        RANDOM.nextBytes(b);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    private static String claimKey(String id) { return "stig-card-claim:" + id; }
    /** A card's claim is per realm and per client: the same card asking two apps holds two claims. */
    private static String cardKey(String realm, String client, String card) { return "stig-card-claim-card:" + realm + "/" + client + "/" + card; }
    private static String cardLock(String realm, String client, String card) { return "stig-card-claim-lock:" + realm + "/" + client + "/" + card; }
    /** Held while a hold or a redeem works on one claim, so the two never interleave. */
    private static String claimLock(String id) { return "stig-card-claim-busy:" + id; }
    private static final long LOCK_SECONDS = 10;

    private static boolean blank(String s) { return s == null || s.isBlank(); }

    /** At most this many new claims from one source (a keyed digest of the client address) per {@link #CAP_SECONDS}. */
    static final int CLAIMS_PER_SOURCE_PER_HOUR = 10;
    static final long CAP_SECONDS = 3600;

    /** The environment variable a deployment sets to "false" to forbid card claims whatever the realm says. */
    static final String ALLOWED_ENV = "STIG_CARD_CLAIM_ALLOWED";
    /** Where the environment is read; tests replace it. */
    static java.util.function.UnaryOperator<String> env = System::getenv;
    /** True unless the deployment's setting is "false" (any case, trimmed); unset allows. issue() checks it first. */
    static boolean deploymentAllows(String setting) {
        return setting == null || !"false".equals(setting.trim().toLowerCase(java.util.Locale.ROOT));
    }
    private static String sourceSlot(String source, int n) { return "stig-card-claim-src:" + source + ":" + n; }

    /** The id of the live claim the card's index names, or null. */
    private static String liveClaim(SingleUseObjectProvider store, String realm, String client, String cardKey) {
        Map<String, String> held = store.get(cardKey(realm, client, cardKey));
        String id = held == null ? null : held.get("id");
        return id != null && store.contains(claimKey(id)) ? id : null;
    }

    /** Issue a claim for this card, or return the one the card already holds for the same realm and client. cardKey is
     *  a keyed digest, never the number; the notes must name the realm and the client; sourceKey names where the request
     *  came from (a keyed digest of the client address), and a source gets at most CLAIMS_PER_SOURCE_PER_HOUR new claims
     *  an hour. Returns null when the deployment forbids card claims (ALLOWED_ENV "false"), when refused, when the source is over its cap, or when the store is busy with the same card
     *  (try again). */
    static String issue(SingleUseObjectProvider store, String cardKey, Map<String, String> notes, Supplier<String> newId,
                        String sourceKey) {
        if (!deploymentAllows(env.apply(ALLOWED_ENV))) return null;   // the deployment forbids card claims
        if (store == null || blank(cardKey) || notes == null || blank(notes.get(REALM)) || blank(notes.get(CLIENT))
                || blank(sourceKey)) return null;
        String realm = notes.get(REALM), client = notes.get(CLIENT);
        String live = liveClaim(store, realm, client, cardKey);
        if (live != null) return live;
        // one issue at a time per card and app: a second presentation at the same moment is told to try again
        if (!store.putIfAbsent(cardLock(realm, client, cardKey), LOCK_SECONDS)) return null;
        try {
            live = liveClaim(store, realm, client, cardKey);      // re-read under the lock: another issue may have won
            if (live != null) return live;
            boolean slot = false;
            for (int n = 0; n < CLAIMS_PER_SOURCE_PER_HOUR && !slot; n++) slot = store.putIfAbsent(sourceSlot(sourceKey, n), CAP_SECONDS);
            if (!slot) return null;
            String id = newId.get();
            if (!wellFormed(id)) return null;
            Map<String, String> n = new java.util.HashMap<>(notes);
            n.put(CARD, cardKey);
            store.put(claimKey(id), CLAIM_SECONDS, n);
            store.put(cardKey(realm, client, cardKey), CLAIM_SECONDS, Map.of("id", id));
            return id;
        } finally {
            store.remove(cardLock(realm, client, cardKey));
        }
    }

    /** The claim's notes when it exists and was issued in this realm for this client, else null. */
    private static Map<String, String> owned(SingleUseObjectProvider store, String id, String clientId, String realmId) {
        Map<String, String> seen = store.get(claimKey(id));
        return seen != null && clientId.equals(seen.get(CLIENT)) && realmId.equals(seen.get(REALM)) ? seen : null;
    }

    /** Redeem once: the notes when the claim exists and was issued in this realm for this client, else null. A refused
     *  caller leaves the claim in place; a claim another hold or redeem is working on is refused (try again). */
    static Map<String, String> redeem(SingleUseObjectProvider store, String id, String clientId, String realmId) {
        if (store == null || !wellFormed(id) || blank(clientId) || blank(realmId)) return null;
        if (!store.putIfAbsent(claimLock(id), LOCK_SECONDS)) return null;
        try {
            Map<String, String> seen = owned(store, id, clientId, realmId);
            if (seen == null) return null;
            Map<String, String> taken = store.remove(claimKey(id));      // single use: of two at once, one gets the notes
            if (taken == null) return null;
            String card = taken.get(CARD);
            // the card's index goes only if it still names this claim: an issue that landed meanwhile keeps its own
            if (card != null && store.putIfAbsent(cardLock(realmId, clientId, card), LOCK_SECONDS)) {
                try {
                    Map<String, String> idx = store.get(cardKey(realmId, clientId, card));
                    if (idx != null && id.equals(idx.get("id"))) store.remove(cardKey(realmId, clientId, card));
                } finally {
                    store.remove(cardLock(realmId, clientId, card));
                }
            }
            return taken;
        } finally {
            store.remove(claimLock(id));
        }
    }

    /** Keep a claim for {@link #HOLD_SECONDS} while a request waits for approval. False when there is no such claim for
     *  this realm and client, or when a redeem is working on it. */
    static boolean hold(SingleUseObjectProvider store, String id, String clientId, String realmId) {
        if (store == null || !wellFormed(id) || blank(clientId) || blank(realmId)) return false;
        if (!store.putIfAbsent(claimLock(id), LOCK_SECONDS)) return false;
        try {
            Map<String, String> seen = owned(store, id, clientId, realmId);
            if (seen == null) return false;
            store.put(claimKey(id), HOLD_SECONDS, seen);
            String card = seen.get(CARD);
            if (card != null) store.put(cardKey(realmId, clientId, card), HOLD_SECONDS, Map.of("id", id));
            return true;
        } finally {
            store.remove(claimLock(id));
        }
    }

    /** The sign-in client's attribute naming, by exact client id, the clients whose callers may redeem and hold that
     *  client's claims (comma separated). Set by the IdP's operators; absent means no one may. */
    static final String REDEEMERS = "stig.card-claim.redeemers";

    /** True when the caller's client is listed in the sign-in client's redeemers attribute. */
    static boolean redeemerAllowed(String redeemers, String callerClientId) {
        return clientAllowed(redeemers, callerClientId);
    }

    /** The sign-in client a claim in this realm was issued for, when the caller may act for it, else null: claims are
     *  allowed (the deployment and the realm's switch), the id is well formed, and the caller's client is listed in that
     *  client's redeemers. A read only; redeem and hold check the claim again under their own lock. */
    private static String signInClientFor(SingleUseObjectProvider store, String id, String callerClientId, String realmId,
                                          String realmSwitch, java.util.function.Function<String, String> redeemersOf) {
        if (!deploymentAllows(env.apply(ALLOWED_ENV)) || !enabled(realmSwitch)) return null;
        if (store == null || redeemersOf == null || !wellFormed(id) || blank(callerClientId) || blank(realmId)) return null;
        Map<String, String> seen = store.get(claimKey(id));
        String client = seen == null || !realmId.equals(seen.get(REALM)) ? null : seen.get(CLIENT);
        return client != null && redeemerAllowed(redeemersOf.apply(client), callerClientId) ? client : null;
    }

    /** Redeem once for a caller acting through callerClientId: the notes when claims are allowed (the deployment, and the
     *  realm's switch realmSwitch), the claim was issued in this realm, and the caller's client is a redeemer of the claim's
     *  sign-in client (redeemersOf gives a client id's redeemers attribute, or null when there is no such client); else
     *  null, and a refused caller leaves the claim in place. */
    static Map<String, String> redeemFor(SingleUseObjectProvider store, String id, String callerClientId, String realmId,
                                         String realmSwitch, java.util.function.Function<String, String> redeemersOf) {
        String client = signInClientFor(store, id, callerClientId, realmId, realmSwitch, redeemersOf);
        return client == null ? null : redeem(store, id, client, realmId);
    }

    /** Hold for a caller acting through callerClientId, on the same terms as {@link #redeemFor}. */
    static boolean holdFor(SingleUseObjectProvider store, String id, String callerClientId, String realmId,
                           String realmSwitch, java.util.function.Function<String, String> redeemersOf) {
        String client = signInClientFor(store, id, callerClientId, realmId, realmSwitch, redeemersOf);
        return client != null && hold(store, id, client, realmId);
    }
}
