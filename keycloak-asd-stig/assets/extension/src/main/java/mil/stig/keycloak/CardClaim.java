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

    /** Issue a claim for this card, or return the one the card already holds for the same realm and client. cardKey is
     *  a keyed digest, never the number; the notes must name the realm and the client. Returns null when refused or when
     *  the store is busy with the same card (try again). */
    static String issue(SingleUseObjectProvider store, String cardKey, Map<String, String> notes, Supplier<String> newId,
                        String sourceKey) {
        if (store == null || blank(cardKey) || notes == null || blank(notes.get(REALM)) || blank(notes.get(CLIENT))) return null;
        String realm = notes.get(REALM), client = notes.get(CLIENT);
        Map<String, String> held = store.get(cardKey(realm, client, cardKey));
        if (held != null && held.get("id") != null && store.contains(claimKey(held.get("id")))) return held.get("id");
        // one issue at a time per card and app: a second presentation at the same moment is told to try again
        if (!store.putIfAbsent(cardLock(realm, client, cardKey), LOCK_SECONDS)) return null;
        try {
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
            if (card != null) store.remove(cardKey(realmId, clientId, card));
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
}
