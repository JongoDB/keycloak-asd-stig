package mil.stig.keycloak;

import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import org.keycloak.models.SingleUseObjectProvider;

/**
 * A "card proven" claim: issued when a card passed every check but no account uses it, redeemed once when an account
 * is created for that card, so the holder never types the number. Kept in Keycloak's single-use store (in memory: a
 * restart drops every unredeemed claim, and the holder presents the card again - it fails closed).
 * RED STUB: every method returns its zero value; the tests in CardClaimTest say what each must do.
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

    static boolean enabled(String realmAttribute) { return false; }

    static boolean clientAllowed(String realmClients, String clientId) { return false; }

    /** The request page to send the holder to, or null: a valid request-access URL whose host is one of the client's
     *  redirect hosts. */
    static String requestUrl(String clientAttribute, Set<String> redirectHosts) { return null; }

    /** The request page with the claim id added as {@link #PARAM}. */
    static String link(String requestUrl, String claimId) { return null; }

    /** A claim id is 43 characters of base64url (32 random bytes, no padding). */
    static boolean wellFormed(String id) { return false; }

    /** Issue a claim for this card, or return the one the card already holds for the same realm and client. cardKey is
     *  a keyed digest, never the number; the notes must name the realm and the client. Returns null when refused or when
     *  the store is busy with the same card (try again). */
    static String issue(SingleUseObjectProvider store, String cardKey, Map<String, String> notes, Supplier<String> newId) {
        return null;
    }

    /** Redeem once: the notes when the claim exists and was issued in this realm for this client, else null. A refused
     *  caller leaves the claim in place; a claim another hold or redeem is working on is refused (try again). */
    static Map<String, String> redeem(SingleUseObjectProvider store, String id, String clientId, String realmId) { return null; }

    /** Keep a claim for {@link #HOLD_SECONDS} while a request waits for approval. False when there is no such claim for
     *  this realm and client, or when a redeem is working on it. */
    static boolean hold(SingleUseObjectProvider store, String id, String clientId, String realmId) { return false; }
}
