package mil.stig.keycloak;

import java.util.function.Supplier;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Where a card that passed every check but maps to no account is sent: when the deployment allows card claims
 * (CardClaim.ALLOWED_ENV is not "false"; CardClaim.issue enforces it too), the realm has them on, and the client the sign-in started from is listed and
 * names a request page on one of its own redirect hosts, a claim is issued and the holder is offered that page with the
 * claim id. Otherwise nothing is issued and the sign-in goes on as before ("Invalid user", then another method).
 * Claims are counted per source: a keyed digest of the client address Keycloak resolved for the connection (IPv6 by its
 * /64), never a header.
 * RED STUB: every method returns its zero value; the tests in CardClaimPageTest say what each must do.
 */
final class CardClaimPage {
    private CardClaimPage() { }

    /** The label of the dedicated subkey a card's claim digest is made with (not the audit label's). */
    static final String SUBKEY_LABEL = "stig-card-claim-v1";
    /** The label of the dedicated subkey a source's digest is made with. */
    static final String SOURCE_SUBKEY_LABEL = "stig-card-claim-src-v1";

    /** HMAC-SHA-256 of the card's identity under a dedicated subkey of the realm's HMAC key, 64 hex characters; null
     *  without a realm key (then no claim is issued: fail closed). */
    static String cardDigest(byte[] realmKey, String identity) { return null; }

    /** HMAC-SHA-256 of the client address under the source subkey, 64 hex characters: IPv4 whole, IPv6 by its /64.
     *  Null without a key or an address, or for anything that is not an IP address literal. */
    static String sourceDigest(byte[] realmKey, String address) { return null; }

    /** The request page with a new (or the card's live) claim id, or null when no claim may be issued here. */
    static String linkFor(KeycloakSession session, RealmModel realm, ClientModel client, String identity, String subjectDn,
                          String issuerDn, String clientAddress, byte[] realmKey, Supplier<String> newId) {
        return null;
    }

    /** The "No account uses this card" page for this sign-in, or null to go on as before. The source is the
     *  connection's address as Keycloak resolved it. */
    static jakarta.ws.rs.core.Response page(AuthenticationFlowContext context, String identity, String subjectDn,
                                            String issuerDn) {
        return null;
    }
}
