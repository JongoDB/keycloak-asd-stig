package mil.stig.keycloak;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Where a card that passed every check but maps to no account is sent: when the deployment allows card claims
 * (CardClaim.ALLOWED_ENV is not "false"; CardClaim.issue enforces it too), the realm has them on, and the client the
 * sign-in started from is listed and names a request page on one of its own redirect hosts, a claim is issued and the
 * holder is offered that page with the claim id. Otherwise nothing is issued and the sign-in goes on as before
 * ("Invalid user", then another method).
 * Claims are counted per source: a keyed digest of the client address Keycloak resolved for the connection (IPv6 by its
 * /64), never a header. Behind a proxy that Keycloak is not told to trust (proxy-headers off), every client has the
 * proxy's address, so everyone behind it shares one source's cap: more refusals, never more claims.
 */
final class CardClaimPage {
    private CardClaimPage() { }

    private static final Logger LOG = Logger.getLogger(CardClaimPage.class);

    /** The label of the dedicated subkey a card's claim digest is made with (not the audit label's). */
    static final String SUBKEY_LABEL = "stig-card-claim-v1";
    /** The label of the dedicated subkey a source's digest is made with. */
    static final String SOURCE_SUBKEY_LABEL = "stig-card-claim-src-v1";

    private static byte[] hmac(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }
    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    /** HMAC-SHA-256 of the card's identity under a dedicated subkey of the realm's HMAC key, 64 hex characters; null
     *  without a realm key (then no claim is issued: fail closed). */
    static String cardDigest(byte[] realmKey, String identity) {
        if (realmKey == null || realmKey.length == 0 || identity == null || identity.isBlank()) return null;
        try {
            return hex(hmac(hmac(realmKey, SUBKEY_LABEL), "stig-card-claim:" + identity));
        } catch (Exception e) {
            return null;
        }
    }

    /** An IP address literal: IPv4 dotted quad, or IPv6 (hex groups and colons, optionally ending in a dotted quad). */
    private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
    private static final Pattern IPV6 = Pattern.compile("[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(\\d{1,3}(\\.\\d{1,3}){3})?");

    /** The source an address counts as: IPv4 whole (an IPv4-mapped IPv6 address is its IPv4 address), IPv6 by its /64.
     *  Null for anything that is not an address literal: a name is never resolved. */
    static String sourceOf(String address) {
        if (address == null) return null;
        String a = address.trim();
        if (a.startsWith("[") && a.endsWith("]")) a = a.substring(1, a.length() - 1);
        int zone = a.indexOf('%');
        if (zone >= 0) a = a.substring(0, zone);
        boolean v4 = IPV4.matcher(a).matches();
        if (!v4 && !IPV6.matcher(a).matches()) return null;
        if (v4) for (String octet : a.split("\\.")) if (Integer.parseInt(octet) > 255) return null;   // else a name lookup
        try {
            InetAddress ip = InetAddress.getByName(a);   // a literal only (checked above), so no lookup
            if (ip instanceof Inet4Address) return "4:" + ip.getHostAddress();
            if (ip instanceof Inet6Address) {
                byte[] b = ip.getAddress();
                StringBuilder sb = new StringBuilder("6:");
                for (int i = 0; i < 8; i++) sb.append(String.format("%02x", b[i]));
                return sb.append("/64").toString();
            }
        } catch (java.net.UnknownHostException e) {
            return null;
        }
        return null;
    }

    /** HMAC-SHA-256 of the client address under the source subkey, 64 hex characters: IPv4 whole, IPv6 by its /64.
     *  Null without a key or an address, or for anything that is not an IP address literal. */
    static String sourceDigest(byte[] realmKey, String address) {
        String src = sourceOf(address);
        if (realmKey == null || realmKey.length == 0 || src == null) return null;
        try {
            return hex(hmac(hmac(realmKey, SOURCE_SUBKEY_LABEL), "stig-card-claim-src:" + src));
        } catch (Exception e) {
            return null;
        }
    }

    private static String sha256(String s) {
        try {
            return hex(java.security.MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** The hosts of a client's registered redirect URIs, lower case; wildcards and unparseable entries are skipped. */
    static Set<String> redirectHosts(Set<String> uris) {
        Set<String> out = new HashSet<>();
        if (uris == null) return out;
        for (String u : uris) {
            if (u == null || u.contains("*")) continue;
            try {
                String h = new java.net.URI(u.trim()).getHost();
                if (h != null && !h.isEmpty()) out.add(h.toLowerCase(Locale.ROOT));
            } catch (java.net.URISyntaxException e) {
                // not a URI: no host from it
            }
        }
        return out;
    }

    /** The request page with a new (or the card's live) claim id, or null when no claim may be issued here. */
    static String linkFor(KeycloakSession session, RealmModel realm, ClientModel client, String identity, String subjectDn,
                          String issuerDn, String clientAddress, byte[] realmKey, Supplier<String> newId) {
        if (!CardClaim.deploymentAllows(CardClaim.env.apply(CardClaim.ALLOWED_ENV))) return null;
        if (session == null || realm == null || client == null || identity == null || identity.isBlank()) return null;
        if (!CardClaim.enabled(realm.getAttribute(CardClaim.ENABLED))) return null;
        if (!CardClaim.clientAllowed(realm.getAttribute(CardClaim.CLIENTS), client.getClientId())) return null;
        String page = CardClaim.requestUrl(client.getAttribute(CardClaim.REQUEST_URL), redirectHosts(client.getRedirectUris()));
        if (page == null) return null;
        String card = cardDigest(realmKey, identity);
        String source = sourceDigest(realmKey, clientAddress);
        if (source == null) return null;   // no key or no address (a null card digest needs no key or no identity: both refused above or here)
        Map<String, String> notes = new HashMap<>();
        notes.put(CardClaim.EDIPI, identity);
        notes.put(CardClaim.CLIENT, client.getClientId());
        notes.put(CardClaim.REALM, realm.getId());
        notes.put(CardClaim.SUBJECT, sha256(subjectDn == null ? "" : subjectDn));
        notes.put(CardClaim.ISSUER, issuerDn == null ? "" : issuerDn);
        String id = CardClaim.issue(session.singleUseObjects(), card, notes, newId, source);
        return id == null ? null : CardClaim.link(page, id);
    }

    /** The "No account uses this card" page for this sign-in, or null to go on as before. The source is the
     *  connection's address as Keycloak resolved it. */
    static Response page(AuthenticationFlowContext context, String identity, String subjectDn, String issuerDn) {
        if (context == null) return null;
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        ClientModel client = context.getAuthenticationSession() == null ? null : context.getAuthenticationSession().getClient();
        String address = context.getConnection() == null ? null : context.getConnection().getRemoteAddr();
        String link = linkFor(session, realm, client, identity, subjectDn, issuerDn, address,
                CardLabel.key(session, realm), CardClaim::newId);
        if (link == null) return null;
        LOG.infof("STIG-CARD-CLAIM-ISSUED realm=%s client=%s card=%s", realm.getName(), client.getClientId(),
                CardLabel.of(session, realm, identity));
        String name = client.getName() == null || client.getName().isBlank() ? client.getClientId() : client.getName();
        return context.form()
                .setAttribute("cardClaimUrl", link)
                .setAttribute("cardClaimApp", name)
                .setAttribute("cardOther", StigX509ClientCertificateAuthenticator.hasOtherMethod(context))
                .createForm("stig-card-no-account.ftl");
    }

    /** page() for the authenticator: the subject and issuer from the card's own certificate. */
    static Response page(AuthenticationFlowContext context, String identity, X509Certificate[] certs) {
        if (certs == null || certs.length == 0) return null;
        return page(context, identity, certs[0].getSubjectX500Principal().getName(),
                certs[0].getIssuerX500Principal().getName());
    }
}
