package mil.stig.keycloak;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

import javax.crypto.spec.SecretKeySpec;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.ClientConnection;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeyManager;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.sessions.AuthenticationSessionModel;

/** Where an unmatched card is sent: a claim and the client's request page only when the deployment, the realm, the
 *  client and the page all allow it, at most CardClaim.CLAIMS_PER_SOURCE_PER_HOUR new claims an hour from one client
 *  address (never a header); otherwise nothing is issued and nothing is stored. Keycloak's models are Proxy fakes; the
 *  store is CardClaimTest's in-memory fake. Run by build.sh. */
public final class CardClaimPageTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean got, boolean want) { run++; boolean ok = got == want; if (!ok) failed++; System.out.printf("%s  %-78s%n", ok ? "PASS" : "FAIL", n); }
    /** A case's check that counts an exception as a failure, so one throwing call doesn't stop the run. */
    static boolean quietly(Supplier<Boolean> check) { try { return check.get(); } catch (RuntimeException e) { return false; } }

    @SuppressWarnings("unchecked")
    static <T> T fake(Class<T> c, Map<String, Object> answers) {
        return (T) Proxy.newProxyInstance(c.getClassLoader(), new Class<?>[]{c}, (p, m, a) -> {
            if (m.getName().equals("toString")) return c.getSimpleName();
            if (m.getName().equals("hashCode")) return System.identityHashCode(p);
            if (m.getName().equals("equals")) return p == a[0];
            Object v = answers.get(m.getName());
            if (v instanceof Function) return ((Function<Object[], Object>) v).apply(a);
            return v;
        });
    }

    static final byte[] KEY = "a realm hmac key of thirty-two b".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    static final byte[] KEY2 = "another realm key, thirty-two by".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    static final String EDIPI = "1234567890";
    static final String ID1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1";
    static final String ADDR = "203.0.113.7";

    static RealmModel realm(Map<String, String> attrs) {
        return fake(RealmModel.class, Map.of("getId", "r1", "getName", "realm-one",
                "getAttribute", (Function<Object[], Object>) a -> attrs.get((String) a[0])));
    }
    static ClientModel client(String id, String requestUrl, Set<String> redirects) {
        Map<String, String> attrs = new HashMap<>();
        if (requestUrl != null) attrs.put(CardClaim.REQUEST_URL, requestUrl);
        return fake(ClientModel.class, Map.of("getClientId", id, "getName", "App One", "getRedirectUris", redirects,
                "getAttribute", (Function<Object[], Object>) a -> attrs.get((String) a[0])));
    }
    static KeycloakSession session(SingleUseObjectProvider so) {
        KeyWrapper k = new KeyWrapper();
        k.setSecretKey(new SecretKeySpec(KEY, "HmacSHA256"));
        KeyManager keys = fake(KeyManager.class, Map.of("getActiveKey", (Function<Object[], Object>) a -> k));
        return fake(KeycloakSession.class, Map.of("singleUseObjects", so, "keys", keys));
    }
    static Supplier<String> ids(String... xs) { java.util.Iterator<String> it = List.of(xs).iterator(); return it::next; }
    /** A well-formed claim id for case i. */
    static String idOf(int i) { return "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP" + String.format("%03d", i); }

    static final Map<String, String> ON = Map.of(CardClaim.ENABLED, "true", CardClaim.CLIENTS, "app-one, app-two");
    static final Set<String> REDIRECTS = Set.of("https://one.example.test/api/v1/auth/oidc/callback");
    static final String PAGE = "https://one.example.test/request-access";

    static String link(SingleUseObjectProvider so, String card, String address, String id) {
        return CardClaimPage.linkFor(session(so), realm(ON), client("app-one", PAGE, REDIRECTS), card,
                "CN=DOE.JOHN." + card, "CN=DOD ID CA-72", address, KEY, ids(id));
    }

    /** One sign-in reaching the page: the connection's address, and a forged X-Forwarded-For the client sent. */
    static AuthenticationFlowContext context(SingleUseObjectProvider so, String address, String forged, List<String> pages) {
        Map<String, Object> form = new HashMap<>();
        LoginFormsProvider[] self = new LoginFormsProvider[1];
        form.put("setAttribute", (Function<Object[], Object>) a -> { if ("cardClaimUrl".equals(a[0])) pages.add((String) a[1]); return self[0]; });
        self[0] = fake(LoginFormsProvider.class, form);
        ClientConnection conn = fake(ClientConnection.class, Map.of("getRemoteAddr", address, "getRemoteHost", address));
        jakarta.ws.rs.core.HttpHeaders headers = fake(jakarta.ws.rs.core.HttpHeaders.class, Map.of(
                "getHeaderString", (Function<Object[], Object>) a -> "X-Forwarded-For".equalsIgnoreCase((String) a[0]) ? forged : null,
                "getRequestHeader", (Function<Object[], Object>) a -> "X-Forwarded-For".equalsIgnoreCase((String) a[0]) ? List.of(forged) : List.of()));
        HttpRequest req = fake(HttpRequest.class, Map.of("getHttpHeaders", headers));
        AuthenticationSessionModel as = fake(AuthenticationSessionModel.class, Map.of("getClient", client("app-one", PAGE, REDIRECTS)));
        return fake(AuthenticationFlowContext.class, Map.of("getSession", session(so), "getRealm", realm(ON),
                "getAuthenticationSession", as, "getConnection", conn, "getHttpRequest", req, "form", self[0]));
    }

    public static void main(String[] a) {
        CardClaim.env = k -> null;

        // ---- the card's digest: keyed, full length, never the number
        String d1 = CardClaimPage.cardDigest(KEY, EDIPI);
        t("digest: 64 hex characters", d1 != null && d1.matches("[0-9a-f]{64}"), true);
        t("digest: the same card and key give the same digest", d1 != null && d1.equals(CardClaimPage.cardDigest(KEY, EDIPI)), true);
        t("digest: another card gives another digest", d1 != null && !d1.equals(CardClaimPage.cardDigest(KEY, "2222222222")), true);
        t("digest: does not contain the number", d1 != null && !d1.contains(EDIPI), true);
        t("digest: is not the audit label's tag", d1 != null && !d1.startsWith(CardLabel.tag(CardLabel.subkey(KEY), EDIPI)), true);
        t("digest: no realm key gives none (fail closed)", CardClaimPage.cardDigest(null, EDIPI) == null, true);

        // ---- the source's digest: keyed, per realm, IPv6 by its /64, never the address
        String s1 = CardClaimPage.sourceDigest(KEY, ADDR);
        t("source: 64 hex characters", s1 != null && s1.matches("[0-9a-f]{64}"), true);
        t("source: the same address and key give the same digest", s1 != null && s1.equals(CardClaimPage.sourceDigest(KEY, ADDR)), true);
        t("source: another IPv4 address gives another digest", s1 != null && !s1.equals(CardClaimPage.sourceDigest(KEY, "203.0.113.8")), true);
        t("source: another realm's key gives another digest", s1 != null && !s1.equals(CardClaimPage.sourceDigest(KEY2, ADDR)), true);
        t("source: does not contain the address", s1 != null && !s1.contains(ADDR), true);
        t("source: is not the card digest of the same text", s1 != null && !s1.equals(CardClaimPage.cardDigest(KEY, ADDR)), true);
        String v6a = CardClaimPage.sourceDigest(KEY, "2001:db8:1:2::1");
        t("source: two IPv6 addresses in one /64 are one source",
                v6a != null && v6a.equals(CardClaimPage.sourceDigest(KEY, "2001:db8:1:2:ffff:ffff:ffff:9")), true);
        t("source: the next /64 is another source", v6a != null && !v6a.equals(CardClaimPage.sourceDigest(KEY, "2001:db8:1:3::1")), true);
        t("source: an IPv4-mapped IPv6 address is the IPv4 address",
                s1 != null && s1.equals(CardClaimPage.sourceDigest(KEY, "::ffff:203.0.113.7")), true);
        t("source: no address gives none", CardClaimPage.sourceDigest(KEY, null) == null, true);
        t("source: a blank address gives none", CardClaimPage.sourceDigest(KEY, " ") == null, true);
        t("source: a host name gives none (never resolved)", CardClaimPage.sourceDigest(KEY, "one.example.test") == null, true);
        t("source: no key gives none", CardClaimPage.sourceDigest(null, ADDR) == null, true);

        // ---- the deployment's setting
        t("deployment: unset allows", CardClaim.deploymentAllows(null), true);
        t("deployment: \"true\" allows", CardClaim.deploymentAllows("true"), true);
        t("deployment: \"false\" forbids", CardClaim.deploymentAllows("false"), false);
        t("deployment: \" FALSE \" forbids", CardClaim.deploymentAllows(" FALSE "), false);

        // ---- the switch, the client list and the page all allow it: a claim and the link
        CardClaimTest.Store s = new CardClaimTest.Store();
        SingleUseObjectProvider so = s.provider();
        String link = link(so, EDIPI, ADDR, ID1);
        t("allowed: the link is the client's page with the claim id", (PAGE + "?" + CardClaim.PARAM + "=" + ID1).equals(link), true);
        Map<String, String> claim = CardClaim.redeem(so, ID1, "app-one", "r1");
        t("allowed: the claim holds the card's number for redeem", claim != null && EDIPI.equals(claim.get(CardClaim.EDIPI)), true);
        t("allowed: the claim names the realm by id and the client", claim != null && "r1".equals(claim.get(CardClaim.REALM))
                && "app-one".equals(claim.get(CardClaim.CLIENT)), true);
        t("allowed: the claim keeps the issuer DN", claim != null && "CN=DOD ID CA-72".equals(claim.get(CardClaim.ISSUER)), true);
        t("allowed: the subject is kept only as a digest, not the DN",
                claim != null && claim.get(CardClaim.SUBJECT) != null && !claim.get(CardClaim.SUBJECT).contains(EDIPI)
                        && claim.get(CardClaim.SUBJECT).matches("[0-9a-f]{64}"), true);
        t("allowed: no store key contains the address", s.notes.keySet().stream().noneMatch(k -> k.contains(ADDR)), true);

        // ---- anything missing: no link, and the store is never touched
        String[][] refused = {
            {"switch off", "off"}, {"client not listed", "unlisted"}, {"client names no page", "nopage"},
            {"page on another host", "otherhost"}, {"no realm key", "nokey"}, {"no card identity", "noid"},
            {"no client address", "noaddr"}, {"the deployment forbids it", "deployfalse"},
        };
        for (String[] r : refused) {
            CardClaimTest.Store sx = new CardClaimTest.Store();
            Map<String, String> attrs = r[1].equals("off") ? Map.of(CardClaim.CLIENTS, "app-one") : ON;
            String cid = r[1].equals("unlisted") ? "app-three" : "app-one";
            String page = r[1].equals("nopage") ? null : r[1].equals("otherhost") ? "https://other.example.test/request" : PAGE;
            CardClaim.env = k -> r[1].equals("deployfalse") && CardClaim.ALLOWED_ENV.equals(k) ? "false" : null;
            String got = CardClaimPage.linkFor(session(sx.provider()), realm(attrs), client(cid, page, REDIRECTS),
                    r[1].equals("noid") ? null : EDIPI, "CN=X", "CN=DOD ID CA-72", r[1].equals("noaddr") ? null : ADDR,
                    r[1].equals("nokey") ? null : KEY, ids(ID1));
            t("refused (" + r[0] + "): no link", got == null, true);
            t("refused (" + r[0] + "): nothing stored", sx.calls.get() == 0, true);
        }
        CardClaim.env = k -> null;

        // ---- the cap counts the client address, IPv6 by its /64
        CardClaimTest.Store sc = new CardClaimTest.Store();
        SingleUseObjectProvider soc = sc.provider();
        int got10 = 0;
        for (int i = 0; i < 10; i++) if (link(soc, "10000000" + (10 + i), ADDR, idOf(i)) != null) got10++;
        t("cap: 10 different cards from one address each get a link", got10 == 10, true);
        t("cap: the 11th card from that address gets none", link(soc, "1000000020", ADDR, idOf(10)) == null, true);
        t("cap: another address still gets one", link(soc, "1000000021", "198.51.100.4", idOf(11)) != null, true);
        CardClaimTest.Store s6 = new CardClaimTest.Store();
        SingleUseObjectProvider so6 = s6.provider();
        for (int i = 0; i < 10; i++) link(so6, "20000000" + (10 + i), "2001:db8:1:2::" + (i + 1), idOf(20 + i));
        t("cap: 10 addresses in one /64 share the cap: the 11th gets none", link(so6, "2000000020", "2001:db8:1:2::99", idOf(30)) == null, true);
        t("cap: the next /64 still gets one", link(so6, "2000000021", "2001:db8:1:3::1", idOf(31)) != null, true);

        // ---- the page: the source is the connection's address, never a header the client sent
        CardClaimTest.Store sp = new CardClaimTest.Store();
        SingleUseObjectProvider sop = sp.provider();
        List<String> pages = new ArrayList<>();
        for (int i = 0; i < 11; i++) {
            int n = i;
            quietly(() -> { CardClaimPage.page(context(sop, ADDR, "192.0.2." + (n + 1), pages), "30000000" + (10 + n),
                    "CN=DOE.JOHN.30000000" + (10 + n), "CN=DOD ID CA-72"); return true; });
        }
        t("page: 10 cards from one connection, each with another forged X-Forwarded-For, are offered the page", pages.size() >= 10, true);
        t("page: the 11th is not: a forged X-Forwarded-For does not reset the cap", pages.size() == 10, true);
        List<String> other = new ArrayList<>();
        quietly(() -> { CardClaimPage.page(context(sop, "198.51.100.4", ADDR, other), "3000000099", "CN=X", "CN=DOD ID CA-72"); return true; });
        t("page: a forged X-Forwarded-For naming the capped address does not block another connection", other.size() == 1, true);
        List<String> none = new ArrayList<>();
        CardClaimTest.Store sn = new CardClaimTest.Store();
        quietly(() -> { CardClaimPage.page(context(sn.provider(), null, ADDR, none), "3000000098", "CN=X", "CN=DOD ID CA-72"); return true; });
        t("page: a connection with no address is not offered the page, even with a header", none.isEmpty(), true);
        t("page: and nothing is stored", sn.calls.get() == 0, true);

        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
