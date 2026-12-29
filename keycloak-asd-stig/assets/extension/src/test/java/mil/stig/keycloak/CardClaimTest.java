package mil.stig.keycloak;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import org.keycloak.models.SingleUseObjectProvider;

/** The card claim: issued once per card, redeemed once by the client it was issued for, held while a request waits,
 *  gone when its time runs out; and the switch, client list and request page that decide where the holder is sent.
 *  The store is an in-memory fake of Keycloak's SingleUseObjectProvider with a clock. Run by build.sh. */
public final class CardClaimTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean got, boolean want) { run++; boolean ok = got == want; if (!ok) failed++; System.out.printf("%s  %-78s%n", ok ? "PASS" : "FAIL", n); }

    /** SingleUseObjectProvider's contract (put keeps at least the lifespan; remove succeeds once; putIfAbsent only if
     *  absent), with time moved by hand. calls counts every store operation. */
    static final class Store {
        long now = 0;
        final AtomicInteger calls = new AtomicInteger();
        /** Runs once, inside the next get: lets a test put a second caller in the middle of the first one. */
        Runnable onNextGet = null;
        final Map<String, Map<String, String>> notes = new HashMap<>();
        final Map<String, Long> until = new HashMap<>();
        boolean live(String k) { Long u = until.get(k); if (u != null && u <= now) { notes.remove(k); until.remove(k); } return until.containsKey(k); }
        @SuppressWarnings("unchecked")
        SingleUseObjectProvider provider() {
            return (SingleUseObjectProvider) Proxy.newProxyInstance(SingleUseObjectProvider.class.getClassLoader(),
                    new Class<?>[]{SingleUseObjectProvider.class}, (p, m, a) -> {
                switch (m.getName()) {
                    case "put": calls.incrementAndGet(); notes.put((String) a[0], new HashMap<>((Map<String, String>) a[2])); until.put((String) a[0], now + (Long) a[1]); return null;
                    case "putIfAbsent": calls.incrementAndGet(); if (live((String) a[0])) return false; notes.put((String) a[0], new HashMap<>()); until.put((String) a[0], now + (Long) a[1]); return true;
                    case "get": {
                        calls.incrementAndGet();
                        Map<String, String> r = live((String) a[0]) ? new HashMap<>(notes.get(a[0])) : null;
                        Runnable h = onNextGet; onNextGet = null; if (h != null) h.run();
                        return r;
                    }
                    case "contains": calls.incrementAndGet(); return live((String) a[0]);
                    case "remove": calls.incrementAndGet(); if (!live((String) a[0])) return null; until.remove(a[0]); return notes.remove(a[0]);
                    case "replace": calls.incrementAndGet(); if (!live((String) a[0])) return false; notes.put((String) a[0], new HashMap<>((Map<String, String>) a[1])); return true;
                    case "close": return null;
                    case "hashCode": return System.identityHashCode(p);
                    case "equals": return p == a[0];
                    case "toString": return "Store";
                    default: throw new UnsupportedOperationException(m.getName());
                }
            });
        }
    }

    static final String CARD_A = "k-card-a", CARD_B = "k-card-b";
    static final String ID1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1", ID2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB2";
    static final String ID3 = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC3";

    static Map<String, String> notes(String edipi, String client) { return notes(edipi, client, "r1"); }
    static Map<String, String> notes(String edipi, String client, String realm) {
        return Map.of(CardClaim.EDIPI, edipi, CardClaim.CLIENT, client, CardClaim.REALM, realm, CardClaim.SUBJECT, "s-digest", CardClaim.ISSUER, "CN=DOD ID CA-72");
    }
    static Supplier<String> ids(String... xs) { java.util.Iterator<String> it = List.of(xs).iterator(); return it::next; }
    static String edipi(Map<String, String> n) { return n == null ? null : n.get(CardClaim.EDIPI); }

    public static void main(String[] a) {
        // ---- the switch: on only when the realm says exactly "true"
        t("switch: absent is off", CardClaim.enabled(null), false);
        t("switch: \"false\" is off", CardClaim.enabled("false"), false);
        t("switch: \"yes\" is off (only \"true\" turns it on)", CardClaim.enabled("yes"), false);
        t("switch: \"true\" is on", CardClaim.enabled("true"), true);
        t("switch: \" true \" (spaces) is on", CardClaim.enabled(" true "), true);

        // ---- which clients may receive a claim: an exact id in the realm's list
        t("clients: a listed client is allowed", CardClaim.clientAllowed("logc2-fielding, cyroid-devtest", "cyroid-devtest"), true);
        t("clients: an unlisted client is refused", CardClaim.clientAllowed("logc2-fielding", "cyroid-devtest"), false);
        t("clients: a prefix of a listed id is refused", CardClaim.clientAllowed("cyroid-devtest", "cyroid"), false);
        t("clients: no list refuses every client", CardClaim.clientAllowed(null, "logc2-fielding"), false);
        t("clients: an empty id is refused", CardClaim.clientAllowed("logc2-fielding", ""), false);
        t("clients: an empty entry in the list matches no client", CardClaim.clientAllowed("logc2-fielding, ,cyroid-devtest", ""), false);

        // ---- the request page: https on one of the client's own redirect hosts, nothing else
        Set<String> hosts = Set.of("factory.example.mil", "pg.example.mil");
        t("request page: https on a redirect host is used",
                "https://factory.example.mil/request-access".equals(CardClaim.requestUrl("https://factory.example.mil/request-access", hosts)), true);
        t("request page: http is refused", CardClaim.requestUrl("http://factory.example.mil/request-access", hosts) == null, true);
        t("request page: another host is refused", CardClaim.requestUrl("https://evil.example.com/request-access", hosts) == null, true);
        t("request page: user-info that names a redirect host is refused", CardClaim.requestUrl("https://factory.example.mil@evil.example.com/x", hosts) == null, true);
        t("request page: a javascript: address is refused", CardClaim.requestUrl("javascript:alert(1)", hosts) == null, true);
        t("request page: none set is refused", CardClaim.requestUrl(null, hosts) == null, true);
        t("request page: a host is matched exactly, not as a suffix", CardClaim.requestUrl("https://xfactory.example.mil/r", hosts) == null, true);
        t("request page: a host in capitals is the same host",
                "https://FACTORY.example.mil/request-access".equals(CardClaim.requestUrl("https://FACTORY.example.mil/request-access", hosts)), true);

        // ---- the link the holder follows carries the claim id only
        t("link: added as the first parameter", (CardClaim.PARAM + "=" + ID1).equals(query(CardClaim.link("https://pg.example.mil/request", ID1))), true);
        t("link: added after an existing parameter",
                ("event=7&" + CardClaim.PARAM + "=" + ID1).equals(query(CardClaim.link("https://pg.example.mil/request?event=7", ID1))), true);
        t("link: a #fragment is dropped, so the id is sent to the server",
                ("https://pg.example.mil/request?" + CardClaim.PARAM + "=" + ID1).equals(CardClaim.link("https://pg.example.mil/request#top", ID1)), true);

        // ---- the id: 43 base64url characters
        t("id: 43 base64url characters is well formed", CardClaim.wellFormed(ID1), true);
        t("id: 42 characters is not", CardClaim.wellFormed(ID1.substring(1)), false);
        t("id: a '+' (not base64url) is not", CardClaim.wellFormed("+" + ID1.substring(1)), false);
        t("id: null is not", CardClaim.wellFormed(null), false);

        // ---- issue and redeem: the number comes back once, to the client the claim was issued for
        Store s = new Store();
        SingleUseObjectProvider so = s.provider();
        String id = CardClaim.issue(so, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID1, ID2));
        t("issue: returns the new id", ID1.equals(id), true);
        t("issue: the id does not contain the card's number", id != null && !id.contains("1234567890"), true);
        t("issue: the same card again, within the time, gets the same claim",
                ID1.equals(CardClaim.issue(so, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID2))), true);
        t("issue: another card gets another claim", ID2.equals(CardClaim.issue(so, CARD_B, notes("2222222222", "logc2-fielding"), ids(ID2))), true);
        t("redeem: another client gets nothing", CardClaim.redeem(so, ID1, "cyroid-devtest", "r1") == null, true);
        t("redeem: and the claim is still there for the right client", "1234567890".equals(edipi(CardClaim.redeem(so, ID1, "logc2-fielding", "r1"))), true);
        t("redeem: a second time gets nothing (single use)", CardClaim.redeem(so, ID1, "logc2-fielding", "r1") == null, true);
        t("redeem: the same card presented again at once gets a new claim, not the redeemed one",
                ID3.equals(CardClaim.issue(so, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID3))), true);
        int before = s.calls.get();
        t("redeem: a malformed id gets nothing", CardClaim.redeem(so, "not-an-id", "logc2-fielding", "r1") == null, true);
        t("redeem: and never touches the store", s.calls.get() == before, true);

        // ---- time: a claim lasts CLAIM_SECONDS; a hold keeps it HOLD_SECONDS
        Store s2 = new Store();
        SingleUseObjectProvider so2 = s2.provider();
        CardClaim.issue(so2, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID1));
        s2.now = CardClaim.CLAIM_SECONDS;
        t("time: after CLAIM_SECONDS the claim is gone", CardClaim.redeem(so2, ID1, "logc2-fielding", "r1") == null, true);
        t("time: and the card may be issued a new claim", ID2.equals(CardClaim.issue(so2, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID2))), true);

        Store s3 = new Store();
        SingleUseObjectProvider so3 = s3.provider();
        CardClaim.issue(so3, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID1));
        t("hold: another client may not hold it", CardClaim.hold(so3, ID1, "cyroid-devtest", "r1"), false);
        t("hold: the issuing client may", CardClaim.hold(so3, ID1, "logc2-fielding", "r1"), true);
        s3.now = CardClaim.CLAIM_SECONDS + 1;
        t("hold: the held card, presented again after CLAIM_SECONDS, gets the same claim",
                ID1.equals(CardClaim.issue(so3, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID2))), true);
        t("hold: and the held claim still redeems after CLAIM_SECONDS", "1234567890".equals(edipi(CardClaim.redeem(so3, ID1, "logc2-fielding", "r1"))), true);
        Store s4 = new Store();
        SingleUseObjectProvider so4 = s4.provider();
        CardClaim.issue(so4, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID1));
        CardClaim.hold(so4, ID1, "logc2-fielding", "r1");
        s4.now = CardClaim.HOLD_SECONDS;
        t("hold: and is gone after HOLD_SECONDS", CardClaim.redeem(so4, ID1, "logc2-fielding", "r1") == null, true);
        t("hold: an unknown claim cannot be held", CardClaim.hold(so4, ID2, "logc2-fielding", "r1"), false);

        // ---- a claim belongs to one realm and one client
        Store s5 = new Store();
        SingleUseObjectProvider so5 = s5.provider();
        String forLogc2 = CardClaim.issue(so5, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID1, ID2, ID3));
        String forPg = CardClaim.issue(so5, CARD_A, notes("1234567890", "cyroid-devtest"), ids(ID2, ID3));
        t("issue: the same card for another client gets its own claim", ID1.equals(forLogc2) && ID2.equals(forPg), true);
        t("issue: and each claim redeems for its own client", "1234567890".equals(edipi(CardClaim.redeem(so5, ID2, "cyroid-devtest", "r1")))
                && "1234567890".equals(edipi(CardClaim.redeem(so5, ID1, "logc2-fielding", "r1"))), true);
        Store s6 = new Store();
        SingleUseObjectProvider so6 = s6.provider();
        CardClaim.issue(so6, CARD_A, notes("1234567890", "logc2-fielding", "r1"), ids(ID1));
        t("redeem: the same client id in another realm gets nothing", CardClaim.redeem(so6, ID1, "logc2-fielding", "r2") == null, true);
        t("hold: the same client id in another realm may not hold it", CardClaim.hold(so6, ID1, "logc2-fielding", "r2"), false);
        t("redeem: and the claim is still there in its own realm", "1234567890".equals(edipi(CardClaim.redeem(so6, ID1, "logc2-fielding", "r1"))), true);
        t("issue: notes without a realm are refused", CardClaim.issue(so6, CARD_B, Map.of(CardClaim.EDIPI, "2222222222", CardClaim.CLIENT, "logc2-fielding"), ids(ID2)) == null, true);
        t("issue: notes without a client are refused", CardClaim.issue(so6, CARD_B, Map.of(CardClaim.EDIPI, "2222222222", CardClaim.REALM, "r1"), ids(ID2)) == null, true);
        Store s8 = new Store();
        SingleUseObjectProvider so8 = s8.provider();
        String inR1 = CardClaim.issue(so8, CARD_A, notes("1234567890", "logc2-fielding", "r1"), ids(ID1, ID2));
        String inR2 = CardClaim.issue(so8, CARD_A, notes("1234567890", "logc2-fielding", "r2"), ids(ID2));
        t("issue: the same card and client id in another realm gets its own claim", ID1.equals(inR1) && ID2.equals(inR2), true);

        // ---- a hold and a redeem at the same moment: the claim is redeemed once, never brought back
        Store s7 = new Store();
        SingleUseObjectProvider so7 = s7.provider();
        CardClaim.issue(so7, CARD_A, notes("1234567890", "logc2-fielding"), ids(ID1));
        AtomicInteger redeemed = new AtomicInteger();
        s7.onNextGet = () -> { if (CardClaim.redeem(so7, ID1, "logc2-fielding", "r1") != null) redeemed.incrementAndGet(); };
        CardClaim.hold(so7, ID1, "logc2-fielding", "r1");
        if (CardClaim.redeem(so7, ID1, "logc2-fielding", "r1") != null) redeemed.incrementAndGet();
        if (CardClaim.redeem(so7, ID1, "logc2-fielding", "r1") != null) redeemed.incrementAndGet();
        t("race: a redeem in the middle of a hold, then two more: redeemed exactly once", redeemed.get() == 1, true);

        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }

    static String query(String url) {
        if (url == null) return null;
        int q = url.indexOf('?');
        return q < 0 ? "" : url.substring(q + 1);
    }
}
