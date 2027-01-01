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
        /** Runs once, right after the next remove that takes a claim (notes naming a card number). */
        Runnable onNextClaimRemove = null;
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
                    case "remove": {
                        calls.incrementAndGet();
                        if (!live((String) a[0])) return null;
                        until.remove(a[0]);
                        Map<String, String> r = notes.remove(a[0]);
                        if (r != null && r.containsKey(CardClaim.EDIPI)) { Runnable h = onNextClaimRemove; onNextClaimRemove = null; if (h != null) h.run(); }
                        return r;
                    }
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
    /** A case's check that counts an exception as a failure, so one throwing call doesn't stop the run. */
    static boolean quietly(Supplier<Boolean> check) {
        try { return check.get(); } catch (RuntimeException e) { return false; }
    }
    /** The same for a call that returns notes: an exception reads as no notes. */
    static Map<String, String> quietlyNotes(Supplier<Map<String, String>> call) {
        try { return call.get(); } catch (RuntimeException e) { return null; }
    }

    /** A well-formed claim id for case i: 40 letters and a 3-digit number. */
    static String idOf(int i) { return "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD" + String.format("%03d", i); }
    static Supplier<String> ids(String... xs) { java.util.Iterator<String> it = List.of(xs).iterator(); return it::next; }
    static String edipi(Map<String, String> n) { return n == null ? null : n.get(CardClaim.EDIPI); }

    public static void main(String[] a) {
        CardClaim.env = k -> null;   // the deployment's setting is unset unless a case sets it
        // ---- the switch: on only when the realm says exactly "true"
        t("switch: absent is off", CardClaim.enabled(null), false);
        t("switch: \"false\" is off", CardClaim.enabled("false"), false);
        t("switch: \"yes\" is off (only \"true\" turns it on)", CardClaim.enabled("yes"), false);
        t("switch: \"true\" is on", CardClaim.enabled("true"), true);
        t("switch: \" true \" (spaces) is on", CardClaim.enabled(" true "), true);

        // ---- which clients may receive a claim: an exact id in the realm's list
        t("clients: a listed client is allowed", CardClaim.clientAllowed("app-one, app-two", "app-two"), true);
        t("clients: an unlisted client is refused", CardClaim.clientAllowed("app-one", "app-two"), false);
        t("clients: a prefix of a listed id is refused", CardClaim.clientAllowed("app-two", "app"), false);
        t("clients: no list refuses every client", CardClaim.clientAllowed(null, "app-one"), false);
        t("clients: an empty id is refused", CardClaim.clientAllowed("app-one", ""), false);
        t("clients: an empty entry in the list matches no client", CardClaim.clientAllowed("app-one, ,app-two", ""), false);

        // ---- the request page: https on one of the client's own redirect hosts, nothing else
        Set<String> hosts = Set.of("one.example.test", "two.example.test");
        t("request page: https on a redirect host is used",
                "https://one.example.test/request-access".equals(CardClaim.requestUrl("https://one.example.test/request-access", hosts)), true);
        t("request page: http is refused", CardClaim.requestUrl("http://one.example.test/request-access", hosts) == null, true);
        t("request page: another host is refused", CardClaim.requestUrl("https://evil.example.com/request-access", hosts) == null, true);
        t("request page: user-info that names a redirect host is refused", CardClaim.requestUrl("https://one.example.test@evil.example.com/x", hosts) == null, true);
        t("request page: a javascript: address is refused", CardClaim.requestUrl("javascript:alert(1)", hosts) == null, true);
        t("request page: none set is refused", CardClaim.requestUrl(null, hosts) == null, true);
        t("request page: a host is matched exactly, not as a suffix", CardClaim.requestUrl("https://xone.example.test/r", hosts) == null, true);
        t("request page: a host in capitals is the same host",
                "https://ONE.example.test/request-access".equals(CardClaim.requestUrl("https://ONE.example.test/request-access", hosts)), true);

        // ---- the link the holder follows carries the claim id only
        t("link: added as the first parameter", (CardClaim.PARAM + "=" + ID1).equals(query(CardClaim.link("https://two.example.test/request", ID1))), true);
        t("link: added after an existing parameter",
                ("event=7&" + CardClaim.PARAM + "=" + ID1).equals(query(CardClaim.link("https://two.example.test/request?event=7", ID1))), true);
        t("link: a #fragment is dropped, so the id is sent to the server",
                ("https://two.example.test/request?" + CardClaim.PARAM + "=" + ID1).equals(CardClaim.link("https://two.example.test/request#top", ID1)), true);

        // ---- the id: 43 base64url characters
        t("id: 43 base64url characters is well formed", CardClaim.wellFormed(ID1), true);
        t("id: 42 characters is not", CardClaim.wellFormed(ID1.substring(1)), false);
        t("id: a '+' (not base64url) is not", CardClaim.wellFormed("+" + ID1.substring(1)), false);
        t("id: null is not", CardClaim.wellFormed(null), false);

        // ---- issue and redeem: the number comes back once, to the client the claim was issued for
        Store s = new Store();
        SingleUseObjectProvider so = s.provider();
        String id = CardClaim.issue(so, CARD_A, notes("1234567890", "app-one"), ids(ID1, ID2), "src-a");
        t("issue: returns the new id", ID1.equals(id), true);
        t("issue: the id does not contain the card's number", id != null && !id.contains("1234567890"), true);
        t("issue: the same card again, within the time, gets the same claim",
                ID1.equals(CardClaim.issue(so, CARD_A, notes("1234567890", "app-one"), ids(ID2), "src-a")), true);
        t("issue: another card gets another claim", ID2.equals(CardClaim.issue(so, CARD_B, notes("2222222222", "app-one"), ids(ID2), "src-a")), true);
        t("redeem: another client gets nothing", CardClaim.redeem(so, ID1, "app-two", "r1") == null, true);
        t("redeem: and the claim is still there for the right client", "1234567890".equals(edipi(CardClaim.redeem(so, ID1, "app-one", "r1"))), true);
        t("redeem: a second time gets nothing (single use)", CardClaim.redeem(so, ID1, "app-one", "r1") == null, true);
        t("redeem: the same card presented again at once gets a new claim, not the redeemed one",
                ID3.equals(CardClaim.issue(so, CARD_A, notes("1234567890", "app-one"), ids(ID3), "src-a")), true);
        int before = s.calls.get();
        t("redeem: a malformed id gets nothing", CardClaim.redeem(so, "not-an-id", "app-one", "r1") == null, true);
        t("redeem: and never touches the store", s.calls.get() == before, true);

        // ---- time: a claim lasts CLAIM_SECONDS; a hold keeps it HOLD_SECONDS
        Store s2 = new Store();
        SingleUseObjectProvider so2 = s2.provider();
        CardClaim.issue(so2, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        s2.now = CardClaim.CLAIM_SECONDS;
        t("time: after CLAIM_SECONDS the claim is gone", CardClaim.redeem(so2, ID1, "app-one", "r1") == null, true);
        t("time: and the card may be issued a new claim", ID2.equals(CardClaim.issue(so2, CARD_A, notes("1234567890", "app-one"), ids(ID2), "src-a")), true);

        Store s3 = new Store();
        SingleUseObjectProvider so3 = s3.provider();
        CardClaim.issue(so3, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        t("hold: another client may not hold it", CardClaim.hold(so3, ID1, "app-two", "r1"), false);
        t("hold: the issuing client may", CardClaim.hold(so3, ID1, "app-one", "r1"), true);
        s3.now = CardClaim.CLAIM_SECONDS + 1;
        t("hold: the held card, presented again after CLAIM_SECONDS, gets the same claim",
                ID1.equals(CardClaim.issue(so3, CARD_A, notes("1234567890", "app-one"), ids(ID2), "src-a")), true);
        t("hold: and the held claim still redeems after CLAIM_SECONDS", "1234567890".equals(edipi(CardClaim.redeem(so3, ID1, "app-one", "r1"))), true);
        Store s4 = new Store();
        SingleUseObjectProvider so4 = s4.provider();
        CardClaim.issue(so4, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        CardClaim.hold(so4, ID1, "app-one", "r1");
        s4.now = CardClaim.HOLD_SECONDS;
        t("hold: and is gone after HOLD_SECONDS", CardClaim.redeem(so4, ID1, "app-one", "r1") == null, true);
        t("hold: an unknown claim cannot be held", CardClaim.hold(so4, ID2, "app-one", "r1"), false);

        // ---- a claim belongs to one realm and one client
        Store s5 = new Store();
        SingleUseObjectProvider so5 = s5.provider();
        String forAppOne = CardClaim.issue(so5, CARD_A, notes("1234567890", "app-one"), ids(ID1, ID2, ID3), "src-a");
        String forAppTwo = CardClaim.issue(so5, CARD_A, notes("1234567890", "app-two"), ids(ID2, ID3), "src-a");
        t("issue: the same card for another client gets its own claim", ID1.equals(forAppOne) && ID2.equals(forAppTwo), true);
        t("issue: and each claim redeems for its own client", "1234567890".equals(edipi(CardClaim.redeem(so5, ID2, "app-two", "r1")))
                && "1234567890".equals(edipi(CardClaim.redeem(so5, ID1, "app-one", "r1"))), true);
        Store s6 = new Store();
        SingleUseObjectProvider so6 = s6.provider();
        CardClaim.issue(so6, CARD_A, notes("1234567890", "app-one", "r1"), ids(ID1), "src-a");
        t("redeem: the same client id in another realm gets nothing", CardClaim.redeem(so6, ID1, "app-one", "r2") == null, true);
        t("hold: the same client id in another realm may not hold it", CardClaim.hold(so6, ID1, "app-one", "r2"), false);
        t("redeem: and the claim is still there in its own realm", "1234567890".equals(edipi(CardClaim.redeem(so6, ID1, "app-one", "r1"))), true);
        t("issue: notes without a realm are refused", CardClaim.issue(so6, CARD_B, Map.of(CardClaim.EDIPI, "2222222222", CardClaim.CLIENT, "app-one"), ids(ID2), "src-a") == null, true);
        t("issue: notes without a client are refused", CardClaim.issue(so6, CARD_B, Map.of(CardClaim.EDIPI, "2222222222", CardClaim.REALM, "r1"), ids(ID2), "src-a") == null, true);
        Store s8 = new Store();
        SingleUseObjectProvider so8 = s8.provider();
        String inR1 = CardClaim.issue(so8, CARD_A, notes("1234567890", "app-one", "r1"), ids(ID1, ID2), "src-a");
        String inR2 = CardClaim.issue(so8, CARD_A, notes("1234567890", "app-one", "r2"), ids(ID2), "src-a");
        t("issue: the same card and client id in another realm gets its own claim", ID1.equals(inR1) && ID2.equals(inR2), true);

        // ---- a hold and a redeem at the same moment: the claim is redeemed once, never brought back
        Store s7 = new Store();
        SingleUseObjectProvider so7 = s7.provider();
        CardClaim.issue(so7, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        AtomicInteger redeemed = new AtomicInteger();
        s7.onNextGet = () -> { if (CardClaim.redeem(so7, ID1, "app-one", "r1") != null) redeemed.incrementAndGet(); };
        CardClaim.hold(so7, ID1, "app-one", "r1");
        if (CardClaim.redeem(so7, ID1, "app-one", "r1") != null) redeemed.incrementAndGet();
        if (CardClaim.redeem(so7, ID1, "app-one", "r1") != null) redeemed.incrementAndGet();
        t("race: a redeem in the middle of a hold, then two more: redeemed exactly once", redeemed.get() == 1, true);

        // ---- one claim per card even when two presentations meet (re-read under the lock; redeem keeps a newer index)
        Store s9 = new Store();
        SingleUseObjectProvider so9 = s9.provider();
        String[] nested = new String[1];
        s9.onNextGet = () -> nested[0] = CardClaim.issue(so9, CARD_A, notes("1234567890", "app-one"), ids(ID2), "src-a");
        String outer = CardClaim.issue(so9, CARD_A, notes("1234567890", "app-one"), ids(ID3), "src-a");
        t("race: an issue that lands inside another's first read: both get the same claim", ID2.equals(nested[0]) && ID2.equals(outer), true);
        t("race: and no second claim was made", CardClaim.redeem(so9, ID3, "app-one", "r1") == null, true);
        Store s10 = new Store();
        SingleUseObjectProvider so10 = s10.provider();
        CardClaim.issue(so10, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        s10.onNextClaimRemove = () -> CardClaim.issue(so10, CARD_A, notes("1234567890", "app-one"), ids(ID2), "src-a");
        CardClaim.redeem(so10, ID1, "app-one", "r1");
        t("race: an issue that lands inside a redeem keeps its claim as the card's",
                ID2.equals(CardClaim.issue(so10, CARD_A, notes("1234567890", "app-one"), ids(ID3), "src-a")), true);

        // ---- at most CLAIMS_PER_SOURCE_PER_HOUR new claims from one source in an hour
        Store s11 = new Store();
        SingleUseObjectProvider so11 = s11.provider();
        int issued = 0;
        for (int i = 0; i < 10; i++) if (CardClaim.issue(so11, "k-card-" + i, notes("10000000" + (10 + i), "app-one"), ids(idOf(i)), "src-a") != null) issued++;
        t("cap: 10 different cards from one source in an hour each get a claim", issued == 10, true);
        t("cap: the 11th from that source is refused", CardClaim.issue(so11, "k-card-10", notes("1000000020", "app-one"), ids(idOf(10)), "src-a") == null, true);
        t("cap: a card that already holds a claim gets it again, cap or not",
                idOf(0).equals(CardClaim.issue(so11, "k-card-0", notes("1000000010", "app-one"), ids(idOf(11)), "src-a")), true);
        t("cap: another source is not held back", idOf(12).equals(CardClaim.issue(so11, "k-card-10", notes("1000000020", "app-one"), ids(idOf(12)), "src-b")), true);
        s11.now = 3600;
        t("cap: an hour later the first source may again", idOf(13).equals(CardClaim.issue(so11, "k-card-11", notes("1000000021", "app-one"), ids(idOf(13)), "src-a")), true);
        Store s11b = new Store();
        SingleUseObjectProvider so11b = s11b.provider();
        for (int i = 0; i < 10; i++) CardClaim.issue(so11b, "k-card-" + i, notes("10000000" + (10 + i), "app-one"), ids(idOf(40 + i)), "src-a");
        s11b.now = 3599;
        t("cap: at 3599 s the 11th from that source is still refused (the window is not shorter)",
                CardClaim.issue(so11b, "k-card-10", notes("1000000020", "app-one"), ids(idOf(50)), "src-a") == null, true);
        CardClaim.env = k -> CardClaim.ALLOWED_ENV.equals(k) ? "false" : null;
        Store s11c = new Store();
        SingleUseObjectProvider so11c = s11c.provider();
        t("deployment: an issue where the deployment says \"false\" is refused",
                quietly(() -> CardClaim.issue(so11c, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a") == null), true);
        t("deployment: and the store is never touched", s11c.calls.get() == 0, true);
        CardClaim.env = k -> null;
        Store s12 = new Store();
        SingleUseObjectProvider so12 = s12.provider();
        t("cap: no source is refused (fail closed)", CardClaim.issue(so12, CARD_A, notes("1234567890", "app-one"), ids(ID1), " ") == null, true);
        t("cap: and nothing is stored", s12.calls.get() == 0, true);

        // ---- a caller that names no realm or no client is refused without touching the store
        Store s13 = new Store();
        SingleUseObjectProvider so13 = s13.provider();
        CardClaim.issue(so13, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        int c13 = s13.calls.get();
        t("refused: redeem with no realm", quietly(() -> CardClaim.redeem(so13, ID1, "app-one", null) == null), true);
        t("refused: redeem with a blank realm", quietly(() -> CardClaim.redeem(so13, ID1, "app-one", " ") == null), true);
        t("refused: redeem with a blank client", quietly(() -> CardClaim.redeem(so13, ID1, " ", "r1") == null), true);
        t("refused: hold with no realm", quietly(() -> !CardClaim.hold(so13, ID1, "app-one", null)), true);
        t("refused: hold with a blank client", quietly(() -> !CardClaim.hold(so13, ID1, "", "r1")), true);
        t("refused: none of these touched the store", s13.calls.get() == c13, true);

        // ---- the lifetimes themselves: 30 minutes, and 7 days once held
        Store s15 = new Store();
        SingleUseObjectProvider so15 = s15.provider();
        CardClaim.issue(so15, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        s15.now = 1799;
        t("lifetime: redeemable at 1799 s", "1234567890".equals(edipi(CardClaim.redeem(so15, ID1, "app-one", "r1"))), true);
        Store s16 = new Store();
        SingleUseObjectProvider so16 = s16.provider();
        CardClaim.issue(so16, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        s16.now = 1800;
        t("lifetime: gone at 1800 s", CardClaim.redeem(so16, ID1, "app-one", "r1") == null, true);
        Store s17 = new Store();
        SingleUseObjectProvider so17 = s17.provider();
        CardClaim.issue(so17, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        CardClaim.hold(so17, ID1, "app-one", "r1");
        s17.now = 604799;
        t("lifetime: a held claim is redeemable at 604799 s (7 days less a second)", "1234567890".equals(edipi(CardClaim.redeem(so17, ID1, "app-one", "r1"))), true);
        Store s18 = new Store();
        SingleUseObjectProvider so18 = s18.provider();
        CardClaim.issue(so18, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        CardClaim.hold(so18, ID1, "app-one", "r1");
        s18.now = 604800;
        t("lifetime: and gone at 604800 s (7 days)", CardClaim.redeem(so18, ID1, "app-one", "r1") == null, true);

        // ---- the card's number is only ever a claim's note, never a key
        Store s19 = new Store();
        SingleUseObjectProvider so19 = s19.provider();
        CardClaim.issue(so19, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        CardClaim.hold(so19, ID1, "app-one", "r1");
        t("number: no store key contains the card's number", s19.notes.keySet().stream().noneMatch(k -> k.contains("1234567890")), true);

        // ---- a create's cardClaim (stig-accounts' input rule): only with signIn cac, never with edipi, a well-formed id
        java.util.List<String> cac = java.util.List.of("cac");
        t("cardClaim: absent is no refusal", AccountsPolicy.cardClaimRefusal(null, null, cac) == null, true);
        t("cardClaim: a well-formed id with signIn cac goes on", AccountsPolicy.cardClaimRefusal(ID1, null, cac) == null, true);
        t("cardClaim: together with edipi is refused", AccountsPolicy.cardClaimRefusal(ID1, "1234567890", cac) != null, true);
        t("cardClaim: together with an empty edipi is refused", AccountsPolicy.cardClaimRefusal(ID1, "", cac) != null, true);
        String both = AccountsPolicy.cardClaimRefusal(ID1, "1234567890", cac);
        t("cardClaim: that refusal names both fields", both != null && both.contains("cardClaim") && both.contains("edipi"), true);
        t("cardClaim: that refusal never echoes the number or the id", both != null && (both.contains("1234567890") || both.contains(ID1)), false);
        t("cardClaim: a number in place of a string is refused", AccountsPolicy.cardClaimRefusal(42, null, cac) != null, true);
        t("cardClaim: with signIn password is refused", AccountsPolicy.cardClaimRefusal(ID1, null, java.util.List.of("password")) != null, true);
        t("cardClaim: with signIn entra is refused", AccountsPolicy.cardClaimRefusal(ID1, null, java.util.List.of("entra")) != null, true);
        t("cardClaim: with [entra, cac] is refused", AccountsPolicy.cardClaimRefusal(ID1, null, java.util.List.of("entra", "cac")) != null, true);
        t("cardClaim: with [cac, password] is refused", AccountsPolicy.cardClaimRefusal(ID1, null, java.util.List.of("cac", "password")) != null, true);
        t("cardClaim: with no sign-in methods is refused", AccountsPolicy.cardClaimRefusal(ID1, null, null) != null, true);
        t("cardClaim: a short id is refused", AccountsPolicy.cardClaimRefusal("AAAA", null, cac) != null, true);
        t("cardClaim: an id with a space in it is refused", AccountsPolicy.cardClaimRefusal(ID1.substring(1) + " ", null, cac) != null, true);
        t("cardClaim: a blank id is refused", AccountsPolicy.cardClaimRefusal("  ", null, cac) != null, true);

        // ---- redeeming and holding through a redeemer: the sign-in client names the clients whose callers act for it
        t("redeemers: a listed caller client is allowed", CardClaim.redeemerAllowed("app-one-admin, app-one-onboard", "app-one-onboard"), true);
        t("redeemers: an unlisted caller client is refused", CardClaim.redeemerAllowed("app-one-admin", "app-two-admin"), false);
        t("redeemers: no attribute refuses every caller", CardClaim.redeemerAllowed(null, "app-one-admin"), false);
        t("redeemers: an empty attribute refuses every caller", CardClaim.redeemerAllowed("", "app-one-admin"), false);
        t("redeemers: a prefix of a listed id is refused", CardClaim.redeemerAllowed("app-one-admin", "app-one"), false);
        t("redeemers: a blank caller is refused", CardClaim.redeemerAllowed("app-one-admin, ,x", " "), false);
        java.util.function.Function<String, String> redeemersOf = c -> "app-one".equals(c) ? "app-one-admin" : null;
        Store s20 = new Store();
        SingleUseObjectProvider so20 = s20.provider();
        CardClaim.issue(so20, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        t("redeemFor: the sign-in client's redeemer gets the card's number",
                "1234567890".equals(edipi(quietlyNotes(() -> CardClaim.redeemFor(so20, ID1, "app-one-admin", "r1", "true", redeemersOf)))), true);
        t("redeemFor: once only: a second redeem gets nothing",
                quietlyNotes(() -> CardClaim.redeemFor(so20, ID1, "app-one-admin", "r1", "true", redeemersOf)) == null, true);
        t("redeemFor: and the claim is gone for its own client too", CardClaim.redeem(so20, ID1, "app-one", "r1") == null, true);
        String[][] refusedCases = {
                {"a caller that is not a redeemer", "app-two-admin", "r1", "true"},
                {"the sign-in client itself, not listed as a redeemer", "app-one", "r1", "true"},
                {"another realm", "app-one-admin", "r2", "true"},
                {"claims switched off in the realm", "app-one-admin", "r1", "false"},
                {"no switch in the realm", "app-one-admin", "r1", null}};
        for (String[] c : refusedCases) {
            Store sr = new Store();
            SingleUseObjectProvider sor = sr.provider();
            CardClaim.issue(sor, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
            t("redeemFor: refused for " + c[0], quietlyNotes(() -> CardClaim.redeemFor(sor, ID1, c[1], c[2], c[3], redeemersOf)) == null, true);
            t("holdFor: refused for " + c[0], quietly(() -> !CardClaim.holdFor(sor, ID1, c[1], c[2], c[3], redeemersOf)), true);
            t("  ... and the claim is still there for its redeemer",
                    "1234567890".equals(edipi(quietlyNotes(() -> CardClaim.redeemFor(sor, ID1, "app-one-admin", "r1", "true", redeemersOf)))), true);
        }
        Store s21 = new Store();
        SingleUseObjectProvider so21 = s21.provider();
        CardClaim.issue(so21, CARD_A, notes("1234567890", "app-gone"), ids(ID1), "src-a");
        t("redeemFor: a claim whose sign-in client no longer exists is refused",
                quietlyNotes(() -> CardClaim.redeemFor(so21, ID1, "app-one-admin", "r1", "true", c -> null)) == null, true);
        t("redeemFor: an unknown id is refused", quietlyNotes(() -> CardClaim.redeemFor(so21, ID2, "app-one-admin", "r1", "true", redeemersOf)) == null, true);
        t("redeemFor: a malformed id is refused", quietlyNotes(() -> CardClaim.redeemFor(so21, "AAAA", "app-one-admin", "r1", "true", redeemersOf)) == null, true);
        Store s22 = new Store();
        SingleUseObjectProvider so22 = s22.provider();
        CardClaim.issue(so22, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");   // issued while claims are allowed
        CardClaim.env = k -> CardClaim.ALLOWED_ENV.equals(k) ? "false" : null;
        t("redeemFor: refused where the deployment says \"false\"", quietlyNotes(() -> CardClaim.redeemFor(so22, ID1, "app-one-admin", "r1", "true", redeemersOf)) == null, true);
        t("holdFor: refused where the deployment says \"false\"", quietly(() -> !CardClaim.holdFor(so22, ID1, "app-one-admin", "r1", "true", redeemersOf)), true);
        CardClaim.env = k -> null;
        t("  ... and the claim is still there once the deployment allows claims",
                "1234567890".equals(edipi(quietlyNotes(() -> CardClaim.redeemFor(so22, ID1, "app-one-admin", "r1", "true", redeemersOf)))), true);
        Store s23 = new Store();
        SingleUseObjectProvider so23 = s23.provider();
        CardClaim.issue(so23, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        t("holdFor: the redeemer may hold the claim", quietly(() -> CardClaim.holdFor(so23, ID1, "app-one-admin", "r1", "true", redeemersOf)), true);
        s23.now = 1800;
        t("holdFor: and it is still redeemable at 1800 s",
                "1234567890".equals(edipi(quietlyNotes(() -> CardClaim.redeemFor(so23, ID1, "app-one-admin", "r1", "true", redeemersOf)))), true);
        Store s24 = new Store();
        SingleUseObjectProvider so24 = s24.provider();
        CardClaim.issue(so24, CARD_A, notes("1234567890", "app-one"), ids(ID1), "src-a");
        CardClaim.holdFor(so24, ID1, "app-two-admin", "r1", "true", redeemersOf);
        s24.now = 1800;
        t("holdFor: a refused hold does not extend the claim (gone at 1800 s)", CardClaim.redeem(so24, ID1, "app-one", "r1") == null, true);
        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }

    static String query(String url) {
        if (url == null) return null;
        int q = url.indexOf('?');
        return q < 0 ? "" : url.substring(q + 1);
    }
}
