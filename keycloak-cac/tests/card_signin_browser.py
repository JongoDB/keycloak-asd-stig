#!/usr/bin/env python3
"""The card sign-in page (stig-card-signin.ftl) in a REAL browser (Chromium via Playwright), against a throwaway
keycloak-cac container in lab mode with STIG_CARD_PORT=8444 (a TCP pass-through to 8443 here, as the host's port
mapping). Run by card-signin-browser.sh inside the container's network namespace.

The browser presents no certificate on the main port (8443), so the X.509 step shows the card sign-in page; on the card
port it holds the mock PKI's doe.john card (Playwright's client_certificates).

  [layout]   at 1440 and 360 px: the labels are exactly "Sign in with CAC/PIV" and the provider's display name
             ("Microsoft Entra ID (Example Org)"); an "or" divider between the card button and the provider buttons; at least
             16 px between the card button, the provider button and "Use another sign-in method", which is a link-styled
             (secondary) button; no horizontal scroll. Screenshots when SHOTS is set.
  [card]     "Sign in with CAC/PIV" with the card port answering at once: signed in, the blocked message never shown.
  [slowpick] the probe held for 14 s - the time a person spends in the browser's certificate picker and PIN prompt:
             the blocked message is NEVER shown; after 10 s a "still waiting" note is; then signed in.
  [refused]  the card port refuses the connection (a real network error): the blocked message appears, the button is
             back, "Use another sign-in method" has the focus.
  [hang]     the card port accepts and never answers: no blocked message (a hang looks exactly like an open picker),
             the "still waiting" note after 10 s, "Use another sign-in method" still works.
  [claim]    a card no account uses (the mock PKI's unmapped card), signing in to a test client whose claims the
             operator's client may redeem: the "No account uses this card" page links to the client's request page
             with a claim; a create with that claim (stig-accounts, signIn cac, no card number) binds the card, and the
             card then signs in; the same claim a second time is a 410.
"""
import argparse, json, os, re, socket, ssl, sys, threading, time, urllib.parse, http.client

ap = argparse.ArgumentParser()
ap.add_argument("--cacert", required=True); ap.add_argument("--certs", required=True); ap.add_argument("--skill-scripts", required=True)
ap.add_argument("--shots", default=os.environ.get("SHOTS") or None); ap.add_argument("--tag", default="")
a = ap.parse_args()
sys.path.insert(0, a.skill_scripts); import e2e_check as E                        # noqa: E402
from playwright.sync_api import sync_playwright                                     # noqa: E402

REALM, PORT, CARD_PORT, HOST = "dod-cac", 8443, 8444, "localhost"
BASE = "https://%s:%d" % (HOST, PORT); ACCT = "%s/realms/%s/account/" % (BASE, REALM)
CARD_LABEL, IDP_LABEL = "Sign in with CAC/PIV", "Microsoft Entra ID (Example Org)"
CTX = ssl.create_default_context(cafile=a.cacert)
res = []
def check(n, ok, d=""): res.append(bool(ok)); print("%s  %-100s %s" % ("PASS" if ok else "FAIL", n, d), flush=True)
def cut_filtered(text, n):
    """text for a printout: each line naming a credential withheld, then cut to n characters. Cut first, a line's
    credential word could go and the value before it stay (a sign-in URL can carry a code)."""
    return "\n".join("(withheld: names a credential)" if re.search(r"(?i)token|secret|password|key=", l) else l
                     for l in str(text).split("\n"))[:n]

# ---- the card port: on / refuse / hang
MODE = {"m": "on"}; HUNG = []
def _pipe(x, y):
    try:
        while True:
            d = x.recv(65536)
            if not d:
                break
            y.sendall(d)
    except OSError:
        pass
    finally:
        for s_ in (x, y):
            try:
                s_.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
def _forward():
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", CARD_PORT)); ls.listen(64)
    while True:
        c, _ = ls.accept()
        if MODE["m"] == "refuse":
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00"); c.close(); continue   # RST
        if MODE["m"] == "hang":
            HUNG.append(c); continue
        up = socket.create_connection(("127.0.0.1", PORT))
        threading.Thread(target=_pipe, args=(c, up), daemon=True).start(); threading.Thread(target=_pipe, args=(up, c), daemon=True).start()
threading.Thread(target=_forward, daemon=True).start()

# ---- the admin API: one identity provider, as an organisation's Entra tenant is configured
def raw(method, path, body=None, headers=None):
    con = http.client.HTTPSConnection(HOST, PORT, context=CTX, timeout=60)
    con.request(method, path, body=body, headers=headers or {}); r = con.getresponse(); t = r.read().decode("utf-8", "replace"); con.close()
    return r.status, t
st, t = raw("POST", "/realms/master/protocol/openid-connect/token", urllib.parse.urlencode({
    "grant_type": "client_credentials", "client_id": "stig-automation", "client_secret": os.environ["AUTOMATION_SECRET"]}).encode(),
    {"Content-Type": "application/x-www-form-urlencoded"})
TOKEN = json.loads(t)["access_token"]
st, t = raw("POST", "/admin/realms/%s/identity-provider/instances" % REALM, json.dumps({
    "alias": "entra", "providerId": "oidc", "displayName": IDP_LABEL, "enabled": True, "hideOnLogin": False,
    "config": {"authorizationUrl": "https://login.example.invalid/tenant/oauth2/v2.0/authorize",
               "tokenUrl": "https://login.example.invalid/tenant/oauth2/v2.0/token", "clientId": "lab-entra",
               "clientSecret": "lab-entra-secret-not-used-0123456789", "clientAuthMethod": "client_secret_post",
               "defaultScope": "openid profile email", "syncMode": "IMPORT"}}).encode(),
    {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
check("setup: an identity provider \"%s\" (alias entra)" % IDP_LABEL, st in (201, 409), "HTTP %s %s" % (st, cut_filtered(t, 120)))

fl = E.Flow(argparse.Namespace(url=BASE, realm=REALM, client="account-console", redirect=ACCT, admin_url=None, client_secret=None, cacert=a.cacert))

def open_card_page(br, width, with_card):
    certs = [{"origin": "https://%s:%d" % (HOST, CARD_PORT), "certPath": a.certs + "/doe.john.crt",
              "keyPath": a.certs + "/doe.john.key"}] if with_card else []
    ctx = br.new_context(ignore_https_errors=True, viewport={"width": width, "height": 900}, client_certificates=certs)
    page = ctx.new_page(); url, _ = fl.auth_url(); page.goto(url)
    if page.query_selector("#dod-banner-ack"):                  # the DoD Notice and Consent banner
        page.click("#dod-banner-ack")
    page.wait_for_selector("#stig-card-signin", timeout=20000)
    return ctx, page

def box(page, sel):
    b = page.locator(sel).first.bounding_box()
    return b or {"x": 0, "y": 0, "width": 0, "height": 0}

def signed_in(page, timeout=40000):
    """After the card form: the banner, the X.509 confirmation and the terms (if shown) are accepted; True once the
    account console is reached - the card sign-in completed."""
    end = time.time() + timeout / 1000.0
    while time.time() < end:
        if page.url.startswith(ACCT):
            return True
        try:
            if page.query_selector("#dod-banner-ack") and page.is_visible("#dod-banner-ack"):   # the banner, on the card port's origin
                page.click("#dod-banner-ack"); continue
            if page.query_selector('[name="accept"]'):          # the lab users' terms-and-conditions required action
                page.click('[name="accept"]'); page.wait_for_load_state(); continue
            if page.query_selector("#kc-x509-login-info"):        # "you are signing in as ...": Continue
                page.click("#kc-login"); page.wait_for_load_state(); continue
        except Exception:
            pass
        page.wait_for_timeout(250)
    if not page.url.startswith(ACCT):
        try:
            print("      (not signed in: url=%s ids=%s)" % (cut_filtered(page.url, 90), page.eval_on_selector_all(
                "form[id], input[id], div[id]", "es => es.map(e => e.id).slice(0, 12)")))
        except Exception:
            pass
    return page.url.startswith(ACCT)

NOTE = {"text": ""}
def watch_blocked(page, seconds):
    """Poll the page for `seconds`: (was the blocked message ever visible, was the still-waiting note ever visible)."""
    blocked = waiting = False; end = time.time() + seconds
    while time.time() < end:
        try:
            blocked = blocked or page.is_visible("#stig-card-blocked")
            if page.query_selector("#stig-card-wait") is not None and page.is_visible("#stig-card-wait"):
                waiting = True; NOTE["text"] = page.inner_text("#stig-card-wait").strip()
        except Exception:
            break                                                # navigated away
        page.wait_for_timeout(200)
    return blocked, waiting

with sync_playwright() as pw:
    br = pw.chromium.launch()
    # [layout]
    for w in (1440, 360):
        ctx, page = open_card_page(br, w, False)
        if a.shots:
            page.screenshot(path=os.path.join(a.shots, "card-signin-%s%d.png" % (a.tag, w)), full_page=True)
        card = page.get_attribute("#kc-card-signin", "value")
        idp = (page.inner_text("#social-entra") if page.query_selector("#social-entra") else "").strip()
        bc, bi = box(page, "#kc-card-signin"), box(page, "#social-entra")
        bo = box(page, "#kc-card-other") if page.query_selector("#kc-card-other") else None
        check("[layout %d] the card button reads exactly \"%s\"" % (w, CARD_LABEL), card == CARD_LABEL, repr(card))
        check("[layout %d] the provider button reads exactly \"%s\"" % (w, IDP_LABEL), idp == IDP_LABEL, repr(idp))
        g1 = bi["y"] - (bc["y"] + bc["height"])
        check("[layout %d] >= 16 px between the card button and the provider button" % w, g1 >= 16, "%.0f px" % g1)
        orr = page.query_selector("#stig-card-or")
        ob = box(page, "#stig-card-or") if orr else None
        check("[layout %d] an \"or\" divider between them" % w, orr is not None and orr.inner_text().strip().lower() == "or"
              and ob["y"] >= bc["y"] + bc["height"] and ob["y"] + ob["height"] <= bi["y"], ob)
        if bo:
            g2 = bo["y"] - (bi["y"] + bi["height"])
            check("[layout %d] >= 16 px between the provider button and \"Use another sign-in method\"" % w, g2 >= 16, "%.0f px" % g2)
            bg = page.eval_on_selector("#kc-card-other", "e => getComputedStyle(e).backgroundColor")
            pbg = page.eval_on_selector("#kc-card-signin", "e => getComputedStyle(e).backgroundColor")
            check("[layout %d] \"Use another sign-in method\" is secondary (link-styled: no fill, the card button filled)" % w,
                  bg in ("rgba(0, 0, 0, 0)", "transparent") and pbg not in ("rgba(0, 0, 0, 0)", "transparent"), "%s / %s" % (bg, pbg))
        sp = box(page, "#social-entra span")
        off = abs((sp["x"] + sp["width"] / 2) - (bi["x"] + bi["width"] / 2))
        check("[layout %d] the provider label is centred like the card label" % w, off <= 4, "%.0f px off centre" % off)
        bt = box(page, "#stig-card-intro")
        g0 = bc["y"] - (bt["y"] + bt["height"])
        check("[layout %d] >= 16 px between the introduction and the card button" % w, g0 >= 16, "%.0f px" % g0)
        check("[layout %d] the card and provider buttons have the same width" % w, abs(bc["width"] - bi["width"]) <= 2,
              "%.0f / %.0f" % (bc["width"], bi["width"]))
        others = page.evaluate("""() => ['kc-card-other', 'try-another-way'].filter(id => {
            const e = document.getElementById(id); if (!e) return false;
            const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; })""")
        check("[layout %d] exactly one \"another method\" control is shown (ours; Keycloak's \"Try Another Way\" hidden)" % w,
              others == ["kc-card-other"], others)
        intro = page.inner_text("#stig-card-intro")
        check("[layout %d] the introduction: US English, the organization's account and another method, no provider named" % w,
              intro.endswith("Or sign in with your organization's account, or use another method.") and "organisation" not in intro
              and "Microsoft" not in intro and "Entra" not in intro, repr(cut_filtered(intro, None)[-90:]))
        sw = page.evaluate("document.documentElement.scrollWidth")
        check("[layout %d] no horizontal scroll" % w, sw <= w, "scrollWidth %s" % sw)
        check("[layout %d] no blocked message on load" % w, not page.is_visible("#stig-card-blocked"))
        ctx.close()

    # [card] the card port answers at once
    MODE["m"] = "on"
    ctx, page = open_card_page(br, 1440, True)
    page.click("#kc-card-signin", no_wait_after=True)
    blocked, _ = watch_blocked(page, 1.5)
    ok = signed_in(page)
    check("[card] \"%s\" with the card port answering: signed in, no blocked message" % CARD_LABEL, ok and not blocked,
          "url=%s blocked=%s" % (cut_filtered(page.url, 80), blocked))
    ctx.close()

    # [slowpick] the probe held 14 s (a person in the certificate picker and PIN prompt)
    ctx, page = open_card_page(br, 1440, True)
    held = []
    page.route("https://%s:%d/realms/%s/.well-known/**" % (HOST, CARD_PORT, REALM), lambda r: held.append(r))
    t0 = time.time(); page.click("#kc-card-signin", no_wait_after=True)
    blocked, waiting = watch_blocked(page, 14)
    page.unroute("https://%s:%d/realms/%s/.well-known/**" % (HOST, CARD_PORT, REALM))
    for r in held:
        try:
            r.continue_()
        except Exception as e:                                   # the page aborted the probe itself
            print("      (the held probe could not continue: %s)" % cut_filtered(e, 80))
    if not blocked:
        b2, _ = watch_blocked(page, 1.0); blocked = blocked or b2
    ok = signed_in(page)
    check("[slowpick] a 14 s certificate pick: the blocked message is never shown", not blocked and held, "held=%d" % len(held))
    check("[slowpick] ... a \"still waiting\" note is, after 10 s, pointing at the other methods below", waiting
          and NOTE["text"].endswith("or use another sign-in method below."), repr(NOTE["text"]))
    check("[slowpick] ... and the sign-in completes", ok, cut_filtered(page.url, 80))
    ctx.close()

    # [idp-race] the provider button pressed while the probe is in flight: the probe, released afterwards, never submits
    # the card form (the page stays alive: the provider's navigation is held)
    ctx, page = open_card_page(br, 1440, True)
    held, card_gets, idp_nav = [], [], []
    def on_card(route):
        if "/.well-known/" in route.request.url:
            held.append(route)
        else:
            card_gets.append(route.request.url); route.abort()
    def on_broker(route):
        idp_nav.append(route)                                  # held: the page does not unload
    page.route("https://%s:%d/**" % (HOST, CARD_PORT), on_card)
    page.route("**/broker/entra/login**", on_broker)
    page.click("#kc-card-signin", no_wait_after=True)
    page.wait_for_timeout(1000)
    page.click("#social-entra", no_wait_after=True)
    page.wait_for_timeout(1000)
    for r in held:
        try:
            r.continue_()
        except Exception:
            pass
    page.wait_for_timeout(2500)
    check("[idp-race] provider chosen during the probe: the late probe never submits the card form",
          held and idp_nav and not card_gets, "held=%d idp=%d card-gets=%s" % (len(held), len(idp_nav), card_gets[:1]))
    for r in idp_nav:
        try:
            r.abort()
        except Exception:
            pass
    ctx.close()

    # [refused] a real connection error on the card port
    ctx, page = open_card_page(br, 1440, True)
    MODE["m"] = "refuse"
    t0 = time.time(); page.click("#kc-card-signin")
    try:
        page.wait_for_selector("#stig-card-blocked:not([hidden])", timeout=15000); shown = True
    except Exception:
        shown = False
    dt = time.time() - t0
    check("[refused] the card port refuses: the blocked message appears (%.1f s), the button is back" % dt,
          shown and dt < 9 and page.get_attribute("#kc-card-signin", "value") == CARD_LABEL and not page.is_disabled("#kc-card-signin"))
    check("[refused] ... and \"Use another sign-in method\" has the focus",
          page.evaluate("document.activeElement && document.activeElement.id") == "kc-card-other")
    ctx.close()

    # [hang] the card port accepts and never answers
    ctx, page = open_card_page(br, 1440, True)
    MODE["m"] = "hang"
    page.click("#kc-card-signin", no_wait_after=True)
    blocked, waiting = watch_blocked(page, 12)
    check("[hang] a card port that never answers: no blocked message (it looks exactly like an open picker), the note after 10 s",
          not blocked and waiting, "blocked=%s waiting=%s" % (blocked, waiting))
    page.click("#kc-card-other")
    page.wait_for_load_state()
    check("[hang] ... and \"Use another sign-in method\" still leads on (the sign-in form)",
          page.query_selector("#kc-form-login") is not None or page.query_selector('input[name="password"]') is not None, cut_filtered(page.url, 80))
    ctx.close()

    # [claim] a card no account uses: the claim page, a create with the claim, the card signs in, the claim once only
    MODE["m"] = "on"                                             # [hang] left the card port hanging
    def token(realm="master", client="stig-automation", secret=None):
        st_, t_ = raw("POST", "/realms/%s/protocol/openid-connect/token" % realm, urllib.parse.urlencode({
            "grant_type": "client_credentials", "client_id": client, "client_secret": secret or os.environ["AUTOMATION_SECRET"]}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"})
        return json.loads(t_)["access_token"]
    def admin(method, path, body=None, tok=None):
        return raw(method, "/admin/realms/%s%s" % (REALM, path), json.dumps(body).encode() if body is not None else None,
                   {"Authorization": "Bearer " + (tok or token()), "Content-Type": "application/json"})
    CB, REQ = "https://%s:%d/claim-app/cb" % (HOST, PORT), "https://%s:%d/claim-app/request" % (HOST, PORT)
    st, t = admin("GET", "")
    attrs = dict(json.loads(t).get("attributes") or {}) if st == 200 else {}
    attrs.update({"stig.card-claim.enabled": "true", "stig.card-claim.clients": "claim-app", "stig.accounts.card-attribute": "cac_edipi"})
    s1, _ = admin("PUT", "", {"attributes": attrs})
    s2, _ = admin("POST", "/clients", {"clientId": "claim-app", "publicClient": True, "standardFlowEnabled": True, "redirectUris": [CB],
                                      "attributes": {"stig.card-claim.request-url": REQ, "stig.card-claim.redeemers": "claim-admin",
                                                     "pkce.code.challenge.method": "S256"}})
    s3, _ = admin("POST", "/groups", {"name": "claim-test"})
    # the caller stig-accounts serves: a user manager of THIS realm (realm-management query-users), here a service
    # account client with query-users and manage-users (which covers the test group's membership); the redeemer above
    CLAIM_SECRET = os.urandom(24).hex()
    s4, _ = admin("POST", "/clients", {"clientId": "claim-admin", "publicClient": False, "serviceAccountsEnabled": True,
                                       "standardFlowEnabled": False, "secret": CLAIM_SECRET})
    s5 = s6 = None
    try:
        ca = json.loads(admin("GET", "/clients?clientId=claim-admin")[1])[0]["id"]
        sa = json.loads(admin("GET", "/clients/%s/service-account-user" % ca)[1])["id"]
        rmid = json.loads(admin("GET", "/clients?clientId=realm-management")[1])[0]["id"]
        roles = [r for r in json.loads(admin("GET", "/clients/%s/roles" % rmid)[1]) if r["name"] in ("query-users", "manage-users")]
        s5, _ = admin("POST", "/users/%s/role-mappings/clients/%s" % (sa, rmid), roles)
        s6 = len(roles)
    except Exception as e:
        print("      (claim-admin setup: %s)" % cut_filtered(e, 80))
    check("[claim] setup: claims on in the realm, a test client naming its request page and redeemer, a group, the redeemer's service account",
          st == 200 and s1 == 204 and s2 in (201, 409) and s3 in (201, 409) and s4 in (201, 409) and s5 == 204 and s6 == 2,
          "HTTP %s %s %s %s %s %s roles=%s" % (st, s1, s2, s3, s4, s5, s6))
    CT = token(REALM, "claim-admin", CLAIM_SECRET)
    cf = E.Flow(argparse.Namespace(url=BASE, realm=REALM, client="claim-app", redirect=CB, admin_url=None, client_secret=None, cacert=a.cacert))
    unmapped = [{"origin": "https://%s:%d" % (HOST, CARD_PORT), "certPath": a.certs + "/unmapped.crt", "keyPath": a.certs + "/unmapped.key"}]
    ctx = br.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900}, client_certificates=unmapped)
    page = ctx.new_page(); url, _ = cf.auth_url(); page.goto(url)
    if page.query_selector("#dod-banner-ack"):
        page.click("#dod-banner-ack")
    href = None
    try:
        page.wait_for_selector("#stig-card-signin", timeout=20000)
        page.click("#kc-card-signin", no_wait_after=True)
        end = time.time() + 30
        while time.time() < end and href is None:
            if page.query_selector("#dod-banner-ack") and page.is_visible("#dod-banner-ack"):
                page.click("#dod-banner-ack")
            if page.query_selector("#stig-card-claim-request"):
                href = page.get_attribute("#stig-card-claim-request", "href")
            page.wait_for_timeout(250)
    except Exception as e:
        print("      (no claim page: %s)" % cut_filtered(e, 80))
    ctx.close()
    q = urllib.parse.urlsplit(href or "")
    claim = (urllib.parse.parse_qs(q.query).get("card_claim") or [""])[0]
    check("[claim] the unmatched card gets the client's request page with a claim (the claim id is not printed)",
          href is not None and "%s://%s%s" % (q.scheme, q.netloc, q.path) == REQ and re.fullmatch(r"[A-Za-z0-9_-]{43}", claim) is not None,
          "page=%s claim=%s" % ("%s://%s%s" % (q.scheme, q.netloc, q.path) if href else None, "well-formed" if re.fullmatch(r"[A-Za-z0-9_-]{43}", claim) else "absent"))
    person = {"email": "claim.holder@lab.test.mil", "firstName": "Claim", "lastName": "Holder", "group": "/claim-test", "signIn": "cac"}
    st, t = admin("POST", "/stig-accounts/users", dict(person, username="claim.holder", cardClaim=claim), tok=CT)
    body = json.loads(t) if t.startswith("{") else {}
    check("[claim] a create with the claim and no card number: 201, the card bound (masked)",
          st == 201 and str(body.get("card", "")).endswith("8888"), "HTTP %s card=%s %s" % (st, body.get("card"), cut_filtered(body.get("error", ""), 80)))
    ctx = br.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900}, client_certificates=unmapped)
    page = ctx.new_page(); url, _ = fl.auth_url(); page.goto(url)
    if page.query_selector("#dod-banner-ack"):
        page.click("#dod-banner-ack")
    ok = False
    try:
        page.wait_for_selector("#stig-card-signin", timeout=20000)
        page.click("#kc-card-signin", no_wait_after=True)
        ok = signed_in(page)
    except Exception as e:
        print("      (card sign-in: %s)" % cut_filtered(e, 80))
    check("[claim] ... and that card then signs in", ok, cut_filtered(page.url, 80))
    ctx.close()
    st, t = admin("POST", "/stig-accounts/users", dict(person, username="claim.again", email="claim.again@lab.test.mil", cardClaim=claim), tok=CT)
    check("[claim] the same claim a second time: 410, and no second account", st == 410 and admin("GET", "/users?username=claim.again&exact=true")[1].strip() == "[]",
          "HTTP %s" % st)
    br.close()

print("%d/%d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
