package mil.stig.keycloak;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

/** The password page's FIRST view (UsernamePasswordForm.challenge(context, formData), which Keycloak renders with
 *  createLoginUsernamePassword() and never through createLoginForm) carries the realm's Request access address and note,
 *  set before the page is rendered. Interface proxies stand in for Keycloak. Run by build.sh. */
public final class PasswordPageRequestAccessTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean ok) { run++; if (!ok) failed++; System.out.printf("%s  %s%n", ok ? "PASS" : "FAIL", n); }

    @SuppressWarnings("unchecked")
    static <T> T proxy(Class<T> c, java.lang.reflect.InvocationHandler h) {
        return (T) Proxy.newProxyInstance(c.getClassLoader(), new Class<?>[] {c}, h);
    }

    public static void main(String[] a) {
        String url = "https://example.org/request-access", note = "Opens without signing in.";
        List<String> calls = new ArrayList<>();
        org.keycloak.models.RealmModel realm = proxy(org.keycloak.models.RealmModel.class, (p, m, x) -> {
            if (m.getName().equals("getAttribute") && x != null && x.length == 1 && x[0] instanceof String k)
                return k.equals(AccountsPolicy.REQUEST_ACCESS_URL) ? url : k.equals(AccountsPolicy.REQUEST_ACCESS_NOTE) ? note : null;
            return m.getReturnType() == boolean.class ? false : null;
        });
        org.keycloak.models.KeycloakContext kctx = proxy(org.keycloak.models.KeycloakContext.class,
                (p, m, x) -> m.getName().equals("getRealm") ? realm : null);
        org.keycloak.models.KeycloakSession session = proxy(org.keycloak.models.KeycloakSession.class,
                (p, m, x) -> m.getName().equals("getContext") ? kctx : null);
        org.keycloak.forms.login.LoginFormsProvider[] self = new org.keycloak.forms.login.LoginFormsProvider[1];
        self[0] = proxy(org.keycloak.forms.login.LoginFormsProvider.class, (p, m, x) -> {
            if (m.getName().equals("setAttribute")) { calls.add("set " + x[0] + "=" + x[1]); return self[0]; }
            if (m.getName().equals("createLoginUsernamePassword")) { calls.add("render"); return null; }
            return m.getReturnType().isInstance(self[0]) ? self[0] : null;
        });
        org.keycloak.authentication.AuthenticationFlowContext ctx = proxy(org.keycloak.authentication.AuthenticationFlowContext.class,
                (p, m, x) -> m.getName().equals("form") ? self[0] : m.getName().equals("getRealm") ? realm
                        : m.getReturnType() == boolean.class ? false : null);

        // Keycloak's constructor needs WebAuthn classes the unit classpath lacks; the path under test touches no field
        StigUsernamePasswordFormFactory.Form f;
        try {
            java.lang.reflect.Field uf = sun.misc.Unsafe.class.getDeclaredField("theUnsafe"); uf.setAccessible(true);
            f = (StigUsernamePasswordFormFactory.Form) ((sun.misc.Unsafe) uf.get(null)).allocateInstance(StigUsernamePasswordFormFactory.Form.class);
        } catch (ReflectiveOperationException e) { throw new IllegalStateException(e); }
        f.challenge(ctx, new jakarta.ws.rs.core.MultivaluedHashMap<>());
        int render = calls.indexOf("render");
        t("the first view is rendered", render >= 0);
        t("it carries the Request access address, set before rendering", calls.indexOf("set requestAccessUrl=" + url) >= 0
                && calls.indexOf("set requestAccessUrl=" + url) < render);
        t("it carries the note, set before rendering", calls.indexOf("set requestAccessNote=" + note) >= 0
                && calls.indexOf("set requestAccessNote=" + note) < render);
        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
