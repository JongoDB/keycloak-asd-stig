package mil.stig.keycloak;

import java.lang.reflect.Proxy;
import java.util.Map;
import java.util.stream.Stream;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.credential.PasswordCredentialModel;

/** The card rules' inputs as the stig-accounts factory reads them from Keycloak (a password credential, the Entra
 *  binding attribute, a federated identity link), driven through Proxy fakes of Keycloak's interfaces. Run by build.sh. */
public final class CanSignInWiringTest {
    static int run = 0, failed = 0;
    static void t(String n, boolean got, boolean want) { run++; boolean ok = got == want; if (!ok) failed++; System.out.printf("%s  %-78s%n", ok ? "PASS" : "FAIL", n); }

    @SuppressWarnings("unchecked")
    static <T> T fake(Class<T> c, Map<String, Object> answers) {
        return (T) Proxy.newProxyInstance(c.getClassLoader(), new Class<?>[]{c}, (p, m, a) -> {
            if (m.getName().equals("toString")) return c.getSimpleName();
            if (m.getName().equals("hashCode")) return System.identityHashCode(p);
            if (m.getName().equals("equals")) return p == a[0];
            Object v = answers.get(m.getName());
            if (v instanceof java.util.function.Function) return ((java.util.function.Function<Object[], Object>) v).apply(a);
            return v;
        });
    }

    /** An account with a password credential (or none), an Entra binding value (or none), and a federated link (or none). */
    static boolean check(boolean password, String entra, boolean federated) {
        SubjectCredentialManager cm = fake(SubjectCredentialManager.class, Map.of("getStoredCredentialsByTypeStream",
                (java.util.function.Function<Object[], Object>) a -> password && PasswordCredentialModel.TYPE.equals(a[0])
                        ? Stream.of(new CredentialModel()) : Stream.empty()));
        UserModel u = fake(UserModel.class, Map.of("credentialManager", cm, "getFirstAttribute",
                (java.util.function.Function<Object[], Object>) a -> StigBindingsResourceProviderFactory.ENTRA.equals(a[0]) ? entra : null));
        UserProvider users = fake(UserProvider.class, Map.of("getFederatedIdentitiesStream",
                (java.util.function.Function<Object[], Object>) a -> federated ? Stream.of(new FederatedIdentityModel("entra", "x", "x")) : Stream.empty()));
        KeycloakSession session = fake(KeycloakSession.class, Map.of("users", users));
        RealmModel realm = fake(RealmModel.class, Map.of());
        return StigAccountsResourceProviderFactory.canSignInOtherwise(session, realm, u);
    }

    public static void main(String[] a) {
        t("an Entra binding with no federated link yet: can sign in without the card", check(false, "1b2c3d4e-0000-0000-0000-000000000000", false), true);
        t("a password only", check(true, null, false), true);
        t("a federated link only", check(false, null, true), true);
        t("a card only (nothing else): cannot", check(false, null, false), false);
        t("a BLANK Entra value is no Entra sign-in", check(false, "  ", false), false);
        System.out.printf("%n%d/%d passed%n", run - failed, run);
        System.exit(failed == 0 ? 0 : 1);
    }
}
