package org.nethserver.keycloak.mfa;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.authentication.authenticators.browser.CookieAuthenticatorFactory;
public final class CookieFactory extends CookieAuthenticatorFactory {
    @Override public String getId() { return "ns8-mfa-cookie"; }
    @Override public String getDisplayType() { return "NS8 proven MFA cookie"; }
    @Override public Authenticator create(KeycloakSession session) { return new Methods.Cookie(); }
}
