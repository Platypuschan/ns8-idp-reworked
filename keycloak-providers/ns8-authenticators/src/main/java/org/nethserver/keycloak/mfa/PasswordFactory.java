package org.nethserver.keycloak.mfa;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordFormFactory;
public final class PasswordFactory extends UsernamePasswordFormFactory {
    @Override public String getId() { return "ns8-mfa-password"; }
    @Override public String getDisplayType() { return "NS8 proven MFA password"; }
    @Override public Authenticator create(KeycloakSession session) { return new Methods.Password(); }
}
