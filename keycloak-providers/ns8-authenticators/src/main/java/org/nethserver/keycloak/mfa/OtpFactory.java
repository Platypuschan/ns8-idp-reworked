package org.nethserver.keycloak.mfa;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.authentication.authenticators.browser.OTPFormAuthenticatorFactory;
public final class OtpFactory extends OTPFormAuthenticatorFactory {
    @Override public String getId() { return "ns8-mfa-otp"; }
    @Override public String getDisplayType() { return "NS8 proven MFA otp"; }
    @Override public Authenticator create(KeycloakSession session) { return new Methods.Otp(); }
}
