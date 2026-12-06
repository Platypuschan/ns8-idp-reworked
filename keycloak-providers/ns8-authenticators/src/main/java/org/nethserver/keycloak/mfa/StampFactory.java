package org.nethserver.keycloak.mfa;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.*;
import org.keycloak.models.*;
import org.keycloak.provider.ProviderConfigProperty;
public final class StampFactory implements AuthenticatorFactory {
    @Override public String getId() { return "ns8-mfa-proof"; }
    @Override public String getDisplayType() { return "NS8 password TOTP execution proof"; }
    @Override public String getReferenceCategory() { return "mfa"; }
    @Override public String getHelpText() { return "Stamp only actual owned password and TOTP success"; }
    @Override public boolean isConfigurable() { return false; }
    @Override public boolean isUserSetupAllowed() { return false; }
    @Override public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return new AuthenticationExecutionModel.Requirement[]{AuthenticationExecutionModel.Requirement.REQUIRED}; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    @Override public Authenticator create(KeycloakSession session) { return new Methods.Stamp(); }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
}
