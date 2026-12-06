package org.nethserver.keycloak.mfa;
import org.keycloak.Config;
import org.keycloak.authentication.*;
import org.keycloak.models.*;
public final class CompletionFactory implements RequiredActionFactory {
    public static final String ID="ns8-mfa-completion";
    @Override public String getId() { return ID; }
    @Override public String getDisplayText() { return "NS8 proven MFA completion"; }
    @Override public RequiredActionProvider create(KeycloakSession session) { return new Completion(); }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
}
