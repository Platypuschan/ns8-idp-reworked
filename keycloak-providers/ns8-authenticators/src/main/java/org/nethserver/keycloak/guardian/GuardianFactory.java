package org.nethserver.keycloak.guardian;
import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
public final class GuardianFactory implements EventListenerProviderFactory {
    public EventListenerProvider create(KeycloakSession session) { return new GuardianListener(session); }
    public String getId() { return "ns8-guardian"; }
    public void init(Config.Scope config) { }
    public void postInit(KeycloakSessionFactory factory) { }
    public void close() { }
}
