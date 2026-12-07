package org.nethserver.keycloak.devices;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;
public final class DeviceResourceFactory implements RealmResourceProviderFactory {
    public RealmResourceProvider create(KeycloakSession session) { return new DeviceResource(session); }
    public String getId() { return "ns8-app-devices"; }
    public void init(Config.Scope config) { }
    public void postInit(KeycloakSessionFactory factory) { }
    public void close() { }
}
