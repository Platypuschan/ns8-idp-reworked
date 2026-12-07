package org.nethserver.keycloak.devices;

import org.keycloak.models.RealmModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ClientModel;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.util.JsonSerialization;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import java.util.*;
import java.util.concurrent.TimeUnit;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;

@Produces("application/json")
public final class DeviceResource implements RealmResourceProvider {
    private final KeycloakSession session;
    DeviceResource(KeycloakSession session) { this.session=session; }
    public Object getResource() { return this; }
    public void close() { }

    private AuthResult authenticate() {
        // BearerTokenAuthenticator never falls back to the login/admin cookie.
        try { return new AppAuthManager.BearerTokenAuthenticator(session).setAudience("account").authenticate(); }
        catch (RuntimeException ex) { return null; }
    }
    private static boolean configured(ClientModel client) {
        return client != null && client.isEnabled() && !client.isPublicClient() && !client.isBearerOnly()
            && "openid-connect".equals(client.getProtocol()) && client.getAttribute(DevicePolicy.ATTRIBUTE) != null;
    }
    private Response reply(int status, Object body) {
        return Response.status(status).entity(body).type("application/json")
            .header("Cache-Control","no-store, private").header("Pragma","no-cache")
            .header("X-Content-Type-Options","nosniff").build();
    }
    private Response denied(AuthResult auth) {
        return reply(auth == null ? 401 : 403, Map.of("error","not_authorized"));
    }
    private Map<String,Object> request(AuthResult auth, String operation, String device) {
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("issuer",auth.token().getIssuer()); body.put("subject",auth.user().getId()); body.put("operation",operation);
        if (device != null) body.put("device_id",device);
        return body;
    }
    @GET @Path("")
    public Response list() {
        var auth=authenticate(); var realm=session.getContext().getRealm();
        if (!allowed(auth,realm)) return denied(auth);
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(10);
        var clients=realm.getClientsStream().filter(DeviceResource::configured).limit(32).toList();
        List<Map<String,Object>> applications=new ArrayList<>();
        try (var bridge=new DeviceBridge(session)) {
            for (var client:clients) {
                Map<String,Object> app=new LinkedHashMap<>();
                app.put("id",client.getClientId());
                String name=client.getName(); app.put("name",name == null || name.isBlank() ? client.getClientId() : name);
                app.put("available",false); app.put("devices",List.of());
                try {
                    var endpoint=DevicePolicy.endpoint(client.getAttribute(DevicePolicy.ATTRIBUTE),client.getRedirectUris());
                    var response=bridge.request(endpoint,client.getSecret(),request(auth,"list",null),deadline);
                    if (response.status() != 200) throw new IllegalArgumentException("Bridge unavailable");
                    app.put("devices",DeviceBridge.devices(response.body())); app.put("available",true);
                } catch (Exception ex) {
                    // Per-app fail closed; never expose destinations, bridge bodies or exceptions.
                    if (ex instanceof InterruptedException) Thread.currentThread().interrupt();
                }
                applications.add(app);
            }
        } catch (Exception ex) { return reply(503,Map.of("error","unavailable")); }
        return reply(200,Map.of("applications",applications));
    }
    @POST @Path("{clientId}/revoke") @Consumes("application/json")
    public Response revoke(@PathParam("clientId") String clientId, String json) {
        var auth=authenticate(); var realm=session.getContext().getRealm();
        if (!allowed(auth,realm)) return denied(auth);
        String device; boolean endSso;
        try {
            var parsed=parseRequest(json); device=parsed.device(); endSso=parsed.endSso();
        } catch (Exception ex) { return reply(400,Map.of("error","invalid_request")); }
        var client=realm.getClientByClientId(clientId);
        if (!configured(client)) return reply(404,Map.of("error","not_found"));
        try (var bridge=new DeviceBridge(session)) {
            // Validate this selected client again; no dependence on a previous list.
            var endpoint=DevicePolicy.endpoint(client.getAttribute(DevicePolicy.ATTRIBUTE),client.getRedirectUris());
            var result=bridge.request(endpoint,client.getSecret(),request(auth,"revoke",device),System.nanoTime()+TimeUnit.SECONDS.toNanos(3));
            if (result.status()==404) return reply(404,Map.of("error","not_found"));
            if (!Boolean.TRUE.equals(result.body().get("revoked")) || !device.equals(result.body().get("device_id")))
                throw new IllegalArgumentException("Unconfirmed revocation");
            // Optional: end every SSO session of this user, so that an application
            // (e.g. the web vault) cannot sign in again silently. The device
            // revocation above is already final; report this part separately.
            boolean ended=false;
            if (endSso) {
                try { session.sessions().removeUserSessions(realm,auth.user()); ended=true; }
                catch (Exception ex) { ended=false; }
            }
            return reply(200,Map.of("revoked",true,"device_id",device,"sso_ended",ended));
        } catch (Exception ex) {
            if (ex instanceof InterruptedException) Thread.currentThread().interrupt();
            return reply(503,Map.of("error","unavailable"));
        }
    }

    record RevokeRequest(String device, boolean endSso) { }

    static String parseDeviceId(String json) throws java.io.IOException {
        return parseRequest(json).device();
    }

    /** Only `device_id` and the optional boolean `end_sso` are accepted. */
    static RevokeRequest parseRequest(String json) throws java.io.IOException {
        if (json == null || json.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > DeviceBridge.MAX_BYTES)
            throw new IllegalArgumentException("Invalid request size");
        Map<?,?> body=JsonSerialization.readValue(json,Map.class);
        if (body == null || !body.containsKey("device_id") || !Set.of("device_id","end_sso").containsAll(body.keySet()))
            throw new IllegalArgumentException("Invalid request fields");
        boolean endSso=false;
        if (body.containsKey("end_sso")) {
            if (!(body.get("end_sso") instanceof Boolean flag)) throw new IllegalArgumentException("Invalid end_sso");
            endSso=flag;
        }
        return new RevokeRequest(DeviceBridge.identifier(body.get("device_id")),endSso);
    }

    static boolean allowed(AuthResult auth, RealmModel realm) {
        if (auth == null || auth.user() == null || auth.token() == null || !auth.user().isEnabled()
            || auth.user().getServiceAccountClientLink() != null || !"account-console".equals(auth.token().getIssuedFor())
            || !auth.token().hasAudience("account")) return false;
        var account = realm.getClientByClientId("account");
        var role = account == null ? null : account.getRole("manage-account");
        return role != null && auth.user().hasRole(role);
    }
}
