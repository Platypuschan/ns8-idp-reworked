package org.nethserver.keycloak.mfa;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.keycloak.models.*;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/** Private, server-only policy/evidence helpers. Never export credential data. */
final class Mfa {
    static final String P = "ns8.mfa.";
    static final String NOTE = P + "proof";
    static final String FLOW = "ns8 password totp v1";
    static boolean active(RealmModel realm) { return !"off".equals(realm.getAttributes().getOrDefault(P+"mode", "off")); }
    static long now() { return System.currentTimeMillis()/1000; }
    static String binding(RealmModel r, AuthenticationSessionModel a, UserModel u) {
        return r.getAttribute(P+"epoch")+":"+u.getId()+":"+a.getParentSession().getId()+":"+a.getTabId();
    }
    static String generation(RealmModel r, UserModel u) {
        if (u == null || !u.isEnabled() || "true".equals(r.getAttribute(P+"user."+u.getId()+".blocked"))) return null;
        var credentials = u.credentialManager().getStoredCredentialsByTypeStream("otp").sorted(
            java.util.Comparator.comparing(org.keycloak.credential.CredentialModel::getId)).toList();
        if (credentials.isEmpty() || credentials.stream().anyMatch(c -> !"totp".equals(
                OTPCredentialModel.createFromCredentialModel(c).getOTPCredentialData().getSubType()))) return null;
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            // Hash only inside the server; neither seeds nor this fingerprint are API output.
            for (var c : credentials) {
                for (String part : new String[]{c.getId(), String.valueOf(c.getCreatedDate()), c.getCredentialData(), c.getSecretData()}) {
                    digest.update(String.valueOf(part).getBytes(StandardCharsets.UTF_8)); digest.update((byte)0);
                }
            }
            digest.update(String.valueOf(r.getAttribute(P+"user."+u.getId()+".generation")).getBytes(StandardCharsets.UTF_8));
            digest.update(String.valueOf(u.getFirstAttribute("LDAP_ID")).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    static boolean valid(RealmModel r, UserModel u, String proof) {
        try {
            return r.isEnabled() && r.getBrowserFlow() != null && FLOW.equals(r.getBrowserFlow().getAlias())
                && Proof.valid(proof, r.getAttribute(P+"epoch"), u == null ? null : u.getId(), generation(r,u),
                    r.getAttribute(P+"state"), r.getAttribute(P+"mode"), now(),
                    Long.parseLong(r.getAttribute(P+"max_age")), r.getNotBefore());
        } catch (RuntimeException e) { return false; }
    }
    static boolean allowedClient(ClientModel client) {
        return client != null && "openid-connect".equals(client.getProtocol())
            && !client.isDirectAccessGrantsEnabled() && !client.isImplicitFlowEnabled() && !client.isServiceAccountsEnabled()
            && client.getAuthenticationFlowBindingOverrides().isEmpty()
            && !"true".equals(client.getAttribute("oauth2.device.authorization.grant.enabled"))
            && !"true".equals(client.getAttribute("oidc.ciba.grant.enabled"))
            && !"true".equals(client.getAttribute("standard.token.exchange.enabled"));
    }
    static boolean completion(RealmModel r, AuthenticationSessionModel a, UserModel u) {
        return !active(r) || (allowedClient(a.getClient()) && "openid-connect".equals(a.getProtocol())
            && valid(r,u,a.getAuthNote(NOTE)));
    }
}
