package org.nethserver.keycloak.guardian;

import org.junit.jupiter.api.Test;
import org.keycloak.events.Event;
import org.keycloak.events.EventType;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class GuardianTest {
    Event event(EventType type, String error, String credential) {
        Event e = new Event(); e.setType(type); e.setError(error); e.setIpAddress("198.51.100.10");
        e.setDetails(credential == null ? Map.of() : Map.of("credential_type", credential));
        return e;
    }
    @Test void boundedPrivateOutboxPreservesIdentityAndEscapesJson(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        GuardianOutbox out = new GuardianOutbox(dir, 2);
        Event e = event(EventType.LOGIN_ERROR,"invalid_user_credentials",null);
        e.setId("c10c33bc-f423-4d18-80c2-8732cc12bce1"); e.setTime(1796173200123L);
        out.write(e);
        String body = java.nio.file.Files.readString(dir.resolve(e.getId()+".json"));
        assertTrue(body.contains(e.getId())); assertTrue(body.contains("2026-12-02T01:00:00.123Z"));
        assertFalse(body.contains("invalid_user_credentials")); assertFalse(body.contains("username"));
        assertEquals(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"), java.nio.file.Files.getPosixFilePermissions(dir.resolve(e.getId()+".json")));
        e.setId(java.util.UUID.randomUUID().toString()); out.write(e);
        e.setId(java.util.UUID.randomUUID().toString()); assertThrows(java.io.IOException.class, () -> out.write(e));
        assertEquals(2, java.nio.file.Files.list(dir).filter(p -> p.toString().endsWith(".json")).count());
    }
    @Test void invalidAddressesNeverReachOutbox(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        GuardianOutbox out = new GuardianOutbox(dir, 10000);
        for (String ip : new String[]{"127.0.0.1", "::1", "evil.example", "198.51.100.1\"\n", "0.0.0.0", "fe80::1", "ff02::1"}) {
            Event e = event(EventType.LOGIN_ERROR,"invalid_user_credentials",null);e.setIpAddress(ip);
            e.setId(java.util.UUID.randomUUID().toString());e.setTime(System.currentTimeMillis());
            assertThrows(IllegalArgumentException.class, () -> out.write(e), ip);
        }
        assertEquals("2001:4860:4860::8888", GuardianOutbox.address("2001:4860:4860:0:0:0:0:8888"));
    }
    @Test void completionOnlyAndRollbackDoesNotWrite(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.util.List<org.keycloak.models.KeycloakTransaction> enlisted = new java.util.ArrayList<>();
        org.keycloak.models.KeycloakTransactionManager manager = (org.keycloak.models.KeycloakTransactionManager) java.lang.reflect.Proxy.newProxyInstance(getClass().getClassLoader(), new Class[]{org.keycloak.models.KeycloakTransactionManager.class}, (p,m,a) -> {
            if(m.getName().equals("enlistAfterCompletion")) { enlisted.add((org.keycloak.models.KeycloakTransaction)a[0]); enlisted.getLast().begin(); }
            return null;
        });
        GuardianListener listener = new GuardianListener(manager, new GuardianOutbox(dir,10000));
        Event e = event(EventType.LOGIN_ERROR,"user_not_found",null);e.setTime(System.currentTimeMillis());e.setId(java.util.UUID.randomUUID().toString());
        listener.queue(e,"auth-username-password-form");
        assertFalse(java.nio.file.Files.exists(dir.resolve(e.getId()+".json")));
        enlisted.getFirst().commit();assertTrue(java.nio.file.Files.exists(dir.resolve(e.getId()+".json")));
        GuardianListener other = new GuardianListener(manager, new GuardianOutbox(dir,10000));
        e.setId(java.util.UUID.randomUUID().toString());other.queue(e,"auth-username-password-form");
        enlisted.getLast().rollback();assertFalse(java.nio.file.Files.exists(dir.resolve(e.getId()+".json")));
    }
    @Test void totpOutboxSnapshotsIdentityAfterCommitAndNeverChangesAuthOnWriteFailure(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.util.List<org.keycloak.models.KeycloakTransaction> enlisted = new java.util.ArrayList<>();
        org.keycloak.models.KeycloakTransactionManager manager = (org.keycloak.models.KeycloakTransactionManager) java.lang.reflect.Proxy.newProxyInstance(getClass().getClassLoader(), new Class[]{org.keycloak.models.KeycloakTransactionManager.class}, (p,m,a) -> {
            if(m.getName().equals("enlistAfterCompletion")) { enlisted.add((org.keycloak.models.KeycloakTransaction)a[0]); enlisted.getLast().begin(); }
            return null;
        });
        GuardianListener listener = new GuardianListener(manager, new GuardianOutbox(dir,1));
        Event e = event(EventType.LOGIN_ERROR,"invalid_user_credentials",null);
        String id = "c10c33bc-f423-4d18-80c2-8732cc12bce1";
        e.setId(id); e.setTime(1796173200123L);
        listener.queue(e,"auth-otp-form");
        assertEquals(0, java.nio.file.Files.list(dir).count());
        e.setId(java.util.UUID.randomUUID().toString());e.setTime(0L);
        enlisted.getLast().commit();
        String body = java.nio.file.Files.readString(dir.resolve(id+".json"));
        assertTrue(body.contains(id));assertTrue(body.contains("2026-12-02T01:00:00.123Z"));
        assertFalse(body.contains("credential_type"));assertFalse(body.contains("invalid_user_credentials"));
        assertEquals(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"),java.nio.file.Files.getPosixFilePermissions(dir.resolve(id+".json")));
        GuardianListener rollback = new GuardianListener(manager, new GuardianOutbox(dir,2));
        rollback.queue(e,"auth-otp-form");enlisted.getLast().rollback();
        assertFalse(java.nio.file.Files.exists(dir.resolve(e.getId()+".json")));
        GuardianListener full = new GuardianListener(manager, new GuardianOutbox(dir,1));
        full.queue(e,"auth-otp-form");
        assertDoesNotThrow(() -> enlisted.getLast().commit());
        assertEquals(1,java.nio.file.Files.list(dir).filter(p -> p.toString().endsWith(".json")).count());
        assertEquals(EventType.LOGIN_ERROR,e.getType());assertEquals("invalid_user_credentials",e.getError());
    }
    @Test void managedMfaWrappersRetainExactCredentialFailureSemantics() {
        assertTrue(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials",null), "ns8-mfa-password"));
        assertTrue(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"user_not_found",null), "ns8-mfa-password"));
        assertTrue(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials",null), "ns8-mfa-otp"));
        assertFalse(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"user_not_found",null), "ns8-mfa-otp"));
        for (String provider : new String[]{"ns8-mfa-cookie", "ns8-mfa-proof", "pretend-ns8-mfa-otp"})
            assertFalse(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials",null), provider));
        for (EventType type : new EventType[]{EventType.LOGIN, EventType.UPDATE_TOTP_ERROR, EventType.CODE_TO_TOKEN_ERROR, EventType.REFRESH_TOKEN_ERROR})
            assertFalse(GuardianListener.eligible(event(type,"invalid_user_credentials",null), "ns8-mfa-otp"));
    }
    @Test void actualBrowserEventWithoutInventedCredentialDetail() {
        assertTrue(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials",null), "auth-username-password-form"));
        assertTrue(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"user_not_found",null), "auth-username-password-form"));
    }
    @Test void actualBrowserTotpInvalidCredentialsAreGuardianFailures() {
        assertTrue(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials",null), "auth-otp-form"));
        assertFalse(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials",null), "direct-grant-validate-otp"));
    }
    @Test void onlyResolvedBrowserCredentialFailuresIgnorePretendCredentialDetails() {
        assertTrue(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials","password"), "auth-username-password-form"));
        assertTrue(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"user_not_found","password"), "auth-username-password-form"));
        assertTrue(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials","otp"), "auth-otp-form"));
        for (String provider : new String[]{null,"","pretend-otp","direct-grant-validate-otp","direct-grant-validate-password"})
            assertFalse(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials","otp"), provider));
        assertFalse(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"user_not_found","otp"), "auth-otp-form"));
        for (String error : new String[]{"user_disabled","user_temporarily_disabled","invalid_totp","invalid_code","access_denied","identity_provider_login_failure","user_session_not_found","invalid_token","expired_code","invalid_request",null})
            assertFalse(GuardianListener.eligible(event(EventType.LOGIN_ERROR,error,"otp"), "auth-otp-form"), error);
        for (EventType type : new EventType[]{EventType.LOGIN,EventType.REFRESH_TOKEN_ERROR,EventType.CODE_TO_TOKEN_ERROR,EventType.UPDATE_TOTP,EventType.UPDATE_TOTP_ERROR,EventType.CUSTOM_REQUIRED_ACTION})
            assertFalse(GuardianListener.eligible(event(type,"invalid_user_credentials","otp"), "auth-otp-form"), type.toString());
        assertFalse(GuardianListener.eligible(event(EventType.LOGIN_ERROR,"invalid_user_credentials",null), null));
        for (String error : new String[]{"user_disabled","user_temporarily_disabled","invalid_totp","invalid_code","access_denied","identity_provider_login_failure","user_session_not_found","invalid_token","expired_code"})
            assertFalse(GuardianListener.eligible(event(EventType.LOGIN_ERROR,error,"password"), "auth-username-password-form"), error);
        for (EventType type : new EventType[]{EventType.LOGIN,EventType.REFRESH_TOKEN_ERROR,EventType.LOGOUT,EventType.CODE_TO_TOKEN_ERROR})
            assertFalse(GuardianListener.eligible(event(type,"invalid_user_credentials","password"), "auth-username-password-form"), type.toString());
    }
}
