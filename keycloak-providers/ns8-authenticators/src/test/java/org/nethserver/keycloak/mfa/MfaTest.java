package org.nethserver.keycloak.mfa;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class MfaTest {
    @Test void onlyExactOwnedSuccessfulExecutionsCanStamp() throws Exception {
        var method = Proof.class.getDeclaredMethods();
        var found = java.util.Arrays.stream(method).filter(m -> m.getName().equals("factors")).findFirst();
        assertTrue(found.isPresent(), "owned factor proof predicate missing");
        var f = found.get(); f.setAccessible(true);
        assertEquals(true, f.invoke(null,"epoch:subject:tab","epoch:subject:tab","epoch:subject:tab","SUCCESS","SUCCESS"));
        for (String status : new String[]{"SETUP_REQUIRED","ATTEMPTED","CHALLENGED",null})
            assertEquals(false, f.invoke(null,"epoch:subject:tab","epoch:subject:tab","epoch:subject:tab","SUCCESS",status));
        assertEquals(false, f.invoke(null,"epoch:subject:tab",null,"epoch:subject:tab","SUCCESS","SUCCESS"));
        assertEquals(false, f.invoke(null,"epoch:subject:tab","old:subject:tab","epoch:subject:tab","SUCCESS","SUCCESS"));
    }

    @Test void proofRequiresAllBindingsAndFreshTrustedMethod() throws Exception {
        Class<?> type;
        try { type = Class.forName("org.nethserver.keycloak.mfa.Proof"); }
        catch (ClassNotFoundException e) { fail("MFA proof validator is missing"); return; }
        var method = type.getDeclaredMethod("valid", String.class, String.class, String.class,
            String.class, String.class, String.class, long.class, long.class, long.class);
        method.setAccessible(true);
        // serialized proof is not an ACR/LoA assertion; all bindings are mandatory
        String value = "password_totp|epoch|subject|generation|1000";
        assertEquals(true, method.invoke(null,value,"epoch","subject","generation","ready","password_totp",1001L,300L,0L));
        for (String invalid : new String[]{null,"2","password_totp|epoch|subject|generation|0",
                "cert|epoch|subject|generation|1000","password_totp|old|subject|generation|1000",
                "password_totp|epoch|other|generation|1000","password_totp|epoch|subject|old|1000",
                "password_totp|epoch|subject|generation|1002"})
            assertEquals(false, method.invoke(null,invalid,"epoch","subject","generation","ready","password_totp",1001L,300L,0L));
        assertEquals(false, method.invoke(null,value,"epoch","subject","generation","transition","password_totp",1001L,300L,0L));
        assertEquals(false, method.invoke(null,value,"epoch","subject","generation","ready","password_totp",1300L,300L,0L));
        assertEquals(false, method.invoke(null,value,"epoch","subject","generation","ready","password_totp",1001L,300L,1001L));
    }
}
