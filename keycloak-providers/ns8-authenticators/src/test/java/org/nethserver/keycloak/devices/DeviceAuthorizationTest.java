package org.nethserver.keycloak.devices;

import org.junit.jupiter.api.Test;
import java.lang.reflect.Proxy;
import java.util.Map;
import org.keycloak.models.*;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;
import static org.junit.jupiter.api.Assertions.*;

class DeviceAuthorizationTest {
    @SuppressWarnings("unchecked")
    static <T> T model(Class<T> type, Map<String,Object> methods) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class[]{type}, (p,m,a) -> methods.get(m.getName()));
    }
    @Test void onlyEnabledAccountConsoleUserWithManageAccountMayUseProxy() {
        var role = model(RoleModel.class, Map.of());
        var account = model(ClientModel.class, Map.of("getRole", role));
        var realm = model(RealmModel.class, Map.of("getClientByClientId", account));
        var user = model(UserModel.class, Map.of("isEnabled", true, "hasRole", true));
        var token = new AccessToken(); token.issuedFor("account-console"); token.audience("account");
        assertTrue(DeviceResource.allowed(new AuthResult(user,null,token,null),realm));
        assertFalse(DeviceResource.allowed(null,realm));
        token.issuedFor("security-admin-console");
        assertFalse(DeviceResource.allowed(new AuthResult(user,null,token,null),realm));
        token.issuedFor("account-console"); token.audience("other");
        assertFalse(DeviceResource.allowed(new AuthResult(user,null,token,null),realm));
        token.audience("account");
        for (var values : java.util.List.of(Map.<String,Object>of("isEnabled",false,"hasRole",true),
            Map.<String,Object>of("isEnabled",true,"hasRole",false),
            Map.<String,Object>of("isEnabled",true,"hasRole",true,"getServiceAccountClientLink","client"))) {
            assertFalse(DeviceResource.allowed(new AuthResult(model(UserModel.class,values),null,token,null),realm));
        }
    }
}
