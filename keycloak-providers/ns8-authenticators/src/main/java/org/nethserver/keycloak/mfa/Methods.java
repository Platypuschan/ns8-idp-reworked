package org.nethserver.keycloak.mfa;

import java.lang.reflect.*;
import java.util.HashMap;
import org.keycloak.authentication.*;
import org.keycloak.authentication.authenticators.browser.*;
import org.keycloak.models.*;
import org.keycloak.services.managers.AuthenticationManager;

/** Stock verification and cookie lifecycle, with owned provenance boundaries. */
final class Methods {
    private static AuthenticationFlowContext intercept(AuthenticationFlowContext context, java.util.function.Consumer<Object[]> success) {
        return (AuthenticationFlowContext) Proxy.newProxyInstance(Methods.class.getClassLoader(),
            new Class<?>[]{AuthenticationFlowContext.class}, (proxy, method, args) -> {
                if (method.getName().equals("success")) success.accept(args);
                try { return method.invoke(context,args); }
                catch (InvocationTargetException e) { throw e.getCause(); }
            });
    }
    private static void evidence(AuthenticationFlowContext c, String factor, Object[] args) {
        if (args != null && args.length == 1 && factor.equals(args[0]) && c.getUser() != null) {
            var a = c.getAuthenticationSession();
            a.setAuthNote(Mfa.P+factor,Mfa.binding(c.getRealm(),a,c.getUser())+":"+c.getExecution().getId());
        }
    }
    static final class Password extends UsernamePasswordForm {
        // Deliberately use the stock no-session constructor: no conditional passkey UI/action.
        @Override public void authenticate(AuthenticationFlowContext c) {
            for (String key : new String[]{Mfa.NOTE,Mfa.P+"password",Mfa.P+"otp"}) c.getAuthenticationSession().removeAuthNote(key);
            super.authenticate(c);
        }
        @Override public void action(AuthenticationFlowContext c) {
            c.getAuthenticationSession().removeAuthNote(Mfa.P+"password");
            super.action(intercept(c,args -> evidence(c,"password",args)));
        }
    }
    static final class Otp extends OTPFormAuthenticator {
        @Override public void action(AuthenticationFlowContext c) {
            c.getAuthenticationSession().removeAuthNote(Mfa.P+"otp");
            super.action(intercept(c,args -> evidence(c,"otp",args)));
        }
    }
    static final class Cookie extends CookieAuthenticator {
        @Override public void authenticate(AuthenticationFlowContext c) {
            var a=c.getAuthenticationSession();
            a.removeAuthNote(Mfa.NOTE);
            a.removeAuthNote(Mfa.P+"password");a.removeAuthNote(Mfa.P+"otp");
            var auth=AuthenticationManager.authenticateIdentityCookie(c.getSession(),c.getRealm(),true);
            if (auth == null) {
                // Delegate the exact 26.8.2 root-session-expiry restart, not an approximation.
                super.authenticate(c); return;
            }
            if (!Mfa.valid(c.getRealm(),auth.user(),auth.session().getNote(Mfa.NOTE))) {
                c.attempted(); return; // Do not import weak LoA or completed executions.
            }
            var statuses=new HashMap<>(a.getExecutionStatus());
            boolean[] accepted={false};
            super.authenticate(intercept(c,args -> {
                accepted[0]=true;
                a.setAuthNote(Mfa.NOTE,auth.session().getNote(Mfa.NOTE));
            }));
            if (!accepted[0]) {
                // Stock max_age/prompt/ACR/organization may require full reauthentication.
                a.clearExecutionStatus(); statuses.forEach(a::setExecutionStatus);
                a.removeAuthNote(Mfa.NOTE);
            }
        }
    }
    static final class Stamp implements Authenticator {
        @Override public void authenticate(AuthenticationFlowContext c) {
            var a=c.getAuthenticationSession();var r=c.getRealm();var u=c.getUser();
            a.removeAuthNote(Mfa.NOTE);
            String pwdId=null,otpId=null;
            var parent=r.getAuthenticationFlowById(c.getExecution().getParentFlow());
            if (parent != null) for (var e:r.getAuthenticationExecutionsStream(parent.getId()).toList()) {
                if (e.isRequired() && "ns8-mfa-password".equals(e.getAuthenticator())) pwdId=e.getId();
                if (e.isRequired() && "ns8-mfa-otp".equals(e.getAuthenticator())) otpId=e.getId();
            }
            if (u != null && pwdId != null && otpId != null) {
                String binding=Mfa.binding(r,a,u);
                boolean factors=Proof.factors(binding,
                    strip(a.getAuthNote(Mfa.P+"password"),pwdId),strip(a.getAuthNote(Mfa.P+"otp"),otpId),
                    String.valueOf(a.getExecutionStatus().get(pwdId)),String.valueOf(a.getExecutionStatus().get(otpId)));
                String generation=Mfa.generation(r,u);
                if (factors && generation != null && Mfa.allowedClient(a.getClient())) {
                    String value="password_totp|"+r.getAttribute(Mfa.P+"epoch")+"|"+u.getId()+"|"+generation+"|"+Mfa.now();
                    if (Mfa.valid(r,u,value)) { a.setAuthNote(Mfa.NOTE,value); a.setUserSessionNote(Mfa.NOTE,value); }
                }
            }
            // SETUP_REQUIRED proceeds ONLY to stock enrollment then completion denial.
            c.success();
        }
        private String strip(String value,String execution) {
            return value != null && value.endsWith(":"+execution) ? value.substring(0,value.length()-execution.length()-1) : null;
        }
        @Override public void action(AuthenticationFlowContext c) { authenticate(c); }
        @Override public boolean requiresUser() { return true; }
        @Override public boolean configuredFor(KeycloakSession s,RealmModel r,UserModel u) { return true; }
        @Override public void setRequiredActions(KeycloakSession s,RealmModel r,UserModel u) { }
        @Override public void close() { }
    }
}
