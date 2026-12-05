package org.nethserver.keycloak.mfa;
import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.*;
public final class Completion implements RequiredActionProvider {
    @Override public void evaluateTriggers(RequiredActionContext c) {
        if (!Mfa.completion(c.getRealm(),c.getAuthenticationSession(),c.getUser()))
            c.getAuthenticationSession().addRequiredAction(CompletionFactory.ID);
    }
    @Override public void requiredActionChallenge(RequiredActionContext c) {
        if (Mfa.completion(c.getRealm(),c.getAuthenticationSession(),c.getUser())) c.success();
        else c.challenge(c.form().setError("MFA verification required. If you have just enrolled TOTP, return to your application and sign in once more with your password and authenticator code.")
            .createErrorPage(Response.Status.FORBIDDEN));
    }
    @Override public void processAction(RequiredActionContext c) { requiredActionChallenge(c); }
    @Override public void close() { }
}
