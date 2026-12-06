package org.nethserver.keycloak.guardian;

import org.keycloak.events.*;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.*;
import java.nio.file.*;
import org.jboss.logging.Logger;

public final class GuardianListener implements EventListenerProvider {
    static final Path DIRECTORY = Path.of("/opt/keycloak/guardian-outbox");
    private static final Logger LOG = Logger.getLogger(GuardianListener.class);
    private final KeycloakSession session;
    private final EventListenerTransaction transaction;
    GuardianListener(KeycloakTransactionManager manager, GuardianOutbox outbox) { this(null,manager,outbox); }
    GuardianListener(KeycloakSession session) { this(session,session.getTransactionManager(),new GuardianOutbox(DIRECTORY,10000)); }
    private GuardianListener(KeycloakSession session, KeycloakTransactionManager manager, GuardianOutbox outbox) {
        this.session=session;
        transaction = new EventListenerTransaction(null, event -> {
            try { outbox.write(event); }
            catch (Exception ex) { LOG.warn("Guardian local outbox unavailable; auth outcome unchanged"); }
        });
        manager.enlistAfterCompletion(transaction);
    }
    static boolean eligible(Event event, String authenticator) {
        return event.getType() == EventType.LOGIN_ERROR
            && (("invalid_user_credentials".equals(event.getError())
                    && ("auth-otp-form".equals(authenticator) || "ns8-mfa-otp".equals(authenticator)))
                || (("invalid_user_credentials".equals(event.getError()) || "user_not_found".equals(event.getError()))
                    && ("auth-username-password-form".equals(authenticator) || "auth-password-form".equals(authenticator)
                        || "ns8-mfa-password".equals(authenticator))));
    }
    void queue(Event event, String authenticator) {
        if(eligible(event,authenticator)) transaction.addEvent(event.clone());
    }
    @Override public void onEvent(Event event) {
        if(event.getType()!=EventType.LOGIN_ERROR || !Files.isRegularFile(DIRECTORY.resolve("enabled"),LinkOption.NOFOLLOW_LINKS))return;
        try {
            // KC26.8.2 emits the same error for password and TOTP failures.
            // Resolve the browser execution KC actually dispatched; credential_type
            // details alone cannot establish that a supported credential was checked.
            var context=session.getContext();
            if(!context.getUri().getPath().endsWith("/login-actions/authenticate"))return;
            var executions=context.getUri().getQueryParameters().get("execution");
            if(executions==null || executions.size()!=1)return;
            var execution=context.getRealm().getAuthenticationExecutionById(executions.getFirst());
            if(execution!=null)queue(event,execution.getAuthenticator());
        } catch(Exception ex) { LOG.warn("Guardian classification unavailable; auth outcome unchanged"); }
    }
    @Override public void onEvent(AdminEvent event, boolean includeRepresentation) { }
    @Override public void close() { }
}
