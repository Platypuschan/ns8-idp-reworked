package org.nethserver.keycloak.mfa;

import java.util.List;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.mappers.*;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.*;
import org.keycloak.services.ErrorResponseException;

/** Dynamic achieved method claim; also gates old codes, refresh and userinfo. */
public final class TokenGate extends AbstractOIDCProtocolMapper
        implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper {
    public static final String ID="ns8-mfa-token-gate";
    @Override public String getId() { return ID; }
    @Override public String getDisplayType() { return "NS8 achieved password TOTP"; }
    @Override public String getDisplayCategory() { return TOKEN_MAPPER_CATEGORY; }
    @Override public String getHelpText() { return "Deny weak/stale sessions; emit actual NS8 method proof"; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    private void check(IDToken token,KeycloakSession session,UserSessionModel userSession,ClientSessionContext ctx) {
        var r=session.getContext().getRealm();
        token.getOtherClaims().remove("ns8_mfa");
        if (!Mfa.active(r)) return;
        String grant=session.getContext().getHttpRequest().getDecodedFormParameters().getFirst("grant_type");
        if ((grant != null && !"authorization_code".equals(grant) && !"refresh_token".equals(grant))
                || userSession == null || !Mfa.allowedClient(ctx.getClientSession().getClient())
                || !Mfa.valid(r,userSession.getUser(),userSession.getNote(Mfa.NOTE)))
            throw new ErrorResponseException("access_denied","Fresh password and TOTP proof required",Response.Status.FORBIDDEN);
        token.getOtherClaims().put("ns8_mfa","password_totp:"+r.getAttribute(Mfa.P+"epoch"));
    }
    @Override public AccessToken transformAccessToken(AccessToken token,ProtocolMapperModel model,
            KeycloakSession session,UserSessionModel userSession,ClientSessionContext ctx) {
        check(token,session,userSession,ctx); return token;
    }
    @Override public IDToken transformIDToken(IDToken token,ProtocolMapperModel model,
            KeycloakSession session,UserSessionModel userSession,ClientSessionContext ctx) {
        check(token,session,userSession,ctx); return token;
    }
    @Override public AccessToken transformUserInfoToken(AccessToken token,ProtocolMapperModel model,
            KeycloakSession session,UserSessionModel userSession,ClientSessionContext ctx) {
        check(token,session,userSession,ctx); return token;
    }
}
