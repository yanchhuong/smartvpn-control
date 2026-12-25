package com.smartaxus.vpn.cloud.server;

import java.util.List;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/** A Local Server whose signed request was accepted. Lives for that request only. */
public final class ServerAuthentication extends AbstractAuthenticationToken {

    private static final long serialVersionUID = 1L;

    private final transient ServerPrincipal principal;

    public ServerAuthentication(ServerPrincipal principal) {
        super(List.of(new SimpleGrantedAuthority("ROLE_SERVER")));
        this.principal = principal;
        setAuthenticated(true);
    }

    @Override
    public Object getCredentials() {
        return null;
    }

    @Override
    public ServerPrincipal getPrincipal() {
        return principal;
    }
}
