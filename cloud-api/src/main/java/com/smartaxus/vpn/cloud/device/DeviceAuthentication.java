package com.smartaxus.vpn.cloud.device;

import java.util.List;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/** A device whose signed request was accepted. Lives for that request only. */
public final class DeviceAuthentication extends AbstractAuthenticationToken {

    private static final long serialVersionUID = 1L;

    private final transient DevicePrincipal principal;

    public DeviceAuthentication(DevicePrincipal principal) {
        super(List.of(new SimpleGrantedAuthority("ROLE_DEVICE")));
        this.principal = principal;
        setAuthenticated(true);
    }

    @Override
    public Object getCredentials() {
        return null;
    }

    @Override
    public DevicePrincipal getPrincipal() {
        return principal;
    }
}
