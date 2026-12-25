package com.smartaxus.vpn.local.config;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Threat T-11: the Local Server's management API must not be reachable from the Internet by default.
 * application.yml makes it listen on the loopback address only; the installer sets one LAN address
 * ({@code SERVER_ADDRESS}). This check refuses to start when the address is empty or a wildcard
 * (every address), which an empty or mistyped setting would otherwise cause silently, unless the
 * administrator has deliberately allowed it ({@code SMARTVPN_ALLOW_ALL_ADDRESSES}, property
 * {@code smartvpn.local.security.allow-all-addresses}).
 */
@Component
public class ListenAddressCheck implements InitializingBean {

    private static final Logger log = LoggerFactory.getLogger(ListenAddressCheck.class);
    private static final Pattern IPV4_LITERAL = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
    private static final Pattern IPV6_LITERAL = Pattern.compile("\\[?[0-9A-Fa-f]*:[0-9A-Fa-f:.]*]?");

    private final String address;
    private final boolean allowAllAddresses;

    public ListenAddressCheck(@Value("${server.address:}") String address, LocalProperties properties) {
        this.address = address;
        this.allowAllAddresses = properties.security() != null && properties.security().allowAllAddresses();
    }

    @Override
    public void afterPropertiesSet() {
        if (!listensOnAllAddresses(address)) {
            return;
        }
        if (!allowAllAddresses) {
            throw new IllegalStateException("The Local Server would listen on every network address (server.address is "
                    + (address == null || address.isBlank() ? "not set" : address) + "). Set SERVER_ADDRESS to this "
                    + "server's LAN address, or to 127.0.0.1 behind a local proxy. To listen on every address on purpose, "
                    + "set SMARTVPN_ALLOW_ALL_ADDRESSES=true (threat T-11).");
        }
        log.warn("The Local Server listens on every network address, as allowed by SMARTVPN_ALLOW_ALL_ADDRESSES. "
                + "Make sure a firewall keeps it off the Internet.");
    }

    /** True for an empty address or a wildcard literal such as 0.0.0.0 or ::. Host names are not looked up. */
    static boolean listensOnAllAddresses(String address) {
        if (address == null || address.isBlank()) {
            return true;
        }
        String a = address.strip();
        if (!IPV4_LITERAL.matcher(a).matches() && !IPV6_LITERAL.matcher(a).matches()) {
            return false;
        }
        try {
            // A literal address: no name lookup happens (the patterns above allow nothing else).
            return InetAddress.getByName(a.replace("[", "").replace("]", "")).isAnyLocalAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }
}
