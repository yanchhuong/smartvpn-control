package com.smartaxus.vpn.cloud.device;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A device's endpoint: the one IP address and port where other devices can reach it (D-SVPN-018,
 * Phase 1). Written {@code 192.0.2.10:51820} or {@code [2001:db8::1]:51820}. Host names are not
 * accepted, so reading an endpoint never makes a DNS query.
 */
public final class Endpoints {

    private static final Pattern IPV4 = Pattern.compile(
            "((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}):(\\d{1,5})");
    private static final Pattern IPV6 = Pattern.compile("\\[([0-9A-Fa-f:.]{2,45})]:(\\d{1,5})");

    private Endpoints() {
    }

    /** A checked endpoint: the address in its usual text form and the port. */
    public record Endpoint(InetAddress address, int port) {

        public String host() {
            return address.getHostAddress();
        }

        @Override
        public String toString() {
            return format(host(), port, address instanceof Inet6Address);
        }
    }

    /**
     * Reads an endpoint. Throws IllegalArgumentException, with a reason a person can act on, for
     * anything that is not one usable unicast address and a port from 1 to 65535.
     */
    public static Endpoint parse(String text) {
        if (text == null || text.length() > 64) {
            throw new IllegalArgumentException("Give the endpoint as IP:port, such as 192.0.2.10:51820.");
        }
        InetAddress address;
        String port;
        Matcher m4 = IPV4.matcher(text);
        Matcher m6 = IPV6.matcher(text);
        try {
            if (m4.matches()) {
                address = InetAddress.getByName(m4.group(1)); // a checked dotted quad: no DNS query
                port = m4.group(2);
            } else if (m6.matches() && m6.group(1).contains(":")) {
                address = InetAddress.getByName(m6.group(1)); // contains ':', so read as a literal, never looked up
                port = m6.group(2);
                if (!(address instanceof Inet6Address)) {
                    throw new IllegalArgumentException("Write an IPv4 address without brackets: " + address.getHostAddress());
                }
            } else {
                throw new IllegalArgumentException(
                        "Give the endpoint as IP:port, such as 192.0.2.10:51820 or [2001:db8::1]:51820. "
                                + "Host names are not supported.");
            }
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("The endpoint's address is not a valid IP address.");
        }
        int p = Integer.parseInt(port);
        if (p < 1 || p > 65535) {
            throw new IllegalArgumentException("The endpoint's port must be from 1 to 65535.");
        }
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isMulticastAddress()
                || address.isLinkLocalAddress()
                || (address instanceof Inet4Address && "255.255.255.255".equals(address.getHostAddress()))) {
            throw new IllegalArgumentException("The endpoint " + text
                    + " is not an address other devices can reach (unspecified, loopback, multicast, link-local or broadcast).");
        }
        return new Endpoint(address, p);
    }

    /** {@code host:port}, with brackets around an IPv6 address. */
    public static String format(String host, int port, boolean ipv6) {
        return ipv6 ? "[" + host + "]:" + port : host + ":" + port;
    }
}
