package com.smartaxus.vpn.cloud.common;

import jakarta.servlet.http.HttpServletRequest;

public final class RequestInfo {

    private RequestInfo() {
    }

    /** The request's path inside the application, without the query string. */
    public static String path(HttpServletRequest request) {
        String servletPath = request.getServletPath();
        String pathInfo = request.getPathInfo();
        return (servletPath == null ? "" : servletPath) + (pathInfo == null ? "" : pathInfo);
    }

    /**
     * The address the request came from, as the server sees it. Behind a reverse proxy this is the
     * proxy unless the deployment configures forwarded headers; see the deployment notes.
     * Used only to count failed attempts, and only as a hash. It is not stored or logged.
     */
    public static String clientAddress(HttpServletRequest request) {
        String address = request.getRemoteAddr();
        return address == null ? "" : address;
    }
}
