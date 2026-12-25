package com.smartaxus.vpn.local.support;

import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpSession;

import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * A browser, as far as the dashboard API is concerned: keeps the session and cookies between
 * requests, sends the XSRF-TOKEN cookie back in the X-XSRF-TOKEN header as the dashboard does, and
 * comes from one address.
 */
public final class ConsoleSession {

    private final MockMvc mvc;
    private final String address;
    private final Map<String, Cookie> cookies = new LinkedHashMap<>();
    private MockHttpSession session;
    private boolean sendCsrfHeader = true;

    public ConsoleSession(MockMvc mvc, String address) {
        this.mvc = mvc;
        this.address = address;
    }

    /** A made-up client address, so each browser counts against its own rate limit. */
    public static String randomAddress() {
        long bits = java.util.UUID.randomUUID().getLeastSignificantBits();
        return "10." + (bits & 0xff) + "." + ((bits >> 8) & 0xff) + "." + ((bits >> 16) & 0xff);
    }

    /** Stops sending the CSRF header, to test that the server requires it. */
    public ConsoleSession withoutCsrfHeader() {
        sendCsrfHeader = false;
        return this;
    }

    public String cookie(String name) {
        Cookie c = cookies.get(name);
        return c == null ? null : c.getValue();
    }

    public String sessionId() {
        return session == null ? null : session.getId();
    }

    public ResultActions perform(MockHttpServletRequestBuilder request) throws Exception {
        if (session != null) {
            request.session(session);
        }
        if (!cookies.isEmpty()) {
            request.cookie(cookies.values().toArray(Cookie[]::new));
        }
        Cookie xsrf = cookies.get("XSRF-TOKEN");
        if (sendCsrfHeader && xsrf != null) {
            request.header("X-XSRF-TOKEN", xsrf.getValue());
        }
        request.with(r -> {
            r.setRemoteAddr(address);
            return r;
        });
        ResultActions actions = mvc.perform(request);
        MvcResult result = actions.andReturn();
        HttpSession s = result.getRequest().getSession(false);
        session = (s instanceof MockHttpSession m && !m.isInvalid()) ? m : null;
        for (Cookie c : result.getResponse().getCookies()) {
            if (c.getMaxAge() == 0) {
                cookies.remove(c.getName());
            } else {
                cookies.put(c.getName(), c);
            }
        }
        return actions;
    }
}
