package com.smartaxus.vpn.local.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Settings under {@code smartvpn.local.*}. Defaults are in application.yml. */
@ConfigurationProperties("smartvpn.local")
public record LocalProperties(Security security, RateLimits rateLimits, Cloud cloud) {

    /**
     * How this server reaches Smart Axus Cloud (D-SVPN-024). Both are set at installation.
     *
     * @param url Cloud's address: HTTPS, or plain HTTP to this machine only; empty means not set, and
     *        the server then runs but cannot register
     * @param keyDir the folder of this server's identity key (mode 700); the API does not start without it
     * @param statusInterval how often a pending or approved server asks Cloud for its status
     * @param connectTimeout how long to wait for a connection to Cloud
     * @param requestTimeout how long to wait for Cloud's whole answer
     * @param devRootPublicKey a development build's root key, which signs the key set of Cloud's
     *        development server; a release build refuses to start when it is set (TrustRoots)
     */
    public record Cloud(String url, String keyDir, Duration statusInterval, Duration connectTimeout,
            Duration requestTimeout, String devRootPublicKey) {
    }

    /**
     * @param mfaKeyFile the file holding the key that encrypts local users' one-time-code secrets
     * @param sessionMaxAge how long after sign-in a session ends, however active it is
     * @param maxRequestBytes the largest request body the API reads
     * @param allowAllAddresses true only when the administrator has deliberately chosen to listen on
     *        every network address (threat T-11); otherwise the API refuses to start that way
     */
    public record Security(String mfaKeyFile, Duration sessionMaxAge, int maxRequestBytes,
            boolean allowAllAddresses) {
    }

    /** Failed attempts allowed in a window, counted in the database. */
    public record RateLimits(Limit loginFailuresPerEmail, Limit loginFailuresPerAddress) {

        public record Limit(int max, Duration window) {
        }
    }
}
