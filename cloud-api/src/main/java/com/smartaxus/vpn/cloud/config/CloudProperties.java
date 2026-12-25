package com.smartaxus.vpn.cloud.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Settings under {@code smartvpn.*}. Defaults are in application.yml. */
@ConfigurationProperties("smartvpn")
public record CloudProperties(Enrollment enrollment, DeviceAuth deviceAuth, Security security,
        RateLimits rateLimits, Signing signing) {

    /**
     * How Cloud signs device configurations (D-SVPN-019).
     *
     * @param rootPublicKey the offline root's public key, Base64url: the key set must be signed by it
     * @param keyFile the online signing key, PKCS#8 PEM, readable by its owner only
     * @param keySetFile the key set the offline root signed, which must list the online key
     * @param configLifetime how long a signed configuration lasts, at most (never past the key's end)
     * @param snapshotKeyFile the online key for Local Server snapshots (purpose {@code server-snapshot}),
     *        PKCS#8 PEM, readable by its owner only; optional: without it no snapshot is signed
     * @param snapshotLifetime how long a signed snapshot page or "still current" statement counts as
     *        current, at most (never past the key's end)
     */
    public record Signing(String rootPublicKey, String keyFile, String keySetFile, Duration configLifetime,
            String snapshotKeyFile, Duration snapshotLifetime) {
    }

    /**
     * @param codeTtl how long an enrollment code can be used after it is created
     * @param proofMaxAge how far a device's enrollment timestamp may be from the server's clock
     */
    public record Enrollment(Duration codeTtl, Duration proofMaxAge) {
    }

    /**
     * @param audience the name of this API that a device must put in each signed request
     * @param maxTokenLifetime the longest a device-signed request may be valid
     * @param clockSkew how far a device's clock may differ from the server's
     * @param lastSeenUpdateInterval how often at most a device's last-seen time is written
     */
    public record DeviceAuth(String audience, Duration maxTokenLifetime, Duration clockSkew,
            Duration lastSeenUpdateInterval) {
    }

    /**
     * @param mfaKeyFile the file holding the key that encrypts administrators' one-time-code secrets
     * @param sessionMaxAge how long after sign-in a console session ends, however active it is
     * @param maxRequestBytes the largest request body the API reads
     */
    public record Security(String mfaKeyFile, Duration sessionMaxAge, int maxRequestBytes) {
    }

    /** Failed attempts allowed in a window, counted in the database. */
    public record RateLimits(Limit enrollmentFailuresPerAddress, Limit loginFailuresPerEmail,
            Limit loginFailuresPerAddress) {

        public record Limit(int max, Duration window) {
        }
    }
}
