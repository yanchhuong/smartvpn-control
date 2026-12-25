package com.smartaxus.vpn.cloud.device;

import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Optional;
import java.util.UUID;

import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.smartaxus.vpn.cloud.common.Sql;
import com.smartaxus.vpn.cloud.config.CloudProperties;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * Checks the token a device sends with each request. The device makes the token itself and signs it
 * with its identity private key (Ed25519); the Cloud issues no bearer secret that could be stolen
 * from it. A token is valid for one request:
 *
 * <ul>
 * <li>header: {@code alg} EdDSA, {@code typ} {@value #TOKEN_TYPE}, {@code kid} the identity key ID;</li>
 * <li>{@code sub} equal to {@code kid}; {@code aud} this API;</li>
 * <li>{@code iat} and {@code exp} at most a few minutes apart, and current;</li>
 * <li>{@code htm} and {@code htu}: the method and path of this very request;</li>
 * <li>{@code jti}: an ID never used by this device before.</li>
 * </ul>
 *
 * The device's status is read on every request, after the signature is checked: a revoked or
 * rejected device, or one whose tenant is suspended, is refused at once.
 */
@Component
public class DeviceTokenVerifier {

    public static final String TOKEN_TYPE = "svpn-device+jwt";
    static final int MAX_TOKEN_CHARS = 2048;
    static final int MAX_JTI_LENGTH = 64;

    private final JdbcClient jdbc;
    private final DeviceNonceStore nonces;
    private final CloudProperties.DeviceAuth settings;
    private final Clock clock;

    public DeviceTokenVerifier(JdbcClient jdbc, DeviceNonceStore nonces, CloudProperties properties, Clock clock) {
        this.jdbc = jdbc;
        this.nonces = nonces;
        this.settings = properties.deviceAuth();
        this.clock = clock;
    }

    private record Row(UUID id, UUID tenantId, DeviceStatus status, byte[] identityPublicKey, boolean tenantActive) {
    }

    public DevicePrincipal verify(String token, String method, String path) throws DeviceAuthException {
        Instant now = clock.instant();
        if (token == null || token.length() > MAX_TOKEN_CHARS) {
            throw DeviceAuthException.invalid();
        }
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(token);
        } catch (ParseException e) {
            throw DeviceAuthException.invalid();
        }
        JWSHeader header = jwt.getHeader();
        String kid = header.getKeyID();
        if (header.getAlgorithm() == null || !"EdDSA".equals(header.getAlgorithm().getName())
                || header.getType() == null || !TOKEN_TYPE.equals(header.getType().getType())
                || header.getCriticalParams() != null || kid == null || kid.length() != 43) {
            throw DeviceAuthException.invalid();
        }
        Optional<Row> found = jdbc.sql("""
                        SELECT d.id, d.tenant_id, d.status, d.identity_public_key, t.status = 'ACTIVE' AS tenant_active
                        FROM devices d JOIN tenants t ON t.id = d.tenant_id
                        WHERE d.identity_key_id = :kid
                        """)
                .param("kid", kid)
                .query((rs, n) -> new Row(Sql.uuid(rs, "id"), Sql.uuid(rs, "tenant_id"),
                        DeviceStatus.valueOf(rs.getString("status")), rs.getBytes("identity_public_key"),
                        rs.getBoolean("tenant_active")))
                .optional();
        if (found.isEmpty()) {
            throw DeviceAuthException.invalid();
        }
        Row device = found.get();
        if (!DeviceKeys.verify(device.identityPublicKey(), jwt.getSigningInput(), jwt.getSignature().decode())) {
            throw DeviceAuthException.invalid();
        }

        // From here on the caller has proved it holds the device's identity key.
        JWTClaimsSet claims;
        String htm;
        String htu;
        try {
            claims = jwt.getJWTClaimsSet();
            htm = claims.getStringClaim("htm");
            htu = claims.getStringClaim("htu");
        } catch (ParseException e) {
            throw DeviceAuthException.invalid();
        }
        if (!kid.equals(claims.getSubject())
                || claims.getAudience() == null || !claims.getAudience().contains(settings.audience())
                || !method.equals(htm) || !path.equals(htu)) {
            throw DeviceAuthException.invalid();
        }
        String jti = claims.getJWTID();
        if (jti == null || jti.isBlank() || jti.length() > MAX_JTI_LENGTH) {
            throw DeviceAuthException.invalid();
        }
        Instant issuedAt = toInstant(claims.getIssueTime());
        Instant expiresAt = toInstant(claims.getExpirationTime());
        if (issuedAt == null || expiresAt == null || !expiresAt.isAfter(issuedAt)
                || Duration.between(issuedAt, expiresAt).compareTo(settings.maxTokenLifetime()) > 0
                || issuedAt.isAfter(now.plus(settings.clockSkew()))) {
            throw DeviceAuthException.invalid();
        }
        if (!expiresAt.isAfter(now.minus(settings.clockSkew()))) {
            throw new DeviceAuthException(DeviceAuthException.TOKEN_EXPIRED,
                    "The device token has expired. Check the device's clock.");
        }
        if (device.status() == DeviceStatus.REVOKED) {
            throw new DeviceAuthException(DeviceAuthException.DEVICE_REVOKED, "This device has been revoked.");
        }
        if (device.status() == DeviceStatus.REJECTED) {
            throw new DeviceAuthException(DeviceAuthException.DEVICE_REJECTED,
                    "This device's enrollment was rejected.");
        }
        if (!device.tenantActive()) {
            throw new DeviceAuthException(DeviceAuthException.TENANT_SUSPENDED, "This device's tenant is suspended.");
        }
        if (!nonces.remember(device.id(), jti, expiresAt.plus(settings.clockSkew()))) {
            throw new DeviceAuthException(DeviceAuthException.TOKEN_REPLAYED, "The device token was already used.");
        }
        touchLastSeen(device.id(), now);
        return new DevicePrincipal(device.id(), device.tenantId(), device.status());
    }

    private void touchLastSeen(UUID deviceId, Instant now) {
        jdbc.sql("""
                        UPDATE devices SET last_seen_at = :now
                        WHERE id = :id AND (last_seen_at IS NULL OR last_seen_at < :threshold)
                        """)
                .param("now", Sql.ts(now))
                .param("id", deviceId)
                .param("threshold", Sql.ts(now.minus(settings.lastSeenUpdateInterval())))
                .update();
    }

    private static Instant toInstant(Date date) {
        return date == null ? null : date.toInstant();
    }
}
