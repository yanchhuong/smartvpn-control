package com.smartaxus.vpn.cloud.server;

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
import com.smartaxus.vpn.cloud.device.DeviceKeys;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * Checks the token a Local Server sends with each request (D-SVPN-024). It works as a device's does
 * (DeviceTokenVerifier), with its own token type and audience, and it looks keys up only among
 * servers: a device token is refused here, and a server token is refused by the device API.
 *
 * <ul>
 * <li>header: {@code alg} EdDSA, {@code typ} {@value #TOKEN_TYPE}, {@code kid} the identity key ID;</li>
 * <li>{@code sub} equal to {@code kid}; {@code aud} this API's server audience;</li>
 * <li>{@code iat} and {@code exp} at most a few minutes apart, and current;</li>
 * <li>{@code htm} and {@code htu}: the method and path of this very request;</li>
 * <li>{@code jti}: an ID never used by this server before.</li>
 * </ul>
 *
 * The server's status is read on every request, after the signature is checked: a revoked or
 * rejected server, or one whose tenant is suspended, is refused at once.
 */
@Component
public class ServerTokenVerifier {

    public static final String TOKEN_TYPE = "svpn-server+jwt";
    static final int MAX_TOKEN_CHARS = 2048;
    static final int MAX_JTI_LENGTH = 64;

    private final JdbcClient jdbc;
    private final ServerNonceStore nonces;
    private final ServerAuthProperties settings;
    private final Clock clock;

    public ServerTokenVerifier(JdbcClient jdbc, ServerNonceStore nonces, ServerAuthProperties settings, Clock clock) {
        this.jdbc = jdbc;
        this.nonces = nonces;
        this.settings = settings;
        this.clock = clock;
    }

    private record Row(UUID id, UUID tenantId, ServerStatus status, byte[] identityPublicKey, boolean tenantActive) {
    }

    public ServerPrincipal verify(String token, String method, String path) throws ServerAuthException {
        Instant now = clock.instant();
        if (token == null || token.length() > MAX_TOKEN_CHARS) {
            throw ServerAuthException.invalid();
        }
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(token);
        } catch (ParseException e) {
            throw ServerAuthException.invalid();
        }
        JWSHeader header = jwt.getHeader();
        String kid = header.getKeyID();
        if (header.getAlgorithm() == null || !"EdDSA".equals(header.getAlgorithm().getName())
                || header.getType() == null || !TOKEN_TYPE.equals(header.getType().getType())
                || header.getCriticalParams() != null || kid == null || kid.length() != 43) {
            throw ServerAuthException.invalid();
        }
        Optional<Row> found = jdbc.sql("""
                        SELECT s.id, s.tenant_id, s.status, s.identity_public_key, t.status = 'ACTIVE' AS tenant_active
                        FROM servers s JOIN tenants t ON t.id = s.tenant_id
                        WHERE s.identity_key_id = :kid
                        """)
                .param("kid", kid)
                .query((rs, n) -> new Row(Sql.uuid(rs, "id"), Sql.uuid(rs, "tenant_id"),
                        ServerStatus.valueOf(rs.getString("status")), rs.getBytes("identity_public_key"),
                        rs.getBoolean("tenant_active")))
                .optional();
        if (found.isEmpty()) {
            throw ServerAuthException.invalid();
        }
        Row server = found.get();
        if (!DeviceKeys.verify(server.identityPublicKey(), jwt.getSigningInput(), jwt.getSignature().decode())) {
            throw ServerAuthException.invalid();
        }

        // From here on the caller has proved it holds the server's identity key.
        JWTClaimsSet claims;
        String htm;
        String htu;
        try {
            claims = jwt.getJWTClaimsSet();
            htm = claims.getStringClaim("htm");
            htu = claims.getStringClaim("htu");
        } catch (ParseException e) {
            throw ServerAuthException.invalid();
        }
        if (!kid.equals(claims.getSubject())
                || claims.getAudience() == null || !claims.getAudience().contains(settings.audience())
                || !method.equals(htm) || !path.equals(htu)) {
            throw ServerAuthException.invalid();
        }
        String jti = claims.getJWTID();
        if (jti == null || jti.isBlank() || jti.length() > MAX_JTI_LENGTH) {
            throw ServerAuthException.invalid();
        }
        Instant issuedAt = toInstant(claims.getIssueTime());
        Instant expiresAt = toInstant(claims.getExpirationTime());
        if (issuedAt == null || expiresAt == null || !expiresAt.isAfter(issuedAt)
                || Duration.between(issuedAt, expiresAt).compareTo(settings.maxTokenLifetime()) > 0
                || issuedAt.isAfter(now.plus(settings.clockSkew()))) {
            throw ServerAuthException.invalid();
        }
        if (!expiresAt.isAfter(now.minus(settings.clockSkew()))) {
            throw new ServerAuthException(ServerAuthException.TOKEN_EXPIRED,
                    "The server token has expired. Check the server's clock.");
        }
        if (server.status() == ServerStatus.REVOKED) {
            throw new ServerAuthException(ServerAuthException.SERVER_REVOKED, "This Local Server has been revoked.");
        }
        if (server.status() == ServerStatus.REJECTED) {
            throw new ServerAuthException(ServerAuthException.SERVER_REJECTED,
                    "This Local Server's registration was rejected.");
        }
        if (!server.tenantActive()) {
            throw new ServerAuthException(ServerAuthException.TENANT_SUSPENDED,
                    "This Local Server's tenant is suspended.");
        }
        if (!nonces.remember(server.id(), jti, expiresAt.plus(settings.clockSkew()))) {
            throw new ServerAuthException(ServerAuthException.TOKEN_REPLAYED, "The server token was already used.");
        }
        touchLastSeen(server.id(), now);
        return new ServerPrincipal(server.id(), server.tenantId(), server.status());
    }

    private void touchLastSeen(UUID serverId, Instant now) {
        jdbc.sql("""
                        UPDATE servers SET last_seen_at = :now
                        WHERE id = :id AND (last_seen_at IS NULL OR last_seen_at < :threshold)
                        """)
                .param("now", Sql.ts(now))
                .param("id", serverId)
                .param("threshold", Sql.ts(now.minus(settings.lastSeenUpdateInterval())))
                .update();
    }

    private static Instant toInstant(Date date) {
        return date == null ? null : date.toInstant();
    }
}
