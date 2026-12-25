package com.smartaxus.vpn.cloud.server;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import com.smartaxus.vpn.cloud.audit.AuditAction;
import com.smartaxus.vpn.cloud.audit.AuditLog;
import com.smartaxus.vpn.cloud.audit.AuditRecord;
import com.smartaxus.vpn.cloud.audit.AuditRecord.ActorType;
import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.common.Sql;
import com.smartaxus.vpn.cloud.config.CloudProperties;
import com.smartaxus.vpn.cloud.device.DeviceKeys;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodeKind;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodeService;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodeService.Redeemed;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodes;
import com.smartaxus.vpn.cloud.ratelimit.RateLimiter;
import com.smartaxus.vpn.cloud.ratelimit.RateLimiter.Bucket;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * A Local Server asks to join a tenant (D-SVPN-024). It sends a server code, its identity public key
 * and a proof: an Ed25519 signature, made with its identity private key, over the code, the public
 * key, its name and the time. The private key never leaves the server, and the request has no field
 * for one.
 *
 * <p>This is device enrollment's flow with a server code: the checks run in the order format, time,
 * proof, code. The server becomes PENDING; an Owner or Administrator of the code's tenant must
 * approve it in the console before it can do anything else (D-SVPN-022). Every refusal is counted
 * against the caller's address, in the same counter as device enrollment because both guess at the
 * same codes, and is written to the audit log. A wrong, used, expired, revoked or device code all
 * get the same answer.
 */
@Service
public class ServerRegistrationService {

    /** First line of the signed message, so the signature cannot be reused for anything else. */
    public static final String PROOF_CONTEXT = "smartvpn-server-register-v1";

    /** The same counter as device enrollment: both endpoints guess at one set of codes. */
    static final String RATE_LIMIT_KIND = "enroll-address";

    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}");
    private static final String TARGET = "SERVER";

    private final JdbcClient jdbc;
    private final EnrollmentCodeService codes;
    private final RateLimiter limiter;
    private final AuditLog audit;
    private final Clock clock;
    private final CloudProperties properties;
    private final TransactionTemplate tx;

    public ServerRegistrationService(JdbcClient jdbc, EnrollmentCodeService codes, RateLimiter limiter,
            AuditLog audit, Clock clock, CloudProperties properties, PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.codes = codes;
        this.limiter = limiter;
        this.audit = audit;
        this.clock = clock;
        this.properties = properties;
        this.tx = new TransactionTemplate(transactions);
    }

    /** The answer to a successful registration. No credential: the server already holds its key. */
    public record Registered(UUID serverId, UUID tenantId, ServerStatus status, String identityKeyId) {
    }

    /** The exact text a server signs. Fields are joined by line feeds; none of them can contain one. */
    public static String proofMessage(String normalizedCode, String identityPublicKey, String serverName,
            String timestamp) {
        return String.join("\n", PROOF_CONTEXT, normalizedCode, identityPublicKey, serverName, timestamp);
    }

    public Registered register(String code, String serverName, String identityPublicKey, String timestamp,
            String proof, String clientAddress) {
        Bucket bucket = RateLimiter.addressBucket(RATE_LIMIT_KIND, clientAddress,
                properties.rateLimits().enrollmentFailuresPerAddress());
        limiter.attempt(bucket);
        try {
            Registered registered = checkAndRegister(code, serverName, identityPublicKey, timestamp, proof);
            limiter.succeeded(bucket);
            return registered;
        } catch (Refused e) {
            // The attempt stays counted against the address.
            audit.recordIndependently(AuditRecord.failure(e.tenantId, ActorType.ANONYMOUS, null,
                    AuditAction.SERVER_REGISTRATION_REQUESTED, null, null, e.reason));
            throw e.answer;
        }
    }

    private Registered checkAndRegister(String code, String serverName, String identityPublicKey, String timestamp,
            String proof) {
        Instant now = clock.instant();
        byte[] identity = DeviceKeys.decode(identityPublicKey);
        byte[] signature = decodeSignature(proof);
        Instant sentAt = parseTimestamp(timestamp);
        if (code == null || serverName == null || !NAME.matcher(serverName).matches() || identity == null
                || signature == null || sentAt == null) {
            throw new Refused(null, "malformed_request",
                    ApiException.badRequest("bad_request", "The registration request is not valid."));
        }
        if (Duration.between(sentAt, now).abs().compareTo(properties.enrollment().proofMaxAge()) > 0) {
            throw new Refused(null, "timestamp_out_of_range", ApiException.badRequest("timestamp_out_of_range",
                    "The request's time is too far from Cloud's. Check the server's clock."));
        }
        String normalized = EnrollmentCodes.normalize(code);
        if (normalized == null) {
            throw new Refused(null, "code_unknown", invalidCode());
        }
        byte[] message = proofMessage(normalized, identityPublicKey, serverName, timestamp)
                .getBytes(StandardCharsets.UTF_8);
        if (!DeviceKeys.verify(identity, message, signature)) {
            throw new Refused(null, "invalid_proof", ApiException.badRequest("invalid_proof",
                    "The proof does not match the server's identity key."));
        }

        byte[] codeHash = EnrollmentCodes.hash(normalized);
        String keyId = DeviceKeys.keyId(identity);
        try {
            // One transaction: if anything after the code is used fails, the code is not used after all.
            return tx.execute(status -> {
                Redeemed redeemed = codes.redeem(codeHash, EnrollmentCodeKind.SERVER, now).orElse(null);
                if (redeemed == null) {
                    EnrollmentCodeService.Refusal why = codes.whyRefused(codeHash, EnrollmentCodeKind.SERVER, now);
                    throw new Refused(why.tenantId(), why.reason(), invalidCode());
                }
                if (keyInUse("SELECT 1 FROM servers WHERE identity_public_key = :key", identity)
                        || keyInUse("SELECT 1 FROM devices WHERE identity_public_key = :key", identity)) {
                    // A device's key is refused too: one key, one identity (T-02).
                    throw new Refused(redeemed.tenantId(), "identity_key_in_use", alreadyRegistered());
                }
                UUID serverId = jdbc.sql("""
                                INSERT INTO servers (tenant_id, name, identity_public_key, identity_key_id,
                                                     enrollment_code_id, registered_at)
                                VALUES (:tenantId, :name, :identity, :keyId, :codeId, :now)
                                RETURNING id
                                """)
                        .param("tenantId", redeemed.tenantId())
                        .param("name", serverName)
                        .param("identity", identity)
                        .param("keyId", keyId)
                        .param("codeId", redeemed.id())
                        .param("now", Sql.ts(now))
                        .query(UUID.class).single();
                audit.record(AuditRecord.success(redeemed.tenantId(), ActorType.SERVER, serverId,
                                AuditAction.SERVER_REGISTRATION_REQUESTED, TARGET, serverId)
                        .with(Map.of("enrollmentCodeId", redeemed.id().toString())));
                return new Registered(serverId, redeemed.tenantId(), ServerStatus.PENDING, keyId);
            });
        } catch (DuplicateKeyException e) {
            // Two requests with the same key at the same moment: the other one won.
            throw new Refused(null, "identity_key_in_use", alreadyRegistered());
        }
    }

    private boolean keyInUse(String sql, byte[] key) {
        return jdbc.sql(sql).param("key", key).query(Integer.class).optional().isPresent();
    }

    /** One answer for a wrong, used, expired, revoked or device code: the caller learns nothing about codes. */
    private static ApiException invalidCode() {
        return ApiException.forbidden("invalid_enrollment_code", "The server code is not valid.");
    }

    private static ApiException alreadyRegistered() {
        return ApiException.conflict("identity_key_in_use",
                "This identity key is already registered. Make a new server identity to register again.");
    }

    private static byte[] decodeSignature(String proof) {
        if (proof == null || proof.length() > 128) {
            return null;
        }
        try {
            byte[] raw = Base64.getUrlDecoder().decode(proof);
            return raw.length == DeviceKeys.SIGNATURE_BYTES ? raw : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static Instant parseTimestamp(String timestamp) {
        if (timestamp == null || timestamp.length() > 40) {
            return null;
        }
        try {
            return Instant.parse(timestamp);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /** A refusal: what to write in the audit log, and what to answer. */
    private static final class Refused extends RuntimeException {

        private static final long serialVersionUID = 1L;

        private final UUID tenantId;
        private final String reason;
        private final ApiException answer;

        Refused(UUID tenantId, String reason, ApiException answer) {
            super(reason, null, false, false);
            this.tenantId = tenantId;
            this.reason = reason;
            this.answer = answer;
        }
    }
}
