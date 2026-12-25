package com.smartaxus.vpn.cloud.device;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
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
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodeService;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodeService.Redeemed;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodes;
import com.smartaxus.vpn.cloud.ratelimit.RateLimiter;
import com.smartaxus.vpn.cloud.ratelimit.RateLimiter.Bucket;
import com.smartaxus.vpn.cloud.signing.ConfigSigner;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * A device asks to join a tenant. It sends an enrollment code, its two public keys and a proof: an
 * Ed25519 signature, made with its identity private key, over the code, both public keys, its name
 * and the time. The private keys never leave the device, and the request has no field for one.
 *
 * <p>The checks run in this order: format, time, proof, code. The device becomes PENDING; an
 * administrator of the code's tenant must approve it before it gets any configuration. Every
 * refusal is counted against the caller's address and written to the audit log, and a wrong, used,
 * expired or revoked code all get the same answer.
 */
@Service
public class DeviceEnrollmentService {

    /** First line of the signed message, so the signature cannot be reused for anything else. */
    public static final String PROOF_CONTEXT = "smartvpn-device-enroll-v1";

    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}");

    private final JdbcClient jdbc;
    private final EnrollmentCodeService codes;
    private final RateLimiter limiter;
    private final AuditLog audit;
    private final Clock clock;
    private final CloudProperties properties;
    private final ConfigSigner signer;
    private final TransactionTemplate tx;

    public DeviceEnrollmentService(JdbcClient jdbc, EnrollmentCodeService codes, RateLimiter limiter, AuditLog audit,
            Clock clock, CloudProperties properties, ConfigSigner signer, PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.codes = codes;
        this.limiter = limiter;
        this.audit = audit;
        this.clock = clock;
        this.properties = properties;
        this.signer = signer;
        this.tx = new TransactionTemplate(transactions);
    }

    /**
     * The answer to a successful enrollment. No credential: the device already holds its keys.
     * {@code keySet} is the signed key set, the same JWS that every configuration carries, so the device
     * can check and keep it from enrollment on (D-SVPN-019 point 4). It is public: online public keys only.
     */
    public record Enrolled(UUID deviceId, UUID tenantId, DeviceStatus status, String identityKeyId, String keySet) {
    }

    /** The exact text a device signs. Fields are joined by line feeds; none of them can contain one. */
    public static String proofMessage(String normalizedCode, String identityPublicKey, String wireguardPublicKey,
            String deviceName, String timestamp) {
        return String.join("\n", PROOF_CONTEXT, normalizedCode, identityPublicKey, wireguardPublicKey, deviceName,
                timestamp);
    }

    public Enrolled enroll(String code, String deviceName, String identityPublicKey, String wireguardPublicKey,
            String timestamp, String proof, String clientAddress) {
        Bucket bucket = RateLimiter.addressBucket("enroll-address", clientAddress,
                properties.rateLimits().enrollmentFailuresPerAddress());
        limiter.attempt(bucket);
        try {
            Enrolled enrolled = checkAndEnroll(code, deviceName, identityPublicKey, wireguardPublicKey, timestamp,
                    proof);
            limiter.succeeded(bucket);
            return enrolled;
        } catch (Refused e) {
            // The attempt stays counted against the address.
            audit.recordIndependently(AuditRecord.failure(e.tenantId, ActorType.ANONYMOUS, null,
                    AuditAction.DEVICE_ENROLLMENT_REQUESTED, null, null, e.reason));
            throw e.answer;
        }
    }

    private Enrolled checkAndEnroll(String code, String deviceName, String identityPublicKey,
            String wireguardPublicKey, String timestamp, String proof) {
        Instant now = clock.instant();
        byte[] identity = DeviceKeys.decode(identityPublicKey);
        byte[] wireguard = DeviceKeys.decode(wireguardPublicKey);
        byte[] signature = decodeSignature(proof);
        Instant sentAt = parseTimestamp(timestamp);
        if (code == null || deviceName == null || !NAME.matcher(deviceName).matches() || identity == null
                || wireguard == null || signature == null || sentAt == null || Arrays.equals(identity, wireguard)) {
            throw new Refused(null, "malformed_request",
                    ApiException.badRequest("bad_request", "The enrollment request is not valid."));
        }
        if (Duration.between(sentAt, now).abs().compareTo(properties.enrollment().proofMaxAge()) > 0) {
            throw new Refused(null, "timestamp_out_of_range", ApiException.badRequest("timestamp_out_of_range",
                    "The request's time is too far from the server's. Check the device's clock."));
        }
        String normalized = EnrollmentCodes.normalize(code);
        if (normalized == null) {
            throw new Refused(null, "code_unknown", invalidCode());
        }
        byte[] message = proofMessage(normalized, identityPublicKey, wireguardPublicKey, deviceName, timestamp)
                .getBytes(StandardCharsets.UTF_8);
        if (!DeviceKeys.verify(identity, message, signature)) {
            throw new Refused(null, "invalid_proof", ApiException.badRequest("invalid_proof",
                    "The proof does not match the device's identity key."));
        }

        byte[] codeHash = EnrollmentCodes.hash(normalized);
        String keyId = DeviceKeys.keyId(identity);
        try {
            // One transaction: if anything after the code is used fails, the code is not used after all.
            return tx.execute(status -> {
                Redeemed redeemed = codes.redeem(codeHash, now).orElse(null);
                if (redeemed == null) {
                    EnrollmentCodeService.Refusal why = codes.whyRefused(codeHash, now);
                    throw new Refused(why.tenantId(), why.reason(), invalidCode());
                }
                if (exists("SELECT 1 FROM devices WHERE identity_public_key = :key", identity, null)) {
                    throw new Refused(redeemed.tenantId(), "identity_key_in_use", alreadyEnrolled());
                }
                if (exists("SELECT 1 FROM devices WHERE tenant_id = :tenantId AND wireguard_public_key = :key",
                        wireguard, redeemed.tenantId())) {
                    throw new Refused(redeemed.tenantId(), "wireguard_key_in_use", ApiException.conflict(
                            "wireguard_key_in_use", "Another device already uses this WireGuard public key."));
                }
                UUID deviceId = jdbc.sql("""
                                INSERT INTO devices (tenant_id, name, identity_public_key, identity_key_id,
                                                     wireguard_public_key, enrollment_code_id, enrolled_at)
                                VALUES (:tenantId, :name, :identity, :keyId, :wireguard, :codeId, :now)
                                RETURNING id
                                """)
                        .param("tenantId", redeemed.tenantId())
                        .param("name", deviceName)
                        .param("identity", identity)
                        .param("keyId", keyId)
                        .param("wireguard", wireguard)
                        .param("codeId", redeemed.id())
                        .param("now", Sql.ts(now))
                        .query(UUID.class).single();
                audit.record(AuditRecord.success(redeemed.tenantId(), ActorType.DEVICE, deviceId,
                                AuditAction.DEVICE_ENROLLMENT_REQUESTED, "DEVICE", deviceId)
                        .with(Map.of("enrollmentCodeId", redeemed.id().toString())));
                return new Enrolled(deviceId, redeemed.tenantId(), DeviceStatus.PENDING, keyId,
                        signer.keySet().jws());
            });
        } catch (DuplicateKeyException e) {
            // Two requests with the same key at the same moment: the other one won.
            throw new Refused(null, "identity_key_in_use", alreadyEnrolled());
        }
    }

    private boolean exists(String sql, byte[] key, UUID tenantId) {
        JdbcClient.StatementSpec spec = jdbc.sql(sql).param("key", key);
        if (tenantId != null) {
            spec = spec.param("tenantId", tenantId);
        }
        return spec.query(Integer.class).optional().isPresent();
    }

    /** One answer for a wrong, used, expired or revoked code: the caller learns nothing about codes. */
    private static ApiException invalidCode() {
        return ApiException.forbidden("invalid_enrollment_code", "The enrollment code is not valid.");
    }

    private static ApiException alreadyEnrolled() {
        return ApiException.conflict("device_already_enrolled",
                "This device identity is already registered. Create a new device identity to enroll again.");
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
