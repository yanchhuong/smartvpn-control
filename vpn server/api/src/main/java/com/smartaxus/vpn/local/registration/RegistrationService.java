package com.smartaxus.vpn.local.registration;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import com.smartaxus.vpn.local.audit.AuditAction;
import com.smartaxus.vpn.local.audit.AuditLog;
import com.smartaxus.vpn.local.audit.AuditRecord;
import com.smartaxus.vpn.local.audit.AuditRecord.ActorType;
import com.smartaxus.vpn.local.auth.AdminPrincipal;
import com.smartaxus.vpn.local.cloud.CloudClient;
import com.smartaxus.vpn.local.cloud.CloudConnection;
import com.smartaxus.vpn.local.cloud.CloudException;
import com.smartaxus.vpn.local.cloud.IdentityKey;
import com.smartaxus.vpn.local.cloud.IdentityKeyStore;
import com.smartaxus.vpn.local.common.ApiException;
import com.smartaxus.vpn.local.common.Sql;
import com.smartaxus.vpn.local.devicelist.DeviceListService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * This Local Server's registration with Smart Axus Cloud (D-SVPN-024, slice 2.1 contract).
 *
 * <ul>
 * <li>An Owner or Administrator registers with a one-time server code from the Cloud console. The
 * server signs a proof with its identity key and sends only the public key. The code is used for
 * that one request and is never stored or logged.</li>
 * <li>While pending or approved, the server asks Cloud for its status every minute with a signed
 * request. Only Cloud's answer changes the status: when Cloud cannot be reached, the last known
 * status stays and the failure is recorded.</li>
 * <li>After Cloud rejected or revoked the server, a reset makes a new identity key and ends the
 * registration, so the server can register again with a new code.</li>
 * </ul>
 */
@Service
public class RegistrationService {

    /** First line of the signed message, as Cloud expects (ServerRegistrationService.PROOF_CONTEXT). */
    public static final String PROOF_CONTEXT = "smartvpn-server-register-v1";

    private static final Logger log = LoggerFactory.getLogger(RegistrationService.class);
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}");
    /** Cloud's code alphabet (EnrollmentCodes.ALPHABET): no look-alikes. */
    private static final String CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    private static final int CODE_LENGTH = 12;
    private static final String TARGET = "SERVER";

    private static final String SELECT = """
            SELECT id, server_id, tenant_id, server_name, identity_key_id, cloud_url, status, registered_at,
                   registered_by, status_changed_at, last_attempt_at, last_contact_at, last_error
            FROM registrations WHERE reset_at IS NULL
            """;

    private record Row(UUID id, UUID serverId, UUID tenantId, String serverName, String identityKeyId, String cloudUrl,
            RegistrationState state, Instant registeredAt, UUID registeredBy, Instant statusChangedAt,
            Instant lastAttemptAt, Instant lastContactAt, String lastError) {
    }

    private static final RowMapper<Row> ROW = (rs, n) -> new Row(Sql.uuid(rs, "id"), Sql.uuid(rs, "server_id"),
            Sql.uuid(rs, "tenant_id"), rs.getString("server_name"), rs.getString("identity_key_id"),
            rs.getString("cloud_url"), RegistrationState.valueOf(rs.getString("status")),
            Sql.instant(rs, "registered_at"), Sql.uuid(rs, "registered_by"), Sql.instant(rs, "status_changed_at"),
            Sql.instant(rs, "last_attempt_at"), Sql.instant(rs, "last_contact_at"), rs.getString("last_error"));

    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final Clock clock;
    private final IdentityKeyStore keys;
    private final CloudClient cloud;
    private final DeviceListService deviceList;
    private final TransactionTemplate tx;

    public RegistrationService(JdbcClient jdbc, AuditLog audit, Clock clock, IdentityKeyStore keys,
            CloudConnection connection, DeviceListService deviceList, PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.clock = clock;
        this.keys = keys;
        // Without a Cloud address the server still runs (local sign-in, the saved device list), but
        // cannot register.
        this.cloud = connection.client().orElse(null);
        this.deviceList = deviceList;
        this.tx = new TransactionTemplate(transactions);
    }

    /**
     * Where this server stands, as the dashboard shows it.
     *
     * @param state NOT_REGISTERED, or the status Cloud last gave
     * @param identityKeyId the current identity key's ID, to compare with what the Cloud console shows
     * @param lastError why the last attempt to reach Cloud failed, as a fixed word; null if it worked
     */
    public record View(RegistrationState state, boolean cloudConfigured, String cloudUrl, String identityKeyId,
            UUID serverId, UUID tenantId, String serverName, Instant registeredAt, UUID registeredBy,
            Instant statusChangedAt, Instant lastAttemptAt, Instant lastContactAt, String lastError) {
    }

    public View view() {
        Optional<Row> current = current();
        String cloudUrl = cloud == null ? null : cloud.base().toString();
        if (current.isEmpty()) {
            return new View(RegistrationState.NOT_REGISTERED, cloud != null, cloudUrl, keys.current().keyId(), null,
                    null, null, null, null, null, null, null, null);
        }
        Row r = current.get();
        return new View(r.state(), cloud != null, cloudUrl, keys.current().keyId(), r.serverId(), r.tenantId(),
                r.serverName(), r.registeredAt(), r.registeredBy(), r.statusChangedAt(), r.lastAttemptAt(),
                r.lastContactAt(), r.lastError());
    }

    private Optional<Row> current() {
        return jdbc.sql(SELECT).query(ROW).optional();
    }

    /** The exact text Cloud expects to be signed. Fields are joined by line feeds; none can contain one. */
    static String proofMessage(String normalizedCode, String identityPublicKey, String serverName, String timestamp) {
        return String.join("\n", PROOF_CONTEXT, normalizedCode, identityPublicKey, serverName, timestamp);
    }

    /** The code as typed, without dashes and spaces and in upper case; null if it cannot be a code. */
    static String normalizeCode(String typed) {
        if (typed == null || typed.length() > 64) {
            return null;
        }
        StringBuilder sb = new StringBuilder(CODE_LENGTH);
        for (char c : typed.toCharArray()) {
            if (c == '-' || c == ' ') {
                continue;
            }
            char upper = Character.toUpperCase(c);
            if (CODE_ALPHABET.indexOf(upper) < 0 || sb.length() == CODE_LENGTH) {
                return null;
            }
            sb.append(upper);
        }
        return sb.length() == CODE_LENGTH ? sb.toString() : null;
    }

    /** Registers this server with Cloud. One at a time, and only when it has no registration. */
    public synchronized View register(AdminPrincipal admin, String code, String serverNameInput) {
        if (cloud == null) {
            throw ApiException.conflict("cloud_not_configured", "This server has no Cloud address. It is set when the "
                    + "server is installed (SMARTVPN_CLOUD_URL).");
        }
        if (current().isPresent()) {
            throw ApiException.conflict("already_registered", "This server is already registered with Cloud.");
        }
        String serverName = serverNameInput == null ? null : serverNameInput.strip();
        if (serverName == null || !NAME.matcher(serverName).matches()) {
            throw ApiException.badRequest("validation_failed", "The server name must have 1 to 63 letters, digits, "
                    + "spaces, dots, underscores or dashes, and start with a letter or digit.");
        }
        String normalized = normalizeCode(code);
        if (normalized == null) {
            throw ApiException.badRequest("validation_failed",
                    "A server code has 12 letters and digits, shown as XXXX-XXXX-XXXX.");
        }
        IdentityKey key = keys.current();
        String timestamp = clock.instant().toString();
        String proof = Base64.getUrlEncoder().withoutPadding().encodeToString(key.sign(
                proofMessage(normalized, key.publicKeyBase64(), serverName, timestamp)
                        .getBytes(StandardCharsets.UTF_8)));
        CloudClient.Registered registered;
        try {
            registered = cloud.register(CloudClient.registerBody(normalized, serverName, key.publicKeyBase64(),
                    timestamp, proof));
        } catch (CloudException e) {
            if (e.kind() == CloudException.Kind.REFUSED && "identity_key_in_use".equals(e.error())) {
                // Cloud already has this key: most likely an earlier attempt reached Cloud but its answer
                // was lost. A signed status request says which server it is.
                Optional<View> recovered = recover(admin, key);
                if (recovered.isPresent()) {
                    return recovered.get();
                }
            }
            audit.recordIndependently(AuditRecord.failure(ActorType.ADMIN, admin.userId(),
                    AuditAction.REGISTRATION_REQUESTED, TARGET, null, e.reason()));
            throw answerFor(e);
        }
        if (!key.keyId().equals(registered.identityKeyId())) {
            audit.recordIndependently(AuditRecord.failure(ActorType.ADMIN, admin.userId(),
                    AuditAction.REGISTRATION_REQUESTED, TARGET, registered.serverId(), "cloud_bad_answer"));
            throw new ApiException(HttpStatus.BAD_GATEWAY, "cloud_bad_answer",
                    "Cloud's answer named another identity key. Nothing was saved.");
        }
        store(admin, registered.serverId(), registered.tenantId(), serverName, key.keyId(),
                RegistrationState.valueOf(registered.status()), Map.of());
        return view();
    }

    private Optional<View> recover(AdminPrincipal admin, IdentityKey key) {
        try {
            CloudClient.Status status = cloud.status(key);
            store(admin, status.serverId(), status.tenantId(), status.name(), key.keyId(),
                    RegistrationState.valueOf(status.status()), Map.of("recovered", "true"));
            return Optional.of(view());
        } catch (CloudException e) {
            return Optional.empty();
        }
    }

    private void store(AdminPrincipal admin, UUID serverId, UUID tenantId, String serverName, String keyId,
            RegistrationState state, Map<String, String> extra) {
        Instant now = clock.instant();
        tx.executeWithoutResult(s -> {
            jdbc.sql("""
                            INSERT INTO registrations (server_id, tenant_id, server_name, identity_key_id, cloud_url,
                                                       status, registered_at, registered_by, status_changed_at,
                                                       last_attempt_at, last_contact_at)
                            VALUES (:serverId, :tenantId, :name, :keyId, :url, :status, :now, :by, :now, :now, :now)
                            """)
                    .param("serverId", serverId)
                    .param("tenantId", tenantId)
                    .param("name", serverName)
                    .param("keyId", keyId)
                    .param("url", cloud.base().toString())
                    .param("status", state.name())
                    .param("now", Sql.ts(now))
                    .param("by", admin.userId())
                    .update();
            Map<String, String> details = new LinkedHashMap<>(extra);
            details.put("tenantId", tenantId.toString());
            details.put("identityKeyId", keyId);
            details.put("status", state.name());
            audit.record(AuditRecord.success(ActorType.ADMIN, admin.userId(), AuditAction.REGISTRATION_REQUESTED,
                    TARGET, serverId).with(details));
        });
    }

    /** What the dashboard is told when Cloud refused or could not be reached. Never Cloud's raw text. */
    private static ApiException answerFor(CloudException e) {
        if (e.kind() == CloudException.Kind.UNREACHABLE) {
            return new ApiException(HttpStatus.BAD_GATEWAY, "cloud_unreachable", "Smart Axus Cloud could not be "
                    + "reached. Check this server's Internet connection and the Cloud address set at installation.");
        }
        if (e.kind() == CloudException.Kind.BAD_ANSWER) {
            return new ApiException(HttpStatus.BAD_GATEWAY, "cloud_bad_answer",
                    "Smart Axus Cloud's answer could not be understood. Nothing was saved.");
        }
        String error = e.error() == null ? "" : e.error();
        return switch (error) {
            case "invalid_enrollment_code" -> ApiException.badRequest("invalid_server_code", "Cloud did not accept the "
                    + "server code. It may be mistyped, already used, expired or revoked, or it may be a device code. "
                    + "Make a new server code in the Cloud console.");
            case "timestamp_out_of_range" -> ApiException.badRequest("clock_wrong", "This server's clock differs from "
                    + "Cloud's by more than 10 minutes. Correct the clock and try again.");
            case "identity_key_in_use" -> ApiException.conflict("identity_key_in_use", "Cloud already has a server "
                    + "with this server's identity key, and it is not usable. If it was rejected or revoked in the "
                    + "Cloud console, wait for this server to see that, then reset the registration.");
            default -> e.status() == 429
                    ? new ApiException(HttpStatus.TOO_MANY_REQUESTS, "cloud_rate_limited", "Cloud refused for now "
                            + "after too many attempts. Try again in a few minutes.")
                    : new ApiException(HttpStatus.BAD_GATEWAY, "cloud_refused",
                            "Cloud refused the registration (" + e.reason() + ").");
        };
    }

    /** Asks Cloud now. Also what the dashboard's "check now" calls. */
    @Scheduled(fixedDelayString = "${smartvpn.local.cloud.status-interval}",
            initialDelayString = "${smartvpn.local.cloud.status-interval}")
    public synchronized void check() {
        Optional<Row> current = current();
        if (cloud == null || current.isEmpty() || current.get().state().isFinal()) {
            return;
        }
        Row r = current.get();
        Instant now = clock.instant();
        RegistrationState seen = null;
        String error = null;
        try {
            CloudClient.Status status = cloud.status(keys.current());
            if (!status.serverId().equals(r.serverId())) {
                error = "unexpected_server";
            } else {
                seen = RegistrationState.valueOf(status.status());
            }
        } catch (CloudException e) {
            // A refusal that names this server's end is Cloud's answer; anything else changes nothing.
            if ("server_revoked".equals(e.error())) {
                seen = RegistrationState.REVOKED;
            } else if ("server_rejected".equals(e.error())) {
                seen = RegistrationState.REJECTED;
            } else {
                error = e.reason();
            }
        }
        if (seen != null && !r.state().canMoveTo(seen)) {
            error = seen == r.state() ? null : "status_went_back";
            seen = error == null ? seen : null;
        }
        record(r, seen, error, now);
    }

    private void record(Row r, RegistrationState seen, String error, Instant now) {
        boolean answered = seen != null;
        boolean changed = answered && seen != r.state();
        tx.executeWithoutResult(s -> {
            jdbc.sql("""
                            UPDATE registrations
                            SET status = :status, status_changed_at = :changedAt, last_attempt_at = :now,
                                last_contact_at = CASE WHEN :answered THEN CAST(:now AS timestamptz)
                                                       ELSE last_contact_at END,
                                last_error = CAST(:error AS text)
                            WHERE id = :id AND reset_at IS NULL
                            """)
                    .param("status", (changed ? seen : r.state()).name())
                    .param("changedAt", Sql.ts(changed ? now : r.statusChangedAt()))
                    .param("now", Sql.ts(now))
                    .param("answered", answered)
                    .param("error", error)
                    .param("id", r.id())
                    .update();
            if (changed) {
                audit.record(AuditRecord.success(ActorType.SYSTEM, null, AuditAction.REGISTRATION_STATUS_CHANGED,
                        TARGET, r.serverId()).with(Map.of("from", r.state().name(), "to", seen.name())));
            }
        });
        if (changed) {
            log.info("Cloud says this server is now {} (was {}).", seen, r.state());
        } else if (error != null && !error.equals(r.lastError())) {
            log.warn("Could not get this server's status from Cloud: {}. The last known status, {}, stays.", error,
                    r.state());
        }
    }

    /**
     * Ends a registration that Cloud rejected or revoked, and makes a new identity key, because Cloud
     * never accepts the old one again (D-SVPN-024 point 5).
     */
    public synchronized View reset(AdminPrincipal admin) {
        Row r = current().orElseThrow(() -> ApiException.conflict("not_registered",
                "This server has no registration to reset."));
        if (!r.state().isFinal()) {
            audit.recordIndependently(AuditRecord.failure(ActorType.ADMIN, admin.userId(),
                    AuditAction.REGISTRATION_RESET, TARGET, r.serverId(), "registration_still_valid"));
            throw ApiException.conflict("registration_still_valid", "Only a registration that Cloud rejected or revoked "
                    + "can be reset. To replace this server, revoke it in the Cloud console first.");
        }
        IdentityKey fresh = keys.replace();
        Instant now = clock.instant();
        tx.executeWithoutResult(s -> {
            jdbc.sql("UPDATE registrations SET reset_at = :now, reset_by = :by WHERE id = :id AND reset_at IS NULL")
                    .param("now", Sql.ts(now)).param("by", admin.userId()).param("id", r.id()).update();
            audit.record(AuditRecord.success(ActorType.ADMIN, admin.userId(), AuditAction.REGISTRATION_RESET, TARGET,
                    r.serverId()).with(Map.of("status", r.state().name())));
            // The saved device list belonged to this registration; the next one may be in another tenant.
            deviceList.clear();
            audit.record(AuditRecord.success(ActorType.ADMIN, admin.userId(), AuditAction.IDENTITY_CREATED, null, null)
                    .with(Map.of("identityKeyId", fresh.keyId(), "replaces", r.identityKeyId())));
        });
        return view();
    }
}
