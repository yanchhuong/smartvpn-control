package com.smartaxus.vpn.local.cloud;

import java.nio.file.Path;
import java.util.Map;

import com.smartaxus.vpn.local.audit.AuditAction;
import com.smartaxus.vpn.local.audit.AuditLog;
import com.smartaxus.vpn.local.audit.AuditRecord;
import com.smartaxus.vpn.local.audit.AuditRecord.ActorType;
import com.smartaxus.vpn.local.config.LocalProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Holds this server's identity key. It is loaded, or made the first time, when the API starts; the
 * API does not start if the key folder is not set or not safe (IdentityKey's checks).
 */
@Component
public class IdentityKeyStore {

    private static final Logger log = LoggerFactory.getLogger(IdentityKeyStore.class);

    private final Path dir;
    private final AuditLog audit;
    private final boolean createdAtStart;
    private volatile IdentityKey key;

    public IdentityKeyStore(LocalProperties properties, AuditLog audit) {
        String folder = properties.cloud() == null ? null : properties.cloud().keyDir();
        if (folder == null || folder.isBlank()) {
            throw new IllegalStateException("Set SMARTVPN_KEY_DIR (smartvpn.local.cloud.key-dir): the folder that holds "
                    + "this server's identity key. It is made with mode 700 if it does not exist.");
        }
        this.dir = Path.of(folder).toAbsolutePath();
        this.audit = audit;
        IdentityKey.Loaded loaded = IdentityKey.loadOrCreate(dir);
        this.key = loaded.key();
        this.createdAtStart = loaded.created();
        if (createdAtStart) {
            log.warn("Made this server's identity key {} in {}. Back up this folder separately from the database: "
                    + "without it the server must register with Cloud again.", key.keyId(), dir);
        }
    }

    public IdentityKey current() {
        return key;
    }

    /** Makes a new key, replacing the current one. The caller audits why. */
    public synchronized IdentityKey replace() {
        key = IdentityKey.replace(dir);
        log.warn("Made a new identity key {} in {}, replacing the old one.", key.keyId(), dir);
        return key;
    }

    @EventListener(ApplicationReadyEvent.class)
    void auditCreation() {
        if (createdAtStart) {
            audit.record(AuditRecord.success(ActorType.SYSTEM, null, AuditAction.IDENTITY_CREATED, null, null)
                    .with(Map.of("identityKeyId", key.keyId())));
        }
    }
}
