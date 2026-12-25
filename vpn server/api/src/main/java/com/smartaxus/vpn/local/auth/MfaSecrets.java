package com.smartaxus.vpn.local.auth;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.smartaxus.vpn.local.config.LocalProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Encrypts local users' one-time-code secrets before they go into the database (AES-256-GCM),
 * so a copy of the database alone does not let anyone produce codes. The key is in a file outside
 * the database ({@code smartvpn.local.security.mfa-key-file}); the file is created, readable by its owner
 * only, when it does not exist. Each stored secret is bound to its user, so it cannot be moved to
 * another user's row.
 *
 * <p>Stored form: version byte, 12-byte nonce, ciphertext with tag.
 */
@Component
public class MfaSecrets {

    private static final Logger log = LoggerFactory.getLogger(MfaSecrets.class);
    private static final byte VERSION = 1;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final Path file;
    private final SecureRandom random = new SecureRandom();
    private volatile SecretKey key;

    public MfaSecrets(LocalProperties properties) {
        String configured = properties.security() == null ? null : properties.security().mfaKeyFile();
        if (configured == null || configured.isBlank()) {
            throw new IllegalStateException("smartvpn.local.security.mfa-key-file is not set (SMARTVPN_MFA_KEY_FILE). "
                    + "The API needs it to protect local users' two-step sign-in.");
        }
        this.file = Path.of(configured.strip());
    }

    public byte[] newSecret() {
        byte[] secret = new byte[Totp.SECRET_BYTES];
        random.nextBytes(secret);
        return secret;
    }

    public byte[] encrypt(UUID userId, byte[] secret) {
        byte[] nonce = new byte[NONCE_BYTES];
        random.nextBytes(nonce);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key(), new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(aad(userId));
            byte[] sealed = c.doFinal(secret);
            return ByteBuffer.allocate(1 + NONCE_BYTES + sealed.length).put(VERSION).put(nonce).put(sealed).array();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not encrypt a two-step sign-in secret", e);
        }
    }

    public byte[] decrypt(UUID userId, byte[] stored) {
        if (stored == null || stored.length < 1 + NONCE_BYTES + TAG_BITS / 8 || stored[0] != VERSION) {
            throw new IllegalStateException("The stored two-step sign-in secret of user " + userId + " is not readable");
        }
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(TAG_BITS, stored, 1, NONCE_BYTES));
            c.updateAAD(aad(userId));
            return c.doFinal(stored, 1 + NONCE_BYTES, stored.length - 1 - NONCE_BYTES);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("The two-step sign-in secret of user " + userId
                    + " does not decrypt with the key in " + file + " (another key file?)", e);
        }
    }

    private static byte[] aad(UUID userId) {
        return ("smartvpn-local-mfa/v1/user/" + userId).getBytes(StandardCharsets.UTF_8);
    }

    private SecretKey key() {
        SecretKey k = key;
        if (k == null) {
            synchronized (this) {
                if (key == null) {
                    key = load();
                }
                k = key;
            }
        }
        return k;
    }

    private SecretKey load() {
        try {
            if (Files.notExists(file)) {
                create();
            }
            byte[] raw = Base64.getDecoder().decode(Files.readString(file, StandardCharsets.US_ASCII).strip());
            if (raw.length != 32) {
                throw new IllegalStateException("The two-step sign-in key file " + file + " does not hold a 256-bit key");
            }
            SecretKey k = new SecretKeySpec(raw, "AES");
            Arrays.fill(raw, (byte) 0);
            return k;
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read the two-step sign-in key file " + file, e);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("The two-step sign-in key file " + file + " is not Base64");
        }
    }

    private void create() throws IOException {
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        byte[] content = Base64.getEncoder().encode(raw);
        Arrays.fill(raw, (byte) 0);
        Path dir = file.toAbsolutePath().getParent();
        if (dir != null && Files.notExists(dir)) {
            try {
                Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------")));
            } catch (UnsupportedOperationException e) {
                Files.createDirectories(dir);
            }
        }
        try (SeekableByteChannel channel = openNew(file)) {
            ByteBuffer bytes = ByteBuffer.wrap(content);
            while (bytes.hasRemaining()) {
                channel.write(bytes);
            }
        } catch (FileAlreadyExistsException e) {
            return; // made by another start at the same moment
        } finally {
            Arrays.fill(content, (byte) 0);
        }
        log.warn("Created the two-step sign-in key file {}. Back it up: without it every local user must set up "
                + "two-step sign-in again.", file.toAbsolutePath());
    }

    private static SeekableByteChannel openNew(Path file) throws IOException {
        EnumSet<StandardOpenOption> options = EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        try {
            return Files.newByteChannel(file, options,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            return Files.newByteChannel(file, options); // no POSIX permissions: the folder's access list protects it
        }
    }
}
