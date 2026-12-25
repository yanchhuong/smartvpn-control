package com.smartaxus.vpn.cloud.signing;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;

/**
 * The file holding Cloud's online signing key (D-SVPN-019): PKCS#8 PEM, readable by its owner only.
 * The key is made on the Cloud server and never leaves it; only its public half is carried to the
 * offline computer to be signed into the key set. It is never put in the database, an environment
 * variable or a log.
 */
public final class SigningKeyFile {

    private static final Set<PosixFilePermission> OPEN = EnumSet.of(
            PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE, PosixFilePermission.GROUP_EXECUTE,
            PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE);

    private SigningKeyFile() {
    }

    /** Reads the key. Refuses a file that others than its owner can read or change. */
    public static PrivateKey read(Path file) throws IOException {
        try {
            Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(file);
            if (permissions.stream().anyMatch(OPEN::contains)) {
                throw new IllegalStateException("The signing key file " + file + " can be read or changed by others ("
                        + PosixFilePermissions.toString(permissions) + "). Make it readable by its owner only: "
                        + "chmod 600 " + file);
            }
        } catch (UnsupportedOperationException e) {
            // No POSIX permissions here: the folder's access list protects the file.
        }
        try {
            return SigningKeys.fromPem(Files.readString(file, StandardCharsets.US_ASCII));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("The signing key file " + file + " is " + e.getMessage(), e);
        }
    }

    /** Writes a new key file, readable by its owner only. Never replaces an existing file. */
    public static void create(Path file, PrivateKey key) throws IOException {
        byte[] pem = SigningKeys.toPem(key).getBytes(StandardCharsets.US_ASCII);
        try (SeekableByteChannel channel = openNew(file)) {
            ByteBuffer bytes = ByteBuffer.wrap(pem);
            while (bytes.hasRemaining()) {
                channel.write(bytes);
            }
        } catch (FileAlreadyExistsException e) {
            throw new IllegalStateException("The file " + file + " already exists. Nothing was written.");
        } finally {
            Arrays.fill(pem, (byte) 0);
        }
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
