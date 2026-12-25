package com.smartaxus.vpn.local.cloud;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Set;

import com.smartaxus.vpn.local.common.Hashes;

/**
 * This Local Server's identity key (D-SVPN-024): an Ed25519 key pair made here. The private key
 * never leaves its file and this object: it is not in the database, logs or API answers, and only
 * the public key and its ID are sent to Cloud.
 *
 * <p>Two files in one folder: {@value #PRIVATE_FILE} (PKCS#8 PEM, mode 600) and
 * {@value #PUBLIC_FILE} (the raw public key in standard Base64, mode 644). The folder has mode 700.
 * Both must belong to the user the service runs as. Before using them, the server refuses a folder
 * or a file that is a symbolic link, belongs to another user, or can be read or changed by others,
 * and a public key that does not match the private one: it stops rather than use a key someone else
 * could have read or replaced.
 */
public final class IdentityKey {

    public static final String PRIVATE_FILE = "identity.key";
    public static final String PUBLIC_FILE = "identity.pub";
    public static final int KEY_BYTES = 32;

    private static final Set<PosixFilePermission> DIR_MODE = PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> PRIVATE_MODE = PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> PUBLIC_MODE = PosixFilePermissions.fromString("rw-r--r--");
    private static final Set<PosixFilePermission> OTHERS_WRITE = EnumSet.of(PosixFilePermission.GROUP_WRITE,
            PosixFilePermission.OTHERS_WRITE);
    private static final String PEM_BEGIN = "-----BEGIN PRIVATE KEY-----";
    private static final String PEM_END = "-----END PRIVATE KEY-----";
    private static final byte[] ED25519_X509_PREFIX = {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    private final PrivateKey privateKey;
    private final byte[] publicKey;
    private final String keyId;

    private IdentityKey(PrivateKey privateKey, byte[] publicKey) {
        this.privateKey = privateKey;
        this.publicKey = publicKey.clone();
        this.keyId = keyIdOf(publicKey);
    }

    /** The outcome of {@link #loadOrCreate}: the key, and whether it was made just now. */
    public record Loaded(IdentityKey key, boolean created) {
    }

    /**
     * The key in {@code dir}, after checking the folder and both files. Makes the folder and a new
     * key if there is no key yet. Fails, and the server does not start, if anything is unsafe.
     */
    public static Loaded loadOrCreate(Path dir) {
        requirePosix(dir);
        try {
            if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
                Files.createDirectories(dir.getParent() == null ? dir : dir.getParent());
                Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(DIR_MODE));
                Files.setPosixFilePermissions(dir, DIR_MODE); // in case the umask removed bits
            }
            checkDirectory(dir);
            Path privateFile = dir.resolve(PRIVATE_FILE);
            Path publicFile = dir.resolve(PUBLIC_FILE);
            boolean hasPrivate = Files.exists(privateFile, LinkOption.NOFOLLOW_LINKS);
            boolean hasPublic = Files.exists(publicFile, LinkOption.NOFOLLOW_LINKS);
            if (!hasPrivate && !hasPublic) {
                return new Loaded(create(dir), true);
            }
            if (!hasPrivate || !hasPublic) {
                throw new IllegalStateException("The identity key folder " + dir + " has only one of " + PRIVATE_FILE
                        + " and " + PUBLIC_FILE + ". Restore the missing file from a backup, or, if this server "
                        + "is not registered, remove the folder so a new key is made.");
            }
            return new Loaded(load(dir), false);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read or make the identity key in " + dir, e);
        }
    }

    /**
     * Makes a new key pair in {@code dir}, replacing the old one. Used after Cloud rejected or
     * revoked this server, because Cloud never accepts the old key again (D-SVPN-024 point 5).
     */
    public static IdentityKey replace(Path dir) {
        requirePosix(dir);
        try {
            checkDirectory(dir);
            return create(dir);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not make a new identity key in " + dir, e);
        }
    }

    private static IdentityKey create(Path dir) throws IOException {
        KeyPair pair;
        try {
            pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("This Java runtime cannot make Ed25519 keys", e);
        }
        byte[] raw = rawPublicKey(pair.getPublic());
        String pem = PEM_BEGIN + "\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPrivate().getEncoded())
                + "\n" + PEM_END + "\n";
        // Each file is written beside its final name with its final mode, then moved into place, so
        // a crash never leaves a half-written key and the private key is never readable by others.
        writeAtomically(dir, PRIVATE_FILE, pem.getBytes(StandardCharsets.US_ASCII), PRIVATE_MODE);
        writeAtomically(dir, PUBLIC_FILE, (Base64.getEncoder().encodeToString(raw) + "\n")
                .getBytes(StandardCharsets.US_ASCII), PUBLIC_MODE);
        return new IdentityKey(pair.getPrivate(), raw);
    }

    private static IdentityKey load(Path dir) throws IOException {
        Path privateFile = dir.resolve(PRIVATE_FILE);
        Path publicFile = dir.resolve(PUBLIC_FILE);
        checkFile(privateFile, true);
        checkFile(publicFile, false);
        PrivateKey privateKey = parsePrivateKey(Files.readString(privateFile, StandardCharsets.US_ASCII), privateFile);
        byte[] publicKey = decodePublicKey(Files.readString(publicFile, StandardCharsets.US_ASCII).strip());
        if (publicKey == null) {
            throw new IllegalStateException(publicFile + " does not hold an Ed25519 public key.");
        }
        IdentityKey key = new IdentityKey(privateKey, publicKey);
        byte[] probe = "smartvpn-local-identity-check".getBytes(StandardCharsets.US_ASCII);
        if (!verify(publicKey, probe, key.sign(probe))) {
            throw new IllegalStateException("The identity key files in " + dir + " do not belong together: the public "
                    + "key is not the private key's. Restore both from the same backup.");
        }
        return key;
    }

    // ---- What the rest of the server may use ---------------------------------------------------

    /** The public key as Cloud expects it: standard Base64 of the raw 32 bytes. */
    public String publicKeyBase64() {
        return Base64.getEncoder().encodeToString(publicKey);
    }

    /** Base64url, without padding, of the SHA-256 of the raw public key: the {@code kid} in each request. */
    public String keyId() {
        return keyId;
    }

    /** An Ed25519 signature of {@code message} with the private key. */
    public byte[] sign(byte[] message) {
        try {
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(privateKey);
            signer.update(message);
            return signer.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not sign with the identity key", e);
        }
    }

    @Override
    public String toString() {
        return "IdentityKey[keyId=" + keyId + ", private key not shown]";
    }

    // ---- Checks --------------------------------------------------------------------------------

    private static void requirePosix(Path dir) {
        if (!FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            throw new IllegalStateException("The identity key needs a file system with Unix permissions, to keep the "
                    + "private key readable only by this service. " + dir + " is not on one.");
        }
    }

    private static void checkDirectory(Path dir) throws IOException {
        PosixFileAttributes a = attributes(dir);
        if (a.isSymbolicLink() || !a.isDirectory()) {
            throw new IllegalStateException("The identity key folder " + dir + " must be a real folder, not a link.");
        }
        requireOwnedByMe(dir, a.owner());
        if (!a.permissions().equals(DIR_MODE)) {
            throw new IllegalStateException("The identity key folder " + dir + " must have mode 700 (only its owner may "
                    + "enter it); it has " + PosixFilePermissions.toString(a.permissions()) + ".");
        }
    }

    private static void checkFile(Path file, boolean secret) throws IOException {
        PosixFileAttributes a = attributes(file);
        if (a.isSymbolicLink() || !a.isRegularFile()) {
            throw new IllegalStateException(file + " must be a regular file, not a link.");
        }
        requireOwnedByMe(file, a.owner());
        boolean unsafe = secret ? !a.permissions().equals(PRIVATE_MODE)
                : a.permissions().stream().anyMatch(OTHERS_WRITE::contains);
        if (unsafe) {
            throw new IllegalStateException(file + (secret ? " must have mode 600 (readable only by its owner)"
                    : " must not be writable by others") + "; it has " + PosixFilePermissions.toString(a.permissions())
                    + ".");
        }
    }

    private static PosixFileAttributes attributes(Path path) throws IOException {
        return Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)
                .readAttributes();
    }

    private static void requireOwnedByMe(Path path, UserPrincipal owner) throws IOException {
        UserPrincipal me = path.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByName(System.getProperty("user.name"));
        if (!owner.equals(me)) {
            throw new IllegalStateException(path + " belongs to " + owner.getName() + ", not to " + me.getName()
                    + ", the user this service runs as.");
        }
    }

    private static void writeAtomically(Path dir, String name, byte[] content, Set<PosixFilePermission> mode)
            throws IOException {
        Path temp = Files.createTempFile(dir, "." + name + "-", ".tmp", PosixFilePermissions.asFileAttribute(mode));
        try {
            Files.write(temp, content);
            Files.setPosixFilePermissions(temp, mode);
            try {
                Files.move(temp, dir.resolve(name), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, dir.resolve(name), StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    // ---- Encodings -----------------------------------------------------------------------------

    private static PrivateKey parsePrivateKey(String pem, Path file) {
        String body = pem.strip();
        if (!body.startsWith(PEM_BEGIN) || !body.endsWith(PEM_END)) {
            throw new IllegalStateException(file + " is not a PKCS#8 PEM private key.");
        }
        try {
            byte[] der = Base64.getMimeDecoder().decode(body.substring(PEM_BEGIN.length(), body.length()
                    - PEM_END.length()));
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            // The message names the file only: never anything read from it.
            throw new IllegalStateException(file + " does not hold an Ed25519 private key.");
        }
    }

    private static byte[] rawPublicKey(PublicKey key) {
        byte[] encoded = key.getEncoded();
        return Arrays.copyOfRange(encoded, encoded.length - KEY_BYTES, encoded.length);
    }

    /** The 32 bytes of a canonical standard-Base64 public key, or null. */
    static byte[] decodePublicKey(String base64) {
        if (base64 == null || base64.length() != 44) {
            return null;
        }
        try {
            byte[] raw = Base64.getDecoder().decode(base64);
            return raw.length == KEY_BYTES && Base64.getEncoder().encodeToString(raw).equals(base64) ? raw : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** The ID of a raw Ed25519 public key: Base64url without padding of its SHA-256, as Cloud and the Go Engine use. */
    public static String keyIdOf(byte[] publicKey) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Hashes.sha256(publicKey));
    }

    /** True if {@code signature} is the Ed25519 signature of {@code message} by {@code publicKey}. Never throws. */
    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        try {
            byte[] encoded = new byte[ED25519_X509_PREFIX.length + KEY_BYTES];
            System.arraycopy(ED25519_X509_PREFIX, 0, encoded, 0, ED25519_X509_PREFIX.length);
            System.arraycopy(publicKey, 0, encoded, ED25519_X509_PREFIX.length, KEY_BYTES);
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(encoded));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }
}
