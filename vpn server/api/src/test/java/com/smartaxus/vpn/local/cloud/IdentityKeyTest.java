package com.smartaxus.vpn.local.cloud;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** P2.1-12: the identity key is made here, kept in a file only this service can read, and checked at every start. */
class IdentityKeyTest {

    @TempDir
    Path temp;

    @Test
    void aNewKeyIsMadeWithSafeModesAndLoadsAgain() throws Exception {
        Path dir = temp.resolve("keys");
        IdentityKey.Loaded made = IdentityKey.loadOrCreate(dir);
        assertThat(made.created()).isTrue();
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(dir))).isEqualTo("rwx------");
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve(IdentityKey.PRIVATE_FILE))))
                .isEqualTo("rw-------");
        assertThat(Files.readString(dir.resolve(IdentityKey.PRIVATE_FILE))).startsWith("-----BEGIN PRIVATE KEY-----");
        assertThat(Files.readString(dir.resolve(IdentityKey.PUBLIC_FILE)).strip())
                .isEqualTo(made.key().publicKeyBase64()).hasSize(44);
        assertThat(made.key().keyId()).hasSize(43);
        // Nothing but the two files, and no temporary file left behind.
        try (var files = Files.list(dir)) {
            assertThat(files.map(p -> p.getFileName().toString()).sorted().toList())
                    .containsExactly(IdentityKey.PRIVATE_FILE, IdentityKey.PUBLIC_FILE);
        }

        IdentityKey.Loaded again = IdentityKey.loadOrCreate(dir);
        assertThat(again.created()).isFalse();
        assertThat(again.key().keyId()).isEqualTo(made.key().keyId());
        byte[] message = "hello".getBytes(StandardCharsets.US_ASCII);
        assertThat(IdentityKey.verify(Base64.getDecoder().decode(made.key().publicKeyBase64()), message,
                again.key().sign(message))).isTrue();
        assertThat(again.key().toString()).doesNotContain(Files.readString(dir.resolve(IdentityKey.PRIVATE_FILE))
                .lines().skip(1).findFirst().orElseThrow());
    }

    @Test
    void aKeyFileOthersCanReadIsRefused() throws Exception {
        Path dir = temp.resolve("keys");
        IdentityKey.loadOrCreate(dir);
        Files.setPosixFilePermissions(dir.resolve(IdentityKey.PRIVATE_FILE), PosixFilePermissions.fromString("rw-r--r--"));
        assertThatThrownBy(() -> IdentityKey.loadOrCreate(dir)).hasMessageContaining("mode 600");
    }

    @Test
    void aFolderOthersCanEnterIsRefused() throws Exception {
        Path dir = temp.resolve("keys");
        IdentityKey.loadOrCreate(dir);
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"));
        assertThatThrownBy(() -> IdentityKey.loadOrCreate(dir)).hasMessageContaining("mode 700");
    }

    @Test
    void linksAreRefused() throws Exception {
        Path real = temp.resolve("real");
        IdentityKey.loadOrCreate(real);
        // A folder that is a link.
        Path linkedDir = temp.resolve("linked");
        Files.createSymbolicLink(linkedDir, real);
        assertThatThrownBy(() -> IdentityKey.loadOrCreate(linkedDir)).hasMessageContaining("not a link");
        // A key file that is a link, in a safe folder.
        Path dir = temp.resolve("keys");
        IdentityKey.loadOrCreate(dir);
        Files.delete(dir.resolve(IdentityKey.PRIVATE_FILE));
        Files.createSymbolicLink(dir.resolve(IdentityKey.PRIVATE_FILE), real.resolve(IdentityKey.PRIVATE_FILE));
        assertThatThrownBy(() -> IdentityKey.loadOrCreate(dir)).hasMessageContaining("not a link");
    }

    @Test
    void filesThatDoNotBelongTogetherAreRefused() throws Exception {
        Path one = temp.resolve("one");
        Path two = temp.resolve("two");
        IdentityKey.loadOrCreate(one);
        IdentityKey.loadOrCreate(two);
        Files.copy(two.resolve(IdentityKey.PUBLIC_FILE), one.resolve(IdentityKey.PUBLIC_FILE),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        assertThatThrownBy(() -> IdentityKey.loadOrCreate(one)).hasMessageContaining("do not belong together");
        // Only one of the two files.
        Files.delete(two.resolve(IdentityKey.PUBLIC_FILE));
        assertThatThrownBy(() -> IdentityKey.loadOrCreate(two)).hasMessageContaining("only one of");
    }

    @Test
    void aBrokenKeyFileIsRefusedWithoutShowingItsContent() throws Exception {
        Path dir = temp.resolve("keys");
        IdentityKey.loadOrCreate(dir);
        Files.writeString(dir.resolve(IdentityKey.PRIVATE_FILE), "-----BEGIN PRIVATE KEY-----\nTOP-SECRET-GARBAGE\n"
                + "-----END PRIVATE KEY-----\n");
        assertThatThrownBy(() -> IdentityKey.loadOrCreate(dir)).hasMessageContaining("does not hold")
                .hasMessageNotContaining("TOP-SECRET");
    }

    @Test
    void replaceMakesANewKey() {
        Path dir = temp.resolve("keys");
        IdentityKey first = IdentityKey.loadOrCreate(dir).key();
        IdentityKey second = IdentityKey.replace(dir);
        assertThat(second.keyId()).isNotEqualTo(first.keyId());
        assertThat(IdentityKey.loadOrCreate(dir).key().keyId()).isEqualTo(second.keyId());
    }
}
