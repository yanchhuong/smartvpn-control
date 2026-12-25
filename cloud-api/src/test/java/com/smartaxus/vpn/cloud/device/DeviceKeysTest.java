package com.smartaxus.vpn.cloud.device;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;

class DeviceKeysTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void signaturesMatchTheRfc8032TestVectors() {
        // RFC 8032 section 7.1, test 1 (empty message) and test 2 (one byte).
        byte[] key1 = HEX.parseHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] sig1 = HEX.parseHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        assertThat(DeviceKeys.verify(key1, new byte[0], sig1)).isTrue();

        byte[] key2 = HEX.parseHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        byte[] sig2 = HEX.parseHex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                + "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        assertThat(DeviceKeys.verify(key2, HEX.parseHex("72"), sig2)).isTrue();

        // Another message, another key, a changed signature, wrong lengths: all refused, none throws.
        assertThat(DeviceKeys.verify(key2, HEX.parseHex("73"), sig2)).isFalse();
        assertThat(DeviceKeys.verify(key1, HEX.parseHex("72"), sig2)).isFalse();
        byte[] changed = sig2.clone();
        changed[10] ^= 1;
        assertThat(DeviceKeys.verify(key2, HEX.parseHex("72"), changed)).isFalse();
        assertThat(DeviceKeys.verify(key2, HEX.parseHex("72"), new byte[63])).isFalse();
        assertThat(DeviceKeys.verify(new byte[31], HEX.parseHex("72"), sig2)).isFalse();
        assertThat(DeviceKeys.verify(null, HEX.parseHex("72"), sig2)).isFalse();
        assertThat(DeviceKeys.verify(key2, HEX.parseHex("72"), null)).isFalse();
    }

    @Test
    void aKeyIsAcceptedOnlyInItsOneCanonicalForm() {
        byte[] raw = HEX.parseHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        String canonical = Base64.getEncoder().encodeToString(raw);
        assertThat(DeviceKeys.decode(canonical)).isEqualTo(raw);
        assertThat(DeviceKeys.encode(raw)).isEqualTo(canonical);

        assertThat(DeviceKeys.decode(null)).isNull();
        assertThat(DeviceKeys.decode("")).isNull();
        assertThat(DeviceKeys.decode(canonical.substring(0, 43))).isNull();                    // no padding
        // The URL-safe alphabet is another form of the same bytes: refused.
        byte[] special = raw.clone();
        special[0] = (byte) 0xfb;
        special[1] = (byte) 0xff;
        assertThat(Base64.getEncoder().encodeToString(special)).contains("+").contains("/");
        assertThat(DeviceKeys.decode(Base64.getEncoder().encodeToString(special))).isEqualTo(special);
        assertThat(DeviceKeys.decode(Base64.getUrlEncoder().encodeToString(special))).isNull();
        assertThat(DeviceKeys.decode(canonical + " ")).isNull();
        assertThat(DeviceKeys.decode(Base64.getEncoder().encodeToString(new byte[32]))).isNull(); // all zero
        assertThat(DeviceKeys.decode(Base64.getEncoder().encodeToString(new byte[31]) )).isNull();
        // The same 32 bytes with different unused bits in the last character: not canonical.
        char last = canonical.charAt(42);
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        String twisted = canonical.substring(0, 42) + alphabet.charAt(alphabet.indexOf(last) ^ 1) + "=";
        assertThat(DeviceKeys.decode(twisted)).isNull();
    }

    @Test
    void theKeyIdIsTheSha256OfTheKey() {
        byte[] raw = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
        String id = DeviceKeys.keyId(raw);
        assertThat(id).hasSize(43).matches("[A-Za-z0-9_-]+");
        assertThat(DeviceKeys.keyId(raw)).isEqualTo(id);
        byte[] other = raw.clone();
        other[0] ^= 1;
        assertThat(DeviceKeys.keyId(other)).isNotEqualTo(id);
    }
}
