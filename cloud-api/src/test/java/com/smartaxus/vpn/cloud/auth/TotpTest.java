package com.smartaxus.vpn.cloud.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import org.junit.jupiter.api.Test;

class TotpTest {

    /** The shared secret of RFC 6238's test vectors (SHA-1). */
    private static final byte[] SECRET = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @Test
    void codesMatchTheRfc6238TestVectors() {
        // RFC 6238 appendix B gives 8 digits; a 6-digit code is the last 6 of them.
        assertThat(codeAt(59)).isEqualTo("287082");
        assertThat(codeAt(1111111109L)).isEqualTo("081804");
        assertThat(codeAt(1111111111L)).isEqualTo("050471");
        assertThat(codeAt(1234567890L)).isEqualTo("005924");
        assertThat(codeAt(2000000000L)).isEqualTo("279037");
        assertThat(codeAt(20000000000L)).isEqualTo("353130");
    }

    @Test
    void aCodeIsAcceptedOnceWithOneStepOfDrift() {
        Instant now = Instant.ofEpochSecond(1234567890L);
        long step = Totp.step(now);
        assertThat(Totp.match(SECRET, Totp.code(SECRET, step), now, null)).isEqualTo(new Totp.Match.Accepted(step));
        assertThat(Totp.match(SECRET, Totp.code(SECRET, step - 1), now, null))
                .isEqualTo(new Totp.Match.Accepted(step - 1));
        assertThat(Totp.match(SECRET, Totp.code(SECRET, step + 1), now, null))
                .isEqualTo(new Totp.Match.Accepted(step + 1));
        assertThat(Totp.match(SECRET, Totp.code(SECRET, step - 2), now, null)).isInstanceOf(Totp.Match.Wrong.class);
        assertThat(Totp.match(SECRET, Totp.code(SECRET, step + 2), now, null)).isInstanceOf(Totp.Match.Wrong.class);
        // Used already: the same step, or an earlier one.
        assertThat(Totp.match(SECRET, Totp.code(SECRET, step), now, step)).isInstanceOf(Totp.Match.Reused.class);
        assertThat(Totp.match(SECRET, Totp.code(SECRET, step - 1), now, step)).isInstanceOf(Totp.Match.Reused.class);
        assertThat(Totp.match(SECRET, Totp.code(SECRET, step + 1), now, step))
                .isEqualTo(new Totp.Match.Accepted(step + 1));
    }

    @Test
    void anythingThatIsNotSixDigitsIsWrong() {
        Instant now = Instant.ofEpochSecond(59);
        for (String code : new String[] {null, "", "28708", "2870822", "28708a", " 287082", "２８７０８２"}) {
            assertThat(Totp.match(SECRET, code, now, null)).as(String.valueOf(code))
                    .isInstanceOf(Totp.Match.Wrong.class);
        }
    }

    @Test
    void base32RoundTripsAndRefusesOtherCharacters() {
        // RFC 4648 test vectors, without padding.
        assertThat(Base32.encode("foobar".getBytes(StandardCharsets.US_ASCII))).isEqualTo("MZXW6YTBOI");
        assertThat(Base32.encode("fooba".getBytes(StandardCharsets.US_ASCII))).isEqualTo("MZXW6YTB");
        assertThat(Base32.encode("f".getBytes(StandardCharsets.US_ASCII))).isEqualTo("MY");
        assertThat(Base32.decode("MZXW6YTBOI")).isEqualTo("foobar".getBytes(StandardCharsets.US_ASCII));
        assertThat(Base32.decode("mzxw 6ytb oi==")).isEqualTo("foobar".getBytes(StandardCharsets.US_ASCII));
        assertThat(Base32.decode(Base32.encode(SECRET))).isEqualTo(SECRET);
        assertThatThrownBy(() -> Base32.decode("MZXW6YTB0I")).isInstanceOf(IllegalArgumentException.class);
    }

    private static String codeAt(long epochSecond) {
        return Totp.code(SECRET, Totp.step(Instant.ofEpochSecond(epochSecond)));
    }
}
