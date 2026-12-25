package com.smartaxus.vpn.cloud.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

class RateLimiterTest {

    @Test
    void ipv6AddressesAreCountedByTheirNetwork() {
        // One host can use any address in its /64, so they must share a counter.
        assertThat(RateLimiter.network("2001:db8:1:2::1")).isEqualTo(RateLimiter.network("2001:db8:1:2:ffff::9"));
        assertThat(RateLimiter.network("2001:db8:1:2::1")).isNotEqualTo(RateLimiter.network("2001:db8:1:3::1"));
        assertThat(RateLimiter.network("2001:db8:1:2::1")).startsWith("v6/64:20010db800010002");
        // IPv4 addresses are counted one by one.
        assertThat(RateLimiter.network("203.0.113.7")).isEqualTo("203.0.113.7");
        assertThat(RateLimiter.network("203.0.113.7")).isNotEqualTo(RateLimiter.network("203.0.113.8"));
        // Anything else is used as it is, and never looked up as a host name.
        assertThat(RateLimiter.network("example.invalid:80")).isEqualTo("example.invalid:80");
        assertThat(RateLimiter.network(null)).isEqualTo("null");
    }

    @Test
    void windowsAreFixed() {
        Duration tenMinutes = Duration.ofMinutes(10);
        assertThat(RateLimiter.windowStart(Instant.parse("2026-12-24T10:07:30Z"), tenMinutes))
                .isEqualTo(Instant.parse("2026-12-24T10:00:00Z"));
        assertThat(RateLimiter.windowStart(Instant.parse("2026-12-24T10:10:00Z"), tenMinutes))
                .isEqualTo(Instant.parse("2026-12-24T10:10:00Z"));
    }

    @Test
    void bucketsAreHashes() {
        RateLimiter.Bucket bucket = RateLimiter.bucket("login-email", "someone@example.test", null);
        assertThat(bucket.key()).hasSize(32);
        assertThat(new String(bucket.key(), java.nio.charset.StandardCharsets.ISO_8859_1)).doesNotContain("someone");
        assertThat(RateLimiter.bucket("login-email", "someone@example.test", null).key()).isEqualTo(bucket.key());
        assertThat(RateLimiter.bucket("enroll-address", "someone@example.test", null).key())
                .isNotEqualTo(bucket.key());
    }
}
