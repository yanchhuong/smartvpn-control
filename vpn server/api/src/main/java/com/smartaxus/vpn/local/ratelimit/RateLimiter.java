package com.smartaxus.vpn.local.ratelimit;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.regex.Pattern;

import com.smartaxus.vpn.local.common.Hashes;
import com.smartaxus.vpn.local.common.RateLimitedException;
import com.smartaxus.vpn.local.common.Sql;
import com.smartaxus.vpn.local.config.LocalProperties.RateLimits.Limit;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Counts failed attempts in the database, so the count holds across restarts and across more than
 * one API instance. Every attempt is counted when it starts and un-counted when it succeeds, so only
 * failures (and attempts still in progress) count, and correct use is never slowed down.
 *
 * <p>The key of a counter is a SHA-256 hash of what it counts (an address, an email), so the table
 * holds no addresses or emails. Windows are fixed: a window of 10 minutes starts at each multiple
 * of 10 minutes.
 */
@Component
public class RateLimiter {

    private static final Pattern IPV6_LITERAL = Pattern.compile("[0-9A-Fa-f:.]+");

    private final JdbcClient jdbc;
    private final Clock clock;

    public RateLimiter(JdbcClient jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    /** A counter for attempts of one {@code kind} about one {@code subject}. */
    public record Bucket(byte[] key, Limit limit) {
    }

    public static Bucket bucket(String kind, String subject, Limit limit) {
        return new Bucket(Hashes.sha256(kind + "\n" + subject), limit);
    }

    /** A counter for an address. IPv6 addresses are counted by their /64 network, which one host controls. */
    public static Bucket addressBucket(String kind, String address, Limit limit) {
        return bucket(kind, network(address), limit);
    }

    /**
     * Counts this attempt and refuses it with 429 if the bucket is over its limit. One statement does
     * both, so a burst of parallel attempts cannot all slip in before any of them is counted.
     * Call {@link #succeeded} when the attempt turns out to be a correct one.
     */
    public void attempt(Bucket bucket) {
        Instant now = clock.instant();
        Instant start = windowStart(now, bucket.limit().window());
        int hits = jdbc.sql("""
                        INSERT INTO rate_limits (bucket, window_start, hits) VALUES (:bucket, :start, 1)
                        ON CONFLICT (bucket, window_start) DO UPDATE SET hits = rate_limits.hits + 1
                        RETURNING hits
                        """)
                .param("bucket", bucket.key())
                .param("start", Sql.ts(start))
                .query(Integer.class).single();
        if (hits > bucket.limit().max()) {
            throw new RateLimitedException(Duration.between(now, start.plus(bucket.limit().window())).toSeconds() + 1);
        }
    }

    /** Takes back the count of an attempt that was correct: only failures stay counted. */
    public void succeeded(Bucket bucket) {
        Instant start = windowStart(clock.instant(), bucket.limit().window());
        int removed = jdbc.sql("DELETE FROM rate_limits WHERE bucket = :bucket AND window_start = :start AND hits <= 1")
                .param("bucket", bucket.key()).param("start", Sql.ts(start)).update();
        if (removed == 0) {
            jdbc.sql("""
                            UPDATE rate_limits SET hits = hits - 1
                            WHERE bucket = :bucket AND window_start = :start AND hits > 1
                            """)
                    .param("bucket", bucket.key()).param("start", Sql.ts(start)).update();
        }
    }

    /** Removes counters that no window of a day or less still needs. */
    @Scheduled(fixedDelayString = "PT10M", initialDelayString = "PT10M")
    public void purge() {
        jdbc.sql("DELETE FROM rate_limits WHERE window_start < :before")
                .param("before", Sql.ts(clock.instant().minus(Duration.ofDays(1))))
                .update();
    }

    static Instant windowStart(Instant now, Duration window) {
        long w = Math.max(1, window.toSeconds());
        return Instant.ofEpochSecond(Math.floorDiv(now.getEpochSecond(), w) * w);
    }

    static String network(String address) {
        if (address == null || address.indexOf(':') < 0 || !IPV6_LITERAL.matcher(address).matches()) {
            return String.valueOf(address);
        }
        try {
            // A literal address: no name lookup happens (the pattern above allows nothing else).
            byte[] raw = InetAddress.getByName(address).getAddress();
            if (raw.length != 16) {
                return address;
            }
            StringBuilder sb = new StringBuilder("v6/64:");
            for (int i = 0; i < 8; i++) {
                sb.append(String.format("%02x", raw[i]));
            }
            return sb.toString();
        } catch (UnknownHostException e) {
            return address;
        }
    }
}
