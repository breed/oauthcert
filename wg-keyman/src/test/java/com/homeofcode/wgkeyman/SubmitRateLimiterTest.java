package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class SubmitRateLimiterTest {

    private static final long SECOND = 1_000_000_000L;

    @Test
    void allowsUpToTheLimitThenRefusesUntilTheWindowSlides() {
        AtomicLong clock = new AtomicLong();
        SubmitRateLimiter limiter = new SubmitRateLimiter(3, 60, clock::get);

        assertTrue(limiter.tryAcquire("a"));
        clock.addAndGet(10 * SECOND);
        assertTrue(limiter.tryAcquire("a"));
        clock.addAndGet(10 * SECOND);
        assertTrue(limiter.tryAcquire("a"));
        assertFalse(limiter.tryAcquire("a"), "fourth request inside the window is refused");

        // 60s after the first request (but not the second) one slot is free again.
        clock.addAndGet(40 * SECOND);
        assertTrue(limiter.tryAcquire("a"));
        assertFalse(limiter.tryAcquire("a"));
    }

    @Test
    void refusedRequestsDoNotExtendTheLockout() {
        AtomicLong clock = new AtomicLong();
        SubmitRateLimiter limiter = new SubmitRateLimiter(1, 60, clock::get);

        assertTrue(limiter.tryAcquire("a"));
        for (int i = 0; i < 100; i++) {
            clock.addAndGet(SECOND / 2);
            assertFalse(limiter.tryAcquire("a"));
        }
        clock.addAndGet(10 * SECOND);
        assertTrue(limiter.tryAcquire("a"), "hammering while limited must not keep the user locked out");
    }

    @Test
    void keysAreIndependent() {
        SubmitRateLimiter limiter = new SubmitRateLimiter(1, 60, () -> 0L);
        assertTrue(limiter.tryAcquire("a"));
        assertFalse(limiter.tryAcquire("a"));
        assertTrue(limiter.tryAcquire("b"));
    }

    @Test
    void zeroDisablesLimiting() {
        SubmitRateLimiter limiter = new SubmitRateLimiter(0, 60, () -> 0L);
        for (int i = 0; i < 1000; i++) {
            assertTrue(limiter.tryAcquire("a"));
        }
    }

    @Test
    void idleKeysAreForgotten() {
        AtomicLong clock = new AtomicLong();
        SubmitRateLimiter limiter = new SubmitRateLimiter(5, 60, clock::get);
        for (int i = 0; i < 5000; i++) {
            limiter.tryAcquire("user-" + i);
        }
        clock.addAndGet(61 * SECOND);
        limiter.tryAcquire("one-more");
        assertTrue(limiter.trackedKeys() <= 2, "tracked " + limiter.trackedKeys() + " keys");
    }
}
