package com.homeofcode.wgkeyman;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * A small in-memory sliding-window rate limiter: at most {@code maxRequests} per key in any window
 * of the configured length. Used to cap how often one user can submit a key, since every accepted
 * change rewrites the peers file and reloads WireGuard.
 *
 * <p>State is per process and is lost on restart, which is fine for this purpose.
 */
final class SubmitRateLimiter {

    /** Above this many tracked keys, keys with no recent requests are dropped on the next call. */
    private static final int PRUNE_THRESHOLD = 1024;

    private final int maxRequests;
    private final long windowNanos;
    private final LongSupplier nanoClock;
    private final Map<String, Deque<Long>> requests = new HashMap<>();

    /**
     * @param maxRequests requests allowed per key per window; {@code 0} or less disables limiting
     * @param windowSeconds length of the window
     */
    SubmitRateLimiter(int maxRequests, long windowSeconds) {
        this(maxRequests, windowSeconds, System::nanoTime);
    }

    SubmitRateLimiter(int maxRequests, long windowSeconds, LongSupplier nanoClock) {
        this.maxRequests = maxRequests;
        this.windowNanos = Math.max(1, windowSeconds) * 1_000_000_000L;
        this.nanoClock = nanoClock;
    }

    /** Record a request for {@code key} if it is within the allowance. */
    synchronized boolean tryAcquire(String key) {
        if (maxRequests <= 0) {
            return true;
        }
        long now = nanoClock.getAsLong();
        if (requests.size() > PRUNE_THRESHOLD) {
            requests.values().removeIf(times -> times.isEmpty() || now - times.peekLast() >= windowNanos);
        }
        Deque<Long> times = requests.computeIfAbsent(key, k -> new ArrayDeque<>());
        while (!times.isEmpty() && now - times.peekFirst() >= windowNanos) {
            times.pollFirst();
        }
        if (times.size() >= maxRequests) {
            return false;
        }
        times.addLast(now);
        return true;
    }

    /** Number of keys currently tracked (tests). */
    synchronized int trackedKeys() {
        return requests.size();
    }
}
