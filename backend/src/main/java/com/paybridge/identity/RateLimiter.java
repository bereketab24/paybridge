package com.paybridge.identity;

import java.time.Clock;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.stereotype.Component;

/**
 * Fixed one-minute windows per key (SR-03). In-memory, which is correct for PayBridge's single
 * application instance; a horizontally scaled deployment would move this to a shared store.
 */
@Component
public class RateLimiter {

    private static final int MAX_KEYS = 10_000;

    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();
    private final Clock clock;

    RateLimiter(Clock clock) {
        this.clock = clock;
    }

    public boolean tryAcquire(String key, int limitPerMinute) {
        long minute = clock.millis() / 60_000;
        if (windows.size() > MAX_KEYS) {
            windows.values().removeIf(window -> window.minute() != minute);
        }
        Window window = windows.compute(key, (k, old) -> old == null || old.minute() != minute
            ? new Window(minute, new AtomicInteger()) : old);
        return window.count().incrementAndGet() <= limitPerMinute;
    }

    private record Window(long minute, AtomicInteger count) {
    }
}
