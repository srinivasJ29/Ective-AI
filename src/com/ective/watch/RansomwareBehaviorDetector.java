package com.ective.watch;

import com.ective.model.SecurityPolicy;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Ective Watch behavioral sensor: detects ransomware-like rapid file modification bursts
 * inside a sliding time window per parent directory.
 */
public final class RansomwareBehaviorDetector {
    private final Map<Path, Deque<Instant>> activityByDir = new ConcurrentHashMap<>();

    public record BurstAssessment(boolean burstDetected, int recentEventsInWindow, int windowSeconds) {}

    public BurstAssessment recordActivity(Path file, SecurityPolicy policy) {
        return recordActivityAt(file, Instant.now(), policy);
    }

    public BurstAssessment recordActivityAt(Path file, Instant timestamp, SecurityPolicy policy) {
        Path parent = file.toAbsolutePath().normalize().getParent();
        if (parent == null) {
            return new BurstAssessment(false, 1, policy.getRansomwareWindowSeconds());
        }

        int windowSec = policy.getRansomwareWindowSeconds();
        int limit = policy.getRansomwareBurstLimit();
        Instant cutoff = timestamp.minusSeconds(windowSec);

        Deque<Instant> timestamps = activityByDir.computeIfAbsent(parent, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && timestamps.peekFirst().isBefore(cutoff)) {
                timestamps.removeFirst();
            }
            timestamps.addLast(timestamp);
            int count = timestamps.size();
            return new BurstAssessment(count >= limit, count, windowSec);
        }
    }
}
