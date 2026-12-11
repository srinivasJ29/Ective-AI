package com.ective.model;

import java.time.Instant;

/**
 * Recovery metadata stored by Ective Shield for every quarantined item.
 */
public record QuarantineRecord(
        String quarantineId,
        String originalPath,
        String vaultPath,
        String sha256,
        long originalSizeBytes,
        Instant quarantinedAt,
        String reason,
        boolean restored,
        Instant restoredAt
) {
    public QuarantineRecord markRestored(Instant when) {
        return new QuarantineRecord(
                quarantineId,
                originalPath,
                vaultPath,
                sha256,
                originalSizeBytes,
                quarantinedAt,
                reason,
                true,
                when
        );
    }
}
