package com.ective.model;

import java.time.Instant;
import java.util.List;

/**
 * Immutable record representing a single security observation and its assessment.
 */
public record SecurityEvent(
        String id,
        Instant timestamp,
        String source,
        String targetPath,
        String sha256,
        double entropy,
        List<String> indicators,
        int riskScore,
        ThreatSeverity severity,
        String aiExplanation,
        ActionDecision decision,
        String quarantineId
) {
    public SecurityEvent withDecision(ActionDecision newDecision, String newQuarantineId) {
        return new SecurityEvent(
                id,
                timestamp,
                source,
                targetPath,
                sha256,
                entropy,
                indicators,
                riskScore,
                severity,
                aiExplanation,
                newDecision,
                newQuarantineId
        );
    }
}
