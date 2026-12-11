package com.ective.brain;

import com.ective.model.ThreatSeverity;

/**
 * Output from Ective Brain: unified risk score, severity tier, and plain-language explanation.
 */
public record BrainAssessment(
        int finalRiskScore,
        ThreatSeverity severity,
        String plainLanguageExplanation,
        String recommendedAction,
        boolean usedLocalLlm
) {}
