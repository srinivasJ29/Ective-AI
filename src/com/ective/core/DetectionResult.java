package com.ective.core;

import java.nio.file.Path;
import java.util.List;

/**
 * Combined static, signature, and heuristic output from Ective Core.
 */
public record DetectionResult(
        Path targetPath,
        String sha256,
        long sizeBytes,
        double entropy,
        boolean allowlisted,
        boolean confirmedMalware,
        int baseRiskScore,
        List<String> indicators,
        List<String> technicalReasons
) {}
