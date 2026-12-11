package com.ective.core;

import com.ective.model.SecurityPolicy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Ective Core detection engine: runs Observe -> Analyze -> Detect on a target file.
 */
public final class DetectionEngine {
    private static final int CONTENT_SAMPLE_LIMIT = 65_536;

    private final SignatureDatabase signatureDatabase;
    private final HeuristicAnalyzer heuristicAnalyzer;

    public DetectionEngine(SignatureDatabase signatureDatabase, HeuristicAnalyzer heuristicAnalyzer) {
        this.signatureDatabase = signatureDatabase;
        this.heuristicAnalyzer = heuristicAnalyzer;
    }

    public static DetectionEngine createDefault() {
        return new DetectionEngine(new SignatureDatabase(), new HeuristicAnalyzer());
    }

    public SignatureDatabase getSignatureDatabase() {
        return signatureDatabase;
    }

    public DetectionResult inspectFile(Path file, SecurityPolicy policy) throws IOException {
        Path abs = file.toAbsolutePath().normalize();
        long size = Files.size(abs);
        String sha256 = HashUtil.sha256(abs);

        if (policy.isHashAllowlisted(sha256)) {
            return new DetectionResult(
                    abs,
                    sha256,
                    size,
                    0.0,
                    true,
                    false,
                    0,
                    List.of("POLICY.ALLOWLISTED_HASH"),
                    List.of("File SHA-256 matches a user-allowlisted hash")
            );
        }

        double entropy = HashUtil.shannonEntropy(abs);
        byte[] sample = readSample(abs, CONTENT_SAMPLE_LIMIT);

        List<String> indicators = new ArrayList<>();
        List<String> technicalReasons = new ArrayList<>();
        int score = 0;
        boolean confirmed = false;

        for (SignatureDatabase.SignatureMatch match : signatureDatabase.match(sha256, sample)) {
            indicators.add(match.ruleName());
            technicalReasons.add(match.description());
            score += match.scoreWeight();
            if (match.confirmedMalware()) {
                confirmed = true;
            }
        }

        for (HeuristicAnalyzer.HeuristicFinding finding : heuristicAnalyzer.analyze(abs, size, entropy, sample, policy)) {
            indicators.add(finding.code());
            technicalReasons.add(finding.description());
            score += finding.scoreWeight();
        }

        score = Math.max(0, Math.min(100, score));

        return new DetectionResult(
                abs,
                sha256,
                size,
                entropy,
                false,
                confirmed,
                score,
                indicators,
                technicalReasons
        );
    }

    private static byte[] readSample(Path file, int maxBytes) throws IOException {
        long size = Files.size(file);
        int toRead = (int) Math.min(size, maxBytes);
        if (toRead <= 0) return new byte[0];

        byte[] buf = new byte[toRead];
        try (InputStream in = Files.newInputStream(file)) {
            int offset = 0;
            while (offset < toRead) {
                int read = in.read(buf, offset, toRead - offset);
                if (read == -1) break;
                offset += read;
            }
            if (offset < toRead) {
                byte[] trimmed = new byte[offset];
                System.arraycopy(buf, 0, trimmed, 0, offset);
                return trimmed;
            }
            return buf;
        }
    }
}
