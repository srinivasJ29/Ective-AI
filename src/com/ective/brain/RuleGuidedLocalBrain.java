package com.ective.brain;

import com.ective.core.DetectionResult;
import com.ective.model.SecurityPolicy;
import com.ective.model.ThreatSeverity;
import com.ective.storage.JsonUtil;
import com.ective.watch.RansomwareBehaviorDetector;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Ective Brain implementation: combines deterministic local risk scoring and plain-language
 * explanations with an optional, strictly loopback (127.0.0.1/localhost) local LLM bridge.
 */
public final class RuleGuidedLocalBrain implements LocalBrainAdvisor {
    private final HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofMillis(600))
            .build();

    @Override
    public BrainAssessment reason(
            DetectionResult detection,
            RansomwareBehaviorDetector.BurstAssessment burst,
            SecurityPolicy policy
    ) {
        if (detection.allowlisted()) {
            return new BrainAssessment(
                    0,
                    ThreatSeverity.SAFE,
                    "This file matches your allowlisted SHA-256 hashes, so Ective AI allowed and logged it.",
                    "No action required.",
                    false
            );
        }

        int score = detection.baseRiskScore();
        if (burst != null && burst.burstDetected()) {
            score = Math.min(100, score + 45);
        }
        if (detection.confirmedMalware()) {
            score = Math.max(score, 90);
        }
        score = Math.max(0, Math.min(100, score));

        ThreatSeverity severity = classifySeverity(score, detection.confirmedMalware());
        String explanation = buildPlainLanguageExplanation(detection, burst, severity);
        String recommendation = buildRecommendation(score, detection.confirmedMalware(), policy);

        boolean usedLlm = false;
        if (policy.isLocalLlmEnabled() && SecurityPolicy.isLoopbackUrl(policy.getLocalLlmEndpoint())) {
            String llmNote = tryLocalLlmExplanation(detection, score, policy.getLocalLlmEndpoint());
            if (llmNote != null && !llmNote.isBlank()) {
                explanation = llmNote;
                usedLlm = true;
            }
        }

        return new BrainAssessment(score, severity, explanation, recommendation, usedLlm);
    }

    private static ThreatSeverity classifySeverity(int score, boolean confirmed) {
        if (confirmed || score >= 85) return ThreatSeverity.CRITICAL;
        if (score >= 65) return ThreatSeverity.HIGH;
        if (score >= 35) return ThreatSeverity.MEDIUM;
        if (score >= 15) return ThreatSeverity.LOW;
        return ThreatSeverity.SAFE;
    }

    private static String buildPlainLanguageExplanation(
            DetectionResult detection,
            RansomwareBehaviorDetector.BurstAssessment burst,
            ThreatSeverity severity
    ) {
        String fileName = detection.targetPath().getFileName() != null
                ? detection.targetPath().getFileName().toString()
                : detection.targetPath().toString();

        List<String> reasons = detection.technicalReasons();
        boolean hasBurst = burst != null && burst.burstDetected();

        if (reasons.isEmpty() && !hasBurst) {
            return String.format(
                    "%s appears clean: no known threat signatures, suspicious heuristics, or abnormal file bursts were observed.",
                    fileName
            );
        }

        StringBuilder sb = new StringBuilder();
        if (detection.confirmedMalware()) {
            sb.append(fileName).append(" triggered a confirmed threat signature. ");
        } else {
            sb.append(fileName).append(" was rated ").append(severity.name()).append(" risk. ");
        }

        if (!reasons.isEmpty()) {
            sb.append("Why it was flagged: ").append(String.join("; ", reasons)).append(". ");
        }
        if (hasBurst) {
            sb.append(String.format(
                    "Additionally, %d rapid file changes occurred in this folder within %d seconds, which resembles ransomware activity.",
                    burst.recentEventsInWindow(), burst.windowSeconds()
            ));
        }
        return sb.toString().trim();
    }

    private static String buildRecommendation(int score, boolean confirmed, SecurityPolicy policy) {
        if (confirmed || score >= policy.getAutoContainThreshold()) {
            return policy.isAutoContainConfirmedThreats()
                    ? "Quarantine automatically via Ective Shield with recovery metadata preserved."
                    : "Strongly recommended: Quarantine this file immediately.";
        }
        if (score >= policy.getNotifyThreshold()) {
            return "Review the explanation and choose Allow or Quarantine.";
        }
        return "Allow and continue local monitoring.";
    }

    private String tryLocalLlmExplanation(DetectionResult detection, int score, String endpoint) {
        try {
            String prompt = "Explain in 2 short plain sentences why file '"
                    + detection.targetPath().getFileName()
                    + "' scored " + score + "/100 risk with indicators: "
                    + String.join(", ", detection.indicators());
            String body = "{\"model\":\"llama3.2:1b\",\"stream\":false,\"prompt\":" + JsonUtil.quote(prompt) + "}";
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(endpoint))
                    .timeout(Duration.ofMillis(1500))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200) {
                Map<String, Object> parsed = JsonUtil.parseObject(resp.body());
                return JsonUtil.getString(parsed, "response", "").trim();
            }
        } catch (Exception ignored) {
            // Fall back cleanly to rule-guided local reasoning.
        }
        return null;
    }
}
