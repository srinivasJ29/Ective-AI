package com.ective.alert;

import com.ective.model.ActionDecision;
import com.ective.model.SecurityEvent;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Ective Alert: formats context-aware notifications, suppresses duplicate noise,
 * and exposes active notifications awaiting user decision.
 */
public final class AlertManager {
    public record AlertNotification(
            String eventId,
            String title,
            String message,
            String severity,
            String decision,
            String targetPath,
            int riskScore,
            boolean requiresDecision
    ) {}

    private final List<AlertNotification> recentAlerts = new ArrayList<>();
    private final Map<String, Long> dedupTimestamps = new ConcurrentHashMap<>();
    private final boolean printToConsole;

    public AlertManager(boolean printToConsole) {
        this.printToConsole = printToConsole;
    }

    public synchronized void notifyIfActionable(SecurityEvent event) {
        if (event.decision() == ActionDecision.ALLOW_AND_LOG) {
            return;
        }
        String dedupKey = event.targetPath() + "|" + event.decision() + "|" + event.riskScore();
        long now = System.currentTimeMillis();
        Long prev = dedupTimestamps.put(dedupKey, now);
        if (prev != null && (now - prev) < 2_000) {
            return;
        }

        boolean requiresDecision = event.decision() == ActionDecision.NOTIFY_USER;
        String title = switch (event.decision()) {
            case CONTAIN_QUARANTINE -> "Threat Contained by Ective Shield";
            case NOTIFY_USER -> "Suspicious Activity — Review Required";
            case USER_QUARANTINED -> "User Quarantined File";
            case USER_ALLOWED -> "User Allowed File";
            default -> "Security Notice";
        };

        AlertNotification notification = new AlertNotification(
                event.id(),
                title,
                event.aiExplanation(),
                event.severity().name(),
                event.decision().name(),
                event.targetPath(),
                event.riskScore(),
                requiresDecision
        );
        recentAlerts.add(0, notification);
        if (recentAlerts.size() > 100) {
            recentAlerts.remove(recentAlerts.size() - 1);
        }

        if (printToConsole) {
            System.out.printf("[ECTIVE ALERT] [%s] %s | Score=%d | %s%n  -> %s%n",
                    event.severity(), title, event.riskScore(), event.targetPath(), event.aiExplanation());
        }
    }

    public synchronized List<AlertNotification> listAlerts() {
        return List.copyOf(recentAlerts);
    }
}
