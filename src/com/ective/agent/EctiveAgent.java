package com.ective.agent;

import com.ective.alert.AlertManager;
import com.ective.brain.BrainAssessment;
import com.ective.brain.LocalBrainAdvisor;
import com.ective.brain.RuleGuidedLocalBrain;
import com.ective.core.DetectionEngine;
import com.ective.core.DetectionResult;
import com.ective.model.ActionDecision;
import com.ective.model.QuarantineRecord;
import com.ective.model.SecurityEvent;
import com.ective.model.SecurityPolicy;
import com.ective.shield.QuarantineManager;
import com.ective.storage.LocalAuditStore;
import com.ective.watch.FileSurveillanceService;
import com.ective.watch.ProcessMonitor;
import com.ective.watch.RansomwareBehaviorDetector;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

/**
 * Central Ective AI orchestrator executing the 6-stage pipeline:
 * Observe -> Analyze -> Detect -> Reason -> Respond -> Recover.
 */
public final class EctiveAgent implements AutoCloseable {
    private final LocalAuditStore store;
    private final DetectionEngine detectionEngine;
    private final LocalBrainAdvisor brain;
    private final QuarantineManager quarantineManager;
    private final RansomwareBehaviorDetector ransomwareDetector;
    private final ProcessMonitor processMonitor;
    private final AlertManager alertManager;
    private FileSurveillanceService surveillanceService;

    public EctiveAgent(LocalAuditStore store, boolean consoleAlerts) {
        this.store = store;
        this.detectionEngine = DetectionEngine.createDefault();
        this.brain = new RuleGuidedLocalBrain();
        this.quarantineManager = new QuarantineManager(store);
        this.ransomwareDetector = new RansomwareBehaviorDetector();
        this.processMonitor = new ProcessMonitor();
        this.alertManager = new AlertManager(consoleAlerts);
    }

    public LocalAuditStore getStore() { return store; }
    public DetectionEngine getDetectionEngine() { return detectionEngine; }
    public QuarantineManager getQuarantineManager() { return quarantineManager; }
    public ProcessMonitor getProcessMonitor() { return processMonitor; }
    public AlertManager getAlertManager() { return alertManager; }

    public synchronized void startWatching() throws IOException {
        if (surveillanceService != null && surveillanceService.isRunning()) {
            return;
        }
        List<Path> dirs = new ArrayList<>();
        for (String raw : store.getPolicy().getWatchedDirectories()) {
            Path p = Path.of(raw);
            if (Files.isDirectory(p)) {
                dirs.add(p);
            }
        }
        surveillanceService = new FileSurveillanceService(store.getDataDir(), file -> {
            try {
                processObservedFile(file, "FILE_WATCH");
            } catch (IOException ignored) {}
        });
        surveillanceService.start(dirs);
    }

    public synchronized void restartWatching() throws IOException {
        if (surveillanceService != null) {
            surveillanceService.close();
            surveillanceService = null;
        }
        startWatching();
    }

    public boolean isWatching() {
        return surveillanceService != null && surveillanceService.isRunning();
    }

    public int getWatchedDirectoryCount() {
        return surveillanceService != null ? surveillanceService.getWatchedDirectoryCount() : 0;
    }

    /**
     * Scans a single file or recursively scans a directory through all 6 pipeline stages.
     */
    public List<SecurityEvent> scanPath(Path target) throws IOException {
        List<SecurityEvent> results = new ArrayList<>();
        Path abs = target.toAbsolutePath().normalize();
        if (Files.isRegularFile(abs)) {
            results.add(processObservedFile(abs, "MANUAL_SCAN"));
        } else if (Files.isDirectory(abs)) {
            try (Stream<Path> walk = Files.walk(abs)) {
                List<Path> files = walk
                        .filter(Files::isRegularFile)
                        .filter(p -> !p.toAbsolutePath().normalize().startsWith(store.getDataDir()))
                        .toList();
                for (Path file : files) {
                    results.add(processObservedFile(file, "MANUAL_SCAN"));
                }
            }
        } else {
            throw new IOException("Path does not exist: " + abs);
        }
        return results;
    }

    /**
     * Executes Observe -> Analyze -> Detect -> Reason -> Respond -> Recover for one file.
     */
    public SecurityEvent processObservedFile(Path file, String source) throws IOException {
        SecurityPolicy policy = store.getPolicy();

        // 1. Observe + 2. Analyze + 3. Detect
        DetectionResult detection = detectionEngine.inspectFile(file, policy);
        RansomwareBehaviorDetector.BurstAssessment burst = "FILE_WATCH".equals(source)
                ? ransomwareDetector.recordActivity(file, policy)
                : new RansomwareBehaviorDetector.BurstAssessment(false, 1, policy.getRansomwareWindowSeconds());

        List<String> allIndicators = new ArrayList<>(detection.indicators());
        if (burst.burstDetected()) {
            allIndicators.add("BEHAVIOR.RANSOMWARE_BURST");
        }

        // 4. Reason (Ective Brain)
        BrainAssessment assessment = brain.reason(detection, burst, policy);

        // 5. Respond (Policy Gate)
        ActionDecision decision;
        String quarantineId = null;

        boolean shouldAutoContain = policy.isAutoContainConfirmedThreats()
                && (detection.confirmedMalware() || assessment.finalRiskScore() >= policy.getAutoContainThreshold());

        if (shouldAutoContain) {
            decision = ActionDecision.CONTAIN_QUARANTINE;
            // 6. Recoverable Containment (Ective Shield)
            QuarantineRecord qRec = quarantineManager.quarantine(
                    detection.targetPath(),
                    assessment.plainLanguageExplanation()
            );
            quarantineId = qRec.quarantineId();
        } else if (assessment.finalRiskScore() >= policy.getNotifyThreshold()) {
            decision = ActionDecision.NOTIFY_USER;
        } else {
            decision = ActionDecision.ALLOW_AND_LOG;
        }

        SecurityEvent event = new SecurityEvent(
                "evt-" + UUID.randomUUID().toString().substring(0, 8),
                Instant.now(),
                source,
                detection.targetPath().toString(),
                detection.sha256(),
                detection.entropy(),
                allIndicators,
                assessment.finalRiskScore(),
                assessment.severity(),
                assessment.plainLanguageExplanation(),
                decision,
                quarantineId
        );

        store.recordEvent(event);
        alertManager.notifyIfActionable(event);
        return event;
    }

    /**
     * Resolves a pending NOTIFY_USER decision from the user (Allow or Quarantine).
     */
    public SecurityEvent resolveUserDecision(String eventId, boolean quarantine) throws IOException {
        SecurityEvent event = store.findEvent(eventId)
                .orElseThrow(() -> new IOException("Event not found: " + eventId));

        if (quarantine) {
            String qId = event.quarantineId();
            if (qId == null) {
                Path target = Path.of(event.targetPath());
                if (Files.exists(target)) {
                    QuarantineRecord rec = quarantineManager.quarantine(target, event.aiExplanation());
                    qId = rec.quarantineId();
                }
            }
            store.updateEventDecision(eventId, ActionDecision.USER_QUARANTINED, qId);
            SecurityEvent updated = event.withDecision(ActionDecision.USER_QUARANTINED, qId);
            alertManager.notifyIfActionable(updated);
            return updated;
        } else {
            SecurityPolicy policy = store.getPolicy();
            if (event.sha256() != null && !event.sha256().isBlank()) {
                policy.addAllowlistedHash(event.sha256());
                store.savePolicy(policy);
            }
            store.updateEventDecision(eventId, ActionDecision.USER_ALLOWED, event.quarantineId());
            return event.withDecision(ActionDecision.USER_ALLOWED, event.quarantineId());
        }
    }

    public QuarantineRecord restoreQuarantined(String quarantineId) throws IOException {
        return quarantineManager.restore(quarantineId);
    }

    @Override
    public void close() throws IOException {
        if (surveillanceService != null) {
            surveillanceService.close();
        }
    }
}
