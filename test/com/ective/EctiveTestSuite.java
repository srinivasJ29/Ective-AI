package com.ective;

import com.ective.agent.EctiveAgent;
import com.ective.core.DetectionEngine;
import com.ective.core.HashUtil;
import com.ective.core.HeuristicAnalyzer;
import com.ective.core.SignatureDatabase;
import com.ective.dashboard.DashboardServer;
import com.ective.model.ActionDecision;
import com.ective.model.QuarantineRecord;
import com.ective.model.SecurityEvent;
import com.ective.model.SecurityPolicy;
import com.ective.model.ThreatSeverity;
import com.ective.shield.QuarantineManager;
import com.ective.storage.JsonUtil;
import com.ective.storage.LocalAuditStore;
import com.ective.watch.ProcessMonitor;
import com.ective.watch.RansomwareBehaviorDetector;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * Self-contained Java 17 verification suite for all Ective AI modules and phases.
 */
public final class EctiveTestSuite {

    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        testHashAndEntropy();
        testSignaturesAndHeuristics();
        testRansomwareBurstAndProcessMonitor();
        testQuarantineAndRestoreIntegrity();
        testEndToEndAgentPipelineAndUserDecisions();
        testDashboardLoopbackApi();
        testLiveFileSurveillance();

        System.out.printf("%nALL %d ECTIVE AI TEST SUITES PASSED.%n", passed);
    }

    private static void testHashAndEntropy() throws Exception {
        Path tmp = Files.createTempDirectory("ective-test-hash-");
        try {
            Path lowEntropy = tmp.resolve("notes.txt");
            Files.writeString(lowEntropy, "hello world ".repeat(100), StandardCharsets.UTF_8);
            double lowE = HashUtil.shannonEntropy(lowEntropy);
            assertTrue(lowE < 4.5, "Expected low entropy for repeated text, got " + lowE);

            Path highEntropy = tmp.resolve("random.bin");
            byte[] random = new byte[4096];
            new SecureRandom().nextBytes(random);
            Files.write(highEntropy, random);
            double highE = HashUtil.shannonEntropy(highEntropy);
            assertTrue(highE > 7.2, "Expected high entropy > 7.2 for random bytes, got " + highE);

            String sha1 = HashUtil.sha256(highEntropy);
            String sha2 = HashUtil.sha256(random);
            assertEquals(sha1, sha2, "File SHA-256 and byte[] SHA-256 must match");
            pass("HashUtil SHA-256 & Shannon entropy");
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void testSignaturesAndHeuristics() {
        SignatureDatabase db = new SignatureDatabase();
        String eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        List<SignatureDatabase.SignatureMatch> eicarHits = db.match(
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                eicar.getBytes(StandardCharsets.UTF_8)
        );
        assertTrue(eicarHits.stream().anyMatch(SignatureDatabase.SignatureMatch::confirmedMalware),
                "EICAR signature must be flagged as confirmed malware");

        HeuristicAnalyzer heuristics = new HeuristicAnalyzer();
        SecurityPolicy policy = new SecurityPolicy();
        List<HeuristicAnalyzer.HeuristicFinding> doubleExt = heuristics.analyze(
                Path.of("C:/Users/alice/Downloads/invoice.pdf.exe"),
                1024,
                5.0,
                new byte[]{'M', 'Z', 0x00},
                policy
        );
        assertTrue(doubleExt.stream().anyMatch(f -> f.code().equals("HEUR.DOUBLE_EXTENSION")),
                "Must detect double extension masquerade");
        assertTrue(doubleExt.stream().anyMatch(f -> f.code().equals("HEUR.EXEC_IN_UNTRUSTED_DIR")),
                "Must detect executable in Downloads");

        List<HeuristicAnalyzer.HeuristicFinding> peMismatch = heuristics.analyze(
                Path.of("C:/Users/alice/Documents/photo.png"),
                1024,
                5.0,
                new byte[]{'M', 'Z', 0x10},
                policy
        );
        assertTrue(peMismatch.stream().anyMatch(f -> f.code().equals("HEUR.PE_HEADER_MISMATCH")),
                "Must detect MZ header inside .png");
        pass("SignatureDatabase & HeuristicAnalyzer");
    }

    private static void testRansomwareBurstAndProcessMonitor() {
        RansomwareBehaviorDetector detector = new RansomwareBehaviorDetector();
        SecurityPolicy policy = new SecurityPolicy();
        policy.setRansomwareBurstLimit(5);
        policy.setRansomwareWindowSeconds(10);

        Instant base = Instant.now();
        Path folder = Path.of("C:/workspace/docs");
        for (int i = 0; i < 4; i++) {
            var res = detector.recordActivityAt(folder.resolve("file" + i + ".locked"), base.plusSeconds(i), policy);
            assertTrue(!res.burstDetected(), "Should not trigger burst below limit");
        }
        var fifth = detector.recordActivityAt(folder.resolve("file5.locked"), base.plusSeconds(4), policy);
        assertTrue(fifth.burstDetected(), "Should trigger burst at limit 5 within 10s");

        String procReason = ProcessMonitor.evaluateProcess(
                "powershell.exe",
                "powershell.exe -NoProfile -EncodedCommand SQBFAFgA"
        );
        assertTrue(procReason != null && procReason.contains("encoded"), "Must flag encoded PowerShell");
        assertTrue(ProcessMonitor.evaluateProcess("C:\\Program Files\\Java\\bin\\java.exe", "java -version") == null,
                "Normal Java process should not be flagged");
        pass("RansomwareBehaviorDetector & ProcessMonitor");
    }

    private static void testQuarantineAndRestoreIntegrity() throws Exception {
        Path tmp = Files.createTempDirectory("ective-test-shield-");
        try {
            LocalAuditStore store = new LocalAuditStore(tmp.resolve(".ective"));
            QuarantineManager qm = new QuarantineManager(store);

            Path sample = tmp.resolve("payload.bin");
            byte[] originalBytes = "sensitive-test-payload-12345".getBytes(StandardCharsets.UTF_8);
            Files.write(sample, originalBytes);
            String expectedSha = HashUtil.sha256(originalBytes);

            QuarantineRecord rec = qm.quarantine(sample, "Test containment");
            assertTrue(!Files.exists(sample), "Original file must be removed after quarantine");
            assertTrue(Files.exists(Path.of(rec.vaultPath())), "Vault file must exist");

            byte[] vaultBytes = Files.readAllBytes(Path.of(rec.vaultPath()));
            assertTrue(!new String(vaultBytes, StandardCharsets.UTF_8).contains("sensitive-test-payload"),
                    "Vault payload must be masked so it is non-executable");

            QuarantineRecord restored = qm.restore(rec.quarantineId());
            assertTrue(restored.restored(), "Record must be marked restored");
            assertTrue(Files.exists(sample), "Original file must exist after restore");
            assertEquals(expectedSha, HashUtil.sha256(sample), "Restored file SHA-256 must match original");
            assertTrue(!Files.exists(Path.of(rec.vaultPath())), "Vault payload must be cleaned up after restore");
            pass("QuarantineManager containment & byte-exact restore");
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void testEndToEndAgentPipelineAndUserDecisions() throws Exception {
        Path tmp = Files.createTempDirectory("ective-test-agent-");
        try {
            LocalAuditStore store = new LocalAuditStore(tmp.resolve(".ective"));
            try (EctiveAgent agent = new EctiveAgent(store, false)) {
                // 1. Clean file -> ALLOW_AND_LOG
                Path clean = tmp.resolve("readme.txt");
                Files.writeString(clean, "Project documentation.", StandardCharsets.UTF_8);
                SecurityEvent cleanEvt = agent.processObservedFile(clean, "MANUAL_SCAN");
                assertEquals(ActionDecision.ALLOW_AND_LOG, cleanEvt.decision(), "Clean file should be allowed");
                assertEquals(ThreatSeverity.SAFE, cleanEvt.severity(), "Clean file severity should be SAFE");

                // 2. Suspicious file -> NOTIFY_USER -> User Allows -> Re-scan is SAFE
                Path suspicious = tmp.resolve("report.pdf.ps1");
                Files.writeString(suspicious, "Write-Host 'hello'", StandardCharsets.UTF_8);
                SecurityEvent suspEvt = agent.processObservedFile(suspicious, "MANUAL_SCAN");
                assertEquals(ActionDecision.NOTIFY_USER, suspEvt.decision(), "Double extension script should require user decision");

                SecurityEvent allowedEvt = agent.resolveUserDecision(suspEvt.id(), false);
                assertEquals(ActionDecision.USER_ALLOWED, allowedEvt.decision(), "Decision should update to USER_ALLOWED");
                SecurityEvent rescanEvt = agent.processObservedFile(suspicious, "MANUAL_SCAN");
                assertEquals(ActionDecision.ALLOW_AND_LOG, rescanEvt.decision(), "Allowlisted hash should pass on re-scan");

                // 3. Confirmed threat -> CONTAIN_QUARANTINE -> Restore
                Path threat = tmp.resolve("wipe.bat");
                Files.writeString(threat, "vssadmin delete shadows /all /quiet\n", StandardCharsets.UTF_8);
                SecurityEvent threatEvt = agent.processObservedFile(threat, "MANUAL_SCAN");
                assertEquals(ActionDecision.CONTAIN_QUARANTINE, threatEvt.decision(), "Confirmed threat must auto-quarantine");
                assertTrue(threatEvt.quarantineId() != null, "Quarantine ID must be recorded");
                assertTrue(!Files.exists(threat), "Contained threat must be removed from original path");

                agent.restoreQuarantined(threatEvt.quarantineId());
                assertTrue(Files.exists(threat), "Restoring quarantined file must bring it back");
            }
            pass("EctiveAgent 6-stage pipeline & user decisions");
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void testDashboardLoopbackApi() throws Exception {
        Path tmp = Files.createTempDirectory("ective-test-web-");
        try {
            LocalAuditStore store = new LocalAuditStore(tmp.resolve(".ective"));
            try (EctiveAgent agent = new EctiveAgent(store, false);
                 DashboardServer server = new DashboardServer(agent, Path.of("ui"), 0)) {
                server.start();
                int port = server.getPort();
                HttpClient client = HttpClient.newHttpClient();

                HttpResponse<String> uiResp = client.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, uiResp.statusCode(), "Dashboard HTML should return 200");
                assertTrue(uiResp.body().contains("ECTIVE AI"), "Dashboard HTML must contain ECTIVE AI");

                Path scanFile = tmp.resolve("hello.txt");
                Files.writeString(scanFile, "Safe local file", StandardCharsets.UTF_8);
                String scanJson = "{\"path\":" + JsonUtil.quote(scanFile.toString()) + "}";
                HttpResponse<String> scanResp = client.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/scan"))
                                .header("Content-Type", "application/json")
                                .POST(HttpRequest.BodyPublishers.ofString(scanJson))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, scanResp.statusCode(), "/api/scan must return 200");
                Map<String, Object> parsedScan = JsonUtil.parseObject(scanResp.body());
                assertEquals(1, JsonUtil.getInt(parsedScan, "scanned", 0), "Should scan 1 file");

                HttpResponse<String> statusResp = client.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/status")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, statusResp.statusCode(), "/api/status must return 200");
                Map<String, Object> status = JsonUtil.parseObject(statusResp.body());
                assertEquals(1, JsonUtil.getInt(status, "totalEvents", 0), "Status totalEvents should be 1");
            }
            pass("DashboardServer loopback HTTP API & UI serving");
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void testLiveFileSurveillance() throws Exception {
        Path tmp = Files.createTempDirectory("ective-test-watch-");
        try {
            Path watched = tmp.resolve("watched");
            Files.createDirectories(watched);
            LocalAuditStore store = new LocalAuditStore(tmp.resolve(".ective"));
            SecurityPolicy policy = store.getPolicy();
            policy.addWatchedDirectory(watched.toString());
            store.savePolicy(policy);

            try (EctiveAgent agent = new EctiveAgent(store, false)) {
                agent.startWatching();
                Thread.sleep(250);

                Path dropped = watched.resolve("invoice.pdf.bat");
                Files.writeString(dropped, "@echo off\necho test\n", StandardCharsets.UTF_8);

                boolean observed = false;
                for (int i = 0; i < 30; i++) {
                    if (!store.listEvents().isEmpty()) {
                        observed = true;
                        break;
                    }
                    Thread.sleep(100);
                }
                assertTrue(observed, "WatchService should observe newly created file in watched directory");
                SecurityEvent evt = store.listEvents().get(0);
                assertEquals("FILE_WATCH", evt.source(), "Event source must be FILE_WATCH");
                assertEquals(ActionDecision.NOTIFY_USER, evt.decision(), "Double extension script must trigger NOTIFY_USER");
            }
            pass("FileSurveillanceService live WatchService monitoring");
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void assertEquals(Object expected, Object actual, String message) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(message + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    private static void pass(String name) {
        passed++;
        System.out.println("[PASS] " + name);
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (!Files.exists(root)) return;
        try (var walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        }
    }
}
