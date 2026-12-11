package com.ective;

import com.ective.agent.EctiveAgent;
import com.ective.dashboard.DashboardServer;
import com.ective.model.QuarantineRecord;
import com.ective.model.SecurityEvent;
import com.ective.model.SecurityPolicy;
import com.ective.storage.LocalAuditStore;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.concurrent.CountDownLatch;

/**
 * CLI and daemon entrypoint for Ective AI.
 */
public final class Main {

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            printUsage();
            return;
        }

        String command = args[0].toLowerCase();
        Path dataDir = Path.of(optionValue(args, "--data", ".ective"));
        int port = Integer.parseInt(optionValue(args, "--port", "8765"));

        LocalAuditStore store = new LocalAuditStore(dataDir);

        switch (command) {
            case "scan" -> {
                if (args.length < 2) {
                    System.err.println("Usage: scan <file-or-directory> [--data <dir>]");
                    return;
                }
                try (EctiveAgent agent = new EctiveAgent(store, true)) {
                    List<SecurityEvent> events = agent.scanPath(Path.of(args[1]));
                    for (SecurityEvent e : events) {
                        System.out.printf("[%s] score=%d decision=%s path=%s%n  %s%n",
                                e.severity(), e.riskScore(), e.decision(), e.targetPath(), e.aiExplanation());
                    }
                }
            }
            case "quarantine" -> handleQuarantineCli(args, store);
            case "dashboard" -> runDashboard(args, store, port, false);
            case "demo" -> runDashboard(args, store, port, true);
            default -> printUsage();
        }
    }

    private static void handleQuarantineCli(String[] args, LocalAuditStore store) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: quarantine <list|restore <id>>");
            return;
        }
        try (EctiveAgent agent = new EctiveAgent(store, false)) {
            if ("list".equalsIgnoreCase(args[1])) {
                List<QuarantineRecord> records = agent.getQuarantineManager().listAll();
                if (records.isEmpty()) {
                    System.out.println("Quarantine vault is empty.");
                    return;
                }
                for (QuarantineRecord r : records) {
                    System.out.printf("%s | restored=%s | sha256=%s | original=%s%n",
                            r.quarantineId(), r.restored(), r.sha256(), r.originalPath());
                }
            } else if ("restore".equalsIgnoreCase(args[1]) && args.length >= 3) {
                QuarantineRecord restored = agent.restoreQuarantined(args[2]);
                System.out.println("Restored " + restored.quarantineId() + " to " + restored.originalPath());
            } else {
                System.err.println("Usage: quarantine <list|restore <id>>");
            }
        }
    }

    private static void runDashboard(String[] args, LocalAuditStore store, int port, boolean seedDemo) throws Exception {
        String watchArg = optionValue(args, "--watch", null);
        SecurityPolicy policy = store.getPolicy();

        if (watchArg != null) {
            policy.addWatchedDirectory(Path.of(watchArg).toAbsolutePath().normalize().toString());
            store.savePolicy(policy);
        } else if (policy.getWatchedDirectories().isEmpty()) {
            Path downloads = Path.of(System.getProperty("user.home"), "Downloads");
            if (Files.isDirectory(downloads)) {
                policy.addWatchedDirectory(downloads.toAbsolutePath().normalize().toString());
                store.savePolicy(policy);
            }
        }

        try (EctiveAgent agent = new EctiveAgent(store, true)) {
            if (seedDemo) {
                seedDemoSandbox(agent, store);
            }
            agent.startWatching();
            Path uiDir = Path.of("ui");
            try (DashboardServer server = new DashboardServer(agent, uiDir, port)) {
                server.start();
                System.out.println("====================================================");
                System.out.println(" ECTIVE AI — Think locally. Detect intelligently.");
                System.out.println(" Dashboard: http://127.0.0.1:" + server.getPort());
                System.out.println(" Data dir : " + store.getDataDir());
                System.out.println(" Watching : " + store.getPolicy().getWatchedDirectories());
                System.out.println("====================================================");
                CountDownLatch keepAlive = new CountDownLatch(1);
                Runtime.getRuntime().addShutdownHook(new Thread(keepAlive::countDown));
                keepAlive.await();
            }
        }
    }

    private static void seedDemoSandbox(EctiveAgent agent, LocalAuditStore store) throws Exception {
        Path sandbox = Path.of("demo-sandbox").toAbsolutePath().normalize();
        Files.createDirectories(sandbox);

        SecurityPolicy policy = store.getPolicy();
        policy.addWatchedDirectory(sandbox.toString());
        store.savePolicy(policy);

        if (!store.listEvents().isEmpty()) {
            return;
        }

        // 1. Clean document (Allow & Log)
        Path cleanDoc = sandbox.resolve("quarterly-notes.txt");
        Files.writeString(cleanDoc, "Ective AI local privacy verification note.\n", StandardCharsets.UTF_8);

        // 2. Suspicious double-extension item (Notify User -> User Decision)
        Path suspicious = sandbox.resolve("invoice_march.pdf.ps1");
        Files.writeString(suspicious, "Write-Output 'Simulated suspicious script review item'\n", StandardCharsets.UTF_8);

        // 3. Simulated confirmed threat via custom local test hash (Auto-Contained by Ective Shield)
        Path confirmedSim = sandbox.resolve("simulated_dropper.bin");
        byte[] randomHighEntropy = new byte[512];
        new SecureRandom().nextBytes(randomHighEntropy);
        Files.write(confirmedSim, randomHighEntropy);
        String simSha = com.ective.core.HashUtil.sha256(confirmedSim);
        agent.getDetectionEngine().getSignatureDatabase().registerCustomHash(
                simSha,
                "SIG.ECTIVE.DEMO_DROPPER",
                "Matched local demo threat signature for safe containment showcase",
                95,
                true
        );

        agent.scanPath(sandbox);
    }

    private static String optionValue(String[] args, String flag, String fallback) {
        for (int i = 0; i < args.length - 1; i++) {
            if (flag.equalsIgnoreCase(args[i])) {
                return args[i + 1];
            }
        }
        return fallback;
    }

    private static void printUsage() {
        System.out.println("""
                ECTIVE AI — Local-First Cybersecurity Agent
                Commands:
                  dashboard [--port 8765] [--data .ective] [--watch <dir>]
                  demo      [--port 8765] [--data .ective]
                  scan      <file-or-dir> [--data .ective]
                  quarantine list [--data .ective]
                  quarantine restore <quarantineId> [--data .ective]
                """);
    }
}
