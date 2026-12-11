package com.ective.dashboard;

import com.ective.agent.EctiveAgent;
import com.ective.alert.AlertManager;
import com.ective.model.ActionDecision;
import com.ective.model.QuarantineRecord;
import com.ective.model.SecurityEvent;
import com.ective.model.SecurityPolicy;
import com.ective.storage.JsonUtil;
import com.ective.storage.LocalAuditStore;
import com.ective.watch.ProcessMonitor;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Ective Dashboard local-only HTTP server (bound strictly to 127.0.0.1).
 * Serves the dark-first UI and local REST API without external network exposure.
 */
public final class DashboardServer implements AutoCloseable {
    private final EctiveAgent agent;
    private final Path uiDir;
    private final HttpServer server;
    private final ExecutorService executor;

    public DashboardServer(EctiveAgent agent, Path uiDir, int port) throws IOException {
        this.agent = agent;
        this.uiDir = uiDir.toAbsolutePath().normalize();
        InetAddress loopback = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
        this.server = HttpServer.create(new InetSocketAddress(loopback, port), 0);
        this.executor = Executors.newFixedThreadPool(4);
        this.server.setExecutor(this.executor);
        registerRoutes();
    }

    public int getPort() {
        return server.getAddress().getPort();
    }

    public void start() {
        server.start();
    }

    private void registerRoutes() {
        server.createContext("/api/status", ex -> handleJson(ex, "GET", this::handleStatus));
        server.createContext("/api/events", ex -> handleJson(ex, "GET", this::handleEvents));
        server.createContext("/api/alerts", ex -> handleJson(ex, "GET", this::handleAlerts));
        server.createContext("/api/quarantine/restore", ex -> handleJson(ex, "POST", this::handleRestore));
        server.createContext("/api/quarantine", ex -> handleJson(ex, "GET", this::handleQuarantineList));
        server.createContext("/api/processes", ex -> handleJson(ex, "GET", this::handleProcesses));
        server.createContext("/api/scan", ex -> handleJson(ex, "POST", this::handleScan));
        server.createContext("/api/decide", ex -> handleJson(ex, "POST", this::handleDecide));
        server.createContext("/api/policy", this::handlePolicy);
        server.createContext("/", this::handleStatic);
    }

    @FunctionalInterface
    private interface ApiHandler {
        String handle(HttpExchange ex) throws Exception;
    }

    private void handleJson(HttpExchange ex, String method, ApiHandler handler) throws IOException {
        if (!method.equalsIgnoreCase(ex.getRequestMethod())) {
            sendText(ex, 405, "application/json", "{\"error\":\"Method not allowed\"}");
            return;
        }
        try {
            String body = handler.handle(ex);
            sendText(ex, 200, "application/json; charset=utf-8", body);
        } catch (IllegalArgumentException e) {
            sendText(ex, 400, "application/json; charset=utf-8", "{\"error\":" + JsonUtil.quote(e.getMessage()) + "}");
        } catch (Exception e) {
            sendText(ex, 500, "application/json; charset=utf-8", "{\"error\":" + JsonUtil.quote(e.getMessage()) + "}");
        }
    }

    private String handleStatus(HttpExchange ex) {
        List<SecurityEvent> events = agent.getStore().listEvents();
        List<QuarantineRecord> quarantine = agent.getQuarantineManager().listAll();
        long pendingDecisions = events.stream().filter(e -> e.decision() == ActionDecision.NOTIFY_USER).count();
        long activeQuarantine = quarantine.stream().filter(q -> !q.restored()).count();
        long containedCount = events.stream()
                .filter(e -> e.decision() == ActionDecision.CONTAIN_QUARANTINE || e.decision() == ActionDecision.USER_QUARANTINED)
                .count();

        return "{"
                + "\"agentName\":\"ECTIVE AI\","
                + "\"mode\":\"LOCAL_ONLY\","
                + "\"watching\":" + agent.isWatching() + ","
                + "\"watchedDirCount\":" + agent.getWatchedDirectoryCount() + ","
                + "\"totalEvents\":" + events.size() + ","
                + "\"pendingDecisions\":" + pendingDecisions + ","
                + "\"activeQuarantine\":" + activeQuarantine + ","
                + "\"containedTotal\":" + containedCount
                + "}";
    }

    private String handleEvents(HttpExchange ex) {
        List<SecurityEvent> events = agent.getStore().listEvents();
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < events.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(LocalAuditStore.serializeEvent(events.get(i)));
        }
        sb.append(']');
        return sb.toString();
    }

    private String handleAlerts(HttpExchange ex) {
        List<AlertManager.AlertNotification> alerts = agent.getAlertManager().listAlerts();
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < alerts.size(); i++) {
            AlertManager.AlertNotification a = alerts.get(i);
            if (i > 0) sb.append(',');
            sb.append("{")
                    .append("\"eventId\":").append(JsonUtil.quote(a.eventId())).append(',')
                    .append("\"title\":").append(JsonUtil.quote(a.title())).append(',')
                    .append("\"message\":").append(JsonUtil.quote(a.message())).append(',')
                    .append("\"severity\":").append(JsonUtil.quote(a.severity())).append(',')
                    .append("\"decision\":").append(JsonUtil.quote(a.decision())).append(',')
                    .append("\"targetPath\":").append(JsonUtil.quote(a.targetPath())).append(',')
                    .append("\"riskScore\":").append(a.riskScore()).append(',')
                    .append("\"requiresDecision\":").append(a.requiresDecision())
                    .append("}");
        }
        sb.append(']');
        return sb.toString();
    }

    private String handleQuarantineList(HttpExchange ex) {
        List<QuarantineRecord> records = agent.getQuarantineManager().listAll();
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < records.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(LocalAuditStore.serializeQuarantine(records.get(i)));
        }
        sb.append(']');
        return sb.toString();
    }

    private String handleProcesses(HttpExchange ex) {
        List<ProcessMonitor.ProcessSnapshot> procs = agent.getProcessMonitor().inspectRunningProcesses(120);
        procs.sort(Comparator.comparing(ProcessMonitor.ProcessSnapshot::suspicious).reversed()
                .thenComparingLong(ProcessMonitor.ProcessSnapshot::pid));

        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < procs.size(); i++) {
            ProcessMonitor.ProcessSnapshot p = procs.get(i);
            if (i > 0) sb.append(',');
            sb.append("{")
                    .append("\"pid\":").append(p.pid()).append(',')
                    .append("\"command\":").append(JsonUtil.quote(p.command())).append(',')
                    .append("\"commandLine\":").append(JsonUtil.quote(p.commandLine())).append(',')
                    .append("\"user\":").append(JsonUtil.quote(p.user())).append(',')
                    .append("\"suspicious\":").append(p.suspicious()).append(',')
                    .append("\"reason\":").append(JsonUtil.quote(p.suspicionReason()))
                    .append("}");
        }
        sb.append(']');
        return sb.toString();
    }

    private String handleScan(HttpExchange ex) throws IOException {
        Map<String, Object> body = JsonUtil.parseObject(readBody(ex));
        String target = JsonUtil.getString(body, "path", "");
        if (target.isBlank()) {
            throw new IllegalArgumentException("Missing 'path' to scan");
        }
        List<SecurityEvent> results = agent.scanPath(Path.of(target));
        StringBuilder sb = new StringBuilder("{\"scanned\":").append(results.size()).append(",\"events\":[");
        for (int i = 0; i < results.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(LocalAuditStore.serializeEvent(results.get(i)));
        }
        sb.append("]}");
        return sb.toString();
    }

    private String handleDecide(HttpExchange ex) throws IOException {
        Map<String, Object> body = JsonUtil.parseObject(readBody(ex));
        String eventId = JsonUtil.getString(body, "eventId", "");
        boolean quarantine = JsonUtil.getBoolean(body, "quarantine", false);
        if (eventId.isBlank()) {
            throw new IllegalArgumentException("Missing 'eventId'");
        }
        SecurityEvent updated = agent.resolveUserDecision(eventId, quarantine);
        return LocalAuditStore.serializeEvent(updated);
    }

    private String handleRestore(HttpExchange ex) throws IOException {
        Map<String, Object> body = JsonUtil.parseObject(readBody(ex));
        String qId = JsonUtil.getString(body, "quarantineId", "");
        if (qId.isBlank()) {
            throw new IllegalArgumentException("Missing 'quarantineId'");
        }
        QuarantineRecord restored = agent.restoreQuarantined(qId);
        return LocalAuditStore.serializeQuarantine(restored);
    }

    private void handlePolicy(HttpExchange ex) throws IOException {
        if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendText(ex, 200, "application/json; charset=utf-8",
                    LocalAuditStore.serializePolicy(agent.getStore().getPolicy()));
        } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
            try {
                Map<String, Object> body = JsonUtil.parseObject(readBody(ex));
                SecurityPolicy updated = LocalAuditStore.deserializePolicy(body);
                agent.getStore().savePolicy(updated);
                agent.restartWatching();
                sendText(ex, 200, "application/json; charset=utf-8", LocalAuditStore.serializePolicy(updated));
            } catch (Exception e) {
                sendText(ex, 400, "application/json; charset=utf-8", "{\"error\":" + JsonUtil.quote(e.getMessage()) + "}");
            }
        } else {
            sendText(ex, 405, "application/json", "{\"error\":\"Method not allowed\"}");
        }
    }

    private void handleStatic(HttpExchange ex) throws IOException {
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendText(ex, 405, "text/plain", "Method not allowed");
            return;
        }
        String rawPath = ex.getRequestURI().getPath();
        String relative = rawPath.equals("/") ? "index.html" : rawPath.replaceFirst("^/+", "");
        Path resolved = uiDir.resolve(relative).normalize();
        if (!resolved.startsWith(uiDir) || !Files.exists(resolved) || Files.isDirectory(resolved)) {
            sendText(ex, 404, "text/plain", "Not found");
            return;
        }
        byte[] bytes = Files.readAllBytes(resolved);
        String contentType = contentTypeFor(resolved.getFileName().toString());
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static String contentTypeFor(String name) {
        if (name.endsWith(".html")) return "text/html; charset=utf-8";
        if (name.endsWith(".css")) return "text/css; charset=utf-8";
        if (name.endsWith(".js")) return "application/javascript; charset=utf-8";
        if (name.endsWith(".json")) return "application/json; charset=utf-8";
        if (name.endsWith(".svg")) return "image/svg+xml";
        return "application/octet-stream";
    }

    private static String readBody(HttpExchange ex) throws IOException {
        try (InputStream in = ex.getRequestBody()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static void sendText(HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }

    @Override
    public void close() {
        server.stop(0);
        executor.shutdownNow();
    }
}
