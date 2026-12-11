package com.ective.storage;

import com.ective.model.ActionDecision;
import com.ective.model.QuarantineRecord;
import com.ective.model.SecurityEvent;
import com.ective.model.SecurityPolicy;
import com.ective.model.ThreatSeverity;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Local-only persistence layer stored under a dedicated data directory (e.g. .ective/).
 * Handles security event logs, quarantine recovery metadata, and user policy settings.
 */
public final class LocalAuditStore {
    private final Path dataDir;
    private final Path eventsFile;
    private final Path quarantineIndexFile;
    private final Path policyFile;
    private final Path quarantineVaultDir;

    private final Map<String, SecurityEvent> eventsById = new LinkedHashMap<>();
    private final Map<String, QuarantineRecord> quarantineById = new LinkedHashMap<>();
    private SecurityPolicy policy = new SecurityPolicy();

    public LocalAuditStore(Path dataDir) throws IOException {
        this.dataDir = dataDir.toAbsolutePath().normalize();
        this.eventsFile = this.dataDir.resolve("events.jsonl");
        this.quarantineIndexFile = this.dataDir.resolve("quarantine.jsonl");
        this.policyFile = this.dataDir.resolve("policy.json");
        this.quarantineVaultDir = this.dataDir.resolve("quarantine");

        Files.createDirectories(this.dataDir);
        Files.createDirectories(this.quarantineVaultDir);
        loadAll();
    }

    public Path getDataDir() { return dataDir; }
    public Path getQuarantineVaultDir() { return quarantineVaultDir; }

    public synchronized void recordEvent(SecurityEvent event) throws IOException {
        eventsById.put(event.id(), event);
        writeEventsLog();
    }

    public synchronized void updateEventDecision(String eventId, ActionDecision decision, String quarantineId) throws IOException {
        SecurityEvent existing = eventsById.get(eventId);
        if (existing != null) {
            eventsById.put(eventId, existing.withDecision(decision, quarantineId));
            writeEventsLog();
        }
    }

    public synchronized Optional<SecurityEvent> findEvent(String eventId) {
        return Optional.ofNullable(eventsById.get(eventId));
    }

    public synchronized List<SecurityEvent> listEvents() {
        List<SecurityEvent> list = new ArrayList<>(eventsById.values());
        Collections.reverse(list);
        return list;
    }

    public synchronized void saveQuarantineRecord(QuarantineRecord record) throws IOException {
        quarantineById.put(record.quarantineId(), record);
        writeQuarantineIndex();
    }

    public synchronized Optional<QuarantineRecord> findQuarantineRecord(String quarantineId) {
        return Optional.ofNullable(quarantineById.get(quarantineId));
    }

    public synchronized List<QuarantineRecord> listQuarantineRecords() {
        List<QuarantineRecord> list = new ArrayList<>(quarantineById.values());
        Collections.reverse(list);
        return list;
    }

    public synchronized SecurityPolicy getPolicy() {
        return policy;
    }

    public synchronized void savePolicy(SecurityPolicy newPolicy) throws IOException {
        this.policy = newPolicy;
        String json = serializePolicy(newPolicy);
        Files.writeString(policyFile, json, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
    }

    private void loadAll() throws IOException {
        if (Files.exists(policyFile)) {
            String raw = Files.readString(policyFile, StandardCharsets.UTF_8);
            if (!raw.isBlank()) {
                this.policy = deserializePolicy(JsonUtil.parseObject(raw));
            }
        }
        if (Files.exists(eventsFile)) {
            for (String line : Files.readAllLines(eventsFile, StandardCharsets.UTF_8)) {
                if (!line.isBlank()) {
                    SecurityEvent evt = deserializeEvent(JsonUtil.parseObject(line));
                    eventsById.put(evt.id(), evt);
                }
            }
        }
        if (Files.exists(quarantineIndexFile)) {
            for (String line : Files.readAllLines(quarantineIndexFile, StandardCharsets.UTF_8)) {
                if (!line.isBlank()) {
                    QuarantineRecord rec = deserializeQuarantine(JsonUtil.parseObject(line));
                    quarantineById.put(rec.quarantineId(), rec);
                }
            }
        }
    }

    private void writeEventsLog() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (SecurityEvent evt : eventsById.values()) {
            sb.append(serializeEvent(evt)).append('\n');
        }
        Files.writeString(eventsFile, sb.toString(), StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
    }

    private void writeQuarantineIndex() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (QuarantineRecord rec : quarantineById.values()) {
            sb.append(serializeQuarantine(rec)).append('\n');
        }
        Files.writeString(quarantineIndexFile, sb.toString(), StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
    }

    public static String serializeEvent(SecurityEvent e) {
        return "{"
                + "\"id\":" + JsonUtil.quote(e.id()) + ","
                + "\"timestamp\":" + JsonUtil.quote(e.timestamp().toString()) + ","
                + "\"source\":" + JsonUtil.quote(e.source()) + ","
                + "\"targetPath\":" + JsonUtil.quote(e.targetPath()) + ","
                + "\"sha256\":" + JsonUtil.quote(e.sha256()) + ","
                + "\"entropy\":" + String.format(java.util.Locale.ROOT, "%.3f", e.entropy()) + ","
                + "\"indicators\":" + JsonUtil.stringArray(e.indicators()) + ","
                + "\"riskScore\":" + e.riskScore() + ","
                + "\"severity\":" + JsonUtil.quote(e.severity().name()) + ","
                + "\"aiExplanation\":" + JsonUtil.quote(e.aiExplanation()) + ","
                + "\"decision\":" + JsonUtil.quote(e.decision().name()) + ","
                + "\"quarantineId\":" + JsonUtil.quote(e.quarantineId())
                + "}";
    }

    private static SecurityEvent deserializeEvent(Map<String, Object> m) {
        return new SecurityEvent(
                JsonUtil.getString(m, "id", ""),
                Instant.parse(JsonUtil.getString(m, "timestamp", Instant.now().toString())),
                JsonUtil.getString(m, "source", "FILE_WATCH"),
                JsonUtil.getString(m, "targetPath", ""),
                JsonUtil.getString(m, "sha256", ""),
                JsonUtil.getDouble(m, "entropy", 0.0),
                JsonUtil.getStringList(m, "indicators"),
                JsonUtil.getInt(m, "riskScore", 0),
                ThreatSeverity.valueOf(JsonUtil.getString(m, "severity", "SAFE")),
                JsonUtil.getString(m, "aiExplanation", ""),
                ActionDecision.valueOf(JsonUtil.getString(m, "decision", "ALLOW_AND_LOG")),
                (String) m.get("quarantineId")
        );
    }

    public static String serializeQuarantine(QuarantineRecord r) {
        return "{"
                + "\"quarantineId\":" + JsonUtil.quote(r.quarantineId()) + ","
                + "\"originalPath\":" + JsonUtil.quote(r.originalPath()) + ","
                + "\"vaultPath\":" + JsonUtil.quote(r.vaultPath()) + ","
                + "\"sha256\":" + JsonUtil.quote(r.sha256()) + ","
                + "\"originalSizeBytes\":" + r.originalSizeBytes() + ","
                + "\"quarantinedAt\":" + JsonUtil.quote(r.quarantinedAt().toString()) + ","
                + "\"reason\":" + JsonUtil.quote(r.reason()) + ","
                + "\"restored\":" + r.restored() + ","
                + "\"restoredAt\":" + (r.restoredAt() == null ? "null" : JsonUtil.quote(r.restoredAt().toString()))
                + "}";
    }

    private static QuarantineRecord deserializeQuarantine(Map<String, Object> m) {
        String restoredAtRaw = (String) m.get("restoredAt");
        return new QuarantineRecord(
                JsonUtil.getString(m, "quarantineId", ""),
                JsonUtil.getString(m, "originalPath", ""),
                JsonUtil.getString(m, "vaultPath", ""),
                JsonUtil.getString(m, "sha256", ""),
                JsonUtil.getLong(m, "originalSizeBytes", 0L),
                Instant.parse(JsonUtil.getString(m, "quarantinedAt", Instant.now().toString())),
                JsonUtil.getString(m, "reason", ""),
                JsonUtil.getBoolean(m, "restored", false),
                restoredAtRaw == null ? null : Instant.parse(restoredAtRaw)
        );
    }

    public static String serializePolicy(SecurityPolicy p) {
        return "{\n"
                + "  \"notifyThreshold\": " + p.getNotifyThreshold() + ",\n"
                + "  \"autoContainThreshold\": " + p.getAutoContainThreshold() + ",\n"
                + "  \"autoContainConfirmedThreats\": " + p.isAutoContainConfirmedThreats() + ",\n"
                + "  \"highEntropyThreshold\": " + String.format(java.util.Locale.ROOT, "%.2f", p.getHighEntropyThreshold()) + ",\n"
                + "  \"ransomwareBurstLimit\": " + p.getRansomwareBurstLimit() + ",\n"
                + "  \"ransomwareWindowSeconds\": " + p.getRansomwareWindowSeconds() + ",\n"
                + "  \"localLlmEnabled\": " + p.isLocalLlmEnabled() + ",\n"
                + "  \"localLlmEndpoint\": " + JsonUtil.quote(p.getLocalLlmEndpoint()) + ",\n"
                + "  \"watchedDirectories\": " + JsonUtil.stringArray(p.getWatchedDirectories()) + ",\n"
                + "  \"allowlistedHashes\": " + JsonUtil.stringArray(p.getAllowlistedHashes()) + "\n"
                + "}";
    }

    public static SecurityPolicy deserializePolicy(Map<String, Object> m) {
        SecurityPolicy p = new SecurityPolicy();
        p.setNotifyThreshold(JsonUtil.getInt(m, "notifyThreshold", p.getNotifyThreshold()));
        p.setAutoContainThreshold(JsonUtil.getInt(m, "autoContainThreshold", p.getAutoContainThreshold()));
        p.setAutoContainConfirmedThreats(JsonUtil.getBoolean(m, "autoContainConfirmedThreats", p.isAutoContainConfirmedThreats()));
        p.setHighEntropyThreshold(JsonUtil.getDouble(m, "highEntropyThreshold", p.getHighEntropyThreshold()));
        p.setRansomwareBurstLimit(JsonUtil.getInt(m, "ransomwareBurstLimit", p.getRansomwareBurstLimit()));
        p.setRansomwareWindowSeconds(JsonUtil.getInt(m, "ransomwareWindowSeconds", p.getRansomwareWindowSeconds()));
        p.setLocalLlmEnabled(JsonUtil.getBoolean(m, "localLlmEnabled", p.isLocalLlmEnabled()));
        p.setLocalLlmEndpoint(JsonUtil.getString(m, "localLlmEndpoint", p.getLocalLlmEndpoint()));
        p.setWatchedDirectories(JsonUtil.getStringList(m, "watchedDirectories"));
        p.setAllowlistedHashes(new LinkedHashSet<>(JsonUtil.getStringList(m, "allowlistedHashes")));
        return p;
    }
}
