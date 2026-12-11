package com.ective.shield;

import com.ective.core.HashUtil;
import com.ective.model.QuarantineRecord;
import com.ective.storage.LocalAuditStore;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Ective Shield: safely isolates confirmed threats in a non-executable vault
 * and preserves recovery metadata for byte-exact restoration.
 */
public final class QuarantineManager {
    private static final byte VAULT_MASK = (byte) 0x5A;
    private static final byte[] VAULT_MAGIC = new byte[]{'E', 'C', 'T', 'V', '1', 0};

    private final LocalAuditStore store;

    public QuarantineManager(LocalAuditStore store) {
        this.store = store;
    }

    /**
     * Moves a file from its original location into Ective Shield's isolated vault.
     * Bytes are XOR-masked with a header so quarantined payloads cannot be executed directly on disk.
     */
    public QuarantineRecord quarantine(Path targetFile, String reason) throws IOException {
        Path abs = targetFile.toAbsolutePath().normalize();
        if (!Files.exists(abs) || !Files.isRegularFile(abs)) {
            throw new IOException("Target file does not exist or is not a regular file: " + abs);
        }

        byte[] rawBytes = Files.readAllBytes(abs);
        String sha256 = HashUtil.sha256(rawBytes);
        String qId = "q-" + UUID.randomUUID().toString().substring(0, 8);
        Path vaultPath = store.getQuarantineVaultDir().resolve(qId + ".qvault");

        byte[] wrapped = wrapBytes(rawBytes);
        Files.write(vaultPath, wrapped, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        Files.delete(abs);

        QuarantineRecord record = new QuarantineRecord(
                qId,
                abs.toString(),
                vaultPath.toString(),
                sha256,
                rawBytes.length,
                Instant.now(),
                reason,
                false,
                null
        );
        store.saveQuarantineRecord(record);
        return record;
    }

    /**
     * Restores a quarantined file back to its original path and verifies its SHA-256 integrity.
     */
    public QuarantineRecord restore(String quarantineId) throws IOException {
        QuarantineRecord record = store.findQuarantineRecord(quarantineId)
                .orElseThrow(() -> new IOException("Quarantine record not found: " + quarantineId));
        if (record.restored()) {
            return record;
        }

        Path vaultPath = Path.of(record.vaultPath());
        if (!Files.exists(vaultPath)) {
            throw new IOException("Vault payload missing for " + quarantineId);
        }

        byte[] wrapped = Files.readAllBytes(vaultPath);
        byte[] restoredBytes = unwrapBytes(wrapped);
        String actualSha = HashUtil.sha256(restoredBytes);
        if (!actualSha.equalsIgnoreCase(record.sha256())) {
            throw new IOException("Integrity check failed restoring " + quarantineId);
        }

        Path originalPath = Path.of(record.originalPath());
        if (originalPath.getParent() != null) {
            Files.createDirectories(originalPath.getParent());
        }
        Files.write(originalPath, restoredBytes, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        Files.deleteIfExists(vaultPath);

        QuarantineRecord updated = record.markRestored(Instant.now());
        store.saveQuarantineRecord(updated);
        return updated;
    }

    public List<QuarantineRecord> listAll() {
        return store.listQuarantineRecords();
    }

    private static byte[] wrapBytes(byte[] raw) {
        byte[] out = new byte[VAULT_MAGIC.length + raw.length];
        System.arraycopy(VAULT_MAGIC, 0, out, 0, VAULT_MAGIC.length);
        for (int i = 0; i < raw.length; i++) {
            out[VAULT_MAGIC.length + i] = (byte) (raw[i] ^ VAULT_MASK);
        }
        return out;
    }

    private static byte[] unwrapBytes(byte[] wrapped) throws IOException {
        if (wrapped.length < VAULT_MAGIC.length) {
            throw new IOException("Corrupt vault payload header");
        }
        for (int i = 0; i < VAULT_MAGIC.length; i++) {
            if (wrapped[i] != VAULT_MAGIC[i]) {
                throw new IOException("Invalid vault magic header");
            }
        }
        byte[] out = new byte[wrapped.length - VAULT_MAGIC.length];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (wrapped[VAULT_MAGIC.length + i] ^ VAULT_MASK);
        }
        return out;
    }
}
