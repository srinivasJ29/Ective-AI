package com.ective.core;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Cryptographic hashing and Shannon entropy utilities for Ective Core.
 */
public final class HashUtil {
    private static final int BUFFER_SIZE = 8192;
    private static final int ENTROPY_SAMPLE_BYTES = 262_144;

    private HashUtil() {}

    public static String sha256(Path file) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[BUFFER_SIZE];
            try (InputStream in = Files.newInputStream(file)) {
                int read;
                while ((read = in.read(buffer)) != -1) {
                    digest.update(buffer, 0, read);
                }
            }
            return toHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static String sha256(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return toHex(digest.digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * Calculates Shannon entropy (0.0 to 8.0 bits/byte) over up to the first 256 KB of a file.
     * Values above ~7.2 often indicate encryption, packing, or compression.
     */
    public static double shannonEntropy(Path file) throws IOException {
        int[] counts = new int[256];
        long total = 0;
        byte[] buffer = new byte[BUFFER_SIZE];
        try (InputStream in = Files.newInputStream(file)) {
            int read;
            while (total < ENTROPY_SAMPLE_BYTES && (read = in.read(buffer)) != -1) {
                int limit = (int) Math.min(read, ENTROPY_SAMPLE_BYTES - total);
                for (int i = 0; i < limit; i++) {
                    counts[buffer[i] & 0xFF]++;
                }
                total += limit;
            }
        }
        if (total == 0) return 0.0;

        double entropy = 0.0;
        double log2 = Math.log(2.0);
        for (int count : counts) {
            if (count > 0) {
                double p = (double) count / total;
                entropy -= p * (Math.log(p) / log2);
            }
        }
        return entropy;
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
