package com.ective.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * User-controlled security policy defining thresholds, watched paths, and local-only behavior.
 */
public final class SecurityPolicy {
    private int notifyThreshold;
    private int autoContainThreshold;
    private boolean autoContainConfirmedThreats;
    private double highEntropyThreshold;
    private int ransomwareBurstLimit;
    private int ransomwareWindowSeconds;
    private boolean localLlmEnabled;
    private String localLlmEndpoint;
    private final List<String> watchedDirectories;
    private final Set<String> allowlistedHashes;

    public SecurityPolicy() {
        this.notifyThreshold = 35;
        this.autoContainThreshold = 80;
        this.autoContainConfirmedThreats = true;
        this.highEntropyThreshold = 7.2;
        this.ransomwareBurstLimit = 12;
        this.ransomwareWindowSeconds = 10;
        this.localLlmEnabled = false;
        this.localLlmEndpoint = "http://127.0.0.1:11434/api/generate";
        this.watchedDirectories = new ArrayList<>();
        this.allowlistedHashes = new LinkedHashSet<>();
    }

    public int getNotifyThreshold() { return notifyThreshold; }
    public void setNotifyThreshold(int notifyThreshold) {
        this.notifyThreshold = clamp(notifyThreshold, 10, 90);
    }

    public int getAutoContainThreshold() { return autoContainThreshold; }
    public void setAutoContainThreshold(int autoContainThreshold) {
        this.autoContainThreshold = clamp(autoContainThreshold, 40, 100);
    }

    public boolean isAutoContainConfirmedThreats() { return autoContainConfirmedThreats; }
    public void setAutoContainConfirmedThreats(boolean autoContainConfirmedThreats) {
        this.autoContainConfirmedThreats = autoContainConfirmedThreats;
    }

    public double getHighEntropyThreshold() { return highEntropyThreshold; }
    public void setHighEntropyThreshold(double highEntropyThreshold) {
        this.highEntropyThreshold = Math.max(5.5, Math.min(8.0, highEntropyThreshold));
    }

    public int getRansomwareBurstLimit() { return ransomwareBurstLimit; }
    public void setRansomwareBurstLimit(int ransomwareBurstLimit) {
        this.ransomwareBurstLimit = Math.max(3, ransomwareBurstLimit);
    }

    public int getRansomwareWindowSeconds() { return ransomwareWindowSeconds; }
    public void setRansomwareWindowSeconds(int ransomwareWindowSeconds) {
        this.ransomwareWindowSeconds = Math.max(2, ransomwareWindowSeconds);
    }

    public boolean isLocalLlmEnabled() { return localLlmEnabled; }
    public void setLocalLlmEnabled(boolean localLlmEnabled) { this.localLlmEnabled = localLlmEnabled; }

    public String getLocalLlmEndpoint() { return localLlmEndpoint; }
    public void setLocalLlmEndpoint(String localLlmEndpoint) {
        if (localLlmEndpoint != null && isLoopbackUrl(localLlmEndpoint)) {
            this.localLlmEndpoint = localLlmEndpoint.trim();
        }
    }

    public List<String> getWatchedDirectories() {
        return Collections.unmodifiableList(watchedDirectories);
    }

    public void setWatchedDirectories(List<String> dirs) {
        watchedDirectories.clear();
        if (dirs != null) {
            for (String d : dirs) {
                if (d != null && !d.isBlank() && !watchedDirectories.contains(d.trim())) {
                    watchedDirectories.add(d.trim());
                }
            }
        }
    }

    public void addWatchedDirectory(String dir) {
        if (dir != null && !dir.isBlank() && !watchedDirectories.contains(dir.trim())) {
            watchedDirectories.add(dir.trim());
        }
    }

    public Set<String> getAllowlistedHashes() {
        return Collections.unmodifiableSet(allowlistedHashes);
    }

    public void addAllowlistedHash(String sha256) {
        if (sha256 != null && !sha256.isBlank()) {
            allowlistedHashes.add(sha256.trim().toLowerCase());
        }
    }

    public void setAllowlistedHashes(Set<String> hashes) {
        allowlistedHashes.clear();
        if (hashes != null) {
            hashes.forEach(this::addAllowlistedHash);
        }
    }

    public boolean isHashAllowlisted(String sha256) {
        return sha256 != null && allowlistedHashes.contains(sha256.trim().toLowerCase());
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    /**
     * Enforces Ective AI's local-only privacy constraint for any optional local LLM endpoint.
     */
    public static boolean isLoopbackUrl(String url) {
        String lower = url.trim().toLowerCase();
        return lower.startsWith("http://127.0.0.1") || lower.startsWith("http://localhost");
    }
}
