package com.ective.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Local threat signature and YARA-style pattern repository for Ective Core.
 */
public final class SignatureDatabase {

    public record SignatureMatch(String ruleName, String description, int scoreWeight, boolean confirmedMalware) {}

    private final Map<String, SignatureMatch> knownHashes = new LinkedHashMap<>();
    private final List<PatternRule> patternRules = new ArrayList<>();

    private record PatternRule(
            String ruleName,
            String description,
            List<String> requiredTokens,
            int scoreWeight,
            boolean confirmedMalware
    ) {}

    public SignatureDatabase() {
        registerDefaults();
    }

    private void registerDefaults() {
        // Standard EICAR Anti-Malware Test File SHA-256 (completely harmless industry test string)
        knownHashes.put(
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                new SignatureMatch("SIG.EICAR.TEST", "Matches standard EICAR anti-malware test signature", 95, true)
        );

        // YARA-style content pattern rules (case-insensitive substring checks on sampled bytes)
        patternRules.add(new PatternRule(
                "YARA.EICAR.STRING",
                "Contains standard EICAR test signature string",
                List.of("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"),
                95,
                true
        ));
        patternRules.add(new PatternRule(
                "YARA.ENCODED_POWERSHELL",
                "Uses hidden/encoded PowerShell execution flags commonly seen in droppers",
                List.of("powershell", "-encodedcommand"),
                45,
                false
        ));
        patternRules.add(new PatternRule(
                "YARA.DROPPER_DOWNLOAD_EXEC",
                "Downloads and immediately executes a remote payload via script",
                List.of("invoke-webrequest", "start-process"),
                40,
                false
        ));
        patternRules.add(new PatternRule(
                "YARA.RANSOM_NOTE_MARKERS",
                "Contains phrasing typical of ransomware extortion notes",
                List.of("your files have been encrypted", "bitcoin"),
                85,
                true
        ));
        patternRules.add(new PatternRule(
                "YARA.SHADOW_COPY_WIPE",
                "Attempts to delete Windows Volume Shadow Copies to prevent recovery",
                List.of("vssadmin", "delete shadows"),
                80,
                true
        ));
        patternRules.add(new PatternRule(
                "YARA.PERSISTENCE_RUN_KEY",
                "References Windows Registry Run persistence key",
                List.of("currentversion\\run", "reg add"),
                45,
                false
        ));
    }

    public void registerCustomHash(String sha256, String ruleName, String description, int weight, boolean confirmed) {
        if (sha256 != null && !sha256.isBlank()) {
            knownHashes.put(sha256.trim().toLowerCase(Locale.ROOT),
                    new SignatureMatch(ruleName, description, weight, confirmed));
        }
    }

    public List<SignatureMatch> match(String sha256, byte[] contentSample) {
        List<SignatureMatch> matches = new ArrayList<>();
        if (sha256 != null) {
            SignatureMatch hashHit = knownHashes.get(sha256.toLowerCase(Locale.ROOT));
            if (hashHit != null) {
                matches.add(hashHit);
            }
        }
        if (contentSample != null && contentSample.length > 0) {
            String text = new String(contentSample, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            for (PatternRule rule : patternRules) {
                boolean allMatched = true;
                for (String token : rule.requiredTokens()) {
                    if (!text.contains(token.toLowerCase(Locale.ROOT))) {
                        allMatched = false;
                        break;
                    }
                }
                if (allMatched) {
                    matches.add(new SignatureMatch(rule.ruleName(), rule.description(),
                            rule.scoreWeight(), rule.confirmedMalware()));
                }
            }
        }
        return matches;
    }
}
