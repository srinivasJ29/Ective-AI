package com.ective.core;

import com.ective.model.SecurityPolicy;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Behavioral and static heuristic checks for suspicious file attributes and locations.
 */
public final class HeuristicAnalyzer {

    public record HeuristicFinding(String code, String description, int scoreWeight) {}

    private static final Set<String> EXECUTABLE_EXTENSIONS = Set.of(
            ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".msi", ".jar"
    );

    private static final Set<String> DECOY_DOCUMENT_EXTENSIONS = Set.of(
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".png", ".zip"
    );

    private static final Set<String> RANSOM_EXTENSIONS = Set.of(
            ".locked", ".encrypted", ".enc", ".crypt", ".cry", ".wcry", ".lockbit"
    );

    public List<HeuristicFinding> analyze(Path file, long sizeBytes, double entropy, byte[] headerSample, SecurityPolicy policy) {
        List<HeuristicFinding> findings = new ArrayList<>();
        String fileName = file.getFileName() != null ? file.getFileName().toString() : "";
        String lowerName = fileName.toLowerCase(Locale.ROOT);
        String normalizedPath = file.toAbsolutePath().toString().replace('\\', '/').toLowerCase(Locale.ROOT);

        // 1. Double-extension masquerading (e.g., invoice.pdf.exe)
        if (hasDoubleExtensionMasquerade(lowerName)) {
            findings.add(new HeuristicFinding(
                    "HEUR.DOUBLE_EXTENSION",
                    "File uses a misleading double extension that disguises an executable as a document or image",
                    55
            ));
        }

        // 2. Known ransomware extension indicator
        for (String ext : RANSOM_EXTENSIONS) {
            if (lowerName.endsWith(ext)) {
                findings.add(new HeuristicFinding(
                        "HEUR.RANSOM_EXTENSION",
                        "File ends with an extension commonly used by ransomware-encrypted files (" + ext + ")",
                        50
                ));
                break;
            }
        }

        // 3. Executable or script landing in Downloads or Temp directories
        boolean isExec = isExecutableExtension(lowerName);
        if (isExec && (normalizedPath.contains("/downloads/") || normalizedPath.contains("/temp/") || normalizedPath.contains("/appdata/local/temp/"))) {
            findings.add(new HeuristicFinding(
                    "HEUR.EXEC_IN_UNTRUSTED_DIR",
                    "Executable or script appeared in a high-risk staging directory (Downloads/Temp)",
                    20
            ));
        }

        // 4. Executable or script placed in OS startup / persistence directories
        if (isExec && (normalizedPath.contains("/startup/") || normalizedPath.contains("/launchagents/") || normalizedPath.contains("/autostart/"))) {
            findings.add(new HeuristicFinding(
                    "HEUR.PERSISTENCE_STARTUP",
                    "Executable or script was written to a system startup/persistence folder",
                    55
            ));
        }

        // 5. High entropy (packed, obfuscated, or encrypted payload)
        if (sizeBytes >= 256 && entropy >= policy.getHighEntropyThreshold()) {
            findings.add(new HeuristicFinding(
                    "HEUR.HIGH_ENTROPY",
                    String.format(Locale.ROOT, "Unusually high byte entropy (%.2f/8.00), indicating possible packing or encryption", entropy),
                    isExec ? 30 : 20
            ));
        }

        // 6. Extension mismatch: MZ/PE executable header disguised without executable extension
        if (headerSample != null && headerSample.length >= 2 && headerSample[0] == 'M' && headerSample[1] == 'Z' && !isExec) {
            findings.add(new HeuristicFinding(
                    "HEUR.PE_HEADER_MISMATCH",
                    "File carries a Windows executable (MZ) binary header despite having a non-executable extension",
                    60
            ));
        }

        return findings;
    }

    private static boolean hasDoubleExtensionMasquerade(String lowerName) {
        int lastDot = lowerName.lastIndexOf('.');
        if (lastDot <= 0) return false;
        String finalExt = lowerName.substring(lastDot);
        if (!EXECUTABLE_EXTENSIONS.contains(finalExt)) return false;

        String prefix = lowerName.substring(0, lastDot);
        int prevDot = prefix.lastIndexOf('.');
        if (prevDot < 0) return false;
        String decoyExt = prefix.substring(prevDot);
        return DECOY_DOCUMENT_EXTENSIONS.contains(decoyExt);
    }

    private static boolean isExecutableExtension(String lowerName) {
        int lastDot = lowerName.lastIndexOf('.');
        if (lastDot < 0) return false;
        return EXECUTABLE_EXTENSIONS.contains(lowerName.substring(lastDot));
    }
}
