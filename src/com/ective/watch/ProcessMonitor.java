package com.ective.watch;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Ective Watch process sensor: inspects live OS processes via ProcessHandle
 * for suspicious execution locations or command-line indicators.
 */
public final class ProcessMonitor {

    public record ProcessSnapshot(
            long pid,
            String command,
            String commandLine,
            String user,
            boolean suspicious,
            String suspicionReason
    ) {}

    public List<ProcessSnapshot> inspectRunningProcesses(int maxResults) {
        List<ProcessSnapshot> snapshots = new ArrayList<>();
        ProcessHandle.allProcesses().forEach(handle -> {
            if (snapshots.size() >= maxResults) return;
            ProcessHandle.Info info = handle.info();
            String cmd = info.command().orElse("");
            String cmdLine = info.commandLine().orElse(cmd);
            String user = info.user().orElse("unknown");
            if (cmd.isBlank() && cmdLine.isBlank()) return;

            String reason = evaluateProcess(cmd, cmdLine);
            snapshots.add(new ProcessSnapshot(
                    handle.pid(),
                    cmd,
                    cmdLine,
                    user,
                    reason != null,
                    reason == null ? "" : reason
            ));
        });
        return snapshots;
    }

    /**
     * Evaluates a process command path and arguments against behavioral heuristics.
     */
    public static String evaluateProcess(String command, String commandLine) {
        String lowerCmd = (command == null ? "" : command).replace('\\', '/').toLowerCase(Locale.ROOT);
        String lowerLine = (commandLine == null ? "" : commandLine).replace('\\', '/').toLowerCase(Locale.ROOT);

        if (lowerLine.contains("-encodedcommand") || lowerLine.contains(" -enc ")) {
            return "Process launched with encoded PowerShell command arguments";
        }
        if (lowerLine.contains("vssadmin") && lowerLine.contains("delete shadows")) {
            return "Process attempts to delete Volume Shadow Copies";
        }
        if ((lowerCmd.contains("/temp/") || lowerCmd.contains("/appdata/local/temp/"))
                && (lowerCmd.endsWith(".exe") || lowerCmd.endsWith(".bat") || lowerCmd.endsWith(".ps1"))) {
            return "Executable running directly from a temporary staging directory";
        }
        return null;
    }
}
