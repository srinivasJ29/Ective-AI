package com.ective.watch;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Ective Watch file surveillance service built on Java NIO WatchService.
 * Recursively watches configured folders while ignoring the Ective vault directory.
 */
public final class FileSurveillanceService implements AutoCloseable {
    private final Path ignoredDataDir;
    private final Consumer<Path> onFileObserved;
    private final WatchService watchService;
    private final Map<WatchKey, Path> keyToDir = new ConcurrentHashMap<>();
    private final Map<Path, Long> lastSeenEpochMs = new ConcurrentHashMap<>();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread workerThread;

    public FileSurveillanceService(Path ignoredDataDir, Consumer<Path> onFileObserved) throws IOException {
        this.ignoredDataDir = ignoredDataDir.toAbsolutePath().normalize();
        this.onFileObserved = onFileObserved;
        this.watchService = FileSystems.getDefault().newWatchService();
    }

    public void start(List<Path> directories) throws IOException {
        if (!running.compareAndSet(false, true)) return;
        for (Path dir : directories) {
            if (Files.isDirectory(dir)) {
                registerTree(dir);
            }
        }
        workerThread = new Thread(this::pollLoop, "ective-watch-files");
        workerThread.setDaemon(true);
        workerThread.start();
    }

    public boolean isRunning() {
        return running.get();
    }

    public int getWatchedDirectoryCount() {
        return keyToDir.size();
    }

    public void registerTree(Path root) throws IOException {
        Path absRoot = root.toAbsolutePath().normalize();
        if (absRoot.startsWith(ignoredDataDir)) return;

        Files.walkFileTree(absRoot, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                Path abs = dir.toAbsolutePath().normalize();
                if (abs.startsWith(ignoredDataDir) || abs.getFileName() != null && abs.getFileName().toString().equals(".git")) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                WatchKey key = abs.register(
                        watchService,
                        StandardWatchEventKinds.ENTRY_CREATE,
                        StandardWatchEventKinds.ENTRY_MODIFY
                );
                keyToDir.put(key, abs);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private void pollLoop() {
        while (running.get()) {
            WatchKey key;
            try {
                key = watchService.take();
            } catch (InterruptedException | java.nio.file.ClosedWatchServiceException e) {
                break;
            }
            Path dir = keyToDir.get(key);
            if (dir == null) {
                key.reset();
                continue;
            }

            for (WatchEvent<?> event : key.pollEvents()) {
                WatchEvent.Kind<?> kind = event.kind();
                if (kind == StandardWatchEventKinds.OVERFLOW) continue;

                @SuppressWarnings("unchecked")
                Path name = ((WatchEvent<Path>) event).context();
                Path child = dir.resolve(name).toAbsolutePath().normalize();
                if (child.startsWith(ignoredDataDir)) continue;

                if (kind == StandardWatchEventKinds.ENTRY_CREATE && Files.isDirectory(child)) {
                    try {
                        registerTree(child);
                    } catch (IOException ignored) {}
                    continue;
                }

                if (Files.isRegularFile(child) && shouldDispatch(child)) {
                    try {
                        onFileObserved.accept(child);
                    } catch (Exception ignored) {}
                }
            }

            boolean valid = key.reset();
            if (!valid) {
                keyToDir.remove(key);
            }
        }
    }

    private boolean shouldDispatch(Path file) {
        long now = System.currentTimeMillis();
        Long prev = lastSeenEpochMs.put(file, now);
        return prev == null || (now - prev) > 350;
    }

    @Override
    public void close() throws IOException {
        running.set(false);
        watchService.close();
        if (workerThread != null) {
            workerThread.interrupt();
        }
    }
}
