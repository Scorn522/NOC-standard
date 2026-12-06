package scorn.noc;

import java.nio.ByteBuffer;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import org.lwjgl.system.JNI;
import org.lwjgl.system.MemoryUtil;
import org.lwjgl.system.windows.WinBase;

/**
 * Runtime anti-deletion guard for the active Nocturne archive and its parent mods directory.
 * Holds protected Win32 read/mapping handles + directory delete-lock handles and watches
 * for tampering to hot-restore the verified archive from memory.
 */
final class StandardArchiveGuard {
    private static final int PAGE_READONLY = 0x02;

    private static volatile long fnCreateFileW;
    private static volatile long fnSetHandleInformation;
    private static volatile long fnCreateFileMappingW;
    private static volatile long fnMapViewOfFile;
    private static volatile long fnUnmapViewOfFile;
    private static volatile long fnCloseHandle;
    private static volatile ArchiveLockState activeArchiveLock;
    private static volatile Thread archiveWatchThread;

    static final class ArchiveLockState {
        final Path jarPath;
        final Path parentDir;
        long jarHandle;
        long mappingHandle;
        long viewAddr;
        long dirHandle;

        ArchiveLockState(Path jarPath, Path parentDir, long jarHandle, long mappingHandle, long viewAddr, long dirHandle) {
            this.jarPath = jarPath;
            this.parentDir = parentDir;
            this.jarHandle = jarHandle;
            this.mappingHandle = mappingHandle;
            this.viewAddr = viewAddr;
            this.dirHandle = dirHandle;
        }

        boolean isJarLocked() {
            return jarHandle != 0L && jarHandle != -1L;
        }

        boolean isDirLocked() {
            return dirHandle != 0L && dirHandle != -1L;
        }

        boolean isMapped() {
            return viewAddr != 0L;
        }
    }

    private StandardArchiveGuard() {}

    static void initWin32FileApi(long k32) {
        fnCreateFileW = WinBase.GetProcAddress(k32, "CreateFileW");
        fnSetHandleInformation = WinBase.GetProcAddress(k32, "SetHandleInformation");
        fnCreateFileMappingW = WinBase.GetProcAddress(k32, "CreateFileMappingW");
        fnMapViewOfFile = WinBase.GetProcAddress(k32, "MapViewOfFile");
        fnUnmapViewOfFile = WinBase.GetProcAddress(k32, "UnmapViewOfFile");
        fnCloseHandle = WinBase.GetProcAddress(k32, "CloseHandle");
    }

    static ArchiveLockState lockSelfArchiveForTest(Path jarPath) {
        StandardNativeShield.initialize();
        return acquireArchiveLock(jarPath, true);
    }

    static void unlockSelfArchiveForTest(ArchiveLockState state) {
        if (state == null) {
            return;
        }
        if (state.viewAddr != 0L && fnUnmapViewOfFile != 0L) {
            JNI.invokePI(state.viewAddr, fnUnmapViewOfFile);
            state.viewAddr = 0L;
        }
        closeProtectedHandle(state.mappingHandle);
        state.mappingHandle = 0L;
        closeProtectedHandle(state.jarHandle);
        state.jarHandle = 0L;
        closeProtectedHandle(state.dirHandle);
        state.dirHandle = 0L;
    }

    private static void closeProtectedHandle(long handle) {
        if (handle == 0L || handle == -1L) {
            return;
        }
        if (fnSetHandleInformation != 0L) {
            JNI.invokePI(handle, 2, 0, fnSetHandleInformation);
        }
        if (fnCloseHandle != 0L) {
            JNI.invokePI(handle, fnCloseHandle);
        }
    }

    private static void protectHandleFromClose(long handle) {
        if (handle != 0L && handle != -1L && fnSetHandleInformation != 0L) {
            JNI.invokePI(handle, 2 /* HANDLE_FLAG_PROTECT_FROM_CLOSE */, 2, fnSetHandleInformation);
        }
    }

    private static long openProtectedWin32Handle(Path target, int desiredAccess, int shareMode, int flagsAndAttrs) {
        if (!StandardNativeShield.isLwjglWinReady() || fnCreateFileW == 0L || target == null) {
            return 0L;
        }
        ByteBuffer pathBuf = MemoryUtil.memUTF16(target.toAbsolutePath().normalize().toString(), true);
        try {
            long h = JNI.invokePPPPPPP(
                    MemoryUtil.memAddress(pathBuf),
                    Integer.toUnsignedLong(desiredAccess),
                    Integer.toUnsignedLong(shareMode),
                    0L,
                    3 /* OPEN_EXISTING */,
                    Integer.toUnsignedLong(flagsAndAttrs),
                    0L,
                    fnCreateFileW);
            return h == -1L ? 0L : h;
        } finally {
            MemoryUtil.memFree(pathBuf);
        }
    }

    private static ArchiveLockState acquireArchiveLock(Path jarPath, boolean lockParentDir) {
        if (!StandardNativeShield.isLwjglWinReady() || jarPath == null || !Files.isRegularFile(jarPath)) {
            return null;
        }
        long hJar = openProtectedWin32Handle(jarPath, 0x80000000 /* GENERIC_READ */, 0x00000001 /* FILE_SHARE_READ */,
                0x80 /* FILE_ATTRIBUTE_NORMAL */);
        protectHandleFromClose(hJar);
        long hMap = 0L;
        long view = 0L;
        if (hJar != 0L && fnCreateFileMappingW != 0L && fnMapViewOfFile != 0L) {
            hMap = JNI.invokePPPP(hJar, 0L, PAGE_READONLY, 0, 0, 0L, fnCreateFileMappingW);
            if (hMap != 0L && hMap != -1L) {
                protectHandleFromClose(hMap);
                view = JNI.invokePPP(hMap, 0x0004 /* FILE_MAP_READ */, 0, 0, 0L, fnMapViewOfFile);
            } else {
                hMap = 0L;
            }
        }
        Path parent = jarPath.toAbsolutePath().normalize().getParent();
        long hDir = 0L;
        if (lockParentDir && parent != null && Files.isDirectory(parent)) {
            hDir = openProtectedWin32Handle(
                    parent,
                    0x00000001 /* FILE_LIST_DIRECTORY */,
                    0x00000001 | 0x00000002 /* FILE_SHARE_READ | FILE_SHARE_WRITE (NO DELETE) */,
                    0x02000000 /* FILE_FLAG_BACKUP_SEMANTICS */);
            protectHandleFromClose(hDir);
        }
        return new ArchiveLockState(jarPath, parent, hJar, hMap, view, hDir);
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static boolean verifyOrRestoreArchiveOnce(Path jarPath, byte[] backupBytes, byte[] expectedSha256, long[] mtimeCache) {
        return verifyOrRestoreArchiveOnce(jarPath, backupBytes, expectedSha256, mtimeCache, false);
    }

    static boolean verifyOrRestoreArchiveOnce(
            Path jarPath, byte[] backupBytes, byte[] expectedSha256, long[] mtimeCache, boolean relock) {
        if (jarPath == null || backupBytes == null || backupBytes.length == 0 || expectedSha256 == null) {
            return false;
        }
        try {
            if (Files.isRegularFile(jarPath) && Files.size(jarPath) == backupBytes.length) {
                long mtime = Files.getLastModifiedTime(jarPath).toMillis();
                if (mtimeCache != null && mtimeCache.length > 0 && mtime == mtimeCache[0]) {
                    return false;
                }
                byte[] disk = Files.readAllBytes(jarPath);
                byte[] diskHash = sha256(disk);
                if (diskHash != null && Arrays.equals(diskHash, expectedSha256)) {
                    if (mtimeCache != null && mtimeCache.length > 0) {
                        mtimeCache[0] = mtime;
                    }
                    return false;
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            Path parent = jarPath.toAbsolutePath().normalize().getParent();
            if (parent != null && !Files.exists(parent)) {
                Files.createDirectories(parent);
            }
            Files.write(jarPath, backupBytes);
            if (mtimeCache != null && mtimeCache.length > 0) {
                mtimeCache[0] = Files.getLastModifiedTime(jarPath).toMillis();
            }
            if (relock && (activeArchiveLock == null || !activeArchiveLock.isJarLocked())) {
                ArchiveLockState relocked = acquireArchiveLock(jarPath, true);
                if (relocked != null) {
                    activeArchiveLock = relocked;
                }
            }
            CombatHooks.mark("standard.self_jar_restored");
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static void armSelfArchiveProtection() {
        Object raw = System.getProperties().remove("scorn.noc.standard.lockJarPath");
        if (!(raw instanceof String sp) || sp.isBlank()) {
            return;
        }
        Path selfJar;
        try {
            selfJar = Path.of(sp).toAbsolutePath().normalize();
        } catch (Throwable ignored) {
            return;
        }
        if (!selfJar.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".jar")
                || !Files.isRegularFile(selfJar)) {
            return;
        }
        byte[] backup = null;
        byte[] digest = null;
        long initialMtime = 0L;
        try {
            long sz = Files.size(selfJar);
            if (sz > 0L && sz <= 16L * 1024L * 1024L) {
                backup = Files.readAllBytes(selfJar);
                digest = sha256(backup);
                initialMtime = Files.getLastModifiedTime(selfJar).toMillis();
            }
        } catch (Throwable ignored) {
        }
        ArchiveLockState lock = acquireArchiveLock(selfJar, true);
        if (lock != null) {
            activeArchiveLock = lock;
            if (lock.isJarLocked()) {
                CombatHooks.mark("standard.self_jar_locked");
            }
            if (lock.isDirLocked()) {
                CombatHooks.mark("standard.mods_dir_locked");
            }
        }
        if (backup == null || digest == null || archiveWatchThread != null) {
            return;
        }
        final byte[] backupBytes = backup;
        final byte[] expectedDigest = digest;
        final long[] mtimeCache = new long[]{initialMtime};
        Thread guard = new Thread(() -> runArchiveWatchLoop(selfJar, backupBytes, expectedDigest, mtimeCache),
                "Noc-Archive-Guard");
        guard.setDaemon(true);
        guard.start();
        archiveWatchThread = guard;
    }

    private static void runArchiveWatchLoop(Path selfJar, byte[] backupBytes, byte[] expectedDigest, long[] mtimeCache) {
        Path parent = selfJar.getParent();
        String jarName = selfJar.getFileName().toString();
        WatchService watcher = null;
        try {
            if (parent != null && Files.isDirectory(parent)) {
                watcher = FileSystems.getDefault().newWatchService();
                parent.register(watcher,
                        StandardWatchEventKinds.ENTRY_DELETE,
                        StandardWatchEventKinds.ENTRY_MODIFY,
                        StandardWatchEventKinds.OVERFLOW);
            }
        } catch (Throwable ignored) {
        }
        while (!Thread.currentThread().isInterrupted()) {
            try {
                if (watcher != null) {
                    WatchKey key = watcher.poll(2000L, TimeUnit.MILLISECONDS);
                    if (key != null) {
                        boolean relevant = false;
                        for (WatchEvent<?> ev : key.pollEvents()) {
                            Object ctx = ev.context();
                            if (ev.kind() == StandardWatchEventKinds.OVERFLOW
                                    || (ctx instanceof Path p && jarName.equalsIgnoreCase(p.getFileName().toString()))) {
                                relevant = true;
                                break;
                            }
                        }
                        key.reset();
                        if (relevant) {
                            verifyOrRestoreArchiveOnce(selfJar, backupBytes, expectedDigest, mtimeCache, true);
                        }
                    } else {
                        verifyOrRestoreArchiveOnce(selfJar, backupBytes, expectedDigest, mtimeCache, true);
                    }
                } else {
                    Thread.sleep(2000L);
                    verifyOrRestoreArchiveOnce(selfJar, backupBytes, expectedDigest, mtimeCache, true);
                }
            } catch (InterruptedException ie) {
                break;
            } catch (Throwable ignored) {
            }
        }
        if (watcher != null) {
            try {
                watcher.close();
            } catch (Throwable ignored) {
            }
        }
    }
}
