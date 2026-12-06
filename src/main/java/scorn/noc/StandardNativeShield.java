package scorn.noc;

import java.lang.ref.WeakReference;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.IntBuffer;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.lwjgl.glfw.GLFW;
import org.lwjgl.glfw.GLFWNativeWin32;
import org.lwjgl.opengl.GL11;
import org.lwjgl.opengl.GL30;
import org.lwjgl.system.JNI;
import org.lwjgl.system.Library;
import org.lwjgl.system.MemoryStack;
import org.lwjgl.system.MemoryUtil;
import org.lwjgl.system.windows.User32;
import org.lwjgl.system.windows.WinBase;
import sun.misc.Unsafe;

/**
 * Pure-Java Windows x64 defense layer for the Standard edition.
 * Uses Minecraft's built-in LWJGL Win32/OpenGL/JNI bindings and Unsafe (no external DLL):
 * 1. Compressed Klass* object-header verification and snapback recovery.
 * 2. Direct Win32 PEB environment block audit via GetEnvironmentStringsW.
 * 3. Disk PE export SSN/prologue extraction paired with a tiny read-only 4KB Direct Syscall slab
 *    (NtProtectVirtualMemory / NtQueryVirtualMemory) to audit and heal ntdll/jvm/opengl prologues.
 * 4. Render-thread OpenGL/GLFW state anti-blackout and visibility recovery.
 */
final class StandardNativeShield {
    private static final int MEM_COMMIT = 0x1000;
    private static final int MEM_RESERVE = 0x2000;
    private static final int MEM_PRIVATE = 0x20000;
    private static final int PAGE_NOACCESS = 0x01;
    private static final int PAGE_READONLY = 0x02;
    private static final int PAGE_READWRITE = 0x04;
    private static final int PAGE_WRITECOPY = 0x08;
    private static final int PAGE_EXECUTE = 0x10;
    private static final int PAGE_EXECUTE_READ = 0x20;
    private static final int PAGE_EXECUTE_READWRITE = 0x40;
    private static final int PAGE_EXECUTE_WRITECOPY = 0x80;
    private static final int PAGE_GUARD = 0x100;
    private static final long KERNEL_CURRENT_PROCESS = -1L;
    private static final long MBI_SIZE = 48L;
    private static final int PROLOGUE_LEN = 16;
    private static final int MAX_PINNED_OBJECTS = 128;

    private static final Unsafe UNSAFE = resolveUnsafe();
    private static final Object INIT_LOCK = new Object();
    private static volatile boolean initialized;
    private static final Object PROTECT_LOCK = new Object();
    private static final Object PIN_LOCK = new Object();
    private static final List<PinnedKlass> PINNED_KLASSES = new ArrayList<>();
    private static final List<PrologueBaseline> PROLOGUE_BASELINES = new CopyOnWriteArrayList<>();
    private static final List<IatSlotBaseline> IAT_SLOT_BASELINES = new CopyOnWriteArrayList<>();
    private static final List<NtStubBaseline> NT_STUB_BASELINES = new CopyOnWriteArrayList<>();
    private static final List<CachedPatchSpan> CACHED_JVM_SPANS = new CopyOnWriteArrayList<>();
    private static final Set<Long> CACHED_JVM_SPAN_ADDRS = ConcurrentHashMap.newKeySet();
    private static final Set<String> SNAPSHOTTED_EXPORTS = ConcurrentHashMap.newKeySet();
    private static final Set<String> SNAPSHOTTED_IAT_SLOTS = ConcurrentHashMap.newKeySet();

    private static final AtomicInteger PROLOGUES_HEALED = new AtomicInteger();
    private static final AtomicInteger IAT_SLOTS_HEALED = new AtomicInteger();
    private static final AtomicInteger NTDLL_HEALED = new AtomicInteger();
    private static final AtomicInteger TEXT_SPANS_HEALED = new AtomicInteger();
    private static final AtomicInteger KLASS_RESTORES = new AtomicInteger();
    private static final AtomicInteger GL_REPAIRS = new AtomicInteger();
    private static final AtomicInteger OVERLAY_HIDES = new AtomicInteger();
    private static final AtomicInteger WNDPROC_RESTORES = new AtomicInteger();
    private static volatile int directEnvVarMask;
    private static volatile int directEnvSuspectMask;

    private static volatile boolean lwjglWinReady;
    private static volatile boolean directSyscallReady;
    private static volatile long fnGetCurrentProcess;
    private static volatile long fnGetCurrentProcessId;
    private static volatile long fnGetModuleFileNameW;
    private static volatile long fnVirtualQuery;
    private static volatile long fnVirtualProtect;
    private static volatile long fnVirtualAlloc;
    private static volatile long fnFlushInstructionCache;
    private static volatile long fnGetEnvStringsW;
    private static volatile long fnFreeEnvStringsW;
    private static volatile long syscallSlabAddr;
    private static volatile long stubNtProtectVirtualMemory;
    private static volatile long stubNtQueryVirtualMemory;
    private static volatile long stubNtWriteVirtualMemory;
    private static volatile long stubNativeVoid;
    private static volatile long stubNativeZeroInt;
    private static volatile long stubNativeOneInt;
    private static volatile long stubNativeZeroFloat;
    private static volatile long hCurrentProcess;
    private static volatile int currentPid;
    private static volatile long ntdllModBase;
    private static volatile long ntdllModEnd;
    private static volatile String cachedSelfJarPath;
    private static volatile Object cachedLateAttachFn;
    private static volatile long fnGetTopWindow;
    private static volatile long fnGetWindow;
    private static volatile long fnIsWindowVisible;
    private static volatile long fnIsIconic;
    private static volatile long fnShowWindow;
    private static volatile long fnGetWindowRect;
    private static volatile long fnGetWindowThreadProcessId;
    private static volatile long fnGetWindowLongPtrW;
    private static volatile long fnSetWindowLongPtrW;
    private static volatile long fnGetClassNameW;
    private static volatile long fnSetWindowPos;
    private static volatile long fnSetLayeredWindowAttributes;
    private static volatile long fnFindWindowExW;
    private static volatile long fnShowWindowAsync;
    private static volatile long fnSetWindowRgn;
    private static volatile long fnPostMessageW;
    private static volatile long fnDefWindowProcW;
    private static volatile long fnCreateRectRgnIndirect;
    private static volatile long fnDeleteObject;
    private static volatile long fnClipCursor;
    private static volatile long fnShowCursor;
    private static volatile long lastOverlaySweepNanos;
    private static volatile long lastOverlayDetectedNanos;
    private static volatile long lastRenderPrologueHealNanos;
    private static volatile long baselineMcHwnd;
    private static volatile long baselineMcWndProc;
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

    private static final class PinnedKlass {
        final WeakReference<Object> ref;
        final long expectedKlass;
        final String label;

        PinnedKlass(Object referent, long expectedKlass, String label) {
            this.ref = new WeakReference<>(referent);
            this.expectedKlass = expectedKlass;
            this.label = label;
        }

        Object get() {
            return ref.get();
        }
    }

    private static final class PrologueBaseline {
        private final String moduleName;
        private final String exportName;
        private final long address;
        private final long modStart;
        private final long modEnd;
        private final byte[] expectedBytes;

        private PrologueBaseline(String moduleName, String exportName, long address,
                                 long modStart, long modEnd, byte[] expectedBytes) {
            this.moduleName = moduleName;
            this.exportName = exportName;
            this.address = address;
            this.modStart = modStart;
            this.modEnd = modEnd;
            this.expectedBytes = expectedBytes;
        }

        String moduleName() { return moduleName; }
        String exportName() { return exportName; }
        long address() { return address; }
        long modStart() { return modStart; }
        long modEnd() { return modEnd; }
        byte[] expectedBytes() { return expectedBytes; }
    }

    private static final class IatSlotBaseline {
        private final String key;
        private final long slotAddress;
        private final long expectedTarget;

        private IatSlotBaseline(String key, long slotAddress, long expectedTarget) {
            this.key = key;
            this.slotAddress = slotAddress;
            this.expectedTarget = expectedTarget;
        }

        String key() { return key; }
        long slotAddress() { return slotAddress; }
        long expectedTarget() { return expectedTarget; }
    }

    private static final class NtStubBaseline {
        private final String exportName;
        private final long address;
        private final int ssn;
        private final byte[] diskBytes;

        private NtStubBaseline(String exportName, long address, int ssn, byte[] diskBytes) {
            this.exportName = exportName;
            this.address = address;
            this.ssn = ssn;
            this.diskBytes = diskBytes;
        }

        String exportName() { return exportName; }
        long address() { return address; }
        int ssn() { return ssn; }
        byte[] diskBytes() { return diskBytes; }
    }

    private static final class CachedPatchSpan {
        final long addr;
        final byte[] expected;

        CachedPatchSpan(long addr, byte[] expected) {
            this.addr = addr;
            this.expected = expected;
        }
    }

    static final class PeExportInfo {
        private final long imageSize;
        private final Map<String, Integer> exportRvas;
        private final byte[] rawImage;

        PeExportInfo(long imageSize, Map<String, Integer> exportRvas, byte[] rawImage) {
            this.imageSize = imageSize;
            this.exportRvas = exportRvas;
            this.rawImage = rawImage;
        }

        long imageSize() { return imageSize; }
        Map<String, Integer> exportRvas() { return exportRvas; }
        byte[] rawImage() { return rawImage; }

        byte[] readRvaBytes(int rva, int length) {
            if (rva <= 0 || length <= 0 || rawImage == null) return null;
            int offset = rvaToFileOffset(rawImage, rva);
            if (offset < 0 || offset + length > rawImage.length) return null;
            return Arrays.copyOfRange(rawImage, offset, offset + length);
        }
    }

    private StandardNativeShield() {}

    private static Unsafe resolveUnsafe() {
        try {
            var f = Unsafe.class.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            return (Unsafe) f.get(null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static boolean isWindows64() {
        return UNSAFE != null
                && Unsafe.ADDRESS_SIZE == 8
                && System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    static void initialize() {
        System.getProperties().put("scorn.noc.standard.snapHealFn",
                (Runnable) StandardNativeShield::snapHealCachedJvmSpans);
        if (initialized || !isWindows64()) {
            return;
        }
        synchronized (INIT_LOCK) {
            if (initialized) {
                return;
            }
            try {
                initLwjglWin32Api();
                if (lwjglWinReady) {
                    auditDirectEnvironmentStrings();
                    buildDirectSyscallSlab();
                    snapshotModuleBaselines();
                    auditNativeSurfaceLocked(Boolean.parseBoolean(System.getProperty("noc.standardHealInlineHooks", "true")));
                    armSelfArchiveProtection();
                }
            } catch (Throwable failure) {
                NocturneMod.LOGGER.debug("StandardNativeShield initialized in degraded mode", failure);
            } finally {
                initialized = true;
            }
        }
    }

    private static void initLwjglWin32Api() {
        try {
            Library.initialize();
        } catch (Throwable ignored) {
            // Continue checking if lwjgl.dll is already loaded into the process.
        }
        long k32;
        try {
            k32 = WinBase.GetModuleHandle("kernel32.dll");
        } catch (Throwable ignored) {
            return;
        }
        if (k32 == 0L) return;
        fnGetCurrentProcess = WinBase.GetProcAddress(k32, "GetCurrentProcess");
        fnGetCurrentProcessId = WinBase.GetProcAddress(k32, "GetCurrentProcessId");
        fnGetModuleFileNameW = WinBase.GetProcAddress(k32, "GetModuleFileNameW");
        fnVirtualQuery = WinBase.GetProcAddress(k32, "VirtualQuery");
        fnVirtualProtect = WinBase.GetProcAddress(k32, "VirtualProtect");
        fnVirtualAlloc = WinBase.GetProcAddress(k32, "VirtualAlloc");
        fnFlushInstructionCache = WinBase.GetProcAddress(k32, "FlushInstructionCache");
        fnGetEnvStringsW = WinBase.GetProcAddress(k32, "GetEnvironmentStringsW");
        fnFreeEnvStringsW = WinBase.GetProcAddress(k32, "FreeEnvironmentStringsW");
        fnCreateFileW = WinBase.GetProcAddress(k32, "CreateFileW");
        fnSetHandleInformation = WinBase.GetProcAddress(k32, "SetHandleInformation");
        fnCreateFileMappingW = WinBase.GetProcAddress(k32, "CreateFileMappingW");
        fnMapViewOfFile = WinBase.GetProcAddress(k32, "MapViewOfFile");
        fnUnmapViewOfFile = WinBase.GetProcAddress(k32, "UnmapViewOfFile");
        fnCloseHandle = WinBase.GetProcAddress(k32, "CloseHandle");
        if (fnVirtualQuery == 0L || fnVirtualProtect == 0L || fnVirtualAlloc == 0L || fnFlushInstructionCache == 0L) {
            return;
        }
        hCurrentProcess = fnGetCurrentProcess != 0L ? JNI.invokeP(fnGetCurrentProcess) : KERNEL_CURRENT_PROCESS;
        if (hCurrentProcess == 0L) hCurrentProcess = KERNEL_CURRENT_PROCESS;
        if (fnGetCurrentProcessId != 0L) {
            currentPid = JNI.invokeI(fnGetCurrentProcessId);
        }
        lwjglWinReady = true;
    }

    static byte[] buildDirectSyscallStub(int ssn) {
        return new byte[]{
                0x4C, (byte) 0x8B, (byte) 0xD1,
                (byte) 0xB8, (byte) (ssn & 0xFF), (byte) ((ssn >>> 8) & 0xFF), 0x00, 0x00,
                0x0F, 0x05,
                (byte) 0xC3
        };
    }

    static int parseSyscallSsnFromDiskStub(byte[] bytes) {
        if (bytes == null || bytes.length < 11) return -1;
        if ((bytes[0] & 0xFF) != 0x4C || (bytes[1] & 0xFF) != 0x8B || (bytes[2] & 0xFF) != 0xD1
                || (bytes[3] & 0xFF) != 0xB8 || (bytes[6] & 0xFF) != 0x00 || (bytes[7] & 0xFF) != 0x00) {
            return -1;
        }
        int ssn = (bytes[4] & 0xFF) | ((bytes[5] & 0xFF) << 8);
        if (ssn <= 0 || ssn >= 0x2000) return -1;
        for (int i = 8; i + 2 < Math.min(bytes.length, 28); i++) {
            if ((bytes[i] & 0xFF) == 0x0F && (bytes[i + 1] & 0xFF) == 0x05 && (bytes[i + 2] & 0xFF) == 0xC3) {
                return ssn;
            }
        }
        return -1;
    }

    static PeExportInfo parsePeExports(byte[] raw) {
        if (raw == null || raw.length < 0x100) return null;
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        if ((buf.getShort(0) & 0xFFFF) != 0x5A4D) return null;
        int eLfanew = buf.getInt(0x3C);
        if (eLfanew <= 0 || eLfanew + 0x108 > raw.length) return null;
        if (buf.getInt(eLfanew) != 0x00004550) return null;
        if ((buf.getShort(eLfanew + 4) & 0xFFFF) != 0x8664) return null;
        int optOffset = eLfanew + 24;
        if ((buf.getShort(optOffset) & 0xFFFF) != 0x020B) return null;
        long sizeOfImage = Integer.toUnsignedLong(buf.getInt(optOffset + 56));
        int exportRva = buf.getInt(optOffset + 112);
        int exportSize = buf.getInt(optOffset + 116);
        Map<String, Integer> exports = new HashMap<>();
        if (exportRva > 0 && exportSize >= 40) {
            int expOff = rvaToFileOffset(raw, exportRva);
            if (expOff >= 0 && expOff + 40 <= raw.length) {
                int numNames = buf.getInt(expOff + 24);
                int funcsRva = buf.getInt(expOff + 28);
                int namesRva = buf.getInt(expOff + 32);
                int ordsRva = buf.getInt(expOff + 36);
                int funcsOff = rvaToFileOffset(raw, funcsRva);
                int namesOff = rvaToFileOffset(raw, namesRva);
                int ordsOff = rvaToFileOffset(raw, ordsRva);
                if (funcsOff >= 0 && namesOff >= 0 && ordsOff >= 0) {
                    int bounded = Math.min(numNames, 16384);
                    for (int i = 0; i < bounded; i++) {
                        if (namesOff + (i + 1) * 4 > raw.length || ordsOff + (i + 1) * 2 > raw.length) break;
                        int nameRva = buf.getInt(namesOff + i * 4);
                        int ord = buf.getShort(ordsOff + i * 2) & 0xFFFF;
                        int nameOff = rvaToFileOffset(raw, nameRva);
                        if (nameOff < 0 || funcsOff + (ord + 1) * 4 > raw.length) continue;
                        String name = readAsciiZ(raw, nameOff, 192);
                        int fnRva = buf.getInt(funcsOff + ord * 4);
                        if (!name.isEmpty() && fnRva > 0
                                && !(fnRva >= exportRva && fnRva < exportRva + exportSize)) {
                            exports.putIfAbsent(name, fnRva);
                        }
                    }
                }
            }
        }
        return new PeExportInfo(sizeOfImage, exports, raw);
    }

    private static int rvaToFileOffset(byte[] raw, int rva) {
        if (raw == null || rva < 0 || raw.length < 0x100) return -1;
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        int eLfanew = buf.getInt(0x3C);
        if (eLfanew <= 0 || eLfanew + 24 > raw.length) return -1;
        int sections = buf.getShort(eLfanew + 6) & 0xFFFF;
        int optSize = buf.getShort(eLfanew + 20) & 0xFFFF;
        int secTable = eLfanew + 24 + optSize;
        if (rva < 0x1000 && rva < raw.length) return rva;
        for (int i = 0; i < sections; i++) {
            int off = secTable + i * 40;
            if (off + 40 > raw.length) break;
            long vSize = Integer.toUnsignedLong(buf.getInt(off + 8));
            long vAddr = Integer.toUnsignedLong(buf.getInt(off + 12));
            long rawSize = Integer.toUnsignedLong(buf.getInt(off + 16));
            long rawPtr = Integer.toUnsignedLong(buf.getInt(off + 20));
            long span = Math.max(vSize, rawSize);
            long urva = Integer.toUnsignedLong(rva);
            if (urva >= vAddr && urva < vAddr + span) {
                long delta = urva - vAddr;
                if (delta < rawSize && rawPtr + delta < raw.length) {
                    return (int) (rawPtr + delta);
                }
                return -1;
            }
        }
        return -1;
    }

    private static String readAsciiZ(byte[] raw, int offset, int maxLen) {
        int end = offset;
        int limit = Math.min(raw.length, offset + maxLen);
        while (end < limit && raw[end] != 0) end++;
        return new String(raw, offset, end - offset, java.nio.charset.StandardCharsets.US_ASCII);
    }

    private static void buildDirectSyscallSlab() {
        if (!lwjglWinReady || fnVirtualAlloc == 0L || UNSAFE == null) return;
        Path ntdllDisk = resolveSystem32File("ntdll.dll");
        if (ntdllDisk == null) return;
        byte[] raw;
        try {
            raw = Files.readAllBytes(ntdllDisk);
        } catch (Throwable ignored) {
            return;
        }
        PeExportInfo ntdllInfo = parsePeExports(raw);
        if (ntdllInfo == null) return;
        long liveNtdll = WinBase.GetModuleHandle("ntdll.dll");
        if (liveNtdll == 0L) return;
        ntdllModBase = liveNtdll;
        ntdllModEnd = liveNtdll + ntdllInfo.imageSize();

        Integer protectRva = ntdllInfo.exportRvas().get("NtProtectVirtualMemory");
        Integer queryRva = ntdllInfo.exportRvas().get("NtQueryVirtualMemory");
        if (protectRva == null || queryRva == null) return;
        int protectSsn = parseSyscallSsnFromDiskStub(ntdllInfo.readRvaBytes(protectRva, 28));
        int querySsn = parseSyscallSsnFromDiskStub(ntdllInfo.readRvaBytes(queryRva, 28));
        if (protectSsn < 0 || querySsn < 0) return;

        Integer writeRva = ntdllInfo.exportRvas().get("NtWriteVirtualMemory");
        int writeSsn = writeRva == null ? -1 : parseSyscallSsnFromDiskStub(ntdllInfo.readRvaBytes(writeRva, 28));

        long slab = JNI.invokePPP(0L, 4096L, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, fnVirtualAlloc);
        if (slab == 0L) return;

        writeBytes(slab, buildDirectSyscallStub(protectSsn));
        writeBytes(slab + 16L, buildDirectSyscallStub(querySsn));
        if (writeSsn >= 0) {
            writeBytes(slab + 32L, buildDirectSyscallStub(writeSsn));
        }
        writeBytes(slab + 64L, new byte[]{(byte) 0xC3}); // ret
        writeBytes(slab + 80L, new byte[]{0x48, 0x31, (byte) 0xC0, (byte) 0xC3}); // xor rax, rax; ret
        writeBytes(slab + 96L, new byte[]{(byte) 0xB8, 0x01, 0x00, 0x00, 0x00, (byte) 0xC3}); // mov eax, 1; ret
        writeBytes(slab + 112L, new byte[]{0x0F, 0x57, (byte) 0xC0, (byte) 0xC3}); // xorps xmm0, xmm0; ret

        try (MemoryStack stack = MemoryStack.stackPush()) {
            long oldProtPtr = stack.nmalloc(4, 4);
            if (JNI.invokePPPI(slab, 4096L, PAGE_EXECUTE_READ, oldProtPtr, fnVirtualProtect) == 0) {
                return;
            }
        }
        JNI.invokePPPI(hCurrentProcess, slab, 4096L, fnFlushInstructionCache);

        // Self-test NtQueryVirtualMemory (and optional NtWriteVirtualMemory) syscall stubs against off-heap memory.
        long testBuf = MemoryUtil.nmemAlloc(64L);
        long mbiBuf = MemoryUtil.nmemAlloc(MBI_SIZE);
        long retPtr = MemoryUtil.nmemAlloc(8L);
        try {
            if (testBuf != 0L && mbiBuf != 0L && retPtr != 0L) {
                int st = JNI.invokePPPPPPI(KERNEL_CURRENT_PROCESS, testBuf, 0L, mbiBuf, MBI_SIZE, retPtr, slab + 16L);
                int state = UNSAFE.getInt(mbiBuf + 32L);
                if (st >= 0 && state == MEM_COMMIT) {
                    syscallSlabAddr = slab;
                    stubNtProtectVirtualMemory = slab;
                    stubNtQueryVirtualMemory = slab + 16L;
                    stubNativeVoid = slab + 64L;
                    stubNativeZeroInt = slab + 80L;
                    stubNativeOneInt = slab + 96L;
                    stubNativeZeroFloat = slab + 112L;
                    directSyscallReady = true;
                    if (writeSsn >= 0) {
                        long canary = 0x1122334455667788L;
                        UNSAFE.putLong(testBuf + 8L, canary);
                        UNSAFE.putLong(testBuf + 16L, 0L);
                        int wst = JNI.invokePPPPPI(
                                KERNEL_CURRENT_PROCESS, testBuf + 16L, testBuf + 8L, 8L, retPtr, slab + 32L);
                        if (wst >= 0 && UNSAFE.getLong(testBuf + 16L) == canary) {
                            stubNtWriteVirtualMemory = slab + 32L;
                        }
                    }
                }
            }
        } finally {
            if (testBuf != 0L) MemoryUtil.nmemFree(testBuf);
            if (mbiBuf != 0L) MemoryUtil.nmemFree(mbiBuf);
            if (retPtr != 0L) MemoryUtil.nmemFree(retPtr);
        }

        if (directSyscallReady) {
            NT_STUB_BASELINES.clear();
            for (String ntName : new String[]{
                    "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtSetContextThread",
                    "NtSuspendThread", "NtOpenThread", "NtTerminateThread", "NtTerminateProcess"}) {
                Integer rva = ntdllInfo.exportRvas().get(ntName);
                if (rva == null) continue;
                byte[] diskStub = ntdllInfo.readRvaBytes(rva, 24);
                int ssn = parseSyscallSsnFromDiskStub(diskStub);
                long liveFn = WinBase.GetProcAddress(liveNtdll, ntName);
                if (ssn >= 0 && diskStub != null && liveFn != 0L) {
                    NT_STUB_BASELINES.add(new NtStubBaseline(ntName, liveFn, ssn, diskStub));
                }
            }
        }
    }

    private static void snapshotModuleBaselines() {
        synchronized (INIT_LOCK) {
            snapshotExports("opengl32.dll", resolveSystem32File("opengl32.dll"),
                    "wglSwapBuffers", "wglMakeCurrent", "wglGetProcAddress", "glDrawElements",
                    "glDrawArrays", "glDrawBuffer", "glColorMask", "glColorMaski", "glViewport",
                    "glScissor", "glClear", "glClearColor", "glDisable", "glEnable",
                    "glBlendFunc", "glDepthMask", "glFlush", "glFinish");
            snapshotExports("gdi32.dll", resolveSystem32File("gdi32.dll"),
                    "SwapBuffers", "GdiSwapBuffers", "CreateRectRgnIndirect", "DeleteObject", "BitBlt");
            snapshotExports("gdi32full.dll", resolveSystem32File("gdi32full.dll"),
                    "SwapBuffers", "GdiSwapBuffers", "BitBlt");
            snapshotExports("user32.dll", resolveSystem32File("user32.dll"),
                    "ShowCursor", "ClipCursor", "SetCursor",
                    "ShowWindow", "ShowWindowAsync", "SetWindowPos", "SetWindowDisplayAffinity",
                    "SetLayeredWindowAttributes", "UpdateLayeredWindow", "SetWindowLongPtrW",
                    "GetWindowLongPtrW", "SetWindowRgn", "PostMessageW",
                    "PostQuitMessage", "DestroyWindow",
                    "GetTopWindow", "GetWindow", "FindWindowExW", "EnumWindows",
                    "IsWindowVisible", "IsIconic", "GetWindowRect", "GetWindowThreadProcessId", "GetClassNameW");
            snapshotExports("lwjgl_glfw.dll", null,
                    "glfwShowWindow", "glfwHideWindow", "glfwSwapBuffers", "glfwPollEvents",
                    "glfwSetWindowShouldClose", "glfwSetWindowOpacity",
                    "glfwSetWindowPos", "glfwSetWindowSize", "glfwIconifyWindow");
            snapshotExports("kernel32.dll", resolveSystem32File("kernel32.dll"),
                    "ExitProcess", "TerminateProcess");
            Path jvmPath = Path.of(System.getProperty("java.home", ""), "bin", "server", "jvm.dll");
            if (Files.isRegularFile(jvmPath)) {
                snapshotExports("jvm.dll", jvmPath,
                        "JNI_GetCreatedJavaVMs", "JVM_Halt", "JVM_DefineClass", "JVM_FindClassFromBootLoader");
            }
            snapshotWin32uStubs();
        }
    }

    private static void snapshotWin32uStubs() {
        if (!lwjglWinReady) return;
        String[] exports = {
                "NtUserShowWindow", "NtUserShowWindowAsync", "NtUserSetWindowPos",
                "NtUserDestroyWindow", "NtUserSetWindowRgn", "NtUserSetLayeredWindowAttributes",
                "NtUserUpdateLayeredWindow", "NtUserSetWindowLongPtr",
                "NtUserFindWindowEx", "NtUserSetWindowDisplayAffinity"
        };
        boolean anyMissing = false;
        for (String name : exports) {
            if (!SNAPSHOTTED_EXPORTS.contains("win32u.dll!" + name)) {
                anyMissing = true;
                break;
            }
        }
        if (!anyMissing) return;
        long liveWin32u = WinBase.GetModuleHandle("win32u.dll");
        if (liveWin32u == 0L) return;
        Path disk = resolveSystem32File("win32u.dll");
        if (disk == null) return;
        PeExportInfo info;
        try {
            info = parsePeExports(Files.readAllBytes(disk));
        } catch (Throwable ignored) {
            return;
        }
        if (info == null) return;
        for (String name : exports) {
            String key = "win32u.dll!" + name;
            if (SNAPSHOTTED_EXPORTS.contains(key)) continue;
            Integer rva = info.exportRvas().get(name);
            if (rva == null) continue;
            byte[] diskStub = info.readRvaBytes(rva, 24);
            int ssn = parseSyscallSsnFromDiskStub(diskStub);
            long liveFn = WinBase.GetProcAddress(liveWin32u, name);
            if (ssn >= 0 && diskStub != null && liveFn != 0L && isReadableRange(liveFn, 24L, false)) {
                NT_STUB_BASELINES.add(new NtStubBaseline(name, liveFn, ssn, diskStub));
                SNAPSHOTTED_EXPORTS.add(key);
            }
        }
    }

    static Path resolveLoadedModuleDiskPath(long modBase) {
        if (!lwjglWinReady || modBase == 0L || fnGetModuleFileNameW == 0L || UNSAFE == null) {
            return null;
        }
        try (MemoryStack stack = MemoryStack.stackPush()) {
            long bufAddr = stack.nmalloc(2, 1024);
            int len = JNI.invokePPI(modBase, bufAddr, 512, fnGetModuleFileNameW);
            if (len <= 0 || len >= 512) {
                return null;
            }
            String raw = readWideZ(bufAddr, len + 1);
            if (raw.startsWith("\\\\?\\") && raw.length() > 4) {
                raw = raw.substring(4);
            }
            if (raw.isBlank()) {
                return null;
            }
            Path resolved = Path.of(raw);
            return Files.isRegularFile(resolved) ? resolved : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void snapshotExports(String modName, Path diskPath, String... exports) {
        if (!lwjglWinReady) return;
        boolean anyMissing = false;
        for (String export : exports) {
            if (!SNAPSHOTTED_EXPORTS.contains(modName + "!" + export)) {
                anyMissing = true;
                break;
            }
        }
        if (!anyMissing) return;
        long modBase = WinBase.GetModuleHandle(modName);
        if (modBase == 0L) return;
        if (diskPath == null) {
            diskPath = resolveLoadedModuleDiskPath(modBase);
        }
        PeExportInfo diskInfo = null;
        long modSize = readLiveImageSize(modBase);
        if (modSize <= 0L && diskPath != null && Files.isRegularFile(diskPath)) {
            try {
                diskInfo = parsePeExports(Files.readAllBytes(diskPath));
                if (diskInfo != null) modSize = diskInfo.imageSize();
            } catch (Throwable ignored) {
            }
        }
        if (modSize <= 0L) return;
        long modEnd = modBase + modSize;
        for (String export : exports) {
            String key = modName + "!" + export;
            if (SNAPSHOTTED_EXPORTS.contains(key)) continue;
            long fn = WinBase.GetProcAddress(modBase, export);
            if (fn == 0L || !isReadableRange(fn, PROLOGUE_LEN, false)) continue;
            byte[] live = readBytes(fn, PROLOGUE_LEN);
            if (isCleanPrologue(live, fn, modBase, modEnd)) {
                PROLOGUE_BASELINES.add(new PrologueBaseline(modName, export, fn, modBase, modEnd, live));
                SNAPSHOTTED_EXPORTS.add(key);
                maybeRecordIatSlotBaseline(key, modName, export, live, fn, modBase, modEnd);
                continue;
            }
            CombatHooks.mark("standard.prehook_detected");
            if (diskInfo == null && diskPath != null && Files.isRegularFile(diskPath)) {
                try {
                    diskInfo = parsePeExports(Files.readAllBytes(diskPath));
                } catch (Throwable ignored) {
                }
            }
            if (diskInfo != null) {
                Integer rva = diskInfo.exportRvas().get(export);
                byte[] diskBytes = rva != null ? diskInfo.readRvaBytes(rva, PROLOGUE_LEN) : null;
                if (diskBytes != null && (isCleanPrologue(diskBytes, fn, modBase, modEnd)
                        || isDiskForwarderThunk(diskBytes, fn, modBase, modEnd))) {
                    PROLOGUE_BASELINES.add(new PrologueBaseline(modName, export, fn, modBase, modEnd, diskBytes));
                    SNAPSHOTTED_EXPORTS.add(key);
                    maybeRecordIatSlotBaseline(key, modName, export, diskBytes, fn, modBase, modEnd);
                }
            }
        }
    }

    private static long readLiveImageSize(long modBase) {
        if (!isReadableRange(modBase, 0x120L, false) || UNSAFE == null) return 0L;
        if ((UNSAFE.getShort(modBase) & 0xFFFF) != 0x5A4D) return 0L;
        int lfanew = UNSAFE.getInt(modBase + 0x3CL);
        if (lfanew <= 0 || lfanew > 0x400 || !isReadableRange(modBase + lfanew, 0x108L, false)) return 0L;
        if (UNSAFE.getInt(modBase + lfanew) != 0x00004550) return 0L;
        return Integer.toUnsignedLong(UNSAFE.getInt(modBase + lfanew + 24L + 56L));
    }

    private static Path resolveSystem32File(String filename) {
        String root = System.getenv("SystemRoot");
        if (root == null || root.isBlank()) root = "C:\\Windows";
        Path p = Path.of(root, "System32", filename);
        return Files.isRegularFile(p) ? p : null;
    }

    static void auditDirectEnvironmentStrings() {
        if (!lwjglWinReady || fnGetEnvStringsW == 0L || fnFreeEnvStringsW == 0L || UNSAFE == null) return;
        long block = JNI.invokeP(fnGetEnvStringsW);
        if (block == 0L) return;
        int varMask = 0;
        int suspectMask = 0;
        try {
            long cursor = block;
            for (int entries = 0; entries < 4096; entries++) {
                String line = readWideZ(cursor, 8192);
                if (line.isEmpty()) break;
                cursor += (long) (line.length() + 1) * 2L;
                int eq = line.indexOf('=');
                if (eq <= 0) continue;
                String key = line.substring(0, eq).toUpperCase(Locale.ROOT);
                int bit = switch (key) {
                    case "JAVA_TOOL_OPTIONS" -> 1;
                    case "JDK_JAVA_OPTIONS" -> 2;
                    case "_JAVA_OPTIONS" -> 4;
                    default -> 0;
                };
                if (bit == 0) continue;
                String val = line.substring(eq + 1).trim();
                if (val.isEmpty()) continue;
                varMask |= bit;
                String lower = val.toLowerCase(Locale.ROOT);
                if (lower.contains("-javaagent")
                        || lower.contains("-agentlib")
                        || lower.contains("-agentpath")
                        || lower.contains("-xbootclasspath")
                        || lower.contains("-xrun")
                        || lower.contains("-dnocturne.")
                        || lower.contains("-dnoc.")) {
                    suspectMask |= bit;
                }
            }
        } finally {
            JNI.invokePI(block, fnFreeEnvStringsW);
        }
        directEnvVarMask |= varMask;
        directEnvSuspectMask |= suspectMask;
        if (suspectMask != 0) {
            CombatHooks.mark("standard.direct_env_suspect");
        }
    }

    private static String readWideZ(long addr, int maxChars) {
        if (UNSAFE == null || !isReadableRange(addr, 2L, false)) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < maxChars; i++) {
            long cur = addr + (long) i * 2L;
            if ((i & 63) == 0 && !isReadableRange(cur, 2L, false)) break;
            char ch = UNSAFE.getChar(cur);
            if (ch == '\0') break;
            sb.append(ch);
        }
        return sb.toString();
    }

    static boolean clearOffHeapFlagByteIfPrivateRw(long addr) {
        initialize();
        if (!lwjglWinReady || UNSAFE == null || addr < 0x10000L
                || addr >= 0x00007FFFFFFFFFFFL) {
            return false;
        }
        try (MemoryStack stack = MemoryStack.stackPush()) {
            long mbiBuf = stack.nmalloc(8, (int) MBI_SIZE);
            boolean queried = false;
            if (directSyscallReady && stubNtQueryVirtualMemory != 0L) {
                long retPtr = stack.nmalloc(8, 8);
                queried = JNI.invokePPPPPPI(KERNEL_CURRENT_PROCESS, addr, 0L, mbiBuf, MBI_SIZE,
                        retPtr, stubNtQueryVirtualMemory) >= 0;
            } else if (fnVirtualQuery != 0L) {
                queried = JNI.invokePPPP(addr, mbiBuf, MBI_SIZE, fnVirtualQuery) >= MBI_SIZE;
            }
            if (!queried) return false;
            int state = UNSAFE.getInt(mbiBuf + 32L);
            int protect = UNSAFE.getInt(mbiBuf + 36L);
            int type = UNSAFE.getInt(mbiBuf + 40L);
            if (state != MEM_COMMIT || type != MEM_PRIVATE
                    || (protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0
                    || (protect & 0xFF) != PAGE_READWRITE) {
                return false;
            }
            long baseAddr = UNSAFE.getLong(mbiBuf);
            long regionSize = UNSAFE.getLong(mbiBuf + 24L);
            if (addr + 1L > baseAddr + regionSize) {
                return false;
            }
            if (UNSAFE.getByte(addr) == 1) {
                UNSAFE.putByte(addr, (byte) 0);
                return true;
            }
            return false;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static void auditNativeSurface(boolean allowHeal) {
        initialize();
        if (!lwjglWinReady || UNSAFE == null) return;
        snapshotModuleBaselines();
        auditNativeSurfaceLocked(allowHeal);
    }

    private static void auditNativeSurfaceLocked(boolean allowHeal) {
        if (!lwjglWinReady || UNSAFE == null) return;
        auditDirectEnvironmentStrings();
        for (NtStubBaseline entry : NT_STUB_BASELINES) {
            if (!isReadableRange(entry.address(), 24L, false)) continue;
            byte[] live = readBytes(entry.address(), 24);
            if (!Arrays.equals(live, entry.diskBytes())) {
                if (allowHeal && writeProtectedBytes(entry.address(), entry.diskBytes(), true)) {
                    NTDLL_HEALED.incrementAndGet();
                    CombatHooks.mark("standard.ntdll_healed");
                }
            }
        }
        for (PrologueBaseline base : PROLOGUE_BASELINES) {
            if (!isReadableRange(base.address(), PROLOGUE_LEN, false)) continue;
            byte[] live = readBytes(base.address(), PROLOGUE_LEN);
            if (!Arrays.equals(live, base.expectedBytes())) {
                if (allowHeal && writeProtectedBytes(base.address(), base.expectedBytes(), true)) {
                    PROLOGUES_HEALED.incrementAndGet();
                    CombatHooks.mark("standard.native_prologue_healed");
                }
            }
        }
        for (IatSlotBaseline slot : IAT_SLOT_BASELINES) {
            if (!isReadableRange(slot.slotAddress(), 8L, false)) continue;
            if (UNSAFE.getLong(slot.slotAddress()) != slot.expectedTarget()) {
                if (allowHeal && writeProtectedBytes(slot.slotAddress(), longToLeBytes(slot.expectedTarget()), true)) {
                    IAT_SLOTS_HEALED.incrementAndGet();
                    PROLOGUES_HEALED.incrementAndGet();
                    CombatHooks.mark("standard.native_iat_healed");
                }
            }
        }
    }

    static int healRenderProloguesIfTampered() {
        if (!lwjglWinReady || UNSAFE == null
                || (PROLOGUE_BASELINES.isEmpty() && IAT_SLOT_BASELINES.isEmpty() && NT_STUB_BASELINES.isEmpty())) {
            return 0;
        }
        int healed = 0;
        for (PrologueBaseline base : PROLOGUE_BASELINES) {
            long addr = base.address();
            byte[] exp = base.expectedBytes();
            if (!isReadableRange(addr, PROLOGUE_LEN, false)) {
                continue;
            }
            if (UNSAFE.getLong(addr) != leLong(exp, 0) || UNSAFE.getLong(addr + 8L) != leLong(exp, 8)) {
                if (writeProtectedBytes(addr, exp, true)) {
                    healed++;
                    PROLOGUES_HEALED.incrementAndGet();
                    lastRenderPrologueHealNanos = System.nanoTime();
                    CombatHooks.mark("standard.native_prologue_healed");
                }
            }
        }
        for (IatSlotBaseline slot : IAT_SLOT_BASELINES) {
            long slotAddr = slot.slotAddress();
            long expected = slot.expectedTarget();
            if (!isReadableRange(slotAddr, 8L, false)) {
                continue;
            }
            if (UNSAFE.getLong(slotAddr) != expected
                    && writeProtectedBytes(slotAddr, longToLeBytes(expected), true)) {
                healed++;
                IAT_SLOTS_HEALED.incrementAndGet();
                PROLOGUES_HEALED.incrementAndGet();
                lastRenderPrologueHealNanos = System.nanoTime();
                CombatHooks.mark("standard.native_iat_healed");
            }
        }
        for (NtStubBaseline entry : NT_STUB_BASELINES) {
            long addr = entry.address();
            byte[] disk = entry.diskBytes();
            if (!isReadableRange(addr, 24L, false)) continue;
            if (UNSAFE.getLong(addr) != leLong(disk, 0)
                    || UNSAFE.getLong(addr + 8L) != leLong(disk, 8)
                    || UNSAFE.getLong(addr + 16L) != leLong(disk, 16)) {
                if (writeProtectedBytes(addr, disk, true)) {
                    healed++;
                    NTDLL_HEALED.incrementAndGet();
                    lastRenderPrologueHealNanos = System.nanoTime();
                    CombatHooks.mark("standard.ntdll_healed");
                }
            }
        }
        return healed;
    }

    private static byte[] longToLeBytes(long val) {
        byte[] out = new byte[8];
        for (int b = 0; b < 8; b++) {
            out[b] = (byte) ((val >>> (b * 8)) & 0xFFL);
        }
        return out;
    }

    private static boolean isAddressInTrustedSystemModule(long addr) {
        if (addr == 0L || !lwjglWinReady) return false;
        for (String mod : new String[]{
                "win32u.dll", "gdi32full.dll", "ntdll.dll", "kernelbase.dll",
                "kernel32.dll", "user32.dll", "gdi32.dll", "opengl32.dll"}) {
            if (isAddressInCleanModule(addr, mod)) {
                return true;
            }
        }
        return false;
    }

    private static long resolveKnownForwardTarget(String modName, String exportName) {
        if (!lwjglWinReady || modName == null || exportName == null) return 0L;
        if ("gdi32.dll".equals(modName)
                && ("SwapBuffers".equals(exportName) || "GdiSwapBuffers".equals(exportName))) {
            long gdiFull = WinBase.GetModuleHandle("gdi32full.dll");
            return gdiFull == 0L ? 0L : WinBase.GetProcAddress(gdiFull, exportName);
        }
        if ("user32.dll".equals(modName)) {
            String ntName = switch (exportName) {
                case "ShowWindow" -> "NtUserShowWindow";
                case "ShowWindowAsync" -> "NtUserShowWindowAsync";
                case "SetWindowPos" -> "NtUserSetWindowPos";
                case "DestroyWindow" -> "NtUserDestroyWindow";
                case "SetLayeredWindowAttributes" -> "NtUserSetLayeredWindowAttributes";
                case "SetWindowDisplayAffinity" -> "NtUserSetWindowDisplayAffinity";
                default -> null;
            };
            if (ntName != null) {
                long w32u = WinBase.GetModuleHandle("win32u.dll");
                return w32u == 0L ? 0L : WinBase.GetProcAddress(w32u, ntName);
            }
        }
        return 0L;
    }

    private static boolean isDiskForwarderThunk(byte[] diskBytes, long fn, long modStart, long modEnd) {
        if (diskBytes == null || diskBytes.length < 6) return false;
        if ((diskBytes[0] & 0xFF) != 0xFF || (diskBytes[1] & 0xFF) != 0x25) return false;
        long slot = fn + 6L + leInt(diskBytes, 2);
        return slot >= modStart && slot < modEnd && isReadableRange(slot, 8L, false);
    }

    private static void maybeRecordIatSlotBaseline(
            String key, String modName, String export, byte[] cleanBytes, long fn, long modBase, long modEnd) {
        if (cleanBytes == null || cleanBytes.length < 6 || UNSAFE == null) return;
        if ((cleanBytes[0] & 0xFF) != 0xFF || (cleanBytes[1] & 0xFF) != 0x25) return;
        long slot = fn + 6L + leInt(cleanBytes, 2);
        if (slot < modBase || slot >= modEnd || !isReadableRange(slot, 8L, false)) return;
        long dst = UNSAFE.getLong(slot);
        if (!(dst >= modBase && dst < modEnd) && !isAddressInTrustedSystemModule(dst)) {
            dst = resolveKnownForwardTarget(modName, export);
        }
        if (dst != 0L && ((dst >= modBase && dst < modEnd) || isAddressInTrustedSystemModule(dst))
                && SNAPSHOTTED_IAT_SLOTS.add(key)) {
            IAT_SLOT_BASELINES.add(new IatSlotBaseline(key, slot, dst));
        }
    }

    private static boolean writeProtectedBytes(long targetAddr, byte[] data) {
        return writeProtectedBytes(targetAddr, data, false);
    }

    private static boolean writeViaNtWriteVirtualMemory(long targetAddr, byte[] data, MemoryStack stack) {
        if (!directSyscallReady || stubNtWriteVirtualMemory == 0L || data == null || data.length == 0) {
            return false;
        }
        long srcBuf = stack.nmalloc(8, data.length);
        writeBytes(srcBuf, data);
        long writtenPtr = stack.nmalloc(8, 8);
        UNSAFE.putLong(writtenPtr, 0L);
        int st = JNI.invokePPPPPI(
                KERNEL_CURRENT_PROCESS, targetAddr, srcBuf, (long) data.length, writtenPtr, stubNtWriteVirtualMemory);
        return st >= 0;
    }

    private static boolean writeProtectedBytes(long targetAddr, byte[] data, boolean keepWritable) {
        if (targetAddr == 0L || data == null || data.length == 0 || UNSAFE == null) return false;
        if (isExecutableWritableRange(targetAddr, data.length)) {
            writeBytes(targetAddr, data);
            JNI.invokePPPI(hCurrentProcess, targetAddr, (long) data.length, fnFlushInstructionCache);
            return true;
        }
        synchronized (PROTECT_LOCK) {
            try (MemoryStack stack = MemoryStack.stackPush()) {
                long basePtr = stack.nmalloc(8, 8);
                long sizePtr = stack.nmalloc(8, 8);
                long oldProtPtr = stack.nmalloc(4, 4);
                if (directSyscallReady && stubNtProtectVirtualMemory != 0L) {
                    UNSAFE.putLong(basePtr, targetAddr);
                    UNSAFE.putLong(sizePtr, data.length);
                    int st = JNI.invokePPPPI(KERNEL_CURRENT_PROCESS, basePtr, sizePtr, PAGE_EXECUTE_READWRITE,
                            oldProtPtr, stubNtProtectVirtualMemory);
                    if (st < 0) return false;
                    boolean wrote = false;
                    if (stubNtWriteVirtualMemory != 0L) {
                        wrote = writeViaNtWriteVirtualMemory(targetAddr, data, stack);
                        if (!wrote) {
                            UNSAFE.putLong(basePtr, targetAddr);
                            UNSAFE.putLong(sizePtr, data.length);
                            int retryProt = JNI.invokePPPPI(KERNEL_CURRENT_PROCESS, basePtr, sizePtr,
                                    PAGE_EXECUTE_READWRITE, stack.nmalloc(4, 4), stubNtProtectVirtualMemory);
                            if (retryProt >= 0) {
                                wrote = writeViaNtWriteVirtualMemory(targetAddr, data, stack);
                            }
                        }
                    }
                    if (!wrote) {
                        if (stubNtWriteVirtualMemory != 0L && !isExecutableWritableRange(targetAddr, data.length)) {
                            return false;
                        }
                        writeBytes(targetAddr, data);
                    }
                    JNI.invokePPPI(hCurrentProcess, targetAddr, (long) data.length, fnFlushInstructionCache);
                    if (!keepWritable) {
                        UNSAFE.putLong(basePtr, targetAddr);
                        UNSAFE.putLong(sizePtr, data.length);
                        int oldProt = UNSAFE.getInt(oldProtPtr);
                        JNI.invokePPPPI(KERNEL_CURRENT_PROCESS, basePtr, sizePtr, oldProt, oldProtPtr,
                                stubNtProtectVirtualMemory);
                    }
                    return true;
                }
                if (JNI.invokePPPI(targetAddr, (long) data.length, PAGE_EXECUTE_READWRITE, oldProtPtr, fnVirtualProtect) != 0) {
                    writeBytes(targetAddr, data);
                    JNI.invokePPPI(hCurrentProcess, targetAddr, (long) data.length, fnFlushInstructionCache);
                    if (!keepWritable) {
                        int oldProt = UNSAFE.getInt(oldProtPtr);
                        JNI.invokePPPI(targetAddr, (long) data.length, oldProt, oldProtPtr, fnVirtualProtect);
                    }
                    return true;
                }
            } catch (Throwable ignored) {
            }
            return false;
        }
    }

    static boolean isCleanPrologue(byte[] live, long addr, long modStart, long modEnd) {
        if (live == null || live.length < 14) return false;
        int b0 = live[0] & 0xFF;
        int b1 = live[1] & 0xFF;
        if (b0 == 0xCC || b0 == 0xC3 || b0 == 0xC2) return false;
        if ((b0 == 0x31 || b0 == 0x33) && b1 == 0xC0 && (live[2] & 0xFF) == 0xC3) return false;
        if (b0 == 0x48 && (b1 == 0x31 || b1 == 0x33) && (live[2] & 0xFF) == 0xC0 && (live[3] & 0xFF) == 0xC3) {
            return false;
        }
        if (b0 == 0xB8 && (live[5] & 0xFF) == 0xC3) return false;
        if (b0 == 0xEB) {
            int rel8 = live[1];
            long dst = addr + 2L + rel8;
            if (rel8 < 0 || dst < modStart || dst >= modEnd) return false;
        }
        if (b0 == 0xE9 || b0 == 0xE8) {
            int rel = leInt(live, 1);
            long dst = addr + 5L + rel;
            return dst >= modStart && dst < modEnd;
        }
        if (((b0 == 0x48 && (b1 == 0xB8 || b1 == 0xBA) && (live[10] & 0xFF) == 0xFF
                        && ((live[11] & 0xFF) == 0xE0 || (live[11] & 0xFF) == 0xE2))
                || (b0 == 0x48 && (b1 == 0xB8 || b1 == 0xBA)
                        && ((live[10] & 0xFF) == 0x50 || (live[10] & 0xFF) == 0x52) && (live[11] & 0xFF) == 0xC3)
                || (b0 == 0x49 && (b1 == 0xBA || b1 == 0xBB) && (live[10] & 0xFF) == 0x41
                        && (live[11] & 0xFF) == 0xFF && ((live[12] & 0xFF) == 0xE2 || (live[12] & 0xFF) == 0xE3)))) {
            long dst = leLong(live, 2);
            return dst >= modStart && dst < modEnd;
        }
        if (b0 == 0x68 && (live[5] & 0xFF) == 0xC7 && (live[6] & 0xFF) == 0x44
                && (live[7] & 0xFF) == 0x24 && (live[8] & 0xFF) == 0x04 && (live[13] & 0xFF) == 0xC3) {
            long dst = (leInt(live, 1) & 0xFFFFFFFFL) | ((leInt(live, 9) & 0xFFFFFFFFL) << 32);
            return dst >= modStart && dst < modEnd;
        }
        if (b0 == 0xFF && b1 == 0x25) {
            int rel = leInt(live, 2);
            long slot = addr + 6L + rel;
            if (isReadableRange(slot, 8L, false) && UNSAFE != null) {
                long dst = UNSAFE.getLong(slot);
                if (dst >= modStart && dst < modEnd) {
                    return true;
                }
                return slot >= modStart && slot < modEnd && isAddressInTrustedSystemModule(dst);
            }
            return false;
        }
        return true;
    }

    private static boolean queryMemoryRange(long addr, long size, boolean requireWrite, boolean requireExecWriteOnly) {
        if (!lwjglWinReady || UNSAFE == null || addr < 0x10000L || size <= 0L) return false;
        try (MemoryStack stack = MemoryStack.stackPush()) {
            long mbiBuf = stack.nmalloc(8, (int) MBI_SIZE);
            boolean queried = false;
            if (directSyscallReady && stubNtQueryVirtualMemory != 0L) {
                long retPtr = stack.nmalloc(8, 8);
                queried = JNI.invokePPPPPPI(KERNEL_CURRENT_PROCESS, addr, 0L, mbiBuf, MBI_SIZE,
                        retPtr, stubNtQueryVirtualMemory) >= 0;
            } else if (fnVirtualQuery != 0L) {
                queried = JNI.invokePPPP(addr, mbiBuf, MBI_SIZE, fnVirtualQuery) >= MBI_SIZE;
            }
            if (!queried) return false;
            int state = UNSAFE.getInt(mbiBuf + 32L);
            int protect = UNSAFE.getInt(mbiBuf + 36L);
            if (state != MEM_COMMIT || (protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
            int baseProt = protect & 0xFF;
            boolean ok;
            if (requireExecWriteOnly) {
                ok = baseProt == PAGE_EXECUTE_READWRITE;
            } else if (requireWrite) {
                ok = baseProt == PAGE_READWRITE || baseProt == PAGE_WRITECOPY
                        || baseProt == PAGE_EXECUTE_READWRITE || baseProt == PAGE_EXECUTE_WRITECOPY;
            } else {
                ok = baseProt == PAGE_READONLY || baseProt == PAGE_READWRITE || baseProt == PAGE_WRITECOPY
                        || baseProt == PAGE_EXECUTE_READ || baseProt == PAGE_EXECUTE_READWRITE
                        || baseProt == PAGE_EXECUTE_WRITECOPY;
            }
            if (!ok) return false;
            long baseAddr = UNSAFE.getLong(mbiBuf);
            long regionSize = UNSAFE.getLong(mbiBuf + 24L);
            return addr + size <= baseAddr + regionSize;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isExecutableWritableRange(long addr, long size) {
        return queryMemoryRange(addr, size, true, true);
    }

    private static boolean isReadableRange(long addr, long size, boolean requireWrite) {
        return queryMemoryRange(addr, size, requireWrite, false);
    }

    private static byte[] readBytes(long addr, int len) {
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = UNSAFE.getByte(addr + i);
        }
        return out;
    }

    private static void writeBytes(long addr, byte[] data) {
        int len = data.length;
        if (len == 1) {
            UNSAFE.putByte(addr, data[0]);
            return;
        }
        if (len == 4) {
            UNSAFE.putInt(addr, leInt(data, 0));
            return;
        }
        if (len == 8) {
            UNSAFE.putLong(addr, leLong(data, 0));
            return;
        }
        if (len >= 2 && len < 4
                && ((addr & 0xFFFL) + 4L <= 4096L || isReadableRange(addr, 4L, false))) {
            long cur = UNSAFE.getInt(addr) & 0xFFFFFFFFL;
            long mask = (1L << (len * 8)) - 1L;
            long patch = 0L;
            for (int b = 0; b < len; b++) {
                patch |= ((long) (data[b] & 0xFF)) << (b * 8);
            }
            UNSAFE.putInt(addr, (int) ((cur & ~mask) | patch));
            return;
        }
        if (len >= 5 && len < 8
                && ((addr & 0xFFFL) + 8L <= 4096L || isReadableRange(addr, 8L, false))) {
            long cur = UNSAFE.getLong(addr);
            long mask = (1L << (len * 8)) - 1L;
            long patch = 0L;
            for (int b = 0; b < len; b++) {
                patch |= ((long) (data[b] & 0xFF)) << (b * 8);
            }
            UNSAFE.putLong(addr, (cur & ~mask) | patch);
            return;
        }
        int i = 0;
        while (i + 8 <= len) {
            UNSAFE.putLong(addr + i, leLong(data, i));
            i += 8;
        }
        while (i + 4 <= len) {
            UNSAFE.putInt(addr + i, leInt(data, i));
            i += 4;
        }
        while (i < len) {
            UNSAFE.putByte(addr + i, data[i]);
            i++;
        }
    }

    private static int leInt(byte[] b, int off) {
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    private static long leLong(byte[] b, int off) {
        return (leInt(b, off) & 0xFFFFFFFFL) | ((leInt(b, off + 4) & 0xFFFFFFFFL) << 32);
    }

    private static boolean isCoreSingletonLabel(String label) {
        return "minecraft".equals(label)
                || "level_renderer".equals(label)
                || "game_renderer".equals(label)
                || "entity_render_dispatcher".equals(label)
                || "gui".equals(label)
                || "main_render_target".equals(label)
                || "render_buffers".equals(label)
                || "mouse_handler".equals(label)
                || "keyboard_handler".equals(label)
                || "window".equals(label)
                || "minecraft_server".equals(label)
                || "server_level".equals(label)
                || "server_entity_manager".equals(label)
                || "server_entity_lookup".equals(label)
                || "server_entity_tick_list".equals(label)
                || "server_chunk_map".equals(label);
    }

    private static boolean isTransientLabel(String label) {
        return "client_player".equals(label) || "client_level".equals(label);
    }

    private static void addPinnedLocked(Object obj, long klass, String label) {
        String resolved = label == null ? "obj" : label;
        if (isTransientLabel(resolved)) {
            PINNED_KLASSES.removeIf(entry -> resolved.equals(entry.label));
        }
        if (PINNED_KLASSES.size() >= MAX_PINNED_OBJECTS) {
            int evictIdx = -1;
            for (int i = 0; i < PINNED_KLASSES.size(); i++) {
                if (!isCoreSingletonLabel(PINNED_KLASSES.get(i).label)) {
                    evictIdx = i;
                    break;
                }
            }
            PINNED_KLASSES.remove(evictIdx >= 0 ? evictIdx : 0);
        }
        PINNED_KLASSES.add(new PinnedKlass(obj, klass, resolved));
    }

    static void pinObjectKlass(Object obj, String label) {
        if (obj == null) return;
        long klass = StealthEscalation.readOopKlass(obj);
        if (klass == 0L) return;
        synchronized (PIN_LOCK) {
            prunePinnedLocked();
            for (PinnedKlass entry : PINNED_KLASSES) {
                if (entry.get() == obj) {
                    return;
                }
            }
            addPinnedLocked(obj, klass, label);
        }
    }

    static boolean verifyObjectKlass(Object obj, String label) {
        if (obj == null) return true;
        long current = StealthEscalation.readOopKlass(obj);
        if (current == 0L) return true;
        long expected = 0L;
        synchronized (PIN_LOCK) {
            prunePinnedLocked();
            for (PinnedKlass entry : PINNED_KLASSES) {
                if (entry.get() == obj) {
                    expected = entry.expectedKlass;
                    break;
                }
            }
            if (expected == 0L) {
                addPinnedLocked(obj, current, label);
                return true;
            }
        }
        if (current != expected && StealthEscalation.writeOopKlass(obj, expected)) {
            KLASS_RESTORES.incrementAndGet();
            CombatHooks.mark("standard.klass_restored");
            StealthEscalation.onHolderAttacked("standard.klass_" + (label == null ? "obj" : label), 0.0D);
            return false;
        }
        return current == expected;
    }

    private static void prunePinnedLocked() {
        PINNED_KLASSES.removeIf(entry -> entry.get() == null);
    }

    private static void initUser32Api() {
        if (!lwjglWinReady || fnShowWindow != 0L) {
            return;
        }
        try {
            long u32 = WinBase.GetModuleHandle("user32.dll");
            if (u32 == 0L) {
                return;
            }
            fnGetTopWindow = WinBase.GetProcAddress(u32, "GetTopWindow");
            fnGetWindow = WinBase.GetProcAddress(u32, "GetWindow");
            fnIsWindowVisible = WinBase.GetProcAddress(u32, "IsWindowVisible");
            fnIsIconic = WinBase.GetProcAddress(u32, "IsIconic");
            fnShowWindow = WinBase.GetProcAddress(u32, "ShowWindow");
            fnGetWindowRect = WinBase.GetProcAddress(u32, "GetWindowRect");
            fnGetWindowThreadProcessId = WinBase.GetProcAddress(u32, "GetWindowThreadProcessId");
            fnGetWindowLongPtrW = WinBase.GetProcAddress(u32, "GetWindowLongPtrW");
            fnSetWindowLongPtrW = WinBase.GetProcAddress(u32, "SetWindowLongPtrW");
            fnGetClassNameW = WinBase.GetProcAddress(u32, "GetClassNameW");
            fnSetWindowPos = WinBase.GetProcAddress(u32, "SetWindowPos");
            fnSetLayeredWindowAttributes = WinBase.GetProcAddress(u32, "SetLayeredWindowAttributes");
            fnFindWindowExW = WinBase.GetProcAddress(u32, "FindWindowExW");
            fnShowWindowAsync = WinBase.GetProcAddress(u32, "ShowWindowAsync");
            fnSetWindowRgn = WinBase.GetProcAddress(u32, "SetWindowRgn");
            fnPostMessageW = WinBase.GetProcAddress(u32, "PostMessageW");
            fnDefWindowProcW = WinBase.GetProcAddress(u32, "DefWindowProcW");
            fnClipCursor = WinBase.GetProcAddress(u32, "ClipCursor");
            fnShowCursor = WinBase.GetProcAddress(u32, "ShowCursor");
            long g32 = WinBase.GetModuleHandle("gdi32.dll");
            if (g32 != 0L) {
                fnCreateRectRgnIndirect = WinBase.GetProcAddress(g32, "CreateRectRgnIndirect");
                fnDeleteObject = WinBase.GetProcAddress(g32, "DeleteObject");
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean isAddressInCleanModule(long addr, String modName) {
        if (addr == 0L || modName == null) {
            return false;
        }
        long base = WinBase.GetModuleHandle(modName);
        if (base == 0L) {
            return false;
        }
        long size = readLiveImageSize(base);
        return size > 0L && Long.compareUnsigned(addr - base, size) < 0;
    }

    private static void guardMainWindowWndProc(long mcHwnd) {
        if (mcHwnd == 0L || fnGetWindowLongPtrW == 0L || fnSetWindowLongPtrW == 0L) {
            return;
        }
        long currentProc = User32.nGetWindowLongPtr(mcHwnd, -4, fnGetWindowLongPtrW);
        if (currentProc == 0L) {
            return;
        }
        if (baselineMcHwnd != mcHwnd || baselineMcWndProc == 0L) {
            if (isAddressInCleanModule(currentProc, "lwjgl_glfw.dll")
                    || isAddressInCleanModule(currentProc, "user32.dll")
                    || isAddressInCleanModule(currentProc, "ntdll.dll")) {
                baselineMcHwnd = mcHwnd;
                baselineMcWndProc = currentProc;
            }
            return;
        }
        if (currentProc != baselineMcWndProc) {
            User32.nSetWindowLongPtr(mcHwnd, -4, baselineMcWndProc, fnSetWindowLongPtrW);
            WNDPROC_RESTORES.incrementAndGet();
            GL_REPAIRS.incrementAndGet();
            CombatHooks.mark("standard.win32_wndproc_restored");
        }
    }

    private static boolean isSystemHelperWindowClass(String clsName) {
        if (clsName == null || clsName.isEmpty()) {
            return false;
        }
        return "IME".equals(clsName)
                || "MSCTFIME UI".equals(clsName)
                || "ConsoleWindowClass".equals(clsName)
                || "tooltips_class32".equals(clsName)
                || "SysShadow".equals(clsName)
                || "GDI+ Hook Window Class".equals(clsName)
                || "CicMarshalWndClass".equals(clsName)
                || "MS_WebcheckMonitor".equals(clsName)
                || "WorkerW".equals(clsName)
                || "#32768".equals(clsName)
                || "#32770".equals(clsName);
    }

    static int sweepRogueProcessWindows(long glfwWindow, boolean force) {
        if (glfwWindow == 0L || !lwjglWinReady || UNSAFE == null) {
            return 0;
        }
        long now = System.nanoTime();
        long cadenceNanos = ((lastOverlayDetectedNanos != 0L && now - lastOverlayDetectedNanos < 5_000_000_000L)
                || (lastRenderPrologueHealNanos != 0L && now - lastRenderPrologueHealNanos < 5_000_000_000L))
                ? 16_000_000L : 100_000_000L;
        if (!force && lastOverlaySweepNanos != 0L && now - lastOverlaySweepNanos < cadenceNanos) {
            return 0;
        }
        lastOverlaySweepNanos = now;
        initUser32Api();
        if (currentPid == 0 || fnGetTopWindow == 0L || fnGetWindow == 0L
                || fnIsWindowVisible == 0L || fnShowWindow == 0L
                || fnGetWindowRect == 0L || fnGetWindowThreadProcessId == 0L) {
            return 0;
        }
        long mcHwnd;
        try {
            mcHwnd = GLFWNativeWin32.glfwGetWin32Window(glfwWindow);
        } catch (Throwable ignored) {
            return 0;
        }
        if (mcHwnd == 0L) {
            return 0;
        }
        guardMainWindowWndProc(mcHwnd);
        int actions = 0;
        if (JNI.invokePI(mcHwnd, fnIsWindowVisible) == 0
                && (fnIsIconic == 0L || JNI.invokePI(mcHwnd, fnIsIconic) == 0)) {
            JNI.invokePI(mcHwnd, 5, fnShowWindow); // SW_SHOW
            GL_REPAIRS.incrementAndGet();
            CombatHooks.mark("standard.win32_mc_shown");
            actions++;
        }
        try (MemoryStack stack = MemoryStack.stackPush()) {
            long mcRectBuf = stack.nmalloc(4, 16);
            if (JNI.invokePPI(mcHwnd, mcRectBuf, fnGetWindowRect) == 0) {
                return actions;
            }
            int mcL = UNSAFE.getInt(mcRectBuf);
            int mcT = UNSAFE.getInt(mcRectBuf + 4L);
            int mcR = UNSAFE.getInt(mcRectBuf + 8L);
            int mcB = UNSAFE.getInt(mcRectBuf + 12L);
            int mcW = mcR - mcL;
            int mcH = mcB - mcT;
            if (mcW <= 32 || mcH <= 32) {
                return actions;
            }
            long mcArea = (long) mcW * (long) mcH;
            long pidBuf = stack.nmalloc(4, 4);
            long curRectBuf = stack.nmalloc(4, 16);
            long zeroRectBuf = stack.nmalloc(4, 16);
            long clsBuf = fnGetClassNameW != 0L ? stack.nmalloc(2, 256) : 0L;

            java.util.Set<Long> seen = new java.util.HashSet<>(256);
            java.util.Set<Long> childSet = new java.util.HashSet<>(32);
            java.util.List<Long> candidates = new java.util.ArrayList<>(128);

            long cur = JNI.invokePP(0L, fnGetTopWindow);
            for (int iter = 0; cur != 0L && iter < 2048; iter++, cur = JNI.invokePP(cur, 2, fnGetWindow)) {
                if (seen.add(cur)) {
                    candidates.add(cur);
                }
            }
            if (fnFindWindowExW != 0L) {
                long after = 0L;
                for (int iter = 0; iter < 2048; iter++) {
                    long next = JNI.invokePPPPP(0L, after, 0L, 0L, fnFindWindowExW);
                    if (next == 0L || next == after) {
                        break;
                    }
                    if (seen.add(next)) {
                        candidates.add(next);
                    }
                    after = next;
                }
                long childAfter = 0L;
                for (int iter = 0; iter < 256; iter++) {
                    long nextChild = JNI.invokePPPPP(mcHwnd, childAfter, 0L, 0L, fnFindWindowExW);
                    if (nextChild == 0L || nextChild == childAfter || !childSet.add(nextChild)) {
                        break;
                    }
                    if (seen.add(nextChild)) {
                        candidates.add(nextChild);
                    }
                    childAfter = nextChild;
                }
            }

            for (long candidate : candidates) {
                if (candidate == mcHwnd || JNI.invokePI(candidate, fnIsWindowVisible) == 0) {
                    continue;
                }
                UNSAFE.putInt(pidBuf, 0);
                JNI.invokePPI(candidate, pidBuf, fnGetWindowThreadProcessId);
                if (UNSAFE.getInt(pidBuf) != currentPid) {
                    continue;
                }
                if (clsBuf != 0L) {
                    int clsLen = JNI.invokePPI(candidate, clsBuf, 128, fnGetClassNameW);
                    if (clsLen > 0) {
                        String clsName = readWideZ(clsBuf, Math.min(clsLen + 1, 128));
                        if (isSystemHelperWindowClass(clsName)) {
                            continue;
                        }
                    }
                }
                boolean isChild = childSet.contains(candidate);
                long interArea = 0L;
                if (JNI.invokePPI(candidate, curRectBuf, fnGetWindowRect) != 0) {
                    int cL = UNSAFE.getInt(curRectBuf);
                    int cT = UNSAFE.getInt(curRectBuf + 4L);
                    int cR = UNSAFE.getInt(curRectBuf + 8L);
                    int cB = UNSAFE.getInt(curRectBuf + 12L);
                    long ix = Math.max(0L, (long) Math.min(mcR, cR) - (long) Math.max(mcL, cL));
                    long iy = Math.max(0L, (long) Math.min(mcB, cB) - (long) Math.max(mcT, cT));
                    interArea = ix * iy;
                }
                if (!isChild && interArea <= 0L) {
                    continue;
                }
                long exStyle = fnGetWindowLongPtrW != 0L ? User32.nGetWindowLongPtr(candidate, -20, fnGetWindowLongPtrW) : 0L;
                boolean suspiciousStyle = (exStyle & 0x082800A8L) != 0L;
                if (isChild || suspiciousStyle || interArea * 4L >= mcArea) {
                    if (fnSetWindowLongPtrW != 0L && fnDefWindowProcW != 0L) {
                        User32.nSetWindowLongPtr(candidate, -4, fnDefWindowProcW, fnSetWindowLongPtrW);
                    }
                    if (fnCreateRectRgnIndirect != 0L && fnSetWindowRgn != 0L) {
                        UNSAFE.putLong(zeroRectBuf, 0L);
                        UNSAFE.putLong(zeroRectBuf + 8L, 0L);
                        long emptyRgn = JNI.invokePP(zeroRectBuf, fnCreateRectRgnIndirect);
                        if (emptyRgn != 0L) {
                            int rgnRc = JNI.invokePPI(candidate, emptyRgn, 1, fnSetWindowRgn);
                            if (rgnRc == 0 && fnDeleteObject != 0L) {
                                JNI.invokePI(emptyRgn, fnDeleteObject);
                            }
                        }
                    }
                    if (fnShowWindowAsync != 0L) {
                        JNI.invokePI(candidate, 0, fnShowWindowAsync);
                    } else {
                        JNI.invokePI(candidate, 0, fnShowWindow);
                    }
                    if (fnSetWindowPos != 0L) {
                        User32.nSetWindowPos(candidate, 0L, -32000, -32000, 0, 0, 0x4094, fnSetWindowPos);
                    }
                    if (fnSetLayeredWindowAttributes != 0L && (exStyle & 0x00080000L) != 0L) {
                        User32.nSetLayeredWindowAttributes(candidate, 0, (byte) 0, 2, fnSetLayeredWindowAttributes);
                    }
                    if (fnPostMessageW != 0L) {
                        User32.nPostMessage(candidate, 0x0010, 0L, 0L, fnPostMessageW);
                    }
                    lastOverlayDetectedNanos = now;
                    OVERLAY_HIDES.incrementAndGet();
                    GL_REPAIRS.incrementAndGet();
                    CombatHooks.mark("standard.rogue_overlay_hidden");
                    actions++;
                }
            }
        } catch (Throwable ignored) {
        }
        return actions;
    }

    static void guardRenderState(long glfwWindow) {
        if (!initialized) {
            initialize();
        }
        int healed = lwjglWinReady ? healRenderProloguesIfTampered() : 0;
        int fbWidth = 0;
        int fbHeight = 0;
        if (glfwWindow != 0L) {
            try {
                if (GLFW.glfwGetWindowAttrib(glfwWindow, GLFW.GLFW_ICONIFIED) == GLFW.GLFW_FALSE
                        && GLFW.glfwGetWindowAttrib(glfwWindow, GLFW.GLFW_VISIBLE) == GLFW.GLFW_FALSE) {
                    GLFW.glfwShowWindow(glfwWindow);
                    GL_REPAIRS.incrementAndGet();
                    CombatHooks.mark("standard.window_restored");
                }
                if (GLFW.glfwGetWindowOpacity(glfwWindow) < 0.08F) {
                    GLFW.glfwSetWindowOpacity(glfwWindow, 1.0F);
                    GL_REPAIRS.incrementAndGet();
                    CombatHooks.mark("standard.window_opacity_restored");
                }
                sweepRogueProcessWindows(glfwWindow, healed > 0);
                try (MemoryStack sizeStack = MemoryStack.stackPush()) {
                    IntBuffer wBuf = sizeStack.mallocInt(1);
                    IntBuffer hBuf = sizeStack.mallocInt(1);
                    GLFW.glfwGetFramebufferSize(glfwWindow, wBuf, hBuf);
                    fbWidth = wBuf.get(0);
                    fbHeight = hBuf.get(0);
                }
            } catch (Throwable ignored) {
            }
        }
        try {
            if (GLFW.glfwGetCurrentContext() == 0L) return;
        } catch (Throwable ignored) {
            return;
        }
        try (MemoryStack stack = MemoryStack.stackPush()) {
            var mask = stack.malloc(4);
            GL11.glGetBooleanv(GL11.GL_COLOR_WRITEMASK, mask);
            if (mask.get(0) == 0 && mask.get(1) == 0 && mask.get(2) == 0) {
                try {
                    com.mojang.blaze3d.platform.GlStateManager._colorMask(true, true, true, true);
                } catch (Throwable ignored) {
                }
                GL11.glColorMask(true, true, true, true);
                GL_REPAIRS.incrementAndGet();
                CombatHooks.mark("standard.gl_colormask_restored");
            }
            if (GL11.glIsEnabled(GL11.GL_SCISSOR_TEST)) {
                IntBuffer box = stack.mallocInt(4);
                GL11.glGetIntegerv(GL11.GL_SCISSOR_BOX, box);
                if (box.get(2) <= 0 || box.get(3) <= 0) {
                    try {
                        com.mojang.blaze3d.platform.GlStateManager._disableScissorTest();
                    } catch (Throwable ignored) {
                    }
                    GL11.glDisable(GL11.GL_SCISSOR_TEST);
                    GL_REPAIRS.incrementAndGet();
                    CombatHooks.mark("standard.gl_scissor_cleared");
                }
            }
            int drawFbo = GL11.glGetInteger(GL30.GL_DRAW_FRAMEBUFFER_BINDING);
            if (drawFbo < 0) {
                GL30.glBindFramebuffer(GL30.GL_DRAW_FRAMEBUFFER, 0);
                drawFbo = 0;
                GL_REPAIRS.incrementAndGet();
            }
            if (drawFbo == 0 && fbWidth > 32 && fbHeight > 32) {
                IntBuffer vp = stack.mallocInt(4);
                GL11.glGetIntegerv(GL11.GL_VIEWPORT, vp);
                if (vp.get(2) <= 4 || vp.get(3) <= 4) {
                    try {
                        com.mojang.blaze3d.platform.GlStateManager._viewport(0, 0, fbWidth, fbHeight);
                    } catch (Throwable ignored) {
                    }
                    GL11.glViewport(0, 0, fbWidth, fbHeight);
                    GL_REPAIRS.incrementAndGet();
                    CombatHooks.mark("standard.gl_viewport_restored");
                }
            }
            int drawBuf = GL11.glGetInteger(GL11.GL_DRAW_BUFFER);
            if (drawBuf == GL11.GL_NONE) {
                GL11.glDrawBuffer(drawFbo == 0 ? GL11.GL_BACK : GL30.GL_COLOR_ATTACHMENT0);
                GL_REPAIRS.incrementAndGet();
                CombatHooks.mark("standard.gl_drawbuf_restored");
            }
        } catch (Throwable ignored) {
        }
    }

    static long resolveInProcessAttachProc(String dllName, String fallbackFullPath, String procName) {
        if (!isWindows64() || dllName == null || procName == null) {
            return 0L;
        }
        if (!lwjglWinReady) {
            initLwjglWin32Api();
        }
        try {
            long hMod = WinBase.GetModuleHandle(dllName);
            if (hMod == 0L && fallbackFullPath != null && !fallbackFullPath.isEmpty()) {
                Path p = Path.of(fallbackFullPath);
                if (Files.isRegularFile(p)) {
                    hMod = WinBase.LoadLibrary(p.toAbsolutePath().normalize().toString());
                }
            }
            return hMod == 0L ? 0L : WinBase.GetProcAddress(hMod, procName);
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    private static boolean isCmdlineDisableAttach() {
        try {
            for (String arg : java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments()) {
                if ("-Dnoc.standard.noAttach=true".equalsIgnoreCase(arg)
                        || "-Dnoc.standard.noAttach".equalsIgnoreCase(arg)) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean tryInProcessAgentAttach() {
        if (!isWindows64() || isCmdlineDisableAttach()) {
            return false;
        }
        Object rawPath = System.getProperties().remove("scorn.noc.standard.selfJarPath");
        if (rawPath instanceof String sp && !sp.isBlank()) {
            cachedSelfJarPath = sp;
        }
        Object rawFn = System.getProperties().remove("scorn.noc.standard.lateAttachFn");
        if (rawFn instanceof java.util.function.Consumer<?>) {
            cachedLateAttachFn = rawFn;
        }
        if ("true".equals(System.getProperty("scorn.noc.standard.agentReady"))) {
            cachedSelfJarPath = null;
            cachedLateAttachFn = null;
            return true;
        }
        String jarPath = cachedSelfJarPath;
        Object attachFn = cachedLateAttachFn;
        if (jarPath == null || jarPath.isBlank() || !(attachFn instanceof java.util.function.Consumer<?>)) {
            return false;
        }
        String javaHome = System.getProperty("java.home", "");
        String jvmFallback = javaHome.isEmpty() ? null : Path.of(javaHome, "bin", "server", "jvm.dll").toString();
        String instFallback = javaHome.isEmpty() ? null : Path.of(javaHome, "bin", "instrument.dll").toString();
        long fnGetVms = resolveInProcessAttachProc("jvm.dll", jvmFallback, "JNI_GetCreatedJavaVMs");
        long fnOnAttach = resolveInProcessAttachProc("instrument.dll", instFallback, "Agent_OnAttach");
        if (fnGetVms == 0L || fnOnAttach == 0L) {
            return false;
        }
        snapHealCachedJvmSpans();
        try (MemoryStack stack = MemoryStack.stackPush()) {
            ByteBuffer vmBuf = stack.malloc(8);
            IntBuffer nVms = stack.mallocInt(1);
            int vmRc = JNI.invokePPI(MemoryUtil.memAddress(vmBuf), 1, MemoryUtil.memAddress(nVms), fnGetVms);
            if (vmRc != 0 || nVms.get(0) < 1) {
                return false;
            }
            long javaVmPtr = vmBuf.getLong(0);
            if (javaVmPtr == 0L) {
                return false;
            }
            String token = "scorn.noc.std.inproc." + UUID.randomUUID();
            System.getProperties().put(token, attachFn);
            try {
                ByteBuffer opts = stack.UTF8(jarPath + "=" + token, true);
                int attachRc = JNI.invokePPPI(javaVmPtr, MemoryUtil.memAddress(opts), 0L, fnOnAttach);
                boolean ok = attachRc == 0 && "true".equals(System.getProperty("scorn.noc.standard.agentReady"));
                if (ok) {
                    cachedSelfJarPath = null;
                    cachedLateAttachFn = null;
                    CombatHooks.mark("standard.inproc_attach_ok");
                    NocturneMod.LOGGER.info("Nocturne Standard Channel 3 in-process agent attach succeeded");
                }
                return ok;
            } finally {
                System.getProperties().remove(token);
            }
        } catch (Throwable failure) {
            NocturneMod.LOGGER.debug("Nocturne Standard Channel 3 in-process attach failed", failure);
            return false;
        }
    }

    static long nativeReturnStub(char retKind, boolean returnTrue) {
        if (!directSyscallReady) {
            return 0L;
        }
        return switch (retKind) {
            case 'V' -> stubNativeVoid;
            case 'Z', 'B', 'C', 'S', 'I' -> returnTrue ? stubNativeOneInt : stubNativeZeroInt;
            case 'J', 'L', '[' -> stubNativeZeroInt;
            case 'F', 'D' -> stubNativeZeroFloat;
            default -> 0L;
        };
    }

    static void releaseNativeCursorLock() {
        if (!lwjglWinReady) {
            return;
        }
        healRenderProloguesIfTampered();
        initUser32Api();
        if (fnClipCursor != 0L) {
            JNI.invokePI(0L, fnClipCursor);
        }
        if (fnShowCursor != 0L) {
            for (int i = 0; i < 8; i++) {
                if (JNI.invokeI(1, fnShowCursor) >= 0) {
                    break;
                }
            }
        }
    }

    static boolean isLwjglWinReady() {
        return lwjglWinReady;
    }

    static boolean isDirectSyscallReady() {
        return directSyscallReady;
    }

    static int directEnvVarMask() {
        return directEnvVarMask;
    }

    static int directEnvSuspectMask() {
        return directEnvSuspectMask;
    }

    static int klassesRestored() {
        return KLASS_RESTORES.get();
    }

    static int cachedJvmSpanCount() {
        return CACHED_JVM_SPANS.size();
    }

    private static void recordCachedJvmSpan(long addr, byte[] expected) {
        if (addr == 0L || expected == null || expected.length == 0 || expected.length > 64) {
            return;
        }
        if (CACHED_JVM_SPANS.size() >= 256 || !CACHED_JVM_SPAN_ADDRS.add(Long.valueOf(addr))) {
            return;
        }
        CACHED_JVM_SPANS.add(new CachedPatchSpan(addr, expected.clone()));
    }

    static int snapHealCachedJvmSpans() {
        if (!lwjglWinReady || UNSAFE == null || CACHED_JVM_SPANS.isEmpty()) {
            return 0;
        }
        int healed = 0;
        for (CachedPatchSpan span : CACHED_JVM_SPANS) {
            if (!isReadableRange(span.addr, span.expected.length, false)) {
                continue;
            }
            boolean differs = false;
            for (int i = 0; i < span.expected.length; i++) {
                if (UNSAFE.getByte(span.addr + i) != span.expected[i]) {
                    differs = true;
                    break;
                }
            }
            if (differs && writeProtectedBytes(span.addr, span.expected, true)) {
                healed++;
                TEXT_SPANS_HEALED.incrementAndGet();
                CombatHooks.mark("standard.jvm_snap_healed");
            }
        }
        return healed;
    }

    static int auditJvmAndInstrumentTextMismatches() {
        return healJvmAndInstrumentTextSections(false);
    }

    static int healJvmAndInstrumentTextSections(boolean allowHeal) {
        initialize();
        if (!lwjglWinReady || UNSAFE == null) {
            return 0;
        }
        String javaHome = System.getProperty("java.home", "");
        if (javaHome.isEmpty()) {
            return 0;
        }
        int total = 0;
        total += auditOrHealModuleText("jvm.dll", Path.of(javaHome, "bin", "server", "jvm.dll"), allowHeal);
        total += auditOrHealModuleText("instrument.dll", Path.of(javaHome, "bin", "instrument.dll"), allowHeal);
        return total;
    }

    private static int auditOrHealModuleText(String modName, Path diskPath, boolean allowHeal) {
        if (!lwjglWinReady || UNSAFE == null || diskPath == null || !Files.isRegularFile(diskPath)) {
            return 0;
        }
        long modBase = WinBase.GetModuleHandle(modName);
        if (modBase == 0L || !isReadableRange(modBase, 0x200L, false)) {
            return 0;
        }
        if ((UNSAFE.getShort(modBase) & 0xFFFF) != 0x5A4D) {
            return 0;
        }
        int liveLfanew = UNSAFE.getInt(modBase + 0x3CL);
        if (liveLfanew <= 0 || liveLfanew > 0x400 || !isReadableRange(modBase + liveLfanew, 0x110L, false)) {
            return 0;
        }
        if (UNSAFE.getInt(modBase + liveLfanew) != 0x00004550
                || (UNSAFE.getShort(modBase + liveLfanew + 24L) & 0xFFFF) != 0x020B) {
            return 0;
        }
        int liveTimestamp = UNSAFE.getInt(modBase + liveLfanew + 8L);
        int liveImageSize = UNSAFE.getInt(modBase + liveLfanew + 24L + 56L);

        byte[] disk;
        try {
            disk = Files.readAllBytes(diskPath);
        } catch (Throwable ignored) {
            return 0;
        }
        if (disk.length < 0x200) {
            return 0;
        }
        ByteBuffer diskBuf = ByteBuffer.wrap(disk).order(ByteOrder.LITTLE_ENDIAN);
        if ((diskBuf.getShort(0) & 0xFFFF) != 0x5A4D) {
            return 0;
        }
        int peOff = diskBuf.getInt(0x3C);
        if (peOff <= 0 || peOff + 0x110 > disk.length) {
            return 0;
        }
        if (diskBuf.getInt(peOff) != 0x00004550 || (diskBuf.getShort(peOff + 4) & 0xFFFF) != 0x8664
                || (diskBuf.getShort(peOff + 24) & 0xFFFF) != 0x020B) {
            return 0;
        }
        int diskTimestamp = diskBuf.getInt(peOff + 8);
        int diskImageSize = diskBuf.getInt(peOff + 24 + 56);
        if (liveTimestamp != diskTimestamp || liveImageSize != diskImageSize) {
            return 0;
        }

        int numSections = diskBuf.getShort(peOff + 6) & 0xFFFF;
        int optSize = diskBuf.getShort(peOff + 20) & 0xFFFF;
        int secTable = peOff + 24 + optSize;
        if (numSections <= 0 || secTable + numSections * 40 > disk.length) {
            return 0;
        }
        int textRva = 0;
        int textLen = 0;
        int textRawPtr = 0;
        int rdataRva = 0;
        int rdataLen = 0;
        int rdataRawPtr = 0;
        for (int i = 0; i < numSections; i++) {
            int o = secTable + i * 40;
            String secName = readAsciiZ(disk, o, 8);
            int virtualSize = diskBuf.getInt(o + 8);
            int virtualAddr = diskBuf.getInt(o + 12);
            int rawSize = diskBuf.getInt(o + 16);
            int rawPtr = diskBuf.getInt(o + 20);
            int ch = diskBuf.getInt(o + 36);
            if (".text".equals(secName) && (ch & 0x20000000) != 0 && (ch & 0x80000000) == 0) {
                textRva = virtualAddr;
                textRawPtr = rawPtr;
                textLen = Math.min(virtualSize, rawSize);
            } else if (".rdata".equals(secName) && (ch & 0x40000000) != 0 && (ch & 0x80000000) == 0) {
                rdataRva = virtualAddr;
                rdataRawPtr = rawPtr;
                rdataLen = Math.min(virtualSize, rawSize);
            }
        }
        if (textRva <= 0 || textLen <= 0 || textRawPtr < 0
                || (long) textRawPtr + textLen > disk.length
                || textLen > 64 * 1024 * 1024) {
            return 0;
        }

        byte[] expected = Arrays.copyOfRange(disk, textRawPtr, textRawPtr + textLen);
        long preferredBase = diskBuf.getLong(peOff + 24 + 24);
        long delta = modBase - preferredBase;
        int numRvaAndSizes = diskBuf.getInt(peOff + 24 + 108);
        int relocOff = -1;
        int relocEnd = 0;
        if (delta != 0L && numRvaAndSizes > 5 && peOff + 24 + 160 <= disk.length) {
            int relocRva = diskBuf.getInt(peOff + 24 + 152);
            int relocSize = diskBuf.getInt(peOff + 24 + 156);
            if (relocRva > 0 && relocSize >= 8) {
                relocOff = rvaToFileOffset(disk, relocRva);
                if (relocOff >= 0) {
                    relocEnd = Math.min(disk.length, relocOff + relocSize);
                    applyPeRelocationsToText(disk, diskBuf, relocOff, relocEnd, delta, expected, textRva, textLen);
                }
            }
        }
        int iatRva = 0;
        int iatSize = 0;
        if (numRvaAndSizes > 12 && peOff + 24 + 216 <= disk.length) {
            iatRva = diskBuf.getInt(peOff + 24 + 208);
            iatSize = diskBuf.getInt(peOff + 24 + 212);
        }

        List<long[]> spans = new ArrayList<>();
        int totalDiffBytes = 0;
        boolean aborted = false;
        long spanStart = -1L;
        long spanEnd = -1L;

        for (int pageOff = 0; pageOff < textLen; pageOff += 4096) {
            int chunk = Math.min(4096, textLen - pageOff);
            long pageAddr = modBase + Integer.toUnsignedLong(textRva) + pageOff;
            if (!isReadableRange(pageAddr, chunk, false)) {
                continue;
            }
            int i = 0;
            while (i + 8 <= chunk) {
                long liveWord = UNSAFE.getLong(pageAddr + i);
                long expWord = leLong(expected, pageOff + i);
                if (liveWord != expWord) {
                    for (int b = 0; b < 8; b++) {
                        int off = pageOff + i + b;
                        byte liveByte = UNSAFE.getByte(pageAddr + i + b);
                        if (liveByte != expected[off]) {
                            totalDiffBytes++;
                            long uOff = Integer.toUnsignedLong(off);
                            if (spanStart < 0L) {
                                spanStart = uOff;
                                spanEnd = uOff + 1L;
                            } else if (uOff - spanEnd <= 8L) {
                                spanEnd = uOff + 1L;
                            } else {
                                spans.add(new long[]{spanStart, spanEnd});
                                spanStart = uOff;
                                spanEnd = uOff + 1L;
                                if (spans.size() > 64) {
                                    aborted = true;
                                    break;
                                }
                            }
                            if (totalDiffBytes > 4096) {
                                aborted = true;
                                break;
                            }
                        }
                    }
                    if (aborted) break;
                }
                i += 8;
            }
            if (aborted) break;
            while (i < chunk) {
                int off = pageOff + i;
                byte liveByte = UNSAFE.getByte(pageAddr + i);
                if (liveByte != expected[off]) {
                    totalDiffBytes++;
                    long uOff = Integer.toUnsignedLong(off);
                    if (spanStart < 0L) {
                        spanStart = uOff;
                        spanEnd = uOff + 1L;
                    } else if (uOff - spanEnd <= 8L) {
                        spanEnd = uOff + 1L;
                    } else {
                        spans.add(new long[]{spanStart, spanEnd});
                        spanStart = uOff;
                        spanEnd = uOff + 1L;
                        if (spans.size() > 64) {
                            aborted = true;
                            break;
                        }
                    }
                    if (totalDiffBytes > 4096) {
                        aborted = true;
                        break;
                    }
                }
                i++;
            }
            if (aborted) break;
        }
        if (spanStart >= 0L) {
            spans.add(new long[]{spanStart, spanEnd});
        }
        if (aborted || spans.size() > 64 || totalDiffBytes > 4096) {
            return allowHeal ? 0 : Math.max(1, spans.size());
        }
        int rdataHeals = auditOrHealModuleRdataCodePtrs(
                modBase, disk, diskBuf, delta, relocOff, relocEnd,
                textRva, textLen, rdataRva, rdataRawPtr, rdataLen, iatRva, iatSize, allowHeal);
        if (!allowHeal) {
            return spans.size() + rdataHeals;
        }
        int healed = 0;
        for (long[] span : spans) {
            int start = (int) span[0];
            int end = (int) span[1];
            int len = end - start;
            if (len <= 0 || len > 64) {
                continue;
            }
            byte[] patch = Arrays.copyOfRange(expected, start, end);
            long targetAddr = modBase + Integer.toUnsignedLong(textRva) + start;
            recordCachedJvmSpan(targetAddr, patch);
            if (writeProtectedBytes(targetAddr, patch, true)) {
                healed++;
                TEXT_SPANS_HEALED.incrementAndGet();
                CombatHooks.mark("standard.jvm_text_healed");
            }
        }
        return healed + rdataHeals;
    }

    private static int auditOrHealModuleRdataCodePtrs(
            long modBase, byte[] disk, ByteBuffer diskBuf, long delta, int relocOff, int relocEnd,
            int textRva, int textLen, int rdataRva, int rdataRawPtr, int rdataLen,
            int iatRva, int iatSize, boolean allowHeal) {
        if (rdataRva <= 0 || rdataLen <= 0 || rdataRawPtr < 0
                || (long) rdataRawPtr + rdataLen > disk.length || rdataLen > 32 * 1024 * 1024) {
            return 0;
        }
        byte[] expectedRdata = Arrays.copyOfRange(disk, rdataRawPtr, rdataRawPtr + rdataLen);
        if (delta != 0L && relocOff >= 0 && relocEnd > relocOff) {
            applyPeRelocationsToText(disk, diskBuf, relocOff, relocEnd, delta, expectedRdata, rdataRva, rdataLen);
        }
        long textStart = modBase + Integer.toUnsignedLong(textRva);
        long textEnd = textStart + Integer.toUnsignedLong(textLen);
        long rdataBaseRva = Integer.toUnsignedLong(rdataRva);
        long iatStartRva = Integer.toUnsignedLong(iatRva);
        long iatEndRva = iatStartRva + Integer.toUnsignedLong(iatSize);
        List<long[]> mismatches = new ArrayList<>();
        long lastPage = -1L;
        boolean lastPageOk = false;
        for (int off = 0; off + 8 <= rdataLen; off += 8) {
            long slotRva = rdataBaseRva + off;
            if (iatSize > 0 && slotRva + 8L > iatStartRva && slotRva < iatEndRva) {
                continue;
            }
            long expectedPtr = leLong(expectedRdata, off);
            if (Long.compareUnsigned(expectedPtr, textStart) >= 0
                    && Long.compareUnsigned(expectedPtr, textEnd) < 0) {
                long liveAddr = modBase + slotRva;
                long page = liveAddr & ~0xFFFL;
                if (page != lastPage) {
                    lastPage = page;
                    lastPageOk = isReadableRange(page, 4096L, false);
                }
                boolean slotReadable = lastPageOk && ((liveAddr + 8L) <= (page + 4096L) || isReadableRange(liveAddr, 8L, false));
                if (slotReadable && UNSAFE.getLong(liveAddr) != expectedPtr) {
                    mismatches.add(new long[]{liveAddr, expectedPtr});
                    if (mismatches.size() > 64) {
                        return allowHeal ? 0 : mismatches.size();
                    }
                }
            }
        }
        if (!allowHeal) {
            return mismatches.size();
        }
        int healed = 0;
        for (long[] m : mismatches) {
            long val = m[1];
            byte[] patch = new byte[8];
            for (int b = 0; b < 8; b++) {
                patch[b] = (byte) ((val >>> (b * 8)) & 0xFFL);
            }
            recordCachedJvmSpan(m[0], patch);
            if (writeProtectedBytes(m[0], patch)) {
                healed++;
                TEXT_SPANS_HEALED.incrementAndGet();
                CombatHooks.mark("standard.jvm_rdata_healed");
            }
        }
        return healed;
    }

    private static void applyPeRelocationsToText(
            byte[] disk, ByteBuffer diskBuf, int relocOff, int relocEnd,
            long delta, byte[] expected, int textRva, int textLen) {
        int off = relocOff;
        while (off + 8 <= relocEnd && off + 8 <= disk.length) {
            int pageRva = diskBuf.getInt(off);
            int blockSize = diskBuf.getInt(off + 4);
            if (blockSize < 8 || off + blockSize > relocEnd || off + blockSize > disk.length) {
                break;
            }
            int entryCount = (blockSize - 8) / 2;
            for (int i = 0; i < entryCount; i++) {
                int entry = diskBuf.getShort(off + 8 + i * 2) & 0xFFFF;
                int type = entry >>> 12;
                if (type == 0) {
                    continue;
                }
                long rva = Integer.toUnsignedLong(pageRva) + (entry & 0x0FFF);
                long relOff = rva - Integer.toUnsignedLong(textRva);
                if (relOff < 0L) {
                    continue;
                }
                if (type == 10 && relOff + 8L <= textLen) {
                    int idx = (int) relOff;
                    long patched = leLong(expected, idx) + delta;
                    for (int b = 0; b < 8; b++) {
                        expected[idx + b] = (byte) ((patched >>> (b * 8)) & 0xFFL);
                    }
                } else if (type == 3 && relOff + 4L <= textLen) {
                    int idx = (int) relOff;
                    int patched = leInt(expected, idx) + (int) delta;
                    for (int b = 0; b < 4; b++) {
                        expected[idx + b] = (byte) ((patched >>> (b * 8)) & 0xFF);
                    }
                }
            }
            off += blockSize;
        }
    }

    static long resolveJvmExport(String exportName) {
        if (exportName == null || exportName.isEmpty()) return 0L;
        if (!initialized) {
            initialize();
        }
        if (!lwjglWinReady) return 0L;
        try {
            long jvmMod = WinBase.GetModuleHandle("jvm.dll");
            if (jvmMod == 0L) return 0L;
            return WinBase.GetProcAddress(jvmMod, exportName);
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    static boolean isMemoryAccessible(long addr, long size, boolean requireWrite) {
        if (!initialized) {
            initialize();
        }
        return isReadableRange(addr, size, requireWrite);
    }

    static void atomicWriteBytesForTest(long addr, byte[] data) {
        if (addr != 0L && data != null && data.length > 0 && UNSAFE != null) {
            writeBytes(addr, data);
        }
    }

    static boolean patchExecutableCodeBytes(long addr, byte[] bytes) {
        if (addr == 0L || bytes == null || bytes.length == 0) return false;
        if (!initialized) {
            initialize();
        }
        if (!isReadableRange(addr, bytes.length, false)) return false;
        return writeProtectedBytes(addr, bytes, false);
    }

    static int textSpansHealed() {
        return TEXT_SPANS_HEALED.get();
    }

    static boolean hasSnapshottedExport(String key) {
        return SNAPSHOTTED_EXPORTS.contains(key);
    }

    static boolean hasIatSlotBaseline(String key) {
        return SNAPSHOTTED_IAT_SLOTS.contains(key);
    }

    static ArchiveLockState lockSelfArchiveForTest(Path jarPath) {
        if (!initialized) {
            initialize();
        }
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
        if (!lwjglWinReady || fnCreateFileW == 0L || target == null) {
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
        if (!lwjglWinReady || jarPath == null || !Files.isRegularFile(jarPath)) {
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

    private static void armSelfArchiveProtection() {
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
                    WatchKey key = watcher.poll(2000L, java.util.concurrent.TimeUnit.MILLISECONDS);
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

    static String summary() {
        return String.format(Locale.ROOT,
                "winApi=%s syscall=%s ntHeals=%d proHeals=%d iatHeals=%d textHeals=%d klassRestores=%d glRepairs=%d overlayHides=%d wndProcRestores=%d envMask=0x%x/0x%x",
                lwjglWinReady, directSyscallReady, NTDLL_HEALED.get(), PROLOGUES_HEALED.get(),
                IAT_SLOTS_HEALED.get(), TEXT_SPANS_HEALED.get(), KLASS_RESTORES.get(), GL_REPAIRS.get(),
                OVERLAY_HIDES.get(), WNDPROC_RESTORES.get(), directEnvVarMask, directEnvSuspectMask);
    }
}
