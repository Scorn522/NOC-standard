package scorn.noc.launch;

import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.api.IModuleLayerManager;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import sun.misc.Unsafe;

/**
 * Early pure-Java loader guard executed inside the relocated runtime plugin
 * before self-attach and display initialization. Audits critical {@code ntdll.dll}
 * loader and syscall stubs against the clean on-disk PE image and heals early detours.
 */
final class EarlyNativeLoaderGuard {
    private static final Logger LOGGER = LoggerFactory.getLogger(EarlyNativeLoaderGuard.class);
    private static final int PAGE_EXECUTE_READWRITE = 0x40;
    private static final int MEM_COMMIT = 0x1000;
    private static final int PAGE_NOACCESS = 0x01;
    private static final int PAGE_GUARD = 0x100;
    private static final int PAGE_READONLY = 0x02;
    private static final int PAGE_READWRITE = 0x04;
    private static final int PAGE_WRITECOPY = 0x08;
    private static final int PAGE_EXECUTE_READ = 0x20;
    private static final int PAGE_EXECUTE_WRITECOPY = 0x80;
    private static final long MBI_SIZE = 48L;
    private static final int LDR_LOAD_DLL_LEN = 16;
    private static final int NT_STUB_LEN = 24;
    private static final String[] SYSCALL_EXPORTS = {
            "NtCreateFile",
            "NtCreateSection",
            "NtMapViewOfSection",
            "NtOpenProcess",
            "NtTerminateProcess",
            "NtProtectVirtualMemory",
            "NtQueryVirtualMemory"
    };

    private static volatile Unsafe cachedUnsafe;

    static final class PeExportInfo {
        private final long imageSize;
        private final Map<String, Integer> exportRvas;
        private final byte[] rawImage;

        PeExportInfo(long imageSize, Map<String, Integer> exportRvas, byte[] rawImage) {
            this.imageSize = imageSize;
            this.exportRvas = exportRvas;
            this.rawImage = rawImage;
        }

        long imageSize() {
            return imageSize;
        }

        Map<String, Integer> exportRvas() {
            return exportRvas;
        }

        byte[] readRvaBytes(int rva, int len) {
            int off = rvaToFileOffset(rawImage, rva);
            if (off < 0 || len <= 0 || off + len > rawImage.length) {
                return null;
            }
            return Arrays.copyOfRange(rawImage, off, off + len);
        }
    }

    private static final class Win32Bridge {
        final Unsafe unsafe;
        final Method getProcAddress;
        final Method invokePppi5;
        final Method invokePppi4;
        final Method invokePppp4;
        final Method stackPush;
        final Method nmalloc;
        final long ntdllBase;
        final long fnVirtualProtect;
        final long fnFlush;
        final long fnVirtualQuery;

        private Win32Bridge(
                Unsafe unsafe,
                Method getProcAddress,
                Method invokePppi5,
                Method invokePppi4,
                Method invokePppp4,
                Method stackPush,
                Method nmalloc,
                long ntdllBase,
                long fnVirtualProtect,
                long fnFlush,
                long fnVirtualQuery) {
            this.unsafe = unsafe;
            this.getProcAddress = getProcAddress;
            this.invokePppi5 = invokePppi5;
            this.invokePppi4 = invokePppi4;
            this.invokePppp4 = invokePppp4;
            this.stackPush = stackPush;
            this.nmalloc = nmalloc;
            this.ntdllBase = ntdllBase;
            this.fnVirtualProtect = fnVirtualProtect;
            this.fnFlush = fnFlush;
            this.fnVirtualQuery = fnVirtualQuery;
        }

        static Win32Bridge tryResolve(Unsafe unsafe) {
            try {
                Class<?> winBaseCls = resolveLwjglClass("org.lwjgl.system.windows.WinBase");
                Class<?> jniCls = resolveLwjglClass("org.lwjgl.system.JNI");
                Class<?> stackCls = resolveLwjglClass("org.lwjgl.system.MemoryStack");
                if (winBaseCls == null || jniCls == null || stackCls == null) {
                    return null;
                }
                Method getModuleHandle = winBaseCls.getMethod("GetModuleHandle", CharSequence.class);
                Method getProcAddress = winBaseCls.getMethod("GetProcAddress", long.class, CharSequence.class);
                Method invokePppi5 = jniCls.getMethod(
                        "invokePPPI", long.class, long.class, int.class, long.class, long.class);
                Method invokePppi4 = jniCls.getMethod(
                        "invokePPPI", long.class, long.class, long.class, long.class);
                Method invokePppp4 = jniCls.getMethod(
                        "invokePPPP", long.class, long.class, long.class, long.class);
                Method stackPush = stackCls.getMethod("stackPush");
                Method nmalloc = stackCls.getMethod("nmalloc", int.class, int.class);

                long ntdllBase = ((Number) getModuleHandle.invoke(null, "ntdll.dll")).longValue();
                long kernel32Base = ((Number) getModuleHandle.invoke(null, "kernel32.dll")).longValue();
                if (ntdllBase == 0L || kernel32Base == 0L) {
                    return null;
                }
                long fnVirtualProtect = ((Number) getProcAddress.invoke(null, kernel32Base, "VirtualProtect")).longValue();
                long fnFlush = ((Number) getProcAddress.invoke(null, kernel32Base, "FlushInstructionCache")).longValue();
                long fnVirtualQuery = ((Number) getProcAddress.invoke(null, kernel32Base, "VirtualQuery")).longValue();
                if (fnVirtualProtect == 0L || fnVirtualQuery == 0L) {
                    return null;
                }
                return new Win32Bridge(
                        unsafe, getProcAddress, invokePppi5, invokePppi4, invokePppp4,
                        stackPush, nmalloc, ntdllBase, fnVirtualProtect, fnFlush, fnVirtualQuery);
            } catch (Throwable ignored) {
                return null;
            }
        }

        long getNtdllProc(String name) throws Throwable {
            return ((Number) getProcAddress.invoke(null, ntdllBase, name)).longValue();
        }

        boolean isReadableRange(long addr, int len) {
            if (addr < 0x10000L || len <= 0) {
                return false;
            }
            try {
                Object stack = stackPush.invoke(null);
                try {
                    long mbi = ((Number) nmalloc.invoke(stack, 8, (int) MBI_SIZE)).longValue();
                    long queried = ((Number) invokePppp4.invoke(null, addr, mbi, MBI_SIZE, fnVirtualQuery)).longValue();
                    if (queried < MBI_SIZE) {
                        return false;
                    }
                    int state = unsafe.getInt(mbi + 32L);
                    int protect = unsafe.getInt(mbi + 36L);
                    if (state != MEM_COMMIT || (protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
                        return false;
                    }
                    int baseProt = protect & 0xFF;
                    boolean readable = baseProt == PAGE_READONLY || baseProt == PAGE_READWRITE
                            || baseProt == PAGE_WRITECOPY || baseProt == PAGE_EXECUTE_READ
                            || baseProt == PAGE_EXECUTE_READWRITE || baseProt == PAGE_EXECUTE_WRITECOPY;
                    if (!readable) {
                        return false;
                    }
                    long regionBase = unsafe.getLong(mbi);
                    long regionSize = unsafe.getLong(mbi + 24L);
                    return addr + len <= regionBase + regionSize;
                } finally {
                    if (stack instanceof AutoCloseable closeable) {
                        closeable.close();
                    }
                }
            } catch (Throwable ignored) {
                return false;
            }
        }

        boolean patchBytes(long fnAddr, byte[] diskBytes) throws Throwable {
            Object stack = stackPush.invoke(null);
            try {
                long oldProtPtr = ((Number) nmalloc.invoke(stack, 4, 4)).longValue();
                int len = diskBytes.length;
                int vpOk = ((Number) invokePppi5.invoke(
                        null, fnAddr, (long) len, PAGE_EXECUTE_READWRITE, oldProtPtr, fnVirtualProtect)).intValue();
                if (vpOk == 0) {
                    return false;
                }
                int prevProt = unsafe.getInt(oldProtPtr);
                for (int i = 0; i < len; i++) {
                    unsafe.putByte(fnAddr + i, diskBytes[i]);
                }
                if (prevProt != 0) {
                    invokePppi5.invoke(null, fnAddr, (long) len, prevProt, oldProtPtr, fnVirtualProtect);
                }
                if (fnFlush != 0L) {
                    invokePppi4.invoke(null, -1L, fnAddr, (long) len, fnFlush);
                }
                return Arrays.equals(readLiveBytes(unsafe, fnAddr, len), diskBytes);
            } finally {
                if (stack instanceof AutoCloseable closeable) {
                    closeable.close();
                }
            }
        }
    }

    private EarlyNativeLoaderGuard() {}

    static int auditAndRestoreLoaderExports() {
        if (!isWindows64()) {
            return 0;
        }
        try {
            Unsafe unsafe = resolveUnsafe();
            if (unsafe == null) {
                return 0;
            }
            Path ntdllDisk = resolveSystem32File("ntdll.dll");
            if (ntdllDisk == null) {
                return 0;
            }
            PeExportInfo ntdllInfo = parsePeExports(Files.readAllBytes(ntdllDisk));
            if (ntdllInfo == null || ntdllInfo.imageSize() <= 0L) {
                return 0;
            }
            Win32Bridge bridge = Win32Bridge.tryResolve(unsafe);
            if (bridge == null) {
                return 0;
            }

            long ntdllEnd = bridge.ntdllBase + ntdllInfo.imageSize();
            int restored = 0;

            Integer ldrRva = ntdllInfo.exportRvas().get("LdrLoadDll");
            if (ldrRva != null) {
                byte[] diskBytes = ntdllInfo.readRvaBytes(ldrRva, LDR_LOAD_DLL_LEN);
                long fnAddr = bridge.getNtdllProc("LdrLoadDll");
                if (diskBytes != null && fnAddr != 0L && bridge.isReadableRange(fnAddr, LDR_LOAD_DLL_LEN)) {
                    byte[] liveBytes = readLiveBytes(unsafe, fnAddr, LDR_LOAD_DLL_LEN);
                    if (!Arrays.equals(liveBytes, diskBytes)
                            && isExternalJumpPrologue(bridge, liveBytes, fnAddr, bridge.ntdllBase, ntdllEnd)
                            && !isExternalJumpPrologue(bridge, diskBytes, fnAddr, bridge.ntdllBase, ntdllEnd)) {
                        if (bridge.patchBytes(fnAddr, diskBytes)) {
                            restored++;
                        }
                    }
                }
            }

            for (String exportName : SYSCALL_EXPORTS) {
                Integer rva = ntdllInfo.exportRvas().get(exportName);
                if (rva == null) {
                    continue;
                }
                byte[] diskStub = ntdllInfo.readRvaBytes(rva, NT_STUB_LEN);
                if (diskStub == null || parseSyscallSsnFromDiskStub(diskStub) < 0) {
                    continue;
                }
                long fnAddr = bridge.getNtdllProc(exportName);
                if (fnAddr == 0L || !bridge.isReadableRange(fnAddr, NT_STUB_LEN)) {
                    continue;
                }
                byte[] liveBytes = readLiveBytes(unsafe, fnAddr, NT_STUB_LEN);
                if (!Arrays.equals(liveBytes, diskStub)) {
                    if (bridge.patchBytes(fnAddr, diskStub)) {
                        restored++;
                    }
                }
            }

            if (restored > 0) {
                LOGGER.info("Nocturne early loader guard restored {} patched ntdll export(s)", restored);
            }
            return restored;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static byte[] readLiveBytes(Unsafe unsafe, long addr, int len) {
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = unsafe.getByte(addr + i);
        }
        return out;
    }

    static boolean isExternalJumpPrologue(byte[] live, long addr, long modStart, long modEnd) {
        return isExternalJumpPrologue(null, live, addr, modStart, modEnd);
    }

    private static boolean isExternalJumpPrologue(
            Win32Bridge bridge, byte[] live, long addr, long modStart, long modEnd) {
        if (live == null || live.length < 6) {
            return false;
        }
        int b0 = live[0] & 0xFF;
        int b1 = live[1] & 0xFF;
        if (b0 == 0xEB) {
            int rel8 = live[1];
            long dst = addr + 2L + rel8;
            return rel8 < 0 || dst < modStart || dst >= modEnd;
        }
        if (b0 == 0xE9 || b0 == 0xE8) {
            int rel = leInt(live, 1);
            long dst = addr + 5L + rel;
            return dst < modStart || dst >= modEnd;
        }
        if (b0 == 0xFF && b1 == 0x25) {
            int rel = leInt(live, 2);
            long slot = addr + 6L + rel;
            if (slot < modStart || slot >= modEnd) {
                return true;
            }
            if (rel == 0 && live.length >= 14) {
                long dst = leLong(live, 6);
                return dst < modStart || dst >= modEnd;
            }
            if (bridge != null && bridge.isReadableRange(slot, 8)) {
                long dst = bridge.unsafe.getLong(slot);
                return dst < modStart || dst >= modEnd;
            }
            return true;
        }
        if (live.length >= 12 && ((b0 == 0x48 && (b1 == 0xB8 || b1 == 0xBA)
                && (live[10] & 0xFF) == 0xFF && ((live[11] & 0xFF) == 0xE0 || (live[11] & 0xFF) == 0xE2))
                || (b0 == 0x48 && (b1 == 0xB8 || b1 == 0xBA)
                && ((live[10] & 0xFF) == 0x50 || (live[10] & 0xFF) == 0x52) && (live[11] & 0xFF) == 0xC3))) {
            long dst = leLong(live, 2);
            return dst < modStart || dst >= modEnd;
        }
        if (live.length >= 13 && b0 == 0x49 && (b1 == 0xBA || b1 == 0xBB)
                && (live[10] & 0xFF) == 0x41 && (live[11] & 0xFF) == 0xFF
                && ((live[12] & 0xFF) == 0xE2 || (live[12] & 0xFF) == 0xE3)) {
            long dst = leLong(live, 2);
            return dst < modStart || dst >= modEnd;
        }
        if (live.length >= 14 && b0 == 0x68 && (live[5] & 0xFF) == 0xC7 && (live[6] & 0xFF) == 0x44
                && (live[7] & 0xFF) == 0x24 && (live[8] & 0xFF) == 0x04 && (live[13] & 0xFF) == 0xC3) {
            long dst = (leInt(live, 1) & 0xFFFFFFFFL) | ((leInt(live, 9) & 0xFFFFFFFFL) << 32);
            return dst < modStart || dst >= modEnd;
        }
        return false;
    }

    static int parseSyscallSsnFromDiskStub(byte[] bytes) {
        if (bytes == null || bytes.length < 11) {
            return -1;
        }
        if ((bytes[0] & 0xFF) != 0x4C || (bytes[1] & 0xFF) != 0x8B || (bytes[2] & 0xFF) != 0xD1
                || (bytes[3] & 0xFF) != 0xB8 || (bytes[6] & 0xFF) != 0x00 || (bytes[7] & 0xFF) != 0x00) {
            return -1;
        }
        int ssn = (bytes[4] & 0xFF) | ((bytes[5] & 0xFF) << 8);
        if (ssn <= 0 || ssn >= 0x2000) {
            return -1;
        }
        for (int i = 8; i + 2 < Math.min(bytes.length, 28); i++) {
            if ((bytes[i] & 0xFF) == 0x0F && (bytes[i + 1] & 0xFF) == 0x05 && (bytes[i + 2] & 0xFF) == 0xC3) {
                return ssn;
            }
        }
        return -1;
    }

    static PeExportInfo parsePeExports(byte[] raw) {
        if (raw == null || raw.length < 0x100) {
            return null;
        }
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        if ((buf.getShort(0) & 0xFFFF) != 0x5A4D) {
            return null;
        }
        int eLfanew = buf.getInt(0x3C);
        if (eLfanew <= 0 || eLfanew + 0x108 > raw.length) {
            return null;
        }
        if (buf.getInt(eLfanew) != 0x00004550) {
            return null;
        }
        if ((buf.getShort(eLfanew + 4) & 0xFFFF) != 0x8664) {
            return null;
        }
        int optOffset = eLfanew + 24;
        if ((buf.getShort(optOffset) & 0xFFFF) != 0x020B) {
            return null;
        }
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
                        if (namesOff + (i + 1) * 4 > raw.length || ordsOff + (i + 1) * 2 > raw.length) {
                            break;
                        }
                        int nameRva = buf.getInt(namesOff + i * 4);
                        int ord = buf.getShort(ordsOff + i * 2) & 0xFFFF;
                        int nameOff = rvaToFileOffset(raw, nameRva);
                        if (nameOff < 0 || funcsOff + (ord + 1) * 4 > raw.length) {
                            continue;
                        }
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
        if (raw == null || rva < 0 || raw.length < 0x100) {
            return -1;
        }
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        int eLfanew = buf.getInt(0x3C);
        if (eLfanew <= 0 || eLfanew + 24 > raw.length) {
            return -1;
        }
        int sections = buf.getShort(eLfanew + 6) & 0xFFFF;
        int optSize = buf.getShort(eLfanew + 20) & 0xFFFF;
        int secTable = eLfanew + 24 + optSize;
        if (rva < 0x1000 && rva < raw.length) {
            return rva;
        }
        for (int i = 0; i < sections; i++) {
            int off = secTable + i * 40;
            if (off + 40 > raw.length) {
                break;
            }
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
        while (end < limit && raw[end] != 0) {
            end++;
        }
        return new String(raw, offset, end - offset, StandardCharsets.US_ASCII);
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

    private static boolean isWindows64() {
        String os = System.getProperty("os.name", "");
        String arch = System.getProperty("os.arch", "");
        return os.toLowerCase(Locale.ROOT).startsWith("windows") && arch.contains("64");
    }

    private static Path resolveSystem32File(String filename) {
        String root = System.getenv("SystemRoot");
        if (root == null || root.isBlank()) {
            root = "C:\\Windows";
        }
        Path p = Path.of(root, "System32", filename);
        return Files.isRegularFile(p) ? p : null;
    }

    private static Class<?> resolveLwjglClass(String name) {
        try {
            return Class.forName(name, true, EarlyNativeLoaderGuard.class.getClassLoader());
        } catch (Throwable ignored) {
        }
        try {
            Optional<ModuleLayer> boot = Optional.ofNullable(Launcher.INSTANCE)
                    .flatMap(Launcher::findLayerManager)
                    .flatMap(m -> m.getLayer(IModuleLayerManager.Layer.BOOT));
            if (boot.isPresent()) {
                Optional<Module> mod = boot.get().findModule("org.lwjgl");
                if (mod.isPresent()) {
                    return Class.forName(name, true, mod.get().getClassLoader());
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            Optional<Module> mod = ModuleLayer.boot().findModule("org.lwjgl");
            if (mod.isPresent()) {
                return Class.forName(name, true, mod.get().getClassLoader());
            }
        } catch (Throwable ignored) {
        }
        try {
            return Class.forName(name, true, ClassLoader.getSystemClassLoader());
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Unsafe resolveUnsafe() {
        Unsafe cached = cachedUnsafe;
        if (cached != null) {
            return cached;
        }
        try {
            Field f = Unsafe.class.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            cached = (Unsafe) f.get(null);
            cachedUnsafe = cached;
            return cached;
        } catch (Throwable ignored) {
            return null;
        }
    }
}
