package scorn.noc;

import java.lang.reflect.Field;
import org.lwjgl.system.JNI;
import org.lwjgl.system.windows.WinBase;
import sun.misc.Unsafe;

/**
 * Windows x64 {@code PAGE_GUARD} trap-page detector/stripper and deadlock-free rogue Java thread
 * cryo-throttler ({@code THREAD_PRIORITY_IDLE}, tail-core affinity pinning, and {@code run()} neutralization).
 */
final class PageGuardAndThreadShield {
    private static final Unsafe UNSAFE = StandardNativeShield.sharedUnsafe();
    private static final Object INIT_LOCK = new Object();

    private static final int MEM_COMMIT = 0x1000;
    private static final int PAGE_GUARD = 0x100;
    private static final int THREAD_SET_INFORMATION = 0x0020;
    private static final int THREAD_QUERY_INFORMATION = 0x0400;
    private static final int THREAD_PRIORITY_IDLE = -15;

    private static volatile boolean threadApiInitialized;
    private static volatile boolean threadApiReady;
    private static volatile long fnOpenThread;
    private static volatile long fnSetThreadPriority;
    private static volatile long fnSetThreadAffinityMask;
    private static volatile long fnCloseHandle;

    private static volatile boolean osThreadInitialized;
    private static volatile long offThreadEetop = -1L;
    private static volatile long offJavaThreadOsThread = -1L;
    private static volatile long offOsThreadId = -1L;

    private static volatile long lastModuleSweepNanos;

    private PageGuardAndThreadShield() {}

    static boolean stripPageGuardIfPresent(long addr, long size) {
        if (addr < 0x10000L || !StandardNativeShield.isWindows64()) {
            return false;
        }
        long[] info = new long[4];
        if (!StandardNativeShield.queryRegionInfo(addr, info)) {
            return false;
        }
        int state = (int) info[2];
        int protect = (int) info[3];
        if (state != MEM_COMMIT || (protect & PAGE_GUARD) == 0) {
            return false;
        }
        if (StandardNativeShield.stripPageGuardRegion(addr, size)) {
            CombatHooks.mark("standard.page_guard_stripped");
            return true;
        }
        return false;
    }

    static int auditAndStripPageGuards() {
        if (!StandardNativeShield.isWindows64()) {
            return 0;
        }
        long now = System.nanoTime();
        if (lastModuleSweepNanos != 0L && now - lastModuleSweepNanos < 500_000_000L) {
            return 0;
        }
        lastModuleSweepNanos = now;
        int stripped = 0;
        String[] criticalExports = {
                "kernel32.dll!VirtualProtect",
                "kernel32.dll!VirtualQuery",
                "ntdll.dll!NtProtectVirtualMemory",
                "ntdll.dll!NtQueryVirtualMemory",
                "opengl32.dll!wglSwapBuffers",
                "gdi32.dll!SwapBuffers",
                "user32.dll!ShowWindow"
        };
        for (String spec : criticalExports) {
            int bang = spec.indexOf('!');
            String mod = spec.substring(0, bang);
            String proc = spec.substring(bang + 1);
            try {
                long hMod = WinBase.GetModuleHandle(mod);
                if (hMod != 0L) {
                    long fn = WinBase.GetProcAddress(hMod, proc);
                    if (fn != 0L && stripPageGuardIfPresent(fn, 4096L)) {
                        stripped++;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        try {
            long fnVms = StandardNativeShield.resolveJvmExport("gHotSpotVMStructs");
            if (fnVms != 0L && stripPageGuardIfPresent(fnVms, 4096L)) {
                stripped++;
            }
        } catch (Throwable ignored) {
        }
        return stripped;
    }

    static boolean throttleRogueJavaThread(Thread thread) {
        if (thread == null || thread == Thread.currentThread()
                || StealthReflection.isProtectedOrSystemThread(thread)) {
            return false;
        }
        boolean acted = false;
        try {
            if (thread.getPriority() != Thread.MIN_PRIORITY) {
                thread.setPriority(Thread.MIN_PRIORITY);
            }
            acted = true;
        } catch (Throwable ignored) {
        }
        int osTid = resolveWindowsThreadId(thread);
        if (osTid > 0 && ensureThreadApiReady()) {
            long hThread = JNI.invokePP((long) (THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION),
                    0, osTid, fnOpenThread);
            if (hThread != 0L) {
                try {
                    JNI.invokePI(hThread, THREAD_PRIORITY_IDLE, fnSetThreadPriority);
                    if (fnSetThreadAffinityMask != 0L) {
                        int cpus = Runtime.getRuntime().availableProcessors();
                        long tailCoreMask = 1L << Math.max(0, Math.min(62, cpus - 1));
                        JNI.invokePPP(hThread, tailCoreMask, fnSetThreadAffinityMask);
                    }
                    acted = true;
                } catch (Throwable ignored) {
                } finally {
                    JNI.invokePI(hThread, fnCloseHandle);
                }
            }
        }
        try {
            Class<?> tc = thread.getClass();
            if (!StealthReflection.isSystemOrEngineClass(tc) && !StealthReflection.isGenuineNocturneClass(tc)) {
                MetaspaceSurgery.stubMethod(tc, "run", "()V", false);
                ConstantPoolCacheSurgery.banishMethodFromJit(tc, "run", "()V");
            }
            Object runnable = StealthReflection.readField(thread, "target", null);
            if (runnable != null) {
                Class<?> rc = runnable.getClass();
                if (!StealthReflection.isSystemOrEngineClass(rc) && !StealthReflection.isGenuineNocturneClass(rc)) {
                    MetaspaceSurgery.stubMethod(rc, "run", "()V", false);
                    ConstantPoolCacheSurgery.banishMethodFromJit(rc, "run", "()V");
                }
            }
        } catch (Throwable ignored) {
        }
        if (acted) {
            CombatHooks.mark("standard.thread_cryo_throttled");
        }
        return acted;
    }

    static int cryoFreezePackageThreads(String modPkg) {
        if (modPkg == null || StealthReflection.isSystemOrEnginePackage(modPkg)) {
            return 0;
        }
        int count = 0;
        try {
            for (Thread thread : Thread.getAllStackTraces().keySet()) {
                if (thread == null || thread == Thread.currentThread()
                        || StealthReflection.isProtectedOrSystemThread(thread)) {
                    continue;
                }
                String tCls = thread.getClass().getName();
                Object runnable = StealthReflection.readField(thread, "target", null);
                String rCls = runnable != null ? runnable.getClass().getName() : null;
                if (tCls.startsWith(modPkg) || (rCls != null && rCls.startsWith(modPkg))) {
                    if (throttleRogueJavaThread(thread)) {
                        count++;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return count;
    }

    private static boolean ensureThreadApiReady() {
        if (threadApiInitialized) {
            return threadApiReady;
        }
        synchronized (INIT_LOCK) {
            if (threadApiInitialized) {
                return threadApiReady;
            }
            try {
                if (StandardNativeShield.isWindows64()) {
                    long k32 = WinBase.GetModuleHandle("kernel32.dll");
                    if (k32 != 0L) {
                        fnOpenThread = WinBase.GetProcAddress(k32, "OpenThread");
                        fnSetThreadPriority = WinBase.GetProcAddress(k32, "SetThreadPriority");
                        fnSetThreadAffinityMask = WinBase.GetProcAddress(k32, "SetThreadAffinityMask");
                        fnCloseHandle = WinBase.GetProcAddress(k32, "CloseHandle");
                        threadApiReady = fnOpenThread != 0L && fnSetThreadPriority != 0L && fnCloseHandle != 0L;
                    }
                }
            } catch (Throwable ignored) {
                threadApiReady = false;
            } finally {
                threadApiInitialized = true;
            }
            return threadApiReady;
        }
    }

    private static int resolveWindowsThreadId(Thread thread) {
        if (thread == null || UNSAFE == null || !StandardNativeShield.isWindows64()) {
            return 0;
        }
        if (!osThreadInitialized) {
            synchronized (INIT_LOCK) {
                if (!osThreadInitialized) {
                    try {
                        probeOsThreadLayout();
                    } catch (Throwable ignored) {
                    } finally {
                        osThreadInitialized = true;
                    }
                }
            }
        }
        if (offThreadEetop <= 0L || offJavaThreadOsThread < 0L || offOsThreadId < 0L) {
            return 0;
        }
        try {
            long javaThread = UNSAFE.getLong(thread, offThreadEetop);
            if (javaThread == 0L || !StandardNativeShield.isMemoryAccessible(javaThread + offJavaThreadOsThread, 8L, false)) {
                return 0;
            }
            long osThread = UNSAFE.getLong(javaThread + offJavaThreadOsThread);
            if (osThread == 0L || !StandardNativeShield.isMemoryAccessible(osThread + offOsThreadId, 4L, false)) {
                return 0;
            }
            int tid = UNSAFE.getInt(osThread + offOsThreadId);
            return tid > 0 ? tid : 0;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static void probeOsThreadLayout() {
        if (StealthReflection.ensureUnsafe() && StealthReflection.mhObjectFieldOffset != null) {
            try {
                Field f = Thread.class.getDeclaredField("eetop");
                offThreadEetop = (long) StealthReflection.mhObjectFieldOffset.invoke(
                        StealthReflection.unsafeInstance, f);
            } catch (Throwable ignored) {
            }
        }
        long pStructs = MetaspaceSurgery.readExportGlobalPtr("gHotSpotVMStructs");
        int sTypeNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryTypeNameOffset");
        int sFieldNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryFieldNameOffset");
        int sIsStaticOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryIsStaticOffset");
        int sOffsetOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryOffsetOffset");
        int sStride = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryArrayStride");
        if (pStructs == 0L || sTypeNameOff < 0 || sFieldNameOff < 0
                || sIsStaticOff < 0 || sOffsetOff < 0 || sStride <= 0) {
            return;
        }
        for (int i = 0; i < 16384; i++) {
            long entry = pStructs + (long) i * sStride;
            if (!StandardNativeShield.isMemoryAccessible(entry, sStride, false)) {
                break;
            }
            long fieldNamePtr = UNSAFE.getLong(entry + sFieldNameOff);
            if (fieldNamePtr == 0L) {
                break;
            }
            if (UNSAFE.getInt(entry + sIsStaticOff) != 0) {
                continue;
            }
            String typeName = MetaspaceSurgery.readCString(UNSAFE.getLong(entry + sTypeNameOff));
            String fieldName = MetaspaceSurgery.readCString(fieldNamePtr);
            long off = UNSAFE.getLong(entry + sOffsetOff);
            if ("JavaThread".equals(typeName) && "_osthread".equals(fieldName)) {
                offJavaThreadOsThread = off;
            } else if ("OSThread".equals(typeName) && "_thread_id".equals(fieldName)) {
                offOsThreadId = off;
            }
        }
    }
}
