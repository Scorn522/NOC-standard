package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import org.lwjgl.system.JNI;
import org.lwjgl.system.MemoryUtil;
import org.lwjgl.system.windows.WinBase;
import sun.misc.Unsafe;

/**
 * Technique 5 (Wave 3A): CPU Hardware Write Watchpoint ({@code DR3} Write-Only) +
 * Pure x64 Vectored Exception Handler ({@code VEH}).
 *
 * <p>Arms a short-window write-only debug register watchpoint ({@code DR3}) on suspicious
 * native or self-calibrated HotSpot heap addresses. Any thread (interpreter, C2 nmethod, or
 * foreign native DLL) writing to that address raises {@code STATUS_SINGLE_STEP} on the exact
 * writing instruction, where our zero-allocation x64 VEH handler records {@code [TID, RIP, DR6, RSP]},
 * immediately clears {@code DR3/DR6/DR7} + sets {@code EFlags.RF}, and returns
 * {@code EXCEPTION_CONTINUE_EXECUTION} so the process never stalls or crashes.
 */
final class HardwareWatchpointTrap {
    private static final Unsafe UNSAFE = StandardNativeShield.sharedUnsafe();
    private static final Object INIT_LOCK = new Object();
    private static final Object WATCH_LOCK = new Object();

    private static final int MEM_COMMIT = 0x1000;
    private static final int MEM_RESERVE = 0x2000;
    private static final int PAGE_READWRITE = 0x04;
    private static final int PAGE_EXECUTE_READ = 0x20;
    private static final int WIN64_CONTEXT_SIZE = 1232;
    private static final int CONTEXT_DEBUG_REGISTERS = 0x00100010;
    private static final int THREAD_ACCESS_DR = 0x001A; // SUSPEND_RESUME | GET_CONTEXT | SET_CONTEXT
    private static final int GET_MODULE_HANDLE_EX_FROM_ADDR_UNCHANGED = 0x00000006;

    // Telemetry offsets inside dataPage (4096 bytes RW):
    // +0x00 long  armedAddr (non-zero when trap is live)
    // +0x08 int   hitCount
    // +0x0C int   culpritTid
    // +0x10 long  culpritRip
    // +0x18 long  culpritDr6
    // +0x20 long  culpritRsp
    // +0x28 long  culpritDr3
    private static final long OFF_ARMED_ADDR = 0x00L;
    private static final long OFF_HIT_COUNT = 0x08L;
    private static final long OFF_CULPRIT_TID = 0x0CL;
    private static final long OFF_CULPRIT_RIP = 0x10L;
    private static final long OFF_CULPRIT_DR6 = 0x18L;
    private static final long OFF_CULPRIT_RSP = 0x20L;
    private static final long OFF_CULPRIT_DR3 = 0x28L;

    private static final int SENTINEL_MAGIC = 0x5A3C7E19;
    private static final int SENTINEL_MAGIC2 = 0x2F8B4D61;

    private static volatile boolean apiInitialized;
    private static volatile boolean apiReady;

    private static volatile long fnVirtualAlloc;
    private static volatile long fnVirtualProtect;
    private static volatile long fnFlushInstructionCache;
    private static volatile long fnGetCurrentProcess;
    private static volatile long fnAddVeh;
    private static volatile long fnOpenThread;
    private static volatile long fnSuspendThread;
    private static volatile long fnResumeThread;
    private static volatile long fnCloseHandle;
    private static volatile long fnGetThreadContext;
    private static volatile long fnSetThreadContext;
    private static volatile long fnGetModuleHandleExA;
    private static volatile long fnGetModuleFileNameA;

    private static volatile long hCurrentProcess = -1L;
    private static volatile long dataPage;
    private static volatile long vehSlab;
    private static volatile long vehHandle;
    private static volatile long activeArmedAddr;

    private static volatile boolean heapLayoutProbed;
    private static volatile boolean heapLayoutReady;
    private static volatile boolean heapCompressedOops = true;
    private static volatile long narrowOopBase;
    private static volatile int narrowOopShift;

    private static volatile boolean codeBlobLayoutProbed;
    private static volatile boolean codeBlobLayoutReady;
    private static volatile long offCodeBlobCodeBegin = -1L;
    private static volatile long offCodeBlobCodeEnd = -1L;
    private static volatile long offCompiledMethodMethod = -1L;

    private static final AtomicBoolean ASYNC_PROBE_RUNNING = new AtomicBoolean();
    private static volatile long lastAsyncProbeNanos;

    private static final class SentinelHolder {
        @SuppressWarnings("unused")
        final int magic = SENTINEL_MAGIC;
        @SuppressWarnings("unused")
        final int magic2 = SENTINEL_MAGIC2;
    }

    record CompiledCulprit(
            Class<?> ownerClass,
            String methodName,
            String descriptor,
            long methodPtr,
            long codeBegin,
            long codeEnd) {}

    record WatchpointHit(
            int hitCount,
            int culpritTid,
            long culpritRip,
            long culpritDr6,
            long culpritRsp,
            long watchedAddr,
            Thread culpritJavaThread,
            String culpritModuleName,
            CompiledCulprit compiledCulprit) {}

    private HardwareWatchpointTrap() {}

    static boolean isOwnActiveWatchpoint(long dr3Addr) {
        long active = activeArmedAddr;
        return active != 0L && dr3Addr == active;
    }

    static boolean isReady() {
        return ensureVehReady();
    }

    static boolean isHeapAddressResolutionReady() {
        return ensureHeapAddressLayout();
    }

    static long resolveObjectFieldAddress(Object obj, long fieldOffset) {
        if (obj == null || fieldOffset <= 0L || UNSAFE == null
                || !StandardNativeShield.isWindows64()
                || !ensureHeapAddressLayout()) {
            return 0L;
        }
        long objAddr = resolveRawObjectAddress(obj);
        if (objAddr == 0L) {
            return 0L;
        }
        long addr = objAddr + fieldOffset;
        return StandardNativeShield.isMemoryAccessible(addr, 4L, true) ? addr : 0L;
    }

    static Object materializeHeapObject(long rawOop) {
        if (UNSAFE == null || Long.compareUnsigned(rawOop, 0x10000L) <= 0 || (rawOop & 7L) != 0L
                || !ensureHeapAddressLayout()
                || !StandardNativeShield.isMemoryAccessible(rawOop, 16L, false)) {
            return null;
        }
        Object[] box = new Object[1];
        long slotOff = Unsafe.ARRAY_OBJECT_BASE_OFFSET;
        if (!heapCompressedOops) {
            UNSAFE.putLong(box, slotOff, rawOop);
        } else {
            long delta = rawOop - narrowOopBase;
            long alignMask = (1L << narrowOopShift) - 1L;
            if (delta < 0L || (delta & alignMask) != 0L) {
                return null;
            }
            long narrow = delta >>> narrowOopShift;
            if (narrow == 0L || narrow > 0xFFFFFFFFL) {
                return null;
            }
            UNSAFE.putInt(box, slotOff, (int) narrow);
        }
        Object result = box[0];
        box[0] = null;
        return result;
    }

    static WatchpointHit watchObjectFieldShortWindow(
            Object obj,
            Field field,
            Collection<Thread> targetThreads,
            long maxWaitMs,
            boolean autoThrottleCulprit,
            Runnable onArmed) {
        return watchObjectFieldShortWindow(
                obj, field, targetThreads, maxWaitMs, autoThrottleCulprit, onArmed, null);
    }

    static WatchpointHit watchObjectFieldShortWindow(
            Object obj,
            Field field,
            Collection<Thread> targetThreads,
            long maxWaitMs,
            boolean autoThrottleCulprit,
            Runnable onArmed,
            Collection<Class<?>> extraCandidateClasses) {
        if (obj == null || field == null) {
            return null;
        }
        long fieldOff = StealthReflection.objectFieldOffset(field);
        long watchAddr = resolveObjectFieldAddress(obj, fieldOff);
        if (watchAddr == 0L) {
            return null;
        }
        Set<Class<?>> candidates = Collections.newSetFromMap(new IdentityHashMap<>());
        Class<?> declCls = field.getDeclaringClass();
        if (declCls != null && !StealthReflection.isTrustedVanillaClass(declCls)
                && !StealthReflection.isSystemOrEngineClass(declCls)) {
            candidates.add(declCls);
            candidates.addAll(MetaspaceSurgery.collectClassesSharingModViaCld(declCls, 64));
        }
        if (extraCandidateClasses != null) {
            for (Class<?> c : extraCandidateClasses) {
                if (c != null) {
                    candidates.add(c);
                }
            }
        }
        Class<?> ft = field.getType();
        int widthBytes = (ft == long.class || ft == double.class || !ft.isPrimitive()) ? 8 : 4;
        WatchpointHit hit = watchAddressInternal(
                watchAddr, widthBytes, targetThreads, maxWaitMs, autoThrottleCulprit, onArmed, field, candidates);
        if (hit != null && hit.culpritJavaThread() != null
                && !StealthReflection.isTrustedVanillaClass(field.getDeclaringClass())
                && !StealthReflection.isSystemOrEngineClass(field.getDeclaringClass())) {
            List<Class<?>> extraWriters = new ArrayList<>();
            extraWriters.add(hit.culpritJavaThread().getClass());
            if (hit.compiledCulprit() != null) {
                extraWriters.add(hit.compiledCulprit().ownerClass());
            }
            WriteSiteVaporizer.vaporizeWritesToField(
                    field.getDeclaringClass(),
                    field.getName(),
                    StealthReflection.jvmTypeDescriptor(field.getType()),
                    extraWriters,
                    true);
        }
        return hit;
    }

    static boolean scheduleAsyncFieldWatch(Object owner, Field field, Collection<Class<?>> extraClasses) {
        if (!StandardNativeShield.isWindows64() || owner == null || field == null
                || !isReady() || !isHeapAddressResolutionReady()) {
            return false;
        }
        long now = System.nanoTime();
        if (now - lastAsyncProbeNanos < 3_000_000_000L) {
            return false;
        }
        if (!ASYNC_PROBE_RUNNING.compareAndSet(false, true)) {
            return false;
        }
        lastAsyncProbeNanos = now;
        List<Class<?>> snapshotExtra = extraClasses != null ? new ArrayList<>(extraClasses) : null;
        Thread probeThread = new Thread(() -> {
            try {
                watchObjectFieldShortWindow(owner, field, null, 120L, true, null, snapshotExtra);
            } catch (Throwable ignored) {
            } finally {
                ASYNC_PROBE_RUNNING.set(false);
            }
        }, "Noc-Watchpoint-Probe");
        probeThread.setDaemon(true);
        probeThread.start();
        return true;
    }

    static WatchpointHit watchAddressShortWindow(
            long watchAddr,
            int widthBytes,
            Collection<Thread> targetThreads,
            long maxWaitMs,
            boolean autoThrottleCulprit,
            Runnable onArmed) {
        return watchAddressInternal(
                watchAddr, widthBytes, targetThreads, maxWaitMs, autoThrottleCulprit, onArmed, null, null);
    }

    private static WatchpointHit watchAddressInternal(
            long watchAddr,
            int widthBytes,
            Collection<Thread> targetThreads,
            long maxWaitMs,
            boolean autoThrottleCulprit,
            Runnable onArmed,
            Field watchedField,
            Collection<Class<?>> candidateHintClasses) {
        if (watchAddr == 0L || UNSAFE == null
                || !StandardNativeShield.isWindows64()
                || !ensureVehReady()) {
            return null;
        }
        int width = widthBytes == 8 ? 8 : 4;
        if ((watchAddr & (width - 1L)) != 0L) {
            watchAddr &= ~3L;
            width = 4;
        }
        if (!StandardNativeShield.isMemoryAccessible(watchAddr, width, false)) {
            return null;
        }
        long clampedWait = Math.max(10L, Math.min(500L, maxWaitMs));

        synchronized (WATCH_LOCK) {
            java.util.Map<Integer, Thread> armedThreads = new java.util.LinkedHashMap<>();
            int hitCount = 0;
            int culpritTid = 0;
            long culpritRip = 0L;
            long culpritDr6 = 0L;
            long culpritRsp = 0L;
            try {
                UNSAFE.putLong(dataPage + OFF_ARMED_ADDR, 0L);
                UNSAFE.putInt(dataPage + OFF_HIT_COUNT, 0);
                UNSAFE.putInt(dataPage + OFF_CULPRIT_TID, 0);
                UNSAFE.putLong(dataPage + OFF_CULPRIT_RIP, 0L);
                UNSAFE.putLong(dataPage + OFF_CULPRIT_DR6, 0L);
                UNSAFE.putLong(dataPage + OFF_CULPRIT_RSP, 0L);
                UNSAFE.putLong(dataPage + OFF_CULPRIT_DR3, 0L);
                UNSAFE.putLong(dataPage + OFF_ARMED_ADDR, watchAddr);
                activeArmedAddr = watchAddr;
                UNSAFE.storeFence();

                Collection<Thread> candidates = targetThreads != null
                        ? targetThreads
                        : Thread.getAllStackTraces().keySet();
                Thread self = Thread.currentThread();
                for (Thread t : candidates) {
                    if (armedThreads.size() >= 16) {
                        break;
                    }
                    if (t == null || t == self || !t.isAlive()
                            || StealthReflection.isProtectedOrSystemThread(t)) {
                        continue;
                    }
                    int osTid = PageGuardAndThreadShield.resolveWindowsThreadId(t);
                    if (osTid > 0 && !armedThreads.containsKey(osTid)) {
                        if (armThreadDr3(osTid, watchAddr, width)) {
                            armedThreads.put(osTid, t);
                        }
                    }
                }
                if (armedThreads.isEmpty()) {
                    return null;
                }
                if (onArmed != null) {
                    try {
                        onArmed.run();
                    } catch (Throwable ignored) {
                    }
                }
                long deadline = System.nanoTime() + clampedWait * 1_000_000L;
                while (System.nanoTime() < deadline) {
                    UNSAFE.loadFence();
                    hitCount = UNSAFE.getInt(dataPage + OFF_HIT_COUNT);
                    if (hitCount > 0) {
                        break;
                    }
                    try {
                        Thread.sleep(2L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                UNSAFE.loadFence();
                hitCount = UNSAFE.getInt(dataPage + OFF_HIT_COUNT);
                if (hitCount > 0) {
                    culpritTid = UNSAFE.getInt(dataPage + OFF_CULPRIT_TID);
                    culpritRip = UNSAFE.getLong(dataPage + OFF_CULPRIT_RIP);
                    culpritDr6 = UNSAFE.getLong(dataPage + OFF_CULPRIT_DR6);
                    culpritRsp = UNSAFE.getLong(dataPage + OFF_CULPRIT_RSP);
                }
            } finally {
                activeArmedAddr = 0L;
                if (dataPage != 0L) {
                    UNSAFE.putLong(dataPage + OFF_ARMED_ADDR, 0L);
                }
                UNSAFE.storeFence();
                for (int osTid : armedThreads.keySet()) {
                    disarmThreadDr3(osTid);
                }
            }

            if (hitCount <= 0) {
                return null;
            }
            Thread culpritThread = armedThreads.get(culpritTid);
            if (culpritThread == null) {
                culpritThread = findJavaThreadByOsTid(culpritTid);
            }
            String moduleName = resolveModulePathForRip(culpritRip);
            CompiledCulprit compiledCulprit = null;
            if (moduleName.isEmpty()) {
                Set<Class<?>> searchClasses = collectCulpritSearchClasses(culpritThread, candidateHintClasses);
                compiledCulprit = resolveCompiledMethodForRip(culpritRip, searchClasses);
                if (compiledCulprit != null) {
                    ConstantPoolCacheSurgery.banishMethodPtrFromJit(
                            compiledCulprit.methodPtr(),
                            compiledCulprit.ownerClass(),
                            compiledCulprit.descriptor(),
                            true);
                    if (watchedField != null
                            && !StealthReflection.isTrustedVanillaClass(watchedField.getDeclaringClass())
                            && !StealthReflection.isSystemOrEngineClass(watchedField.getDeclaringClass())) {
                        WriteSiteVaporizer.vaporizeWritesToField(
                                watchedField.getDeclaringClass(),
                                watchedField.getName(),
                                StealthReflection.jvmTypeDescriptor(watchedField.getType()),
                                List.of(compiledCulprit.ownerClass()),
                                true);
                    } else {
                        ConstMethodDataflow.neutralizeSemanticDefenseMethods(compiledCulprit.ownerClass());
                    }
                    CombatHooks.mark("standard.hwbp_jit_culprit_resolved");
                }
            }
            if (autoThrottleCulprit && culpritThread != null
                    && !StealthReflection.isProtectedOrSystemThread(culpritThread)) {
                PageGuardAndThreadShield.throttleRogueJavaThread(culpritThread);
            }
            CombatHooks.mark("standard.hwbp_watchpoint_caught");
            return new WatchpointHit(
                    hitCount,
                    culpritTid,
                    culpritRip,
                    culpritDr6,
                    culpritRsp,
                    watchAddr,
                    culpritThread,
                    moduleName,
                    compiledCulprit);
        }
    }

    private static Set<Class<?>> collectCulpritSearchClasses(
            Thread culpritThread, Collection<Class<?>> hintClasses) {
        Set<Class<?>> out = Collections.newSetFromMap(new IdentityHashMap<>());
        if (hintClasses != null) {
            for (Class<?> c : hintClasses) {
                if (c != null && !StealthReflection.isTrustedVanillaClass(c)
                        && !StealthReflection.isSystemOrEngineClass(c)) {
                    out.add(c);
                }
            }
        }
        if (culpritThread != null) {
            Class<?> tCls = culpritThread.getClass();
            if (!StealthReflection.isTrustedVanillaClass(tCls) && !StealthReflection.isSystemOrEngineClass(tCls)) {
                out.add(tCls);
            }
            Object runnable = StealthReflection.readField(culpritThread, "target", null);
            if (runnable != null) {
                Class<?> rCls = runnable.getClass();
                if (!StealthReflection.isTrustedVanillaClass(rCls) && !StealthReflection.isSystemOrEngineClass(rCls)) {
                    out.add(rCls);
                }
            }
            try {
                ClassLoader loader = Thread.currentThread().getContextClassLoader();
                for (StackTraceElement ste : culpritThread.getStackTrace()) {
                    if (ste == null || ste.getClassName() == null
                            || StealthReflection.isSystemOrEnginePackage(ste.getClassName())) {
                        continue;
                    }
                    try {
                        Class<?> resolved = loader != null
                                ? Class.forName(ste.getClassName(), false, loader)
                                : Class.forName(ste.getClassName());
                        if (!StealthReflection.isTrustedVanillaClass(resolved)
                                && !StealthReflection.isSystemOrEngineClass(resolved)) {
                            out.add(resolved);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return out;
    }

    static CompiledCulprit resolveCompiledMethodForRip(long rip, Collection<Class<?>> candidateClasses) {
        if (Long.compareUnsigned(rip, 0x10000L) <= 0
                || candidateClasses == null || candidateClasses.isEmpty()
                || !ensureCodeBlobLayout()) {
            return null;
        }
        long offCode = MetaspaceSurgery.offMethodCode();
        if (offCode < 0L) {
            return null;
        }
        long maxBlobOff = Math.max(Math.max(offCodeBlobCodeBegin, offCodeBlobCodeEnd), offCompiledMethodMethod);
        int inspected = 0;
        for (Class<?> cls : candidateClasses) {
            if (inspected++ >= 96 || cls == null || cls.isInterface() || cls.isArray() || cls.isPrimitive()
                    || StealthReflection.isTrustedVanillaClass(cls)
                    || StealthReflection.isSystemOrEngineClass(cls)) {
                continue;
            }
            for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) {
                    continue;
                }
                String mName = m.getName();
                String desc = StealthReflection.jvmMethodDescriptor(m);
                long mp = MetaspaceSurgery.methodAddress(cls, mName, desc);
                if (mp == 0L || !StandardNativeShield.isMemoryAccessible(mp + offCode, 8L, false)) {
                    continue;
                }
                long blob = UNSAFE.getLong(mp + offCode);
                if (Long.compareUnsigned(blob, 0x10000L) <= 0
                        || !StandardNativeShield.isMemoryAccessible(blob, maxBlobOff + 8L, false)) {
                    continue;
                }
                long begin = UNSAFE.getLong(blob + offCodeBlobCodeBegin);
                long end = UNSAFE.getLong(blob + offCodeBlobCodeEnd);
                if (begin != 0L && Long.compareUnsigned(end, begin) > 0
                        && Long.compareUnsigned(rip, begin) >= 0
                        && Long.compareUnsigned(rip, end) < 0) {
                    if (offCompiledMethodMethod >= 0L && UNSAFE.getLong(blob + offCompiledMethodMethod) != mp) {
                        continue;
                    }
                    return new CompiledCulprit(cls, mName, desc, mp, begin, end);
                }
            }
        }
        return null;
    }

    private static boolean ensureCodeBlobLayout() {
        if (codeBlobLayoutProbed) {
            return codeBlobLayoutReady;
        }
        synchronized (INIT_LOCK) {
            if (codeBlobLayoutProbed) {
                return codeBlobLayoutReady;
            }
            try {
                if (UNSAFE == null || !MetaspaceSurgery.ensureInitialized()) {
                    return false;
                }
                long pStructs = MetaspaceSurgery.readExportGlobalPtr("gHotSpotVMStructs");
                int sTypeNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryTypeNameOffset");
                int sFieldNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryFieldNameOffset");
                int sIsStaticOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryIsStaticOffset");
                int sOffsetOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryOffsetOffset");
                int sStride = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryArrayStride");
                if (pStructs == 0L || sTypeNameOff < 0 || sFieldNameOff < 0
                        || sIsStaticOff < 0 || sOffsetOff < 0 || sStride <= 0) {
                    return false;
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
                    if (typeName == null || fieldName == null) {
                        continue;
                    }
                    long off = UNSAFE.getLong(entry + sOffsetOff);
                    if ("CodeBlob".equals(typeName)) {
                        if ("_code_begin".equals(fieldName)) {
                            offCodeBlobCodeBegin = off;
                        } else if ("_code_end".equals(fieldName)) {
                            offCodeBlobCodeEnd = off;
                        }
                    } else if (("CompiledMethod".equals(typeName) || "nmethod".equals(typeName))
                            && "_method".equals(fieldName) && offCompiledMethodMethod < 0L) {
                        offCompiledMethodMethod = off;
                    }
                }
                codeBlobLayoutReady = offCodeBlobCodeBegin >= 0L
                        && offCodeBlobCodeEnd >= 0L
                        && MetaspaceSurgery.offMethodCode() >= 0L;
            } catch (Throwable ignored) {
                codeBlobLayoutReady = false;
            } finally {
                codeBlobLayoutProbed = true;
            }
            return codeBlobLayoutReady;
        }
    }

    static boolean armThreadDr3(int osTid, long watchAddr, int widthBytes) {
        if (osTid <= 0 || watchAddr == 0L || !ensureVehReady()) {
            return false;
        }
        return updateRemoteThreadDr3(osTid, true, watchAddr, widthBytes);
    }

    static boolean disarmThreadDr3(int osTid) {
        if (osTid <= 0 || !ensureVehReady()) {
            return false;
        }
        return updateRemoteThreadDr3(osTid, false, 0L, 4);
    }

    private static boolean updateRemoteThreadDr3(int osTid, boolean arm, long watchAddr, int widthBytes) {
        long hThread = JNI.invokePP((long) THREAD_ACCESS_DR, 0, osTid, fnOpenThread);
        if (hThread == 0L) {
            return false;
        }
        long rawCtx = 0L;
        boolean suspended = false;
        try {
            if (JNI.invokePI(hThread, fnSuspendThread) == -1) {
                return false;
            }
            suspended = true;
            rawCtx = MemoryUtil.nmemAlloc(WIN64_CONTEXT_SIZE + 16L);
            if (rawCtx == 0L) {
                return false;
            }
            long ctx = (rawCtx + 15L) & ~15L;
            MemoryUtil.memSet(ctx, 0, WIN64_CONTEXT_SIZE);
            UNSAFE.putInt(ctx + 0x30L, CONTEXT_DEBUG_REGISTERS);
            if (JNI.invokePPI(hThread, ctx, fnGetThreadContext) == 0) {
                return false;
            }
            long dr6 = UNSAFE.getLong(ctx + 0x68L);
            long dr7 = UNSAFE.getLong(ctx + 0x70L);
            if (arm) {
                // DR3 bits: L3 (bit 6 = 0x40), RW3 = 01 write-only (bit 28),
                // LEN3 = 11 for 4B (0xC000_0000) -> 0xD000_0040L;
                // LEN3 = 10 for 8B (0x8000_0000) -> 0x9000_0040L.
                long lenRwBits = (widthBytes == 8) ? 0x90000040L : 0xD0000040L;
                UNSAFE.putLong(ctx + 0x60L, watchAddr);
                UNSAFE.putLong(ctx + 0x68L, dr6 & ~8L);
                UNSAFE.putLong(ctx + 0x70L, (dr7 & ~0xF00000C0L) | lenRwBits);
            } else {
                UNSAFE.putLong(ctx + 0x60L, 0L);
                UNSAFE.putLong(ctx + 0x68L, dr6 & ~8L);
                UNSAFE.putLong(ctx + 0x70L, dr7 & ~0xF00000C0L);
            }
            UNSAFE.putInt(ctx + 0x30L, CONTEXT_DEBUG_REGISTERS);
            return JNI.invokePPI(hThread, ctx, fnSetThreadContext) != 0;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (rawCtx != 0L) {
                MemoryUtil.nmemFree(rawCtx);
            }
            if (suspended) {
                JNI.invokePI(hThread, fnResumeThread);
            }
            JNI.invokePI(hThread, fnCloseHandle);
        }
    }

    private static Thread findJavaThreadByOsTid(int tid) {
        if (tid <= 0) {
            return null;
        }
        try {
            for (Thread t : Thread.getAllStackTraces().keySet()) {
                if (t != null && PageGuardAndThreadShield.resolveWindowsThreadId(t) == tid) {
                    return t;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String resolveModulePathForRip(long rip) {
        if (rip == 0L || fnGetModuleHandleExA == 0L || fnGetModuleFileNameA == 0L) {
            return "";
        }
        long modPtr = 0L;
        long pathBuf = 0L;
        try {
            modPtr = MemoryUtil.nmemAlloc(8L);
            pathBuf = MemoryUtil.nmemAlloc(512L);
            if (modPtr == 0L || pathBuf == 0L) {
                return "";
            }
            UNSAFE.putLong(modPtr, 0L);
            if (JNI.invokePPI(GET_MODULE_HANDLE_EX_FROM_ADDR_UNCHANGED, rip, modPtr, fnGetModuleHandleExA) == 0) {
                return "";
            }
            long hMod = UNSAFE.getLong(modPtr);
            if (hMod == 0L) {
                return "";
            }
            int len = JNI.invokePPI(hMod, pathBuf, 512, fnGetModuleFileNameA);
            if (len <= 0 || len >= 512) {
                return "";
            }
            return MemoryUtil.memASCII(pathBuf, len);
        } catch (Throwable ignored) {
            return "";
        } finally {
            if (modPtr != 0L) MemoryUtil.nmemFree(modPtr);
            if (pathBuf != 0L) MemoryUtil.nmemFree(pathBuf);
        }
    }

    private static boolean ensureVehReady() {
        if (apiInitialized) {
            return apiReady;
        }
        synchronized (INIT_LOCK) {
            if (apiInitialized) {
                return apiReady;
            }
            try {
                if (!StandardNativeShield.isWindows64() || UNSAFE == null) {
                    return false;
                }
                long k32 = WinBase.GetModuleHandle("kernel32.dll");
                if (k32 == 0L) {
                    return false;
                }
                fnVirtualAlloc = WinBase.GetProcAddress(k32, "VirtualAlloc");
                fnVirtualProtect = WinBase.GetProcAddress(k32, "VirtualProtect");
                fnFlushInstructionCache = WinBase.GetProcAddress(k32, "FlushInstructionCache");
                fnGetCurrentProcess = WinBase.GetProcAddress(k32, "GetCurrentProcess");
                fnAddVeh = WinBase.GetProcAddress(k32, "AddVectoredExceptionHandler");
                fnOpenThread = WinBase.GetProcAddress(k32, "OpenThread");
                fnSuspendThread = WinBase.GetProcAddress(k32, "SuspendThread");
                fnResumeThread = WinBase.GetProcAddress(k32, "ResumeThread");
                fnCloseHandle = WinBase.GetProcAddress(k32, "CloseHandle");
                fnGetThreadContext = WinBase.GetProcAddress(k32, "GetThreadContext");
                fnSetThreadContext = WinBase.GetProcAddress(k32, "SetThreadContext");
                fnGetModuleHandleExA = WinBase.GetProcAddress(k32, "GetModuleHandleExA");
                fnGetModuleFileNameA = WinBase.GetProcAddress(k32, "GetModuleFileNameA");
                if (fnVirtualAlloc == 0L || fnVirtualProtect == 0L || fnFlushInstructionCache == 0L
                        || fnAddVeh == 0L || fnOpenThread == 0L || fnSuspendThread == 0L
                        || fnResumeThread == 0L || fnCloseHandle == 0L
                        || fnGetThreadContext == 0L || fnSetThreadContext == 0L) {
                    return false;
                }
                hCurrentProcess = fnGetCurrentProcess != 0L ? JNI.invokeP(fnGetCurrentProcess) : -1L;
                if (hCurrentProcess == 0L) {
                    hCurrentProcess = -1L;
                }
                dataPage = JNI.invokePPP(0L, 4096L, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, fnVirtualAlloc);
                vehSlab = JNI.invokePPP(0L, 4096L, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, fnVirtualAlloc);
                if (dataPage == 0L || vehSlab == 0L) {
                    return false;
                }
                MemoryUtil.memSet(dataPage, 0, 4096L);
                byte[] code = buildVehHandlerMachineCode(dataPage);
                for (int i = 0; i < code.length; i++) {
                    UNSAFE.putByte(vehSlab + i, code[i]);
                }
                UNSAFE.storeFence();
                long oldProtPtr = MemoryUtil.nmemAlloc(4L);
                try {
                    if (JNI.invokePPPI(vehSlab, 4096L, PAGE_EXECUTE_READ, oldProtPtr, fnVirtualProtect) == 0) {
                        return false;
                    }
                } finally {
                    MemoryUtil.nmemFree(oldProtPtr);
                }
                JNI.invokePPPI(hCurrentProcess, vehSlab, 4096L, fnFlushInstructionCache);
                vehHandle = JNI.invokePP(1, vehSlab, fnAddVeh);
                apiReady = vehHandle != 0L;
            } catch (Throwable ignored) {
                apiReady = false;
            } finally {
                apiInitialized = true;
            }
            return apiReady;
        }
    }

    /**
     * Builds position-independent Windows x64 VEH machine code that inspects EXCEPTION_SINGLE_STEP
     * caused by DR3 matching {@code dataPage + 0x00}, logs telemetry, disarms DR3/DR6/DR7 + sets
     * {@code EFlags.RF}, and continues execution safely.
     */
    private static byte[] buildVehHandlerMachineCode(long telemetryPage) {
        class Emitter {
            final byte[] buf = new byte[256];
            int pos;

            void emit(int... bytes) {
                for (int b : bytes) {
                    buf[pos++] = (byte) b;
                }
            }

            void emitImm64(long v) {
                for (int i = 0; i < 8; i++) {
                    buf[pos++] = (byte) ((v >>> (i * 8)) & 0xFFL);
                }
            }

            int reserveRel8Branch(int opcode) {
                buf[pos++] = (byte) opcode;
                int dispPos = pos;
                buf[pos++] = 0;
                return dispPos;
            }

            void patchRel8ToHere(int dispPos) {
                int rel = pos - (dispPos + 1);
                if (rel < -128 || rel > 127) {
                    throw new IllegalStateException("rel8 branch out of range: " + rel);
                }
                buf[dispPos] = (byte) rel;
            }

            byte[] toByteArray() {
                byte[] out = new byte[pos];
                System.arraycopy(buf, 0, out, 0, pos);
                return out;
            }
        }

        Emitter e = new Emitter();
        // mov rax, [rcx] ; ExceptionRecord
        e.emit(0x48, 0x8B, 0x01);
        // cmp dword ptr [rax], 0x80000004 ; STATUS_SINGLE_STEP
        e.emit(0x81, 0x38, 0x04, 0x00, 0x00, 0x80);
        int jNotSingleStep = e.reserveRel8Branch(0x75); // jne pass_on

        // mov rdx, [rcx+8] ; ContextRecord
        e.emit(0x48, 0x8B, 0x51, 0x08);
        // mov r8, [rdx+0x68] ; Dr6
        e.emit(0x4C, 0x8B, 0x42, 0x68);
        // test r8b, 0x08 ; DR6.B3
        e.emit(0x41, 0xF6, 0xC0, 0x08);
        int jNotDr3 = e.reserveRel8Branch(0x74); // jz pass_on

        // movabs r9, telemetryPage
        e.emit(0x49, 0xB9);
        e.emitImm64(telemetryPage);
        // mov r10, [r9] ; armedAddr
        e.emit(0x4D, 0x8B, 0x11);
        // test r10, r10
        e.emit(0x4D, 0x85, 0xD2);
        int jNoArmedAddr = e.reserveRel8Branch(0x74); // jz pass_on

        // cmp [rdx+0x60], r10 ; Context.Dr3 == armedAddr
        e.emit(0x4C, 0x39, 0x52, 0x60);
        int jWrongDr3 = e.reserveRel8Branch(0x75); // jne pass_on

        // mov eax, dword ptr gs:[0x48] ; TEB.ClientId.UniqueThread
        e.emit(0x65, 0x8B, 0x04, 0x25, 0x48, 0x00, 0x00, 0x00);
        // mov [r9+0x0C], eax ; culpritTid
        e.emit(0x41, 0x89, 0x41, 0x0C);
        // mov rax, [rdx+0xF8] ; Context.Rip
        e.emit(0x48, 0x8B, 0x82, 0xF8, 0x00, 0x00, 0x00);
        // mov [r9+0x10], rax ; culpritRip
        e.emit(0x49, 0x89, 0x41, 0x10);
        // mov [r9+0x18], r8 ; culpritDr6
        e.emit(0x4D, 0x89, 0x41, 0x18);
        // mov rax, [rdx+0x98] ; Context.Rsp
        e.emit(0x48, 0x8B, 0x82, 0x98, 0x00, 0x00, 0x00);
        // mov [r9+0x20], rax ; culpritRsp
        e.emit(0x49, 0x89, 0x41, 0x20);
        // mov [r9+0x28], r10 ; culpritDr3
        e.emit(0x4D, 0x89, 0x51, 0x28);
        // lock inc dword ptr [r9+0x08] ; hitCount++
        e.emit(0xF0, 0x41, 0xFF, 0x41, 0x08);

        // xor eax, eax ; clear Context.Dr3
        e.emit(0x31, 0xC0);
        e.emit(0x48, 0x89, 0x42, 0x60);
        // and qword ptr [rdx+0x68], -9 ; clear DR6.B3
        e.emit(0x48, 0x83, 0x62, 0x68, 0xF7);
        // movabs r10, ~0xF00000C0L ; clear DR3 enable/rw/len bits in DR7
        e.emit(0x49, 0xBA);
        e.emitImm64(~0xF00000C0L);
        e.emit(0x4C, 0x21, 0x52, 0x70);
        // or dword ptr [rdx+0x44], 0x10000 ; set EFlags.RF so execution resumes cleanly
        e.emit(0x81, 0x4A, 0x44, 0x00, 0x00, 0x01, 0x00);
        // mov eax, -1 ; EXCEPTION_CONTINUE_EXECUTION
        e.emit(0xB8, 0xFF, 0xFF, 0xFF, 0xFF);
        e.emit(0xC3);

        // pass_on:
        e.patchRel8ToHere(jNotSingleStep);
        e.patchRel8ToHere(jNotDr3);
        e.patchRel8ToHere(jNoArmedAddr);
        e.patchRel8ToHere(jWrongDr3);
        // xor eax, eax ; EXCEPTION_CONTINUE_SEARCH
        e.emit(0x31, 0xC0, 0xC3);
        return e.toByteArray();
    }

    private static boolean ensureHeapAddressLayout() {
        if (heapLayoutProbed) {
            return heapLayoutReady;
        }
        synchronized (INIT_LOCK) {
            if (heapLayoutProbed) {
                return heapLayoutReady;
            }
            try {
                if (UNSAFE == null || StealthReflection.ZGC_ACTIVE
                        || !StandardNativeShield.isWindows64()
                        || !MetaspaceSurgery.ensureInitialized()) {
                    return false;
                }
                Field magicField = SentinelHolder.class.getDeclaredField("magic");
                Field magicField2 = SentinelHolder.class.getDeclaredField("magic2");
                long magicOff = StealthReflection.objectFieldOffset(magicField);
                long magicOff2 = StealthReflection.objectFieldOffset(magicField2);
                if (magicOff <= 0L || magicOff2 <= 0L) {
                    return false;
                }
                int scale = Unsafe.ARRAY_OBJECT_INDEX_SCALE;
                if (scale == 8) {
                    heapCompressedOops = false;
                } else if (scale == 4) {
                    heapCompressedOops = true;
                    if (!probeNarrowOopParams()) {
                        return false;
                    }
                } else {
                    return false;
                }
                SentinelHolder sentinel = new SentinelHolder();
                long resolved = resolveRawObjectAddress(sentinel);
                heapLayoutReady = resolved != 0L
                        && StandardNativeShield.isMemoryAccessible(resolved + magicOff, 4L, false)
                        && StandardNativeShield.isMemoryAccessible(resolved + magicOff2, 4L, false)
                        && UNSAFE.getInt(resolved + magicOff) == SENTINEL_MAGIC
                        && UNSAFE.getInt(resolved + magicOff2) == SENTINEL_MAGIC2;
            } catch (Throwable ignored) {
                heapLayoutReady = false;
            } finally {
                heapLayoutProbed = true;
            }
            return heapLayoutReady;
        }
    }

    private static boolean probeNarrowOopParams() {
        long pStructs = MetaspaceSurgery.readExportGlobalPtr("gHotSpotVMStructs");
        int sTypeNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryTypeNameOffset");
        int sFieldNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryFieldNameOffset");
        int sIsStaticOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryIsStaticOffset");
        int sAddrOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryAddressOffset");
        int sStride = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryArrayStride");
        if (pStructs == 0L || sTypeNameOff < 0 || sFieldNameOff < 0
                || sIsStaticOff < 0 || sAddrOff < 0 || sStride <= 0) {
            return false;
        }
        boolean foundBase = false;
        boolean foundShift = false;
        long base = 0L;
        int shift = 0;
        for (int i = 0; i < 16384; i++) {
            long entry = pStructs + (long) i * sStride;
            if (!StandardNativeShield.isMemoryAccessible(entry, sStride, false)) {
                break;
            }
            long fieldNamePtr = UNSAFE.getLong(entry + sFieldNameOff);
            if (fieldNamePtr == 0L) {
                break;
            }
            if (UNSAFE.getInt(entry + sIsStaticOff) == 0) {
                continue;
            }
            String fieldName = MetaspaceSurgery.readCString(fieldNamePtr);
            if (fieldName == null || !fieldName.startsWith("_narrow_oop")) {
                continue;
            }
            String typeName = MetaspaceSurgery.readCString(UNSAFE.getLong(entry + sTypeNameOff));
            if (!"CompressedOops".equals(typeName) && !"Universe".equals(typeName)) {
                continue;
            }
            long addr = UNSAFE.getLong(entry + sAddrOff);
            if (addr == 0L) {
                continue;
            }
            if ("_narrow_oop._base".equals(fieldName)) {
                if (StandardNativeShield.isMemoryAccessible(addr, 8L, false)) {
                    base = UNSAFE.getLong(addr);
                    foundBase = true;
                }
            } else if ("_narrow_oop._shift".equals(fieldName)) {
                if (StandardNativeShield.isMemoryAccessible(addr, 4L, false)) {
                    shift = UNSAFE.getInt(addr);
                    foundShift = true;
                }
            } else if ("_narrow_oop".equals(fieldName)) {
                if (StandardNativeShield.isMemoryAccessible(addr, 16L, false)) {
                    base = UNSAFE.getLong(addr);
                    shift = UNSAFE.getInt(addr + 8L);
                    foundBase = true;
                    foundShift = true;
                }
            }
            if (foundBase && foundShift) {
                break;
            }
        }
        if (foundBase && foundShift && shift >= 0 && shift <= 8) {
            narrowOopBase = base;
            narrowOopShift = shift;
            return true;
        }
        return false;
    }

    private static long resolveRawObjectAddress(Object obj) {
        if (obj == null || UNSAFE == null) {
            return 0L;
        }
        Object[] pin = new Object[]{obj};
        long slotOff = Unsafe.ARRAY_OBJECT_BASE_OFFSET;
        long addr;
        if (!heapCompressedOops) {
            addr = UNSAFE.getLong(pin, slotOff);
        } else {
            int narrow = UNSAFE.getInt(pin, slotOff);
            if (narrow == 0) {
                return 0L;
            }
            addr = narrowOopBase + ((narrow & 0xFFFFFFFFL) << narrowOopShift);
        }
        // Hold pin reachable until address calculation completes
        if (pin[0] == null) {
            return 0L;
        }
        return addr > 0x10000L ? addr : 0L;
    }
}
