package scorn.noc;

import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.lwjgl.system.JNI;
import org.lwjgl.system.MemoryStack;
import org.lwjgl.system.MemoryUtil;
import sun.misc.Unsafe;

/**
 * In-process HotSpot {@code JvmtiEnvBase} linked-list guardian and counter-disarm engine.
 *
 * <p>Calibrates {@code _next} and {@code _current_capabilities} offsets empirically from live
 * JVMTI environments on JDK 17 (Windows x64), heals Nocturne-owned environments if stripped by
 * external JVMTI blockers, and selectively clears {@code can_redefine_classes} /
 * {@code can_retransform_classes} on non-Nocturne environments only when active runtime
 * self-tampering or hostile counter-strike is triggered.
 */
final class JvmtiEnvShield {
    private static final Unsafe UNSAFE = StandardNativeShield.sharedUnsafe();
    private static final Object INIT_LOCK = new Object();

    private static final int JVMTI_MAGIC = 0x71EE;
    private static final long CAP_CAN_TAG_OBJECTS = 1L << 0;
    private static final long CAP_CAN_REDEFINE_CLASSES = 1L << 9;
    private static final long CAP_CAN_RETRANSFORM_CLASSES = 1L << 25;
    private static final long REDEFINE_CAP_MASK = CAP_CAN_REDEFINE_CLASSES | CAP_CAN_RETRANSFORM_CLASSES;
    private static final long JVMTI_GET_ENV_OFF = 48L;
    private static final long JVMTI_SET_EVENT_NOTIFICATION_MODE_OFF = 8L;
    private static final long JVMTI_DISPOSE_ENV_OFF = 1008L;
    private static final long JVMTI_ADD_CAPS_OFF = 1128L;
    private static final long JVMTI_RELINQUISH_CAPS_OFF = 1136L;
    private static final int JVMTI_ENABLE = 1;
    private static final int JVMTI_EVENT_CLASS_FILE_LOAD_HOOK = 54;

    private static volatile boolean initialized;
    private static volatile boolean ready;
    private static volatile long javaVmPtr;
    private static volatile long jvmtiVtablePtr;
    private static volatile long relMagic = Long.MIN_VALUE;
    private static volatile long relNext = Long.MIN_VALUE;
    private static volatile long nextBaseToEnvDelta = 0L;
    private static volatile long relCaps = Long.MIN_VALUE;
    private static volatile boolean prependsHead = false;

    private static final class EnvBaseline {
        final long envPtr;
        final long functionsPtr;
        volatile long expectedCapsLo;
        volatile long expectedCapsHi;

        EnvBaseline(long envPtr, long functionsPtr, long expectedCapsLo, long expectedCapsHi) {
            this.envPtr = envPtr;
            this.functionsPtr = functionsPtr;
            this.expectedCapsLo = expectedCapsLo;
            this.expectedCapsHi = expectedCapsHi;
        }
    }

    private static final Map<Long, EnvBaseline> OWN_ENVS = new ConcurrentHashMap<>();

    private JvmtiEnvShield() {}

    static boolean isReady() {
        ensureInitialized();
        return ready;
    }

    static boolean ensureInitialized() {
        if (initialized) {
            return ready;
        }
        synchronized (INIT_LOCK) {
            if (initialized) {
                return ready;
            }
            try {
                ready = calibrate();
            } catch (Throwable ignored) {
                ready = false;
            } finally {
                initialized = true;
            }
            return ready;
        }
    }

    private static long allocateRawEnv(long vmPtr) {
        if (vmPtr == 0L || UNSAFE == null || !StandardNativeShield.isMemoryAccessible(vmPtr, 8L, false)) {
            return 0L;
        }
        long vmVtable = UNSAFE.getLong(vmPtr);
        if (vmVtable == 0L || !StandardNativeShield.isMemoryAccessible(vmVtable + JVMTI_GET_ENV_OFF, 8L, false)) {
            return 0L;
        }
        long fnGetEnv = UNSAFE.getLong(vmVtable + JVMTI_GET_ENV_OFF);
        if (fnGetEnv == 0L) {
            return 0L;
        }
        try (MemoryStack stack = MemoryStack.stackPush()) {
            ByteBuffer envBuf = stack.malloc(8);
            for (int ver : new int[]{0x30010200, 0x30010100, 0x30010000}) {
                envBuf.putLong(0, 0L);
                int rc = JNI.invokePPI(vmPtr, MemoryUtil.memAddress(envBuf), ver, fnGetEnv);
                long envPtr = envBuf.getLong(0);
                if (rc == 0 && envPtr != 0L && StandardNativeShield.isMemoryAccessible(envPtr, 8L, false)) {
                    return envPtr;
                }
            }
        } catch (Throwable ignored) {
        }
        return 0L;
    }

    private static boolean callEnvCaps(long envPtr, long vtableOff, long capMask) {
        if (envPtr == 0L || UNSAFE == null || !StandardNativeShield.isMemoryAccessible(envPtr, 8L, false)) {
            return false;
        }
        long vt = UNSAFE.getLong(envPtr);
        if (vt == 0L || !StandardNativeShield.isMemoryAccessible(vt + vtableOff, 8L, false)) {
            return false;
        }
        long fn = UNSAFE.getLong(vt + vtableOff);
        if (fn == 0L) {
            return false;
        }
        try (MemoryStack stack = MemoryStack.stackPush()) {
            ByteBuffer caps = stack.calloc(64);
            caps.putLong(0, capMask);
            return JNI.invokePPI(envPtr, MemoryUtil.memAddress(caps), fn) == 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void disposeRawEnv(long envPtr) {
        if (envPtr == 0L || UNSAFE == null || !StandardNativeShield.isMemoryAccessible(envPtr, 8L, false)) {
            return;
        }
        long vt = UNSAFE.getLong(envPtr);
        if (vt == 0L || !StandardNativeShield.isMemoryAccessible(vt + JVMTI_DISPOSE_ENV_OFF, 8L, false)) {
            return;
        }
        long fn = UNSAFE.getLong(vt + JVMTI_DISPOSE_ENV_OFF);
        if (fn != 0L) {
            try {
                JNI.invokePI(envPtr, fn);
            } catch (Throwable ignored) {
            }
        }
    }

    private static void refreshOwnEnvRegistry() {
        long synthEnv = StandardNativeShield.synthesizedJvmtiEnvPtr();
        if (synthEnv != 0L) {
            registerOwnEnvInternal(synthEnv);
        }
        try {
            for (long envPtr : NativeBridge.queryOwnJvmtiAgentEnvs()) {
                registerOwnEnvInternal(envPtr);
            }
        } catch (Throwable ignored) {
        }
    }

    static void registerOwnEnv(long envPtr) {
        if (envPtr != 0L && ensureInitialized()) {
            registerOwnEnvInternal(envPtr);
        }
    }

    private static void registerOwnEnvInternal(long envPtr) {
        if (envPtr == 0L || UNSAFE == null || !StandardNativeShield.isMemoryAccessible(envPtr, 8L, false)) {
            return;
        }
        long vt = UNSAFE.getLong(envPtr);
        if (vt == 0L) {
            return;
        }
        long lo = 0L;
        long hi = 0L;
        if (relCaps != Long.MIN_VALUE && StandardNativeShield.isMemoryAccessible(envPtr + relCaps, 16L, false)) {
            lo = UNSAFE.getLong(envPtr + relCaps);
            hi = UNSAFE.getLong(envPtr + relCaps + 8L);
        }
        final long capLo = lo;
        final long capHi = hi;
        OWN_ENVS.compute(Long.valueOf(envPtr), (k, existing) -> {
            if (existing == null) {
                return new EnvBaseline(envPtr, vt, capLo, capHi);
            }
            if ((existing.expectedCapsLo & REDEFINE_CAP_MASK) == 0L && (capLo & REDEFINE_CAP_MASK) != 0L) {
                existing.expectedCapsLo = capLo;
                existing.expectedCapsHi = capHi;
            }
            return existing;
        });
    }

    private static boolean calibrate() {
        if (UNSAFE == null || !StandardNativeShield.isWindows64()) {
            return false;
        }
        long vm = StandardNativeShield.resolveInProcessJavaVmPtr();
        if (vm == 0L) {
            return false;
        }
        javaVmPtr = vm;

        long anchorEnv = StandardNativeShield.synthesizedJvmtiEnvPtr();
        if (anchorEnv == 0L) {
            try {
                long[] own = NativeBridge.queryOwnJvmtiAgentEnvs();
                if (own.length > 0 && own[0] != 0L) {
                    anchorEnv = own[0];
                }
            } catch (Throwable ignored) {
            }
        }
        long probeEnv = allocateRawEnv(vm);
        if (probeEnv == 0L) {
            return false;
        }
        long anchorCreatedForCal = 0L;
        if (anchorEnv == 0L) {
            anchorCreatedForCal = allocateRawEnv(vm);
            anchorEnv = anchorCreatedForCal;
        }
        if (anchorEnv == 0L) {
            disposeRawEnv(probeEnv);
            return false;
        }

        try {
            long vt = UNSAFE.getLong(probeEnv);
            if (vt == 0L) {
                return false;
            }
            jvmtiVtablePtr = vt;

            // 1. Locate JVMTI_MAGIC (0x71EE) relative to jvmtiEnv* across both envs.
            long foundMagicRel = Long.MIN_VALUE;
            for (long d = -64L; d <= 128L; d += 4L) {
                if (StandardNativeShield.isMemoryAccessible(anchorEnv + d, 4L, false)
                        && StandardNativeShield.isMemoryAccessible(probeEnv + d, 4L, false)
                        && UNSAFE.getInt(anchorEnv + d) == JVMTI_MAGIC
                        && UNSAFE.getInt(probeEnv + d) == JVMTI_MAGIC) {
                    foundMagicRel = d;
                    break;
                }
            }
            if (foundMagicRel == Long.MIN_VALUE) {
                return false;
            }

            // 2. Snapshot [-64, +512) around probeEnv, grant CAP_CAN_TAG_OBJECTS then CAP_CAN_REDEFINE_CLASSES.
            final long minScan = -64L;
            final long maxScan = 512L;
            int slots = (int) ((maxScan - minScan) / 8L);
            long[] before0 = new long[slots];
            long[] after1 = new long[slots];
            long[] after2 = new long[slots];
            for (int i = 0; i < slots; i++) {
                long addr = probeEnv + minScan + (long) i * 8L;
                before0[i] = StandardNativeShield.isMemoryAccessible(addr, 8L, false) ? UNSAFE.getLong(addr) : 0L;
            }
            if (!callEnvCaps(probeEnv, JVMTI_ADD_CAPS_OFF, CAP_CAN_TAG_OBJECTS)) {
                return false;
            }
            for (int i = 0; i < slots; i++) {
                long addr = probeEnv + minScan + (long) i * 8L;
                after1[i] = StandardNativeShield.isMemoryAccessible(addr, 8L, false) ? UNSAFE.getLong(addr) : 0L;
            }
            if (!callEnvCaps(probeEnv, JVMTI_ADD_CAPS_OFF, CAP_CAN_REDEFINE_CLASSES)) {
                return false;
            }
            for (int i = 0; i < slots; i++) {
                long addr = probeEnv + minScan + (long) i * 8L;
                after2[i] = StandardNativeShield.isMemoryAccessible(addr, 8L, false) ? UNSAFE.getLong(addr) : 0L;
            }

            long foundCapsRel = Long.MIN_VALUE;
            for (int i = 0; i < slots; i++) {
                boolean bit0Added = (before0[i] & CAP_CAN_TAG_OBJECTS) == 0L
                        && (after1[i] & CAP_CAN_TAG_OBJECTS) != 0L;
                boolean bit9Added = (after1[i] & CAP_CAN_REDEFINE_CLASSES) == 0L
                        && (after2[i] & CAP_CAN_REDEFINE_CLASSES) != 0L;
                if (bit0Added && bit9Added) {
                    foundCapsRel = minScan + (long) i * 8L;
                    break;
                }
            }
            callEnvCaps(probeEnv, JVMTI_RELINQUISH_CAPS_OFF, CAP_CAN_TAG_OBJECTS | CAP_CAN_REDEFINE_CLASSES);
            if (foundCapsRel == Long.MIN_VALUE) {
                return false;
            }

            // 3. Locate _next link pointer connecting probeEnv <-> anchorEnv (either order).
            long foundNextRel = Long.MIN_VALUE;
            long foundBaseDelta = 0L;
            boolean foundPrepends = false;
            outer:
            for (long nRel = -64L; nRel <= 256L; nRel += 8L) {
                if (nRel == 0L || nRel == foundCapsRel) {
                    continue;
                }
                for (long bDelta = 0L; bDelta >= -64L; bDelta -= 8L) {
                    if (chainReaches(probeEnv, anchorEnv, nRel, bDelta, foundMagicRel, vt)) {
                        foundNextRel = nRel;
                        foundBaseDelta = bDelta;
                        foundPrepends = true;
                        break outer;
                    }
                    if (chainReaches(anchorEnv, probeEnv, nRel, bDelta, foundMagicRel, vt)) {
                        foundNextRel = nRel;
                        foundBaseDelta = bDelta;
                        foundPrepends = false;
                        break outer;
                    }
                }
            }
            if (foundNextRel == Long.MIN_VALUE) {
                return false;
            }

            relMagic = foundMagicRel;
            relCaps = foundCapsRel;
            relNext = foundNextRel;
            nextBaseToEnvDelta = foundBaseDelta;
            prependsHead = foundPrepends;

            refreshOwnEnvRegistry();
            return true;
        } finally {
            disposeRawEnv(probeEnv);
            if (anchorCreatedForCal != 0L) {
                disposeRawEnv(anchorCreatedForCal);
            }
        }
    }

    private static boolean chainReaches(
            long startEnv, long targetEnv, long nRel, long bDelta, long magicRel, long expectedVt) {
        if (!StandardNativeShield.isMemoryAccessible(startEnv + nRel, 8L, false)) {
            return false;
        }
        long cur = startEnv;
        for (int hop = 0; hop < 32; hop++) {
            if (!StandardNativeShield.isMemoryAccessible(cur + nRel, 8L, false)) {
                return false;
            }
            long rawNextBase = UNSAFE.getLong(cur + nRel);
            if (rawNextBase == 0L) {
                return false;
            }
            long nextEnv = rawNextBase - bDelta;
            if (nextEnv == targetEnv) {
                return true;
            }
            if (!isValidJvmtiEnv(nextEnv, magicRel, expectedVt)) {
                return false;
            }
            cur = nextEnv;
        }
        return false;
    }

    private static boolean isValidJvmtiEnv(long envPtr, long magicRel, long expectedVt) {
        if (envPtr == 0L
                || !StandardNativeShield.isMemoryAccessible(envPtr, 8L, false)
                || !StandardNativeShield.isMemoryAccessible(envPtr + magicRel, 4L, false)) {
            return false;
        }
        return UNSAFE.getInt(envPtr + magicRel) == JVMTI_MAGIC
                && UNSAFE.getLong(envPtr) == expectedVt;
    }

    static int auditAndHealOwnEnvs() {
        if (!ensureInitialized()) {
            return 0;
        }
        refreshOwnEnvRegistry();
        int healed = 0;
        for (EnvBaseline b : OWN_ENVS.values()) {
            try {
                if (!StandardNativeShield.isMemoryAccessible(b.envPtr, 8L, true)
                        || !StandardNativeShield.isMemoryAccessible(b.envPtr + relMagic, 4L, false)
                        || UNSAFE.getInt(b.envPtr + relMagic) != JVMTI_MAGIC) {
                    continue;
                }
                boolean touched = false;
                if (UNSAFE.getLong(b.envPtr) != b.functionsPtr) {
                    UNSAFE.putLong(b.envPtr, b.functionsPtr);
                    touched = true;
                }
                if (StandardNativeShield.isMemoryAccessible(b.envPtr + relCaps, 16L, true)) {
                    long curLo = UNSAFE.getLong(b.envPtr + relCaps);
                    long curHi = UNSAFE.getLong(b.envPtr + relCaps + 8L);
                    if ((curLo & b.expectedCapsLo) != b.expectedCapsLo
                            || (curHi & b.expectedCapsHi) != b.expectedCapsHi) {
                        UNSAFE.putLong(b.envPtr + relCaps, curLo | b.expectedCapsLo);
                        UNSAFE.putLong(b.envPtr + relCaps + 8L, curHi | b.expectedCapsHi);
                        touched = true;
                    }
                }
                if (touched) {
                    healed++;
                    CombatHooks.mark("standard.jvmti_env_healed");
                }
            } catch (Throwable ignored) {
            }
        }
        return healed;
    }

    /**
     * Heals Nocturne's real JPLISAgent JVMTI environments, restores redefine/retransform
     * capabilities if stripped, and re-enables {@code JVMTI_EVENT_CLASS_FILE_LOAD_HOOK}.
     */
    static int reenableOwnClassFileLoadHook() {
        if (UNSAFE == null || !StandardNativeShield.isWindows64()) {
            return 0;
        }
        try {
            auditAndHealOwnEnvs();
        } catch (Throwable ignored) {
        }
        long[] agentEnvs = NativeBridge.queryOwnJvmtiAgentEnvs();
        if (agentEnvs.length == 0) {
            return 0;
        }
        int reenabled = 0;
        for (long envPtr : agentEnvs) {
            if (envPtr == 0L || !StandardNativeShield.isMemoryAccessible(envPtr, 8L, false)) {
                continue;
            }
            callEnvCaps(envPtr, JVMTI_ADD_CAPS_OFF, REDEFINE_CAP_MASK);
            long vt = UNSAFE.getLong(envPtr);
            if (vt == 0L || !StandardNativeShield.isMemoryAccessible(
                    vt + JVMTI_SET_EVENT_NOTIFICATION_MODE_OFF, 8L, false)) {
                continue;
            }
            long fn = UNSAFE.getLong(vt + JVMTI_SET_EVENT_NOTIFICATION_MODE_OFF);
            if (fn == 0L) {
                continue;
            }
            try {
                int rc = JNI.invokePPI(
                        envPtr, JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, 0L, fn);
                if (rc == 0) {
                    reenabled++;
                }
            } catch (Throwable ignored) {
            }
        }
        if (reenabled > 0) {
            CombatHooks.mark("standard.jvmti_cflh_reenabled");
        }
        return reenabled;
    }

    /**
     * Suppresses {@code can_redefine_classes} and {@code can_retransform_classes} on foreign
     * {@code JvmtiEnvBase} nodes only when active self-tampering or counter-strike triggers.
     */
    static int suppressForeignRedefineEnvs() {
        if (!ensureInitialized()) {
            return 0;
        }
        refreshOwnEnvRegistry();
        long headEnv = prependsHead ? allocateRawEnv(javaVmPtr) : 0L;
        Set<Long> visited = ConcurrentHashMap.newKeySet();
        int disarmed = 0;
        try {
            if (headEnv != 0L) {
                disarmed += walkAndSuppressFrom(headEnv, headEnv, visited);
            }
            for (Long own : OWN_ENVS.keySet()) {
                disarmed += walkAndSuppressFrom(own.longValue(), headEnv, visited);
            }
        } finally {
            if (headEnv != 0L) {
                disposeRawEnv(headEnv);
            }
        }
        return disarmed;
    }

    private static int walkAndSuppressFrom(long startEnv, long tempHeadEnv, Set<Long> visited) {
        int disarmed = 0;
        long cur = startEnv;
        for (int hop = 0; hop < 64 && cur != 0L; hop++) {
            if (!visited.add(Long.valueOf(cur))) {
                break;
            }
            if (!isValidJvmtiEnv(cur, relMagic, jvmtiVtablePtr)) {
                break;
            }
            if (cur != tempHeadEnv && !OWN_ENVS.containsKey(Long.valueOf(cur))
                    && StandardNativeShield.isMemoryAccessible(cur + relCaps, 8L, true)) {
                long caps = UNSAFE.getLong(cur + relCaps);
                if ((caps & REDEFINE_CAP_MASK) != 0L) {
                    UNSAFE.putLong(cur + relCaps, caps & ~REDEFINE_CAP_MASK);
                    disarmed++;
                    CombatHooks.mark("standard.foreign_jvmti_disarmed");
                }
            }
            if (!StandardNativeShield.isMemoryAccessible(cur + relNext, 8L, false)) {
                break;
            }
            long rawNextBase = UNSAFE.getLong(cur + relNext);
            cur = rawNextBase != 0L ? (rawNextBase - nextBaseToEnvDelta) : 0L;
        }
        return disarmed;
    }

    static long createProbeEnvWithRedefineForTest() {
        if (!ensureInitialized()) {
            return 0L;
        }
        long env = allocateRawEnv(javaVmPtr);
        if (env != 0L && !callEnvCaps(env, JVMTI_ADD_CAPS_OFF, CAP_CAN_REDEFINE_CLASSES)) {
            disposeRawEnv(env);
            return 0L;
        }
        return env;
    }

    static boolean hasRedefineCapability(long envPtr) {
        if (!ensureInitialized() || envPtr == 0L
                || !StandardNativeShield.isMemoryAccessible(envPtr + relCaps, 8L, false)) {
            return false;
        }
        return (UNSAFE.getLong(envPtr + relCaps) & REDEFINE_CAP_MASK) != 0L;
    }

    static boolean tamperOwnEnvCapsForTest(long envPtr) {
        if (!ensureInitialized() || envPtr == 0L
                || !StandardNativeShield.isMemoryAccessible(envPtr + relCaps, 8L, true)) {
            return false;
        }
        long cur = UNSAFE.getLong(envPtr + relCaps);
        UNSAFE.putLong(envPtr + relCaps, cur & ~REDEFINE_CAP_MASK);
        return true;
    }

    static void disposeProbeEnvForTest(long envPtr) {
        if (envPtr != 0L) {
            callEnvCaps(envPtr, JVMTI_RELINQUISH_CAPS_OFF, REDEFINE_CAP_MASK);
            disposeRawEnv(envPtr);
        }
    }
}
