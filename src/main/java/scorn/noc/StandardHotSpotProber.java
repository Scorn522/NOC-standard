package scorn.noc;

import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.LinkedHashMap;
import java.util.Map;
import sun.misc.Unsafe;

/**
 * Pure-Java dynamic HotSpot JDK 17 (Windows x64) internal offset prober.
 * Probes {@code Method.slot}, {@code AccessibleObject.override}, {@code java_lang_Class::_klass_offset},
 * {@code InstanceKlass::_methods}, and {@code Method::_native_function} directly from live JVM objects
 * without depending on {@code gHotSpotVMStructs} exports or {@code -javaagent}.
 */
final class StandardHotSpotProber {
    private static final Unsafe UNSAFE = StandardNativeShield.sharedUnsafe();
    private static final Object INIT_LOCK = new Object();

    private static volatile boolean initialized;
    private static volatile boolean ready;
    private static volatile boolean overrideReady;

    private static long methodSlotOffset = -1L;
    private static long accessibleOverrideOffset = -1L;
    private static long classKlassOffset = -1L;
    private static long instanceKlassMethodsOffset = -1L;
    private static long arrayDataOffset = 8L;
    private static long nativeFunctionOffset = -1L;
    private static long unresolvedNativeStub = 0L;
    private static volatile int probeSink;

    private StandardHotSpotProber() {}

    private static final class ProbeA {}

    private interface ProbeDefaultIface {
        default void probeDefault() {}
    }

    private static final class ProbeB implements ProbeDefaultIface {}

    private static final class ProbeDummy {
        int acc;

        void normal1() {
            acc++;
        }

        void normal2() {
            acc += 2;
        }

        private static native void unboundNative();
    }

    static boolean isReady() {
        ensureInitialized();
        return ready;
    }

    static boolean isOverrideReady() {
        ensureInitialized();
        return overrideReady;
    }

    static long classKlassOffset() {
        ensureInitialized();
        return classKlassOffset;
    }

    static long instanceKlassMethodsOffset() {
        ensureInitialized();
        return instanceKlassMethodsOffset;
    }

    static long methodSlotOffset() {
        ensureInitialized();
        return methodSlotOffset;
    }

    static long arrayDataOffset() {
        ensureInitialized();
        return arrayDataOffset;
    }

    static long nativeFunctionOffset() {
        ensureInitialized();
        return nativeFunctionOffset;
    }

    static long unresolvedNativeStub() {
        ensureInitialized();
        return unresolvedNativeStub;
    }

    static boolean forceAccessible(AccessibleObject member) {
        if (member == null || UNSAFE == null || !isOverrideReady() || accessibleOverrideOffset <= 0L) {
            return false;
        }
        try {
            UNSAFE.putBoolean(member, accessibleOverrideOffset, true);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static long methodAddress(Method method) {
        if (method == null || UNSAFE == null || !ensureCoreReady()) {
            return 0L;
        }
        try {
            Class<?> owner = method.getDeclaringClass();
            long klass = UNSAFE.getLong(owner, classKlassOffset);
            if (klass == 0L || !StandardNativeShield.isMemoryAccessible(klass + instanceKlassMethodsOffset, 8L, false)) {
                return 0L;
            }
            long methods = UNSAFE.getLong(klass + instanceKlassMethodsOffset);
            if (methods == 0L || !StandardNativeShield.isMemoryAccessible(methods, 16L, false)) {
                return 0L;
            }
            int count = UNSAFE.getInt(methods);
            int slot = UNSAFE.getInt(method, methodSlotOffset);
            if (slot < 0 || slot >= count || count > 16384) {
                return 0L;
            }
            long entryAddr = methods + arrayDataOffset + (long) slot * 8L;
            if (!StandardNativeShield.isMemoryAccessible(entryAddr, 8L, false)) {
                return 0L;
            }
            long methodPtr = UNSAFE.getLong(entryAddr);
            return methodPtr != 0L && StandardNativeShield.isMemoryAccessible(methodPtr, 48L, false)
                    ? methodPtr : 0L;
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    static long readNativeFunction(Method method) {
        if (method == null || !Modifier.isNative(method.getModifiers()) || !isReady() || UNSAFE == null) {
            return 0L;
        }
        long methodPtr = methodAddress(method);
        if (methodPtr == 0L
                || !StandardNativeShield.isMemoryAccessible(methodPtr + nativeFunctionOffset, 8L, false)) {
            return 0L;
        }
        return UNSAFE.getLong(methodPtr + nativeFunctionOffset);
    }

    static boolean writeNativeFunction(Method method, long fnPtr) {
        if (method == null || fnPtr == 0L || !Modifier.isNative(method.getModifiers())
                || !isReady() || UNSAFE == null) {
            return false;
        }
        long methodPtr = methodAddress(method);
        if (methodPtr == 0L
                || !StandardNativeShield.isMemoryAccessible(methodPtr + nativeFunctionOffset, 8L, true)) {
            return false;
        }
        UNSAFE.putLong(methodPtr + nativeFunctionOffset, fnPtr);
        return true;
    }

    static String summary() {
        ensureInitialized();
        return "ready=" + ready
                + ",override=" + overrideReady + "(" + accessibleOverrideOffset + ")"
                + ",klassOff=" + classKlassOffset
                + ",methodsOff=" + instanceKlassMethodsOffset
                + ",slotOff=" + methodSlotOffset
                + ",arrDataOff=" + arrayDataOffset
                + ",nativeFnOff=" + nativeFunctionOffset;
    }

    private static boolean ensureCoreReady() {
        ensureInitialized();
        return methodSlotOffset > 0L && classKlassOffset > 0L && instanceKlassMethodsOffset >= 0L;
    }

    private static void ensureInitialized() {
        if (initialized) {
            return;
        }
        synchronized (INIT_LOCK) {
            if (initialized) {
                return;
            }
            try {
                probeAll();
            } catch (Throwable failure) {
                ready = false;
                NocturneMod.LOGGER.debug("StandardHotSpotProber initialization failed", failure);
            } finally {
                initialized = true;
            }
        }
    }

    private static void probeAll() {
        if (UNSAFE == null || !StandardNativeShield.isWindows64() || StealthReflection.ZGC_ACTIVE) {
            return;
        }
        StandardNativeShield.initialize();
        accessibleOverrideOffset = probeOverrideOffset();
        overrideReady = accessibleOverrideOffset > 0L;
        methodSlotOffset = probeMethodSlotOffset();
        if (methodSlotOffset <= 0L) {
            return;
        }
        if (!probeKlassAndMethodsOffsets()) {
            return;
        }
        if (!calibrateArrayDataOffset()) {
            return;
        }
        if (probeNativeFunctionOffset()) {
            ready = true;
        }
    }

    private static long probeOverrideOffset() {
        try {
            Method t = Class.class.getDeclaredMethod("toString");
            Method f = Class.class.getDeclaredMethod("toString");
            t.setAccessible(true);
            for (long off = 8L; off < 96L; off++) {
                if (UNSAFE.getBoolean(t, off) && !UNSAFE.getBoolean(f, off)) {
                    return off;
                }
            }
        } catch (Throwable ignored) {
        }
        return -1L;
    }

    private static long probeMethodSlotOffset() {
        Method[] methods = Object.class.getDeclaredMethods();
        if (methods.length < 3) {
            return -1L;
        }
        for (int off = 8; off < 96; off += 4) {
            int first = UNSAFE.getInt(methods[0], (long) off);
            if (first < 0 || first >= 100) {
                continue;
            }
            boolean seq = true;
            for (int k = 1; k < methods.length; k++) {
                int cur = UNSAFE.getInt(methods[k], (long) off);
                if (cur - UNSAFE.getInt(methods[k - 1], (long) off) != 1) {
                    seq = false;
                    break;
                }
            }
            if (seq) {
                return off;
            }
        }
        return -1L;
    }

    private static boolean probeKlassAndMethodsOffsets() {
        for (long kOff : new long[]{16L, 8L, 12L, 20L, 24L}) {
            long k1 = UNSAFE.getLong(ProbeA.class, kOff);
            long k2 = UNSAFE.getLong(ProbeB.class, kOff);
            if (k1 == 0L || k2 == 0L || k1 == k2) {
                continue;
            }
            if (!StandardNativeShield.isMemoryAccessible(k1, 2048L, false)
                    || !StandardNativeShield.isMemoryAccessible(k2, 2048L, false)) {
                continue;
            }
            for (long off = 8L; off < 2048L; off += 8L) {
                long v1 = UNSAFE.getLong(k1 + off);
                long v2 = UNSAFE.getLong(k2 + off);
                if (v1 == 0L && v2 != 0L) {
                    long candMethodsOff = off - 8L;
                    long arr1 = UNSAFE.getLong(k1 + candMethodsOff);
                    long arr2 = UNSAFE.getLong(k2 + candMethodsOff);
                    if (arr1 == 0L || arr2 == 0L
                            || !StandardNativeShield.isMemoryAccessible(arr1, 16L, false)
                            || !StandardNativeShield.isMemoryAccessible(arr2, 16L, false)) {
                        continue;
                    }
                    int c1 = UNSAFE.getInt(arr1);
                    int c2 = UNSAFE.getInt(arr2);
                    if (c1 >= 1 && c1 <= 3 && c2 >= 1 && c2 <= 4) {
                        classKlassOffset = kOff;
                        instanceKlassMethodsOffset = candMethodsOff;
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static boolean calibrateArrayDataOffset() {
        try {
            Method hash = Object.class.getDeclaredMethod("hashCode");
            int slot = UNSAFE.getInt(hash, methodSlotOffset);
            long klass = UNSAFE.getLong(Object.class, classKlassOffset);
            long methods = UNSAFE.getLong(klass + instanceKlassMethodsOffset);
            int count = UNSAFE.getInt(methods);
            if (slot < 0 || slot >= count) {
                return false;
            }
            for (long dataOff : new long[]{8L, 4L}) {
                long ptr = UNSAFE.getLong(methods + dataOff + (long) slot * 8L);
                if (ptr != 0L && StandardNativeShield.isMemoryAccessible(ptr, 64L, false)) {
                    arrayDataOffset = dataOff;
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static long probeRawMethodAddress(Method method) {
        if (method == null) {
            return 0L;
        }
        try {
            long klass = UNSAFE.getLong(method.getDeclaringClass(), classKlassOffset);
            long methods = UNSAFE.getLong(klass + instanceKlassMethodsOffset);
            int count = UNSAFE.getInt(methods);
            int slot = UNSAFE.getInt(method, methodSlotOffset);
            if (slot < 0 || slot >= count) {
                return 0L;
            }
            long entryAddr = methods + arrayDataOffset + (long) slot * 8L;
            return StandardNativeShield.isMemoryAccessible(entryAddr, 8L, false)
                    ? UNSAFE.getLong(entryAddr) : 0L;
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    private static boolean probeNativeFunctionOffset() {
        try {
            long nanoWarm = System.nanoTime() ^ (long) System.identityHashCode(StandardHotSpotProber.class);
            if (nanoWarm == 0L) {
                System.currentTimeMillis();
            }
            Method n1M = ProbeDummy.class.getDeclaredMethod("normal1");
            Method n2M = ProbeDummy.class.getDeclaredMethod("normal2");
            Method unboundM = ProbeDummy.class.getDeclaredMethod("unboundNative");
            Method nanoM = System.class.getDeclaredMethod("nanoTime");
            Method hashM = Object.class.getDeclaredMethod("hashCode");

            long n1Ptr = probeRawMethodAddress(n1M);
            long n2Ptr = probeRawMethodAddress(n2M);
            long unboundPtr = probeRawMethodAddress(unboundM);
            long nanoPtr = probeRawMethodAddress(nanoM);
            long hashPtr = probeRawMethodAddress(hashM);
            if (n1Ptr == 0L || n2Ptr == 0L || unboundPtr == 0L || nanoPtr == 0L || hashPtr == 0L) {
                return false;
            }

            Map<Long, Long> before = new LinkedHashMap<>();
            for (long off = 8L; off < 128L; off += 8L) {
                if (!StandardNativeShield.isMemoryAccessible(n1Ptr + off, 8L, false)
                        || !StandardNativeShield.isMemoryAccessible(n2Ptr + off, 8L, false)) {
                    break;
                }
                long v1 = UNSAFE.getLong(n1Ptr + off);
                long v2 = UNSAFE.getLong(n2Ptr + off);
                if (v1 == v2 && v1 != 0L) {
                    before.put(off, v1);
                }
            }

            ProbeDummy d = new ProbeDummy();
            for (int i = 0; i < 60000; i++) {
                d.normal1();
                d.normal2();
            }
            probeSink = d.acc;

            long fromInterpOff = -1L;
            for (Map.Entry<Long, Long> e : before.entrySet()) {
                long off = e.getKey();
                long v = e.getValue();
                int dup = 0;
                for (long vv : before.values()) {
                    if (vv == v) dup++;
                }
                if (dup > 1) {
                    if (UNSAFE.getLong(n1Ptr + off) != v || UNSAFE.getLong(n2Ptr + off) != v) {
                        fromInterpOff = off;
                        break;
                    }
                }
            }

            long scanStart = fromInterpOff >= 0L ? fromInterpOff + 8L : 40L;
            long scanEnd = fromInterpOff >= 0L ? fromInterpOff + 64L : 128L;
            for (long off = scanStart; off < scanEnd; off += 8L) {
                if (!StandardNativeShield.isMemoryAccessible(unboundPtr + off, 8L, false)
                        || !StandardNativeShield.isMemoryAccessible(nanoPtr + off, 8L, false)
                        || !StandardNativeShield.isMemoryAccessible(hashPtr + off, 8L, false)) {
                    continue;
                }
                long uFn = UNSAFE.getLong(unboundPtr + off);
                long nFn = UNSAFE.getLong(nanoPtr + off);
                long hFn = UNSAFE.getLong(hashPtr + off);
                if (uFn != 0L && nFn != 0L && hFn != 0L && nFn != uFn && hFn != uFn
                        && StandardNativeShield.isMemoryAccessible(uFn, 8L, false)
                        && StandardNativeShield.isMemoryAccessible(nFn, 8L, false)
                        && StandardNativeShield.isMemoryAccessible(hFn, 8L, false)) {
                    nativeFunctionOffset = off;
                    unresolvedNativeStub = uFn;
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }
}
