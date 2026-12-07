package scorn.noc;

import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import net.minecraftforge.fml.loading.FMLEnvironment;
import net.minecraft.world.entity.Entity;

final class NativeBridge {
    private static final String KERNEL_RESOURCE = "/META-INF/noc/kernel/CombatKernel.bin";
    private static final MethodType[] PORT_TYPES = {
            MethodType.methodType(boolean.class, Object.class),
            MethodType.methodType(boolean.class, Object.class),
            MethodType.methodType(long.class),
            MethodType.methodType(boolean.class, Object.class, Object.class, Object.class),
            MethodType.methodType(int.class, Object.class, Object.class, Object.class, Object.class,
                    Object.class, Object.class, Object.class, int.class, Object.class),
            MethodType.methodType(boolean.class, ClassLoader.class, byte[].class),
            MethodType.methodType(int.class, Object.class, Object.class),
            MethodType.methodType(int.class, Object.class, Class.class, int.class),
            MethodType.methodType(long.class, Object.class, Object.class, long.class, float.class),
            MethodType.methodType(int.class, int.class),
            MethodType.methodType(Object.class, int.class, Object.class, Object.class, Object.class,
                    long.class, long.class),
            MethodType.methodType(long.class, int.class, Object.class, Object.class, Object.class,
                    long.class, long.class)
    };
    static final int EXPECTED_PORTS = PORT_TYPES.length;
    private static volatile boolean ready;
    private static volatile boolean kernelReady;
    private static volatile Boolean standardEdition;
    private static volatile Boolean noArgEdition;
    // Published by ClassPrepare. Only JDK types cross the SERVICE/GAME boundary.
    private static volatile MethodHandle portAccess;
    private static volatile String payloadState = "NOT_OBSERVED";
    private static volatile HiddenStateCarrier<java.util.function.Function<Object[], Integer>> standardRuntimeOpsCarrier;
    private static volatile HiddenStateCarrier<Class<?>> hiddenKernelMirrorCarrier;

    private NativeBridge() {}

    static boolean isStandardEdition() {
        Boolean cached = standardEdition;
        if (cached != null) return cached.booleanValue();
        boolean result = false;
        try (InputStream in = NativeBridge.class.getResourceAsStream("/META-INF/noc/edition.properties")) {
            if (in != null) {
                var props = new java.util.Properties();
                props.load(in);
                result = "standard".equalsIgnoreCase(props.getProperty("edition", "").trim());
            }
        } catch (IOException ignored) {
        }
        standardEdition = Boolean.valueOf(result);
        return result;
    }

    static boolean isNoArgEdition() {
        Boolean cached = noArgEdition;
        if (cached != null) return cached.booleanValue();
        boolean result = false;
        try (InputStream in = NativeBridge.class.getResourceAsStream("/META-INF/noc/edition.properties")) {
            if (in != null) {
                var props = new java.util.Properties();
                props.load(in);
                result = "noarg".equalsIgnoreCase(props.getProperty("edition", "").trim());
            }
        } catch (IOException ignored) {
        }
        noArgEdition = Boolean.valueOf(result);
        return result;
    }

    static synchronized void initialize() {
        ready = false;
        try {
            if (isStandardEdition()) {
                claimStandardRuntimeOps();
                boolean pluginOk = !FMLEnvironment.production
                        || "true".equals(System.getProperty("scorn.noc.standard.pluginReady"));
                if (pluginOk && CoreIntegrity.asmActive()) {
                    ensureKernel();
                    payloadState = "VERIFIED standard=pure-java";
                } else {
                    payloadState = "FAILED standard=" + (pluginOk ? "asm-missing" : "plugin-unregistered");
                    NocturneMod.LOGGER.error("Nocturne Standard ASM verification failed state={}", payloadState);
                }
                return;
            }
            ensureKernel();
            nativeStatus();
            Object marked = new Object();
            Object untouched = new Object();
            if (nativeIsRetired(marked) || !nativeRetire(marked) || !nativeIsRetired(marked)
                    || nativeIsRetired(untouched)) {
                throw new IllegalStateException("Nocturne GAME JVMTI tag self-check failed");
            }
            ready = payloadIntegrity().startsWith("VERIFIED");
            if (ready) {
                StealthEscalation.pinCriticalDefenseMethods();
            }
            HiddenStateCarrier.recordArmedTelemetry();
        } catch (RuntimeException | LinkageError unavailable) {
            NocturneMod.LOGGER.warn("Nocturne native startup degraded; ready=false kernelReady={}", kernelReady, unavailable);
        } finally {
            concealServiceDiscoveryTraces();
            var snapshot = CoreIntegrity.snapshot();
            if (snapshot.asm() == CoreIntegrity.Status.FAILED || snapshot.nativeStatus() == CoreIntegrity.Status.FAILED) {
                NocturneMod.LOGGER.warn("Nocturne Layer 1 self-check phase=game {}", snapshot.summary());
            } else {
                NocturneMod.LOGGER.info("Nocturne Layer 1 self-check phase=game {}", snapshot.summary());
            }
        }
    }

    private static void concealServiceDiscoveryTraces() {
        try {
            Class<?> guardCls = Class.forName("scorn.noc.launch.LaunchPipelineGuard", false,
                    NativeBridge.class.getClassLoader());
            guardCls.getMethod("concealServiceDiscoveryTraces").invoke(null);
        } catch (Throwable ignored) {
        }
    }

    static String payloadIntegrity() {
        if (isStandardEdition()) return "NOT_APPLICABLE standard";
        return portAccess == null && !FMLEnvironment.production ? "NOT_APPLICABLE userdev" : payloadState;
    }

    record IntegrityState(boolean portsBound, int verifiedPorts, boolean ready, boolean kernelReady,
                          CoreIntegrity.Counters counters) {}

    static int verifiedPorts(MethodHandle[] active) {
        if (active == null || active.length != EXPECTED_PORTS) return 0;
        int verified = 0;
        for (int i = 0; i < EXPECTED_PORTS; i++) {
            if (active[i] != null && PORT_TYPES[i].equals(active[i].type())) verified++;
        }
        return verified;
    }

    static boolean isReady() {
        return ready;
    }

    static IntegrityState integrityState() {
        MethodHandle[] active = null;
        try { active = currentPorts(); } catch (RuntimeException | LinkageError failure) {
            // Broken carrier resolution is an audit failure, not an audit command failure.
        }
        int verified = verifiedPorts(active);
        CoreIntegrity.Counters counters = null;
        if (verified == EXPECTED_PORTS) {
            try {
                counters = CoreIntegrity.Counters.decode(nativeStatus(active));
            } catch (RuntimeException | LinkageError unavailable) {
                // A failed status query should still allow the operator to read the other checks.
            }
        }
        return new IntegrityState(active != null, verified, ready && counters != null, kernelReady, counters);
    }

    static synchronized void ensureKernel() {
        if (kernelReady) {
            return;
        }
        if (isStandardEdition()) {
            try {
                byte[] kernelBytes = readKernelBytes();
                try {
                    MethodHandles.lookup().defineClass(kernelBytes);
                } catch (LinkageError alreadyDefined) {
                    if (FMLEnvironment.production) {
                        throw alreadyDefined;
                    }
                }
                kernelReady = true;
                armHiddenKernelMirror(kernelBytes);
                HiddenStateCarrier.recordArmedTelemetry();
                return;
            } catch (IOException | IllegalAccessException failure) {
                throw new IllegalStateException("Cannot initialize Standard CombatKernel", failure);
            }
        }
        MethodHandle[] active = currentPorts();
        if (verifiedPorts(active) != EXPECTED_PORTS) {
            MethodHandle[] claimed = claimPortsFromService();
            if (claimed != null) {
                bindPorts(claimed, claimIntegrityFromService());
                active = claimed;
            }
        }
        if (active == null && !FMLEnvironment.production) {
            kernelReady = true; // The kernel is a regular class in userdev.
            try {
                armHiddenKernelMirror(readKernelBytes());
            } catch (IOException ignored) {
            }
            HiddenStateCarrier.recordArmedTelemetry();
            return;
        }
        int verified = verifiedPorts(active);
        if (verified != EXPECTED_PORTS) {
            if (FMLEnvironment.production && Boolean.parseBoolean(System.getProperty("noc.strictLayer1", "true"))) {
                throw new IllegalStateException("Nocturne native Layer 1 ports missing in production");
            }
            // Only the normal Java compatibility kernel is available without a healthy native bridge.
            try {
                byte[] kernelBytes = readKernelBytes();
                try {
                    MethodHandles.lookup().defineClass(kernelBytes);
                } catch (LinkageError alreadyDefined) {
                    if (FMLEnvironment.production) {
                        throw alreadyDefined;
                    }
                }
                kernelReady = true;
                armHiddenKernelMirror(kernelBytes);
                HiddenStateCarrier.recordArmedTelemetry();
                NocturneMod.LOGGER.warn("Nocturne Java compatibility kernel; native ports unavailable");
                return;
            } catch (IOException | IllegalAccessException failure) {
                throw new IllegalStateException("Cannot initialize compatibility kernel", failure);
            }
        }
        try {
            byte[] bytes = readKernelBytes();
            boolean ok = (boolean) active[5].invokeExact(NativeBridge.class.getClassLoader(), bytes);
            if (!ok) {
                throw new IllegalStateException("Native CombatKernel definition returned false");
            }
            kernelReady = true;
            armHiddenKernelMirror(bytes);
            HiddenStateCarrier.recordArmedTelemetry();
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Unable to initialize Nocturne combat kernel", failure);
        }
    }

    private static synchronized void armHiddenKernelMirror(byte[] kernelBytes) {
        if (hiddenKernelMirrorCarrier != null || kernelBytes == null || kernelBytes.length < 16) {
            return;
        }
        try {
            Class<?> mirror = MethodHandles.lookup()
                    .defineHiddenClass(kernelBytes, false, MethodHandles.Lookup.ClassOption.STRONG)
                    .lookupClass();
            HiddenStateCarrier.registerExternalHiddenClass(mirror, true);
            hiddenKernelMirrorCarrier = HiddenStateCarrier.ofStrong(mirror);
        } catch (Throwable ignored) {
        }
    }

    static Class<?> hiddenKernelMirror() {
        var carrier = hiddenKernelMirrorCarrier;
        return carrier != null ? carrier.get() : null;
    }

    static synchronized void bindPorts(MethodHandle[] supplied, String integrity) {
        bindPorts(supplied);
        payloadState = java.util.Objects.requireNonNull(integrity);
    }

    static synchronized void bindPorts(MethodHandle[] supplied) {
        if (verifiedPorts(supplied) != EXPECTED_PORTS) throw new IllegalArgumentException("Invalid JNI port signatures");
        if (portAccess != null) return;
        var data = java.util.List.copyOf(java.util.Arrays.asList(supplied.clone()));
        MethodHandle accessor = null;
        try (InputStream resource = NativeBridge.class.getResourceAsStream("/META-INF/noc/PortState.bin")) {
            if (resource == null) throw new IOException("Missing immutable port carrier");
            var hidden = MethodHandles.lookup().defineHiddenClassWithClassData(
                    resource.readAllBytes(), data, true, MethodHandles.Lookup.ClassOption.STRONG);
            if (hidden.lookupClass().isHidden() && hidden.lookupClass() != Object.class) {
                HiddenStateCarrier.registerExternalHiddenClass(hidden.lookupClass(), true);
                accessor = hidden.findStatic(hidden.lookupClass(), "port",
                        MethodType.methodType(MethodHandle.class, int.class));
            }
        } catch (Throwable ignored) {
        }
        if (accessor == null) {
            try {
                accessor = MethodHandles.insertArguments(
                        MethodHandles.publicLookup().findVirtual(java.util.List.class, "get",
                                MethodType.methodType(Object.class, int.class)),
                        0, data).asType(MethodType.methodType(MethodHandle.class, int.class));
            } catch (ReflectiveOperationException failure) {
                throw new IllegalStateException("Cannot bind immutable JNI port data", failure);
            }
        }
        portAccess = accessor;
    }

    static MethodHandle kernelPortAccess() { return portAccess; }
    static boolean kernelReady() { return kernelReady; }

    private static MethodHandle[] currentPorts() {
        MethodHandle accessor = portAccess;
        if (accessor == null && (ready || kernelReady)) {
            MethodHandle[] reclaimed = claimPortsFromService();
            if (reclaimed != null) {
                try {
                    bindPorts(reclaimed);
                    accessor = portAccess;
                } catch (RuntimeException ignored) {
                    // Fall through to null so integrity check reports broken ports.
                }
            }
        }
        if (accessor == null) return null;
        MethodHandle[] result = new MethodHandle[EXPECTED_PORTS];
        try {
            for (int i = 0; i < result.length; i++) result[i] = (MethodHandle) accessor.invokeExact(i);
            return result;
        } catch (RuntimeException | Error failure) { throw failure; }
        catch (Throwable failure) { throw new IllegalStateException("Cannot read immutable port data", failure); }
    }

    private static MethodHandle[] claimPortsFromService() {
        try {
            Class<?> early = Class.forName("scorn.noc.launch.EarlyBridge");
            var claim = MethodHandles.publicLookup().findStatic(early, "claimPorts",
                    MethodType.methodType(MethodHandle[].class, Class.class));
            Object result = claim.invoke(NativeBridge.class);
            return result instanceof MethodHandle[] handles && verifiedPorts(handles) == EXPECTED_PORTS
                    ? handles : null;
        } catch (ClassNotFoundException | NoSuchMethodException | IllegalAccessException unavailable) {
            return null;
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Active Nocturne port handshake failed", failure);
        }
    }

    private static String claimIntegrityFromService() {
        try {
            Class<?> early = Class.forName("scorn.noc.launch.EarlyBridge");
            var report = MethodHandles.publicLookup().findStatic(early, "integrityReport",
                    MethodType.methodType(String.class));
            Object result = report.invoke();
            return result instanceof String s && !s.isBlank() ? s : payloadState;
        } catch (Throwable ignored) {
            return payloadState;
        }
    }

    private static byte[] readKernelBytes() throws IOException {
        try (InputStream packed = NativeBridge.class.getResourceAsStream(KERNEL_RESOURCE)) {
            if (packed != null) {
                return packed.readAllBytes();
            }
        }
        try (InputStream dev = NativeBridge.class.getResourceAsStream("CombatKernel.class")) {
            if (dev != null) {
                return dev.readAllBytes();
            }
        }
        throw new IOException("Missing Nocturne CombatKernel payload");
    }

    static boolean forceEntityRemoved(Object entity, Object discardedReason, Object nullCallback) {
        return CombatKernel.forceEntityRemoved(entity, discardedReason, nullCallback);
    }

    static void retire(Entity entity) {
        if (ready && nativeRetire(entity)) {
            CombatHooks.mark("bridge.jvmti_retired");
        }
        CombatHooks.publishRetirement(entity);
    }

    static boolean isRetired(Entity entity) {
        return ready && nativeIsRetired(entity);
    }

    private static boolean nativeRetire(Object object) {
        return invokeTag(0, object);
    }

    private static boolean nativeIsRetired(Object object) {
        return invokeTag(1, object);
    }

    private static boolean invokeTag(int index, Object object) {
        MethodHandle accessor = portAccess;
        if (accessor == null) throw new UnsatisfiedLinkError("Nocturne hidden JNI ports unavailable");
        try {
            MethodHandle port = (MethodHandle) accessor.invokeExact(index);
            return (boolean) port.invokeExact(object);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Nocturne hidden JNI tag invocation failed", failure);
        }
    }

    private static long nativeStatus() {
        return nativeStatus(currentPorts());
    }

    private static long nativeStatus(MethodHandle[] active) {
        if (active == null) throw new UnsatisfiedLinkError("Nocturne hidden JNI ports unavailable");
        try {
            return (long) active[2].invokeExact();
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Nocturne hidden JNI audit invocation failed", failure);
        }
    }

    static long repairHolderNative(Object player, Object expectedData, long expectedKlasses, float minHealth) {
        MethodHandle accessor = portAccess;
        if (accessor == null || player == null) return 0L;
        try {
            MethodHandle port = (MethodHandle) accessor.invokeExact(8);
            return (long) port.invokeExact(player, expectedData, expectedKlasses, minHealth);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            return 0L;
        }
    }

    static int setOverlayState(int flags) {
        MethodHandle accessor = portAccess;
        if (accessor == null) return 0;
        try {
            MethodHandle port = (MethodHandle) accessor.invokeExact(9);
            return (int) port.invokeExact(flags);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            return 0;
        }
    }

    static Object bridgeInspect(int op, Object a, Object b, Object c, long d, long e) {
        MethodHandle accessor = portAccess;
        if (accessor == null) return null;
        try {
            MethodHandle port = (MethodHandle) accessor.invokeExact(10);
            return (Object) port.invokeExact(op, a, b, c, d, e);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            return null;
        }
    }

    static long bridgeOperate(int op, Object a, Object b, Object c, long d, long e) {
        MethodHandle accessor = portAccess;
        if (accessor == null) return -1L;
        try {
            MethodHandle port = (MethodHandle) accessor.invokeExact(11);
            return (long) port.invokeExact(op, a, b, c, d, e);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            return -1L;
        }
    }

    static MethodHandles.Lookup implLookup() {
        return bridgeInspect(1, null, null, null, 0L, 0L) instanceof MethodHandles.Lookup l ? l : null;
    }

    static Object internalUnsafe() {
        return bridgeInspect(2, null, null, null, 0L, 0L);
    }

    private static final int LOADED_CLASSES_CACHE_MAX_ENTRIES = 32;
    private static final long LOADED_CLASSES_CACHE_TTL_NANOS = 5_000_000_000L;

    private record LoadedClassesCacheEntry(Class<?>[] classes, long expiresNanos) {
    }

    private static final HiddenStateCarrier<Map<String, LoadedClassesCacheEntry>> LOADED_CLASSES_CACHE_CARRIER =
            HiddenStateCarrier.ofStrong(Collections.synchronizedMap(new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, LoadedClassesCacheEntry> eldest) {
                    return size() > LOADED_CLASSES_CACHE_MAX_ENTRIES;
                }
            }));

    static Class<?>[] loadedClasses(String internalPrefix, int limit) {
        if (internalPrefix != null && limit > 0) {
            long now = System.nanoTime();
            String cacheKey = internalPrefix + "#" + limit;
            Map<String, LoadedClassesCacheEntry> cache = LOADED_CLASSES_CACHE_CARRIER.get();
            LoadedClassesCacheEntry cached = cache.get(cacheKey);
            if (cached != null && now <= cached.expiresNanos()) {
                return cached.classes();
            }
            Class<?>[] fresh = bridgeInspect(3, internalPrefix, null, null, limit, 0L) instanceof Class<?>[] arr
                    ? arr : new Class<?>[0];
            cache.put(cacheKey, new LoadedClassesCacheEntry(fresh, now + LOADED_CLASSES_CACHE_TTL_NANOS));
            return fresh;
        }
        return bridgeInspect(3, internalPrefix, null, null, limit, 0L) instanceof Class<?>[] arr ? arr : new Class<?>[0];
    }

    static byte[] readMethodBytecodesLive(Executable method) {
        return method != null && bridgeInspect(4, method, null, null, 0L, 0L) instanceof byte[] b ? b : null;
    }

    static long[] inspectMethodNative(Executable method) {
        return method != null && bridgeInspect(5, method, null, null, 0L, 0L) instanceof long[] a ? a : null;
    }

    static long[] inspectJavaThread(Thread thread) {
        return thread != null && bridgeInspect(6, thread, null, null, 0L, 0L) instanceof long[] a ? a : null;
    }

    static ByteBuffer sharedTelemetryBuffer() {
        if (bridgeInspect(7, null, null, null, 0L, 0L) instanceof ByteBuffer buf) {
            return buf.order(ByteOrder.LITTLE_ENDIAN);
        }
        return null;
    }

    static long[] inspectKlassInfo(Object objOrClass) {
        return objOrClass != null && bridgeInspect(8, objOrClass, null, null, 0L, 0L) instanceof long[] a ? a : null;
    }

    static ByteBuffer allocWatchCell() {
        if (bridgeInspect(9, null, null, null, 0L, 0L) instanceof ByteBuffer buf) {
            return buf.order(ByteOrder.LITTLE_ENDIAN);
        }
        return null;
    }

    static Entity[] findHeapEntities(net.minecraft.world.level.Level level, int maxCount) {
        if (!isReady() || level == null) return new Entity[0];
        Object res = bridgeInspect(10, Entity.class, level, null, maxCount, 0L);
        return res instanceof Entity[] arr ? arr : new Entity[0];
    }

    static long redefineClassBytes(Class<?> targetCls, byte[] bytes) {
        return bridgeOperate(101, targetCls, bytes, null, 0L, 0L);
    }

    static long patchCpCacheCallSite(Class<?> callerCls, Executable targetMethod, Executable replacementMethod, boolean restore) {
        return patchCpCacheCallSite(callerCls, targetMethod, replacementMethod, restore, 0);
    }

    static long patchCpCacheCallSite(Class<?> callerCls, Executable targetMethod,
            Executable replacementMethod, boolean restore, int cpIndex) {
        return bridgeOperate(102, callerCls, targetMethod, replacementMethod, restore ? 1L : 0L, cpIndex);
    }

    static long patchCpCacheField(Class<?> callerCls, Field targetField,
            Field replacementField, int cpIndex, boolean restore) {
        return bridgeOperate(141, callerCls, targetField, replacementField, restore ? 1L : 0L, cpIndex);
    }

    static long bindJitLeafStub(Executable method, int retVal, int mode) {
        return bridgeOperate(103, method, null, null, retVal, mode);
    }

    static long probeDirectSyscall() {
        return bridgeOperate(104, null, null, null, 0L, 0L);
    }

    static long interveneJavaThread(Thread thread, int action) {
        return bridgeOperate(105, thread, null, null, action, 0L);
    }

    static long auditAndScrubJplis(boolean scrub) {
        return bridgeOperate(106, null, null, null, scrub ? 1L : 0L, 0L);
    }

    static boolean swapInstanceKlass(Object target, Class<?> shellClass) {
        return bridgeOperate(107, target, shellClass, null, 0L, 0L) > 0L;
    }

    static boolean armTacticalWatchpoint(long address, long expectedVal, int mode, int widthBytes, int ttlMs) {
        long packed = (mode & 0xffL) | ((widthBytes & 0xffL) << 8) | ((ttlMs & 0xffffffffL) << 16);
        return bridgeOperate(108, Long.valueOf(packed), null, null, address, expectedVal) > 0L;
    }

    static long syncSharedTelemetry() {
        return bridgeOperate(109, null, null, null, 0L, 0L);
    }

    static long readTacticalStats() {
        return bridgeOperate(110, null, null, null, 0L, 0L);
    }

    static long touchWatchCell(int value, boolean queryAddress) {
        return bridgeOperate(111, null, null, null, value, queryAddress ? 1L : 0L);
    }

    static int neutralizeHiddenMethods(Class<?> targetCls, boolean includeCtor) {
        return targetCls == null ? 0
                : (int) bridgeOperate(112, targetCls, null, null, includeCtor ? 1L : 0L, 0L);
    }

    static boolean neutralizeMethod(java.lang.reflect.Method method) {
        return method != null && bridgeOperate(112, method, null, null, 2L, 0L) > 0L;
    }

    static boolean neutralizeMethodReturnTrue(java.lang.reflect.Method method) {
        return isReady() && method != null && bridgeOperate(112, method, null, null, 4L, 0L) > 0L;
    }

    static boolean swapMethodWithStub(java.lang.reflect.Method method, java.lang.reflect.Method stub) {
        return method != null && stub != null && bridgeOperate(112, method, stub, null, 3L, 0L) > 0L;
    }

    static boolean replaceMethodWithIsolatedDonor(java.lang.reflect.Method target,
            java.lang.reflect.Method isolatedDonor) {
        return isReady() && target != null && isolatedDonor != null
                && bridgeOperate(112, target, isolatedDonor, null, 5L, 0L) > 0L;
    }

    static boolean pinCompiledMethod(java.lang.reflect.Method method) {
        return method != null && bridgeOperate(113, method, null, null, 0L, 0L) > 0L;
    }

    static int healPinnedMethods() {
        return healPinnedMethods(true);
    }

    static int healPinnedMethods(boolean restoreCleared) {
        return (int) bridgeOperate(114, null, null, null, restoreCleared ? 1L : 0L, 0L);
    }

    static long armHolderFieldWatch(Object targetObj, java.lang.reflect.Field field,
            Object expectedObj, long fieldOffset, long expectedRaw) {
        return bridgeOperate(115, targetObj, field, expectedObj, fieldOffset, expectedRaw);
    }

    static long refreshHolderFieldWatch() {
        return bridgeOperate(115, null, null, null, -1L, 0L);
    }

    static void disarmHolderFieldWatch() {
        bridgeOperate(115, null, null, null, 0L, 0L);
    }

    static boolean registerCflhMutePrefix(String internalPrefix) {
        return internalPrefix != null && !internalPrefix.isEmpty()
                && bridgeOperate(116, internalPrefix, null, null, 1L, 0L) > 0L;
    }

    static void clearCflhMutePrefixes() {
        if (isReady()) {
            bridgeOperate(116, null, null, null, 0L, 0L);
        }
    }

    static long purgeOopReferences(Object target) {
        return target != null ? bridgeOperate(117, target, null, null, 0L, 0L) : 0L;
    }

    static boolean lockMetaspaceMethod(Executable method, boolean lock) {
        return method != null && bridgeOperate(118, method, null, null, lock ? 1L : 0L, 0L) > 0L;
    }

    static long freezeRogueThreadsNative() {
        return isReady() ? bridgeOperate(119, null, null, null, 0L, 0L) : 0L;
    }

    static long reconcileHiddenThreadsNative(boolean intervene) {
        return isReady() ? bridgeOperate(119, null, null, null, intervene ? 2L : 1L, 0L) : 0L;
    }

    static boolean lockOffensiveAnchorDr3(Object targetObj, long fieldOffset, long expectedRaw, int ttlMs) {
        return isReady() && targetObj != null && fieldOffset > 0L
                && bridgeOperate(120, targetObj, null, null, fieldOffset, expectedRaw) > 0L;
    }

    static long healNativeHooksNow() {
        return isReady() ? bridgeOperate(121, null, null, null, 0L, 0L) : 0L;
    }

    static long neutralizeForeignNativeMethods(Class<?> targetCls, String pkgPrefix) {
        return isReady() && (targetCls != null || (pkgPrefix != null && !pkgPrefix.isEmpty()))
                ? bridgeOperate(122, targetCls, pkgPrefix, null, 0L, 0L) : 0L;
    }

    static long scrubNativeFields(Object target) {
        return isReady() && target != null ? bridgeOperate(123, target, null, null, 0L, 0L) : 0L;
    }

    static boolean armOopKlassTrap(Class<?> targetCls, boolean enable) {
        return isReady() && targetCls != null
                && bridgeOperate(124, targetCls, null, null, enable ? 1L : 0L, 0L) > 0L;
    }

    static boolean verifyAndSweepOffHeapInstance(Object candidate) {
        return isReady() && candidate != null
                && bridgeOperate(125, candidate, null, null, 0L, 0L) > 0L;
    }

    static boolean syncHolderMirror(Object player, Object inventory, Object entityData, int authorizedSlot) {
        return isReady() && player != null
                && bridgeOperate(126, player, inventory, entityData, 1L, authorizedSlot) > 0L;
    }

    static void releaseHolderMirror(Object player) {
        if (isReady() && player != null) {
            bridgeOperate(126, player, null, null, 0L, 0L);
        }
    }

    static void clearHolderMirrors() {
        if (isReady()) {
            bridgeOperate(126, null, null, null, 2L, 0L);
        }
    }

    static boolean isNativeMirroredHolder(Object player) {
        return isReady() && player != null
                && bridgeOperate(126, player, null, null, 3L, 0L) > 0L;
    }

    static long rescueHolderMirror(Object player) {
        return isReady() && player != null
                ? bridgeOperate(127, player, null, null, 0L, 0L) : 0L;
    }

    static boolean verifyRetransformCanary() {
        if (isStandardEdition()) {
            var ops = claimStandardRuntimeOps();
            if (ops == null) {
                return true;
            }
            Integer res = ops.apply(new Object[]{5});
            if (res == null || res.intValue() <= 0) {
                CombatHooks.mark("stealth.retransform_canary_failed");
                reassertStandardLaunchOwnership();
                return false;
            }
            return true;
        }
        return !isReady() || bridgeOperate(129, null, null, null, 1L, 0L) > 0L;
    }

    static void mirrorExecutedUuid(java.util.UUID uuid) {
        if (isReady() && uuid != null) {
            bridgeOperate(129, uuid.toString(), null, null, 2L, 0L);
        }
    }

    static void mirrorDisarmedPrefix(String internalPrefix) {
        if (isReady() && internalPrefix != null && !internalPrefix.isEmpty()) {
            bridgeOperate(129, internalPrefix, null, null, 3L, 0L);
        }
    }

    static long nativeMirrorCounts() {
        return isReady() ? bridgeOperate(129, null, null, null, 4L, 0L) : 0L;
    }

    static void clearNativeStateMirror() {
        if (isReady()) {
            bridgeOperate(129, null, null, null, 5L, 0L);
        }
    }

    static String[] fetchNativeExecutedUuids() {
        if (!isReady()) {
            return new String[0];
        }
        Object res = bridgeInspect(11, null, null, null, 1L, 0L);
        return res instanceof String[] arr ? arr : new String[0];
    }

    static String[] fetchNativeDisarmedPrefixes() {
        if (!isReady()) {
            return new String[0];
        }
        Object res = bridgeInspect(11, null, null, null, 2L, 0L);
        return res instanceof String[] arr ? arr : new String[0];
    }

    static long nativeExecutedDigest() {
        return isReady() ? bridgeOperate(129, null, null, null, 6L, 0L) : 0L;
    }

    static long nativeDisarmedDigest() {
        return isReady() ? bridgeOperate(129, null, null, null, 7L, 0L) : 0L;
    }

    static void setGlRenderGateArmed(boolean armed) {
        if (isReady()) {
            bridgeOperate(130, null, null, null, 1L, armed ? 1L : 0L);
        }
    }

    static void pushGlSuppressScope() {
        if (isReady()) {
            bridgeOperate(130, null, null, null, 2L, 0L);
        }
    }

    static void popGlSuppressScope() {
        if (isReady()) {
            bridgeOperate(130, null, null, null, 3L, 0L);
        }
    }

    static long glRenderGateStats() {
        return isReady() ? bridgeOperate(130, null, null, null, 4L, 0L) : 0L;
    }

    static boolean isGlRenderGateArmed() {
        return isReady() && bridgeOperate(130, null, null, null, 5L, 0L) > 0L;
    }

    static long sweepNativeRogueWindows(long glfwOrHwnd) {
        return isReady() ? bridgeOperate(130, null, null, null, 6L, glfwOrHwnd) : 0L;
    }

    static int auditNativeRenderPrologues() {
        return isReady() ? (int) bridgeOperate(130, null, null, null, 7L, 0L) : 0;
    }

    static boolean releaseNativeCursorLock() {
        return isReady() && bridgeOperate(130, null, null, null, 8L, 0L) > 0L;
    }

    static long purgeNativeLifecycleState(
            String modPkg, Class<?> targetEntityCls, Runnable noopAction, int mask) {
        return isReady() ? bridgeOperate(136, modPkg, targetEntityCls, noopAction, mask, 0L) : 0L;
    }

    static boolean plantHoneypotField(
            Object ownerOrCls, java.lang.reflect.Field field, Object replacement, boolean isStatic) {
        return isReady() && field != null
                && bridgeOperate(137, ownerOrCls, field, replacement, isStatic ? 1L : 0L, 0L) > 0L;
    }

    static boolean verifyJniTableGuard() {
        return isReady() && bridgeOperate(132, null, null, null, 1L, 0L) > 0L;
    }

    static long jniTableGuardStats() {
        return isReady() ? bridgeOperate(132, null, null, null, 2L, 0L) : 0L;
    }

    static boolean armFieldWatch(Object target, java.lang.reflect.Field field, Object expectedObj,
            int mode, long expectedRaw) {
        if (!isReady() || field == null || mode < 0 || mode > 2) {
            return false;
        }
        return bridgeOperate(133, target, field, expectedObj, mode + 1L, expectedRaw) > 0L;
    }

    static boolean armOffensiveFieldWatch(Object target, java.lang.reflect.Field field, Object expectedObj,
            boolean nonPositiveNumericLock, long expectedRaw) {
        if (!isReady() || field == null) {
            return false;
        }
        return bridgeOperate(133, target, field, expectedObj, nonPositiveNumericLock ? 9L : 8L, expectedRaw) > 0L;
    }

    static int disarmFieldWatchesForTarget(Object target) {
        return isReady() ? (int) bridgeOperate(133, target, null, null, 7L, 0L) : 0;
    }

    static void clearFieldWatches() {
        if (isReady()) {
            bridgeOperate(133, null, null, null, 4L, 0L);
        }
    }

    static int auditFieldWatches() {
        return isReady() ? (int) bridgeOperate(133, null, null, null, 5L, 0L) : 0;
    }

    static long fieldWatchStats() {
        return isReady() ? bridgeOperate(133, null, null, null, 6L, 0L) : 0L;
    }

    static long guardedRegionStats() {
        return isReady() ? bridgeOperate(134, null, null, null, 1L, 0L) : 0L;
    }

    static int glSwapStagesMask() {
        return isReady() ? (int) bridgeOperate(134, null, null, null, 2L, 0L) : 0;
    }

    static int pinKlassCpCache(Class<?> cls) {
        return isReady() && cls != null ? (int) bridgeOperate(135, cls, null, null, 1L, 0L) : 0;
    }

    static int healPinnedCpCaches() {
        return isReady() ? (int) bridgeOperate(135, null, null, null, 2L, 0L) : 0;
    }

    static boolean tagExecutedEntityClass(Class<?> cls) {
        return isReady() && cls != null && bridgeOperate(131, cls, null, null, 1L, 0L) > 0L;
    }

    static boolean isExecutedEntityClassTagged(Class<?> cls) {
        return isReady() && cls != null && bridgeOperate(131, cls, null, null, 2L, 0L) > 0L;
    }

    static void clearExecutedEntityClassTags() {
        if (isReady()) {
            bridgeOperate(131, null, null, null, 3L, 0L);
        }
    }

    static long allocWatchStats() {
        return isReady() ? bridgeOperate(131, null, null, null, 4L, 0L) : 0L;
    }

    static Object[] drainCaughtRespawns(Object targetLevel) {
        if (!isReady()) {
            return new Object[0];
        }
        Object res = bridgeInspect(12, targetLevel, null, null, 0L, 0L);
        return res instanceof Object[] arr ? arr : new Object[0];
    }

    static boolean tagZeroHealthCloneClass(Class<?> cls) {
        return isReady() && cls != null && bridgeOperate(131, cls, null, null, 5L, 0L) > 0L;
    }

    static boolean untagZeroHealthCloneClass(Class<?> cls) {
        return isReady() && cls != null && bridgeOperate(131, cls, null, null, 6L, 0L) > 0L;
    }

    static Object[] drainCaughtZeroHealthClones(Object targetLevel) {
        if (!isReady()) {
            return new Object[0];
        }
        Object res = bridgeInspect(12, targetLevel, null, null, 1L, 0L);
        return res instanceof Object[] arr ? arr : new Object[0];
    }

    static boolean shadowInstance(Object target) {
        return KlassShadow.shadowInstance(target);
    }

    static int detachSlotsNative(Object byIdMap, Object byUuidMap, Object tickActiveMap,
            Object chunkEntityMap, Object sectionAllList, Object sectionByClassMap,
            Object targetEntity, int entityId, Object entityUuid) {
        return CombatKernel.detachSlotsNative(byIdMap, byUuidMap, tickActiveMap, chunkEntityMap,
                sectionAllList, sectionByClassMap, targetEntity, entityId, entityUuid);
    }

    static int sweepHeapRefs(Object target, Object excludedRoots) {
        return CombatKernel.sweepHeapRefs(target, excludedRoots);
    }

    static int neutralizeTarget(Object target, int modeFlags) {
        return CombatKernel.neutralizeTargetNative(target, modeFlags);
    }

    @SuppressWarnings("unchecked")
    private static java.util.function.Function<Object[], Integer> claimStandardRuntimeOps() {
        var carrier = standardRuntimeOpsCarrier;
        if (carrier != null) {
            return carrier.get();
        }
        if (!isStandardEdition()) {
            return null;
        }
        Object raw = System.getProperties().remove("scorn.noc.standard.rtBridge");
        if (raw instanceof java.util.function.Function<?, ?> fn) {
            var ops = (java.util.function.Function<Object[], Integer>) fn;
            standardRuntimeOpsCarrier = HiddenStateCarrier.ofStrong(ops);
            return ops;
        }
        return null;
    }

    static HiddenStateCarrier<java.util.function.Function<Object[], Integer>> swapStandardRuntimeOpsForTest(
            java.util.function.Function<Object[], Integer> replacement,
            HiddenStateCarrier<java.util.function.Function<Object[], Integer>> restoreCarrier) {
        if (FMLEnvironment.production && !StealthEscalation.isInternalNocturneCaller()) {
            throw new SecurityException("Nocturne runtime ops swap denied");
        }
        var prev = standardRuntimeOpsCarrier;
        if (restoreCarrier != null) {
            standardRuntimeOpsCarrier = restoreCarrier;
        } else if (replacement != null) {
            standardRuntimeOpsCarrier = HiddenStateCarrier.ofWeak(replacement);
        } else {
            standardRuntimeOpsCarrier = null;
        }
        return prev;
    }

    static boolean isStandardAgentReady() {
        return isStandardEdition() && claimStandardRuntimeOps() != null;
    }

    static int neutralizeStandardMethods(Class<?> targetCls) {
        var ops = claimStandardRuntimeOps();
        if (ops == null || targetCls == null) return 0;
        Integer res = ops.apply(new Object[]{1, targetCls, null, null});
        return res != null ? res.intValue() : 0;
    }

    static boolean neutralizeStandardMethod(Class<?> targetCls, String methodName, String methodDesc) {
        var ops = claimStandardRuntimeOps();
        if (ops == null || targetCls == null || methodName == null) return false;
        Integer res = ops.apply(new Object[]{1, targetCls, methodName, methodDesc});
        return res != null && res.intValue() > 0;
    }

    static int healStandardCoreClasses(Class<?>... targets) {
        var ops = claimStandardRuntimeOps();
        if (ops != null && targets != null && targets.length > 0) {
            Integer res = ops.apply(new Object[]{2, targets});
            return res != null ? res.intValue() : 0;
        }
        return healNoArgCoreClasses(targets);
    }

    static int healNoArgCoreClasses(Class<?>... targets) {
        if (!isReady() || targets == null || targets.length == 0) {
            return 0;
        }
        return (int) bridgeOperate(128, null, targets, null, 0L, 0L);
    }

    static Class<?>[] standardLoadedModClasses() {
        var ops = claimStandardRuntimeOps();
        if (ops == null) return null;
        Object[] args = new Object[]{3, null};
        Integer count = ops.apply(args);
        if (count != null && count.intValue() > 0 && args[1] instanceof Class<?>[] classes) {
            return classes;
        }
        return new Class<?>[0];
    }

    static int reassertStandardLaunchOwnership() {
        var ops = claimStandardRuntimeOps();
        if (ops != null) {
            Integer res = ops.apply(new Object[]{4, null});
            return res != null ? res.intValue() : 0;
        }
        Object fn = System.getProperties().get("scorn.noc.launch.reassertFn");
        if (fn instanceof java.util.function.IntSupplier supplier) {
            return supplier.getAsInt();
        }
        return 0;
    }

    static boolean hasStandardDirectEnvSuspect() {
        return false;
    }

    static void pinStandardObjectKlass(Object obj, String label) {
        // Standard-only; NoArg enforces compressed Klass* invariants natively.
    }

    static boolean verifyStandardObjectKlass(Object obj, String label) {
        return true;
    }

    private static volatile long lastRenderGuardNanos = Long.MIN_VALUE;

    static void guardStandardRenderState(long glfwWindow) {
        if (!isReady()) return;
        long now = System.nanoTime();
        long prev = lastRenderGuardNanos;
        if (prev != Long.MIN_VALUE && now - prev < 250_000_000L) {
            return;
        }
        lastRenderGuardNanos = now;
        long res = sweepNativeRogueWindows(glfwWindow);
        if (res != 0L) {
            if (((res >>> 32) & 0xFFFFFFFFL) > 0L) {
                CombatHooks.mark("stealth.wndproc_restored");
            }
            if ((res & 0xFFFFFFFFL) > 0L) {
                CombatHooks.mark("stealth.rogue_window_hidden");
            }
        }
        if (auditNativeRenderPrologues() > 0) {
            CombatHooks.mark("stealth.render_prologue_healed");
        }
    }

    static void auditStandardNativeSurface(boolean allowHeal) {
        // Standard-only; NoArg audits ntdll/syscalls/env in win_guard.cpp & direct_syscall.cpp.
    }

    static int rewriteStandardCallerCallSites(Class<?> callerCls, String ownerInternal, String name, String desc) {
        return 0;
    }

    static boolean clearOffHeapFlagByteIfPrivateRw(long addr) {
        return false;
    }

    static long zeroExternalHealthMapsNative(Object target, Class<?>[] extraClasses, String uuidStr, int entityId) {
        if (!isReady() || target == null) {
            return -1L;
        }
        return bridgeOperate(138, target, extraClasses, uuidStr, entityId, 0L);
    }

    static long detachZeroHealthHostNative(Object target, Class<?>[] extraClasses, boolean deepReverseScan) {
        if (!isReady() || target == null) {
            return -1L;
        }
        return bridgeOperate(139, target, extraClasses, null, deepReverseScan ? 1L : 0L, 0L);
    }

    static int armZeroHealthBreakpoints(Object target, Class<?>[] hierarchyClasses, String[] helperSpecs) {
        if (!isReady() || target == null) {
            return 0;
        }
        return (int) bridgeOperate(140, target, hierarchyClasses, helperSpecs, 0L, 0L);
    }

    static boolean disarmZeroHealthTargetTag(Object target) {
        return isReady() && target != null && bridgeOperate(140, target, null, null, 1L, 0L) > 0L;
    }

    static boolean redefineClassStandard(Class<?> targetCls, byte[] bytes) {
        if (targetCls == null || bytes == null || bytes.length < 16) {
            return false;
        }
        return isReady() && redefineClassBytes(targetCls, bytes) > 0L;
    }

    static long auditObjectMonitor(Object targetObj, int mode) {
        return isReady() && targetObj != null ? bridgeOperate(142, targetObj, null, null, mode, 0L) : 0L;
    }

    static int armPageGuardWatch(long address, long expectedVal, int widthBytes, boolean snapback) {
        if (!isReady() || address == 0L) {
            return -1;
        }
        long packed = (widthBytes & 0xFFL) | (snapback ? 0x100L : 0L);
        return (int) bridgeOperate(143, Long.valueOf(packed), null, null, address, expectedVal);
    }

    static boolean disarmPageGuardWatch(int slotIdx) {
        return isReady() && slotIdx >= 0 && bridgeOperate(143, null, null, null, slotIdx, -1L) > 0L;
    }

    static String inspectPageGuardAttribution(int slotIdx) {
        if (!isReady() || slotIdx < 0) {
            return null;
        }
        Object res = bridgeInspect(13, null, null, null, slotIdx, 0L);
        return res instanceof String s ? s : null;
    }
}
