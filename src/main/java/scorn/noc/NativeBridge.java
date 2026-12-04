package scorn.noc;

import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Executable;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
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
    private static volatile java.util.function.Function<Object[], Integer> standardRuntimeOps;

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
                StandardNativeShield.initialize();
                if (!"true".equals(System.getProperty("scorn.noc.standard.agentReady"))) {
                    StandardNativeShield.tryInProcessAgentAttach();
                }
                claimStandardRuntimeOps();
                boolean canaryOk = verifyRetransformCanary();
                boolean asmActive = CoreIntegrity.asmActive();
                if (!canaryOk || !asmActive || !isStandardAgentReady()) {
                    int textHealed = StandardNativeShield.healJvmAndInstrumentTextSections(true);
                    if (!"true".equals(System.getProperty("scorn.noc.standard.agentReady"))) {
                        StandardNativeShield.tryInProcessAgentAttach();
                        claimStandardRuntimeOps();
                    }
                    int recovered = recoverStandardAfterJvmtiHeal();
                    if (!CoreIntegrity.asmActive() || recovered == 0) {
                        int snapHealed = StandardNativeShield.snapHealCachedJvmSpans();
                        if (snapHealed == 0 && StandardNativeShield.cachedJvmSpanCount() == 0) {
                            snapHealed = StandardNativeShield.healJvmAndInstrumentTextSections(true);
                        }
                        textHealed += snapHealed;
                        if (!"true".equals(System.getProperty("scorn.noc.standard.agentReady"))) {
                            StandardNativeShield.tryInProcessAgentAttach();
                            claimStandardRuntimeOps();
                        }
                        recovered += recoverStandardAfterJvmtiHeal();
                    }
                    NocturneMod.LOGGER.info(
                            "Nocturne Standard JVMTI recovery textSpansHealed={} classesRecovered={} agentReady={} asmActive={}",
                            textHealed, recovered, isStandardAgentReady(), CoreIntegrity.asmActive());
                }
                boolean pluginOk = !FMLEnvironment.production
                        || "true".equals(System.getProperty("scorn.noc.standard.pluginReady"));
                if (pluginOk && CoreIntegrity.asmActive()) {
                    ensureKernel();
                    payloadState = "VERIFIED standard=pure-java " + StandardNativeShield.summary();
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

    static final class IntegrityState {
        private final boolean portsBound;
        private final int verifiedPorts;
        private final boolean ready;
        private final boolean kernelReady;
        private final CoreIntegrity.Counters counters;

        IntegrityState(boolean portsBound, int verifiedPorts, boolean ready, boolean kernelReady,
                       CoreIntegrity.Counters counters) {
            this.portsBound = portsBound;
            this.verifiedPorts = verifiedPorts;
            this.ready = ready;
            this.kernelReady = kernelReady;
            this.counters = counters;
        }

        boolean portsBound() { return portsBound; }
        int verifiedPorts() { return verifiedPorts; }
        boolean ready() { return ready; }
        boolean kernelReady() { return kernelReady; }
        CoreIntegrity.Counters counters() { return counters; }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof IntegrityState other && portsBound == other.portsBound
                    && verifiedPorts == other.verifiedPorts && ready == other.ready
                    && kernelReady == other.kernelReady && java.util.Objects.equals(counters, other.counters));
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(portsBound, verifiedPorts, ready, kernelReady, counters);
        }

        @Override
        public String toString() {
            return "IntegrityState[portsBound=" + portsBound + ", verifiedPorts=" + verifiedPorts
                    + ", ready=" + ready + ", kernelReady=" + kernelReady + ", counters=" + counters + "]";
        }
    }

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
                MethodHandles.lookup().defineClass(readKernelBytes());
                kernelReady = true;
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
            return;
        }
        int verified = verifiedPorts(active);
        if (verified != EXPECTED_PORTS) {
            if (FMLEnvironment.production && Boolean.parseBoolean(System.getProperty("noc.strictLayer1", "true"))) {
                throw new IllegalStateException("Nocturne native Layer 1 ports missing in production");
            }
            // Only the normal Java compatibility kernel is available without a healthy native bridge.
            try {
                MethodHandles.lookup().defineClass(readKernelBytes());
                kernelReady = true;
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
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Unable to initialize Nocturne combat kernel", failure);
        }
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
            var hidden = MethodHandles.lookup().defineHiddenClassWithClassData(resource.readAllBytes(), data, true);
            if (hidden.lookupClass().isHidden() && hidden.lookupClass() != Object.class) {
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

    static Class<?>[] loadedClasses(String internalPrefix, int limit) {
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
        return bridgeOperate(102, callerCls, targetMethod, replacementMethod, restore ? 1L : 0L, 0L);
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

    static boolean swapMethodWithStub(java.lang.reflect.Method method, java.lang.reflect.Method stub) {
        return method != null && stub != null && bridgeOperate(112, method, stub, null, 3L, 0L) > 0L;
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

    // NoArg-only native capabilities; safe no-ops on Standard so shared business classes stay identical.
    static void setGlRenderGateArmed(boolean armed) {
    }

    static void pushGlSuppressScope() {
    }

    static void popGlSuppressScope() {
    }

    static long glRenderGateStats() {
        return 0L;
    }

    static boolean isGlRenderGateArmed() {
        return false;
    }

    static boolean verifyJniTableGuard() {
        return false;
    }

    static long jniTableGuardStats() {
        return 0L;
    }

    static boolean armFieldWatch(Object target, java.lang.reflect.Field field, Object expectedObj,
            int mode, long expectedRaw) {
        return false;
    }

    static int disarmFieldWatchesForTarget(Object target) {
        return 0;
    }

    static void clearFieldWatches() {
    }

    static int auditFieldWatches() {
        return 0;
    }

    static long fieldWatchStats() {
        return 0L;
    }

    static long guardedRegionStats() {
        return 0L;
    }

    static int glSwapStagesMask() {
        return 0;
    }

    static int pinKlassCpCache(Class<?> cls) {
        return 0;
    }

    static int healPinnedCpCaches() {
        return 0;
    }

    static boolean tagExecutedEntityClass(Class<?> cls) {
        return false;
    }

    static boolean isExecutedEntityClassTagged(Class<?> cls) {
        return false;
    }

    static void clearExecutedEntityClassTags() {
    }

    static long allocWatchStats() {
        return 0L;
    }

    static Object[] drainCaughtRespawns(Object targetLevel) {
        return new Object[0];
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
        java.util.function.Function<Object[], Integer> cached = standardRuntimeOps;
        if (cached != null || !isStandardEdition()) {
            return cached;
        }
        Object raw = System.getProperties().remove("scorn.noc.standard.rtBridge");
        if (raw instanceof java.util.function.Function<?, ?> fn) {
            cached = (java.util.function.Function<Object[], Integer>) fn;
            standardRuntimeOps = cached;
        }
        return cached;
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
        if (ops == null || targets == null || targets.length == 0) return 0;
        Integer res = ops.apply(new Object[]{2, targets});
        return res != null ? res.intValue() : 0;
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
        return isStandardEdition() && StandardNativeShield.directEnvSuspectMask() != 0;
    }

    static void pinStandardObjectKlass(Object obj, String label) {
        if (isStandardEdition()) {
            StandardNativeShield.pinObjectKlass(obj, label);
        }
    }

    static boolean verifyStandardObjectKlass(Object obj, String label) {
        return !isStandardEdition() || StandardNativeShield.verifyObjectKlass(obj, label);
    }

    static void guardStandardRenderState(long glfwWindow) {
        if (isStandardEdition()) {
            StandardNativeShield.guardRenderState(glfwWindow);
        }
    }

    static void auditStandardNativeSurface(boolean allowHeal) {
        if (isStandardEdition()) {
            StandardNativeShield.initialize();
            StandardNativeShield.auditNativeSurface(allowHeal);
        }
    }

    static int rewriteStandardCallerCallSites(Class<?> callerCls, String ownerInternal, String name, String desc) {
        var ops = claimStandardRuntimeOps();
        if (ops == null || callerCls == null || ownerInternal == null || name == null) return 0;
        Integer res = ops.apply(new Object[]{6, callerCls, ownerInternal, name, desc});
        return res != null ? res.intValue() : 0;
    }

    static boolean clearOffHeapFlagByteIfPrivateRw(long addr) {
        return isStandardEdition() && StandardNativeShield.clearOffHeapFlagByteIfPrivateRw(addr);
    }

    static int recoverStandardAfterJvmtiHeal() {
        var ops = claimStandardRuntimeOps();
        if (ops == null) return 0;
        Integer res = ops.apply(new Object[]{7});
        return res != null ? res.intValue() : 0;
    }

    static int snapHealStandardJvm() {
        return isStandardEdition() ? StandardNativeShield.snapHealCachedJvmSpans() : 0;
    }

    static int healStandardJvmText() {
        return isStandardEdition() ? StandardNativeShield.healJvmAndInstrumentTextSections(true) : 0;
    }

    static boolean retryStandardAgentAttach() {
        return isStandardEdition() && StandardNativeShield.tryInProcessAgentAttach();
    }

    static int sweepStandardRogueWindows(long glfwWindow) {
        return isStandardEdition() ? StandardNativeShield.sweepRogueProcessWindows(glfwWindow, true) : 0;
    }
}
