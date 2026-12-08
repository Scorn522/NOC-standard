package scorn.noc;

import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.MethodHandles;
import net.minecraftforge.fml.loading.FMLEnvironment;
import net.minecraft.world.entity.Entity;

final class NativeBridge {
    private static final String KERNEL_RESOURCE = "/META-INF/noc/kernel/CombatKernel.bin";
    private static final long LOADED_MOD_CLASSES_TTL_NANOS = 500_000_000L;
    private static volatile boolean kernelReady;
    private static volatile Boolean standardEdition;
    private static volatile java.lang.String payloadState = "NOT_OBSERVED";
    private static volatile HiddenStateCarrier<java.util.function.Function<Object[], Integer>> standardRuntimeOpsCarrier;
    private static volatile HiddenStateCarrier<Class<?>> hiddenKernelMirrorCarrier;
    private static volatile Object cachedLoadedModClassesOps;
    private static volatile Class<?>[] cachedLoadedModClasses;
    private static volatile long cachedLoadedModClassesNanos;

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

    static synchronized void initialize() {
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
        return !FMLEnvironment.production ? "NOT_APPLICABLE userdev" : payloadState;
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

    static boolean isReady() {
        return false;
    }

    static IntegrityState integrityState() {
        return new IntegrityState(false, 0, false, kernelReady, null);
    }

    static synchronized void ensureKernel() {
        if (kernelReady) {
            return;
        }
        if (isStandardEdition()) {
            try {
                byte[] kernelBytes = readKernelBytes();
                Class<?> kernelCls;
                try {
                    kernelCls = MethodHandles.lookup().defineClass(kernelBytes);
                } catch (LinkageError alreadyDefined) {
                    if (FMLEnvironment.production) {
                        throw alreadyDefined;
                    }
                    kernelCls = Class.forName("scorn.noc.CombatKernel", false,
                            NativeBridge.class.getClassLoader());
                }
                kernelReady = true;
                armHiddenKernelMirror(kernelBytes);
                registerKernelAfterLoad(kernelCls);
                HiddenStateCarrier.recordArmedTelemetry();
                return;
            } catch (IOException | IllegalAccessException | ClassNotFoundException failure) {
                throw new IllegalStateException("Cannot initialize Standard CombatKernel", failure);
            }
        }
        if (!FMLEnvironment.production) {
            kernelReady = true; // The kernel is a regular class in userdev.
            try {
                byte[] kernelBytes = readKernelBytes();
                armHiddenKernelMirror(kernelBytes);
            } catch (IOException ignored) {
            }
            try {
                registerKernelAfterLoad(Class.forName("scorn.noc.CombatKernel", false,
                        NativeBridge.class.getClassLoader()));
            } catch (Throwable ignored) {
            }
            HiddenStateCarrier.recordArmedTelemetry();
            return;
        }
        try {
            byte[] kernelBytes = readKernelBytes();
            Class<?> kernelCls = MethodHandles.lookup().defineClass(kernelBytes);
            kernelReady = true;
            armHiddenKernelMirror(kernelBytes);
            registerKernelAfterLoad(kernelCls);
            HiddenStateCarrier.recordArmedTelemetry();
        } catch (IOException | IllegalAccessException failure) {
            throw new IllegalStateException("Cannot initialize compatibility kernel", failure);
        }
    }

    private static synchronized void armHiddenKernelMirror(byte[] kernelBytes) {
        if (hiddenKernelMirrorCarrier != null || kernelBytes == null || kernelBytes.length < 16) {
            return;
        }
        try {
            Class<?> mirror = HiddenStateCarrier.defineStrongHiddenClass(kernelBytes);
            if (mirror != null) {
                hiddenKernelMirrorCarrier = HiddenStateCarrier.ofStrong(mirror);
            }
        } catch (Throwable ignored) {
        }
    }

    static Class<?> hiddenKernelMirror() {
        var carrier = hiddenKernelMirrorCarrier;
        return carrier != null ? carrier.get() : null;
    }

    private static void registerKernelAfterLoad(Class<?> kernelCls) {
        try {
            StealthReflection.registerRuntimeNocturneClass(kernelCls);
            if (isStandardEdition()) {
                MetaspaceSurgery.armKernelSelfMethodGuard();
            }
        } catch (Throwable ignored) {
        }
    }

    static boolean kernelReady() { return kernelReady; }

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
        CombatHooks.publishRetirement(entity);
    }

    static boolean isRetired(Entity entity) {
        return false;
    }

    static boolean verifyRetransformCanary() {
        if (isStandardEdition()) {
            var ops = claimStandardRuntimeOps();
            if (ops == null) {
                return true;
            }
            Integer res = ops.apply(new Object[]{5});
            if (res != null && res.intValue() > 0) {
                return true;
            }
            try {
                if (JvmtiEnvShield.reenableOwnClassFileLoadHook() > 0) {
                    res = ops.apply(new Object[]{5});
                    if (res != null && res.intValue() > 0) {
                        return true;
                    }
                }
            } catch (Throwable ignored) {
            }
            CombatHooks.mark("stealth.retransform_canary_failed");
            reassertStandardLaunchOwnership();
            return false;
        }
        return true;
    }

    static boolean shadowInstance(Object target) {
        return KlassShadow.shadowInstance(target);
    }

    static int sweepHeapRefs(Object target, Object excludedRoots) {
        return CombatKernel.sweepHeapRefs(target, excludedRoots);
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
        if (FMLEnvironment.production || !StealthEscalation.isInternalNocturneCaller()) {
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
        if (ops == null || targets == null || targets.length == 0) return 0;
        Integer res = ops.apply(new Object[]{2, targets});
        return res != null ? res.intValue() : 0;
    }

    static int healStandardCoreClassesViaChannel4(Class<?>... targets) {
        var ops = claimStandardRuntimeOps();
        if (ops == null || targets == null || targets.length == 0) return 0;
        var ch4 = StandardNativeShield.synthesizeInProcessInstrumentation();
        if (ch4 == null || !ch4.isRedefineClassesSupported()) return 0;
        Integer res = ops.apply(new Object[]{2, targets, ch4});
        return res != null ? res.intValue() : 0;
    }

    static Class<?>[] standardLoadedModClasses() {
        var ops = claimStandardRuntimeOps();
        if (ops == null) return null;
        long now = System.nanoTime();
        if (cachedLoadedModClassesOps == ops && cachedLoadedModClasses != null
                && now - cachedLoadedModClassesNanos < LOADED_MOD_CLASSES_TTL_NANOS) {
            return cachedLoadedModClasses;
        }
        Object[] args = new Object[]{3, null};
        Integer count = ops.apply(args);
        Class<?>[] result = (count != null && count.intValue() > 0 && args[1] instanceof Class<?>[] classes)
                ? classes
                : new Class<?>[0];
        cachedLoadedModClassesOps = ops;
        cachedLoadedModClasses = result;
        cachedLoadedModClassesNanos = now;
        return result;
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
        int healed = res != null ? res.intValue() : 0;
        if (healed > 0) {
            return healed;
        }
        var ch4 = StandardNativeShield.synthesizeInProcessInstrumentation();
        if (ch4 != null && ch4.isRedefineClassesSupported()) {
            Integer ch4Res = ops.apply(new Object[]{7, ch4});
            return ch4Res != null ? ch4Res.intValue() : 0;
        }
        return 0;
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

    static Class<?>[] purgeStandardHostileTransformers(String pkgPrefix) {
        var ops = claimStandardRuntimeOps();
        if (ops == null) return new Class<?>[0];
        Object[] args = new Object[]{8, pkgPrefix, null};
        Integer res = ops.apply(args);
        if (res != null && res.intValue() > 0 && args[2] instanceof Class<?>[] removed) {
            return removed;
        }
        return new Class<?>[0];
    }

    static long[] queryOwnJvmtiAgentEnvs() {
        var ops = claimStandardRuntimeOps();
        if (ops == null) return new long[0];
        Object[] out = new Object[1];
        try {
            Integer rc = ops.apply(new Object[]{10, out});
            if (rc == null || rc.intValue() <= 0 || out[0] == null) {
                return new long[0];
            }
            Object inst = out[0];
            java.lang.reflect.Field f = inst.getClass().getDeclaredField("mNativeAgent");
            if (!StandardHotSpotProber.forceAccessible(f)) {
                return new long[0];
            }
            long agentPtr = f.getLong(inst);
            if (agentPtr == 0L || !StandardNativeShield.isMemoryAccessible(agentPtr, 40L, false)) {
                return new long[0];
            }
            sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
            long envNormal = u.getLong(agentPtr + 8L);
            long envRetrans = u.getLong(agentPtr + 32L);
            if (envNormal != 0L && envRetrans != 0L && envRetrans != envNormal) {
                return new long[]{envNormal, envRetrans};
            }
            return envNormal != 0L ? new long[]{envNormal} : new long[0];
        } catch (Throwable ignored) {
            return new long[0];
        } finally {
            out[0] = null;
        }
    }

    static boolean redefineClassStandard(Class<?> targetCls, byte[] bytes) {
        var ops = claimStandardRuntimeOps();
        if (ops == null || targetCls == null || bytes == null || bytes.length < 16) {
            return false;
        }
        Integer res = ops.apply(new Object[]{9, targetCls, bytes});
        return res != null && res.intValue() > 0;
    }

    static long redefineClassBytes(Class<?> targetCls, byte[] bytes) {
        return redefineClassStandard(targetCls, bytes) ? 1L : 0L;
    }

    static boolean neutralizeMethod(java.lang.reflect.Method method) {
        return false;
    }

    static boolean neutralizeMethodReturnTrue(java.lang.reflect.Method method) {
        return false;
    }

    static long zeroExternalHealthMapsNative(Object target, Class<?>[] extraClasses, String uuidStr, int entityId) {
        return -1L;
    }

    static long detachZeroHealthHostNative(Object target, Class<?>[] extraClasses, boolean deepReverseScan) {
        return -1L;
    }
}
