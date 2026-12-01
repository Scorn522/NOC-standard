package scorn.noc.launch;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class EarlyBridge {
    private static volatile Logger loggerInstance = LoggerFactory.getLogger(EarlyBridge.class);
    private static volatile MethodType tagMethodType = MethodType.methodType(boolean.class, Object.class);
    private static volatile Endpoint endpoint;
    private static boolean initializing;
    private static volatile int payloadAudit;
    private static volatile boolean stage1Loaded;
    private static volatile boolean agentBoot;
    private static volatile boolean entryAudit;
    private static volatile String bootstrapEntry;
    private static volatile String observedServices;
    private static IllegalStateException initializationFailure;

    private EarlyBridge() {}

    private static Logger logger() {
        Logger l = loggerInstance;
        if (l == null) {
            l = LoggerFactory.getLogger(EarlyBridge.class);
            loggerInstance = l;
        }
        return l;
    }

    private static MethodType tagMethod() {
        MethodType t = tagMethodType;
        if (t == null) {
            t = MethodType.methodType(boolean.class, Object.class);
            tagMethodType = t;
        }
        return t;
    }

    public static int canary(int seed) {
        return seed ^ 0x5A3C19E7;
    }

    public static void bootstrapFromShell(Path gameDirectory, String source) {
        boolean alreadyReady = isInitialized();
        if (gameDirectory != null) {
            initialize(gameDirectory, source);
            completeAgentHandoff();
        }
        if (!alreadyReady && isInitialized()) {
            logger().info("Nocturne Layer 1 initialized from {}", source);
        }
        LaunchPipelineGuard.installModLauncherGuards();
        LaunchPipelineGuard.protectServiceLayerCatalog();
    }

    static boolean isInitialized() {
        return endpoint != null;
    }

    static boolean isStage1Loaded() {
        return stage1Loaded;
    }

    public static void markStage1Loaded() {
        stage1Loaded = true;
    }

    static boolean isAgentBoot() {
        return agentBoot;
    }

    static String[] readRawCommandLineArgs() {
        if (!stage1Loaded && !agentBoot) {
            return null;
        }
        return commandLineArgs();
    }

    static void completeAgentHandoff() {
        if (agentBoot || stage1Loaded) {
            stage1AgentInfo(true);
        }
    }

    static void bindRelaunchChildLifetime(long pid) {
        if ((stage1Loaded || agentBoot) && pid > 0) {
            bindRelaunchChild(pid);
        }
    }

    static void noteBootstrapServices(Set<String> services) {
        if (services == null || observedServices != null) return;
        List<String> sorted = new ArrayList<>(services);
        sorted.sort(String::compareTo);
        observedServices = String.join(",", sorted);
        logger().info("Nocturne Layer 1 transformation peers=[{}]", observedServices);
    }

    static void initialize(Path gameDirectory) {
        initialize(gameDirectory, "mod-locator");
    }

    static boolean strictLayer1() {
        return Boolean.parseBoolean(System.getProperty("noc.strictLayer1", "true"));
    }

    static synchronized void initialize(Path gameDirectory, String source) {
        if (endpoint != null) return;
        if (initializationFailure != null) {
            if (strictLayer1()) throw initializationFailure;
            return;
        }
        if (initializing) throw new IllegalStateException("Recursive Nocturne Layer 1 initialization");
        initializing = true;
        boolean fromAgent = "agent-onload".equals(source);
        if (fromAgent) {
            stage1Loaded = true;
            agentBoot = true;
        }
        if (bootstrapEntry == null) {
            bootstrapEntry = source == null ? "unknown" : source;
        }
        byte[] gameBridge = null;
        try {
            boolean noArg = NocModLocator.isNoArgEdition();
            if (!noArg) {
                String preReason = NocRelauncher.preNativeReason(bootstrapEntry);
                if (preReason != null) {
                    NocRelauncher.relaunchAndWaitOrExit(gameDirectory, System.mapLibraryName("noc_stage1"), preReason);
                }
            }
            byte[] gameBytes = NocModLocator.gamePayloadBytes();
            gameBridge = NocModLocator.bridgeBytes(gameBytes);
            logger().info("Nocturne GAME payload decrypted in-memory bytes={}", gameBytes.length);

            byte[] canonical = NocModLocator.resource(EarlyBridge.class, "NativeEndpoint.class");
            boolean reflective = Boolean.parseBoolean(System.getProperty("noc.reflective", "true"));
            if (reflective) {
                String stage1Name = System.mapLibraryName("noc_stage1");
                if (fromAgent) {
                    String loadedAgentPath = stage1AgentInfo(false);
                    if (loadedAgentPath == null || loadedAgentPath.isEmpty()) {
                        throw new IllegalStateException("Nocturne -agentpath stage1 info unavailable");
                    }
                    NocModLocator.verifyAgentStage1(loadedAgentPath);
                } else {
                    NocModLocator.loadVerifiedStage1(gameDirectory, stage1Name);
                }
                byte[] coreBytes = NocModLocator.nativeLibraryBytes();
                try {
                    boolean wipeHeaders = Boolean.parseBoolean(System.getProperty("noc.wipePeHeaders", "true"));
                    int bootStatus = bootCore(coreBytes, wipeHeaders);
                    if (bootStatus != 0) {
                        throw new IllegalStateException("Nocturne reflective core boot failed status=" + bootStatus);
                    }
                } finally {
                    Arrays.fill(coreBytes, (byte) 0);
                }
            } else {
                String filename = System.mapLibraryName("noc_bridge");
                System.load(NocModLocator.nativeLibrary(gameDirectory, filename).toString());
            }
            payloadAudit = verifyPayload(gameBytes);
            if (payloadAudit != 3) {
                throw new IllegalStateException("Nocturne payload digest mismatch audit=" + payloadAudit);
            }
            String[] protectedNames = noArg
                    ? new String[]{"EarlyBridge", "EarlyBridge$Endpoint", "NocTransformer",
                            "NocTransformer$SafeClassWriter", "LaunchPipelineReplay", "NocModLocator",
                            "NocWindowProvider", "LaunchPipelineGuard",
                            "LaunchPipelineGuard$IsolatedLaunchPlugin", "NativeEndpoint", "NocMemoryFs",
                            "NocMemoryFs$Provider", "NocMemoryFs$MemPath",
                            "NocMemoryFs$MemAttrs", "NocMemoryFs$MemChannel",
                            "NocMemoryFs$MemDirStream", "NocMemoryFs$MemAttrView",
                            "cpw.mods.earlyext.EarlyWindowShell", "cpw.mods.earlyext.EarlyLocatorShell"}
                    : new String[]{"EarlyBridge", "EarlyBridge$Endpoint", "NocTransformer",
                            "NocTransformer$SafeClassWriter", "LaunchPipelineReplay", "NocModLocator",
                            "NocWindowProvider", "NocTransformerDiscovery", "LaunchPipelineGuard",
                            "LaunchPipelineGuard$IsolatedLaunchPlugin", "NocRelauncher", "NativeEndpoint",
                            "NocMemoryFs", "NocMemoryFs$Provider", "NocMemoryFs$MemPath",
                            "NocMemoryFs$MemAttrs", "NocMemoryFs$MemChannel",
                            "NocMemoryFs$MemDirStream", "NocMemoryFs$MemAttrView"};
            byte[][] baselines = new byte[protectedNames.length][];
            Class<?>[] protectedClasses = new Class<?>[protectedNames.length];
            for (int index = 0; index < protectedNames.length; index++) {
                String entry = protectedNames[index];
                boolean qualified = entry.indexOf('.') >= 0;
                String resPath = qualified ? ("/" + entry.replace('.', '/') + ".class") : (entry + ".class");
                String fqcn = qualified ? entry : ("scorn.noc.launch." + entry);
                baselines[index] = NocModLocator.resource(EarlyBridge.class, resPath);
                protectedClasses[index] = Class.forName(fqcn, false, EarlyBridge.class.getClassLoader());
            }
            boolean deferWinGuard = !noArg && !fromAgent && System.getProperty("noc.extremeNative") == null
                    && !"never".equals(NocRelauncher.policy()) && NocRelauncher.relaunchAllowedForDist();
            if (deferWinGuard) {
                // Probe foreign hooks/anomalies before arming DR0-DR3 hardware breakpoints on launch #1.
                System.setProperty("noc.deferWinGuard", "true");
            }
            int status = installGuard(canonical, protectedClasses, baselines);
            if (status != 0) throw new IllegalStateException("JVMTI guard installation status " + status);
            if (noArg) {
                int anomalies = startupAnomalyFlags();
                if (anomalies != 0) {
                    logger().warn("Nocturne no-arg native startup observed anomalyFlags={}; staying in-process without relaunch",
                            anomalies);
                }
            } else {
                String postReason = NocRelauncher.postGuardReason(startupAnomalyFlags());
                if (postReason != null) {
                    if (deferWinGuard) {
                        System.clearProperty("noc.deferWinGuard");
                    }
                    shutdownGuardForRelaunch();
                    NocRelauncher.relaunchAndWaitOrExit(gameDirectory, System.mapLibraryName("noc_stage1"), postReason);
                }
                if (deferWinGuard) {
                    System.clearProperty("noc.deferWinGuard");
                    releaseDeferredWinGuard();
                }
            }
            Endpoint candidate = selectEndpoint(canonical);
            report("early-window", candidate, true);
            entryAudit = true;
            var transformer = MethodHandles.lookup().defineHiddenClass(
                    NocModLocator.resource(EarlyBridge.class, "NocTransformer.class"), true);
            Class<?> transformerHost = transformer.lookupClass();
            String[] targets = (String[]) transformer.findStatic(transformerHost, "targets",
                    MethodType.methodType(String[].class)).invokeExact();
            status = installGameHooks(targets, gameBridge, transformerHost,
                    new MethodHandle[]{candidate.retire(), candidate.isRetired(), candidate.status(),
                            candidate.forceEntityRemoved(), candidate.detachSlotsNative(),
                            candidate.installKernel(), candidate.sweepHeapRefs(),
                            candidate.neutralizeTarget(), candidate.repairHolderNative(),
                            candidate.setOverlayState(), candidate.bridgeInspect(),
                            candidate.bridgeOperate()});
            if (status != 0) throw new IllegalStateException("Class-load ASM hook installation status " + status);
            installArchiveGameBaselines(gameBytes);
            LaunchPipelineGuard.scrubLoadedLibraryRecord("noc_stage1");
            LaunchPipelineGuard.installModLauncherGuards();
            LaunchPipelineGuard.protectServiceLayerCatalog();
            endpoint = candidate;
            logger().info("Nocturne hidden ASM/JNI cores installed; mode={} entry={} SERVICE baselines={} services=[{}]",
                    noArg ? "noarg" : "extreme", bootstrapEntry, protectedNames.length,
                    observedServices == null ? "" : observedServices);
        } catch (Throwable error) {
            // Native registration may already be partially complete. Preserve the first failure for later callers.
            initializationFailure = new IllegalStateException("Nocturne Layer 1 initialization failed", error);
            if (strictLayer1()) {
                logger().error("Nocturne strict Layer 1 initialization failed; aborting", initializationFailure);
                throw initializationFailure;
            }
            logger().warn("Nocturne early bridge degraded; game payload remains available", initializationFailure);
        } finally {
            if (gameBridge != null) {
                Arrays.fill(gameBridge, (byte) 0);
            }
            initializing = false;
        }
    }

    private static void installArchiveGameBaselines(byte[] gameBytes) throws IOException {
        List<String> names = new ArrayList<>();
        List<byte[]> images = new ArrayList<>();
        try (var jar = new ZipInputStream(new ByteArrayInputStream(gameBytes))) {
            ZipEntry entry;
            while ((entry = jar.getNextEntry()) != null) {
                String name = entry.getName();
                if (entry.isDirectory()) continue;
                if (name.equals("META-INF/noc/kernel/CombatKernel.bin")) {
                    names.add("scorn/noc/CombatKernel");
                    images.add(jar.readAllBytes());
                    continue;
                }
                if (!name.startsWith("scorn/noc/") || !name.endsWith(".class")) continue;
                if (name.startsWith("scorn/noc/mixin/")
                        || name.startsWith("scorn/noc/BladeRegression")
                        || name.equals("scorn/noc/CoreIntegrity.class")) {
                    continue;
                }
                names.add(name.substring(0, name.length() - ".class".length()));
                images.add(jar.readAllBytes());
            }
        }
        int status = installGameBaselines(names.toArray(String[]::new), images.toArray(byte[][]::new));
        if (status != 0) throw new IllegalStateException("GAME baseline installation status " + status);
        logger().info("Nocturne GAME baselines armed={}", names.size());
    }

    private static Endpoint selectEndpoint(byte[] canonical) throws ReflectiveOperationException {
        MethodHandles.Lookup hiddenLookup = MethodHandles.lookup().defineHiddenClass(canonical, true);
        Class<?> host = hiddenLookup.lookupClass();
        if (!host.isHidden() || host.getClassLoader() != EarlyBridge.class.getClassLoader()) {
            throw new IllegalStateException("Unexpected hidden JNI endpoint identity");
        }
        return bind(hiddenLookup, host);
    }

    private static Endpoint bind(MethodHandles.Lookup lookup, Class<?> host) throws ReflectiveOperationException {
        int status = bindNatives(host);
        if (status != 0) throw new IllegalStateException("JNI endpoint registration status " + status);
        return new Endpoint(
                host,
                lookup.findStatic(host, "retire", tagMethod()),
                lookup.findStatic(host, "isRetired", tagMethod()),
                lookup.findStatic(host, "status", MethodType.methodType(long.class)),
                lookup.findStatic(host, "forceEntityRemoved",
                        MethodType.methodType(boolean.class, Object.class, Object.class, Object.class)),
                lookup.findStatic(host, "detachSlotsNative",
                        MethodType.methodType(int.class, Object.class, Object.class, Object.class, Object.class,
                                Object.class, Object.class, Object.class, int.class, Object.class)),
                lookup.findStatic(host, "installKernel",
                        MethodType.methodType(boolean.class, ClassLoader.class, byte[].class)),
                lookup.findStatic(host, "sweepHeapRefs",
                        MethodType.methodType(int.class, Object.class, Object.class)),
                lookup.findStatic(host, "neutralizeTarget",
                        MethodType.methodType(int.class, Object.class, Class.class, int.class)),
                lookup.findStatic(host, "repairHolderNative",
                        MethodType.methodType(long.class, Object.class, Object.class, long.class, float.class)),
                lookup.findStatic(host, "setOverlayState",
                        MethodType.methodType(int.class, int.class)),
                lookup.findStatic(host, "bridgeInspect",
                        MethodType.methodType(Object.class, int.class, Object.class, Object.class, Object.class,
                                long.class, long.class)),
                lookup.findStatic(host, "bridgeOperate",
                        MethodType.methodType(long.class, int.class, Object.class, Object.class, Object.class,
                                long.class, long.class)),
                lookup.findStatic(host, "bodyProbe", MethodType.methodType(int.class, int.class)));
    }

    private static boolean invokeTag(MethodHandle method, Object object) {
        try {
            return (boolean) method.invokeExact(object);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Unexpected JNI tag invocation failure", failure);
        }
    }

    private static void report(String phase, Endpoint active, boolean retransform) {
        long audit = auditEndpoint(active.host(), retransform && !active.host().isHidden());
        if (audit < 0) throw new IllegalStateException("JVMTI endpoint audit status " + audit);
        try {
            int left = (int) active.body().invokeExact(0x1876);
            int right = (int) active.body().invokeExact(0x34a9);
            if (left != 0x3905 || right != 0x15da) {
                throw new IllegalStateException("Endpoint Java body challenge disagrees with the reference");
            }
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Unexpected endpoint body invocation failure", failure);
        }
        Object marked = new Object();
        Object untouched = new Object();
        if (invokeTag(active.isRetired(), marked) || !invokeTag(active.retire(), marked)
                || !invokeTag(active.isRetired(), marked) || invokeTag(active.isRetired(), untouched)) {
            throw new IllegalStateException("JVMTI object identity challenge failed");
        }
        logger().info("Nocturne Layer 1 self-check phase={} endpoint={} ACC_NATIVE=12/12 "
                        + "bytecode=verified execution=verified tags=verified loadCallbacks={} "
                        + "retransformCallbacks={} baselineWrites={}",
                phase, active.host().isHidden() ? "hidden" : "named",
                (audit >>> 32) & 0xffff, (audit >>> 16) & 0xffff, audit & 0xffff);
    }

    public static String integrityReport() {
        boolean nativeOk = NocModLocator.nativeDigestVerified && NocModLocator.stage1DigestVerified;
        return (nativeOk && payloadAudit == 3 && entryAudit ? "VERIFIED" : "FAILED")
                + " game=" + ((payloadAudit & 1) != 0) + " kernel=" + ((payloadAudit & 2) != 0)
                + " nativePayload=" + nativeOk + " entryContract=" + entryAudit;
    }

    public static MethodHandle[] claimPorts(Class<?> caller) {
        completeAgentHandoff();
        if (endpoint == null || caller == null
                || !caller.getName().equals("scorn.noc.NativeBridge")
                || caller.getClassLoader() == EarlyBridge.class.getClassLoader()) {
            return null;
        }
        return exportGamePorts(caller);
    }

    private static native int bootCore(byte[] corePe, boolean wipeHeaders);
    private static native String[] commandLineArgs();
    private static native String stage1AgentInfo(boolean disposeEnv);
    private static native boolean bindRelaunchChild(long pid);
    private static native int verifyPayload(byte[] game);
    private static native int installGuard(byte[] canonical, Class<?>[] hosts, byte[][] baselines);
    private static native int startupAnomalyFlags();
    private static native void shutdownGuardForRelaunch();
    private static native void releaseDeferredWinGuard();
    private static native int installGameHooks(String[] targets, byte[] gameBridge, Class<?> transformer, MethodHandle[] ports);
    private static native int installGameBaselines(String[] names, byte[][] baselines);
    private static native int bindNatives(Class<?> host);
    private static native long auditEndpoint(Class<?> host, boolean retransform);
    private static native MethodHandle[] exportGamePorts(Class<?> caller);

    private record Endpoint(Class<?> host, MethodHandle retire, MethodHandle isRetired, MethodHandle status,
                            MethodHandle forceEntityRemoved, MethodHandle detachSlotsNative,
                            MethodHandle installKernel, MethodHandle sweepHeapRefs,
                            MethodHandle neutralizeTarget, MethodHandle repairHolderNative,
                            MethodHandle setOverlayState, MethodHandle bridgeInspect,
                            MethodHandle bridgeOperate, MethodHandle body) {}
}
