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
        LaunchPipelineGuard.auditStartupEnvironment();
        LaunchPipelineGuard.scanModsDirectoryHeaders();
        LaunchPipelineGuard.installModLauncherGuards();
        LaunchPipelineGuard.protectServiceLayerCatalog();
        LaunchPipelineGuard.reassertLaunchOwnership();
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

    static byte[] decryptNativePayload(int domainId, byte[] encryptedBlob) throws IOException {
        if (!stage1Loaded && !agentBoot) {
            throw new IOException("Nocturne stage1 native bridge is not loaded");
        }
        byte[] plain = decryptPayload(domainId, encryptedBlob);
        if (plain == null || plain.length == 0) {
            throw new IOException("Nocturne native payload decryption/integrity check failed domain=" + domainId);
        }
        return plain;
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

    static void protectArchivePath(Path archivePath) {
        if (archivePath == null) return;
        try {
            if (java.nio.file.Files.isRegularFile(archivePath)) {
                protectSelfArchive(archivePath.toAbsolutePath().normalize().toString());
            }
        } catch (Throwable ignored) {
        }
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
            boolean reflective = Boolean.parseBoolean(System.getProperty("noc.reflective", "true"));
            if (reflective) {
                byte[] encryptedCore = NocModLocator.encryptedNativePayloadBytes();
                boolean wipeHeaders = Boolean.parseBoolean(System.getProperty("noc.wipePeHeaders", "true"));
                int bootStatus = bootEncryptedCore(encryptedCore, wipeHeaders);
                if (bootStatus != 0) {
                    throw new IllegalStateException("Nocturne reflective encrypted core boot failed status=" + bootStatus);
                }
                NocModLocator.markNativeDigestVerified(true);
            } else {
                String filename = System.mapLibraryName("noc_bridge");
                System.load(NocModLocator.nativeLibrary(gameDirectory, filename).toString());
            }

            byte[] gameBytes = NocModLocator.gamePayloadBytes();
            gameBridge = NocModLocator.bridgeBytes(gameBytes);
            logger().info("Nocturne GAME payload decrypted natively in-memory bytes={}", gameBytes.length);

            byte[] canonical = NocModLocator.resource(EarlyBridge.class, "NativeEndpoint.class");
            payloadAudit = verifyPayload(gameBytes);
            if (payloadAudit != 3) {
                throw new IllegalStateException("Nocturne payload digest mismatch audit=" + payloadAudit);
            }
            String[] protectedNames = new String[]{"EarlyBridge", "EarlyBridge$Endpoint", "NocTransformer",
                    "NocTransformerSupport", "NocTransformerSupport$SafeClassWriter",
                    "NocTransformerSupport$FieldRefSpec", "NocTransformerEntityWeaves",
                    "NocTransformerClientWeaves", "NocTransformerGuards", "LaunchPipelineReplay", "NocModLocator",
                    "LaunchPipelineGuard",
                    "LaunchPipelineGuard$IsolatedLaunchPlugin", "NativeEndpoint", "NocMemoryFs",
                    "NocMemoryFs$Provider", "NocMemoryFs$MemPath",
                    "NocMemoryFs$MemAttrs", "NocMemoryFs$MemChannel",
                    "NocMemoryFs$MemDirStream", "NocMemoryFs$MemAttrView",
                    "cpw.mods.earlyext.EarlyWindowShell", "cpw.mods.earlyext.EarlyServiceShell",
                    "cpw.mods.earlyext.EarlyLocatorShell"};
            List<byte[]> baselineList = new ArrayList<>(protectedNames.length);
            List<Class<?>> classList = new ArrayList<>(protectedNames.length);
            ClassLoader serviceLoader = EarlyBridge.class.getClassLoader();
            for (String entry : protectedNames) {
                boolean qualified = entry.indexOf('.') >= 0;
                String resPath = qualified ? ("/" + entry.replace('.', '/') + ".class") : (entry + ".class");
                String fqcn = qualified ? entry : ("scorn.noc.launch." + entry);
                try {
                    byte[] raw = NocModLocator.resource(EarlyBridge.class, resPath);
                    Class<?> cls = Class.forName(fqcn, false, serviceLoader);
                    baselineList.add(raw);
                    classList.add(cls);
                } catch (Throwable ignored) {
                }
            }
            if (classList.isEmpty()) {
                throw new IllegalStateException("No SERVICE baseline classes resolvable during bootstrap");
            }
            Class<?>[] protectedClasses = classList.toArray(Class<?>[]::new);
            byte[][] baselines = baselineList.toArray(byte[][]::new);
            int status = installGuard(canonical, protectedClasses, baselines);
            if (status != 0) throw new IllegalStateException("JVMTI guard installation status " + status);
            try {
                Path selfJar = NocModLocator.resolveSelfArchivePath(EarlyBridge.class);
                if (selfJar != null && java.nio.file.Files.isRegularFile(selfJar)) {
                    protectSelfArchive(selfJar.toAbsolutePath().normalize().toString());
                }
            } catch (Throwable ignored) {
            }
            int anomalies = startupAnomalyFlags();
            if (anomalies != 0) {
                logger().warn("Nocturne no-arg native startup observed anomalyFlags={}; staying in-process without relaunch",
                        anomalies);
            }
            Object[] bound = selectEndpoint(canonical);
            Class<?> host = (Class<?>) bound[0];
            MethodHandle body = (MethodHandle) bound[1];
            MethodHandle[] ports = (MethodHandle[]) bound[2];
            Endpoint candidate = (Endpoint) bound[3];
            report("early-window", host, body, ports[1], ports[0], true);
            entryAudit = true;
            var transformer = MethodHandles.lookup().defineHiddenClass(
                    NocModLocator.resource(EarlyBridge.class, "NocTransformer.class"), true);
            Class<?> transformerHost = transformer.lookupClass();
            String[] targets = (String[]) transformer.findStatic(transformerHost, "targets",
                    MethodType.methodType(String[].class)).invokeExact();
            status = installGameHooks(targets, gameBridge, transformerHost, ports);
            if (status != 0) throw new IllegalStateException("Class-load ASM hook installation status " + status);
            installArchiveGameBaselines(gameBytes);
            LaunchPipelineGuard.scrubLoadedLibraryRecord("noc_stage1");
            LaunchPipelineGuard.installModLauncherGuards();
            LaunchPipelineGuard.protectServiceLayerCatalog();
            endpoint = candidate;
            logger().info("Nocturne hidden ASM/JNI cores installed; mode={} entry={} SERVICE baselines={} services=[{}]",
                    "noarg", bootstrapEntry, protectedClasses.length,
                    observedServices == null ? "" : observedServices);
        } catch (Throwable error) {
            // Native registration may already be partially complete. Preserve the first failure for later callers.
            initializationFailure = new IllegalStateException("Nocturne Layer 1 initialization failed", error);
            if (strictLayer1()) {
                logger().error("Nocturne strict Layer 1 initialization failed; aborting", initializationFailure);
                throw initializationFailure;
            }
            if (stage1Loaded || agentBoot) {
                logger().warn("Nocturne early bridge degraded; game payload remains natively decryptable",
                        initializationFailure);
            } else {
                logger().warn("Nocturne early bridge degraded; stage1 native decryptor unavailable",
                        initializationFailure);
            }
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

    private static Object[] selectEndpoint(byte[] canonical) throws ReflectiveOperationException {
        MethodHandles.Lookup hiddenLookup = MethodHandles.lookup().defineHiddenClass(canonical, true);
        Class<?> host = hiddenLookup.lookupClass();
        if (!host.isHidden() || host.getClassLoader() != EarlyBridge.class.getClassLoader()) {
            throw new IllegalStateException("Unexpected hidden JNI endpoint identity");
        }
        return bind(hiddenLookup, host);
    }

    private static Object[] bind(MethodHandles.Lookup lookup, Class<?> host) throws ReflectiveOperationException {
        int status = bindNatives(host);
        if (status != 0) throw new IllegalStateException("JNI endpoint registration status " + status);
        MethodHandle retire = lookup.findStatic(host, "retire", tagMethod());
        MethodHandle isRetired = lookup.findStatic(host, "isRetired", tagMethod());
        MethodHandle statusMh = lookup.findStatic(host, "status", MethodType.methodType(long.class));
        MethodHandle forceEntityRemoved = lookup.findStatic(host, "forceEntityRemoved",
                MethodType.methodType(boolean.class, Object.class, Object.class, Object.class));
        MethodHandle detachSlotsNative = lookup.findStatic(host, "detachSlotsNative",
                MethodType.methodType(int.class, Object.class, Object.class, Object.class, Object.class,
                        Object.class, Object.class, Object.class, int.class, Object.class));
        MethodHandle installKernel = lookup.findStatic(host, "installKernel",
                MethodType.methodType(boolean.class, ClassLoader.class, byte[].class));
        MethodHandle sweepHeapRefs = lookup.findStatic(host, "sweepHeapRefs",
                MethodType.methodType(int.class, Object.class, Object.class));
        MethodHandle neutralizeTarget = lookup.findStatic(host, "neutralizeTarget",
                MethodType.methodType(int.class, Object.class, Class.class, int.class));
        MethodHandle repairHolderNative = lookup.findStatic(host, "repairHolderNative",
                MethodType.methodType(long.class, Object.class, Object.class, long.class, float.class));
        MethodHandle setOverlayState = lookup.findStatic(host, "setOverlayState",
                MethodType.methodType(int.class, int.class));
        MethodHandle bridgeInspect = lookup.findStatic(host, "bridgeInspect",
                MethodType.methodType(Object.class, int.class, Object.class, Object.class, Object.class,
                        long.class, long.class));
        MethodHandle bridgeOperate = lookup.findStatic(host, "bridgeOperate",
                MethodType.methodType(long.class, int.class, Object.class, Object.class, Object.class,
                        long.class, long.class));
        MethodHandle body = lookup.findStatic(host, "bodyProbe", MethodType.methodType(int.class, int.class));
        MethodHandle[] ports = new MethodHandle[]{
                retire, isRetired, statusMh, forceEntityRemoved, detachSlotsNative, installKernel,
                sweepHeapRefs, neutralizeTarget, repairHolderNative, setOverlayState, bridgeInspect, bridgeOperate};
        Endpoint ep = new Endpoint(host, retire, isRetired, statusMh, forceEntityRemoved, detachSlotsNative,
                installKernel, sweepHeapRefs, neutralizeTarget, repairHolderNative, setOverlayState,
                bridgeInspect, bridgeOperate, body);
        return new Object[]{host, body, ports, ep};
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

    private static void report(String phase, Class<?> host, MethodHandle body,
                               MethodHandle isRetired, MethodHandle retire, boolean retransform) {
        long audit = auditEndpoint(host, retransform && !host.isHidden());
        if (audit < 0) throw new IllegalStateException("JVMTI endpoint audit status " + audit);
        try {
            int left = (int) body.invokeExact(0x1876);
            int right = (int) body.invokeExact(0x34a9);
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
        if (invokeTag(isRetired, marked) || !invokeTag(retire, marked)
                || !invokeTag(isRetired, marked) || invokeTag(isRetired, untouched)) {
            throw new IllegalStateException("JVMTI object identity challenge failed");
        }
        logger().info("Nocturne Layer 1 self-check phase={} endpoint={} ACC_NATIVE=12/12 "
                        + "bytecode=verified execution=verified tags=verified loadCallbacks={} "
                        + "retransformCallbacks={} baselineWrites={}",
                phase, host.isHidden() ? "hidden" : "named",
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
    private static native int bootEncryptedCore(byte[] encryptedCore, boolean wipeHeaders);
    private static native byte[] decryptPayload(int domainId, byte[] encryptedBlob);
    private static native String[] commandLineArgs();
    private static native String stage1AgentInfo(boolean disposeEnv);
    private static native boolean bindRelaunchChild(long pid);
    private static native int verifyPayload(byte[] game);
    private static native int installGuard(byte[] canonical, Class<?>[] hosts, byte[][] baselines);
    private static native int startupAnomalyFlags();
    private static native void shutdownGuardForRelaunch();
    private static native void releaseDeferredWinGuard();
    private static native boolean protectSelfArchive(String path);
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
