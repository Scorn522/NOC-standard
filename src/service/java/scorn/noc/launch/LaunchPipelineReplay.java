package scorn.noc.launch;

import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.serviceapi.ILaunchPluginService;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Stage 2 class-pipeline replay & All-Super bytecode downgrader:
 * - Reads raw baseline class bytes from clean resource streams and replays Forge's 6 core
 *   ILaunchPluginService passes without third-party mod transformers.
 * - Rewrites persistent entity class methods to direct INVOKESPECIAL super delegates while
 *   keeping exact field/method schema compatible with JVMTI RetransformClasses/RedefineClasses.
 */
public final class LaunchPipelineReplay {
    private static final List<String> CORE_PLUGIN_ORDER = List.of(
            "mixin",
            "accesstransformer",
            "object_holder_definalize",
            "capability_token_subclass",
            "runtimedistcleaner",
            "runtime_enum_extender"
    );

    private static final Set<String> ALL_SUPER_TARGET_METHODS = Set.of(
            "tick", "m_8119_",
            "baseTick", "m_6075_",
            "aiStep", "m_8107_",
            "serverAiStep", "m_6140_",
            "customServerAiStep", "m_8024_",
            "isAlive", "m_6084_",
            "isRemoved", "m_213877_",
            "isDeadOrDying", "m_21224_",
            "getHealth", "m_21223_",
            "getMaxHealth", "m_21233_",
            "setHealth", "m_21153_",
            "hurt", "m_6469_",
            "actuallyHurt", "m_6475_",
            "setRemoved", "m_142467_",
            "remove", "m_142687_",
            "discard", "m_146870_",
            "kill", "m_6074_",
            "die", "m_6667_"
    );

    static final Set<String> ALL_SUPER_CLASSES = ConcurrentHashMap.newKeySet();
    private static final int REPLAY_CACHE_MAX = 64;
    private static final byte[] EMPTY_REPLAY_SENTINEL = new byte[0];
    private static final ConcurrentHashMap<String, byte[]> REPLAY_PLUGINS_CACHE = new ConcurrentHashMap<>();
    private static volatile boolean published;
    private static volatile List<Path> cachedBaselineJars;
    private static volatile boolean baselineJarsResolved;

    private LaunchPipelineReplay() {}

    public static void publishHelpers() {
        if (published) return;
        published = true;
        var props = System.getProperties();
        props.put("scorn.noc.launch.allSuperTargets", ALL_SUPER_CLASSES);
        props.put("scorn.noc.launch.allSuperFn", (Function<byte[], byte[]>) LaunchPipelineReplay::allSuperDowngrade);
        props.put("scorn.noc.launch.replayFn",
                (BiFunction<String, ClassLoader, byte[]>) LaunchPipelineReplay::replayCleanClass);
        props.put("scorn.noc.launch.patchLedgerSummaryFn", (Supplier<String>) PatchLedger::summary);
        props.put("scorn.noc.launch.restoreBaselineFn",
                (Function<Object[], byte[]>) args -> args != null && args.length >= 3
                        ? restoreAgainstBaseline((ClassLoader) args[0], (byte[]) args[1], (byte[]) args[2])
                        : null);
        props.put("scorn.noc.launch.validateSchemaFn",
                (Predicate<Object[]>) args -> args != null && args.length >= 2
                        && PatchLedger.validateSchema((byte[]) args[0], (byte[]) args[1],
                                args.length >= 3 ? (String) args[2] : null));
        props.put("scorn.noc.launch.analyzeZeroHealthFn",
                (java.util.function.Function<Object[], Integer>) args -> {
                    if (args == null || args.length < 2 || !(args[0] instanceof byte[] raw)) return 0;
                    @SuppressWarnings("unchecked")
                    java.util.Set<String> refs = args[1] instanceof java.util.Set<?> s
                            ? (java.util.Set<String>) s : null;
                    if (args.length == 2) {
                        return NocTransformerEntityWeaves.analyzeHelperClassRefs(raw, refs);
                    }
                    @SuppressWarnings("unchecked")
                    java.util.Set<String> helpers = args[2] instanceof java.util.Set<?> s
                            ? (java.util.Set<String>) s : null;
                    int[] mask = args.length >= 4 && args[3] instanceof int[] arr ? arr : null;
                    return NocTransformerEntityWeaves.analyzeZeroHealthBytecode(raw, refs, helpers, mask);
                });
        props.put("scorn.noc.launch.hotZeroHealthFn",
                (BiFunction<byte[], java.util.Set<String>, byte[]>)
                        NocTransformerEntityWeaves::hotWeaveZeroHealthClass);
    }

    static boolean isAllSuperTarget(String internalName) {
        return internalName != null && ALL_SUPER_CLASSES.contains(internalName);
    }

    static byte[] readRawResourceBytes(String internalName, ClassLoader preferredLoader) {
        if (internalName == null || internalName.isEmpty()) return null;
        String res = internalName.replace('.', '/') + ".class";
        if (shouldPreferDiskBaseline()) {
            byte[] baselineBytes = selectCompatibleBaselineEntry(
                    resolveDiskBaselineJars(), res, Runtime.version().feature() + 44);
            if (baselineBytes != null) {
                return baselineBytes;
            }
        }
        ClassLoader[] loaders = new ClassLoader[]{
                preferredLoader,
                Thread.currentThread().getContextClassLoader(),
                LaunchPipelineReplay.class.getClassLoader(),
                ClassLoader.getSystemClassLoader()
        };
        for (ClassLoader cl : loaders) {
            if (cl == null) continue;
            try (InputStream in = cl.getResourceAsStream(res)) {
                if (in != null) {
                    return in.readAllBytes();
                }
            } catch (Throwable ignored) {
            }
        }
        try (InputStream in = ClassLoader.getSystemResourceAsStream(res)) {
            if (in != null) {
                return in.readAllBytes();
            }
        } catch (Throwable ignored) {
        }
        return selectCompatibleBaselineEntry(
                resolveDiskBaselineJars(), res, Runtime.version().feature() + 44);
    }

    /**
     * Selects the first clean baseline class entry from ordered jars (Forge-patched client jars
     * first, vanilla SRG jars fallback) whose bytecode major version is compatible with the JVM.
     */
    static byte[] selectCompatibleBaselineEntry(List<Path> orderedJars, String entryPath, int maxMajorVersion) {
        if (orderedJars == null || orderedJars.isEmpty() || entryPath == null || entryPath.isEmpty()) {
            return null;
        }
        String normalized = entryPath.endsWith(".class") ? entryPath : entryPath.replace('.', '/') + ".class";
        for (Path jar : orderedJars) {
            if (jar == null || !Files.isRegularFile(jar)) continue;
            try (ZipFile zip = new ZipFile(jar.toFile())) {
                ZipEntry entry = zip.getEntry(normalized);
                if (entry == null) continue;
                try (InputStream in = zip.getInputStream(entry)) {
                    byte[] bytes = in.readAllBytes();
                    if (isCompatibleClassVersion(bytes, maxMajorVersion)) {
                        return bytes;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    static boolean isCompatibleClassVersion(byte[] classBytes, int maxMajorVersion) {
        if (classBytes == null || classBytes.length < 10) return false;
        int magic = ((classBytes[0] & 0xFF) << 24)
                | ((classBytes[1] & 0xFF) << 16)
                | ((classBytes[2] & 0xFF) << 8)
                | (classBytes[3] & 0xFF);
        if (magic != 0xCAFEBABE) return false;
        int major = ((classBytes[6] & 0xFF) << 8) | (classBytes[7] & 0xFF);
        return major >= 45 && major <= maxMajorVersion;
    }

    private static boolean shouldPreferDiskBaseline() {
        if (Boolean.getBoolean("noc.devMapped")) {
            return false;
        }
        try {
            if (Launcher.INSTANCE == null) {
                return false;
            }
            var args = ProcessHandle.current().info().arguments().orElse(null);
            if (args != null) {
                for (int i = 0; i < args.length - 1; i++) {
                    if ("--launchTarget".equals(args[i]) && args[i + 1] != null
                            && args[i + 1].toLowerCase(Locale.ROOT).contains("dev")) {
                        return false;
                    }
                }
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static List<Path> resolveDiskBaselineJars() {
        if (baselineJarsResolved) {
            return cachedBaselineJars != null ? cachedBaselineJars : List.of();
        }
        baselineJarsResolved = true;
        try {
            String mcVer = extractCmdFlag("--fml.mcVersion");
            String forgeVer = extractCmdFlag("--fml.forgeVersion");
            Path librariesRoot = locateLibrariesRoot();
            if (librariesRoot == null || !Files.isDirectory(librariesRoot)) {
                cachedBaselineJars = List.of();
                return cachedBaselineJars;
            }
            List<Path> ordered = new ArrayList<>();
            // 1. Prioritize Forge-patched client jar so Forge hooks/patches are preserved.
            Path forgeBase = librariesRoot.resolve("net/minecraftforge/forge");
            if (Files.isDirectory(forgeBase)) {
                if (mcVer != null && forgeVer != null) {
                    Path exact = forgeBase.resolve(mcVer + "-" + forgeVer)
                            .resolve("forge-" + mcVer + "-" + forgeVer + "-client.jar");
                    if (Files.isRegularFile(exact)) {
                        ordered.add(exact);
                    }
                }
                try (Stream<Path> walk = Files.walk(forgeBase, 2)) {
                    for (Path p : walk.toList()) {
                        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                        if (Files.isRegularFile(p) && n.startsWith("forge-") && n.endsWith("-client.jar")
                                && (mcVer == null || n.contains("-" + mcVer.toLowerCase(Locale.ROOT) + "-"))
                                && !ordered.contains(p)) {
                            ordered.add(p);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            // 2. Fallback to vanilla clean SRG client jar.
            Path mcClientBase = librariesRoot.resolve("net/minecraft/client");
            if (Files.isDirectory(mcClientBase)) {
                try (Stream<Path> walk = Files.walk(mcClientBase, 2)) {
                    for (Path p : walk.toList()) {
                        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                        if (Files.isRegularFile(p) && n.startsWith("client-") && n.endsWith("-srg.jar")
                                && (mcVer == null || n.contains("-" + mcVer.toLowerCase(Locale.ROOT) + "-"))
                                && !ordered.contains(p)) {
                            ordered.add(p);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            cachedBaselineJars = Collections.unmodifiableList(ordered);
            return cachedBaselineJars;
        } catch (Throwable ignored) {
            cachedBaselineJars = List.of();
            return cachedBaselineJars;
        }
    }

    private static String extractCmdFlag(String flag) {
        try {
            var argsOpt = ProcessHandle.current().info().arguments();
            if (argsOpt.isPresent()) {
                String[] args = argsOpt.get();
                for (int i = 0; i < args.length - 1; i++) {
                    if (flag.equals(args[i]) && args[i + 1] != null && !args[i + 1].isBlank()) {
                        return args[i + 1];
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static Path locateLibrariesRoot() {
        String libDir = System.getProperty("libraryDirectory");
        if (libDir != null && !libDir.isBlank()) {
            Path p = Path.of(libDir);
            if (Files.isDirectory(p)) return p;
        }
        try {
            CodeSource cs = Launcher.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                Path jar = Path.of(cs.getLocation().toURI()).toAbsolutePath().normalize();
                for (Path cur = jar.getParent(); cur != null; cur = cur.getParent()) {
                    if ("libraries".equalsIgnoreCase(String.valueOf(cur.getFileName()))) {
                        return cur;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    static byte[] replayPluginsOnly(String internalName, ClassLoader preferredLoader) {
        return replayPluginsOnly(internalName, preferredLoader, true);
    }

    static byte[] replayPluginsOnly(String internalName, ClassLoader preferredLoader, boolean includeMixin) {
        if (internalName == null || internalName.isEmpty()) return null;
        String normName = internalName.replace('.', '/');
        byte[] cached = REPLAY_PLUGINS_CACHE.get(normName);
        if (cached != null) {
            if (cached.length > 0) return cached;
            if (includeMixin) return null;
        }
        byte[] raw = readRawResourceBytes(normName, preferredLoader);
        if (raw == null || raw.length < 16) return null;
        try {
            ClassReader reader = new ClassReader(raw);
            ClassNode node = new ClassNode();
            reader.accept(node, ClassReader.EXPAND_FRAMES);
            Type classType = Type.getObjectType(normName);

            Map<String, ILaunchPluginService> corePlugins = resolveCorePlugins();
            if (!corePlugins.isEmpty()) {
                for (ILaunchPluginService.Phase phase : new ILaunchPluginService.Phase[]{
                        ILaunchPluginService.Phase.BEFORE, ILaunchPluginService.Phase.AFTER}) {
                    for (String pluginName : CORE_PLUGIN_ORDER) {
                        if (!includeMixin && "mixin".equals(pluginName)) continue;
                        ILaunchPluginService plugin = corePlugins.get(pluginName);
                        if (plugin == null) continue;
                        try {
                            EnumSet<ILaunchPluginService.Phase> wanted =
                                    plugin.handlesClass(classType, false, "classloading");
                            if (wanted != null && wanted.contains(phase)) {
                                plugin.processClassWithFlags(phase, node, classType, "classloading");
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
            ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            node.accept(writer);
            byte[] result = writer.toByteArray();
            if (includeMixin && REPLAY_PLUGINS_CACHE.size() < REPLAY_CACHE_MAX) {
                REPLAY_PLUGINS_CACHE.putIfAbsent(normName, result);
            }
            return result;
        } catch (Throwable ignored) {
            if (includeMixin && REPLAY_PLUGINS_CACHE.size() < REPLAY_CACHE_MAX) {
                REPLAY_PLUGINS_CACHE.putIfAbsent(normName, EMPTY_REPLAY_SENTINEL);
            }
            return null;
        }
    }

    static byte[] replayCleanClass(String internalName, ClassLoader preferredLoader) {
        if (internalName == null || internalName.isEmpty()) return null;
        String normName = internalName.replace('.', '/');
        byte[] pluginBytes = replayPluginsOnly(normName, preferredLoader);
        if (pluginBytes == null || pluginBytes.length < 16) return null;
        try {
            ClassReader reader = new ClassReader(pluginBytes);
            ClassNode node = new ClassNode();
            reader.accept(node, 0);
            NocTransformer.transformNode(node, normName, true, pluginBytes);
            ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            node.accept(writer);
            return writer.toByteArray();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Object readFieldViaUnsafe(Object target, String name) {
        if (target == null || name == null) return null;
        try {
            var uField = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
            uField.setAccessible(true);
            var u = (sun.misc.Unsafe) uField.get(null);
            for (Class<?> c = target.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
                try {
                    var f = c.getDeclaredField(name);
                    return u.getObject(target, u.objectFieldOffset(f));
                } catch (NoSuchFieldException ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static ILaunchPluginService unwrapCorePlugin(ILaunchPluginService plugin) {
        Object inner = readFieldViaUnsafe(plugin, "delegate");
        return inner instanceof ILaunchPluginService svc ? svc : plugin;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, ILaunchPluginService> resolveCorePlugins() {
        try {
            Launcher launcher = Launcher.INSTANCE;
            if (launcher == null) return Map.of();
            Object handler = readFieldViaUnsafe(launcher, "launchPlugins");
            Object rawPlugins = handler == null ? null : readFieldViaUnsafe(handler, "plugins");
            if (!(rawPlugins instanceof Map<?, ?> map)) return Map.of();
            Map<String, ILaunchPluginService> result = new java.util.LinkedHashMap<>();
            for (String key : CORE_PLUGIN_ORDER) {
                Object val = map.get(key);
                if (val instanceof ILaunchPluginService svc) {
                    result.put(key, unwrapCorePlugin(svc));
                }
            }
            return result;
        } catch (Throwable ignored) {
            return Map.of();
        }
    }

    public static byte[] allSuperDowngrade(byte[] source) {
        return allSuperDowngrade(source, Thread.currentThread().getContextClassLoader());
    }

    public static byte[] allSuperDowngrade(byte[] source, ClassLoader loader) {
        if (source == null || source.length < 16) return null;
        try {
            ClassReader reader = new ClassReader(source);
            ClassNode node = new ClassNode(Opcodes.ASM9);
            reader.accept(node, ClassReader.EXPAND_FRAMES);
            if (!allSuperDowngrade(node, loader)) {
                return null;
            }
            ClassWriter writer = loader != null
                    ? new LoaderAwareClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS, loader)
                    : new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
            node.accept(writer);
            byte[] out = writer.toByteArray();
            if (!PatchLedger.validateSchema(source, out, node.name)) {
                PatchLedger.recordSchemaRejected(node.name, "all_super");
                return null;
            }
            PatchLedger.recordApplied(node.name, "all_super", source, out);
            return out;
        } catch (Throwable ignored) {
            return null;
        }
    }

    static boolean allSuperDowngrade(ClassNode node) {
        return allSuperDowngrade(node, null);
    }

    static boolean allSuperDowngrade(ClassNode node, ClassLoader loader) {
        if (node == null || node.superName == null || "java/lang/Object".equals(node.superName)) {
            return false;
        }
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if ((m.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC)) != 0) continue;
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)) continue;
            if (!ALL_SUPER_TARGET_METHODS.contains(m.name)) continue;

            MethodNode delegate = loader != null ? inheritedDelegate(loader, node, m) : null;
            InsnList replacement = delegate != null ? delegate.instructions : buildDirectSuperDelegate(node.superName, m, false);
            m.instructions.clear();
            if (m.tryCatchBlocks != null) m.tryCatchBlocks.clear();
            m.localVariables = null;
            m.visibleLocalVariableAnnotations = null;
            m.invisibleLocalVariableAnnotations = null;
            m.instructions.add(replacement);
            modified = true;
        }
        return modified;
    }

    static boolean delegateToInheritedSuper(ClassNode owner, MethodNode target, ClassLoader loader) {
        if (owner == null || target == null) return false;
        if ((target.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC)) != 0) return false;
        if ("<init>".equals(target.name) || "<clinit>".equals(target.name) || target.name.startsWith("noc$")) {
            return false;
        }
        MethodNode delegate = inheritedDelegate(loader, owner, target);
        if (delegate == null) {
            return false;
        }
        target.instructions.clear();
        if (target.tryCatchBlocks != null) target.tryCatchBlocks.clear();
        target.localVariables = null;
        target.visibleLocalVariableAnnotations = null;
        target.invisibleLocalVariableAnnotations = null;
        target.instructions.add(delegate.instructions);
        PatchLedger.recordRestored(owner.name, "injected_override_delegate", null, null);
        return true;
    }

    public static byte[] restoreAgainstBaseline(ClassLoader loader, byte[] runtimeBytes, byte[] baselineBytes) {
        if (runtimeBytes == null || baselineBytes == null || runtimeBytes.length < 16 || baselineBytes.length < 16) {
            return runtimeBytes;
        }
        try {
            ClassNode runtimeNode = new ClassNode(Opcodes.ASM9);
            new ClassReader(runtimeBytes).accept(runtimeNode, ClassReader.EXPAND_FRAMES);
            ClassNode baselineNode = new ClassNode(Opcodes.ASM9);
            new ClassReader(baselineBytes).accept(baselineNode, ClassReader.EXPAND_FRAMES);

            Map<String, MethodNode> baseMethods = new HashMap<>();
            if (baselineNode.methods != null) {
                for (MethodNode bm : baselineNode.methods) {
                    baseMethods.put(bm.name + bm.desc, bm);
                }
            }
            boolean changed = false;
            if (runtimeNode.methods != null) {
                for (MethodNode method : runtimeNode.methods) {
                    if ((method.access & (Opcodes.ACC_STATIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                    if ("<init>".equals(method.name) || "<clinit>".equals(method.name)) continue;
                    MethodNode baseMethod = baseMethods.get(method.name + method.desc);
                    if (baseMethod != null) {
                        if (methodBodyDigest(baseMethod) != methodBodyDigest(method)) {
                            copyMethodBody(baseMethod, method);
                            changed = true;
                        }
                    } else {
                        MethodNode delegate = inheritedDelegate(loader, runtimeNode, method);
                        if (delegate != null) {
                            method.instructions.clear();
                            if (method.tryCatchBlocks != null) method.tryCatchBlocks.clear();
                            method.localVariables = null;
                            method.visibleLocalVariableAnnotations = null;
                            method.invisibleLocalVariableAnnotations = null;
                            method.instructions.add(delegate.instructions);
                            changed = true;
                        }
                    }
                }
            }
            if (!changed) {
                return runtimeBytes;
            }
            ClassWriter writer = new LoaderAwareClassWriter(
                    ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS, loader);
            runtimeNode.accept(writer);
            byte[] restored = writer.toByteArray();
            if (!PatchLedger.validateSchema(runtimeBytes, restored, runtimeNode.name)) {
                PatchLedger.recordSchemaRejected(runtimeNode.name, "baseline_restore");
                return runtimeBytes;
            }
            PatchLedger.recordRestored(runtimeNode.name, "baseline_restore", runtimeBytes, restored);
            return restored;
        } catch (Throwable ignored) {
            return runtimeBytes;
        }
    }

    private static InsnList buildDirectSuperDelegate(String ownerInternalName, MethodNode method, boolean isInterface) {
        InsnList replacement = new InsnList();
        replacement.add(new VarInsnNode(Opcodes.ALOAD, 0));
        int local = 1;
        for (Type arg : Type.getArgumentTypes(method.desc)) {
            replacement.add(new VarInsnNode(arg.getOpcode(Opcodes.ILOAD), local));
            local += arg.getSize();
        }
        replacement.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, ownerInternalName, method.name, method.desc, isInterface));
        replacement.add(new InsnNode(Type.getReturnType(method.desc).getOpcode(Opcodes.IRETURN)));
        return replacement;
    }

    private static MethodNode inheritedDelegate(ClassLoader loader, ClassNode owner, MethodNode method) {
        if (owner == null || method == null) return null;
        String targetKey = method.name + method.desc;
        ArrayDeque<String> pending = new ArrayDeque<>();
        if (owner.superName != null) pending.add(owner.superName);
        if (owner.interfaces != null) pending.addAll(owner.interfaces);
        Set<String> visited = new HashSet<>();
        while (!pending.isEmpty()) {
            String name = pending.removeFirst();
            if (name == null || !visited.add(name)) continue;
            byte[] bytes = readClassBytes(loader, name);
            if (bytes == null) continue;
            ClassNode parent = new ClassNode(Opcodes.ASM9);
            new ClassReader(bytes).accept(parent,
                    ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            boolean interfaceOwner = (parent.access & Opcodes.ACC_INTERFACE) != 0;
            if (parent.methods != null) {
                for (MethodNode candidate : parent.methods) {
                    if (targetKey.equals(candidate.name + candidate.desc)
                            && (candidate.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_STATIC | Opcodes.ACC_PRIVATE)) == 0) {
                        MethodNode delegate = new MethodNode(Opcodes.ASM9, method.access, method.name, method.desc,
                                method.signature, method.exceptions == null ? null : method.exceptions.toArray(String[]::new));
                        delegate.instructions.add(buildDirectSuperDelegate(name, method, interfaceOwner));
                        return delegate;
                    }
                }
            }
            if (parent.superName != null) pending.addLast(parent.superName);
            if (parent.interfaces != null) pending.addAll(parent.interfaces);
        }
        return null;
    }

    private static byte[] readClassBytes(ClassLoader loader, String internalName) {
        ClassLoader effective = loader != null ? loader : ClassLoader.getSystemClassLoader();
        try (InputStream in = effective.getResourceAsStream(internalName + ".class")) {
            if (in != null) return in.readAllBytes();
        } catch (Throwable ignored) {
        }
        if (effective != ClassLoader.getSystemClassLoader()) {
            try (InputStream in = ClassLoader.getSystemClassLoader().getResourceAsStream(internalName + ".class")) {
                if (in != null) return in.readAllBytes();
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static void copyMethodBody(MethodNode source, MethodNode target) {
        Map<LabelNode, LabelNode> labelMap = new IdentityHashMap<>();
        if (source.instructions != null) {
            for (AbstractInsnNode insn : source.instructions) {
                if (insn instanceof LabelNode lbl) {
                    labelMap.put(lbl, new LabelNode());
                }
            }
        }
        InsnList cloned = new InsnList();
        if (source.instructions != null) {
            for (AbstractInsnNode insn : source.instructions) {
                cloned.add(insn.clone(labelMap));
            }
        }
        target.instructions.clear();
        target.instructions.add(cloned);
        List<TryCatchBlockNode> clonedTc = new ArrayList<>();
        if (source.tryCatchBlocks != null) {
            for (TryCatchBlockNode tc : source.tryCatchBlocks) {
                clonedTc.add(new TryCatchBlockNode(
                        labelMap.getOrDefault(tc.start, tc.start),
                        labelMap.getOrDefault(tc.end, tc.end),
                        labelMap.getOrDefault(tc.handler, tc.handler),
                        tc.type));
            }
        }
        target.tryCatchBlocks = clonedTc;
        target.localVariables = null;
        target.visibleLocalVariableAnnotations = null;
        target.invisibleLocalVariableAnnotations = null;
    }

    private static long methodBodyDigest(MethodNode method) {
        if (method == null || method.instructions == null) return 0L;
        Map<LabelNode, Integer> labels = new IdentityHashMap<>();
        long h = 0xcbf29ce484222325L;
        for (AbstractInsnNode insn : method.instructions) {
            if (insn instanceof LineNumberNode || insn instanceof FrameNode) {
                continue;
            }
            if (insn instanceof LabelNode lbl) {
                int id = labels.computeIfAbsent(lbl, ignored -> labels.size() + 1);
                h = mixHash(h, 0x100 + id);
                continue;
            }
            h = mixHash(h, insn.getOpcode());
            if (insn instanceof VarInsnNode v) {
                h = mixHash(h, v.var);
            } else if (insn instanceof IntInsnNode i) {
                h = mixHash(h, i.operand);
            } else if (insn instanceof TypeInsnNode t) {
                h = mixString(h, t.desc);
            } else if (insn instanceof FieldInsnNode f) {
                h = mixString(h, f.owner);
                h = mixString(h, f.name);
                h = mixString(h, f.desc);
            } else if (insn instanceof MethodInsnNode m) {
                h = mixString(h, m.owner);
                h = mixString(h, m.name);
                h = mixString(h, m.desc);
                h = mixHash(h, m.itf ? 1 : 0);
            } else if (insn instanceof JumpInsnNode j) {
                int id = labels.computeIfAbsent(j.label, ignored -> labels.size() + 1);
                h = mixHash(h, id);
            } else if (insn instanceof LdcInsnNode ldc) {
                h = mixString(h, String.valueOf(ldc.cst));
            } else if (insn instanceof IincInsnNode iinc) {
                h = mixHash(h, iinc.var);
                h = mixHash(h, iinc.incr);
            } else if (insn instanceof TableSwitchInsnNode ts) {
                h = mixHash(h, ts.min);
                h = mixHash(h, ts.max);
                h = mixHash(h, labels.computeIfAbsent(ts.dflt, ignored -> labels.size() + 1));
                for (LabelNode l : ts.labels) {
                    h = mixHash(h, labels.computeIfAbsent(l, ignored -> labels.size() + 1));
                }
            } else if (insn instanceof LookupSwitchInsnNode ls) {
                h = mixHash(h, labels.computeIfAbsent(ls.dflt, ignored -> labels.size() + 1));
                for (int k : ls.keys) h = mixHash(h, k);
                for (LabelNode l : ls.labels) {
                    h = mixHash(h, labels.computeIfAbsent(l, ignored -> labels.size() + 1));
                }
            } else if (insn instanceof MultiANewArrayInsnNode ma) {
                h = mixString(h, ma.desc);
                h = mixHash(h, ma.dims);
            } else if (insn instanceof InvokeDynamicInsnNode indy) {
                h = mixString(h, indy.name);
                h = mixString(h, indy.desc);
                Handle bsm = indy.bsm;
                if (bsm != null) {
                    h = mixString(h, bsm.getOwner());
                    h = mixString(h, bsm.getName());
                }
            }
        }
        return h;
    }

    private static long mixHash(long h, int val) {
        h ^= (val & 0xFFFFFFFFL);
        return h * 0x100000001b3L;
    }

    private static long mixString(long h, String s) {
        if (s == null) return h;
        for (int i = 0; i < s.length(); i++) {
            h ^= s.charAt(i);
            h *= 0x100000001b3L;
        }
        return h;
    }

    private static final class LoaderAwareClassWriter extends ClassWriter {
        private final ClassLoader loader;

        LoaderAwareClassWriter(int flags, ClassLoader loader) {
            super(flags);
            this.loader = loader != null ? loader : LoaderAwareClassWriter.class.getClassLoader();
        }

        @Override
        protected ClassLoader getClassLoader() {
            return loader;
        }

        @Override
        protected String getCommonSuperClass(String type1, String type2) {
            try {
                return super.getCommonSuperClass(type1, type2);
            } catch (Throwable ignored) {
                return "java/lang/Object";
            }
        }
    }
}
