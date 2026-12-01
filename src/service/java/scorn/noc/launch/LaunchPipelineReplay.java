package scorn.noc.launch;

import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.serviceapi.ILaunchPluginService;
import java.io.InputStream;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiFunction;
import java.util.function.Function;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Stage 2 class-pipeline replay & All-Super bytecode downgrader:
 * - Reads raw baseline class bytes from clean resource streams and replays Forge's 6 core
 *   ILaunchPluginService passes without third-party mod transformers.
 * - Rewrites persistent entity class methods to direct INVOKESPECIAL super delegates while
 *   keeping exact field/method schema compatible with JVMTI RetransformClasses/RedefineClasses.
 */
final class LaunchPipelineReplay {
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
    private static volatile boolean published;

    private LaunchPipelineReplay() {}

    static void publishHelpers() {
        if (published) return;
        published = true;
        var props = System.getProperties();
        props.put("scorn.noc.launch.allSuperTargets", ALL_SUPER_CLASSES);
        props.put("scorn.noc.launch.allSuperFn", (Function<byte[], byte[]>) LaunchPipelineReplay::allSuperDowngrade);
        props.put("scorn.noc.launch.replayFn",
                (BiFunction<String, ClassLoader, byte[]>) LaunchPipelineReplay::replayCleanClass);
    }

    static boolean isAllSuperTarget(String internalName) {
        return internalName != null && ALL_SUPER_CLASSES.contains(internalName);
    }

    static byte[] readRawResourceBytes(String internalName, ClassLoader preferredLoader) {
        if (internalName == null || internalName.isEmpty()) return null;
        String res = internalName.replace('.', '/') + ".class";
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
        return null;
    }

    static byte[] replayPluginsOnly(String internalName, ClassLoader preferredLoader) {
        if (internalName == null || internalName.isEmpty()) return null;
        String normName = internalName.replace('.', '/');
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
            return writer.toByteArray();
        } catch (Throwable ignored) {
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

    static byte[] allSuperDowngrade(byte[] source) {
        if (source == null || source.length < 16) return null;
        try {
            ClassReader reader = new ClassReader(source);
            ClassNode node = new ClassNode();
            reader.accept(node, 0);
            if (!allSuperDowngrade(node)) {
                return null;
            }
            ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
            node.accept(writer);
            return writer.toByteArray();
        } catch (Throwable ignored) {
            return null;
        }
    }

    static boolean allSuperDowngrade(ClassNode node) {
        if (node == null || node.superName == null || "java/lang/Object".equals(node.superName)) {
            return false;
        }
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if ((m.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC)) != 0) continue;
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)) continue;
            if (!ALL_SUPER_TARGET_METHODS.contains(m.name)) continue;

            InsnList replacement = new InsnList();
            replacement.add(new VarInsnNode(Opcodes.ALOAD, 0));
            Type[] args = Type.getArgumentTypes(m.desc);
            int local = 1;
            for (Type arg : args) {
                replacement.add(new VarInsnNode(arg.getOpcode(Opcodes.ILOAD), local));
                local += arg.getSize();
            }
            replacement.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, node.superName, m.name, m.desc, false));
            Type ret = Type.getReturnType(m.desc);
            replacement.add(new InsnNode(ret.getOpcode(Opcodes.IRETURN)));

            m.instructions.clear();
            if (m.tryCatchBlocks != null) m.tryCatchBlocks.clear();
            if (m.localVariables != null) m.localVariables.clear();
            m.instructions.add(replacement);
            modified = true;
        }
        return modified;
    }
}
