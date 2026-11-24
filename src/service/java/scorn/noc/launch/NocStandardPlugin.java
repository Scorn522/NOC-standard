package scorn.noc.launch;

import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.serviceapi.ILaunchPluginService;
import java.lang.reflect.Field;
import java.util.EnumSet;
import java.util.Map;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import sun.misc.Unsafe;

/**
 * Pure-Java ModLauncher launch plugin for the Standard edition.
 * Runs in {@link Phase#AFTER} after Mixin and ModLauncher transformers, applying {@link NocTransformer}
 * directly without native JVMTI agents or process relaunch.
 */
public final class NocStandardPlugin implements ILaunchPluginService {
    private static final Logger LOGGER = LoggerFactory.getLogger(NocStandardPlugin.class);
    private static final EnumSet<Phase> AFTER = EnumSet.of(Phase.AFTER);
    private static final EnumSet<Phase> NONE = EnumSet.noneOf(Phase.class);
    private static volatile boolean registered;

    @SuppressWarnings("unchecked")
    static synchronized void ensureRegistered() {
        if (registered) {
            return;
        }
        try {
            Launcher launcher = Launcher.INSTANCE;
            if (launcher == null) {
                return;
            }
            Field f = Unsafe.class.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            Unsafe unsafe = (Unsafe) f.get(null);

            Field lpField = Launcher.class.getDeclaredField("launchPlugins");
            Object lpHandler = unsafe.getObject(launcher, unsafe.objectFieldOffset(lpField));
            if (lpHandler == null) {
                return;
            }
            Field pluginsField = lpHandler.getClass().getDeclaredField("plugins");
            long pluginsOffset = unsafe.objectFieldOffset(pluginsField);
            Map<String, ILaunchPluginService> plugins =
                    (Map<String, ILaunchPluginService>) unsafe.getObject(lpHandler, pluginsOffset);
            if (plugins == null) {
                return;
            }
            if (!plugins.containsKey("noc-standard")) {
                Map<String, ILaunchPluginService> ordered = new java.util.LinkedHashMap<>(plugins);
                ordered.put("noc-standard", new NocStandardPlugin());
                unsafe.putObject(lpHandler, pluginsOffset, ordered);
            }
            registered = true;
            System.setProperty("scorn.noc.standard.pluginReady", "true");
            LOGGER.info("Nocturne Standard launch plugin registered in Phase.AFTER");
        } catch (Throwable failure) {
            System.setProperty("scorn.noc.standard.pluginReady", "false");
            LOGGER.error("Failed to register Nocturne Standard launch plugin", failure);
        }
    }

    @Override
    public String name() {
        return "noc-standard";
    }

    @Override
    public EnumSet<Phase> handlesClass(Type classType, boolean isEmpty) {
        if (isEmpty || classType == null) {
            return NONE;
        }
        String internalName = classType.getInternalName();
        if (internalName == null || internalName.isEmpty()) {
            return NONE;
        }
        if (internalName.startsWith("java/")
                || internalName.startsWith("javax/")
                || internalName.startsWith("jdk/")
                || internalName.startsWith("sun/")
                || internalName.startsWith("com/sun/")
                || internalName.startsWith("org/objectweb/asm/")
                || internalName.startsWith("cpw/mods/")
                || internalName.startsWith("org/spongepowered/")
                || internalName.startsWith("org/slf4j/")
                || internalName.startsWith("org/apache/")
                || internalName.startsWith("com/google/")
                || internalName.startsWith("io/netty/")
                || internalName.startsWith("org/lwjgl/")
                || internalName.startsWith("it/unimi/")) {
            return NONE;
        }
        if (internalName.startsWith("scorn/noc/") && !"scorn/noc/CoreIntegrity".equals(internalName)) {
            return NONE;
        }
        return AFTER;
    }

    @Override
    public int processClassWithFlags(Phase phase, ClassNode classNode, Type classType, String reason) {
        if (phase != Phase.AFTER || classNode == null) {
            return ComputeFlags.NO_REWRITE;
        }
        String internalName = classType != null ? classType.getInternalName() : classNode.name;
        if (internalName == null) {
            return ComputeFlags.NO_REWRITE;
        }
        return NocTransformer.transformNode(classNode, internalName, false, null)
                ? ComputeFlags.COMPUTE_MAXS
                : ComputeFlags.NO_REWRITE;
    }
}
