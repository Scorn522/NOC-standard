package scorn.noc.launch;

import cpw.mods.jarhandling.SecureJar;
import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.api.IModuleLayerManager;
import cpw.mods.modlauncher.api.NamedPath;
import cpw.mods.niofs.union.UnionFileSystem;
import cpw.mods.modlauncher.serviceapi.ILaunchPluginService;
import java.lang.module.Configuration;
import java.lang.module.ResolvedModule;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.fml.loading.ModDirTransformerDiscoverer;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Layer 1 startup hardening:
 * 1. Scrubs temporary stage1 native library path traces from JDK NativeLibraries.
 * 2. Wraps third-party ModLauncher ILaunchPluginService instances so they cannot rewrite
 *    Nocturne classes or protected core classes, and shields plugin registration maps
 *    plus Layer.SERVICE ServicesCatalog locator entries.
 */
public final class LaunchPipelineGuard {
    private static final String MOD_LOCATOR_SERVICE = "net.minecraftforge.forgespi.locating.IModLocator";
    private static volatile Logger loggerInstance = LoggerFactory.getLogger(LaunchPipelineGuard.class);
    private static volatile Set<String> platformPluginNames = Set.of(
            "fml",
            "mixin",
            "accesstransformer",
            "object_holder_definalize",
            "capability_token_subclass",
            "runtimedistcleaner",
            "runtime_enum_extender",
            "eventbus"
    );
    private static volatile Object unsafeInstance;
    private static volatile boolean unsafeInitDone;
    private static volatile boolean launchPluginsGuarded;
    private static volatile boolean serviceTracesConcealed;
    private static volatile Object ownLocatorProviderSnapshot;
    private static volatile Set<ILaunchPluginService> wrappedPluginsSet =
            java.util.Collections.newSetFromMap(new ConcurrentHashMap<>());

    private LaunchPipelineGuard() {}

    private static Logger logger() {
        Logger l = loggerInstance;
        if (l == null) {
            l = LoggerFactory.getLogger(LaunchPipelineGuard.class);
            loggerInstance = l;
        }
        return l;
    }

    private static Set<String> platformPluginNames() {
        Set<String> names = platformPluginNames;
        if (names == null) {
            names = Set.of(
                    "fml",
                    "mixin",
                    "accesstransformer",
                    "object_holder_definalize",
                    "capability_token_subclass",
                    "runtimedistcleaner",
                    "runtime_enum_extender",
                    "eventbus"
            );
            platformPluginNames = names;
        }
        return names;
    }

    private static Set<ILaunchPluginService> wrappedPlugins() {
        Set<ILaunchPluginService> set = wrappedPluginsSet;
        if (set == null) {
            set = java.util.Collections.newSetFromMap(new ConcurrentHashMap<>());
            wrappedPluginsSet = set;
        }
        return set;
    }

    private static sun.misc.Unsafe unsafe() {
        if (unsafeInitDone) {
            return (sun.misc.Unsafe) unsafeInstance;
        }
        unsafeInitDone = true;
        try {
            Field f = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            unsafeInstance = f.get(null);
        } catch (Throwable ignored) {
        }
        return (sun.misc.Unsafe) unsafeInstance;
    }

    private static Field findDeclaredField(Class<?> owner, String name) {
        for (Class<?> cur = owner; cur != null; cur = cur.getSuperclass()) {
            try {
                return cur.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
            }
        }
        return null;
    }

    static Object readObjectField(Object target, String name) {
        sun.misc.Unsafe u = unsafe();
        if (u == null || target == null) return null;
        Field f = findDeclaredField(target.getClass(), name);
        if (f == null) return null;
        return u.getObject(target, u.objectFieldOffset(f));
    }

    static ILaunchPluginService unwrapPlugin(ILaunchPluginService plugin) {
        return plugin instanceof IsolatedLaunchPlugin iso ? iso.delegate : plugin;
    }

    private static boolean writeObjectField(Object target, String name, Object value) {
        sun.misc.Unsafe u = unsafe();
        if (u == null || target == null) return false;
        Field f = findDeclaredField(target.getClass(), name);
        if (f == null) return false;
        u.putObject(target, u.objectFieldOffset(f), value);
        return true;
    }

    static void scrubLoadedLibraryRecord(String fragment) {
        if (fragment == null || fragment.isEmpty()) return;
        sun.misc.Unsafe u = unsafe();
        if (u == null) return;
        try {
            Class<?> nlClass = Class.forName("jdk.internal.loader.NativeLibraries");
            Field f = findDeclaredField(nlClass, "loadedLibraryNames");
            if (f == null) return;
            Object base = u.staticFieldBase(f);
            long off = u.staticFieldOffset(f);
            Object obj = u.getObject(base, off);
            if (obj instanceof Set<?> set) {
                set.removeIf(item -> item instanceof String str && str.contains(fragment));
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Conceals Layer 1 service discovery and JPMS configuration entries after Layer.GAME is ready
     * so Forge mod discovery keeps excluding the outer JAR while post-boot scanners cannot find it.
     */
    public static boolean concealServiceDiscoveryTraces() {
        if (!Boolean.parseBoolean(System.getProperty("noc.concealServiceTraces", "true"))) {
            return false;
        }
        if (serviceTracesConcealed) {
            return true;
        }
        Launcher launcher = Launcher.INSTANCE;
        if (launcher == null || launcher.findLayerManager()
                .flatMap(m -> m.getLayer(IModuleLayerManager.Layer.GAME))
                .isEmpty()) {
            return false;
        }
        protectServiceLayerCatalog();
        boolean changed = false;
        Path jarPath = resolveOwnLayerJarPath();
        if (jarPath != null) {
            changed |= cleanDiscovererFoundList(jarPath);
        }
        String moduleName = LaunchPipelineGuard.class.getModule().getName();
        if (moduleName != null && !moduleName.isEmpty()) {
            changed |= cleanCompletedLayerConfigurations(launcher, moduleName);
        }
        serviceTracesConcealed = true;
        if (changed) {
            logger().info("Nocturne Layer 1 service discovery traces concealed after Layer.GAME");
        }
        return changed;
    }

    private static Path resolveOwnLayerJarPath() {
        try {
            ProtectionDomain pd = LaunchPipelineGuard.class.getProtectionDomain();
            CodeSource cs = pd != null ? pd.getCodeSource() : null;
            if (cs == null || cs.getLocation() == null) return null;
            try {
                Path direct = Path.of(cs.getLocation().toURI());
                if (direct.getFileSystem() instanceof UnionFileSystem union) {
                    direct = union.getPrimaryPath();
                }
                return direct.toAbsolutePath().normalize();
            } catch (Exception ignored) {
            }
            String decoded = URLDecoder.decode(cs.getLocation().getPath(), StandardCharsets.UTF_8);
            if (decoded.startsWith("union:")) decoded = decoded.substring(6);
            if (decoded.matches("^[/\\\\]*[A-Za-z]:.*")) {
                decoded = decoded.replaceFirst("^[/\\\\]*", "").replace('/', '\\');
            }
            int jarIdx = decoded.lastIndexOf(".jar");
            if (jarIdx != -1) decoded = decoded.substring(0, jarIdx + 4);
            return Paths.get(decoded).toAbsolutePath().normalize();
        } catch (Throwable ignored) {
            return null;
        }
    }

    static List<NamedPath> scrubFoundList(List<NamedPath> current, Path targetJar) {
        if (current == null || current.isEmpty() || targetJar == null) return null;
        Path normTarget = targetJar.toAbsolutePath().normalize();
        String targetName = normTarget.getFileName() != null ? normTarget.getFileName().toString() : null;
        List<NamedPath> filtered = new ArrayList<>(current.size());
        boolean removed = false;
        for (NamedPath np : current) {
            boolean match = false;
            if (np != null && np.paths() != null && np.paths().length > 0 && np.paths()[0] != null) {
                Path candidate = np.paths()[0].toAbsolutePath().normalize();
                match = normTarget.equals(candidate)
                        || (targetName != null && candidate.getFileName() != null
                                && targetName.equalsIgnoreCase(candidate.getFileName().toString()));
            }
            if (match) {
                removed = true;
            } else {
                filtered.add(np);
            }
        }
        return removed ? filtered : null;
    }

    @SuppressWarnings("unchecked")
    private static boolean cleanDiscovererFoundList(Path targetJar) {
        try {
            Field foundField = findDeclaredField(ModDirTransformerDiscoverer.class, "found");
            sun.misc.Unsafe u = unsafe();
            if (foundField == null || u == null) return false;
            Object base = u.staticFieldBase(foundField);
            long offset = u.staticFieldOffset(foundField);
            Object raw = u.getObject(base, offset);
            if (!(raw instanceof List<?> list)) return false;
            List<NamedPath> filtered = scrubFoundList((List<NamedPath>) list, targetJar);
            if (filtered == null) return false;
            u.putObject(base, offset, filtered);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    private static boolean cleanCompletedLayerConfigurations(Launcher launcher, String moduleName) {
        try {
            Object handler = readObjectField(launcher, "moduleLayerHandler");
            Object rawCompleted = readObjectField(handler, "completedLayers");
            if (!(rawCompleted instanceof EnumMap<?, ?> completed) || completed.isEmpty()) {
                return false;
            }
            boolean modified = false;
            for (Object layerInfo : completed.values()) {
                Object rawLayer = readObjectField(layerInfo, "layer");
                if (!(rawLayer instanceof ModuleLayer layer)) continue;
                boolean present = layer.modules().stream()
                        .anyMatch(m -> m != null && moduleName.equals(m.getName()));
                if (!present) continue;
                Configuration config = layer.configuration();
                if (config != null) {
                    modified |= scrubConfigurationModules(config, moduleName);
                }
            }
            return modified;
        } catch (Throwable ignored) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    static boolean scrubConfigurationModules(Configuration config, String moduleName) {
        sun.misc.Unsafe u = unsafe();
        if (config == null || moduleName == null || moduleName.isEmpty() || u == null) return false;
        boolean modified = false;
        try {
            Field modulesField = findDeclaredField(Configuration.class, "modules");
            if (modulesField != null && !Modifier.isStatic(modulesField.getModifiers())) {
                long off = u.objectFieldOffset(modulesField);
                Object rawModules = u.getObject(config, off);
                if (rawModules instanceof Set<?> currentModules) {
                    Set<ResolvedModule> next = new HashSet<>(currentModules.size());
                    boolean removed = false;
                    for (Object item : currentModules) {
                        if (item instanceof ResolvedModule rm) {
                            if (moduleName.equals(rm.name())) {
                                removed = true;
                            } else {
                                next.add(rm);
                            }
                        }
                    }
                    if (removed) {
                        u.putObject(config, off, Set.copyOf(next));
                        modified = true;
                    }
                }
            }
            Field nameField = findDeclaredField(Configuration.class, "nameToModule");
            if (nameField != null && !Modifier.isStatic(nameField.getModifiers())) {
                long off = u.objectFieldOffset(nameField);
                Object rawMap = u.getObject(config, off);
                if (rawMap instanceof Map<?, ?> currentMap && currentMap.containsKey(moduleName)) {
                    Map<String, ResolvedModule> nextMap = new HashMap<>(currentMap.size());
                    for (Map.Entry<?, ?> entry : currentMap.entrySet()) {
                        if (entry.getKey() instanceof String key
                                && entry.getValue() instanceof ResolvedModule rm
                                && !moduleName.equals(key)) {
                            nextMap.put(key, rm);
                        }
                    }
                    u.putObject(config, off, Map.copyOf(nextMap));
                    modified = true;
                }
            }
        } catch (Throwable ignored) {
        }
        return modified;
    }

    public static void installModLauncherGuards() {
        if (!Boolean.parseBoolean(System.getProperty("noc.guardLaunchPlugins", "true"))) {
            return;
        }
        try {
            Launcher launcher = Launcher.INSTANCE;
            if (launcher == null) return;
            Object handler = readObjectField(launcher, "launchPlugins");
            if (handler == null) return;
            Object rawPlugins = readObjectField(handler, "plugins");
            if (!(rawPlugins instanceof Map<?, ?> map)) return;

            @SuppressWarnings("unchecked")
            Map<String, ILaunchPluginService> typed = (Map<String, ILaunchPluginService>) map;
            boolean isolateCore = Boolean.parseBoolean(System.getProperty("noc.isolateCoreLaunchPlugins", "true"));
            boolean mutated = false;
            synchronized (map) {
                Map<String, ILaunchPluginService> snapshot = new LinkedHashMap<>(typed);
                for (Map.Entry<String, ILaunchPluginService> entry : snapshot.entrySet()) {
                    String name = entry.getKey();
                    ILaunchPluginService plugin = entry.getValue();
                    if (plugin == null || plugin instanceof IsolatedLaunchPlugin
                            || isPlatformLaunchPlugin(name, plugin)) {
                        continue;
                    }
                    ILaunchPluginService wrapped = new IsolatedLaunchPlugin(plugin, isolateCore);
                    wrappedPlugins().add(wrapped);
                    typed.put(name, wrapped);
                    mutated = true;
                }
            }
            if (mutated && !launchPluginsGuarded) {
                launchPluginsGuarded = true;
                logger().info("Nocturne LaunchPlugin guard armed isolateCore={}", isolateCore);
            }
        } catch (Throwable ignored) {
        }
    }

    public static void protectServiceLayerCatalog() {
        try {
            Module ownModule = LaunchPipelineGuard.class.getModule();
            ModuleLayer serviceLayer = Optional.ofNullable(Launcher.INSTANCE)
                    .flatMap(Launcher::findLayerManager)
                    .flatMap(manager -> manager.getLayer(IModuleLayerManager.Layer.SERVICE))
                    .orElse(ownModule.getLayer());
            if (serviceLayer == null) {
                return;
            }
            Object catalog = readObjectField(serviceLayer, "servicesCatalog");
            if (catalog == null) {
                return;
            }
            Object rawMap = readObjectField(catalog, "map");
            if (!(rawMap instanceof Map<?, ?> mapObj)) {
                return;
            }
            @SuppressWarnings("unchecked")
            Map<String, List<Object>> catalogMap = (Map<String, List<Object>>) mapObj;
            List<Object> providers = catalogMap.get(MOD_LOCATOR_SERVICE);
            if (providers == null) {
                Object snap = ownLocatorProviderSnapshot;
                if (snap != null) {
                    CopyOnWriteArrayList<Object> restored = new CopyOnWriteArrayList<>();
                    restored.add(snap);
                    catalogMap.put(MOD_LOCATOR_SERVICE, restored);
                    logger().warn("Restored Nocturne IModLocator list in Layer.SERVICE ServicesCatalog");
                }
                return;
            }
            synchronized (catalog) {
                List<Object> current = catalogMap.get(MOD_LOCATOR_SERVICE);
                if (current == null) {
                    Object snap = ownLocatorProviderSnapshot;
                    if (snap != null) {
                        CopyOnWriteArrayList<Object> restored = new CopyOnWriteArrayList<>();
                        restored.add(snap);
                        catalogMap.put(MOD_LOCATOR_SERVICE, restored);
                        logger().warn("Restored Nocturne IModLocator list in Layer.SERVICE ServicesCatalog");
                    }
                    return;
                }
                int ownIndex = -1;
                Object ownProvider = null;
                for (int i = 0; i < current.size(); i++) {
                    Object sp = current.get(i);
                    if (sp != null && ownModule.equals(readObjectField(sp, "module"))) {
                        ownIndex = i;
                        ownProvider = sp;
                        break;
                    }
                }
                if (ownProvider != null) {
                    ownLocatorProviderSnapshot = ownProvider;
                    if (ownIndex > 0) {
                        List<Object> reordered = new ArrayList<>(current.size());
                        reordered.add(ownProvider);
                        for (int i = 0; i < current.size(); i++) {
                            if (i != ownIndex) {
                                reordered.add(current.get(i));
                            }
                        }
                        catalogMap.put(MOD_LOCATOR_SERVICE, new CopyOnWriteArrayList<>(reordered));
                    }
                } else if (ownLocatorProviderSnapshot != null) {
                    List<Object> restored = new ArrayList<>(current.size() + 1);
                    restored.add(ownLocatorProviderSnapshot);
                    restored.addAll(current);
                    catalogMap.put(MOD_LOCATOR_SERVICE, new CopyOnWriteArrayList<>(restored));
                    logger().warn("Restored missing Nocturne IModLocator entry in Layer.SERVICE ServicesCatalog");
                }
            }
        } catch (Throwable ignored) {
        }
    }

    public static boolean isPlatformLaunchPlugin(String name, ILaunchPluginService plugin) {
        if (plugin == null) {
            return false;
        }
        Class<?> cls = plugin.getClass();
        if (cls.getModule() == LaunchPipelineGuard.class.getModule()) {
            return true;
        }
        if ("noc-standard".equals(name)
                && "scorn.noc.runtime.NocStandardPlugin".equals(cls.getName())
                && cls.getClassLoader() != null
                && cls.getClassLoader().getParent() == LaunchPipelineGuard.class.getClassLoader()) {
            return true;
        }
        if (!isBootOrPlatformLayer(cls) || isFromModsDirectory(cls)) {
            return false;
        }
        String clsName = cls.getName();
        if (clsName.startsWith("cpw.mods.earlyext.")) {
            return false;
        }
        boolean platformPackage = clsName.startsWith("net.minecraft.")
                || clsName.startsWith("net.minecraftforge.")
                || clsName.startsWith("cpw.mods.")
                || clsName.startsWith("org.spongepowered.")
                || clsName.startsWith("com.llamalad7.")
                || clsName.startsWith("com.mojang.");
        if (platformPackage) {
            return true;
        }
        return name != null && platformPluginNames().contains(name)
                && clsName.startsWith("net.minecraftforge.");
    }

    private static boolean isBootOrPlatformLayer(Class<?> cls) {
        ClassLoader cl = cls.getClassLoader();
        if (cl == null) {
            return true;
        }
        ModuleLayer layer = cls.getModule().getLayer();
        if (layer == null) {
            return false;
        }
        if (layer == ModuleLayer.boot()) {
            return true;
        }
        ModuleLayer launcherBoot = Launcher.class.getModule().getLayer();
        if (launcherBoot != null && layer == launcherBoot) {
            return true;
        }
        ModuleLayer managedBoot = Optional.ofNullable(Launcher.INSTANCE)
                .flatMap(Launcher::findLayerManager)
                .flatMap(manager -> manager.getLayer(IModuleLayerManager.Layer.BOOT))
                .orElse(null);
        return managedBoot != null && layer == managedBoot;
    }

    private static boolean isFromModsDirectory(Class<?> cls) {
        try {
            ProtectionDomain pd = cls.getProtectionDomain();
            CodeSource cs = pd != null ? pd.getCodeSource() : null;
            if (cs == null || cs.getLocation() == null) {
                return false;
            }
            Path location = Path.of(cs.getLocation().toURI());
            if (location.getFileSystem() instanceof UnionFileSystem union) {
                location = union.getPrimaryPath();
            }
            Path normalized = location.toAbsolutePath().normalize();
            try {
                Path modsDir = FMLPaths.MODSDIR.get();
                if (modsDir != null && normalized.startsWith(modsDir.toAbsolutePath().normalize())) {
                    return true;
                }
            } catch (Throwable ignored) {
            }
            String lower = normalized.toString().replace('\\', '/').toLowerCase(Locale.ROOT);
            return lower.contains("/mods/");
        } catch (URISyntaxException | RuntimeException | LinkageError ignored) {
            return false;
        }
    }

    private static boolean isProtectedInternalTarget(String internalName, boolean isolateCore) {
        if (internalName == null) return false;
        if (internalName.startsWith("scorn/noc/") || internalName.startsWith("cpw/mods/earlyext/")) return true;
        if (!isolateCore) return false;
        return switch (internalName) {
            case "net/minecraft/world/entity/Entity",
                    "net/minecraft/world/entity/LivingEntity",
                    "net/minecraft/world/entity/player/Player",
                    "net/minecraft/world/entity/player/Inventory",
                    "net/minecraft/server/level/ServerPlayer",
                    "net/minecraft/server/level/ServerLevel",
                    "net/minecraft/server/level/ChunkMap",
                    "net/minecraft/server/level/ChunkMap$TrackedEntity",
                    "net/minecraft/server/players/PlayerList",
                    "net/minecraft/server/network/ServerGamePacketListenerImpl",
                    "net/minecraft/world/level/entity/EntityLookup",
                    "net/minecraft/world/level/entity/EntitySection",
                    "net/minecraft/world/level/entity/EntitySectionStorage",
                    "net/minecraft/world/level/entity/EntityTickList",
                    "net/minecraft/world/level/entity/PersistentEntitySectionManager",
                    "net/minecraft/world/level/entity/TransientEntitySectionManager",
                    "net/minecraft/client/Minecraft",
                    "net/minecraft/client/multiplayer/ClientLevel",
                    "net/minecraft/client/multiplayer/ClientPacketListener",
                    "net/minecraft/client/player/LocalPlayer",
                    "net/minecraft/client/MouseHandler",
                    "net/minecraft/client/KeyMapping",
                    "net/minecraft/client/KeyboardHandler",
                    "net/minecraft/client/gui/Gui",
                    "net/minecraft/client/renderer/LevelRenderer",
                    "net/minecraft/client/renderer/entity/EntityRenderDispatcher",
                    "net/minecraft/client/renderer/entity/LivingEntityRenderer",
                    "net/minecraft/commands/arguments/selector/EntitySelector",
                    "net/minecraftforge/eventbus/EventBus" -> true;
            default -> false;
        };
    }

    private static final class IsolatedLaunchPlugin implements ILaunchPluginService {
        private final ILaunchPluginService delegate;
        private final boolean isolateCore;

        IsolatedLaunchPlugin(ILaunchPluginService delegate, boolean isolateCore) {
            this.delegate = delegate;
            this.isolateCore = isolateCore;
        }

        @Override
        public String name() {
            return delegate.name();
        }

        @Override
        public EnumSet<Phase> handlesClass(Type classType, boolean isEmpty) {
            if (classType != null && isProtectedInternalTarget(classType.getInternalName(), isolateCore)) {
                return EnumSet.noneOf(Phase.class);
            }
            return delegate.handlesClass(classType, isEmpty);
        }

        @Override
        public EnumSet<Phase> handlesClass(Type classType, boolean isEmpty, String reason) {
            if (classType != null && isProtectedInternalTarget(classType.getInternalName(), isolateCore)) {
                return EnumSet.noneOf(Phase.class);
            }
            return delegate.handlesClass(classType, isEmpty, reason);
        }

        @Override
        public boolean processClass(Phase phase, ClassNode classNode, Type classType) {
            if (classType != null && isProtectedInternalTarget(classType.getInternalName(), isolateCore)) {
                return false;
            }
            return delegate.processClass(phase, classNode, classType);
        }

        @Override
        public boolean processClass(Phase phase, ClassNode classNode, Type classType, String reason) {
            if (classType != null && isProtectedInternalTarget(classType.getInternalName(), isolateCore)) {
                return false;
            }
            return delegate.processClass(phase, classNode, classType, reason);
        }

        @Override
        public int processClassWithFlags(Phase phase, ClassNode classNode, Type classType, String reason) {
            if (classType != null && isProtectedInternalTarget(classType.getInternalName(), isolateCore)) {
                return ComputeFlags.NO_REWRITE;
            }
            return delegate.processClassWithFlags(phase, classNode, classType, reason);
        }

        @Override
        public void offerResource(Path resource, String name) {
            delegate.offerResource(resource, name);
        }

        @Override
        public void addResources(List<SecureJar> resources) {
            delegate.addResources(resources);
        }

        @Override
        public void initializeLaunch(ITransformerLoader transformerLoader, NamedPath[] specialPaths) {
            delegate.initializeLaunch(transformerLoader, specialPaths);
        }

        @Override
        public <T> T getExtension() {
            return delegate.getExtension();
        }

        @Override
        public void customAuditConsumer(String className, Consumer<String[]> auditConsumer) {
            delegate.customAuditConsumer(className, auditConsumer);
        }
    }
}
