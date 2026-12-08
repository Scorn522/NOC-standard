package scorn.noc.launch;

import cpw.mods.jarhandling.SecureJar;
import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.api.IModuleLayerManager;
import cpw.mods.modlauncher.api.NamedPath;
import cpw.mods.niofs.union.UnionFileSystem;
import cpw.mods.modlauncher.serviceapi.ILaunchPluginService;
import java.lang.management.ManagementFactory;
import java.lang.module.Configuration;
import java.lang.module.ResolvedModule;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.fml.loading.ImmediateWindowHandler;
import net.minecraftforge.fml.loading.ImmediateWindowProvider;
import net.minecraftforge.fml.loading.ModDirTransformerDiscoverer;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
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
    public static final String PROP_STARTUP_AUDIT = "scorn.noc.launch.startupAudit";
    public static final String PROP_MOD_CHILDREN = "scorn.noc.launch.modChildren";
    public static final String PROP_MOD_RISKS = "scorn.noc.launch.modRisks";
    public static final String PROP_REASSERT_FN = "scorn.noc.launch.reassertFn";
    private static final List<String> PROTECTED_SERVICE_KEYS = List.of(
            "net.minecraftforge.forgespi.locating.IModLocator",
            "net.minecraftforge.fml.loading.ImmediateWindowProvider",
            "cpw.mods.modlauncher.api.ITransformationService",
            "cpw.mods.modlauncher.serviceapi.ITransformerDiscoveryService"
    );
    private static final Set<String> TRUSTED_SERVICE_FRAMEWORK_MODULES = Set.of(
            "minecraft", "forge", "fmlloader", "fmlearlydisplay", "fmlcore",
            "javafmllanguage", "lowcodelanguage", "mclanguage", "accesstransformers",
            "net.minecraftforge.eventbus", "net.minecraftforge.forgespi", "net.minecraftforge.coremod",
            "unsafe", "mergetool", "JarJarSelector", "JarJarMetadata", "JarJarFileSystems",
            "cpw.mods.modlauncher", "cpw.mods.securejarhandler", "cpw.mods.bootstraplauncher",
            "org.spongepowered.mixin", "mixinextras",
            "org.objectweb.asm", "org.objectweb.asm.commons", "org.objectweb.asm.tree",
            "org.objectweb.asm.util", "org.objectweb.asm.tree.analysis",
            "authlib", "brigadier", "datafixerupper", "logging", "patchy", "blocklist", "text2speech"
    );
    private static final boolean SERVICE_JPMS_ACTIVE =
            LaunchPipelineGuard.class.getModule() != null && LaunchPipelineGuard.class.getModule().isNamed();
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
    private static volatile NamedPath ownDiscovererEntrySnapshot;
    private static final Map<Configuration, OwnConfigModuleSnapshot> OWN_CONFIG_MODULE_SNAPSHOTS =
            new ConcurrentHashMap<>();
    private static volatile boolean startupAudited;

    static {
        Class<?> preloadList = ProtectedFoundList.class;
        Class<?> preloadSnap = OwnConfigModuleSnapshot.class;
        if (preloadList == null || preloadSnap == null) {
            throw new AssertionError();
        }
    }
    private static volatile boolean modsScanned;
    private static final Map<String, Object> OWN_PROVIDER_SNAPSHOTS = new ConcurrentHashMap<>();
    private static volatile ImmediateWindowProvider ownWindowProviderSnapshot;
    private static final Map<String, ILaunchPluginService> ownPluginSnapshots = new ConcurrentHashMap<>();
    private static final Map<String, Object> ownTransformationServiceSnapshots = new ConcurrentHashMap<>();
    private static volatile Set<ILaunchPluginService> wrappedPluginsSet =
            java.util.Collections.newSetFromMap(new ConcurrentHashMap<>());

    private record OwnConfigModuleSnapshot(String moduleName, ResolvedModule module) {}

    private static final class ProtectedFoundList extends ArrayList<NamedPath> {
        private final Path ownJar;
        private final String ownFileName;

        ProtectedFoundList(Collection<? extends NamedPath> initial, Path ownJar) {
            super(initial != null ? initial : List.of());
            this.ownJar = ownJar != null ? ownJar.toAbsolutePath().normalize() : null;
            this.ownFileName = (this.ownJar != null && this.ownJar.getFileName() != null)
                    ? this.ownJar.getFileName().toString()
                    : null;
        }

        private boolean isOwnEntry(Object candidate) {
            return candidate instanceof NamedPath np && matchesTargetJar(np, ownJar, ownFileName);
        }

        @Override
        public boolean remove(Object o) {
            if (!serviceTracesConcealed && isOwnEntry(o)) {
                return false;
            }
            return super.remove(o);
        }

        @Override
        public NamedPath remove(int index) {
            if (!serviceTracesConcealed && index >= 0 && index < size()) {
                NamedPath current = get(index);
                if (isOwnEntry(current)) {
                    return current;
                }
            }
            return super.remove(index);
        }

        @Override
        public boolean removeIf(Predicate<? super NamedPath> filter) {
            if (serviceTracesConcealed) {
                return super.removeIf(filter);
            }
            return super.removeIf(np -> !isOwnEntry(np) && filter.test(np));
        }

        @Override
        public boolean removeAll(Collection<?> c) {
            if (serviceTracesConcealed) {
                return super.removeAll(c);
            }
            if (c == null || c.isEmpty()) {
                return false;
            }
            return super.removeIf(np -> !isOwnEntry(np) && c.contains(np));
        }

        @Override
        public boolean retainAll(Collection<?> c) {
            if (serviceTracesConcealed) {
                return super.retainAll(c);
            }
            if (c == null) {
                clear();
                return false;
            }
            return super.removeIf(np -> !isOwnEntry(np) && !c.contains(np));
        }

        @Override
        public void clear() {
            if (serviceTracesConcealed) {
                super.clear();
                return;
            }
            super.removeIf(np -> !isOwnEntry(np));
        }

        @Override
        public Iterator<NamedPath> iterator() {
            Iterator<NamedPath> delegate = super.iterator();
            return new Iterator<>() {
                private NamedPath lastReturned;

                @Override
                public boolean hasNext() {
                    return delegate.hasNext();
                }

                @Override
                public NamedPath next() {
                    lastReturned = delegate.next();
                    return lastReturned;
                }

                @Override
                public void remove() {
                    if (!serviceTracesConcealed && isOwnEntry(lastReturned)) {
                        return;
                    }
                    delegate.remove();
                }
            };
        }
    }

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
        ownDiscovererEntrySnapshot = null;
        OWN_CONFIG_MODULE_SNAPSHOTS.clear();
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

    private static boolean matchesTargetJar(NamedPath np, Path normTarget, String targetName) {
        if (np == null || normTarget == null || np.paths() == null || np.paths().length == 0
                || np.paths()[0] == null) {
            return false;
        }
        Path candidate = np.paths()[0].toAbsolutePath().normalize();
        return normTarget.equals(candidate)
                || (targetName != null && candidate.getFileName() != null
                        && targetName.equalsIgnoreCase(candidate.getFileName().toString()));
    }

    static List<NamedPath> scrubFoundList(List<NamedPath> current, Path targetJar) {
        if (current == null || current.isEmpty() || targetJar == null) return null;
        Path normTarget = targetJar.toAbsolutePath().normalize();
        String targetName = normTarget.getFileName() != null ? normTarget.getFileName().toString() : null;
        List<NamedPath> filtered = new ArrayList<>(current.size());
        boolean removed = false;
        for (NamedPath np : current) {
            if (matchesTargetJar(np, normTarget, targetName)) {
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

    @SuppressWarnings("unchecked")
    static boolean restoreConfigurationModule(Configuration config, String moduleName, ResolvedModule module) {
        sun.misc.Unsafe u = unsafe();
        if (config == null || moduleName == null || moduleName.isEmpty() || module == null || u == null) {
            return false;
        }
        boolean modified = false;
        try {
            Field modulesField = findDeclaredField(Configuration.class, "modules");
            if (modulesField != null && !Modifier.isStatic(modulesField.getModifiers())) {
                long off = u.objectFieldOffset(modulesField);
                Object rawModules = u.getObject(config, off);
                if (rawModules instanceof Set<?> currentModules && !currentModules.contains(module)) {
                    Set<ResolvedModule> next = new HashSet<>(currentModules.size() + 1);
                    for (Object item : currentModules) {
                        if (item instanceof ResolvedModule rm) {
                            next.add(rm);
                        }
                    }
                    next.add(module);
                    u.putObject(config, off, Collections.unmodifiableSet(next));
                    modified = true;
                }
            }
            Field nameField = findDeclaredField(Configuration.class, "nameToModule");
            if (nameField != null && !Modifier.isStatic(nameField.getModifiers())) {
                long off = u.objectFieldOffset(nameField);
                Object rawMap = u.getObject(config, off);
                if (rawMap instanceof Map<?, ?> currentMap && !currentMap.containsKey(moduleName)) {
                    Map<String, ResolvedModule> nextMap = new HashMap<>(currentMap.size() + 1);
                    for (Map.Entry<?, ?> entry : currentMap.entrySet()) {
                        if (entry.getKey() instanceof String key && entry.getValue() instanceof ResolvedModule rm) {
                            nextMap.put(key, rm);
                        }
                    }
                    nextMap.put(moduleName, module);
                    u.putObject(config, off, Collections.unmodifiableMap(nextMap));
                    modified = true;
                }
            }
        } catch (Throwable ignored) {
        }
        return modified;
    }

    static ResolvedModule recoverResolvedModuleFromGraph(Configuration config, String moduleName) {
        sun.misc.Unsafe u = unsafe();
        if (config == null || moduleName == null || moduleName.isEmpty() || u == null) {
            return null;
        }
        try {
            Field graphField = findDeclaredField(Configuration.class, "graph");
            if (graphField != null && !Modifier.isStatic(graphField.getModifiers())) {
                Object rawGraph = u.getObject(config, u.objectFieldOffset(graphField));
                if (rawGraph instanceof Map<?, ?> graphMap) {
                    for (Object key : graphMap.keySet()) {
                        if (key instanceof ResolvedModule rm && moduleName.equals(rm.name())) {
                            return rm;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static ResolvedModule recoverResolvedModuleFromClassLoader(
            String pkgName, String moduleName, sun.misc.Unsafe u) {
        if (pkgName == null || u == null) {
            return null;
        }
        try {
            ClassLoader cl = LaunchPipelineGuard.class.getClassLoader();
            if (cl == null) {
                return null;
            }
            Field lookupField = findDeclaredField(cl.getClass(), "packageLookup");
            if (lookupField != null && !Modifier.isStatic(lookupField.getModifiers())) {
                Object rawLookup = u.getObject(cl, u.objectFieldOffset(lookupField));
                if (rawLookup instanceof Map<?, ?> lookupMap) {
                    Object rawModule = lookupMap.get(pkgName);
                    if (rawModule instanceof ResolvedModule rm
                            && (moduleName == null || moduleName.equals(rm.name()))) {
                        return rm;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static void protectOwnModuleInConfiguration(
            Configuration config, String moduleName, sun.misc.Unsafe u) {
        if (config == null || moduleName == null || moduleName.isEmpty() || u == null) {
            return;
        }
        Field nameField = findDeclaredField(Configuration.class, "nameToModule");
        if (nameField == null || Modifier.isStatic(nameField.getModifiers())) {
            return;
        }
        long nameOff = u.objectFieldOffset(nameField);
        Object rawNameMap = u.getObject(config, nameOff);
        if (rawNameMap instanceof Map<?, ?> nameMap) {
            Object rm = nameMap.get(moduleName);
            if (rm instanceof ResolvedModule resolved) {
                OWN_CONFIG_MODULE_SNAPSHOTS.putIfAbsent(
                        config, new OwnConfigModuleSnapshot(moduleName, resolved));
                Field modulesField = findDeclaredField(Configuration.class, "modules");
                if (modulesField != null && !Modifier.isStatic(modulesField.getModifiers())) {
                    Object rawModules = u.getObject(config, u.objectFieldOffset(modulesField));
                    if (rawModules instanceof Set<?> modulesSet && !modulesSet.contains(resolved)
                            && restoreConfigurationModule(config, moduleName, resolved)) {
                        logger().info("Restored Nocturne pre-GAME SERVICE Configuration entry for module={}",
                                moduleName);
                    }
                }
                return;
            }
        }
        OwnConfigModuleSnapshot snap = OWN_CONFIG_MODULE_SNAPSHOTS.get(config);
        ResolvedModule recovered = (snap != null && snap.module() != null)
                ? snap.module()
                : recoverResolvedModuleFromGraph(config, moduleName);
        if (recovered == null) {
            recovered = recoverResolvedModuleFromClassLoader("scorn.noc.launch", moduleName, u);
        }
        if (recovered != null) {
            OWN_CONFIG_MODULE_SNAPSHOTS.putIfAbsent(
                    config, new OwnConfigModuleSnapshot(moduleName, recovered));
            if (restoreConfigurationModule(config, moduleName, recovered)) {
                logger().info("Restored Nocturne pre-GAME SERVICE Configuration entry for module={}",
                        moduleName);
            }
        }
    }

    @SuppressWarnings("unchecked")
    public static void protectPreGameDiscoveryState() {
        if (serviceTracesConcealed) {
            return;
        }
        sun.misc.Unsafe u = unsafe();
        if (u == null) {
            return;
        }
        Path ownJar = resolveOwnLayerJarPath();
        if (ownJar != null) {
            String ownName = ownJar.getFileName() != null ? ownJar.getFileName().toString() : null;
            try {
                Field foundField = findDeclaredField(ModDirTransformerDiscoverer.class, "found");
                if (foundField != null) {
                    Object base = u.staticFieldBase(foundField);
                    long offset = u.staticFieldOffset(foundField);
                    Object raw = u.getObject(base, offset);
                    if (raw instanceof List<?> list) {
                        List<NamedPath> typed = (List<NamedPath>) list;
                        NamedPath foundOwn = null;
                        for (NamedPath np : typed) {
                            if (matchesTargetJar(np, ownJar, ownName)) {
                                foundOwn = np;
                                break;
                            }
                        }
                        if (foundOwn != null) {
                            ownDiscovererEntrySnapshot = foundOwn;
                            if (!(list instanceof ProtectedFoundList)) {
                                u.putObject(base, offset, new ProtectedFoundList(typed, ownJar));
                            }
                        } else if (ownDiscovererEntrySnapshot != null) {
                            ProtectedFoundList restored = new ProtectedFoundList(typed, ownJar);
                            restored.add(ownDiscovererEntrySnapshot);
                            u.putObject(base, offset, restored);
                            logger().info("Restored Nocturne pre-GAME ModDirTransformerDiscoverer exclusion entry");
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        try {
            String moduleName = LaunchPipelineGuard.class.getModule().getName();
            if (moduleName == null || moduleName.isEmpty()) {
                return;
            }
            ModuleLayer ownLayer = LaunchPipelineGuard.class.getModule().getLayer();
            if (ownLayer != null && ownLayer.configuration() != null) {
                protectOwnModuleInConfiguration(ownLayer.configuration(), moduleName, u);
            }
            Launcher launcher = Launcher.INSTANCE;
            if (launcher == null) {
                return;
            }
            Object handler = readObjectField(launcher, "moduleLayerHandler");
            Object rawCompleted = readObjectField(handler, "completedLayers");
            if (!(rawCompleted instanceof EnumMap<?, ?> completed) || completed.isEmpty()) {
                return;
            }
            for (Object layerInfo : completed.values()) {
                Object rawLayer = readObjectField(layerInfo, "layer");
                if (!(rawLayer instanceof ModuleLayer layer)) {
                    continue;
                }
                boolean present = layer.modules().stream()
                        .anyMatch(m -> m != null && moduleName.equals(m.getName()));
                if (!present) {
                    continue;
                }
                Configuration config = layer.configuration();
                if (config != null) {
                    protectOwnModuleInConfiguration(config, moduleName, u);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    static List<NamedPath> wrapProtectedFoundListForTest(List<NamedPath> initial, Path ownJar) {
        return new ProtectedFoundList(initial, ownJar);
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
                    if (isOwnLaunchPlugin(name, plugin)) {
                        ownPluginSnapshots.putIfAbsent(name, plugin);
                        continue;
                    }
                    if (plugin == null || plugin instanceof IsolatedLaunchPlugin
                            || isPlatformLaunchPlugin(name, plugin)) {
                        continue;
                    }
                    ILaunchPluginService wrapped = new IsolatedLaunchPlugin(plugin, isolateCore);
                    wrappedPlugins().add(wrapped);
                    typed.put(name, wrapped);
                    mutated = true;
                }
                for (Map.Entry<String, ILaunchPluginService> own : ownPluginSnapshots.entrySet()) {
                    if (!typed.containsKey(own.getKey())) {
                        typed.put(own.getKey(), own.getValue());
                        mutated = true;
                        logger().warn("Restored missing Nocturne launch plugin entry: {}", own.getKey());
                    }
                }
            }
            captureAndVerifyServiceOwnership(launcher);
            if (mutated && !launchPluginsGuarded) {
                launchPluginsGuarded = true;
                logger().info("Nocturne LaunchPlugin guard armed isolateCore={}", isolateCore);
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Re-asserts Nocturne ownership across ModLauncher plugins, TransformationServicesHandler,
     * Layer.SERVICE ServicesCatalog, and ImmediateWindowHandler provider.
     *
     * @return number of tampered or missing entries repaired during this check
     */
    @SuppressWarnings("unchecked")
    public static int reassertLaunchOwnership() {
        System.getProperties().putIfAbsent(
                PROP_REASSERT_FN, (java.util.function.IntSupplier) LaunchPipelineGuard::reassertLaunchOwnership);
        int repairs = 0;
        try {
            protectServiceLayerCatalog();
            Launcher launcher = Launcher.INSTANCE;
            if (launcher != null) {
                Object handler = readObjectField(launcher, "launchPlugins");
                Object rawPlugins = handler != null ? readObjectField(handler, "plugins") : null;
                if (rawPlugins instanceof Map<?, ?> map) {
                    Map<String, ILaunchPluginService> typed = (Map<String, ILaunchPluginService>) map;
                    synchronized (map) {
                        for (Map.Entry<String, ILaunchPluginService> entry : typed.entrySet()) {
                            if (isOwnLaunchPlugin(entry.getKey(), entry.getValue())) {
                                ownPluginSnapshots.putIfAbsent(entry.getKey(), entry.getValue());
                            }
                        }
                        for (Map.Entry<String, ILaunchPluginService> own : ownPluginSnapshots.entrySet()) {
                            ILaunchPluginService current = typed.get(own.getKey());
                            if (current == null || !isOwnLaunchPlugin(own.getKey(), current)) {
                                typed.put(own.getKey(), own.getValue());
                                repairs++;
                                logger().warn("Re-asserted Nocturne launch plugin '{}'", own.getKey());
                            }
                        }
                    }
                }
                repairs += captureAndVerifyServiceOwnership(launcher);
            }
            repairs += verifyImmediateWindowProvider();
        } catch (Throwable ignored) {
        }
        return repairs;
    }

    private static boolean isOwnLaunchPlugin(String name, ILaunchPluginService plugin) {
        if (plugin == null) {
            return false;
        }
        Class<?> cls = plugin.getClass();
        if (cls.getModule() == LaunchPipelineGuard.class.getModule()) {
            return true;
        }
        return name != null && name.startsWith("noc")
                && (cls.getName().startsWith("scorn.noc.launch.") || cls.getName().startsWith("scorn.noc.runtime."))
                && cls.getClassLoader() != null
                && (cls.getClassLoader() == LaunchPipelineGuard.class.getClassLoader()
                        || cls.getClassLoader().getParent() == LaunchPipelineGuard.class.getClassLoader());
    }

    @SuppressWarnings("unchecked")
    private static int captureAndVerifyServiceOwnership(Launcher launcher) {
        int repairs = 0;
        try {
            Object tsh = readObjectField(launcher, "transformationServicesHandler");
            Object rawLookup = tsh != null ? readObjectField(tsh, "serviceLookup") : null;
            if (rawLookup instanceof Map<?, ?> rawMap) {
                Map<String, Object> lookup = (Map<String, Object>) rawMap;
                synchronized (rawMap) {
                    for (Map.Entry<String, Object> entry : lookup.entrySet()) {
                        String key = entry.getKey();
                        Object decorator = entry.getValue();
                        if (key != null && decorator != null && isOwnTransformationDecorator(key, decorator)) {
                            ownTransformationServiceSnapshots.putIfAbsent(key, decorator);
                        }
                    }
                    for (Map.Entry<String, Object> snap : ownTransformationServiceSnapshots.entrySet()) {
                        if (!lookup.containsKey(snap.getKey())) {
                            lookup.put(snap.getKey(), snap.getValue());
                            repairs++;
                            logger().warn("Restored missing Nocturne TransformationService '{}'", snap.getKey());
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return repairs;
    }

    private static boolean isOwnTransformationDecorator(String key, Object decorator) {
        Object service = readObjectField(decorator, "service");
        if (service == null) {
            return key != null && key.startsWith("noc");
        }
        Class<?> cls = service.getClass();
        return cls.getModule() == LaunchPipelineGuard.class.getModule()
                || cls.getName().startsWith("scorn.noc.launch.")
                || cls.getName().startsWith("scorn.noc.runtime.");
    }

    private static int verifyImmediateWindowProvider() {
        try {
            Object raw = readStaticField(ImmediateWindowHandler.class, "provider");
            if (raw instanceof ImmediateWindowProvider provider) {
                String clsName = provider.getClass().getName();
                if (clsName.startsWith("scorn.noc.launch.")) {
                    ownWindowProviderSnapshot = provider;
                    return 0;
                }
                ImmediateWindowProvider snap = ownWindowProviderSnapshot;
                if (snap != null && provider != snap) {
                    if (putStaticField(ImmediateWindowHandler.class, "provider", snap)) {
                        logger().warn("Restored replaced ImmediateWindowHandler.provider from {} back to {}",
                                clsName, snap.getClass().getName());
                        return 1;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return 0;
    }

    /**
     * Read-only startup audit of JVM arguments, environment variables, and early ModLauncher plugins/services.
     * Publishes findings to system property {@link #PROP_STARTUP_AUDIT} without aborting launch or disabling mods.
     */
    public static Map<String, Object> auditStartupEnvironment() {
        if (startupAudited) {
            Object existing = System.getProperties().get(PROP_STARTUP_AUDIT);
            if (existing instanceof Map<?, ?> m) {
                @SuppressWarnings("unchecked")
                Map<String, Object> typed = (Map<String, Object>) m;
                return typed;
            }
        }
        List<String> jvmArgs = collectJvmInputArguments();
        Map<String, String> env = Collections.emptyMap();
        try {
            env = System.getenv();
        } catch (Throwable ignored) {
        }
        Map<String, ILaunchPluginService> plugins = Collections.emptyMap();
        Map<String, Object> services = Collections.emptyMap();
        try {
            Launcher launcher = Launcher.INSTANCE;
            if (launcher != null) {
                Object lp = readObjectField(launcher, "launchPlugins");
                Object rawP = lp != null ? readObjectField(lp, "plugins") : null;
                if (rawP instanceof Map<?, ?> pm) {
                    Map<String, ILaunchPluginService> copy = new LinkedHashMap<>();
                    for (Map.Entry<?, ?> e : pm.entrySet()) {
                        if (e.getKey() != null && e.getValue() instanceof ILaunchPluginService p) {
                            copy.put(String.valueOf(e.getKey()), p);
                        }
                    }
                    plugins = copy;
                }
                Object tsh = readObjectField(launcher, "transformationServicesHandler");
                Object rawS = tsh != null ? readObjectField(tsh, "serviceLookup") : null;
                if (rawS instanceof Map<?, ?> sm) {
                    Map<String, Object> copy = new LinkedHashMap<>();
                    for (Map.Entry<?, ?> e : sm.entrySet()) {
                        if (e.getKey() != null && e.getValue() != null) {
                            copy.put(String.valueOf(e.getKey()), e.getValue());
                        }
                    }
                    services = copy;
                }
            }
        } catch (Throwable ignored) {
        }
        Map<String, Object> audit = auditStartupEnvironment(jvmArgs, env, plugins, services, resolveOwnLayerJarPath());
        System.getProperties().put(PROP_STARTUP_AUDIT, audit);
        startupAudited = true;
        if (Boolean.TRUE.equals(audit.get("elevated"))) {
            logger().warn("Nocturne startup audit flagged elevated environment signals: {}", audit.get("findings"));
        }
        return audit;
    }

    public static Map<String, Object> auditStartupEnvironment(
            List<String> jvmArgs,
            Map<String, String> env,
            Map<String, ?> plugins,
            Map<String, ?> services,
            Path selfJar) {
        List<String> jvmFlags = new ArrayList<>();
        List<String> envFlags = new ArrayList<>();
        List<String> thirdPartyPlugins = new ArrayList<>();
        List<String> thirdPartyServices = new ArrayList<>();
        List<String> findings = new ArrayList<>();
        String selfName = selfJar != null && selfJar.getFileName() != null
                ? selfJar.getFileName().toString().toLowerCase(Locale.ROOT)
                : "";
        if (jvmArgs != null) {
            for (String raw : jvmArgs) {
                if (raw == null || raw.isEmpty()) continue;
                String lower = raw.toLowerCase(Locale.ROOT);
                if (lower.startsWith("-javaagent:")) {
                    String agentSpec = raw.substring("-javaagent:".length());
                    String agentLower = agentSpec.toLowerCase(Locale.ROOT);
                    boolean isSelf = (!selfName.isEmpty() && agentLower.contains(selfName))
                            || agentLower.contains("noc-agent-");
                    if (!isSelf) {
                        jvmFlags.add(raw);
                        findings.add("jvm:javaagent");
                    }
                } else if (lower.startsWith("-agentlib:")
                        || lower.startsWith("-agentpath:")
                        || lower.startsWith("-xbootclasspath")
                        || lower.startsWith("--patch-module")
                        || lower.startsWith("--upgrade-module-path")
                        || lower.startsWith("-xxaltjvm")
                        || lower.startsWith("-djava.system.class.loader=")) {
                    jvmFlags.add(raw);
                    findings.add("jvm:" + raw.split("[:=]", 2)[0]);
                }
            }
        }
        if (env != null) {
            for (String key : List.of("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")) {
                String val = env.get(key);
                if (val != null && !val.isBlank()) {
                    envFlags.add(key);
                    findings.add("env:" + key);
                }
            }
        }
        if (plugins != null) {
            for (Map.Entry<String, ?> e : plugins.entrySet()) {
                String key = e.getKey();
                Object val = e.getValue();
                if (val instanceof ILaunchPluginService p) {
                    if (p instanceof IsolatedLaunchPlugin
                            || isOwnLaunchPlugin(key, p)
                            || isPlatformLaunchPlugin(key, p)) {
                        continue;
                    }
                    String detail = key + "@" + p.getClass().getName();
                    thirdPartyPlugins.add(detail);
                    findings.add("plugin:" + key);
                }
            }
        }
        if (services != null) {
            for (Map.Entry<String, ?> e : services.entrySet()) {
                String key = e.getKey();
                Object dec = e.getValue();
                if (dec == null) continue;
                Object svc = readObjectField(dec, "service");
                String clsName = svc != null ? svc.getClass().getName() : dec.getClass().getName();
                if (clsName.startsWith("net.minecraftforge.")
                        || clsName.startsWith("cpw.mods.")
                        || clsName.startsWith("org.spongepowered.")
                        || clsName.startsWith("scorn.noc.")) {
                    continue;
                }
                thirdPartyServices.add(key + "@" + clsName);
                findings.add("service:" + key);
            }
        }
        boolean elevated = !jvmFlags.isEmpty() || !envFlags.isEmpty()
                || !thirdPartyPlugins.isEmpty() || !thirdPartyServices.isEmpty();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("elevated", elevated);
        result.put("findings", List.copyOf(findings));
        result.put("jvmFlags", List.copyOf(jvmFlags));
        result.put("envFlags", List.copyOf(envFlags));
        result.put("thirdPartyPlugins", List.copyOf(thirdPartyPlugins));
        result.put("thirdPartyServices", List.copyOf(thirdPartyServices));
        result.put("timestampMs", System.currentTimeMillis());
        return Collections.unmodifiableMap(result);
    }

    private static List<String> collectJvmInputArguments() {
        List<String> combined = new ArrayList<>();
        try {
            List<String> mx = ManagementFactory.getRuntimeMXBean().getInputArguments();
            if (mx != null) combined.addAll(mx);
        } catch (Throwable ignored) {
        }
        try {
            ProcessHandle.current().info().arguments().ifPresent(arr -> {
                for (String a : arr) {
                    if (a != null && !combined.contains(a)) {
                        combined.add(a);
                    }
                }
            });
        } catch (Throwable ignored) {
        }
        return combined;
    }

    /**
     * Performs a one-time zero-load ASM scan over mod jars in {@code mods/} to build
     * a parent->children inheritance map and static SPI/sensitive-API risk index.
     */
    public static int scanModsDirectoryHeaders() {
        if (modsScanned) {
            return 0;
        }
        modsScanned = true;
        try {
            Path modsDir = FMLPaths.MODSDIR.get();
            if (modsDir == null || !Files.isDirectory(modsDir)) {
                return 0;
            }
            Path selfJar = resolveOwnLayerJarPath();
            Map<String, Set<String>> childrenMap = new ConcurrentHashMap<>();
            Map<String, Set<String>> risksMap = new ConcurrentHashMap<>();
            int scannedClasses = 0;
            try (Stream<Path> files = Files.list(modsDir)) {
                for (Path p : files.toList()) {
                    if (!Files.isRegularFile(p)) continue;
                    String fn = p.getFileName().toString().toLowerCase(Locale.ROOT);
                    if (!fn.endsWith(".jar")) continue;
                    if (selfJar != null && p.toAbsolutePath().normalize().equals(selfJar)) continue;
                    scannedClasses += scanJarHeadersAndRisks(p, childrenMap, risksMap);
                }
            }
            System.getProperties().put(PROP_MOD_CHILDREN, childrenMap);
            System.getProperties().put(PROP_MOD_RISKS, risksMap);
            return scannedClasses;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    /**
     * Scans a single jar via ASM {@link ClassReader} without loading or initializing any classes.
     */
    public static int scanJarHeadersAndRisks(
            Path jarPath,
            Map<String, Set<String>> parentToChildren,
            Map<String, Set<String>> riskTagsByOwner) {
        if (jarPath == null || !Files.isRegularFile(jarPath)) {
            return 0;
        }
        int count = 0;
        Set<String> jarSpiTags = new LinkedHashSet<>();
        Set<String> jarClasses = new LinkedHashSet<>();
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(jarPath))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) continue;
                String entryName = entry.getName();
                if (entryName.startsWith("META-INF/services/")) {
                    String svc = entryName.substring("META-INF/services/".length());
                    if (svc.startsWith("cpw.mods.modlauncher.")
                            || "net.minecraftforge.forgespi.locating.IModLocator".equals(svc)) {
                        jarSpiTags.add("SPI:" + svc);
                    }
                    continue;
                }
                if (!entryName.endsWith(".class")
                        || entryName.equals("module-info.class")
                        || entryName.startsWith("META-INF/versions/")) {
                    continue;
                }
                byte[] classBytes = zis.readAllBytes();
                if (classBytes.length < 10) continue;
                try {
                    Set<String> classTags = scanSingleClassHeaderAndApis(classBytes, parentToChildren);
                    String internalName = entryName.substring(0, entryName.length() - 6);
                    jarClasses.add(internalName);
                    if (!classTags.isEmpty() && riskTagsByOwner != null) {
                        recordRiskTags(riskTagsByOwner, internalName, classTags);
                    }
                    count++;
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
        if (!jarSpiTags.isEmpty() && riskTagsByOwner != null) {
            for (String internalName : jarClasses) {
                recordRiskTags(riskTagsByOwner, internalName, jarSpiTags);
            }
        }
        return count;
    }

    private static Set<String> scanSingleClassHeaderAndApis(
            byte[] classBytes,
            Map<String, Set<String>> parentToChildren) {
        ClassReader cr = new ClassReader(classBytes);
        Set<String> tags = new LinkedHashSet<>();
        MethodVisitor mv = new MethodVisitor(Opcodes.ASM9) {
            @Override
            public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
                tagApiRef(owner, name, tags);
            }

            @Override
            public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
                tagApiRef(owner, name, tags);
            }

            @Override
            public void visitTypeInsn(int opcode, String type) {
                tagApiRef(type, "", tags);
            }

            @Override
            public void visitLdcInsn(Object value) {
                if (value instanceof Type t) {
                    tagApiRef(t.getInternalName(), "", tags);
                } else if (value instanceof String s && s.length() <= 160) {
                    if (s.contains("com.sun.tools.attach.VirtualMachine")
                            || s.contains("defineHiddenClass")
                            || s.contains("kernel32")) {
                        tags.add("STR:" + s);
                    }
                }
            }
        };
        cr.accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
                if (name == null || parentToChildren == null) return;
                if (superName != null && !"java/lang/Object".equals(superName)) {
                    parentToChildren.computeIfAbsent(superName, k -> ConcurrentHashMap.newKeySet()).add(name);
                }
                if (interfaces != null) {
                    for (String iface : interfaces) {
                        if (iface != null) {
                            parentToChildren.computeIfAbsent(iface, k -> ConcurrentHashMap.newKeySet()).add(name);
                        }
                    }
                }
                if (superName != null && (superName.startsWith("cpw/mods/modlauncher/")
                        || superName.startsWith("net/minecraftforge/forgespi/"))) {
                    tags.add("MODLAUNCHER_SPI");
                }
                if (interfaces != null) {
                    for (String iface : interfaces) {
                        if (iface != null && (iface.startsWith("cpw/mods/modlauncher/serviceapi/")
                                || "net/minecraftforge/forgespi/locating/IModLocator".equals(iface)
                                || "cpw/mods/modlauncher/api/ITransformationService".equals(iface)
                                || "cpw/mods/modlauncher/api/ITransformer".equals(iface))) {
                            tags.add("MODLAUNCHER_SPI");
                        }
                    }
                }
            }

            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                return mv;
            }
        }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return tags;
    }

    private static void tagApiRef(String owner, String name, Set<String> tags) {
        if (owner == null || owner.isEmpty()) return;
        if (owner.startsWith("com/sun/tools/attach/") || owner.startsWith("sun/tools/attach/")) {
            tags.add("ATTACH_API");
        } else if ("java/lang/invoke/MethodHandles$Lookup".equals(owner)
                && ("defineHiddenClass".equals(name) || "defineClass".equals(name))) {
            tags.add("HIDDEN_CLASS");
        } else if (("java/lang/System".equals(owner) || "java/lang/Runtime".equals(owner))
                && ("load".equals(name) || "loadLibrary".equals(name))) {
            tags.add("NATIVE_LOAD");
        } else if (owner.startsWith("jdk/internal/loader/NativeLibraries")) {
            tags.add("NATIVE_LOAD");
        } else if (owner.startsWith("com/sun/jna/")) {
            tags.add("JNA");
        } else if (owner.startsWith("javassist/")) {
            tags.add("JAVASSIST");
        } else if ("java/lang/instrument/Instrumentation".equals(owner)) {
            tags.add("INSTRUMENTATION");
        } else if ("sun/misc/Unsafe".equals(owner) || "jdk/internal/misc/Unsafe".equals(owner)) {
            tags.add("UNSAFE");
        }
    }

    private static void recordRiskTags(
            Map<String, Set<String>> risksMap,
            String internalName,
            Set<String> tags) {
        risksMap.computeIfAbsent(internalName, k -> ConcurrentHashMap.newKeySet()).addAll(tags);
        String pkg = riskPackagePrefix(internalName);
        if (pkg != null) {
            risksMap.computeIfAbsent(pkg, k -> ConcurrentHashMap.newKeySet()).addAll(tags);
        }
    }

    private static String riskPackagePrefix(String internalName) {
        int s1 = internalName.indexOf('/');
        int s2 = s1 > 0 ? internalName.indexOf('/', s1 + 1) : -1;
        int s3 = s2 > 0 ? internalName.indexOf('/', s2 + 1) : -1;
        if (s3 > 0) return internalName.substring(0, s3 + 1);
        if (s2 > 0) return internalName.substring(0, s2 + 1);
        return s1 > 0 ? internalName.substring(0, s1 + 1) : null;
    }

    @SuppressWarnings("unchecked")
    public static Set<String> getStaticRiskTags(String internalName) {
        if (internalName == null || internalName.isEmpty()) {
            return Set.of();
        }
        Object raw = System.getProperties().get(PROP_MOD_RISKS);
        if (!(raw instanceof Map<?, ?> map)) {
            return Set.of();
        }
        Set<String> direct = (Set<String>) map.get(internalName);
        if (direct != null && !direct.isEmpty()) {
            return direct;
        }
        String pkg = riskPackagePrefix(internalName);
        if (pkg != null) {
            Set<String> byPkg = (Set<String>) map.get(pkg);
            if (byPkg != null) {
                return byPkg;
            }
        }
        return Set.of();
    }

    @SuppressWarnings("unchecked")
    public static boolean isScannedSubclass(String candidateInternalName, String ancestorInternalName) {
        if (candidateInternalName == null || ancestorInternalName == null) {
            return false;
        }
        Object raw = System.getProperties().get(PROP_MOD_CHILDREN);
        if (!(raw instanceof Map<?, ?> map)) {
            return false;
        }
        Set<String> visited = new HashSet<>();
        List<String> queue = new ArrayList<>();
        queue.add(ancestorInternalName);
        for (int i = 0; i < queue.size(); i++) {
            String cur = queue.get(i);
            Object kids = map.get(cur);
            if (!(kids instanceof Set<?> set)) continue;
            for (Object ko : set) {
                if (!(ko instanceof String child)) continue;
                if (candidateInternalName.equals(child)) {
                    return true;
                }
                if (visited.add(child)) {
                    queue.add(child);
                }
            }
        }
        return false;
    }

    private static Object readStaticField(Class<?> owner, String fieldName) {
        try {
            Field f = findDeclaredField(owner, fieldName);
            sun.misc.Unsafe u = unsafe();
            if (f == null || u == null) return null;
            return u.getObject(u.staticFieldBase(f), u.staticFieldOffset(f));
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean putStaticField(Class<?> owner, String fieldName, Object value) {
        try {
            Field f = findDeclaredField(owner, fieldName);
            sun.misc.Unsafe u = unsafe();
            if (f == null || u == null) return false;
            u.putObject(u.staticFieldBase(f), u.staticFieldOffset(f), value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean isDisguisedFrameworkClass(Class<?> cls) {
        if (!SERVICE_JPMS_ACTIVE || cls == null) {
            return false;
        }
        Module mod = cls.getModule();
        if (cls.getClassLoader() == null || cls.getClassLoader() == ClassLoader.getPlatformClassLoader()) {
            return false;
        }
        return isDisguisedFrameworkProvider(cls.getName(), mod, LaunchPipelineGuard.class.getModule());
    }

    static boolean isDisguisedFrameworkProvider(String providerName, Module providerModule, Module ownModule) {
        if (providerName == null || providerName.isEmpty()) {
            return false;
        }
        if (providerName.startsWith("net.minecraftforge.eventbus.ASMEventHandler")) {
            return false;
        }
        boolean claimsFramework = providerName.startsWith("net.minecraft.")
                || providerName.startsWith("com.mojang.")
                || providerName.startsWith("net.minecraftforge.")
                || providerName.startsWith("cpw.mods.")
                || providerName.startsWith("org.objectweb.asm.")
                || providerName.startsWith("org.spongepowered.");
        if (!claimsFramework) {
            return false;
        }
        if (ownModule != null && ownModule.equals(providerModule)) {
            return false;
        }
        if (providerModule == null || !providerModule.isNamed()) {
            return true;
        }
        String modName = providerModule.getName();
        if (providerModule.getLayer() == ModuleLayer.boot()
                && (modName.startsWith("java.") || modName.startsWith("jdk."))) {
            return false;
        }
        if (providerName.startsWith("net.minecraft.")) {
            return !"minecraft".equals(modName) && !"forge".equals(modName);
        }
        return !TRUSTED_SERVICE_FRAMEWORK_MODULES.contains(modName);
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
            boolean enforceSpoofCheck = SERVICE_JPMS_ACTIVE && ownModule != null && ownModule.isNamed();
            synchronized (catalog) {
                for (String serviceKey : PROTECTED_SERVICE_KEYS) {
                    List<Object> current = catalogMap.get(serviceKey);
                    Object snap = OWN_PROVIDER_SNAPSHOTS.get(serviceKey);
                    if (current == null) {
                        if (snap != null) {
                            CopyOnWriteArrayList<Object> restored = new CopyOnWriteArrayList<>();
                            restored.add(snap);
                            catalogMap.put(serviceKey, restored);
                            logger().warn("Restored Nocturne {} list in Layer.SERVICE ServicesCatalog", serviceKey);
                        }
                        continue;
                    }
                    Object ownProvider = null;
                    boolean changed = false;
                    List<Object> filtered = new ArrayList<>(current.size() + 1);
                    for (int i = 0; i < current.size(); i++) {
                        Object sp = current.get(i);
                        if (sp == null) {
                            changed = true;
                            continue;
                        }
                        Module spMod = readObjectField(sp, "module") instanceof Module m ? m : null;
                        String spName = readObjectField(sp, "providerName") instanceof String s ? s : null;
                        if (enforceSpoofCheck && isDisguisedFrameworkProvider(spName, spMod, ownModule)) {
                            changed = true;
                            logger().warn("Dropped disguised ServicesCatalog provider {} in module {} for {}",
                                    spName, spMod == null ? "<null>" : spMod.getName(), serviceKey);
                            continue;
                        }
                        if (ownProvider == null && ownModule != null && ownModule.equals(spMod)) {
                            ownProvider = sp;
                            OWN_PROVIDER_SNAPSHOTS.put(serviceKey, sp);
                            if (i > 0) {
                                changed = true;
                            }
                            continue;
                        }
                        filtered.add(sp);
                    }
                    List<Object> reordered = new ArrayList<>(filtered.size() + 1);
                    if (ownProvider != null) {
                        reordered.add(ownProvider);
                    } else if (snap != null) {
                        reordered.add(snap);
                        changed = true;
                        logger().warn("Restored missing Nocturne {} entry in Layer.SERVICE ServicesCatalog", serviceKey);
                    }
                    reordered.addAll(filtered);
                    if (changed) {
                        catalogMap.put(serviceKey, new CopyOnWriteArrayList<>(reordered));
                    }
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
        if (SERVICE_JPMS_ACTIVE && isDisguisedFrameworkProvider(
                cls.getName(), cls.getModule(), LaunchPipelineGuard.class.getModule())) {
            return false;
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
