package scorn.noc.launch;

import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.serviceapi.ILaunchPluginService;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Field;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import sun.misc.Unsafe;

/**
 * Pure-Java runtime plugin for the Standard edition.
 * Registers in ModLauncher {@link Phase#AFTER} and, when self-attach {@link Instrumentation}
 * is supplied, also enforces class-file and JDK-boundary guards in JVM 1.
 */
public final class NocStandardPlugin implements ILaunchPluginService, BooleanSupplier, Function<Object, Object> {
    private static final Logger LOGGER = LoggerFactory.getLogger(NocStandardPlugin.class);
    private static final EnumSet<Phase> AFTER = EnumSet.of(Phase.AFTER);
    private static final EnumSet<Phase> NONE = EnumSet.noneOf(Phase.class);
    private static final ThreadLocal<Boolean> IN_TRANSFORM = ThreadLocal.withInitial(() -> Boolean.FALSE);
    private static volatile ILaunchPluginService cachedInstance;
    private static volatile boolean registered;
    private static volatile boolean loggedReady;
    private static volatile boolean agentGuardsInstalled;
    private static final Set<String> NEUTRALIZED_STANDARD_KEYS = ConcurrentHashMap.newKeySet();
    private static final Set<String> REWRITTEN_CALLSITE_KEYS = ConcurrentHashMap.newKeySet();
    private static final StackWalker RT_BRIDGE_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static final class RetransformCanary {}
    private static final String CANARY_INTERNAL_NAME = RetransformCanary.class.getName().replace('.', '/');
    private static final java.util.concurrent.atomic.AtomicLong CANARY_HITS =
            new java.util.concurrent.atomic.AtomicLong();
    private static volatile ClassFileTransformer canaryTransformer;
    private static volatile ClassFileTransformer retransformDispatcher;
    private static volatile Instrumentation primaryInst;
    private static volatile boolean retransformDispatcherInstalled;
    private static final ThreadLocal<ClassFileTransformer> ACTIVE_RETRANSFORM_TASK = new ThreadLocal<>();
    private static volatile String activePostPropKey;
    private static volatile Map<String, byte[]> activePristineClasses;
    private static volatile boolean jvmtiRecoveryActive;
    private static volatile boolean postHealTransformerRegistered;
    private static volatile Runnable snapHealFn;
    private static final java.util.concurrent.atomic.AtomicLong LAST_SNAP_HEAL_NANOS =
            new java.util.concurrent.atomic.AtomicLong(Long.MIN_VALUE);
    private static final long SNAP_HEAL_COOLDOWN_NANOS = 150_000_000L;
    private static volatile boolean loggedJdkGuardSkip;
    private static volatile Unsafe cachedUnsafe;
    private static volatile Object cachedLpHandler;
    private static volatile long cachedPluginsOffset = -1L;
    private static volatile Map<?, ?> lastVerifiedPluginsMap;
    private static volatile int lastVerifiedPluginsSize = -1;
    private static volatile boolean loggedTailRepin;
    private static final Set<String> CORE_TARGET_SET = Set.of(NocTransformer.targets());
    private static volatile ModuleLayer cachedGameLayer;
    private static volatile ClassLoader cachedGameLoader;

    private static void runSnapHeal() {
        runSnapHeal(true);
    }

    private static void runSnapHeal(boolean force) {
        long now = System.nanoTime();
        if (!force) {
            long prev = LAST_SNAP_HEAL_NANOS.get();
            if (prev != Long.MIN_VALUE && now - prev < SNAP_HEAL_COOLDOWN_NANOS) {
                return;
            }
            if (!LAST_SNAP_HEAL_NANOS.compareAndSet(prev, now)) {
                return;
            }
        } else {
            LAST_SNAP_HEAL_NANOS.set(now);
        }
        Runnable fn = snapHealFn;
        if (fn == null) {
            Object raw = System.getProperties().remove("scorn.noc.standard.snapHealFn");
            if (raw instanceof Runnable r) {
                fn = r;
                snapHealFn = r;
            }
        }
        if (fn != null) {
            try {
                fn.run();
            } catch (Throwable ignored) {
            }
        }
    }

    @Override
    public boolean getAsBoolean() {
        NocTransformer.enableStandardGuards();
        System.getProperties().put("scorn.noc.standard.sanitizer",
                (Function<byte[], byte[]>) NocTransformer::sanitizeLoadedBytes);
        EarlyNativeLoaderGuard.auditAndRestoreLoaderExports();
        return ensureRegistered(this);
    }

    @Override
    public Object apply(Object arg) {
        if (arg instanceof Object[] args && args.length >= 1 && args[0] instanceof Instrumentation inst) {
            byte[] gameJarBytes = args.length >= 2 && args[1] instanceof byte[] bytes ? bytes : null;
            return Boolean.valueOf(installAgentGuards(inst, gameJarBytes));
        }
        return Boolean.FALSE;
    }

    static synchronized boolean ensureRegistered() {
        ILaunchPluginService instance = cachedInstance;
        if (instance == null) {
            instance = new NocStandardPlugin();
            cachedInstance = instance;
        }
        return ensureRegistered(instance);
    }

    @SuppressWarnings("unchecked")
    private static synchronized boolean ensureRegistered(ILaunchPluginService instance) {
        cachedInstance = instance;
        try {
            Launcher launcher = Launcher.INSTANCE;
            if (launcher == null) {
                return false;
            }
            Field f = Unsafe.class.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            Unsafe unsafe = (Unsafe) f.get(null);

            Field lpField = Launcher.class.getDeclaredField("launchPlugins");
            Object lpHandler = unsafe.getObject(launcher, unsafe.objectFieldOffset(lpField));
            if (lpHandler == null) {
                return false;
            }
            Field pluginsField = lpHandler.getClass().getDeclaredField("plugins");
            long pluginsOffset = unsafe.objectFieldOffset(pluginsField);
            cachedUnsafe = unsafe;
            cachedLpHandler = lpHandler;
            cachedPluginsOffset = pluginsOffset;
            Map<String, ILaunchPluginService> plugins =
                    (Map<String, ILaunchPluginService>) unsafe.getObject(lpHandler, pluginsOffset);
            if (plugins == null) {
                return false;
            }
            if (plugins.get("noc-standard") != instance) {
                java.util.LinkedHashMap<String, ILaunchPluginService> ordered = reorderTail(plugins, instance);
                unsafe.putObject(lpHandler, pluginsOffset, ordered);
                if (unsafe.getObject(lpHandler, pluginsOffset) != ordered) {
                    plugins.put("noc-standard", instance);
                }
            }
            ensureTailOrder();
            Map<?, ?> current = (Map<?, ?>) unsafe.getObject(lpHandler, pluginsOffset);
            boolean ok = current != null && current.get("noc-standard") == instance;
            registered = ok;
            System.setProperty("scorn.noc.standard.pluginReady", ok ? "true" : "false");
            if (ok && !loggedReady) {
                loggedReady = true;
                LOGGER.info("Nocturne Standard launch plugin registered in Phase.AFTER");
            }
            return ok;
        } catch (Throwable failure) {
            registered = false;
            System.setProperty("scorn.noc.standard.pluginReady", "false");
            LOGGER.error("Failed to register Nocturne Standard launch plugin", failure);
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    static java.util.LinkedHashMap<String, ILaunchPluginService> reorderTail(
            Map<?, ?> current, ILaunchPluginService self) {
        int cap = current == null ? 2 : current.size() + 1;
        java.util.LinkedHashMap<String, ILaunchPluginService> ordered = new java.util.LinkedHashMap<>(cap);
        if (current != null) {
            for (Map.Entry<?, ?> entry : current.entrySet()) {
                Object key = entry.getKey();
                if (key instanceof String k && !"noc-standard".equals(k)
                        && entry.getValue() instanceof ILaunchPluginService val) {
                    ordered.put(k, val);
                }
            }
        }
        ordered.put("noc-standard", self);
        return ordered;
    }

    static boolean isAtTail(Map<?, ?> current, ILaunchPluginService self) {
        if (!(current instanceof java.util.LinkedHashMap<?, ?>) || current.isEmpty() || self == null) {
            return false;
        }
        Object lastKey = null;
        Object lastVal = null;
        for (Map.Entry<?, ?> entry : current.entrySet()) {
            lastKey = entry.getKey();
            lastVal = entry.getValue();
        }
        return "noc-standard".equals(lastKey) && lastVal == self;
    }

    static void ensureTailOrder() {
        Unsafe unsafe = cachedUnsafe;
        Object lpHandler = cachedLpHandler;
        long offset = cachedPluginsOffset;
        ILaunchPluginService self = cachedInstance;
        if (unsafe == null || lpHandler == null || offset < 0L || self == null) {
            return;
        }
        Map<?, ?> current = (Map<?, ?>) unsafe.getObject(lpHandler, offset);
        if (current == null || (current == lastVerifiedPluginsMap && current.size() == lastVerifiedPluginsSize)) {
            return;
        }
        synchronized (NocStandardPlugin.class) {
            current = (Map<?, ?>) unsafe.getObject(lpHandler, offset);
            if (current == null || (current == lastVerifiedPluginsMap && current.size() == lastVerifiedPluginsSize)) {
                return;
            }
            if (isAtTail(current, self)) {
                lastVerifiedPluginsMap = current;
                lastVerifiedPluginsSize = current.size();
                return;
            }
            java.util.LinkedHashMap<String, ILaunchPluginService> ordered = reorderTail(current, self);
            unsafe.putObject(lpHandler, offset, ordered);
            Map<?, ?> after = (Map<?, ?>) unsafe.getObject(lpHandler, offset);
            if (after != null) {
                lastVerifiedPluginsMap = after;
                lastVerifiedPluginsSize = after.size();
                if (!loggedTailRepin && after == ordered) {
                    loggedTailRepin = true;
                    LOGGER.info("Nocturne Standard launch plugin re-pinned to Phase.AFTER tail (plugins={})",
                            ordered.size());
                }
            }
        }
    }

    private static synchronized boolean installAgentGuards(Instrumentation inst, byte[] gameJarBytes) {
        if (agentGuardsInstalled) {
            return true;
        }
        NocTransformer.enableStandardGuards();
        Map<String, byte[]> pristineClasses = unpackPristineGameClasses(gameJarBytes);
        activePristineClasses = pristineClasses;
        String postPropKey = "scorn.noc.std.pt." + UUID.randomUUID();
        activePostPropKey = postPropKey;
        Function<Object[], byte[]> postHook = params -> handlePostRetransform(params, pristineClasses);
        System.getProperties().put(postPropKey, postHook);

        inst.addTransformer(new NocStandardClassFileTransformer(pristineClasses, postPropKey), false);
        ClassFileTransformer canary = new ClassFileTransformer() {
            @Override
            public byte[] transform(Module module, ClassLoader loader, String className,
                                    Class<?> classBeingRedefined, ProtectionDomain protectionDomain,
                                    byte[] classfileBuffer) {
                if (CANARY_INTERNAL_NAME.equals(className)) {
                    CANARY_HITS.incrementAndGet();
                }
                return null;
            }
        };
        canaryTransformer = canary;
        if (inst.isRetransformClassesSupported()) {
            inst.addTransformer(canary, true);
            primaryInst = inst;
            ClassFileTransformer dispatcher = new ClassFileTransformer() {
                @Override
                public byte[] transform(Module module, ClassLoader loader, String className,
                                        Class<?> cls, ProtectionDomain pd, byte[] bytes) {
                    ClassFileTransformer task = ACTIVE_RETRANSFORM_TASK.get();
                    if (task == null) {
                        return null;
                    }
                    try {
                        return task.transform(module, loader, className, cls, pd, bytes);
                    } catch (Throwable ignored) {
                        return null;
                    }
                }
            };
            retransformDispatcher = dispatcher;
            inst.addTransformer(dispatcher, true);
            retransformDispatcherInstalled = true;
        } else {
            primaryInst = inst;
        }
        applyInitialJdkGuards(inst, postPropKey);
        purgeHostileTransformers(inst, null, null);
        Function<Object[], Integer> rtOps = args -> handleStandardRuntimeOp(inst, args);
        System.getProperties().put("scorn.noc.standard.rtBridge", rtOps);
        agentGuardsInstalled = true;
        System.setProperty("scorn.noc.standard.agentReady", "true");
        if (inst.isRetransformClassesSupported() && !runRetransformCanary(inst)) {
            LOGGER.warn("Nocturne Standard retransform canary check did not trigger on initial self-test");
        }
        LOGGER.info("Nocturne Standard pure-Java instrumentation guards active (retransform={}, redefine={})",
                inst.isRetransformClassesSupported(), inst.isRedefineClassesSupported());
        return true;
    }

    private static void runWithRetransformTask(
            Instrumentation inst, ClassFileTransformer task, Runnable action) {
        if (inst == primaryInst && retransformDispatcherInstalled) {
            ClassFileTransformer prev = ACTIVE_RETRANSFORM_TASK.get();
            ACTIVE_RETRANSFORM_TASK.set(task);
            try {
                action.run();
            } finally {
                if (prev != null) {
                    ACTIVE_RETRANSFORM_TASK.set(prev);
                } else {
                    ACTIVE_RETRANSFORM_TASK.remove();
                }
            }
            return;
        }
        java.util.concurrent.atomic.AtomicBoolean active = new java.util.concurrent.atomic.AtomicBoolean(true);
        ClassFileTransformer guarded = new ClassFileTransformer() {
            @Override
            public byte[] transform(Module module, ClassLoader loader, String className,
                                    Class<?> cls, ProtectionDomain pd, byte[] bytes) {
                if (!active.get()) {
                    return null;
                }
                try {
                    return task.transform(module, loader, className, cls, pd, bytes);
                } catch (Throwable ignored) {
                    return null;
                }
            }
        };
        inst.addTransformer(guarded, true);
        try {
            action.run();
        } finally {
            active.set(false);
            inst.removeTransformer(guarded);
        }
    }

    private static boolean callerInNocturne() {
        return RT_BRIDGE_WALKER.walk(frames -> frames
                .limit(12)
                .map(StackWalker.StackFrame::getDeclaringClass)
                .anyMatch(cls -> cls != null && cls.getName().startsWith("scorn.noc.")));
    }

    private static final Set<String> TRUSTED_FRAMEWORK_MODULES = Set.of(
            "minecraft", "forge", "fmlloader", "fmlearlydisplay", "fmlcore",
            "javafmllanguage", "lowcodelanguage", "mclanguage", "accesstransformers",
            "net.minecraftforge.eventbus", "net.minecraftforge.forgespi", "net.minecraftforge.coremod",
            "unsafe", "mergetool", "JarJarSelector", "JarJarMetadata", "JarJarFileSystems",
            "cpw.mods.modlauncher", "cpw.mods.securejarhandler", "cpw.mods.bootstraplauncher",
            "org.spongepowered.mixin", "mixinextras",
            "org.objectweb.asm", "org.objectweb.asm.commons", "org.objectweb.asm.tree",
            "org.objectweb.asm.util", "org.objectweb.asm.tree.analysis",
            "authlib", "brigadier", "datafixerupper", "logging", "patchy", "blocklist", "text2speech");
    private static final boolean JPMS_SERVICE_ACTIVE =
            Launcher.class.getModule() != null && Launcher.class.getModule().isNamed();

    private static boolean isProtectedRuntimeTarget(Class<?> cls) {
        return cls == null || (isProtectedRuntimeTarget(cls.getName())
                && !isDisguisedFrameworkClass(cls));
    }

    private static boolean isDisguisedFrameworkClass(Class<?> cls) {
        if (!JPMS_SERVICE_ACTIVE || cls == null) {
            return false;
        }
        String name = cls.getName();
        if (name.startsWith("net.minecraftforge.eventbus.ASMEventHandler")) {
            return false;
        }
        boolean vanillaNs = name.startsWith("net.minecraft.");
        boolean frameworkNs = vanillaNs
                || name.startsWith("com.mojang.")
                || name.startsWith("net.minecraftforge.")
                || name.startsWith("cpw.mods.")
                || name.startsWith("org.spongepowered.")
                || name.startsWith("org.objectweb.asm.");
        if (!frameworkNs) {
            return false;
        }
        ClassLoader cl = cls.getClassLoader();
        if (cl == null || cl == ClassLoader.getPlatformClassLoader()) {
            return false;
        }
        Module mod = cls.getModule();
        if (mod != null && mod.isNamed()) {
            String modName = mod.getName();
            if (mod.getLayer() == ModuleLayer.boot()
                    && (modName.startsWith("java.") || modName.startsWith("jdk."))) {
                return false;
            }
            return vanillaNs
                    ? (!"minecraft".equals(modName) && !"forge".equals(modName))
                    : !TRUSTED_FRAMEWORK_MODULES.contains(modName);
        }
        return true;
    }

    private static boolean isProtectedRuntimeTarget(String className) {
        return className == null || className.isEmpty()
                || className.startsWith("java.") || className.startsWith("javax.")
                || className.startsWith("jdk.") || className.startsWith("sun.")
                || className.startsWith("com.sun.")
                || className.startsWith("net.minecraft.") || className.startsWith("net.minecraftforge.")
                || className.startsWith("com.mojang.") || className.startsWith("scorn.noc.")
                || className.startsWith("cpw.mods.") || className.startsWith("org.objectweb.asm.")
                || className.startsWith("org.spongepowered.") || className.startsWith("org.slf4j.")
                || className.startsWith("org.apache.") || className.startsWith("com.google.")
                || className.startsWith("io.netty.") || className.startsWith("org.lwjgl.")
                || className.startsWith("com.electronwill.") || className.startsWith("net.minecrell.")
                || className.startsWith("org.jline.") || className.startsWith("org.antlr.")
                || className.startsWith("com.lmax.") || className.startsWith("org.openjdk.");
    }

    private static ModuleLayer resolveGameLayer(Launcher launcher) {
        ModuleLayer cached = cachedGameLayer;
        if (cached != null) {
            return cached;
        }
        if (launcher == null) {
            return null;
        }
        try {
            ModuleLayer resolved = launcher.findLayerManager()
                    .flatMap(m -> m.getLayer(cpw.mods.modlauncher.api.IModuleLayerManager.Layer.GAME))
                    .orElse(null);
            if (resolved != null) {
                cachedGameLayer = resolved;
            }
            return resolved;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static ClassLoader resolveGameLoader(ModuleLayer gameLayer) {
        ClassLoader cached = cachedGameLoader;
        if (cached != null) {
            return cached;
        }
        if (gameLayer == null) {
            return null;
        }
        ClassLoader fallback = null;
        for (Module mod : gameLayer.modules()) {
            if (mod == null) {
                continue;
            }
            ClassLoader cl = mod.getClassLoader();
            if (cl == null) {
                continue;
            }
            String name = mod.getName();
            if ("noc".equals(name) || "minecraft".equals(name)) {
                cachedGameLoader = cl;
                return cl;
            }
            if (fallback == null) {
                fallback = cl;
            }
        }
        if (fallback != null) {
            cachedGameLoader = fallback;
        }
        return fallback;
    }

    static boolean canResolveCombatHooks(ClassLoader loader, Module module, Class<?> cls) {
        ClassLoader effectiveLoader = loader != null ? loader : (cls != null ? cls.getClassLoader() : null);
        if (effectiveLoader == null || effectiveLoader == ClassLoader.getPlatformClassLoader()) {
            return false;
        }
        Module effectiveModule = module != null ? module : (cls != null ? cls.getModule() : null);
        Launcher launcher = Launcher.INSTANCE;
        if (launcher != null) {
            ModuleLayer gameLayer = resolveGameLayer(launcher);
            if (gameLayer == null) {
                return false;
            }
            if (effectiveModule != null) {
                ModuleLayer modLayer = effectiveModule.getLayer();
                if (modLayer == gameLayer) {
                    return true;
                }
                if (modLayer != null) {
                    return modLayer.parents().contains(gameLayer);
                }
            }
            ClassLoader gameLoader = resolveGameLoader(gameLayer);
            if (gameLoader == null) {
                return false;
            }
            for (ClassLoader cur = effectiveLoader; cur != null; cur = cur.getParent()) {
                if (cur == gameLoader) {
                    return true;
                }
            }
            return false;
        }
        try {
            return effectiveLoader.getResource("scorn/noc/CombatHooks.class") != null;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static int handleStandardRuntimeOp(Instrumentation inst, Object[] args) {
        if (inst == null || args == null || args.length < 1 || !(args[0] instanceof Integer op)
                || !callerInNocturne()) {
            return 0;
        }
        if (op == 4) {
            Object fn = System.getProperties().get("scorn.noc.launch.reassertFn");
            if (fn instanceof java.util.function.IntSupplier supplier) {
                return supplier.getAsInt();
            }
            return 0;
        }
        if (op == 5) {
            return runRetransformCanary(inst) ? 1 : 0;
        }
        if (op == 10 && args.length >= 2 && args[1] instanceof Object[] out && out.length >= 1) {
            out[0] = inst;
            return 1;
        }
        if (op == 8) {
            String pkgPrefix = args.length > 1 && args[1] instanceof String s ? s : null;
            List<Class<?>> removed = new ArrayList<>();
            int purged = purgeHostileTransformers(inst, pkgPrefix, removed);
            if (args.length > 2) {
                args[2] = removed.toArray(Class<?>[]::new);
            }
            return purged;
        }
        if (op == 9 && args.length >= 3 && args[1] instanceof Class<?> targetCls
                && args[2] instanceof byte[] newBytes && newBytes.length >= 16) {
            if (targetCls.isHidden() || targetCls.isInterface() || targetCls.isArray()
                    || targetCls.isPrimitive() || isProtectedRuntimeTarget(targetCls)
                    || !inst.isModifiableClass(targetCls)) {
                return 0;
            }
            runSnapHeal(false);
            if (redefineClassBytes(inst, targetCls, newBytes)) {
                return 1;
            }
            if (inst.isRetransformClassesSupported()) {
                int[] replaced = {0};
                ClassFileTransformer oneShot = new ClassFileTransformer() {
                    @Override
                    public byte[] transform(Module module, ClassLoader loader, String className,
                                            Class<?> cls, ProtectionDomain pd, byte[] bytes) {
                        if (cls != targetCls || Boolean.TRUE.equals(IN_TRANSFORM.get())) {
                            return null;
                        }
                        IN_TRANSFORM.set(Boolean.TRUE);
                        try {
                            replaced[0] = 1;
                            return newBytes;
                        } finally {
                            IN_TRANSFORM.set(Boolean.FALSE);
                        }
                    }
                };
                runWithRetransformTask(inst, oneShot, () -> {
                    try {
                        try {
                            inst.retransformClasses(targetCls);
                        } catch (java.lang.instrument.UnmodifiableClassException uce) {
                            runSnapHeal(true);
                            inst.retransformClasses(targetCls);
                        }
                    } catch (Throwable ignored) {
                        replaced[0] = 0;
                    }
                });
                return replaced[0];
            }
            return 0;
        }
        if (op == 7) {
            Instrumentation effectiveInst = (args.length >= 2 && args[1] instanceof Instrumentation alt) ? alt : inst;
            if (!supportsRetransform(effectiveInst)) {
                return redefineFullRecovery(effectiveInst);
            }
            jvmtiRecoveryActive = true;
            runSnapHeal();
            if (activePostPropKey != null) {
                applyInitialJdkGuards(effectiveInst, activePostPropKey);
            }
            if (effectiveInst == inst && !postHealTransformerRegistered && activePristineClasses != null) {
                postHealTransformerRegistered = true;
                effectiveInst.addTransformer(
                        new NocStandardClassFileTransformer(activePristineClasses, activePostPropKey), false);
            }
            Map<String, byte[]> pristineMap = activePristineClasses;
            int[] healed = {0};
            ClassFileTransformer oneShot = new ClassFileTransformer() {
                @Override
                public byte[] transform(Module module, ClassLoader loader, String className,
                                        Class<?> cls, ProtectionDomain pd, byte[] bytes) {
                    if (className == null || bytes == null || Boolean.TRUE.equals(IN_TRANSFORM.get())) {
                        return null;
                    }
                    if (className.startsWith("scorn/noc/launch/") || className.startsWith("scorn/noc/runtime/")) {
                        return null;
                    }
                    IN_TRANSFORM.set(Boolean.TRUE);
                    try {
                        byte[] pristine = pristineMap == null ? null : pristineMap.get(className);
                        if (pristine != null) {
                            if (!Arrays.equals(bytes, pristine)) {
                                healed[0]++;
                                return pristine;
                            }
                            return null;
                        }
                        if (CORE_TARGET_SET.contains(className)) {
                            byte[] out = NocTransformer.transform(className, bytes, true, null);
                            if (out != null && !Arrays.equals(bytes, out)) {
                                healed[0]++;
                                return out;
                            }
                            return null;
                        }
                        return null;
                    } catch (Throwable ignored) {
                        return null;
                    } finally {
                        IN_TRANSFORM.set(Boolean.FALSE);
                    }
                }
            };
            runSnapHeal();
            runWithRetransformTask(effectiveInst, oneShot, () -> {
                List<Class<?>> prioritized = new ArrayList<>();
                List<Class<?>> others = new ArrayList<>();
                for (Class<?> c : effectiveInst.getAllLoadedClasses()) {
                    if (c == null || c.isHidden() || c.isPrimitive() || c.isArray()) {
                        continue;
                    }
                    String internalName = c.getName().replace('.', '/');
                    if (internalName.startsWith("scorn/noc/launch/")
                            || internalName.startsWith("scorn/noc/runtime/")) {
                        continue;
                    }
                    boolean isCoreTarget = CORE_TARGET_SET.contains(internalName);
                    boolean isPristineTarget = pristineMap != null && pristineMap.containsKey(internalName);
                    if ((isCoreTarget || isPristineTarget) && effectiveInst.isModifiableClass(c)) {
                        if ("scorn/noc/CoreIntegrity".equals(internalName)) {
                            prioritized.add(c);
                        } else {
                            others.add(c);
                        }
                    }
                }
                prioritized.addAll(others);
                int consecutiveUnmodifiable = 0;
                boolean retriedFirst = false;
                for (Class<?> c : prioritized) {
                    try {
                        effectiveInst.retransformClasses(c);
                        consecutiveUnmodifiable = 0;
                    } catch (java.lang.instrument.UnmodifiableClassException uce) {
                        if (!retriedFirst) {
                            retriedFirst = true;
                            runSnapHeal();
                            try {
                                effectiveInst.retransformClasses(c);
                                consecutiveUnmodifiable = 0;
                                continue;
                            } catch (java.lang.instrument.UnmodifiableClassException retryFail) {
                                break;
                            } catch (Throwable ignored) {
                                continue;
                            }
                        }
                        consecutiveUnmodifiable++;
                        if (consecutiveUnmodifiable >= 2) {
                            break;
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (healed[0] > 0) {
                    System.setProperty("scorn.noc.standard.pluginReady", "true");
                }
            });
            if (healed[0] == 0 && supportsRedefine(effectiveInst)) {
                return redefineFullRecovery(effectiveInst);
            }
            return healed[0];
        }
        if (args.length < 2) {
            return 0;
        }
        if (op == 3) {
            List<Class<?>> modClasses = new ArrayList<>();
            for (Class<?> c : inst.getAllLoadedClasses()) {
                if (c != null && !c.isInterface() && !c.isArray() && !c.isPrimitive()
                        && !c.isEnum() && !isProtectedRuntimeTarget(c)) {
                    modClasses.add(c);
                }
            }
            Class<?>[] result = modClasses.toArray(Class<?>[]::new);
            args[1] = result;
            return result.length;
        }
        if (op == 1 && args[1] instanceof Class<?> targetCls) {
            Instrumentation effectiveInst = (args.length >= 5 && args[4] instanceof Instrumentation alt) ? alt : inst;
            if ((!supportsRetransform(effectiveInst) && !supportsRedefine(effectiveInst))
                    || targetCls.isHidden() || targetCls.isInterface() || targetCls.isArray()
                    || targetCls.isPrimitive() || isProtectedRuntimeTarget(targetCls)
                    || !effectiveInst.isModifiableClass(targetCls)) {
                return 0;
            }
            String methodName = args.length > 2 && args[2] instanceof String s ? s : null;
            String methodDesc = args.length > 3 && args[3] instanceof String s ? s : null;
            String key = targetCls.getName() + "#" + (methodName == null ? "*" : methodName + ":" + methodDesc);
            if (NEUTRALIZED_STANDARD_KEYS.contains(key)) {
                return 0;
            }
            if (!supportsRetransform(effectiveInst)) {
                return redefineNeutralizeTarget(effectiveInst, targetCls, methodName, methodDesc, key);
            }
            int[] count = {0};
            ClassFileTransformer oneShot = new ClassFileTransformer() {
                @Override
                public byte[] transform(Module module, ClassLoader loader, String className,
                                        Class<?> cls, ProtectionDomain pd, byte[] bytes) {
                    if (cls != targetCls || bytes == null || Boolean.TRUE.equals(IN_TRANSFORM.get())) {
                        return null;
                    }
                    IN_TRANSFORM.set(Boolean.TRUE);
                    try {
                        byte[] out = NocTransformer.neutralizeLoadedClass(bytes, methodName, methodDesc);
                        if (out != null) {
                            count[0] = 1;
                            return out;
                        }
                        return null;
                    } catch (Throwable ignored) {
                        return null;
                    } finally {
                        IN_TRANSFORM.set(Boolean.FALSE);
                    }
                }
            };
            runSnapHeal(false);
            runWithRetransformTask(effectiveInst, oneShot, () -> {
                try {
                    try {
                        effectiveInst.retransformClasses(targetCls);
                    } catch (java.lang.instrument.UnmodifiableClassException uce) {
                        runSnapHeal(true);
                        effectiveInst.retransformClasses(targetCls);
                    }
                    if (count[0] > 0 && NEUTRALIZED_STANDARD_KEYS.size() < 2048) {
                        NEUTRALIZED_STANDARD_KEYS.add(key);
                    }
                } catch (Throwable ignored) {
                    count[0] = 0;
                }
            });
            if (count[0] == 0 && supportsRedefine(effectiveInst)) {
                return redefineNeutralizeTarget(effectiveInst, targetCls, methodName, methodDesc, key);
            }
            return count[0];
        }
        if (op == 2 && args[1] instanceof Class<?>[] candidates) {
            Instrumentation effectiveInst = (args.length >= 3 && args[2] instanceof Instrumentation alt) ? alt : inst;
            if (!supportsRetransform(effectiveInst) && !supportsRedefine(effectiveInst)) {
                return 0;
            }
            List<Class<?>> targets = new ArrayList<>();
            for (Class<?> c : candidates) {
                if (c != null && !c.isHidden() && !c.isPrimitive() && !c.isArray()
                        && effectiveInst.isModifiableClass(c)
                        && (!c.getName().startsWith("scorn.noc.") || "scorn.noc.CoreIntegrity".equals(c.getName()))) {
                    targets.add(c);
                }
            }
            if (targets.isEmpty()) {
                return 0;
            }
            if (!supportsRetransform(effectiveInst)) {
                return redefineHealTargets(effectiveInst, targets);
            }
            int[] healed = {0};
            ClassFileTransformer oneShot = new ClassFileTransformer() {
                @Override
                public byte[] transform(Module module, ClassLoader loader, String className,
                                        Class<?> cls, ProtectionDomain pd, byte[] bytes) {
                    if (cls == null || bytes == null || Boolean.TRUE.equals(IN_TRANSFORM.get())) {
                        return null;
                    }
                    IN_TRANSFORM.set(Boolean.TRUE);
                    try {
                        byte[] out = NocTransformer.transform(className, bytes, true, null);
                        if (out != null && !Arrays.equals(bytes, out)) {
                            healed[0]++;
                            return out;
                        }
                        return null;
                    } catch (Throwable ignored) {
                        return null;
                    } finally {
                        IN_TRANSFORM.set(Boolean.FALSE);
                    }
                }
            };
            runSnapHeal(false);
            runWithRetransformTask(effectiveInst, oneShot, () -> {
                try {
                    Class<?>[] targetArr = targets.toArray(Class<?>[]::new);
                    try {
                        effectiveInst.retransformClasses(targetArr);
                    } catch (java.lang.instrument.UnmodifiableClassException uce) {
                        runSnapHeal(true);
                        effectiveInst.retransformClasses(targetArr);
                    }
                } catch (Throwable ignored) {
                    healed[0] = 0;
                }
            });
            if (healed[0] == 0 && supportsRedefine(effectiveInst)) {
                return redefineHealTargets(effectiveInst, targets);
            }
            return healed[0];
        }
        if (op == 6 && args.length >= 4 && args[1] instanceof Class<?> callerCls
                && args[2] instanceof String targetOwnerInternal && args[3] instanceof String targetName) {
            Instrumentation effectiveInst = (args.length >= 6 && args[5] instanceof Instrumentation alt) ? alt : inst;
            String targetDesc = args.length > 4 && args[4] instanceof String s ? s : null;
            if ((!supportsRetransform(effectiveInst) && !supportsRedefine(effectiveInst))
                    || callerCls.isHidden() || callerCls.isInterface() || callerCls.isArray()
                    || callerCls.isPrimitive() || isProtectedRuntimeTarget(callerCls)
                    || !effectiveInst.isModifiableClass(callerCls)) {
                return 0;
            }
            String key = callerCls.getName() + "->" + targetOwnerInternal + "#" + targetName
                    + (targetDesc != null ? targetDesc : "*");
            if (REWRITTEN_CALLSITE_KEYS.contains(key)) {
                return 0;
            }
            if (!supportsRetransform(effectiveInst)) {
                return redefineRewriteCallSites(
                        effectiveInst, callerCls, targetOwnerInternal, targetName, targetDesc, key);
            }
            int[] count = {0};
            ClassFileTransformer oneShot = new ClassFileTransformer() {
                @Override
                public byte[] transform(Module module, ClassLoader loader, String className,
                                        Class<?> cls, ProtectionDomain pd, byte[] bytes) {
                    if (cls != callerCls || bytes == null || Boolean.TRUE.equals(IN_TRANSFORM.get())) {
                        return null;
                    }
                    IN_TRANSFORM.set(Boolean.TRUE);
                    try {
                        byte[] out = NocTransformer.rewriteCallerCallSites(
                                bytes, targetOwnerInternal, targetName, targetDesc);
                        if (out != null) {
                            count[0] = 1;
                            return out;
                        }
                        return null;
                    } catch (Throwable ignored) {
                        return null;
                    } finally {
                        IN_TRANSFORM.set(Boolean.FALSE);
                    }
                }
            };
            runSnapHeal(false);
            runWithRetransformTask(effectiveInst, oneShot, () -> {
                try {
                    try {
                        effectiveInst.retransformClasses(callerCls);
                    } catch (java.lang.instrument.UnmodifiableClassException uce) {
                        runSnapHeal(true);
                        effectiveInst.retransformClasses(callerCls);
                    }
                    if (count[0] > 0 && REWRITTEN_CALLSITE_KEYS.size() < 2048) {
                        REWRITTEN_CALLSITE_KEYS.add(key);
                    }
                } catch (Throwable ignored) {
                    count[0] = 0;
                }
            });
            if (count[0] == 0 && supportsRedefine(effectiveInst)) {
                return redefineRewriteCallSites(
                        effectiveInst, callerCls, targetOwnerInternal, targetName, targetDesc, key);
            }
            return count[0];
        }
        return 0;
    }

    private static boolean supportsRetransform(Instrumentation inst) {
        if (inst == null) {
            return false;
        }
        try {
            return inst.isRetransformClassesSupported();
        } catch (NullPointerException ignored) {
            return false;
        }
    }

    private static boolean supportsRedefine(Instrumentation inst) {
        if (inst == null) {
            return false;
        }
        try {
            return inst.isRedefineClassesSupported();
        } catch (NullPointerException ignored) {
            return false;
        }
    }

    private static int redefineNeutralizeTarget(
            Instrumentation inst, Class<?> targetCls, String methodName, String methodDesc, String key) {
        if (!supportsRedefine(inst)) {
            return 0;
        }
        byte[] raw = readClassBytesFromLoader(targetCls);
        byte[] out = raw == null ? null : NocTransformer.neutralizeLoadedClass(raw, methodName, methodDesc);
        if (out == null) {
            return 0;
        }
        runSnapHeal(false);
        if (redefineClassBytes(inst, targetCls, out)) {
            if (NEUTRALIZED_STANDARD_KEYS.size() < 2048) {
                NEUTRALIZED_STANDARD_KEYS.add(key);
            }
            return 1;
        }
        return 0;
    }

    private static int redefineHealTargets(Instrumentation inst, List<Class<?>> targets) {
        if (!supportsRedefine(inst)) {
            return 0;
        }
        int healedCount = 0;
        Map<String, byte[]> pristineMap = activePristineClasses;
        runSnapHeal(false);
        for (Class<?> c : targets) {
            String internalName = c.getName().replace('.', '/');
            byte[] out = pristineMap == null ? null : pristineMap.get(internalName);
            if (out == null) {
                byte[] raw = readClassBytesFromLoader(c);
                if (raw != null) {
                    byte[] tx = NocTransformer.transform(internalName, raw, true, null);
                    if (tx != null && !Arrays.equals(raw, tx)) {
                        out = tx;
                    }
                }
            }
            if (out != null && redefineClassBytes(inst, c, out)) {
                healedCount++;
            }
        }
        return healedCount;
    }

    private static int redefineRewriteCallSites(
            Instrumentation inst, Class<?> callerCls,
            String targetOwnerInternal, String targetName, String targetDesc, String key) {
        if (!supportsRedefine(inst)) {
            return 0;
        }
        byte[] raw = readClassBytesFromLoader(callerCls);
        byte[] out = raw == null ? null : NocTransformer.rewriteCallerCallSites(
                raw, targetOwnerInternal, targetName, targetDesc);
        if (out == null) {
            return 0;
        }
        runSnapHeal(false);
        if (redefineClassBytes(inst, callerCls, out)) {
            if (REWRITTEN_CALLSITE_KEYS.size() < 2048) {
                REWRITTEN_CALLSITE_KEYS.add(key);
            }
            return 1;
        }
        return 0;
    }

    private static int redefineFullRecovery(Instrumentation inst) {
        if (inst == null || !inst.isRedefineClassesSupported()) {
            return 0;
        }
        jvmtiRecoveryActive = true;
        runSnapHeal();
        Map<String, byte[]> pristineMap = activePristineClasses;
        int healed = 0;
        for (Class<?> c : inst.getAllLoadedClasses()) {
            if (c == null || c.isHidden() || c.isPrimitive() || c.isArray() || !inst.isModifiableClass(c)) {
                continue;
            }
            String internalName = c.getName().replace('.', '/');
            if (internalName.startsWith("scorn/noc/launch/") || internalName.startsWith("scorn/noc/runtime/")) {
                continue;
            }
            byte[] replacement = pristineMap == null ? null : pristineMap.get(internalName);
            if (replacement == null && CORE_TARGET_SET.contains(internalName)) {
                byte[] raw = readClassBytesFromLoader(c);
                if (raw != null) {
                    byte[] tx = NocTransformer.transform(internalName, raw, true, null);
                    if (tx != null && !Arrays.equals(raw, tx)) {
                        replacement = tx;
                    }
                }
            }
            if (replacement != null && redefineClassBytes(inst, c, replacement)) {
                healed++;
            }
        }
        if (healed > 0) {
            System.setProperty("scorn.noc.standard.pluginReady", "true");
        }
        return healed;
    }

    private static byte[] readClassBytesFromLoader(Class<?> cls) {
        if (cls == null || cls.isHidden() || cls.isPrimitive() || cls.isArray()) {
            return null;
        }
        String resource = cls.getName().replace('.', '/') + ".class";
        ClassLoader loader = cls.getClassLoader();
        try (var in = loader != null ? loader.getResourceAsStream(resource)
                : ClassLoader.getSystemResourceAsStream(resource)) {
            return in == null ? null : in.readAllBytes();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean redefineClassBytes(Instrumentation inst, Class<?> cls, byte[] bytes) {
        if (inst == null || cls == null || bytes == null || !inst.isRedefineClassesSupported()) {
            return false;
        }
        var def = new java.lang.instrument.ClassDefinition(cls, bytes);
        try {
            inst.redefineClasses(def);
            return true;
        } catch (java.lang.instrument.UnmodifiableClassException uce) {
            runSnapHeal(true);
            try {
                inst.redefineClasses(def);
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean runRetransformCanary(Instrumentation inst) {
        if (inst == null || !inst.isRetransformClassesSupported()) {
            return false;
        }
        try {
            long before = CANARY_HITS.get();
            inst.retransformClasses(RetransformCanary.class);
            if (CANARY_HITS.get() > before) {
                return true;
            }
            ClassFileTransformer canary = canaryTransformer;
            ClassFileTransformer dispatcher = retransformDispatcher;
            if (dispatcher != null) {
                try {
                    inst.removeTransformer(dispatcher);
                } catch (Throwable ignored) {
                }
                inst.addTransformer(dispatcher, true);
            }
            if (canary != null) {
                try {
                    inst.removeTransformer(canary);
                } catch (Throwable ignored) {
                }
                inst.addTransformer(canary, true);
                inst.retransformClasses(RetransformCanary.class);
                return CANARY_HITS.get() > before;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isProtectedJdkInternalName(String internalName) {
        return "java/lang/Runtime".equals(internalName)
                || "java/lang/Shutdown".equals(internalName)
                || "java/lang/Thread".equals(internalName)
                || "java/lang/ProcessImpl".equals(internalName)
                || "java/io/File".equals(internalName)
                || "java/nio/file/Files".equals(internalName)
                || "sun/instrument/InstrumentationImpl".equals(internalName)
                || "com/sun/tools/attach/VirtualMachine".equals(internalName)
                || "sun/tools/attach/AttachProviderImpl".equals(internalName)
                || "sun/tools/attach/HotSpotAttachProvider".equals(internalName)
                || "sun/tools/attach/HotSpotVirtualMachine".equals(internalName)
                || "jdk/internal/loader/NativeLibraries".equals(internalName);
    }

    private static void applyInitialJdkGuards(Instrumentation inst, String postPropKey) {
        if (!inst.isRetransformClassesSupported()) {
            return;
        }
        List<Class<?>> targets = new ArrayList<>(8);
        for (Class<?> loaded : inst.getAllLoadedClasses()) {
            String name = loaded.getName();
            if (isProtectedJdkInternalName(name.replace('.', '/')) && inst.isModifiableClass(loaded)) {
                targets.add(loaded);
            }
        }
        if (targets.isEmpty()) {
            return;
        }
        ClassFileTransformer oneShot = new ClassFileTransformer() {
            @Override
            public byte[] transform(Module module, ClassLoader loader, String className,
                                    Class<?> cls, ProtectionDomain pd, byte[] bytes) {
                return NocTransformer.guardJdkClass(className, bytes, true, true, postPropKey);
            }
        };
        if (jvmtiRecoveryActive) {
            runSnapHeal();
        }
        purgeHostileTransformers(inst, null, null);
        runWithRetransformTask(inst, oneShot, () -> {
            for (Class<?> target : targets) {
                try {
                    inst.retransformClasses(target);
                } catch (java.lang.instrument.UnmodifiableClassException uce) {
                    if (!loggedJdkGuardSkip) {
                        loggedJdkGuardSkip = true;
                        LOGGER.debug("Skipping JDK guard retransform: JVMTI returned UnmodifiableClassException ({})",
                                target.getName());
                    }
                    break;
                } catch (Throwable failure) {
                    LOGGER.debug("Unable to retransform JDK guard class {}", target.getName(), failure);
                }
            }
        });
    }

    private static byte[] handlePostRetransform(Object[] params, Map<String, byte[]> pristineClasses) {
        if (params == null || params.length < 3 || Boolean.TRUE.equals(IN_TRANSFORM.get())) {
            return null;
        }
        if (!(params[0] instanceof String className) || !(params[1] instanceof byte[] modified)) {
            return null;
        }
        byte[] incoming = params[2] instanceof byte[] buf ? buf : null;
        Class<?> cls = params.length > 3 && params[3] instanceof Class<?> c ? c : null;
        ClassLoader loader = params.length > 4 && params[4] instanceof ClassLoader l ? l : null;
        Module module = params.length > 5 && params[5] instanceof Module m ? m : null;
        if (className.startsWith("scorn/noc/launch/") || className.startsWith("scorn/noc/runtime/")) {
            return incoming;
        }
        byte[] pristine = pristineClasses.get(className);
        if (pristine != null) {
            return pristine;
        }
        if (!shouldInspect(className)) {
            return null;
        }
        if (!canResolveCombatHooks(loader, module, cls)) {
            return null;
        }
        IN_TRANSFORM.set(Boolean.TRUE);
        try {
            byte[] parasitic = tryParasiticNeutralize(className, modified, true);
            if (parasitic != null) {
                return parasitic;
            }
            return NocTransformer.transform(className, modified, true, incoming);
        } catch (Throwable ignored) {
            return null;
        } finally {
            IN_TRANSFORM.set(Boolean.FALSE);
        }
    }

    static boolean isDisarmedClassForParasiticNeutralize(String internalName) {
        if (internalName == null || internalName.isEmpty() || CORE_TARGET_SET.contains(internalName)) {
            return false;
        }
        if (internalName.startsWith("scorn/noc/")
                || internalName.startsWith("net/minecraft/")
                || internalName.startsWith("net/minecraftforge/")
                || internalName.startsWith("com/mojang/")
                || internalName.startsWith("cpw/mods/")
                || internalName.startsWith("java/")
                || internalName.startsWith("javax/")
                || internalName.startsWith("jdk/")
                || internalName.startsWith("sun/")) {
            return false;
        }
        String binaryName = internalName.replace('/', '.');
        if (isProtectedRuntimeTarget(binaryName)) {
            return false;
        }
        Object rawPrefixes = System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        if (rawPrefixes instanceof Set<?> prefixes && !prefixes.isEmpty()) {
            try {
                for (Object item : prefixes) {
                    if (item instanceof String p && !p.isEmpty() && !p.startsWith("scorn/noc/")
                            && internalName.startsWith(p)) {
                        return true;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        Object rawCulprits = System.getProperties().get("scorn.noc.disarmedCulpritClasses");
        if (rawCulprits instanceof Set<?> culprits && !culprits.isEmpty()) {
            try {
                if (culprits.contains(binaryName)) {
                    return true;
                }
            } catch (Throwable ignored) {
            }
        }
        return false;
    }

    private static byte[] tryParasiticNeutralize(
            String className, byte[] classfileBuffer, boolean redefining) {
        if (!isDisarmedClassForParasiticNeutralize(className)) {
            return null;
        }
        byte[] neutralized = NocTransformer.neutralizeLoadedClass(classfileBuffer);
        byte[] upgraded = ParasiticTransformUpgrades.apply(
                neutralized != null ? neutralized : classfileBuffer);
        if (upgraded != null) {
            neutralized = upgraded;
        }
        if (neutralized == null || Arrays.equals(classfileBuffer, neutralized)) {
            return null;
        }
        if (redefining && !PatchLedger.validateSchema(classfileBuffer, neutralized, className)) {
            return null;
        }
        PatchLedger.recordApplied(
                className,
                redefining ? "parasitic_redefine_neutralize" : "disarmed_load_neutralize",
                classfileBuffer,
                neutralized);
        return neutralized;
    }

    private static Map<String, byte[]> unpackPristineGameClasses(byte[] gameJarBytes) {
        if (gameJarBytes == null || gameJarBytes.length == 0) {
            return Collections.emptyMap();
        }
        Map<String, byte[]> map = new HashMap<>();
        try (var zip = new ZipInputStream(new ByteArrayInputStream(gameJarBytes))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName();
                if ("META-INF/noc/kernel/CombatKernel.bin".equals(name)) {
                    map.put("scorn/noc/CombatKernel", zip.readAllBytes());
                    continue;
                }
                if (!name.startsWith("scorn/noc/") || !name.endsWith(".class")) {
                    continue;
                }
                String internalName = name.substring(0, name.length() - ".class".length());
                byte[] bytes = zip.readAllBytes();
                if ("scorn/noc/CoreIntegrity".equals(internalName)) {
                    byte[] transformed = NocTransformer.transform(internalName, bytes, false, null);
                    if (transformed != null) {
                        bytes = transformed;
                    }
                }
                map.put(internalName, bytes);
            }
        } catch (IOException error) {
            LOGGER.warn("Unable to index pristine Nocturne game classes", error);
        }
        return map.isEmpty() ? Collections.emptyMap() : Collections.unmodifiableMap(map);
    }

    private static final class NocStandardClassFileTransformer implements ClassFileTransformer {
        private final Map<String, byte[]> pristineClasses;
        private final String postPropKey;

        private NocStandardClassFileTransformer(Map<String, byte[]> pristineClasses, String postPropKey) {
            this.pristineClasses = pristineClasses;
            this.postPropKey = postPropKey;
        }

        @Override
        public byte[] transform(Module module, ClassLoader loader, String className,
                                Class<?> classBeingRedefined, ProtectionDomain protectionDomain,
                                byte[] classfileBuffer) {
            if (className == null || classfileBuffer == null || Boolean.TRUE.equals(IN_TRANSFORM.get())) {
                return null;
            }
            if (isProtectedJdkInternalName(className)) {
                return NocTransformer.guardJdkClass(className, classfileBuffer, true, true, postPropKey);
            }
            if (className.startsWith("scorn/noc/launch/") || className.startsWith("scorn/noc/runtime/")) {
                return null;
            }
            byte[] pristine = pristineClasses.get(className);
            if (pristine != null) {
                return Arrays.equals(classfileBuffer, pristine) ? null : pristine;
            }
            if (!shouldInspect(className)) {
                return null;
            }
            boolean combatHooksVisible = canResolveCombatHooks(loader, module, classBeingRedefined);
            if (!combatHooksVisible) {
                IN_TRANSFORM.set(Boolean.TRUE);
                try {
                    return NocTransformer.guardEarlyClass(className, classfileBuffer);
                } catch (Throwable ignored) {
                    return null;
                } finally {
                    IN_TRANSFORM.set(Boolean.FALSE);
                }
            }
            if (classBeingRedefined == null && CORE_TARGET_SET.contains(className)) {
                IN_TRANSFORM.set(Boolean.TRUE);
                try {
                    return NocTransformer.transform(className, classfileBuffer, false, null);
                } catch (Throwable ignored) {
                    return null;
                } finally {
                    IN_TRANSFORM.set(Boolean.FALSE);
                }
            }
            if (classBeingRedefined == null && (className.startsWith("net/minecraft/")
                    || className.startsWith("com/mojang/")
                    || className.startsWith("net/minecraftforge/"))) {
                return null;
            }
            IN_TRANSFORM.set(Boolean.TRUE);
            try {
                byte[] parasitic = tryParasiticNeutralize(className, classfileBuffer, classBeingRedefined != null);
                if (parasitic != null) {
                    return parasitic;
                }
                if (classBeingRedefined != null) {
                    return NocTransformer.transform(className, classfileBuffer, true, null);
                }
                return NocTransformer.guardEarlyClass(className, classfileBuffer);
            } catch (Throwable ignored) {
                return null;
            } finally {
                IN_TRANSFORM.set(Boolean.FALSE);
            }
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
        ensureTailOrder();
        return shouldInspect(classType.getInternalName()) ? AFTER : NONE;
    }

    static boolean shouldInspect(String internalName) {
        if (internalName == null || internalName.isEmpty()) {
            return false;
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
                || internalName.startsWith("org/joml/")
                || internalName.startsWith("oshi/")
                || internalName.startsWith("it/unimi/")
                || internalName.startsWith("com/electronwill/")
                || internalName.startsWith("net/minecrell/")
                || internalName.startsWith("org/jline/")
                || internalName.startsWith("org/antlr/")
                || internalName.startsWith("com/lmax/")
                || internalName.startsWith("org/openjdk/")) {
            return false;
        }
        return (!internalName.startsWith("scorn/noc/") && !internalName.startsWith("scorn/noc/runtime/"))
                || "scorn/noc/CoreIntegrity".equals(internalName);
    }

    @Override
    public int processClassWithFlags(Phase phase, ClassNode classNode, Type classType, String reason) {
        if (phase != Phase.AFTER || classNode == null) {
            return ComputeFlags.NO_REWRITE;
        }
        ensureTailOrder();
        String internalName = classType != null ? classType.getInternalName() : classNode.name;
        if (internalName == null) {
            return ComputeFlags.NO_REWRITE;
        }
        return NocTransformer.transformNode(classNode, internalName, false, null)
                ? ComputeFlags.COMPUTE_MAXS
                : ComputeFlags.NO_REWRITE;
    }

    private static Unsafe resolveUnsafe() {
        Unsafe unsafe = cachedUnsafe;
        if (unsafe != null) {
            return unsafe;
        }
        try {
            Field f = Unsafe.class.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            unsafe = (Unsafe) f.get(null);
            cachedUnsafe = unsafe;
            return unsafe;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Object readDeclaredField(Unsafe unsafe, Object target, String fieldName) {
        if (unsafe == null || target == null) {
            return null;
        }
        for (Class<?> cur = target.getClass(); cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            try {
                Field f = cur.getDeclaredField(fieldName);
                long off = unsafe.objectFieldOffset(f);
                return off > 0L ? unsafe.getObject(target, off) : null;
            } catch (NoSuchFieldException ignored) {
            } catch (Throwable ignored) {
                return null;
            }
        }
        return null;
    }

    private static boolean isTrustedTransformerClassName(String clsName) {
        if (clsName == null || clsName.isEmpty()) {
            return true;
        }
        return clsName.startsWith("scorn.noc.")
                || clsName.startsWith("java.")
                || clsName.startsWith("jdk.")
                || clsName.startsWith("sun.")
                || clsName.startsWith("com.sun.")
                || clsName.startsWith("cpw.mods.")
                || clsName.startsWith("net.minecraftforge.")
                || clsName.startsWith("org.spongepowered.")
                || clsName.startsWith("net.minecraft.")
                || clsName.startsWith("com.mojang.")
                || clsName.startsWith("org.objectweb.")
                || clsName.startsWith("org.apache.")
                || clsName.startsWith("com.google.")
                || clsName.startsWith("io.netty.")
                || clsName.startsWith("org.lwjgl.")
                || clsName.startsWith("org.slf4j.")
                || clsName.startsWith("com.electronwill.")
                || clsName.startsWith("oshi.");
    }

    private static int purgeTransformersFromManager(
            Instrumentation inst, Unsafe unsafe, Object mgr, String pkgPrefix, List<Class<?>> removedOut) {
        if (inst == null || unsafe == null || mgr == null) {
            return 0;
        }
        Object rawList = readDeclaredField(unsafe, mgr, "mTransformerList");
        if (!(rawList instanceof Object[] infos) || infos.length == 0) {
            return 0;
        }
        String normalizedPrefix = (pkgPrefix == null || pkgPrefix.isEmpty())
                ? null
                : (pkgPrefix.endsWith(".") ? pkgPrefix : pkgPrefix + ".");
        List<ClassFileTransformer> toRemove = new ArrayList<>();
        for (Object info : infos) {
            if (info == null) {
                continue;
            }
            Object rawTransformer = readDeclaredField(unsafe, info, "mTransformer");
            if (!(rawTransformer instanceof ClassFileTransformer transformer)
                    || transformer == canaryTransformer) {
                continue;
            }
            String clsName = transformer.getClass().getName();
            if (isTrustedTransformerClassName(clsName)) {
                continue;
            }
            if (normalizedPrefix != null
                    && !clsName.startsWith(normalizedPrefix)
                    && !clsName.equals(pkgPrefix)) {
                continue;
            }
            toRemove.add(transformer);
        }
        int removed = 0;
        for (ClassFileTransformer transformer : toRemove) {
            try {
                if (inst.removeTransformer(transformer)) {
                    removed++;
                    if (removedOut != null) {
                        removedOut.add(transformer.getClass());
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return removed;
    }

    private static int purgeHostileTransformers(
            Instrumentation inst, String pkgPrefix, List<Class<?>> removedOut) {
        if (inst == null) {
            return 0;
        }
        Unsafe unsafe = resolveUnsafe();
        if (unsafe == null) {
            return 0;
        }
        int total = 0;
        total += purgeTransformersFromManager(
                inst, unsafe, readDeclaredField(unsafe, inst, "mTransformerManager"), pkgPrefix, removedOut);
        total += purgeTransformersFromManager(
                inst, unsafe, readDeclaredField(unsafe, inst, "mRetransfomableTransformerManager"),
                pkgPrefix, removedOut);
        if (total > 0) {
            LOGGER.info("Purged {} hostile ClassFileTransformer(s) (prefix={})",
                    total, pkgPrefix == null ? "*" : pkgPrefix);
        }
        return total;
    }
}
