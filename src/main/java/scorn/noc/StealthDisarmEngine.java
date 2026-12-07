package scorn.noc;

import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.invoke.MethodType;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.level.Level;

/** Prefix disarmer, EventBus/network neutralizer, JIT/CPCache redirector, and sweep-window budgets. */
final class StealthDisarmEngine {
    static final int MAX_BFS_VISITED_NODES = 2048;
    static final long MAX_SWEEP_BUDGET_NANOS = 12_000_000L;
    static final long GLOBAL_HEAVY_SWEEP_COOLDOWN_NANOS = 100_000_000L;
    static final long PER_CLASS_SWEEP_COOLDOWN_NANOS = 2_000_000_000L;
    static final long PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS = 1_000_000_000L;
    static final String PROP_DISARMED_INTERNAL_PREFIXES = "scorn.noc.disarmedInternalPrefixes";

    static final Set<String> ANALYZED_CALLER_TARGETS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    static final Set<Class<?>> SUSPICIOUS_CALLERS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    static final java.util.concurrent.ConcurrentLinkedQueue<Class<?>> SUSPICIOUS_CALLERS_ORDER =
            new java.util.concurrent.ConcurrentLinkedQueue<>();
    static final Set<Thread> CAPTURED_ROGUE_THREADS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    static final IsolatedStateVault.StringSetVault DISARMED_EVENT_PREFIXES =
            new IsolatedStateVault.StringSetVault(true);
    static final IsolatedStateVault.StringSetVault DISARMED_CULPRIT_CLASSES =
            new IsolatedStateVault.StringSetVault(true);
    static final IsolatedStateVault.StringSetVault DISARMED_INTERNAL_PREFIXES =
            new IsolatedStateVault.StringSetVault(true);
    static final Set<String> DISARMED_INTERNAL_PREFIXES_VIEW = DISARMED_INTERNAL_PREFIXES.unmodifiableView();
    static final AtomicInteger DISARMED_PREFIX_EPOCH = new AtomicInteger(1);
    private static final ClassValue<long[]> DISARMED_CLASS_CACHE = new ClassValue<>() {
        @Override
        protected long[] computeValue(Class<?> type) {
            return new long[2];
        }
    };
    private static final StackWalker EVENTBUS_CALLER_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private static final Set<String> DISCOVERED_HOSTILE_CALLERS = ConcurrentHashMap.newKeySet();
    private static final Set<String> DISCOVERED_CALLER_PACKAGES = ConcurrentHashMap.newKeySet();
    private static final ConcurrentHashMap<String, Long> LAST_PKG_RESET_NANOS = new ConcurrentHashMap<>();
    private static final long PKG_RESET_COOLDOWN_NANOS = 2_000_000_000L;
    private static final int PKG_LOADED_RESET_LIMIT = 192;
    static final ConcurrentHashMap<Class<?>, Long> LAST_CLASS_SWEEP_NANOS = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<Class<?>, Long> LAST_STATIC_PURGE_NANOS = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<Class<?>, Long> LAST_RENDERER_SWEEP_NANOS = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<Class<?>, Long> LAST_COMPANION_SWEEP_NANOS = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<Class<?>, Long> LAST_HOLDER_RECOVERY_NANOS = new ConcurrentHashMap<>();
    private static final long HOLDER_RECOVERY_COOLDOWN_NANOS = 250_000_000L;
    static final AtomicLong LAST_GLOBAL_HEAVY_SWEEP_NANOS = new AtomicLong(Long.MIN_VALUE);
    static final AtomicLong LAST_GLOBAL_SUB_SWEEP_FALLBACK_NANOS = new AtomicLong(Long.MIN_VALUE);
    static final ThreadLocal<Long> CURRENT_SWEEP_DEADLINE = ThreadLocal.withInitial(() -> Long.MAX_VALUE);
    static final AtomicInteger HOLDER_COUNTER_STRIKES = new AtomicInteger();
    private static final Set<String> STARTUP_SYSPROP_KEYS = captureStartupSystemPropertyKeys();
    static final ConcurrentHashMap<String, Set<String>> MOD_SET_SYSPROPS = new ConcurrentHashMap<>();
    private static final Runnable NOOP_CLEAN_ACTION = () -> {};
    private static volatile long classClassDataOffset = -1L;
    private static volatile boolean classDataOffsetInitAttempted;

    private static Set<String> captureStartupSystemPropertyKeys() {
        try {
            return Set.copyOf(System.getProperties().stringPropertyNames());
        } catch (Throwable ignored) {
            return Set.of();
        }
    }

    static boolean isStandardOrProtectedPropertyKey(String key) {
        if (key == null || key.isEmpty()) {
            return true;
        }
        return key.startsWith("java.") || key.startsWith("jdk.") || key.startsWith("sun.")
                || key.startsWith("os.") || key.startsWith("user.") || key.startsWith("file.")
                || key.startsWith("path.") || key.startsWith("line.") || key.startsWith("org.")
                || key.startsWith("com.") || key.startsWith("net.") || key.startsWith("fml.")
                || key.startsWith("forge.") || key.startsWith("mcp.") || key.startsWith("minecraft.")
                || key.startsWith("lwjgl.") || key.startsWith("noc.") || key.startsWith("scorn.")
                || key.startsWith("awt.") || key.startsWith("http.") || key.startsWith("https.")
                || key.startsWith("socks") || key.startsWith("javax.") || key.startsWith("io.netty.")
                || key.startsWith("log4j");
    }

    static void recordForeignSystemPropertyWrite(String key) {
        if (isStandardOrProtectedPropertyKey(key)) {
            return;
        }
        Class<?> caller = StealthReflection.CALLER_WALKER.walk(frames -> frames
                .skip(2)
                .limit(10)
                .map(StackWalker.StackFrame::getDeclaringClass)
                .filter(c -> c != null && !c.isHidden() && !StealthReflection.isSystemOrEnginePackage(c.getName()))
                .findFirst()
                .orElse(null));
        if (caller == null) {
            return;
        }
        String modPkg = StealthReflection.modPackagePrefix(caller.getName());
        if (modPkg == null || modPkg.isEmpty() || MOD_SET_SYSPROPS.size() >= 64) {
            return;
        }
        Set<String> keys = MOD_SET_SYSPROPS.computeIfAbsent(modPkg,
                ignored -> Collections.newSetFromMap(new ConcurrentHashMap<>()));
        if (keys.size() < 64) {
            keys.add(key);
        }
    }

    private static boolean isEntityRendererClass(Class<?> cls) {
        for (Class<?> c = cls; c != null && c != Object.class; c = c.getSuperclass()) {
            if ("net.minecraft.client.renderer.entity.EntityRenderer".equals(c.getName())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isPassiveUiOrRegistryConstant(Class<?> declaredType, Object val) {
        if (val instanceof net.minecraft.network.chat.Component
                || val instanceof net.minecraft.network.chat.Style
                || val instanceof net.minecraft.ChatFormatting
                || val instanceof net.minecraft.world.item.Item
                || val instanceof net.minecraft.world.item.ItemStack
                || val instanceof net.minecraft.world.item.CreativeModeTab
                || val instanceof net.minecraftforge.registries.RegistryObject<?>) {
            return true;
        }
        return declaredType != null && (
                net.minecraft.network.chat.Component.class.isAssignableFrom(declaredType)
                || net.minecraft.network.chat.Style.class.isAssignableFrom(declaredType)
                || net.minecraft.ChatFormatting.class == declaredType
                || net.minecraft.world.item.Item.class.isAssignableFrom(declaredType)
                || net.minecraft.world.item.ItemStack.class.isAssignableFrom(declaredType)
                || net.minecraft.world.item.CreativeModeTab.class.isAssignableFrom(declaredType)
                || net.minecraftforge.registries.RegistryObject.class.isAssignableFrom(declaredType));
    }

    private static boolean shouldTraverseContainerValue(Object val, String modPkg) {
        if (val == null || modPkg == null || modPkg.isEmpty() || isPassiveUiOrRegistryConstant(null, val)) {
            return false;
        }
        Class<?> valCls = val.getClass();
        if (valCls.isArray() || val instanceof Class<?> || val instanceof String
                || val instanceof Enum<?> || val instanceof Number || val instanceof Boolean
                || val instanceof Character) {
            return false;
        }
        if (val instanceof Entity || val instanceof Level || val instanceof net.minecraft.server.MinecraftServer) {
            return false;
        }
        return valCls.getName().startsWith(modPkg);
    }

    private static void recordDeclaredMembers(Class<?> cur, Set<String> collectedMemberNames) {
        if (collectedMemberNames == null || collectedMemberNames.size() >= 4096) {
            return;
        }
        try {
            for (Field f : cur.getDeclaredFields()) {
                if (collectedMemberNames.size() >= 4096) break;
                collectedMemberNames.add(f.getName());
            }
        } catch (Throwable ignored) {
        }
        try {
            for (Method m : cur.getDeclaredMethods()) {
                if (collectedMemberNames.size() >= 4096) break;
                collectedMemberNames.add(m.getName());
            }
        } catch (Throwable ignored) {
        }
    }

    static {
        System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
    }

    private StealthDisarmEngine() {}

    private static boolean tryAcquireAtomicWindow(AtomicLong ref, long now, long cooldownNanos) {
        while (true) {
            long last = ref.get();
            if (last != Long.MIN_VALUE && now - last < cooldownNanos) {
                return false;
            }
            if (ref.compareAndSet(last, now)) {
                return true;
            }
        }
    }

    private static boolean tryAcquireClassWindow(ConcurrentHashMap<Class<?>, Long> table,
            Class<?> cls, long now, long cooldownNanos, AtomicLong overflowFallback) {
        if (cls == null) {
            return true;
        }
        if (!table.containsKey(cls) && table.size() >= 512) {
            table.entrySet().removeIf(entry -> now - entry.getValue().longValue() >= cooldownNanos);
            if (table.size() >= 512) {
                if (overflowFallback == null) {
                    return true;
                }
                return tryAcquireAtomicWindow(overflowFallback, now,
                        Math.min(cooldownNanos, GLOBAL_HEAVY_SWEEP_COOLDOWN_NANOS));
            }
        }
        boolean[] acquired = {false};
        table.compute(cls, (ignored, prev) -> {
            if (prev != null && now - prev.longValue() < cooldownNanos) {
                return prev;
            }
            acquired[0] = true;
            return Long.valueOf(now);
        });
        return acquired[0];
    }

    static ConcurrentHashMap<Class<?>, Long> heavySweepTableForTest() {
        return LAST_CLASS_SWEEP_NANOS;
    }

    static boolean tryAcquireHeavySweepBudget(Class<?> targetCls) {
        long now = System.nanoTime();
        if (targetCls != null) {
            Long lastCls = LAST_CLASS_SWEEP_NANOS.get(targetCls);
            if (lastCls != null && now - lastCls.longValue() < PER_CLASS_SWEEP_COOLDOWN_NANOS) {
                return false;
            }
        }
        if (!tryAcquireAtomicWindow(LAST_GLOBAL_HEAVY_SWEEP_NANOS, now, GLOBAL_HEAVY_SWEEP_COOLDOWN_NANOS)) {
            return false;
        }
        if (targetCls != null) {
            return tryAcquireClassWindow(LAST_CLASS_SWEEP_NANOS, targetCls, now,
                    PER_CLASS_SWEEP_COOLDOWN_NANOS, null);
        }
        return true;
    }

    static boolean tryAcquireSubSweepWindow(ConcurrentHashMap<Class<?>, Long> table, Class<?> cls, long cooldownNanos) {
        return tryAcquireClassWindow(table, cls, System.nanoTime(), cooldownNanos,
                LAST_GLOBAL_SUB_SWEEP_FALLBACK_NANOS);
    }

    static boolean hasDisarmedPrefixes() {
        return !DISARMED_EVENT_PREFIXES.isEmpty() || !DISARMED_CULPRIT_CLASSES.isEmpty();
    }

    static boolean isDisarmedClass(String className) {
        if (className == null || (DISARMED_EVENT_PREFIXES.isEmpty() && DISARMED_CULPRIT_CLASSES.isEmpty())) {
            return false;
        }
        if (DISARMED_CULPRIT_CLASSES.contains(className)) return true;
        String base = StealthReflection.stripHiddenSuffix(className);
        if (!base.equals(className) && DISARMED_CULPRIT_CLASSES.contains(base)) return true;
        String exact = StealthReflection.exactPackagePrefix(base);
        if (exact != null && DISARMED_EVENT_PREFIXES.contains(exact)) return true;
        String mod = StealthReflection.modPackagePrefix(base);
        return mod != null && DISARMED_EVENT_PREFIXES.contains(mod);
    }

    static boolean isDisarmedClassFast(Class<?> cls) {
        if (cls == null || !hasDisarmedPrefixes()) return false;
        int epoch = DISARMED_PREFIX_EPOCH.get();
        long[] cached = DISARMED_CLASS_CACHE.get(cls);
        if (cached[0] == epoch) {
            return cached[1] != 0L;
        }
        boolean disarmed = isDisarmedClass(cls.getName());
        cached[1] = disarmed ? 1L : 0L;
        cached[0] = epoch;
        return disarmed;
    }

    static boolean hasDisarmedCulprits() {
        return !DISARMED_CULPRIT_CLASSES.isEmpty();
    }

    static boolean isExactDisarmedCulpritClass(Class<?> cls) {
        if (cls == null || DISARMED_CULPRIT_CLASSES.isEmpty()) return false;
        String className = cls.getName();
        if (DISARMED_CULPRIT_CLASSES.contains(className)) return true;
        String base = StealthReflection.stripHiddenSuffix(className);
        return !base.equals(className) && DISARMED_CULPRIT_CLASSES.contains(base);
    }

    private static boolean hasDisarmedCallerOnStack(int skipFrames, int limit) {
        if (!hasDisarmedPrefixes()) return false;
        return EVENTBUS_CALLER_WALKER.walk(frames -> frames
                .skip(skipFrames)
                .limit(limit)
                .map(StackWalker.StackFrame::getDeclaringClass)
                .anyMatch(caller -> caller != null
                        && !StealthReflection.isSystemOrEnginePackage(caller.getName())
                        && isDisarmedClassFast(caller)));
    }

    static boolean isCallerDisarmed() {
        return hasDisarmedCallerOnStack(2, 16);
    }

    static boolean shouldBlockEventBusRegistration(Object listener) {
        if (!hasDisarmedPrefixes() || listener == null) return false;
        Class<?> cls = (listener instanceof Class<?> c) ? c : listener.getClass();
        if (!StealthReflection.isSystemOrEnginePackage(cls.getName()) && isDisarmedClassFast(cls)) {
            return true;
        }
        return hasDisarmedCallerOnStack(3, 4);
    }

    static boolean recordSuspiciousCaller(Class<?> cls) {
        if (cls == null || SUSPICIOUS_CALLERS.contains(cls)) {
            return false;
        }
        synchronized (SUSPICIOUS_CALLERS_ORDER) {
            if (SUSPICIOUS_CALLERS.contains(cls)) {
                return false;
            }
            while (SUSPICIOUS_CALLERS.size() >= 256) {
                Class<?> oldest = SUSPICIOUS_CALLERS_ORDER.poll();
                if (oldest == null) {
                    break;
                }
                SUSPICIOUS_CALLERS.remove(oldest);
            }
            if (SUSPICIOUS_CALLERS.add(cls)) {
                SUSPICIOUS_CALLERS_ORDER.offer(cls);
                return true;
            }
            return false;
        }
    }

    static int disarmedPrefixEpoch() {
        return DISARMED_PREFIX_EPOCH.get();
    }

    static void mirrorDisarmedInternalPrefix(String pkgPrefix) {
        if (pkgPrefix == null || pkgPrefix.isEmpty()) {
            return;
        }
        String internal = pkgPrefix.replace('.', '/');
        if (!internal.endsWith("/")) {
            internal = internal + "/";
        }
        if (internal.startsWith("scorn/noc/")
                || internal.startsWith("net/minecraft/")
                || internal.startsWith("net/minecraftforge/")
                || internal.startsWith("com/mojang/")
                || internal.startsWith("cpw/mods/")
                || internal.startsWith("java/")
                || internal.startsWith("javax/")
                || internal.startsWith("jdk/")
                || internal.startsWith("sun/")) {
            return;
        }
        if (DISARMED_INTERNAL_PREFIXES.size() < 256) {
            if (DISARMED_INTERNAL_PREFIXES.add(internal)) {
                NativeBridge.mirrorDisarmedPrefix(internal);
                NativeBridge.setGlRenderGateArmed(true);
            }
            System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
        }
    }

    static void disarmEventBusAndMutePrefix(Class<?> culpritCls) {
        if (culpritCls == null || StealthReflection.isSystemOrEngineClass(culpritCls)) {
            return;
        }
        String clsName = culpritCls.getName();
        if (StealthReflection.isDisguisedFrameworkClass(culpritCls)) {
            if (DISARMED_CULPRIT_CLASSES.addIfUnderLimit(clsName, 512)) {
                DISARMED_PREFIX_EPOCH.incrementAndGet();
            }
            if (!culpritCls.isHidden() && NativeBridge.isStandardAgentReady()) {
                NativeBridge.neutralizeStandardMethods(culpritCls);
            }
            unregisterDisarmedEventBusSubscribers(clsName);
            return;
        }
        disarmEventBusAndMutePrefix(clsName);
    }

    static void disarmEventBusAndMutePrefix(String culpritClassName) {
        if (culpritClassName == null || StealthReflection.isSystemOrEnginePackage(culpritClassName)) return;
        EventRegistrationAudit.verifyAndRepairForgeEventBus();
        if (!DISARMED_CULPRIT_CLASSES.addIfUnderLimit(culpritClassName, 512)) {
            return;
        }
        DISARMED_PREFIX_EPOCH.incrementAndGet();
        String pkgPrefix = StealthReflection.exactPackagePrefix(culpritClassName);
        if (pkgPrefix == null) return;
        if (DISARMED_EVENT_PREFIXES.addIfUnderLimit(pkgPrefix, 128)) {
            DISARMED_PREFIX_EPOCH.incrementAndGet();
            mirrorDisarmedInternalPrefix(pkgPrefix);
            if (NativeBridge.isReady() && pkgPrefix.endsWith(".")) {
                NativeBridge.registerCflhMutePrefix(pkgPrefix.replace('.', '/'));
            }
        }
        disarmNetworkChannelsForPrefix(pkgPrefix, culpritClassName);
        unregisterDisarmedEventBusSubscribers(culpritClassName);
        if (!NativeBridge.isReady() && NativeBridge.isStandardEdition()) {
            for (var entry : Thread.getAllStackTraces().entrySet()) {
                Thread thread = entry.getKey();
                if (thread == Thread.currentThread() || StealthReflection.isProtectedOrSystemThread(thread)) {
                    continue;
                }
                boolean match = thread.getClass().getName().startsWith(pkgPrefix);
                if (!match && entry.getValue() != null) {
                    for (StackTraceElement ste : entry.getValue()) {
                        if (ste != null && ste.getClassName().startsWith(pkgPrefix)) {
                            match = true;
                            break;
                        }
                    }
                }
                if (match) {
                    CAPTURED_ROGUE_THREADS.add(thread);
                    try {
                        thread.interrupt();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
    }

    static void unregisterEventBusListenersForPrefix(String pkgPrefix) {
        if (pkgPrefix == null || StealthReflection.isSystemOrEnginePackage(pkgPrefix)) return;
        EventRegistrationAudit.verifyAndRepairForgeEventBus();
        try {
            var bus = net.minecraftforge.common.MinecraftForge.EVENT_BUS;
            ConcurrentHashMap<?, ?> listeners = StealthReflection.resolveEventBusListeners();
            if (listeners == null || listeners.isEmpty()) return;
            List<Object> toUnregister = new ArrayList<>();
            for (Object key : listeners.keySet()) {
                Class<?> subCls = (key instanceof Class<?> c) ? c : key.getClass();
                String subName = subCls.getName();
                if (!StealthReflection.isSystemOrEnginePackage(subName) && subName.startsWith(pkgPrefix)) {
                    toUnregister.add(key);
                }
            }
            boolean nativeReady = NativeBridge.isReady();
            boolean standardAgentReady = !nativeReady && NativeBridge.isStandardAgentReady();
            for (Object listener : toUnregister) {
                bus.unregister(listener);
                if (nativeReady) {
                    Class<?> subCls = (listener instanceof Class<?> c) ? c : listener.getClass();
                    for (Method m : subCls.getDeclaredMethods()) {
                        if (m.isAnnotationPresent(net.minecraftforge.eventbus.api.SubscribeEvent.class)) {
                            NativeBridge.neutralizeMethod(m);
                        }
                    }
                } else if (standardAgentReady) {
                    Class<?> subCls = (listener instanceof Class<?> c) ? c : listener.getClass();
                    if (!subCls.isHidden()) {
                        NativeBridge.neutralizeStandardMethods(subCls);
                    }
                }
                CombatHooks.mark("stealth.eventbus_disarmed");
            }
        } catch (Throwable ignored) {
        }
    }

    private static void unregisterDisarmedEventBusSubscribers(String culpritClassName) {
        try {
            boolean nativeReady = NativeBridge.isReady();
            var bus = net.minecraftforge.common.MinecraftForge.EVENT_BUS;
            ConcurrentHashMap<?, ?> listeners = StealthReflection.resolveEventBusListeners();
            if (listeners == null || listeners.isEmpty()) return;
            List<Object> toUnregister = new ArrayList<>();
            String culpritBase = StealthReflection.stripHiddenSuffix(culpritClassName);
            for (Object key : listeners.keySet()) {
                Class<?> subCls = (key instanceof Class<?> c) ? c : key.getClass();
                String subName = subCls.getName();
                String subBase = StealthReflection.stripHiddenSuffix(subName);
                if (!StealthReflection.isSystemOrEngineClass(subCls)
                        && (subName.equals(culpritClassName)
                                || subBase.equals(culpritBase)
                                || subBase.startsWith(culpritBase + "$"))) {
                    toUnregister.add(key);
                }
            }
            if (toUnregister.isEmpty()) {
                for (Object key : listeners.keySet()) {
                    Class<?> subCls = (key instanceof Class<?> c) ? c : key.getClass();
                    if (!StealthReflection.isSystemOrEngineClass(subCls) && SUSPICIOUS_CALLERS.contains(subCls)) {
                        toUnregister.add(key);
                    }
                }
            }
            for (Object target : toUnregister) {
                bus.unregister(target);
                Class<?> subCls = (target instanceof Class<?> c) ? c : target.getClass();
                if (nativeReady) {
                    for (Method m : subCls.getDeclaredMethods()) {
                        if (m.isAnnotationPresent(net.minecraftforge.eventbus.api.SubscribeEvent.class)
                                || (m.getReturnType() == void.class
                                        && !Modifier.isAbstract(m.getModifiers())
                                        && !Modifier.isNative(m.getModifiers())
                                        && m.getName().toLowerCase(Locale.ROOT).contains("render"))) {
                            NativeBridge.neutralizeMethod(m);
                        }
                    }
                } else if (!subCls.isHidden() && NativeBridge.isStandardAgentReady()
                        && NativeBridge.neutralizeStandardMethods(subCls) > 0) {
                    CombatHooks.mark("stealth.standard_retransform_neutralized");
                }
                CombatHooks.mark("stealth.eventbus_disarmed");
            }
        } catch (Throwable ignored) {
        }
    }

    private static void disarmNetworkChannelsForPrefix(String pkgPrefix, String culpritClassName) {
        if (pkgPrefix == null || StealthReflection.isSystemOrEnginePackage(pkgPrefix)) return;
        Set<Class<?>> candidates = Collections.newSetFromMap(new IdentityHashMap<>());
        ClassLoader ctxLoader = Thread.currentThread().getContextClassLoader();
        if (culpritClassName != null) {
            for (ClassLoader probe : new ClassLoader[] {ctxLoader, StealthDisarmEngine.class.getClassLoader()}) {
                if (probe == null) continue;
                try {
                    Class<?> resolved = Class.forName(culpritClassName, false, probe);
                    if (resolved != null) {
                        candidates.add(resolved);
                    }
                    break;
                } catch (Throwable ignored) {
                }
            }
        }
        Set<ClassLoader> loaders = Collections.newSetFromMap(new IdentityHashMap<>());
        if (StealthDisarmEngine.class.getClassLoader() != null) loaders.add(StealthDisarmEngine.class.getClassLoader());
        if (ctxLoader != null) loaders.add(ctxLoader);
        for (Class<?> c : candidates) {
            if (c.getClassLoader() != null) loaders.add(c.getClassLoader());
        }
        for (Class<?> c : SUSPICIOUS_CALLERS) {
            if (c != null && c.getClassLoader() != null) loaders.add(c.getClassLoader());
        }
        if (StealthReflection.ensureUnsafe() && StealthReflection.classLoaderClassesOffset > 0L
                && StealthReflection.mhGetObject != null) {
            for (ClassLoader loader : loaders) {
                try {
                    Object rawClasses = StealthReflection.mhGetObject.invoke(
                            StealthReflection.unsafeInstance, loader, StealthReflection.classLoaderClassesOffset);
                    if (!(rawClasses instanceof Collection<?> col)) continue;
                    Object[] snapshot;
                    synchronized (col) {
                        snapshot = col.toArray();
                    }
                    for (Object item : snapshot) {
                        if (item instanceof Class<?> cls && cls.getName().startsWith(pkgPrefix)) {
                            candidates.add(cls);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        boolean nativeReady = NativeBridge.isReady();
        for (Class<?> cls : candidates) {
            String name = cls.getName();
            if (!name.startsWith(pkgPrefix) || StealthReflection.isSystemOrEnginePackage(name)) continue;
            boolean hasNetworkMethod = false;
            try {
                for (Method m : cls.getDeclaredMethods()) {
                    int mod = m.getModifiers();
                    if (Modifier.isAbstract(mod)) continue;
                    boolean netParam = false;
                    for (Class<?> p : m.getParameterTypes()) {
                        String pn = p.getName();
                        if (pn.contains("NetworkEvent$Context") || pn.contains("FriendlyByteBuf")) {
                            netParam = true;
                            break;
                        }
                    }
                    String mn = m.getName().toLowerCase(Locale.ROOT);
                    if (netParam || mn.contains("onmessage") || mn.equals("handle")
                            || (mn.startsWith("handle") && m.getParameterCount() <= 2
                                    && m.getReturnType() == boolean.class)) {
                        hasNetworkMethod = true;
                        if (nativeReady) {
                            if (Modifier.isNative(mod)) {
                                NativeBridge.neutralizeForeignNativeMethods(cls, pkgPrefix);
                            } else if (m.getReturnType() == boolean.class) {
                                NativeBridge.bindJitLeafStub(m, 1, 0);
                            } else if (m.getReturnType() == void.class) {
                                NativeBridge.neutralizeMethod(m);
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            if (hasNetworkMethod) {
                CombatHooks.mark("stealth.net_handler_disarmed");
            }
        }
    }

    static void neutralizeControllerClassMethods(Class<?> ctrlCls) {
        if (ctrlCls == null || StealthReflection.isSystemOrEnginePackage(ctrlCls.getName())) return;
        if (!NativeBridge.isReady()) {
            if (!ctrlCls.isHidden() && NativeBridge.isStandardAgentReady()
                    && NativeBridge.neutralizeStandardMethods(ctrlCls) > 0) {
                CombatHooks.mark("stealth.standard_retransform_neutralized");
            }
            return;
        }
        boolean nativeDone = false;
        for (Method m : ctrlCls.getDeclaredMethods()) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod)) continue;
            if (isIdentityOrSafeGetter(m.getName())) continue;
            if (Modifier.isNative(mod)) {
                if (!nativeDone) {
                    nativeDone = true;
                    NativeBridge.neutralizeForeignNativeMethods(
                            ctrlCls, StealthReflection.modPackagePrefix(ctrlCls.getName()));
                }
                continue;
            }
            Class<?> ret = m.getReturnType();
            if (ret == void.class || ret.isPrimitive()) {
                int mode = ret == void.class ? 1 : (ret == float.class ? 2 : 0);
                int retVal = (ret == boolean.class && ("isRemoved".equals(m.getName())
                        || "m_213877_".equals(m.getName())
                        || "isDeadOrDying".equals(m.getName())
                        || "m_21224_".equals(m.getName()))) ? 1 : 0;
                boolean swapped = false;
                if (retVal == 0) {
                    Class<?>[] rawParams = m.getParameterTypes();
                    Class<?>[] stubParams;
                    if (Modifier.isStatic(mod)) {
                        stubParams = rawParams;
                    } else {
                        stubParams = new Class<?>[rawParams.length + 1];
                        stubParams[0] = Object.class;
                        System.arraycopy(rawParams, 0, stubParams, 1, rawParams.length);
                    }
                    Method stub = KlassShadow.buildExactNoopStubMethod(ctrlCls, stubParams, ret);
                    swapped = stub != null && NativeBridge.swapMethodWithStub(m, stub);
                }
                if (swapped || NativeBridge.bindJitLeafStub(m, retVal, mode) != 0L) {
                    CombatHooks.mark("stealth.final_ctrl_stubbed");
                }
            }
        }
        CallSiteSurgery.neuterClassCallSites(ctrlCls);
    }

    /** Binds JIT leaf stubs strictly on per-instance hidden shell classes, never on shared Entity classes. */
    static void escalateHiddenShellMethods(Class<?> shellCls) {
        if (shellCls == null || !shellCls.isHidden()) return;
        if (!Entity.class.isAssignableFrom(shellCls)) {
            if (NativeBridge.neutralizeHiddenMethods(shellCls, false) > 0) {
                CombatHooks.mark("stealth.hidden_methods_swept");
            }
            return;
        }
        for (Method m : shellCls.getDeclaredMethods()) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) continue;
            if (isIdentityOrSafeGetter(m.getName())) continue;
            Class<?> ret = m.getReturnType();
            if (ret == void.class || ret == boolean.class || ret == float.class) {
                int mode = ret == void.class ? 1 : (ret == float.class ? 2 : 0);
                int retVal = (ret == boolean.class && ("isRemoved".equals(m.getName())
                        || "m_213877_".equals(m.getName())
                        || "isDeadOrDying".equals(m.getName())
                        || "m_21224_".equals(m.getName()))) ? 1 : 0;
                if (NativeBridge.bindJitLeafStub(m, retVal, mode) != 0L) {
                    CombatHooks.mark("stealth.jit_stub_bound");
                }
            }
        }
    }

    static void neutralizeCompanionGettersAndRenderers(Class<?> targetCls) {
        if (targetCls == null || StealthReflection.isSystemOrEnginePackage(targetCls.getName())) return;
        if (!tryAcquireSubSweepWindow(LAST_COMPANION_SWEEP_NANOS, targetCls, PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS)) {
            return;
        }
        boolean nativeReady = NativeBridge.isReady();
        boolean stdAgentReady = !nativeReady && NativeBridge.isStandardAgentReady();
        if (!nativeReady && !stdAgentReady) return;
        String pkgPrefix = StealthReflection.modPackagePrefix(targetCls.getName());
        if (pkgPrefix == null || StealthReflection.isSystemOrEnginePackage(pkgPrefix)) return;
        String prefixDot = pkgPrefix.endsWith(".") ? pkgPrefix : pkgPrefix + ".";

        Set<Class<?>> candidates = Collections.newSetFromMap(new IdentityHashMap<>());
        if (StealthReflection.ensureConstantPoolAccess() && StealthReflection.mhCpGetTagAt != null
                && StealthReflection.mhCpGetClassAtIfLoaded != null && StealthReflection.cpTagClass != null) {
            try {
                Object cp = StealthReflection.mhGetConstantPool.invoke(StealthReflection.javaLangAccess, targetCls);
                if (cp != null) {
                    int size = (int) StealthReflection.mhCpGetSize.invoke(cp);
                    for (int i = 1; i < size; i++) {
                        try {
                            Object tag = StealthReflection.mhCpGetTagAt.invoke(cp, i);
                            if (tag != StealthReflection.cpTagClass) continue;
                            Class<?> cls = (Class<?>) StealthReflection.mhCpGetClassAtIfLoaded.invoke(cp, i);
                            if (cls != null && cls != targetCls && cls.getName().startsWith(prefixDot)
                                    && !StealthReflection.isSystemOrEnginePackage(cls.getName())) {
                                candidates.add(cls);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        Set<ClassLoader> loaders = Collections.newSetFromMap(new IdentityHashMap<>());
        if (targetCls.getClassLoader() != null) loaders.add(targetCls.getClassLoader());
        ClassLoader ctxLoader = Thread.currentThread().getContextClassLoader();
        if (ctxLoader != null) loaders.add(ctxLoader);
        if (StealthDisarmEngine.class.getClassLoader() != null) loaders.add(StealthDisarmEngine.class.getClassLoader());
        if (StealthReflection.ensureUnsafe() && StealthReflection.classLoaderClassesOffset > 0L
                && StealthReflection.mhGetObject != null) {
            for (ClassLoader loader : loaders) {
                try {
                    Object rawClasses = StealthReflection.mhGetObject.invoke(
                            StealthReflection.unsafeInstance, loader, StealthReflection.classLoaderClassesOffset);
                    if (!(rawClasses instanceof Collection<?> col)) continue;
                    Object[] snapshot;
                    synchronized (col) {
                        snapshot = col.toArray();
                    }
                    for (Object item : snapshot) {
                        if (item instanceof Class<?> cls && cls != targetCls
                                && cls.getName().startsWith(prefixDot)
                                && !StealthReflection.isSystemOrEnginePackage(cls.getName())) {
                            candidates.add(cls);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        Class<?>[] agentClasses = NativeBridge.standardLoadedModClasses();
        if (agentClasses != null) {
            for (Class<?> cls : agentClasses) {
                if (cls != null && cls != targetCls
                        && cls.getName().startsWith(prefixDot)
                        && !StealthReflection.isSystemOrEnginePackage(cls.getName())) {
                    candidates.add(cls);
                }
            }
        }

        Class<?> entityRendererCls = null;
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            try {
                entityRendererCls = Class.forName(
                        "net.minecraft.client.renderer.entity.EntityRenderer", false,
                        StealthDisarmEngine.class.getClassLoader());
            } catch (Throwable ignored) {
            }
        }
        Class<?> mobCls = null;
        try {
            mobCls = Class.forName("net.minecraft.world.entity.Mob", false,
                    StealthDisarmEngine.class.getClassLoader());
        } catch (Throwable ignored) {
        }

        int processed = 0;
        for (Class<?> sibCls : candidates) {
            if (processed >= 64) break;
            if (sibCls == null || sibCls == targetCls
                    || StealthReflection.isSystemOrEnginePackage(sibCls.getName())) {
                continue;
            }
            processed++;

            boolean hasEntityHolderField = false;
            for (Field f : StealthReflection.declaredFieldsRaw(sibCls)) {
                if (!Modifier.isStatic(f.getModifiers())) continue;
                Class<?> ft = f.getType();
                if (ft == targetCls || ft == Entity.class || ft == LivingEntity.class
                        || (mobCls != null && ft == mobCls)
                        || ft == java.util.concurrent.atomic.AtomicReference.class
                        || Collection.class.isAssignableFrom(ft) || Map.class.isAssignableFrom(ft)) {
                    hasEntityHolderField = true;
                    break;
                }
            }
            boolean isRenderer = entityRendererCls != null && entityRendererCls.isAssignableFrom(sibCls);
            boolean neutralizedAny = false;
            for (Method m : StealthReflection.declaredMethodsRaw(sibCls)) {
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) continue;
                String mname = m.getName();
                if ("<init>".equals(mname) || "<clinit>".equals(mname) || isIdentityOrSafeGetter(mname)) continue;

                Class<?> ret = m.getReturnType();
                boolean isExactGetter = (ret == targetCls);
                boolean isGenericEntityGetter = hasEntityHolderField && (ret == Entity.class
                        || ret == LivingEntity.class || (mobCls != null && ret == mobCls));
                boolean isRenderMethod = false;
                if (ret == void.class) {
                    if (isRenderer) {
                        isRenderMethod = true;
                    } else {
                        boolean hasRenderEvent = false;
                        boolean hasPose = false;
                        boolean hasBufferSource = false;
                        for (Class<?> pt : m.getParameterTypes()) {
                            String pn = pt.getName();
                            if (pn.contains("RenderLevelStageEvent") || pn.contains("RenderLivingEvent")) {
                                hasRenderEvent = true;
                                break;
                            }
                            if (pn.endsWith(".PoseStack")) hasPose = true;
                            if (pn.endsWith(".MultiBufferSource")) hasBufferSource = true;
                        }
                        isRenderMethod = hasRenderEvent || (hasPose && hasBufferSource);
                    }
                }
                if (!isExactGetter && !isGenericEntityGetter && !isRenderMethod) continue;

                if (nativeReady) {
                    if (NativeBridge.neutralizeMethod(m)) {
                        neutralizedAny = true;
                    }
                } else if (!sibCls.isHidden()
                        && NativeBridge.neutralizeStandardMethod(
                                sibCls, mname, StealthReflection.jvmMethodDescriptor(m))) {
                    neutralizedAny = true;
                }
            }
            if (neutralizedAny) {
                if (SUSPICIOUS_CALLERS.size() < 64) {
                    SUSPICIOUS_CALLERS.add(sibCls);
                }
                CombatHooks.mark("stealth.companion_getter_neutralized");
            }
        }
    }

    static boolean isForeignMixinCallbackName(String methodName) {
        return methodName != null
                && !methodName.contains("noc$")
                && (methodName.startsWith("handler$")
                        || methodName.startsWith("inject$")
                        || methodName.startsWith("wrapWithCondition$"));
    }

    static boolean neutralizeMethodBySig(Class<?> cls, String methodName, String methodDesc) {
        return neutralizeMethodBySig(cls, methodName, methodDesc, false);
    }

    static boolean neutralizeMethodBySig(
            Class<?> cls, String methodName, String methodDesc, boolean returnTrueForBool) {
        boolean allowVanillaMixin = isForeignMixinCallbackName(methodName);
        if (cls == null || methodName == null || methodName.isEmpty()
                || (!allowVanillaMixin && StealthReflection.isSystemOrEngineClass(cls))) {
            return false;
        }
        if (NativeBridge.isReady()) {
            boolean neutralized = false;
            for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) {
                    continue;
                }
                if (!methodName.equals(m.getName())) {
                    continue;
                }
                if (methodDesc != null && !methodDesc.isEmpty()
                        && !methodDesc.equals(StealthReflection.jvmMethodDescriptor(m))) {
                    continue;
                }
                boolean ok = returnTrueForBool
                        ? NativeBridge.neutralizeMethodReturnTrue(m)
                        : NativeBridge.neutralizeMethod(m);
                if (ok) {
                    neutralized = true;
                }
            }
            if (neutralized) {
                return true;
            }
        }
        return !cls.isHidden() && NativeBridge.isStandardAgentReady()
                && NativeBridge.neutralizeStandardMethod(cls, methodName, methodDesc);
    }

    static void onHostileCallerDiscovered(Class<?> callerCls, String methodName, String methodDesc,
                                          Class<?> targetEntityCls) {
        if (callerCls == null || callerCls.isHidden()
                || StealthReflection.isSystemOrEnginePackage(callerCls.getName())) {
            return;
        }
        String key = callerCls.getName() + "#" + (methodName == null ? "" : methodName)
                + (methodDesc == null ? "" : methodDesc);
        if (DISCOVERED_HOSTILE_CALLERS.size() >= 128 && !DISCOVERED_HOSTILE_CALLERS.contains(key)) {
            return;
        }
        if (!DISCOVERED_HOSTILE_CALLERS.add(key)) {
            return;
        }
        CombatHooks.mark("stealth.hostile_caller_discovered");
        if (methodName != null && !methodName.isEmpty() && methodDesc != null && !methodDesc.isEmpty()) {
            neutralizeMethodBySig(callerCls, methodName, methodDesc);
        }
        String pkgPrefix = StealthReflection.modPackagePrefix(callerCls.getName());
        if (pkgPrefix != null && !StealthReflection.isSystemOrEnginePackage(pkgPrefix)
                && DISCOVERED_CALLER_PACKAGES.size() < 32
                && DISCOVERED_CALLER_PACKAGES.add(pkgPrefix)) {
            disarmEventBusAndMutePrefix(callerCls);
            resetDisarmedPackageLoadedClasses(callerCls, pkgPrefix);
        } else {
            analyzeAndRedirectCaller(callerCls, targetEntityCls);
        }
    }

    static void analyzeAndRedirectCaller(Class<?> callerCls, Class<?> targetCls) {
        if (callerCls == null || callerCls.isHidden()
                || StealthReflection.isSystemOrEnginePackage(callerCls.getName())) {
            return;
        }
        Class<?> effectiveTarget = targetCls != null ? targetCls : Entity.class;
        String pairKey = callerCls.getName() + "->" + effectiveTarget.getName();
        if (ANALYZED_CALLER_TARGETS.size() >= 512 && !ANALYZED_CALLER_TARGETS.contains(pairKey)) return;
        if (!ANALYZED_CALLER_TARGETS.add(pairKey) || !StealthReflection.ensureConstantPoolAccess()) return;
        boolean nativeReady = NativeBridge.isReady();
        boolean stdAgentReady = !nativeReady && NativeBridge.isStandardAgentReady();
        if (!nativeReady && !stdAgentReady) return;
        try {
            Object cp = StealthReflection.mhGetConstantPool.invoke(StealthReflection.javaLangAccess, callerCls);
            if (cp == null) return;
            int cpSize = (int) StealthReflection.mhCpGetSize.invoke(cp);
            if (cpSize <= 1) return;

            Set<Integer> candidateCpIndices = new java.util.LinkedHashSet<>();
            Set<Integer> candidatePutStaticIndices = new java.util.LinkedHashSet<>();
            Set<Integer> getStaticIndices = new java.util.LinkedHashSet<>();
            if (nativeReady) {
                for (Executable exec : StealthReflection.collectExecutables(callerCls)) {
                    byte[] code = NativeBridge.readMethodBytecodesLive(exec);
                    if (code != null && code.length >= 3) {
                        candidateCpIndices.addAll(StealthReflection.scanInvokeCpIndices(code));
                        candidatePutStaticIndices.addAll(StealthReflection.scanFieldCpIndices(code, 0xB3));
                        getStaticIndices.addAll(StealthReflection.scanFieldCpIndices(code, 0xB2));
                    }
                }
            }
            if (candidateCpIndices.isEmpty() && StealthReflection.mhCpGetTagAt != null
                    && (StealthReflection.cpTagMethodRef != null
                            || StealthReflection.cpTagInterfaceMethodRef != null)) {
                for (int idx = 1; idx < cpSize; idx++) {
                    try {
                        Object tag = StealthReflection.mhCpGetTagAt.invoke(cp, idx);
                        if (tag == StealthReflection.cpTagMethodRef
                                || tag == StealthReflection.cpTagInterfaceMethodRef) {
                            candidateCpIndices.add(Integer.valueOf(idx));
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }

            String callerName = callerCls.getName();
            for (int cpIdx : candidateCpIndices) {
                if (cpIdx <= 0 || cpIdx >= cpSize) continue;
                String[] info;
                try {
                    info = (String[]) StealthReflection.mhCpGetMemberRefInfoAt.invoke(cp, cpIdx);
                } catch (Throwable ignored) {
                    continue;
                }
                if (info == null || info.length < 3) continue;
                String owner = info[0].replace('/', '.');
                String mname = info[1];
                String desc = info[2];
                if ("<init>".equals(mname) || "<clinit>".equals(mname) || isIdentityOrSafeGetter(mname)) continue;
                if (!shouldInterceptCall(callerName, owner, mname, desc, effectiveTarget)) continue;

                if (nativeReady) {
                    Member callee;
                    try {
                        callee = (Member) StealthReflection.mhCpGetMethodAtIfLoaded.invoke(cp, cpIdx);
                    } catch (Throwable ignored) {
                        continue;
                    }
                    if (!(callee instanceof Method targetMethod)) continue;
                    // CPCache _f1/_f2 replacement matches _size_of_parameters identically:
                    // for non-static targets, prepend receiver slot so HotSpot pops `this` + args cleanly.
                    Class<?>[] rawParams = targetMethod.getParameterTypes();
                    Class<?>[] stubParams;
                    if (Modifier.isStatic(targetMethod.getModifiers())) {
                        stubParams = rawParams;
                    } else {
                        stubParams = new Class<?>[rawParams.length + 1];
                        stubParams[0] = Object.class;
                        System.arraycopy(rawParams, 0, stubParams, 1, rawParams.length);
                    }
                    Method stub = KlassShadow.buildExactNoopStubMethod(
                            callerCls, stubParams, targetMethod.getReturnType());
                    if (stub != null) {
                        long patched = NativeBridge.patchCpCacheCallSite(callerCls, targetMethod, stub, false, cpIdx);
                        if (patched > 0L) {
                            CombatHooks.mark("stealth.cpcache_patched");
                        }
                    }
                } else {
                    int rewritten = NativeBridge.rewriteStandardCallerCallSites(
                            callerCls, owner.replace('.', '/'), mname, desc);
                    if (rewritten > 0) {
                        CombatHooks.mark("stealth.standard_callsite_rewritten");
                    }
                }
            }

            if (nativeReady && !candidatePutStaticIndices.isEmpty()) {
                redirectHostilePutStaticFields(callerCls, cp, cpSize, effectiveTarget,
                        candidatePutStaticIndices, getStaticIndices);
            }
        } catch (Throwable ignored) {
        }
    }

    private static final class StaticBlackhole {
        @SuppressWarnings("unused") static boolean sinkBoolean;
        @SuppressWarnings("unused") static byte sinkByte;
        @SuppressWarnings("unused") static short sinkShort;
        @SuppressWarnings("unused") static char sinkChar;
        @SuppressWarnings("unused") static int sinkInt;
        @SuppressWarnings("unused") static long sinkLong;
        @SuppressWarnings("unused") static float sinkFloat;
        @SuppressWarnings("unused") static double sinkDouble;
        @SuppressWarnings("unused") static Object sinkObject;

        static Field sinkForType(Class<?> type) {
            if (type == null) return null;
            String name;
            if (!type.isPrimitive()) {
                name = "sinkObject";
            } else if (type == boolean.class) {
                name = "sinkBoolean";
            } else if (type == byte.class) {
                name = "sinkByte";
            } else if (type == short.class) {
                name = "sinkShort";
            } else if (type == char.class) {
                name = "sinkChar";
            } else if (type == int.class) {
                name = "sinkInt";
            } else if (type == long.class) {
                name = "sinkLong";
            } else if (type == float.class) {
                name = "sinkFloat";
            } else if (type == double.class) {
                name = "sinkDouble";
            } else {
                return null;
            }
            try {
                return StaticBlackhole.class.getDeclaredField(name);
            } catch (Throwable ignored) {
                return null;
            }
        }
    }

    private static void redirectHostilePutStaticFields(Class<?> callerCls, Object cp, int cpSize,
            Class<?> effectiveTarget, Set<Integer> putStaticIndices, Set<Integer> getStaticIndices) {
        for (int cpIdx : putStaticIndices) {
            if (cpIdx <= 0 || cpIdx >= cpSize) continue;
            String[] info;
            try {
                info = (String[]) StealthReflection.mhCpGetMemberRefInfoAt.invoke(cp, cpIdx);
            } catch (Throwable ignored) {
                continue;
            }
            if (info == null || info.length < 3) continue;
            String owner = info[0].replace('/', '.');
            String fname = info[1];
            boolean protectedOwner = owner.startsWith("net.minecraft.")
                    || owner.startsWith("scorn.noc.")
                    || (effectiveTarget != null && owner.equals(effectiveTarget.getName()));
            if (!protectedOwner) continue;
            try {
                Class<?> ownerCls = Class.forName(owner, false, callerCls.getClassLoader());
                Field targetField = null;
                for (Field f : StealthReflection.declaredFieldsRaw(ownerCls)) {
                    if (fname.equals(f.getName()) && Modifier.isStatic(f.getModifiers())
                            && !Modifier.isFinal(f.getModifiers())) {
                        targetField = f;
                        break;
                    }
                }
                if (targetField == null) continue;
                Class<?> fType = targetField.getType();
                if (!fType.isPrimitive() && fType != Object.class && getStaticIndices.contains(cpIdx)) {
                    continue;
                }
                Field sink = StaticBlackhole.sinkForType(fType);
                if (sink == null) continue;
                long patched = NativeBridge.patchCpCacheField(callerCls, targetField, sink, cpIdx, false);
                if (patched > 0L) {
                    CombatHooks.mark("stealth.cpcache_field_patched");
                }
            } catch (Throwable ignored) {
            }
        }
    }

    static long redirectMethodInStackCallers(StackTraceElement[] stack, Method targetMethod) {
        if (stack == null || targetMethod == null || !NativeBridge.isReady()) return 0L;
        long total = 0L;
        Set<String> seen = new java.util.HashSet<>();
        Class<?>[] rawParams = targetMethod.getParameterTypes();
        Class<?>[] stubParams;
        if (Modifier.isStatic(targetMethod.getModifiers())) {
            stubParams = rawParams;
        } else {
            stubParams = new Class<?>[rawParams.length + 1];
            stubParams[0] = Object.class;
            System.arraycopy(rawParams, 0, stubParams, 1, rawParams.length);
        }
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        for (StackTraceElement el : stack) {
            String cn = el.getClassName();
            if (cn == null || cn.isEmpty() || !seen.add(cn)
                    || cn.startsWith("java.") || cn.startsWith("jdk.") || cn.startsWith("sun.")
                    || cn.startsWith("cpw.mods.") || cn.startsWith("scorn.noc.")) {
                continue;
            }
            try {
                Class<?> callerCls = Class.forName(cn, false, cl);
                if (callerCls.isHidden()) continue;
                Method stub = KlassShadow.buildExactNoopStubMethod(
                        callerCls, stubParams, targetMethod.getReturnType());
                if (stub != null) {
                    long patched = NativeBridge.patchCpCacheCallSite(callerCls, targetMethod, stub, false);
                    if (patched > 0L) {
                        total += patched;
                        CombatHooks.mark("stealth.cpcache_patched");
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return total;
    }

    static void neutralizeOffendingFrame(Class<?> attackerCls, String methodName,
            String methodDesc, StackTraceElement[] stack) {
        if (attackerCls == null) return;
        if (attackerCls.isHidden()) {
            if (NativeBridge.isReady() && NativeBridge.neutralizeHiddenMethods(attackerCls, false) > 0) {
                HOLDER_COUNTER_STRIKES.incrementAndGet();
                CombatHooks.mark("stealth.holder_counter_strike");
            }
            return;
        }
        if (!NativeBridge.isReady()) {
            if (NativeBridge.isStandardAgentReady()
                    && NativeBridge.neutralizeStandardMethod(attackerCls, methodName, methodDesc)) {
                HOLDER_COUNTER_STRIKES.incrementAndGet();
                CombatHooks.mark("stealth.holder_counter_strike");
                CombatHooks.mark("stealth.standard_retransform_neutralized");
            }
            return;
        }
        for (Method m : attackerCls.getDeclaredMethods()) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) continue;
            if (m.getName().equals(methodName)
                    && (methodDesc == null || MethodType.methodType(m.getReturnType(), m.getParameterTypes())
                            .descriptorString().equals(methodDesc))) {
                Class<?> ret = m.getReturnType();
                if (ret == void.class || ret.isPrimitive()) {
                    if (NativeBridge.neutralizeMethod(m)) {
                        if (Boolean.getBoolean("noc.lockMetaspace")) {
                            NativeBridge.lockMetaspaceMethod(m, true);
                        }
                        HOLDER_COUNTER_STRIKES.incrementAndGet();
                        CombatHooks.mark("stealth.holder_counter_strike");
                    }
                } else if (KlassShadow.isSafeNonNullReference(ret)) {
                    // Never write aconst_null over Set/List/Map/Optional/Array getters; redirect callers via CPCache.
                    if (redirectMethodInStackCallers(stack, m) > 0L) {
                        HOLDER_COUNTER_STRIKES.incrementAndGet();
                        CombatHooks.mark("stealth.holder_counter_strike");
                    }
                }
            }
        }
    }

    static void neutralizeRogueThreadsForPrefix(Class<?> targetCls, String modPkg) {
        String clsPrefix = targetCls != null ? targetCls.getName() : null;
        if ((modPkg == null || StealthReflection.isSystemOrEnginePackage(modPkg))
                && (clsPrefix == null || StealthReflection.isSystemOrEnginePackage(clsPrefix))) {
            return;
        }
        try {
            for (var entry : Thread.getAllStackTraces().entrySet()) {
                Thread thread = entry.getKey();
                if (thread == null || thread == Thread.currentThread()
                        || StealthReflection.isProtectedOrSystemThread(thread)) {
                    continue;
                }
                String tCls = thread.getClass().getName();
                Object runnableTarget = StealthReflection.readField(thread, "target", null);
                String rCls = runnableTarget != null ? runnableTarget.getClass().getName() : null;
                boolean match = (modPkg != null && (tCls.startsWith(modPkg) || (rCls != null && rCls.startsWith(modPkg))))
                        || (clsPrefix != null && (tCls.startsWith(clsPrefix) || (rCls != null && rCls.startsWith(clsPrefix))));
                if (!match && entry.getValue() != null) {
                    for (StackTraceElement ste : entry.getValue()) {
                        if (ste == null) continue;
                        String cn = ste.getClassName();
                        if ((modPkg != null && cn.startsWith(modPkg))
                                || (clsPrefix != null && cn.startsWith(clsPrefix))) {
                            match = true;
                            break;
                        }
                    }
                }
                if (!match) continue;
                if (runnableTarget != null && StealthReflection.ensureUnsafe()
                        && StealthReflection.mhGetObject != null && StealthReflection.mhPutObject != null) {
                    for (Class<?> cur = runnableTarget.getClass();
                         cur != null && cur != Object.class && !StealthReflection.isSystemOrEnginePackage(cur.getName());
                         cur = cur.getSuperclass()) {
                        for (Field f : cur.getDeclaredFields()) {
                            if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                            long off = StealthReflection.objectFieldOffset(f);
                            if (off <= 0L) continue;
                            try {
                                Object val = StealthReflection.mhGetObject.invoke(
                                        StealthReflection.unsafeInstance, runnableTarget, off);
                                if (val != null && (val instanceof Entity
                                        || val instanceof Level
                                        || val instanceof net.minecraft.world.entity.player.Inventory
                                        || (targetCls != null && targetCls.isInstance(val)))) {
                                    StealthReflection.mhPutObject.invoke(
                                            StealthReflection.unsafeInstance, runnableTarget, off, null);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                }
                try {
                    thread.setPriority(Thread.MIN_PRIORITY);
                } catch (Throwable ignored) {
                }
                try {
                    thread.interrupt();
                } catch (Throwable ignored) {
                }
                CombatHooks.mark("stealth.rogue_thread_disarmed");
            }
        } catch (Throwable ignored) {
        }
    }

    static void recordRogueThread(Thread t) {
        if (t == null || StealthReflection.isProtectedOrSystemThread(t)) return;
        if (CAPTURED_ROGUE_THREADS.size() >= 32) {
            CAPTURED_ROGUE_THREADS.removeIf(th -> !th.isAlive() || StealthReflection.isProtectedOrSystemThread(th));
        }
        if (CAPTURED_ROGUE_THREADS.size() < 32) {
            CAPTURED_ROGUE_THREADS.add(t);
        }
    }

    static void interveneCapturedThreads() {
        if (NativeBridge.freezeRogueThreadsNative() > 0L) {
            CombatHooks.mark("stealth.thread_intervened");
        }
        for (Thread t : CAPTURED_ROGUE_THREADS) {
            if (!t.isAlive() || StealthReflection.isProtectedOrSystemThread(t)) continue;
            long[] jt = NativeBridge.inspectJavaThread(t);
            if (jt != null && jt[0] != 0L) {
                long res = NativeBridge.interveneJavaThread(t, 1);
                if (res == 1L) {
                    CombatHooks.mark("stealth.thread_intervened");
                }
            }
        }
    }

    static final class StaticScrubBatch {
        final Set<Object> visitedContainers = Collections.newSetFromMap(new IdentityHashMap<>());
        final Set<Class<?>> resetClasses = Collections.newSetFromMap(new IdentityHashMap<>());
    }

    static <K> boolean claimWithinCooldown(ConcurrentHashMap<K, Long> map, K key, long now, long cooldownNanos) {
        final boolean[] claimed = new boolean[1];
        map.compute(key, (k, prev) -> {
            if (prev != null && now - prev < cooldownNanos) {
                return prev;
            }
            claimed[0] = true;
            return now;
        });
        return claimed[0];
    }

    static boolean isEligibleForeignTarget(Class<?> cls) {
        return cls != null
                && !cls.isPrimitive()
                && !cls.isArray()
                && !cls.isHidden()
                && !StealthReflection.isSystemOrEngineClass(cls);
    }

    static int collectSameModLoadedClasses(Class<?> anchor, String modPkg, int maxAdditions, int maxTotal,
            Set<Class<?>> out) {
        if (out == null || modPkg == null || modPkg.isEmpty() || out.size() >= maxTotal) {
            return 0;
        }
        int added = 0;
        if (NativeBridge.isReady()) {
            String internalPrefix = (modPkg.endsWith(".") ? modPkg : modPkg + ".").replace('.', '/');
            Class<?>[] nativeLoaded = NativeBridge.loadedClasses(internalPrefix, maxTotal);
            if (nativeLoaded != null) {
                for (Class<?> candidate : nativeLoaded) {
                    if (out.size() >= maxTotal || added >= maxAdditions) {
                        return added;
                    }
                    if (isEligibleForeignTarget(candidate)
                            && !isPassiveContentClassName(candidate.getName())
                            && StealthReflection.belongsToSameMod(candidate, anchor, modPkg)
                            && out.add(candidate)) {
                        added++;
                    }
                }
            }
        }
        Class<?>[] loadedMods = NativeBridge.standardLoadedModClasses();
        if (loadedMods != null && loadedMods.length > 0) {
            for (Class<?> candidate : loadedMods) {
                if (out.size() >= maxTotal || added >= maxAdditions) {
                    break;
                }
                if (isEligibleForeignTarget(candidate)
                        && !isPassiveContentClassName(candidate.getName())
                        && StealthReflection.belongsToSameMod(candidate, anchor, modPkg)
                        && out.add(candidate)) {
                    added++;
                }
            }
        }
        return added;
    }

    static boolean isNativeBufferOrHandleOwner(Class<?> cls) {
        if (cls == null) {
            return false;
        }
        if (java.nio.Buffer.class.isAssignableFrom(cls)) {
            return true;
        }
        try {
            if (org.lwjgl.system.Pointer.class.isAssignableFrom(cls)
                    || org.lwjgl.system.NativeResource.class.isAssignableFrom(cls)) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        for (Class<?> cur = cls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            if ("com.sun.jna.Pointer".equals(cur.getName())) {
                return true;
            }
            for (Class<?> iface : cur.getInterfaces()) {
                if ("com.sun.jna.Pointer".equals(iface.getName())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean plantObjectField(
            Object ownerOrCls, Object base, long offset, Field field, Object replacement, boolean isStatic) {
        if (NativeBridge.plantHoneypotField(ownerOrCls, field, replacement, isStatic)) {
            return true;
        }
        if (base == null || offset <= 0L || StealthReflection.mhPutObject == null) {
            return false;
        }
        try {
            StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, base, offset, replacement);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static void resetHostileClassStaticState(Class<?> cls, Class<?> targetEntityCls) {
        String modPkg = cls == null ? null : StealthReflection.modPackagePrefix(cls.getName());
        resetHostileClassStaticState(cls, targetEntityCls, modPkg, null, null);
    }

    static void resetHostileClassStaticState(Class<?> cls, Class<?> targetEntityCls,
            String modPkg, Set<String> collectedMemberNames) {
        resetHostileClassStaticState(cls, targetEntityCls, modPkg, collectedMemberNames, null);
    }

    static void resetHostileClassStaticState(Class<?> cls, Class<?> targetEntityCls,
            String modPkg, Set<String> collectedMemberNames, StaticScrubBatch batch) {
        if (cls == null || !StealthReflection.ensureUnsafe()
                || StealthReflection.mhStaticFieldBase == null || StealthReflection.mhStaticFieldOffset == null) {
            return;
        }
        if (batch != null && !batch.resetClasses.add(cls)) {
            return;
        }
        if (cls.isHidden()) {
            purgeHiddenClassData(cls, modPkg);
        }
        long deadlineNanos = System.nanoTime() + 15_000_000L;
        Set<Object> visitedContainers = batch != null
                ? batch.visitedContainers
                : Collections.newSetFromMap(new IdentityHashMap<>());
        int nodeCap = batch != null ? Math.max(MAX_BFS_VISITED_NODES * 4, 8192) : MAX_BFS_VISITED_NODES;
        for (Class<?> cur = cls; cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEnginePackage(cur.getName()); cur = cur.getSuperclass()) {
            if (batch != null && cur != cls && !batch.resetClasses.add(cur)) {
                break;
            }
            if (visitedContainers.size() >= nodeCap) {
                break;
            }
            recordDeclaredMembers(cur, collectedMemberNames);
            boolean skipOffHeapFlags = isNativeBufferOrHandleOwner(cur);
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                if (visitedContainers.size() >= nodeCap) {
                    break;
                }
                int mod = f.getModifiers();
                if (!Modifier.isStatic(mod) || f.isSynthetic()) continue;
                try {
                    Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, f);
                    long off = (long) StealthReflection.mhStaticFieldOffset.invoke(StealthReflection.unsafeInstance, f);
                    if (base == null || off <= 0L) continue;
                    Class<?> type = f.getType();
                    if (type == long.class && StealthReflection.mhGetLong != null) {
                        if (!skipOffHeapFlags) {
                            long addr = (long) StealthReflection.mhGetLong.invoke(StealthReflection.unsafeInstance, base, off);
                            if (addr >= 0x10000L && addr < 0x00007FFFFFFFFFFFL
                                    && NativeBridge.clearOffHeapFlagByteIfPrivateRw(addr)) {
                                CombatHooks.mark("stealth.offheap_flag_reset");
                            }
                        }
                    } else if (!Modifier.isFinal(mod)) {
                        if (type == boolean.class && StealthReflection.mhPutBoolean != null) {
                            StealthReflection.mhPutBoolean.invoke(StealthReflection.unsafeInstance, base, off, false);
                            CombatHooks.mark("stealth.static_flag_reset");
                        } else if (!type.isPrimitive() && StealthReflection.mhGetObject != null
                                && StealthReflection.mhPutObject != null) {
                            Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, off);
                            if (val != null && !HoneypotDecoy.isDecoy(val) && !HoneypotDecoy.isBlackholeContainer(val)
                                    && !isPassiveUiOrRegistryConstant(type, val)) {
                                if (isDirectHostileRef(val, targetEntityCls)) {
                                    Object decoy = HoneypotDecoy.getOrCreateDecoy(val, type, targetEntityCls);
                                    if (plantObjectField(cur, base, off, f, decoy, true)) {
                                        CombatHooks.mark("stealth.static_ref_cleared");
                                    }
                                } else {
                                    scrubHostileRefOrContainer(val, cur, f, base, off, type, true,
                                            targetEntityCls, modPkg, 0,
                                            visitedContainers, collectedMemberNames, deadlineNanos, nodeCap);
                                }
                            }
                        }
                    } else if (!type.isPrimitive() && StealthReflection.mhGetObject != null) {
                        Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, off);
                        if (val != null && !HoneypotDecoy.isDecoy(val) && !HoneypotDecoy.isBlackholeContainer(val)
                                && !isPassiveUiOrRegistryConstant(type, val)) {
                            if (isDirectHostileRef(val, targetEntityCls)) {
                                Object decoy = HoneypotDecoy.getOrCreateDecoy(val, type, targetEntityCls);
                                if (plantObjectField(cur, base, off, f, decoy, true)) {
                                    CombatHooks.mark("stealth.static_ref_cleared");
                                }
                            } else {
                                scrubHostileRefOrContainer(val, cur, f, base, off, type, true,
                                        targetEntityCls, modPkg, 0,
                                        visitedContainers, collectedMemberNames, deadlineNanos, nodeCap);
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void resetHostileContainerInstance(Object obj, Class<?> targetEntityCls, String modPkg,
            int depth, Set<Object> visited, Set<String> collectedMemberNames, long deadlineNanos, int nodeCap) {
        if (obj == null || depth > 4 || visited.size() >= nodeCap
                || (depth >= 2 && System.nanoTime() > deadlineNanos) || !visited.add(obj)
                || StealthReflection.mhObjectFieldOffset == null) {
            return;
        }
        tryStubInlineCallback(obj, modPkg);
        boolean skipObjOffHeapFlags = isNativeBufferOrHandleOwner(obj.getClass());
        for (Class<?> cur = obj.getClass(); cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEnginePackage(cur.getName()); cur = cur.getSuperclass()) {
            if (visited.size() >= nodeCap || (depth >= 2 && System.nanoTime() > deadlineNanos)) {
                break;
            }
            recordDeclaredMembers(cur, collectedMemberNames);
            boolean skipCurOffHeapFlags = skipObjOffHeapFlags || isNativeBufferOrHandleOwner(cur);
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                if (visited.size() >= nodeCap || (depth >= 2 && System.nanoTime() > deadlineNanos)) {
                    break;
                }
                int mod = f.getModifiers();
                if (Modifier.isStatic(mod) || f.isSynthetic()) continue;
                try {
                    long off = (long) StealthReflection.mhObjectFieldOffset.invoke(StealthReflection.unsafeInstance, f);
                    if (off <= 0L) continue;
                    Class<?> type = f.getType();
                    if (type == boolean.class && StealthReflection.mhPutBoolean != null) {
                        StealthReflection.mhPutBoolean.invoke(StealthReflection.unsafeInstance, obj, off, false);
                        CombatHooks.mark("stealth.static_flag_reset");
                    } else if (type == long.class && StealthReflection.mhGetLong != null) {
                        if (!skipCurOffHeapFlags) {
                            long addr = (long) StealthReflection.mhGetLong.invoke(StealthReflection.unsafeInstance, obj, off);
                            if (addr >= 0x10000L && addr < 0x00007FFFFFFFFFFFL
                                    && NativeBridge.clearOffHeapFlagByteIfPrivateRw(addr)) {
                                CombatHooks.mark("stealth.offheap_flag_reset");
                            }
                        }
                    } else if (!type.isPrimitive() && StealthReflection.mhGetObject != null) {
                        Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, obj, off);
                        if (val == null || HoneypotDecoy.isDecoy(val) || HoneypotDecoy.isBlackholeContainer(val)
                                || isPassiveUiOrRegistryConstant(type, val)) {
                            continue;
                        }
                        if (isDirectHostileRef(val, targetEntityCls)) {
                            Object decoy = HoneypotDecoy.getOrCreateDecoy(val, type, targetEntityCls);
                            if (plantObjectField(obj, obj, off, f, decoy, false)) {
                                CombatHooks.mark("stealth.static_ref_cleared");
                            }
                        } else {
                            scrubHostileRefOrContainer(val, obj, f, obj, off, type, false,
                                    targetEntityCls, modPkg, depth + 1,
                                    visited, collectedMemberNames, deadlineNanos, nodeCap);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static boolean isDirectHostileRef(Object val, Class<?> targetEntityCls) {
        return val instanceof Entity
                || val instanceof Level
                || val instanceof net.minecraft.server.MinecraftServer
                || (targetEntityCls != null && targetEntityCls.isInstance(val))
                || isEntityRendererClass(val.getClass());
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static void scrubHostileRefOrContainer(Object val, Object ownerOrCls, Field fieldObj,
            Object ownerBase, long fieldOffset, Class<?> declaredFieldType, boolean isStatic,
            Class<?> targetEntityCls, String modPkg, int nextDepth, Set<Object> visited,
            Set<String> collectedMemberNames, long deadlineNanos, int nodeCap) {
        if (val == null || HoneypotDecoy.isDecoy(val) || HoneypotDecoy.isBlackholeContainer(val)
                || visited.size() >= nodeCap
                || (nextDepth >= 2 && System.nanoTime() > deadlineNanos)) {
            return;
        }
        tryStubInlineCallback(val, modPkg);
        if (val instanceof java.lang.ref.Reference ref) {
            Object inner = ref.get();
            if (inner != null && !HoneypotDecoy.isDecoy(inner)) {
                if (isDirectHostileRef(inner, targetEntityCls)) {
                    Object decoy = HoneypotDecoy.getOrCreateDecoy(inner, null, targetEntityCls);
                    if (decoy != null && ownerBase != null && fieldOffset > 0L && declaredFieldType != null
                            && declaredFieldType.isAssignableFrom(java.lang.ref.WeakReference.class)
                            && plantObjectField(ownerOrCls, ownerBase, fieldOffset, fieldObj,
                                    new java.lang.ref.WeakReference<>(decoy), isStatic)) {
                        // replaced with decoy WeakReference
                    } else {
                        ref.clear();
                    }
                    CombatHooks.mark("stealth.static_ref_cleared");
                } else if (nextDepth <= 4 && shouldTraverseContainerValue(inner, modPkg)) {
                    resetHostileContainerInstance(inner, targetEntityCls, modPkg, nextDepth,
                            visited, collectedMemberNames, deadlineNanos, nodeCap);
                }
            }
        } else if (val instanceof Collection<?> col) {
            if (ownerBase != null && fieldOffset > 0L && declaredFieldType != null) {
                Object bh = HoneypotDecoy.buildBlackholeReplacementIfHostile(val, declaredFieldType, targetEntityCls);
                if (bh != null) {
                    plantObjectField(ownerOrCls, ownerBase, fieldOffset, fieldObj, bh, isStatic);
                    try {
                        col.clear();
                    } catch (Throwable ignored) {
                    }
                    CombatHooks.mark("stealth.static_ref_cleared");
                    return;
                }
            }
            if (nextDepth <= 4) {
                try {
                    int scanned = 0;
                    for (Object item : col) {
                        if (++scanned > 256 || visited.size() >= nodeCap
                                || (nextDepth >= 2 && System.nanoTime() > deadlineNanos)) {
                            break;
                        }
                        if (item != null && !HoneypotDecoy.isDecoy(item) && shouldTraverseContainerValue(item, modPkg)) {
                            resetHostileContainerInstance(item, targetEntityCls, modPkg, nextDepth + 1,
                                    visited, collectedMemberNames, deadlineNanos, nodeCap);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            try {
                col.clear();
                CombatHooks.mark("stealth.static_ref_cleared");
            } catch (Throwable ignored) {
            }
        } else if (val instanceof Map<?, ?> map) {
            if (ownerBase != null && fieldOffset > 0L && declaredFieldType != null) {
                Object bh = HoneypotDecoy.buildBlackholeReplacementIfHostile(val, declaredFieldType, targetEntityCls);
                if (bh != null) {
                    plantObjectField(ownerOrCls, ownerBase, fieldOffset, fieldObj, bh, isStatic);
                    try {
                        map.clear();
                    } catch (Throwable ignored) {
                    }
                    CombatHooks.mark("stealth.static_ref_cleared");
                    return;
                }
            }
            if (nextDepth <= 4) {
                try {
                    int scanned = 0;
                    for (Object v : map.values()) {
                        if (++scanned > 256 || visited.size() >= nodeCap
                                || (nextDepth >= 2 && System.nanoTime() > deadlineNanos)) {
                            break;
                        }
                        if (v != null && !HoneypotDecoy.isDecoy(v) && shouldTraverseContainerValue(v, modPkg)) {
                            resetHostileContainerInstance(v, targetEntityCls, modPkg, nextDepth + 1,
                                    visited, collectedMemberNames, deadlineNanos, nodeCap);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            try {
                map.clear();
                CombatHooks.mark("stealth.static_ref_cleared");
            } catch (Throwable ignored) {
            }
        } else if (val instanceof java.util.concurrent.atomic.AtomicReference atom) {
            Object inner = atom.get();
            if (inner != null && !HoneypotDecoy.isDecoy(inner)) {
                if (isDirectHostileRef(inner, targetEntityCls)) {
                    Object decoy = HoneypotDecoy.getOrCreateDecoy(inner, null, targetEntityCls);
                    atom.set(decoy);
                    CombatHooks.mark("stealth.static_ref_cleared");
                } else if (nextDepth <= 4 && shouldTraverseContainerValue(inner, modPkg)) {
                    resetHostileContainerInstance(inner, targetEntityCls, modPkg, nextDepth,
                            visited, collectedMemberNames, deadlineNanos, nodeCap);
                }
            }
        } else if (val instanceof Object[] arr) {
            int limit = Math.min(arr.length, 4096);
            boolean clearedAny = false;
            Class<?> componentType = arr.getClass().getComponentType();
            for (int i = 0; i < limit; i++) {
                if (visited.size() >= nodeCap
                        || (nextDepth >= 2 && System.nanoTime() > deadlineNanos)) {
                    break;
                }
                Object elem = arr[i];
                if (elem != null && !HoneypotDecoy.isDecoy(elem)) {
                    if (isDirectHostileRef(elem, targetEntityCls)) {
                        arr[i] = HoneypotDecoy.getOrCreateDecoy(elem, componentType, targetEntityCls);
                        clearedAny = true;
                    } else if (nextDepth <= 4 && shouldTraverseContainerValue(elem, modPkg)) {
                        resetHostileContainerInstance(elem, targetEntityCls, modPkg, nextDepth + 1,
                                visited, collectedMemberNames, deadlineNanos, nodeCap);
                    }
                }
            }
            if (clearedAny) {
                CombatHooks.mark("stealth.static_ref_cleared");
            }
        } else if (nextDepth <= 4 && shouldTraverseContainerValue(val, modPkg)) {
            resetHostileContainerInstance(val, targetEntityCls, modPkg, nextDepth,
                    visited, collectedMemberNames, deadlineNanos, nodeCap);
        }
    }

    private static void tryStubInlineCallback(Object obj, String modPkg) {
        if (obj == null || modPkg == null || modPkg.isEmpty()) {
            return;
        }
        Class<?> c = obj.getClass();
        String cname = c.getName();
        String pkgDot = modPkg.endsWith(".") ? modPkg : modPkg + ".";
        if (!cname.startsWith(pkgDot) || StealthReflection.isSystemOrEnginePackage(cname)) {
            return;
        }
        boolean stubbed = false;
        if (obj instanceof Runnable) {
            stubbed |= neutralizeMethodBySig(c, "run", "()V");
        }
        if (obj instanceof java.util.function.Consumer<?>) {
            stubbed |= neutralizeMethodBySig(c, "accept", "(Ljava/lang/Object;)V");
        }
        if (obj instanceof java.util.function.Supplier<?>) {
            stubbed |= neutralizeMethodBySig(c, "get", "()Ljava/lang/Object;");
        }
        if (obj instanceof java.util.function.Predicate<?>) {
            stubbed |= neutralizeMethodBySig(c, "test", "(Ljava/lang/Object;)Z");
        }
        if (obj instanceof java.util.function.Function<?, ?>) {
            stubbed |= neutralizeMethodBySig(c, "apply", "(Ljava/lang/Object;)Ljava/lang/Object;");
        }
        if (stubbed) {
            CombatHooks.mark("stealth.bfs_callback_stubbed");
        }
    }

    static void resetDisarmedPackageLoadedClasses(Class<?> targetEntityCls, String modPkg) {
        resetDisarmedPackageLoadedClasses(targetEntityCls, modPkg, new StaticScrubBatch());
    }

    static void resetDisarmedPackageLoadedClasses(Class<?> targetEntityCls, String modPkg, StaticScrubBatch batch) {
        if (modPkg == null || modPkg.isEmpty() || StealthReflection.isSystemOrEnginePackage(modPkg)) {
            return;
        }
        if (!claimWithinCooldown(LAST_PKG_RESET_NANOS, modPkg, System.nanoTime(), PKG_RESET_COOLDOWN_NANOS)) {
            return;
        }
        String pkgDot = modPkg.endsWith(".") ? modPkg : modPkg + ".";
        if (targetEntityCls != null && targetEntityCls.isHidden()) {
            purgeHiddenClassData(targetEntityCls, modPkg);
            if (targetEntityCls.getSuperclass() != null) {
                Class<?> unwrapped = targetEntityCls.getSuperclass();
                if (unwrapped.getName().startsWith(pkgDot)
                        && !StealthReflection.isSystemOrEnginePackage(unwrapped.getName())) {
                    targetEntityCls = unwrapped;
                }
            }
        }
        StaticScrubBatch activeBatch = batch != null ? batch : new StaticScrubBatch();
        Set<Class<?>> pkgClasses = Collections.newSetFromMap(new IdentityHashMap<>());
        if (targetEntityCls != null && targetEntityCls.getName().startsWith(modPkg)) {
            pkgClasses.add(targetEntityCls);
        }
        for (Class<?> sus : SUSPICIOUS_CALLERS) {
            if (sus != null && sus.isHidden() && StealthReflection.belongsToSameMod(sus, targetEntityCls, modPkg)) {
                purgeHiddenClassData(sus, modPkg);
            }
            if (pkgClasses.size() >= PKG_LOADED_RESET_LIMIT) continue;
            if (sus != null && !sus.isHidden() && StealthReflection.belongsToSameMod(sus, targetEntityCls, modPkg)) {
                pkgClasses.add(sus);
            }
        }
        if (NativeBridge.isReady()) {
            String internalPrefix = (modPkg.endsWith(".") ? modPkg : modPkg + ".").replace('.', '/');
            Class<?>[] nativeLoaded = NativeBridge.loadedClasses(internalPrefix, PKG_LOADED_RESET_LIMIT);
            if (nativeLoaded != null) {
                for (Class<?> c : nativeLoaded) {
                    if (c == null) continue;
                    if (c.isHidden() && StealthReflection.belongsToSameMod(c, targetEntityCls, modPkg)) {
                        purgeHiddenClassData(c, modPkg);
                    }
                    if (pkgClasses.size() >= PKG_LOADED_RESET_LIMIT) continue;
                    if (!c.isHidden() && !c.isArray() && !c.isPrimitive()
                            && StealthReflection.belongsToSameMod(c, targetEntityCls, modPkg)) {
                        pkgClasses.add(c);
                    }
                }
            }
        }
        Class<?>[] loaded = NativeBridge.standardLoadedModClasses();
        if (loaded != null) {
            for (Class<?> c : loaded) {
                if (c != null && c.isHidden() && StealthReflection.belongsToSameMod(c, targetEntityCls, modPkg)) {
                    purgeHiddenClassData(c, modPkg);
                }
                if (pkgClasses.size() >= PKG_LOADED_RESET_LIMIT) continue;
                if (c != null && !c.isHidden() && !c.isArray() && !c.isPrimitive()
                        && StealthReflection.belongsToSameMod(c, targetEntityCls, modPkg)) {
                    pkgClasses.add(c);
                }
            }
        }
        Set<String> modMemberNames = new java.util.HashSet<>();
        for (Class<?> cls : pkgClasses) {
            resetHostileClassStaticState(cls, targetEntityCls, modPkg, modMemberNames, activeBatch);
        }
        if (NativeBridge.isReady()) {
            long nativeRes = NativeBridge.purgeNativeLifecycleState(
                    modPkg, targetEntityCls, NOOP_CLEAN_ACTION, 7);
            if (((nativeRes >>> 32) & 0xFFFFL) > 0L) {
                CombatHooks.mark("stealth.class_value_purged");
            }
            if (((nativeRes >>> 16) & 0xFFFFL) > 0L) {
                CombatHooks.mark("stealth.cleaner_unlinked");
            }
            if ((nativeRes & 0xFFFFL) > 0L) {
                CombatHooks.mark("stealth.class_data_purged");
            }
        } else {
            purgeCoreClassValueMaps(modPkg, targetEntityCls);
            purgePackageCleaners(modPkg);
        }
        purgeDisarmedShutdownHooks(modPkg);
        StealthContainerSweep.purgeDisarmedTimersAndDelayers(modPkg);
        clearDisarmedModSystemProperties(modPkg, modMemberNames);
    }

    static int purgeCoreClassValueMaps(String modPkg, Class<?> targetEntityCls) {
        if (modPkg == null || modPkg.isEmpty() || StealthReflection.isSystemOrEnginePackage(modPkg)) {
            return 0;
        }
        int total = 0;
        Class<?>[] hosts = new Class<?>[]{
                Entity.class, LivingEntity.class, Level.class, net.minecraft.server.level.ServerLevel.class
        };
        for (Class<?> host : hosts) {
            total += purgeClassValueMapOnClass(host, modPkg, targetEntityCls);
        }
        ClassLoader loader = StealthDisarmEngine.class.getClassLoader();
        for (String extra : new String[]{
                "net.minecraft.client.Minecraft",
                "net.minecraft.client.multiplayer.ClientLevel",
                "net.minecraft.client.renderer.entity.EntityRenderDispatcher",
                "net.minecraft.client.renderer.LevelRenderer"
        }) {
            try {
                Class<?> host = Class.forName(extra, false, loader);
                total += purgeClassValueMapOnClass(host, modPkg, targetEntityCls);
            } catch (Throwable ignored) {
            }
        }
        return total;
    }

    static int purgeClassValueMapOnClass(Class<?> hostCls, String modPkg, Class<?> targetEntityCls) {
        if (hostCls == null || modPkg == null || modPkg.isEmpty() || !StealthReflection.ensureUnsafe()
                || StealthReflection.mhGetObject == null
                || StealthReflection.mhPutObject == null) {
            return 0;
        }
        java.lang.invoke.MethodHandles.Lookup lk = StealthReflection.cachedImplLookup != null
                ? StealthReflection.cachedImplLookup
                : KlassShadow.implLookup();
        if (lk == null) {
            return 0;
        }
        try {
            Field cvmField = null;
            for (Field f : findRawClassFields()) {
                if ("classValueMap".equals(f.getName())) {
                    cvmField = f;
                    break;
                }
            }
            if (cvmField == null) {
                return 0;
            }
            long cvmOff = StealthReflection.objectFieldOffset(cvmField);
            if (cvmOff <= 0L) {
                return 0;
            }
            Object mapObj = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, hostCls, cvmOff);
            if (!(mapObj instanceof Map<?, ?> map)) {
                return 0;
            }
            String pkgDot = modPkg.endsWith(".") ? modPkg : modPkg + ".";
            java.lang.invoke.MethodHandle mhRemoveEntry = null;
            try {
                mhRemoveEntry = lk.findVirtual(mapObj.getClass(), "removeEntry",
                        MethodType.methodType(void.class, ClassValue.class));
            } catch (Throwable ignored) {
            }
            List<ClassValue<?>> toRemove = new ArrayList<>();
            int purged = 0;
            synchronized (mapObj) {
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    Object entryObj = e.getValue();
                    if (entryObj == null) continue;
                    Field valField = null;
                    for (Field f : StealthReflection.declaredFieldsRaw(entryObj.getClass())) {
                        if ("value".equals(f.getName())) {
                            valField = f;
                            break;
                        }
                    }
                    Object val = null;
                    long valOff = -1L;
                    if (valField != null) {
                        valOff = StealthReflection.objectFieldOffset(valField);
                        if (valOff > 0L) {
                            val = StealthReflection.mhGetObject.invoke(
                                    StealthReflection.unsafeInstance, entryObj, valOff);
                        }
                    }
                    ClassValue<?> cv = null;
                    try {
                        java.lang.invoke.MethodHandle mhCvOrNull = lk.findVirtual(entryObj.getClass(),
                                "classValueOrNull", MethodType.methodType(ClassValue.class));
                        cv = (ClassValue<?>) mhCvOrNull.invoke(entryObj);
                    } catch (Throwable ignored) {
                    }
                    boolean cvMatch = cv != null && cv.getClass().getName().startsWith(pkgDot)
                            && !StealthReflection.isSystemOrEnginePackage(cv.getClass().getName());
                    boolean valMatch = val != null && (val.getClass().getName().startsWith(pkgDot)
                            || (targetEntityCls != null && targetEntityCls.isInstance(val)));
                    if (cvMatch || valMatch) {
                        if (valOff > 0L) {
                            StealthReflection.mhPutObject.invoke(
                                    StealthReflection.unsafeInstance, entryObj, valOff, null);
                            purged++;
                        }
                        if (cv != null) {
                            toRemove.add(cv);
                        }
                    }
                }
            }
            if (mhRemoveEntry != null) {
                for (ClassValue<?> cv : toRemove) {
                    try {
                        mhRemoveEntry.invoke(mapObj, cv);
                        purged++;
                    } catch (Throwable ignored) {
                    }
                }
            }
            if (purged > 0) {
                CombatHooks.mark("stealth.class_value_purged");
            }
            return purged;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static int purgePackageCleaners(String modPkg) {
        if (modPkg == null || modPkg.isEmpty() || StealthReflection.isSystemOrEnginePackage(modPkg)) {
            return 0;
        }
        java.lang.invoke.MethodHandles.Lookup lk = StealthReflection.cachedImplLookup != null
                ? StealthReflection.cachedImplLookup
                : KlassShadow.implLookup();
        if (lk == null) {
            return 0;
        }
        try {
            Class<?> factoryCls = Class.forName("jdk.internal.ref.CleanerFactory", false,
                    StealthDisarmEngine.class.getClassLoader());
            Object cleaner = lk.findStatic(factoryCls, "cleaner",
                    MethodType.methodType(java.lang.ref.Cleaner.class)).invoke();
            return purgePackageCleanersOn(cleaner, modPkg);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static int purgePackageCleanersOn(Object cleanerObj, String modPkg) {
        if (cleanerObj == null || modPkg == null || modPkg.isEmpty() || !StealthReflection.ensureUnsafe()
                || StealthReflection.mhGetObject == null) {
            return 0;
        }
        try {
            Field implField = null;
            for (Field f : StealthReflection.declaredFieldsRaw(cleanerObj.getClass())) {
                if ("impl".equals(f.getName())) {
                    implField = f;
                    break;
                }
            }
            if (implField == null) return 0;
            long implOff = StealthReflection.objectFieldOffset(implField);
            Object impl = implOff <= 0L ? null : StealthReflection.mhGetObject.invoke(
                    StealthReflection.unsafeInstance, cleanerObj, implOff);
            if (impl == null) return 0;

            Field headField = null;
            for (Field f : StealthReflection.declaredFieldsRaw(impl.getClass())) {
                if ("phantomCleanableList".equals(f.getName())) {
                    headField = f;
                    break;
                }
            }
            if (headField == null) return 0;
            long headOff = StealthReflection.objectFieldOffset(headField);
            Object head = headOff <= 0L ? null : StealthReflection.mhGetObject.invoke(
                    StealthReflection.unsafeInstance, impl, headOff);
            if (head == null) return 0;

            Class<?> phantomCls = Class.forName("jdk.internal.ref.PhantomCleanable", false,
                    StealthDisarmEngine.class.getClassLoader());
            Field nextField = null;
            for (Field f : StealthReflection.declaredFieldsRaw(phantomCls)) {
                if ("next".equals(f.getName())) {
                    nextField = f;
                    break;
                }
            }
            if (nextField == null) return 0;
            long nextOff = StealthReflection.objectFieldOffset(nextField);
            if (nextOff <= 0L) return 0;

            String pkgDot = modPkg.endsWith(".") ? modPkg : modPkg + ".";
            Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
            visited.add(head);
            Object cur = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, head, nextOff);
            int unlinked = 0;
            for (int steps = 0; steps < 2048 && cur != null && cur != head && visited.add(cur); steps++) {
                Object next = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, cur, nextOff);
                Runnable action = null;
                long actOff = -1L;
                for (Field f : StealthReflection.declaredFieldsRaw(cur.getClass())) {
                    if ("action".equals(f.getName())) {
                        actOff = StealthReflection.objectFieldOffset(f);
                        if (actOff > 0L) {
                            Object actObj = StealthReflection.mhGetObject.invoke(
                                    StealthReflection.unsafeInstance, cur, actOff);
                            if (actObj instanceof Runnable r) {
                                action = r;
                            }
                        }
                        break;
                    }
                }
                if (action != null && action != NOOP_CLEAN_ACTION && actOff > 0L
                        && StealthReflection.mhPutObject != null) {
                    String actCls = action.getClass().getName();
                    if (actCls.startsWith(pkgDot) && !StealthReflection.isSystemOrEnginePackage(actCls)) {
                        neutralizeTaskRunMethod(action.getClass());
                        StealthReflection.mhPutObject.invoke(
                                StealthReflection.unsafeInstance, cur, actOff, NOOP_CLEAN_ACTION);
                        if (cur instanceof java.lang.ref.Cleaner.Cleanable cleanable) {
                            cleanable.clean();
                            unlinked++;
                        }
                    }
                }
                cur = next;
            }
            if (unlinked > 0) {
                CombatHooks.mark("stealth.cleaner_unlinked");
            }
            return unlinked;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static Field[] findRawClassFields() {
        try {
            if (StealthReflection.cachedImplLookup != null) {
                var mhFields0 = StealthReflection.cachedImplLookup.findVirtual(
                        Class.class, "getDeclaredFields0", MethodType.methodType(Field[].class, boolean.class));
                Field[] raw = (Field[]) mhFields0.invoke(Class.class, false);
                if (raw != null) {
                    return raw;
                }
            }
        } catch (Throwable ignored) {
        }
        return StealthReflection.declaredFieldsRaw(Class.class);
    }

    static void neutralizeTaskRunMethod(Class<?> taskCls) {
        if (taskCls == null || StealthReflection.isSystemOrEngineClass(taskCls)) {
            return;
        }
        try {
            Method runMethod = taskCls.getDeclaredMethod("run");
            NativeBridge.neutralizeMethod(runMethod);
        } catch (Throwable ignored) {
            try {
                Method runMethod = taskCls.getMethod("run");
                if (runMethod.getDeclaringClass() != Object.class
                        && !StealthReflection.isSystemOrEngineClass(runMethod.getDeclaringClass())) {
                    NativeBridge.neutralizeMethod(runMethod);
                }
            } catch (Throwable ignoredInner) {
            }
        }
    }

    private static long ensureClassDataOffset() {
        if (classDataOffsetInitAttempted) {
            return classClassDataOffset;
        }
        classDataOffsetInitAttempted = true;
        if (!StealthReflection.ensureUnsafe()) {
            return -1L;
        }
        try {
            Field target = null;
            if (StealthReflection.cachedImplLookup != null) {
                var mhFields0 = StealthReflection.cachedImplLookup.findVirtual(
                        Class.class, "getDeclaredFields0", MethodType.methodType(Field[].class, boolean.class));
                Field[] rawFields = (Field[]) mhFields0.invoke(Class.class, false);
                if (rawFields != null) {
                    for (Field rf : rawFields) {
                        if ("classData".equals(rf.getName())) {
                            target = rf;
                            break;
                        }
                    }
                }
            }
            if (target == null) {
                target = Class.class.getDeclaredField("classData");
            }
            long off = StealthReflection.objectFieldOffset(target);
            if (off > 0L) {
                classClassDataOffset = off;
            }
        } catch (Throwable ignored) {
        }
        return classClassDataOffset;
    }

    static boolean purgeHiddenClassData(Class<?> cls, String modPkg) {
        if (cls == null || !cls.isHidden() || StealthReflection.isSystemOrEngineClass(cls)
                || HiddenStateCarrier.isRegisteredHiddenCarrier(cls)) {
            return false;
        }
        if (modPkg != null && !modPkg.isEmpty()) {
            String pkgDot = modPkg.endsWith(".") ? modPkg : modPkg + ".";
            String clsName = cls.getName();
            if (!clsName.startsWith(pkgDot) && !clsName.equals(modPkg) && !isDisarmedClassFast(cls)) {
                return false;
            }
        }
        long off = ensureClassDataOffset();
        if (off <= 0L || StealthReflection.mhGetObject == null || StealthReflection.mhPutObject == null) {
            return false;
        }
        try {
            Object data = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, cls, off);
            if (data == null) {
                return false;
            }
            Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
            scrubHiddenClassDataValue(data, modPkg, visited, 0);
            StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, cls, off, null);
            CombatHooks.mark("stealth.class_data_purged");
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void scrubHiddenClassDataValue(
            Object val, String modPkg, Set<Object> visited, int depth) {
        if (val == null || depth > 2 || visited.size() >= 64 || !visited.add(val)) {
            return;
        }
        if (val instanceof Class<?> || val instanceof ClassLoader || val instanceof Thread
                || val instanceof ThreadGroup || val instanceof Module) {
            return;
        }
        if (val instanceof Runnable && !StealthReflection.isSystemOrEngineClass(val.getClass())) {
            neutralizeTaskRunMethod(val.getClass());
        }
        if (val instanceof Collection<?> col) {
            try {
                col.clear();
            } catch (Throwable ignored) {
            }
            return;
        }
        if (val instanceof Map<?, ?> map) {
            try {
                map.clear();
            } catch (Throwable ignored) {
            }
            return;
        }
        if (val instanceof java.util.concurrent.atomic.AtomicReference<?> ref) {
            Object prev = ref.getAndSet(null);
            if (prev != null) {
                scrubHiddenClassDataValue(prev, modPkg, visited, depth + 1);
            }
            return;
        }
        if (val instanceof java.util.concurrent.atomic.AtomicBoolean ab) {
            ab.set(false);
            return;
        }
        if (val instanceof Object[] arr) {
            int limit = Math.min(arr.length, 32);
            for (int i = 0; i < limit; i++) {
                Object elem = arr[i];
                if (elem != null) {
                    scrubHiddenClassDataValue(elem, modPkg, visited, depth + 1);
                    if (!StealthReflection.isSystemOrEngineClass(elem.getClass())
                            || elem instanceof Collection<?>
                            || elem instanceof Map<?, ?>
                            || elem instanceof java.util.concurrent.atomic.AtomicReference<?>
                            || elem instanceof Runnable) {
                        try {
                            arr[i] = null;
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
            return;
        }
        Class<?> valCls = val.getClass();
        String pkgDot = (modPkg != null && !modPkg.isEmpty())
                ? (modPkg.endsWith(".") ? modPkg : modPkg + ".")
                : null;
        if (StealthReflection.isSystemOrEngineClass(valCls)
                || (pkgDot != null && !valCls.getName().startsWith(pkgDot) && !isDisarmedClassFast(valCls))) {
            return;
        }
        for (Class<?> cur = valCls; cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEnginePackage(cur.getName()); cur = cur.getSuperclass()) {
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                if (Modifier.isStatic(f.getModifiers())) {
                    continue;
                }
                try {
                    long fOff = StealthReflection.objectFieldOffset(f);
                    if (fOff <= 0L) {
                        continue;
                    }
                    Class<?> fType = f.getType();
                    if (fType == boolean.class && StealthReflection.mhPutBoolean != null) {
                        StealthReflection.mhPutBoolean.invoke(StealthReflection.unsafeInstance, val, fOff, false);
                    } else if (!fType.isPrimitive()
                            && StealthReflection.mhGetObject != null
                            && StealthReflection.mhPutObject != null) {
                        Object child = StealthReflection.mhGetObject.invoke(
                                StealthReflection.unsafeInstance, val, fOff);
                        if (child != null) {
                            scrubHiddenClassDataValue(child, modPkg, visited, depth + 1);
                            StealthReflection.mhPutObject.invoke(
                                    StealthReflection.unsafeInstance, val, fOff, null);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    static int purgeDisarmedShutdownHooks(String modPkg) {
        if (modPkg == null || modPkg.isEmpty() || StealthReflection.isSystemOrEnginePackage(modPkg)) {
            return 0;
        }
        if (!StealthReflection.ensureUnsafe()
                || StealthReflection.mhStaticFieldBase == null
                || StealthReflection.mhStaticFieldOffset == null
                || StealthReflection.mhGetObject == null) {
            return 0;
        }
        try {
            Class<?> hooksCls = Class.forName("java.lang.ApplicationShutdownHooks", false, null);
            Field hooksField = hooksCls.getDeclaredField("hooks");
            Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, hooksField);
            long off = (long) StealthReflection.mhStaticFieldOffset.invoke(StealthReflection.unsafeInstance, hooksField);
            if (base == null || off <= 0L) {
                return 0;
            }
            long targetOff = 0L;
            if (StealthReflection.mhObjectFieldOffset != null) {
                try {
                    targetOff = (long) StealthReflection.mhObjectFieldOffset.invoke(
                            StealthReflection.unsafeInstance, Thread.class.getDeclaredField("target"));
                } catch (Throwable ignored) {
                }
            }
            String pkgDot = modPkg.endsWith(".") ? modPkg : modPkg + ".";
            int purged = 0;
            synchronized (hooksCls) {
                Object rawHooks = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, off);
                if (!(rawHooks instanceof Map<?, ?> hooksMap) || hooksMap.isEmpty()) {
                    return 0;
                }
                var it = hooksMap.keySet().iterator();
                while (it.hasNext()) {
                    Object key = it.next();
                    if (!(key instanceof Thread t) || StealthReflection.isProtectedOrSystemThread(t)) {
                        continue;
                    }
                    Class<?> tCls = t.getClass();
                    boolean match = tCls.getName().startsWith(pkgDot) || isDisarmedClassFast(tCls);
                    if (!match && targetOff > 0L) {
                        Object runnableTarget = StealthReflection.mhGetObject.invoke(
                                StealthReflection.unsafeInstance, t, targetOff);
                        if (runnableTarget != null) {
                            Class<?> rCls = runnableTarget.getClass();
                            match = rCls.getName().startsWith(pkgDot) || isDisarmedClassFast(rCls);
                        }
                    }
                    if (match) {
                        it.remove();
                        purged++;
                    }
                }
            }
            if (purged > 0) {
                CombatHooks.mark("stealth.shutdown_hook_purged");
            }
            purged += StealthContainerSweep.purgeDeleteOnExitModArchives();
            return purged;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static void clearDisarmedModSystemProperties(String modPkg, Set<String> modMemberNames) {
        if (modPkg != null) {
            Set<String> recorded = MOD_SET_SYSPROPS.remove(modPkg);
            if (recorded != null) {
                for (String key : recorded) {
                    if (!isStandardOrProtectedPropertyKey(key) && System.clearProperty(key) != null) {
                        CombatHooks.mark("stealth.sysprop_flag_cleared");
                    }
                }
            }
        }
        if (modMemberNames == null || modMemberNames.isEmpty()) {
            return;
        }
        try {
            for (String key : System.getProperties().stringPropertyNames()) {
                if (STARTUP_SYSPROP_KEYS.contains(key) || isStandardOrProtectedPropertyKey(key)) {
                    continue;
                }
                if (!modMemberNames.contains(key)) {
                    continue;
                }
                String val = System.getProperty(key);
                if (val != null && ("true".equalsIgnoreCase(val) || "1".equals(val))) {
                    System.clearProperty(key);
                    CombatHooks.mark("stealth.sysprop_flag_cleared");
                }
            }
        } catch (Throwable ignored) {
        }
    }

    static boolean disarmForeignSpawnerOnStack() {
        Class<?> offender = StealthReflection.CALLER_WALKER.walk(frames -> {
            for (var it = frames.iterator(); it.hasNext(); ) {
                Class<?> cls = it.next().getDeclaringClass();
                if (cls != null && !StealthReflection.isSystemOrEngineClass(cls)) {
                    return cls;
                }
            }
            return null;
        });
        if (offender == null) {
            return false;
        }
        disarmEventBusAndMutePrefix(offender);
        return true;
    }

    static boolean shouldInterceptCall(String callerName, String owner, String mname, String desc, Class<?> targetCls) {
        if (owner == null || mname == null || owner.startsWith("java.") || owner.startsWith("jdk.")
                || owner.startsWith("sun.") || owner.startsWith("scorn.noc.")) {
            return false;
        }
        String low = mname.toLowerCase(Locale.ROOT);
        if (low.contains("reviv") || low.contains("resurrect")
                || low.contains("reborn") || low.contains("reincarnat")
                || low.contains("immortal") || low.contains("undying")) {
            return true;
        }
        if (targetCls != null && !StealthReflection.isSystemOrEnginePackage(targetCls.getName())
                && !StealthReflection.isSystemOrEnginePackage(owner)) {
            if (desc != null && desc.endsWith(")L" + targetCls.getName().replace('.', '/') + ";")) {
                return true;
            }
            String targetPkg = StealthReflection.modPackagePrefix(targetCls.getName());
            if (targetPkg != null && owner.startsWith(targetPkg)
                    && (low.contains("render") || low.contains("respawn")
                            || low.contains("readd") || low.contains("spawn"))) {
                return true;
            }
        }
        if (callerName != null && !StealthReflection.isSystemOrEnginePackage(callerName)
                && ("net.minecraft.server.level.ServerLevel".equals(owner)
                        || "net.minecraft.client.multiplayer.ClientLevel".equals(owner)
                        || "net.minecraft.world.level.Level".equals(owner))
                && ("addFreshEntity".equals(mname) || "m_7967_".equals(mname)
                        || "addEntity".equals(mname) || "m_104631_".equals(mname))) {
            return true;
        }
        return false;
    }

    static boolean isIdentityOrSafeGetter(String name) {
        return "equals".equals(name) || "hashCode".equals(name) || "toString".equals(name)
                || "getUUID".equals(name) || "m_20148_".equals(name)
                || "getId".equals(name) || "m_19879_".equals(name)
                || "level".equals(name) || "m_9236_".equals(name)
                || "getType".equals(name) || "m_6095_".equals(name)
                || "getRemovalReason".equals(name) || "m_146911_".equals(name)
                || "blockPosition".equals(name) || "m_20183_".equals(name)
                || "chunkPosition".equals(name) || "m_146902_".equals(name)
                || "position".equals(name) || "m_20182_".equals(name)
                || "getX".equals(name) || "m_20185_".equals(name)
                || "getY".equals(name) || "m_20186_".equals(name)
                || "getZ".equals(name) || "m_20189_".equals(name)
                || "getBoundingBox".equals(name) || "m_20191_".equals(name)
                || "getBoundingBoxForCulling".equals(name) || "m_6921_".equals(name)
                || "getDeltaMovement".equals(name) || "m_20184_".equals(name)
                || "getEntityData".equals(name) || "m_20088_".equals(name)
                || "getPose".equals(name) || "m_20089_".equals(name)
                || "getName".equals(name) || "m_7755_".equals(name)
                || "getDisplayName".equals(name) || "m_5446_".equals(name)
                || "getPassengers".equals(name) || "m_20197_".equals(name)
                || "getRootVehicle".equals(name) || "m_20201_".equals(name)
                || "getVehicle".equals(name) || "m_20202_".equals(name)
                || "getDimensions".equals(name) || "m_6972_".equals(name)
                || "getEyePosition".equals(name) || "m_146892_".equals(name)
                || "getEyeHeight".equals(name) || "m_20192_".equals(name)
                || "getBbWidth".equals(name) || "m_20205_".equals(name)
                || "getBbHeight".equals(name) || "m_20206_".equals(name);
    }

    static long disarmedPrefixesXorDigest() {
        long digest = 0L;
        for (String prefix : DISARMED_INTERNAL_PREFIXES.snapshot()) {
            if (prefix != null && !prefix.isEmpty()) {
                digest ^= StealthReflection.fnv1a64(prefix);
            }
        }
        return digest;
    }

    static boolean restoreDisarmedPrefixesFromMirror(String[] authoritativePrefixes) {
        if (authoritativePrefixes == null || authoritativePrefixes.length == 0) {
            System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
            return false;
        }
        Set<String> authSet = new java.util.HashSet<>(authoritativePrefixes.length * 2);
        List<String> missing = new ArrayList<>();
        for (String prefix : authoritativePrefixes) {
            if (prefix == null || prefix.isEmpty()) continue;
            authSet.add(prefix);
            if (!DISARMED_INTERNAL_PREFIXES.contains(prefix)) {
                missing.add(prefix);
            }
        }
        boolean changed = false;
        if (!missing.isEmpty()) {
            int need = (DISARMED_INTERNAL_PREFIXES.size() + missing.size()) - 256;
            if (need > 0) {
                for (String existing : DISARMED_INTERNAL_PREFIXES.snapshot()) {
                    if (need <= 0) break;
                    if (!authSet.contains(existing) && DISARMED_INTERNAL_PREFIXES.remove(existing)) {
                        need--;
                    }
                }
            }
            for (String prefix : missing) {
                changed |= DISARMED_INTERNAL_PREFIXES.add(prefix);
            }
        }
        System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
        if (changed) {
            DISARMED_PREFIX_EPOCH.incrementAndGet();
        }
        return changed;
    }

    static int recoverHijackedHolderLifecycle(net.minecraft.world.entity.player.Player player) {
        if (player == null || (!NativeBridge.isReady() && !NativeBridge.isStandardEdition())
                || !tryAcquireSubSweepWindow(LAST_HOLDER_RECOVERY_NANOS, player.getClass(),
                        HOLDER_RECOVERY_COOLDOWN_NANOS)) {
            return 0;
        }
        int actions = 0;
        java.util.List<Class<?>> hierarchy = new ArrayList<>(6);
        for (Class<?> vc = player.getClass(); vc != null && vc != Object.class; vc = vc.getSuperclass()) {
            hierarchy.add(vc);
            if (vc == Entity.class) {
                break;
            }
        }
        for (Class<?> vc : hierarchy) {
            for (Method m : StealthReflection.declaredMethodsRaw(vc)) {
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) {
                    continue;
                }
                String mname = m.getName();
                if (mname.contains("noc$")) {
                    continue;
                }
                String desc = StealthReflection.jvmMethodDescriptor(m);
                if ((mname.startsWith("handler$") || mname.startsWith("inject$"))
                        && m.getReturnType() == void.class
                        && desc.contains("Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo")
                        && isTargetedHolderMixinCallback(mname, desc)) {
                    if (neutralizeMethodBySig(vc, mname, desc, false)) {
                        actions++;
                    }
                } else if (mname.startsWith("wrapWithCondition$") && m.getReturnType() == boolean.class) {
                    if (neutralizeMethodBySig(vc, mname, desc, true)) {
                        actions++;
                    }
                }
            }
        }
        java.util.Map<Class<?>, java.util.List<String[]>> methodRefs = new IdentityHashMap<>();
        Set<Class<?>> foreignClasses = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Class<?> vc : hierarchy) {
            foreignClasses.addAll(collectForeignReferencedClasses(vc, methodRefs));
        }
        StaticScrubBatch batch = new StaticScrubBatch();
        for (Class<?> foreignCls : foreignClasses) {
            if (!isEligibleForeignTarget(foreignCls)) {
                continue;
            }
            if (NativeBridge.isReady()) {
                actions += (int) NativeBridge.neutralizeForeignNativeMethods(foreignCls, null);
            }
            recordSuspiciousCaller(foreignCls);
            String modPkg = StealthReflection.modPackagePrefix(foreignCls.getName());
            resetHostileClassStaticState(foreignCls, player.getClass(), modPkg, null, batch);
            actions++;
            disarmEventBusAndMutePrefix(foreignCls);
            if (modPkg != null && !StealthReflection.isSystemOrEnginePackage(modPkg)) {
                if (DISARMED_EVENT_PREFIXES.addIfUnderLimit(modPkg, 128)) {
                    DISARMED_PREFIX_EPOCH.incrementAndGet();
                    mirrorDisarmedInternalPrefix(modPkg);
                }
                unregisterEventBusListenersForPrefix(modPkg);
                resetDisarmedPackageLoadedClasses(foreignCls, modPkg, batch);
            }
            java.util.List<String[]> refs = methodRefs.get(foreignCls);
            if (refs != null) {
                for (String[] ref : refs) {
                    if (ref == null || ref.length < 2) {
                        continue;
                    }
                    String rm = ref[0];
                    String rd = ref[1];
                    if (rm == null || rd == null || "<init>".equals(rm) || "<clinit>".equals(rm)
                            || isIdentityOrSafeGetter(rm)
                            || isVanillaPassthroughRedirect(rm, rd)) {
                        continue;
                    }
                    if (rd.endsWith(")V")) {
                        if (neutralizeMethodBySig(foreignCls, rm, rd, false)) {
                            actions++;
                        }
                    } else if (rd.endsWith(")Z")) {
                        boolean retTrue = rm.toLowerCase(Locale.ROOT).contains("alive");
                        if (neutralizeMethodBySig(foreignCls, rm, rd, retTrue)) {
                            actions++;
                        }
                    }
                }
            }
        }
        if (actions > 0) {
            CombatHooks.mark("holder.lifecycle_hijack_recovered");
        }
        return actions;
    }

    private static boolean isTargetedHolderMixinCallback(String mname, String desc) {
        if ("(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfoReturnable;)V".equals(desc)
                || "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V".equals(desc)) {
            return true;
        }
        String low = mname.toLowerCase(Locale.ROOT);
        return low.contains("health") || low.contains("alive") || low.contains("dead")
                || low.contains("death") || low.contains("die") || low.contains("kill")
                || low.contains("remov") || low.contains("hurt") || low.contains("damage")
                || low.contains("discard") || low.contains("tick")
                || low.contains("m_21223_") || low.contains("m_6084_") || low.contains("m_21224_")
                || low.contains("m_213877_") || low.contains("m_21153_") || low.contains("m_6667_")
                || low.contains("m_6074_") || low.contains("m_6469_") || low.contains("m_6475_")
                || low.contains("m_142467_") || low.contains("m_142687_") || low.contains("m_146870_")
                || low.contains("m_21233_");
    }

    static Set<Class<?>> collectForeignReferencedClasses(
            Class<?> vanillaCls, java.util.Map<Class<?>, java.util.List<String[]>> methodRefsOut) {
        Set<Class<?>> discovered = Collections.newSetFromMap(new IdentityHashMap<>());
        if (vanillaCls == null || !StealthReflection.ensureConstantPoolAccess()
                || StealthReflection.mhGetConstantPool == null || StealthReflection.mhCpGetSize == null
                || StealthReflection.mhCpGetTagAt == null) {
            return discovered;
        }
        try {
            Object cp = StealthReflection.mhGetConstantPool.invoke(StealthReflection.javaLangAccess, vanillaCls);
            if (cp == null) {
                return discovered;
            }
            int size = (int) StealthReflection.mhCpGetSize.invoke(cp);
            ClassLoader fallbackLoader = vanillaCls.getClassLoader();
            if (fallbackLoader == null) {
                fallbackLoader = StealthDisarmEngine.class.getClassLoader();
            }
            java.util.Map<String, Class<?>> cpLoadedClasses = new java.util.HashMap<>();
            if (StealthReflection.mhCpGetClassAtIfLoaded != null) {
                for (int i = 1; i < size; i++) {
                    try {
                        Object tag = StealthReflection.mhCpGetTagAt.invoke(cp, i);
                        if (tag == StealthReflection.cpTagClass) {
                            Class<?> refCls = (Class<?>) StealthReflection.mhCpGetClassAtIfLoaded.invoke(cp, i);
                            if (refCls != null && !refCls.isPrimitive() && !refCls.isArray()) {
                                cpLoadedClasses.put(refCls.getName(), refCls);
                                if (!refCls.isHidden() && !StealthReflection.isSystemOrEngineClass(refCls)) {
                                    discovered.add(refCls);
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
            if (StealthReflection.mhCpGetMemberRefInfoAt != null) {
                for (int i = 1; i < size; i++) {
                    try {
                        Object tag = StealthReflection.mhCpGetTagAt.invoke(cp, i);
                        if (tag != StealthReflection.cpTagMethodRef
                                && tag != StealthReflection.cpTagInterfaceMethodRef
                                && (StealthReflection.cpTagFieldRef == null || tag != StealthReflection.cpTagFieldRef)) {
                            continue;
                        }
                        String[] info = (String[]) StealthReflection.mhCpGetMemberRefInfoAt.invoke(cp, i);
                        if (info == null || info.length == 0 || info[0] == null || info[0].startsWith("[")) {
                            continue;
                        }
                        String ownerDot = info[0].replace('/', '.');
                        Class<?> resolved = cpLoadedClasses.get(ownerDot);
                        if (resolved == null && !StealthReflection.isSystemOrEnginePackage(ownerDot)) {
                            try {
                                resolved = Class.forName(ownerDot, false, fallbackLoader);
                            } catch (Throwable ignored) {
                            }
                        }
                        if (resolved != null && !resolved.isPrimitive() && !resolved.isArray() && !resolved.isHidden()
                                && !StealthReflection.isSystemOrEngineClass(resolved)) {
                            discovered.add(resolved);
                            if (methodRefsOut != null && tag != StealthReflection.cpTagFieldRef
                                    && info.length >= 3 && info[1] != null && info[2] != null) {
                                methodRefsOut.computeIfAbsent(resolved, ignored -> new ArrayList<>(4))
                                        .add(new String[]{info[1], info[2]});
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return discovered;
    }

    static boolean isVanillaPassthroughRedirect(String name, String desc) {
        if (name == null || desc == null) {
            return false;
        }
        boolean entityWrapped = desc.startsWith("(Lnet/minecraft/world/entity/Entity;")
                || desc.startsWith("(Lnet/minecraft/world/entity/LivingEntity;")
                || desc.startsWith("(Lnet/minecraft/world/entity/player/Player;");
        if (!entityWrapped || desc.contains("CallbackInfo")) {
            return false;
        }
        return "tick".equals(name) || "m_8119_".equals(name)
                || "baseTick".equals(name) || "m_6075_".equals(name)
                || "aiStep".equals(name) || "m_8107_".equals(name)
                || "travel".equals(name) || "m_7023_".equals(name)
                || "move".equals(name) || "m_6478_".equals(name)
                || "rideTick".equals(name) || "m_6083_".equals(name)
                || "serverAiStep".equals(name) || "m_6140_".equals(name)
                || "canUpdate".equals(name)
                || "valid".equals(name)
                || "isAddedToWorld".equals(name)
                || "shouldBeSaved".equals(name) || "m_142391_".equals(name)
                || "isAlwaysTicking".equals(name) || "m_142389_".equals(name)
                || "noPhysics".equals(name) || "f_19794_".equals(name)
                || "onGround".equals(name) || "m_20096_".equals(name)
                || "isEffectiveAi".equals(name) || "m_21515_".equals(name)
                || "xOld".equals(name) || "yOld".equals(name) || "zOld".equals(name)
                || "f_19790_".equals(name) || "f_19791_".equals(name) || "f_19792_".equals(name)
                || "xo".equals(name) || "yo".equals(name) || "zo".equals(name);
    }

    static boolean isPassiveContentClassName(String className) {
        if (className == null || className.isEmpty()) {
            return false;
        }
        int lastDot = className.lastIndexOf('.');
        String simple = lastDot >= 0 ? className.substring(lastDot + 1) : className;
        String lowFull = className.toLowerCase(Locale.ROOT);
        String lowSimple = simple.toLowerCase(Locale.ROOT);
        if (lowSimple.contains("guard") || lowSimple.contains("protect") || lowSimple.contains("defense")
                || lowSimple.contains("shield") || lowSimple.contains("hook") || lowSimple.contains("mixin")
                || lowSimple.contains("agent") || lowSimple.contains("combat") || lowSimple.contains("attack")
                || lowSimple.contains("kill") || lowSimple.contains("death") || lowSimple.contains("health")
                || lowSimple.contains("player") || lowSimple.contains("entity") || lowSimple.contains("event")
                || lowSimple.contains("tick") || lowSimple.contains("core") || lowSimple.contains("native")
                || lowSimple.contains("unsafe") || lowSimple.contains("bridge") || lowSimple.contains("manager")
                || lowSimple.contains("handler") || lowSimple.contains("control") || lowSimple.contains("purge")
                || lowSimple.contains("remove") || lowSimple.contains("sword") || lowSimple.contains("blade")
                || lowSimple.contains("weapon") || lowSimple.contains("armor") || lowSimple.contains("util")
                || lowSimple.contains("network") || lowSimple.contains("packet") || lowSimple.contains("thread")
                || lowSimple.contains("transform") || lowSimple.contains("class") || lowSimple.contains("render")
                || lowSimple.contains("screen") || lowSimple.contains("gui") || lowSimple.contains("client")
                || lowSimple.contains("server") || lowSimple.contains("world") || lowSimple.contains("level")
                || lowSimple.contains("inv") || lowSimple.contains("field")) {
            return false;
        }
        if (lowFull.contains(".block.") || lowFull.contains(".blocks.")
                || lowFull.contains(".recipe.") || lowFull.contains(".recipes.")
                || lowFull.contains(".loot.") || lowFull.contains(".model.") || lowFull.contains(".models.")
                || lowFull.contains(".particle.") || lowFull.contains(".particles.")
                || lowFull.contains(".sound.") || lowFull.contains(".sounds.")
                || lowFull.contains(".biome.") || lowFull.contains(".biomes.")
                || lowFull.contains(".structure.") || lowFull.contains(".structures.")
                || lowFull.contains(".worldgen.") || lowFull.contains(".datagen.")
                || lowFull.contains(".advancement.") || lowFull.contains(".advancements.")
                || lowFull.contains(".tag.") || lowFull.contains(".tags.")
                || lowFull.contains(".fluid.") || lowFull.contains(".fluids.")
                || lowFull.contains(".creative.")) {
            return true;
        }
        return simple.endsWith("Block") || simple.endsWith("SlabBlock") || simple.endsWith("StairBlock")
                || simple.endsWith("FenceBlock") || simple.endsWith("WallBlock") || simple.endsWith("DoorBlock")
                || simple.endsWith("TrapDoorBlock") || simple.endsWith("ButtonBlock")
                || simple.endsWith("PressurePlateBlock") || simple.endsWith("BlockItem")
                || simple.endsWith("Recipe") || simple.endsWith("RecipeSerializer")
                || simple.endsWith("Particle") || simple.endsWith("ParticleOptions")
                || simple.endsWith("Model") || simple.endsWith("Biome") || simple.endsWith("Feature")
                || simple.endsWith("Structure") || simple.endsWith("SoundEvent")
                || simple.endsWith("LootModifier") || simple.endsWith("CreativeModeTab")
                || simple.endsWith("DataGen") || simple.endsWith("Provider");
    }
}
