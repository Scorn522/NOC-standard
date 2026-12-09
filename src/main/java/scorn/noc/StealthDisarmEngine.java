package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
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
    static final String PROP_DISARMED_CULPRIT_CLASSES = "scorn.noc.disarmedCulpritClasses";

    static final Set<String> ANALYZED_CALLER_TARGETS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    static final Set<Class<?>> SUSPICIOUS_CALLERS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    static final java.util.concurrent.ConcurrentLinkedQueue<Class<?>> SUSPICIOUS_CALLERS_ORDER =
            new java.util.concurrent.ConcurrentLinkedQueue<>();
    static final Set<Thread> CAPTURED_ROGUE_THREADS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    static final IsolatedStateVault.StringSetVault DISARMED_EVENT_PREFIXES =
            new IsolatedStateVault.StringSetVault(true);
    static final IsolatedStateVault.StringSetVault DISARMED_CULPRIT_CLASSES =
            new IsolatedStateVault.StringSetVault(true);
    static final Set<String> DISARMED_CULPRIT_CLASSES_VIEW = DISARMED_CULPRIT_CLASSES.unmodifiableView();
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
    private static volatile boolean asmHandlerOffsetsInit;
    private static volatile long offAsmHandler = -1L;
    private static volatile long offAsmReadable = -1L;
    private static final ClassValue<Long> ASM_HANDLER_INSTANCE_OFFSET = new ClassValue<>() {
        @Override
        protected Long computeValue(Class<?> type) {
            for (Field f : StealthReflection.declaredFieldsRaw(type)) {
                if (!Modifier.isStatic(f.getModifiers()) && !f.getType().isPrimitive()) {
                    long off = StealthReflection.objectFieldOffset(f);
                    if (off > 0L) {
                        return Long.valueOf(off);
                    }
                }
            }
            return Long.valueOf(-1L);
        }
    };
    private static final ConcurrentHashMap<String, long[]> ASM_READABLE_DISARM_CACHE = new ConcurrentHashMap<>();
    private static final ClassValue<long[]> EVENTBUS_LAMBDA_REF_OFFSETS = new ClassValue<>() {
        @Override
        protected long[] computeValue(Class<?> type) {
            Field[] fields = StealthReflection.declaredFieldsRaw(type);
            long[] tmp = new long[fields.length];
            int count = 0;
            for (Field f : fields) {
                if (!Modifier.isStatic(f.getModifiers()) && !f.getType().isPrimitive()) {
                    long off = StealthReflection.objectFieldOffset(f);
                    if (off > 0L) {
                        tmp[count++] = off;
                    }
                }
            }
            return count == tmp.length ? tmp : java.util.Arrays.copyOf(tmp, count);
        }
    };
    private static final StackWalker EVENTBUS_CALLER_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private static final Set<String> DISCOVERED_HOSTILE_CALLERS = ConcurrentHashMap.newKeySet();
    private static final Set<String> DISCOVERED_CALLER_PACKAGES = ConcurrentHashMap.newKeySet();
    private static final Runnable NOOP_CLEAN_ACTION = () -> {};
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
                .filter(c -> c != null && !c.isHidden() && !StealthReflection.isSystemOrEngineClass(c))
                .findFirst()
                .orElse(null));
        if (caller == null) {
            return;
        }
        String modPkg = StealthReflection.modPackagePrefix(caller);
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
                || val instanceof net.minecraft.world.entity.ai.attributes.Attribute
                || val instanceof net.minecraft.world.entity.ai.attributes.AttributeSupplier
                || val instanceof net.minecraft.world.entity.ai.attributes.AttributeMap
                || val instanceof net.minecraft.world.entity.ai.attributes.AttributeInstance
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
                || net.minecraft.world.entity.ai.attributes.Attribute.class.isAssignableFrom(declaredType)
                || net.minecraft.world.entity.ai.attributes.AttributeSupplier.class.isAssignableFrom(declaredType)
                || net.minecraft.world.entity.ai.attributes.AttributeMap.class.isAssignableFrom(declaredType)
                || net.minecraft.world.entity.ai.attributes.AttributeInstance.class.isAssignableFrom(declaredType)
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
        System.getProperties().put(PROP_DISARMED_CULPRIT_CLASSES, DISARMED_CULPRIT_CLASSES_VIEW);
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
                        && !StealthReflection.isSystemOrEngineClass(caller)
                        && isDisarmedClassFast(caller)));
    }

    static boolean isCallerDisarmed() {
        return hasDisarmedCallerOnStack(2, 16);
    }

    static boolean shouldBlockEventBusRegistration(Object listener) {
        if (!hasDisarmedPrefixes() || listener == null) return false;
        Class<?> cls = (listener instanceof Class<?> c) ? c : listener.getClass();
        if (!StealthReflection.isSystemOrEngineClass(cls) && isDisarmedClassFast(cls)) {
            return true;
        }
        return hasDisarmedCallerOnStack(3, 4);
    }

    private static void ensureAsmHandlerOffsets() {
        if (asmHandlerOffsetsInit) {
            return;
        }
        synchronized (StealthDisarmEngine.class) {
            if (asmHandlerOffsetsInit) {
                return;
            }
            try {
                Class<?> asmCls = Class.forName("net.minecraftforge.eventbus.ASMEventHandler");
                offAsmHandler = StealthReflection.objectFieldOffset(asmCls.getDeclaredField("handler"));
                offAsmReadable = StealthReflection.objectFieldOffset(asmCls.getDeclaredField("readable"));
            } catch (Throwable ignored) {
            }
            asmHandlerOffsetsInit = true;
        }
    }

    private static String extractAsmReadableClassName(String readable) {
        if (readable == null || readable.isEmpty()) {
            return null;
        }
        int start = 0;
        if (readable.startsWith("ASM:")) {
            start = 4;
        }
        int len = readable.length();
        while (start < len && readable.charAt(start) == ' ') {
            start++;
        }
        if (readable.startsWith("class ", start)) {
            start += 6;
            while (start < len && readable.charAt(start) == ' ') {
                start++;
            }
        }
        int end = start;
        while (end < len) {
            char c = readable.charAt(end);
            if (c == '@' || c == ' ') {
                break;
            }
            end++;
        }
        return end > start ? readable.substring(start, end) : null;
    }

    static boolean isEventListenerDisarmedFast(net.minecraftforge.eventbus.api.IEventListener listener) {
        if (listener == null || !hasDisarmedPrefixes()) {
            return false;
        }
        Class<?> cls = listener.getClass();
        if (cls == net.minecraftforge.eventbus.api.EventPriority.class) {
            return false;
        }
        String clsName = cls.getName();
        if (!clsName.startsWith("net.minecraftforge.eventbus.")
                && !StealthReflection.isSystemOrEngineClass(cls)) {
            return isDisarmedClassFast(cls);
        }
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        if (listener instanceof net.minecraftforge.eventbus.ASMEventHandler) {
            ensureAsmHandlerOffsets();
            if (u != null && offAsmHandler > 0L) {
                try {
                    Object handler = u.getObject(listener, offAsmHandler);
                    if (handler != null) {
                        long instOff = ASM_HANDLER_INSTANCE_OFFSET.get(handler.getClass()).longValue();
                        if (instOff > 0L) {
                            Object target = u.getObject(handler, instOff);
                            if (target != null) {
                                return !StealthReflection.isSystemOrEngineClass(target.getClass())
                                        && isDisarmedClassFast(target.getClass());
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            String readable = null;
            if (u != null && offAsmReadable > 0L) {
                try {
                    Object raw = u.getObject(listener, offAsmReadable);
                    if (raw instanceof String s) {
                        readable = s;
                    }
                } catch (Throwable ignored) {
                }
            }
            if (readable == null) {
                readable = listener.toString();
            }
            if (readable == null) {
                return false;
            }
            int epoch = DISARMED_PREFIX_EPOCH.get();
            long[] cached = ASM_READABLE_DISARM_CACHE.get(readable);
            if (cached != null && cached[0] == epoch) {
                return cached[1] != 0L;
            }
            String subName = extractAsmReadableClassName(readable);
            boolean disarmed = subName != null
                    && !StealthReflection.isSystemOrEnginePackage(subName)
                    && isDisarmedClass(subName);
            if (ASM_READABLE_DISARM_CACHE.size() >= 2048) {
                ASM_READABLE_DISARM_CACHE.clear();
            }
            ASM_READABLE_DISARM_CACHE.put(readable, new long[]{epoch, disarmed ? 1L : 0L});
            return disarmed;
        }
        if (clsName.startsWith("net.minecraftforge.eventbus.EventBus$$Lambda") && u != null) {
            long[] offsets = EVENTBUS_LAMBDA_REF_OFFSETS.get(cls);
            for (long off : offsets) {
                try {
                    Object val = u.getObject(listener, off);
                    if (val == null || val instanceof Class<?>) {
                        continue;
                    }
                    Class<?> valCls = val.getClass();
                    String valName = valCls.getName();
                    if (valName.startsWith("java.")
                            || valName.startsWith("net.minecraftforge.eventbus.")
                            || StealthReflection.isSystemOrEngineClass(valCls)) {
                        continue;
                    }
                    if (isDisarmedClassFast(valCls)) {
                        return true;
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        return false;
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

    private static String normalizeInternalPrefix(String pkgPrefix) {
        if (pkgPrefix == null || pkgPrefix.isEmpty()) {
            return null;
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
            return null;
        }
        return internal;
    }

    static void mirrorDisarmedInternalPrefix(String pkgPrefix) {
        String internal = normalizeInternalPrefix(pkgPrefix);
        if (internal == null) {
            return;
        }
        if (DISARMED_INTERNAL_PREFIXES.addWithEviction(internal, 256)) {
            DISARMED_PREFIX_EPOCH.incrementAndGet();
        }
        System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
    }

    private static void mirrorDisarmedInternalPrefixPinned(String pkgPrefix) {
        String internal = normalizeInternalPrefix(pkgPrefix);
        if (internal == null) {
            return;
        }
        if (DISARMED_INTERNAL_PREFIXES.pin(internal, 256)) {
            DISARMED_PREFIX_EPOCH.incrementAndGet();
        }
        System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
    }

    static void pinDisarmedPrefix(String pkgPrefix) {
        if (pkgPrefix == null || pkgPrefix.isEmpty() || StealthReflection.isSystemOrEnginePackage(pkgPrefix)) {
            return;
        }
        if (DISARMED_EVENT_PREFIXES.pin(pkgPrefix, 256)) {
            DISARMED_PREFIX_EPOCH.incrementAndGet();
        }
        mirrorDisarmedInternalPrefixPinned(pkgPrefix);
    }

    static void disarmEventBusAndMutePrefix(Class<?> culpritCls) {
        if (culpritCls == null || StealthReflection.isSystemOrEngineClass(culpritCls)) {
            return;
        }
        String clsName = culpritCls.getName();
        if (StealthReflection.isDisguisedFrameworkClass(culpritCls)) {
            if (DISARMED_CULPRIT_CLASSES.addIfUnderLimit(clsName, 512)) {
                DISARMED_PREFIX_EPOCH.incrementAndGet();
                System.getProperties().put(PROP_DISARMED_CULPRIT_CLASSES, DISARMED_CULPRIT_CLASSES_VIEW);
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
        System.getProperties().put(PROP_DISARMED_CULPRIT_CLASSES, DISARMED_CULPRIT_CLASSES_VIEW);
        String pkgPrefix = StealthReflection.exactPackagePrefix(culpritClassName);
        if (pkgPrefix == null) return;
        if (DISARMED_EVENT_PREFIXES.addIfUnderLimit(pkgPrefix, 128)) {
            DISARMED_PREFIX_EPOCH.incrementAndGet();
            mirrorDisarmedInternalPrefix(pkgPrefix);
        }
        disarmNetworkChannelsForPrefix(pkgPrefix, culpritClassName);
        unregisterDisarmedEventBusSubscribers(culpritClassName);
        if (NativeBridge.isStandardEdition()) {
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
            boolean standardAgentReady = NativeBridge.isStandardAgentReady();
            for (Object listener : toUnregister) {
                bus.unregister(listener);
                Class<?> subCls = (listener instanceof Class<?> c) ? c : listener.getClass();
                if (!subCls.isHidden()) {
                    boolean stubbedAny = false;
                    for (Method m : StealthReflection.declaredMethodsRaw(subCls)) {
                        int mod = m.getModifiers();
                        if (!Modifier.isAbstract(mod) && !Modifier.isNative(mod)
                                && m.isAnnotationPresent(net.minecraftforge.eventbus.api.SubscribeEvent.class)) {
                            stubbedAny |= MetaspaceSurgery.stubMethod(
                                    subCls, m.getName(), StealthReflection.jvmMethodDescriptor(m), false);
                        }
                    }
                    if (!stubbedAny && standardAgentReady) {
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
                if (!subCls.isHidden()) {
                    boolean stubbedAny = false;
                    for (Method m : StealthReflection.declaredMethodsRaw(subCls)) {
                        int mod = m.getModifiers();
                        if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) {
                            continue;
                        }
                        if (m.isAnnotationPresent(net.minecraftforge.eventbus.api.SubscribeEvent.class)
                                || (m.getReturnType() == void.class
                                        && m.getName().toLowerCase(Locale.ROOT).contains("render"))) {
                            stubbedAny |= MetaspaceSurgery.stubMethod(
                                    subCls, m.getName(), StealthReflection.jvmMethodDescriptor(m), false);
                        }
                    }
                    if (!stubbedAny && NativeBridge.isStandardAgentReady()
                            && NativeBridge.neutralizeStandardMethods(subCls) > 0) {
                        CombatHooks.mark("stealth.standard_retransform_neutralized");
                    }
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
                        break;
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
        if (ctrlCls == null || StealthReflection.isSystemOrEngineClass(ctrlCls)) return;
        if (!ctrlCls.isHidden() && NativeBridge.isStandardAgentReady()
                && NativeBridge.neutralizeStandardMethods(ctrlCls) > 0) {
            CombatHooks.mark("stealth.standard_retransform_neutralized");
        }
        CallSiteSurgery.neuterClassCallSites(ctrlCls);
    }

    static void neutralizeCompanionGettersAndRenderers(Class<?> targetCls) {
        if (targetCls == null) return;
        if (targetCls.isHidden() && targetCls.getSuperclass() != null) {
            targetCls = targetCls.getSuperclass();
        }
        if (StealthReflection.isSystemOrEngineClass(targetCls)) return;
        if (!tryAcquireSubSweepWindow(LAST_COMPANION_SWEEP_NANOS, targetCls, PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS)) {
            return;
        }
        boolean stdAgentReady = NativeBridge.isStandardAgentReady();
        boolean metaspaceReady = MetaspaceSurgery.isReady();
        if (!stdAgentReady && !metaspaceReady) return;
        String pkgPrefix = StealthReflection.modPackagePrefix(targetCls);
        String prefixDot = (pkgPrefix != null && !pkgPrefix.isEmpty())
                ? (pkgPrefix.endsWith(".") ? pkgPrefix : pkgPrefix + ".") : "";

        Set<Class<?>> candidates = Collections.newSetFromMap(new IdentityHashMap<>());
        candidates.addAll(MetaspaceSurgery.collectClassesSharingModViaCld(targetCls, 64));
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
                            if (cls != null && cls != targetCls
                                    && StealthReflection.belongsToSameMod(cls, targetCls, prefixDot)) {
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
                                && StealthReflection.belongsToSameMod(cls, targetCls, prefixDot)) {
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
                        && StealthReflection.belongsToSameMod(cls, targetCls, prefixDot)) {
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
            if (processed >= 512) break;
            if (sibCls == null || sibCls == targetCls
                    || StealthReflection.isSystemOrEnginePackage(sibCls.getName())) {
                continue;
            }
            processed++;

            boolean hasEntityHolderField = false;
            for (Field f : StealthReflection.declaredFieldsRaw(sibCls)) {
                if (!Modifier.isStatic(f.getModifiers())) continue;
                Class<?> ft = f.getType();
                Class<?> ct = ft.isArray() ? ft.getComponentType() : ft;
                if (ft == targetCls || ft == Entity.class || ft == LivingEntity.class
                        || (mobCls != null && ft == mobCls)
                        || (ft.isArray() && (ct == targetCls || ct == Entity.class
                                || ct == LivingEntity.class || (mobCls != null && ct == mobCls)))
                        || ft == java.util.concurrent.atomic.AtomicReference.class
                        || Collection.class.isAssignableFrom(ft) || Map.class.isAssignableFrom(ft)) {
                    hasEntityHolderField = true;
                    break;
                }
            }
            boolean isRenderer = entityRendererCls != null && entityRendererCls.isAssignableFrom(sibCls);
            boolean refsRenderDispatcher = false;
            boolean refsServerStorage = false;
            boolean refsTargetEntity = false;
            if (StealthReflection.ensureConstantPoolAccess() && StealthReflection.mhCpGetTagAt != null
                    && StealthReflection.mhCpGetSize != null && StealthReflection.mhGetConstantPool != null) {
                try {
                    Object cp = StealthReflection.mhGetConstantPool.invoke(StealthReflection.javaLangAccess, sibCls);
                    if (cp != null) {
                        String targetInternal = targetCls.getName().replace('.', '/');
                        String targetDescFragment = "L" + targetInternal + ";";
                        int size = (int) StealthReflection.mhCpGetSize.invoke(cp);
                        for (int i = 1; i < size; i++) {
                            try {
                                Object tag = StealthReflection.mhCpGetTagAt.invoke(cp, i);
                                if (tag == null) continue;
                                if (tag == StealthReflection.cpTagClass && StealthReflection.mhCpGetClassAtIfLoaded != null) {
                                    Class<?> refCls = (Class<?>) StealthReflection.mhCpGetClassAtIfLoaded.invoke(cp, i);
                                    if (refCls != null) {
                                        if (refCls == targetCls) refsTargetEntity = true;
                                        String rn = refCls.getName();
                                        if (isRenderEngineClassName(rn)) {
                                            refsRenderDispatcher = true;
                                        } else if (isStorageEngineClassName(rn)) {
                                            refsServerStorage = true;
                                        }
                                    }
                                } else if ((tag == StealthReflection.cpTagMethodRef
                                        || tag == StealthReflection.cpTagInterfaceMethodRef
                                        || (StealthReflection.cpTagFieldRef != null
                                                && tag == StealthReflection.cpTagFieldRef))
                                        && StealthReflection.mhCpGetMemberRefInfoAt != null) {
                                    String[] info = (String[]) StealthReflection.mhCpGetMemberRefInfoAt.invoke(cp, i);
                                    if (info != null && info.length > 0 && info[0] != null) {
                                        String owner = info[0];
                                        if (owner.equals(targetInternal)
                                                || (info.length > 2 && info[2] != null
                                                        && info[2].contains(targetDescFragment))) {
                                            refsTargetEntity = true;
                                        }
                                        String ownerDot = owner.replace('/', '.');
                                        if (isRenderEngineClassName(ownerDot)) {
                                            refsRenderDispatcher = true;
                                        } else if (isStorageEngineClassName(ownerDot)) {
                                            refsServerStorage = true;
                                        }
                                    }
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            boolean neutralizedAny = false;
            for (Method m : StealthReflection.declaredMethodsRaw(sibCls)) {
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) continue;
                String mname = m.getName();
                if ("<init>".equals(mname) || "<clinit>".equals(mname) || isIdentityOrSafeGetter(mname)) continue;

                Class<?>[] paramTypes = m.getParameterTypes();
                boolean isFmlLifecycleHandler = false;
                boolean hasRenderEvent = false;
                boolean hasPose = false;
                boolean hasBufferSource = false;
                for (Class<?> pt : paramTypes) {
                    String pn = pt.getName();
                    if (pn.startsWith("net.minecraftforge.fml.event.")) {
                        isFmlLifecycleHandler = true;
                        break;
                    }
                    if (pn.contains("RenderLevelStageEvent") || pn.contains("RenderLivingEvent")) {
                        hasRenderEvent = true;
                    } else if (pn.endsWith(".PoseStack")) {
                        hasPose = true;
                    } else if (pn.endsWith(".MultiBufferSource")) {
                        hasBufferSource = true;
                    }
                }
                if (isFmlLifecycleHandler) continue;

                Class<?> ret = m.getReturnType();
                boolean isExactGetter = (ret == targetCls);
                boolean isGenericEntityGetter = hasEntityHolderField && (ret == Entity.class
                        || ret == LivingEntity.class || (mobCls != null && ret == mobCls));
                boolean isHostileVoidHelper = false;
                if (ret == void.class) {
                    if (isRenderer) {
                        isHostileVoidHelper = true;
                    } else {
                        isHostileVoidHelper = hasRenderEvent || (hasPose && hasBufferSource)
                                || ((refsRenderDispatcher || refsServerStorage)
                                        && (refsTargetEntity || hasEntityHolderField)
                                        && (Modifier.isStatic(mod) || m.getParameterCount() <= 3));
                    }
                }
                boolean isHostilePredicate = ret == boolean.class
                        && (refsTargetEntity || hasEntityHolderField)
                        && (refsRenderDispatcher || refsServerStorage)
                        && m.getParameterCount() <= 1
                        && !"isEmpty".equals(mname) && !"contains".equals(mname);
                if (!isExactGetter && !isGenericEntityGetter && !isHostileVoidHelper && !isHostilePredicate) continue;

                String desc = StealthReflection.jvmMethodDescriptor(m);
                if (MetaspaceSurgery.stubMethod(sibCls, mname, desc, false)
                        || (!sibCls.isHidden() && NativeBridge.neutralizeStandardMethod(sibCls, mname, desc))) {
                    neutralizedAny = true;
                }
            }
            if (neutralizedAny) {
                recordSuspiciousCaller(sibCls);
                CombatHooks.mark("stealth.companion_getter_neutralized");
            }
        }
    }

    private static boolean isRenderEngineClassName(String dotName) {
        return "net.minecraft.client.renderer.entity.EntityRenderDispatcher".equals(dotName)
                || "net.minecraft.client.renderer.entity.EntityRenderer".equals(dotName)
                || "net.minecraft.client.renderer.LevelRenderer".equals(dotName)
                || "net.minecraft.client.renderer.GameRenderer".equals(dotName);
    }

    private static boolean isStorageEngineClassName(String dotName) {
        return "net.minecraft.world.level.entity.EntityLookup".equals(dotName)
                || "net.minecraft.world.level.entity.EntitySection".equals(dotName)
                || "net.minecraft.world.level.entity.EntitySectionStorage".equals(dotName)
                || "net.minecraft.world.level.entity.PersistentEntitySectionManager".equals(dotName)
                || "net.minecraft.server.level.ServerLevel".equals(dotName)
                || "net.minecraft.server.level.ChunkMap".equals(dotName)
                || "net.minecraft.world.level.entity.EntityTickList".equals(dotName)
                || "net.minecraft.world.level.entity.TransientEntitySectionManager".equals(dotName)
                || "net.minecraft.client.multiplayer.ClientLevel".equals(dotName);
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
            boolean stubbed = MetaspaceSurgery.stubMethod(callerCls, methodName, methodDesc, false);
            if (!stubbed && NativeBridge.isStandardAgentReady()) {
                NativeBridge.neutralizeStandardMethod(callerCls, methodName, methodDesc);
            }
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
        if (!NativeBridge.isStandardAgentReady()) return;
        try {
            Object cp = StealthReflection.mhGetConstantPool.invoke(StealthReflection.javaLangAccess, callerCls);
            if (cp == null) return;
            int cpSize = (int) StealthReflection.mhCpGetSize.invoke(cp);
            if (cpSize <= 1) return;

            Set<Integer> candidateCpIndices = new java.util.LinkedHashSet<>();
            if (StealthReflection.mhCpGetTagAt != null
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
                if (info == null || info.length < 3 || info[0] == null || info[0].startsWith("[")) continue;
                String owner = info[0].replace('/', '.');
                String mname = info[1];
                String desc = info[2];
                if ("<init>".equals(mname) || "<clinit>".equals(mname) || isIdentityOrSafeGetter(mname)) continue;
                if (!shouldInterceptCall(callerName, owner, mname, desc, effectiveTarget)) continue;

                int rewritten = NativeBridge.rewriteStandardCallerCallSites(
                        callerCls, owner.replace('.', '/'), mname, desc);
                if (rewritten > 0) {
                    CombatHooks.mark("stealth.standard_callsite_rewritten");
                }
            }
        } catch (Throwable ignored) {
        }
    }

    static void neutralizeOffendingFrame(Class<?> attackerCls, String methodName,
            String methodDesc, StackTraceElement[] stack) {
        if (attackerCls == null || attackerCls.isHidden()) return;
        if (!StealthReflection.isSystemOrEnginePackage(attackerCls.getName())
                && methodName != null && !methodName.isEmpty()
                && MetaspaceSurgery.stubMethod(attackerCls, methodName, methodDesc, false)) {
            HOLDER_COUNTER_STRIKES.incrementAndGet();
            CombatHooks.mark("stealth.holder_counter_strike");
            CombatHooks.mark("stealth.standard_metaspace_neutralized");
            JvmtiEnvShield.suppressForeignRedefineEnvs();
            return;
        }
        if (NativeBridge.isStandardAgentReady()
                && NativeBridge.neutralizeStandardMethod(attackerCls, methodName, methodDesc)) {
            HOLDER_COUNTER_STRIKES.incrementAndGet();
            CombatHooks.mark("stealth.holder_counter_strike");
            CombatHooks.mark("stealth.standard_retransform_neutralized");
            JvmtiEnvShield.suppressForeignRedefineEnvs();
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
                PageGuardAndThreadShield.throttleRogueJavaThread(thread);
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

    static final class StaticScrubBatch {
        final Set<Object> visitedContainers = Collections.newSetFromMap(new IdentityHashMap<>());
        final Set<Class<?>> resetClasses = Collections.newSetFromMap(new IdentityHashMap<>());
        final Set<Class<?>> nativeStubbedClasses = Collections.newSetFromMap(new IdentityHashMap<>());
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
        Class<?>[] loadedMods = NativeBridge.standardLoadedModClasses();
        if (loadedMods == null || loadedMods.length == 0) {
            return 0;
        }
        int added = 0;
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
        return added;
    }

    static void resetHostileClassStaticState(Class<?> cls, Class<?> targetEntityCls) {
        String modPkg = cls == null ? null : StealthReflection.modPackagePrefix(cls.getName());
        resetHostileClassStaticState(cls, targetEntityCls, modPkg, null, null);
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
                && !StealthReflection.isSystemOrEngineClass(cur); cur = cur.getSuperclass()) {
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
                                    StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, base, off, decoy);
                                    CombatHooks.mark("stealth.static_ref_cleared");
                                } else {
                                    scrubHostileRefOrContainer(val, base, off, type, targetEntityCls, modPkg, 0,
                                            visitedContainers, collectedMemberNames, deadlineNanos, nodeCap);
                                }
                            }
                        }
                    } else if (!type.isPrimitive() && StealthReflection.mhGetObject != null) {
                        Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, off);
                        if (val != null && !HoneypotDecoy.isDecoy(val) && !HoneypotDecoy.isBlackholeContainer(val)
                                && !isPassiveUiOrRegistryConstant(type, val)) {
                            if (isDirectHostileRef(val, targetEntityCls) && StealthReflection.mhPutObject != null) {
                                Object decoy = HoneypotDecoy.getOrCreateDecoy(val, type, targetEntityCls);
                                StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, base, off, decoy);
                                CombatHooks.mark("stealth.static_ref_cleared");
                            } else {
                                scrubHostileRefOrContainer(val, base, off, type, targetEntityCls, modPkg, 0,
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
                && !StealthReflection.isSystemOrEngineClass(cur); cur = cur.getSuperclass()) {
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
                            if (StealthReflection.mhPutObject != null) {
                                Object decoy = HoneypotDecoy.getOrCreateDecoy(val, type, targetEntityCls);
                                StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, obj, off, decoy);
                                CombatHooks.mark("stealth.static_ref_cleared");
                            }
                        } else {
                            scrubHostileRefOrContainer(val, obj, off, type, targetEntityCls, modPkg, depth + 1,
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
    private static void scrubHostileRefOrContainer(Object val, Object ownerBase, long fieldOffset,
            Class<?> declaredFieldType, Class<?> targetEntityCls, String modPkg,
            int nextDepth, Set<Object> visited, Set<String> collectedMemberNames, long deadlineNanos, int nodeCap) {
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
                            && StealthReflection.mhPutObject != null) {
                        try {
                            StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, ownerBase,
                                    fieldOffset, new java.lang.ref.WeakReference<>(decoy));
                        } catch (Throwable ignored) {
                            ref.clear();
                        }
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
            if (ownerBase != null && fieldOffset > 0L && declaredFieldType != null
                    && StealthReflection.mhPutObject != null) {
                Object bh = HoneypotDecoy.buildBlackholeReplacementIfHostile(val, declaredFieldType, targetEntityCls);
                if (bh != null) {
                    try {
                        StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, ownerBase, fieldOffset, bh);
                    } catch (Throwable ignored) {
                    }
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
            if (ownerBase != null && fieldOffset > 0L && declaredFieldType != null
                    && StealthReflection.mhPutObject != null) {
                Object bh = HoneypotDecoy.buildBlackholeReplacementIfHostile(val, declaredFieldType, targetEntityCls);
                if (bh != null) {
                    try {
                        StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, ownerBase, fieldOffset, bh);
                    } catch (Throwable ignored) {
                    }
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
        if (!cname.startsWith(pkgDot) && !isDisarmedClassFast(c)) {
            return;
        }
        if (StealthReflection.isSystemOrEngineClass(c)) {
            return;
        }
        boolean stubbed = false;
        if (obj instanceof Runnable) {
            stubbed |= MetaspaceSurgery.stubMethod(c, "run", "()V", false);
        }
        if (obj instanceof java.util.function.Consumer<?>) {
            stubbed |= MetaspaceSurgery.stubMethod(c, "accept", "(Ljava/lang/Object;)V", false);
        }
        if (obj instanceof java.util.function.Supplier<?>) {
            stubbed |= MetaspaceSurgery.stubMethod(c, "get", "()Ljava/lang/Object;", false);
        }
        if (obj instanceof java.util.function.Predicate<?>) {
            stubbed |= MetaspaceSurgery.stubMethod(c, "test", "(Ljava/lang/Object;)Z", false);
        }
        if (obj instanceof java.util.function.Function<?, ?>) {
            stubbed |= MetaspaceSurgery.stubMethod(c, "apply", "(Ljava/lang/Object;)Ljava/lang/Object;", false);
        }
        if (stubbed) {
            CombatHooks.mark("stealth.bfs_callback_stubbed");
        }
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
                || StealthReflection.mhObjectFieldOffset == null
                || StealthReflection.mhGetObject == null
                || StealthReflection.mhPutObject == null) {
            return 0;
        }
        java.lang.invoke.MethodHandles.Lookup lk = KlassShadow.implLookup();
        if (lk == null) {
            return 0;
        }
        try {
            Field cvmField = null;
            for (Field f : StealthReflection.declaredFieldsRaw(Class.class)) {
                if ("classValueMap".equals(f.getName())) {
                    cvmField = f;
                    break;
                }
            }
            if (cvmField == null) {
                return 0;
            }
            long cvmOff = (long) StealthReflection.mhObjectFieldOffset.invoke(StealthReflection.unsafeInstance, cvmField);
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
                        java.lang.invoke.MethodType.methodType(void.class, ClassValue.class));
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
                        valOff = (long) StealthReflection.mhObjectFieldOffset.invoke(
                                StealthReflection.unsafeInstance, valField);
                        if (valOff > 0L) {
                            val = StealthReflection.mhGetObject.invoke(
                                    StealthReflection.unsafeInstance, entryObj, valOff);
                        }
                    }
                    ClassValue<?> cv = null;
                    try {
                        java.lang.invoke.MethodHandle mhCvOrNull = lk.findVirtual(entryObj.getClass(),
                                "classValueOrNull", java.lang.invoke.MethodType.methodType(ClassValue.class));
                        cv = (ClassValue<?>) mhCvOrNull.invoke(entryObj);
                    } catch (Throwable ignored) {
                    }
                    boolean cvMatch = cv != null && cv.getClass().getName().startsWith(pkgDot)
                            && !StealthReflection.isSystemOrEnginePackage(cv.getClass().getName());
                    boolean valMatch = val != null && (val.getClass().getName().startsWith(pkgDot)
                            || isDirectHostileRef(val, targetEntityCls));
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
        java.lang.invoke.MethodHandles.Lookup lk = KlassShadow.implLookup();
        if (lk == null) {
            return 0;
        }
        try {
            Class<?> factoryCls = Class.forName("jdk.internal.ref.CleanerFactory", false,
                    StealthDisarmEngine.class.getClassLoader());
            Object cleaner = lk.findStatic(factoryCls, "cleaner",
                    java.lang.invoke.MethodType.methodType(java.lang.ref.Cleaner.class)).invoke();
            return purgePackageCleanersOn(cleaner, modPkg);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static int purgePackageCleanersOn(Object cleanerObj, String modPkg) {
        if (cleanerObj == null || modPkg == null || modPkg.isEmpty() || !StealthReflection.ensureUnsafe()
                || StealthReflection.mhObjectFieldOffset == null || StealthReflection.mhGetObject == null) {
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
            long implOff = (long) StealthReflection.mhObjectFieldOffset.invoke(
                    StealthReflection.unsafeInstance, implField);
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
            long headOff = (long) StealthReflection.mhObjectFieldOffset.invoke(
                    StealthReflection.unsafeInstance, headField);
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
            long nextOff = (long) StealthReflection.mhObjectFieldOffset.invoke(
                    StealthReflection.unsafeInstance, nextField);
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
                        actOff = (long) StealthReflection.mhObjectFieldOffset.invoke(
                                StealthReflection.unsafeInstance, f);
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

    private static final ConcurrentHashMap<String, Long> LAST_PKG_RESET_NANOS = new ConcurrentHashMap<>();
    private static final long PKG_RESET_COOLDOWN_NANOS = 2_000_000_000L;
    private static final int PKG_LOADED_RESET_LIMIT = 192;
    private static volatile long classClassDataOffset = -1L;
    private static volatile boolean classDataOffsetInitAttempted;

    static void resetDisarmedPackageLoadedClasses(Class<?> targetEntityCls, String modPkg) {
        resetDisarmedPackageLoadedClasses(targetEntityCls, modPkg, new StaticScrubBatch());
    }

    static void resetDisarmedPackageLoadedClasses(Class<?> targetEntityCls, String modPkg, StaticScrubBatch batch) {
        String effectivePkg = (modPkg != null && !modPkg.isEmpty())
                ? modPkg
                : StealthReflection.modPackagePrefix(targetEntityCls);
        if (effectivePkg == null || effectivePkg.isEmpty()
                || StealthReflection.isBareRootSystemPrefix(effectivePkg)
                || (StealthReflection.isSystemOrEnginePackage(effectivePkg)
                        && (targetEntityCls == null || StealthReflection.isSystemOrEngineClass(targetEntityCls)))) {
            return;
        }
        if (!claimWithinCooldown(LAST_PKG_RESET_NANOS, effectivePkg, System.nanoTime(), PKG_RESET_COOLDOWN_NANOS)) {
            return;
        }
        if (targetEntityCls != null && targetEntityCls.isHidden()) {
            purgeHiddenClassData(targetEntityCls, effectivePkg);
        }
        if (targetEntityCls != null && targetEntityCls.isHidden() && targetEntityCls.getSuperclass() != null) {
            Class<?> unwrapped = targetEntityCls.getSuperclass();
            if (!StealthReflection.isSystemOrEngineClass(unwrapped)
                    && (unwrapped.getName().startsWith(effectivePkg)
                            || StealthReflection.belongsToSameMod(unwrapped, targetEntityCls, effectivePkg))) {
                targetEntityCls = unwrapped;
            }
        }
        StaticScrubBatch activeBatch = batch != null ? batch : new StaticScrubBatch();
        Set<Class<?>> pkgClasses = Collections.newSetFromMap(new IdentityHashMap<>());
        if (targetEntityCls != null && !StealthReflection.isSystemOrEngineClass(targetEntityCls)) {
            pkgClasses.add(targetEntityCls);
        }
        for (Class<?> sus : SUSPICIOUS_CALLERS) {
            if (sus != null && sus.isHidden() && StealthReflection.belongsToSameMod(sus, targetEntityCls, effectivePkg)) {
                purgeHiddenClassData(sus, effectivePkg);
                if (activeBatch.nativeStubbedClasses.add(sus)) {
                    MetaspaceSurgery.stubAllForeignNativeMethods(sus);
                }
            }
            if (pkgClasses.size() >= PKG_LOADED_RESET_LIMIT) continue;
            if (sus != null && !sus.isHidden()
                    && StealthReflection.belongsToSameMod(sus, targetEntityCls, effectivePkg)) {
                pkgClasses.add(sus);
            }
        }
        Class<?>[] allLoaded = NativeBridge.standardLoadedModClasses();
        if (allLoaded != null) {
            for (Class<?> loaded : allLoaded) {
                if (loaded != null && loaded.isHidden()
                        && StealthReflection.belongsToSameMod(loaded, targetEntityCls, effectivePkg)) {
                    purgeHiddenClassData(loaded, effectivePkg);
                    if (activeBatch.nativeStubbedClasses.add(loaded)) {
                        MetaspaceSurgery.stubAllForeignNativeMethods(loaded);
                    }
                }
            }
        }
        collectSameModLoadedClasses(targetEntityCls, effectivePkg, PKG_LOADED_RESET_LIMIT, PKG_LOADED_RESET_LIMIT, pkgClasses);
        if (pkgClasses.size() < PKG_LOADED_RESET_LIMIT && targetEntityCls != null
                && !StealthReflection.isSystemOrEngineClass(targetEntityCls)) {
            for (Class<?> c : MetaspaceSurgery.collectClassesSharingModViaCld(
                    targetEntityCls, PKG_LOADED_RESET_LIMIT - pkgClasses.size())) {
                if (pkgClasses.size() >= PKG_LOADED_RESET_LIMIT) break;
                if (c != null && !isPassiveContentClassName(c.getName())) {
                    pkgClasses.add(c);
                }
            }
        }
        if (pkgClasses.size() < PKG_LOADED_RESET_LIMIT) {
            for (Class<?> c : StealthReflection.collectLoadedModClasses(
                    targetEntityCls, effectivePkg, SUSPICIOUS_CALLERS, PKG_LOADED_RESET_LIMIT)) {
                if (pkgClasses.size() >= PKG_LOADED_RESET_LIMIT) break;
                if (c != null && !isPassiveContentClassName(c.getName())) {
                    pkgClasses.add(c);
                }
            }
        }
        Set<String> modMemberNames = new java.util.HashSet<>();
        for (Class<?> cls : pkgClasses) {
            resetHostileClassStaticState(cls, targetEntityCls, effectivePkg, modMemberNames, activeBatch);
            MetaspaceSurgery.revertOverridesToVanillaSuper(cls);
            if (activeBatch.nativeStubbedClasses.add(cls)) {
                MetaspaceSurgery.stubAllForeignNativeMethods(cls);
            }
        }
        purgeCoreClassValueMaps(effectivePkg, targetEntityCls);
        purgePackageCleaners(effectivePkg);
        purgeDisarmedShutdownHooks(effectivePkg);
        StealthContainerSweep.purgeDisarmedTimersAndDelayers(effectivePkg);
        purgeDisarmedHostileTransformers(effectivePkg);
        clearDisarmedModSystemProperties(effectivePkg, modMemberNames);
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
                        Class.class, "getDeclaredFields0",
                        java.lang.invoke.MethodType.methodType(Field[].class, boolean.class));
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
                || StealthReflection.isGenuineNocturneClass(cls)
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
            MetaspaceSurgery.stubMethod(val.getClass(), "run", "()V", false);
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
        if (StealthReflection.mhObjectFieldOffset == null) {
            return;
        }
        for (Class<?> cur = valCls; cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEngineClass(cur); cur = cur.getSuperclass()) {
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

    static int purgeDisarmedHostileTransformers(String modPkg) {
        if (modPkg == null || modPkg.isEmpty() || StealthReflection.isSystemOrEnginePackage(modPkg)) {
            return 0;
        }
        Class<?>[] removed = NativeBridge.purgeStandardHostileTransformers(modPkg);
        if (removed == null || removed.length == 0) {
            return 0;
        }
        for (Class<?> tCls : removed) {
            if (tCls != null && !StealthReflection.isSystemOrEngineClass(tCls)) {
                MetaspaceSurgery.stubMethod(tCls, "transform", null, false);
            }
        }
        CombatHooks.mark("stealth.hostile_transformer_purged");
        return removed.length;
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

    static int recoverHijackedHolderLifecycle(net.minecraft.world.entity.player.Player player) {
        if (player == null || !NativeBridge.isStandardEdition()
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
                    if (MetaspaceSurgery.stubForeignMixinHandler(vc, mname, desc, false)) {
                        actions++;
                    }
                } else if (mname.startsWith("wrapWithCondition$") && m.getReturnType() == boolean.class) {
                    if (MetaspaceSurgery.stubForeignMixinHandler(vc, mname, desc, true)) {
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
            if (foreignCls == null || foreignCls.isHidden()
                    || StealthReflection.isSystemOrEngineClass(foreignCls)) {
                continue;
            }
            if (batch.nativeStubbedClasses.add(foreignCls)) {
                MetaspaceSurgery.stubAllForeignNativeMethods(foreignCls);
            }
            recordSuspiciousCaller(foreignCls);
            String modPkg = StealthReflection.modPackagePrefix(foreignCls);
            resetHostileClassStaticState(foreignCls, player.getClass(), modPkg, null, batch);
            actions++;
            disarmEventBusAndMutePrefix(foreignCls);
            if (modPkg != null && !StealthReflection.isSystemOrEngineClass(foreignCls)) {
                if (!StealthReflection.isSystemOrEnginePackage(modPkg)) {
                    pinDisarmedPrefix(modPkg);
                    unregisterEventBusListenersForPrefix(modPkg);
                }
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
                        if (MetaspaceSurgery.stubMethod(foreignCls, rm, rd, false)) {
                            actions++;
                        }
                    } else if (rd.endsWith(")Z")) {
                        boolean retTrue = rm.toLowerCase(Locale.ROOT).contains("alive");
                        if (MetaspaceSurgery.stubMethod(foreignCls, rm, rd, retTrue)) {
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

    private static boolean isPlayerLifecycleStillHijacked(net.minecraft.world.entity.player.Player player) {
        try {
            float hp = player.getHealth();
            return !Float.isFinite(hp) || hp < 20.0F
                    || !player.isAlive() || player.isDeadOrDying() || player.isRemoved();
        } catch (Throwable ignored) {
            return true;
        }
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
            // Avoid ConstantPool.getMethodAtIfLoaded on JDK 17: ArrayKlass MethodRefs (e.g. int[].clone())
            // dereference NULL InstanceKlass::methods in JVM_ConstantPoolGetMethodAtIfLoaded.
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
        // Never skip classes whose name indicates combat, defense, hooks, bytecode, native, or lifecycle control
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
}
