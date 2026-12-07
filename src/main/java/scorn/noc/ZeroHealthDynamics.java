package scorn.noc;

import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Locale;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.WeakHashMap;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.phys.Vec3;

/**
 * Dynamic call-graph discovery, hot runtime retransform, external static health-map zeroing,
 * and closed-loop death/host detachment for zero-health-only mode.
 */
final class ZeroHealthDynamics {
    private static final int OVERRIDE_TICK_DEATH = 8;
    private static final int OVERRIDE_REMOVE = 16;
    private static final int MAX_HOT_WOVEN_CLASSES = 512;
    private static final long CLONE_WATCH_TICKS = 100L;

    static final class DiscoveryGraph {
        final List<Class<?>> hierarchyClasses;
        final Set<Class<?>> extraClassesSet;
        final Class<?>[] extraClassesArray;
        final Map<Class<?>, Set<String>> staticHelpersByClass;
        final int overrideMask;

        DiscoveryGraph(List<Class<?>> hierarchyClasses, Set<Class<?>> extraClassesSet,
                Map<Class<?>, Set<String>> staticHelpersByClass, int overrideMask) {
            this.hierarchyClasses = hierarchyClasses;
            this.extraClassesSet = extraClassesSet;
            this.extraClassesArray = extraClassesSet.toArray(Class<?>[]::new);
            this.staticHelpersByClass = staticHelpersByClass;
            this.overrideMask = overrideMask;
        }
    }

    private static final class TrackedState {
        final DiscoveryGraph graph;
        int ticksZeroed;
        boolean hotForced;
        boolean exitCompleted;

        TrackedState(DiscoveryGraph graph) {
            this.graph = graph;
        }
    }

    private static final class RecentZeroRecord {
        final ServerLevel level;
        final Class<?> entityClass;
        final Vec3 pos;
        final DiscoveryGraph graph;
        final long zeroedGameTime;
        long expiryGameTime;

        RecentZeroRecord(ServerLevel level, Class<?> entityClass, Vec3 pos, long zeroedGameTime,
                long expiryGameTime, DiscoveryGraph graph) {
            this.level = level;
            this.entityClass = entityClass;
            this.pos = pos;
            this.zeroedGameTime = zeroedGameTime;
            this.expiryGameTime = expiryGameTime;
            this.graph = graph;
        }
    }

    private static final ClassValue<DiscoveryGraph> DISCOVERY_CACHE = new ClassValue<>() {
        @Override
        protected DiscoveryGraph computeValue(Class<?> cls) {
            return buildDiscoveryGraph(cls);
        }
    };

    private static final Set<Class<?>> HOT_WOVEN_CLASSES =
            Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private static final Map<LivingEntity, TrackedState> TRACKED_ZEROED =
            Collections.synchronizedMap(new WeakHashMap<>());
    private static final List<RecentZeroRecord> RECENT_CUSTOM_ZEROED = new ArrayList<>();

    private ZeroHealthDynamics() {}

    static boolean hasRecentCloneWatch() {
        synchronized (RECENT_CUSTOM_ZEROED) {
            return !RECENT_CUSTOM_ZEROED.isEmpty();
        }
    }

    static DiscoveryGraph discover(LivingEntity target) {
        if (target == null) {
            return new DiscoveryGraph(List.of(), Set.of(), Map.of(), 0);
        }
        return DISCOVERY_CACHE.get(target.getClass());
    }

    private static DiscoveryGraph buildDiscoveryGraph(Class<?> leafCls) {
        List<Class<?>> hierarchy = new ArrayList<>();
        Set<String> pendingRefs = new LinkedHashSet<>();
        Set<String> helperSpecs = new LinkedHashSet<>();
        int[] combinedMask = new int[1];

        for (Class<?> cur = leafCls; cur != null && LivingEntity.class.isAssignableFrom(cur)
                && !StealthReflection.isSystemOrEngineClass(cur); cur = cur.getSuperclass()) {
            if (!cur.isHidden()) {
                hierarchy.add(cur);
            }
            byte[] bytes = readClassBytes(cur.getName().replace('.', '/'), cur.getClassLoader());
            if (bytes != null) {
                int[] m = new int[1];
                MethodDefense.analyzeZeroHealthBytecode(bytes, pendingRefs, helperSpecs, m);
                combinedMask[0] |= m[0];
            }
        }

        // BFS up to 2 hops from bytecode-referenced classes to find indirect map holders (e.g. inner snapshot classes)
        Set<String> visitedNames = new HashSet<>();
        for (Class<?> h : hierarchy) {
            visitedNames.add(h.getName().replace('.', '/'));
        }
        ArrayDeque<String> queue = new ArrayDeque<>(pendingRefs);
        for (String spec : helperSpecs) {
            int bar = spec.indexOf('|');
            if (bar > 0) {
                queue.add(spec.substring(0, bar));
            }
        }
        Set<Class<?>> extraSet = Collections.newSetFromMap(new IdentityHashMap<>());
        ClassLoader primaryLoader = leafCls.getClassLoader();
        for (int hop = 0; hop < 2 && !queue.isEmpty() && extraSet.size() < 64; hop++) {
            int levelSize = queue.size();
            for (int i = 0; i < levelSize && extraSet.size() < 64; i++) {
                String internal = queue.poll();
                if (internal == null || !visitedNames.add(internal) || isSystemInternal(internal)) {
                    continue;
                }
                Class<?> resolved = resolveLoadedClassNoInit(internal, primaryLoader);
                if (resolved != null && !StealthReflection.isSystemOrEngineClass(resolved)) {
                    extraSet.add(resolved);
                }
                byte[] refBytes = readClassBytes(internal, resolved != null ? resolved.getClassLoader() : primaryLoader);
                if (refBytes != null) {
                    Set<String> nextRefs = new LinkedHashSet<>();
                    MethodDefense.analyzeHelperClassRefs(refBytes, nextRefs);
                    for (String nr : nextRefs) {
                        if (!visitedNames.contains(nr) && !isSystemInternal(nr)) {
                            queue.add(nr);
                        }
                    }
                }
            }
        }

        Map<Class<?>, Set<String>> helpersByClass = new HashMap<>();
        for (String spec : helperSpecs) {
            int bar = spec.indexOf('|');
            if (bar <= 0) continue;
            String ownerInternal = spec.substring(0, bar);
            Class<?> ownerCls = resolveLoadedClassNoInit(ownerInternal, primaryLoader);
            if (ownerCls != null && !StealthReflection.isSystemOrEngineClass(ownerCls)) {
                extraSet.add(ownerCls);
                helpersByClass.computeIfAbsent(ownerCls, ignored -> new LinkedHashSet<>()).add(spec);
            }
        }
        return new DiscoveryGraph(List.copyOf(hierarchy), Collections.unmodifiableSet(extraSet),
                Collections.unmodifiableMap(helpersByClass), combinedMask[0]);
    }

    private static boolean isSystemInternal(String internal) {
        return internal == null || internal.isEmpty()
                || StealthReflection.isSystemOrEnginePackage(internal.replace('/', '.'));
    }

    private static Class<?> resolveLoadedClassNoInit(String internalName, ClassLoader preferredLoader) {
        if (internalName == null || internalName.isEmpty()) return null;
        String dotName = internalName.replace('/', '.');
        ClassLoader[] loaders = new ClassLoader[]{
                preferredLoader,
                Thread.currentThread().getContextClassLoader(),
                ZeroHealthDynamics.class.getClassLoader()
        };
        for (ClassLoader cl : loaders) {
            if (cl == null) continue;
            try {
                return Class.forName(dotName, false, cl);
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static byte[] readClassBytes(String internalName, ClassLoader loader) {
        if (internalName == null || internalName.isEmpty()) return null;
        byte[] replayed = MethodDefense.replayCleanClass(internalName, loader);
        if (replayed != null && replayed.length >= 16) {
            return replayed;
        }
        String res = internalName + ".class";
        ClassLoader[] loaders = new ClassLoader[]{
                loader,
                Thread.currentThread().getContextClassLoader(),
                ZeroHealthDynamics.class.getClassLoader()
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
        return null;
    }

    static boolean hasResistanceProbe(LivingEntity target) {
        if (target == null) return false;
        try {
            float hp = target.getHealth();
            if (!Float.isFinite(hp) || hp > 0.0F) return true;
        } catch (Throwable ignored) {
            return true;
        }
        try {
            if (target.isAlive() || !target.isDeadOrDying()) return true;
        } catch (Throwable ignored) {
            return true;
        }
        return false;
    }

    static int zeroExternalStorage(LivingEntity target, DiscoveryGraph graph) {
        if (target == null || CombatHooks.isRealPlayer(target)) return 0;
        UUID uuid = StealthReflection.rawEntityUuid(target);
        if (uuid == null) {
            try {
                uuid = target.getUUID();
            } catch (Throwable ignored) {
            }
        }
        String uuidStr = uuid != null ? uuid.toString() : null;
        int entityId = StealthReflection.rawEntityId(target);
        int zeroed = 0;
        if (NativeBridge.isReady()) {
            long nativeRes = NativeBridge.zeroExternalHealthMapsNative(
                    target, graph != null ? graph.extraClassesArray : null, uuidStr, entityId);
            if (nativeRes >= 0L) {
                zeroed = (int) Math.min(Integer.MAX_VALUE, nativeRes);
            } else {
                zeroed = StealthContainerSweep.zeroExternalStaticHealthMaps(
                        target, graph != null ? graph.extraClassesSet : Set.of());
            }
        } else {
            zeroed = StealthContainerSweep.zeroExternalStaticHealthMaps(
                    target, graph != null ? graph.extraClassesSet : Set.of());
        }
        if (zeroed > 0) {
            CombatHooks.mark("zero_health.external_maps_zeroed");
        }
        return zeroed;
    }

    static int detachHost(LivingEntity target, DiscoveryGraph graph, boolean deepReverseScan) {
        if (target == null || CombatHooks.isRealPlayer(target)) return 0;
        int detached = 0;
        if (NativeBridge.isReady()) {
            long nativeRes = NativeBridge.detachZeroHealthHostNative(
                    target, graph != null ? graph.extraClassesArray : null, deepReverseScan);
            if (nativeRes >= 0L) {
                detached = (int) Math.min(Integer.MAX_VALUE, nativeRes);
            }
        }
        if (detached == 0) {
            detached = StealthContainerSweep.disarmAttachedControllersForZeroHealth(
                    target, NativeBridge.isReady(), graph != null ? graph.extraClassesSet : Set.of(), deepReverseScan);
        }
        if (detached > 0) {
            CombatHooks.mark("zero_health.host_detached");
        }
        return detached;
    }

    static boolean ensureHotZeroHealthWeave(LivingEntity target, DiscoveryGraph graph, boolean force) {
        if (target == null || graph == null || CombatHooks.isRealPlayer(target)) {
            return false;
        }
        boolean needed = force || hasResistanceProbe(target)
                || (graph.overrideMask & (OVERRIDE_TICK_DEATH | OVERRIDE_REMOVE)) != 0
                || !graph.staticHelpersByClass.isEmpty();
        if (!needed) {
            return false;
        }
        boolean anyApplied = false;
        for (Class<?> cls : graph.hierarchyClasses) {
            if (cls == null || cls.isHidden() || StealthReflection.isSystemOrEngineClass(cls)) {
                continue;
            }
            if (!force && HOT_WOVEN_CLASSES.contains(cls)) {
                continue;
            }
            boolean applied = hotRedefineClass(cls, null);
            if (!applied && force && NativeBridge.isReady()) {
                applied = neutralizeFallbackEntityMethods(cls);
            }
            if (applied) {
                if (HOT_WOVEN_CLASSES.size() < MAX_HOT_WOVEN_CLASSES) {
                    HOT_WOVEN_CLASSES.add(cls);
                }
                anyApplied = true;
            }
        }
        for (Map.Entry<Class<?>, Set<String>> entry : graph.staticHelpersByClass.entrySet()) {
            Class<?> helperCls = entry.getKey();
            if (helperCls == null || helperCls.isHidden() || StealthReflection.isSystemOrEngineClass(helperCls)) {
                continue;
            }
            if (!force && HOT_WOVEN_CLASSES.contains(helperCls)) {
                continue;
            }
            boolean applied = hotRedefineClass(helperCls, entry.getValue());
            if (applied) {
                if (HOT_WOVEN_CLASSES.size() < MAX_HOT_WOVEN_CLASSES) {
                    HOT_WOVEN_CLASSES.add(helperCls);
                }
                anyApplied = true;
            }
        }
        if (anyApplied) {
            CombatHooks.mark("zero_health.hot_retransformed");
        }
        return anyApplied;
    }

    private static boolean hotRedefineClass(Class<?> cls, Set<String> staticHelperSpecs) {
        String internalName = cls.getName().replace('.', '/');
        byte[] raw = readClassBytes(internalName, cls.getClassLoader());
        if (raw == null || raw.length < 16) return false;
        byte[] woven = MethodDefense.hotWeaveZeroHealthBytes(raw, staticHelperSpecs);
        if (woven == null || woven.length < 16) return false;
        if (!MethodDefense.validateSchema(raw, woven, internalName)) {
            return false;
        }
        if (NativeBridge.isReady()) {
            return NativeBridge.redefineClassBytes(cls, woven) > 0L;
        }
        if (NativeBridge.isStandardEdition()) {
            return NativeBridge.redefineClassStandard(cls, woven);
        }
        return false;
    }

    private static boolean neutralizeFallbackEntityMethods(Class<?> cls) {
        boolean any = false;
        for (String name : new String[]{"getHealth", "m_21223_"}) {
            try {
                Method m = cls.getDeclaredMethod(name);
                any |= NativeBridge.neutralizeMethod(m);
            } catch (Throwable ignored) {
            }
        }
        for (String name : new String[]{"isAlive", "m_6084_"}) {
            try {
                Method m = cls.getDeclaredMethod(name);
                any |= NativeBridge.neutralizeMethod(m);
            } catch (Throwable ignored) {
            }
        }
        for (String name : new String[]{"isDeadOrDying", "m_21224_"}) {
            try {
                Method m = cls.getDeclaredMethod(name);
                any |= NativeBridge.neutralizeMethodReturnTrue(m);
            } catch (Throwable ignored) {
            }
        }
        return any;
    }

    static boolean[] onZeroHealthOnly(ServerLevel level, LivingEntity living) {
        if (level == null || living == null || CombatHooks.isRealPlayer(living)
                || StealthEscalation.isTrustedVanillaClass(living.getClass())) {
            return new boolean[]{false, false, false};
        }
        DiscoveryGraph graph = discover(living);
        boolean externalZeroed = zeroExternalStorage(living, graph) > 0;
        boolean hotWoven = ensureHotZeroHealthWeave(living, graph, false);
        if (hotWoven) {
            externalZeroed |= zeroExternalStorage(living, graph) > 0;
        }
        if ((externalZeroed || hotWoven) && hasResistanceProbe(living)
                && Boolean.TRUE.equals(StealthFieldScrub.runZeroHealthWrite(
                        () -> Boolean.valueOf(MonotonicHealthProbe.probeAndZero(living))))) {
            externalZeroed = true;
        }
        boolean hostDetached = detachHost(living, graph, false) > 0;
        armNativeZeroHealthLocks(living, graph);
        if (hostDetached && NativeBridge.isReady() && NativeBridge.tagZeroHealthCloneClass(living.getClass())) {
            CombatHooks.mark("zero_health.native_alloc_clone_armed");
        }

        TRACKED_ZEROED.putIfAbsent(living, new TrackedState(graph));
        recordCustomZeroedForCloneWatch(level, living, graph);
        return new boolean[]{externalZeroed, hotWoven, hostDetached};
    }

    private static void armNativeZeroHealthLocks(LivingEntity living, DiscoveryGraph graph) {
        if (living == null || graph == null || !NativeBridge.isReady()) {
            return;
        }
        List<Class<?>> bpClasses = new ArrayList<>();
        for (Class<?> cls : graph.hierarchyClasses) {
            if (cls != null && !cls.isHidden() && !StealthReflection.isSystemOrEngineClass(cls)) {
                bpClasses.add(cls);
            }
        }
        List<String> helperSpecs = new ArrayList<>();
        for (Set<String> specs : graph.staticHelpersByClass.values()) {
            if (specs != null) {
                helperSpecs.addAll(specs);
            }
        }
        int armedBps = NativeBridge.armZeroHealthBreakpoints(
                living,
                bpClasses.toArray(Class<?>[]::new),
                helperSpecs.isEmpty() ? null : helperSpecs.toArray(String[]::new));
        if (armedBps > 0) {
            CombatHooks.mark("zero_health.native_bp_armed");
        }

        int lockedFields = 0;
        for (Class<?> cls : bpClasses) {
            if (lockedFields >= 4) break;
            for (Field f : StealthReflection.declaredFieldsRaw(cls)) {
                if (lockedFields >= 4) break;
                if (Modifier.isStatic(f.getModifiers())) continue;
                Class<?> ft = f.getType();
                if (ft != float.class && ft != double.class && ft != int.class && ft != long.class) {
                    continue;
                }
                if (!isOffensiveHealthFieldName(f.getName())) {
                    continue;
                }
                if (NativeBridge.armOffensiveFieldWatch(living, f, null, true, 0L)) {
                    lockedFields++;
                }
            }
        }
        if (lockedFields > 0) {
            CombatHooks.mark("zero_health.native_field_lock_armed");
        }
    }

    private static void disarmNativeZeroHealthLocks(LivingEntity living) {
        if (living == null || !NativeBridge.isReady()) {
            return;
        }
        NativeBridge.disarmFieldWatchesForTarget(living);
        NativeBridge.disarmZeroHealthTargetTag(living);
    }

    private static boolean isOffensiveHealthFieldName(String rawName) {
        if (rawName == null || rawName.isEmpty()) return false;
        String lower = rawName.toLowerCase(Locale.ROOT);
        if (lower.contains("max") || lower.contains("death") || lower.contains("hurt")
                || lower.contains("tick") || lower.contains("timer") || lower.contains("cooldown")) {
            return false;
        }
        return lower.contains("health") || lower.equals("hp") || lower.endsWith("_hp")
                || lower.startsWith("hp_") || lower.contains("life") || lower.contains("blood")
                || lower.contains("vital") || lower.contains("shield");
    }

    private static void recordCustomZeroedForCloneWatch(ServerLevel level, LivingEntity living, DiscoveryGraph graph) {
        Vec3 pos = StealthEscalation.rawEntityPos(living);
        if (pos == null) {
            try {
                pos = living.position();
            } catch (Throwable ignored) {
                pos = Vec3.ZERO;
            }
        }
        long now = level.getGameTime();
        long expiry = now + CLONE_WATCH_TICKS;
        Class<?> cls = living.getClass();
        synchronized (RECENT_CUSTOM_ZEROED) {
            RECENT_CUSTOM_ZEROED.removeIf(r -> r.level == level && r.entityClass == cls);
            if (RECENT_CUSTOM_ZEROED.size() >= 32) {
                RECENT_CUSTOM_ZEROED.remove(0);
            }
            RECENT_CUSTOM_ZEROED.add(new RecentZeroRecord(level, cls, pos, now, expiry, graph));
        }
    }

    static void maintainZeroedHealthTick(ServerLevel level) {
        if (level == null || !NocConfig.zeroHealthEnabled()) {
            return;
        }
        CombatHooks.forEachZeroedHealthLive(entity -> {
            if (!(entity instanceof LivingEntity living)
                    || living.isRemoved() || living.level() != level || CombatHooks.isRetired(living)) {
                return;
            }
            boolean customNonVanilla = !CombatHooks.isRealPlayer(living)
                    && !StealthEscalation.isTrustedVanillaClass(living.getClass());
            TrackedState state = TRACKED_ZEROED.computeIfAbsent(
                    living, ignored -> new TrackedState(customNonVanilla ? discover(living) : null));
            StealthEscalation.runZeroHealthWrite(() -> {
                StealthEscalation.invokeHealthWriteBridge(living, 0.0F);
                StealthEscalation.forceZeroSynchedFloatHealth(living, 0.0F);
                StealthEscalation.scrubZeroHealthInstanceFields(living);
                CombatKernel.zeroTargetBossEventProgress(living);
                if (customNonVanilla) {
                    zeroExternalStorage(living, state.graph);
                }
                return Boolean.TRUE;
            });
            if (customNonVanilla && !state.hotForced && hasResistanceProbe(living)) {
                state.hotForced = true;
                ensureHotZeroHealthWeave(living, state.graph, true);
            }
            state.ticksZeroed++;
            if (customNonVanilla && !state.exitCompleted && state.ticksZeroed >= 2) {
                int targetDeathTime = Math.min(20, state.ticksZeroed);
                if (living.deathTime < targetDeathTime) {
                    living.deathTime = targetDeathTime;
                    StealthEscalation.writeField(living, "f_20919_", "deathTime", Integer.valueOf(targetDeathTime));
                }
                if (living.deathTime >= 20 || state.ticksZeroed >= 20) {
                    state.exitCompleted = true;
                    CombatKernel.completeBlockedZeroHealthExit(level, living);
                    disarmNativeZeroHealthLocks(living);
                }
            }
        });

        List<RecentZeroRecord> activeForLevel = null;
        List<Class<?>> expiredClasses = null;
        long now = level.getGameTime();
        synchronized (RECENT_CUSTOM_ZEROED) {
            for (Iterator<RecentZeroRecord> it = RECENT_CUSTOM_ZEROED.iterator(); it.hasNext(); ) {
                RecentZeroRecord rec = it.next();
                if (now > rec.expiryGameTime) {
                    it.remove();
                    if (expiredClasses == null) expiredClasses = new ArrayList<>(2);
                    expiredClasses.add(rec.entityClass);
                } else if (rec.level == level) {
                    if (activeForLevel == null) activeForLevel = new ArrayList<>(4);
                    activeForLevel.add(rec);
                }
            }
            if (expiredClasses != null && NativeBridge.isReady()) {
                for (Class<?> expCls : expiredClasses) {
                    boolean stillActive = false;
                    for (RecentZeroRecord rec : RECENT_CUSTOM_ZEROED) {
                        if (rec.entityClass == expCls) {
                            stillActive = true;
                            break;
                        }
                    }
                    if (!stillActive) {
                        NativeBridge.untagZeroHealthCloneClass(expCls);
                    }
                }
            }
        }
        if (NativeBridge.isReady()) {
            drainNativeZeroHealthClones(level);
        }
        if (activeForLevel != null && !activeForLevel.isEmpty()) {
            interceptProxyRespawnClones(level, activeForLevel, now);
        }
    }

    private static void drainNativeZeroHealthClones(ServerLevel level) {
        Object[] clones = NativeBridge.drainCaughtZeroHealthClones(level);
        if (clones == null || clones.length == 0) {
            return;
        }
        for (Object obj : clones) {
            if (!(obj instanceof LivingEntity clone) || clone.isRemoved()
                    || CombatHooks.isRealPlayer(clone) || CombatHooks.isZeroedHealth(clone)
                    || CombatHooks.isRetired(clone)) {
                continue;
            }
            CombatHooks.mark("zero_health.native_alloc_clone_caught");
            DiscoveryGraph graph = discover(clone);
            detachHost(clone, graph, true);
            CombatKernel.zeroHealthOnly(level, null, clone);
            ensureHotZeroHealthWeave(clone, graph, true);
            CombatHooks.mark("zero_health.dynamic_clone_intercepted");
        }
    }

    private static void interceptProxyRespawnClones(ServerLevel level, List<RecentZeroRecord> records, long now) {
        List<LivingEntity> detectedClones = null;
        List<DiscoveryGraph> cloneGraphs = null;
        try {
            for (var entity : level.getAllEntities()) {
                if (!(entity instanceof LivingEntity cand) || cand.isRemoved()
                        || CombatHooks.isRealPlayer(cand) || CombatHooks.isZeroedHealth(cand)
                        || CombatHooks.isRetired(cand)) {
                    continue;
                }
                for (RecentZeroRecord rec : records) {
                    if (cand.getClass() == rec.entityClass && cand.distanceToSqr(rec.pos) <= 4096.0D) {
                        boolean linkedClone = (now - rec.zeroedGameTime) <= 5L
                                || detachHost(cand, rec.graph, true) > 0;
                        if (!linkedClone) continue;
                        if (detectedClones == null) {
                            detectedClones = new ArrayList<>(4);
                            cloneGraphs = new ArrayList<>(4);
                        }
                        detectedClones.add(cand);
                        cloneGraphs.add(rec.graph);
                        rec.expiryGameTime = Math.max(rec.expiryGameTime, now + 40L);
                        break;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        if (detectedClones == null) return;
        for (int i = 0; i < detectedClones.size(); i++) {
            LivingEntity clone = detectedClones.get(i);
            DiscoveryGraph graph = cloneGraphs.get(i);
            detachHost(clone, graph, true);
            CombatKernel.zeroHealthOnly(level, null, clone);
            ensureHotZeroHealthWeave(clone, graph, true);
            CombatHooks.mark("zero_health.dynamic_clone_intercepted");
        }
    }
}
