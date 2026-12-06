package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TimerTask;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import net.minecraft.nbt.CompoundTag;
import net.minecraft.server.level.ServerBossEvent;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.EntityType;
import net.minecraft.world.level.Level;

/** Deep static container, renderer cache, wrapper closure, ThreadLocal, and ghost-entity sweepers. */
final class StealthContainerSweep {
    private static final long GHOST_SCAN_COOLDOWN_NANOS = 250_000_000L;
    static volatile long lastGhostScanNanos = Long.MIN_VALUE;
    static volatile Level lastGhostScanLevel;
    static volatile List<Entity> lastGhostScanResult = List.of();

    private static volatile long threadLocalsOffset = -1L;
    private static volatile long threadLocalMapTableOffset = -1L;
    private static volatile long threadLocalEntryValueOffset = -1L;
    private static volatile boolean threadLocalOffsetsInitAttempted;
    private static volatile boolean timerDelayerInitAttempted;
    private static volatile Class<?> timerThreadClass;
    private static volatile long timerThreadQueueOffset = -1L;
    private static volatile long taskQueueArrayOffset = -1L;
    private static volatile Object delayerBase;
    private static volatile long delayerOffset = -1L;
    private static volatile ScheduledThreadPoolExecutor cachedDelayerExecutor;

    private StealthContainerSweep() {}

    private static void removeFromCollectionForcefully(Collection<?> col, Object controller, Object target) {
        try {
            if (controller != null) col.remove(controller);
            if (target != null && target != controller) col.remove(target);
        } catch (Throwable ignored) {
        }
        if (!(col instanceof ArrayList<?> list)) {
            return;
        }
        if (StealthReflection.arrayListDataOffset > 0L
                && StealthReflection.arrayListSizeOffset > 0L
                && StealthReflection.mhGetInt != null
                && StealthReflection.mhPutInt != null) {
            try {
                synchronized (list) {
                    Object rawData = StealthReflection.mhGetObject.invoke(
                            StealthReflection.unsafeInstance, list, StealthReflection.arrayListDataOffset);
                    if (rawData instanceof Object[] data) {
                        int size = (int) StealthReflection.mhGetInt.invoke(
                                StealthReflection.unsafeInstance, list, StealthReflection.arrayListSizeOffset);
                        int limit = Math.min(size, data.length);
                        int w = 0;
                        for (int r = 0; r < limit; r++) {
                            Object item = data[r];
                            if (item == controller || item == target) {
                                continue;
                            }
                            if (w != r) {
                                data[w] = item;
                            }
                            w++;
                        }
                        if (w != limit) {
                            Arrays.fill(data, w, limit, null);
                            StealthReflection.mhPutInt.invoke(
                                    StealthReflection.unsafeInstance, list, StealthReflection.arrayListSizeOffset, w);
                            return;
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        try {
            synchronized (list) {
                for (int i = list.size() - 1; i >= 0; i--) {
                    Object item = list.get(i);
                    if (item == controller || item == target) {
                        list.remove(i);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    static void purgeEntityFromStaticContainers(Entity target) {
        purgeEntityFromStaticContainers(target, false);
    }

    static void purgeEntityFromStaticContainersNow(Entity target) {
        purgeEntityFromStaticContainers(target, true);
    }

    private static void purgeEntityFromStaticContainers(Entity target, boolean bypassCooldown) {
        if (target == null || !StealthReflection.ensureUnsafe()) return;
        Class<?> cls = target.getClass();
        if (!bypassCooldown && !StealthDisarmEngine.tryAcquireSubSweepWindow(
                StealthDisarmEngine.LAST_STATIC_PURGE_NANOS, cls,
                StealthDisarmEngine.PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS)) {
            return;
        }
        Long prevDeadline = StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.get();
        StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.set(
                Long.valueOf(System.nanoTime() + StealthDisarmEngine.MAX_SWEEP_BUDGET_NANOS));
        try {
            Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
            purgeControllerFromRegistries(cls, null, target, matchedWrappers);
            String pkg = StealthReflection.modPackagePrefix(cls.getName());
            if (pkg == null) {
                for (Class<?> cur = cls.getSuperclass(); cur != null && cur != Object.class; cur = cur.getSuperclass()) {
                    pkg = StealthReflection.modPackagePrefix(cur.getName());
                    if (pkg != null) break;
                }
            }
            purgeThreadLocalsAndLambdas(target, target.getUUID(), pkg, matchedWrappers);
        } finally {
            StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.set(prevDeadline);
        }
    }

    static int sweepThirdPartyStaticAndBusRefs(Object target, Object excludedRoots) {
        if (target == null || !StealthReflection.ensureUnsafe()
                || StealthReflection.mhStaticFieldBase == null
                || StealthReflection.mhStaticFieldOffset == null
                || StealthReflection.mhGetObject == null
                || StealthReflection.mhPutObject == null) {
            return 0;
        }
        Long prevDeadline = StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.get();
        StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.set(
                Long.valueOf(System.nanoTime() + StealthDisarmEngine.MAX_SWEEP_BUDGET_NANOS));
        try {
            Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
            if (excludedRoots instanceof Object[] arr) {
                for (Object root : arr) {
                    if (root != null) visited.add(root);
                }
            } else if (excludedRoots != null) {
                visited.add(excludedRoots);
            }
            Entity targetEntity = target instanceof Entity e ? e : null;
            UUID targetUuid = StealthReflection.rawEntityUuid(targetEntity);
            if (targetUuid == null && targetEntity != null) {
                targetUuid = targetEntity.getUUID();
            }
            Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
            Set<Class<?>> candidateClasses = Collections.newSetFromMap(new IdentityHashMap<>());
            Class<?>[] loadedModClasses = NativeBridge.standardLoadedModClasses();
            if (loadedModClasses != null) {
                for (Class<?> cls : loadedModClasses) {
                    if (cls != null && !StealthReflection.isSystemOrEngineClass(cls)) {
                        candidateClasses.add(cls);
                    }
                }
            }
            for (Class<?> sus : StealthDisarmEngine.SUSPICIOUS_CALLERS) {
                if (sus != null && !StealthReflection.isSystemOrEngineClass(sus)) {
                    candidateClasses.add(sus);
                }
            }
            if (targetEntity != null && !StealthReflection.isSystemOrEngineClass(targetEntity.getClass())) {
                candidateClasses.add(targetEntity.getClass());
            }

            List<Class<?>> prioritized = new ArrayList<>(candidateClasses);
            prioritized.sort((a, b) -> Integer.compare(
                    StealthFieldScrub.computeStaticRiskWeight(b), StealthFieldScrub.computeStaticRiskWeight(a)));
            StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.set(
                    Long.valueOf(System.nanoTime() + StealthDisarmEngine.MAX_SWEEP_BUDGET_NANOS));
            int detached = 0;
            for (Class<?> cls : prioritized) {
                if (visited.size() >= StealthDisarmEngine.MAX_BFS_VISITED_NODES
                        || System.nanoTime() > StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.get().longValue()) {
                    break;
                }
                detached += sweepClassStaticReferences(cls, target, targetEntity, targetUuid, visited, matchedWrappers);
            }

            try {
                ConcurrentHashMap<?, ?> listeners = StealthReflection.resolveEventBusListeners();
                if (listeners != null && !listeners.isEmpty()) {
                    for (Object listener : listeners.keySet()) {
                        if (visited.size() >= StealthDisarmEngine.MAX_BFS_VISITED_NODES
                                || System.nanoTime() > StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.get().longValue()) {
                            break;
                        }
                        if (listener == null || listener instanceof Class<?> || visited.contains(listener)) {
                            continue;
                        }
                        if (StealthReflection.isSystemOrEngineClass(listener.getClass())) {
                            continue;
                        }
                        int before = matchedWrappers.size();
                        purgeNodeRecursive(listener, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
                        detached += Math.max(0, matchedWrappers.size() - before);
                    }
                }
            } catch (Throwable ignored) {
            }
            return detached;
        } finally {
            StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.set(prevDeadline);
        }
    }

    static int sweepRendererMapCaches(Map<?, ?> rendererMap, Object target, Entity targetEntity,
            UUID targetUuid, String targetModPkg, Object... excludedRoots) {
        if (rendererMap == null || rendererMap.isEmpty() || target == null || !StealthReflection.ensureUnsafe()) {
            return 0;
        }
        if (targetEntity != null && !StealthDisarmEngine.tryAcquireSubSweepWindow(
                StealthDisarmEngine.LAST_RENDERER_SWEEP_NANOS, targetEntity.getClass(),
                StealthDisarmEngine.PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS)) {
            return 0;
        }
        Long prevDeadline = StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.get();
        StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.set(
                Long.valueOf(System.nanoTime() + StealthDisarmEngine.MAX_SWEEP_BUDGET_NANOS));
        try {
            Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
            if (excludedRoots != null) {
                for (Object root : excludedRoots) {
                    if (root != null) {
                        visited.add(root);
                    }
                }
            }
            Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
            Object directRenderer = null;
            if (targetEntity != null) {
                try {
                    directRenderer = rendererMap.get(targetEntity.getType());
                } catch (Throwable ignored) {
                }
            }
            Set<Object> candidates = Collections.newSetFromMap(new IdentityHashMap<>());
            if (directRenderer != null) {
                candidates.add(directRenderer);
            }
            try {
                for (Object value : rendererMap.values()) {
                    if (value != null) {
                        candidates.add(value);
                    }
                }
            } catch (Throwable ignored) {
            }
            int detached = 0;
            Set<Class<?>> sweptClasses = Collections.newSetFromMap(new IdentityHashMap<>());
            for (Object renderer : candidates) {
                if (renderer == null || visited.contains(renderer)) {
                    continue;
                }
                Class<?> rCls = renderer.getClass();
                boolean shouldSweep = (renderer == directRenderer && !StealthReflection.isTrustedVanillaClass(rCls))
                        || (!StealthReflection.isSystemOrEngineClass(rCls)
                                && (StealthDisarmEngine.isDisarmedClassFast(rCls)
                                        || (targetModPkg != null
                                                && targetModPkg.equals(StealthReflection.modPackagePrefix(rCls.getName())))
                                        || StealthReflection.isDisguisedFrameworkClass(rCls)));
                if (!shouldSweep) {
                    continue;
                }
                detached += sweepRendererInstanceCaches(
                        renderer, rCls, target, targetEntity, targetUuid, visited, matchedWrappers);
                if (sweptClasses.add(rCls)) {
                    detached += sweepClassStaticReferences(
                            rCls, target, targetEntity, targetUuid, visited, matchedWrappers);
                }
            }
            return detached;
        } finally {
            StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.set(prevDeadline);
        }
    }

    private static int sweepRendererInstanceCaches(Object renderer, Class<?> rCls, Object target,
            Entity targetEntity, UUID targetUuid, Set<Object> visited, Set<Object> matchedWrappers) {
        int containerBefore = 0;
        List<Field> directContainers = null;
        for (Class<?> cur = rCls; cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEngineClass(cur); cur = cur.getSuperclass()) {
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                    continue;
                }
                long off = StealthReflection.objectFieldOffset(f);
                Object val = StealthReflection.readObjectFieldAny(renderer, f, off);
                if (val instanceof Collection<?> col) {
                    containerBefore += safeCollectionSize(col);
                    if (directContainers == null) directContainers = new ArrayList<>(4);
                    directContainers.add(f);
                } else if (val instanceof Map<?, ?> map) {
                    containerBefore += safeMapSize(map);
                    if (directContainers == null) directContainers = new ArrayList<>(4);
                    directContainers.add(f);
                }
            }
        }
        int wrappersBefore = matchedWrappers.size();
        boolean directMatched = purgeNodeRecursive(
                renderer, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
        int detached = Math.max(0, matchedWrappers.size() - wrappersBefore);
        if (detached == 0 && directMatched) {
            detached = 1;
        }
        if (directContainers != null) {
            int containerAfter = 0;
            for (Field f : directContainers) {
                long off = StealthReflection.objectFieldOffset(f);
                Object val = StealthReflection.readObjectFieldAny(renderer, f, off);
                if (val instanceof Collection<?> col) {
                    containerAfter += safeCollectionSize(col);
                } else if (val instanceof Map<?, ?> map) {
                    containerAfter += safeMapSize(map);
                }
            }
            detached += Math.max(0, containerBefore - containerAfter);
        }
        return detached;
    }

    private static int sweepClassStaticReferences(Class<?> cls, Object target, Entity targetEntity, UUID targetUuid,
            Set<Object> visited, Set<Object> matchedWrappers) {
        Field[] fields;
        try {
            fields = cls.getDeclaredFields();
        } catch (Throwable ignored) {
            return 0;
        }
        int detached = 0;
        for (Field f : fields) {
            int mod = f.getModifiers();
            if (!Modifier.isStatic(mod) || f.isSynthetic() || f.getType().isPrimitive()) {
                continue;
            }
            try {
                Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, f);
                long sOff = (long) StealthReflection.mhStaticFieldOffset.invoke(StealthReflection.unsafeInstance, f);
                if (base == null || sOff <= 0L) continue;
                Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, sOff);
                if (val == null || visited.contains(val)) continue;
                if (val == target || (targetUuid != null && targetUuid.equals(val))) {
                    if (!Modifier.isFinal(mod)) {
                        StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, base, sOff, null);
                        detached++;
                    }
                    continue;
                }
                if (val instanceof java.util.concurrent.atomic.AtomicReference<?> atom) {
                    Object inner = atom.get();
                    if (inner == target || (targetUuid != null && targetUuid.equals(inner))) {
                        if (clearAtomicReference(atom, inner)) {
                            detached++;
                        }
                        continue;
                    }
                    if (inner != null) {
                        int beforeW = matchedWrappers.size();
                        if (purgeNodeRecursive(inner, target, targetEntity, targetUuid, visited, matchedWrappers, 0)
                                && clearAtomicReference(atom, inner)) {
                            detached++;
                        }
                        detached += Math.max(0, matchedWrappers.size() - beforeW);
                    }
                    continue;
                }
                if (val instanceof Collection<?> col) {
                    int before = safeCollectionSize(col);
                    purgeNodeRecursive(col, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
                    detached += Math.max(0, before - safeCollectionSize(col));
                } else if (val instanceof Map<?, ?> map) {
                    int before = safeMapSize(map);
                    purgeNodeRecursive(map, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
                    detached += Math.max(0, before - safeMapSize(map));
                } else if (isTraversableContainerOrWrapper(val)) {
                    int beforeW = matchedWrappers.size();
                    boolean matched = purgeNodeRecursive(
                            val, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
                    detached += Math.max(0, matchedWrappers.size() - beforeW);
                    if (matched && !Modifier.isFinal(mod)) {
                        StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, base, sOff, null);
                        detached++;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return detached;
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static boolean clearAtomicReference(java.util.concurrent.atomic.AtomicReference<?> atom, Object expected) {
        return ((java.util.concurrent.atomic.AtomicReference) atom).compareAndSet(expected, null);
    }

    private static int safeCollectionSize(Collection<?> col) {
        try {
            return col.size();
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static int safeMapSize(Map<?, ?> map) {
        try {
            return map.size();
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static void purgeControllerFromRegistries(Class<?> ctrlCls, Object controller, Entity target,
            Set<Object> matchedWrappers) {
        if (StealthReflection.mhStaticFieldBase == null || StealthReflection.mhStaticFieldOffset == null) return;
        UUID targetUuid = StealthReflection.rawEntityUuid(target);
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Field sf : StealthReflection.SIBLING_STATIC_COLLECTION_CACHE.get(ctrlCls)) {
            try {
                Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, sf);
                long sOff = (long) StealthReflection.mhStaticFieldOffset.invoke(StealthReflection.unsafeInstance, sf);
                if (base == null || sOff <= 0L) continue;
                Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, sOff);
                if (val == null) continue;
                if (val == controller || val == target) {
                    StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, base, sOff, null);
                    continue;
                }
                purgeNodeRecursive(val, controller, target, targetUuid, visited, matchedWrappers, 0);
            } catch (Throwable ignored) {
            }
        }
    }

    private static boolean isClosureOrTask(Object obj, Class<?> cls) {
        if (cls == null) return false;
        String name = cls.getName();
        return cls.isHidden()
                || name.contains("$$Lambda$")
                || name.startsWith("java.lang.invoke.BoundMethodHandle")
                || obj instanceof java.util.concurrent.Future<?>
                || obj instanceof Runnable
                || obj instanceof java.util.concurrent.Callable<?>;
    }

    private static boolean isTraversableContainerOrWrapper(Object obj) {
        if (obj == null) return false;
        if (obj instanceof Collection<?> || obj instanceof Map<?, ?> || obj instanceof Object[]) {
            return true;
        }
        if (obj instanceof Entity || obj instanceof Level || obj instanceof Class<?>
                || obj instanceof ClassLoader || obj instanceof Thread || obj instanceof ByteBuffer) {
            return false;
        }
        Class<?> cls = obj.getClass();
        if (cls.isEnum() || cls.isPrimitive() || cls.isArray()) return false;
        if (isClosureOrTask(obj, cls)) return true;
        return obj instanceof Iterable<?> || !StealthReflection.isSystemOrEngineClass(cls);
    }

    private static boolean purgeNodeRecursive(Object node, Object controller, Entity target,
            UUID targetUuid, Set<Object> visited, Set<Object> matchedWrappers, int depth) {
        if (node == null || depth > 4 || !isTraversableContainerOrWrapper(node)) return false;
        if (visited.size() >= StealthDisarmEngine.MAX_BFS_VISITED_NODES
                || System.nanoTime() > StealthDisarmEngine.CURRENT_SWEEP_DEADLINE.get().longValue()) {
            return false;
        }
        if (!visited.add(node)) return false;
        if (node instanceof Collection<?> col) {
            removeFromCollectionForcefully(col, controller, target);
            List<Object> extraDrop = null;
            try {
                for (Object item : col) {
                    if (item == null || item == controller || item == target) continue;
                    if ((targetUuid != null && targetUuid.equals(item))
                            || isWrapperMatchedOrPurged(
                                    item, controller, target, targetUuid, visited, matchedWrappers, depth + 1)) {
                        if (extraDrop == null) extraDrop = new ArrayList<>(4);
                        extraDrop.add(item);
                    }
                }
                if (extraDrop != null) {
                    for (Object drop : extraDrop) {
                        removeFromCollectionForcefully(col, drop, drop);
                    }
                }
            } catch (Throwable ignored) {
            }
            return false;
        }
        if (node instanceof Map<?, ?> map) {
            try {
                map.remove(controller);
                if (target != null) map.remove(target);
                if (targetUuid != null) map.remove(targetUuid);
                map.values().removeIf(v -> v == controller || v == target
                        || (targetUuid != null && targetUuid.equals(v))
                        || (v instanceof java.lang.ref.Reference<?> ref
                                && (ref.get() == controller || ref.get() == target
                                        || (targetUuid != null && targetUuid.equals(ref.get()))))
                        || (v != null && isWrapperMatchedOrPurged(
                                v, controller, target, targetUuid, visited, matchedWrappers, depth + 1)));
            } catch (Throwable ignored) {
            }
            return false;
        }
        if (node instanceof Object[] arr) {
            int limit = Math.min(arr.length, 4096);
            for (int i = 0; i < limit; i++) {
                Object elem = arr[i];
                if (elem == null) continue;
                if (elem == controller || elem == target || (targetUuid != null && targetUuid.equals(elem))) {
                    arr[i] = null;
                    continue;
                }
                if (isWrapperMatchedOrPurged(
                        elem, controller, target, targetUuid, visited, matchedWrappers, depth + 1)) {
                    arr[i] = null;
                }
            }
            return false;
        }
        return isWrapperMatchedOrPurged(node, controller, target, targetUuid, visited, matchedWrappers, depth);
    }

    private static boolean isWrapperMatchedOrPurged(Object candidate, Object controller, Entity target,
            UUID targetUuid, Set<Object> visited, Set<Object> matchedWrappers, int depth) {
        if (candidate == null || candidate == target || candidate == controller) {
            return candidate == target || candidate == controller;
        }
        if (matchedWrappers != null && matchedWrappers.contains(candidate)) {
            return true;
        }
        if (candidate instanceof Collection<?> || candidate instanceof Map<?, ?> || candidate instanceof Object[]) {
            purgeNodeRecursive(candidate, controller, target, targetUuid, visited, matchedWrappers, depth);
            return false;
        }
        if (!isTraversableContainerOrWrapper(candidate)) return false;

        Class<?> cls = candidate.getClass();
        boolean isClosure = isClosureOrTask(candidate, cls);
        boolean directMatch = false;
        long msb = targetUuid != null ? targetUuid.getMostSignificantBits() : 0L;
        long lsb = targetUuid != null ? targetUuid.getLeastSignificantBits() : 0L;
        List<long[]> candidateLongArrays = null;

        for (Class<?> cur = cls; cur != null && cur != Object.class
                && (isClosure || !StealthReflection.isSystemOrEngineClass(cur));
             cur = cur.getSuperclass()) {
            String curName = cur.getName();
            if (isClosure && StealthReflection.isSystemOrEngineClass(cur)
                    && !curName.startsWith("java.lang.invoke.BoundMethodHandle")
                    && !curName.startsWith("java.util.concurrent.FutureTask")
                    && !curName.startsWith("java.util.concurrent.Executors$")
                    && !curName.startsWith("java.util.concurrent.ScheduledThreadPoolExecutor")) {
                continue;
            }
            for (Field f : cur.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                long off = StealthReflection.objectFieldOffset(f);
                Object val = StealthReflection.readObjectFieldAny(candidate, f, off);
                if (val == null) continue;
                if (val == target || val == controller || (targetUuid != null && targetUuid.equals(val))) {
                    directMatch = true;
                    StealthReflection.writeObjectFieldAny(candidate, f, off, null);
                } else if (val instanceof java.util.concurrent.atomic.AtomicReference<?> atom) {
                    Object inner = atom.get();
                    if (inner == target || inner == controller || (targetUuid != null && targetUuid.equals(inner))) {
                        directMatch = true;
                        clearAtomicReference(atom, inner);
                    }
                } else if (val instanceof java.lang.ref.Reference<?> ref) {
                    Object inner = ref.get();
                    if (inner == target || inner == controller || (targetUuid != null && targetUuid.equals(inner))) {
                        directMatch = true;
                        ref.clear();
                    }
                } else if (val instanceof Optional<?> opt) {
                    Object inner = opt.orElse(null);
                    if (inner == target || inner == controller || (targetUuid != null && targetUuid.equals(inner))) {
                        directMatch = true;
                        StealthReflection.writeObjectFieldAny(candidate, f, off, Optional.empty());
                    }
                } else if (val instanceof java.util.concurrent.atomic.AtomicReferenceArray<?> atomArr) {
                    int limit = Math.min(atomArr.length(), 4096);
                    for (int idx = 0; idx < limit; idx++) {
                        Object inner = atomArr.get(idx);
                        if (inner == target || inner == controller || (targetUuid != null && targetUuid.equals(inner))) {
                            directMatch = true;
                            @SuppressWarnings("unchecked")
                            var rawArr = (java.util.concurrent.atomic.AtomicReferenceArray<Object>) atomArr;
                            rawArr.compareAndSet(idx, inner, null);
                        }
                    }
                } else if (targetUuid != null && val instanceof long[] longs) {
                    if (longs.length == 2
                            && ((longs[0] == msb && longs[1] == lsb) || (longs[1] == msb && longs[0] == lsb))) {
                        directMatch = true;
                        StealthReflection.writeObjectFieldAny(candidate, f, off, null);
                    } else if (StealthFieldScrub.scrubPackedUuidLongArray(longs, msb, lsb)) {
                        directMatch = true;
                    } else if (longs.length > 0 && longs.length <= 8192) {
                        if (candidateLongArrays == null) candidateLongArrays = new ArrayList<>(4);
                        candidateLongArrays.add(longs);
                    }
                } else if (depth < 4 && isTraversableContainerOrWrapper(val)) {
                    if (purgeNodeRecursive(val, controller, target, targetUuid, visited, matchedWrappers, depth + 1)) {
                        directMatch = true;
                        StealthReflection.writeObjectFieldAny(candidate, f, off, null);
                    }
                }
            }
        }
        if (targetUuid != null && candidateLongArrays != null
                && StealthFieldScrub.scrubSplitUuidLongArrays(candidateLongArrays, msb, lsb)) {
            directMatch = true;
        }
        if (directMatch) {
            if (candidate instanceof java.util.concurrent.Future<?> future) {
                try {
                    future.cancel(true);
                    CombatHooks.mark("stealth.future_canceled");
                } catch (Throwable ignored) {
                }
            }
            if (matchedWrappers != null) {
                matchedWrappers.add(candidate);
            }
            sterilizeWrapperSnapshot(candidate, cls);
            CombatHooks.mark("stealth.wrapper_sterilized");
        }
        return directMatch;
    }

    /** Wipes snapshot recreation state (EntityType, Level, NBT tags, transforms, arrays) on confirmed holders/closures. */
    private static void sterilizeWrapperSnapshot(Object wrapper, Class<?> wrapperCls) {
        if (wrapper == null || wrapperCls == null || !StealthReflection.ensureUnsafe()) return;
        if (wrapper instanceof java.util.concurrent.Future<?> future) {
            try {
                future.cancel(true);
            } catch (Throwable ignored) {
            }
        }
        boolean isClosure = isClosureOrTask(wrapper, wrapperCls);
        for (Class<?> cur = wrapperCls; cur != null && cur != Object.class
                && (isClosure || !StealthReflection.isSystemOrEngineClass(cur)); cur = cur.getSuperclass()) {
            String curName = cur.getName();
            if (isClosure && StealthReflection.isSystemOrEngineClass(cur)
                    && !curName.startsWith("java.lang.invoke.BoundMethodHandle")
                    && !curName.startsWith("java.util.concurrent.FutureTask")
                    && !curName.startsWith("java.util.concurrent.Executors$")
                    && !curName.startsWith("java.util.concurrent.ScheduledThreadPoolExecutor")) {
                continue;
            }
            for (Field f : cur.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers())) continue;
                Class<?> ft = f.getType();
                long off = StealthReflection.objectFieldOffset(f);
                if (off <= 0L) continue;
                if (ft.isPrimitive()) {
                    String fn = f.getName().toLowerCase(Locale.ROOT);
                    try {
                        if (ft == boolean.class && (fn.contains("dead") || fn.contains("remove")
                                || fn.contains("discard"))) {
                            StealthReflection.mhPutBoolean.invoke(StealthReflection.unsafeInstance, wrapper, off, true);
                        } else if (ft == boolean.class && fn.contains("alive")) {
                            StealthReflection.mhPutBoolean.invoke(
                                    StealthReflection.unsafeInstance, wrapper, off, false);
                        } else if (ft == int.class && (fn.contains("eid") || fn.contains("id"))) {
                            StealthReflection.mhPutInt.invoke(StealthReflection.unsafeInstance, wrapper, off, -1);
                        }
                    } catch (Throwable ignored) {
                    }
                    continue;
                }
                Object val;
                try {
                    val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, wrapper, off);
                } catch (Throwable ignored) {
                    continue;
                }
                if (val == null) continue;
                if (val instanceof ServerBossEvent boss) {
                    try {
                        boss.setVisible(false);
                        boss.removeAllPlayers();
                    } catch (Throwable ignored) {
                    }
                }
                if (val instanceof long[] la && la.length <= 4096) {
                    Arrays.fill(la, 0L);
                } else if (val instanceof int[] ia && ia.length <= 4096) {
                    Arrays.fill(ia, 0);
                } else if (val instanceof double[] da && da.length <= 4096) {
                    Arrays.fill(da, 0.0D);
                } else if (val instanceof float[] fa && fa.length <= 4096) {
                    Arrays.fill(fa, 0.0F);
                }
                boolean wipeRef = isClosure
                        || val instanceof Entity || val instanceof EntityType<?> || val instanceof Level
                        || val instanceof UUID || val instanceof CompoundTag
                        || val instanceof ServerBossEvent || val instanceof net.minecraft.world.phys.Vec3
                        || val instanceof long[] || val instanceof int[]
                        || ft.getName().contains("Vector") || val instanceof String
                        || (val instanceof Object[] && !(val instanceof Entity[]));
                if (wipeRef) {
                    try {
                        StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, wrapper, off, null);
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
        if (NativeBridge.isReady()) {
            if (isClosure) {
                NativeBridge.neutralizeHiddenMethods(wrapperCls, false);
            } else if (Modifier.isFinal(wrapperCls.getModifiers())) {
                StealthDisarmEngine.neutralizeControllerClassMethods(wrapperCls);
            } else {
                KlassShadow.shadowInstance(wrapper);
            }
        }
    }

    /** Neutralizes non-Entity controller proxies attached to custom entities (e.g. off-world tick/render drivers). */
    static void disarmAttachedControllers(Entity target, boolean hasNativeBridge) {
        if (target == null || !StealthReflection.ensureUnsafe()) return;
        String targetPkg = StealthReflection.modPackagePrefix(target.getClass().getName());
        if (targetPkg == null) return;
        for (Class<?> cur = target.getClass();
             cur != null && cur != Object.class && !StealthReflection.isSystemOrEnginePackage(cur.getName());
             cur = cur.getSuperclass()) {
            for (Field f : cur.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive() || f.getType().isArray()) {
                    continue;
                }
                if (Entity.class.isAssignableFrom(f.getType()) || Level.class.isAssignableFrom(f.getType())) {
                    continue;
                }
                long off = StealthReflection.objectFieldOffset(f);
                if (off <= 0L) continue;
                Object candidate;
                try {
                    candidate = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, target, off);
                } catch (Throwable ignored) {
                    continue;
                }
                if (candidate == null || candidate == target) continue;
                Class<?> ctrlCls = candidate.getClass();
                String ctrlName = ctrlCls.getName();
                if (StealthReflection.isSystemOrEnginePackage(ctrlName) || ctrlCls.isEnum() || ctrlCls.isArray()
                        || candidate instanceof Collection<?> || candidate instanceof Map<?, ?>) {
                    continue;
                }
                String ctrlPkg = StealthReflection.modPackagePrefix(ctrlName);
                if (!targetPkg.equals(ctrlPkg)) continue;

                boolean pointsBackToTarget = false;
                List<Long> backRefOffsets = new ArrayList<>(2);
                List<Long> bossOffsets = new ArrayList<>(2);
                List<ServerBossEvent> bossEvents = new ArrayList<>(2);
                for (Class<?> cc = ctrlCls;
                     cc != null && cc != Object.class && !StealthReflection.isSystemOrEnginePackage(cc.getName());
                     cc = cc.getSuperclass()) {
                    for (Field cf : cc.getDeclaredFields()) {
                        if (Modifier.isStatic(cf.getModifiers()) || cf.getType().isPrimitive()) continue;
                        long cOff = StealthReflection.objectFieldOffset(cf);
                        if (cOff <= 0L) continue;
                        try {
                            Object val = StealthReflection.mhGetObject.invoke(
                                    StealthReflection.unsafeInstance, candidate, cOff);
                            if (val == target || (val instanceof UUID u && target.getUUID().equals(u))) {
                                pointsBackToTarget = true;
                                backRefOffsets.add(Long.valueOf(cOff));
                            } else if (val instanceof ServerBossEvent boss) {
                                bossOffsets.add(Long.valueOf(cOff));
                                bossEvents.add(boss);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
                if (!pointsBackToTarget) continue;

                for (Long bOff : backRefOffsets) {
                    try {
                        StealthReflection.mhPutObject.invoke(
                                StealthReflection.unsafeInstance, candidate, bOff.longValue(), null);
                    } catch (Throwable ignored) {
                    }
                }
                for (int i = 0; i < bossEvents.size(); i++) {
                    try {
                        ServerBossEvent boss = bossEvents.get(i);
                        boss.setVisible(false);
                        boss.removeAllPlayers();
                        StealthReflection.mhPutObject.invoke(
                                StealthReflection.unsafeInstance, candidate, bossOffsets.get(i).longValue(), null);
                    } catch (Throwable ignored) {
                    }
                }

                for (Class<?> cc = ctrlCls;
                     cc != null && cc != Object.class && !StealthReflection.isSystemOrEnginePackage(cc.getName());
                     cc = cc.getSuperclass()) {
                    for (Field cf : cc.getDeclaredFields()) {
                        if (Modifier.isStatic(cf.getModifiers()) || cf.getType() != boolean.class) continue;
                        String n = cf.getName().toLowerCase(Locale.ROOT);
                        if (n.contains("remove") || n.contains("dead") || n.contains("discard")) {
                            long cOff = StealthReflection.objectFieldOffset(cf);
                            if (cOff > 0L) {
                                try {
                                    StealthReflection.mhPutBoolean.invoke(
                                            StealthReflection.unsafeInstance, candidate, cOff, true);
                                } catch (Throwable ignored) {
                                }
                            }
                        }
                    }
                }
                StealthFieldScrub.applyFieldScrub(candidate, StealthFieldScrub.FIELD_SCRUB_CACHE.get(ctrlCls));
                sterilizeWrapperSnapshot(candidate, ctrlCls);
                purgeControllerFromRegistries(ctrlCls, candidate, target, null);
                if (hasNativeBridge) {
                    if (Modifier.isFinal(ctrlCls.getModifiers()) || ctrlCls.isHidden()) {
                        StealthDisarmEngine.neutralizeControllerClassMethods(ctrlCls);
                    } else {
                        KlassShadow.shadowInstance(candidate);
                    }
                }
                try {
                    StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, target, off, null);
                } catch (Throwable ignored) {
                }
                CombatHooks.mark("stealth.controller_disarmed");
            }
        }
        Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
        purgeControllerFromRegistries(target.getClass(), null, target, matchedWrappers);
        purgeThreadLocalsAndLambdas(target, target.getUUID(), targetPkg, matchedWrappers);
    }

    private static boolean ensureThreadLocalOffsets() {
        if (threadLocalOffsetsInitAttempted) {
            return threadLocalsOffset > 0L && threadLocalMapTableOffset > 0L && threadLocalEntryValueOffset > 0L;
        }
        threadLocalOffsetsInitAttempted = true;
        if (!StealthReflection.ensureUnsafe()) return false;
        try {
            Field tlField = Thread.class.getDeclaredField("threadLocals");
            Class<?> mapCls = Class.forName("java.lang.ThreadLocal$ThreadLocalMap");
            Field tblField = mapCls.getDeclaredField("table");
            Class<?> entryCls = Class.forName("java.lang.ThreadLocal$ThreadLocalMap$Entry");
            Field valField = entryCls.getDeclaredField("value");
            threadLocalsOffset = StealthReflection.objectFieldOffset(tlField);
            threadLocalMapTableOffset = StealthReflection.objectFieldOffset(tblField);
            threadLocalEntryValueOffset = StealthReflection.objectFieldOffset(valField);
            return threadLocalsOffset > 0L && threadLocalMapTableOffset > 0L && threadLocalEntryValueOffset > 0L;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static void purgeThreadLocalsAndLambdas(Entity target, UUID targetUuid, String pkgPrefix,
            Set<Object> matchedWrappers) {
        if (target == null || !ensureThreadLocalOffsets()) return;
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Thread t : Thread.getAllStackTraces().keySet()) {
            if (t == null) continue;
            if (StealthReflection.isProtectedOrSystemThread(t) && !"main".equals(t.getName())
                    && !"Render thread".equals(t.getName()) && !"Server thread".equals(t.getName())) {
                continue;
            }
            try {
                Object map = StealthReflection.mhGetObject.invoke(
                        StealthReflection.unsafeInstance, t, threadLocalsOffset);
                if (map == null) continue;
                Object rawTbl = StealthReflection.mhGetObject.invoke(
                        StealthReflection.unsafeInstance, map, threadLocalMapTableOffset);
                if (!(rawTbl instanceof Object[] entries)) continue;
                for (Object entry : entries) {
                    if (entry == null) continue;
                    Object val = StealthReflection.mhGetObject.invoke(
                            StealthReflection.unsafeInstance, entry, threadLocalEntryValueOffset);
                    if (val == null) continue;
                    if (val == target || (targetUuid != null && targetUuid.equals(val))) {
                        StealthReflection.mhPutObject.invoke(
                                StealthReflection.unsafeInstance, entry, threadLocalEntryValueOffset, null);
                        CombatHooks.mark("stealth.threadlocal_purged");
                    } else if (isWrapperMatchedOrPurged(val, null, target, targetUuid, visited, matchedWrappers, 0)) {
                        StealthReflection.mhPutObject.invoke(
                                StealthReflection.unsafeInstance, entry, threadLocalEntryValueOffset, null);
                        CombatHooks.mark("stealth.threadlocal_purged");
                    } else if (val instanceof Collection<?> || val instanceof Map<?, ?> || val instanceof Object[]) {
                        purgeNodeRecursive(val, null, target, targetUuid, visited, matchedWrappers, 0);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    /** Discovers off-table custom entities held inside EventBus listeners, wrapper fields, or JVM heap. */
    static List<Entity> collectGhostEntities(Level level) {
        if (level == null) return List.of();
        long now = System.nanoTime();
        if (level == lastGhostScanLevel
                && lastGhostScanNanos != Long.MIN_VALUE
                && now - lastGhostScanNanos < GHOST_SCAN_COOLDOWN_NANOS) {
            return lastGhostScanResult;
        }
        List<Entity> out = new ArrayList<>();
        Set<Entity> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        if (NativeBridge.isReady()) {
            for (Entity heapEntity : NativeBridge.findHeapEntities(level, 64)) {
                if (heapEntity != null && heapEntity.level() == level
                        && !heapEntity.isRemoved() && !CombatHooks.isRetired(heapEntity)
                        && seen.add(heapEntity)) {
                    out.add(heapEntity);
                }
            }
        }
        try {
            ConcurrentHashMap<?, ?> listeners = StealthReflection.resolveEventBusListeners();
            if (listeners != null && StealthReflection.ensureUnsafe() && StealthReflection.mhGetObject != null) {
                for (Object key : listeners.keySet()) {
                    if (key == null || key instanceof Class<?>) continue;
                    Class<?> kCls = key.getClass();
                    if (StealthReflection.isSystemOrEnginePackage(kCls.getName())) continue;
                    for (Field f : kCls.getDeclaredFields()) {
                        if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                        long off = StealthReflection.objectFieldOffset(f);
                        if (off <= 0L) continue;
                        Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, key, off);
                        if (val instanceof Entity e && e.level() == level && !e.isRemoved()
                                && !CombatHooks.isRetired(e) && seen.add(e)) {
                            out.add(e);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        lastGhostScanLevel = level;
        lastGhostScanResult = out.isEmpty() ? List.of() : List.copyOf(out);
        lastGhostScanNanos = now;
        return out;
    }

    private static boolean ensureTimerAndDelayerOffsets() {
        if (timerDelayerInitAttempted) {
            return (timerThreadClass != null && timerThreadQueueOffset > 0L && taskQueueArrayOffset > 0L)
                    || (delayerBase != null && delayerOffset > 0L)
                    || cachedDelayerExecutor != null;
        }
        timerDelayerInitAttempted = true;
        if (!StealthReflection.ensureUnsafe()) {
            return false;
        }
        try {
            Class<?> ttCls = Class.forName("java.util.TimerThread", false, null);
            Field ttQueueField = ttCls.getDeclaredField("queue");
            Class<?> tqCls = Class.forName("java.util.TaskQueue", false, null);
            Field tqArrField = tqCls.getDeclaredField("queue");
            timerThreadClass = ttCls;
            timerThreadQueueOffset = StealthReflection.objectFieldOffset(ttQueueField);
            taskQueueArrayOffset = StealthReflection.objectFieldOffset(tqArrField);
        } catch (Throwable ignored) {
        }
        try {
            if (StealthReflection.mhStaticFieldBase != null
                    && StealthReflection.mhStaticFieldOffset != null
                    && StealthReflection.mhGetObject != null) {
                Class<?> delayerCls = Class.forName("java.util.concurrent.CompletableFuture$Delayer", false, null);
                Field delayerField = delayerCls.getDeclaredField("delayer");
                Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, delayerField);
                long off = (long) StealthReflection.mhStaticFieldOffset.invoke(
                        StealthReflection.unsafeInstance, delayerField);
                if (base != null && off > 0L) {
                    delayerBase = base;
                    delayerOffset = off;
                    Object raw = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, off);
                    if (raw instanceof ScheduledThreadPoolExecutor stpe) {
                        cachedDelayerExecutor = stpe;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return (timerThreadClass != null && timerThreadQueueOffset > 0L && taskQueueArrayOffset > 0L)
                || (delayerBase != null && delayerOffset > 0L)
                || cachedDelayerExecutor != null;
    }

    private static Class<?> findOwnedTaskClass(
            Object node, String modPkg, String pkgDot, Set<Object> visited, int depth) {
        if (node == null || depth > 5 || visited.size() >= 64 || !visited.add(node)) {
            return null;
        }
        if (node instanceof Thread || node instanceof ThreadGroup || node instanceof ClassLoader
                || node instanceof Class<?> || node instanceof Module
                || node instanceof java.util.concurrent.Executor
                || node instanceof CharSequence || node instanceof Number || node instanceof Boolean) {
            return null;
        }
        Class<?> cls = node.getClass();
        String clsName = cls.getName();
        if (!StealthReflection.isSystemOrEngineClass(cls)
                && (clsName.startsWith(pkgDot) || clsName.equals(modPkg)
                        || StealthDisarmEngine.isDisarmedClassFast(cls))) {
            return cls;
        }
        if (node instanceof Object[] arr) {
            int limit = Math.min(arr.length, 32);
            for (int i = 0; i < limit; i++) {
                Class<?> hit = findOwnedTaskClass(arr[i], modPkg, pkgDot, visited, depth + 1);
                if (hit != null) {
                    return hit;
                }
            }
            return null;
        }
        if (StealthReflection.mhGetObject == null) {
            return null;
        }
        for (Class<?> cur = cls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                    continue;
                }
                long off = StealthReflection.objectFieldOffset(f);
                if (off <= 0L) {
                    continue;
                }
                try {
                    Object child = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, node, off);
                    Class<?> hit = findOwnedTaskClass(child, modPkg, pkgDot, visited, depth + 1);
                    if (hit != null) {
                        return hit;
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        return null;
    }

    static int purgeDisarmedTimersAndDelayers(String modPkg) {
        if (modPkg == null || modPkg.isEmpty() || StealthReflection.isSystemOrEnginePackage(modPkg)
                || !ensureTimerAndDelayerOffsets()) {
            return 0;
        }
        String pkgDot = modPkg.endsWith(".") ? modPkg : modPkg + ".";
        int totalPurged = 0;
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());

        if (timerThreadClass != null && timerThreadQueueOffset > 0L && taskQueueArrayOffset > 0L
                && StealthReflection.mhGetObject != null) {
            int timerPurged = 0;
            for (Thread t : Thread.getAllStackTraces().keySet()) {
                if (t == null || !timerThreadClass.isInstance(t)) {
                    continue;
                }
                try {
                    Object taskQueue = StealthReflection.mhGetObject.invoke(
                            StealthReflection.unsafeInstance, t, timerThreadQueueOffset);
                    if (taskQueue == null) {
                        continue;
                    }
                    synchronized (taskQueue) {
                        Object rawArr = StealthReflection.mhGetObject.invoke(
                                StealthReflection.unsafeInstance, taskQueue, taskQueueArrayOffset);
                        if (!(rawArr instanceof TimerTask[] tasks)) {
                            continue;
                        }
                        for (TimerTask task : tasks) {
                            if (task == null) {
                                continue;
                            }
                            visited.clear();
                            Class<?> owned = findOwnedTaskClass(task, modPkg, pkgDot, visited, 0);
                            if (owned != null) {
                                try {
                                    task.cancel();
                                } catch (Throwable ignored) {
                                }
                                StealthDisarmEngine.neutralizeTaskRunMethod(owned);
                                timerPurged++;
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            if (timerPurged > 0) {
                CombatHooks.mark("stealth.timer_task_purged");
                totalPurged += timerPurged;
            }
        }

        ScheduledThreadPoolExecutor delayer = cachedDelayerExecutor;
        if (delayer == null && delayerBase != null && delayerOffset > 0L && StealthReflection.mhGetObject != null) {
            try {
                Object raw = StealthReflection.mhGetObject.invoke(
                        StealthReflection.unsafeInstance, delayerBase, delayerOffset);
                if (raw instanceof ScheduledThreadPoolExecutor stpe) {
                    cachedDelayerExecutor = stpe;
                    delayer = stpe;
                }
            } catch (Throwable ignored) {
            }
        }
        if (delayer != null) {
            int delayerPurged = 0;
            try {
                BlockingQueue<Runnable> queue = delayer.getQueue();
                if (queue != null && !queue.isEmpty()) {
                    for (Runnable task : queue.toArray(new Runnable[0])) {
                        if (task == null) {
                            continue;
                        }
                        visited.clear();
                        Class<?> owned = findOwnedTaskClass(task, modPkg, pkgDot, visited, 0);
                        if (owned != null) {
                            if (task instanceof Future<?> fut) {
                                try {
                                    fut.cancel(true);
                                } catch (Throwable ignored) {
                                }
                            }
                            try {
                                delayer.remove(task);
                            } catch (Throwable ignored) {
                            }
                            StealthDisarmEngine.neutralizeTaskRunMethod(owned);
                            delayerPurged++;
                        }
                    }
                    if (delayerPurged > 0) {
                        delayer.purge();
                        CombatHooks.mark("stealth.delayer_task_purged");
                        totalPurged += delayerPurged;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return totalPurged;
    }

    @SuppressWarnings("unchecked")
    static int purgeDeleteOnExitModArchives() {
        if (!StealthReflection.ensureUnsafe()
                || StealthReflection.mhStaticFieldBase == null
                || StealthReflection.mhStaticFieldOffset == null
                || StealthReflection.mhGetObject == null) {
            return 0;
        }
        try {
            Class<?> hookCls = Class.forName("java.io.DeleteOnExitHook", false, null);
            Field filesField = hookCls.getDeclaredField("files");
            Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, filesField);
            long off = (long) StealthReflection.mhStaticFieldOffset.invoke(StealthReflection.unsafeInstance, filesField);
            if (base == null || off <= 0L) {
                return 0;
            }
            int removed = 0;
            synchronized (hookCls) {
                Object rawFiles = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, off);
                if (rawFiles instanceof java.util.Set<?> set && !set.isEmpty()) {
                    var it = set.iterator();
                    while (it.hasNext()) {
                        Object entry = it.next();
                        if (!(entry instanceof String rawPath)) {
                            continue;
                        }
                        String norm = rawPath.replace('\\', '/').toLowerCase(java.util.Locale.ROOT);
                        boolean inMods = norm.contains("/mods/") || norm.startsWith("mods/");
                        if (inMods && (norm.endsWith(".jar") || norm.endsWith(".jar.disabled"))) {
                            it.remove();
                            removed++;
                        }
                    }
                }
            }
            if (removed > 0) {
                CombatHooks.mark("stealth.delete_on_exit_purged");
            }
            return removed;
        } catch (Throwable ignored) {
            return 0;
        }
    }
}
