package scorn.noc;

import it.unimi.dsi.fastutil.ints.Int2ObjectFunction;
import it.unimi.dsi.fastutil.ints.Int2ObjectLinkedOpenHashMap;
import it.unimi.dsi.fastutil.ints.Int2ObjectMap;
import it.unimi.dsi.fastutil.ints.Int2ObjectOpenHashMap;
import it.unimi.dsi.fastutil.ints.IntSet;
import it.unimi.dsi.fastutil.objects.ObjectCollection;
import it.unimi.dsi.fastutil.objects.ObjectSet;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import net.minecraft.util.ClassInstanceMultiMap;
import net.minecraft.core.SectionPos;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.IntFunction;
import java.util.function.Predicate;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.level.entity.EntityAccess;
import net.minecraft.world.level.entity.EntityLookup;
import net.minecraft.world.level.entity.EntitySection;
import net.minecraft.world.level.entity.EntitySectionStorage;
import net.minecraft.world.level.entity.LevelEntityGetterAdapter;

final class LevelWriteGuards {
    private static final StackWalker WRITE_CALLER_WALKER =
            StackWalker.getInstance(Set.of(StackWalker.Option.RETAIN_CLASS_REFERENCE), 16);
    private static final Set<String> REPORTED_REENTRY_CALLERS = ConcurrentHashMap.newKeySet();

    private record AnchoredStorage(EntityLookup<?> lookup, EntitySectionStorage<?> sections) {}

    private static final Map<Object, AnchoredStorage> ANCHORED_STORAGE =
            java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

    private static final Map<Object, AnchoredStorage> ANCHORED_GETTERS =
            java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

    static void anchorEntityGetter(Object adapter, Object visible, Object sections) {
        if (adapter == null) return;
        if (visible instanceof EntityLookup<?> vs && sections instanceof EntitySectionStorage<?> ss) {
            AnchoredStorage prev = ANCHORED_GETTERS.get(adapter);
            if (prev == null || prev.lookup() != vs || prev.sections() != ss) {
                ANCHORED_GETTERS.put(adapter, new AnchoredStorage(vs, ss));
            }
        }
    }

    static boolean repairEntityGetterSection(Object adapter) {
        if (adapter == null) return false;
        AnchoredStorage anchored = ANCHORED_GETTERS.get(adapter);
        if (anchored != null && anchored.sections() != null) {
            if (StealthEscalation.writeField(adapter, "f_156941_", "sectionStorage", anchored.sections())) {
                CombatHooks.mark("level.getter_storage_repaired");
                return true;
            }
        }
        CombatHooks.mark("level.getter_storage_corrupted_skipped");
        return false;
    }

    static boolean repairEntityGetterLookup(Object adapter) {
        if (adapter == null) return false;
        AnchoredStorage anchored = ANCHORED_GETTERS.get(adapter);
        if (anchored != null && anchored.lookup() != null) {
            if (StealthEscalation.writeField(adapter, "f_156940_", "visibleEntities", anchored.lookup())) {
                CombatHooks.mark("level.getter_storage_repaired");
                return true;
            }
        }
        CombatHooks.mark("level.getter_storage_corrupted_skipped");
        return false;
    }

    private LevelWriteGuards() {}

    static void install(ServerLevel level) {
        requireThread(level);
        NativeBridge.verifyStandardObjectKlass(level.getServer(), "minecraft_server");
        NativeBridge.verifyStandardObjectKlass(level, "server_level");
        NativeBridge.verifyStandardObjectKlass(level.entityManager, "server_entity_manager");
        var lookup = level.entityManager.visibleEntityStorage;
        NativeBridge.verifyStandardObjectKlass(lookup, "server_entity_lookup");
        var ticks = level.entityTickList;
        if (!(ticks instanceof EntityTickListShield.CleanEntityTickList)
                && MetaspaceSurgery.isEntityTickListTampered()) {
            EntityTickListShield.shieldTickListInstance(ticks);
        }
        NativeBridge.verifyStandardObjectKlass(ticks, "server_entity_tick_list");
        var chunkMap = level.getChunkSource().chunkMap;
        NativeBridge.verifyStandardObjectKlass(chunkMap, "server_chunk_map");
        chunkMap.entityMap = wrapTracked(level, chunkMap.entityMap);
        var oldActive = ticks.active;
        var oldPassive = ticks.passive;
        lookup.byId = wrap(level, lookup.byId);
        if (!(lookup.byUuid instanceof UuidIndex<?>)) {
            lookup.byUuid = new UuidIndex<>(level, sanitizeUuidMap(lookup.byUuid, val -> rejects(level, val), null));
        } else if (!isStandardUuidMap(raw(lookup.byUuid))) {
            lookup.byUuid = forceDetachOrSanitizeUuidMap(level, lookup.byUuid, null, null);
        }
        ticks.active = wrap(level, oldActive);
        ticks.passive = wrap(level, oldPassive);
        // Only install missing wrappers per tick; initial wrap purges once and RetirementQuarantine cleans up lazily.
        // Vanilla uses identity to decide when it must copy before modifying the active list.
        if (ticks.iterated == oldActive) ticks.iterated = ticks.active;
        else if (ticks.iterated == oldPassive) ticks.iterated = ticks.passive;
        verifyAndRepairEntityGetter(level);
        sanitizeDragonParts(level, null);
    }

    static void verifyAndRepairEntityGetter(ServerLevel level) {
        if (level == null) return;
        verifyAndRepairEntityManager(level.entityManager);
    }

    static void verifyAndRepairEntityManager(Object mgr) {
        verifyAndRepairSectionGetter(
                mgr,
                "f_157494_", "visibleEntityStorage",
                "f_157495_", "sectionStorage",
                "f_157496_", "entityGetter",
                "level.entity_getter_repaired",
                "level.entity_getter_delegate_repaired");
    }

    static void verifyAndRepairClientLevel(net.minecraft.client.multiplayer.ClientLevel level) {
        if (level == null) return;
        verifyAndRepairClientEntityManager(StealthEscalation.readField(level, "f_171631_", "entityStorage"));
    }

    static void verifyAndRepairClientEntityManager(Object mgr) {
        verifyAndRepairSectionGetter(
                mgr,
                "f_157637_", "entityStorage",
                "f_157638_", "sectionStorage",
                "f_157640_", "entityGetter",
                "client_level.entity_getter_repaired",
                "client_level.entity_getter_delegate_repaired");
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static void verifyAndRepairSectionGetter(
            Object mgr,
            String visibleSrg, String visibleName,
            String sectionSrg, String sectionName,
            String getterSrg, String getterName,
            String replacedMark, String delegateMark) {
        if (mgr == null) return;
        Object rawVisible = StealthEscalation.readField(mgr, visibleSrg, visibleName);
        Object rawSections = StealthEscalation.readField(mgr, sectionSrg, sectionName);
        if (rawVisible instanceof EntityLookup<?> vs && rawSections instanceof EntitySectionStorage<?> ss) {
            AnchoredStorage prev = ANCHORED_STORAGE.get(mgr);
            if (prev == null || prev.lookup() != vs || prev.sections() != ss) {
                ANCHORED_STORAGE.put(mgr, new AnchoredStorage(vs, ss));
            }
        } else {
            AnchoredStorage anchored = ANCHORED_STORAGE.get(mgr);
            if (anchored == null) {
                return;
            }
            if (!(rawVisible instanceof EntityLookup<?>) && anchored.lookup() != null) {
                StealthEscalation.writeField(mgr, visibleSrg, visibleName, anchored.lookup());
                rawVisible = anchored.lookup();
                CombatHooks.mark("level.storage_type_repaired");
            }
            if (!(rawSections instanceof EntitySectionStorage<?>) && anchored.sections() != null) {
                StealthEscalation.writeField(mgr, sectionSrg, sectionName, anchored.sections());
                rawSections = anchored.sections();
                CombatHooks.mark("level.storage_type_repaired");
            }
        }
        if (!(rawVisible instanceof EntityLookup visibleStorage)
                || !(rawSections instanceof EntitySectionStorage sectionStorage)) {
            return;
        }
        Object currentGetter = StealthEscalation.readField(mgr, getterSrg, getterName);
        if (currentGetter instanceof LevelEntityGetterAdapter<?>) {
            anchorEntityGetter(currentGetter, visibleStorage, sectionStorage);
            Object innerVisible = StealthEscalation.readField(currentGetter, "f_156940_", "visibleEntities");
            Object innerSections = StealthEscalation.readField(currentGetter, "f_156941_", "sectionStorage");
            if (innerVisible != visibleStorage) {
                StealthEscalation.writeField(currentGetter, "f_156940_", "visibleEntities", visibleStorage);
                CombatHooks.mark(delegateMark);
            }
            if (innerSections != sectionStorage) {
                StealthEscalation.writeField(currentGetter, "f_156941_", "sectionStorage", sectionStorage);
                CombatHooks.mark(delegateMark);
            }
        }
        if (currentGetter == null || currentGetter.getClass() != LevelEntityGetterAdapter.class) {
            LevelEntityGetterAdapter restored = new LevelEntityGetterAdapter(visibleStorage, sectionStorage);
            anchorEntityGetter(restored, visibleStorage, sectionStorage);
            if (StealthEscalation.writeField(mgr, getterSrg, getterName, restored)) {
                CombatHooks.mark(replacedMark);
            }
        }
    }

    static void sanitizeDragonParts(ServerLevel level, Entity target) {
        if (level == null) return;
        Object rawPartsObj = StealthEscalation.readField(level, "f_143247_", "dragonParts");
        if (!(rawPartsObj instanceof Int2ObjectMap<?> rawParts)) return;
        if (rawParts.isEmpty() && isStandardIntMap(rawParts)) return;
        boolean dirty = !isStandardIntMap(rawParts);
        if (!dirty) {
            for (Object val : rawParts.values()) {
                if (val == null || (val instanceof net.minecraftforge.entity.PartEntity<?> part
                        && (part.getParent() == target || CombatHooks.isRetired(part.getParent())))) {
                    dirty = true;
                    break;
                }
            }
        }
        if (!dirty) return;
        Int2ObjectOpenHashMap<Object> clean = new Int2ObjectOpenHashMap<>();
        for (Int2ObjectMap.Entry<?> entry : rawParts.int2ObjectEntrySet()) {
            Object val = entry.getValue();
            if (val == null) continue;
            if (val instanceof net.minecraftforge.entity.PartEntity<?> part) {
                Entity parent = part.getParent();
                if (parent == target || CombatHooks.isRetired(parent)) continue;
            }
            clean.put(entry.getIntKey(), val);
        }
        StealthEscalation.writeField(level, "f_143247_", "dragonParts", clean);
    }

    static void uninstall(ServerLevel level) {
        requireThread(level);
        var lookup = level.entityManager.visibleEntityStorage;
        var ticks = level.entityTickList;
        var chunkMap = level.getChunkSource().chunkMap;
        chunkMap.entityMap = raw(chunkMap.entityMap);
        level.entityManager.sectionStorage.getAllChunksWithExistingSections().forEach((long chunk) -> {
            level.entityManager.sectionStorage.getExistingSectionsInChunk(chunk).forEach(section -> {
                section.storage = raw(section.storage);
            });
        });
        lookup.byId = raw(lookup.byId);
        lookup.byUuid = raw(lookup.byUuid);
        ticks.active = raw(ticks.active);
        ticks.passive = raw(ticks.passive);
        if (ticks.iterated != null) ticks.iterated = raw(ticks.iterated);
    }

    private static <V extends EntityAccess> Int2ObjectMap<V> wrap(ServerLevel level, Int2ObjectMap<V> map) {
        if (map instanceof IntIndex<V> idx && idx.delegate != null) {
            if (isStandardIntMap(idx.delegate)) return map;
            Int2ObjectMap<V> sanitized = sanitizeIntMap(idx.delegate, true, val -> rejects(level, val), null);
            return new IntIndex<>(level, sanitized != null ? sanitized : new Int2ObjectLinkedOpenHashMap<>(), value -> value);
        }
        Int2ObjectMap<V> sanitized = sanitizeIntMap(map, true, val -> rejects(level, val), null);
        return new IntIndex<>(level, sanitized != null ? sanitized : new Int2ObjectLinkedOpenHashMap<>(), value -> value);
    }

    private static Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> wrapTracked(
            ServerLevel level, Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> map) {
        if (map instanceof IntIndex<net.minecraft.server.level.ChunkMap.TrackedEntity> idx && idx.delegate != null) {
            if (isStandardIntMap(idx.delegate)) return map;
            Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> sanitized = sanitizeIntMap(
                    idx.delegate, false, tracked -> tracked != null && rejects(level, tracked.entity), null);
            return new IntIndex<>(level,
                    sanitized != null ? sanitized : new Int2ObjectOpenHashMap<>(),
                    tracked -> tracked.entity);
        }
        Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> sanitized = sanitizeIntMap(
                map, false, tracked -> tracked != null && rejects(level, tracked.entity), null);
        return new IntIndex<>(level,
                sanitized != null ? sanitized : new Int2ObjectOpenHashMap<>(),
                tracked -> tracked.entity);
    }

    static boolean isStandardIntMap(Object map) {
        if (map == null) return false;
        Class<?> cls = map.getClass();
        return cls == Int2ObjectLinkedOpenHashMap.class || cls == Int2ObjectOpenHashMap.class;
    }

    static boolean isStandardUuidMap(Object map) {
        if (map == null) return false;
        Class<?> cls = map.getClass();
        return cls == HashMap.class || cls == LinkedHashMap.class
                || cls == ConcurrentHashMap.class || cls == IdentityHashMap.class;
    }

    private static <V> Int2ObjectMap<V> sanitizeIntMap(Int2ObjectMap<V> map, boolean linked,
            Predicate<V> exclude, V excludeIdentity) {
        Int2ObjectMap<V> rawMap = raw(map);
        if (rawMap == null || isStandardIntMap(rawMap)) {
            return rawMap;
        }
        Int2ObjectMap<V> clean = linked ? new Int2ObjectLinkedOpenHashMap<>() : new Int2ObjectOpenHashMap<>();
        try {
            for (Int2ObjectMap.Entry<V> entry : rawMap.int2ObjectEntrySet()) {
                V val = entry.getValue();
                if (val == null || val == excludeIdentity) continue;
                if (exclude != null && exclude.test(val)) continue;
                clean.put(entry.getIntKey(), val);
            }
        } catch (Throwable ignored) {
            for (int key : rawMap.keySet().toIntArray()) {
                V val = rawMap.get(key);
                if (val == null || val == excludeIdentity) continue;
                if (exclude != null && exclude.test(val)) continue;
                clean.put(key, val);
            }
        }
        return clean;
    }

    private static <V extends EntityAccess> Map<UUID, V> sanitizeUuidMap(Map<UUID, V> map,
            Predicate<V> exclude, Entity excludeIdentity) {
        Map<UUID, V> rawMap = raw(map);
        if (rawMap == null || isStandardUuidMap(rawMap)) {
            return rawMap;
        }
        Map<UUID, V> clean = new HashMap<>();
        try {
            for (Map.Entry<UUID, V> entry : rawMap.entrySet()) {
                UUID key = entry.getKey();
                V val = entry.getValue();
                if (key == null || val == null || val == excludeIdentity) continue;
                if (exclude != null && exclude.test(val)) continue;
                clean.put(key, val);
            }
        } catch (Throwable ignored) {
        }
        return clean;
    }

    static boolean containsIntMapIdentity(Int2ObjectMap<?> map, Object target) {
        if (map == null || target == null) return false;
        try {
            for (Object val : map.values()) {
                if (val == target) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean containsTrackedIdentity(Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> map, Entity target) {
        if (map == null || target == null) return false;
        try {
            for (var tr : map.values()) {
                if (tr != null && tr.entity == target) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean containsUuidMapIdentity(Map<?, ?> map, Object target) {
        if (map == null || target == null) return false;
        try {
            for (Object val : map.values()) {
                if (val == target) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static <V> Int2ObjectMap<V> forceDetachOrSanitizeIntMap(ServerLevel level, Int2ObjectMap<V> currentField,
            int id, V target, boolean linked, Function<V, EntityAccess> entityExtractor) {
        Int2ObjectMap<V> rawMap = raw(currentField);
        if (rawMap == null) return currentField;
        if (target != null && rawMap.get(id) == target) {
            rawMap.remove(id);
        }
        boolean stillPresent = target != null && (rawMap.get(id) == target || containsIntMapIdentity(rawMap, target));
        if (!stillPresent && isStandardIntMap(rawMap)) {
            return currentField;
        }
        Int2ObjectMap<V> clean = linked ? new Int2ObjectLinkedOpenHashMap<>() : new Int2ObjectOpenHashMap<>();
        Predicate<V> shouldExclude = val -> {
            if (val == null || val == target) return true;
            EntityAccess ea = entityExtractor.apply(val);
            return ea == null || ea == target || rejects(level, ea) || CombatHooks.isRetired(ea);
        };
        try {
            for (Int2ObjectMap.Entry<V> entry : rawMap.int2ObjectEntrySet()) {
                V val = entry.getValue();
                if (!shouldExclude.test(val)) {
                    clean.put(entry.getIntKey(), val);
                }
            }
        } catch (Throwable ignored) {
            for (int key : rawMap.keySet().toIntArray()) {
                V val = rawMap.get(key);
                if (!shouldExclude.test(val)) {
                    clean.put(key, val);
                }
            }
        }
        return currentField instanceof IntIndex<?> ? new IntIndex<>(level, clean, entityExtractor) : clean;
    }

    static Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> forceDetachTrackedEntity(
            ServerLevel level,
            Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> currentField,
            int id, Entity targetEntity) {
        Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> rawMap = raw(currentField);
        if (rawMap == null || targetEntity == null) return currentField;
        var atKey = rawMap.get(id);
        if (atKey != null && atKey.entity == targetEntity) {
            rawMap.remove(id);
        }
        boolean stillPresent = containsTrackedIdentity(rawMap, targetEntity);
        if (!stillPresent && isStandardIntMap(rawMap)) {
            return currentField;
        }
        Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> clean = new Int2ObjectOpenHashMap<>();
        try {
            for (Int2ObjectMap.Entry<net.minecraft.server.level.ChunkMap.TrackedEntity> entry : rawMap.int2ObjectEntrySet()) {
                var val = entry.getValue();
                if (val == null || val.entity == null || val.entity == targetEntity
                        || rejects(level, val.entity) || CombatHooks.isRetired(val.entity)) {
                    continue;
                }
                clean.put(entry.getIntKey(), val);
            }
        } catch (Throwable ignored) {
            for (int key : rawMap.keySet().toIntArray()) {
                var val = rawMap.get(key);
                if (val == null || val.entity == null || val.entity == targetEntity
                        || rejects(level, val.entity) || CombatHooks.isRetired(val.entity)) {
                    continue;
                }
                clean.put(key, val);
            }
        }
        return currentField instanceof IntIndex<?>
                ? new IntIndex<>(level, clean, tr -> tr == null ? null : tr.entity)
                : clean;
    }

    static <V extends EntityAccess> Map<UUID, V> forceDetachOrSanitizeUuidMap(ServerLevel level,
            Map<UUID, V> currentField, UUID uuid, Entity target) {
        Map<UUID, V> rawMap = raw(currentField);
        if (rawMap == null) return currentField;
        if (uuid != null && (target == null || rawMap.get(uuid) == target)) {
            rawMap.remove(uuid);
        }
        boolean stillPresent = (uuid != null && (target == null ? rawMap.containsKey(uuid) : rawMap.get(uuid) == target))
                || containsUuidMapIdentity(rawMap, target);
        if (!stillPresent && isStandardUuidMap(rawMap)) {
            return currentField;
        }
        Map<UUID, V> clean = new HashMap<>();
        try {
            for (Map.Entry<UUID, V> entry : rawMap.entrySet()) {
                UUID key = entry.getKey();
                V val = entry.getValue();
                if (key == null || val == null || val == target || (uuid != null && uuid.equals(key))) continue;
                if (rejects(level, val) || CombatHooks.isRetired(val)) continue;
                clean.put(key, val);
            }
        } catch (Throwable ignored) {
        }
        return currentField instanceof UuidIndex<?> ? new UuidIndex<>(level, clean) : clean;
    }

    static <V> Int2ObjectMap<V> raw(Int2ObjectMap<V> map) {
        while (map instanceof IntIndex<V> owned) {
            map = owned.delegate;
        }
        return map;
    }

    static <V extends EntityAccess> Map<UUID, V> raw(Map<UUID, V> map) {
        while (map instanceof UuidIndex<V> owned) {
            map = owned.delegate;
        }
        return map;
    }

    static ClassInstanceMultiMap<Entity> raw(ClassInstanceMultiMap<Entity> storage) {
        while (storage instanceof SectionIndex owned && owned.delegate != null) {
            storage = owned.delegate;
        }
        return storage;
    }

    static Object unwrapAny(Object candidate) {
        Object cur = candidate;
        for (int i = 0; i < 8 && cur != null; i++) {
            if (cur instanceof IntIndex<?> idx) {
                cur = idx.delegate;
            } else if (cur instanceof UuidIndex<?> idx) {
                cur = idx.delegate;
            } else if (cur instanceof SectionIndex idx) {
                cur = idx.delegate;
            } else {
                break;
            }
        }
        return cur;
    }

    static boolean isIntWrapper(Object candidate) {
        return candidate instanceof IntIndex<?>;
    }

    static boolean isUuidWrapper(Object candidate) {
        return candidate instanceof UuidIndex<?>;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    static Object wrapLikePreviousInt(ServerLevel level, Object previousField, Int2ObjectMap clean) {
        if (level != null && previousField instanceof IntIndex<?> prev) {
            Int2ObjectMap safeClean = clean != null ? clean : new Int2ObjectLinkedOpenHashMap<>();
            return new IntIndex<>(level, safeClean, (Function) prev.entity);
        }
        return clean;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    static Object wrapLikePreviousUuid(ServerLevel level, Object previousField, Map clean) {
        if (level != null && previousField instanceof UuidIndex<?>) {
            return new UuidIndex<>(level, clean != null ? clean : new HashMap<>());
        }
        return clean;
    }

    private static void requireThread(ServerLevel level) {
        if (!level.getServer().isSameThread()) throw new IllegalStateException("Entity index write off server thread");
    }

    private static boolean isClientCrossLevelOffThread(ServerLevel level) {
        if (level == null || level.getServer() == null || level.getServer().isSameThread()) {
            return false;
        }
        String threadName = Thread.currentThread().getName();
        if (threadName != null && threadName.contains("Render thread")) {
            CombatHooks.mark("guard.client_cross_level_write_suppressed");
            return true;
        }
        boolean fromClient = WRITE_CALLER_WALKER.walk(frames -> frames.limit(12).anyMatch(f -> {
            String n = f.getClassName();
            return n.startsWith("net.minecraft.client.multiplayer.ClientLevel")
                    || n.startsWith("net.minecraft.client.multiplayer.ClientPacketListener");
        }));
        if (fromClient) {
            CombatHooks.mark("guard.client_cross_level_write_suppressed");
        }
        return fromClient;
    }

    private static void notifyHostileReentryIfCustom(EntityAccess value) {
        if (!(value instanceof Entity entity) || CombatHooks.isRealPlayer(entity)
                || StealthEscalation.isTrustedVanillaClass(entity.getClass())) {
            return;
        }
        Class<?> entityCls = entity.getClass();
        WRITE_CALLER_WALKER.walk(frames -> {
            frames.skip(2).limit(16).forEach(f -> {
                Class<?> callerCls = f.getDeclaringClass();
                if (callerCls == null || callerCls == LevelWriteGuards.class || callerCls.isHidden()) {
                    return;
                }
                String name = callerCls.getName();
                if (StealthReflection.isSystemOrEnginePackage(name)) {
                    return;
                }
                String mname = f.getMethodName();
                String desc = f.getMethodType().toMethodDescriptorString();
                String key = name + "#" + mname + desc;
                if (REPORTED_REENTRY_CALLERS.size() < 128 && REPORTED_REENTRY_CALLERS.add(key)) {
                    StealthDisarmEngine.onHostileCallerDiscovered(callerCls, mname, desc, entityCls);
                }
            });
            return null;
        });
    }

    static boolean rejects(ServerLevel level, EntityAccess value) {
        return value != null && !CombatHooks.isRealPlayer(value) && level.getServer().overworld() != null
                && ExecutedTargets.contains(level, value.getUUID());
    }

    private static final class IntIndex<V> implements Int2ObjectMap<V> {
        private final ServerLevel level;
        private final Int2ObjectMap<V> delegate;
        private final Function<V, EntityAccess> entity;

        IntIndex(ServerLevel level, Int2ObjectMap<V> delegate, Function<V, EntityAccess> entity) {
            this.level = level;
            this.delegate = delegate != null ? delegate : new Int2ObjectLinkedOpenHashMap<>();
            this.entity = entity != null ? entity : v -> null;
            purge();
        }

        private boolean rejectsValue(V value) {
            return value != null && rejects(level, entity.apply(value));
        }

        void purge() {
            delegate.int2ObjectEntrySet().removeIf(entry -> rejectsValue(entry.getValue()));
        }

        @Override public int size() { return delegate.size(); }
        @Override public boolean isEmpty() { return delegate.isEmpty(); }
        @Override public V get(int key) {
            V value = delegate.get(key);
            if (value != null && rejectsValue(value)) {
                if (level.getServer().isSameThread()) delegate.remove(key);
                return null;
            }
            return value;
        }
        @Override public V get(Object key) {
            return key instanceof Integer i ? get(i.intValue()) : delegate.get(key);
        }
        @Override public V getOrDefault(int key, V defaultValue) {
            V value = get(key);
            return value != null || containsKey(key) ? value : defaultValue;
        }
        @Override public boolean containsKey(int key) { return delegate.containsKey(key); }
        @Override public boolean containsKey(Object key) { return delegate.containsKey(key); }
        @Override public boolean containsValue(Object value) { return delegate.containsValue(value); }
        @Override public V remove(int key) {
            if (isClientCrossLevelOffThread(level)) return defaultReturnValue();
            requireThread(level);
            return delegate.remove(key);
        }
        @Override public V remove(Object key) {
            if (isClientCrossLevelOffThread(level)) return null;
            requireThread(level);
            return delegate.remove(key);
        }
        @Override public void clear() {
            if (isClientCrossLevelOffThread(level)) return;
            requireThread(level);
            delegate.clear();
        }
        @Override public V defaultReturnValue() { return delegate.defaultReturnValue(); }
        @Override public void defaultReturnValue(V value) {
            if (isClientCrossLevelOffThread(level)) return;
            requireThread(level);
            delegate.defaultReturnValue(value);
        }
        @Override public ObjectSet<Int2ObjectMap.Entry<V>> int2ObjectEntrySet() { return delegate.int2ObjectEntrySet(); }
        @Override public ObjectSet<Map.Entry<Integer, V>> entrySet() { return delegate.entrySet(); }
        @Override public IntSet keySet() { return delegate.keySet(); }
        @Override public ObjectCollection<V> values() { return delegate.values(); }
        @Override public boolean equals(Object o) { return o == this || delegate.equals(o); }
        @Override public int hashCode() { return delegate.hashCode(); }
        @Override public String toString() { return delegate.toString(); }

        @Override public V put(int key, V value) {
            if (isClientCrossLevelOffThread(level)) return delegate.get(key);
            requireThread(level);
            if (rejectsValue(value)) {
                notifyHostileReentryIfCustom(entity.apply(value));
                return delegate.get(key);
            }
            return delegate.put(key, value);
        }

        @Override public V put(Integer key, V value) {
            if (isClientCrossLevelOffThread(level)) return key == null ? null : delegate.get(key.intValue());
            requireThread(level);
            Objects.requireNonNull(key);
            return put(key.intValue(), value);
        }

        @Override public void putAll(Map<? extends Integer, ? extends V> entries) {
            if (isClientCrossLevelOffThread(level)) return;
            requireThread(level);
            entries.forEach((key, value) -> put(key.intValue(), value));
        }

        @Override public V computeIfAbsent(int key, IntFunction<? extends V> create) {
            if (isClientCrossLevelOffThread(level)) return delegate.get(key);
            requireThread(level);
            Objects.requireNonNull(create);
            if (delegate.containsKey(key)) return delegate.get(key);
            return insertComputed(key, create.apply(key));
        }

        @Override public V computeIfAbsent(int key, Int2ObjectFunction<? extends V> create) {
            if (isClientCrossLevelOffThread(level)) return delegate.get(key);
            requireThread(level);
            Objects.requireNonNull(create);
            if (delegate.containsKey(key)) return delegate.get(key);
            return create.containsKey(key) ? insertComputed(key, create.get(key)) : defaultReturnValue();
        }

        private V insertComputed(int key, V value) {
            if (rejectsValue(value)) {
                notifyHostileReentryIfCustom(entity.apply(value));
                return defaultReturnValue();
            }
            delegate.put(key, value);
            return value;
        }

        @Override public V computeIfAbsent(Integer key, Function<? super Integer, ? extends V> create) {
            if (isClientCrossLevelOffThread(level)) return key == null ? null : delegate.get(key);
            requireThread(level);
            Objects.requireNonNull(create);
            V current = get((Object) key);
            if (current != null) return current;
            V value = create.apply(key);
            if (value == null) return null;
            if (rejectsValue(value)) {
                notifyHostileReentryIfCustom(entity.apply(value));
                return null;
            }
            delegate.put(key.intValue(), value);
            return value;
        }
    }

    static void installSections(ServerLevel level) {
        requireThread(level);
        level.entityManager.sectionStorage.getAllChunksWithExistingSections().forEach((long chunk) -> {
            level.entityManager.sectionStorage.getExistingSectionsInChunk(chunk).forEach(section -> {
                sanitizeSectionStorage(level, section, null);
                if (!(section.storage instanceof SectionIndex)) {
                    ClassInstanceMultiMap<Entity> base = section.storage;
                    SectionIndex wrapped = new SectionIndex(level, base);
                    if (wrapped.delegate == base && wrapped.allInstances == base.allInstances) {
                        section.storage = wrapped;
                    }
                }
            });
        });
    }

    static void prepareSection(ServerLevel level, Entity entity) {
        requireThread(level);
        var section = level.entityManager.sectionStorage.getOrCreateSection(SectionPos.asLong(entity.blockPosition()));
        sanitizeSectionStorage(level, section, null);
        if (!(section.storage instanceof SectionIndex)) {
            ClassInstanceMultiMap<Entity> base = section.storage;
            SectionIndex wrapped = new SectionIndex(level, base);
            if (wrapped.delegate == base && wrapped.allInstances == base.allInstances) {
                section.storage = wrapped;
            }
        }
    }

    static void sanitizeSectionStorage(ServerLevel level, EntitySection<Entity> section, Entity excludeTarget) {
        if (section == null) return;
        ClassInstanceMultiMap<Entity> rawStorage = raw(section.storage);
        if (rawStorage == null) return;
        List<Entity> curAll = rawStorage.allInstances;
        Map<Class<?>, List<Entity>> curByClass = rawStorage.byClass;
        boolean foreign = (curAll != null && curAll.getClass() != ArrayList.class)
                || (curByClass != null && curByClass.getClass() != HashMap.class);
        boolean hasExcluded = false;
        if (excludeTarget != null && curAll != null) {
            for (Entity item : curAll) {
                if (item == excludeTarget) {
                    hasExcluded = true;
                    break;
                }
            }
        }
        if (!foreign && !hasExcluded && level == null) {
            return;
        }
        Predicate<Entity> drop = e -> e == null || e == excludeTarget
                || (level != null && rejects(level, e)) || CombatHooks.isRetired(e);
        if (!foreign && !hasExcluded && curAll != null) {
            boolean any = false;
            for (Entity item : curAll) {
                if (drop.test(item)) {
                    any = true;
                    break;
                }
            }
            if (!any) return;
        }
        ArrayList<Entity> cleanAll = new ArrayList<>(curAll == null ? 0 : curAll.size());
        if (curAll != null) {
            for (Entity item : curAll) {
                if (!drop.test(item)) {
                    cleanAll.add(item);
                }
            }
        }
        HashMap<Class<?>, List<Entity>> cleanByClass = new HashMap<>();
        if (curByClass != null) {
            for (Map.Entry<Class<?>, List<Entity>> entry : curByClass.entrySet()) {
                Class<?> clsKey = entry.getKey();
                List<Entity> srcList = entry.getValue();
                if (clsKey == null || srcList == null) continue;
                ArrayList<Entity> dstList = new ArrayList<>(srcList.size());
                for (Entity item : srcList) {
                    if (!drop.test(item)) {
                        dstList.add(item);
                    }
                }
                cleanByClass.put(clsKey, dstList);
            }
        }
        rawStorage.allInstances = cleanAll;
        rawStorage.byClass = cleanByClass;
        if (section.storage instanceof SectionIndex idx) {
            idx.allInstances = cleanAll;
            idx.byClass = cleanByClass;
        }
    }

    private static final class SectionIndex extends ClassInstanceMultiMap<Entity> {
        private final ServerLevel level;
        private final ClassInstanceMultiMap<Entity> delegate;

        SectionIndex(ServerLevel level, ClassInstanceMultiMap<Entity> delegate) {
            super(Entity.class);
            this.level = level;
            this.delegate = delegate;
            // Native slot inspection and spatial queries must see the original storage.
            this.allInstances = delegate.allInstances;
            this.byClass = delegate.byClass;
        }

        @Override public boolean add(Entity value) {
            requireThread(level);
            return !rejects(level, value) && delegate.add(value);
        }
        @Override public boolean remove(Object value) { requireThread(level); return delegate.remove(value); }
        @Override public boolean contains(Object value) { return delegate.contains(value); }
        @Override public Iterator<Entity> iterator() { return delegate.iterator(); }
        @Override public List<Entity> getAllInstances() { return delegate.getAllInstances(); }
        @Override public <S> Collection<S> find(Class<S> type) { return delegate.find(type); }
        @Override public int size() { return delegate.size(); }
    }

    private static final class UuidIndex<V extends EntityAccess> implements Map<UUID, V> {
        private final ServerLevel level;
        private final Map<UUID, V> delegate;

        UuidIndex(ServerLevel level, Map<UUID, V> delegate) {
            this.level = level;
            this.delegate = delegate != null ? delegate : new HashMap<>();
            purge();
        }

        void purge() {
            delegate.entrySet().removeIf(entry -> rejects(level, entry.getValue()));
        }

        private final class EntryIterator implements Iterator<Map.Entry<UUID, V>> {
            private final Iterator<Map.Entry<UUID, V>> it = delegate.entrySet().iterator();
            @Override public boolean hasNext() { return it.hasNext(); }
            @Override public Map.Entry<UUID, V> next() { return it.next(); }
            @Override public void remove() {
                if (isClientCrossLevelOffThread(level)) return;
                requireThread(level);
                it.remove();
            }
        }

        private final class EntrySet implements Set<Map.Entry<UUID, V>> {
            @Override public int size() { return delegate.size(); }
            @Override public boolean isEmpty() { return delegate.isEmpty(); }
            @Override public boolean contains(Object o) { return delegate.entrySet().contains(o); }
            @Override public Iterator<Map.Entry<UUID, V>> iterator() { return new EntryIterator(); }
            @Override public Object[] toArray() { return delegate.entrySet().toArray(); }
            @Override public <T> T[] toArray(T[] a) { return delegate.entrySet().toArray(a); }
            @Override public boolean add(Map.Entry<UUID, V> e) { throw new UnsupportedOperationException(); }
            @Override public boolean remove(Object o) {
                if (isClientCrossLevelOffThread(level)) return false;
                requireThread(level);
                return delegate.entrySet().remove(o);
            }
            @Override public boolean containsAll(Collection<?> c) { return delegate.entrySet().containsAll(c); }
            @Override public boolean addAll(Collection<? extends Map.Entry<UUID, V>> c) { throw new UnsupportedOperationException(); }
            @Override public boolean retainAll(Collection<?> c) {
                if (isClientCrossLevelOffThread(level)) return false;
                requireThread(level);
                return delegate.entrySet().retainAll(c);
            }
            @Override public boolean removeAll(Collection<?> c) {
                if (isClientCrossLevelOffThread(level)) return false;
                requireThread(level);
                return delegate.entrySet().removeAll(c);
            }
            @Override public void clear() {
                if (isClientCrossLevelOffThread(level)) return;
                requireThread(level);
                delegate.clear();
            }
            @Override public boolean equals(Object o) { return o == this || delegate.entrySet().equals(o); }
            @Override public int hashCode() { return delegate.entrySet().hashCode(); }
        }

        @Override public Set<Map.Entry<UUID, V>> entrySet() { return new EntrySet(); }
        @Override public Set<UUID> keySet() { return delegate.keySet(); }
        @Override public Collection<V> values() { return delegate.values(); }
        @Override public int size() { return delegate.size(); }
        @Override public boolean isEmpty() { return delegate.isEmpty(); }
        @Override public boolean containsKey(Object key) { return delegate.containsKey(key); }
        @Override public boolean containsValue(Object value) { return delegate.containsValue(value); }
        @Override public V get(Object key) {
            V value = delegate.get(key);
            if (value != null && rejects(level, value)) {
                if (level.getServer().isSameThread()) delegate.remove(key);
                return null;
            }
            return value;
        }
        @Override public V remove(Object key) {
            if (isClientCrossLevelOffThread(level)) return null;
            requireThread(level);
            return delegate.remove(key);
        }
        @Override public void clear() {
            if (isClientCrossLevelOffThread(level)) return;
            requireThread(level);
            delegate.clear();
        }
        @Override public boolean equals(Object o) { return o == this || delegate.equals(o); }
        @Override public int hashCode() { return delegate.hashCode(); }
        @Override public String toString() { return delegate.toString(); }

        @Override public V put(UUID key, V value) {
            if (isClientCrossLevelOffThread(level)) return delegate.get(key);
            requireThread(level);
            if (rejects(level, value)) {
                notifyHostileReentryIfCustom(value);
                return delegate.get(key);
            }
            return delegate.put(key, value);
        }

        @Override public void putAll(Map<? extends UUID, ? extends V> m) {
            if (isClientCrossLevelOffThread(level)) return;
            requireThread(level);
            m.forEach(this::put);
        }

        @Override public V computeIfAbsent(UUID key, Function<? super UUID, ? extends V> create) {
            if (isClientCrossLevelOffThread(level)) return delegate.get(key);
            requireThread(level);
            Objects.requireNonNull(create);
            return delegate.computeIfAbsent(key, k -> {
                V value = create.apply(k);
                if (rejects(level, value)) {
                    notifyHostileReentryIfCustom(value);
                    return null;
                }
                return value;
            });
        }
    }
}
