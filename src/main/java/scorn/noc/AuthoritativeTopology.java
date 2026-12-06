package scorn.noc;

import it.unimi.dsi.fastutil.ints.Int2ObjectLinkedOpenHashMap;
import it.unimi.dsi.fastutil.ints.Int2ObjectMap;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.level.Level;
import net.minecraft.world.level.entity.EntityAccess;

/**
 * Full-table atomic entity topology fallback that constructs clean standard collections
 * whenever in-place add/remove fails or hostile custom collections replace level indexes.
 */
final class AuthoritativeTopology {
    private static final AtomicLong REBUILD_COUNT = new AtomicLong();
    private static final ThreadLocal<Boolean> MUTATING = ThreadLocal.withInitial(() -> Boolean.FALSE);

    private AuthoritativeTopology() {}

    static long rebuildCount() {
        return REBUILD_COUNT.get();
    }

    static boolean rebuildKnownUuids(Object entityManager, UUID targetUuid, boolean add) {
        if (entityManager == null) {
            return false;
        }
        Object raw = StealthEscalation.readField(entityManager, "f_157491_", "knownUuids");
        Set<?> current = raw instanceof Set<?> s ? s : null;
        boolean standard = current != null && current.getClass() == HashSet.class;
        boolean contains = false;
        if (current != null && targetUuid != null) {
            try {
                contains = current.contains(targetUuid);
            } catch (Throwable ignored) {
                standard = false;
            }
        }
        boolean needsRebuild = add
                ? (!standard || (targetUuid != null && !contains))
                : (current == null || !standard || (targetUuid != null && contains));
        if (!needsRebuild) {
            return false;
        }
        HashSet<UUID> clean = new HashSet<>();
        if (current != null) {
            try {
                for (Object entry : current) {
                    if (entry instanceof UUID id && !id.equals(targetUuid)) {
                        clean.add(id);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (add && targetUuid != null) {
            clean.add(targetUuid);
        }
        if (StealthEscalation.writeField(entityManager, "f_157491_", "knownUuids", clean)) {
            REBUILD_COUNT.incrementAndGet();
            return true;
        }
        return false;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    static boolean rebuildIntLookupIfNeeded(Object owner, String fieldA, String fieldB, ServerLevel wrapLevel,
            int targetId, EntityAccess targetEntity, boolean add) {
        if (owner == null) {
            return false;
        }
        Object currentField = StealthEscalation.readField(owner, fieldA, fieldB);
        if (currentField == null) {
            return false;
        }
        Object rawObj = LevelWriteGuards.unwrapAny(currentField);
        if (!(rawObj instanceof Int2ObjectMap rawMap)) {
            return false;
        }
        boolean standard = LevelWriteGuards.isStandardIntMap(rawMap);
        Object atKey = null;
        boolean containsIdentity = false;
        try {
            atKey = rawMap.get(targetId);
            if (targetEntity != null) {
                containsIdentity = atKey == targetEntity
                        || LevelWriteGuards.containsIntMapIdentity(rawMap, targetEntity);
            }
        } catch (Throwable ignored) {
            standard = false;
        }
        boolean needsRebuild = add
                ? (!standard || (targetEntity != null && atKey != targetEntity))
                : (!standard || (targetEntity != null && (atKey == targetEntity || containsIdentity)));
        if (!needsRebuild) {
            return false;
        }
        Int2ObjectLinkedOpenHashMap clean = new Int2ObjectLinkedOpenHashMap();
        try {
            for (Object entryObj : rawMap.int2ObjectEntrySet()) {
                if (!(entryObj instanceof Int2ObjectMap.Entry entry)) continue;
                Object val = entry.getValue();
                if (val == null || val == targetEntity) continue;
                if (!add && wrapLevel != null && val instanceof EntityAccess ea && CombatHooks.isRetired(ea)) {
                    continue;
                }
                clean.put(entry.getIntKey(), val);
            }
        } catch (Throwable ignored) {
            try {
                for (int key : rawMap.keySet().toIntArray()) {
                    Object val = rawMap.get(key);
                    if (val != null && val != targetEntity) {
                        clean.put(key, val);
                    }
                }
            } catch (Throwable ignoredInner) {
            }
        }
        if (add && targetEntity != null) {
            clean.put(targetId, targetEntity);
        }
        Object replacement = LevelWriteGuards.wrapLikePreviousInt(wrapLevel, currentField, clean);
        if (StealthEscalation.writeField(owner, fieldA, fieldB, replacement)) {
            REBUILD_COUNT.incrementAndGet();
            return true;
        }
        return false;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    static boolean rebuildUuidLookupIfNeeded(Object owner, String fieldA, String fieldB, ServerLevel wrapLevel,
            UUID targetUuid, EntityAccess targetEntity, boolean add) {
        if (owner == null) {
            return false;
        }
        Object currentField = StealthEscalation.readField(owner, fieldA, fieldB);
        if (currentField == null) {
            return false;
        }
        Object rawObj = LevelWriteGuards.unwrapAny(currentField);
        if (!(rawObj instanceof Map rawMap)) {
            return false;
        }
        boolean standard = LevelWriteGuards.isStandardUuidMap(rawMap);
        Object atKey = null;
        boolean containsIdentity = false;
        try {
            atKey = targetUuid == null ? null : rawMap.get(targetUuid);
            if (targetEntity != null) {
                containsIdentity = atKey == targetEntity
                        || LevelWriteGuards.containsUuidMapIdentity(rawMap, targetEntity);
            }
        } catch (Throwable ignored) {
            standard = false;
        }
        boolean needsRebuild = add
                ? (!standard || (targetUuid != null && atKey != targetEntity))
                : (!standard || (targetUuid != null && atKey == targetEntity) || containsIdentity);
        if (!needsRebuild) {
            return false;
        }
        HashMap clean = new HashMap();
        try {
            for (Object entryObj : rawMap.entrySet()) {
                if (!(entryObj instanceof Map.Entry entry)) continue;
                Object key = entry.getKey();
                Object val = entry.getValue();
                if (!(key instanceof UUID id) || val == null || val == targetEntity) continue;
                if (!add && targetUuid != null && targetUuid.equals(id)) continue;
                if (!add && wrapLevel != null && val instanceof EntityAccess ea && CombatHooks.isRetired(ea)) {
                    continue;
                }
                clean.put(id, val);
            }
        } catch (Throwable ignored) {
        }
        if (add && targetUuid != null && targetEntity != null) {
            clean.put(targetUuid, targetEntity);
        }
        Object replacement = LevelWriteGuards.wrapLikePreviousUuid(wrapLevel, currentField, clean);
        if (StealthEscalation.writeField(owner, fieldA, fieldB, replacement)) {
            REBUILD_COUNT.incrementAndGet();
            return true;
        }
        return false;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    static int atomicPurgeServerTopology(ServerLevel level, Entity target, int id, UUID uuid) {
        if (level == null || level.getServer() == null || !level.getServer().isSameThread()
                || Boolean.TRUE.equals(MUTATING.get())) {
            return 0;
        }
        MUTATING.set(Boolean.TRUE);
        int rebuilt = 0;
        try {
            Object mgr = StealthEscalation.readField(level, "f_143244_", "entityManager");
            if (mgr == null) {
                mgr = level.entityManager;
            }
            Object lookup = mgr == null ? null : StealthEscalation.readField(mgr, "f_157494_", "visibleEntityStorage");
            Object sectionStorage = mgr == null ? null : StealthEscalation.readField(mgr, "f_157495_", "sectionStorage");
            Object ticks = StealthEscalation.readField(level, "f_143243_", "entityTickList");
            if (ticks == null) {
                ticks = level.entityTickList;
            }
            if (mgr != null && rebuildKnownUuids(mgr, uuid, false)) {
                rebuilt++;
            }
            if (lookup != null) {
                if (rebuildIntLookupIfNeeded(lookup, "f_156807_", "byId", level, id, target, false)) {
                    rebuilt++;
                }
                if (rebuildUuidLookupIfNeeded(lookup, "f_156808_", "byUuid", level, uuid, target, false)) {
                    rebuilt++;
                }
            }
            if (ticks != null) {
                if (rebuildIntLookupIfNeeded(ticks, "f_156903_", "active", level, id, target, false)) {
                    rebuilt++;
                }
                if (rebuildIntLookupIfNeeded(ticks, "f_156904_", "passive", level, id, target, false)) {
                    rebuilt++;
                }
                if (StealthEscalation.readField(ticks, "f_156905_", "iterated") != null
                        && rebuildIntLookupIfNeeded(ticks, "f_156905_", "iterated", level, id, target, false)) {
                    rebuilt++;
                }
            }
            Object chunkSource = StealthEscalation.readField(level, "f_8547_", "chunkSource");
            Object chunkMap = chunkSource == null ? null : StealthEscalation.readField(chunkSource, "f_8325_", "chunkMap");
            Object trackedObj = chunkMap == null ? null : StealthEscalation.readField(chunkMap, "f_140150_", "entityMap");
            if (trackedObj instanceof Int2ObjectMap trackedRawObj) {
                Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> trackedMap =
                        (Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity>) trackedRawObj;
                Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> rawTracked =
                        LevelWriteGuards.raw(trackedMap);
                Object atId = rawTracked == null ? null : rawTracked.get(id);
                boolean needsTrackPurge = rawTracked != null && (!LevelWriteGuards.isStandardIntMap(rawTracked)
                        || (atId instanceof net.minecraft.server.level.ChunkMap.TrackedEntity te && te.entity == target)
                        || (target != null && LevelWriteGuards.containsTrackedIdentity(rawTracked, target)));
                if (needsTrackPurge) {
                    Int2ObjectMap<net.minecraft.server.level.ChunkMap.TrackedEntity> replacement =
                            LevelWriteGuards.forceDetachTrackedEntity(level, trackedMap, id, target);
                    if (replacement != null && replacement != trackedMap) {
                        if (StealthEscalation.writeField(chunkMap, "f_140150_", "entityMap", replacement)) {
                            REBUILD_COUNT.incrementAndGet();
                            rebuilt++;
                        }
                    } else if (rawTracked != null && (atId instanceof net.minecraft.server.level.ChunkMap.TrackedEntity te && te.entity == target)) {
                        rawTracked.remove(id);
                        rebuilt++;
                    }
                }
            }
            Object sectionsObj = sectionStorage == null ? null
                    : StealthEscalation.readField(sectionStorage, "f_156852_", "sections");
            java.util.Set<net.minecraft.world.level.entity.EntitySection> candidateSections =
                    java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
            if (sectionsObj instanceof it.unimi.dsi.fastutil.longs.Long2ObjectMap<?> sectionsMap) {
                for (Object val : sectionsMap.values()) {
                    if (val instanceof net.minecraft.world.level.entity.EntitySection sec) {
                        candidateSections.add(sec);
                    }
                }
            }
            if (sectionStorage instanceof net.minecraft.world.level.entity.EntitySectionStorage<?> ess) {
                try {
                    for (long chunkKey : ess.getAllChunksWithExistingSections().toLongArray()) {
                        ess.getExistingSectionsInChunk(chunkKey).forEach(sec -> {
                            if (sec != null) {
                                candidateSections.add(sec);
                            }
                        });
                    }
                } catch (Throwable ignored) {
                }
            }
            if (!candidateSections.isEmpty() && target != null) {
                for (net.minecraft.world.level.entity.EntitySection sec : candidateSections) {
                    Object secStorage = LevelWriteGuards.unwrapAny(
                            StealthEscalation.readField(sec, "f_156827_", "storage"));
                    Object all = secStorage == null ? null
                            : StealthEscalation.readField(secStorage, "f_13529_", "allInstances");
                    boolean containsTarget = false;
                    if (all instanceof java.util.Collection<?> col) {
                        try {
                            for (Object elem : col) {
                                if (elem == target
                                        || (uuid != null && elem instanceof Entity e && uuid.equals(e.getUUID()))) {
                                    containsTarget = true;
                                    break;
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    if (!containsTarget && secStorage != null) {
                        Object byClass = StealthEscalation.readField(secStorage, "f_13527_", "byClass");
                        if (byClass instanceof java.util.Map<?, ?> byClassMap) {
                            try {
                                for (Object listObj : byClassMap.values()) {
                                    if (listObj instanceof java.util.Collection<?> col) {
                                        for (Object elem : col) {
                                            if (elem == target || (uuid != null && elem instanceof Entity e
                                                    && uuid.equals(e.getUUID()))) {
                                                containsTarget = true;
                                                break;
                                            }
                                        }
                                    }
                                    if (containsTarget) break;
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                    if (!containsTarget) {
                        try {
                            if (sec.getEntities().anyMatch(elem -> elem == target
                                    || (uuid != null && elem instanceof Entity e && uuid.equals(e.getUUID())))) {
                                containsTarget = true;
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    if (containsTarget) {
                        LevelWriteGuards.sanitizeSectionStorage(level, sec, target);
                        REBUILD_COUNT.incrementAndGet();
                        rebuilt++;
                    }
                }
            }
            if (rebuilt > 0) {
                CombatHooks.mark("topology.server_purge_rebuilt");
            }
        } finally {
            MUTATING.remove();
        }
        return rebuilt;
    }

    static int ensureServerHolderTopology(ServerLevel level, ServerPlayer player) {
        if (level == null || player == null || level.getServer() == null || !level.getServer().isSameThread()
                || Boolean.TRUE.equals(MUTATING.get())) {
            return 0;
        }
        MUTATING.set(Boolean.TRUE);
        int rebuilt = 0;
        try {
            int id = player.getId();
            UUID uuid = player.getUUID();
            Object mgr = StealthEscalation.readField(level, "f_143244_", "entityManager");
            if (mgr != null) {
                if (rebuildKnownUuids(mgr, uuid, true)) {
                    rebuilt++;
                }
                Object lookup = StealthEscalation.readField(mgr, "f_157494_", "visibleEntityStorage");
                if (lookup != null) {
                    if (rebuildIntLookupIfNeeded(lookup, "f_156807_", "byId", level, id, player, true)) {
                        rebuilt++;
                    }
                    if (rebuildUuidLookupIfNeeded(lookup, "f_156808_", "byUuid", level, uuid, player, true)) {
                        rebuilt++;
                    }
                }
            }
            Object ticks = StealthEscalation.readField(level, "f_143243_", "entityTickList");
            if (ticks != null) {
                if (rebuildIntLookupIfNeeded(ticks, "f_156903_", "active", level, id, player, true)) {
                    rebuilt++;
                }
                if (StealthEscalation.readField(ticks, "f_156905_", "iterated") != null
                        && rebuildIntLookupIfNeeded(ticks, "f_156905_", "iterated", level, id, player, true)) {
                    rebuilt++;
                }
            }
            if (rebuildPlayerListField(level, "f_8546_", "players", player)) {
                rebuilt++;
            }
            var playerList = level.getServer().getPlayerList();
            if (playerList != null) {
                if (rebuildPlayerListField(playerList, "f_11196_", "players", player)) {
                    rebuilt++;
                }
                if (uuid != null && rebuildPlayerUuidMap(playerList, "f_11197_", "playersByUUID", uuid, player)) {
                    rebuilt++;
                }
            }
            if (rebuilt > 0) {
                CombatHooks.mark("topology.holder_rebuilt");
            }
        } finally {
            MUTATING.remove();
        }
        return rebuilt;
    }

    static int atomicPurgeClientTopology(Level level, Entity target, int id, UUID uuid) {
        if (level == null || !level.isClientSide() || Boolean.TRUE.equals(MUTATING.get())) {
            return 0;
        }
        MUTATING.set(Boolean.TRUE);
        int rebuilt = 0;
        try {
            Object entityStorage = StealthEscalation.readField(level, "f_171631_", "entityStorage");
            Object lookup = entityStorage == null ? null
                    : StealthEscalation.readField(entityStorage, "f_157637_", "entityStorage");
            Object tickList = StealthEscalation.readField(level, "f_171630_", "tickingEntities");
            if (lookup != null) {
                if (rebuildIntLookupIfNeeded(lookup, "f_156807_", "byId", null, id, target, false)) {
                    rebuilt++;
                }
                if (rebuildUuidLookupIfNeeded(lookup, "f_156808_", "byUuid", null, uuid, target, false)) {
                    rebuilt++;
                }
            }
            if (tickList != null) {
                if (rebuildIntLookupIfNeeded(tickList, "f_156903_", "active", null, id, target, false)) {
                    rebuilt++;
                }
                if (rebuildIntLookupIfNeeded(tickList, "f_156904_", "passive", null, id, target, false)) {
                    rebuilt++;
                }
                if (StealthEscalation.readField(tickList, "f_156905_", "iterated") != null
                        && rebuildIntLookupIfNeeded(tickList, "f_156905_", "iterated", null, id, target, false)) {
                    rebuilt++;
                }
            }
            if (rebuilt > 0) {
                CombatHooks.mark("topology.client_purge_rebuilt");
            }
        } finally {
            MUTATING.remove();
        }
        return rebuilt;
    }

    static int ensureClientHolderTopology(Level level, Player player) {
        if (level == null || !level.isClientSide() || player == null || Boolean.TRUE.equals(MUTATING.get())) {
            return 0;
        }
        MUTATING.set(Boolean.TRUE);
        int rebuilt = 0;
        try {
            int id = player.getId();
            UUID uuid = player.getUUID();
            Object entityStorage = StealthEscalation.readField(level, "f_171631_", "entityStorage");
            Object lookup = entityStorage == null ? null
                    : StealthEscalation.readField(entityStorage, "f_157637_", "entityStorage");
            Object tickList = StealthEscalation.readField(level, "f_171630_", "tickingEntities");
            if (lookup != null) {
                if (rebuildIntLookupIfNeeded(lookup, "f_156807_", "byId", null, id, player, true)) {
                    rebuilt++;
                }
                if (rebuildUuidLookupIfNeeded(lookup, "f_156808_", "byUuid", null, uuid, player, true)) {
                    rebuilt++;
                }
            }
            if (tickList != null) {
                if (rebuildIntLookupIfNeeded(tickList, "f_156903_", "active", null, id, player, true)) {
                    rebuilt++;
                }
                if (StealthEscalation.readField(tickList, "f_156905_", "iterated") != null
                        && rebuildIntLookupIfNeeded(tickList, "f_156905_", "iterated", null, id, player, true)) {
                    rebuilt++;
                }
            }
            if (rebuilt > 0) {
                CombatHooks.mark("topology.client_holder_rebuilt");
            }
        } finally {
            MUTATING.remove();
        }
        return rebuilt;
    }

    private static boolean rebuildPlayerListField(Object owner, String fieldA, String fieldB, ServerPlayer player) {
        Object raw = StealthEscalation.readField(owner, fieldA, fieldB);
        if (!(raw instanceof List<?> list)) {
            return false;
        }
        int matches = 0;
        boolean readable = true;
        try {
            for (Object item : list) {
                if (item == player) matches++;
            }
        } catch (Throwable ignored) {
            readable = false;
        }
        if (readable && list.getClass() == ArrayList.class && matches == 1) {
            return false;
        }
        ArrayList<ServerPlayer> clean = new ArrayList<>();
        try {
            for (Object item : list) {
                if (item instanceof ServerPlayer sp && sp != player) {
                    clean.add(sp);
                }
            }
        } catch (Throwable ignored) {
        }
        clean.add(player);
        if (StealthEscalation.writeField(owner, fieldA, fieldB, clean)) {
            REBUILD_COUNT.incrementAndGet();
            return true;
        }
        return false;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static boolean rebuildPlayerUuidMap(Object owner, String fieldA, String fieldB, UUID uuid, ServerPlayer player) {
        Object raw = StealthEscalation.readField(owner, fieldA, fieldB);
        if (!(raw instanceof Map rawMap)) {
            return false;
        }
        boolean standard = LevelWriteGuards.isStandardUuidMap(rawMap);
        boolean ok = false;
        try {
            ok = standard && rawMap.get(uuid) == player;
        } catch (Throwable ignored) {
            ok = false;
        }
        if (ok) {
            return false;
        }
        HashMap clean = new HashMap();
        try {
            for (Object entryObj : rawMap.entrySet()) {
                if (!(entryObj instanceof Map.Entry entry)) continue;
                Object key = entry.getKey();
                Object val = entry.getValue();
                if (key instanceof UUID id && val instanceof ServerPlayer sp && !id.equals(uuid) && sp != player) {
                    clean.put(id, sp);
                }
            }
        } catch (Throwable ignored) {
        }
        clean.put(uuid, player);
        if (StealthEscalation.writeField(owner, fieldA, fieldB, clean)) {
            REBUILD_COUNT.incrementAndGet();
            return true;
        }
        return false;
    }
}
