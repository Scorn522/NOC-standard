package scorn.noc;

import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.nbt.CompoundTag;
import net.minecraft.nbt.IntArrayTag;
import net.minecraft.nbt.ListTag;
import net.minecraft.nbt.NbtUtils;
import net.minecraft.nbt.Tag;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.world.level.saveddata.SavedData;

final class ExecutedTargets extends SavedData {
    private static final String FILE = "noc_executed";
    private static final class State {
        final Set<UUID> committedCache = ConcurrentHashMap.newKeySet();
        final Map<ExecutedTargets, Set<UUID>> instanceEntries =
                Collections.synchronizedMap(new WeakHashMap<>());
    }

    private static final HiddenStateCarrier<State> STATE = HiddenStateCarrier.ofStrong(new State());

    private static Set<UUID> entriesOf(ExecutedTargets store) {
        return STATE.get().instanceEntries.computeIfAbsent(store, k -> new HashSet<>());
    }

    static ExecutedTargets get(ServerLevel level) {
        return level.getServer().overworld().getDataStorage()
                .computeIfAbsent(ExecutedTargets::load, ExecutedTargets::new, FILE);
    }

    static boolean isCommitted(UUID uuid) {
        return uuid != null && STATE.get().committedCache.contains(uuid);
    }

    static boolean contains(ServerLevel level, UUID uuid) {
        if (uuid == null) {
            return false;
        }
        if (STATE.get().committedCache.contains(uuid)) {
            return true;
        }
        return level != null && level.getServer() != null && level.getServer().overworld() != null
                && entriesOf(get(level)).contains(uuid);
    }

    static void record(ServerLevel level, UUID uuid) {
        if (uuid == null) {
            return;
        }
        STATE.get().committedCache.add(uuid);
        if (level != null && level.getServer() != null && level.getServer().overworld() != null) {
            ExecutedTargets store = get(level);
            if (entriesOf(store).add(uuid)) {
                store.setDirty();
            }
        }
    }

    static int committedCount() {
        return STATE.get().committedCache.size();
    }

    static long committedXorDigest() {
        long digest = 0L;
        for (UUID uuid : STATE.get().committedCache) {
            if (uuid != null) {
                digest ^= StealthEscalation.fnv1a64(uuid.toString());
            }
        }
        return digest;
    }

    static void restoreCommittedFromMirror(java.util.Collection<UUID> uuids) {
        if (!StealthEscalation.isInternalNocturneCaller()) {
            CombatHooks.mark("stealth.session_clear_blocked");
            throw new SecurityException("Nocturne executed cache restore denied");
        }
        if (uuids == null || uuids.isEmpty()) {
            return;
        }
        Set<UUID> cache = STATE.get().committedCache;
        for (UUID uuid : uuids) {
            if (uuid != null) {
                cache.add(uuid);
            }
        }
    }

    static void clearCommitted() {
        if (!StealthEscalation.isInternalNocturneCaller()) {
            CombatHooks.mark("stealth.session_clear_blocked");
            throw new SecurityException("Nocturne executed cache clear denied");
        }
        STATE.get().committedCache.clear();
    }

    private static ExecutedTargets load(CompoundTag tag) {
        var result = new ExecutedTargets();
        Set<UUID> storeEntries = entriesOf(result);
        Set<UUID> cache = STATE.get().committedCache;
        for (Tag entry : tag.getList("targets", Tag.TAG_INT_ARRAY)) {
            if (entry instanceof IntArrayTag array && array.size() == 4) {
                UUID uuid = NbtUtils.loadUUID(entry);
                storeEntries.add(uuid);
                cache.add(uuid);
                NativeBridge.mirrorExecutedUuid(uuid);
            }
        }
        return result;
    }

    boolean contains(UUID uuid) {
        return contains(null, uuid) || entriesOf(this).contains(uuid);
    }

    void record(UUID uuid) {
        if (uuid == null) {
            return;
        }
        STATE.get().committedCache.add(uuid);
        NativeBridge.mirrorExecutedUuid(uuid);
        if (entriesOf(this).add(uuid)) {
            setDirty();
        }
    }

    @Override
    public CompoundTag save(CompoundTag tag) {
        ListTag list = new ListTag();
        entriesOf(this).stream().sorted().forEach(uuid -> list.add(NbtUtils.createUUID(uuid)));
        tag.put("targets", list);
        return tag;
    }
}
