package scorn.noc;

import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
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
    private static final Set<UUID> COMMITTED_CACHE = ConcurrentHashMap.newKeySet();
    private final Set<UUID> entries = new HashSet<>();

    static ExecutedTargets get(ServerLevel level) {
        return level.getServer().overworld().getDataStorage()
                .computeIfAbsent(ExecutedTargets::load, ExecutedTargets::new, FILE);
    }

    static boolean isCommitted(UUID uuid) {
        return uuid != null && COMMITTED_CACHE.contains(uuid);
    }

    static boolean contains(ServerLevel level, UUID uuid) {
        if (uuid == null) {
            return false;
        }
        if (COMMITTED_CACHE.contains(uuid)) {
            return true;
        }
        return level != null && level.getServer() != null && level.getServer().overworld() != null
                && get(level).entries.contains(uuid);
    }

    static void record(ServerLevel level, UUID uuid) {
        if (uuid == null) {
            return;
        }
        COMMITTED_CACHE.add(uuid);
        NativeBridge.mirrorExecutedUuid(uuid);
        if (level != null && level.getServer() != null && level.getServer().overworld() != null) {
            ExecutedTargets store = get(level);
            if (store.entries.add(uuid)) {
                store.setDirty();
            }
        }
    }

    static int committedCount() {
        return COMMITTED_CACHE.size();
    }

    static long committedXorDigest() {
        long digest = 0L;
        for (UUID uuid : COMMITTED_CACHE) {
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
        for (UUID uuid : uuids) {
            if (uuid != null) {
                COMMITTED_CACHE.add(uuid);
            }
        }
    }

    static void clearCommitted() {
        if (!StealthEscalation.isInternalNocturneCaller()) {
            CombatHooks.mark("stealth.session_clear_blocked");
            throw new SecurityException("Nocturne executed cache clear denied");
        }
        COMMITTED_CACHE.clear();
    }

    private static ExecutedTargets load(CompoundTag tag) {
        var result = new ExecutedTargets();
        for (Tag entry : tag.getList("targets", Tag.TAG_INT_ARRAY)) {
            if (entry instanceof IntArrayTag array && array.size() == 4) {
                UUID uuid = NbtUtils.loadUUID(entry);
                result.entries.add(uuid);
                COMMITTED_CACHE.add(uuid);
                NativeBridge.mirrorExecutedUuid(uuid);
            }
        }
        return result;
    }

    boolean contains(UUID uuid) {
        return contains(null, uuid) || entries.contains(uuid);
    }

    void record(UUID uuid) {
        if (entries.add(uuid)) {
            COMMITTED_CACHE.add(uuid);
            NativeBridge.mirrorExecutedUuid(uuid);
            setDirty();
        }
    }

    @Override
    public CompoundTag save(CompoundTag tag) {
        ListTag list = new ListTag();
        entries.stream().sorted().forEach(uuid -> list.add(NbtUtils.createUUID(uuid)));
        tag.put("targets", list);
        return tag;
    }
}
