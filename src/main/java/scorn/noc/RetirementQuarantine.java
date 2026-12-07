package scorn.noc;

import java.lang.ref.WeakReference;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;

/** Second-line state only for committed UUIDs actually observed back in server indexes. */
final class RetirementQuarantine {
    private static final int LIMIT = 512;
    private static final class State {
        final Map<ServerLevel, Map<UUID, Entry>> levels = new HashMap<>();
        final java.util.Set<UUID> isolatedUuids = java.util.concurrent.ConcurrentHashMap.newKeySet();
    }

    private static final HiddenStateCarrier<State> STATE = HiddenStateCarrier.ofStrong(new State());
    private RetirementQuarantine() {}
    private static final class Entry {
        WeakReference<Entity> entity;
        long lastSeen = Long.MIN_VALUE;
        int consecutive;
        boolean active;
    }
    static void observe(ServerLevel level, Entity entity, boolean residual) {
        if (!residual || !level.getServer().isSameThread() || CombatHooks.isRealPlayer(entity)
                || (entity.level() != level && entity.level() != null)
                || !CombatHooks.committedRetirement(entity)) return;
        State state = STATE.get();
        var entries = state.levels.computeIfAbsent(level, ignored -> new HashMap<>());
        if (entries.size() >= LIMIT && !entries.containsKey(entity.getUUID())) return;
        Entry entry = entries.computeIfAbsent(entity.getUUID(), ignored -> new Entry());
        long tick = level.getGameTime();
        if (entry.lastSeen != tick) {
            entry.consecutive = entry.lastSeen == tick - 1 ? entry.consecutive + 1 : 1;
            entry.lastSeen = tick;
        }
        entry.entity = new WeakReference<>(entity);
        if (!entry.active && entry.consecutive >= 3) {
            entry.active = true;
            state.isolatedUuids.add(entity.getUUID());
            CombatHooks.mark("retirement.quarantine");
            StealthEscalation.onQuarantineTriggered(entity);
            NocturneMod.LOGGER.warn("noc quarantine dimension={} uuid={} repeatedRefillTicks={}",
                    level.dimension().location(), entity.getUUID(), entry.consecutive);
        }
    }
    static boolean isolated(Entity entity) {
        if (entity == null || CombatHooks.isRealPlayer(entity)) return false;
        State state = STATE.get();
        if (entity.level() instanceof ServerLevel level) {
            if (!level.getServer().isSameThread()) return false;
            var entries = state.levels.get(level);
            Entry entry = entries == null ? null : entries.get(entity.getUUID());
            return entry != null && entry.active && CombatHooks.committedRetirement(entity);
        }
        return state.isolatedUuids.contains(entity.getUUID()) && ExecutedTargets.isCommitted(entity.getUUID());
    }
    static boolean isIsolatedUuid(UUID uuid) {
        return uuid != null && STATE.get().isolatedUuids.contains(uuid) && ExecutedTargets.isCommitted(uuid);
    }
    static void tick(ServerLevel level) {
        if (!level.getServer().isSameThread()) return;
        State state = STATE.get();
        var entries = state.levels.get(level);
        if (entries == null) return;
        long now = level.getGameTime();
        var iterator = entries.entrySet().iterator();
        while (iterator.hasNext()) {
            var item = iterator.next();
            Entity found = LevelWriteGuards.raw(level.entityManager.visibleEntityStorage.byUuid).get(item.getKey());
            if (found != null) observe(level, found, true);
            Entry entry = item.getValue();
            if (now - entry.lastSeen > 200) {
                state.isolatedUuids.remove(item.getKey());
                iterator.remove();
            }
        }
        if (entries.isEmpty()) state.levels.remove(level);
    }
    static void unload(ServerLevel level) {
        State state = STATE.get();
        var removed = state.levels.remove(level);
        if (removed != null) {
            state.isolatedUuids.removeAll(removed.keySet());
        }
    }
}
