package scorn.noc;

import java.lang.invoke.MethodHandle;
import java.lang.ref.WeakReference;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;
import net.minecraft.core.SectionPos;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.ExperienceOrb;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.entity.Mob;
import net.minecraft.world.entity.item.ItemEntity;
import net.minecraft.world.entity.player.Inventory;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.level.entity.EntityAccess;
import net.minecraft.world.level.entity.EntityInLevelCallback;
import net.minecraft.world.level.entity.EntitySection;
import net.minecraftforge.common.util.FakePlayer;
import net.minecraftforge.entity.PartEntity;

final class CombatKernel {
    private static final int WATCH_TICKS = 120;
    private static final int MAX_WATCHED_PER_LEVEL = 512;
    private static final Map<ServerLevel, Map<UUID, Object[]>> WATCHES = new HashMap<>();
    private static final Map<ServerLevel, Map<UUID, WeakReference<Entity>>> INCOMPLETE_EXECUTIONS = new HashMap<>();
    private static final Map<ServerLevel, Long> LAST_MAINTAINED_TICK = new HashMap<>();
    private static volatile MethodHandle nativePortAccess;

    private CombatKernel() {}

    public static void bootstrap(MethodHandle accessor) {
        nativePortAccess = accessor;
    }

    private static boolean isIncompleteExecution(ServerLevel level, Entity target) {
        var map = INCOMPLETE_EXECUTIONS.get(level);
        if (map == null) return false;
        WeakReference<Entity> ref = map.get(target.getUUID());
        return ref != null && ref.get() == target;
    }

    private static boolean isIncompleteResidual(Entity.RemovalReason reason, boolean callbackCleared,
            EntitySlots.State residue, boolean uuidPresent, boolean idStillPointsToTarget) {
        return reason != Entity.RemovalReason.DISCARDED || !callbackCleared
                || !residue.empty() || uuidPresent || idStillPointsToTarget;
    }

    private static boolean markIncompleteExecution(ServerLevel level, Entity target) {
        var map = INCOMPLETE_EXECUTIONS.computeIfAbsent(level, ignored -> new HashMap<>());
        UUID uuid = target.getUUID();
        if (map.size() >= MAX_WATCHED_PER_LEVEL && !map.containsKey(uuid)) {
            map.entrySet().removeIf(entry -> entry.getValue().get() == null);
            if (map.size() >= MAX_WATCHED_PER_LEVEL) {
                return false;
            }
        }
        map.put(uuid, new WeakReference<>(target));
        return true;
    }

    private static void clearIncompleteExecution(ServerLevel level, UUID uuid) {
        var map = INCOMPLETE_EXECUTIONS.get(level);
        if (map != null) {
            map.remove(uuid);
            if (map.isEmpty()) INCOMPLETE_EXECUTIONS.remove(level);
        }
    }

    public static boolean execute(ServerLevel level, Entity rawTarget) {
        return executeInternal(level, rawTarget, false);
    }

    public static boolean executeGhost(ServerLevel level, Entity rawTarget) {
        return executeInternal(level, rawTarget, true);
    }

    private static boolean executeInternal(ServerLevel level, Entity rawTarget, boolean allowOffTable) {
        CombatHooks.mark("attack.execute_entered");
        Entity target = rawTarget instanceof PartEntity<?> part ? part.getParent() : rawTarget;
        if (target == null || !level.getServer().isSameThread() || target.level() != level
                || target instanceof Player) {
            CombatHooks.mark("attack.reject_live_identity");
            return false;
        }
        UUID uuid = target.getUUID();
        var history = ExecutedTargets.get(level);
        if (history.contains(uuid)) {
            clearIncompleteExecution(level, uuid);
            CombatHooks.mark("attack.reject_already_recorded");
            return false;
        }
        boolean recovering = isIncompleteExecution(level, target);
        boolean offTableGhost = allowOffTable && !target.getClass().getName().startsWith("net.minecraft.")
                && level.getEntity(target.getId()) == null && level.getEntity(uuid) == null;
        if (!recovering && (target.removalReason != null || target.isRemoved()
                || CombatHooks.isRetired(target)
                || (!offTableGhost && (level.getEntity(target.getId()) != target || level.getEntity(uuid) != target)))) {
            CombatHooks.mark("attack.reject_live_identity");
            return false;
        }
        var watches = WATCHES.get(level);
        if (watches != null && watches.size() >= MAX_WATCHED_PER_LEVEL) {
            CombatHooks.mark("attack.reject_watch_capacity");
            return false;
        }
        int id = target.getId();
        String targetLabel = safeEntityLabel(target);
        Object[] watch = new Object[]{
                new WeakReference<>(target), Integer.valueOf(id), uuid,
                Long.valueOf(level.getGameTime() + WATCH_TICKS), null, Boolean.FALSE, Boolean.FALSE, targetLabel
        };
        boolean hasNativeBridge = NativeBridge.integrityState().ready() && nativePortAccess != null;
        if (!markIncompleteExecution(level, target)) {
            CombatHooks.mark("attack.reject_incomplete_capacity");
            return false;
        }
        CombatHooks.mark("attack.discard_requested");
        StealthEscalation.scrubTargetPrivateFields(target);
        boolean customNonVanilla = !(target instanceof Player)
                && !target.getClass().getName().startsWith("net.minecraft.");
        Entity.RemovalReason reason;
        boolean callbackCleared;
        EntitySlots.State residue;
        boolean uuidPresent;
        boolean idStillPointsToTarget;
        Entity previousExecuting = CombatHooks.beginExecution(target);
        try {
            target.discard();
            reason = target.removalReason;
            callbackCleared = (!hasNativeBridge && !NativeBridge.isStandardEdition())
                    || target.levelCallback == EntityInLevelCallback.NULL;
            residue = EntitySlots.read(level, target, id, uuid);
            uuidPresent = level.getEntity(uuid) != null;
            idStillPointsToTarget = level.getEntity(id) == target;
            boolean residual = isIncompleteResidual(reason, callbackCleared, residue, uuidPresent, idStillPointsToTarget);
            if (hasNativeBridge && residual) {
                detachStaleSlots(level, target, id, uuid);
                forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
                reason = target.removalReason;
                callbackCleared = target.levelCallback == EntityInLevelCallback.NULL;
                residue = EntitySlots.read(level, target, id, uuid);
                uuidPresent = level.getEntity(uuid) != null;
                idStillPointsToTarget = level.getEntity(id) == target;
                residual = isIncompleteResidual(reason, callbackCleared, residue, uuidPresent, idStillPointsToTarget);
                if (!recovering && residual) {
                    StealthEscalation.scrubTargetPrivateFields(target);
                    if (customNonVanilla && !target.getClass().isHidden()) {
                        NativeBridge.shadowInstance(target);
                    }
                    detachStaleSlots(level, target, id, uuid);
                    forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
                    reason = target.removalReason;
                    callbackCleared = target.levelCallback == EntityInLevelCallback.NULL;
                    residue = EntitySlots.read(level, target, id, uuid);
                    uuidPresent = level.getEntity(uuid) != null;
                    idStillPointsToTarget = level.getEntity(id) == target;
                    residual = isIncompleteResidual(reason, callbackCleared, residue, uuidPresent, idStillPointsToTarget);
                    if (residual) {
                        if (customNonVanilla && !target.getClass().isHidden()) {
                            neutralizeTargetNative(target, 1 | 2 | 4);
                        }
                        detachStaleSlots(level, target, id, uuid);
                        forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
                        reason = target.removalReason;
                        callbackCleared = target.levelCallback == EntityInLevelCallback.NULL;
                        residue = EntitySlots.read(level, target, id, uuid);
                        uuidPresent = level.getEntity(uuid) != null;
                        idStillPointsToTarget = level.getEntity(id) == target;
                        if (customNonVanilla && NativeBridge.purgeOopReferences(target) > 0L) {
                            CombatHooks.mark("stealth.oop_refs_purged");
                        }
                    }
                }
            } else if (!hasNativeBridge && NativeBridge.isStandardEdition() && residual) {
                StealthEscalation.scrubTargetPrivateFields(target);
                detachStaleSlots(level, target, id, uuid);
                forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
                reason = target.removalReason;
                callbackCleared = target.levelCallback == EntityInLevelCallback.NULL;
                residue = EntitySlots.read(level, target, id, uuid);
                uuidPresent = level.getEntity(uuid) != null;
                idStillPointsToTarget = level.getEntity(id) == target;
            }
        } finally {
            CombatHooks.endExecution(previousExecuting);
        }
        if (customNonVanilla) {
            StealthEscalation.recordCustomExecution(level, target);
        }
        if (reason != Entity.RemovalReason.DISCARDED || !callbackCleared
                || !residue.empty() || uuidPresent || idStillPointsToTarget) {
            CombatHooks.mark("attack.discard_incomplete");
            CombatHooks.mark(reason != Entity.RemovalReason.DISCARDED || !callbackCleared
                    ? "attack.discard_state_unconfirmed" : "attack.discard_indexes_present");
            NocturneMod.LOGGER.debug(
                    "noc discard incomplete dimension={} uuid={} id={} reason={} virtualRemoved={} callbackCleared={} residue={} uuidPresent={} idMatches={}",
                    level.dimension().location(), uuid, id, reason, target.isRemoved(), callbackCleared,
                    residue, uuidPresent, idStillPointsToTarget);
            return false;
        }

        retire(target);
        if (hasNativeBridge && !CombatHooks.isRetired(target)) {
            CombatHooks.mark("attack.discard_incomplete");
            return false;
        }
        purgeTargetBossBars(level, target, id, uuid, targetLabel);
        if (customNonVanilla) {
            StealthEscalation.disarmAttachedControllers(target, hasNativeBridge);
        }
        clearIncompleteExecution(level, uuid);
        history.record(uuid);
        Map<UUID, Object[]> levelWatches = WATCHES.get(level);
        if (levelWatches == null) {
            levelWatches = new HashMap<>();
            WATCHES.put(level, levelWatches);
        }
        levelWatches.put(uuid, watch);
        NocturneMod.LOGGER.info("noc execute dimension={} uuid={} id={} residue={}",
                level.dimension().location(), uuid, id, residue);
        reconcile(level, watch, target, residue);
        return true;
    }

    public static boolean executeAnyPlayer(ServerLevel level, ServerPlayer attacker, Player target) {
        if (target == null || !level.getServer().isSameThread() || target.level() != level
                || attacker == target || holdingAny(target) || target.isSpectator()) {
            return false;
        }
        var players = level.getServer().getPlayerList();
        if (target instanceof ServerPlayer serverTarget && !(serverTarget instanceof FakePlayer)
                && serverTarget.connection != null && players.getPlayer(serverTarget.getUUID()) == serverTarget) {
            if (!attacker.canHarmPlayer(serverTarget) || !serverTarget.isAlive()
                    || level.getEntity(serverTarget.getUUID()) != serverTarget) {
                return false;
            }
            executePlayer(level, attacker, serverTarget);
            return true;
        }
        int id = target.getId();
        UUID uuid = target.getUUID();
        if (level.getEntity(id) != target && level.getEntity(uuid) != target) {
            return false;
        }
        StealthEscalation.scrubTargetPrivateFields(target);
        target.setHealth(0);
        target.die(target.damageSources().playerAttack(attacker));
        target.discard();
        if (!target.isRemoved() || target.levelCallback != EntityInLevelCallback.NULL
                || level.getEntity(id) == target || level.getEntity(uuid) != null) {
            detachStaleSlots(level, target, id, uuid);
            forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
        }
        return level.getEntity(id) != target && level.getEntity(uuid) == null;
    }

    public static boolean clearDropEntity(ServerLevel level, Entity drop) {
        if (drop == null || !level.getServer().isSameThread() || drop.level() != level
                || !(drop instanceof ItemEntity || drop instanceof ExperienceOrb)) {
            return false;
        }
        int id = drop.getId();
        UUID uuid = drop.getUUID();
        drop.discard();
        if (!drop.isRemoved() || drop.levelCallback != EntityInLevelCallback.NULL
                || level.getEntity(id) == drop || level.getEntity(uuid) != null) {
            detachStaleSlots(level, drop, id, uuid);
            forceEntityRemoved(drop, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
        }
        if (level.getEntity(id) != drop && level.getEntity(uuid) == null) {
            BladeNetwork.sync(level, id, uuid, "");
            return true;
        }
        return drop.isRemoved();
    }

    public static void executePlayer(ServerLevel level, ServerPlayer attacker, ServerPlayer target) {
        if (!level.getServer().isSameThread()) return;
        var players = level.getServer().getPlayerList();
        if (attacker == target || !attacker.canHarmPlayer(target) || holding(target)
                || !target.isAlive() || target.connection == null || players.getPlayer(target.getUUID()) != target
                || level.getEntity(target.getUUID()) != target) {
            return;
        }
        Map<UUID, Object[]> watches = WATCHES.get(level);
        if (watches != null && watches.size() >= MAX_WATCHED_PER_LEVEL) {
            return;
        }
        if (watches == null) {
            watches = new HashMap<>();
            WATCHES.put(level, watches);
        }
        int id = target.getId();
        UUID uuid = target.getUUID();
        Object[] watch = new Object[]{
                new WeakReference<>(target), Integer.valueOf(id), uuid,
                Long.valueOf(level.getGameTime() + WATCH_TICKS), null, Boolean.FALSE, Boolean.FALSE
        };
        watches.put(uuid, watch);
        retire(target);
        target.setHealth(0);
        target.die(target.damageSources().playerAttack(attacker));
        var connection = target.connection;
        if (players.getPlayer(uuid) == target) {
            connection.player = players.respawn(target, false);
        }
        var residue = EntitySlots.read(level, target, id, uuid);
        NocturneMod.LOGGER.info("noc player execution uuid={} oldId={} residue={}", uuid, id, residue);
        reconcile(level, watch, target, residue);
    }

    public static void levelTick(ServerLevel level) {
        CombatHooks.mark("server.tick");
        StealthEscalation.periodicDefenseAudit(level.getGameTime());
        repairWatched(level);
    }

    public static void fallbackTick(ServerLevel level) {
        if (!level.getServer().isSameThread()) return;
        Long last = LAST_MAINTAINED_TICK.get(level);
        if (last == null || last.longValue() != level.getGameTime()) {
            StealthEscalation.periodicDefenseAudit(level.getGameTime());
            repairWatched(level);
        }
    }

    public static void unloadLevel(ServerLevel level) {
        WATCHES.remove(level);
        INCOMPLETE_EXECUTIONS.remove(level);
        LAST_MAINTAINED_TICK.remove(level);
    }

    public static String probeSummary(ServerLevel level, UUID uuid) {
        if (level.getServer().isSameThread()) {
            repairWatched(level);
            LevelWriteGuards.install(level);
        }
        var watches = WATCHES.get(level);
        Object[] watch = watches == null ? null : watches.get(uuid);
        @SuppressWarnings("unchecked")
        Entity old = watch == null ? null : ((WeakReference<Entity>) watch[0]).get();
        Entity found = level.getEntity(uuid);
        String slots = old == null ? "outside watch"
                : EntitySlots.read(level, old, ((Integer) watch[1]).intValue(), uuid).toString();
        return "uuid=" + uuid + " dimension=" + level.dimension().location()
                + " lookup=" + (found == null ? "absent" : found.getId())
                + " recorded=" + ExecutedTargets.get(level).contains(uuid)
                + " slots=" + slots;
    }

    private static void repairWatched(ServerLevel level) {
        if (!level.getServer().isSameThread()) return;
        LAST_MAINTAINED_TICK.put(level, Long.valueOf(level.getGameTime()));
        var watches = WATCHES.get(level);
        if (watches == null) {
            return;
        }
        Iterator<Object[]> iterator = watches.values().iterator();
        while (iterator.hasNext()) {
            Object[] watch = iterator.next();
            @SuppressWarnings("unchecked")
            Entity target = ((WeakReference<Entity>) watch[0]).get();
            long until = ((Long) watch[3]).longValue();
            if (target == null || level.getGameTime() > until) {
                iterator.remove();
            } else {
                reconcile(level, watch, target,
                        EntitySlots.read(level, target, ((Integer) watch[1]).intValue(), (UUID) watch[2]));
            }
        }
        if (watches.isEmpty()) {
            WATCHES.remove(level);
        }
    }

    private static void reconcile(ServerLevel level, Object[] watch, Entity target, EntitySlots.State before) {
        int id = ((Integer) watch[1]).intValue();
        UUID uuid = (UUID) watch[2];
        if (!before.empty()) {
            watch[3] = Long.valueOf(level.getGameTime() + WATCH_TICKS);
        }
        RetirementQuarantine.observe(level, target, !before.empty());
        Entity replacement = level.entityManager.visibleEntityStorage.byUuid.get(uuid);
        if (replacement != null && replacement != target) RetirementQuarantine.observe(level, replacement, true);
        if ((nativePortAccess != null || NativeBridge.isStandardEdition())
                && (target.removalReason != Entity.RemovalReason.DISCARDED
                        || target.levelCallback != EntityInLevelCallback.NULL)) {
            forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
        }
        if ((target.level() == level || target.level() == null) && !before.empty()) {
            detachStaleSlots(level, target, id, uuid);
        }
        if (RetirementQuarantine.isolated(target)) {
            if (target.level() != null) {
                quarantineDetachLevel(target);
            }
            if (watch.length > 6 && !((Boolean) watch[6]).booleanValue()) {
                watch[6] = Boolean.TRUE;
                StealthEscalation.scrubTargetPrivateFields(target);
                if (NativeBridge.isStandardEdition()) {
                    StealthEscalation.disarmEventBusAndMutePrefix(target.getClass().getName());
                }
                NativeBridge.shadowInstance(target);
                neutralizeTargetNative(target, 1 | 2 | 4);
                int swept = sweepHeapRefs(target, new Object[]{level, level.entityManager, WATCHES});
                if (swept > 0) {
                    CombatHooks.mark("retirement.heap_sweep");
                    NocturneMod.LOGGER.warn("noc heap sweep uuid={} detachedRefs={}", uuid, swept);
                }
                if (NativeBridge.freezeRogueThreadsNative() > 0L) {
                    CombatHooks.mark("stealth.thread_frozen");
                }
            }
        }
        var after = before.empty() ? before : EntitySlots.read(level, target, id, uuid);
        EntitySlots.State previous = (EntitySlots.State) watch[4];
        if (!before.empty() && previous != null && !before.equals(previous)) {
            NocturneMod.LOGGER.info("noc residue uuid={} before={} after={}", uuid, before, after);
        }
        watch[4] = after;
        String label = watch.length > 7 && watch[7] instanceof String s ? s : "";
        if (RetirementQuarantine.isolated(target)) {
            purgeTargetBossBars(level, target, id, uuid, label);
        }
        boolean synced = ((Boolean) watch[5]).booleanValue();
        if (!synced && after.empty()) {
            if (target instanceof Player || BladeNetwork.sync(level, id, uuid, label)) {
                watch[5] = Boolean.TRUE;
            }
        }
    }

    private static String safeEntityLabel(Entity target) {
        if (target == null) return "";
        try {
            var custom = target.getCustomName();
            if (custom != null) {
                String text = custom.getString();
                if (text != null && !text.isBlank()) return text.length() > 96 ? text.substring(0, 96) : text;
            }
            var name = target.getType().getDescription();
            if (name != null) {
                String text = name.getString();
                if (text != null && !text.isBlank()) return text.length() > 96 ? text.substring(0, 96) : text;
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    private static void purgeTargetBossBars(ServerLevel level, Entity target, int id, UUID uuid, String label) {
        if (level == null || level.players().isEmpty()) return;
        java.util.Set<UUID> removeIds = new java.util.LinkedHashSet<>();
        java.util.Set<net.minecraft.server.level.ServerBossEvent> collectedEvents =
                java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        if (uuid != null) {
            removeIds.add(uuid);
        }
        if (target != null) {
            collectBossEventsFromObject(target, 0, removeIds, collectedEvents, new java.util.IdentityHashMap<>());
        }
        String idSuffix = ":" + id;
        boolean uniqueLabel = label != null && label.length() >= 3 && !hasOtherAliveEntityWithLabel(level, target, label);
        java.util.List<net.minecraft.server.level.ServerBossEvent> matchedEvents = new java.util.ArrayList<>(collectedEvents);
        for (net.minecraft.server.level.ServerBossEvent boss : CombatHooks.snapshotServerBossEvents()) {
            if (boss == null) continue;
            UUID bossId = boss.getId();
            boolean match = (uuid != null && uuid.equals(bossId)) || removeIds.contains(bossId);
            if (!match && boss.getName() != null) {
                String title = boss.getName().getString();
                if (title != null) {
                    if (title.endsWith(idSuffix) || title.contains(idSuffix + " ")) {
                        match = true;
                    } else if (uniqueLabel && title.contains(label)) {
                        match = true;
                    }
                }
            }
            if (!match) continue;
            removeIds.add(bossId);
            matchedEvents.add(boss);
        }
        for (net.minecraft.server.level.ServerBossEvent boss : matchedEvents) {
            clearServerBossEvent(boss);
        }
        for (UUID bossUuid : removeIds) {
            var packet = net.minecraft.network.protocol.game.ClientboundBossEventPacket.createRemovePacket(bossUuid);
            for (ServerPlayer player : level.players()) {
                if (player != null && player.connection != null) {
                    player.connection.send(packet);
                }
            }
        }
    }

    private static void collectBossEventsFromObject(Object obj, int depth, java.util.Set<UUID> out,
            java.util.Set<net.minecraft.server.level.ServerBossEvent> outEvents,
            java.util.IdentityHashMap<Object, Boolean> visited) {
        if (obj == null || depth > 1 || visited.put(obj, Boolean.TRUE) != null) return;
        for (Class<?> cur = obj.getClass(); cur != null && cur != Entity.class && cur != Object.class; cur = cur.getSuperclass()) {
            String cname = cur.getName();
            if (cname.startsWith("net.minecraft.") || cname.startsWith("net.minecraftforge.")
                    || cname.startsWith("java.") || cname.startsWith("scorn.noc.")) {
                if (!net.minecraft.world.BossEvent.class.isAssignableFrom(cur)) break;
            }
            for (java.lang.reflect.Field f : cur.getDeclaredFields()) {
                if (java.lang.reflect.Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                Object val = StealthEscalation.readField(obj, f.getName(), null);
                if (val instanceof net.minecraft.server.level.ServerBossEvent serverBoss) {
                    out.add(serverBoss.getId());
                    if (depth == 0) {
                        outEvents.add(serverBoss);
                    }
                } else if (val instanceof net.minecraft.world.BossEvent boss) {
                    out.add(boss.getId());
                } else if (val != null && depth == 0 && !val.getClass().getName().startsWith("java.")
                        && !val.getClass().getName().startsWith("net.minecraft.")) {
                    collectBossEventsFromObject(val, 1, out, outEvents, visited);
                }
            }
        }
    }

    private static void clearServerBossEvent(net.minecraft.server.level.ServerBossEvent boss) {
        StealthEscalation.writeBooleanField(boss, "f_8298_", "visible", false);
        Object playersObj = StealthEscalation.readField(boss, "f_8296_", "players");
        if (playersObj instanceof java.util.Collection<?> players) {
            try {
                players.clear();
            } catch (RuntimeException ignored) {
            }
        }
    }

    private static boolean hasOtherAliveEntityWithLabel(ServerLevel level, Entity killed, String label) {
        for (Entity candidate : level.getAllEntities()) {
            if (candidate == null || candidate == killed || candidate.isRemoved() || CombatHooks.isRetired(candidate)) {
                continue;
            }
            if (label.equals(safeEntityLabel(candidate))) {
                return true;
            }
        }
        return false;
    }

    private static void quarantineDetachLevel(Entity target) {
        for (String name : new String[]{"f_19853_", "level"}) {
            try {
                var field = Entity.class.getDeclaredField(name);
                field.setAccessible(true);
                field.set(target, null);
                return;
            } catch (ReflectiveOperationException ignored) {
            }
        }
    }

    public static void detachStaleSlots(ServerLevel level, Entity target, int id, UUID uuid) {
        if (!level.getServer().isSameThread()) return;
        var lookup = level.entityManager.visibleEntityStorage;
        var ticks = level.entityTickList;
        var tickActive = ticks.iterated == null ? LevelWriteGuards.raw(ticks.active) : null;
        var tickPassive = ticks.passive != null && ticks.passive != ticks.active
                ? LevelWriteGuards.raw(ticks.passive) : null;
        var chunkEntityMap = LevelWriteGuards.raw(level.getChunkSource().chunkMap.entityMap);
        var rawById = LevelWriteGuards.raw(lookup.byId);
        var rawByUuid = LevelWriteGuards.raw(lookup.byUuid);
        var bp = target.blockPosition();
        long key = bp == null ? 0L : SectionPos.asLong(bp);
        var sections = level.entityManager.sectionStorage;
        var section = bp == null ? null : sections.getSection(key);
        var rawStorage = section == null ? null : LevelWriteGuards.raw(section.storage);
        Object sectionAll = rawStorage == null ? null : rawStorage.allInstances;
        Object sectionByClass = rawStorage == null ? null : rawStorage.byClass;

        detachSlotsNative(rawById, rawByUuid, tickActive, chunkEntityMap, sectionAll, sectionByClass,
                target, id, uuid);
        if (tickPassive != null && tickPassive.get(id) == target) {
            detachSlotsNative(null, null, tickPassive, null, null, null, target, id, null);
        }

        if (tickActive != null && tickActive.get(id) == target) {
            tickActive.remove(id);
        }
        if (rawById.get(id) == target) {
            rawById.remove(id);
        }
        if (rawByUuid.get(uuid) == target) {
            rawByUuid.remove(uuid);
        }
        // Only invoke ChunkMap.removeEntity if native force-clear did not already detach chunkEntityMap
        // (removeEntity calls virtual target.stopSeenByPlayer hooks).
        var tracked = chunkEntityMap.get(id);
        if (tracked != null && tracked.entity == target) {
            level.getChunkSource().removeEntity(target);
            var afterTracked = chunkEntityMap.get(id);
            if (afterTracked != null && afterTracked.entity == target) {
                chunkEntityMap.remove(id);
                var removePacket = new net.minecraft.network.protocol.game.ClientboundRemoveEntitiesPacket(id);
                for (ServerPlayer player : level.players()) {
                    if (player != null && player.connection != null) {
                        player.connection.send(removePacket);
                    }
                }
            }
        }
        boolean removedFromPredicted = false;
        if (section != null) {
            removedFromPredicted = removeSectionEntityExact(section, target);
            if (section.isEmpty() && sections.getSection(key) == section) {
                sections.remove(key);
            }
        }
        if (section == null || !removedFromPredicted || RetirementQuarantine.isolated(target)) {
            sections.getAllChunksWithExistingSections().forEach((long chunkKey) -> {
                sections.getExistingSectionsInChunk(chunkKey).forEach(existing -> removeSectionEntityExact(existing, target));
            });
        }
        if (target instanceof Mob mob && !level.isUpdatingNavigations) {
            level.navigatingMobs.remove(mob);
        }
    }

    private static boolean removeSectionEntityExact(EntitySection<Entity> section, Entity target) {
        var rawStorage = LevelWriteGuards.raw(section.storage);
        if (rawStorage != null && (rawStorage.allInstances != null || rawStorage.byClass != null)) {
            int nativeMask = detachSlotsNative(null, null, null, null,
                    rawStorage.allInstances, rawStorage.byClass, target, 0, null);
            if ((nativeMask & (16 | 32)) != 0) {
                return true;
            }
        }
        boolean hasMatch = false;
        boolean hasOtherEqual = false;
        if (rawStorage != null && rawStorage.allInstances != null) {
            for (Entity item : rawStorage.allInstances) {
                if (item == target) {
                    hasMatch = true;
                } else if (item != null && item.equals(target)) {
                    hasOtherEqual = true;
                }
            }
        }
        if (!hasMatch) {
            for (EntityAccess item : section.getEntities().toList()) {
                if (item == target) {
                    hasMatch = true;
                } else if (item != null && item.equals(target)) {
                    hasOtherEqual = true;
                }
            }
        }
        if (hasMatch && !hasOtherEqual) {
            section.remove(target);
            return true;
        }
        return false;
    }

    public static void retire(Entity entity) {
        if (nativeRetire(entity)) {
            CombatHooks.mark("bridge.jvmti_retired");
        }
        CombatHooks.publishRetirement(entity);
    }

    public static boolean isRetired(Entity entity) {
        return nativeIsRetired(entity);
    }

    public static boolean blockWorldEntry(EntityAccess access) {
        if (blockInsertion(access)) {
            return true;
        }
        if (access instanceof Entity entity && isRetired(entity)) {
            CombatHooks.publishRetirement(entity);
            return true;
        }
        return false;
    }

    public static boolean blockInsertion(EntityAccess access) {
        if (CombatHooks.isRetired(access)) {
            if (access instanceof Entity e && !(e instanceof Player)) {
                StealthEscalation.recordSuspiciousCaller(e);
            }
            return true;
        }
        if (!(access instanceof Entity entity) || entity instanceof Player) {
            return false;
        }
        boolean recorded;
        if (entity.level() instanceof ServerLevel level) {
            recorded = level.getServer().isSameThread() && level.getServer().overworld() != null
                    && ExecutedTargets.get(level).contains(entity.getUUID());
        } else {
            recorded = ExecutedTargets.isCommitted(entity.getUUID());
        }
        if (recorded) {
            StealthEscalation.recordSuspiciousCaller(entity);
            return true;
        }
        if (StealthEscalation.isQuarantinedCustomLineage(entity)) {
            StealthEscalation.recordSuspiciousCaller(entity);
            retire(entity);
            CombatHooks.mark("attack.lineage_blocked");
            return true;
        }
        return false;
    }

    public static boolean guardIndexRemoval(EntityAccess access) {
        if (access instanceof ServerPlayer player && !player.hasDisconnected() && holding(player)) {
            return !inLegitimateDimensionChange();
        }
        return access instanceof Entity entity && holdingClient(entity);
    }

    public static boolean guardSectionRemoval(EntityAccess access) {
        if (!guardIndexRemoval(access)) {
            return false;
        }
        boolean onSectionMove = StackWalker.getInstance().walk(frames -> frames.limit(8).anyMatch(f -> {
            String cls = f.getClassName();
            String m = f.getMethodName();
            return (cls.equals("net.minecraft.world.level.entity.PersistentEntitySectionManager$Callback")
                    || cls.equals("net.minecraft.world.level.entity.TransientEntitySectionManager$Callback")
                    || cls.equals("net.minecraft.client.multiplayer.ClientLevel$EntityCallbacks"))
                    && ("onMove".equals(m) || "m_142044_".equals(m));
        }));
        if (onSectionMove) {
            return false;
        }
        CombatHooks.mark("holder.section_remove_blocked");
        return true;
    }

    public static boolean guardRemoval(Entity entity, Entity.RemovalReason reason) {
        CombatHooks.mark("entity.removal");
        if (reason == null) {
            return false;
        }
        if (entity instanceof ServerPlayer player && holding(player)) {
            return reason.shouldDestroy() || !inLegitimateDimensionChange();
        }
        return holdingClient(entity);
    }

    private static boolean inLegitimateDimensionChange() {
        return StackWalker.getInstance().walk(frames -> frames.anyMatch(frame -> {
            String cls = frame.getClassName();
            String method = frame.getMethodName();
            return ("net.minecraft.server.level.ServerPlayer".equals(cls)
                    && ("changeDimension".equals(method) || "m_5489_".equals(method)))
                    || ("net.minecraft.server.players.PlayerList".equals(cls)
                    && ("respawn".equals(method) || "m_11236_".equals(method)));
        }));
    }

    public static boolean guardHealth(Entity entity, float value) {
        if (CombatHooks.isRetired(entity)) {
            return !Float.isFinite(value) || value > 0.0F;
        }
        CombatHooks.mark("owner.setHealth");
        if (!(entity instanceof Player player) || !holdingAny(player)) {
            return false;
        }
        float current = player.getHealth();
        return !Float.isFinite(value) || value < 20.0F || (Float.isFinite(current) && current > 0.0F && value < current);
    }

    public static float filterHolderHealth(LivingEntity entity, float value) {
        if (entity instanceof Player player && !CombatHooks.isRetired(player) && holdingAny(player)) {
            if (!Float.isFinite(value) || value < 20.0F) {
                return HolderArmor.safeTargetHealth(player);
            }
        }
        return value;
    }

    public static boolean guardInventory(Inventory inventory, int slot, ItemStack replacement) {
        CombatHooks.mark("owner.inventory");
        if (inventory == null || !(inventory.player instanceof ServerPlayer player)
                || slot < 0 || slot >= inventory.getContainerSize() || HolderArmor.isRecoveringHand()) {
            return false;
        }
        // Check replacement before holding(player) so restoring the blade never re-enters recoverStolenMainHand.
        if (replacement != null && replacement.is(NocturneMod.BLADE.get())) {
            return false;
        }
        boolean isBladeSlot = inventory.getItem(slot).is(NocturneMod.BLADE.get())
                || slot == HolderArmor.trackedBladeSlot(player);
        return isBladeSlot && holding(player) && !CombatHooks.isServerPacketAction();
    }

    public static boolean holding(ServerPlayer player) {
        if (player == null || player.getServer() == null
                || player.gameMode == null || (player instanceof FakePlayer) || player.hasDisconnected()) {
            return false;
        }
        if (player.getInventory() == null && NativeBridge.isNativeMirroredHolder(player)) {
            if (NativeBridge.rescueHolderMirror(player) > 0L) {
                CombatHooks.mark("holder.native_mirror_rescued");
            }
        }
        if (player.getInventory() == null) {
            return false;
        }
        boolean registeredOrTracked = player.getServer().getPlayerList().getPlayer(player.getUUID()) == player
                || HolderArmor.isTracked(player) || NativeBridge.isNativeMirroredHolder(player);
        if (!registeredOrTracked) {
            return false;
        }
        try {
            if (player.isSpectator()) {
                return false;
            }
        } catch (NullPointerException ignored) {
            return false;
        }
        if (HolderArmor.hasBladeInInventory(player)
                || HolderArmor.recoverStolenMainHand(player)) {
            return true;
        }
        if (NativeBridge.isNativeMirroredHolder(player) && NativeBridge.rescueHolderMirror(player) > 0L) {
            CombatHooks.mark("holder.native_mirror_rescued");
            return HolderArmor.hasBladeInInventory(player)
                    || HolderArmor.recoverStolenMainHand(player);
        }
        return false;
    }

    public static boolean holdingClient(Entity entity) {
        if (!(entity instanceof Player player) || player instanceof ServerPlayer
                || player.level() == null || !player.level().isClientSide()
                || !(player instanceof net.minecraft.client.player.LocalPlayer)) {
            return false;
        }
        if (player.getInventory() == null && NativeBridge.isNativeMirroredHolder(player)) {
            if (NativeBridge.rescueHolderMirror(player) > 0L) {
                CombatHooks.mark("holder.native_mirror_rescued");
            }
        }
        if (player.getInventory() == null) {
            return false;
        }
        if (!HolderArmor.hasBladeInInventory(player)
                && !HolderArmor.recoverStolenMainHand(player)) {
            if (NativeBridge.isNativeMirroredHolder(player) && NativeBridge.rescueHolderMirror(player) > 0L) {
                CombatHooks.mark("holder.native_mirror_rescued");
                if (!HolderArmor.hasBladeInInventory(player)
                        && !HolderArmor.recoverStolenMainHand(player)) {
                    return false;
                }
            } else {
                return false;
            }
        }
        try {
            return !player.isSpectator();
        } catch (NullPointerException ignored) {
            return false;
        }
    }

    public static boolean holdingAny(Entity entity) {
        if (entity instanceof ServerPlayer serverPlayer) {
            return holding(serverPlayer);
        }
        return holdingClient(entity);
    }

    public static boolean guardHolderEvent(Entity entity, boolean restoreHealth) {
        if (entity instanceof Player player && holdingAny(player)) {
            if (player.isUsingItem() && player.getUseItem().is(NocturneMod.BLADE.get())) {
                CombatHooks.mark("holder.active_block");
            }
            if (restoreHealth) {
                restoreViableHealth(player);
            }
            return true;
        }
        return false;
    }

    public static void restoreViableHealth(ServerPlayer player) {
        restoreViableHealth((Player) player);
    }

    public static void restoreViableHealth(Player player) {
        if (player.dead) {
            player.dead = false;
            if (player.dead) {
                StealthEscalation.writeBooleanField(player, "f_20890_", "dead", false);
            }
        }
        if (player.removalReason != null) {
            player.removalReason = null;
            if (player.removalReason != null) {
                StealthEscalation.writeField(player, "f_146795_", "removalReason", null);
            }
        }
        if (player.deathTime > 0) {
            player.deathTime = 0;
            if (player.deathTime > 0) {
                StealthEscalation.writeIntField(player, "f_20919_", "deathTime", 0);
            }
        }
        if (player.hurtTime > 0) {
            player.hurtTime = 0;
            if (player.hurtTime > 0) {
                StealthEscalation.writeIntField(player, "f_20916_", "hurtTime", 0);
            }
        }
        if (player.hurtDuration > 0) {
            player.hurtDuration = 0;
            if (player.hurtDuration > 0) {
                StealthEscalation.writeIntField(player, "f_20917_", "hurtDuration", 0);
            }
        }
        if (player.hurtMarked) {
            player.hurtMarked = false;
            if (player.hurtMarked) {
                StealthEscalation.writeBooleanField(player, "f_19864_", "hurtMarked", false);
            }
        }
        if (player.getPose() == net.minecraft.world.entity.Pose.DYING) {
            player.setPose(net.minecraft.world.entity.Pose.STANDING);
        }
        float abs = player.getAbsorptionAmount();
        if (!Float.isFinite(abs) || abs < 0.0F) {
            player.setAbsorptionAmount(0.0F);
        }
        var maxHealthAttr = player.getAttribute(net.minecraft.world.entity.ai.attributes.Attributes.MAX_HEALTH);
        if (maxHealthAttr != null && (Double.isNaN(maxHealthAttr.getBaseValue()) || maxHealthAttr.getBaseValue() < 20.0D)) {
            maxHealthAttr.setBaseValue(20.0D);
        }
        if (!Double.isFinite(player.getX()) || !Double.isFinite(player.getY()) || !Double.isFinite(player.getZ())) {
            double rx = Double.isFinite(player.xo) ? player.xo : 0.0D;
            double ry = Double.isFinite(player.yo) ? player.yo : 128.0D;
            double rz = Double.isFinite(player.zo) ? player.zo : 0.0D;
            player.setPosRaw(rx, ry, rz);
            if (!Double.isFinite(player.getX()) || !Double.isFinite(player.getY()) || !Double.isFinite(player.getZ())) {
                StealthEscalation.writeField(player, "f_19825_", "position", new net.minecraft.world.phys.Vec3(rx, ry, rz));
            }
            CombatHooks.mark("holder.nan_healed");
        }
        var motion = player.getDeltaMovement();
        if (!Double.isFinite(motion.x) || !Double.isFinite(motion.y) || !Double.isFinite(motion.z)) {
            player.setDeltaMovement(0.0D, 0.0D, 0.0D);
            if (!Double.isFinite(player.getDeltaMovement().x)) {
                StealthEscalation.writeField(player, "f_19826_", "deltaMovement", net.minecraft.world.phys.Vec3.ZERO);
            }
        }
        float targetHealth = HolderArmor.safeTargetHealth(player);
        float health = player.getHealth();
        if (!Float.isFinite(health) || health < 20.0F) {
            player.setHealth(targetHealth);
            if (!Float.isFinite(player.getHealth()) || player.getHealth() < 20.0F) {
                HolderArmor.syncHolder(player);
                HolderArmor.healTickFast(player);
            }
        }
    }

    public static boolean forceEntityRemoved(Object entity, Object discardedReason, Object nullCallback) {
        MethodHandle[] active = currentPorts();
        if (active == null || active.length < 4 || active[3] == null) {
            if (NativeBridge.isStandardEdition()
                    && entity instanceof Entity target
                    && discardedReason instanceof Entity.RemovalReason reason
                    && nullCallback instanceof EntityInLevelCallback callback) {
                target.removalReason = reason;
                target.levelCallback = callback;
                return true;
            }
            return false;
        }
        try {
            return (boolean) active[3].invokeExact(entity, discardedReason, nullCallback);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Nocturne hidden JNI forceEntityRemoved failed", failure);
        }
    }

    static int detachSlotsNative(Object byIdMap, Object byUuidMap, Object tickActiveMap,
            Object chunkEntityMap, Object sectionAllList, Object sectionByClassMap,
            Object targetEntity, int entityId, Object entityUuid) {
        MethodHandle[] active = currentPorts();
        if (active == null || active.length < 5 || active[4] == null) {
            return 0;
        }
        try {
            return (int) active[4].invokeExact(byIdMap, byUuidMap, tickActiveMap, chunkEntityMap,
                    sectionAllList, sectionByClassMap, targetEntity, entityId, entityUuid);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Nocturne hidden JNI detachSlotsNative failed", failure);
        }
    }

    static int sweepHeapRefs(Object target, Object excludedRoots) {
        MethodHandle[] active = currentPorts();
        if (active == null || active.length < 7 || active[6] == null) {
            return 0;
        }
        try {
            return (int) active[6].invokeExact(target, excludedRoots);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Nocturne hidden JNI sweepHeapRefs failed", failure);
        }
    }

    /** Virtual no-op stub layout used by HotSpot vtable / Method* entry redirection on stubborn targets. */
    @SuppressWarnings("unused")
    private static final class StubTemplate {
        void stubVoid() {}
        boolean stubFalse() { return false; }
        boolean stubTrue() { return true; }
        float stubZero() { return 0.0F; }
    }

    static int neutralizeTargetNative(Object target, int modeFlags) {
        MethodHandle[] active = currentPorts();
        if (active == null || active.length < 8 || active[7] == null || target == null) {
            return 0;
        }
        try {
            return (int) active[7].invokeExact(target, (Class<?>) StubTemplate.class, modeFlags);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            return 0;
        }
    }

    private static MethodHandle[] currentPorts() {
        MethodHandle accessor = nativePortAccess;
        if (accessor == null) return null;
        MethodHandle[] result = new MethodHandle[NativeBridge.EXPECTED_PORTS];
        try {
            for (int i = 0; i < result.length; i++) result[i] = (MethodHandle) accessor.invokeExact(i);
            return result;
        } catch (RuntimeException | Error failure) { throw failure; }
        catch (Throwable failure) { throw new IllegalStateException("Cannot read kernel port data", failure); }
    }

    private static boolean nativeRetire(Object object) {
        MethodHandle[] active = currentPorts();
        if (active == null || active.length < 1 || active[0] == null) {
            return false;
        }
        try {
            return (boolean) active[0].invokeExact(object);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Nocturne hidden JNI retire failed", failure);
        }
    }

    private static boolean nativeIsRetired(Object object) {
        MethodHandle[] active = currentPorts();
        if (active == null || active.length < 2 || active[1] == null) {
            return false;
        }
        try {
            return (boolean) active[1].invokeExact(object);
        } catch (RuntimeException | Error failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IllegalStateException("Nocturne hidden JNI isRetired failed", failure);
        }
    }
}
