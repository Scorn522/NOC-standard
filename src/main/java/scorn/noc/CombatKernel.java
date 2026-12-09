package scorn.noc;

import java.lang.invoke.MethodHandle;
import java.lang.ref.WeakReference;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;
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
    private static final int WATCH_TICKS = 167;
    private static final int MAX_WATCHED_PER_LEVEL = 1337;
    private static final long RESPAWN_BLOCK_NANOS = 7_891_000_000L;
    private static final StackWalker EXACT_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static final IsolatedStateVault.WatchMapVault<UUID, Object[]> WATCH_VAULT =
            new IsolatedStateVault.WatchMapVault<>(true);

    private static final class KernelState {
        final Map<ServerLevel, Map<UUID, WeakReference<Entity>>> incompleteExecutions = new HashMap<>();
        final Map<ServerLevel, java.util.List<RespawnBlock>> respawnBlocks = new java.util.WeakHashMap<>();
        final Map<ServerLevel, Long> lastMaintainedTick = new HashMap<>();
        final Map<ServerLevel, Integer> lastSweepDisarmEpoch = new java.util.WeakHashMap<>();
        final ThreadLocal<Boolean> inRestoreViableHealth = ThreadLocal.withInitial(() -> Boolean.FALSE);
        volatile MethodHandle nativePortAccess;
    }

    private static final HiddenStateCarrier<KernelState> STATE =
            HiddenStateCarrier.ofStrong(new KernelState());

    private static final class RespawnBlock {
        private final Class<?> entityClass;
        private final net.minecraft.world.entity.EntityType<?> type;
        private final net.minecraft.world.phys.Vec3 pos;
        private final double radiusSqr;
        private final long expireNanos;

        RespawnBlock(Class<?> entityClass, net.minecraft.world.entity.EntityType<?> type,
                     net.minecraft.world.phys.Vec3 pos, double radiusSqr, long expireNanos) {
            this.entityClass = entityClass;
            this.type = type;
            this.pos = pos;
            this.radiusSqr = radiusSqr;
            this.expireNanos = expireNanos;
        }

        Class<?> entityClass() { return entityClass; }
        net.minecraft.world.entity.EntityType<?> type() { return type; }
        net.minecraft.world.phys.Vec3 pos() { return pos; }
        double radiusSqr() { return radiusSqr; }
        long expireNanos() { return expireNanos; }
    }

    private CombatKernel() {}

    public static void bootstrap(MethodHandle accessor) {
        STATE.get().nativePortAccess = accessor;
    }

    private static boolean isIncompleteExecution(ServerLevel level, Entity target) {
        var map = STATE.get().incompleteExecutions.get(level);
        if (map == null) return false;
        WeakReference<Entity> ref = map.get(StealthEscalation.rawEntityUuid(target));
        return ref != null && ref.get() == target;
    }

    private static boolean isIncompleteResidual(Entity.RemovalReason reason, boolean callbackCleared,
            EntitySlots.State residue, boolean uuidPresent, boolean idStillPointsToTarget) {
        return reason != Entity.RemovalReason.DISCARDED || !callbackCleared
                || !residue.empty() || uuidPresent || idStillPointsToTarget;
    }

    private static boolean markIncompleteExecution(ServerLevel level, Entity target) {
        var map = STATE.get().incompleteExecutions.computeIfAbsent(level, ignored -> new HashMap<>());
        UUID uuid = StealthEscalation.rawEntityUuid(target);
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
        var incomplete = STATE.get().incompleteExecutions;
        var map = incomplete.get(level);
        if (map != null) {
            map.remove(uuid);
            if (map.isEmpty()) incomplete.remove(level);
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
        if (target == null || !level.getServer().isSameThread() || CombatHooks.isRealPlayer(target)) {
            CombatHooks.mark("attack.reject_live_identity");
            return false;
        }
        UUID uuid = StealthEscalation.rawEntityUuid(target);
        Class<?> originalTargetCls = target.getClass();
        int rawId = StealthEscalation.rawEntityId(target);
        boolean indexedByKey = level.getEntity(rawId) == target || level.getEntity(uuid) == target;
        boolean liveInLevelSlots = indexedByKey
                || !EntitySlots.read(level, target, rawId, uuid).empty();
        boolean customNonVanillaCandidate = !StealthEscalation.isTrustedVanillaClass(originalTargetCls);
        if (!liveInLevelSlots && customNonVanillaCandidate) {
            try {
                for (Entity e : level.getAllEntities()) {
                    if (e == target) {
                        liveInLevelSlots = true;
                        break;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        boolean levelMatches = target.level() == level || StealthEscalation.rawEntityLevel(target) == level;
        if (!levelMatches && !(customNonVanillaCandidate && (allowOffTable || liveInLevelSlots))) {
            CombatHooks.mark("attack.reject_live_identity");
            NocturneMod.LOGGER.debug(
                    "noc reject_live_identity stage=level cls={} rawId={} uuid={} allowOffTable={} liveInSlots={}",
                    originalTargetCls.getName(), rawId, uuid, allowOffTable, liveInLevelSlots);
            return false;
        }
        if (ExecutedTargets.contains(level, uuid) && !(customNonVanillaCandidate && liveInLevelSlots)) {
            clearIncompleteExecution(level, uuid);
            CombatHooks.mark("attack.reject_already_recorded");
            return false;
        }
        boolean recovering = isIncompleteExecution(level, target)
                || (customNonVanillaCandidate && liveInLevelSlots
                        && (ExecutedTargets.contains(level, uuid)
                                || CombatHooks.isRetired(target)
                                || target.removalReason != null));
        boolean offTableGhost = allowOffTable && !originalTargetCls.getName().startsWith("net.minecraft.")
                && !liveInLevelSlots;
        boolean treatRemoved = customNonVanillaCandidate
                ? (target.removalReason != null && !liveInLevelSlots)
                : (target.removalReason != null || target.isRemoved());
        if (!recovering && (treatRemoved
                || CombatHooks.isRetired(target)
                || (!offTableGhost && !liveInLevelSlots))) {
            CombatHooks.mark("attack.reject_live_identity");
            NocturneMod.LOGGER.debug(
                    "noc reject_live_identity stage=identity cls={} rawId={} uuid={} allowOffTable={} liveInSlots={} offTable={} treatRemoved={} retired={} levelMatches={}",
                    originalTargetCls.getName(), rawId, uuid, allowOffTable, liveInLevelSlots, offTableGhost,
                    treatRemoved, CombatHooks.isRetired(target), levelMatches);
            return false;
        }
        if (WATCH_VAULT.size(level) >= MAX_WATCHED_PER_LEVEL) {
            CombatHooks.mark("attack.reject_watch_capacity");
            return false;
        }
        int id = rawId;
        String targetLabel = safeEntityLabel(target);
        String targetFallbackLabel = safeEntityTypeLabel(target, targetLabel);
        String targetTypeKey = safeEntityTypeKey(target);
        java.util.Set<UUID> preBossIds = new java.util.LinkedHashSet<>();
        java.util.Set<net.minecraft.world.BossEvent> preBossEvents =
                java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        collectBossEventsFromObject(target, 0, preBossIds, preBossEvents, new java.util.IdentityHashMap<>());
        Object[] watch = new Object[]{
                new WeakReference<>(target), Integer.valueOf(id), uuid,
                Long.valueOf(level.getGameTime() + WATCH_TICKS), null, Boolean.FALSE, Boolean.FALSE,
                targetLabel, targetTypeKey, Boolean.FALSE, targetFallbackLabel,
                new java.util.ArrayList<>(preBossIds), preBossEvents
        };
        boolean hasNativeBridge = NativeBridge.integrityState().ready() && STATE.get().nativePortAccess != null;
        if (!markIncompleteExecution(level, target)) {
            CombatHooks.mark("attack.reject_incomplete_capacity");
            return false;
        }
        CombatHooks.mark("attack.discard_requested");
        boolean anomalousTarget = StealthEscalation.hasAnomalousIdentityOrBounds(target);
        boolean javaFallbackAllowed = NativeBridge.isStandardEdition() || anomalousTarget;
        boolean customNonVanilla = !CombatHooks.isRealPlayer(target)
                && !StealthEscalation.isTrustedVanillaClass(target.getClass());
        Set<Class<?>> sameModStatics = customNonVanilla
                ? MetaspaceSurgery.collectClassesSharingModViaCld(originalTargetCls, 91)
                : Set.of();
        DifferentialFieldProbe.Snapshot preSnap = customNonVanilla
                ? DifferentialFieldProbe.capture(target, sameModStatics)
                : null;
        if (customNonVanilla) {
            DifferentialFieldProbe.suppressPinnedSlots(target);
        }
        float priorHealth = NocConfig.zeroHealthEnabled()
                ? StealthEscalation.safeReadEntityHealth(target) : Float.NaN;
        StealthEscalation.scrubTargetPrivateFields(target);
        Entity.RemovalReason reason;
        boolean callbackCleared;
        EntitySlots.State residue;
        boolean uuidPresent;
        boolean idStillPointsToTarget;
        Entity previousExecuting = CombatHooks.beginExecution(target);
        boolean resistedDiscard = false;
        try {
            boolean skipHostileVirtualDiscard = !hasNativeBridge && customNonVanilla;
            boolean alreadyDiscarded = customNonVanilla
                    && readRawRemovalReason(target) == Entity.RemovalReason.DISCARDED;
            if (!skipHostileVirtualDiscard && !alreadyDiscarded) {
                try {
                    target.discard();
                } catch (Throwable ignored) {
                    CombatHooks.mark("attack.discard_throw_caught");
                }
            }
            if (NocConfig.zeroHealthEnabled()) {
                CombatHooks.forceZeroEntityHealthState(target, priorHealth);
            }
            if (skipHostileVirtualDiscard) {
                CombatHooks.mark("standard.discard_virtual_bypassed");
            }
            reason = readRawRemovalReason(target);
            callbackCleared = (!hasNativeBridge && !javaFallbackAllowed)
                    || isCallbackCleared(target);
            residue = EntitySlots.read(level, target, id, uuid);
            uuidPresent = level.getEntity(uuid) != null;
            idStillPointsToTarget = level.getEntity(id) == target;
            boolean residual = skipHostileVirtualDiscard
                    || isIncompleteResidual(reason, callbackCleared, residue, uuidPresent, idStillPointsToTarget);
            resistedDiscard = !skipHostileVirtualDiscard && residual;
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
                            MethodDefense.escalateSuperFallback(target);
                            neutralizeTargetNative(target, 1 | 2 | 4);
                        }
                        detachStaleSlots(level, target, id, uuid);
                        forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
                        reason = target.removalReason;
                        callbackCleared = target.levelCallback == EntityInLevelCallback.NULL;
                        residue = EntitySlots.read(level, target, id, uuid);
                        uuidPresent = level.getEntity(uuid) != null;
                        idStillPointsToTarget = level.getEntity(id) == target;
                    }
                }
            } else if (!hasNativeBridge && javaFallbackAllowed && residual) {
                StealthEscalation.scrubTargetPrivateFields(target);
                if (customNonVanilla && !target.getClass().isHidden()) {
                    KlassShadow.shadowInstance(target);
                }
                StealthEscalation.purgeEntityFromStaticContainersNow(target);
                if (NocConfig.zeroHealthEnabled()) {
                    CombatHooks.forceZeroEntityHealthState(target, priorHealth);
                }
                detachStaleSlots(level, target, id, uuid);
                forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
                reason = readRawRemovalReason(target);
                callbackCleared = isCallbackCleared(target);
                residue = EntitySlots.read(level, target, id, uuid);
                uuidPresent = level.getEntity(uuid) != null;
                idStillPointsToTarget = level.getEntity(id) == target;
                if (customNonVanilla
                        && (anomalousTarget || isIncompleteResidual(
                                reason, callbackCleared, residue, uuidPresent, idStillPointsToTarget))) {
                    StealthEscalation.recordQuarantinedLineage(target);
                    StealthEscalation.disarmEventBusAndMutePrefix(originalTargetCls);
                    if (target.getClass() != originalTargetCls) {
                        StealthEscalation.disarmEventBusAndMutePrefix(target.getClass());
                    }
                    MetaspaceSurgery.neutralizeEntityClass(originalTargetCls);
                    MetaspaceSurgery.exorciseForeignVanillaSubclassFields(target);
                    MetaspaceSurgery.disarmAllForeignMixinsOnHost(LivingEntity.class);
                    MetaspaceSurgery.disarmAllForeignMixinsOnHost(Entity.class);
                    ConstMethodDataflow.neutralizeSemanticDefenseMethods(originalTargetCls);
                    ConstantPoolCacheSurgery.neuterResolvedLambdaReferences(originalTargetCls);
                    for (Class<?> mdoCls : MetaspaceSurgery.scanClassMethodDataForeignReceivers(originalTargetCls, 67)) {
                        ConstMethodDataflow.neutralizeSemanticDefenseMethods(mdoCls);
                        ConstantPoolCacheSurgery.neuterResolvedLambdaReferences(mdoCls);
                    }
                    StealthDisarmEngine.neutralizeCompanionGettersAndRenderers(originalTargetCls);
                    StealthEscalation.neutralizeHostileEntityMachinery(level, target, false);
                    MethodDefense.escalateSuperFallback(target);
                    retire(target);
                    StealthEscalation.purgeEntityFromStaticContainersNow(target);
                    detachStaleSlots(level, target, id, uuid);
                    forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
                    reason = readRawRemovalReason(target);
                    callbackCleared = isCallbackCleared(target);
                    residue = EntitySlots.read(level, target, id, uuid);
                    uuidPresent = level.getEntity(uuid) != null;
                    idStillPointsToTarget = level.getEntity(id) == target;
                }
            }
        } finally {
            CombatHooks.endExecution(previousExecuting);
        }
        if (customNonVanilla) {
            StealthEscalation.recordCustomExecution(level, target);
        }
        boolean physicalTablesClean = reason == Entity.RemovalReason.DISCARDED && callbackCleared
                && !residue.id() && !residue.uuid() && !residue.ticking() && !residue.tracking();
        if (!hasNativeBridge && customNonVanilla && physicalTablesClean
                && (residue.section() || uuidPresent || idStillPointsToTarget)) {
            CombatHooks.mark("attack.virtual_lookup_residue_bypassed");
            NocturneMod.LOGGER.debug(
                    "noc virtual lookup residue bypassed dimension={} uuid={} id={} cls={} residue={} uuidPresent={} idMatches={}",
                    level.dimension().location(), uuid, id, originalTargetCls.getName(), residue,
                    uuidPresent, idStillPointsToTarget);
        } else if (reason != Entity.RemovalReason.DISCARDED || !callbackCleared
                || !residue.empty() || uuidPresent || idStillPointsToTarget) {
            CombatHooks.mark("attack.discard_incomplete");
            CombatHooks.mark(reason != Entity.RemovalReason.DISCARDED || !callbackCleared
                    ? "attack.discard_state_unconfirmed" : "attack.discard_indexes_present");
            NocturneMod.LOGGER.debug(
                    "noc discard incomplete dimension={} uuid={} id={} reason={} virtualRemoved={} callbackCleared={} callbackClass={} entityClass={} residue={} uuidPresent={} idMatches={}",
                    level.dimension().location(), uuid, id, reason, safeIsRemoved(target), callbackCleared,
                    target.levelCallback == null ? "null" : target.levelCallback.getClass().getName(),
                    target.getClass().getName(), residue, uuidPresent, idStillPointsToTarget);
            return false;
        }

        retire(target);
        if (hasNativeBridge && !CombatHooks.isRetired(target)) {
            CombatHooks.mark("attack.discard_incomplete");
            return false;
        }
        java.util.List<UUID> removedBossIds = purgeTargetBossBars(
                level, target, id, uuid, targetLabel, targetFallbackLabel, preBossIds, preBossEvents);
        watch[11] = removedBossIds;
        if (customNonVanilla) {
            StealthEscalation.disarmAttachedControllers(target, hasNativeBridge);
            if (anomalousTarget || resistedDiscard) {
                if (!hasNativeBridge) {
                    MetaspaceSurgery.neutralizeEntityClass(originalTargetCls);
                }
                StealthEscalation.purgeEntityFromStaticContainers(target);
                MetaspaceSurgery.exorciseForeignVanillaSubclassFields(target);
                ConstMethodDataflow.neutralizeSemanticDefenseMethods(originalTargetCls);
                ConstantPoolCacheSurgery.neuterResolvedLambdaReferences(originalTargetCls);
                StealthEscalation.neutralizeHostileEntityMachinery(level, target, hasNativeBridge);
                sweepNeutralizedRemovedSiblings(level, target);
                if (!hasNativeBridge && NativeBridge.isStandardEdition()) {
                    NativeBridge.auditStandardNativeSurface(true);
                }
            }
        }
        if (customNonVanilla && preSnap != null) {
            DifferentialFieldProbe.diffAndPinHostileMutations(preSnap, target, sameModStatics, true);
            DifferentialFieldProbe.recordPostStrikeSnapshot(target, sameModStatics);
        }
        if (customNonVanilla || anomalousTarget || resistedDiscard) {
            recordRespawnBlock(level, target);
        }
        watch[9] = Boolean.valueOf(customNonVanilla && (anomalousTarget || resistedDiscard));
        clearIncompleteExecution(level, uuid);
        ExecutedTargets.record(level, uuid);
        WATCH_VAULT.put(level, uuid, watch);
        NocturneMod.LOGGER.info("noc execute dimension={} uuid={} id={} residue={}",
                level.dimension().location(), uuid, id, residue);
        reconcile(level, watch, target, residue);
        return true;
    }

    /** Direct health zeroing without discard/retirement/erasure for zero-health-only mode. */
    public static boolean zeroHealthOnly(ServerLevel level, ServerPlayer attacker, Entity rawTarget) {
        Entity target = rawTarget instanceof PartEntity<?> part ? part.getParent() : rawTarget;
        if (target == null || !level.getServer().isSameThread()
                || (target.level() != level && StealthEscalation.rawEntityLevel(target) != level)) {
            return false;
        }
        if (CombatHooks.isRealPlayer(target) && target instanceof Player player) {
            if (attacker == player || holdingAny(player) || player.isSpectator()) {
                return false;
            }
            if (player instanceof ServerPlayer sp && attacker != null && !attacker.canHarmPlayer(sp)) {
                return false;
            }
        }
        if (!(target instanceof LivingEntity living)) {
            return false;
        }
        boolean customNonVanilla = !CombatHooks.isRealPlayer(living)
                && !StealthEscalation.isTrustedVanillaClass(living.getClass());
        Set<Class<?>> sameModStatics = customNonVanilla
                ? MetaspaceSurgery.collectClassesSharingModViaCld(living.getClass(), 91)
                : Set.of();
        DifferentialFieldProbe.Snapshot preSnap = null;
        if (customNonVanilla) {
            preSnap = DifferentialFieldProbe.capture(living, sameModStatics);
            DifferentialFieldProbe.suppressPinnedSlots(living);
        }
        float priorHealth = StealthEscalation.safeReadEntityHealth(living);
        if (!customNonVanilla) {
            try {
                living.setHealth(0.0F);
            } catch (Throwable ignored) {
            }
        }
        float postSetHealth = StealthEscalation.safeReadEntityHealth(living);
        boolean[] outcomes = StealthEscalation.runZeroHealthWrite(() -> {
            boolean bridgeWritten = StealthEscalation.invokeHealthWriteBridge(living, 0.0F);
            boolean dataZeroed = StealthEscalation.forceZeroSynchedFloatHealth(living, priorHealth);
            if (Float.isFinite(postSetHealth) && Math.abs(postSetHealth - priorHealth) > 1.0e-3F) {
                dataZeroed |= StealthEscalation.forceZeroSynchedFloatHealth(living, postSetHealth);
            }
            boolean fieldZeroed = StealthEscalation.scrubZeroHealthInstanceFields(living);
            fieldZeroed |= StealthEscalation.probeAndZeroMonotonicHealth(living);
            CombatHooks.markZeroedHealth(living);
            return new boolean[]{bridgeWritten, dataZeroed, fieldZeroed};
        });
        boolean bridgeWritten = outcomes[0];
        boolean dataZeroed = outcomes[1];
        boolean fieldZeroed = outcomes[2];
        boolean deep = NocConfig.deepZeroHealthEnabled();
        boolean[] dynamicOutcomes;
        if (customNonVanilla) {
            if (deep) {
                dynamicOutcomes = ZeroHealthDynamics.onZeroHealthOnly(level, living);
            } else {
                ZeroHealthDynamics.DiscoveryGraph graph = ZeroHealthDynamics.discover(living);
                boolean external = ZeroHealthDynamics.zeroExternalStorage(living, graph) > 0;
                dynamicOutcomes = new boolean[]{external, false, false};
            }
            if (preSnap != null && DifferentialFieldProbe.diffAndPinHostileMutations(
                    preSnap, living, sameModStatics, true) > 0) {
                fieldZeroed = true;
            }
            DifferentialFieldProbe.recordPostStrikeSnapshot(living, sameModStatics);
        } else {
            dynamicOutcomes = new boolean[]{false, false, false};
        }
        boolean externalZeroed = dynamicOutcomes[0];
        boolean hotWoven = dynamicOutcomes[1];
        boolean hostDetached = dynamicOutcomes[2];
        zeroTargetBossEventProgress(living);
        CombatHooks.mark("attack.zero_health_only");
        if (!deep) {
            CombatHooks.mark("attack.zero_health_pure");
        }
        float healthAfter = StealthEscalation.safeReadEntityHealth(living);
        NocturneMod.LOGGER.info(
                "noc zero_health_only mode={} dimension={} uuid={} id={} bridge={} dataZeroed={} fieldZeroed={} externalZeroed={} hotWoven={} hostDetached={} healthAfter={}",
                NocConfig.zeroHealthMode(), level.dimension().location(), target.getUUID(), target.getId(),
                bridgeWritten, dataZeroed, fieldZeroed, externalZeroed, hotWoven, hostDetached, healthAfter);
        return bridgeWritten || dataZeroed || fieldZeroed || externalZeroed || hotWoven || hostDetached
                || (Float.isFinite(healthAfter) && healthAfter <= 0.0F);
    }

    static void completeBlockedZeroHealthExit(ServerLevel level, LivingEntity living) {
        if (level == null || living == null || CombatHooks.isRealPlayer(living)
                || !level.getServer().isSameThread()) {
            return;
        }
        int id = StealthReflection.rawEntityId(living);
        UUID uuid = StealthReflection.rawEntityUuid(living);
        if (uuid == null) {
            try {
                uuid = living.getUUID();
            } catch (Throwable ignored) {
            }
        }
        if (uuid == null) return;
        try {
            level.broadcastEntityEvent(living, (byte) 60);
        } catch (Throwable ignored) {
        }
        java.util.Set<UUID> preBossIds = new java.util.LinkedHashSet<>();
        java.util.Set<net.minecraft.world.BossEvent> preBossEvents =
                java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        collectBossEventsFromObject(living, 0, preBossIds, preBossEvents, new java.util.IdentityHashMap<>());
        String label = safeEntityLabel(living);
        String fallbackLabel = safeEntityTypeLabel(living, label);
        purgeTargetBossBars(level, living, id, uuid, label, fallbackLabel, preBossIds, preBossEvents);
        MethodDefense.invokeSuperRemove(living, Entity.RemovalReason.KILLED);
        Entity.RemovalReason reason = readRawRemovalReason(living);
        boolean cbCleared = isCallbackCleared(living);
        EntitySlots.State residue = EntitySlots.read(level, living, id, uuid);
        if (reason == null || !cbCleared || !residue.empty()
                || level.getEntity(uuid) == living || level.getEntity(id) == living) {
            forceEntityRemoved(living, Entity.RemovalReason.KILLED, EntityInLevelCallback.NULL);
            detachStaleSlots(level, living, id, uuid);
            if (!level.players().isEmpty() && id >= 0) {
                var pkt = new net.minecraft.network.protocol.game.ClientboundRemoveEntitiesPacket(id);
                for (ServerPlayer player : level.players()) {
                    if (player != null && player.connection != null) {
                        player.connection.send(pkt);
                    }
                }
            }
        }
        CombatHooks.mark("zero_health.death_exit_completed");
    }

    public static boolean executeAnyPlayer(ServerLevel level, ServerPlayer attacker, Player target) {
        return executeAnyPlayer(level, attacker, target, NocConfig.zeroHealthEnabled());
    }

    public static boolean executeAnyPlayer(ServerLevel level, ServerPlayer attacker, Player target,
                                           boolean zeroHealth) {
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
            executePlayer(level, attacker, serverTarget, zeroHealth);
            return true;
        }
        int id = target.getId();
        UUID uuid = target.getUUID();
        if (level.getEntity(id) != target && level.getEntity(uuid) != target) {
            return false;
        }
        StealthEscalation.scrubTargetPrivateFields(target);
        if (zeroHealth) {
            target.setHealth(0);
            target.die(target.damageSources().playerAttack(attacker));
        }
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
        executePlayer(level, attacker, target, NocConfig.zeroHealthEnabled());
    }

    public static void executePlayer(ServerLevel level, ServerPlayer attacker, ServerPlayer target,
                                     boolean zeroHealth) {
        if (!level.getServer().isSameThread()) return;
        var players = level.getServer().getPlayerList();
        if (attacker == target || !attacker.canHarmPlayer(target) || holding(target)
                || !target.isAlive() || target.connection == null || players.getPlayer(target.getUUID()) != target
                || level.getEntity(target.getUUID()) != target) {
            return;
        }
        if (WATCH_VAULT.size(level) >= MAX_WATCHED_PER_LEVEL) {
            return;
        }
        int id = target.getId();
        UUID uuid = target.getUUID();
        Object[] watch = new Object[]{
                new WeakReference<>(target), Integer.valueOf(id), uuid,
                Long.valueOf(level.getGameTime() + WATCH_TICKS), null, Boolean.FALSE, Boolean.FALSE
        };
        WATCH_VAULT.put(level, uuid, watch);
        retire(target);
        if (zeroHealth) {
            target.setHealth(0);
            target.die(target.damageSources().playerAttack(attacker));
        }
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
        Long last = STATE.get().lastMaintainedTick.get(level);
        if (last == null || last.longValue() != level.getGameTime()) {
            StealthEscalation.periodicDefenseAudit(level.getGameTime());
            repairWatched(level);
        }
    }

    public static void unloadLevel(ServerLevel level) {
        WATCH_VAULT.removeLevel(level);
        KernelState state = STATE.get();
        state.incompleteExecutions.remove(level);
        state.lastMaintainedTick.remove(level);
        state.lastSweepDisarmEpoch.remove(level);
    }

    public static String probeSummary(ServerLevel level, UUID uuid) {
        if (level.getServer().isSameThread()) {
            repairWatched(level);
            LevelWriteGuards.install(level);
        }
        Object[] watch = WATCH_VAULT.get(level, uuid);
        @SuppressWarnings("unchecked")
        Entity old = watch == null ? null : ((WeakReference<Entity>) watch[0]).get();
        Entity found = level.getEntity(uuid);
        String slots = old == null ? "outside watch"
                : EntitySlots.read(level, old, ((Integer) watch[1]).intValue(), uuid).toString();
        return "uuid=" + uuid + " dimension=" + level.dimension().location()
                + " lookup=" + (found == null ? "absent" : found.getId())
                + " recorded=" + ExecutedTargets.contains(level, uuid)
                + " slots=" + slots;
    }

    private static void repairWatched(ServerLevel level) {
        if (!level.getServer().isSameThread()) return;
        KernelState state = STATE.get();
        state.lastMaintainedTick.put(level, Long.valueOf(level.getGameTime()));
        if (WATCH_VAULT.hasLevel(level)) {
            for (Map.Entry<UUID, Object[]> entry : WATCH_VAULT.snapshotEntries(level)) {
                Object[] watch = entry.getValue();
                @SuppressWarnings("unchecked")
                Entity target = ((WeakReference<Entity>) watch[0]).get();
                long until = ((Long) watch[3]).longValue();
                if (target == null || level.getGameTime() > until) {
                    WATCH_VAULT.remove(level, entry.getKey());
                } else {
                    reconcile(level, watch, target,
                            EntitySlots.read(level, target, ((Integer) watch[1]).intValue(), (UUID) watch[2]));
                }
            }
        }
        if (NocConfig.eraseEnabled() && StealthEscalation.hasDisarmedCulprits()) {
            int epoch = StealthEscalation.disarmedPrefixEpoch();
            Integer lastEpoch = state.lastSweepDisarmEpoch.get(level);
            if (lastEpoch == null || lastEpoch.intValue() != epoch) {
                state.lastSweepDisarmEpoch.put(level, Integer.valueOf(epoch));
                sweepNeutralizedRemovedCulprits(level);
            }
        }
        CombatHooks.maintainZeroedHealth(level);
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
        if ((STATE.get().nativePortAccess != null || NativeBridge.isStandardEdition()
                || StealthEscalation.hasAnomalousIdentityOrBounds(target))
                && (target.removalReason != Entity.RemovalReason.DISCARDED
                        || target.levelCallback != EntityInLevelCallback.NULL)) {
            forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
        }
        if ((target.level() == level || StealthEscalation.rawEntityLevel(target) == level || target.level() == null)
                && !before.empty()) {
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
                    StealthEscalation.disarmEventBusAndMutePrefix(target.getClass());
                }
                NativeBridge.shadowInstance(target);
                neutralizeTargetNative(target, 1 | 2 | 4);
                int swept = StealthEscalation.tryAcquireHeavySweepBudget(target.getClass())
                        ? sweepHeapRefs(target, new Object[]{level, level.entityManager, WATCH_VAULT.exclusionRoot()})
                        : 0;
                if (swept > 0) {
                    CombatHooks.mark("retirement.heap_sweep");
                    NocturneMod.LOGGER.warn("noc heap sweep uuid={} detachedRefs={}", uuid, swept);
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
        String fallbackLabel = watch.length > 10 && watch[10] instanceof String s ? s : "";
        String typeKey = watch.length > 8 && watch[8] instanceof String s ? s : "";
        boolean anomalous = watch.length > 9 && watch[9] instanceof Boolean b && b.booleanValue();
        @SuppressWarnings("unchecked")
        java.util.Collection<UUID> extraBossIds = watch.length > 11 && watch[11] instanceof java.util.Collection<?> c
                ? (java.util.Collection<UUID>) c : java.util.List.of();
        @SuppressWarnings("unchecked")
        java.util.Collection<net.minecraft.world.BossEvent> extraBossEvents =
                watch.length > 12 && watch[12] instanceof java.util.Collection<?> c
                        ? (java.util.Collection<net.minecraft.world.BossEvent>) c : java.util.List.of();
        java.util.List<UUID> removedBossIds = java.util.List.of();
        if (RetirementQuarantine.isolated(target)) {
            removedBossIds = purgeTargetBossBars(
                    level, target, id, uuid, label, fallbackLabel, extraBossIds, extraBossEvents);
            if (!removedBossIds.isEmpty()) {
                watch[11] = removedBossIds;
            }
        } else if (extraBossIds instanceof java.util.List<UUID> list) {
            removedBossIds = list;
        }
        boolean synced = ((Boolean) watch[5]).booleanValue();
        if (!synced && after.empty()) {
            if (CombatHooks.isRealPlayer(target) || BladeNetwork.sync(level, id, uuid, label, fallbackLabel,
                    typeKey, anomalous, removedBossIds)) {
                watch[5] = Boolean.TRUE;
            }
        }
    }

    private static String safeEntityTypeKey(Entity target) {
        if (target == null) return "";
        try {
            var key = net.minecraft.core.registries.BuiltInRegistries.ENTITY_TYPE.getKey(target.getType());
            return key == null ? "" : key.toString();
        } catch (Throwable ignored) {
            return "";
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

    private static String safeEntityTypeLabel(Entity target, String primaryLabel) {
        if (target == null) return "";
        try {
            var name = target.getType().getDescription();
            if (name != null) {
                String text = name.getString();
                if (text != null && !text.isBlank()) {
                    String clipped = text.length() > 96 ? text.substring(0, 96) : text;
                    if (!clipped.equals(primaryLabel)) {
                        return clipped;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    static void zeroTargetBossEventProgress(Entity target) {
        if (target == null) return;
        java.util.Set<UUID> ids = new java.util.LinkedHashSet<>();
        java.util.Set<net.minecraft.world.BossEvent> events =
                java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        collectBossEventsFromObject(target, 0, ids, events, new java.util.IdentityHashMap<>());
        for (net.minecraft.world.BossEvent boss : events) {
            if (boss != null) {
                try {
                    boss.setProgress(0.0F);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static java.util.List<UUID> purgeTargetBossBars(ServerLevel level, Entity target, int id, UUID uuid,
            String label, String fallbackLabel, java.util.Collection<UUID> preBossIds,
            java.util.Collection<net.minecraft.world.BossEvent> preBossEvents) {
        if (level == null) return java.util.List.of();
        java.util.Set<UUID> removeIds = new java.util.LinkedHashSet<>();
        java.util.Set<net.minecraft.world.BossEvent> collectedEvents =
                java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        if (uuid != null) {
            removeIds.add(uuid);
        }
        if (preBossIds != null) {
            for (UUID preId : preBossIds) {
                if (preId != null) removeIds.add(preId);
            }
        }
        if (preBossEvents != null) {
            for (net.minecraft.world.BossEvent preEvent : preBossEvents) {
                if (preEvent != null) {
                    collectedEvents.add(preEvent);
                    if (preEvent.getId() != null) removeIds.add(preEvent.getId());
                }
            }
        }
        if (target != null) {
            collectBossEventsFromObject(target, 0, removeIds, collectedEvents, new java.util.IdentityHashMap<>());
        }
        String idSuffix = ":" + id;
        boolean uniqueLabel = label != null && label.length() >= 2 && !hasOtherAliveEntityWithLabel(level, target, label);
        boolean uniqueFallback = fallbackLabel != null && fallbackLabel.length() >= 2
                && !hasOtherAliveEntityWithLabel(level, target, fallbackLabel);
        java.util.List<net.minecraft.world.BossEvent> matchedEvents = new java.util.ArrayList<>(collectedEvents);
        for (net.minecraft.server.level.ServerBossEvent boss : CombatHooks.snapshotServerBossEvents()) {
            if (boss == null) continue;
            UUID bossId = boss.getId();
            boolean match = (uuid != null && uuid.equals(bossId)) || removeIds.contains(bossId);
            if (!match && boss.getName() != null) {
                String title = boss.getName().getString();
                if (title != null) {
                    if (title.endsWith(idSuffix) || title.contains(idSuffix + " ")) {
                        match = true;
                    } else if ((uniqueLabel && title.contains(label))
                            || (uniqueFallback && title.contains(fallbackLabel))) {
                        match = true;
                    }
                }
            }
            if (!match) continue;
            removeIds.add(bossId);
            matchedEvents.add(boss);
        }
        for (net.minecraft.world.BossEvent boss : matchedEvents) {
            clearAnyBossEvent(boss);
        }
        if (!level.players().isEmpty()) {
            for (UUID bossUuid : removeIds) {
                var packet = net.minecraft.network.protocol.game.ClientboundBossEventPacket.createRemovePacket(bossUuid);
                for (ServerPlayer player : level.players()) {
                    if (player != null && player.connection != null) {
                        player.connection.send(packet);
                    }
                }
            }
        }
        return new java.util.ArrayList<>(removeIds);
    }

    static void collectBossEventsFromObject(Object obj, int depth, java.util.Set<UUID> out,
            java.util.Set<net.minecraft.world.BossEvent> outEvents,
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
                if (val instanceof net.minecraft.world.BossEvent boss) {
                    if (boss.getId() != null) {
                        out.add(boss.getId());
                    }
                    outEvents.add(boss);
                } else if (depth == 0 && val instanceof java.util.Collection<?> col) {
                    try {
                        for (Object elem : col) {
                            if (elem instanceof net.minecraft.world.BossEvent boss) {
                                if (boss.getId() != null) out.add(boss.getId());
                                outEvents.add(boss);
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                } else if (depth == 0 && val instanceof Object[] arr) {
                    for (Object elem : arr) {
                        if (elem instanceof net.minecraft.world.BossEvent boss) {
                            if (boss.getId() != null) out.add(boss.getId());
                            outEvents.add(boss);
                        }
                    }
                } else if (val != null && depth == 0 && !val.getClass().getName().startsWith("java.")
                        && !val.getClass().getName().startsWith("net.minecraft.")) {
                    collectBossEventsFromObject(val, 1, out, outEvents, visited);
                }
            }
        }
    }

    static void clearAnyBossEvent(net.minecraft.world.BossEvent boss) {
        if (boss == null) return;
        CombatHooks.retireBossEvent(boss);
        try {
            boss.setProgress(0.0F);
        } catch (Throwable ignored) {
        }
        for (Class<?> cur = boss.getClass(); cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            for (java.lang.reflect.Field f : StealthEscalation.declaredFieldsRaw(cur)) {
                if (java.lang.reflect.Modifier.isStatic(f.getModifiers())) continue;
                String name = f.getName();
                if (f.getType() == boolean.class) {
                    if ("visible".equals(name) || "f_8298_".equals(name)) {
                        StealthEscalation.writeBooleanField(boss, name, null, false);
                    }
                    continue;
                }
                if (f.getType().isPrimitive()) continue;
                Object val = StealthEscalation.readField(boss, name, null);
                if (val instanceof java.util.Collection<?> col) {
                    boolean clearCollection = "players".equals(name) || "f_8296_".equals(name);
                    if (!clearCollection) {
                        try {
                            for (Object elem : col) {
                                if (elem instanceof ServerPlayer) {
                                    clearCollection = true;
                                    break;
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    if (clearCollection) {
                        try {
                            col.clear();
                        } catch (RuntimeException ignored) {
                        }
                    }
                } else if (val instanceof java.util.Map<?, ?> map) {
                    boolean clearMap = false;
                    try {
                        for (Map.Entry<?, ?> entry : map.entrySet()) {
                            if (entry.getKey() instanceof ServerPlayer || entry.getValue() instanceof ServerPlayer) {
                                clearMap = true;
                                break;
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                    if (clearMap) {
                        try {
                            map.clear();
                        } catch (RuntimeException ignored) {
                        }
                    }
                }
            }
            if (cur == net.minecraft.world.BossEvent.class) {
                break;
            }
        }
    }

    private static boolean hasOtherAliveEntityWithLabel(ServerLevel level, Entity killed, String label) {
        for (Entity candidate : level.getAllEntities()) {
            if (candidate == null || candidate == killed || candidate.isRemoved() || CombatHooks.isRetired(candidate)) {
                continue;
            }
            if (label.equals(safeEntityLabel(candidate)) || label.equals(safeEntityTypeLabel(candidate, ""))) {
                return true;
            }
        }
        return false;
    }

    private static void quarantineDetachLevel(Entity target) {
        try {
            target.level = null;
            return;
        } catch (Throwable ignored) {
        }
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
        var oldActive = ticks.active;
        var oldPassive = ticks.passive;
        var tickActive = ticks.iterated == null ? LevelWriteGuards.raw(ticks.active) : null;
        var tickPassive = ticks.passive != null && ticks.passive != ticks.active
                ? LevelWriteGuards.raw(ticks.passive) : null;
        var chunkMap = level.getChunkSource().chunkMap;
        var chunkEntityMap = LevelWriteGuards.raw(chunkMap.entityMap);
        var rawById = LevelWriteGuards.raw(lookup.byId);
        var rawByUuid = LevelWriteGuards.raw(lookup.byUuid);
        net.minecraft.world.phys.Vec3 rawPos = StealthEscalation.rawEntityPos(target);
        var bp = rawPos != null && Double.isFinite(rawPos.x) && Double.isFinite(rawPos.y) && Double.isFinite(rawPos.z)
                ? net.minecraft.core.BlockPos.containing(rawPos)
                : target.blockPosition();
        long key = bp == null ? 0L : SectionPos.asLong(bp);
        var sections = level.entityManager.sectionStorage;
        var section = bp == null ? null : sections.getSection(key);
        var rawStorage = section == null ? null : LevelWriteGuards.raw(section.storage);
        Object sectionAll = rawStorage == null ? null : rawStorage.allInstances;
        Object sectionByClass = rawStorage == null ? null : rawStorage.byClass;

        detachSlotsNative(rawById, rawByUuid, tickActive, chunkEntityMap, sectionAll, sectionByClass,
                target, id, uuid);
        if (tickPassive != null && (tickPassive.get(id) == target
                || LevelWriteGuards.containsIntMapIdentity(tickPassive, target))) {
            detachSlotsNative(null, null, tickPassive, null, null, null, target, id, null);
        }

        if (ticks.iterated == null) {
            ticks.active = LevelWriteGuards.forceDetachOrSanitizeIntMap(
                    level, ticks.active, id, target, true, value -> value);
            if (ticks.passive != null && ticks.passive != oldActive) {
                ticks.passive = LevelWriteGuards.forceDetachOrSanitizeIntMap(
                        level, ticks.passive, id, target, true, value -> value);
            } else if (ticks.passive == oldActive) {
                ticks.passive = ticks.active;
            }
        } else {
            var rawActive = LevelWriteGuards.raw(ticks.active);
            if (rawActive != null && (rawActive.get(id) == target
                    || LevelWriteGuards.containsIntMapIdentity(rawActive, target))) {
                ticks.active = LevelWriteGuards.forceDetachOrSanitizeIntMap(
                        level, ticks.active, id, target, true, value -> value);
            }
            var rawPassive = LevelWriteGuards.raw(ticks.passive);
            if (rawPassive != null && (rawPassive.get(id) == target
                    || LevelWriteGuards.containsIntMapIdentity(rawPassive, target))) {
                ticks.passive = LevelWriteGuards.forceDetachOrSanitizeIntMap(
                        level, ticks.passive, id, target, true, value -> value);
            }
            if (ticks.iterated == oldActive) {
                ticks.iterated = ticks.active;
            } else if (ticks.iterated == oldPassive) {
                ticks.iterated = ticks.passive;
            } else {
                var rawIterated = LevelWriteGuards.raw(ticks.iterated);
                if (rawIterated != null && (rawIterated.get(id) == target
                        || LevelWriteGuards.containsIntMapIdentity(rawIterated, target))) {
                    ticks.iterated = LevelWriteGuards.forceDetachOrSanitizeIntMap(
                            level, ticks.iterated, id, target, true, value -> value);
                }
            }
        }
        lookup.byId = LevelWriteGuards.forceDetachOrSanitizeIntMap(
                level, lookup.byId, id, target, true, value -> value);
        lookup.byUuid = LevelWriteGuards.forceDetachOrSanitizeUuidMap(
                level, lookup.byUuid, uuid, target);
        LevelWriteGuards.sanitizeDragonParts(level, target);
        // Only invoke ChunkMap.removeEntity if native force-clear did not already detach chunkEntityMap
        // (removeEntity calls virtual target.stopSeenByPlayer hooks).
        var tracked = chunkEntityMap.get(id);
        boolean hasTrackedByKey = tracked != null && tracked.entity == target;
        boolean hasTrackedByIdentity = hasTrackedByKey
                || LevelWriteGuards.containsTrackedIdentity(chunkEntityMap, target);
        if (hasTrackedByIdentity) {
            it.unimi.dsi.fastutil.ints.IntArrayList detachedKeys = new it.unimi.dsi.fastutil.ints.IntArrayList();
            if (hasTrackedByKey) {
                detachedKeys.add(id);
            }
            try {
                for (it.unimi.dsi.fastutil.ints.Int2ObjectMap.Entry<net.minecraft.server.level.ChunkMap.TrackedEntity> entry
                        : chunkEntityMap.int2ObjectEntrySet()) {
                    var val = entry.getValue();
                    if (val != null && val.entity == target && !detachedKeys.contains(entry.getIntKey())) {
                        detachedKeys.add(entry.getIntKey());
                    }
                }
            } catch (Throwable ignored) {
            }
            if (hasTrackedByKey) {
                level.getChunkSource().removeEntity(target);
            }
            var afterMap = LevelWriteGuards.raw(chunkMap.entityMap);
            var afterTracked = afterMap.get(id);
            boolean stillTracked = (afterTracked != null && afterTracked.entity == target)
                    || LevelWriteGuards.containsTrackedIdentity(afterMap, target);
            if (stillTracked || !LevelWriteGuards.isStandardIntMap(afterMap)) {
                chunkMap.entityMap = LevelWriteGuards.forceDetachTrackedEntity(level, chunkMap.entityMap, id, target);
                if (!detachedKeys.isEmpty()
                        && (!hasTrackedByKey || (afterTracked != null && afterTracked.entity == target) || stillTracked)) {
                    var removePacket = new net.minecraft.network.protocol.game.ClientboundRemoveEntitiesPacket(detachedKeys.toIntArray());
                    for (ServerPlayer player : level.players()) {
                        if (player != null && player.connection != null) {
                            player.connection.send(removePacket);
                        }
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
            if (level.navigatingMobs.contains(mob)
                    || level.navigatingMobs.getClass() != it.unimi.dsi.fastutil.objects.ObjectOpenHashSet.class) {
                var cleanMobs = new it.unimi.dsi.fastutil.objects.ObjectOpenHashSet<Mob>();
                for (Mob existing : level.navigatingMobs) {
                    if (existing != null && existing != mob && !CombatHooks.isRetired(existing)) {
                        cleanMobs.add(existing);
                    }
                }
                level.navigatingMobs = cleanMobs;
            }
        }
        AuthoritativeTopology.atomicPurgeServerTopology(level, target, id, uuid);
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
            boolean stillInSection = section.getEntities().anyMatch(e -> e == target);
            boolean foreignStorage = rawStorage != null
                    && ((rawStorage.allInstances != null && rawStorage.allInstances.getClass() != java.util.ArrayList.class)
                            || (rawStorage.byClass != null && rawStorage.byClass.getClass() != java.util.HashMap.class));
            if (stillInSection || foreignStorage) {
                LevelWriteGuards.sanitizeSectionStorage(null, section, target);
                stillInSection = section.getEntities().anyMatch(e -> e == target);
            }
            return !stillInSection;
        }
        return false;
    }

    public static void retire(Entity entity) {
        if (nativeRetire(entity)) {
            CombatHooks.mark("bridge.jvmti_retired");
        }
        CombatHooks.publishRetirement(entity);
    }

    public static void purgeCaughtRespawn(ServerLevel level, Entity target) {
        if (level == null || target == null || CombatHooks.isRealPlayer(target)
                || !level.getServer().isSameThread() || RetirementQuarantine.isolated(target)) {
            return;
        }
        retire(target);
        int rawId = StealthEscalation.rawEntityId(target);
        UUID rawUuid = StealthEscalation.rawEntityUuid(target);
        UUID uuid = rawUuid;
        if (uuid == null) {
            try {
                uuid = target.getUUID();
            } catch (Throwable ignored) {
            }
        }
        float priorHealth = NocConfig.zeroHealthEnabled()
                ? StealthEscalation.safeReadEntityHealth(target) : Float.NaN;
        if (NocConfig.zeroHealthEnabled()) {
            CombatHooks.forceZeroEntityHealthState(target, priorHealth);
        }
        StealthEscalation.scrubTargetPrivateFields(target);
        StealthEscalation.purgeEntityFromStaticContainers(target);
        forceEntityRemoved(target, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
        detachStaleSlots(level, target, rawId, uuid);
        if (!StealthEscalation.isTrustedVanillaClass(target.getClass())) {
            StealthEscalation.recordQuarantinedLineage(target);
            StealthEscalation.neutralizeHostileEntityMachinery(level, target, false);
            sweepNeutralizedRemovedSiblings(level, target);
        }
        CombatHooks.mark("retirement.alloc_respawn_purged");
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

    private static void recordRespawnBlock(ServerLevel level, Entity target) {
        if (level == null || target == null || CombatHooks.isRealPlayer(target)) return;
        net.minecraft.world.phys.Vec3 rawPos = StealthEscalation.rawEntityPos(target);
        if (rawPos == null) rawPos = target.position();
        long now = System.nanoTime();
        var blocks = STATE.get().respawnBlocks;
        synchronized (blocks) {
            var list = blocks.computeIfAbsent(level, ignored -> new java.util.ArrayList<>());
            list.removeIf(entry -> entry.expireNanos() <= now);
            if (list.size() >= 64) {
                list.remove(0);
            }
            list.add(new RespawnBlock(target.getClass(), target.getType(), rawPos, 16.0D, now + RESPAWN_BLOCK_NANOS));
        }
    }

    private static boolean hitsRespawnBlock(ServerLevel level, Entity entity) {
        if (level == null || entity == null) return false;
        long now = System.nanoTime();
        net.minecraft.world.phys.Vec3 rawPos = StealthEscalation.rawEntityPos(entity);
        if (rawPos == null || !Double.isFinite(rawPos.x) || !Double.isFinite(rawPos.y) || !Double.isFinite(rawPos.z)) {
            rawPos = entity.position();
        }
        var blocks = STATE.get().respawnBlocks;
        synchronized (blocks) {
            var list = blocks.get(level);
            if (list == null || list.isEmpty()) return false;
            list.removeIf(entry -> entry.expireNanos() <= now);
            for (RespawnBlock block : list) {
                if (block.entityClass() != entity.getClass() || block.type() != entity.getType()) continue;
                if (rawPos != null && Double.isFinite(rawPos.x) && Double.isFinite(rawPos.y)
                        && Double.isFinite(rawPos.z) && block.pos() != null
                        && rawPos.distanceToSqr(block.pos()) <= block.radiusSqr()) {
                    return true;
                }
            }
        }
        return false;
    }

    public static boolean blockInsertion(EntityAccess access) {
        if (access == null) {
            return true;
        }
        if (CombatHooks.isRetired(access)) {
            if (access instanceof Entity e && !CombatHooks.isRealPlayer(e)) {
                StealthEscalation.recordSuspiciousCaller(e);
            }
            return true;
        }
        if (!(access instanceof Entity entity) || CombatHooks.isRealPlayer(entity)) {
            return false;
        }
        if (StealthEscalation.isCallerDisarmed()) {
            StealthEscalation.recordSuspiciousCaller(entity);
            retire(entity);
            CombatHooks.mark("attack.disarmed_spawner_blocked");
            return true;
        }
        if (!StealthEscalation.isTrustedVanillaClass(entity.getClass())
                && StealthEscalation.isExactDisarmedCulpritClass(entity.getClass())) {
            StealthEscalation.recordSuspiciousCaller(entity);
            retire(entity);
            CombatHooks.mark("attack.disarmed_entity_class_blocked");
            return true;
        }
        UUID rawUuid = StealthEscalation.rawEntityUuid(entity);
        boolean recorded;
        if (entity.level() instanceof ServerLevel level) {
            recorded = level.getServer().isSameThread() && level.getServer().overworld() != null
                    && (ExecutedTargets.contains(level, entity.getUUID())
                            || (rawUuid != null && ExecutedTargets.contains(level, rawUuid)));
            if (!recorded && hitsRespawnBlock(level, entity)) {
                if (!StealthEscalation.isTrustedVanillaClass(entity.getClass())) {
                    StealthEscalation.recordSuspiciousCaller(entity);
                    retire(entity);
                    CombatHooks.mark("attack.respawn_window_blocked");
                    return true;
                }
                if (StealthEscalation.disarmForeignSpawnerOnStack()) {
                    StealthEscalation.recordSuspiciousCaller(entity);
                    retire(entity);
                    CombatHooks.mark("attack.vanilla_shell_respawn_blocked");
                    return true;
                }
            }
        } else {
            recorded = ExecutedTargets.isCommitted(entity.getUUID())
                    || (rawUuid != null && ExecutedTargets.isCommitted(rawUuid));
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
        boolean onSectionMove = EXACT_WALKER.walk(frames -> frames.limit(8).anyMatch(f -> {
            Class<?> cls = f.getDeclaringClass();
            if (cls == null || StealthEscalation.isDisarmedClassFast(cls)
                    || StealthEscalation.isDisguisedFrameworkClass(cls)
                    || !StealthEscalation.isTrustedVanillaClass(cls)) {
                return false;
            }
            String name = cls.getName();
            String m = f.getMethodName();
            return ("net.minecraft.world.level.entity.PersistentEntitySectionManager$Callback".equals(name)
                    || "net.minecraft.world.level.entity.TransientEntitySectionManager$Callback".equals(name)
                    || "net.minecraft.client.multiplayer.ClientLevel$EntityCallbacks".equals(name))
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
        return EXACT_WALKER.walk(frames -> {
            boolean matched = false;
            for (var it = frames.iterator(); it.hasNext(); ) {
                var frame = it.next();
                Class<?> cls = frame.getDeclaringClass();
                if (cls != null && (StealthEscalation.isDisarmedClassFast(cls)
                        || StealthEscalation.isDisguisedFrameworkClass(cls))) {
                    return false;
                }
                if (!matched && cls != null) {
                    String method = frame.getMethodName();
                    if ((cls == net.minecraft.server.level.ServerPlayer.class
                                    && ("changeDimension".equals(method) || "m_5489_".equals(method)))
                            || (cls == net.minecraft.server.players.PlayerList.class
                                    && ("respawn".equals(method) || "m_11236_".equals(method)))) {
                        matched = true;
                    }
                }
            }
            return matched;
        });
    }

    public static boolean guardHealth(Entity entity, float value) {
        if (CombatHooks.isRetired(entity)
                || (NocConfig.zeroHealthEnabled() && CombatHooks.isZeroedHealth(entity))) {
            return !Float.isFinite(value) || value > 0.0F;
        }
        CombatHooks.mark("owner.setHealth");
        if (!(entity instanceof Player player) || !holdingAny(player)) {
            return false;
        }
        float current = player.getHealth();
        return !Float.isFinite(value) || value < 20.0F || (Float.isFinite(current) && current > 0.0F && value < current);
    }

    public static boolean guardHeal(Entity entity, float amount) {
        if (CombatHooks.isRetired(entity)
                || (NocConfig.zeroHealthEnabled() && CombatHooks.isZeroedHealth(entity))) {
            return !Float.isFinite(amount) || amount > 0.0F;
        }
        CombatHooks.mark("owner.heal");
        if (!(entity instanceof Player player) || !holdingAny(player)) {
            return false;
        }
        if (!Float.isFinite(amount) || amount <= 0.0F) {
            CombatHooks.mark("holder.negative_heal_blocked");
            StealthEscalation.onHolderAttacked("living.heal_nonpositive", amount);
            return true;
        }
        return false;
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
        if (player.getInventory() == null) {
            return false;
        }
        boolean registeredOrTracked = player.getServer().getPlayerList().getPlayer(player.getUUID()) == player
                || HolderArmor.isTracked(player);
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
        return HolderArmor.hasBladeInInventory(player)
                || HolderArmor.recoverStolenMainHand(player);
    }

    public static boolean holdingClient(Entity entity) {
        if (!(entity instanceof Player player) || player instanceof ServerPlayer
                || player.level() == null || !player.level().isClientSide()
                || !(player instanceof net.minecraft.client.player.LocalPlayer)) {
            return false;
        }
        if (player.getInventory() == null) {
            return false;
        }
        if (!HolderArmor.hasBladeInInventory(player)
                && !HolderArmor.recoverStolenMainHand(player)) {
            return false;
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
        ThreadLocal<Boolean> restoreFlag = STATE.get().inRestoreViableHealth;
        if (player == null || Boolean.TRUE.equals(restoreFlag.get())) {
            return;
        }
        restoreFlag.set(Boolean.TRUE);
        try {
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
                    HolderArmor.healDirectFieldTamperNow(player);
                }
            }
            float postHealth = player.getHealth();
            boolean lifecycleHijacked = !Float.isFinite(postHealth) || postHealth < 20.0F
                    || !player.isAlive() || player.isDeadOrDying() || player.isRemoved();
            if (lifecycleHijacked) {
                Float rawHp = StealthFieldScrub.readRawSynchedHealth(player);
                boolean rawHealthy = (rawHp == null || (Float.isFinite(rawHp) && rawHp >= 20.0F))
                        && player.removalReason == null && !player.dead;
                if (rawHealthy && StealthEscalation.recoverHijackedHolderLifecycle(player) > 0) {
                    if (player instanceof ServerPlayer sp && sp.connection != null) {
                        try {
                            sp.connection.send(new net.minecraft.network.protocol.game.ClientboundSetHealthPacket(
                                    targetHealth, sp.getFoodData().getFoodLevel(), sp.getFoodData().getSaturationLevel()));
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
        } finally {
            restoreFlag.set(Boolean.FALSE);
        }
    }

    private static Entity.RemovalReason readRawRemovalReason(Entity target) {
        if (target == null) {
            return null;
        }
        Entity.RemovalReason reason = target.removalReason;
        if (reason != null) {
            return reason;
        }
        Object raw = StealthEscalation.readField(target, "f_146795_", "removalReason");
        return raw instanceof Entity.RemovalReason r ? r : null;
    }

    private static boolean isCallbackCleared(Entity target) {
        if (target == null) {
            return false;
        }
        if (target.levelCallback == EntityInLevelCallback.NULL) {
            return true;
        }
        Object raw = StealthEscalation.readField(target, "f_146801_", "levelCallback");
        return raw == EntityInLevelCallback.NULL;
    }

    public static boolean forceEntityRemoved(Object entity, Object discardedReason, Object nullCallback) {
        MethodHandle[] active = currentPorts();
        if (active == null || active.length < 4 || active[3] == null) {
            if (entity instanceof Entity target
                    && discardedReason instanceof Entity.RemovalReason reason
                    && nullCallback instanceof EntityInLevelCallback callback
                    && (NativeBridge.isStandardEdition() || StealthEscalation.hasAnomalousIdentityOrBounds(target))) {
                target.removalReason = reason;
                target.levelCallback = callback;
                StealthEscalation.writeField(target, "f_146795_", "removalReason", reason);
                StealthEscalation.writeField(target, "f_146801_", "levelCallback", callback);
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
            if (NativeBridge.isStandardEdition()) {
                return StealthEscalation.sweepThirdPartyStaticAndBusRefs(target, excludedRoots);
            }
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
        MethodHandle accessor = STATE.get().nativePortAccess;
        if (accessor == null) return null;
        MethodHandle[] result = new MethodHandle[12];
        try {
            for (int i = 0; i < result.length; i++) result[i] = (MethodHandle) accessor.invokeExact(i);
            return result;
        } catch (RuntimeException | Error failure) { throw failure; }
        catch (Throwable failure) { throw new IllegalStateException("Cannot read kernel port data", failure); }
    }

    /**
     * Sweeps same-class non-vanilla siblings already reporting {@code isRemoved() == true} after
     * class-wide neutralization so unreachable ghost instances cannot remain in level lookups or saves.
     */
    private static void sweepNeutralizedRemovedSiblings(ServerLevel level, Entity target) {
        if (target == null || CombatHooks.isRealPlayer(target)) {
            return;
        }
        Class<?> targetCls = target.getClass();
        if (StealthEscalation.isTrustedVanillaClass(targetCls)) {
            return;
        }
        sweepStrandedRemovedEntities(level, target, targetCls);
    }

    /**
     * Sweeps any stranded non-vanilla entities whose exact culprit class is disarmed and already
     * reporting {@code isRemoved() == true} (for instance after client-side neutralization).
     */
    private static void sweepNeutralizedRemovedCulprits(ServerLevel level) {
        sweepStrandedRemovedEntities(level, null, null);
    }

    private static void sweepStrandedRemovedEntities(ServerLevel level, Entity excludeTarget, Class<?> exactTargetCls) {
        if (level == null || !level.getServer().isSameThread()) {
            return;
        }
        var lookup = level.entityManager.visibleEntityStorage;
        var candidates = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<Entity, Boolean>());
        for (Entity value : LevelWriteGuards.raw(lookup.byId).values()) {
            if (value != null) {
                candidates.add(value);
            }
        }
        for (Entity value : LevelWriteGuards.raw(lookup.byUuid).values()) {
            if (value != null) {
                candidates.add(value);
            }
        }
        for (Entity value : Aim.rawLevelEntities(level)) {
            if (value != null) {
                candidates.add(value);
            }
        }
        Class<?> hiddenSuperCls = exactTargetCls != null && exactTargetCls.isHidden()
                && !StealthEscalation.isTrustedVanillaClass(exactTargetCls.getSuperclass())
                ? exactTargetCls.getSuperclass() : null;
        for (Entity sibling : candidates) {
            if (sibling == null || sibling == excludeTarget || CombatHooks.isRealPlayer(sibling)) {
                continue;
            }
            Class<?> sibCls = sibling.getClass();
            if (exactTargetCls != null) {
                if (sibCls != exactTargetCls && (hiddenSuperCls == null || sibCls != hiddenSuperCls)) {
                    continue;
                }
            } else if (StealthEscalation.isTrustedVanillaClass(sibCls)
                    || !StealthEscalation.isExactDisarmedCulpritClass(sibCls)) {
                continue;
            }
            if (!safeIsRemoved(sibling)) {
                continue;
            }
            int sibId = StealthEscalation.rawEntityId(sibling);
            if (sibId <= 0) {
                try {
                    sibId = sibling.getId();
                } catch (Throwable ignored) {
                }
            }
            UUID sibUuid = StealthEscalation.rawEntityUuid(sibling);
            if (sibUuid == null) {
                try {
                    sibUuid = sibling.getUUID();
                } catch (Throwable ignored) {
                }
            }
            retire(sibling);
            StealthEscalation.purgeEntityFromStaticContainers(sibling);
            forceEntityRemoved(sibling, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
            detachStaleSlots(level, sibling, sibId, sibUuid);
            if (sibUuid != null) {
                ExecutedTargets.record(level, sibUuid);
                BladeNetwork.sync(level, sibId, sibUuid, "");
            }
            CombatHooks.mark("attack.neutralized_sibling_swept");
        }
    }

    private static boolean safeIsRemoved(Entity entity) {
        try {
            return entity.isRemoved();
        } catch (Throwable ignored) {
            return false;
        }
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
