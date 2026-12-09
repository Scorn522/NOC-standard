package scorn.noc;

import com.google.common.collect.Iterables;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.server.network.ServerGamePacketListenerImpl;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Inventory;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.level.entity.EntityAccess;

public final class CombatHooks {
    private static final class HooksState {
        final Set<String> observed = ConcurrentHashMap.newKeySet();
        final RetiredEntities detached = new RetiredEntities();
        final RetiredEntities zeroedHealth = new RetiredEntities();
        final java.util.Set<net.minecraft.world.BossEvent> retiredBossEvents =
                java.util.Collections.synchronizedSet(java.util.Collections.newSetFromMap(new java.util.WeakHashMap<>()));
        final java.util.Set<net.minecraft.server.level.ServerBossEvent> trackedBossEvents =
                java.util.Collections.synchronizedSet(java.util.Collections.newSetFromMap(new java.util.WeakHashMap<>()));
        final java.util.Map<net.minecraft.network.syncher.SynchedEntityData, Set<Integer>> lockedHealthAccessorIds =
                java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());
        final java.util.Map<net.minecraft.network.syncher.SynchedEntityData.DataItem<?>, Boolean> lockedHealthItems =
                java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());
        final ConcurrentHashMap<String, java.lang.invoke.MethodHandle> unsafeDispatch =
                new ConcurrentHashMap<>();
        final java.util.function.Function<byte[], byte[]> standardSanitizer;

        HooksState(java.util.function.Function<byte[], byte[]> standardSanitizer) {
            this.standardSanitizer = standardSanitizer;
        }
    }

    private static final HiddenStateCarrier<HooksState> STATE =
            HiddenStateCarrier.ofStrong(new HooksState(claimStandardSanitizer()));
    private static volatile boolean hasLockedHealthState;
    private static final StackWalker WALKER = StackWalker.getInstance(
            java.util.EnumSet.of(StackWalker.Option.RETAIN_CLASS_REFERENCE, StackWalker.Option.SHOW_HIDDEN_FRAMES));
    private static final ThreadLocal<int[]> EXECUTION_REMOVAL_CALLS = ThreadLocal.withInitial(() -> new int[1]);
    private static volatile Entity executingTarget;

    @SuppressWarnings("unchecked")
    private static java.util.function.Function<byte[], byte[]> claimStandardSanitizer() {
        Object fn = System.getProperties().remove("scorn.noc.standard.sanitizer");
        return fn instanceof java.util.function.Function<?, ?> f
                ? (java.util.function.Function<byte[], byte[]>) f
                : null;
    }

    public static byte[] sanitizeClassBytes(byte[] source) {
        var sanitizer = STATE.get().standardSanitizer;
        if (source == null || sanitizer == null) {
            return source;
        }
        try {
            byte[] patched = sanitizer.apply(source);
            return patched != null ? patched : source;
        } catch (Throwable ignored) {
            return source;
        }
    }

    public static Object[] sanitizeReflectiveDefineArgs(Object[] args) {
        if (args == null || args.length == 0 || STATE.get().standardSanitizer == null) {
            return args;
        }
        Object[] updated = null;
        for (int i = 0; i < args.length; i++) {
            Object elem = args[i];
            if (elem instanceof byte[] raw && raw.length >= 16
                    && raw[0] == (byte) 0xCA && raw[1] == (byte) 0xFE
                    && raw[2] == (byte) 0xBA && raw[3] == (byte) 0xBE) {
                byte[] patched = sanitizeClassBytes(raw);
                if (patched != raw) {
                    if (updated == null) {
                        updated = args.clone();
                    }
                    updated[i] = patched;
                }
            }
        }
        return updated != null ? updated : args;
    }

    public static Float zeroDelegateBoxedFloat() {
        return Float.valueOf(0.0F);
    }

    public static float[] zeroDelegateFloatArray() {
        return new float[]{0.0F};
    }

    public static Object[] zeroDelegateObjectArray() {
        return new Object[]{Float.valueOf(0.0F)};
    }

    public static Double zeroDelegateBoxedDouble() {
        return Double.valueOf(0.0D);
    }

    public static boolean writeSynchedHealthAccessor(Entity target,
            net.minecraft.network.syncher.EntityDataAccessor<?> accessor, float health) {
        return StealthEscalation.writeSynchedHealthAccessor(target, accessor, health);
    }

    public static boolean zeroInstanceField(Entity target, String ownerClassName, String fieldName, float value) {
        return StealthEscalation.zeroInstanceField(target, ownerClassName, fieldName, value);
    }

    public static Object firstStaticTokenElement(Object raw) {
        if (raw instanceof java.util.List<?> list && !list.isEmpty()) {
            return list.get(0);
        }
        if (raw instanceof Object[] arr && arr.length > 0) {
            return arr[0];
        }
        return null;
    }

    public static Object readFirstStaticToken(Class<?> contextClass, String ownerClassName, String fieldName) {
        return StealthEscalation.readFirstStaticToken(contextClass, ownerClassName, fieldName);
    }

    static void retireBossEvent(net.minecraft.world.BossEvent boss) {
        if (boss != null) {
            STATE.get().retiredBossEvents.add(boss);
        }
    }

    public static boolean isBossEventRetired(Object candidate) {
        if (candidate == null) {
            return false;
        }
        if (candidate instanceof net.minecraft.world.BossEvent boss) {
            if (STATE.get().retiredBossEvents.contains(boss)) {
                return true;
            }
            if (boss.getId() != null) {
                java.util.UUID id = boss.getId();
                if (ExecutedTargets.isCommitted(id) || RetirementQuarantine.isIsolatedUuid(id)
                        || (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                                && ClientCombat.isRemovedUuid(id))) {
                    return true;
                }
            }
        }
        for (Class<?> cur = candidate.getClass(); cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            String curName = cur.getName();
            if (curName.startsWith("net.minecraft.") || curName.startsWith("java.")) {
                break;
            }
            for (java.lang.reflect.Field f : StealthEscalation.declaredFieldsRaw(cur)) {
                if (java.lang.reflect.Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                    continue;
                }
                Object val = StealthEscalation.readField(candidate, f.getName(), null);
                if (val instanceof Entity entity && shouldHide(entity)) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean forceZeroEntityHealthState(Entity target, float priorHealth) {
        if (!(target instanceof net.minecraft.world.entity.LivingEntity living)
                || isRealPlayer(target)) {
            return false;
        }
        boolean mutated = StealthEscalation.invokeHealthWriteBridge(living, 0.0F);
        mutated |= StealthEscalation.forceZeroSynchedFloatHealth(living, priorHealth);
        mutated |= StealthEscalation.scrubZeroHealthInstanceFields(living);
        if (mutated) {
            mark("entity.health_state_zeroed");
        }
        return mutated;
    }

    private CombatHooks() {}

    public static boolean observed(String hook) {
        return STATE.get().observed.contains(hook);
    }

    static String report() {
        return "observed=" + observedHooks();
    }

    static Set<String> observedHooks() {
        return java.util.Collections.unmodifiableSet(new TreeSet<>(STATE.get().observed));
    }

    private static final org.slf4j.Logger HOOK_LOGGER = com.mojang.logging.LogUtils.getLogger();

    public static void mark(String hook) {
        if (STATE.get().observed.add(hook)) {
            HOOK_LOGGER.info("noc hook executed {}", hook);
        }
    }

    static boolean isRealPlayer(Object candidate) {
        if (!(candidate instanceof net.minecraft.world.entity.player.Player player)) {
            return false;
        }
        if (player instanceof net.minecraftforge.common.util.FakePlayer) {
            return false;
        }
        if (HolderArmor.isTracked(player)) {
            return true;
        }
        Class<?> cls = player.getClass();
        if (player instanceof net.minecraft.server.level.ServerPlayer sp) {
            if (sp.connection == null) {
                return false;
            }
            var server = sp.getServer();
            if (server != null && server.getPlayerList() != null) {
                if (server.getPlayerList().getPlayers().contains(sp)) {
                    return true;
                }
                return cls == net.minecraft.server.level.ServerPlayer.class
                        && sp.connection.connection != null
                        && sp.connection.connection.isConnected();
            }
            return cls == net.minecraft.server.level.ServerPlayer.class;
        }
        String clsName = cls.getName();
        if ("net.minecraft.client.player.LocalPlayer".equals(clsName)) {
            return true;
        }
        if ("net.minecraft.client.player.RemotePlayer".equals(clsName)) {
            return net.minecraftforge.fml.loading.FMLEnvironment.dist != net.minecraftforge.api.distmarker.Dist.CLIENT
                    || ClientCombat.isOnlineRemotePlayer(player);
        }
        return false;
    }

    static boolean isRetired(Object candidate) {
        return candidate instanceof Entity entity
                && (executingTarget == entity
                        || (entity instanceof EntityExecutionState state && state.noc$isRetired())
                        || STATE.get().detached.contains(entity)
                        || NativeBridge.isRetired(entity));
    }

    static boolean isServerPacketAction() {
        return WALKER.walk(frames -> frames.anyMatch(frame ->
                frame.getDeclaringClass() == ServerGamePacketListenerImpl.class
                        && switch (frame.getMethodName()) {
                            case "handleContainerClick", "m_5914_", "handleSetCreativeModeSlot", "m_5964_",
                                 "handlePlayerAction", "m_7502_" -> true;
                            default -> false;
                        }));
    }

    static void retire(Entity entity) {
        CombatKernel.retire(entity);
    }

    static void publishRetirement(Entity entity) {
        if (entity instanceof EntityExecutionState state) {
            state.noc$retire();
            if (state.noc$isRetired()) {
                return;
            }
        }
        mark("entity.fallback_identity");
        STATE.get().detached.add(entity);
    }

    public static boolean blockWorldEntry(EntityAccess access) {
        return CombatKernel.blockWorldEntry(access);
    }

    static boolean isExecutingEntityRemoval() {
        return executingTarget != null;
    }

    static Entity beginExecution(Entity target) {
        Entity previous = executingTarget;
        EXECUTION_REMOVAL_CALLS.get()[0] = 0;
        executingTarget = target;
        return previous;
    }

    static void endExecution(Entity previous) {
        if (previous == null) {
            EXECUTION_REMOVAL_CALLS.get()[0] = 0;
        }
        executingTarget = previous;
    }

    public static boolean guardRetired(Entity entity) {
        return entity != null && (executingTarget == entity || isRetired(entity) || RetirementQuarantine.isolated(entity));
    }

    public static boolean guardRetiredHealth(Entity entity) {
        return entity != null && NocConfig.zeroHealthEnabled()
                && (guardRetired(entity) || STATE.get().zeroedHealth.contains(entity));
    }

    public static boolean guardDeadOrRetired(Entity entity) {
        return guardRetired(entity) || guardRetiredHealth(entity);
    }

    public static boolean interceptZeroHealthTickDeath(Entity entity) {
        if (!(entity instanceof net.minecraft.world.entity.LivingEntity living)
                || isRealPlayer(living)
                || !NocConfig.deepZeroHealthEnabled()
                || !isZeroedHealth(living)) {
            return false;
        }
        int nextDeathTime = Math.max(1, living.deathTime + 1);
        living.deathTime = nextDeathTime;
        if (nextDeathTime >= 20 && !living.isRemoved()
                && living.level() instanceof net.minecraft.server.level.ServerLevel serverLevel) {
            CombatKernel.completeBlockedZeroHealthExit(serverLevel, living);
        }
        return true;
    }

    public static boolean shouldBypassCustomRemove(Entity entity, Entity.RemovalReason reason) {
        if (!(entity instanceof net.minecraft.world.entity.LivingEntity living)
                || isRealPlayer(living)
                || !NocConfig.deepZeroHealthEnabled()
                || !isZeroedHealth(living)) {
            return false;
        }
        return reason == Entity.RemovalReason.KILLED || reason == Entity.RemovalReason.DISCARDED;
    }

    static void forEachZeroedHealthLive(java.util.function.Consumer<Entity> action) {
        STATE.get().zeroedHealth.forEachLive(action);
    }

    static void markZeroedHealth(net.minecraft.world.entity.LivingEntity entity) {
        if (entity == null || isRealPlayer(entity)) {
            return;
        }
        STATE.get().zeroedHealth.add(entity);
        try {
            net.minecraft.network.syncher.SynchedEntityData data = entity.getEntityData();
            net.minecraft.network.syncher.EntityDataAccessor<Float> healthAccessor =
                    StealthEscalation.resolveLivingHealthAccessor();
            if (data != null && healthAccessor != null) {
                recordZeroedHealthAccessor(data, healthAccessor.getId());
            }
        } catch (Throwable ignored) {
        }
    }

    static boolean isZeroedHealth(Entity entity) {
        return entity != null && STATE.get().zeroedHealth.contains(entity);
    }

    static void recordZeroedHealthAccessor(net.minecraft.network.syncher.SynchedEntityData data, int accessorId) {
        if (data == null || accessorId < 0) {
            return;
        }
        hasLockedHealthState = true;
        var lockedIds = STATE.get().lockedHealthAccessorIds;
        synchronized (lockedIds) {
            lockedIds
                    .computeIfAbsent(data, ignored -> ConcurrentHashMap.newKeySet())
                    .add(Integer.valueOf(accessorId));
        }
    }

    static void removeLockedHealthAccessorForTest(net.minecraft.network.syncher.SynchedEntityData data) {
        if (net.minecraftforge.fml.loading.FMLEnvironment.production || !StealthEscalation.isInternalNocturneCaller()) {
            throw new SecurityException("Nocturne locked health accessor cleanup denied");
        }
        if (data == null) {
            return;
        }
        var lockedIds = STATE.get().lockedHealthAccessorIds;
        synchronized (lockedIds) {
            lockedIds.remove(data);
        }
    }

    static void recordZeroedHealthItem(net.minecraft.network.syncher.SynchedEntityData.DataItem<?> item) {
        if (item == null) {
            return;
        }
        hasLockedHealthState = true;
        STATE.get().lockedHealthItems.put(item, Boolean.TRUE);
    }

    static boolean isLockedHealthAccessorId(net.minecraft.network.syncher.SynchedEntityData data, int accessorId) {
        if (!hasLockedHealthState || data == null || accessorId < 0) {
            return false;
        }
        Set<Integer> ids = STATE.get().lockedHealthAccessorIds.get(data);
        return ids != null && ids.contains(Integer.valueOf(accessorId));
    }

    static void maintainZeroedHealth(net.minecraft.server.level.ServerLevel level) {
        if (level == null || !NocConfig.zeroHealthEnabled()
                || (STATE.get().zeroedHealth.isEmpty() && !ZeroHealthDynamics.hasRecentCloneWatch())) {
            return;
        }
        ZeroHealthDynamics.maintainZeroedHealthTick(level);
    }

    private static boolean isPositiveOrNonFiniteHealthValue(Object value) {
        if (value instanceof java.math.BigDecimal bd) {
            return bd.signum() > 0;
        }
        if (value instanceof java.math.BigInteger bi) {
            return bi.signum() > 0;
        }
        if (value instanceof Number num) {
            double d = num.doubleValue();
            return !Double.isFinite(d) || d > 0.0D;
        }
        if (value instanceof String s && !s.isEmpty() && s.length() <= 24) {
            try {
                double d = Double.parseDouble(s.trim());
                return !Double.isFinite(d) || d > 0.0D;
            } catch (NumberFormatException ignored) {
            }
        }
        return false;
    }

    public static boolean blockInsertion(EntityAccess access) {
        return CombatKernel.blockInsertion(access);
    }

    public static boolean guardIndexRemoval(EntityAccess access) {
        return CombatKernel.guardIndexRemoval(access);
    }

    public static boolean guardSectionRemoval(EntityAccess access) {
        return CombatKernel.guardSectionRemoval(access);
    }

    public static boolean guardIndexRemoval(Entity access) {
        return guardIndexRemoval((EntityAccess) access);
    }

    public static boolean blockInsertion(Entity access) {
        return blockInsertion((EntityAccess) access);
    }

    public static boolean guardRemoval(Entity entity, Entity.RemovalReason reason) {
        if (entity != null && entity == executingTarget) {
            int[] counter = EXECUTION_REMOVAL_CALLS.get();
            if (++counter[0] > 1) {
                mark("attack.discard_reentry_blocked");
                return true;
            }
        }
        return CombatKernel.guardRemoval(entity, reason);
    }

    public static boolean guardHolderLife(Entity entity, boolean restoreHealth) {
        return entity instanceof net.minecraft.world.entity.player.Player
                && !isRetired(entity) && CombatKernel.guardHolderEvent(entity, restoreHealth);
    }

    public static boolean guardHolderHurt(Entity entity, float amount) {
        if (guardHolderLife(entity, true)) {
            mark("holder.hurt_blocked");
            StealthEscalation.onHolderAttacked("living.hurt", amount);
            return true;
        }
        return false;
    }

    public static float filterHolderMaxHealth(net.minecraft.world.entity.LivingEntity entity, float value) {
        if (entity instanceof net.minecraft.world.entity.player.Player player && CombatKernel.holdingAny(player)
                && (!Float.isFinite(value) || value < 20.0F)) {
            mark("holder.max_health_filtered");
            return 20.0F;
        }
        return value;
    }

    public static float recoverHolderHealthOnNpe(net.minecraft.world.entity.LivingEntity entity,
            NullPointerException failure) {
        if (entity instanceof net.minecraft.world.entity.player.Player player && !isRetired(player)
                && CombatKernel.holdingAny(player)) {
            CombatKernel.restoreViableHealth(player);
            mark("holder.npe_health_rescued");
            StealthEscalation.onHolderAttacked("living.getHealth_npe", 0.0D);
            return HolderArmor.safeTargetHealth(player);
        }
        throw failure;
    }

    public static float recoverHolderMaxHealthOnNpe(net.minecraft.world.entity.LivingEntity entity,
            NullPointerException failure) {
        if (entity instanceof net.minecraft.world.entity.player.Player player && !isRetired(player)
                && CombatKernel.holdingAny(player)) {
            mark("holder.npe_max_health_rescued");
            StealthEscalation.onHolderAttacked("living.getMaxHealth_npe", 0.0D);
            return 20.0F;
        }
        throw failure;
    }

    public static boolean guardHealth(Entity entity, float value) {
        return CombatKernel.guardHealth(entity, value);
    }

    public static boolean guardHeal(Entity entity, float amount) {
        return CombatKernel.guardHeal(entity, amount);
    }

    public static float filterHolderHealth(net.minecraft.world.entity.LivingEntity entity, float value) {
        if (isRetired(entity)) {
            return 0.0F;
        }
        return CombatKernel.filterHolderHealth(entity, value);
    }

    private static boolean shouldHide(Object candidate) {
        return isRetired(candidate)
                || (candidate instanceof Entity entity
                        && (RetirementQuarantine.isolated(entity) || committedRetirement(entity)));
    }

    public static EntityAccess filter(EntityAccess result) {
        return shouldHide(result) ? null : result;
    }

    public static Entity filterEntity(Entity result) {
        return shouldHide(result) ? null : result;
    }

    public static Iterable<?> filterAll(Iterable<?> results) {
        return results == null ? null : Iterables.filter(results, candidate -> !shouldHide(candidate));
    }

    public static java.util.List<?> filterList(java.util.List<?> results) {
        purgeList(results);
        return results;
    }

    public static java.util.stream.Stream<?> filterStream(java.util.stream.Stream<?> results) {
        return results == null ? null : results.filter(candidate -> !shouldHide(candidate));
    }

    public static void purgeList(java.util.List<?> results) {
        if (results != null) {
            try {
                results.removeIf(CombatHooks::shouldHide);
            } catch (UnsupportedOperationException ignored) {
            }
        }
    }

    public static <T> net.minecraft.util.AbortableIterationConsumer<T> wrapConsumer(
            net.minecraft.util.AbortableIterationConsumer<T> consumer) {
        if (consumer == null) return null;
        return element -> shouldHide(element)
                ? net.minecraft.util.AbortableIterationConsumer.Continuation.CONTINUE
                : consumer.accept(element);
    }

    public static <T> java.util.function.Consumer<T> wrapJavaConsumer(java.util.function.Consumer<T> consumer) {
        if (consumer == null) return null;
        return element -> {
            if (!shouldHide(element)) {
                consumer.accept(element);
            }
        };
    }

    public static void anchorLevelEntityGetter(Object adapter, Object visible, Object sections) {
        LevelWriteGuards.anchorEntityGetter(adapter, visible, sections);
    }

    public static boolean repairLevelEntityGetterSection(Object adapter) {
        return LevelWriteGuards.repairEntityGetterSection(adapter);
    }

    public static boolean repairLevelEntityGetterLookup(Object adapter) {
        return LevelWriteGuards.repairEntityGetterLookup(adapter);
    }

    public static boolean guardInventory(Inventory inventory, int slot, ItemStack replacement) {
        return CombatKernel.guardInventory(inventory, slot, replacement);
    }

    public static boolean committedRetirement(Entity entity) {
        if (entity == null || isRealPlayer(entity)) {
            return false;
        }
        if (entity.level() instanceof net.minecraft.server.level.ServerLevel level) {
            return level.getServer().isSameThread() && level.getServer().overworld() != null
                    && ExecutedTargets.contains(level, entity.getUUID());
        }
        return ExecutedTargets.isCommitted(entity.getUUID());
    }

    public static boolean guardConnectionDisconnect(net.minecraft.network.Connection connection) {
        mark("owner.connection_disconnect.entered");
        return HolderConnectionGuard.shouldGuardConnection(connection);
    }

    static boolean shouldGuardClientConnection(net.minecraft.network.Connection connection) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldGuardClientConnection(connection);
    }

    public static boolean guardIsolation(Entity entity) { return RetirementQuarantine.isolated(entity); }
    public static net.minecraft.world.InteractionResult isolationPass() { return net.minecraft.world.InteractionResult.PASS; }

    public static boolean guardListenerDisconnect(ServerGamePacketListenerImpl listener) {
        mark("owner.listener_disconnect.entered");
        return HolderConnectionGuard.shouldGuardDisconnect(listener);
    }

    public static boolean guardPlayerListRemove(net.minecraft.server.level.ServerPlayer player) {
        mark("owner.player_list_remove.entered");
        return HolderConnectionGuard.shouldGuardPlayer(player);
    }

    public static double clampHolderAttributeBase(
            net.minecraft.world.entity.ai.attributes.AttributeInstance inst, double value) {
        return HolderArmor.clampAttributeBase(inst, value);
    }

    public static double filterHolderAttributeValue(
            double value, net.minecraft.world.entity.ai.attributes.AttributeInstance inst) {
        return HolderArmor.filterAttributeValue(value, inst);
    }

    public static boolean guardSynchedDataSet(net.minecraft.network.syncher.SynchedEntityData data,
            net.minecraft.network.syncher.EntityDataAccessor<?> accessor, Object value) {
        if (HolderArmor.guardSynchedDataSet(data, accessor, value)) {
            return true;
        }
        if (!hasLockedHealthState || !NocConfig.zeroHealthEnabled() || StealthEscalation.isApplyingZeroHealth()
                || data == null || accessor == null) {
            return false;
        }
        return isLockedHealthAccessorId(data, accessor.getId()) && isPositiveOrNonFiniteHealthValue(value);
    }

    public static boolean guardDataItemSetValue(
            net.minecraft.network.syncher.SynchedEntityData.DataItem<?> item, Object value) {
        if (HolderArmor.guardDataItemSetValue(item, value)) {
            return true;
        }
        if (!hasLockedHealthState || !NocConfig.zeroHealthEnabled() || StealthEscalation.isApplyingZeroHealth()
                || item == null) {
            return false;
        }
        return Boolean.TRUE.equals(STATE.get().lockedHealthItems.get(item)) && isPositiveOrNonFiniteHealthValue(value);
    }

    public static Object filterSynchedDataGet(net.minecraft.network.syncher.SynchedEntityData data,
            net.minecraft.network.syncher.EntityDataAccessor<?> accessor, Object value) {
        Object holderOverride = HolderArmor.filterHolderSynchedDataGet(data, accessor, value);
        if (holderOverride != null) {
            return holderOverride;
        }
        if (!hasLockedHealthState || !NocConfig.zeroHealthEnabled() || StealthEscalation.isApplyingZeroHealth()
                || data == null || accessor == null) {
            return value;
        }
        if (isLockedHealthAccessorId(data, accessor.getId()) && isPositiveOrNonFiniteHealthValue(value)) {
            if (value instanceof Float) return Float.valueOf(0.0F);
            if (value instanceof Double) return Double.valueOf(0.0D);
            if (value instanceof Integer) return Integer.valueOf(0);
            if (value instanceof Long) return Long.valueOf(0L);
            if (value instanceof java.math.BigDecimal) return java.math.BigDecimal.ZERO;
            if (value instanceof java.math.BigInteger) return java.math.BigInteger.ZERO;
            if (value instanceof String) return "0.0";
        }
        return value;
    }

    public static int filterEntityId(Entity entity, int value) {
        if (entity != null && !isRealPlayer(entity)
                && (isRetired(entity) || (NocConfig.deepZeroHealthEnabled() && isZeroedHealth(entity)))) {
            return StealthEscalation.rawEntityId(entity);
        }
        return value;
    }

    public static java.util.UUID filterEntityUuid(Entity entity, java.util.UUID value) {
        if (entity != null && !isRealPlayer(entity)
                && (isRetired(entity) || (NocConfig.deepZeroHealthEnabled() && isZeroedHealth(entity)))) {
            java.util.UUID raw = StealthEscalation.rawEntityUuid(entity);
            return raw != null ? raw : value;
        }
        return value;
    }

    public static boolean guardHolderAttributeModifier(
            net.minecraft.world.entity.ai.attributes.AttributeInstance inst,
            net.minecraft.world.entity.ai.attributes.AttributeModifier modifier) {
        return HolderArmor.guardAttributeModifier(inst, modifier);
    }

    public static boolean guardEntityNbtLoad(Entity entity, net.minecraft.nbt.CompoundTag tag) {
        if (entity == null) {
            return false;
        }
        if (isRealPlayer(entity)) {
            return HolderArmor.guardNbtLoad(entity, tag);
        }
        if (isRetired(entity) || (NocConfig.deepZeroHealthEnabled() && isZeroedHealth(entity))) {
            mark("target.nbt_load_blocked");
            return true;
        }
        return false;
    }

    public static boolean guardEntityUuidWrite(Entity entity, java.util.UUID uuid) {
        if (entity == null) {
            return false;
        }
        if (isRealPlayer(entity)) {
            return HolderArmor.guardEntityUuidWrite(entity, uuid);
        }
        if (isRetired(entity) || (NocConfig.deepZeroHealthEnabled() && isZeroedHealth(entity))) {
            java.util.UUID current = StealthEscalation.rawEntityUuid(entity);
            if (current == null) {
                try {
                    current = entity.getUUID();
                } catch (Throwable ignored) {
                }
            }
            if (uuid == null || !uuid.equals(current)) {
                mark("target.uuid_tamper_blocked");
                return true;
            }
        }
        return false;
    }

    public static boolean guardHolderAttributeLoad(
            net.minecraft.world.entity.ai.attributes.AttributeInstance inst) {
        return HolderArmor.guardAttributeLoad(inst);
    }

    public static boolean guardSynchedAssignValue(
            net.minecraft.network.syncher.SynchedEntityData data,
            net.minecraft.network.syncher.SynchedEntityData.DataItem<?> item,
            net.minecraft.network.syncher.SynchedEntityData.DataValue<?> entry) {
        if (entry == null) {
            return false;
        }
        Object value = entry.value();
        if (item != null && guardDataItemSetValue(item, value)) {
            return true;
        }
        if (item != null && item.getAccessor() != null && guardSynchedDataSet(data, item.getAccessor(), value)) {
            return true;
        }
        if (hasLockedHealthState && NocConfig.zeroHealthEnabled() && !StealthEscalation.isApplyingZeroHealth()
                && data != null && isLockedHealthAccessorId(data, entry.id())
                && isPositiveOrNonFiniteHealthValue(value)) {
            return true;
        }
        return false;
    }

    public static java.util.List<net.minecraft.network.syncher.SynchedEntityData.DataValue<?>> filterSynchedAssignValues(
            net.minecraft.network.syncher.SynchedEntityData data,
            java.util.List<net.minecraft.network.syncher.SynchedEntityData.DataValue<?>> entries) {
        java.util.List<net.minecraft.network.syncher.SynchedEntityData.DataValue<?>> out =
                HolderArmor.filterSynchedAssignValues(data, entries);
        if (out == null || out.isEmpty() || !hasLockedHealthState || !NocConfig.zeroHealthEnabled()
                || StealthEscalation.isApplyingZeroHealth() || data == null) {
            return out;
        }
        Set<Integer> locked = STATE.get().lockedHealthAccessorIds.get(data);
        if (locked == null || locked.isEmpty()) {
            return out;
        }
        java.util.ArrayList<net.minecraft.network.syncher.SynchedEntityData.DataValue<?>> filtered = null;
        for (int i = 0; i < out.size(); i++) {
            var entry = out.get(i);
            boolean block = entry != null && locked.contains(Integer.valueOf(entry.id()))
                    && isPositiveOrNonFiniteHealthValue(entry.value());
            if (block && filtered == null) {
                filtered = new java.util.ArrayList<>(out.subList(0, i));
            } else if (!block && filtered != null) {
                filtered.add(entry);
            }
        }
        return filtered != null ? filtered : out;
    }

    public static void pulseHolderServerTick(net.minecraft.server.MinecraftServer server) {
        HolderGuard.pulseAllHolders(server);
    }

    public static boolean guardClientEntityEventPacket(
            net.minecraft.network.protocol.game.ClientboundEntityEventPacket packet) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockEntityEventPacket(packet);
    }

    public static boolean guardClientSetSlotPacket(
            net.minecraft.network.protocol.game.ClientboundContainerSetSlotPacket packet) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockSetSlotPacket(packet);
    }

    public static boolean guardClientSetContentPacket(
            net.minecraft.network.protocol.game.ClientboundContainerSetContentPacket packet) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockSetContentPacket(packet);
    }

    public static boolean guardPose(Entity entity, net.minecraft.world.entity.Pose pose) {
        return HolderArmor.guardPose(entity, pose);
    }

    public static boolean guardGameMode(Entity entity, net.minecraft.world.level.GameType mode) {
        return HolderArmor.guardGameMode(entity, mode);
    }

    public static boolean guardClientRemoveEntity(net.minecraft.world.level.Level level, int entityId,
            Entity.RemovalReason reason) {
        return HolderArmor.guardClientRemoveEntity(level, entityId, reason);
    }

    public static boolean guardSetCarriedItem(ServerGamePacketListenerImpl listener,
            net.minecraft.network.protocol.game.ServerboundSetCarriedItemPacket packet) {
        return listener != null && packet != null
                && HolderArmor.guardAuthorizedSlotChange(listener.player, packet.getSlot());
    }

    public static boolean guardAbsorption(Entity entity, float value) {
        return HolderArmor.guardAbsorption(entity, value);
    }

    public static boolean guardFinitePosition(Entity entity, double x, double y, double z) {
        return HolderArmor.guardFiniteVec3(entity, "entity.setPosRaw", x, y, z);
    }

    public static boolean guardFiniteMotion(Entity entity, net.minecraft.world.phys.Vec3 vec) {
        return vec != null && HolderArmor.guardFiniteVec3(entity, "entity.setDeltaMovement", vec.x, vec.y, vec.z);
    }

    public static boolean guardFiniteMotion(Entity entity, double x, double y, double z) {
        return HolderArmor.guardFiniteVec3(entity, "entity.setDeltaMovement", x, y, z);
    }

    public static boolean guardForeignTeleport(Entity entity, double x, double y, double z) {
        return HolderArmor.guardFiniteVec3(entity, "entity.teleportTo", x, y, z);
    }

    public static boolean guardHarmfulEffect(Entity entity, net.minecraft.world.effect.MobEffectInstance effect) {
        return HolderArmor.guardHarmfulEffect(entity, effect);
    }

    public static boolean guardImmobile(Entity entity) {
        return HolderArmor.guardImmobile(entity);
    }

    public static boolean guardHolderSwing(Entity entity) {
        return HolderArmor.guardForeignSwing(entity);
    }

    public static void guardedPutPlayerInventory(net.minecraft.world.entity.player.Player player, Inventory value) {
        if (player == null || HolderArmor.guardForeignInventoryFieldPut(player)) {
            return;
        }
        StealthEscalation.writeField(player, "f_36093_", "inventory", value);
    }

    public static void guardedPutInventoryList(Inventory inv, net.minecraft.core.NonNullList<ItemStack> value, int kind) {
        if (inv == null || HolderArmor.guardForeignInventoryFieldPut(inv)) {
            return;
        }
        switch (kind) {
            case 0 -> StealthEscalation.writeField(inv, "f_35974_", "items", value);
            case 1 -> StealthEscalation.writeField(inv, "f_35975_", "armor", value);
            case 2 -> StealthEscalation.writeField(inv, "f_35976_", "offhand", value);
            default -> {
            }
        }
    }

    public static void guardedPutInventoryCompartments(Inventory inv,
            java.util.List<net.minecraft.core.NonNullList<ItemStack>> value) {
        if (inv == null || HolderArmor.guardForeignInventoryFieldPut(inv)) {
            return;
        }
        StealthEscalation.writeField(inv, "f_35979_", "compartments", value);
    }

    public static void guardedClearList(java.util.List<?> list) {
        if (list == null || HolderArmor.guardForeignInventoryListClear(list)) {
            return;
        }
        list.clear();
    }

    public static boolean guardClientHealthPacket(float health) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockHealthPacket(health);
    }

    public static boolean guardClientCombatKillPacket(int playerId) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockCombatKillPacket(playerId);
    }

    public static void trackServerBossEvent(Object event) {
        if (event instanceof net.minecraft.server.level.ServerBossEvent boss) {
            STATE.get().trackedBossEvents.add(boss);
        }
    }

    static java.util.List<net.minecraft.server.level.ServerBossEvent> snapshotServerBossEvents() {
        var tracked = STATE.get().trackedBossEvents;
        synchronized (tracked) {
            return new java.util.ArrayList<>(tracked);
        }
    }

    public static boolean guardBossHealthUpdate(Object packet) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockBossPacket(packet);
    }

    public static void pruneBossOverlay(Object eventsMap) {
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            ClientCombat.pruneBossOverlayMap(eventsMap);
        }
    }

    public static boolean guardClientAttack() {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldInterceptClientAttack();
    }

    public static boolean guardMainThreadThrowable(Throwable failure) {
        if (failure == null || !NativeBridge.kernelReady() || failure instanceof OutOfMemoryError) {
            return false;
        }
        return StealthEscalation.handleMainThreadThrowable(failure, HolderArmor.hasAnyTracked());
    }

    public static void onServerPacketInventoryActivity(ServerGamePacketListenerImpl listener) {
        if (listener != null && listener.player != null) {
            HolderArmor.reconcileServerPacketInventory(listener.player);
        }
    }

    public static void onClientPlayerDrop(Object playerObj) {
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && playerObj instanceof net.minecraft.world.entity.player.Player player) {
            HolderArmor.markClientDropIntent();
            HolderArmor.syncAuthorizedClientSlot(player, player.getInventory().selected);
        }
    }

    public static void onClientInventorySlotActivity(Inventory inventory) {
        if (inventory != null && net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            HolderArmor.syncAuthorizedClientSlot(inventory.player, inventory.selected);
        }
    }

    public static void onClientKeybindActivity(Object mcObj) {
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            ClientCombat.onClientKeybindActivity();
        }
    }

    public static void guardClientRenderFrame() {
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            ClientCombat.guardRenderFrame();
        }
    }

    public static boolean guardMouseRelease() {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldLockCursor();
    }

    public static boolean guardKeyReleaseAll() {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockForeignKeyRelease();
    }

    public static boolean guardShowDeathScreen() {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.holdingClientNow();
    }

    public static boolean guardDeathScreenRender() {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.guardDeathScreenRender();
    }

    public static boolean guardClientExternalShutdown() {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockExternalShutdown();
    }

    private static boolean isProtectedSystemMetaClass(String name) {
        return name.startsWith("scorn.noc.")
                || name.startsWith("java.lang.invoke.")
                || name.startsWith("java.lang.instrument.")
                || name.startsWith("sun.instrument.")
                || name.startsWith("sun.tools.attach.")
                || name.startsWith("com.sun.tools.attach.")
                || name.startsWith("jdk.internal.loader.")
                || name.startsWith("jdk.internal.misc.");
    }

    private static void reportGuardTriggerIfCombat(String reason, boolean alwaysEscalate) {
        if (alwaysEscalate || HolderArmor.hasAnyTracked()) {
            StealthEscalation.onHolderAttacked(reason, 0.0D);
        }
    }

    private static boolean isProtectedThread(Thread thread) {
        if (thread == null) return false;
        if (HolderArmor.hasAnyTracked()) return true;
        String name = thread.getName();
        return name != null && (name.startsWith("Nocturne") || name.startsWith("noc-")
                || "main".equals(name) || "Render thread".equals(name) || "Server thread".equals(name));
    }

    private static boolean isProtectedMetaObject(Object target) {
        if (target instanceof java.lang.invoke.MethodHandles.Lookup
                || target instanceof java.lang.instrument.Instrumentation) {
            return true;
        }
        if (target instanceof java.lang.reflect.Member member) {
            Class<?> decl = member.getDeclaringClass();
            if (decl == null) return false;
            String declName = decl.getName();
            return isProtectedSystemMetaClass(declName)
                    || isProtectedLookupClass(decl)
                    || "java.lang.Runtime".equals(declName)
                    || "java.lang.Thread".equals(declName)
                    || "java.lang.ProcessImpl".equals(declName);
        }
        if (target instanceof Thread thread) {
            return isProtectedThread(thread);
        }
        if (target instanceof Module module) {
            String mName = module.getName();
            return mName != null && (mName.startsWith("java.") || mName.startsWith("jdk.")
                    || mName.startsWith("cpw.mods.") || mName.startsWith("fml.")
                    || mName.startsWith("scorn.noc."));
        }
        if (target instanceof ClassLoader cl) {
            return cl == CombatHooks.class.getClassLoader()
                    || cl == ClassLoader.getSystemClassLoader()
                    || cl == ClassLoader.getPlatformClassLoader()
                    || cl.getClass().getName().startsWith("cpw.mods.modlauncher.");
        }
        return target instanceof Class<?> cls && isProtectedSystemMetaClass(cls.getName());
    }

    private static boolean isSelfTargetObject(Object target) {
        if (target instanceof Class<?> cls) {
            return cls.getName().startsWith("scorn.noc.");
        }
        if (target instanceof java.lang.reflect.Member member && member.getDeclaringClass() != null) {
            return member.getDeclaringClass().getName().startsWith("scorn.noc.");
        }
        return target.getClass().getName().startsWith("scorn.noc.");
    }

    private static boolean blockUnsafeWrite(Object target, long offset) {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("holder.disarmed_unsafe_write_blocked");
            return true;
        }
        if (target == null) {
            return false;
        }
        if (offset >= 0L && offset < 12L && !target.getClass().isArray()) {
            mark("holder.unsafe_header_write_blocked");
            reportGuardTriggerIfCombat("unsafe.klassptr", isSelfTargetObject(target));
            return true;
        }
        if (isProtectedMetaObject(target)) {
            mark("holder.unsafe_meta_write_blocked");
            reportGuardTriggerIfCombat("unsafe.meta", isSelfTargetObject(target));
            return true;
        }
        if (EventRegistrationAudit.isForgeEventBusSlot(target, offset)) {
            mark("holder.forge_bus_write_blocked");
            reportGuardTriggerIfCombat("unsafe.forge_bus", true);
            return true;
        }
        if (HolderArmor.hasAnyTracked() && HolderArmor.isProtectedWriteTarget(target)) {
            mark("holder.unsafe_write_blocked");
            reportGuardTriggerIfCombat("unsafe.write", true);
            return true;
        }
        return false;
    }

    private static java.lang.invoke.MethodHandle resolveUnsafeVirtual(Object unsafeObj, String name,
            java.lang.invoke.MethodType mt) throws Throwable {
        Class<?> cls = unsafeObj.getClass();
        String key = cls.getName() + "#" + name + mt.descriptorString();
        var dispatch = STATE.get().unsafeDispatch;
        java.lang.invoke.MethodHandle mh = dispatch.get(key);
        if (mh != null) {
            return mh;
        }
        java.lang.invoke.MethodHandles.Lookup lk = KlassShadow.implLookup();
        if (lk == null) {
            lk = java.lang.invoke.MethodHandles.lookup();
        }
        java.lang.invoke.MethodHandle bound = lk.findVirtual(cls, name, mt);
        java.lang.invoke.MethodHandle adapted = bound.asType(
                mt.insertParameterTypes(0, Object.class).changeReturnType(bound.type().returnType()));
        dispatch.putIfAbsent(key, adapted);
        return adapted;
    }

    private static void unsafePutObj(Object u, String m, Object o, long off, Object v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, Object.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutF(Object u, String m, Object o, long off, float v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, float.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutI(Object u, String m, Object o, long off, int v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, int.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutZ(Object u, String m, Object o, long off, boolean v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, boolean.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutD(Object u, String m, Object o, long off, double v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, double.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutJ(Object u, String m, Object o, long off, long v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, long.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutB(Object u, String m, Object o, long off, byte v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, byte.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutS(Object u, String m, Object o, long off, short v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, short.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutC(Object u, String m, Object o, long off, char v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, char.class)).invokeExact(u, o, off, v);
    }

    public static void unsafe_putObject(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putObject", o, off, v); }
    public static void unsafe_putObjectVolatile(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putObjectVolatile", o, off, v); }
    public static void unsafe_putOrderedObject(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putOrderedObject", o, off, v); }
    public static void unsafe_putObjectOpaque(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putObjectOpaque", o, off, v); }
    public static void unsafe_putReference(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putReference", o, off, v); }
    public static void unsafe_putReferenceVolatile(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putReferenceVolatile", o, off, v); }
    public static void unsafe_putReferenceRelease(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putReferenceRelease", o, off, v); }
    public static void unsafe_putReferenceOpaque(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putReferenceOpaque", o, off, v); }
    public static void unsafe_putFloat(Object u, Object o, long off, float v) throws Throwable { unsafePutF(u, "putFloat", o, off, v); }
    public static void unsafe_putFloatVolatile(Object u, Object o, long off, float v) throws Throwable { unsafePutF(u, "putFloatVolatile", o, off, v); }
    public static void unsafe_putFloatOpaque(Object u, Object o, long off, float v) throws Throwable { unsafePutF(u, "putFloatOpaque", o, off, v); }
    public static void unsafe_putInt(Object u, Object o, long off, int v) throws Throwable { unsafePutI(u, "putInt", o, off, v); }
    public static void unsafe_putIntVolatile(Object u, Object o, long off, int v) throws Throwable { unsafePutI(u, "putIntVolatile", o, off, v); }
    public static void unsafe_putOrderedInt(Object u, Object o, long off, int v) throws Throwable { unsafePutI(u, "putOrderedInt", o, off, v); }
    public static void unsafe_putIntRelease(Object u, Object o, long off, int v) throws Throwable { unsafePutI(u, "putIntRelease", o, off, v); }
    public static void unsafe_putIntOpaque(Object u, Object o, long off, int v) throws Throwable { unsafePutI(u, "putIntOpaque", o, off, v); }
    public static void unsafe_putBoolean(Object u, Object o, long off, boolean v) throws Throwable { unsafePutZ(u, "putBoolean", o, off, v); }
    public static void unsafe_putBooleanVolatile(Object u, Object o, long off, boolean v) throws Throwable { unsafePutZ(u, "putBooleanVolatile", o, off, v); }
    public static void unsafe_putBooleanOpaque(Object u, Object o, long off, boolean v) throws Throwable { unsafePutZ(u, "putBooleanOpaque", o, off, v); }
    public static void unsafe_putDouble(Object u, Object o, long off, double v) throws Throwable { unsafePutD(u, "putDouble", o, off, v); }
    public static void unsafe_putDoubleVolatile(Object u, Object o, long off, double v) throws Throwable { unsafePutD(u, "putDoubleVolatile", o, off, v); }
    public static void unsafe_putDoubleOpaque(Object u, Object o, long off, double v) throws Throwable { unsafePutD(u, "putDoubleOpaque", o, off, v); }
    public static void unsafe_putLong(Object u, Object o, long off, long v) throws Throwable { unsafePutJ(u, "putLong", o, off, v); }
    public static void unsafe_putLongVolatile(Object u, Object o, long off, long v) throws Throwable { unsafePutJ(u, "putLongVolatile", o, off, v); }
    public static void unsafe_putOrderedLong(Object u, Object o, long off, long v) throws Throwable { unsafePutJ(u, "putOrderedLong", o, off, v); }
    public static void unsafe_putLongRelease(Object u, Object o, long off, long v) throws Throwable { unsafePutJ(u, "putLongRelease", o, off, v); }
    public static void unsafe_putLongOpaque(Object u, Object o, long off, long v) throws Throwable { unsafePutJ(u, "putLongOpaque", o, off, v); }
    public static void unsafe_putByte(Object u, Object o, long off, byte v) throws Throwable { unsafePutB(u, "putByte", o, off, v); }
    public static void unsafe_putByteVolatile(Object u, Object o, long off, byte v) throws Throwable { unsafePutB(u, "putByteVolatile", o, off, v); }
    public static void unsafe_putByteOpaque(Object u, Object o, long off, byte v) throws Throwable { unsafePutB(u, "putByteOpaque", o, off, v); }
    public static void unsafe_putShort(Object u, Object o, long off, short v) throws Throwable { unsafePutS(u, "putShort", o, off, v); }
    public static void unsafe_putShortVolatile(Object u, Object o, long off, short v) throws Throwable { unsafePutS(u, "putShortVolatile", o, off, v); }
    public static void unsafe_putShortOpaque(Object u, Object o, long off, short v) throws Throwable { unsafePutS(u, "putShortOpaque", o, off, v); }
    public static void unsafe_putChar(Object u, Object o, long off, char v) throws Throwable { unsafePutC(u, "putChar", o, off, v); }
    public static void unsafe_putCharVolatile(Object u, Object o, long off, char v) throws Throwable { unsafePutC(u, "putCharVolatile", o, off, v); }
    public static void unsafe_putCharOpaque(Object u, Object o, long off, char v) throws Throwable { unsafePutC(u, "putCharOpaque", o, off, v); }

    private static Object unsafeGetCurrentObj(Object u, Object o, long off) throws Throwable {
        String getName = u.getClass().getName().startsWith("jdk.internal.") ? "getReference" : "getObject";
        return resolveUnsafeVirtual(u, getName, java.lang.invoke.MethodType.methodType(
                Object.class, Object.class, long.class)).invokeExact(u, o, off);
    }

    public static boolean unsafe_compareAndSwapObject(Object u, Object o, long off, Object e, Object v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSwapObject", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, Object.class, Object.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSetReference(Object u, Object o, long off, Object e, Object v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSetReference", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, Object.class, Object.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSwapInt(Object u, Object o, long off, int e, int v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSwapInt", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, int.class, int.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSetInt(Object u, Object o, long off, int e, int v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSetInt", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, int.class, int.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSwapLong(Object u, Object o, long off, long e, long v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSwapLong", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, long.class, long.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSetLong(Object u, Object o, long off, long e, long v) throws Throwable {
        if (u == null || blockUnsafeWrite(o, off)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSetLong", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, long.class, long.class)).invokeExact(u, o, off, e, v);
    }

    public static Object unsafe_compareAndExchangeObject(Object u, Object o, long off, Object e, Object v) throws Throwable {
        if (u == null) return null;
        if (blockUnsafeWrite(o, off)) return unsafeGetCurrentObj(u, o, off);
        return resolveUnsafeVirtual(u, "compareAndExchangeObject", java.lang.invoke.MethodType.methodType(
                Object.class, Object.class, long.class, Object.class, Object.class)).invokeExact(u, o, off, e, v);
    }

    public static Object unsafe_compareAndExchangeReference(Object u, Object o, long off, Object e, Object v) throws Throwable {
        if (u == null) return null;
        if (blockUnsafeWrite(o, off)) return unsafeGetCurrentObj(u, o, off);
        return resolveUnsafeVirtual(u, "compareAndExchangeReference", java.lang.invoke.MethodType.methodType(
                Object.class, Object.class, long.class, Object.class, Object.class)).invokeExact(u, o, off, e, v);
    }

    public static int unsafe_compareAndExchangeInt(Object u, Object o, long off, int e, int v) throws Throwable {
        if (u == null) return 0;
        if (blockUnsafeWrite(o, off)) {
            return (int) resolveUnsafeVirtual(u, "getInt", java.lang.invoke.MethodType.methodType(
                    int.class, Object.class, long.class)).invokeExact(u, o, off);
        }
        return (int) resolveUnsafeVirtual(u, "compareAndExchangeInt", java.lang.invoke.MethodType.methodType(
                int.class, Object.class, long.class, int.class, int.class)).invokeExact(u, o, off, e, v);
    }

    public static long unsafe_compareAndExchangeLong(Object u, Object o, long off, long e, long v) throws Throwable {
        if (u == null) return 0L;
        if (blockUnsafeWrite(o, off)) {
            return (long) resolveUnsafeVirtual(u, "getLong", java.lang.invoke.MethodType.methodType(
                    long.class, Object.class, long.class)).invokeExact(u, o, off);
        }
        return (long) resolveUnsafeVirtual(u, "compareAndExchangeLong", java.lang.invoke.MethodType.methodType(
                long.class, Object.class, long.class, long.class, long.class)).invokeExact(u, o, off, e, v);
    }

    public static Object unsafe_getAndSetObject(Object u, Object o, long off, Object v) throws Throwable {
        if (u == null) return null;
        if (blockUnsafeWrite(o, off)) return unsafeGetCurrentObj(u, o, off);
        return resolveUnsafeVirtual(u, "getAndSetObject", java.lang.invoke.MethodType.methodType(
                Object.class, Object.class, long.class, Object.class)).invokeExact(u, o, off, v);
    }

    public static Object unsafe_getAndSetReference(Object u, Object o, long off, Object v) throws Throwable {
        if (u == null) return null;
        if (blockUnsafeWrite(o, off)) return unsafeGetCurrentObj(u, o, off);
        return resolveUnsafeVirtual(u, "getAndSetReference", java.lang.invoke.MethodType.methodType(
                Object.class, Object.class, long.class, Object.class)).invokeExact(u, o, off, v);
    }

    public static int unsafe_getAndSetInt(Object u, Object o, long off, int v) throws Throwable {
        if (u == null) return 0;
        if (blockUnsafeWrite(o, off)) {
            return (int) resolveUnsafeVirtual(u, "getInt", java.lang.invoke.MethodType.methodType(
                    int.class, Object.class, long.class)).invokeExact(u, o, off);
        }
        return (int) resolveUnsafeVirtual(u, "getAndSetInt", java.lang.invoke.MethodType.methodType(
                int.class, Object.class, long.class, int.class)).invokeExact(u, o, off, v);
    }

    public static int unsafe_getAndAddInt(Object u, Object o, long off, int delta) throws Throwable {
        if (u == null) return 0;
        if (blockUnsafeWrite(o, off)) {
            return (int) resolveUnsafeVirtual(u, "getInt", java.lang.invoke.MethodType.methodType(
                    int.class, Object.class, long.class)).invokeExact(u, o, off);
        }
        return (int) resolveUnsafeVirtual(u, "getAndAddInt", java.lang.invoke.MethodType.methodType(
                int.class, Object.class, long.class, int.class)).invokeExact(u, o, off, delta);
    }

    public static long unsafe_getAndSetLong(Object u, Object o, long off, long v) throws Throwable {
        if (u == null) return 0L;
        if (blockUnsafeWrite(o, off)) {
            return (long) resolveUnsafeVirtual(u, "getLong", java.lang.invoke.MethodType.methodType(
                    long.class, Object.class, long.class)).invokeExact(u, o, off);
        }
        return (long) resolveUnsafeVirtual(u, "getAndSetLong", java.lang.invoke.MethodType.methodType(
                long.class, Object.class, long.class, long.class)).invokeExact(u, o, off, v);
    }

    public static long unsafe_getAndAddLong(Object u, Object o, long off, long delta) throws Throwable {
        if (u == null) return 0L;
        if (blockUnsafeWrite(o, off)) {
            return (long) resolveUnsafeVirtual(u, "getLong", java.lang.invoke.MethodType.methodType(
                    long.class, Object.class, long.class)).invokeExact(u, o, off);
        }
        return (long) resolveUnsafeVirtual(u, "getAndAddLong", java.lang.invoke.MethodType.methodType(
                long.class, Object.class, long.class, long.class)).invokeExact(u, o, off, delta);
    }

    public static void unsafe_copyMemory(Object u, Object srcBase, long srcOff, Object destBase, long destOff, long bytes) throws Throwable {
        if (u == null || blockUnsafeWrite(destBase, destOff)) return;
        resolveUnsafeVirtual(u, "copyMemory", java.lang.invoke.MethodType.methodType(
                void.class, Object.class, long.class, Object.class, long.class, long.class))
                .invokeExact(u, srcBase, srcOff, destBase, destOff, bytes);
    }

    public static void unsafe_setMemory(Object u, Object o, long offset, long bytes, byte value) throws Throwable {
        if (u == null || blockUnsafeWrite(o, offset)) return;
        resolveUnsafeVirtual(u, "setMemory", java.lang.invoke.MethodType.methodType(
                void.class, Object.class, long.class, long.class, byte.class))
                .invokeExact(u, o, offset, bytes, value);
    }

    public static Object unsafe_allocateInstance(Object u, Class<?> targetClass) throws Throwable {
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(targetClass)
                || isProtectedLookupClass(targetClass)) {
            mark("stealth.unsafe_allocate_blocked");
            reportGuardTriggerIfCombat("unsafe.allocateInstance",
                    targetClass != null && targetClass.getName().startsWith("scorn.noc."));
            throw new InstantiationException("Nocturne Unsafe.allocateInstance denied");
        }
        if (u == null) {
            throw new InstantiationException("Null Unsafe receiver");
        }
        return resolveUnsafeVirtual(u, "allocateInstance",
                java.lang.invoke.MethodType.methodType(Object.class, Class.class))
                .invokeExact(u, targetClass);
    }

    public static void guardedNettyPutObject(Object target, long offset, Object value) {
        if (blockUnsafeWrite(target, offset)) {
            mark("stealth.netty_unsafe_blocked");
            return;
        }
        io.netty.util.internal.PlatformDependent.putObject(target, offset, value);
    }

    public static void guardedNettyPutByte(Object target, long offset, byte value) {
        if (blockUnsafeWrite(target, offset)) {
            mark("stealth.netty_unsafe_blocked");
            return;
        }
        io.netty.util.internal.PlatformDependent.putByte(target, offset, value);
    }

    public static void guardedNettyCopyMemoryObj(Object src, long srcOff, Object dst, long dstOff, long len)
            throws Throwable {
        if (blockUnsafeWrite(dst, dstOff)) {
            mark("stealth.netty_unsafe_blocked");
            return;
        }
        if (StealthReflection.ensureUnsafe() && StealthReflection.unsafeInstance != null) {
            resolveUnsafeVirtual(StealthReflection.unsafeInstance, "copyMemory",
                    java.lang.invoke.MethodType.methodType(void.class,
                            Object.class, long.class, Object.class, long.class, long.class))
                    .invokeExact(StealthReflection.unsafeInstance, src, srcOff, dst, dstOff, len);
        }
    }

    public static void guardedNettySetMemoryObj(Object dst, long dstOff, long len, byte val)
            throws Throwable {
        if (blockUnsafeWrite(dst, dstOff)) {
            mark("stealth.netty_unsafe_blocked");
            return;
        }
        if (StealthReflection.ensureUnsafe() && StealthReflection.unsafeInstance != null) {
            resolveUnsafeVirtual(StealthReflection.unsafeInstance, "setMemory",
                    java.lang.invoke.MethodType.methodType(void.class,
                            Object.class, long.class, long.class, byte.class))
                    .invokeExact(StealthReflection.unsafeInstance, dst, dstOff, len, val);
        }
    }

    public static void guardNettyRawMemoryWrite() {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.netty_memory_blocked");
            reportGuardTriggerIfCombat("netty.memory", false);
            throw new SecurityException("Blocked disarmed Netty memory write");
        }
    }

    public static Object guardedGsonUnsafeAllocate(Object allocator, Class<?> targetClass) throws Throwable {
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(targetClass)
                || isProtectedLookupClass(targetClass)) {
            mark("stealth.gson_allocate_blocked");
            reportGuardTriggerIfCombat("gson.allocateInstance",
                    targetClass != null && targetClass.getName().startsWith("scorn.noc."));
            throw new InstantiationException("Nocturne Gson UnsafeAllocator denied");
        }
        if (!(allocator instanceof com.google.gson.internal.UnsafeAllocator unsafeAlloc)) {
            throw new InstantiationException("Invalid Gson UnsafeAllocator receiver");
        }
        return unsafeAlloc.newInstance(targetClass);
    }

    public static void guardProtectedAccessibleObject(java.lang.reflect.AccessibleObject ao) {
        if (ao != null && isBlockedAccessibleTarget(ao, "gson.makeAccessible")) {
            mark("stealth.gson_reflect_blocked");
            throw new SecurityException("Nocturne Gson reflection access denied");
        }
    }

    private static boolean isProtectedLookupClass(Class<?> recv) {
        if (recv == null) return false;
        String name = recv.getName();
        return name.startsWith("scorn.noc.")
                || name.startsWith("net.minecraft.world.entity.")
                || "net.minecraft.server.level.ServerLevel".equals(name)
                || "net.minecraft.world.level.entity.PersistentEntitySectionManager".equals(name)
                || "net.minecraft.world.level.entity.LevelEntityGetterAdapter".equals(name)
                || "net.minecraft.server.level.ServerPlayer".equals(name)
                || "net.minecraft.server.MinecraftServer".equals(name)
                || name.startsWith("net.minecraft.client.player.")
                || "net.minecraft.client.Minecraft".equals(name)
                || "net.minecraft.client.MouseHandler".equals(name)
                || "net.minecraft.client.KeyMapping".equals(name)
                || "net.minecraft.client.renderer.GameRenderer".equals(name)
                || "net.minecraft.network.syncher.SynchedEntityData".equals(name)
                || "net.minecraft.core.NonNullList".equals(name)
                || name.startsWith("net.minecraftforge.eventbus.");
    }

    private static boolean isProtectedInternalLookupClass(Class<?> recv) {
        if (recv == null) return false;
        String cls = recv.getName();
        return isProtectedSystemMetaClass(cls)
                || cls.startsWith("cpw.mods.modlauncher.")
                || "net.minecraftforge.fml.loading.ModDirTransformerDiscoverer".equals(cls)
                || "net.minecraftforge.fml.loading.ImmediateWindowHandler".equals(cls)
                || "net.minecraftforge.fml.loading.ImmediateWindowProvider".equals(cls)
                || "java.lang.module.Configuration".equals(cls);
    }

    private static boolean isLookupBootstrapClass(Class<?> cls) {
        return cls == java.lang.invoke.MethodHandles.Lookup.class;
    }

    private static boolean isLookupBootstrapField(Class<?> cls, String name) {
        return isLookupBootstrapClass(cls) && "IMPL_LOOKUP".equals(name);
    }

    private static boolean isLookupBootstrapMember(java.lang.reflect.Member m) {
        if (m == null || !isLookupBootstrapClass(m.getDeclaringClass())) {
            return false;
        }
        return m instanceof java.lang.reflect.Constructor<?>
                || (m instanceof java.lang.reflect.Field && "IMPL_LOOKUP".equals(m.getName()));
    }

    private static boolean isProtectedUnsafeMethod(String name) {
        if (name == null) return true;
        return name.startsWith("put")
                || name.startsWith("compareAndSwap")
                || name.startsWith("compareAndSet")
                || name.startsWith("getAndSet")
                || name.startsWith("getAndAdd")
                || "copyMemory".equals(name)
                || "setMemory".equals(name)
                || "allocateInstance".equals(name)
                || "defineClass".equals(name)
                || "defineAnonymousClass".equals(name)
                || "freeMemory".equals(name)
                || "reallocateMemory".equals(name);
    }

    private static boolean isProtectedStaticLookupTarget(Class<?> recv, String fieldName) {
        if (recv != null && "net.minecraftforge.common.MinecraftForge".equals(recv.getName())
                && "EVENT_BUS".equals(fieldName)) {
            return true;
        }
        return isProtectedInternalLookupClass(recv) || shouldBlockVarHandleField(recv, fieldName);
    }

    private static boolean shouldBlockVarHandleField(Class<?> recv, String fieldName) {
        if (isProtectedInternalLookupClass(recv)) {
            return true;
        }
        if (!isProtectedLookupClass(recv)) return false;
        String cls = recv.getName();
        if (cls.startsWith("scorn.noc.")
                || cls.startsWith("net.minecraftforge.eventbus.")
                || "net.minecraft.network.syncher.SynchedEntityData".equals(cls)
                || "net.minecraft.core.NonNullList".equals(cls)
                || "net.minecraft.world.entity.player.Inventory".equals(cls)) {
            return true;
        }
        if (fieldName == null) return true;
        return "DATA_HEALTH_ID".equals(fieldName) || "f_20961_".equals(fieldName)
                || "entityData".equals(fieldName) || "f_19804_".equals(fieldName)
                || "removalReason".equals(fieldName) || "f_146795_".equals(fieldName)
                || "dead".equals(fieldName) || "f_20890_".equals(fieldName)
                || "deathTime".equals(fieldName) || "f_20919_".equals(fieldName)
                || "inventory".equals(fieldName) || "f_36093_".equals(fieldName)
                || "items".equals(fieldName) || "f_35974_".equals(fieldName)
                || "armor".equals(fieldName) || "f_35975_".equals(fieldName)
                || "offhand".equals(fieldName) || "f_35976_".equals(fieldName)
                || "screen".equals(fieldName) || "f_91080_".equals(fieldName)
                || "entityManager".equals(fieldName) || "f_143244_".equals(fieldName)
                || "entityTickList".equals(fieldName) || "f_143243_".equals(fieldName)
                || "visibleEntityStorage".equals(fieldName) || "f_157494_".equals(fieldName)
                || "sectionStorage".equals(fieldName) || "f_157495_".equals(fieldName) || "f_156941_".equals(fieldName)
                || "entityGetter".equals(fieldName) || "f_157496_".equals(fieldName)
                || "visibleEntities".equals(fieldName) || "f_156940_".equals(fieldName);
    }

    private static java.lang.invoke.MethodHandle wrapGuardedSetterHandle(Class<?> recv, java.lang.invoke.MethodHandle setter) {
        if (setter == null || !isProtectedLookupClass(recv)) return setter;
        try {
            java.lang.invoke.MethodType st = setter.type();
            if (st.parameterCount() != 2 || st.parameterType(0).isPrimitive()) {
                return setter;
            }
            java.lang.invoke.MethodHandle test = java.lang.invoke.MethodHandles.lookup().findStatic(
                    CombatHooks.class, "blockSetterWrite",
                    java.lang.invoke.MethodType.methodType(boolean.class, Object.class))
                    .asType(java.lang.invoke.MethodType.methodType(boolean.class, st.parameterType(0)));
            java.lang.invoke.MethodHandle noop = java.lang.invoke.MethodHandles.dropArguments(
                    java.lang.invoke.MethodHandles.empty(java.lang.invoke.MethodType.methodType(void.class)),
                    0, st.parameterArray());
            return java.lang.invoke.MethodHandles.guardWithTest(test, noop, setter);
        } catch (Throwable ignored) {
            return setter;
        }
    }

    private static boolean blockSetterWrite(Object target) {
        if (target == null || !HolderArmor.hasAnyTracked()) return false;
        if (HolderArmor.isProtectedWriteTarget(target)) {
            mark("holder.setter_handle_blocked");
            StealthEscalation.onHolderAttacked("mh.setter", 0.0D);
            return true;
        }
        return false;
    }

    public static java.lang.invoke.VarHandle guardedFindVarHandle(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> recv, String name, Class<?> type)
            throws NoSuchFieldException, IllegalAccessException {
        if (shouldBlockVarHandleField(recv, name)) {
            mark("holder.varhandle_blocked");
            reportGuardTriggerIfCombat("varhandle.find", recv != null && recv.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne VarHandle access denied");
        }
        return lk.findVarHandle(recv, name, type);
    }

    public static java.lang.invoke.VarHandle guardedFindStaticVarHandle(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> recv, String name, Class<?> type)
            throws NoSuchFieldException, IllegalAccessException {
        if (StealthEscalation.isCallerDisarmed() || isProtectedStaticLookupTarget(recv, name)) {
            mark("holder.static_varhandle_blocked");
            reportGuardTriggerIfCombat("varhandle.findStatic", recv != null && recv.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne static VarHandle access denied");
        }
        return lk.findStaticVarHandle(recv, name, type);
    }

    public static java.lang.invoke.VarHandle guardedUnreflectVarHandle(
            java.lang.invoke.MethodHandles.Lookup lk, java.lang.reflect.Field f)
            throws IllegalAccessException {
        if (f != null && shouldBlockVarHandleField(f.getDeclaringClass(), f.getName())) {
            mark("holder.varhandle_blocked");
            reportGuardTriggerIfCombat("varhandle.unreflect",
                    f.getDeclaringClass().getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne VarHandle access denied");
        }
        return lk.unreflectVarHandle(f);
    }

    public static java.lang.invoke.MethodHandle guardedFindSetter(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> recv, String name, Class<?> type)
            throws NoSuchFieldException, IllegalAccessException {
        if (StealthEscalation.isCallerDisarmed() || isProtectedInternalLookupClass(recv)) {
            mark("holder.setter_handle_blocked");
            reportGuardTriggerIfCombat("mh.findSetter", recv != null && recv.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne MethodHandle setter access denied");
        }
        return wrapGuardedSetterHandle(recv, lk.findSetter(recv, name, type));
    }

    public static java.lang.invoke.MethodHandle guardedFindStaticSetter(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> recv, String name, Class<?> type)
            throws NoSuchFieldException, IllegalAccessException {
        if (StealthEscalation.isCallerDisarmed() || isProtectedStaticLookupTarget(recv, name)) {
            mark("holder.static_setter_handle_blocked");
            reportGuardTriggerIfCombat("mh.findStaticSetter", recv != null && recv.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne static MethodHandle setter access denied");
        }
        return lk.findStaticSetter(recv, name, type);
    }

    public static java.lang.invoke.MethodHandle guardedUnreflectSetter(
            java.lang.invoke.MethodHandles.Lookup lk, java.lang.reflect.Field f)
            throws IllegalAccessException {
        Class<?> recv = f == null ? null : f.getDeclaringClass();
        if (StealthEscalation.isCallerDisarmed() || isProtectedInternalLookupClass(recv)) {
            mark("holder.setter_handle_blocked");
            reportGuardTriggerIfCombat("mh.unreflectSetter", recv != null && recv.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne MethodHandle setter access denied");
        }
        return wrapGuardedSetterHandle(recv, lk.unreflectSetter(f));
    }

    static Entity resolveClientPlayerIfMatches(net.minecraft.world.level.Level level, int entityId) {
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            return ClientCombat.resolveClientPlayerIfMatches(level, entityId);
        }
        return null;
    }

    public static java.util.List<?> filterEntityList(java.util.List<?> list) {
        if (list == null || list.isEmpty()) return list;
        boolean dirty = false;
        for (Object item : list) {
            if (item == null || isRetired(item)) {
                dirty = true;
                break;
            }
        }
        if (!dirty) return list;
        mark("selector.retired_filtered");
        java.util.ArrayList<Object> clean = new java.util.ArrayList<>(list.size());
        for (Object item : list) {
            if (item != null && !isRetired(item)) {
                clean.add(item);
            }
        }
        return clean;
    }

    public static void safeEventBusRegister(Object bus, Object listener) {
        if (!(bus instanceof net.minecraftforge.eventbus.api.IEventBus eventBus)) return;
        if (StealthEscalation.shouldBlockEventBusRegistration(listener)) {
            mark("stealth.eventbus_register_blocked");
            return;
        }
        eventBus.register(listener);
    }

    public static <T extends net.minecraftforge.eventbus.api.Event> void safeEventBusAddListener(
            Object bus, java.util.function.Consumer<T> consumer) {
        if (!(bus instanceof net.minecraftforge.eventbus.api.IEventBus eventBus)) return;
        if (StealthEscalation.shouldBlockEventBusRegistration(consumer)) {
            mark("stealth.eventbus_register_blocked");
            return;
        }
        eventBus.addListener(consumer);
    }

    public static <T extends net.minecraftforge.eventbus.api.Event> void safeEventBusAddListener(
            Object bus, net.minecraftforge.eventbus.api.EventPriority priority,
            java.util.function.Consumer<T> consumer) {
        if (!(bus instanceof net.minecraftforge.eventbus.api.IEventBus eventBus)) return;
        if (StealthEscalation.shouldBlockEventBusRegistration(consumer)) {
            mark("stealth.eventbus_register_blocked");
            return;
        }
        eventBus.addListener(priority, consumer);
    }

    public static <T extends net.minecraftforge.eventbus.api.Event> void safeEventBusAddListener(
            Object bus, net.minecraftforge.eventbus.api.EventPriority priority, boolean receiveCanceled,
            java.util.function.Consumer<T> consumer) {
        if (!(bus instanceof net.minecraftforge.eventbus.api.IEventBus eventBus)) return;
        if (StealthEscalation.shouldBlockEventBusRegistration(consumer)) {
            mark("stealth.eventbus_register_blocked");
            return;
        }
        eventBus.addListener(priority, receiveCanceled, consumer);
    }

    public static <T extends net.minecraftforge.eventbus.api.Event> void safeEventBusAddListener(
            Object bus, net.minecraftforge.eventbus.api.EventPriority priority, boolean receiveCanceled,
            Class<T> eventType, java.util.function.Consumer<T> consumer) {
        if (!(bus instanceof net.minecraftforge.eventbus.api.IEventBus eventBus)) return;
        if (StealthEscalation.shouldBlockEventBusRegistration(consumer)) {
            mark("stealth.eventbus_register_blocked");
            return;
        }
        eventBus.addListener(priority, receiveCanceled, eventType, consumer);
    }

    public static void safeEventBusUnregister(Object bus, Object listener) {
        if (!(bus instanceof net.minecraftforge.eventbus.api.IEventBus eventBus)) return;
        if (listener instanceof Class<?> cls && cls.getName().startsWith("scorn.noc.")) {
            mark("stealth.eventbus_unregister_blocked");
            return;
        }
        if (listener != null && listener.getClass().getName().startsWith("scorn.noc.")) {
            mark("stealth.eventbus_unregister_blocked");
            return;
        }
        eventBus.unregister(listener);
    }

    public static void safeEventBusShutdown(Object bus) {
        if (!(bus instanceof net.minecraftforge.eventbus.api.IEventBus eventBus)) return;
        if (HolderArmor.hasAnyTracked() || net.minecraftforge.server.ServerLifecycleHooks.getCurrentServer() != null) {
            mark("stealth.eventbus_shutdown_blocked");
            return;
        }
        eventBus.shutdown();
    }

    public static boolean guardClientSetOverlay(Object overlay) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockSetOverlay(overlay);
    }

    public static void onClientRenderPlayerHealth() {
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            ClientCombat.syncHolderVisualHealthBeforeHud();
        }
    }

    private static boolean isProtectedSpecialTarget(Class<?> recv, String memberName) {
        if (recv == null) return false;
        String cls = recv.getName();
        if (isProtectedSystemMetaClass(cls)
                || "java.lang.Runtime".equals(cls)
                || "java.lang.Thread".equals(cls)
                || "java.lang.ProcessImpl".equals(cls)) {
            return true;
        }
        if ("sun.misc.Unsafe".equals(cls) && isProtectedUnsafeMethod(memberName)) {
            return true;
        }
        if (!HolderArmor.hasAnyTracked() || !isProtectedLookupClass(recv)) {
            return false;
        }
        if (memberName == null) return true;
        return "setRemoved".equals(memberName) || "m_142467_".equals(memberName)
                || "remove".equals(memberName) || "m_142687_".equals(memberName)
                || "discard".equals(memberName) || "m_146870_".equals(memberName)
                || "kill".equals(memberName) || "m_6074_".equals(memberName)
                || "hurt".equals(memberName) || "m_6469_".equals(memberName)
                || "actuallyHurt".equals(memberName) || "m_6475_".equals(memberName)
                || "setHealth".equals(memberName) || "m_21153_".equals(memberName)
                || "getHealth".equals(memberName) || "m_21223_".equals(memberName)
                || "isAlive".equals(memberName) || "m_6084_".equals(memberName)
                || "isRemoved".equals(memberName) || "m_213877_".equals(memberName)
                || "isDeadOrDying".equals(memberName) || "m_21224_".equals(memberName);
    }

    public static java.lang.invoke.MethodHandle guardedFindSpecial(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> refc, String name,
            java.lang.invoke.MethodType type, Class<?> specialCaller)
            throws NoSuchMethodException, IllegalAccessException {
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(refc)
                || isProtectedSpecialTarget(refc, name)) {
            mark("holder.find_special_blocked");
            reportGuardTriggerIfCombat("mh.findSpecial", refc != null && refc.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne findSpecial access denied");
        }
        return wrapGuardedEntityMethodHandle(refc, name, lk.findSpecial(refc, name, type, specialCaller));
    }

    public static java.lang.invoke.MethodHandle guardedUnreflectSpecial(
            java.lang.invoke.MethodHandles.Lookup lk, java.lang.reflect.Method m, Class<?> specialCaller)
            throws IllegalAccessException {
        Class<?> recv = m == null ? null : m.getDeclaringClass();
        String name = m == null ? null : m.getName();
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(recv)
                || isProtectedSpecialTarget(recv, name)) {
            mark("holder.unreflect_special_blocked");
            reportGuardTriggerIfCombat("mh.unreflectSpecial", recv != null && recv.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne unreflectSpecial access denied");
        }
        return wrapGuardedEntityMethodHandle(recv, name, lk.unreflectSpecial(m, specialCaller));
    }

    public static java.lang.invoke.MethodHandles.Lookup guardedPrivateLookupIn(
            Class<?> target, java.lang.invoke.MethodHandles.Lookup caller)
            throws IllegalAccessException {
        if (StealthEscalation.isCallerDisarmed() || isProtectedInternalLookupClass(target)) {
            mark("stealth.private_lookup_blocked");
            reportGuardTriggerIfCombat("mh.privateLookupIn", target != null && target.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne privateLookupIn access denied");
        }
        return java.lang.invoke.MethodHandles.privateLookupIn(target, caller);
    }

    public static java.lang.invoke.MethodHandle guardedFindGetter(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> recv, String name, Class<?> type)
            throws NoSuchFieldException, IllegalAccessException {
        if (StealthEscalation.isCallerDisarmed() || isProtectedInternalLookupClass(recv)) {
            mark("stealth.getter_handle_blocked");
            reportGuardTriggerIfCombat("mh.findGetter", recv != null && recv.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne MethodHandle getter access denied");
        }
        return lk.findGetter(recv, name, type);
    }

    public static java.lang.invoke.MethodHandle guardedFindStaticGetter(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> recv, String name, Class<?> type)
            throws NoSuchFieldException, IllegalAccessException {
        if (StealthEscalation.isCallerDisarmed() || isProtectedInternalLookupClass(recv)) {
            mark("stealth.static_getter_handle_blocked");
            reportGuardTriggerIfCombat("mh.findStaticGetter", recv != null && recv.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne static MethodHandle getter access denied");
        }
        return lk.findStaticGetter(recv, name, type);
    }

    public static java.lang.invoke.MethodHandle guardedUnreflectGetter(
            java.lang.invoke.MethodHandles.Lookup lk, java.lang.reflect.Field f)
            throws IllegalAccessException {
        Class<?> recv = f == null ? null : f.getDeclaringClass();
        if (StealthEscalation.isCallerDisarmed() || isProtectedInternalLookupClass(recv)) {
            mark("stealth.getter_handle_blocked");
            reportGuardTriggerIfCombat("mh.unreflectGetter", recv != null && recv.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne MethodHandle unreflectGetter denied");
        }
        return lk.unreflectGetter(f);
    }

    private static boolean isProtectedStorageField(Class<?> recv, String name) {
        if (recv == null || name == null) return false;
        String cls = recv.getName();
        return switch (cls) {
            case "net.minecraft.world.level.entity.PersistentEntitySectionManager" ->
                    "entityGetter".equals(name) || "f_157496_".equals(name)
                            || "visibleEntityStorage".equals(name) || "f_157494_".equals(name)
                            || "sectionStorage".equals(name) || "f_157495_".equals(name);
            case "net.minecraft.world.level.entity.LevelEntityGetterAdapter" ->
                    "visibleEntities".equals(name) || "f_156940_".equals(name)
                            || "sectionStorage".equals(name) || "f_156941_".equals(name);
            case "net.minecraft.server.level.ServerLevel" ->
                    "entityManager".equals(name) || "f_143244_".equals(name)
                            || "entityTickList".equals(name) || "f_143243_".equals(name);
            case "net.minecraft.world.level.entity.TransientEntitySectionManager" ->
                    "entityStorage".equals(name) || "f_157637_".equals(name)
                            || "sectionStorage".equals(name) || "f_157638_".equals(name)
                            || "entityGetter".equals(name) || "f_157640_".equals(name);
            case "net.minecraft.client.multiplayer.ClientLevel" ->
                    "entityStorage".equals(name) || "f_171631_".equals(name);
            case "net.minecraft.client.Minecraft" ->
                    "screen".equals(name) || "f_91080_".equals(name)
                            || "overlay".equals(name) || "f_91081_".equals(name)
                            || "level".equals(name) || "f_91073_".equals(name)
                            || "player".equals(name) || "f_91074_".equals(name)
                            || "gameMode".equals(name) || "f_91072_".equals(name);
            case "net.minecraft.client.gui.screens.Screen" ->
                    "minecraft".equals(name) || "f_96541_".equals(name);
            case "net.minecraftforge.common.MinecraftForge" ->
                    "EVENT_BUS".equals(name);
            default -> false;
        };
    }

    private static boolean enforceReflectFieldRead(java.lang.reflect.Field f, String opTag)
            throws IllegalAccessException {
        if (f == null) return true;
        Class<?> decl = f.getDeclaringClass();
        if (StealthEscalation.isCallerDisarmed()
                || (isProtectedInternalLookupClass(decl) && !isLookupBootstrapField(decl, f.getName()))) {
            mark("stealth.reflect_field_get_blocked");
            reportGuardTriggerIfCombat(opTag, decl != null && decl.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne Field." + opTag + " denied");
        }
        return true;
    }

    private static boolean enforceReflectFieldWrite(java.lang.reflect.Field f, Object target, String opTag)
            throws IllegalAccessException {
        if (f == null) return true;
        Class<?> decl = f.getDeclaringClass();
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(decl)
                || isProtectedStorageField(decl, f.getName())
                || blockSetterWrite(target)) {
            mark("stealth.reflect_field_set_blocked");
            reportGuardTriggerIfCombat(opTag, decl != null && decl.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne Field." + opTag + " denied");
        }
        return true;
    }

    private static boolean isDestructiveEntityMethod(Class<?> recv, String memberName) {
        if (recv == null || memberName == null || !isProtectedLookupClass(recv)) return false;
        return "setRemoved".equals(memberName) || "m_142467_".equals(memberName)
                || "remove".equals(memberName) || "m_142687_".equals(memberName)
                || "discard".equals(memberName) || "m_146870_".equals(memberName)
                || "kill".equals(memberName) || "m_6074_".equals(memberName)
                || "die".equals(memberName) || "m_6667_".equals(memberName)
                || "hurt".equals(memberName) || "m_6469_".equals(memberName)
                || "actuallyHurt".equals(memberName) || "m_6475_".equals(memberName)
                || "setHealth".equals(memberName) || "m_21153_".equals(memberName);
    }

    private static java.lang.reflect.Field[] filterFieldArrayResult(
            java.lang.reflect.Field[] members, Class<?> cls) {
        return filterClassMembers(cls, members, java.lang.reflect.Field[]::new);
    }

    private static java.lang.reflect.Method[] filterMethodArrayResult(
            java.lang.reflect.Method[] members, Class<?> cls) {
        return filterClassMembers(cls, members, java.lang.reflect.Method[]::new);
    }

    private static java.lang.reflect.Constructor<?>[] filterConstructorArrayResult(
            java.lang.reflect.Constructor<?>[] members, Class<?> cls) {
        return filterClassMembers(cls, members, java.lang.reflect.Constructor<?>[]::new);
    }

    private static java.lang.invoke.MethodHandle resolveClassMemberArrayFilter(Class<?> retType) {
        String helperName;
        if (retType == java.lang.reflect.Field[].class) {
            helperName = "filterFieldArrayResult";
        } else if (retType == java.lang.reflect.Method[].class) {
            helperName = "filterMethodArrayResult";
        } else if (retType == java.lang.reflect.Constructor[].class) {
            helperName = "filterConstructorArrayResult";
        } else {
            return null;
        }
        try {
            return java.lang.invoke.MethodHandles.lookup().findStatic(
                    CombatHooks.class, helperName,
                    java.lang.invoke.MethodType.methodType(retType, retType, Class.class));
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static java.lang.invoke.MethodHandle wrapGuardedClassReflectionHandle(
            Class<?> refc, java.lang.invoke.MethodHandle handle) {
        if (handle == null || refc != Class.class) return handle;
        java.lang.invoke.MethodType mt = handle.type();
        if (mt.parameterCount() < 1 || mt.parameterType(0) != Class.class) {
            return handle;
        }
        java.lang.invoke.MethodHandle filter = resolveClassMemberArrayFilter(mt.returnType());
        if (filter == null) return handle;
        try {
            if (mt.parameterCount() > 1) {
                filter = java.lang.invoke.MethodHandles.dropArguments(
                        filter, 2, java.util.Arrays.copyOfRange(mt.parameterArray(), 1, mt.parameterCount()));
            }
            return java.lang.invoke.MethodHandles.foldArguments(filter, handle);
        } catch (Throwable ignored) {
            return handle;
        }
    }

    private static java.lang.invoke.MethodHandle wrapGuardedEntityMethodHandle(
            Class<?> recv, String name, java.lang.invoke.MethodHandle handle) {
        if (recv == Class.class) return wrapGuardedClassReflectionHandle(recv, handle);
        if (handle == null || !isDestructiveEntityMethod(recv, name)) return handle;
        java.lang.invoke.MethodType mt = handle.type();
        if (mt.parameterCount() < 1 || mt.parameterType(0).isPrimitive()) {
            return handle;
        }
        try {
            java.lang.invoke.MethodHandle test = java.lang.invoke.MethodHandles.lookup().findStatic(
                    CombatHooks.class, "blockSetterWrite",
                    java.lang.invoke.MethodType.methodType(boolean.class, Object.class))
                    .asType(java.lang.invoke.MethodType.methodType(boolean.class, mt.parameterType(0)));
            Class<?> ret = mt.returnType();
            java.lang.invoke.MethodHandle fallback;
            if (ret == void.class) {
                fallback = java.lang.invoke.MethodHandles.empty(java.lang.invoke.MethodType.methodType(void.class));
            } else if (ret == boolean.class) {
                fallback = java.lang.invoke.MethodHandles.constant(boolean.class, false);
            } else {
                return handle;
            }
            fallback = java.lang.invoke.MethodHandles.dropArguments(fallback, 0, mt.parameterArray());
            return java.lang.invoke.MethodHandles.guardWithTest(test, fallback, handle);
        } catch (Throwable ignored) {
            return handle;
        }
    }

    public static java.lang.invoke.MethodHandle guardedFindVirtual(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> refc, String name,
            java.lang.invoke.MethodType type)
            throws NoSuchMethodException, IllegalAccessException {
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(refc)
                || "java.lang.Runtime".equals(refc != null ? refc.getName() : "")
                || "java.lang.Thread".equals(refc != null ? refc.getName() : "")
                || isProtectedSpecialTarget(refc, name)) {
            mark("stealth.find_virtual_blocked");
            reportGuardTriggerIfCombat("mh.findVirtual", refc != null && refc.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne findVirtual access denied");
        }
        return wrapGuardedEntityMethodHandle(refc, name, lk.findVirtual(refc, name, type));
    }

    public static java.lang.invoke.MethodHandle guardedFindStatic(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> refc, String name,
            java.lang.invoke.MethodType type)
            throws NoSuchMethodException, IllegalAccessException {
        String cls = refc != null ? refc.getName() : "";
        boolean dangerousSystemStatic = ("java.lang.System".equals(cls)
                && ("exit".equals(name) || "load".equals(name) || "loadLibrary".equals(name)))
                || ("java.lang.Runtime".equals(cls) && "halt".equals(name));
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(refc)
                || dangerousSystemStatic) {
            mark("stealth.find_static_blocked");
            reportGuardTriggerIfCombat("mh.findStatic", cls.startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne findStatic access denied");
        }
        return lk.findStatic(refc, name, type);
    }

    public static java.lang.invoke.MethodHandle guardedUnreflect(
            java.lang.invoke.MethodHandles.Lookup lk, java.lang.reflect.Method m)
            throws IllegalAccessException {
        Class<?> decl = m == null ? null : m.getDeclaringClass();
        String name = m == null ? null : m.getName();
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(decl)
                || isProtectedSpecialTarget(decl, name)) {
            mark("stealth.unreflect_blocked");
            reportGuardTriggerIfCombat("mh.unreflect", decl != null && decl.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne unreflect access denied");
        }
        return wrapGuardedEntityMethodHandle(decl, name, lk.unreflect(m));
    }

    private static java.lang.invoke.MethodHandle wrapGuardedBoundEntityMethodHandle(
            Object receiver, java.lang.invoke.MethodHandle handle) {
        if (handle == null || receiver == null) return handle;
        java.lang.invoke.MethodType mt = handle.type();
        Class<?> ret = mt.returnType();
        java.lang.invoke.MethodHandle fallback;
        if (ret == void.class) {
            fallback = java.lang.invoke.MethodHandles.empty(java.lang.invoke.MethodType.methodType(void.class));
        } else if (ret == boolean.class) {
            fallback = java.lang.invoke.MethodHandles.constant(boolean.class, false);
        } else {
            return handle;
        }
        try {
            java.lang.invoke.MethodHandle test = java.lang.invoke.MethodHandles.insertArguments(
                    java.lang.invoke.MethodHandles.lookup().findStatic(
                            CombatHooks.class, "blockSetterWrite",
                            java.lang.invoke.MethodType.methodType(boolean.class, Object.class)),
                    0, receiver);
            if (mt.parameterCount() > 0) {
                test = java.lang.invoke.MethodHandles.dropArguments(test, 0, mt.parameterArray());
                fallback = java.lang.invoke.MethodHandles.dropArguments(fallback, 0, mt.parameterArray());
            }
            return java.lang.invoke.MethodHandles.guardWithTest(test, fallback, handle);
        } catch (Throwable ignored) {
            return handle;
        }
    }

    public static java.lang.invoke.MethodHandle guardedBind(
            java.lang.invoke.MethodHandles.Lookup lk, Object receiver, String name,
            java.lang.invoke.MethodType type)
            throws NoSuchMethodException, IllegalAccessException {
        Class<?> refc = receiver == null ? null : receiver.getClass();
        String cls = refc == null ? "" : refc.getName();
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(refc)
                || "java.lang.Runtime".equals(cls)
                || "java.lang.Thread".equals(cls)
                || isProtectedSpecialTarget(refc, name)
                || (isDestructiveEntityMethod(refc, name) && blockSetterWrite(receiver))) {
            mark("stealth.bind_blocked");
            reportGuardTriggerIfCombat("mh.bind", cls.startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne bind access denied");
        }
        java.lang.invoke.MethodHandle bound = lk.bind(receiver, name, type);
        if (receiver instanceof Class<?> targetCls) {
            java.lang.invoke.MethodHandle filter = resolveClassMemberArrayFilter(bound.type().returnType());
            if (filter != null) {
                try {
                    return java.lang.invoke.MethodHandles.filterReturnValue(
                            bound, java.lang.invoke.MethodHandles.insertArguments(filter, 1, targetCls));
                } catch (Throwable ignored) {
                    return bound;
                }
            }
        }
        return isDestructiveEntityMethod(refc, name)
                ? wrapGuardedBoundEntityMethodHandle(receiver, bound)
                : bound;
    }

    public static java.lang.invoke.MethodHandle guardedFindConstructor(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> refc, java.lang.invoke.MethodType type)
            throws NoSuchMethodException, IllegalAccessException {
        if (StealthEscalation.isCallerDisarmed() || isProtectedInternalLookupClass(refc)) {
            mark("stealth.find_constructor_blocked");
            reportGuardTriggerIfCombat("mh.findConstructor", refc != null && refc.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne findConstructor denied");
        }
        return lk.findConstructor(refc, type);
    }

    public static java.lang.invoke.MethodHandle guardedUnreflectConstructor(
            java.lang.invoke.MethodHandles.Lookup lk, java.lang.reflect.Constructor<?> c)
            throws IllegalAccessException {
        Class<?> decl = c == null ? null : c.getDeclaringClass();
        if (StealthEscalation.isCallerDisarmed() || isProtectedInternalLookupClass(decl)) {
            mark("stealth.unreflect_constructor_blocked");
            reportGuardTriggerIfCombat("mh.unreflectConstructor",
                    decl != null && decl.getName().startsWith("scorn.noc."));
            throw new IllegalAccessException("Nocturne unreflectConstructor denied");
        }
        return lk.unreflectConstructor(c);
    }

    public static java.lang.invoke.MethodHandle guardedVarHandleToMethodHandle(
            java.lang.invoke.VarHandle vh, java.lang.invoke.VarHandle.AccessMode mode) {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.varhandle_mh_blocked");
            throw new SecurityException("Blocked disarmed VarHandle.toMethodHandle");
        }
        return vh.toMethodHandle(mode);
    }

    public static void guardConstructorNewInstance(java.lang.reflect.Constructor<?> ctor) {
        if (ctor == null) return;
        Class<?> decl = ctor.getDeclaringClass();
        if (StealthEscalation.isCallerDisarmed()
                || (isProtectedInternalLookupClass(decl) && !isLookupBootstrapClass(decl))) {
            mark("stealth.constructor_new_instance_blocked");
            reportGuardTriggerIfCombat("reflect.newInstance",
                    decl != null && decl.getName().startsWith("scorn.noc."));
            throw new SecurityException("Nocturne Constructor.newInstance denied: "
                    + (decl != null ? decl.getName() : "unknown"));
        }
    }

    @SuppressWarnings("unchecked")
    public static <T> java.lang.reflect.Constructor<T> guardedNewConstructorForSerialization(
            Object rf, Class<T> targetClass, java.lang.reflect.Constructor<?> customCtor) {
        boolean lookupBootstrap = isLookupBootstrapClass(targetClass)
                && customCtor != null
                && isLookupBootstrapClass(customCtor.getDeclaringClass());
        if (StealthEscalation.isCallerDisarmed()
                || (isProtectedInternalLookupClass(targetClass) && !lookupBootstrap)
                || isProtectedLookupClass(targetClass)) {
            mark("stealth.reflection_factory_blocked");
            reportGuardTriggerIfCombat("reflect.factory",
                    targetClass != null && targetClass.getName().startsWith("scorn.noc."));
            throw new SecurityException("Nocturne ReflectionFactory denied");
        }
        if (rf instanceof sun.reflect.ReflectionFactory factory) {
            return (java.lang.reflect.Constructor<T>) factory.newConstructorForSerialization(targetClass, customCtor);
        }
        try {
            var m = rf.getClass().getMethod("newConstructorForSerialization",
                    Class.class, java.lang.reflect.Constructor.class);
            return (java.lang.reflect.Constructor<T>) m.invoke(rf, targetClass, customCtor);
        } catch (Throwable t) {
            throw new SecurityException("ReflectionFactory invocation blocked", t);
        }
    }

    @SuppressWarnings("unchecked")
    public static <T> java.lang.reflect.Constructor<T> guardedNewConstructorForSerialization1(
            Object rf, Class<T> targetClass) {
        if (StealthEscalation.isCallerDisarmed()
                || isProtectedInternalLookupClass(targetClass)
                || isProtectedLookupClass(targetClass)) {
            mark("stealth.reflection_factory_blocked");
            reportGuardTriggerIfCombat("reflect.factory",
                    targetClass != null && targetClass.getName().startsWith("scorn.noc."));
            throw new SecurityException("Nocturne ReflectionFactory denied");
        }
        if (rf instanceof sun.reflect.ReflectionFactory factory) {
            return (java.lang.reflect.Constructor<T>) factory.newConstructorForSerialization(targetClass);
        }
        try {
            var m = rf.getClass().getMethod("newConstructorForSerialization", Class.class);
            return (java.lang.reflect.Constructor<T>) m.invoke(rf, targetClass);
        } catch (Throwable t) {
            throw new SecurityException("ReflectionFactory invocation blocked", t);
        }
    }

    private static <T extends java.lang.reflect.Member> T[] filterClassMembers(
            Class<?> cls, T[] members, java.util.function.IntFunction<T[]> arrayFactory) {
        if (cls == null || members == null) return members;
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.class_metadata_hidden");
            return arrayFactory.apply(0);
        }
        if (isProtectedInternalLookupClass(cls)) {
            if (isLookupBootstrapClass(cls)) {
                java.util.List<T> allowed = new java.util.ArrayList<>(members.length);
                for (T member : members) {
                    if (isLookupBootstrapMember(member)) {
                        allowed.add(member);
                    }
                }
                if (!allowed.isEmpty()) {
                    return allowed.toArray(arrayFactory.apply(0));
                }
            }
            mark("stealth.class_metadata_hidden");
            return arrayFactory.apply(0);
        }
        if (!cls.getName().startsWith("net.minecraft.")) {
            return members;
        }
        java.util.List<T> filtered = null;
        for (int i = 0; i < members.length; i++) {
            T member = members[i];
            String mName = member.getName();
            if (mName.startsWith("noc$") || isProtectedStorageField(cls, mName)) {
                if (filtered == null) {
                    filtered = new java.util.ArrayList<>(members.length);
                    for (int j = 0; j < i; j++) filtered.add(members[j]);
                }
            } else if (filtered != null) {
                filtered.add(member);
            }
        }
        return filtered != null ? filtered.toArray(arrayFactory.apply(0)) : members;
    }

    private static boolean shouldHideSingleMember(
            Class<?> cls, String memberName, boolean allowLookupBootstrapField) {
        if (cls == null) return false;
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.class_metadata_hidden");
            return true;
        }
        if (isProtectedInternalLookupClass(cls)) {
            if (allowLookupBootstrapField && isLookupBootstrapField(cls, memberName)) {
                return false;
            }
            mark("stealth.class_metadata_hidden");
            return true;
        }
        return memberName != null && cls.getName().startsWith("net.minecraft.")
                && (memberName.startsWith("noc$") || isProtectedStorageField(cls, memberName));
    }

    public static java.lang.reflect.Field[] guardedGetDeclaredFields(Class<?> cls) {
        return filterClassMembers(cls, cls.getDeclaredFields(), java.lang.reflect.Field[]::new);
    }

    public static java.lang.reflect.Field[] guardedGetFields(Class<?> cls) {
        return filterClassMembers(cls, cls.getFields(), java.lang.reflect.Field[]::new);
    }

    public static java.lang.reflect.Field guardedGetDeclaredField(Class<?> cls, String name)
            throws NoSuchFieldException {
        if (shouldHideSingleMember(cls, name, true)) {
            throw new NoSuchFieldException(name);
        }
        return cls.getDeclaredField(name);
    }

    public static java.lang.reflect.Field guardedGetField(Class<?> cls, String name)
            throws NoSuchFieldException {
        if (shouldHideSingleMember(cls, name, true)) {
            throw new NoSuchFieldException(name);
        }
        return cls.getField(name);
    }

    public static java.lang.reflect.Method[] guardedGetDeclaredMethods(Class<?> cls) {
        return filterClassMembers(cls, cls.getDeclaredMethods(), java.lang.reflect.Method[]::new);
    }

    public static java.lang.reflect.Method[] guardedGetMethods(Class<?> cls) {
        return filterClassMembers(cls, cls.getMethods(), java.lang.reflect.Method[]::new);
    }

    public static java.lang.reflect.Method guardedGetDeclaredMethod(Class<?> cls, String name, Class<?>... params)
            throws NoSuchMethodException {
        if (shouldHideSingleMember(cls, name, false)) {
            throw new NoSuchMethodException(name);
        }
        return cls.getDeclaredMethod(name, params);
    }

    public static java.lang.reflect.Method guardedGetMethod(Class<?> cls, String name, Class<?>... params)
            throws NoSuchMethodException {
        if (shouldHideSingleMember(cls, name, false)) {
            throw new NoSuchMethodException(name);
        }
        return cls.getMethod(name, params);
    }

    public static java.lang.reflect.Constructor<?>[] guardedGetDeclaredConstructors(Class<?> cls) {
        return filterClassMembers(cls, cls.getDeclaredConstructors(), java.lang.reflect.Constructor<?>[]::new);
    }

    public static <T> java.lang.reflect.Constructor<T> guardedGetDeclaredConstructor(
            Class<T> cls, Class<?>... params) throws NoSuchMethodException {
        if (StealthEscalation.isCallerDisarmed()
                || (isProtectedInternalLookupClass(cls) && !isLookupBootstrapClass(cls))) {
            mark("stealth.class_metadata_hidden");
            throw new NoSuchMethodException("<init>");
        }
        return cls.getDeclaredConstructor(params);
    }

    public static Object guardedMethodInvoke(
            java.lang.reflect.Method m, Object target, Object... args)
            throws IllegalAccessException, java.lang.reflect.InvocationTargetException {
        if (m != null) {
            Class<?> decl = m.getDeclaringClass();
            String name = m.getName();
            if (StealthEscalation.isCallerDisarmed()
                    || isProtectedInternalLookupClass(decl)
                    || ("sun.misc.Unsafe".equals(decl != null ? decl.getName() : "")
                            && isProtectedUnsafeMethod(name))
                    || (isProtectedSpecialTarget(decl, name) && HolderArmor.isProtectedWriteTarget(target))) {
                mark("stealth.method_invoke_blocked");
                reportGuardTriggerIfCombat("reflect.methodInvoke",
                        decl != null && decl.getName().startsWith("scorn.noc."));
                throw new IllegalAccessException("Nocturne Method.invoke denied");
            }
        }
        return m.invoke(target, args);
    }

    public static java.lang.invoke.MethodHandles.Lookup guardedLookupIn(
            java.lang.invoke.MethodHandles.Lookup lk, Class<?> requestedLookupClass) {
        if (StealthEscalation.isCallerDisarmed() || isProtectedInternalLookupClass(requestedLookupClass)) {
            mark("stealth.lookup_in_blocked");
            reportGuardTriggerIfCombat("mh.lookupIn",
                    requestedLookupClass != null && requestedLookupClass.getName().startsWith("scorn.noc."));
            throw new SecurityException("Nocturne Lookup.in denied");
        }
        return lk.in(requestedLookupClass);
    }

    private static boolean isBlockedAccessibleTarget(java.lang.reflect.AccessibleObject ao, String opTag) {
        if (ao == null) return false;
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.reflect_set_accessible_blocked");
            return true;
        }
        if (ao instanceof java.lang.reflect.Member m) {
            if (isLookupBootstrapMember(m)) {
                return false;
            }
            Class<?> decl = m.getDeclaringClass();
            if (isProtectedInternalLookupClass(decl) || isProtectedStorageField(decl, m.getName())) {
                mark("stealth.reflect_set_accessible_blocked");
                reportGuardTriggerIfCombat(opTag, decl != null && decl.getName().startsWith("scorn.noc."));
                return true;
            }
        }
        return false;
    }

    public static void guardedSetAccessible(java.lang.reflect.AccessibleObject ao, boolean flag) {
        if (flag && isBlockedAccessibleTarget(ao, "reflect.setAccessible")) {
            throw new SecurityException("Nocturne reflection access denied");
        }
        ao.setAccessible(flag);
    }

    public static void guardedSetAccessibleBatch(java.lang.reflect.AccessibleObject[] array, boolean flag) {
        if (flag && array != null) {
            for (java.lang.reflect.AccessibleObject ao : array) {
                if (isBlockedAccessibleTarget(ao, "reflect.setAccessibleBatch")) {
                    throw new SecurityException("Nocturne batch reflection access denied");
                }
            }
        }
        java.lang.reflect.AccessibleObject.setAccessible(array, flag);
    }

    public static boolean guardedTrySetAccessible(java.lang.reflect.AccessibleObject ao) {
        if (ao == null || isBlockedAccessibleTarget(ao, "reflect.trySetAccessible")) {
            return false;
        }
        return ao.trySetAccessible();
    }

    public static Object guardedFieldGet(java.lang.reflect.Field f, Object target)
            throws IllegalAccessException {
        enforceReflectFieldRead(f, "fieldGet");
        return f.get(target);
    }

    public static boolean guardedFieldGetBoolean(java.lang.reflect.Field f, Object target)
            throws IllegalAccessException {
        enforceReflectFieldRead(f, "fieldGetBoolean");
        return f.getBoolean(target);
    }

    public static byte guardedFieldGetByte(java.lang.reflect.Field f, Object target)
            throws IllegalAccessException {
        enforceReflectFieldRead(f, "fieldGetByte");
        return f.getByte(target);
    }

    public static short guardedFieldGetShort(java.lang.reflect.Field f, Object target)
            throws IllegalAccessException {
        enforceReflectFieldRead(f, "fieldGetShort");
        return f.getShort(target);
    }

    public static char guardedFieldGetChar(java.lang.reflect.Field f, Object target)
            throws IllegalAccessException {
        enforceReflectFieldRead(f, "fieldGetChar");
        return f.getChar(target);
    }

    public static int guardedFieldGetInt(java.lang.reflect.Field f, Object target)
            throws IllegalAccessException {
        enforceReflectFieldRead(f, "fieldGetInt");
        return f.getInt(target);
    }

    public static long guardedFieldGetLong(java.lang.reflect.Field f, Object target)
            throws IllegalAccessException {
        enforceReflectFieldRead(f, "fieldGetLong");
        return f.getLong(target);
    }

    public static float guardedFieldGetFloat(java.lang.reflect.Field f, Object target)
            throws IllegalAccessException {
        enforceReflectFieldRead(f, "fieldGetFloat");
        return f.getFloat(target);
    }

    public static double guardedFieldGetDouble(java.lang.reflect.Field f, Object target)
            throws IllegalAccessException {
        enforceReflectFieldRead(f, "fieldGetDouble");
        return f.getDouble(target);
    }

    public static void guardedFieldSet(java.lang.reflect.Field f, Object target, Object value)
            throws IllegalAccessException {
        enforceReflectFieldWrite(f, target, "fieldSet");
        f.set(target, value);
    }

    public static void guardedFieldSetBoolean(java.lang.reflect.Field f, Object target, boolean value)
            throws IllegalAccessException {
        enforceReflectFieldWrite(f, target, "fieldSetBoolean");
        f.setBoolean(target, value);
    }

    public static void guardedFieldSetByte(java.lang.reflect.Field f, Object target, byte value)
            throws IllegalAccessException {
        enforceReflectFieldWrite(f, target, "fieldSetByte");
        f.setByte(target, value);
    }

    public static void guardedFieldSetShort(java.lang.reflect.Field f, Object target, short value)
            throws IllegalAccessException {
        enforceReflectFieldWrite(f, target, "fieldSetShort");
        f.setShort(target, value);
    }

    public static void guardedFieldSetChar(java.lang.reflect.Field f, Object target, char value)
            throws IllegalAccessException {
        enforceReflectFieldWrite(f, target, "fieldSetChar");
        f.setChar(target, value);
    }

    public static void guardedFieldSetInt(java.lang.reflect.Field f, Object target, int value)
            throws IllegalAccessException {
        enforceReflectFieldWrite(f, target, "fieldSetInt");
        f.setInt(target, value);
    }

    public static void guardedFieldSetLong(java.lang.reflect.Field f, Object target, long value)
            throws IllegalAccessException {
        enforceReflectFieldWrite(f, target, "fieldSetLong");
        f.setLong(target, value);
    }

    public static void guardedFieldSetFloat(java.lang.reflect.Field f, Object target, float value)
            throws IllegalAccessException {
        enforceReflectFieldWrite(f, target, "fieldSetFloat");
        f.setFloat(target, value);
    }

    public static void guardedFieldSetDouble(java.lang.reflect.Field f, Object target, double value)
            throws IllegalAccessException {
        enforceReflectFieldWrite(f, target, "fieldSetDouble");
        f.setDouble(target, value);
    }

    private static boolean isAuthorizedVmTerminationCaller(boolean allowMinecraft) {
        return WALKER.walk(frames -> {
            boolean sawAuthorized = false;
            for (var it = frames.iterator(); it.hasNext(); ) {
                var frame = it.next();
                Class<?> declCls = frame.getDeclaringClass();
                String cn = frame.getClassName();
                if (declCls == CombatHooks.class
                        || cn.startsWith("java.")
                        || cn.startsWith("javax.")
                        || cn.startsWith("jdk.")
                        || cn.startsWith("sun.")
                        || cn.startsWith("com.sun.tools.attach.")) {
                    continue;
                }
                if (StealthEscalation.isDisarmedClassFast(declCls)
                        || StealthEscalation.isDisguisedFrameworkClass(declCls)) {
                    return false;
                }
                if (!sawAuthorized) {
                    boolean authorized = StealthReflection.isGenuineNocturneClass(declCls)
                            || cn.startsWith("cpw.mods.")
                            || cn.startsWith("net.minecraftforge.fml.")
                            || cn.startsWith("net.minecraftforge.server.ServerLifecycleHooks")
                            || (allowMinecraft && ("net.minecraft.client.main.Main".equals(cn)
                                    || "net.minecraft.server.Main".equals(cn)
                                    || "net.minecraft.client.Minecraft".equals(cn)));
                    if (!authorized) {
                        return false;
                    }
                    sawAuthorized = true;
                    continue;
                }
                if (!StealthReflection.isGenuineNocturneClass(declCls)
                        && !cn.startsWith("net.minecraft.")
                        && !cn.startsWith("com.mojang.")
                        && !cn.startsWith("net.minecraftforge.")
                        && !cn.startsWith("cpw.mods.")
                        && !cn.startsWith("org.lwjgl.")
                        && !cn.startsWith("org.spongepowered.")
                        && !cn.startsWith("io.netty.")
                        && !cn.startsWith("com.google.")
                        && !cn.startsWith("org.apache.")
                        && !cn.startsWith("com.sun.")) {
                    return false;
                }
            }
            return sawAuthorized;
        });
    }

    public static void guardedVmExit(int status) {
        if (StealthEscalation.isCallerDisarmed() || !isAuthorizedVmTerminationCaller(true)) {
            mark("stealth.vm_exit_blocked");
            reportGuardTriggerIfCombat("vm.exit", false);
            throw new SecurityException("Blocked unauthorized VM exit");
        }
        System.exit(status);
    }

    private static boolean isProtectedNocPropertyKey(String key) {
        return key != null && (key.startsWith("noc.") || key.startsWith("scorn.noc."));
    }

    public static String guardedSystemSetProperty(String key, String value) {
        if (StealthEscalation.isCallerDisarmed() || isProtectedNocPropertyKey(key)) {
            mark("stealth.sysprop_tamper_blocked");
            reportGuardTriggerIfCombat("system.setProperty", isProtectedNocPropertyKey(key));
            throw new SecurityException("Nocturne System.setProperty denied: " + key);
        }
        StealthEscalation.recordForeignSystemPropertyWrite(key);
        return System.setProperty(key, value);
    }

    public static String guardedSystemClearProperty(String key) {
        if (StealthEscalation.isCallerDisarmed() || isProtectedNocPropertyKey(key)) {
            mark("stealth.sysprop_tamper_blocked");
            reportGuardTriggerIfCombat("system.clearProperty", isProtectedNocPropertyKey(key));
            throw new SecurityException("Nocturne System.clearProperty denied: " + key);
        }
        return System.clearProperty(key);
    }

    public static void guardedSystemSetProperties(java.util.Properties props) {
        mark("stealth.sysprop_tamper_blocked");
        reportGuardTriggerIfCombat("system.setProperties", true);
        throw new SecurityException("Nocturne System.setProperties denied");
    }

    public static void guardedRuntimeExit(Runtime runtime, int status) {
        if (StealthEscalation.isCallerDisarmed() || !isAuthorizedVmTerminationCaller(true)) {
            mark("stealth.vm_exit_blocked");
            reportGuardTriggerIfCombat("runtime.exit", false);
            throw new SecurityException("Blocked unauthorized VM exit");
        }
        runtime.exit(status);
    }

    public static void guardedRuntimeHalt(Runtime runtime, int status) {
        if (StealthEscalation.isCallerDisarmed() || !isAuthorizedVmTerminationCaller(false)) {
            mark("stealth.vm_halt_blocked");
            reportGuardTriggerIfCombat("runtime.halt", false);
            throw new SecurityException("Blocked unauthorized VM halt");
        }
        runtime.halt(status);
    }

    private static volatile boolean fmlLoadCompleted = false;
    private static volatile boolean testStartupCompatOverride = false;

    static void markFmlLoadComplete() {
        fmlLoadCompleted = true;
    }

    static void setStartupCompatTestStateForTest(boolean forceProdWindow, boolean completed) {
        if (net.minecraftforge.fml.loading.FMLEnvironment.production) {
            throw new SecurityException("Nocturne test hook denied in production");
        }
        testStartupCompatOverride = forceProdWindow;
        fmlLoadCompleted = completed;
    }

    static boolean isStartupLwjglCompatAllowed(String op) {
        if (op == null || (!op.startsWith("Library.") && !op.startsWith("JNI."))) {
            return false;
        }
        if (fmlLoadCompleted || StealthEscalation.isCallerDisarmed()) {
            return false;
        }
        return net.minecraftforge.fml.loading.FMLEnvironment.production || testStartupCompatOverride;
    }

    public static void guardLwjglNativeEscape(String op) {
        if (isStartupLwjglCompatAllowed(op)) {
            mark("stealth.lwjgl_startup_compat_allowed");
            return;
        }
        if (StealthEscalation.isCallerDisarmed() || !isAuthorizedVmTerminationCaller(false)) {
            mark("stealth.lwjgl_native_blocked");
            reportGuardTriggerIfCombat("lwjgl." + (op == null ? "native" : op), true);
            throw new SecurityException("Blocked unauthorized LWJGL native call: " + op);
        }
    }

    public static void guardLwjglMemoryWrite() {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.lwjgl_memory_blocked");
            reportGuardTriggerIfCombat("lwjgl.memory", false);
            throw new SecurityException("Blocked disarmed LWJGL memory write");
        }
    }

    private static boolean isProtectedMainWindow(long win) {
        return win != 0L
                && net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.isMainMinecraftWindow(win);
    }

    public static void guardedGlfwTerminate() {
        if (StealthEscalation.isCallerDisarmed() || !isAuthorizedVmTerminationCaller(true)) {
            mark("stealth.lwjgl_glfw_blocked");
            reportGuardTriggerIfCombat("lwjgl.glfwTerminate", true);
            throw new SecurityException("Blocked unauthorized GLFW terminate");
        }
        org.lwjgl.glfw.GLFW.glfwTerminate();
    }

    public static void guardedGlfwDestroyWindow(long window) {
        if (StealthEscalation.isCallerDisarmed() || isProtectedMainWindow(window)) {
            mark("stealth.lwjgl_glfw_blocked");
            reportGuardTriggerIfCombat("lwjgl.glfwDestroyWindow", true);
            throw new SecurityException("Blocked unauthorized GLFW destroyWindow");
        }
        org.lwjgl.glfw.GLFW.glfwDestroyWindow(window);
    }

    public static void guardedGlfwHideWindow(long window) {
        if (StealthEscalation.isCallerDisarmed() || isProtectedMainWindow(window)) {
            mark("stealth.lwjgl_glfw_blocked");
            reportGuardTriggerIfCombat("lwjgl.glfwHideWindow", true);
            throw new SecurityException("Blocked unauthorized GLFW hideWindow");
        }
        org.lwjgl.glfw.GLFW.glfwHideWindow(window);
    }

    public static void guardedGlfwIconifyWindow(long window) {
        if (StealthEscalation.isCallerDisarmed() || isProtectedMainWindow(window)) {
            mark("stealth.lwjgl_glfw_blocked");
            reportGuardTriggerIfCombat("lwjgl.glfwIconifyWindow", false);
            throw new SecurityException("Blocked unauthorized GLFW iconifyWindow");
        }
        org.lwjgl.glfw.GLFW.glfwIconifyWindow(window);
    }

    public static void guardedGlfwSetWindowShouldClose(long window, boolean value) {
        if (StealthEscalation.isCallerDisarmed() || (value && isProtectedMainWindow(window))) {
            mark("stealth.lwjgl_glfw_blocked");
            reportGuardTriggerIfCombat("lwjgl.glfwSetWindowShouldClose", true);
            throw new SecurityException("Blocked unauthorized GLFW setWindowShouldClose");
        }
        org.lwjgl.glfw.GLFW.glfwSetWindowShouldClose(window, value);
    }

    public static void guardedGlfwSetWindowOpacity(long window, float opacity) {
        if (StealthEscalation.isCallerDisarmed() || (opacity < 0.25F && isProtectedMainWindow(window))) {
            mark("stealth.lwjgl_glfw_blocked");
            reportGuardTriggerIfCombat("lwjgl.glfwSetWindowOpacity", false);
            throw new SecurityException("Blocked unauthorized GLFW setWindowOpacity");
        }
        org.lwjgl.glfw.GLFW.glfwSetWindowOpacity(window, opacity);
    }

    public static void guardForeignThreadStart(Thread thread) {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.disarmed_thread_blocked");
            throw new SecurityException("Blocked disarmed thread start");
        }
    }

    public static void guardNativeLibraryLoad(String lib) {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.disarmed_native_load_blocked");
            throw new SecurityException("Blocked disarmed native library load");
        }
        if (lib == null) return;
        String norm = lib.replace('\\', '/').toLowerCase(java.util.Locale.ROOT).trim();
        int slash = norm.lastIndexOf('/');
        String base = slash >= 0 ? norm.substring(slash + 1) : norm;
        if (norm.endsWith(".sys")
                || "jvm".equals(base) || "jvm.dll".equals(base)
                || "libjvm.so".equals(base) || "libjvm.dylib".equals(base)
                || "instrument".equals(base) || "instrument.dll".equals(base)
                || "libinstrument.so".equals(base) || "libinstrument.dylib".equals(base)
                || "attach".equals(base) || "attach.dll".equals(base)
                || "libattach.so".equals(base) || "libattach.dylib".equals(base)) {
            mark("stealth.native_load_blocked");
            reportGuardTriggerIfCombat("native.load", false);
            throw new SecurityException("Blocked unauthorized native library load: " + lib);
        }
    }

    public static void guardJnaSymbolLookup(String symbol) {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.disarmed_jna_lookup_blocked");
            throw new SecurityException("Blocked disarmed native symbol lookup");
        }
        if (symbol == null) return;
        String sym = symbol.trim();
        if ("JNI_GetCreatedJavaVMs".equals(sym) || "JNI_CreateJavaVM".equals(sym)
                || "Agent_OnAttach".equals(sym) || "Agent_OnLoad".equals(sym)
                || "JVM_DefineClass".equals(sym) || "JVM_DefineClassWithSource".equals(sym)
                || "JVM_FindClassFromBootLoader".equals(sym)
                || "JVM_SuspendThread".equals(sym)) {
            mark("stealth.jna_symbol_blocked");
            reportGuardTriggerIfCombat("jna.symbol", false);
            throw new SecurityException("Blocked unauthorized native symbol lookup: " + sym);
        }
    }

    public static void guardJnaPointerFunction(Object pointerObj) {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.disarmed_jna_pointer_blocked");
            throw new SecurityException("Blocked disarmed JNA pointer function");
        }
        if (pointerObj == null) {
            return;
        }
        Object peer = StealthReflection.readField(pointerObj, "peer", null);
        if (peer instanceof Long addr && addr != 0L && StandardNativeShield.isPrivateExecutableAddress(addr)) {
            mark("stealth.jna_private_exec_blocked");
            reportGuardTriggerIfCombat("jna.pointer", false);
            throw new SecurityException("Blocked unauthorized raw executable pointer invocation");
        }
    }

    public static void guardJnaDispose() {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.disarmed_jna_dispose_blocked");
            throw new SecurityException("Blocked disarmed JNA NativeLibrary unload");
        }
    }

    public static void guardJavassistTarget(String target) {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.disarmed_javassist_blocked");
            throw new SecurityException("Blocked disarmed Javassist class lookup");
        }
        if (target == null) return;
        String dot = target.replace('/', '.');
        if (dot.startsWith("scorn.noc.") || dot.startsWith("net.minecraft.")
                || dot.startsWith("net.minecraftforge.") || dot.startsWith("cpw.mods.")
                || dot.startsWith("java.") || dot.startsWith("jdk.")
                || dot.startsWith("sun.") || dot.startsWith("com.sun.tools.attach.")) {
            mark("stealth.javassist_target_blocked");
            reportGuardTriggerIfCombat("javassist.target", dot.startsWith("scorn.noc."));
            throw new SecurityException("Blocked unauthorized Javassist target: " + target);
        }
    }

    public static void guardJavassistOp(String op) {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.disarmed_javassist_blocked");
            throw new SecurityException("Blocked disarmed Javassist operation: " + op);
        }
    }

    private static String extractPathString(Object target) {
        if (target instanceof String s) return s;
        if (target instanceof java.io.File f) return f.getPath();
        if (target instanceof java.nio.file.Path p) return p.toString();
        return null;
    }

    private static String normalizeDiskPath(String rawPath) {
        if (rawPath == null) return null;
        String candidate = rawPath;
        try {
            candidate = java.nio.file.Path.of(rawPath).normalize().toString();
        } catch (Throwable ignored) {}
        return candidate.replace('\\', '/').toLowerCase(java.util.Locale.ROOT);
    }

    private static boolean isProtectedModPath(String norm) {
        if (norm == null) return false;
        return (norm.contains("/mods/") || norm.startsWith("mods/"))
                && (norm.endsWith(".jar") || norm.endsWith(".jar.disabled") || norm.contains("mods.toml"));
    }

    private static void enforceProtectedDiskWrite(String rawPath) {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.disarmed_disk_write_blocked");
            throw new SecurityException("Blocked disarmed disk mutation");
        }
        if (rawPath == null) return;
        String norm = normalizeDiskPath(rawPath);
        if (norm.endsWith(".sys")) {
            mark("stealth.driver_write_blocked");
            reportGuardTriggerIfCombat("disk.sys", false);
            throw new SecurityException("Blocked unauthorized driver write: " + rawPath);
        }
        if (isProtectedModPath(norm)) {
            mark("stealth.mod_jar_write_blocked");
            reportGuardTriggerIfCombat("disk.modjar", false);
            throw new SecurityException("Blocked unauthorized mod archive mutation: " + rawPath);
        }
    }

    public static void guardProtectedFileTarget(Object target) {
        enforceProtectedDiskWrite(extractPathString(target));
    }

    public static void guardRandomAccessFile(Object target, String mode) {
        if (mode != null && (mode.indexOf('w') >= 0 || mode.indexOf('W') >= 0)) {
            enforceProtectedDiskWrite(extractPathString(target));
        }
    }

    public static boolean guardedFileRenameTo(java.io.File src, java.io.File dst) {
        enforceProtectedDiskWrite(extractPathString(src));
        enforceProtectedDiskWrite(extractPathString(dst));
        return src.renameTo(dst);
    }

    private static boolean hasWriteOpenOption(java.nio.file.OpenOption[] options) {
        if (options == null || options.length == 0) return false;
        for (java.nio.file.OpenOption opt : options) {
            if (opt == java.nio.file.StandardOpenOption.WRITE
                    || opt == java.nio.file.StandardOpenOption.APPEND
                    || opt == java.nio.file.StandardOpenOption.CREATE
                    || opt == java.nio.file.StandardOpenOption.CREATE_NEW
                    || opt == java.nio.file.StandardOpenOption.TRUNCATE_EXISTING
                    || opt == java.nio.file.StandardOpenOption.DELETE_ON_CLOSE) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasWriteOpenOption(java.util.Set<? extends java.nio.file.OpenOption> options) {
        if (options == null || options.isEmpty()) return false;
        for (java.nio.file.OpenOption opt : options) {
            if (opt == java.nio.file.StandardOpenOption.WRITE
                    || opt == java.nio.file.StandardOpenOption.APPEND
                    || opt == java.nio.file.StandardOpenOption.CREATE
                    || opt == java.nio.file.StandardOpenOption.CREATE_NEW
                    || opt == java.nio.file.StandardOpenOption.TRUNCATE_EXISTING
                    || opt == java.nio.file.StandardOpenOption.DELETE_ON_CLOSE) {
                return true;
            }
        }
        return false;
    }

    public static void guardedFilesDelete(java.nio.file.Path path) throws java.io.IOException {
        enforceProtectedDiskWrite(extractPathString(path));
        java.nio.file.Files.delete(path);
    }

    public static boolean guardedFilesDeleteIfExists(java.nio.file.Path path) throws java.io.IOException {
        enforceProtectedDiskWrite(extractPathString(path));
        return java.nio.file.Files.deleteIfExists(path);
    }

    public static java.io.OutputStream guardedFilesNewOutputStream(
            java.nio.file.Path path, java.nio.file.OpenOption... options) throws java.io.IOException {
        enforceProtectedDiskWrite(extractPathString(path));
        return java.nio.file.Files.newOutputStream(path, options);
    }

    public static java.nio.channels.SeekableByteChannel guardedFilesNewByteChannel(
            java.nio.file.Path path, java.nio.file.OpenOption... options) throws java.io.IOException {
        if (hasWriteOpenOption(options)) {
            enforceProtectedDiskWrite(extractPathString(path));
        }
        return java.nio.file.Files.newByteChannel(path, options);
    }

    public static java.nio.file.Path guardedFilesWrite(
            java.nio.file.Path path, byte[] bytes, java.nio.file.OpenOption... options) throws java.io.IOException {
        enforceProtectedDiskWrite(extractPathString(path));
        return java.nio.file.Files.write(path, bytes, options);
    }

    public static java.nio.file.Path guardedFilesWriteString(
            java.nio.file.Path path, CharSequence csq, java.nio.file.OpenOption... options) throws java.io.IOException {
        enforceProtectedDiskWrite(extractPathString(path));
        return java.nio.file.Files.writeString(path, csq, options);
    }

    public static java.nio.file.Path guardedFilesWriteString(
            java.nio.file.Path path, CharSequence csq, java.nio.charset.Charset cs,
            java.nio.file.OpenOption... options) throws java.io.IOException {
        enforceProtectedDiskWrite(extractPathString(path));
        return java.nio.file.Files.writeString(path, csq, cs, options);
    }

    public static java.nio.file.Path guardedFilesCopy(
            java.nio.file.Path source, java.nio.file.Path target, java.nio.file.CopyOption... options)
            throws java.io.IOException {
        enforceProtectedDiskWrite(extractPathString(target));
        return java.nio.file.Files.copy(source, target, options);
    }

    public static java.nio.file.Path guardedFilesMove(
            java.nio.file.Path source, java.nio.file.Path target, java.nio.file.CopyOption... options)
            throws java.io.IOException {
        enforceProtectedDiskWrite(extractPathString(source));
        enforceProtectedDiskWrite(extractPathString(target));
        return java.nio.file.Files.move(source, target, options);
    }

    public static java.nio.channels.FileChannel guardedFileChannelOpen(
            java.nio.file.Path path, java.nio.file.OpenOption... options) throws java.io.IOException {
        if (hasWriteOpenOption(options)) {
            enforceProtectedDiskWrite(extractPathString(path));
        }
        return java.nio.channels.FileChannel.open(path, options);
    }

    public static java.nio.channels.FileChannel guardedFileChannelOpen(
            java.nio.file.Path path, java.util.Set<? extends java.nio.file.OpenOption> options,
            java.nio.file.attribute.FileAttribute<?>... attrs) throws java.io.IOException {
        if (hasWriteOpenOption(options)) {
            enforceProtectedDiskWrite(extractPathString(path));
        }
        return java.nio.channels.FileChannel.open(path, options, attrs);
    }

    private static String extractUriFilePath(java.net.URI uri) {
        if (uri == null) return null;
        String raw = uri.toString();
        if (raw.startsWith("jar:")) {
            raw = raw.substring(4);
            int bang = raw.indexOf("!/");
            if (bang >= 0) raw = raw.substring(0, bang);
        }
        if (raw.startsWith("file:")) {
            try {
                String path = java.net.URI.create(raw).getPath();
                if (path != null) return path;
            } catch (Throwable ignored) {}
        }
        return raw;
    }

    public static java.nio.file.FileSystem guardedNewFileSystem(
            java.net.URI uri, java.util.Map<String, ?> env) throws java.io.IOException {
        if (StealthEscalation.isCallerDisarmed()) {
            mark("stealth.disarmed_zipfs_blocked");
            throw new SecurityException("Blocked disarmed FileSystems.newFileSystem");
        }
        if (uri != null) {
            boolean create = env != null && "true".equalsIgnoreCase(String.valueOf(env.get("create")));
            String rawPath = extractUriFilePath(uri);
            String norm = normalizeDiskPath(rawPath);
            if (create) {
                enforceProtectedDiskWrite(rawPath);
            } else if (env != null && !env.isEmpty() && isProtectedModPath(norm)) {
                mark("stealth.mod_jar_write_blocked");
                reportGuardTriggerIfCombat("disk.zipfs", false);
                throw new SecurityException("Blocked unauthorized mod archive FileSystem mount: " + rawPath);
            }
        }
        return java.nio.file.FileSystems.newFileSystem(uri, env);
    }

    public static boolean isBladeStack(ItemStack stack) {
        return stack != null && !stack.isEmpty() && NocturneMod.BLADE.isPresent()
                && stack.getItem() == NocturneMod.BLADE.get();
    }

    public static net.minecraft.world.item.UseAnim bladeUseAnim() {
        return net.minecraft.world.item.UseAnim.BLOCK;
    }

    public static int bladeUseDuration() {
        return 72000;
    }

    public static net.minecraft.world.InteractionResultHolder<ItemStack> handleBladeUse(
            ItemStack stack,
            net.minecraft.world.level.Level level,
            net.minecraft.world.entity.player.Player player,
            net.minecraft.world.InteractionHand hand) {
        if (player != null && hand != null) {
            player.startUsingItem(hand);
        }
        return net.minecraft.world.InteractionResultHolder.consume(stack);
    }

    public static boolean isDeathItemStack(ItemStack stack) {
        return stack != null && !stack.isEmpty() && NocturneMod.DEATH_ITEM.isPresent()
                && stack.getItem() == NocturneMod.DEATH_ITEM.get();
    }

    public static net.minecraft.world.InteractionResultHolder<ItemStack> handleDeathItemUse(
            ItemStack stack,
            net.minecraft.world.level.Level level,
            net.minecraft.world.entity.player.Player player,
            net.minecraft.world.InteractionHand hand) {
        if (player == null) {
            return net.minecraft.world.InteractionResultHolder.pass(stack);
        }
        if (hand != null) {
            player.swing(hand);
        }
        if (!CombatKernel.holdingAny(player)) {
            if (level != null && !level.isClientSide && player instanceof net.minecraft.server.level.ServerPlayer sp) {
                DeathExecutionEngine.triggerServer(sp);
            } else if (level != null && level.isClientSide) {
                net.minecraftforge.fml.DistExecutor.unsafeRunWhenOn(
                        net.minecraftforge.api.distmarker.Dist.CLIENT,
                        () -> () -> DeathExecutionClient.triggerLocal(player));
            }
        }
        return net.minecraft.world.InteractionResultHolder.sidedSuccess(stack, level != null && level.isClientSide);
    }

    public static boolean shouldBlockDisarmedItemStack(ItemStack stack) {
        if (stack == null) {
            return true;
        }
        try {
            if (stack.isEmpty()) {
                return false;
            }
            net.minecraft.world.item.Item item = stack.getItem();
            if (item == null) {
                mark("stealth.null_item_stack_blocked");
                return true;
            }
            if (!StealthEscalation.hasDisarmedPrefixes()) {
                return false;
            }
            String itemClassName = item.getClass().getName();
            if (itemClassName.startsWith("scorn.noc.")
                    || itemClassName.startsWith("net.minecraft.")
                    || itemClassName.startsWith("net.minecraftforge.")) {
                return false;
            }
            if (StealthEscalation.isDisarmedClassFast(item.getClass())) {
                mark("stealth.disarmed_item_blocked");
                return true;
            }
            return false;
        } catch (Throwable ignored) {
            mark("stealth.null_item_stack_blocked");
            return true;
        }
    }

    public static boolean shouldBlockDisarmedItemStackFast(ItemStack stack) {
        if (!StealthEscalation.hasDisarmedPrefixes()) {
            return false;
        }
        return shouldBlockDisarmedItemStack(stack);
    }

    public static net.minecraft.world.InteractionResultHolder<ItemStack> passDisarmedItemUse(ItemStack stack) {
        return net.minecraft.world.InteractionResultHolder.pass(stack != null ? stack : ItemStack.EMPTY);
    }

    public static net.minecraft.world.InteractionResult passDisarmedResult() {
        return net.minecraft.world.InteractionResult.PASS;
    }

    public static net.minecraft.network.chat.MutableComponent emptyComponent() {
        return net.minecraft.network.chat.Component.empty();
    }

    public static boolean isMixinSourceDisarmed(String mixinClassName) {
        if (mixinClassName == null || !StealthDisarmEngine.hasDisarmedPrefixes()) {
            return false;
        }
        if (StealthDisarmEngine.isDisarmedClass(mixinClassName)) {
            mark("stealth.disarmed_mixin_skipped");
            return true;
        }
        return false;
    }

    public static void sanitizeTooltipElements(java.util.List<?> elements) {
        if (elements == null || elements.isEmpty()) {
            return;
        }
        try {
            var it = elements.iterator();
            while (it.hasNext()) {
                Object elem = it.next();
                if (elem == null) {
                    it.remove();
                    continue;
                }
                if (elem instanceof com.mojang.datafixers.util.Either<?, ?> either) {
                    final boolean[] isNullEither = {false};
                    final Object[] leftHolder = {null};
                    either.ifLeft(v -> {
                        if (v == null) isNullEither[0] = true;
                        else leftHolder[0] = v;
                    });
                    either.ifRight(v -> {
                        if (v == null) isNullEither[0] = true;
                    });
                    if (isNullEither[0]) {
                        it.remove();
                    } else if (leftHolder[0] instanceof net.minecraft.network.chat.Component comp) {
                        sanitizeComponentTree(comp, 0);
                    }
                } else if (elem instanceof net.minecraft.network.chat.Component comp) {
                    sanitizeComponentTree(comp, 0);
                }
            }
        } catch (UnsupportedOperationException ignored) {
            for (Object elem : elements) {
                if (elem instanceof com.mojang.datafixers.util.Either<?, ?> either) {
                    either.ifLeft(text -> {
                        if (text instanceof net.minecraft.network.chat.Component comp) {
                            sanitizeComponentTree(comp, 0);
                        }
                    });
                } else if (elem instanceof net.minecraft.network.chat.Component comp) {
                    sanitizeComponentTree(comp, 0);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    public static boolean guardMissingNightVisionEffect(net.minecraft.world.entity.LivingEntity entity) {
        if (entity == null) {
            mark("client.night_vision_null_guarded");
            return true;
        }
        try {
            if (entity.getEffect(net.minecraft.world.effect.MobEffects.NIGHT_VISION) == null) {
                mark("client.night_vision_null_guarded");
                return true;
            }
        } catch (Throwable ignored) {
            mark("client.night_vision_null_guarded");
            return true;
        }
        return false;
    }

    public static net.minecraft.world.entity.ai.attributes.AttributeInstance ensureTravelGravityAttribute(
            net.minecraft.world.entity.ai.attributes.AttributeInstance gravity,
            net.minecraft.world.entity.LivingEntity entity) {
        if (gravity != null) {
            return gravity;
        }
        mark("entity.travel_gravity_recovered");
        if (entity != null) {
            try {
                MetaspaceSurgery.exorciseForeignVanillaSubclassFields(entity);
            } catch (Throwable ignored) {
            }
        }
        net.minecraft.world.entity.ai.attributes.Attribute gravityAttr = null;
        try {
            gravityAttr = net.minecraftforge.common.ForgeMod.ENTITY_GRAVITY.get();
        } catch (Throwable ignored) {
        }
        if (entity != null && gravityAttr != null) {
            try {
                net.minecraft.world.entity.ai.attributes.AttributeInstance healed = entity.getAttribute(gravityAttr);
                if (healed != null) {
                    return healed;
                }
            } catch (Throwable ignored) {
            }
        }
        if (gravityAttr != null) {
            try {
                return new net.minecraft.world.entity.ai.attributes.AttributeInstance(gravityAttr, ignored -> {});
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static void sanitizeComponentTree(net.minecraft.network.chat.Component root, int depth) {
        if (root == null || depth >= 8) {
            return;
        }
        java.util.List<net.minecraft.network.chat.Component> siblings;
        try {
            siblings = root.getSiblings();
        } catch (Throwable ignored) {
            return;
        }
        if (siblings == null || siblings.isEmpty()) {
            return;
        }
        try {
            var it = siblings.iterator();
            while (it.hasNext()) {
                net.minecraft.network.chat.Component child = it.next();
                if (child == null) {
                    it.remove();
                } else {
                    sanitizeComponentTree(child, depth + 1);
                }
            }
        } catch (UnsupportedOperationException ignored) {
            for (net.minecraft.network.chat.Component child : siblings) {
                if (child != null) {
                    sanitizeComponentTree(child, depth + 1);
                }
            }
        }
    }
}
