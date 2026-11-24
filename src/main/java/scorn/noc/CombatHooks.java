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
    private static final Set<String> OBSERVED = ConcurrentHashMap.newKeySet();
    private static final RetiredEntities DETACHED = new RetiredEntities();
    private static final StackWalker WALKER = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static final java.util.function.Function<byte[], byte[]> STANDARD_SANITIZER = claimStandardSanitizer();
    private static volatile Entity executingTarget;

    @SuppressWarnings("unchecked")
    private static java.util.function.Function<byte[], byte[]> claimStandardSanitizer() {
        Object fn = System.getProperties().remove("scorn.noc.standard.sanitizer");
        return fn instanceof java.util.function.Function<?, ?> f
                ? (java.util.function.Function<byte[], byte[]>) f
                : null;
    }

    public static byte[] sanitizeClassBytes(byte[] source) {
        if (source == null || STANDARD_SANITIZER == null) {
            return source;
        }
        try {
            byte[] patched = STANDARD_SANITIZER.apply(source);
            return patched != null ? patched : source;
        } catch (Throwable ignored) {
            return source;
        }
    }

    private CombatHooks() {}

    public static boolean observed(String hook) {
        return OBSERVED.contains(hook);
    }

    static String report() {
        return "observed=" + observedHooks();
    }

    static Set<String> observedHooks() {
        return java.util.Collections.unmodifiableSet(new TreeSet<>(OBSERVED));
    }

    public static void mark(String hook) {
        if (OBSERVED.add(hook)) {
            NocturneMod.LOGGER.info("noc hook executed {}", hook);
        }
    }

    static boolean isRetired(Object candidate) {
        return candidate instanceof Entity entity
                && (executingTarget == entity
                        || (entity instanceof EntityExecutionState state && state.noc$isRetired())
                        || DETACHED.contains(entity)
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
        DETACHED.add(entity);
    }

    public static boolean blockWorldEntry(EntityAccess access) {
        return CombatKernel.blockWorldEntry(access);
    }

    static Entity beginExecution(Entity target) {
        Entity previous = executingTarget;
        executingTarget = target;
        return previous;
    }

    static void endExecution(Entity previous) {
        executingTarget = previous;
    }

    public static boolean guardRetired(Entity entity) {
        return entity != null && (executingTarget == entity || isRetired(entity) || RetirementQuarantine.isolated(entity));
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
                && (NativeBridge.isNativeMirroredHolder(player) || CombatKernel.holdingAny(player))) {
            NativeBridge.rescueHolderMirror(player);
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
                && (NativeBridge.isNativeMirroredHolder(player) || CombatKernel.holdingAny(player))) {
            NativeBridge.rescueHolderMirror(player);
            mark("holder.npe_max_health_rescued");
            StealthEscalation.onHolderAttacked("living.getMaxHealth_npe", 0.0D);
            return 20.0F;
        }
        throw failure;
    }

    public static boolean guardHealth(Entity entity, float value) {
        return CombatKernel.guardHealth(entity, value);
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

    public static boolean guardInventory(Inventory inventory, int slot, ItemStack replacement) {
        return CombatKernel.guardInventory(inventory, slot, replacement);
    }

    public static boolean committedRetirement(Entity entity) {
        if (entity == null || entity instanceof net.minecraft.world.entity.player.Player) {
            return false;
        }
        if (entity.level() instanceof net.minecraft.server.level.ServerLevel level) {
            return level.getServer().isSameThread() && level.getServer().overworld() != null
                    && ExecutedTargets.get(level).contains(entity.getUUID());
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
        return HolderArmor.guardSynchedDataSet(data, accessor, value);
    }

    public static boolean guardDataItemSetValue(
            net.minecraft.network.syncher.SynchedEntityData.DataItem<?> item, Object value) {
        return HolderArmor.guardDataItemSetValue(item, value);
    }

    public static boolean guardHolderAttributeModifier(
            net.minecraft.world.entity.ai.attributes.AttributeInstance inst,
            net.minecraft.world.entity.ai.attributes.AttributeModifier modifier) {
        return HolderArmor.guardAttributeModifier(inst, modifier);
    }

    public static java.util.List<net.minecraft.network.syncher.SynchedEntityData.DataValue<?>> filterSynchedAssignValues(
            net.minecraft.network.syncher.SynchedEntityData data,
            java.util.List<net.minecraft.network.syncher.SynchedEntityData.DataValue<?>> entries) {
        return HolderArmor.filterSynchedAssignValues(data, entries);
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

    public static boolean guardClientHealthPacket(float health) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockHealthPacket(health);
    }

    public static boolean guardClientCombatKillPacket(int playerId) {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.shouldBlockCombatKillPacket(playerId);
    }

    private static final java.util.Set<net.minecraft.server.level.ServerBossEvent> TRACKED_BOSS_EVENTS =
            java.util.Collections.synchronizedSet(java.util.Collections.newSetFromMap(new java.util.WeakHashMap<>()));

    public static void trackServerBossEvent(Object event) {
        if (event instanceof net.minecraft.server.level.ServerBossEvent boss) {
            TRACKED_BOSS_EVENTS.add(boss);
        }
    }

    static java.util.List<net.minecraft.server.level.ServerBossEvent> snapshotServerBossEvents() {
        synchronized (TRACKED_BOSS_EVENTS) {
            return new java.util.ArrayList<>(TRACKED_BOSS_EVENTS);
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
                && ClientCombat.shouldSuppressVanillaAttack();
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

    public static boolean guardShowDeathScreen() {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.holdingClientNow();
    }

    public static boolean guardDeathScreenRender() {
        return net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT
                && ClientCombat.guardDeathScreenRender();
    }

    private static final ConcurrentHashMap<String, java.lang.invoke.MethodHandle> UNSAFE_DISPATCH =
            new ConcurrentHashMap<>();

    private static boolean blockUnsafeWrite(Object target) {
        if (target == null || !HolderArmor.hasAnyTracked()) {
            return false;
        }
        if (HolderArmor.isProtectedWriteTarget(target)) {
            mark("holder.unsafe_write_blocked");
            StealthEscalation.onHolderAttacked("unsafe.write", 0.0D);
            return true;
        }
        return false;
    }

    private static java.lang.invoke.MethodHandle resolveUnsafeVirtual(Object unsafeObj, String name,
            java.lang.invoke.MethodType mt) throws Throwable {
        Class<?> cls = unsafeObj.getClass();
        String key = cls.getName() + "#" + name + mt.descriptorString();
        java.lang.invoke.MethodHandle mh = UNSAFE_DISPATCH.get(key);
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
        UNSAFE_DISPATCH.putIfAbsent(key, adapted);
        return adapted;
    }

    private static void unsafePutObj(Object u, String m, Object o, long off, Object v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, Object.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutF(Object u, String m, Object o, long off, float v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, float.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutI(Object u, String m, Object o, long off, int v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, int.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutZ(Object u, String m, Object o, long off, boolean v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, boolean.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutD(Object u, String m, Object o, long off, double v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, double.class)).invokeExact(u, o, off, v);
    }

    private static void unsafePutJ(Object u, String m, Object o, long off, long v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return;
        resolveUnsafeVirtual(u, m, java.lang.invoke.MethodType.methodType(void.class,
                Object.class, long.class, long.class)).invokeExact(u, o, off, v);
    }

    public static void unsafe_putObject(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putObject", o, off, v); }
    public static void unsafe_putObjectVolatile(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putObjectVolatile", o, off, v); }
    public static void unsafe_putOrderedObject(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putOrderedObject", o, off, v); }
    public static void unsafe_putReference(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putReference", o, off, v); }
    public static void unsafe_putReferenceVolatile(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putReferenceVolatile", o, off, v); }
    public static void unsafe_putReferenceRelease(Object u, Object o, long off, Object v) throws Throwable { unsafePutObj(u, "putReferenceRelease", o, off, v); }
    public static void unsafe_putFloat(Object u, Object o, long off, float v) throws Throwable { unsafePutF(u, "putFloat", o, off, v); }
    public static void unsafe_putFloatVolatile(Object u, Object o, long off, float v) throws Throwable { unsafePutF(u, "putFloatVolatile", o, off, v); }
    public static void unsafe_putInt(Object u, Object o, long off, int v) throws Throwable { unsafePutI(u, "putInt", o, off, v); }
    public static void unsafe_putIntVolatile(Object u, Object o, long off, int v) throws Throwable { unsafePutI(u, "putIntVolatile", o, off, v); }
    public static void unsafe_putOrderedInt(Object u, Object o, long off, int v) throws Throwable { unsafePutI(u, "putOrderedInt", o, off, v); }
    public static void unsafe_putIntRelease(Object u, Object o, long off, int v) throws Throwable { unsafePutI(u, "putIntRelease", o, off, v); }
    public static void unsafe_putBoolean(Object u, Object o, long off, boolean v) throws Throwable { unsafePutZ(u, "putBoolean", o, off, v); }
    public static void unsafe_putBooleanVolatile(Object u, Object o, long off, boolean v) throws Throwable { unsafePutZ(u, "putBooleanVolatile", o, off, v); }
    public static void unsafe_putDouble(Object u, Object o, long off, double v) throws Throwable { unsafePutD(u, "putDouble", o, off, v); }
    public static void unsafe_putDoubleVolatile(Object u, Object o, long off, double v) throws Throwable { unsafePutD(u, "putDoubleVolatile", o, off, v); }
    public static void unsafe_putLong(Object u, Object o, long off, long v) throws Throwable { unsafePutJ(u, "putLong", o, off, v); }
    public static void unsafe_putLongVolatile(Object u, Object o, long off, long v) throws Throwable { unsafePutJ(u, "putLongVolatile", o, off, v); }
    public static void unsafe_putOrderedLong(Object u, Object o, long off, long v) throws Throwable { unsafePutJ(u, "putOrderedLong", o, off, v); }
    public static void unsafe_putLongRelease(Object u, Object o, long off, long v) throws Throwable { unsafePutJ(u, "putLongRelease", o, off, v); }

    public static boolean unsafe_compareAndSwapObject(Object u, Object o, long off, Object e, Object v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSwapObject", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, Object.class, Object.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSetReference(Object u, Object o, long off, Object e, Object v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSetReference", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, Object.class, Object.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSwapInt(Object u, Object o, long off, int e, int v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSwapInt", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, int.class, int.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSetInt(Object u, Object o, long off, int e, int v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSetInt", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, int.class, int.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSwapLong(Object u, Object o, long off, long e, long v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSwapLong", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, long.class, long.class)).invokeExact(u, o, off, e, v);
    }

    public static boolean unsafe_compareAndSetLong(Object u, Object o, long off, long e, long v) throws Throwable {
        if (u == null || blockUnsafeWrite(o)) return false;
        return (boolean) resolveUnsafeVirtual(u, "compareAndSetLong", java.lang.invoke.MethodType.methodType(
                boolean.class, Object.class, long.class, long.class, long.class)).invokeExact(u, o, off, e, v);
    }

    public static Object unsafe_getAndSetObject(Object u, Object o, long off, Object v) throws Throwable {
        if (u == null) return null;
        if (blockUnsafeWrite(o)) {
            return resolveUnsafeVirtual(u, "getObject", java.lang.invoke.MethodType.methodType(
                    Object.class, Object.class, long.class)).invokeExact(u, o, off);
        }
        return resolveUnsafeVirtual(u, "getAndSetObject", java.lang.invoke.MethodType.methodType(
                Object.class, Object.class, long.class, Object.class)).invokeExact(u, o, off, v);
    }

    public static Object unsafe_getAndSetReference(Object u, Object o, long off, Object v) throws Throwable {
        if (u == null) return null;
        if (blockUnsafeWrite(o)) {
            return resolveUnsafeVirtual(u, "getReference", java.lang.invoke.MethodType.methodType(
                    Object.class, Object.class, long.class)).invokeExact(u, o, off);
        }
        return resolveUnsafeVirtual(u, "getAndSetReference", java.lang.invoke.MethodType.methodType(
                Object.class, Object.class, long.class, Object.class)).invokeExact(u, o, off, v);
    }

    public static int unsafe_getAndSetInt(Object u, Object o, long off, int v) throws Throwable {
        if (u == null) return 0;
        if (blockUnsafeWrite(o)) {
            return (int) resolveUnsafeVirtual(u, "getInt", java.lang.invoke.MethodType.methodType(
                    int.class, Object.class, long.class)).invokeExact(u, o, off);
        }
        return (int) resolveUnsafeVirtual(u, "getAndSetInt", java.lang.invoke.MethodType.methodType(
                int.class, Object.class, long.class, int.class)).invokeExact(u, o, off, v);
    }

    static Entity resolveClientPlayerIfMatches(net.minecraft.world.level.Level level, int entityId) {
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            return ClientCombat.resolveClientPlayerIfMatches(level, entityId);
        }
        return null;
    }
}
