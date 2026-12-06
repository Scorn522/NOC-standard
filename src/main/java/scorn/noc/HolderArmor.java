package scorn.noc;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import net.minecraft.core.NonNullList;
import net.minecraft.network.syncher.EntityDataAccessor;
import net.minecraft.network.syncher.SynchedEntityData;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.effect.MobEffect;
import net.minecraft.world.effect.MobEffectCategory;
import net.minecraft.world.effect.MobEffectInstance;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.entity.Pose;
import net.minecraft.world.entity.ai.attributes.Attribute;
import net.minecraft.world.entity.ai.attributes.AttributeInstance;
import net.minecraft.world.entity.ai.attributes.AttributeModifier;
import net.minecraft.world.entity.ai.attributes.Attributes;
import net.minecraft.world.entity.player.Inventory;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.level.GameType;
import net.minecraft.world.level.Level;

/** Coordinated runtime armor for active blade holders across attributes, synched entity data, pose, gamemode, slot lock, and hardware DR3. */
final class HolderArmor {
    private static final StackWalker CALLER_WALKER = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static final Object LOCK = new Object();

    private static final class ArmorState {
        int authorizedSlot = -1;
        ItemStack backupStack = ItemStack.EMPTY;
        SynchedEntityData synchedData;
        SynchedEntityData.DataItem<?> healthItem;
        SynchedEntityData.DataItem<?> poseItem;
        final List<AttributeInstance> guardedAttrs = new ArrayList<>(4);
        Inventory anchoredInventory;
        final List<Object> trackedInvLists = new ArrayList<>(8);
        final ItemStack[] snapshotSlots = new ItemStack[41];
        boolean snapshotReady;
        boolean drRemovalArmed;
        boolean jvmtiFieldWatchArmed;
        boolean hadConnection;
        Object levelCallback;
    }

    private static final ThreadLocal<Integer> CLIENT_SLOT_SWITCH_DEPTH = ThreadLocal.withInitial(() -> 0);
    private static final ThreadLocal<Boolean> RECOVERING_HAND = ThreadLocal.withInitial(() -> Boolean.FALSE);
    private static final ThreadLocal<Boolean> IN_HEAL_TICK_FAST = ThreadLocal.withInitial(() -> Boolean.FALSE);
    private static volatile long clientDropReleaseDeadlineNanos;

    private static final Map<Player, ArmorState> STATES = new IdentityHashMap<>();
    private static final Map<SynchedEntityData, Player> SYNCHED_OWNERS = new IdentityHashMap<>();
    private static final Map<SynchedEntityData.DataItem<?>, Player> HEALTH_ITEM_OWNERS = new IdentityHashMap<>();
    private static final Map<SynchedEntityData.DataItem<?>, Player> POSE_ITEM_OWNERS = new IdentityHashMap<>();
    private static final Map<AttributeInstance, Player> ATTR_OWNERS = new IdentityHashMap<>();
    private static final Map<AttributeInstance, Double> ATTR_FLOORS = new IdentityHashMap<>();
    private static final Map<Object, Player> INVENTORY_LIST_OWNERS = new IdentityHashMap<>();
    private static volatile Player drWatchedPlayer;

    private static volatile boolean reflectionInitAttempted;
    private static volatile EntityDataAccessor<?> dataHealthAccessor;
    private static volatile EntityDataAccessor<?> dataPoseAccessor;
    private static volatile MethodHandle mhGetDataItem;
    private static volatile Field removalReasonField;
    private static volatile Field entityDataField;
    private static volatile long removalReasonOffset = -1L;
    private static volatile Method chunkMapAddEntityMethod;
    private static volatile boolean chunkMapAddEntityResolved;

    private HolderArmor() {}

    private static void invokeChunkMapAddEntity(Object chunkMap, ServerPlayer player) {
        if (chunkMap == null || player == null) return;
        if (!chunkMapAddEntityResolved) {
            chunkMapAddEntityResolved = true;
            Method m = findMethod(chunkMap.getClass(), "m_140199_", "addEntity", Entity.class);
            if (m != null) {
                try {
                    m.setAccessible(true);
                    chunkMapAddEntityMethod = m;
                } catch (Throwable ignored) {
                }
            }
        }
        Method m = chunkMapAddEntityMethod;
        if (m != null) {
            try {
                m.invoke(chunkMap, player);
            } catch (Throwable ignored) {
            }
        }
    }

    private static void ensureReflection() {
        if (reflectionInitAttempted) return;
        reflectionInitAttempted = true;
        try {
            MethodHandles.Lookup lk = KlassShadow.implLookup();
            Field healthField = findField(LivingEntity.class, "f_20961_", "DATA_HEALTH_ID");
            if (healthField != null) {
                dataHealthAccessor = (EntityDataAccessor<?>) getStaticField(lk, healthField);
            }
            Field poseField = findField(Entity.class, "f_19806_", "DATA_POSE");
            if (poseField != null) {
                dataPoseAccessor = (EntityDataAccessor<?>) getStaticField(lk, poseField);
            }
            Method getItemMethod = findMethod(SynchedEntityData.class, "m_135379_", "getItem",
                    EntityDataAccessor.class);
            if (getItemMethod != null) {
                getItemMethod.setAccessible(true);
                mhGetDataItem = lk != null ? lk.unreflect(getItemMethod) : MethodHandles.lookup().unreflect(getItemMethod);
            }
            Field rmField = findField(Entity.class, "f_146795_", "removalReason");
            if (rmField != null) {
                removalReasonField = rmField;
                removalReasonOffset = StealthEscalation.objectFieldOffset(rmField);
            }
            Field edField = findField(Entity.class, "f_19804_", "entityData");
            if (edField != null) {
                entityDataField = edField;
            }
        } catch (Throwable ignored) {
        }
    }

    private static Field findField(Class<?> cls, String srg, String official) {
        for (String name : new String[]{srg, official}) {
            try {
                return cls.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
            }
        }
        return null;
    }

    private static Method findMethod(Class<?> cls, String srg, String official, Class<?>... params) {
        for (String name : new String[]{srg, official}) {
            try {
                return cls.getDeclaredMethod(name, params);
            } catch (NoSuchMethodException ignored) {
            }
        }
        return null;
    }

    private static Object getStaticField(MethodHandles.Lookup lk, Field f) throws Throwable {
        f.setAccessible(true);
        if (lk != null) {
            return lk.unreflectGetter(f).invoke();
        }
        return f.get(null);
    }

    private static SynchedEntityData.DataItem<?> lookupDataItem(SynchedEntityData data, EntityDataAccessor<?> accessor) {
        if (data == null || accessor == null || mhGetDataItem == null) return null;
        try {
            return (SynchedEntityData.DataItem<?>) mhGetDataItem.invoke(data, accessor);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static boolean isGuardedHolder(Entity entity) {
        return entity instanceof Player player && NativeBridge.kernelReady() && CombatKernel.holdingAny(player);
    }

    static boolean isProtectedWriteTarget(Object target) {
        if (target == null || !hasAnyTracked()) return false;
        if (target instanceof Player p) {
            return isTracked(p) || CombatKernel.holdingAny(p) || NativeBridge.isNativeMirroredHolder(p);
        }
        if (target instanceof Inventory inv && inv.player != null) {
            Player p = inv.player;
            return isTracked(p) || CombatKernel.holdingAny(p) || NativeBridge.isNativeMirroredHolder(p);
        }
        synchronized (LOCK) {
            if (target instanceof SynchedEntityData && SYNCHED_OWNERS.containsKey(target)) return true;
            if (target instanceof SynchedEntityData.DataItem<?> && (HEALTH_ITEM_OWNERS.containsKey(target)
                    || POSE_ITEM_OWNERS.containsKey(target))) return true;
            if (target instanceof AttributeInstance && ATTR_OWNERS.containsKey(target)) return true;
            if (INVENTORY_LIST_OWNERS.containsKey(target)) return true;
        }
        String cls = target.getClass().getName();
        return "net.minecraft.server.players.PlayerList".equals(cls)
                || "net.minecraft.world.level.entity.EntityLookup".equals(cls)
                || "net.minecraft.world.level.entity.PersistentEntitySectionManager".equals(cls)
                || "net.minecraft.world.level.entity.TransientEntitySectionManager".equals(cls)
                || "net.minecraft.world.level.entity.EntityTickList".equals(cls)
                || "net.minecraft.server.level.ChunkMap".equals(cls)
                || "net.minecraft.client.Minecraft".equals(cls);
    }

    static boolean isTracked(Player player) {
        if (player == null) return false;
        synchronized (LOCK) {
            return STATES.containsKey(player);
        }
    }

    static boolean hasAnyTracked() {
        synchronized (LOCK) {
            return !STATES.isEmpty();
        }
    }

    static void enterClientSlotSwitch() {
        CLIENT_SLOT_SWITCH_DEPTH.set(CLIENT_SLOT_SWITCH_DEPTH.get() + 1);
    }

    static void exitClientSlotSwitch() {
        int cur = CLIENT_SLOT_SWITCH_DEPTH.get();
        CLIENT_SLOT_SWITCH_DEPTH.set(cur > 0 ? cur - 1 : 0);
    }

    static boolean isClientSlotSwitchAllowed() {
        return CLIENT_SLOT_SWITCH_DEPTH.get() > 0;
    }

    static void markClientDropIntent() {
        clientDropReleaseDeadlineNanos = System.nanoTime() + 400_000_000L;
    }

    static boolean isRecentClientDropIntent() {
        return System.nanoTime() <= clientDropReleaseDeadlineNanos;
    }

    static void syncAuthorizedClientSlot(Player player, int slot) {
        if (player == null || player.getInventory() == null) return;
        ArmorState state;
        synchronized (LOCK) {
            state = STATES.get(player);
        }
        if (state == null) return;
        Inventory inv = player.getInventory();
        int bladeSlot = findBladeSlot(inv);
        if (bladeSlot >= 0) {
            state.authorizedSlot = bladeSlot;
            state.backupStack = inv.getItem(bladeSlot).copy();
            captureFullInventorySnapshot(player, state);
            return;
        }
        if (player.containerMenu != null && player.containerMenu.getCarried().is(NocturneMod.BLADE.get())) {
            // Player picked the blade onto the cursor inside an open container/inventory UI.
            state.authorizedSlot = -1;
            state.backupStack = ItemStack.EMPTY;
            return;
        }
        // Player moved the blade into an external container or dropped it.
        releasePlayer(player);
    }

    static void reconcileServerPacketInventory(ServerPlayer player) {
        if (player == null || player.getInventory() == null) return;
        ArmorState state;
        synchronized (LOCK) {
            state = STATES.get(player);
        }
        if (state == null) return;
        Inventory inv = player.getInventory();
        int bladeSlot = findBladeSlot(inv);
        if (bladeSlot >= 0) {
            state.authorizedSlot = bladeSlot;
            state.backupStack = inv.getItem(bladeSlot).copy();
            captureFullInventorySnapshot(player, state);
            return;
        }
        if (player.containerMenu != null && player.containerMenu.getCarried().is(NocturneMod.BLADE.get())) {
            state.authorizedSlot = -1;
            state.backupStack = ItemStack.EMPTY;
            return;
        }
        releasePlayer(player);
    }

    static int toInventoryMenuSlot(int invSlot) {
        if (invSlot >= 0 && invSlot < 9) return 36 + invSlot;
        if (invSlot >= 9 && invSlot < 36) return invSlot;
        if (invSlot >= 36 && invSlot < 40) return 44 - invSlot;
        if (invSlot == 40) return 45;
        return -1;
    }

    static int trackedBladeSlot(Player player) {
        if (player == null || player.getInventory() == null) return -1;
        ArmorState state;
        synchronized (LOCK) {
            state = STATES.get(player);
        }
        if (state != null && state.authorizedSlot >= 0 && state.authorizedSlot < player.getInventory().getContainerSize()) {
            return state.authorizedSlot;
        }
        return findBladeSlot(player.getInventory());
    }

    static boolean hasBladeInInventory(Player player) {
        if (player == null || player.getInventory() == null) return false;
        if (findBladeSlot(player.getInventory()) >= 0) {
            return true;
        }
        return player.containerMenu != null && player.containerMenu.getCarried().is(NocturneMod.BLADE.get());
    }

    static boolean isOutboundSlotTamper(ServerPlayer player, int menuSlot, ItemStack replacement) {
        if (player == null || CombatHooks.isServerPacketAction()) return false;
        if (player.containerMenu != null && player.containerMenu.getCarried().is(NocturneMod.BLADE.get())) {
            return false;
        }
        int expectedSlot = trackedBladeSlot(player);
        int expectedMenuSlot = toInventoryMenuSlot(expectedSlot);
        return expectedMenuSlot >= 0 && menuSlot == expectedMenuSlot
                && (replacement == null || !replacement.is(NocturneMod.BLADE.get()));
    }

    static float safeTargetHealth(Player player) {
        if (player == null) return 20.0F;
        float maxH = player.getMaxHealth();
        return Float.isFinite(maxH) && maxH >= 20.0F ? maxH : 20.0F;
    }

    static java.util.List<ServerPlayer> snapshotTrackedServerPlayers(net.minecraft.server.MinecraftServer server) {
        if (server == null) return java.util.List.of();
        java.util.List<ServerPlayer> result = new java.util.ArrayList<>(4);
        synchronized (LOCK) {
            for (Player p : STATES.keySet()) {
                if (p instanceof ServerPlayer sp && sp.getServer() == server) {
                    result.add(sp);
                }
            }
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private static void healDirectFieldTamper(Player player, ArmorState state) {
        if (player == null || state == null) return;
        float targetHp = safeTargetHealth(player);
        if (state.healthItem != null) {
            Object raw = state.healthItem.getValue();
            if (!(raw instanceof Float f) || !Float.isFinite(f) || f < 20.0F) {
                ((SynchedEntityData.DataItem<Float>) state.healthItem).setValue(targetHp);
                state.healthItem.setDirty(true);
                if (state.synchedData != null) {
                    StealthEscalation.writeBooleanField(state.synchedData, "f_135347_", "isDirty", true);
                }
                if (player instanceof ServerPlayer sp && sp.connection != null) {
                    try {
                        sp.connection.send(new net.minecraft.network.protocol.game.ClientboundSetHealthPacket(
                                targetHp, sp.getFoodData().getFoodLevel(), sp.getFoodData().getSaturationLevel()));
                    } catch (Throwable ignored) {
                    }
                }
                CombatHooks.mark("holder.direct_field_healed");
                StealthEscalation.onHolderAttacked("direct.health_item", 0.0D);
            }
        }
        if (state.poseItem != null && state.poseItem.getValue() == Pose.DYING) {
            ((SynchedEntityData.DataItem<Pose>) state.poseItem).setValue(Pose.STANDING);
            CombatHooks.mark("holder.direct_field_healed");
            StealthEscalation.onHolderAttacked("direct.pose_item", 0.0D);
        }
    }

    static void healDirectFieldTamperNow(Player player) {
        if (player == null) return;
        ArmorState state;
        synchronized (LOCK) {
            state = STATES.get(player);
        }
        healDirectFieldTamper(player, state);
    }

    static void healTickFast(Player player) {
        if (player == null || Boolean.TRUE.equals(IN_HEAL_TICK_FAST.get())) return;
        IN_HEAL_TICK_FAST.set(Boolean.TRUE);
        try {
            if (isGuardedHolder(player) || !StealthEscalation.isTrustedVanillaClass(player.getClass())) {
                HolderGuard.maintainJavaKlassAndData(player);
            }
            if (!isGuardedHolder(player)) return;
            CombatKernel.restoreViableHealth(player);
            ArmorState state;
            synchronized (LOCK) {
                state = STATES.get(player);
            }
            healDirectFieldTamper(player, state);
            if (state != null) {
                repairInventoryStructureIfTampered(player, state);
                protectGuardedAttributes(player, state);
            }
            protectHolderCapabilities(player);
        } finally {
            IN_HEAL_TICK_FAST.set(Boolean.FALSE);
        }
    }

    private static void protectGuardedAttributes(Player player, ArmorState state) {
        if (player == null || state == null) return;
        trackAndRepairAttribute(player, state, Attributes.MAX_HEALTH, 20.0D);
        trackAndRepairAttribute(player, state, Attributes.MOVEMENT_SPEED, 0.1D);
        trackAndRepairAttribute(player, state, Attributes.FLYING_SPEED, 0.05D);
        trackAndRepairAttribute(player, state, Attributes.ATTACK_SPEED, 4.0D);
    }

    private static void trackAndRepairAttribute(Player player, ArmorState state, Attribute attrType, double floor) {
        AttributeInstance inst = player.getAttribute(attrType);
        if (inst == null) return;
        synchronized (LOCK) {
            if (!state.guardedAttrs.contains(inst)) {
                state.guardedAttrs.add(inst);
            }
            ATTR_OWNERS.put(inst, player);
            ATTR_FLOORS.put(inst, floor);
        }
        double base = inst.getBaseValue();
        if (!Double.isFinite(base) || base < floor) {
            inst.setBaseValue(floor);
        }
        stripHarmfulAttributeModifiers(inst);
    }

    private static void stripHarmfulAttributeModifiers(AttributeInstance inst) {
        if (inst == null) return;
        List<AttributeModifier> bad = null;
        for (AttributeModifier mod : inst.getModifiers()) {
            if (mod != null && (!Double.isFinite(mod.getAmount()) || mod.getAmount() < 0.0D)) {
                if (bad == null) bad = new ArrayList<>();
                bad.add(mod);
            }
        }
        if (bad != null) {
            for (AttributeModifier mod : bad) {
                inst.removeModifier(mod);
            }
            CombatHooks.mark("holder.attr_mod_cleansed");
        }
    }

    static void protectHolderCapabilities(Player player) {
        if (player == null) return;
        cleanseHarmfulEffects(player);
        var abilities = player.getAbilities();
        if (abilities != null) {
            if (!Float.isFinite(abilities.getWalkingSpeed()) || abilities.getWalkingSpeed() < 0.1F) {
                abilities.setWalkingSpeed(0.1F);
                CombatHooks.mark("holder.walking_speed_restored");
            }
            if (!Float.isFinite(abilities.getFlyingSpeed()) || abilities.getFlyingSpeed() < 0.05F) {
                abilities.setFlyingSpeed(0.05F);
            }
        }
        if (player.getCooldowns() != null && player.getCooldowns().isOnCooldown(NocturneMod.BLADE.get())) {
            player.getCooldowns().removeCooldown(NocturneMod.BLADE.get());
            CombatHooks.mark("holder.blade_cooldown_cleared");
        }
        for (Attribute attrType : new Attribute[]{
                Attributes.MAX_HEALTH, Attributes.MOVEMENT_SPEED, Attributes.FLYING_SPEED, Attributes.ATTACK_SPEED}) {
            stripHarmfulAttributeModifiers(player.getAttribute(attrType));
        }
    }

    private static void cleanseHarmfulEffects(Player player) {
        if (player == null || player.getActiveEffectsMap() == null || player.getActiveEffectsMap().isEmpty()) {
            return;
        }
        List<MobEffect> harmful = null;
        for (MobEffectInstance inst : player.getActiveEffects()) {
            if (inst != null && inst.getEffect() != null
                    && inst.getEffect().getCategory() == MobEffectCategory.HARMFUL) {
                if (harmful == null) harmful = new ArrayList<>();
                harmful.add(inst.getEffect());
            }
        }
        if (harmful != null) {
            for (MobEffect effect : harmful) {
                player.removeEffect(effect);
            }
            CombatHooks.mark("holder.harmful_effect_cleansed");
        }
    }

    static void syncHolder(Player player) {
        if (player == null) return;
        if (!isGuardedHolder(player)) {
            releasePlayer(player);
            return;
        }
        ensureReflection();
        ArmorState state;
        synchronized (LOCK) {
            state = STATES.computeIfAbsent(player, ignored -> new ArmorState());
            if (player instanceof ServerPlayer sp && sp.connection != null) {
                state.hadConnection = true;
            }
            Object currentCallback = StealthEscalation.readField(player, "f_146801_", "levelCallback");
            if (currentCallback != null && currentCallback != net.minecraft.world.level.entity.EntityInLevelCallback.NULL) {
                state.levelCallback = currentCallback;
            }
            SynchedEntityData ed = player.getEntityData();
            if (ed != null && state.synchedData != ed) {
                if (state.synchedData != null) SYNCHED_OWNERS.remove(state.synchedData, player);
                state.synchedData = ed;
                SYNCHED_OWNERS.put(ed, player);
            }
            if (ed != null) {
                SynchedEntityData.DataItem<?> hi = lookupDataItem(ed, dataHealthAccessor);
                if (hi != null && state.healthItem != hi) {
                    if (state.healthItem != null) HEALTH_ITEM_OWNERS.remove(state.healthItem, player);
                    state.healthItem = hi;
                    HEALTH_ITEM_OWNERS.put(hi, player);
                }
                SynchedEntityData.DataItem<?> pi = lookupDataItem(ed, dataPoseAccessor);
                if (pi != null && state.poseItem != pi) {
                    if (state.poseItem != null) POSE_ITEM_OWNERS.remove(state.poseItem, player);
                    state.poseItem = pi;
                    POSE_ITEM_OWNERS.put(pi, player);
                }
            }
        }
        protectGuardedAttributes(player, state);
        protectHolderCapabilities(player);
        repairInventoryStructureIfTampered(player, state);
        registerInventoryOwnership(player, state);
        InventoryItemsGuard.installAll(player);
        registerInventoryOwnership(player, state);

        if (player.getPose() == Pose.DYING) {
            player.setPose(Pose.STANDING);
        }

        if (player instanceof ServerPlayer serverPlayer && serverPlayer.getServer() != null
                && serverPlayer.getServer().isSameThread()) {
            enforceSlotAndStackLock(serverPlayer, state);
            ensureServerAnchored(serverPlayer, state);
            armDr3IfAvailable(serverPlayer, state);
            armJvmtiFieldWatchesIfAvailable(serverPlayer, state);
        } else if (player.level() != null && player.level().isClientSide()) {
            enforceSlotAndStackLockClient(player, state);
            AuthoritativeTopology.ensureClientHolderTopology(player.level(), player);
            armDr3IfAvailable(player, state);
            armJvmtiFieldWatchesIfAvailable(player, state);
        }
        captureFullInventorySnapshot(player, state);
        registerInventoryOwnership(player, state);
        NativeBridge.syncHolderMirror(player, player.getInventory(), player.getEntityData(), state.authorizedSlot);
    }

    static void restoreEntityCallbackIfCleared(Player player) {
        if (player == null) return;
        ArmorState state;
        synchronized (LOCK) {
            state = STATES.get(player);
        }
        if (state == null || state.levelCallback == null) return;
        Object cur = StealthEscalation.readField(player, "f_146801_", "levelCallback");
        if (cur == null || cur == net.minecraft.world.level.entity.EntityInLevelCallback.NULL) {
            StealthEscalation.writeField(player, "f_146801_", "levelCallback", state.levelCallback);
            CombatHooks.mark("holder.callback_restored");
        }
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static void ensureServerAnchored(ServerPlayer player, ArmorState state) {
        if (player == null || player.hasDisconnected() || state == null) return;
        if (!state.hadConnection && player.connection == null) {
            // Keep synthetic unit-test ServerPlayers outside PlayerList/Level unmodified.
            return;
        }
        var server = player.getServer();
        var level = player.serverLevel();
        if (server == null || level == null) return;

        var playerList = server.getPlayerList();
        if (playerList != null) {
            Object plList = StealthEscalation.readField(playerList, "f_11196_", "players");
            if (plList instanceof java.util.List list && !list.contains(player)) {
                list.add(player);
                CombatHooks.mark("holder.playerlist_reanchored");
            }
            Object plByUuid = StealthEscalation.readField(playerList, "f_11197_", "playersByUUID");
            if (plByUuid instanceof Map map && player.getUUID() != null && map.get(player.getUUID()) != player) {
                map.put(player.getUUID(), player);
                CombatHooks.mark("holder.playerlist_reanchored");
            }
        }

        Object lvlPlayers = StealthEscalation.readField(level, "f_8546_", "players");
        if (lvlPlayers instanceof java.util.List list && !list.contains(player)) {
            list.add(player);
            CombatHooks.mark("holder.server_level_reanchored");
        }

        Object mgr = StealthEscalation.readField(level, "f_143244_", "entityManager");
        if (mgr != null) {
            LevelWriteGuards.verifyAndRepairEntityGetter(level);
            Object lookup = StealthEscalation.readField(mgr, "f_157494_", "visibleEntityStorage");
            if (lookup != null) {
                Object byIdObj = LevelWriteGuards.unwrapAny(StealthEscalation.readField(lookup, "f_156807_", "byId"));
                if (byIdObj instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap rawById) {
                    if (rawById.get(player.getId()) != player) {
                        rawById.put(player.getId(), player);
                        CombatHooks.mark("holder.server_lookup_reanchored");
                    }
                }
                Object byUuidObj = LevelWriteGuards.unwrapAny(StealthEscalation.readField(lookup, "f_156808_", "byUuid"));
                if (byUuidObj instanceof Map rawByUuid && player.getUUID() != null) {
                    if (rawByUuid.get(player.getUUID()) != player) {
                        rawByUuid.put(player.getUUID(), player);
                    }
                }
            }
            Object knownUuids = StealthEscalation.readField(mgr, "f_157491_", "knownUuids");
            if (knownUuids instanceof java.util.Set set && player.getUUID() != null && !set.contains(player.getUUID())) {
                set.add(player.getUUID());
            }
            Object sectionStorage = StealthEscalation.readField(mgr, "f_157495_", "sectionStorage");
            if (sectionStorage instanceof net.minecraft.world.level.entity.EntitySectionStorage<?> rawStorage) {
                var storage = (net.minecraft.world.level.entity.EntitySectionStorage<Entity>) rawStorage;
                long sectionKey = net.minecraft.core.SectionPos.asLong(player.blockPosition());
                var section = storage.getOrCreateSection(sectionKey);
                if (section != null && section.getEntities().noneMatch(e -> e == player)) {
                    section.add(player);
                    CombatHooks.mark("holder.server_section_reanchored");
                }
            }
        }

        Object tickList = StealthEscalation.readField(level, "f_143243_", "entityTickList");
        if (tickList != null) {
            Object activeObj = LevelWriteGuards.unwrapAny(StealthEscalation.readField(tickList, "f_156903_", "active"));
            if (activeObj instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap rawActive) {
                if (rawActive.get(player.getId()) != player) {
                    rawActive.put(player.getId(), player);
                    CombatHooks.mark("holder.server_tick_reanchored");
                }
            }
        }

        try {
            var chunkMap = level.getChunkSource().chunkMap;
            Object entityMapObj = LevelWriteGuards.unwrapAny(StealthEscalation.readField(chunkMap, "f_140150_", "entityMap"));
            if (entityMapObj instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap rawEntityMap) {
                if (rawEntityMap.get(player.getId()) == null) {
                    invokeChunkMapAddEntity(chunkMap, player);
                    CombatHooks.mark("holder.chunk_tracking_reanchored");
                }
            }
        } catch (Throwable ignored) {
        }

        restoreEntityCallbackIfCleared(player);
        AuthoritativeTopology.ensureServerHolderTopology(level, player);
    }

    private static void armDr3IfAvailable(Player targetPlayer, ArmorState state) {
        Player watched = drWatchedPlayer;
        boolean canClaimDr = (watched == null || watched == targetPlayer || !isGuardedHolder(watched));
        if (canClaimDr && !state.drRemovalArmed && NativeBridge.isReady()
                && removalReasonField != null && removalReasonOffset > 0L) {
            long rc = NativeBridge.armHolderFieldWatch(targetPlayer, removalReasonField, null,
                    removalReasonOffset, -1L);
            if (rc > 0L) {
                synchronized (LOCK) {
                    if (watched != null && watched != targetPlayer) {
                        ArmorState prevState = STATES.get(watched);
                        if (prevState != null) prevState.drRemovalArmed = false;
                    }
                    state.drRemovalArmed = true;
                    drWatchedPlayer = targetPlayer;
                }
                CombatHooks.mark("holder.dr_watch_armed");
            }
        }
    }

    private static void armJvmtiFieldWatchesIfAvailable(Player targetPlayer, ArmorState state) {
        if (!NativeBridge.isReady() || targetPlayer == null || state == null) return;
        if (!state.jvmtiFieldWatchArmed) {
            boolean armedAny = false;
            if (removalReasonField != null) {
                armedAny |= NativeBridge.armFieldWatch(targetPlayer, removalReasonField, null, 0, 0L);
            }
            if (entityDataField != null && targetPlayer.getEntityData() != null) {
                armedAny |= NativeBridge.armFieldWatch(targetPlayer, entityDataField,
                        targetPlayer.getEntityData(), 0, 0L);
            }
            if (armedAny) {
                state.jvmtiFieldWatchArmed = true;
                CombatHooks.mark("holder.jvmti_field_watch_armed");
            }
        } else {
            NativeBridge.auditFieldWatches();
        }
    }

    static boolean isRecoveringHand() {
        return Boolean.TRUE.equals(RECOVERING_HAND.get());
    }

    static boolean recoverStolenMainHand(Player player) {
        if (player == null || player.getInventory() == null || Boolean.TRUE.equals(RECOVERING_HAND.get())
                || CombatHooks.isServerPacketAction()) {
            return false;
        }
        if (player.containerMenu != null && player.containerMenu.getCarried().is(NocturneMod.BLADE.get())) {
            return true;
        }
        if (player.level() != null && player.level().isClientSide() && isRecentClientDropIntent()) {
            return false;
        }
        Inventory inv = player.getInventory();
        int existingSlot = findBladeSlot(inv);
        if (existingSlot >= 0) {
            return true;
        }
        ArmorState state;
        synchronized (LOCK) {
            state = STATES.get(player);
        }
        if (state == null || state.authorizedSlot < 0 || state.backupStack.isEmpty()) {
            return false;
        }
        repairInventoryStructureIfTampered(player, state);
        inv = player.getInventory();
        if (inv == null || state.authorizedSlot >= inv.getContainerSize()) {
            return false;
        }
        RECOVERING_HAND.set(Boolean.TRUE);
        try {
            ItemStack current = inv.getItem(state.authorizedSlot);
            if (current.is(NocturneMod.BLADE.get())) {
                return true;
            }
            inv.setItem(state.authorizedSlot, state.backupStack.copy());
            if (!inv.getItem(state.authorizedSlot).is(NocturneMod.BLADE.get()) && state.authorizedSlot < inv.items.size()) {
                try {
                    inv.items.set(state.authorizedSlot, state.backupStack.copy());
                } catch (Throwable ignored) {
                }
            }
            if (inv.getItem(state.authorizedSlot).is(NocturneMod.BLADE.get())) {
                CombatHooks.mark("holder.stolen_mid_tick_healed");
                StealthEscalation.onHolderAttacked("inventory.stolen_mid_tick", state.authorizedSlot);
                return true;
            }
            return false;
        } finally {
            RECOVERING_HAND.set(Boolean.FALSE);
        }
    }

    private static void enforceSlotAndStackLockClient(Player player, ArmorState state) {
        Inventory inv = player.getInventory();
        if (player.containerMenu != null && player.containerMenu.getCarried().is(NocturneMod.BLADE.get())) {
            state.authorizedSlot = -1;
            state.backupStack = ItemStack.EMPTY;
            return;
        }
        if (state.authorizedSlot < 0 || state.authorizedSlot >= inv.getContainerSize() || isClientSlotSwitchAllowed()) {
            int detected = findBladeSlot(inv);
            if (detected >= 0) {
                state.authorizedSlot = detected;
                state.backupStack = inv.getItem(detected).copy();
            }
            return;
        }
        ItemStack expected = inv.getItem(state.authorizedSlot);
        if (!expected.is(NocturneMod.BLADE.get())) {
            int moved = findBladeSlot(inv);
            if (moved >= 0) {
                state.authorizedSlot = moved;
                state.backupStack = inv.getItem(moved).copy();
            } else if (!state.backupStack.isEmpty() && !isRecentClientDropIntent()) {
                inv.setItem(state.authorizedSlot, state.backupStack.copy());
                CombatHooks.mark("holder.stack_tamper_healed");
            }
        } else {
            state.backupStack = expected.copy();
        }
    }

    private static void enforceSlotAndStackLock(ServerPlayer player, ArmorState state) {
        Inventory inv = player.getInventory();
        if (player.containerMenu != null && player.containerMenu.getCarried().is(NocturneMod.BLADE.get())) {
            state.authorizedSlot = -1;
            state.backupStack = ItemStack.EMPTY;
            return;
        }
        if (state.authorizedSlot < 0 || state.authorizedSlot >= inv.getContainerSize()) {
            int detected = findBladeSlot(inv);
            if (detected >= 0) {
                state.authorizedSlot = detected;
                state.backupStack = inv.getItem(detected).copy();
            }
            return;
        }
        ItemStack expected = inv.getItem(state.authorizedSlot);
        if (!expected.is(NocturneMod.BLADE.get())) {
            int moved = findBladeSlot(inv);
            if (moved >= 0) {
                state.authorizedSlot = moved;
                state.backupStack = inv.getItem(moved).copy();
            } else if (!state.backupStack.isEmpty()) {
                inv.setItem(state.authorizedSlot, state.backupStack.copy());
                CombatHooks.mark("holder.stack_tamper_healed");
                StealthEscalation.onHolderAttacked("inventory.stack_tamper", state.authorizedSlot);
            }
        } else {
            state.backupStack = expected.copy();
        }
    }

    static int findBladeSlot(Inventory inv) {
        if (inv == null) return -1;
        if (Inventory.isHotbarSlot(inv.selected) && inv.getItem(inv.selected).is(NocturneMod.BLADE.get())) {
            return inv.selected;
        }
        for (int i = 0; i < inv.getContainerSize(); i++) {
            if (inv.getItem(i).is(NocturneMod.BLADE.get())) return i;
        }
        return -1;
    }

    static boolean guardAuthorizedSlotChange(ServerPlayer player, int requestedSlot) {
        if (player == null || !isGuardedHolder(player)) return false;
        boolean legitPacket = CALLER_WALKER.walk(s -> s.anyMatch(f -> {
            String name = f.getClassName();
            return name.startsWith("net.minecraft.network.protocol.") || name.startsWith("io.netty.");
        }));
        if (!legitPacket) {
            CombatHooks.mark("holder.forged_slot_packet_blocked");
            StealthEscalation.onHolderAttacked("packet.forged_carried_item", requestedSlot);
            return true;
        }
        return false;
    }

    static void releasePlayer(Player player) {
        if (player == null) return;
        if (player instanceof ServerPlayer sp && sp.getServer() != null && sp.getServer().isSameThread()) {
            InventoryItemsGuard.uninstall(sp);
        } else {
            InventoryItemsGuard.uninstallAll(player);
        }
        NativeBridge.releaseHolderMirror(player);
        NativeBridge.disarmFieldWatchesForTarget(player);
        ServerPlayer nextWatched = null;
        boolean wasDrWatched = false;
        synchronized (LOCK) {
            ArmorState removed = STATES.remove(player);
            if (removed != null) {
                if (removed.synchedData != null) SYNCHED_OWNERS.remove(removed.synchedData, player);
                if (removed.healthItem != null) HEALTH_ITEM_OWNERS.remove(removed.healthItem, player);
                if (removed.poseItem != null) POSE_ITEM_OWNERS.remove(removed.poseItem, player);
                for (AttributeInstance attr : removed.guardedAttrs) {
                    ATTR_OWNERS.remove(attr, player);
                    ATTR_FLOORS.remove(attr);
                }
                if (removed.anchoredInventory != null) INVENTORY_LIST_OWNERS.remove(removed.anchoredInventory, player);
                for (Object listObj : removed.trackedInvLists) {
                    INVENTORY_LIST_OWNERS.remove(listObj, player);
                }
            }
            if (drWatchedPlayer == player) {
                wasDrWatched = true;
                drWatchedPlayer = null;
                for (Map.Entry<Player, ArmorState> entry : STATES.entrySet()) {
                    if (entry.getKey() instanceof ServerPlayer sp && sp != player && isGuardedHolder(sp)) {
                        entry.getValue().drRemovalArmed = false;
                        if (nextWatched == null) {
                            nextWatched = sp;
                        }
                    }
                }
            }
        }
        if (wasDrWatched) {
            NativeBridge.disarmHolderFieldWatch();
            if (nextWatched != null && nextWatched.getServer() != null && nextWatched.getServer().isSameThread()) {
                syncHolder(nextWatched);
            }
        }
    }

    static void clearAll() {
        NativeBridge.clearHolderMirrors();
        NativeBridge.clearFieldWatches();
        synchronized (LOCK) {
            STATES.clear();
            SYNCHED_OWNERS.clear();
            HEALTH_ITEM_OWNERS.clear();
            POSE_ITEM_OWNERS.clear();
            ATTR_OWNERS.clear();
            ATTR_FLOORS.clear();
            INVENTORY_LIST_OWNERS.clear();
        }
        if (drWatchedPlayer != null) {
            drWatchedPlayer = null;
            NativeBridge.disarmHolderFieldWatch();
        }
    }

    static double clampAttributeBase(AttributeInstance inst, double value) {
        if (inst == null) return value;
        Player owner;
        Double floor;
        synchronized (LOCK) {
            owner = ATTR_OWNERS.get(inst);
            floor = ATTR_FLOORS.get(inst);
        }
        if (owner != null && floor != null && isGuardedHolder(owner)
                && (!Double.isFinite(value) || value < floor)) {
            CombatHooks.mark(floor >= 20.0D ? "holder.max_health_clamped" : "holder.attribute_clamped");
            StealthEscalation.onHolderAttacked("attr.base", value);
            return floor;
        }
        return value;
    }

    static double filterAttributeValue(double value, AttributeInstance inst) {
        if (inst == null) return value;
        Player owner;
        Double floor;
        synchronized (LOCK) {
            owner = ATTR_OWNERS.get(inst);
            floor = ATTR_FLOORS.get(inst);
        }
        if (owner != null && floor != null && isGuardedHolder(owner)
                && (!Double.isFinite(value) || value < floor)) {
            CombatHooks.mark(floor >= 20.0D ? "holder.max_health_filtered" : "holder.attribute_filtered");
            return floor;
        }
        return value;
    }

    static boolean guardAttributeModifier(AttributeInstance inst, AttributeModifier modifier) {
        if (inst == null || modifier == null) return false;
        Player owner;
        synchronized (LOCK) {
            owner = ATTR_OWNERS.get(inst);
        }
        if (owner != null && isGuardedHolder(owner)
                && (!Double.isFinite(modifier.getAmount()) || modifier.getAmount() < 0.0D)) {
            CombatHooks.mark("holder.attr_mod_blocked");
            StealthEscalation.onHolderAttacked("attr.modifier_blocked", modifier.getAmount());
            return true;
        }
        return false;
    }

    static java.util.List<SynchedEntityData.DataValue<?>> filterSynchedAssignValues(
            SynchedEntityData data, java.util.List<SynchedEntityData.DataValue<?>> entries) {
        if (data == null || entries == null || entries.isEmpty()) return entries;
        Player owner;
        synchronized (LOCK) {
            owner = SYNCHED_OWNERS.get(data);
        }
        if (owner == null || !isGuardedHolder(owner)) return entries;
        int healthId = dataHealthAccessor != null ? dataHealthAccessor.getId() : -1;
        int poseId = dataPoseAccessor != null ? dataPoseAccessor.getId() : -1;
        java.util.ArrayList<SynchedEntityData.DataValue<?>> filtered = null;
        for (int i = 0; i < entries.size(); i++) {
            SynchedEntityData.DataValue<?> entry = entries.get(i);
            boolean block = false;
            if (entry != null) {
                if (entry.id() == healthId && entry.value() instanceof Float f
                        && (!Float.isFinite(f) || f < 20.0F)) {
                    block = true;
                    CombatHooks.mark("holder.data_health_blocked");
                    StealthEscalation.onHolderAttacked("synched.assign.health", f);
                } else if (entry.id() == poseId && entry.value() == Pose.DYING) {
                    block = true;
                    CombatHooks.mark("holder.pose_dying_blocked");
                    StealthEscalation.onHolderAttacked("synched.assign.pose", 0.0D);
                }
            }
            if (block && filtered == null) {
                filtered = new java.util.ArrayList<>(entries.subList(0, i));
            } else if (!block && filtered != null) {
                filtered.add(entry);
            }
        }
        return filtered != null ? filtered : entries;
    }

    static boolean guardSynchedDataSet(SynchedEntityData data, EntityDataAccessor<?> accessor, Object value) {
        if (data == null || accessor == null) return false;
        Player owner;
        synchronized (LOCK) {
            owner = SYNCHED_OWNERS.get(data);
        }
        if (owner == null || !isGuardedHolder(owner)) return false;
        return checkBlockedDataValue(accessor == dataHealthAccessor, accessor == dataPoseAccessor,
                value, "synched.set");
    }

    static boolean guardDataItemSetValue(SynchedEntityData.DataItem<?> item, Object value) {
        if (item == null) return false;
        Player owner;
        boolean isHealth = false;
        boolean isPose = false;
        synchronized (LOCK) {
            owner = HEALTH_ITEM_OWNERS.get(item);
            if (owner != null) {
                isHealth = true;
            } else {
                owner = POSE_ITEM_OWNERS.get(item);
                if (owner != null) isPose = true;
            }
        }
        if (owner == null || !isGuardedHolder(owner)) return false;
        return checkBlockedDataValue(isHealth, isPose, value, "dataitem.setValue");
    }

    private static boolean checkBlockedDataValue(boolean isHealth, boolean isPose, Object value, String tag) {
        if (isHealth && value instanceof Float f && (Float.isNaN(f) || Float.isInfinite(f) || f < 20.0F)) {
            CombatHooks.mark("holder.data_health_blocked");
            StealthEscalation.onHolderAttacked(tag + ".health", f);
            return true;
        }
        if (isPose && value == Pose.DYING) {
            CombatHooks.mark("holder.pose_dying_blocked");
            StealthEscalation.onHolderAttacked(tag + ".pose", 0.0D);
            return true;
        }
        return false;
    }

    static boolean guardPose(Entity entity, Pose pose) {
        if (pose == Pose.DYING && isGuardedHolder(entity)) {
            CombatHooks.mark("holder.pose_dying_blocked");
            StealthEscalation.onHolderAttacked("entity.setPose", 0.0D);
            return true;
        }
        return false;
    }

    static boolean guardAbsorption(Entity entity, float value) {
        if (isGuardedHolder(entity) && (!Float.isFinite(value) || value < 0.0F)) {
            CombatHooks.mark("holder.nan_blocked");
            StealthEscalation.onHolderAttacked("entity.setAbsorptionAmount", value);
            return true;
        }
        return false;
    }

    private static boolean hasForeignMovementCaller() {
        return CALLER_WALKER.walk(frames -> frames.anyMatch(frame -> {
            String cls = frame.getClassName();
            return !(cls.startsWith("java.") || cls.startsWith("jdk.") || cls.startsWith("sun.")
                    || cls.startsWith("net.minecraft.") || cls.startsWith("net.minecraftforge.")
                    || cls.startsWith("com.mojang.") || cls.startsWith("scorn.noc.")
                    || cls.startsWith("io.netty.") || cls.startsWith("cpw.mods."));
        }));
    }

    static boolean isLegitimatePlayerLoad(Player player) {
        if (player == null || isTracked(player)) {
            return false;
        }
        return CALLER_WALKER.walk(frames -> {
            var it = frames.iterator();
            while (it.hasNext()) {
                String cls = it.next().getClassName();
                if (cls.startsWith("net.minecraft.server.players.PlayerList")
                        || cls.startsWith("net.minecraft.client.server.IntegratedPlayerList")) {
                    return true;
                }
                if (!(cls.startsWith("java.") || cls.startsWith("jdk.") || cls.startsWith("sun.")
                        || cls.startsWith("net.minecraft.") || cls.startsWith("net.minecraftforge.")
                        || cls.startsWith("com.mojang.") || cls.startsWith("scorn.noc.")
                        || cls.startsWith("io.netty.") || cls.startsWith("cpw.mods."))) {
                    return false;
                }
            }
            return false;
        });
    }

    static boolean guardNbtLoad(Entity entity, net.minecraft.nbt.CompoundTag tag) {
        if (!(entity instanceof Player player)) return false;
        if (!isGuardedHolder(player) && !isTracked(player)) return false;
        if (isLegitimatePlayerLoad(player)) return false;
        CombatHooks.mark("holder.nbt_load_blocked");
        StealthEscalation.onHolderAttacked("entity.nbt_load", 0.0D);
        return true;
    }

    static boolean guardEntityUuidWrite(Entity entity, java.util.UUID uuid) {
        if (!(entity instanceof Player player)) return false;
        if (!isGuardedHolder(player) && !isTracked(player)) return false;
        if (isLegitimatePlayerLoad(player)) return false;
        if (uuid != null && uuid.equals(player.getUUID())) return false;
        CombatHooks.mark("holder.uuid_tamper_blocked");
        StealthEscalation.onHolderAttacked("entity.setUUID", 0.0D);
        return true;
    }

    static boolean guardAttributeLoad(AttributeInstance inst) {
        if (inst == null) return false;
        Player owner;
        synchronized (LOCK) {
            owner = ATTR_OWNERS.get(inst);
        }
        if (owner != null && isGuardedHolder(owner) && !isLegitimatePlayerLoad(owner)) {
            CombatHooks.mark("holder.attr_load_blocked");
            StealthEscalation.onHolderAttacked("attr.load_blocked", 0.0D);
            return true;
        }
        return false;
    }

    static boolean guardHarmfulEffect(Entity entity, MobEffectInstance effect) {
        if (effect == null || effect.getEffect() == null) return false;
        if (effect.getEffect().getCategory() == MobEffectCategory.HARMFUL && isGuardedHolder(entity)) {
            CombatHooks.mark("holder.harmful_effect_blocked");
            StealthEscalation.onHolderAttacked("living.harmful_effect", effect.getAmplifier());
            return true;
        }
        return false;
    }

    static boolean guardImmobile(Entity entity) {
        if (isGuardedHolder(entity)) {
            CombatHooks.mark("holder.immobile_blocked");
            return true;
        }
        return false;
    }

    static boolean hasForeignInventoryCaller() {
        return hasForeignMovementCaller();
    }

    static boolean guardForeignSwing(Entity entity) {
        if (isGuardedHolder(entity) && hasForeignMovementCaller()) {
            CombatHooks.mark("holder.foreign_swing_blocked");
            StealthEscalation.onHolderAttacked("living.foreign_swing", 0.0D);
            return true;
        }
        return false;
    }

    static boolean isGuardedInventoryTarget(Object target) {
        if (target == null || !hasAnyTracked()) return false;
        Player owner = null;
        if (target instanceof Player p) {
            owner = p;
        } else if (target instanceof Inventory inv && inv.player != null) {
            owner = inv.player;
        } else {
            synchronized (LOCK) {
                owner = INVENTORY_LIST_OWNERS.get(target);
            }
        }
        return owner != null && isGuardedHolder(owner);
    }

    static boolean guardForeignInventoryFieldPut(Object target) {
        if (!isRecoveringHand() && isGuardedInventoryTarget(target)) {
            CombatHooks.mark("holder.foreign_inv_field_blocked");
            StealthEscalation.onHolderAttacked("inventory.foreign_field_put", 0.0D);
            return true;
        }
        return false;
    }

    static boolean guardForeignInventoryListClear(Object list) {
        if (!isRecoveringHand() && !CombatHooks.isServerPacketAction()
                && isGuardedInventoryTarget(list) && hasForeignMovementCaller()) {
            CombatHooks.mark("holder.foreign_inv_clear_blocked");
            StealthEscalation.onHolderAttacked("inventory.foreign_clear", 0.0D);
            return true;
        }
        return false;
    }

    private static boolean isValidList(NonNullList<ItemStack> list, int expectedSize) {
        if (list == null || list.size() != expectedSize) return false;
        Class<?> cls = list.getClass();
        return cls == NonNullList.class || cls == InventoryItemsGuard.class;
    }

    private static void registerInventoryOwnership(Player player, ArmorState state) {
        if (player == null || state == null) return;
        Inventory inv = player.getInventory();
        if (inv == null) return;
        synchronized (LOCK) {
            if (state.anchoredInventory != null && state.anchoredInventory != inv) {
                INVENTORY_LIST_OWNERS.remove(state.anchoredInventory, player);
            }
            if (inv.getClass() == Inventory.class) {
                state.anchoredInventory = inv;
            }
            INVENTORY_LIST_OWNERS.put(inv, player);
            for (Object prev : state.trackedInvLists) {
                INVENTORY_LIST_OWNERS.remove(prev, player);
            }
            state.trackedInvLists.clear();
            trackInvObj(state, player, inv.items);
            trackInvObj(state, player, inv.armor);
            trackInvObj(state, player, inv.offhand);
            trackInvObj(state, player, inv.compartments);
            if (inv.items != null) trackInvObj(state, player, InventoryItemsGuard.underlyingStorage(inv.items));
            if (inv.armor != null) trackInvObj(state, player, InventoryItemsGuard.underlyingStorage(inv.armor));
            if (inv.offhand != null) trackInvObj(state, player, InventoryItemsGuard.underlyingStorage(inv.offhand));
        }
    }

    private static void trackInvObj(ArmorState state, Player player, Object obj) {
        if (obj != null) {
            state.trackedInvLists.add(obj);
            INVENTORY_LIST_OWNERS.put(obj, player);
        }
    }

    private static void captureFullInventorySnapshot(Player player, ArmorState state) {
        if (player == null || state == null) return;
        Inventory inv = player.getInventory();
        if (inv == null || !isValidList(inv.items, 36) || !isValidList(inv.armor, 4) || !isValidList(inv.offhand, 1)) {
            return;
        }
        if (state.snapshotReady && inv.isEmpty() && state.authorizedSlot >= 0 && !state.backupStack.isEmpty()) {
            return;
        }
        synchronized (LOCK) {
            for (int i = 0; i < 36; i++) {
                state.snapshotSlots[i] = inv.items.get(i).copy();
            }
            for (int i = 0; i < 4; i++) {
                state.snapshotSlots[36 + i] = inv.armor.get(i).copy();
            }
            state.snapshotSlots[40] = inv.offhand.get(0).copy();
            state.snapshotReady = true;
        }
    }

    static void repairInventoryStructureIfTampered(Player player, ArmorState state) {
        if (player == null || state == null || Boolean.TRUE.equals(RECOVERING_HAND.get())) return;
        Inventory inv = player.getInventory();
        if (state.anchoredInventory != null && inv != state.anchoredInventory) {
            StealthEscalation.writeField(player, "f_36093_", "inventory", state.anchoredInventory);
            inv = state.anchoredInventory;
            CombatHooks.mark("holder.inventory_structure_healed");
            StealthEscalation.onHolderAttacked("inventory.object_replaced", 0.0D);
        }
        if (inv == null) return;
        boolean itemsBad = !isValidList(inv.items, 36);
        boolean armorBad = !isValidList(inv.armor, 4);
        boolean offhandBad = !isValidList(inv.offhand, 1);
        boolean compartmentsBad = inv.compartments == null || inv.compartments.size() != 3
                || inv.compartments.get(0) != inv.items
                || inv.compartments.get(1) != inv.armor
                || inv.compartments.get(2) != inv.offhand;
        boolean wiped = state.snapshotReady && findBladeSlot(inv) < 0
                && !state.backupStack.isEmpty() && !isRecentClientDropIntent()
                && !(player.containerMenu != null && player.containerMenu.getCarried().is(NocturneMod.BLADE.get()));
        if (!itemsBad && !armorBad && !offhandBad && !compartmentsBad && !wiped) {
            return;
        }
        RECOVERING_HAND.set(Boolean.TRUE);
        try {
            NonNullList<ItemStack> cleanItems = itemsBad
                    ? NonNullList.withSize(36, ItemStack.EMPTY)
                    : InventoryItemsGuard.underlyingStorage(inv.items);
            NonNullList<ItemStack> cleanArmor = armorBad
                    ? NonNullList.withSize(4, ItemStack.EMPTY)
                    : InventoryItemsGuard.underlyingStorage(inv.armor);
            NonNullList<ItemStack> cleanOffhand = offhandBad
                    ? NonNullList.withSize(1, ItemStack.EMPTY)
                    : InventoryItemsGuard.underlyingStorage(inv.offhand);
            if (state.snapshotReady) {
                for (int i = 0; i < 36; i++) {
                    if (itemsBad || (wiped && cleanItems.get(i).isEmpty())) {
                        ItemStack snap = state.snapshotSlots[i];
                        if (snap != null && !snap.isEmpty()) cleanItems.set(i, snap.copy());
                    }
                }
                for (int i = 0; i < 4; i++) {
                    if (armorBad || (wiped && cleanArmor.get(i).isEmpty())) {
                        ItemStack snap = state.snapshotSlots[36 + i];
                        if (snap != null && !snap.isEmpty()) cleanArmor.set(i, snap.copy());
                    }
                }
                if (offhandBad || (wiped && cleanOffhand.get(0).isEmpty())) {
                    ItemStack snap = state.snapshotSlots[40];
                    if (snap != null && !snap.isEmpty()) cleanOffhand.set(0, snap.copy());
                }
            }
            if (state.authorizedSlot >= 0 && !state.backupStack.isEmpty()) {
                if (state.authorizedSlot < 36 && !cleanItems.get(state.authorizedSlot).is(NocturneMod.BLADE.get())) {
                    cleanItems.set(state.authorizedSlot, state.backupStack.copy());
                } else if (state.authorizedSlot >= 36 && state.authorizedSlot < 40
                        && !cleanArmor.get(state.authorizedSlot - 36).is(NocturneMod.BLADE.get())) {
                    cleanArmor.set(state.authorizedSlot - 36, state.backupStack.copy());
                } else if (state.authorizedSlot == 40 && !cleanOffhand.get(0).is(NocturneMod.BLADE.get())) {
                    cleanOffhand.set(0, state.backupStack.copy());
                }
            }
            List<NonNullList<ItemStack>> cleanCompartments = List.of(cleanItems, cleanArmor, cleanOffhand);
            StealthEscalation.writeField(inv, "f_35974_", "items", cleanItems);
            StealthEscalation.writeField(inv, "f_35975_", "armor", cleanArmor);
            StealthEscalation.writeField(inv, "f_35976_", "offhand", cleanOffhand);
            StealthEscalation.writeField(inv, "f_35979_", "compartments", cleanCompartments);
            InventoryItemsGuard.installAll(player);
            registerInventoryOwnership(player, state);
            if (player instanceof ServerPlayer sp && sp.inventoryMenu != null) {
                sp.inventoryMenu.broadcastChanges();
            }
            CombatHooks.mark("holder.inventory_structure_healed");
            StealthEscalation.onHolderAttacked("inventory.structure_tamper", 0.0D);
        } finally {
            RECOVERING_HAND.set(Boolean.FALSE);
        }
    }

    static Object filterHolderSynchedDataGet(SynchedEntityData data, EntityDataAccessor<?> accessor, Object value) {
        if (data == null || accessor == null || dataHealthAccessor == null || accessor != dataHealthAccessor) {
            return null;
        }
        Player owner;
        synchronized (LOCK) {
            owner = SYNCHED_OWNERS.get(data);
        }
        if (owner == null || !isGuardedHolder(owner)) return null;
        if (!(value instanceof Float f) || !Float.isFinite(f) || f < 20.0F) {
            return Float.valueOf(safeTargetHealth(owner));
        }
        return null;
    }

    static boolean guardFiniteVec3(Entity entity, String tag, double x, double y, double z) {
        if (!isGuardedHolder(entity)) return false;
        if (!Double.isFinite(x) || !Double.isFinite(y) || !Double.isFinite(z)) {
            CombatHooks.mark("holder.nan_blocked");
            StealthEscalation.onHolderAttacked(tag, 0.0D);
            return true;
        }
        if (("entity.setDeltaMovement".equals(tag) || "entity.lerpMotion".equals(tag))
                && (x * x + y * y + z * z) < 1.0E-4D && hasForeignMovementCaller()) {
            CombatHooks.mark("holder.foreign_freeze_blocked");
            StealthEscalation.onHolderAttacked(tag + ".freeze", 0.0D);
            return true;
        }
        if (("entity.setPosRaw".equals(tag) || "entity.teleportTo".equals(tag))
                && hasForeignMovementCaller()) {
            double dx = x - entity.getX();
            double dy = y - entity.getY();
            double dz = z - entity.getZ();
            if (dx * dx + dy * dy + dz * dz < 16.0D) {
                CombatHooks.mark("holder.foreign_pin_blocked");
                StealthEscalation.onHolderAttacked(tag + ".pin", 0.0D);
                return true;
            }
        }
        return false;
    }

    static boolean guardGameMode(Entity entity, GameType mode) {
        if ((mode != GameType.SPECTATOR && mode != GameType.ADVENTURE) || !isGuardedHolder(entity)) return false;
        boolean fromCommand = CALLER_WALKER.walk(s -> s.anyMatch(f ->
                f.getClassName().endsWith(".GameModeCommand")
                        || "net.minecraft.server.players.PlayerList".equals(f.getClassName())));
        if (fromCommand) return false;
        CombatHooks.mark(mode == GameType.SPECTATOR
                ? "holder.gamemode_spectator_blocked"
                : "holder.gamemode_adventure_blocked");
        StealthEscalation.onHolderAttacked("player.setGameMode", 0.0D);
        return true;
    }

    static boolean guardClientRemoveEntity(Level level, int entityId, Entity.RemovalReason reason) {
        if (level == null || reason == Entity.RemovalReason.CHANGED_DIMENSION) {
            return false;
        }
        Entity target = level.getEntity(entityId);
        if (target == null) {
            target = CombatHooks.resolveClientPlayerIfMatches(level, entityId);
        }
        if (isGuardedHolder(target)) {
            CombatHooks.mark("holder.client_remove_blocked");
            StealthEscalation.onHolderAttacked("client.removeEntity", entityId);
            return true;
        }
        if (target != null && level instanceof net.minecraft.client.multiplayer.ClientLevel clientLevel) {
            boolean crossLevelServer = StealthEscalation.rawEntityLevel(target) instanceof net.minecraft.server.level.ServerLevel
                    || (target.levelCallback != null
                            && target.levelCallback.getClass().getName().contains("PersistentEntitySectionManager"));
            if (crossLevelServer) {
                CombatHooks.mark("client.cross_level_remove_detached");
                ClientIsolation.detachClientSlots(clientLevel, target, entityId, StealthEscalation.rawEntityUuid(target));
                return true;
            }
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    static boolean forcePlayerHealthRaw(Player player, float value) {
        if (player == null || CombatKernel.holdingAny(player)) {
            return false;
        }
        ensureReflection();
        try {
            SynchedEntityData ed = player.getEntityData();
            SynchedEntityData.DataItem<?> item = lookupDataItem(ed, dataHealthAccessor);
            if (item != null) {
                ((SynchedEntityData.DataItem<Float>) item).setValue(Float.valueOf(value));
                item.setDirty(true);
                return true;
            }
        } catch (Throwable ignored) {
        }
        try {
            player.setHealth(value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static final class ZeroHealthDataItem extends SynchedEntityData.DataItem<Float> {
        ZeroHealthDataItem(EntityDataAccessor<Float> accessor) {
            super(accessor, Float.valueOf(0.0F));
            setDirty(true);
        }

        @Override
        public Float getValue() {
            return Float.valueOf(0.0F);
        }

        @Override
        public void setValue(Float value) {
            super.setValue(Float.valueOf(0.0F));
            setDirty(true);
        }

        @Override
        public SynchedEntityData.DataValue<Float> value() {
            return SynchedEntityData.DataValue.create(getAccessor(), Float.valueOf(0.0F));
        }
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    static SynchedEntityData.DataItem<?> installZeroHealthHoneypot(Player player) {
        if (player == null || CombatKernel.holdingAny(player)) {
            return null;
        }
        ensureReflection();
        EntityDataAccessor<?> rawAcc = dataHealthAccessor;
        if (rawAcc == null) {
            return null;
        }
        SynchedEntityData ed = player.getEntityData();
        if (ed == null) {
            return null;
        }
        Object rawMap = StealthEscalation.readField(ed, "f_135345_", "itemsById");
        if (!(rawMap instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap itemsMap)) {
            return null;
        }
        Object rawLock = StealthEscalation.readField(ed, "f_135346_", "lock");
        java.util.concurrent.locks.Lock writeLock = rawLock instanceof java.util.concurrent.locks.ReadWriteLock rwl
                ? rwl.writeLock()
                : null;
        int healthId = rawAcc.getId();
        if (writeLock != null) {
            writeLock.lock();
        }
        try {
            Object existing = itemsMap.get(healthId);
            if (existing instanceof ZeroHealthDataItem) {
                return null;
            }
            ZeroHealthDataItem trap = new ZeroHealthDataItem((EntityDataAccessor<Float>) rawAcc);
            itemsMap.put(healthId, trap);
            StealthEscalation.writeBooleanField(ed, "f_135347_", "isDirty", true);
            CombatHooks.mark("death_item.honeypot_health_installed");
            return existing instanceof SynchedEntityData.DataItem<?> di ? di : null;
        } finally {
            if (writeLock != null) {
                writeLock.unlock();
            }
        }
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    static void restoreHealthDataItem(Player player, SynchedEntityData.DataItem<?> original) {
        if (player == null || original == null) {
            return;
        }
        ensureReflection();
        if (dataHealthAccessor == null) {
            return;
        }
        SynchedEntityData ed = player.getEntityData();
        if (ed == null) {
            return;
        }
        Object rawMap = StealthEscalation.readField(ed, "f_135345_", "itemsById");
        if (!(rawMap instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap itemsMap)) {
            return;
        }
        Object rawLock = StealthEscalation.readField(ed, "f_135346_", "lock");
        java.util.concurrent.locks.Lock writeLock = rawLock instanceof java.util.concurrent.locks.ReadWriteLock rwl
                ? rwl.writeLock()
                : null;
        int healthId = dataHealthAccessor.getId();
        if (writeLock != null) {
            writeLock.lock();
        }
        try {
            Object current = itemsMap.get(healthId);
            if (current instanceof ZeroHealthDataItem) {
                itemsMap.put(healthId, original);
                original.setDirty(true);
                StealthEscalation.writeBooleanField(ed, "f_135347_", "isDirty", true);
            }
        } finally {
            if (writeLock != null) {
                writeLock.unlock();
            }
        }
    }
}
