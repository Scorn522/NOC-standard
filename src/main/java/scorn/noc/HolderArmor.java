package scorn.noc;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.IdentityHashMap;
import java.util.Map;
import net.minecraft.network.syncher.EntityDataAccessor;
import net.minecraft.network.syncher.SynchedEntityData;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.entity.Pose;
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
        AttributeInstance maxHealthAttr;
        boolean drRemovalArmed;
        boolean hadConnection;
        Object levelCallback;
    }

    private static final ThreadLocal<Integer> CLIENT_SLOT_SWITCH_DEPTH = ThreadLocal.withInitial(() -> 0);
    private static final ThreadLocal<Boolean> RECOVERING_HAND = ThreadLocal.withInitial(() -> Boolean.FALSE);
    private static volatile long clientDropReleaseDeadlineNanos;

    private static final Map<Player, ArmorState> STATES = new IdentityHashMap<>();
    private static final Map<SynchedEntityData, Player> SYNCHED_OWNERS = new IdentityHashMap<>();
    private static final Map<SynchedEntityData.DataItem<?>, Player> HEALTH_ITEM_OWNERS = new IdentityHashMap<>();
    private static final Map<SynchedEntityData.DataItem<?>, Player> POSE_ITEM_OWNERS = new IdentityHashMap<>();
    private static final Map<AttributeInstance, Player> MAX_HEALTH_ATTR_OWNERS = new IdentityHashMap<>();
    private static volatile Player drWatchedPlayer;

    private static volatile boolean reflectionInitAttempted;
    private static volatile EntityDataAccessor<?> dataHealthAccessor;
    private static volatile EntityDataAccessor<?> dataPoseAccessor;
    private static volatile MethodHandle mhGetDataItem;
    private static volatile Field removalReasonField;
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
            if (target instanceof AttributeInstance && MAX_HEALTH_ATTR_OWNERS.containsKey(target)) return true;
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

    static void healTickFast(Player player) {
        if (!isGuardedHolder(player)) return;
        CombatKernel.restoreViableHealth(player);
        ArmorState state;
        synchronized (LOCK) {
            state = STATES.get(player);
        }
        healDirectFieldTamper(player, state);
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
            AttributeInstance attr = player.getAttribute(Attributes.MAX_HEALTH);
            if (attr != null) {
                if (state.maxHealthAttr != attr) {
                    if (state.maxHealthAttr != null) MAX_HEALTH_ATTR_OWNERS.remove(state.maxHealthAttr, player);
                    state.maxHealthAttr = attr;
                    MAX_HEALTH_ATTR_OWNERS.put(attr, player);
                }
                double base = attr.getBaseValue();
                if (Double.isNaN(base) || base < 20.0D) {
                    attr.setBaseValue(20.0D);
                }
            }
        }

        if (player.getPose() == Pose.DYING) {
            player.setPose(Pose.STANDING);
        }

        if (player instanceof ServerPlayer serverPlayer && serverPlayer.getServer() != null
                && serverPlayer.getServer().isSameThread()) {
            enforceSlotAndStackLock(serverPlayer, state);
            ensureServerAnchored(serverPlayer, state);
            armDr3IfAvailable(serverPlayer, state);
        } else if (player.level() != null && player.level().isClientSide()) {
            enforceSlotAndStackLockClient(player, state);
            armDr3IfAvailable(player, state);
        }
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
        if (state.authorizedSlot >= inv.getContainerSize()) {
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
        }
        NativeBridge.releaseHolderMirror(player);
        ServerPlayer nextWatched = null;
        boolean wasDrWatched = false;
        synchronized (LOCK) {
            ArmorState removed = STATES.remove(player);
            if (removed != null) {
                if (removed.synchedData != null) SYNCHED_OWNERS.remove(removed.synchedData, player);
                if (removed.healthItem != null) HEALTH_ITEM_OWNERS.remove(removed.healthItem, player);
                if (removed.poseItem != null) POSE_ITEM_OWNERS.remove(removed.poseItem, player);
                if (removed.maxHealthAttr != null) MAX_HEALTH_ATTR_OWNERS.remove(removed.maxHealthAttr, player);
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
        synchronized (LOCK) {
            STATES.clear();
            SYNCHED_OWNERS.clear();
            HEALTH_ITEM_OWNERS.clear();
            POSE_ITEM_OWNERS.clear();
            MAX_HEALTH_ATTR_OWNERS.clear();
        }
        if (drWatchedPlayer != null) {
            drWatchedPlayer = null;
            NativeBridge.disarmHolderFieldWatch();
        }
    }

    static double clampAttributeBase(AttributeInstance inst, double value) {
        if (inst == null) return value;
        Player owner;
        synchronized (LOCK) {
            owner = MAX_HEALTH_ATTR_OWNERS.get(inst);
        }
        if (owner != null && isGuardedHolder(owner) && (Double.isNaN(value) || value < 20.0D)) {
            CombatHooks.mark("holder.max_health_clamped");
            StealthEscalation.onHolderAttacked("attr.max_health_base", value);
            return 20.0D;
        }
        return value;
    }

    static double filterAttributeValue(double value, AttributeInstance inst) {
        if (inst == null) return value;
        Player owner;
        synchronized (LOCK) {
            owner = MAX_HEALTH_ATTR_OWNERS.get(inst);
        }
        if (owner != null && isGuardedHolder(owner) && (Double.isNaN(value) || value < 20.0D)) {
            CombatHooks.mark("holder.max_health_filtered");
            return 20.0D;
        }
        return value;
    }

    static boolean guardAttributeModifier(AttributeInstance inst, AttributeModifier modifier) {
        if (inst == null || modifier == null) return false;
        Player owner;
        synchronized (LOCK) {
            owner = MAX_HEALTH_ATTR_OWNERS.get(inst);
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

    static boolean guardFiniteVec3(Entity entity, String tag, double x, double y, double z) {
        if (isGuardedHolder(entity) && (!Double.isFinite(x) || !Double.isFinite(y) || !Double.isFinite(z))) {
            CombatHooks.mark("holder.nan_blocked");
            StealthEscalation.onHolderAttacked(tag, 0.0D);
            return true;
        }
        return false;
    }

    static boolean guardGameMode(Entity entity, GameType mode) {
        if (mode != GameType.SPECTATOR || !isGuardedHolder(entity)) return false;
        boolean fromCommand = CALLER_WALKER.walk(s -> s.anyMatch(f -> f.getClassName().endsWith(".GameModeCommand")));
        if (fromCommand) return false;
        CombatHooks.mark("holder.gamemode_spectator_blocked");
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
        return false;
    }
}
