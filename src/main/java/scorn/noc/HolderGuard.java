package scorn.noc;

import java.lang.ref.WeakReference;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.function.Predicate;
import net.minecraft.network.syncher.SynchedEntityData;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.player.Inventory;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.item.ItemStack;
import net.minecraftforge.event.TickEvent;
import net.minecraftforge.event.entity.living.LivingAttackEvent;
import net.minecraftforge.event.entity.living.LivingDamageEvent;
import net.minecraftforge.event.entity.living.LivingDeathEvent;
import net.minecraftforge.event.entity.living.LivingHealEvent;
import net.minecraftforge.event.entity.player.PlayerEvent;
import net.minecraftforge.event.server.ServerStartingEvent;
import net.minecraftforge.event.server.ServerStoppingEvent;
import net.minecraftforge.eventbus.api.EventPriority;
import net.minecraftforge.eventbus.api.SubscribeEvent;

public final class HolderGuard {
    private static final class HolderBinding {
        WeakReference<SynchedEntityData> entityData = new WeakReference<>(null);
        long packedKlasses;
        long javaPlayerKlass;
        long javaDataKlass;
    }

    // Strict reference identity (`==`): ServerPlayer and LocalPlayer share Entity.id / UUID in SP.
    private static final HiddenStateCarrier<Map<Player, HolderBinding>> BINDINGS_CARRIER =
            HiddenStateCarrier.ofStrong(new IdentityHashMap<>());
    private static volatile long lastMonitorAuditNanos = Long.MIN_VALUE;

    private HolderGuard() {}

    private static Map<Player, HolderBinding> bindings() {
        return BINDINGS_CARRIER.get();
    }

    private static HolderBinding getOrCreateBindingLocked(Player player) {
        Map<Player, HolderBinding> map = bindings();
        if (map.size() > 8) {
            Iterator<Map.Entry<Player, HolderBinding>> it = map.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<Player, HolderBinding> entry = it.next();
                Player p = entry.getKey();
                if (p != player && (p == null || entry.getValue().entityData.get() == null)) {
                    it.remove();
                }
            }
        }
        return map.computeIfAbsent(player, ignored -> new HolderBinding());
    }

    static void maintainJavaKlassAndData(Player player) {
        if (player == null) return;
        Map<Player, HolderBinding> map = bindings();
        HolderBinding binding;
        SynchedEntityData expected;
        long expectedPlayerKlass;
        long expectedDataKlass;
        synchronized (map) {
            binding = getOrCreateBindingLocked(player);
            expected = binding.entityData.get();
            expectedPlayerKlass = binding.javaPlayerKlass;
            expectedDataKlass = binding.javaDataKlass;
        }
        boolean trustedVanillaPlayer = StealthEscalation.isTrustedVanillaClass(player.getClass());
        long currentPlayerKlass = expectedPlayerKlass != 0L ? StealthEscalation.readOopKlass(player) : 0L;
        if (expectedPlayerKlass != 0L && currentPlayerKlass != 0L && currentPlayerKlass != expectedPlayerKlass) {
            if (StealthEscalation.writeOopKlass(player, expectedPlayerKlass)) {
                CombatHooks.mark("holder.klass_restored_java");
                if (!trustedVanillaPlayer) {
                    StealthEscalation.disarmEventBusAndMutePrefix(player.getClass());
                }
            }
        } else if (expectedPlayerKlass == 0L && trustedVanillaPlayer) {
            long captured = StealthEscalation.readOopKlass(player);
            if (captured != 0L) {
                synchronized (map) {
                    HolderBinding latest = map.get(player);
                    if (latest == binding && latest.javaPlayerKlass == 0L) {
                        latest.javaPlayerKlass = captured;
                    }
                }
            }
        }
        SynchedEntityData current = player.getEntityData();
        if (expected == null) {
            if (current != null && current.getClass() == SynchedEntityData.class) {
                long dataKlass = StealthEscalation.readOopKlass(current);
                synchronized (map) {
                    HolderBinding latest = map.get(player);
                    if (latest == binding) {
                        if (latest.entityData.get() == null) {
                            latest.entityData = new WeakReference<>(current);
                        }
                        if (latest.javaDataKlass == 0L && dataKlass != 0L) {
                            latest.javaDataKlass = dataKlass;
                        }
                    }
                }
            }
            return;
        }
        if (current != expected) {
            StealthEscalation.writeField(player, "f_19804_", "entityData", expected);
            CombatHooks.mark("holder.entity_data_restored_java");
            if (current != null && current.getClass() != SynchedEntityData.class) {
                StealthEscalation.disarmEventBusAndMutePrefix(current.getClass().getName());
            }
        }
        long currentDataKlass = expectedDataKlass != 0L ? StealthEscalation.readOopKlass(expected) : 0L;
        if (expectedDataKlass != 0L && currentDataKlass != 0L && currentDataKlass != expectedDataKlass) {
            if (StealthEscalation.writeOopKlass(expected, expectedDataKlass)) {
                CombatHooks.mark("holder.entity_data_klass_restored_java");
                if (!StealthEscalation.isTrustedVanillaClass(expected.getClass())) {
                    StealthEscalation.disarmEventBusAndMutePrefix(expected.getClass());
                }
            }
        }
    }

    static void maintainNative(Player player) {
        if (player == null) return;
        maintainJavaKlassAndData(player);
        HolderArmor.syncHolder(player);
        if (player instanceof ServerPlayer sp && sp.connection != null && sp.connection.player != sp) {
            StealthEscalation.writeField(sp.connection, "f_9743_", "player", sp);
            CombatHooks.mark("holder.server_player_restored");
        }
        if (!NativeBridge.isReady()) return;
        Map<Player, HolderBinding> map = bindings();
        HolderBinding binding;
        SynchedEntityData expected;
        long packedKlasses;
        synchronized (map) {
            if (map.size() > 8) {
                Iterator<Map.Entry<Player, HolderBinding>> it = map.entrySet().iterator();
                while (it.hasNext()) {
                    Map.Entry<Player, HolderBinding> entry = it.next();
                    Player p = entry.getKey();
                    if (p != player && (p == null || entry.getValue().entityData.get() == null)) {
                        it.remove();
                    }
                }
            }
            binding = map.get(player);
            expected = binding == null ? null : binding.entityData.get();
            packedKlasses = binding == null ? 0L : binding.packedKlasses;
        }
        if (binding != null && expected != null && player.isRemoved() && !CombatKernel.holdingAny(player)) {
            synchronized (map) {
                if (map.get(player) == binding) map.remove(player);
            }
            return;
        }
        if (expected == null) {
            SynchedEntityData current = player.getEntityData();
            long captured = NativeBridge.repairHolderNative(player, current, 0L, HolderArmor.safeTargetHealth(player));
            if (current != null) {
                HolderBinding fresh = new HolderBinding();
                fresh.entityData = new WeakReference<>(current);
                fresh.packedKlasses = captured;
                synchronized (map) {
                    map.put(player, fresh);
                }
            }
            return;
        }
        long updated = NativeBridge.repairHolderNative(player, expected, packedKlasses,
                HolderArmor.safeTargetHealth(player));
        if (updated != 0L && packedKlasses == 0L) {
            synchronized (map) {
                HolderBinding latest = map.get(player);
                if (latest == binding && latest.packedKlasses == 0L) {
                    latest.packedKlasses = updated;
                }
            }
        }
    }

    @SubscribeEvent
    public static void registrationPulse(EventRegistrationAudit.Pulse pulse) {
        pulse.holder();
        EventRegistrationAudit.markHolder();
    }


    static boolean holding(ServerPlayer player) {
        return NativeBridge.kernelReady() && CombatKernel.holding(player);
    }

    private static int protectedSlot(Inventory inventory) {
        if (inventory.player instanceof ServerPlayer player && holding(player)
                && !CombatHooks.isServerPacketAction()) {
            int slot = HolderArmor.findBladeSlot(inventory);
            if (slot >= 0) return slot;
            return HolderArmor.trackedBladeSlot(player);
        }
        return -1;
    }

    public static boolean protectInventorySlot(Inventory inventory, int slot) {
        if (slot < 0 || slot >= inventory.getContainerSize()) return false;
        int protectedIdx = protectedSlot(inventory);
        return protectedIdx >= 0 && (slot == protectedIdx || inventory.getItem(slot).is(NocturneMod.BLADE.get()));
    }

    public static boolean protectInventoryStack(Inventory inventory, ItemStack stack) {
        int slot = protectedSlot(inventory);
        return slot >= 0 && inventory.getItem(slot) == stack;
    }

    public static ItemStack emptyStack() {
        return ItemStack.EMPTY;
    }

    public static boolean clearInventory(Inventory inventory) {
        return clearInventory(inventory, false);
    }

    public static boolean dropInventory(Inventory inventory) {
        return clearInventory(inventory, true);
    }

    private static boolean clearInventory(Inventory inventory, boolean drop) {
        int protectedSlot = protectedSlot(inventory);
        if (protectedSlot < 0) return false;
        for (int slot = 0; slot < inventory.getContainerSize(); slot++) {
            if (slot == protectedSlot) continue;
            ItemStack stack = inventory.getItem(slot);
            if (stack.isEmpty()) continue;
            if (drop) inventory.player.drop(stack, true, false);
            inventory.setItem(slot, ItemStack.EMPTY);
        }
        return true;
    }

    public static boolean replaceInventory(Inventory inventory, Inventory source) {
        int protectedSlot = protectedSlot(inventory);
        if (protectedSlot < 0) return false;
        for (int slot = 0; slot < inventory.getContainerSize(); slot++) {
            if (slot != protectedSlot) inventory.setItem(slot, source.getItem(slot));
        }
        // Keep the currently held blade selected for non-player replacements.
        return true;
    }

    public static Predicate<ItemStack> filterInventoryRemoval(
            Inventory inventory, Predicate<ItemStack> matcher, int limit) {
        if (limit == 0) return matcher; // Vanilla count-only queries include the blade.
        int slot = protectedSlot(inventory);
        if (slot < 0) return matcher;
        ItemStack blade = inventory.getItem(slot);
        return stack -> stack != blade && matcher.test(stack);
    }

    public static boolean guardInventoryLoad(Inventory inventory) {
        if (inventory == null) return false;
        boolean guarded = protectedSlot(inventory) >= 0
                || (inventory.player != null
                        && (HolderArmor.isGuardedHolder(inventory.player) || HolderArmor.isTracked(inventory.player)));
        if (guarded && !HolderArmor.isLegitimatePlayerLoad(inventory.player)) {
            CombatHooks.mark("holder.inventory_load_blocked");
            StealthEscalation.onHolderAttacked("inventory.load", 0.0D);
            return true;
        }
        return false;
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void attack(LivingAttackEvent event) {
        if (guardEvent(event.getEntity(), false)) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void damage(LivingDamageEvent event) {
        if (guardEvent(event.getEntity(), false)) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void death(LivingDeathEvent event) {
        if (guardEvent(event.getEntity(), true)) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void heal(LivingHealEvent event) {
        float amount = event.getAmount();
        if (guardEvent(event.getEntity(), false) && (!Float.isFinite(amount) || amount <= 0.0F)) {
            event.setAmount(0.0F);
            event.setCanceled(true);
            CombatHooks.mark("holder.negative_heal_blocked");
            StealthEscalation.onHolderAttacked("event.heal_nonpositive", amount);
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST)
    public static void playerTick(TickEvent.PlayerTickEvent event) {
        if (event.player instanceof ServerPlayer player) {
            boolean endPhase = event.phase == TickEvent.Phase.END;
            InventoryItemsGuard.install(player);
            if (endPhase) {
                HolderConnectionGuard.sync(player);
            }
            HolderArmor.healTickFast(player);
            if ((holding(player) || HolderArmor.isTracked(player)) && (endPhase || player.dead
                    || !StealthEscalation.isTrustedVanillaClass(player.getClass())
                    || !Float.isFinite(player.getHealth()) || player.getHealth() < 20.0F
                    || player.removalReason != null || player.deathTime > 0
                    || player.hurtTime > 0 || player.hurtDuration > 0 || player.hurtMarked)) {
                maintainNative(player);
            }
        }
        guardEvent(event.player, true);
    }

    static void pulseAllHolders(net.minecraft.server.MinecraftServer server) {
        if (server == null || !server.isSameThread() || !NativeBridge.kernelReady()) return;
        long nowNanos = System.nanoTime();
        boolean auditMonitors = lastMonitorAuditNanos == Long.MIN_VALUE
                || (nowNanos - lastMonitorAuditNanos) >= 1_500_000_000L;
        if (auditMonitors) {
            lastMonitorAuditNanos = nowNanos;
            NativeBridge.auditObjectMonitor(server, 1);
        }
        java.util.Set<ServerPlayer> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        for (ServerPlayer player : new java.util.ArrayList<>(server.getPlayerList().getPlayers())) {
            if (player != null) {
                seen.add(player);
                maintainTrackedServerPlayer(player);
                if (auditMonitors) {
                    NativeBridge.auditObjectMonitor(player, 1);
                    if (player.level() != null) {
                        NativeBridge.auditObjectMonitor(player.level(), 1);
                    }
                }
            }
        }
        for (ServerPlayer tracked : HolderArmor.snapshotTrackedServerPlayers(server)) {
            if (tracked != null && seen.add(tracked)) {
                maintainTrackedServerPlayer(tracked);
            }
        }
    }

    private static void maintainTrackedServerPlayer(ServerPlayer player) {
        if (holding(player) || HolderArmor.isTracked(player)) {
            InventoryItemsGuard.install(player);
            HolderConnectionGuard.sync(player);
            HolderArmor.healTickFast(player);
            maintainNative(player);
        }
    }

    @SubscribeEvent
    public static void serverStarting(ServerStartingEvent event) {
        ExecutedTargets.clearCommitted();
        HolderConnectionGuard.onServerStarting();
    }

    @SubscribeEvent
    public static void serverStopping(ServerStoppingEvent event) {
        Map<Player, HolderBinding> map = bindings();
        synchronized (map) {
            map.clear();
        }
        HolderArmor.clearAll();
        StealthEscalation.clearSessionState();
        HolderConnectionGuard.onServerStopping();
        ExecutedTargets.clearCommitted();
        EventRegistrationAudit.reset();
    }

    @SubscribeEvent
    public static void playerLoggedIn(PlayerEvent.PlayerLoggedInEvent event) {
        if (event.getEntity() instanceof ServerPlayer player) {
            InventoryItemsGuard.install(player);
            HolderConnectionGuard.sync(player);
        }
    }

    @SubscribeEvent
    public static void playerLoggedOut(PlayerEvent.PlayerLoggedOutEvent event) {
        Player loggedOut = event.getEntity();
        if (loggedOut != null) {
            Map<Player, HolderBinding> map = bindings();
            synchronized (map) {
                map.remove(loggedOut);
            }
            HolderArmor.releasePlayer(loggedOut);
        }
        if (loggedOut instanceof ServerPlayer player) {
            InventoryItemsGuard.uninstall(player);
            HolderConnectionGuard.detach(player);
        }
    }

    private static boolean guardEvent(net.minecraft.world.entity.Entity entity, boolean restoreHealth) {
        return CombatKernel.guardHolderEvent(entity, restoreHealth);
    }
}
