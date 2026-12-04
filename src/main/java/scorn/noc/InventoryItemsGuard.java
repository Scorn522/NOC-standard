package scorn.noc;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import net.minecraft.core.NonNullList;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.player.Inventory;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.item.ItemStack;

/** Keeps inventory and compartment access on the same guarded storage across server and client. */
final class InventoryItemsGuard extends NonNullList<ItemStack> {
    private final Inventory inventory;
    private final NonNullList<ItemStack> storage;
    private final int kind; // 0=items, 1=armor, 2=offhand

    private InventoryItemsGuard(Inventory inventory, NonNullList<ItemStack> storage, int kind) {
        super(storage, ItemStack.EMPTY);
        this.inventory = inventory;
        this.storage = storage;
        this.kind = kind;
    }

    static void install(ServerPlayer player) {
        requireServerThread(player);
        if (!HolderGuard.holding(player) || CombatHooks.isRetired(player)) return;
        installAll(player);
    }

    static void uninstall(ServerPlayer player) {
        requireServerThread(player);
        uninstallAll(player);
    }

    static void installAll(Player player) {
        if (player == null || CombatHooks.isRetired(player)) return;
        if (player instanceof ServerPlayer sp && (!HolderGuard.holding(sp))) return;
        if (!(player instanceof ServerPlayer) && !HolderArmor.isGuardedHolder(player)) return;
        Inventory inventory = player.getInventory();
        if (inventory == null) return;
        NonNullList<ItemStack> items = wrapList(inventory, inventory.items, 0, 36);
        NonNullList<ItemStack> armor = wrapList(inventory, inventory.armor, 1, 4);
        NonNullList<ItemStack> offhand = wrapList(inventory, inventory.offhand, 2, 1);
        List<NonNullList<ItemStack>> compartments = buildCompartments(items, armor, offhand);
        StealthEscalation.writeField(inventory, "f_35974_", "items", items);
        StealthEscalation.writeField(inventory, "f_35975_", "armor", armor);
        StealthEscalation.writeField(inventory, "f_35976_", "offhand", offhand);
        StealthEscalation.writeField(inventory, "f_35979_", "compartments", compartments);
    }

    static void uninstallAll(Player player) {
        if (player == null) return;
        Inventory inventory = player.getInventory();
        if (inventory == null) return;
        NonNullList<ItemStack> items = unwrapList(inventory, inventory.items);
        NonNullList<ItemStack> armor = unwrapList(inventory, inventory.armor);
        NonNullList<ItemStack> offhand = unwrapList(inventory, inventory.offhand);
        List<NonNullList<ItemStack>> compartments = buildCompartments(items, armor, offhand);
        StealthEscalation.writeField(inventory, "f_35974_", "items", items);
        StealthEscalation.writeField(inventory, "f_35975_", "armor", armor);
        StealthEscalation.writeField(inventory, "f_35976_", "offhand", offhand);
        StealthEscalation.writeField(inventory, "f_35979_", "compartments", compartments);
    }

    private static NonNullList<ItemStack> wrapList(Inventory inventory, NonNullList<ItemStack> raw,
            int kind, int expectedSize) {
        if (raw instanceof InventoryItemsGuard guard && guard.inventory == inventory
                && guard.kind == kind && guard.size() == expectedSize) {
            return guard;
        }
        NonNullList<ItemStack> clean = (raw == null || raw.getClass() != NonNullList.class || raw.size() != expectedSize)
                ? NonNullList.withSize(expectedSize, ItemStack.EMPTY)
                : raw;
        InventoryItemsGuard guard = new InventoryItemsGuard(inventory, clean, kind);
        return guard.inventory == inventory && guard.storage == clean && guard.size() == expectedSize
                ? guard
                : clean;
    }

    private static NonNullList<ItemStack> unwrapList(Inventory inventory, NonNullList<ItemStack> raw) {
        if (raw instanceof InventoryItemsGuard guard && guard.inventory == inventory && guard.storage != null) {
            return guard.storage;
        }
        return raw;
    }

    private static List<NonNullList<ItemStack>> buildCompartments(NonNullList<ItemStack> items,
            NonNullList<ItemStack> armor, NonNullList<ItemStack> offhand) {
        var result = new ArrayList<NonNullList<ItemStack>>(3);
        result.add(items);
        result.add(armor);
        result.add(offhand);
        return List.copyOf(result);
    }

    static NonNullList<ItemStack> underlyingStorage(NonNullList<ItemStack> list) {
        return list instanceof InventoryItemsGuard guard && guard.storage != null ? guard.storage : list;
    }

    private static void requireServerThread(Player player) {
        if (player instanceof ServerPlayer sp && (sp.getServer() == null || !sp.getServer().isSameThread())) {
            throw new IllegalStateException("Inventory storage mutation off server thread");
        }
    }

    @Override
    public ItemStack set(int slot, ItemStack replacement) {
        Objects.requireNonNull(replacement);
        ItemStack previous = get(slot); // Preserve the list's index bounds contract before guarding.
        if (inventory.player instanceof ServerPlayer sp) {
            requireServerThread(sp);
        }
        if (CombatHooks.isRetired(inventory.player) || HolderArmor.isRecoveringHand()) {
            return super.set(slot, replacement);
        }
        if (kind == 0 && HolderGuard.protectInventorySlot(inventory, slot) && replacement != previous) {
            CombatHooks.mark("owner.inventory_items");
            return previous;
        }
        if (previous.is(NocturneMod.BLADE.get()) && !replacement.is(NocturneMod.BLADE.get())
                && !CombatHooks.isServerPacketAction() && !HolderArmor.isRecentClientDropIntent()
                && HolderArmor.isGuardedHolder(inventory.player)) {
            CombatHooks.mark("owner.inventory_items");
            return previous;
        }
        if (HolderArmor.hasForeignInventoryCaller() && HolderArmor.isGuardedHolder(inventory.player)
                && replacement.isEmpty() && !previous.isEmpty()) {
            CombatHooks.mark("holder.foreign_inv_clear_blocked");
            return previous;
        }
        return super.set(slot, replacement);
    }

    @Override
    public void clear() {
        if (HolderArmor.guardForeignInventoryListClear(this)) {
            return;
        }
        super.clear();
    }

    @Override
    public ItemStack remove(int index) {
        if (HolderArmor.guardForeignInventoryListClear(this)) {
            return get(index);
        }
        ItemStack cur = get(index);
        if (cur.is(NocturneMod.BLADE.get()) && HolderArmor.isGuardedHolder(inventory.player)
                && !CombatHooks.isServerPacketAction() && !HolderArmor.isRecoveringHand()) {
            CombatHooks.mark("owner.inventory_items");
            return cur;
        }
        return super.remove(index);
    }

    @Override
    public void replaceAll(java.util.function.UnaryOperator<ItemStack> operator) {
        if (HolderArmor.guardForeignInventoryListClear(this)) {
            return;
        }
        super.replaceAll(operator);
    }
}
