package scorn.noc;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import net.minecraft.core.NonNullList;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.player.Inventory;
import net.minecraft.world.item.ItemStack;

/** Keeps inventory and compartment access on the same guarded storage. */
final class InventoryItemsGuard extends NonNullList<ItemStack> {
    private final Inventory inventory;
    private final NonNullList<ItemStack> storage;

    private InventoryItemsGuard(Inventory inventory, NonNullList<ItemStack> storage) {
        super(storage, ItemStack.EMPTY);
        this.inventory = inventory;
        this.storage = storage;
    }

    static void install(ServerPlayer player) {
        requireServerThread(player);
        if (!HolderGuard.holding(player) || CombatHooks.isRetired(player)) return;
        Inventory inventory = player.getInventory();
        if (inventory.items instanceof InventoryItemsGuard guard && guard.inventory == inventory) return;
        NonNullList<ItemStack> previous = inventory.items;
        var guarded = new InventoryItemsGuard(inventory, previous);
        List<NonNullList<ItemStack>> compartments = replaceCompartment(inventory, previous, guarded);
        inventory.items = guarded;
        inventory.compartments = compartments;
    }

    static void uninstall(ServerPlayer player) {
        requireServerThread(player);
        Inventory inventory = player.getInventory();
        if (inventory.items instanceof InventoryItemsGuard guard && guard.inventory == inventory) {
            List<NonNullList<ItemStack>> compartments = replaceCompartment(inventory, guard, guard.storage);
            inventory.items = guard.storage;
            inventory.compartments = compartments;
        }
    }

    private static List<NonNullList<ItemStack>> replaceCompartment(Inventory inventory,
            NonNullList<ItemStack> previous, NonNullList<ItemStack> replacement) {
        var result = new ArrayList<>(inventory.compartments);
        boolean found = false;
        for (int i = 0; i < result.size(); i++) {
            if (result.get(i) == previous) {
                result.set(i, replacement);
                found = true;
            }
        }
        if (!found) throw new IllegalStateException("Inventory items and compartments do not share storage");
        return List.copyOf(result);
    }

    private static void requireServerThread(ServerPlayer player) {
        if (player.getServer() == null || !player.getServer().isSameThread()) {
            throw new IllegalStateException("Inventory storage mutation off server thread");
        }
    }

    @Override
    public ItemStack set(int slot, ItemStack replacement) {
        Objects.requireNonNull(replacement);
        ItemStack previous = get(slot); // Preserve the list's index bounds contract before guarding.
        requireServerThread((ServerPlayer) inventory.player);
        if (CombatHooks.isRetired(inventory.player)) {
            return super.set(slot, replacement);
        }
        if (HolderGuard.protectInventorySlot(inventory, slot) && replacement != previous) {
            CombatHooks.mark("owner.inventory_items");
            return previous;
        }
        return super.set(slot, replacement);
    }
}
