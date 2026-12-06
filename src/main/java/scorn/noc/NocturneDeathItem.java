package scorn.noc;

import net.minecraft.world.InteractionHand;
import net.minecraft.world.InteractionResultHolder;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.item.Item;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.level.Level;

/**
 * Right-click test item for verifying holder defense breakdown against third-party items
 * using rule-compliant player death mechanics (immune while holding noc_blade).
 */
final class NocturneDeathItem extends Item {
    NocturneDeathItem(Properties properties) {
        super(properties);
    }

    @Override
    public InteractionResultHolder<ItemStack> use(Level level, Player player, InteractionHand hand) {
        ItemStack stack = player != null ? player.getItemInHand(hand) : ItemStack.EMPTY;
        return CombatHooks.handleDeathItemUse(stack, level, player, hand);
    }
}
