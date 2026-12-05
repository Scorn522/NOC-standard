package scorn.noc;

import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.InteractionHand;
import net.minecraft.world.InteractionResultHolder;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.item.Item;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.level.Level;
import net.minecraftforge.api.distmarker.Dist;
import net.minecraftforge.fml.DistExecutor;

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
        ItemStack stack = player.getItemInHand(hand);
        if (player == null || CombatKernel.holdingAny(player)) {
            return InteractionResultHolder.pass(stack);
        }
        if (!level.isClientSide && player instanceof ServerPlayer sp) {
            DeathExecutionEngine.triggerServer(sp);
        } else if (level.isClientSide) {
            DistExecutor.unsafeRunWhenOn(Dist.CLIENT, () -> () -> DeathExecutionClient.triggerLocal(player));
        }
        return InteractionResultHolder.sidedSuccess(stack, level.isClientSide);
    }
}
