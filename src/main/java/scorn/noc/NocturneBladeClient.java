package scorn.noc;

import com.mojang.blaze3d.vertex.PoseStack;
import com.mojang.math.Axis;
import net.minecraft.client.model.HumanoidModel;
import net.minecraft.client.player.LocalPlayer;
import net.minecraft.util.Mth;
import net.minecraft.world.InteractionHand;
import net.minecraft.world.entity.HumanoidArm;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.item.UseAnim;
import net.minecraftforge.client.extensions.common.IClientItemExtensions;

final class NocturneBladeClient implements IClientItemExtensions {
    static final NocturneBladeClient INSTANCE = new NocturneBladeClient();

    private NocturneBladeClient() {}

    @Override
    public HumanoidModel.ArmPose getArmPose(LivingEntity entity, InteractionHand hand, ItemStack stack) {
        if (hand == InteractionHand.MAIN_HAND && entity.isUsingItem()
                && entity.getUsedItemHand() == hand && stack.getUseAnimation() == UseAnim.BLOCK) {
            return HumanoidModel.ArmPose.BLOCK;
        }
        return null;
    }

    @Override
    public boolean applyForgeHandTransform(PoseStack poseStack, LocalPlayer player, HumanoidArm arm,
                                           ItemStack itemInHand, float partialTick, float equipProcess,
                                           float swingProcess) {
        if (!player.isUsingItem() || player.getUsedItemHand() != InteractionHand.MAIN_HAND
                || itemInHand.getUseAnimation() != UseAnim.BLOCK) {
            return false;
        }
        int horizontal = arm == HumanoidArm.RIGHT ? 1 : -1;
        poseStack.translate(horizontal * 0.56F, -0.52F + equipProcess * -0.6F, -0.72F);
        poseStack.translate(horizontal * -0.14142136F, 0.08F, 0.14142136F);
        poseStack.mulPose(Axis.XP.rotationDegrees(-102.25F));
        poseStack.mulPose(Axis.YP.rotationDegrees(horizontal * 13.365F));
        poseStack.mulPose(Axis.ZP.rotationDegrees(horizontal * 78.05F));
        if (swingProcess > 0.0F) {
            float swingSin = Mth.sin(Mth.sqrt(swingProcess) * (float) Math.PI);
            float swingSqSin = Mth.sin(swingProcess * swingProcess * (float) Math.PI);
            poseStack.mulPose(Axis.YP.rotationDegrees(swingSqSin * -20.0F));
            poseStack.mulPose(Axis.ZP.rotationDegrees(swingSin * -20.0F));
            poseStack.mulPose(Axis.XP.rotationDegrees(swingSin * -80.0F));
        }
        return true;
    }
}
