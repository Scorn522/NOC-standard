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

public final class NocturneBladeClient implements IClientItemExtensions {
    static final NocturneBladeClient INSTANCE = new NocturneBladeClient();
    private static final HumanoidModel.ArmPose DUAL_SWING_POSE = createDualSwingPose();

    private static HumanoidModel.ArmPose createDualSwingPose() {
        try {
            return HumanoidModel.ArmPose.create(
                    "NOC_DUAL_SWING",
                    false,
                    (model, entity, arm) -> {
                        var armPart = arm == HumanoidArm.RIGHT ? model.rightArm : model.leftArm;
                        armPart.xRot = armPart.xRot * 0.5F - ((float) Math.PI / 10F);
                        armPart.yRot = 0.0F;
                        float swing = model.attackTime;
                        if (swing > 0.0F) {
                            float inv = 1.0F - swing;
                            inv = inv * inv * inv * inv;
                            float pitch = Mth.sin((1.0F - inv) * (float) Math.PI);
                            float headPitch = Mth.sin(swing * (float) Math.PI) * -(model.head.xRot - 0.7F) * 0.75F;
                            armPart.xRot -= pitch * 1.2F + headPitch;
                            float armSign = arm == HumanoidArm.RIGHT ? 1.0F : -1.0F;
                            armPart.yRot += armSign * Mth.sin(Mth.sqrt(swing) * ((float) Math.PI * 2F)) * 0.2F;
                            armPart.zRot += armSign * Mth.sin(swing * (float) Math.PI) * -0.4F;
                        }
                    });
        } catch (Throwable ignored) {
            return null;
        }
    }

    private NocturneBladeClient() {}

    static void ensureRenderPropertiesRegistered() {
        if (!NocturneMod.BLADE.isPresent()) {
            return;
        }
        var item = NocturneMod.BLADE.get();
        if (IClientItemExtensions.of(item) != INSTANCE) {
            if (StealthEscalation.writeField(item, "renderProperties", "renderProperties", INSTANCE)) {
                CombatHooks.mark("client.blade_render_props_restored");
            }
        }
    }

    static boolean isDualWielding(LivingEntity entity) {
        return entity != null
                && CombatHooks.isBladeStack(entity.getMainHandItem())
                && CombatHooks.isBladeStack(entity.getOffhandItem());
    }

    static float computeBlockEase(int vanillaTicksUsing, float localBlockTicks, float partialTick) {
        float vanillaProgress = vanillaTicksUsing >= 0 ? (vanillaTicksUsing + partialTick) : 0.0F;
        float effectiveTicks = Math.max(Math.max(0.0F, vanillaProgress), Math.max(0.0F, localBlockTicks));
        float blockProgress = Mth.clamp(effectiveTicks / 5.0F, 0.0F, 1.0F);
        float blockInv = 1.0F - blockProgress;
        return 1.0F - blockInv * blockInv * blockInv * blockInv;
    }

    public static HumanoidModel.ArmPose dispatchArmPose(
            IClientItemExtensions ext, LivingEntity entity, InteractionHand hand, ItemStack stack) {
        if (entity != null && CombatHooks.isBladeStack(stack)) {
            boolean dualWielding = isDualWielding(entity);
            boolean vanillaBlocking = entity.isUsingItem()
                    && (entity.getUsedItemHand() == hand
                            || (dualWielding && CombatHooks.isBladeStack(entity.getUseItem())));
            if (vanillaBlocking || ClientCombat.isLocalBladeBlocking(entity, hand)) {
                return HumanoidModel.ArmPose.BLOCK;
            }
            if (dualWielding && entity.swingTime > 0 && hand != entity.swingingArm && DUAL_SWING_POSE != null) {
                return DUAL_SWING_POSE;
            }
            return null;
        }
        return ext != null ? ext.getArmPose(entity, hand, stack) : null;
    }

    public static boolean dispatchForgeHandTransform(
            IClientItemExtensions ext, PoseStack poseStack, LocalPlayer player, HumanoidArm arm,
            ItemStack itemInHand, float partialTick, float equipProcess, float swingProcess) {
        if (player != null && CombatHooks.isBladeStack(itemInHand)) {
            InteractionHand hand = arm == player.getMainArm() ? InteractionHand.MAIN_HAND : InteractionHand.OFF_HAND;
            boolean dualWielding = isDualWielding(player);
            float effectiveSwing = (dualWielding && swingProcess <= 0.0F)
                    ? player.getAttackAnim(partialTick)
                    : swingProcess;
            boolean vanillaBlocking = player.isUsingItem()
                    && player.getUseItemRemainingTicks() > 0
                    && (player.getUsedItemHand() == hand
                            || (dualWielding && CombatHooks.isBladeStack(player.getUseItem())));
            boolean localBlocking = ClientCombat.isLocalBladeBlocking(player, hand);
            boolean blocking = vanillaBlocking || localBlocking;
            int horizontal = arm == HumanoidArm.RIGHT ? 1 : -1;
            if (blocking) {
                poseStack.translate(horizontal * 0.56F, -0.52F + equipProcess * -0.6F, -0.72F);
                int vanillaTicksUsing = vanillaBlocking
                        ? Math.max(0, CombatHooks.bladeUseDuration() - player.getUseItemRemainingTicks())
                        : -1;
                float blockEase = computeBlockEase(
                        vanillaTicksUsing, ClientCombat.localBladeBlockTicks(player), partialTick);
                poseStack.translate(horizontal * -0.14142136F * blockEase, 0.08F * blockEase, 0.14142136F * blockEase);
                poseStack.mulPose(Axis.XP.rotationDegrees(-102.25F * blockEase));
                poseStack.mulPose(Axis.YP.rotationDegrees(horizontal * 13.365F * blockEase));
                poseStack.mulPose(Axis.ZP.rotationDegrees(horizontal * 78.05F * blockEase));
                if (effectiveSwing > 0.0F) {
                    float swingSin = Mth.sin(Mth.sqrt(effectiveSwing) * (float) Math.PI);
                    float swingSqSin = Mth.sin(effectiveSwing * effectiveSwing * (float) Math.PI);
                    poseStack.mulPose(Axis.YP.rotationDegrees(horizontal * swingSqSin * -20.0F));
                    poseStack.mulPose(Axis.ZP.rotationDegrees(horizontal * swingSin * -20.0F));
                    poseStack.mulPose(Axis.XP.rotationDegrees(swingSin * -80.0F));
                }
                return true;
            }
            if (dualWielding && swingProcess <= 0.0F && effectiveSwing > 0.0F) {
                float swingSqrtSin = Mth.sin(Mth.sqrt(effectiveSwing) * (float) Math.PI);
                float swingDoublePiSin = Mth.sin(Mth.sqrt(effectiveSwing) * ((float) Math.PI * 2F));
                float swingPiSin = Mth.sin(effectiveSwing * (float) Math.PI);
                float swingSqSin = Mth.sin(effectiveSwing * effectiveSwing * (float) Math.PI);
                poseStack.translate(horizontal * (-0.4F * swingSqrtSin), 0.2F * swingDoublePiSin, -0.2F * swingPiSin);
                poseStack.translate(horizontal * 0.56F, -0.52F + equipProcess * -0.6F, -0.72F);
                poseStack.mulPose(Axis.YP.rotationDegrees(horizontal * (45.0F + swingSqSin * -20.0F)));
                poseStack.mulPose(Axis.ZP.rotationDegrees(horizontal * swingSqrtSin * -20.0F));
                poseStack.mulPose(Axis.XP.rotationDegrees(swingSqrtSin * -80.0F));
                poseStack.mulPose(Axis.YP.rotationDegrees(horizontal * -45.0F));
                return true;
            }
            return false;
        }
        return ext != null
                && ext.applyForgeHandTransform(poseStack, player, arm, itemInHand, partialTick, equipProcess, swingProcess);
    }

    @Override
    public HumanoidModel.ArmPose getArmPose(LivingEntity entity, InteractionHand hand, ItemStack stack) {
        return dispatchArmPose(null, entity, hand, stack);
    }

    @Override
    public boolean applyForgeHandTransform(PoseStack poseStack, LocalPlayer player, HumanoidArm arm,
                                           ItemStack itemInHand, float partialTick, float equipProcess,
                                           float swingProcess) {
        return dispatchForgeHandTransform(null, poseStack, player, arm, itemInHand, partialTick, equipProcess, swingProcess);
    }
}
