package scorn.noc.mixin;

import scorn.noc.ClientCombat;
import scorn.noc.CombatHooks;
import net.minecraft.client.Minecraft;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(value = Minecraft.class, priority = 900)
abstract class ClientTickMixin {
    @Inject(method = {"runTick(Z)V", "m_91383_(Z)V"}, at = @At("HEAD"), remap = false)
    private void noc$pollFrame(boolean renderLevel, CallbackInfo callback) {
        ClientCombat.pollFrame();
    }

    @Inject(method = {"tick()V", "m_91398_()V"}, at = @At("RETURN"), remap = false)
    private void noc$poll(CallbackInfo callback) {
        CombatHooks.mark("client.mixin.tick");
        if (!CombatHooks.observed("client.tick")) {
            ClientCombat.poll();
        }
    }
}
