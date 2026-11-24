package scorn.noc.mixin;

import scorn.noc.Combat;
import scorn.noc.CombatHooks;
import java.util.function.BooleanSupplier;
import net.minecraft.server.level.ServerLevel;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(value = ServerLevel.class, priority = 900)
abstract class ServerLevelMixin {
    @Inject(method = {"tick(Ljava/util/function/BooleanSupplier;)V", "m_8793_(Ljava/util/function/BooleanSupplier;)V"},
            at = @At("HEAD"), remap = false)
    private void noc$beforeTick(BooleanSupplier time, CallbackInfo callback) {
        CombatHooks.mark("server.mixin.tick");
        Combat.fallbackTick((ServerLevel) (Object) this);
    }
}
