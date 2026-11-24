package scorn.noc.mixin;

import scorn.noc.CombatHooks;
import scorn.noc.EntityExecutionState;
import scorn.noc.RevivalLinks;
import net.minecraft.world.entity.Entity;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(value = Entity.class, priority = 900)
abstract class EntityStateMixin implements EntityExecutionState {
    @Unique
    private boolean noc$mixinRetired;

    @Override
    @Unique
    public boolean noc$isRetired() {
        return noc$mixinRetired;
    }

    @Override
    @Unique
    public void noc$retire() {
        noc$mixinRetired = true;
    }

    @Inject(method = {"setRemoved(Lnet/minecraft/world/entity/Entity$RemovalReason;)V",
            "m_142467_(Lnet/minecraft/world/entity/Entity$RemovalReason;)V"}, at = @At("HEAD"),
            cancellable = true, remap = false)
    private void noc$beforeRemoval(Entity.RemovalReason reason, CallbackInfo callback) {
        CombatHooks.mark("entity.mixin.removal");
        if (CombatHooks.guardRemoval((Entity) (Object) this, reason)) {
            callback.cancel();
        }
    }

    @Inject(method = {"restoreFrom(Lnet/minecraft/world/entity/Entity;)V",
            "m_20361_(Lnet/minecraft/world/entity/Entity;)V"}, at = @At("HEAD"), remap = false)
    private void noc$beforeRestore(Entity source, CallbackInfo callback) {
        var entity = (Entity) (Object) this;
        if (entity instanceof EntityExecutionState state && !state.noc$isRetired()) {
            RevivalLinks.retireReplacement(entity, source);
        }
    }
}
