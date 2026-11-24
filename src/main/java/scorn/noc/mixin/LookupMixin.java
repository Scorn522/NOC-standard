package scorn.noc.mixin;

import scorn.noc.CombatHooks;
import java.util.UUID;
import net.minecraft.world.level.entity.EntityAccess;
import net.minecraft.world.level.entity.EntityLookup;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

@Mixin(value = EntityLookup.class, priority = 900)
abstract class LookupMixin {
    @Inject(method = {"getEntity(I)Lnet/minecraft/world/level/entity/EntityAccess;",
            "m_156812_(I)Lnet/minecraft/world/level/entity/EntityAccess;"},
            at = @At("RETURN"), cancellable = true, remap = false)
    private void noc$filterId(int id, CallbackInfoReturnable<EntityAccess> callback) {
        CombatHooks.mark("lookup.mixin.id");
        EntityAccess existing = callback.getReturnValue();
        EntityAccess filtered = CombatHooks.filter(existing);
        if (existing != filtered) {
            callback.setReturnValue(filtered);
        }
    }

    @Inject(method = {"getEntity(Ljava/util/UUID;)Lnet/minecraft/world/level/entity/EntityAccess;",
            "m_156819_(Ljava/util/UUID;)Lnet/minecraft/world/level/entity/EntityAccess;"},
            at = @At("RETURN"), cancellable = true, remap = false)
    private void noc$filterUuid(UUID uuid, CallbackInfoReturnable<EntityAccess> callback) {
        CombatHooks.mark("lookup.mixin.uuid");
        EntityAccess existing = callback.getReturnValue();
        EntityAccess filtered = CombatHooks.filter(existing);
        if (existing != filtered) {
            callback.setReturnValue(filtered);
        }
    }

    @Inject(method = {"add(Lnet/minecraft/world/level/entity/EntityAccess;)V",
            "m_156814_(Lnet/minecraft/world/level/entity/EntityAccess;)V"},
            at = @At("HEAD"), cancellable = true, remap = false)
    private void noc$guardAdd(EntityAccess entity, CallbackInfo callback) {
        CombatHooks.mark("lookup.mixin.add");
        if (CombatHooks.blockInsertion(entity)) {
            callback.cancel();
        }
    }

    @Inject(method = {"remove(Lnet/minecraft/world/level/entity/EntityAccess;)V",
            "m_156822_(Lnet/minecraft/world/level/entity/EntityAccess;)V"},
            at = @At("HEAD"), cancellable = true, remap = false)
    private void noc$guardRemove(EntityAccess entity, CallbackInfo callback) {
        CombatHooks.mark("lookup.mixin.remove");
        if (CombatHooks.guardIndexRemoval(entity)) {
            callback.cancel();
        }
    }
}
