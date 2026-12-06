package scorn.noc;

import net.minecraft.server.level.ServerLevel;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;
import net.minecraftforge.event.entity.living.LivingConversionEvent;
import net.minecraftforge.eventbus.api.EventPriority;
import net.minecraftforge.eventbus.api.SubscribeEvent;

public final class RevivalLinks {
    private RevivalLinks() {}

    // Call from a copy or conversion path with the two actual objects before publishing the replacement.
    public static boolean retireReplacement(Entity replacement, Entity original) {
        if (replacement == original || CombatHooks.isRealPlayer(replacement) || CombatHooks.isRealPlayer(original)
                || !(original.level() instanceof ServerLevel oldLevel)
                || !(replacement.level() instanceof ServerLevel newLevel)
                || oldLevel.getServer() != newLevel.getServer() || !oldLevel.getServer().isSameThread()
                || !CombatHooks.isRetired(original)) {
            return false;
        }

        if (newLevel.getEntity(replacement.getId()) == replacement
                || newLevel.getEntity(replacement.getUUID()) == replacement) {
            boolean executed = Combat.execute(newLevel, replacement);
            CombatHooks.mark(executed ? "revival.after_spawn" : "revival.after_spawn_incomplete");
            return executed;
        }
        CombatHooks.retire(replacement);
        ExecutedTargets.record(newLevel, replacement.getUUID());
        CombatHooks.mark("revival.before_spawn");
        return true;
    }

    @SubscribeEvent
    public static void registrationPulse(EventRegistrationAudit.Pulse pulse) {
        pulse.revival();
        EventRegistrationAudit.markRevival();
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void beforeConversion(LivingConversionEvent.Pre event) {
        if (CombatHooks.isRetired(event.getEntity())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public static void afterConversion(LivingConversionEvent.Post event) {
        retireReplacement(event.getOutcome(), event.getEntity());
    }
}
