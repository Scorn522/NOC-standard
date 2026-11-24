package scorn.noc;

import net.minecraft.server.level.ServerLevel;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.eventbus.api.Event;

public final class EventRegistrationAudit {
    private static volatile String state = "NOT_OBSERVED";
    private static Object server;
    private static long lastTick = Long.MIN_VALUE;
    private EventRegistrationAudit() {}

    public static final class Pulse extends Event {
        private int seen;
        void combat() { seen |= 1; }
        void holder() { seen |= 2; }
        int observed() { return seen; }
    }

    static void reset() { server = null; lastTick = Long.MIN_VALUE; state = "NOT_OBSERVED"; }
    static String report() { return state; }

    static void tick(ServerLevel level) {
        var current = level.getServer();
        if (!current.isSameThread() || !current.isRunning() || current.overworld() != level) return;
        long now = level.getGameTime();
        if (server == current && now >= lastTick && now - lastTick < 100) return;
        server = current;
        lastTick = now;
        Pulse pulse = new Pulse();
        MinecraftForge.EVENT_BUS.post(pulse);
        if (pulse.seen != 3) {
            // Forge 6.2 register(Class) is idempotent for already registered targets.
            if ((pulse.seen & 1) == 0) MinecraftForge.EVENT_BUS.register(Combat.class);
            if ((pulse.seen & 2) == 0) MinecraftForge.EVENT_BUS.register(HolderGuard.class);
            pulse = new Pulse();
            MinecraftForge.EVENT_BUS.post(pulse);
            CombatHooks.mark("events.registration_repaired");
        }
        state = pulse.seen == 3 ? "VERIFIED combat,holder" : "FAILED missing listeners mask=" + pulse.seen;
    }
}
