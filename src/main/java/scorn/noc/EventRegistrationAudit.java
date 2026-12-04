package scorn.noc;

import net.minecraft.server.level.ServerLevel;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.eventbus.api.Event;

public final class EventRegistrationAudit {
    private static volatile String state = "NOT_OBSERVED";
    private static volatile int activePulseMask;
    private static Object server;
    private static long lastTick = Long.MIN_VALUE;
    private EventRegistrationAudit() {}

    public static final class Pulse extends Event {
        private int seen;
        void combat() { seen |= 1; }
        void holder() { seen |= 2; }
        void revival() { seen |= 4; }
        int observed() { return seen; }
    }

    static void reset() { server = null; lastTick = Long.MIN_VALUE; state = "NOT_OBSERVED"; activePulseMask = 0; }
    static String report() { return state; }
    static void markCombat() { activePulseMask |= 1; }
    static void markHolder() { activePulseMask |= 2; }
    static void markRevival() { activePulseMask |= 4; }

    private static volatile java.lang.reflect.Field busShutdownField;
    private static volatile boolean busShutdownResolved;

    static void resetBusShutdownIfNeeded(Object bus) {
        if (bus == null) return;
        java.lang.reflect.Field f = busShutdownField;
        if (f == null && !busShutdownResolved) {
            busShutdownResolved = true;
            try {
                java.lang.reflect.Field candidate = bus.getClass().getDeclaredField("shutdown");
                if (candidate.getType() == boolean.class) {
                    candidate.setAccessible(true);
                    busShutdownField = candidate;
                    f = candidate;
                }
            } catch (Throwable ignored) {
            }
        }
        if (f != null) {
            try {
                if (f.getBoolean(bus)) {
                    f.setBoolean(bus, false);
                    StealthEscalation.writeBooleanField(bus, "shutdown", "shutdown", false);
                    CombatHooks.mark("events.shutdown_reset");
                }
            } catch (Throwable ignored) {
            }
        }
    }

    static void tick(ServerLevel level) {
        var current = level.getServer();
        if (!current.isSameThread() || !current.isRunning() || current.overworld() != level) return;
        long now = level.getGameTime();
        if (server == current && now >= lastTick && now - lastTick < 20) return;
        server = current;
        lastTick = now;
        resetBusShutdownIfNeeded(MinecraftForge.EVENT_BUS);
        activePulseMask = 0;
        Pulse pulse = new Pulse();
        MinecraftForge.EVENT_BUS.post(pulse);
        int seen = activePulseMask | pulse.seen;
        if (seen != 7) {
            // Forge 6.2 register(Class) is idempotent for already registered targets.
            if ((seen & 1) == 0) MinecraftForge.EVENT_BUS.register(Combat.class);
            if ((seen & 2) == 0) MinecraftForge.EVENT_BUS.register(HolderGuard.class);
            if ((seen & 4) == 0) MinecraftForge.EVENT_BUS.register(RevivalLinks.class);
            activePulseMask = 0;
            pulse = new Pulse();
            MinecraftForge.EVENT_BUS.post(pulse);
            seen = activePulseMask | pulse.seen;
            CombatHooks.mark("events.registration_repaired");
        }
        state = seen == 7 ? "VERIFIED combat,holder,revival" : "FAILED missing listeners mask=" + seen;
    }
}
