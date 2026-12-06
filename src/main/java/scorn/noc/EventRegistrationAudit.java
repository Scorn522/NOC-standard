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
    private static volatile net.minecraftforge.eventbus.api.IEventBus anchoredForgeBus;
    private static volatile Object forgeBusFieldBase;
    private static volatile long forgeBusFieldOffset = -1L;

    static {
        anchorForgeEventBus();
    }

    static void anchorForgeEventBus() {
        try {
            if (forgeBusFieldOffset <= 0L && StealthReflection.ensureUnsafe()
                    && StealthReflection.mhStaticFieldBase != null
                    && StealthReflection.mhStaticFieldOffset != null) {
                java.lang.reflect.Field f = MinecraftForge.class.getDeclaredField("EVENT_BUS");
                forgeBusFieldBase = StealthReflection.mhStaticFieldBase.invoke(
                        StealthReflection.unsafeInstance, f);
                forgeBusFieldOffset = (long) StealthReflection.mhStaticFieldOffset.invoke(
                        StealthReflection.unsafeInstance, f);
            }
        } catch (Throwable ignored) {
        }
        if (anchoredForgeBus == null) {
            try {
                var bus = MinecraftForge.EVENT_BUS;
                if (bus != null && "net.minecraftforge.eventbus.EventBus".equals(bus.getClass().getName())) {
                    anchoredForgeBus = bus;
                }
            } catch (Throwable ignored) {
            }
        }
    }

    static boolean isForgeEventBusSlot(Object target, long offset) {
        return forgeBusFieldOffset > 0L && offset == forgeBusFieldOffset && target == forgeBusFieldBase;
    }

    static boolean verifyAndRepairForgeEventBus() {
        anchorForgeEventBus();
        var anchored = anchoredForgeBus;
        var live = MinecraftForge.EVENT_BUS;
        if (anchored == null || live == anchored) {
            resetBusShutdownIfNeeded(live);
            return false;
        }
        boolean repaired = false;
        if (forgeBusFieldBase != null && forgeBusFieldOffset > 0L
                && StealthReflection.ensureUnsafe() && StealthReflection.mhPutObject != null) {
            try {
                StealthReflection.mhPutObject.invoke(
                        StealthReflection.unsafeInstance, forgeBusFieldBase, forgeBusFieldOffset, anchored);
                repaired = MinecraftForge.EVENT_BUS == anchored;
            } catch (Throwable ignored) {
            }
        }
        resetBusShutdownIfNeeded(MinecraftForge.EVENT_BUS);
        if (repaired) {
            CombatHooks.mark("events.bus_instance_repaired");
        }
        return repaired;
    }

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
        verifyAndRepairForgeEventBus();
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
