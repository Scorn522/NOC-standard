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
    private static volatile boolean cleanBusOffsetsInitialized;
    private static volatile long offBusShutdown = -1L;
    private static volatile long offBusCheckTypes = -1L;
    private static volatile long offBusBaseType = -1L;
    private static volatile long offBusId = -1L;
    private static volatile long offBusTrackPhases = -1L;
    private static volatile long offBusExceptionHandler = -1L;
    private static volatile long cleanBusKlassWord;
    private static volatile boolean cleanBusProbeWarned;
    private static volatile boolean allKnownBusesShielded;
    private static final java.util.concurrent.atomic.AtomicInteger EVENT_BUS_SHIELDS =
            new java.util.concurrent.atomic.AtomicInteger();

    private static final class CleanProbeEvent extends Event {
        boolean handled;
    }

    static boolean hadCleanBusProbeFailureForTest() {
        return cleanBusProbeWarned;
    }

    static final class CleanEventBus extends net.minecraftforge.eventbus.EventBus {
        private CleanEventBus() {
            super((net.minecraftforge.eventbus.BusBuilderImpl) null);
        }

        @Override
        public boolean post(Event event) {
            return dispatchCleanEventBusPost(this, event, null);
        }

        @Override
        public boolean post(Event event, net.minecraftforge.eventbus.api.IEventBusInvokeDispatcher dispatcher) {
            return dispatchCleanEventBusPost(this, event, dispatcher);
        }
    }

    private static synchronized boolean ensureCleanBusState() {
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        if (u == null) {
            return false;
        }
        if (!cleanBusOffsetsInitialized) {
            try {
                Class<?> ebCls = net.minecraftforge.eventbus.EventBus.class;
                offBusShutdown = u.objectFieldOffset(ebCls.getDeclaredField("shutdown"));
                offBusCheckTypes = u.objectFieldOffset(ebCls.getDeclaredField("checkTypesOnDispatch"));
                offBusBaseType = u.objectFieldOffset(ebCls.getDeclaredField("baseType"));
                offBusId = u.objectFieldOffset(ebCls.getDeclaredField("busID"));
                offBusTrackPhases = u.objectFieldOffset(ebCls.getDeclaredField("trackPhases"));
                offBusExceptionHandler = u.objectFieldOffset(ebCls.getDeclaredField("exceptionHandler"));
                cleanBusOffsetsInitialized = true;
            } catch (Throwable ignored) {
                return false;
            }
        }
        if (cleanBusKlassWord == 0L) {
            Object sample = StealthReflection.allocateShellInstance(CleanEventBus.class);
            if (sample != null) {
                cleanBusKlassWord = StealthReflection.readOopKlass(sample);
            }
        }
        return cleanBusOffsetsInitialized
                && offBusShutdown >= 0L
                && offBusCheckTypes >= 0L
                && offBusBaseType >= 0L
                && offBusId >= 0L
                && offBusTrackPhases >= 0L
                && offBusExceptionHandler >= 0L
                && cleanBusKlassWord != 0L;
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> RuntimeException throwUnchecked(Throwable t) throws T {
        throw (T) t;
    }

    static boolean dispatchCleanEventBusPost(
            net.minecraftforge.eventbus.EventBus bus,
            Event event,
            net.minecraftforge.eventbus.api.IEventBusInvokeDispatcher dispatcher) {
        if (event instanceof CleanProbeEvent probe) {
            probe.handled = true;
            return false;
        }
        if (!ensureCleanBusState() || bus == null || event == null) {
            return false;
        }
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        if (u.getBooleanVolatile(bus, offBusShutdown)) {
            return false;
        }
        if (u.getBoolean(bus, offBusCheckTypes)) {
            Class<?> baseType = (Class<?>) u.getObject(bus, offBusBaseType);
            if (baseType != null && !baseType.isInstance(event)) {
                throw new IllegalArgumentException("Cannot post incompatible event");
            }
        }
        int busId = u.getInt(bus, offBusId);
        boolean trackPhases = u.getBoolean(bus, offBusTrackPhases);
        net.minecraftforge.eventbus.api.IEventExceptionHandler excHandler =
                (net.minecraftforge.eventbus.api.IEventExceptionHandler) u.getObject(bus, offBusExceptionHandler);
        net.minecraftforge.eventbus.ListenerList listenerList = event.getListenerList();
        if (listenerList != null
                && listenerList.getClass() == net.minecraftforge.eventbus.ListenerList.class) {
            SingletonKlassShields.shieldListenerList(listenerList);
        }
        net.minecraftforge.eventbus.api.IEventListener[] listeners =
                listenerList != null ? listenerList.getListeners(busId) : null;
        if (listeners == null) {
            return false;
        }
        int i = 0;
        try {
            for (; i < listeners.length; i++) {
                net.minecraftforge.eventbus.api.IEventListener l = listeners[i];
                if (l == null) {
                    continue;
                }
                if (!trackPhases && l.getClass() == net.minecraftforge.eventbus.api.EventPriority.class) {
                    continue;
                }
                if (StealthDisarmEngine.hasDisarmedPrefixes()
                        && StealthDisarmEngine.isEventListenerDisarmedFast(l)) {
                    CombatHooks.mark("events.disarmed_listener_dropped");
                    continue;
                }
                if (dispatcher != null) {
                    dispatcher.invoke(l, event);
                } else {
                    l.invoke(event);
                }
            }
        } catch (Throwable t) {
            HotSpotFlagShield.defuseNullPointerException(t);
            if (event instanceof Pulse) {
                CombatHooks.mark("events.pulse_listener_exception_isolated");
                return false;
            }
            if (excHandler != null) {
                excHandler.handleException(bus, event, listeners, i, t);
            }
            throw throwUnchecked(t);
        }
        return event.isCancelable() && event.isCanceled();
    }

    static boolean shieldEventBusInstance(net.minecraftforge.eventbus.api.IEventBus bus) {
        if (bus == null || bus instanceof CleanEventBus) {
            return false;
        }
        if (bus.getClass() != net.minecraftforge.eventbus.EventBus.class) {
            return false;
        }
        if (!ensureCleanBusState()) {
            return false;
        }
        if (!StealthReflection.writeOopKlass(bus, cleanBusKlassWord)) {
            return false;
        }
        if (bus instanceof CleanEventBus) {
            StandardNativeShield.pinObjectKlass(bus, "EventBus");
            StandardNativeShield.updatePinnedObjectKlass(bus, cleanBusKlassWord);
            CleanProbeEvent p1 = new CleanProbeEvent();
            CleanProbeEvent p2 = new CleanProbeEvent();
            boolean probeOk = false;
            try {
                bus.post(p1);
                bus.post(p2, (l, e) -> l.invoke(e));
                probeOk = p1.handled && p2.handled;
            } catch (Throwable ignored) {
                probeOk = false;
            }
            if (!probeOk && !cleanBusProbeWarned) {
                cleanBusProbeWarned = true;
                NocturneMod.LOGGER.warn("noc CleanEventBus post probe failed (p1={}, p2={})",
                        p1.handled, p2.handled);
            }
            EVENT_BUS_SHIELDS.incrementAndGet();
            MetaspaceSurgery.armCleanEventBusMethods();
            CombatHooks.mark("standard.eventbus_post_healed");
            return true;
        }
        return false;
    }

    static int shieldAllKnownEventBuses() {
        int[] shielded = new int[]{0};
        boolean mainOk = false;
        try {
            net.minecraftforge.eventbus.api.IEventBus liveBus = MinecraftForge.EVENT_BUS;
            if (shieldEventBusInstance(liveBus)) {
                shielded[0]++;
            }
            mainOk = liveBus instanceof CleanEventBus;
        } catch (Throwable ignored) {
        }
        boolean[] anyUnshieldedModBus = new boolean[]{false};
        boolean sawModList = false;
        try {
            var modList = net.minecraftforge.fml.ModList.get();
            if (modList != null) {
                sawModList = true;
                modList.forEachModContainer((modId, container) -> {
                    if (container instanceof net.minecraftforge.fml.javafmlmod.FMLModContainer fml) {
                        var mb = fml.getEventBus();
                        if (shieldEventBusInstance(mb)) {
                            shielded[0]++;
                        }
                        if (mb != null && !(mb instanceof CleanEventBus)
                                && mb.getClass() == net.minecraftforge.eventbus.EventBus.class) {
                            anyUnshieldedModBus[0] = true;
                        }
                    }
                });
            }
        } catch (Throwable ignored) {
        }
        if (mainOk && sawModList && !anyUnshieldedModBus[0]) {
            allKnownBusesShielded = true;
        }
        return shielded[0];
    }

    static boolean areAllKnownEventBusesShielded() {
        try {
            if (!(MinecraftForge.EVENT_BUS instanceof CleanEventBus)) {
                return false;
            }
        } catch (Throwable ignored) {
            return false;
        }
        if (allKnownBusesShielded) {
            return true;
        }
        try {
            return net.minecraftforge.fml.ModList.get() == null;
        } catch (Throwable ignored) {
            return true;
        }
    }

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
                if (bus instanceof net.minecraftforge.eventbus.EventBus) {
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
                Class<?> owner = (bus instanceof net.minecraftforge.eventbus.EventBus)
                        ? net.minecraftforge.eventbus.EventBus.class
                        : bus.getClass();
                java.lang.reflect.Field candidate = owner.getDeclaredField("shutdown");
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
            shieldAllKnownEventBuses();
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
