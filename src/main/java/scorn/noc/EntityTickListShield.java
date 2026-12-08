package scorn.noc;

import it.unimi.dsi.fastutil.ints.Int2ObjectMap;
import java.lang.reflect.Field;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.level.entity.EntityTickList;

/**
 * Zero-field subclass Klass*-swap shield for {@link EntityTickList}, restoring clean vanilla
 * iteration/add/remove/contains semantics when a foreign mod redefines {@code EntityTickList}.
 */
final class EntityTickListShield {
    private static volatile boolean offsetsInitialized;
    private static volatile long offActive = -1L;
    private static volatile long offPassive = -1L;
    private static volatile long offIterated = -1L;
    private static volatile long cleanTickListKlassWord;
    private static volatile boolean cleanTickListProbeWarned;
    private static final AtomicInteger TICK_LIST_SHIELDS = new AtomicInteger();

    private EntityTickListShield() {}

    static final class CleanEntityTickList extends EntityTickList {
        @Override
        public void add(Entity entity) {
            dispatchAdd(this, entity);
        }

        @Override
        public void remove(Entity entity) {
            dispatchRemove(this, entity);
        }

        @Override
        public boolean contains(Entity entity) {
            return dispatchContains(this, entity);
        }

        @Override
        public void forEach(Consumer<Entity> consumer) {
            dispatchForEach(this, consumer);
        }
    }

    private static final class CleanTickProbe implements Consumer<Entity> {
        boolean handled;

        @Override
        public void accept(Entity e) {}
    }

    static boolean hadCleanTickListProbeFailureForTest() {
        return cleanTickListProbeWarned;
    }

    private static long resolveOffset(sun.misc.Unsafe u, Class<?> cls, String srgName, String mcpName) {
        for (String name : new String[]{srgName, mcpName}) {
            if (name == null) continue;
            try {
                Field f = cls.getDeclaredField(name);
                return u.objectFieldOffset(f);
            } catch (Throwable ignored) {
            }
        }
        return -1L;
    }

    private static synchronized boolean ensureCleanTickListState() {
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        if (u == null) {
            return false;
        }
        if (!offsetsInitialized) {
            try {
                Class<?> etlCls = EntityTickList.class;
                offActive = resolveOffset(u, etlCls, "f_156903_", "active");
                offPassive = resolveOffset(u, etlCls, "f_156904_", "passive");
                offIterated = resolveOffset(u, etlCls, "f_156905_", "iterated");
                offsetsInitialized = true;
            } catch (Throwable ignored) {
                return false;
            }
        }
        if (cleanTickListKlassWord == 0L) {
            Object sample = StealthReflection.allocateShellInstance(CleanEntityTickList.class);
            if (sample != null) {
                cleanTickListKlassWord = StealthReflection.readOopKlass(sample);
            }
        }
        return offsetsInitialized
                && offActive >= 0L
                && offPassive >= 0L
                && offIterated >= 0L
                && cleanTickListKlassWord != 0L;
    }

    @SuppressWarnings("unchecked")
    private static void ensureActiveNotIterated(sun.misc.Unsafe u, EntityTickList list) {
        Object activeObj = u.getObject(list, offActive);
        Object passiveObj = u.getObject(list, offPassive);
        Object iteratedObj = u.getObject(list, offIterated);
        if (iteratedObj == activeObj
                && activeObj instanceof Int2ObjectMap<?> rawActive
                && passiveObj instanceof Int2ObjectMap<?> rawPassive) {
            Int2ObjectMap<Entity> active = (Int2ObjectMap<Entity>) rawActive;
            Int2ObjectMap<Entity> passive = (Int2ObjectMap<Entity>) rawPassive;
            passive.clear();
            for (Int2ObjectMap.Entry<Entity> entry : active.int2ObjectEntrySet()) {
                passive.put(entry.getIntKey(), entry.getValue());
            }
            u.putObject(list, offActive, passive);
            u.putObject(list, offPassive, active);
        }
    }

    @SuppressWarnings("unchecked")
    static void dispatchAdd(EntityTickList list, Entity e) {
        if (list == null || e == null || !ensureCleanTickListState()) {
            return;
        }
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        ensureActiveNotIterated(u, list);
        Object activeObj = u.getObject(list, offActive);
        if (activeObj instanceof Int2ObjectMap<?> rawActive) {
            ((Int2ObjectMap<Entity>) rawActive).put(e.getId(), e);
        }
    }

    @SuppressWarnings("unchecked")
    static void dispatchRemove(EntityTickList list, Entity e) {
        if (list == null || e == null || !ensureCleanTickListState()) {
            return;
        }
        if (HolderArmor.isGuardedHolder(e)
                && e.removalReason == null
                && (HolderArmor.hasForeignMovementCaller() || StealthDisarmEngine.isCallerDisarmed())) {
            CombatHooks.mark("holder.ticklist_remove_blocked");
            return;
        }
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        ensureActiveNotIterated(u, list);
        Object activeObj = u.getObject(list, offActive);
        if (activeObj instanceof Int2ObjectMap<?> rawActive) {
            ((Int2ObjectMap<Entity>) rawActive).remove(e.getId());
        }
    }

    @SuppressWarnings("unchecked")
    static boolean dispatchContains(EntityTickList list, Entity e) {
        if (list == null || e == null || !ensureCleanTickListState()) {
            return false;
        }
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        Object activeObj = u.getObject(list, offActive);
        return activeObj instanceof Int2ObjectMap<?> rawActive
                && ((Int2ObjectMap<Entity>) rawActive).containsKey(e.getId());
    }

    @SuppressWarnings("unchecked")
    static void dispatchForEach(EntityTickList list, Consumer<Entity> consumer) {
        if (consumer instanceof CleanTickProbe probe) {
            probe.handled = true;
            return;
        }
        if (list == null || consumer == null || !ensureCleanTickListState()) {
            return;
        }
        sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
        if (u.getObject(list, offIterated) != null) {
            throw new UnsupportedOperationException("Only one concurrent iteration supported");
        }
        Object activeObj = u.getObject(list, offActive);
        if (!(activeObj instanceof Int2ObjectMap<?> rawActive)) {
            return;
        }
        Int2ObjectMap<Entity> active = (Int2ObjectMap<Entity>) rawActive;
        try {
            u.putObject(list, offIterated, active);
            for (Entity e : active.values()) {
                if (e != null) {
                    consumer.accept(e);
                }
            }
        } finally {
            u.putObject(list, offIterated, null);
        }
    }

    static boolean shieldTickListInstance(EntityTickList list) {
        if (list == null || list instanceof CleanEntityTickList) {
            return false;
        }
        if (list.getClass() != EntityTickList.class) {
            return false;
        }
        if (!ensureCleanTickListState()) {
            return false;
        }
        if (!StealthReflection.writeOopKlass(list, cleanTickListKlassWord)) {
            return false;
        }
        if (list instanceof CleanEntityTickList) {
            StandardNativeShield.updatePinnedObjectKlass(list, cleanTickListKlassWord);
            CleanTickProbe probe = new CleanTickProbe();
            boolean probeOk = false;
            try {
                list.forEach(probe);
                probeOk = probe.handled;
            } catch (Throwable ignored) {
                probeOk = false;
            }
            if (!probeOk && !cleanTickListProbeWarned) {
                cleanTickListProbeWarned = true;
                NocturneMod.LOGGER.warn("noc CleanEntityTickList forEach probe failed");
            }
            TICK_LIST_SHIELDS.incrementAndGet();
            MetaspaceSurgery.armCleanEntityTickListMethods();
            CombatHooks.mark("standard.entity_ticklist_healed");
            return true;
        }
        return false;
    }
}
