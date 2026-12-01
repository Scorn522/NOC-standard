package scorn.noc;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Function;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.LivingEntity;

/**
 * Runtime Stage 2 All-Super fallback & clean bytecode replay bridge.
 */
final class MethodDefense {
    private static final Set<String> ALL_SUPER_TARGETS = claimTargetSet();
    private static final Function<byte[], byte[]> ALL_SUPER_TRANSFORM = claimAllSuperTransform();
    private static final BiFunction<String, ClassLoader, byte[]> REPLAY_CLEAN_FN = claimReplayFn();
    private static volatile MethodHandle superDiscardHandle;
    private static volatile MethodHandle superSetRemovedHandle;
    private static volatile MethodHandle superSetHealthHandle;
    private static volatile boolean superHandlesResolved;

    private MethodDefense() {}

    @SuppressWarnings("unchecked")
    private static Set<String> claimTargetSet() {
        Object val = System.getProperties().remove("scorn.noc.launch.allSuperTargets");
        return val instanceof Set<?> set ? (Set<String>) set : null;
    }

    @SuppressWarnings("unchecked")
    private static Function<byte[], byte[]> claimAllSuperTransform() {
        Object val = System.getProperties().remove("scorn.noc.launch.allSuperFn");
        return val instanceof Function<?, ?> fn ? (Function<byte[], byte[]>) fn : null;
    }

    @SuppressWarnings("unchecked")
    private static BiFunction<String, ClassLoader, byte[]> claimReplayFn() {
        Object val = System.getProperties().remove("scorn.noc.launch.replayFn");
        return val instanceof BiFunction<?, ?, ?> fn ? (BiFunction<String, ClassLoader, byte[]>) fn : null;
    }

    static boolean markAllSuperTarget(Class<?> cls) {
        if (cls == null || ALL_SUPER_TARGETS == null || cls.isHidden()) return false;
        boolean added = false;
        for (Class<?> cur = cls; cur != null && Entity.class.isAssignableFrom(cur); cur = cur.getSuperclass()) {
            String name = cur.getName();
            if (name.startsWith("net.minecraft.") || name.startsWith("scorn.noc.")) break;
            if (!cur.isHidden() && ALL_SUPER_TARGETS.add(name.replace('.', '/'))) {
                added = true;
            }
        }
        return added;
    }

    static byte[] allSuperBytes(byte[] raw) {
        if (raw == null || ALL_SUPER_TRANSFORM == null) return null;
        try {
            return ALL_SUPER_TRANSFORM.apply(raw);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static byte[] replayCleanClass(String internalName, ClassLoader loader) {
        if (internalName == null || REPLAY_CLEAN_FN == null) return null;
        try {
            return REPLAY_CLEAN_FN.apply(internalName, loader);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static MethodHandles.Lookup resolveLookupFor(Class<?> owner) {
        MethodHandles.Lookup lk = KlassShadow.implLookup();
        if (lk != null) return lk;
        try {
            return MethodHandles.privateLookupIn(owner, MethodHandles.lookup());
        } catch (Throwable ignored) {
            return MethodHandles.lookup();
        }
    }

    private static MethodHandle findSpecialAny(Class<?> owner, MethodType mt, String... names) {
        MethodHandles.Lookup lk = resolveLookupFor(owner);
        for (String name : names) {
            try {
                return lk.findSpecial(owner, name, mt, owner);
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static void ensureSuperHandles() {
        if (superHandlesResolved) return;
        superHandlesResolved = true;
        superDiscardHandle = findSpecialAny(Entity.class,
                MethodType.methodType(void.class, Entity.RemovalReason.class),
                "m_142687_", "remove");
        superSetRemovedHandle = findSpecialAny(Entity.class,
                MethodType.methodType(void.class, Entity.RemovalReason.class),
                "m_142467_", "setRemoved");
        superSetHealthHandle = findSpecialAny(LivingEntity.class,
                MethodType.methodType(void.class, float.class),
                "m_21153_", "setHealth");
    }

    static boolean escalateSuperFallback(Entity target) {
        if (target == null) return false;
        Class<?> cls = target.getClass();
        boolean marked = markAllSuperTarget(cls);
        ensureSuperHandles();
        boolean invoked = false;
        if (target instanceof LivingEntity living && superSetHealthHandle != null) {
            try {
                superSetHealthHandle.invoke(living, 0.0F);
                invoked = true;
            } catch (Throwable ignored) {
            }
        }
        if (superDiscardHandle != null) {
            try {
                superDiscardHandle.invoke(target, Entity.RemovalReason.DISCARDED);
                invoked = true;
            } catch (Throwable ignored) {
            }
        }
        if (superSetRemovedHandle != null) {
            try {
                superSetRemovedHandle.invoke(target, Entity.RemovalReason.DISCARDED);
                invoked = true;
            } catch (Throwable ignored) {
            }
        }
        if (marked || invoked) {
            CombatHooks.mark("stealth.all_super_fallback");
        }
        return invoked;
    }
}
