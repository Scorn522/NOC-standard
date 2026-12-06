package scorn.noc;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.LivingEntity;

/**
 * Runtime Stage 2 All-Super fallback & clean bytecode replay bridge.
 */
final class MethodDefense {
    private static final Set<String> ALL_SUPER_TARGETS = claimTargetSet();
    private static final Function<byte[], byte[]> ALL_SUPER_TRANSFORM = claimAllSuperTransform();
    private static final BiFunction<String, ClassLoader, byte[]> REPLAY_CLEAN_FN = claimReplayFn();
    private static final Function<Object[], byte[]> RESTORE_BASELINE_FN = claimRestoreBaselineFn();
    private static final Predicate<Object[]> VALIDATE_SCHEMA_FN = claimValidateSchemaFn();
    private static final Supplier<String> PATCH_LEDGER_SUMMARY_FN = claimPatchLedgerSummaryFn();
    private static final Function<Object[], Integer> ANALYZE_ZERO_HEALTH_FN = claimAnalyzeZeroHealthFn();
    private static final BiFunction<byte[], Set<String>, byte[]> HOT_ZERO_HEALTH_FN = claimHotZeroHealthFn();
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

    @SuppressWarnings("unchecked")
    private static Function<Object[], byte[]> claimRestoreBaselineFn() {
        Object val = System.getProperties().remove("scorn.noc.launch.restoreBaselineFn");
        return val instanceof Function<?, ?> fn ? (Function<Object[], byte[]>) fn : null;
    }

    @SuppressWarnings("unchecked")
    private static Predicate<Object[]> claimValidateSchemaFn() {
        Object val = System.getProperties().remove("scorn.noc.launch.validateSchemaFn");
        return val instanceof Predicate<?> pred ? (Predicate<Object[]>) pred : null;
    }

    @SuppressWarnings("unchecked")
    private static Supplier<String> claimPatchLedgerSummaryFn() {
        Object val = System.getProperties().remove("scorn.noc.launch.patchLedgerSummaryFn");
        return val instanceof Supplier<?> sup ? (Supplier<String>) sup : null;
    }

    @SuppressWarnings("unchecked")
    private static Function<Object[], Integer> claimAnalyzeZeroHealthFn() {
        Object val = System.getProperties().remove("scorn.noc.launch.analyzeZeroHealthFn");
        return val instanceof Function<?, ?> fn ? (Function<Object[], Integer>) fn : null;
    }

    @SuppressWarnings("unchecked")
    private static BiFunction<byte[], Set<String>, byte[]> claimHotZeroHealthFn() {
        Object val = System.getProperties().remove("scorn.noc.launch.hotZeroHealthFn");
        return val instanceof BiFunction<?, ?, ?> fn ? (BiFunction<byte[], Set<String>, byte[]>) fn : null;
    }

    static int analyzeZeroHealthBytecode(byte[] raw, Set<String> outRefs,
            Set<String> outStaticHelpers, int[] outMask) {
        if (raw == null || raw.length < 16 || ANALYZE_ZERO_HEALTH_FN == null) {
            return 0;
        }
        try {
            Integer res = ANALYZE_ZERO_HEALTH_FN.apply(new Object[]{raw, outRefs, outStaticHelpers, outMask});
            return res != null ? res.intValue() : 0;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static int analyzeHelperClassRefs(byte[] raw, Set<String> outRefs) {
        if (raw == null || raw.length < 16 || ANALYZE_ZERO_HEALTH_FN == null) {
            return 0;
        }
        try {
            Integer res = ANALYZE_ZERO_HEALTH_FN.apply(new Object[]{raw, outRefs});
            return res != null ? res.intValue() : 0;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static byte[] hotWeaveZeroHealthBytes(byte[] raw, Set<String> staticHelperSpecs) {
        if (raw == null || raw.length < 16 || HOT_ZERO_HEALTH_FN == null) {
            return null;
        }
        try {
            return HOT_ZERO_HEALTH_FN.apply(raw, staticHelperSpecs);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static byte[] restoreAgainstBaseline(ClassLoader loader, byte[] runtimeBytes, byte[] baselineBytes) {
        if (runtimeBytes == null || baselineBytes == null || RESTORE_BASELINE_FN == null) {
            return runtimeBytes;
        }
        try {
            byte[] out = RESTORE_BASELINE_FN.apply(new Object[]{loader, runtimeBytes, baselineBytes});
            return out != null ? out : runtimeBytes;
        } catch (Throwable ignored) {
            return runtimeBytes;
        }
    }

    static boolean validateSchema(byte[] original, byte[] transformed, String expectedInternalName) {
        if (original == null || transformed == null || VALIDATE_SCHEMA_FN == null) {
            return false;
        }
        try {
            return VALIDATE_SCHEMA_FN.test(new Object[]{original, transformed, expectedInternalName});
        } catch (Throwable ignored) {
            return false;
        }
    }

    static String patchLedgerSummary() {
        if (PATCH_LEDGER_SUMMARY_FN == null) {
            return "unavailable";
        }
        try {
            String summary = PATCH_LEDGER_SUMMARY_FN.get();
            return summary != null ? summary : "unavailable";
        } catch (Throwable ignored) {
            return "unavailable";
        }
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

    static boolean invokeSuperRemove(Entity target, Entity.RemovalReason reason) {
        if (target == null || reason == null) {
            return false;
        }
        ensureSuperHandles();
        boolean invoked = false;
        if (superDiscardHandle != null) {
            try {
                superDiscardHandle.invoke(target, reason);
                invoked = true;
            } catch (Throwable ignored) {
            }
        }
        if (target.removalReason == null && superSetRemovedHandle != null) {
            try {
                superSetRemovedHandle.invoke(target, reason);
                invoked = true;
            } catch (Throwable ignored) {
            }
        }
        return invoked;
    }
}
