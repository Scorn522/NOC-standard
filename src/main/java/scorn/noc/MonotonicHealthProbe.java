package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.DoubleSupplier;
import net.minecraft.network.syncher.EntityDataAccessor;
import net.minecraft.network.syncher.SynchedEntityData;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.level.Level;

/**
 * Generic monotonic slope health prober.
 *
 * <p>Only activates when conventional named/SynchedEntityData zeroing still leaves an entity's
 * health strictly above zero. Applies small reversible perturbations to non-system numeric slots
 * (instance fields, atomics, small primitive arrays, 1-hop helper objects, SynchedEntityData items,
 * and static fallback fields), measures {@code dh/dx}, drives decreasing secant/zero-crossing steps
 * until {@code h <= 0}, and atomically rolls back any slot that does not strictly reduce health.
 */
final class MonotonicHealthProbe {
    private static final int MAX_CANDIDATES = 64;
    private static final int MAX_SECANT_STEPS = 12;
    private static final int MAX_NAN_BISECTIONS = 4;
    private static final int MAX_ARRAY_PROBE_ELEMS = 8;
    private static final int MAX_TOTAL_PROBES = 256;
    private static final long MAX_PROBE_NANOS = 50_000_000L;
    private static final double MIN_DELTA_H = 1.0e-6D;
    private static final double MIN_SLOPE = 1.0e-12D;
    private static final ThreadLocal<Boolean> IN_PROBE = ThreadLocal.withInitial(() -> Boolean.FALSE);

    private MonotonicHealthProbe() {}

    static boolean probeAndZero(LivingEntity target) {
        if (target == null || CombatHooks.isRealPlayer(target)
                || StealthReflection.isTrustedVanillaClass(target.getClass())
                || !StealthReflection.ensureUnsafe()) {
            return false;
        }
        try {
            Level lvl = target.level();
            if (lvl != null && lvl.isClientSide) {
                return false;
            }
        } catch (Throwable ignored) {
        }
        if (StealthEscalation.isDisarmedClassFast(target.getClass())) {
            return false;
        }
        boolean allowStaticTier = !hasOtherLivingSameClassSibling(target);
        return probeAndZeroInternal(target, () -> safeReadVirtualHealth(target), allowStaticTier);
    }

    /** Package-private entrypoint for unit testing against synthetic health holders. */
    static boolean probeAndZero(Object root, DoubleSupplier healthReader) {
        return probeAndZero(root, healthReader, true);
    }

    /** Package-private overload allowing unit tests to verify Tier-2 static-field gating. */
    static boolean probeAndZero(Object root, DoubleSupplier healthReader, boolean allowStaticTier) {
        if (root == null || healthReader == null || !StealthReflection.ensureUnsafe()) {
            return false;
        }
        return probeAndZeroInternal(root, healthReader, allowStaticTier);
    }

    /** Package-private test hook for exercising SynchedDataItemSlot directly without a LivingEntity. */
    static boolean probeSynchedItemForTest(
            SynchedEntityData entityData, SynchedEntityData.DataItem<?> item, int entryId, DoubleSupplier reader) {
        if (entityData == null || item == null || reader == null || !StealthReflection.ensureUnsafe()) {
            return false;
        }
        Object curVal = StealthReflection.readField(item, "f_135391_", "value");
        if (!isBoxedOrBigNumber(curVal)) {
            return false;
        }
        if (Boolean.TRUE.equals(IN_PROBE.get())) {
            return false;
        }
        IN_PROBE.set(Boolean.TRUE);
        try {
            double hInitial = safeReadHealth(reader);
            if (!Double.isFinite(hInitial) || hInitial <= 0.0D) {
                return false;
            }
            ProbeBudget budget = new ProbeBudget();
            SynchedDataItemSlot slot = new SynchedDataItemSlot(entityData, item, entryId, curVal.getClass());
            double hAfter = probeSlot(slot, hInitial, reader, budget, null);
            return Double.isFinite(hAfter)
                    && (hAfter < hInitial - 1.0e-5D || (hAfter <= 0.0D && hInitial > 0.0D));
        } finally {
            IN_PROBE.set(Boolean.FALSE);
        }
    }

    private static boolean hasOtherLivingSameClassSibling(LivingEntity target) {
        try {
            Level lvl = target.level();
            if (!(lvl instanceof net.minecraft.server.level.ServerLevel serverLevel)) {
                return true;
            }
            Class<?> targetCls = target.getClass();
            for (Entity other : serverLevel.getAllEntities()) {
                if (other != null && other != target && !other.isRemoved()
                        && other.getClass() == targetCls && !CombatHooks.isZeroedHealth(other)) {
                    return true;
                }
            }
            return false;
        } catch (Throwable ignored) {
            return true;
        }
    }

    private static final class ProbeBudget {
        int remainingProbes = MAX_TOTAL_PROBES;
        final long deadlineNanos = System.nanoTime() + MAX_PROBE_NANOS;

        boolean exhausted() {
            return remainingProbes <= 0 || System.nanoTime() >= deadlineNanos;
        }

        boolean consume() {
            if (exhausted()) {
                return false;
            }
            remainingProbes--;
            return true;
        }
    }

    private static final class CommittedSlot {
        final NumericSlot slot;
        final Object origRaw;

        CommittedSlot(NumericSlot slot, Object origRaw) {
            this.slot = slot;
            this.origRaw = origRaw;
        }
    }

    private static double safeReadVirtualHealth(LivingEntity target) {
        try {
            return target.getHealth();
        } catch (Throwable ignored) {
            return Double.NaN;
        }
    }

    private static double safeReadHealth(DoubleSupplier reader) {
        try {
            return reader.getAsDouble();
        } catch (Throwable ignored) {
            return Double.NaN;
        }
    }

    private static boolean probeAndZeroInternal(
            Object root, DoubleSupplier healthReader, boolean allowStaticTier) {
        if (Boolean.TRUE.equals(IN_PROBE.get())) {
            return false;
        }
        IN_PROBE.set(Boolean.TRUE);
        try {
            double hCur = safeReadHealth(healthReader);
            if (!Double.isFinite(hCur) || hCur <= 0.0D) {
                return false;
            }
            double hInitial = hCur;
            List<NumericSlot> tier1 = collectCandidates(root, false);
            ProbeBudget budget = new ProbeBudget();
            hCur = runTier(tier1, hCur, healthReader, budget, null);

            if (allowStaticTier && hCur > 0.0D && !budget.exhausted()) {
                double hBeforeTier2 = hCur;
                List<NumericSlot> tier2 = collectCandidates(root, true);
                List<CommittedSlot> staticMutations = new ArrayList<>();
                hCur = runTier(tier2, hCur, healthReader, budget, staticMutations);
                if (!Double.isFinite(hCur) || hCur > 0.0D) {
                    for (int i = staticMutations.size() - 1; i >= 0; i--) {
                        CommittedSlot m = staticMutations.get(i);
                        safeRestore(m.slot, m.origRaw);
                    }
                    hCur = hBeforeTier2;
                }
            }

            if (Double.isFinite(hCur) && (hCur < hInitial - 1.0e-5D || (hCur <= 0.0D && hInitial > 0.0D))) {
                CombatHooks.mark("entity.monotonic_health_probed");
                return true;
            }
            return false;
        } finally {
            IN_PROBE.set(Boolean.FALSE);
        }
    }

    private static double runTier(
            List<NumericSlot> slots, double hCur, DoubleSupplier reader,
            ProbeBudget budget, List<CommittedSlot> committedSink) {
        for (int i = 0; i < slots.size() && hCur > 0.0D && !budget.exhausted(); i++) {
            hCur = probeSlot(slots.get(i), hCur, reader, budget, committedSink);
        }
        return hCur;
    }

    private static double probeSlot(
            NumericSlot slot, double h0, DoubleSupplier reader,
            ProbeBudget budget, List<CommittedSlot> committedSink) {
        if (budget.exhausted()) {
            return h0;
        }
        Object origRaw;
        double x0;
        try {
            origRaw = slot.snapshotRaw();
            x0 = slot.readDouble();
        } catch (Throwable ignored) {
            return h0;
        }
        if (!Double.isFinite(x0)) {
            return h0;
        }

        double delta = initialSmallStep(x0, slot.isIntegral());
        double wide = initialWideStep(x0, slot.isIntegral());
        double[] probeCandidates = new double[]{x0 + delta, x0 - delta, x0 + wide, x0 - wide};

        double x1 = Double.NaN;
        double h1 = h0;
        for (double cand : probeCandidates) {
            if (budget.exhausted()) {
                break;
            }
            if (!Double.isFinite(cand)) {
                continue;
            }
            double hProbe = writeAndRead(slot, cand, reader, budget);
            if (Double.isFinite(hProbe) && Math.abs(hProbe - h0) > MIN_DELTA_H) {
                x1 = cand;
                h1 = hProbe;
                break;
            }
        }
        if (!Double.isFinite(x1)) {
            safeRestore(slot, origRaw);
            return h0;
        }

        double xBest = h1 < h0 ? x1 : x0;
        double hBest = h1 < h0 ? h1 : h0;
        if (hBest <= 0.0D) {
            safeWriteOnly(slot, xBest);
            slot.onCommitted(true);
            if (committedSink != null) {
                committedSink.add(new CommittedSlot(slot, origRaw));
            }
            return hBest;
        }

        double xPrev = h1 < h0 ? x0 : x1;
        double hPrev = h1 < h0 ? h0 : h1;
        double xCur = xBest;
        double hCur = hBest;
        double decreasingSign = (h1 < h0) ? Math.signum(x1 - x0) : -Math.signum(x1 - x0);
        if (decreasingSign == 0.0D) {
            decreasingSign = -1.0D;
        }

        boolean testedZero = (x0 == 0.0D || x1 == 0.0D);
        int stallCount = 0;

        for (int iter = 0; iter < MAX_SECANT_STEPS && hBest > 0.0D && !budget.exhausted(); iter++) {
            double xNext = computeNextSecantOrFallback(
                    xPrev, hPrev, xCur, hCur, xBest, decreasingSign, delta, stallCount, slot.isIntegral());

            boolean crossesZero = !testedZero && xBest != 0.0D
                    && ((xBest > 0.0D && xNext <= 0.0D) || (xBest < 0.0D && xNext >= 0.0D));
            if (crossesZero) {
                testedZero = true;
                double[] zeroSample = sampleWithNanBisection(slot, reader, 0.0D, xBest, budget);
                if (zeroSample != null) {
                    double zx = zeroSample[0];
                    double zh = zeroSample[1];
                    if (zh < hBest - MIN_DELTA_H || (zh <= 0.0D && hBest > 0.0D)) {
                        xBest = zx;
                        hBest = zh;
                        stallCount = 0;
                    } else {
                        stallCount++;
                    }
                    if (hBest <= 0.0D) {
                        break;
                    }
                    if (zx != xCur) {
                        xPrev = xCur;
                        hPrev = hCur;
                        xCur = zx;
                        hCur = zh;
                        if (Double.isFinite(hCur - hPrev) && Math.abs(hCur - hPrev) > MIN_DELTA_H) {
                            decreasingSign = ((hCur - hPrev) / (xCur - xPrev)) > 0.0D ? -1.0D : 1.0D;
                        }
                    }
                    continue;
                }
            }

            if (slot.isIntegral() && Math.round(xNext) == Math.round(xCur)) {
                xNext = xCur + decreasingSign;
            }
            double[] sample = sampleWithNanBisection(slot, reader, xNext, xBest, budget);
            if (sample == null) {
                stallCount++;
                continue;
            }

            double sx = sample[0];
            double sh = sample[1];
            if (sh < hBest - MIN_DELTA_H || (sh <= 0.0D && hBest > 0.0D)) {
                xBest = sx;
                hBest = sh;
                stallCount = 0;
            } else {
                stallCount++;
            }
            if (hBest <= 0.0D) {
                break;
            }

            if (sx != xCur) {
                xPrev = xCur;
                hPrev = hCur;
                xCur = sx;
                hCur = sh;
                double slope = (hCur - hPrev) / (xCur - xPrev);
                if (Double.isFinite(slope) && Math.abs(slope) > MIN_SLOPE) {
                    decreasingSign = slope > 0.0D ? -1.0D : 1.0D;
                }
            } else {
                stallCount++;
            }
        }

        if (hBest < h0 - 1.0e-5D || (hBest <= 0.0D && h0 > 0.0D)) {
            safeWriteOnly(slot, xBest);
            slot.onCommitted(hBest <= 0.0D);
            if (committedSink != null) {
                committedSink.add(new CommittedSlot(slot, origRaw));
            }
            return hBest;
        }
        safeRestore(slot, origRaw);
        return h0;
    }

    private static double computeNextSecantOrFallback(
            double xPrev, double hPrev, double xCur, double hCur,
            double xBest, double decreasingSign, double baseStep, int stallCount, boolean integral) {
        double dx = xCur - xPrev;
        if (Math.abs(dx) > 1.0e-12D && Double.isFinite(hCur) && Double.isFinite(hPrev)) {
            double slope = (hCur - hPrev) / dx;
            if (Double.isFinite(slope) && Math.abs(slope) > MIN_SLOPE) {
                double eps = integral ? 0.0D : 1.0e-3D;
                double step = -(hCur * 1.001D + eps) / slope;
                if (Double.isFinite(step) && Math.abs(step) > 0.0D) {
                    double maxStep = Math.max(1.0e9D, Math.abs(xCur) * 16.0D);
                    if (!Double.isFinite(maxStep)) {
                        maxStep = 1.0e300D;
                    }
                    if (Math.abs(step) > maxStep) {
                        step = Math.copySign(maxStep, step);
                    }
                    double target = xCur + step;
                    if (!Double.isFinite(target)) {
                        target = Math.copySign(1.0e300D, step);
                    }
                    if (integral && Math.round(target) == Math.round(xCur)) {
                        return xCur + (slope > 0.0D ? -1.0D : 1.0D);
                    }
                    return target;
                }
            }
        }
        double geom = Math.max(1.0D, baseStep) * Math.pow(2.0D, Math.min(stallCount, 12));
        double fallback = xBest + decreasingSign * geom;
        return Double.isFinite(fallback) ? fallback : Math.copySign(1.0e300D, decreasingSign);
    }

    private static double[] sampleWithNanBisection(
            NumericSlot slot, DoubleSupplier reader, double xTarget, double xFallbackBest, ProbeBudget budget) {
        if (!Double.isFinite(xTarget)) {
            return null;
        }
        double h = writeAndRead(slot, xTarget, reader, budget);
        if (Double.isFinite(h)) {
            return new double[]{xTarget, h};
        }
        double lo = xFallbackBest;
        double hi = xTarget;
        double bestFiniteX = Double.NaN;
        double bestFiniteH = Double.POSITIVE_INFINITY;
        for (int b = 0; b < MAX_NAN_BISECTIONS && !budget.exhausted(); b++) {
            double mid = lo + 0.5D * (hi - lo);
            if (!Double.isFinite(mid) || (slot.isIntegral() && Math.round(mid) == Math.round(lo))) {
                break;
            }
            double hm = writeAndRead(slot, mid, reader, budget);
            if (Double.isFinite(hm)) {
                bestFiniteX = mid;
                bestFiniteH = hm;
                lo = mid;
            } else {
                hi = mid;
            }
        }
        return Double.isFinite(bestFiniteX) ? new double[]{bestFiniteX, bestFiniteH} : null;
    }

    private static double initialSmallStep(double x0, boolean integral) {
        double ax = Math.abs(x0);
        if (integral) {
            return Math.max(1.0D, Math.min(1024.0D, Math.rint(ax * 0.01D)));
        }
        return ax < 1.0e-3D ? 1.0D : Math.max(1.0e-3D, ax * 0.01D);
    }

    private static double initialWideStep(double x0, boolean integral) {
        double ax = Math.abs(x0);
        if (integral) {
            return Math.max(64.0D, Math.min(1.0e15D, Math.rint(ax * 0.5D)));
        }
        return Math.max(64.0D, ax * 0.5D);
    }

    private static void safeWriteOnly(NumericSlot slot, double val) {
        if (!Double.isFinite(val)) {
            return;
        }
        try {
            slot.writeDouble(val);
        } catch (Throwable ignored) {
        }
    }

    private static double writeAndRead(NumericSlot slot, double val, DoubleSupplier reader, ProbeBudget budget) {
        if (!Double.isFinite(val) || !budget.consume()) {
            return Double.NaN;
        }
        try {
            slot.writeDouble(val);
            return safeReadHealth(reader);
        } catch (Throwable ignored) {
            return Double.NaN;
        }
    }

    private static void safeRestore(NumericSlot slot, Object origRaw) {
        try {
            slot.restoreRaw(origRaw);
        } catch (Throwable ignored) {
        }
    }

    private static List<NumericSlot> collectCandidates(Object root, boolean staticTier) {
        List<NumericSlot> out = new ArrayList<>();
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        visited.add(root);

        if (!staticTier) {
            scanObjectFields(root, out, visited, 0);
            if (root instanceof LivingEntity living && out.size() < MAX_CANDIDATES) {
                scanSynchedDataItems(living, out);
            }
        } else {
            scanStaticFields(root.getClass(), out);
        }
        return out;
    }

    private static void scanObjectFields(Object owner, List<NumericSlot> out, Set<Object> visited, int depth) {
        if (owner == null || out.size() >= MAX_CANDIDATES) {
            return;
        }
        for (Class<?> cur = owner.getClass(); cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEnginePackage(cur.getName())
                && out.size() < MAX_CANDIDATES; cur = cur.getSuperclass()) {
            for (Field f : StealthReflection.declaredFieldsRaw(cur)) {
                if (out.size() >= MAX_CANDIDATES) break;
                int mod = f.getModifiers();
                if (Modifier.isStatic(mod) || f.isSynthetic() || f.getName().startsWith("$")) {
                    continue;
                }
                Class<?> ft = f.getType();
                long off = StealthReflection.objectFieldOffset(f);
                if (off <= 0L) {
                    continue;
                }
                if (isPrimitiveNumeric(ft)) {
                    if (!Modifier.isFinal(mod)) {
                        out.add(new InstancePrimitiveSlot(owner, off, ft));
                    }
                    continue;
                }
                if (ft == boolean.class || ft == byte.class || ft == short.class || ft == char.class
                        || StealthReflection.mhGetObject == null) {
                    continue;
                }
                Object val = readObjectUnsafe(owner, off);
                if (val == null) {
                    continue;
                }
                addReferenceCandidate(owner, off, false, mod, val, out, visited, depth);
            }
        }
    }

    private static void scanStaticFields(Class<?> rootCls, List<NumericSlot> out) {
        if (rootCls == null || StealthReflection.mhStaticFieldBase == null
                || StealthReflection.mhStaticFieldOffset == null) {
            return;
        }
        for (Class<?> cur = rootCls; cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEnginePackage(cur.getName())
                && out.size() < MAX_CANDIDATES; cur = cur.getSuperclass()) {
            for (Field f : StealthReflection.declaredFieldsRaw(cur)) {
                if (out.size() >= MAX_CANDIDATES) break;
                int mod = f.getModifiers();
                if (!Modifier.isStatic(mod) || f.isSynthetic() || f.getName().startsWith("$")) {
                    continue;
                }
                try {
                    Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, f);
                    long off = (long) StealthReflection.mhStaticFieldOffset.invoke(
                            StealthReflection.unsafeInstance, f);
                    if (base == null || off <= 0L) {
                        continue;
                    }
                    Class<?> ft = f.getType();
                    if (isPrimitiveNumeric(ft)) {
                        if (!Modifier.isFinal(mod)) {
                            out.add(new InstancePrimitiveSlot(base, off, ft));
                        }
                        continue;
                    }
                    if (ft == boolean.class || ft == byte.class || ft == short.class || ft == char.class
                            || StealthReflection.mhGetObject == null) {
                        continue;
                    }
                    Object val = readObjectUnsafe(base, off);
                    if (val == null) {
                        continue;
                    }
                    addReferenceCandidate(base, off, true, mod, val, out, null, 1);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void addReferenceCandidate(
            Object owner, long off, boolean isStatic, int modifiers, Object val,
            List<NumericSlot> out, Set<Object> visited, int depth) {
        if (out.size() >= MAX_CANDIDATES || val == null) {
            return;
        }
        if (val instanceof AtomicInteger ai) {
            out.add(new AtomicIntSlot(ai));
            return;
        }
        if (val instanceof AtomicLong al) {
            out.add(new AtomicLongSlot(al));
            return;
        }
        if (val instanceof AtomicReference<?> ar && ar.get() instanceof Number) {
            out.add(new AtomicRefSlot(ar));
            return;
        }
        if (val instanceof float[] fa && fa.length > 0 && fa.length <= MAX_ARRAY_PROBE_ELEMS) {
            for (int i = 0; i < fa.length && out.size() < MAX_CANDIDATES; i++) {
                out.add(new FloatArraySlot(fa, i));
            }
            return;
        }
        if (val instanceof double[] da && da.length > 0 && da.length <= MAX_ARRAY_PROBE_ELEMS) {
            for (int i = 0; i < da.length && out.size() < MAX_CANDIDATES; i++) {
                out.add(new DoubleArraySlot(da, i));
            }
            return;
        }
        if (val instanceof int[] ia && ia.length > 0 && ia.length <= MAX_ARRAY_PROBE_ELEMS) {
            for (int i = 0; i < ia.length && out.size() < MAX_CANDIDATES; i++) {
                out.add(new IntArraySlot(ia, i));
            }
            return;
        }
        if (val instanceof long[] la && la.length > 0 && la.length <= MAX_ARRAY_PROBE_ELEMS) {
            for (int i = 0; i < la.length && out.size() < MAX_CANDIDATES; i++) {
                out.add(new LongArraySlot(la, i));
            }
            return;
        }
        if (isBoxedOrBigNumber(val)) {
            if (!Modifier.isFinal(modifiers)) {
                out.add(new BoxedNumberSlot(owner, off, val.getClass()));
            }
            return;
        }
        if (!isStatic && depth == 0 && visited != null && shouldTraverseSubObject(val) && visited.add(val)) {
            scanObjectFields(val, out, visited, 1);
        }
    }

    private static void scanSynchedDataItems(LivingEntity living, List<NumericSlot> out) {
        SynchedEntityData data = StealthFieldScrub.readRawEntityData(living);
        if (data == null) {
            return;
        }
        Object rawItems = StealthReflection.readField(data, "f_135345_", "itemsById");
        if (!(rawItems instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap<?> items) || items.isEmpty()) {
            return;
        }
        EntityDataAccessor<Float> healthAccessor = StealthFieldScrub.resolveLivingHealthAccessor();
        int healthId = healthAccessor != null ? healthAccessor.getId() : -1;
        for (var entry : items.int2ObjectEntrySet()) {
            if (out.size() >= MAX_CANDIDATES) break;
            int id = entry.getIntKey();
            if (id == healthId) continue;
            if (!(entry.getValue() instanceof SynchedEntityData.DataItem<?> item)) continue;
            Object curVal = StealthReflection.readField(item, "f_135391_", "value");
            if (isBoxedOrBigNumber(curVal)) {
                out.add(new SynchedDataItemSlot(data, item, id, curVal.getClass()));
            }
        }
    }

    private static boolean shouldTraverseSubObject(Object val) {
        if (val == null || val instanceof Entity || val instanceof Level
                || val instanceof Class<?> || val instanceof ClassLoader
                || val instanceof Thread || val instanceof Enum<?>
                || val instanceof Collection<?> || val instanceof Map<?, ?>
                || val instanceof Throwable) {
            return false;
        }
        Class<?> cls = val.getClass();
        return !cls.isArray() && !cls.isPrimitive() && !StealthReflection.isSystemOrEnginePackage(cls.getName());
    }

    private static boolean isPrimitiveNumeric(Class<?> ft) {
        return ft == float.class || ft == double.class || ft == int.class || ft == long.class;
    }

    private static boolean isBoxedOrBigNumber(Object val) {
        return val instanceof Float || val instanceof Double
                || val instanceof Integer || val instanceof Long
                || val instanceof BigDecimal || val instanceof BigInteger;
    }

    private static Object readObjectUnsafe(Object owner, long off) {
        try {
            return StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, owner, off);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static float clampToFloat(double v) {
        if (Double.isNaN(v)) return 0.0F;
        if (v >= Float.MAX_VALUE) return Float.MAX_VALUE;
        if (v <= -Float.MAX_VALUE) return -Float.MAX_VALUE;
        return (float) v;
    }

    private static int clampToInt(double v) {
        if (v >= Integer.MAX_VALUE) return Integer.MAX_VALUE;
        if (v <= Integer.MIN_VALUE) return Integer.MIN_VALUE;
        return (int) Math.round(v);
    }

    private static long clampToLong(double v) {
        if (v >= Long.MAX_VALUE) return Long.MAX_VALUE;
        if (v <= Long.MIN_VALUE) return Long.MIN_VALUE;
        return Math.round(v);
    }

    private static Object coerceBoxedNumber(Class<?> numberClass, double val) {
        if (numberClass == Float.class) return Float.valueOf(clampToFloat(val));
        if (numberClass == Double.class) return Double.valueOf(val);
        if (numberClass == Integer.class) return Integer.valueOf(clampToInt(val));
        if (numberClass == Long.class) return Long.valueOf(clampToLong(val));
        if (numberClass == BigDecimal.class) {
            return Double.isFinite(val) ? BigDecimal.valueOf(val) : BigDecimal.ZERO;
        }
        if (numberClass == BigInteger.class) {
            return BigInteger.valueOf(clampToLong(val));
        }
        return null;
    }

    private interface NumericSlot {
        boolean isIntegral();
        double readDouble();
        Object snapshotRaw();
        void writeDouble(double value);
        void restoreRaw(Object raw);
        default void onCommitted(boolean reachedZero) {}
    }

    private static final class InstancePrimitiveSlot implements NumericSlot {
        private final Object owner;
        private final long offset;
        private final Class<?> type;

        InstancePrimitiveSlot(Object owner, long offset, Class<?> type) {
            this.owner = owner;
            this.offset = offset;
            this.type = type;
        }

        @Override
        public boolean isIntegral() {
            return type == int.class || type == long.class;
        }

        @Override
        public double readDouble() {
            try {
                if (type == float.class) {
                    return ((Float) StealthReflection.mhGetFloat.invoke(
                            StealthReflection.unsafeInstance, owner, offset)).doubleValue();
                }
                if (type == double.class) {
                    return ((Double) StealthReflection.mhGetDouble.invoke(
                            StealthReflection.unsafeInstance, owner, offset)).doubleValue();
                }
                if (type == int.class) {
                    return ((Integer) StealthReflection.mhGetInt.invoke(
                            StealthReflection.unsafeInstance, owner, offset)).doubleValue();
                }
                if (type == long.class) {
                    return ((Long) StealthReflection.mhGetLong.invoke(
                            StealthReflection.unsafeInstance, owner, offset)).doubleValue();
                }
            } catch (Throwable ignored) {
            }
            return Double.NaN;
        }

        @Override
        public Object snapshotRaw() {
            try {
                if (type == float.class) {
                    return StealthReflection.mhGetFloat.invoke(StealthReflection.unsafeInstance, owner, offset);
                }
                if (type == double.class) {
                    return StealthReflection.mhGetDouble.invoke(StealthReflection.unsafeInstance, owner, offset);
                }
                if (type == int.class) {
                    return StealthReflection.mhGetInt.invoke(StealthReflection.unsafeInstance, owner, offset);
                }
                if (type == long.class) {
                    return StealthReflection.mhGetLong.invoke(StealthReflection.unsafeInstance, owner, offset);
                }
            } catch (Throwable ignored) {
            }
            return null;
        }

        @Override
        public void writeDouble(double value) {
            try {
                if (type == float.class) {
                    StealthReflection.mhPutFloat.invoke(
                            StealthReflection.unsafeInstance, owner, offset, clampToFloat(value));
                } else if (type == double.class) {
                    StealthReflection.mhPutDouble.invoke(
                            StealthReflection.unsafeInstance, owner, offset, value);
                } else if (type == int.class) {
                    StealthReflection.mhPutInt.invoke(
                            StealthReflection.unsafeInstance, owner, offset, clampToInt(value));
                } else if (type == long.class) {
                    StealthReflection.mhPutLong.invoke(
                            StealthReflection.unsafeInstance, owner, offset, clampToLong(value));
                }
            } catch (Throwable ignored) {
            }
        }

        @Override
        public void restoreRaw(Object raw) {
            if (raw == null) return;
            try {
                if (type == float.class) {
                    StealthReflection.mhPutFloat.invoke(
                            StealthReflection.unsafeInstance, owner, offset, ((Float) raw).floatValue());
                } else if (type == double.class) {
                    StealthReflection.mhPutDouble.invoke(
                            StealthReflection.unsafeInstance, owner, offset, ((Double) raw).doubleValue());
                } else if (type == int.class) {
                    StealthReflection.mhPutInt.invoke(
                            StealthReflection.unsafeInstance, owner, offset, ((Integer) raw).intValue());
                } else if (type == long.class) {
                    StealthReflection.mhPutLong.invoke(
                            StealthReflection.unsafeInstance, owner, offset, ((Long) raw).longValue());
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static final class BoxedNumberSlot implements NumericSlot {
        private final Object owner;
        private final long offset;
        private final Class<?> concreteType;

        BoxedNumberSlot(Object owner, long offset, Class<?> concreteType) {
            this.owner = owner;
            this.offset = offset;
            this.concreteType = concreteType;
        }

        @Override
        public boolean isIntegral() {
            return concreteType == Integer.class || concreteType == Long.class || concreteType == BigInteger.class;
        }

        @Override
        public double readDouble() {
            Object v = readObjectUnsafe(owner, offset);
            return v instanceof Number n ? n.doubleValue() : Double.NaN;
        }

        @Override
        public Object snapshotRaw() {
            return readObjectUnsafe(owner, offset);
        }

        @Override
        public void writeDouble(double value) {
            Object next = coerceBoxedNumber(concreteType, value);
            if (next != null) {
                restoreRaw(next);
            }
        }

        @Override
        public void restoreRaw(Object raw) {
            if (raw == null || StealthReflection.mhPutObject == null) return;
            try {
                StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, owner, offset, raw);
            } catch (Throwable ignored) {
            }
        }
    }

    private static final class AtomicIntSlot implements NumericSlot {
        private final AtomicInteger ref;

        AtomicIntSlot(AtomicInteger ref) {
            this.ref = ref;
        }

        @Override public boolean isIntegral() { return true; }
        @Override public double readDouble() { return ref.get(); }
        @Override public Object snapshotRaw() { return Integer.valueOf(ref.get()); }
        @Override public void writeDouble(double value) { ref.set(clampToInt(value)); }
        @Override public void restoreRaw(Object raw) {
            if (raw instanceof Integer i) ref.set(i.intValue());
        }
    }

    private static final class AtomicLongSlot implements NumericSlot {
        private final AtomicLong ref;

        AtomicLongSlot(AtomicLong ref) {
            this.ref = ref;
        }

        @Override public boolean isIntegral() { return true; }
        @Override public double readDouble() { return ref.get(); }
        @Override public Object snapshotRaw() { return Long.valueOf(ref.get()); }
        @Override public void writeDouble(double value) { ref.set(clampToLong(value)); }
        @Override public void restoreRaw(Object raw) {
            if (raw instanceof Long l) ref.set(l.longValue());
        }
    }

    private static final class AtomicRefSlot implements NumericSlot {
        @SuppressWarnings("rawtypes")
        private final AtomicReference ref;
        private final Class<?> concreteType;

        AtomicRefSlot(AtomicReference<?> ref) {
            this.ref = ref;
            Object cur = ref.get();
            this.concreteType = cur != null ? cur.getClass() : Double.class;
        }

        @Override
        public boolean isIntegral() {
            return concreteType == Integer.class || concreteType == Long.class || concreteType == BigInteger.class;
        }

        @Override
        public double readDouble() {
            return ref.get() instanceof Number n ? n.doubleValue() : Double.NaN;
        }

        @Override
        public Object snapshotRaw() {
            return ref.get();
        }

        @Override
        @SuppressWarnings("unchecked")
        public void writeDouble(double value) {
            Object next = coerceBoxedNumber(concreteType, value);
            if (next != null) {
                ref.set(next);
            }
        }

        @Override
        @SuppressWarnings("unchecked")
        public void restoreRaw(Object raw) {
            if (raw != null) {
                ref.set(raw);
            }
        }
    }

    private static final class FloatArraySlot implements NumericSlot {
        private final float[] arr;
        private final int idx;

        FloatArraySlot(float[] arr, int idx) {
            this.arr = arr;
            this.idx = idx;
        }

        @Override public boolean isIntegral() { return false; }
        @Override public double readDouble() { return arr[idx]; }
        @Override public Object snapshotRaw() { return Float.valueOf(arr[idx]); }
        @Override public void writeDouble(double value) { arr[idx] = clampToFloat(value); }
        @Override public void restoreRaw(Object raw) {
            if (raw instanceof Float f) arr[idx] = f.floatValue();
        }
    }

    private static final class DoubleArraySlot implements NumericSlot {
        private final double[] arr;
        private final int idx;

        DoubleArraySlot(double[] arr, int idx) {
            this.arr = arr;
            this.idx = idx;
        }

        @Override public boolean isIntegral() { return false; }
        @Override public double readDouble() { return arr[idx]; }
        @Override public Object snapshotRaw() { return Double.valueOf(arr[idx]); }
        @Override public void writeDouble(double value) { arr[idx] = value; }
        @Override public void restoreRaw(Object raw) {
            if (raw instanceof Double d) arr[idx] = d.doubleValue();
        }
    }

    private static final class IntArraySlot implements NumericSlot {
        private final int[] arr;
        private final int idx;

        IntArraySlot(int[] arr, int idx) {
            this.arr = arr;
            this.idx = idx;
        }

        @Override public boolean isIntegral() { return true; }
        @Override public double readDouble() { return arr[idx]; }
        @Override public Object snapshotRaw() { return Integer.valueOf(arr[idx]); }
        @Override public void writeDouble(double value) { arr[idx] = clampToInt(value); }
        @Override public void restoreRaw(Object raw) {
            if (raw instanceof Integer i) arr[idx] = i.intValue();
        }
    }

    private static final class LongArraySlot implements NumericSlot {
        private final long[] arr;
        private final int idx;

        LongArraySlot(long[] arr, int idx) {
            this.arr = arr;
            this.idx = idx;
        }

        @Override public boolean isIntegral() { return true; }
        @Override public double readDouble() { return arr[idx]; }
        @Override public Object snapshotRaw() { return Long.valueOf(arr[idx]); }
        @Override public void writeDouble(double value) { arr[idx] = clampToLong(value); }
        @Override public void restoreRaw(Object raw) {
            if (raw instanceof Long l) arr[idx] = l.longValue();
        }
    }

    private static final class SynchedDataItemSlot implements NumericSlot {
        private final SynchedEntityData entityData;
        private final SynchedEntityData.DataItem<?> item;
        private final int entryId;
        private final Class<?> concreteType;

        SynchedDataItemSlot(SynchedEntityData entityData, SynchedEntityData.DataItem<?> item,
                int entryId, Class<?> concreteType) {
            this.entityData = entityData;
            this.item = item;
            this.entryId = entryId;
            this.concreteType = concreteType;
        }

        @Override
        public boolean isIntegral() {
            return concreteType == Integer.class || concreteType == Long.class || concreteType == BigInteger.class;
        }

        @Override
        public double readDouble() {
            Object cur = StealthReflection.readField(item, "f_135391_", "value");
            return cur instanceof Number n ? n.doubleValue() : Double.NaN;
        }

        @Override
        public Object snapshotRaw() {
            return StealthReflection.readField(item, "f_135391_", "value");
        }

        @Override
        public void writeDouble(double value) {
            Object next = coerceBoxedNumber(concreteType, value);
            if (next != null) {
                StealthReflection.writeField(item, "f_135391_", "value", next);
            }
        }

        @Override
        public void restoreRaw(Object raw) {
            if (raw != null) {
                StealthReflection.writeField(item, "f_135391_", "value", raw);
            }
        }

        @Override
        public void onCommitted(boolean reachedZero) {
            CombatHooks.recordZeroedHealthAccessor(entityData, entryId);
            CombatHooks.recordZeroedHealthItem(item);
            StealthReflection.writeBooleanField(item, "f_135392_", "dirty", true);
            StealthReflection.writeBooleanField(entityData, "f_135347_", "isDirty", true);
        }
    }
}
