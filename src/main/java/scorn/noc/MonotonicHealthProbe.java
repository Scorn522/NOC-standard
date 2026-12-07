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
import java.util.UUID;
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
    private static final int MAX_PAIRWISE_SLOTS = 16;
    private static final int MAX_MAP_PROBE_SIZE = 4096;
    private static final int MAX_SECANT_STEPS = 12;
    private static final int MAX_NAN_BISECTIONS = 4;
    private static final int MAX_ARRAY_PROBE_ELEMS = 8;
    private static final int MAX_TOTAL_PROBES = 512;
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

            if (hCur > 0.0D && !budget.exhausted() && tier1.size() >= 2) {
                hCur = probePairwiseLinkedSlots(tier1, hCur, healthReader, budget, null);
            }

            if (allowStaticTier && hCur > 0.0D && !budget.exhausted()) {
                double hBeforeTier2 = hCur;
                List<NumericSlot> tier2 = collectCandidates(root, true);
                List<CommittedSlot> staticMutations = new ArrayList<>();
                hCur = runTier(tier2, hCur, healthReader, budget, staticMutations);
                if (hCur > 0.0D && !budget.exhausted() && tier2.size() >= 2) {
                    hCur = probePairwiseLinkedSlots(tier2, hCur, healthReader, budget, staticMutations);
                }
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

    private static double probePairwiseLinkedSlots(
            List<NumericSlot> slots, double hCur, DoubleSupplier reader,
            ProbeBudget budget, List<CommittedSlot> committedSink) {
        int limit = Math.min(slots.size(), MAX_PAIRWISE_SLOTS);
        for (int i = 0; i < limit && hCur > 0.0D && !budget.exhausted(); i++) {
            NumericSlot a = slots.get(i);
            for (int j = i + 1; j < limit && hCur > 0.0D && !budget.exhausted(); j++) {
                hCur = probePair(a, slots.get(j), hCur, reader, budget, committedSink);
            }
        }
        return hCur;
    }

    private static double probePair(
            NumericSlot a, NumericSlot b, double h0, DoubleSupplier reader,
            ProbeBudget budget, List<CommittedSlot> committedSink) {
        if (budget.exhausted()) {
            return h0;
        }
        Object origA;
        Object origB;
        double xa0;
        double xb0;
        try {
            origA = a.snapshotRaw();
            origB = b.snapshotRaw();
            xa0 = a.readDouble();
            xb0 = b.readDouble();
        } catch (Throwable ignored) {
            return h0;
        }
        if (!Double.isFinite(xa0) || !Double.isFinite(xb0)) {
            return h0;
        }

        double bestH = h0;
        boolean useBits = false;
        double bestXa = xa0;
        double bestXb = xb0;
        long bestBitsA = 0L;
        long bestBitsB = 0L;

        // Pattern 1: Co-scaled mirror / coupled pairs (half -> zero -> coupled steps).
        double[] scaleCandA = new double[]{xa0 * 0.5D, 0.0D};
        double[] scaleCandB = new double[]{xb0 * 0.5D, 0.0D};
        for (int k = 0; k < scaleCandA.length && bestH > 0.0D && !budget.exhausted(); k++) {
            double ta = scaleCandA[k];
            double tb = scaleCandB[k];
            double hTry = writePairAndRead(a, ta, b, tb, reader, budget);
            if (Double.isFinite(hTry) && (hTry < bestH - MIN_DELTA_H || (hTry <= 0.0D && bestH > 0.0D))) {
                bestH = hTry;
                bestXa = ta;
                bestXb = tb;
                useBits = false;
                if (bestH <= 0.0D) {
                    break;
                }
            }
        }
        if (bestH < h0 - MIN_DELTA_H && bestH > 0.0D && !budget.exhausted()) {
            for (int step = 0; step < 4 && bestH > 0.0D && !budget.exhausted(); step++) {
                double ta = bestXa * 0.5D;
                double tb = bestXb * 0.5D;
                if (Math.abs(ta) < 1.0e-3D) ta = 0.0D;
                if (Math.abs(tb) < 1.0e-3D) tb = 0.0D;
                double hTry = writePairAndRead(a, ta, b, tb, reader, budget);
                if (!Double.isFinite(hTry) || !(hTry < bestH - MIN_DELTA_H || (hTry <= 0.0D && bestH > 0.0D))) {
                    break;
                }
                bestH = hTry;
                bestXa = ta;
                bestXb = tb;
                useBits = false;
            }
        }

        // Pattern 2: Same-delta / opposite-delta offset pairs with exact affine jump.
        if (bestH > 0.0D && !budget.exhausted()) {
            double da = initialSmallStep(xa0, a.isIntegral());
            double db = initialSmallStep(xb0, b.isIntegral());
            double[][] deltaDirs = new double[][]{
                {-da, -db}, {da, db}, {-da, db}, {da, -db}
            };
            for (double[] dir : deltaDirs) {
                if (bestH <= 0.0D || budget.exhausted()) break;
                double ta = xa0 + dir[0];
                double tb = xb0 + dir[1];
                double hStep = writePairAndRead(a, ta, b, tb, reader, budget);
                if (!Double.isFinite(hStep)) continue;
                if (hStep < bestH - MIN_DELTA_H || (hStep <= 0.0D && bestH > 0.0D)) {
                    bestH = hStep;
                    bestXa = ta;
                    bestXb = tb;
                    useBits = false;
                    if (bestH <= 0.0D) break;
                }
                double dh = hStep - h0;
                if (Math.abs(dh) > MIN_DELTA_H) {
                    double t = -h0 / dh;
                    double jA = xa0 + t * dir[0];
                    double jB = xb0 + t * dir[1];
                    double hJump = writePairAndRead(a, jA, b, jB, reader, budget);
                    if (Double.isFinite(hJump)
                            && (hJump < bestH - MIN_DELTA_H || (hJump <= 0.0D && bestH > 0.0D))) {
                        bestH = hJump;
                        bestXa = jA;
                        bestXb = jB;
                        useBits = false;
                        if (bestH <= 0.0D) break;
                    }
                }
            }
        }

        // Pattern 3: Bitwise XOR checksum pairs (slotA ^ slotB == checksumSalt), tested in both orders.
        int bwA = a.bitWidth();
        int bwB = b.bitWidth();
        if (bestH > 0.0D && bwA == bwB && (bwA == 32 || bwA == 64) && !budget.exhausted()) {
            safeRestore(a, origA);
            safeRestore(b, origB);
            long bitsA0 = a.readRawBits();
            long bitsB0 = b.readRawBits();
            long salt = maskSlotBits(bwA, bitsA0 ^ bitsB0);
            if (salt != 0L) {
                long maxInt = bwA == 32 ? (long) Integer.MAX_VALUE : Long.MAX_VALUE / 2L;
                if (Math.abs(h0 - Math.rint(h0)) <= 1.0e-4D && h0 >= 2.0D && h0 <= maxInt) {
                    long halfInt = Math.max(1L, Math.round(h0) / 2L);
                    long[] intCands = new long[]{maskSlotBits(bwA, halfInt), 0L};
                    for (long cand : intCands) {
                        if (bestH <= 0.0D || budget.exhausted()) break;
                        long partner = maskSlotBits(bwA, cand ^ salt);
                        for (int dir = 0; dir < 2 && bestH > 0.0D && !budget.exhausted(); dir++) {
                            long tryA = dir == 0 ? cand : partner;
                            long tryB = dir == 0 ? partner : cand;
                            double hXor = writePairBitsAndRead(a, tryA, b, tryB, reader, budget);
                            if (Double.isFinite(hXor)
                                    && (hXor < bestH - MIN_DELTA_H || (hXor <= 0.0D && bestH > 0.0D))) {
                                bestH = hXor;
                                bestBitsA = tryA;
                                bestBitsB = tryB;
                                useBits = true;
                            }
                        }
                    }
                }
                if (bestH > 0.0D && !budget.exhausted()) {
                    double halfF = h0 * 0.5D;
                    long fHalf = bwA == 32
                            ? Integer.toUnsignedLong(Float.floatToRawIntBits((float) halfF))
                            : Double.doubleToRawLongBits(halfF);
                    long fZero = 0L;
                    long[] fCands = new long[]{fHalf, fZero};
                    for (int ci = 0; ci < fCands.length && bestH > 0.0D && !budget.exhausted(); ci++) {
                        if (ci > 0 && bestH >= h0 - MIN_DELTA_H) {
                            break;
                        }
                        long cand = fCands[ci];
                        long partner = maskSlotBits(bwA, cand ^ salt);
                        for (int dir = 0; dir < 2 && bestH > 0.0D && !budget.exhausted(); dir++) {
                            long tryA = dir == 0 ? cand : partner;
                            long tryB = dir == 0 ? partner : cand;
                            double hTry = writePairBitsAndRead(a, tryA, b, tryB, reader, budget);
                            if (Double.isFinite(hTry)
                                    && (hTry < bestH - MIN_DELTA_H || (hTry <= 0.0D && bestH > 0.0D))) {
                                bestH = hTry;
                                bestBitsA = tryA;
                                bestBitsB = tryB;
                                useBits = true;
                            }
                        }
                    }
                }
            }
        }

        if (bestH < h0 - 1.0e-5D || (bestH <= 0.0D && h0 > 0.0D)) {
            if (useBits) {
                a.writeRawBits(bestBitsA);
                b.writeRawBits(bestBitsB);
            } else {
                safeWriteOnly(a, bestXa);
                safeWriteOnly(b, bestXb);
            }
            boolean zeroed = bestH <= 0.0D;
            a.onCommitted(zeroed);
            b.onCommitted(zeroed);
            if (committedSink != null) {
                committedSink.add(new CommittedSlot(a, origA));
                committedSink.add(new CommittedSlot(b, origB));
            }
            return bestH;
        }
        safeRestore(a, origA);
        safeRestore(b, origB);
        return h0;
    }

    private static double writePairAndRead(
            NumericSlot a, double va, NumericSlot b, double vb,
            DoubleSupplier reader, ProbeBudget budget) {
        if (!Double.isFinite(va) || !Double.isFinite(vb) || !budget.consume()) {
            return Double.NaN;
        }
        try {
            a.writeDouble(va);
            b.writeDouble(vb);
            return safeReadHealth(reader);
        } catch (Throwable ignored) {
            return Double.NaN;
        }
    }

    private static double writePairBitsAndRead(
            NumericSlot a, long bitsA, NumericSlot b, long bitsB,
            DoubleSupplier reader, ProbeBudget budget) {
        if (!budget.consume()) {
            return Double.NaN;
        }
        try {
            a.writeRawBits(bitsA);
            b.writeRawBits(bitsB);
            return safeReadHealth(reader);
        } catch (Throwable ignored) {
            return Double.NaN;
        }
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
            if ((slot.bitWidth() == 32 || slot.bitWidth() == 64) && !budget.exhausted()) {
                double[] bitHit = probeBitwiseXorInversion(slot, origRaw, h0, reader, budget);
                if (bitHit != null) {
                    long bestBits = Double.doubleToRawLongBits(bitHit[0]);
                    double hBit = bitHit[1];
                    slot.writeRawBits(bestBits);
                    slot.onCommitted(hBit <= 0.0D);
                    if (committedSink != null) {
                        committedSink.add(new CommittedSlot(slot, origRaw));
                    }
                    return hBit;
                }
            }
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

        double[] affineHit = tryExactAffinePreimage(
                slot, x0, h0, x1, h1, xBest, hBest, decreasingSign, reader, budget);
        if (affineHit != null) {
            double ax = affineHit[0];
            double ah = affineHit[1];
            if (Double.isFinite(ah) && (ah < hBest - MIN_DELTA_H || (ah <= 0.0D && hBest > 0.0D))) {
                xBest = ax;
                hBest = ah;
                if (hBest <= 0.0D) {
                    safeWriteOnly(slot, xBest);
                    slot.onCommitted(true);
                    if (committedSink != null) {
                        committedSink.add(new CommittedSlot(slot, origRaw));
                    }
                    return hBest;
                }
                if (ax != xCur) {
                    xPrev = xCur;
                    hPrev = hCur;
                    xCur = ax;
                    hCur = ah;
                    double slope = (hCur - hPrev) / (xCur - xPrev);
                    if (Double.isFinite(slope) && Math.abs(slope) > MIN_SLOPE) {
                        decreasingSign = slope > 0.0D ? -1.0D : 1.0D;
                    }
                }
            }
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

        if (hBest > 0.0D && (slot.bitWidth() == 32 || slot.bitWidth() == 64) && !budget.exhausted()) {
            double[] bitHit = probeBitwiseXorInversion(slot, origRaw, h0, reader, budget);
            if (bitHit != null) {
                long bestBits = Double.doubleToRawLongBits(bitHit[0]);
                double hBit = bitHit[1];
                boolean bitWins = hBit <= 0.0D || hBit < hBest - MIN_DELTA_H;
                if (bitWins && (hBit < h0 - 1.0e-5D || (hBit <= 0.0D && h0 > 0.0D))) {
                    slot.writeRawBits(bestBits);
                    slot.onCommitted(hBit <= 0.0D);
                    if (committedSink != null) {
                        committedSink.add(new CommittedSlot(slot, origRaw));
                    }
                    return hBit;
                }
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

    private static double[] tryExactAffinePreimage(
            NumericSlot slot, double x0, double h0, double x1, double h1,
            double xBestInit, double hBestInit, double decreasingSign,
            DoubleSupplier reader, ProbeBudget budget) {
        if (budget.exhausted()) {
            return null;
        }
        double dx01 = x1 - x0;
        if (!Double.isFinite(dx01) || Math.abs(dx01) <= 1.0e-12D) {
            return null;
        }
        double slope = (h1 - h0) / dx01;
        if (!Double.isFinite(slope) || Math.abs(slope) <= MIN_SLOPE) {
            return null;
        }
        double x2;
        if (!slot.isIntegral() || Math.abs(dx01) >= 2.0D) {
            double mid = x0 + 0.5D * dx01;
            x2 = slot.isIntegral() ? Math.rint(mid) : mid;
            if (x2 == x0 || x2 == x1) {
                x2 = (h1 < h0) ? (x1 + dx01) : (x0 - dx01);
            }
        } else {
            x2 = (h1 < h0) ? (x1 + dx01) : (x0 - dx01);
        }
        if (!Double.isFinite(x2) || x2 == x0 || x2 == x1) {
            return null;
        }
        double bestX = xBestInit;
        double bestH = hBestInit;
        double h2 = writeAndRead(slot, x2, reader, budget);
        if (!Double.isFinite(h2)) {
            return null;
        }
        if (h2 < bestH - MIN_DELTA_H || (h2 <= 0.0D && bestH > 0.0D)) {
            bestX = x2;
            bestH = h2;
            if (bestH <= 0.0D) {
                return new double[]{bestX, bestH};
            }
        }
        double expectedH2 = h0 + slope * (x2 - x0);
        double scale = Math.max(1.0D, Math.max(Math.abs(h0), Math.abs(h1)));
        if (Math.abs(h2 - expectedH2) > 1.0e-4D * scale) {
            return bestH < hBestInit - MIN_DELTA_H ? new double[]{bestX, bestH} : null;
        }
        double xZero = x0 - h0 / slope;
        if (!Double.isFinite(xZero)) {
            return bestH < hBestInit - MIN_DELTA_H ? new double[]{bestX, bestH} : null;
        }
        double[] targets;
        if (slot.isIntegral()) {
            targets = new double[]{Math.rint(xZero), Math.floor(xZero), Math.ceil(xZero)};
        } else {
            double nudge = Math.max(1.0e-6D, Math.ulp((float) xZero)) * decreasingSign;
            targets = new double[]{xZero, xZero + nudge};
        }
        for (int i = 0; i < targets.length && !budget.exhausted(); i++) {
            double cand = targets[i];
            if (!Double.isFinite(cand)) {
                continue;
            }
            boolean duplicate = false;
            for (int j = 0; j < i; j++) {
                if (targets[j] == cand) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) {
                continue;
            }
            double hc = writeAndRead(slot, cand, reader, budget);
            if (Double.isFinite(hc) && (hc < bestH - MIN_DELTA_H || (hc <= 0.0D && bestH > 0.0D))) {
                bestX = cand;
                bestH = hc;
                if (bestH <= 0.0D) {
                    break;
                }
            }
        }
        return bestH < hBestInit - MIN_DELTA_H || (bestH <= 0.0D && hBestInit > 0.0D)
                ? new double[]{bestX, bestH}
                : null;
    }

    private static double[] probeBitwiseXorInversion(
            NumericSlot slot, Object origRaw, double h0, DoubleSupplier reader, ProbeBudget budget) {
        int bw = slot.bitWidth();
        if ((bw != 32 && bw != 64) || budget.exhausted()) {
            return null;
        }
        safeRestore(slot, origRaw);
        long origBits = slot.readRawBits();
        long bestBits = origBits;
        double bestH = h0;

        // Phase B1: O(1) direct IEEE-754 XOR key recovery (bits(h0) ^ origBits -> key)
        if (bw == 32) {
            int key32 = ((int) origBits) ^ Float.floatToRawIntBits((float) h0);
            double[] hit = verifyAndZeroFloatXorKey(
                    slot, 0L, key32, false, h0, reader, budget);
            if (hit != null) {
                long hitBits = Double.doubleToRawLongBits(hit[0]);
                if (hit[1] < bestH - MIN_DELTA_H || (hit[1] <= 0.0D && bestH > 0.0D)) {
                    bestBits = hitBits;
                    bestH = hit[1];
                }
                if (bestH <= 0.0D) {
                    return new double[]{Double.longBitsToDouble(bestBits), bestH};
                }
            }
        } else {
            long key64 = origBits ^ Double.doubleToRawLongBits(h0);
            double[] hit64 = verifyAndZeroDoubleXorKey(slot, key64, h0, reader, budget);
            if (hit64 != null) {
                long hitBits = Double.doubleToRawLongBits(hit64[0]);
                if (hit64[1] < bestH - MIN_DELTA_H || (hit64[1] <= 0.0D && bestH > 0.0D)) {
                    bestBits = hitBits;
                    bestH = hit64[1];
                }
                if (bestH <= 0.0D) {
                    return new double[]{Double.longBitsToDouble(bestBits), bestH};
                }
            }
            if (bestH > 0.0D && !budget.exhausted()) {
                int key32 = ((int) origBits) ^ Float.floatToRawIntBits((float) h0);
                double[] hitLow32 = verifyAndZeroFloatXorKey(
                        slot, origBits & 0xFFFFFFFF00000000L, key32, true, h0, reader, budget);
                if (hitLow32 != null) {
                    long hitBits = Double.doubleToRawLongBits(hitLow32[0]);
                    if (hitLow32[1] < bestH - MIN_DELTA_H || (hitLow32[1] <= 0.0D && bestH > 0.0D)) {
                        bestBits = hitBits;
                        bestH = hitLow32[1];
                    }
                    if (bestH <= 0.0D) {
                        return new double[]{Double.longBitsToDouble(bestBits), bestH};
                    }
                }
            }
        }

        // Phase B2: O(1) plain-integer XOR key recovery
        long maxIntRange = bw == 32 ? (long) Integer.MAX_VALUE : Long.MAX_VALUE / 2L;
        if (!budget.exhausted() && Math.abs(h0 - Math.rint(h0)) <= 1.0e-4D
                && h0 >= 2.0D && h0 <= maxIntRange) {
            long iv = Math.round(h0);
            long keyInt = origBits ^ iv;
            long halfIv = Math.max(1L, iv / 2L);
            long probeBits = maskSlotBits(bw, keyInt ^ halfIv);
            double hHalf = writeBitsAndRead(slot, probeBits, reader, budget);
            double tol = Math.max(1.0e-3D, 1.0e-3D * halfIv);
            if (Double.isFinite(hHalf) && Math.abs(hHalf - halfIv) <= tol) {
                if (hHalf < bestH - MIN_DELTA_H || (hHalf <= 0.0D && bestH > 0.0D)) {
                    bestBits = probeBits;
                    bestH = hHalf;
                }
                long zeroBits = maskSlotBits(bw, keyInt);
                double hZero = writeBitsAndRead(slot, zeroBits, reader, budget);
                if (Double.isFinite(hZero) && (hZero < bestH - MIN_DELTA_H || (hZero <= 0.0D && bestH > 0.0D))) {
                    bestBits = zeroBits;
                    bestH = hZero;
                }
                if (bestH <= 0.0D) {
                    return new double[]{Double.longBitsToDouble(bestBits), bestH};
                }
            }
        }

        // Phase B3: Responsive sentinel + MSB-to-LSB single-bit descent for affine+XOR / scaled XOR ciphers
        if (!budget.exhausted()) {
            int[] sentinels = bw == 32 ? new int[]{30, 25, 24, 23, 7, 3} : new int[]{62, 54, 53, 52, 7, 3};
            boolean responsive = false;
            for (int bit : sentinels) {
                if (budget.exhausted()) {
                    break;
                }
                long cand = maskSlotBits(bw, origBits ^ (1L << bit));
                double hc = writeBitsAndRead(slot, cand, reader, budget);
                if (!Double.isFinite(hc) || Math.abs(hc - h0) > MIN_DELTA_H) {
                    responsive = true;
                    if (Double.isFinite(hc) && (hc < bestH - MIN_DELTA_H || (hc <= 0.0D && bestH > 0.0D))) {
                        bestBits = cand;
                        bestH = hc;
                    }
                    break;
                }
            }
            if (responsive && bestH > 0.0D) {
                long curBits = bestBits;
                for (int bit = bw - 2; bit >= 0 && bestH > 0.0D && !budget.exhausted(); bit--) {
                    long cand = maskSlotBits(bw, curBits ^ (1L << bit));
                    double hc = writeBitsAndRead(slot, cand, reader, budget);
                    if (Double.isFinite(hc) && (hc < bestH - MIN_DELTA_H || (hc <= 0.0D && bestH > 0.0D))) {
                        curBits = cand;
                        bestBits = cand;
                        bestH = hc;
                    }
                }
                if (bestH > 0.0D && !budget.exhausted()) {
                    long signFlip = maskSlotBits(bw, curBits ^ (1L << (bw - 1)));
                    double hc = writeBitsAndRead(slot, signFlip, reader, budget);
                    if (Double.isFinite(hc) && (hc < bestH - MIN_DELTA_H || (hc <= 0.0D && bestH > 0.0D))) {
                        bestBits = signFlip;
                        bestH = hc;
                    }
                }
            }
        }

        if (bestH < h0 - 1.0e-5D || (bestH <= 0.0D && h0 > 0.0D)) {
            return new double[]{Double.longBitsToDouble(bestBits), bestH};
        }
        return null;
    }

    private static long maskSlotBits(int bw, long bits) {
        return bw == 32 ? Integer.toUnsignedLong((int) bits) : bits;
    }

    private static double[] verifyAndZeroFloatXorKey(
            NumericSlot slot, long hiMask, int key32, boolean preserveHi,
            double h0, DoubleSupplier reader, ProbeBudget budget) {
        if (budget.exhausted()) {
            return null;
        }
        double targetHalf = h0 * 0.5D;
        long candHalf = (preserveHi ? hiMask : 0L)
                | Integer.toUnsignedLong(key32 ^ Float.floatToRawIntBits((float) targetHalf));
        double hHalf = writeBitsAndRead(slot, candHalf, reader, budget);
        double tolHalf = Math.max(1.0e-3D, 1.0e-3D * Math.abs(h0));
        boolean verified = Double.isFinite(hHalf) && Math.abs(hHalf - targetHalf) <= tolHalf;
        long bestBits = candHalf;
        double bestH = Double.isFinite(hHalf) ? hHalf : h0;
        if (!verified && (!Double.isFinite(hHalf) || Math.abs(hHalf - h0) > MIN_DELTA_H) && !budget.exhausted()) {
            double targetThreeQuarter = h0 * 0.75D;
            long candTq = (preserveHi ? hiMask : 0L)
                    | Integer.toUnsignedLong(key32 ^ Float.floatToRawIntBits((float) targetThreeQuarter));
            double hTq = writeBitsAndRead(slot, candTq, reader, budget);
            if (Double.isFinite(hTq) && Math.abs(hTq - targetThreeQuarter) <= tolHalf) {
                verified = true;
                if (hTq < bestH) {
                    bestBits = candTq;
                    bestH = hTq;
                }
            }
        }
        if (!verified) {
            return null;
        }
        float[] zeros = new float[]{0.0F, -0.0F, -1.0F};
        for (float z : zeros) {
            if (budget.exhausted()) {
                break;
            }
            long candZero = (preserveHi ? hiMask : 0L)
                    | Integer.toUnsignedLong(key32 ^ Float.floatToRawIntBits(z));
            double hz = writeBitsAndRead(slot, candZero, reader, budget);
            if (Double.isFinite(hz) && (hz < bestH - MIN_DELTA_H || (hz <= 0.0D && bestH > 0.0D))) {
                bestBits = candZero;
                bestH = hz;
                if (bestH <= 0.0D) {
                    break;
                }
            }
        }
        return new double[]{Double.longBitsToDouble(bestBits), bestH};
    }

    private static double[] verifyAndZeroDoubleXorKey(
            NumericSlot slot, long key64, double h0, DoubleSupplier reader, ProbeBudget budget) {
        if (budget.exhausted()) {
            return null;
        }
        double targetHalf = h0 * 0.5D;
        long candHalf = key64 ^ Double.doubleToRawLongBits(targetHalf);
        double hHalf = writeBitsAndRead(slot, candHalf, reader, budget);
        double tolHalf = Math.max(1.0e-3D, 1.0e-3D * Math.abs(h0));
        boolean verified = Double.isFinite(hHalf) && Math.abs(hHalf - targetHalf) <= tolHalf;
        long bestBits = candHalf;
        double bestH = Double.isFinite(hHalf) ? hHalf : h0;
        if (!verified && (!Double.isFinite(hHalf) || Math.abs(hHalf - h0) > MIN_DELTA_H) && !budget.exhausted()) {
            double targetThreeQuarter = h0 * 0.75D;
            long candTq = key64 ^ Double.doubleToRawLongBits(targetThreeQuarter);
            double hTq = writeBitsAndRead(slot, candTq, reader, budget);
            if (Double.isFinite(hTq) && Math.abs(hTq - targetThreeQuarter) <= tolHalf) {
                verified = true;
                if (hTq < bestH) {
                    bestBits = candTq;
                    bestH = hTq;
                }
            }
        }
        if (!verified) {
            return null;
        }
        double[] zeros = new double[]{0.0D, -0.0D, -1.0D};
        for (double z : zeros) {
            if (budget.exhausted()) {
                break;
            }
            long candZero = key64 ^ Double.doubleToRawLongBits(z);
            double hz = writeBitsAndRead(slot, candZero, reader, budget);
            if (Double.isFinite(hz) && (hz < bestH - MIN_DELTA_H || (hz <= 0.0D && bestH > 0.0D))) {
                bestBits = candZero;
                bestH = hz;
                if (bestH <= 0.0D) {
                    break;
                }
            }
        }
        return new double[]{Double.longBitsToDouble(bestBits), bestH};
    }

    private static double writeBitsAndRead(
            NumericSlot slot, long bits, DoubleSupplier reader, ProbeBudget budget) {
        if (!budget.consume()) {
            return Double.NaN;
        }
        try {
            slot.writeRawBits(bits);
            return safeReadHealth(reader);
        } catch (Throwable ignored) {
            return Double.NaN;
        }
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
        List<Object> lookupKeys = deriveLookupKeys(root);
        Set<Map<?, ?>> seenMaps = Collections.newSetFromMap(new IdentityHashMap<>());

        if (!staticTier) {
            scanObjectFields(root, lookupKeys, seenMaps, out, visited, 0);
            scanStaticEntityMapFields(root.getClass(), lookupKeys, seenMaps, out);
            if (root instanceof LivingEntity living && out.size() < MAX_CANDIDATES) {
                scanSynchedDataItems(living, out);
            }
        } else {
            scanStaticFields(root.getClass(), lookupKeys, seenMaps, out);
        }
        return out;
    }

    private static List<Object> deriveLookupKeys(Object root) {
        List<Object> keys = new ArrayList<>(3);
        keys.add(root);
        if (root instanceof Entity entity) {
            try {
                UUID uuid = entity.getUUID();
                if (uuid != null) {
                    keys.add(uuid);
                }
            } catch (Throwable ignored) {
            }
            try {
                keys.add(Integer.valueOf(entity.getId()));
            } catch (Throwable ignored) {
            }
        }
        return keys;
    }

    private static void scanObjectFields(
            Object owner, List<Object> lookupKeys, Set<Map<?, ?>> seenMaps,
            List<NumericSlot> out, Set<Object> visited, int depth) {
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
                addReferenceCandidate(owner, off, false, mod, val, lookupKeys, seenMaps, out, visited, depth);
            }
        }
    }

    private static void scanStaticEntityMapFields(
            Class<?> rootCls, List<Object> lookupKeys, Set<Map<?, ?>> seenMaps, List<NumericSlot> out) {
        if (rootCls == null || lookupKeys.isEmpty() || StealthReflection.mhStaticFieldBase == null
                || StealthReflection.mhStaticFieldOffset == null) {
            return;
        }
        for (Class<?> cur = rootCls; cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEnginePackage(cur.getName())
                && out.size() < MAX_CANDIDATES; cur = cur.getSuperclass()) {
            for (Field f : StealthReflection.declaredFieldsRaw(cur)) {
                if (out.size() >= MAX_CANDIDATES) break;
                int mod = f.getModifiers();
                if (!Modifier.isStatic(mod) || f.isSynthetic() || f.getName().startsWith("$")
                        || f.getType().isPrimitive()) {
                    continue;
                }
                try {
                    Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, f);
                    long off = (long) StealthReflection.mhStaticFieldOffset.invoke(
                            StealthReflection.unsafeInstance, f);
                    if (base == null || off <= 0L) continue;
                    Object val = readObjectUnsafe(base, off);
                    if (val instanceof Map<?, ?> map) {
                        collectMapEntrySlots(map, lookupKeys, seenMaps, out);
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void scanStaticFields(
            Class<?> rootCls, List<Object> lookupKeys, Set<Map<?, ?>> seenMaps, List<NumericSlot> out) {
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
                    addReferenceCandidate(base, off, true, mod, val, lookupKeys, seenMaps, out, null, 1);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void collectMapEntrySlots(
            Map<?, ?> map, List<Object> lookupKeys, Set<Map<?, ?>> seenMaps, List<NumericSlot> out) {
        if (map == null || out.size() >= MAX_CANDIDATES || !seenMaps.add(map)) {
            return;
        }
        int sz;
        try {
            sz = map.size();
        } catch (Throwable ignored) {
            return;
        }
        if (sz <= 0 || sz > MAX_MAP_PROBE_SIZE) {
            return;
        }
        for (Object key : lookupKeys) {
            if (out.size() >= MAX_CANDIDATES || key == null) break;
            try {
                if (!map.containsKey(key)) continue;
                Object entryVal = map.get(key);
                if (isBoxedOrBigNumber(entryVal)) {
                    out.add(new MapEntrySlot(map, key, entryVal.getClass()));
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void addReferenceCandidate(
            Object owner, long off, boolean isStatic, int modifiers, Object val,
            List<Object> lookupKeys, Set<Map<?, ?>> seenMaps,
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
        if (val instanceof Map<?, ?> map) {
            collectMapEntrySlots(map, lookupKeys, seenMaps, out);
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
            scanObjectFields(val, lookupKeys, seenMaps, out, visited, 1);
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
        default int bitWidth() { return 0; }
        default long readRawBits() { return 0L; }
        default void writeRawBits(long bits) {}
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
        public int bitWidth() {
            if (type == int.class) return 32;
            if (type == long.class) return 64;
            return 0;
        }

        @Override
        public long readRawBits() {
            try {
                if (type == int.class) {
                    int v = ((Integer) StealthReflection.mhGetInt.invoke(
                            StealthReflection.unsafeInstance, owner, offset)).intValue();
                    return Integer.toUnsignedLong(v);
                }
                if (type == long.class) {
                    return ((Long) StealthReflection.mhGetLong.invoke(
                            StealthReflection.unsafeInstance, owner, offset)).longValue();
                }
            } catch (Throwable ignored) {
            }
            return 0L;
        }

        @Override
        public void writeRawBits(long bits) {
            try {
                if (type == int.class) {
                    StealthReflection.mhPutInt.invoke(
                            StealthReflection.unsafeInstance, owner, offset, (int) bits);
                } else if (type == long.class) {
                    StealthReflection.mhPutLong.invoke(
                            StealthReflection.unsafeInstance, owner, offset, bits);
                }
            } catch (Throwable ignored) {
            }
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
        public int bitWidth() {
            if (concreteType == Integer.class) return 32;
            if (concreteType == Long.class) return 64;
            return 0;
        }

        @Override
        public long readRawBits() {
            Object v = readObjectUnsafe(owner, offset);
            if (v instanceof Integer i) return Integer.toUnsignedLong(i.intValue());
            if (v instanceof Long l) return l.longValue();
            return 0L;
        }

        @Override
        public void writeRawBits(long bits) {
            if (concreteType == Integer.class) {
                restoreRaw(Integer.valueOf((int) bits));
            } else if (concreteType == Long.class) {
                restoreRaw(Long.valueOf(bits));
            }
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
        @Override public int bitWidth() { return 32; }
        @Override public long readRawBits() { return Integer.toUnsignedLong(ref.get()); }
        @Override public void writeRawBits(long bits) { ref.set((int) bits); }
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
        @Override public int bitWidth() { return 64; }
        @Override public long readRawBits() { return ref.get(); }
        @Override public void writeRawBits(long bits) { ref.set(bits); }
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
        public int bitWidth() {
            if (concreteType == Integer.class) return 32;
            if (concreteType == Long.class) return 64;
            return 0;
        }

        @Override
        public long readRawBits() {
            Object v = ref.get();
            if (v instanceof Integer i) return Integer.toUnsignedLong(i.intValue());
            if (v instanceof Long l) return l.longValue();
            return 0L;
        }

        @Override
        @SuppressWarnings("unchecked")
        public void writeRawBits(long bits) {
            if (concreteType == Integer.class) {
                ref.set(Integer.valueOf((int) bits));
            } else if (concreteType == Long.class) {
                ref.set(Long.valueOf(bits));
            }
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
        @Override public int bitWidth() { return 32; }
        @Override public long readRawBits() { return Integer.toUnsignedLong(arr[idx]); }
        @Override public void writeRawBits(long bits) { arr[idx] = (int) bits; }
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
        @Override public int bitWidth() { return 64; }
        @Override public long readRawBits() { return arr[idx]; }
        @Override public void writeRawBits(long bits) { arr[idx] = bits; }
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
        public int bitWidth() {
            if (concreteType == Integer.class) return 32;
            if (concreteType == Long.class) return 64;
            return 0;
        }

        @Override
        public long readRawBits() {
            Object cur = StealthReflection.readField(item, "f_135391_", "value");
            if (cur instanceof Integer i) return Integer.toUnsignedLong(i.intValue());
            if (cur instanceof Long l) return l.longValue();
            return 0L;
        }

        @Override
        public void writeRawBits(long bits) {
            if (concreteType == Integer.class) {
                StealthReflection.writeField(item, "f_135391_", "value", Integer.valueOf((int) bits));
            } else if (concreteType == Long.class) {
                StealthReflection.writeField(item, "f_135391_", "value", Long.valueOf(bits));
            }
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

    private static final class MapEntrySlot implements NumericSlot {
        @SuppressWarnings("rawtypes")
        private final Map map;
        private final Object key;
        private final Class<?> concreteType;

        MapEntrySlot(Map<?, ?> map, Object key, Class<?> concreteType) {
            this.map = map;
            this.key = key;
            this.concreteType = concreteType;
        }

        @Override
        public boolean isIntegral() {
            return concreteType == Integer.class || concreteType == Long.class || concreteType == BigInteger.class;
        }

        @Override
        public int bitWidth() {
            if (concreteType == Integer.class || concreteType == Float.class) return 32;
            if (concreteType == Long.class || concreteType == Double.class) return 64;
            return 0;
        }

        @Override
        public long readRawBits() {
            try {
                Object v = map.get(key);
                if (v instanceof Integer i) return Integer.toUnsignedLong(i.intValue());
                if (v instanceof Float f) return Integer.toUnsignedLong(Float.floatToRawIntBits(f.floatValue()));
                if (v instanceof Long l) return l.longValue();
                if (v instanceof Double d) return Double.doubleToRawLongBits(d.doubleValue());
            } catch (Throwable ignored) {
            }
            return 0L;
        }

        @Override
        @SuppressWarnings("unchecked")
        public void writeRawBits(long bits) {
            try {
                if (concreteType == Integer.class) {
                    map.put(key, Integer.valueOf((int) bits));
                } else if (concreteType == Float.class) {
                    map.put(key, Float.valueOf(Float.intBitsToFloat((int) bits)));
                } else if (concreteType == Long.class) {
                    map.put(key, Long.valueOf(bits));
                } else if (concreteType == Double.class) {
                    map.put(key, Double.valueOf(Double.longBitsToDouble(bits)));
                }
            } catch (Throwable ignored) {
            }
        }

        @Override
        public double readDouble() {
            try {
                Object v = map.get(key);
                return v instanceof Number n ? n.doubleValue() : Double.NaN;
            } catch (Throwable ignored) {
                return Double.NaN;
            }
        }

        @Override
        public Object snapshotRaw() {
            try {
                return map.get(key);
            } catch (Throwable ignored) {
                return null;
            }
        }

        @Override
        @SuppressWarnings("unchecked")
        public void writeDouble(double value) {
            Object next = coerceBoxedNumber(concreteType, value);
            if (next != null) {
                try {
                    map.put(key, next);
                } catch (Throwable ignored) {
                }
            }
        }

        @Override
        @SuppressWarnings("unchecked")
        public void restoreRaw(Object raw) {
            if (raw == null) return;
            try {
                map.put(key, raw);
            } catch (Throwable ignored) {
            }
        }
    }
}
