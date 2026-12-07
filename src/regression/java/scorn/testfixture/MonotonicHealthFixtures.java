package scorn.testfixture;

import java.math.BigDecimal;
import java.util.concurrent.atomic.AtomicLong;

/** Synthetic health holders (outside scorn.noc.*) for verifying MonotonicHealthProbe. */
public final class MonotonicHealthFixtures {
    private MonotonicHealthFixtures() {}

    public static final class PositiveAffineFixture {
        private double raw = 17.5D;
        private double unrelatedAnim = 3.25D;

        public double getHealth() {
            return Math.max(0.0D, 3.0D * raw + 12.0D);
        }

        public double unrelatedAnim() {
            return unrelatedAnim;
        }
    }

    public static final class NegativeSlopeFixture {
        private float damageAccum = 2.0F;

        public double getHealth() {
            return Math.max(0.0D, 100.0D - 2.5D * damageAccum);
        }

        public float damageAccum() {
            return damageAccum;
        }
    }

    public static final class QuantizedIntFixture {
        private int scaled = 155;

        public double getHealth() {
            return Math.max(0.0D, (double) (scaled / 10 - 5));
        }

        public int scaled() {
            return scaled;
        }
    }

    public static final class NestedHolder {
        final AtomicLong pool = new AtomicLong(25L);
        BigDecimal bonus = new BigDecimal("6.0");
        final double[] buf = new double[]{4.0D, 99.0D};
    }

    public static final class NestedCompositeFixture {
        final NestedHolder holder = new NestedHolder();

        public double getHealth() {
            double p = Math.max(0.0D, (double) holder.pool.get() * 2.0D);
            double b = holder.bonus != null ? Math.max(0.0D, holder.bonus.doubleValue() * 5.0D) : 0.0D;
            double a = Math.max(0.0D, holder.buf[0] * 3.0D);
            return p + b + a;
        }

        public double untouchedBuf1() {
            return holder.buf[1];
        }
    }

    public static final class SqrtNanBoundaryFixture {
        private double energy = 125.0D;

        public double getHealth() {
            return Math.sqrt(energy - 25.0D);
        }

        public double energy() {
            return energy;
        }
    }

    public static final class AdditiveMultiTermFixture {
        private double termA = 10.0D;
        private float termB = 8.0F;

        public double getHealth() {
            return Math.max(0.0D, 2.0D * termA) + Math.max(0.0D, 3.0D * termB);
        }
    }

    public static final class ConstantRollbackFixture {
        private float keepF = 12.5F;
        private double keepD = 77.25D;
        private int keepI = 42;
        private long keepL = 9001L;
        private BigDecimal keepBd = new BigDecimal("9.5");
        private final AtomicLong keepAtomic = new AtomicLong(123L);
        private final double[] keepArr = new double[]{5.5D, 6.5D};

        public double getHealth() {
            return 20.0D;
        }

        public boolean allIntact() {
            return Float.floatToRawIntBits(keepF) == Float.floatToRawIntBits(12.5F)
                    && Double.doubleToRawLongBits(keepD) == Double.doubleToRawLongBits(77.25D)
                    && keepI == 42
                    && keepL == 9001L
                    && new BigDecimal("9.5").equals(keepBd)
                    && keepAtomic.get() == 123L
                    && Double.doubleToRawLongBits(keepArr[0]) == Double.doubleToRawLongBits(5.5D)
                    && Double.doubleToRawLongBits(keepArr[1]) == Double.doubleToRawLongBits(6.5D);
        }
    }

    public static final class ThrowingHealthFixture {
        private double x = 10.0D;

        public double getHealth() {
            throw new IllegalStateException("blocked getHealth");
        }

        public double x() {
            return x;
        }
    }

    public static final class StaticAffineFixture {
        private static double globalHp = 14.0D;

        public static double readHealth() {
            return Math.max(0.0D, 2.0D * globalHp + 8.0D);
        }

        public static double globalHp() {
            return globalHp;
        }
    }

    public static final class HugeFloatHealthFixture {
        private float hp = 1.0e20F;

        public double getHealth() {
            return Math.max(0.0D, hp);
        }

        public float hp() {
            return hp;
        }
    }

    public static final class FloatMaxHealthFixture {
        private float hp = Float.MAX_VALUE;

        public double getHealth() {
            return Math.max(0.0D, hp);
        }

        public float hp() {
            return hp;
        }
    }

    public static final class TinyPositiveHealthFixture {
        private double hp = 1.0e-7D;

        public double getHealth() {
            return Math.max(0.0D, hp);
        }
    }

    public static final class ReentrantHealthFixture {
        private double hp = 30.0D;
        private Runnable onRead;
        public boolean nestedAttempted;
        public boolean nestedReturned;

        public void setOnRead(Runnable onRead) {
            this.onRead = onRead;
        }

        public double getHealth() {
            if (onRead != null) {
                onRead.run();
            }
            return Math.max(0.0D, hp);
        }
    }

    public static final class PartialStaticRollbackFixture {
        private static double shared = 20.0D;

        public static double readHealth() {
            return 30.0D + Math.max(0.0D, shared);
        }

        public static double shared() {
            return shared;
        }
    }

    /** Linear health shifted away from zero with an anti-tamper reset when raw drops below zero-health preimage. */
    public static final class BoundedAffineAntiZeroFixture {
        private double raw = 1040.0D;

        public double getHealth() {
            if (raw < 1000.0D - 1.0e-6D) {
                return 50.0D;
            }
            return Math.max(0.0D, 2.0D * (raw - 1000.0D));
        }

        public double raw() {
            return raw;
        }
    }

    /** 32-bit int holding IEEE-754 float bits XORed with a secret mask, rejecting non-finite or negative decodes. */
    public static final class XorFloatBitsFixture {
        private static final int KEY = 0x5A3C91E7;
        private int enc = Float.floatToRawIntBits(42.5F) ^ KEY;

        public double getHealth() {
            float v = Float.intBitsToFloat(enc ^ KEY);
            if (!Float.isFinite(v) || v < 0.0F) {
                return 42.5D;
            }
            return v;
        }
    }

    /** 64-bit long holding IEEE-754 double bits XORed with a 64-bit key, rejecting non-finite or negative decodes. */
    public static final class XorDoubleBitsFixture {
        private static final long KEY = 0x13579BDF2468ACE0L;
        private long enc = Double.doubleToRawLongBits(88.25D) ^ KEY;

        public double getHealth() {
            double v = Double.longBitsToDouble(enc ^ KEY);
            if (!Double.isFinite(v) || v < 0.0D) {
                return 88.25D;
            }
            return v;
        }
    }

    /** Scaled integer health stored XORed so neither arithmetic secant nor raw float XOR matches directly. */
    public static final class ScaledXorIntFixture {
        private static final int KEY = 0x2F4B6D81;
        private int enc = 2500 ^ KEY;

        public double getHealth() {
            int raw = enc ^ KEY;
            return Math.max(0.0D, raw / 100.0D);
        }
    }

    /** Health stored externally in a static WeakHashMap keyed by entity/holder identity. */
    public static final class StaticMapHealthFixture {
        private static final java.util.Map<Object, Float> MAP = new java.util.WeakHashMap<>();

        public StaticMapHealthFixture() {
            MAP.put(this, 64.0F);
        }

        public double getHealth() {
            Float v = MAP.get(this);
            return v != null ? Math.max(0.0D, v.doubleValue()) : 0.0D;
        }
    }

    /** Mirrored dual-field lock that snaps back to 50.0 whenever hp != mirror after any single-slot edit. */
    public static final class MirroredPairAntiTamperFixture {
        private double hp = 50.0D;
        private double mirror = 50.0D;

        public double getHealth() {
            if (Math.abs(hp - mirror) > 1.0e-5D) {
                hp = 50.0D;
                mirror = 50.0D;
                return 50.0D;
            }
            return Math.max(0.0D, hp);
        }
    }

    /** Dual-slot XOR checksum lock where mutating hp alone breaks the invariant (hp ^ checksum == SALT). */
    public static final class XorChecksumPairFixture {
        private static final int SALT = 0x5A3C19E7;
        private int hp = 40;
        private int checksum = 40 ^ SALT;

        public double getHealth() {
            if ((hp ^ checksum) != SALT) {
                return 40.0D;
            }
            return Math.max(0.0D, hp);
        }
    }

    /** Dual-slot XOR checksum lock where checksum is declared BEFORE hp to test bidirectional pairing. */
    public static final class ReversedXorChecksumPairFixture {
        private static final int SALT = 0x5A3C19E7;
        private int checksum = 100 ^ SALT;
        private int hp = 100;

        public double getHealth() {
            if ((hp ^ checksum) != SALT) {
                return 100.0D;
            }
            return Math.max(0.0D, hp);
        }
    }

    /** Health stored in a static WeakHashMap using raw IEEE-754 float bits XORed with a secret key. */
    public static final class StaticMapXorFloatHealthFixture {
        private static final int KEY = 0x5A3C19E7;
        private static final java.util.Map<Object, Float> MAP = new java.util.WeakHashMap<>();

        public StaticMapXorFloatHealthFixture() {
            MAP.put(this, Float.intBitsToFloat(Float.floatToRawIntBits(88.5F) ^ KEY));
        }

        public double getHealth() {
            Float v = MAP.get(this);
            if (v == null) return 0.0D;
            float real = Float.intBitsToFloat(Float.floatToRawIntBits(v.floatValue()) ^ KEY);
            return Float.isFinite(real) ? Math.max(0.0D, real) : 0.0D;
        }
    }

    /** External package CallSite holder fixture for testing CallSiteSurgery. */
    public static final class CallSiteHolderFixture {
        private static int mutableHook() { return 42; }
        private static int volatileHook() { return 77; }
        private static int constantHook() { return 99; }
        private static int finalMhHook() { return 55; }

        public static final java.lang.invoke.MutableCallSite MCS;
        public static final java.lang.invoke.VolatileCallSite VCS;
        public static final java.lang.invoke.ConstantCallSite CCS;
        public static final java.lang.invoke.MethodHandle FINAL_MH;

        static {
            try {
                var lk = java.lang.invoke.MethodHandles.lookup();
                var sig = java.lang.invoke.MethodType.methodType(int.class);
                MCS = new java.lang.invoke.MutableCallSite(
                        lk.findStatic(CallSiteHolderFixture.class, "mutableHook", sig));
                VCS = new java.lang.invoke.VolatileCallSite(
                        lk.findStatic(CallSiteHolderFixture.class, "volatileHook", sig));
                CCS = new java.lang.invoke.ConstantCallSite(
                        lk.findStatic(CallSiteHolderFixture.class, "constantHook", sig));
                FINAL_MH = lk.findStatic(CallSiteHolderFixture.class, "finalMhHook", sig);
            } catch (Throwable t) {
                throw new AssertionError(t);
            }
        }
    }

    /** Dedicated invokedynamic MutableCallSite fixture for verifying JIT CallSite dependency deopt. */
    public static final class IndyCallSiteFixture {
        private static int indyMutableHook() { return 123; }

        public static final java.lang.invoke.MutableCallSite INDY_MCS;

        static {
            try {
                var lk = java.lang.invoke.MethodHandles.lookup();
                var sig = java.lang.invoke.MethodType.methodType(int.class);
                INDY_MCS = new java.lang.invoke.MutableCallSite(
                        lk.findStatic(IndyCallSiteFixture.class, "indyMutableHook", sig));
            } catch (Throwable t) {
                throw new AssertionError(t);
            }
        }
    }
}
