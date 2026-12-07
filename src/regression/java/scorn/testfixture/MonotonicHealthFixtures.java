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
}
