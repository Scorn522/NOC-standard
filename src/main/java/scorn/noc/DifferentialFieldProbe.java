package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Technique 5: Heap Field XOR Differential Snapshot Fuzzer.
 *
 * <p>Captures raw 64-bit values of foreign primitive fields, {@code Atomic*} holders, small
 * primitive arrays, 1-level foreign sub-objects, and optional foreign static fields before and
 * after a strike/tick. XOR-diffs mutated slots regardless of obfuscation or background threads,
 * identifies rebounding health/shield counters and activated boolean guards, immediately zeroes
 * them, and pins those slots for persistent per-tick suppression.
 */
final class DifferentialFieldProbe {
    private static final int MAX_SLOTS_PER_SNAPSHOT = 1919;
    private static final int MAX_ARRAY_LEN = 233;
    private static final int MAX_SUB_OBJECTS = 67;
    private static final int MAX_STATIC_CLASSES = 91;
    private static final int MAX_TRACKED_TARGETS = 233;
    private static final int MAX_PINNED_PER_TARGET = 78;
    private static final int MAX_PENDING_SNAPSHOTS = 91;
    private static final long PENDING_TTL_NANOS = 11_451_400_000L;

    enum SlotKind {
        FLOAT,
        DOUBLE,
        INT,
        LONG,
        BOOLEAN,
        ATOMIC_INT,
        ATOMIC_LONG,
        ATOMIC_BOOL,
        FLOAT_ARR,
        DOUBLE_ARR,
        INT_ARR,
        LONG_ARR,
        BOOL_ARR
    }

    static final class SlotKey {
        final Object ownerBase;
        final Field field;
        final long offset;
        final int arrayIndex;
        final SlotKind kind;
        private final int cachedHash;

        SlotKey(Object ownerBase, Field field, long offset, int arrayIndex, SlotKind kind) {
            this.ownerBase = ownerBase;
            this.field = field;
            this.offset = offset;
            this.arrayIndex = arrayIndex;
            this.kind = kind;
            int h = System.identityHashCode(ownerBase);
            h = 31 * h + Long.hashCode(offset);
            h = 31 * h + arrayIndex;
            h = 31 * h + kind.hashCode();
            if (offset <= 0L && field != null) {
                h = 31 * h + System.identityHashCode(field);
            }
            this.cachedHash = h;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof SlotKey other)) return false;
            return ownerBase == other.ownerBase
                    && offset == other.offset
                    && arrayIndex == other.arrayIndex
                    && kind == other.kind
                    && (offset > 0L || field == other.field);
        }

        @Override
        public int hashCode() {
            return cachedHash;
        }
    }

    record CapturedSlot(SlotKey key, long bits64) {}

    record PinnedSlot(SlotKey key, long suppressBits64) {}

    static final class Snapshot {
        final List<CapturedSlot> slots;
        final long capturedNanos;

        Snapshot(List<CapturedSlot> slots, long capturedNanos) {
            this.slots = slots;
            this.capturedNanos = capturedNanos;
        }

        boolean isEmpty() {
            return slots.isEmpty();
        }
    }

    private static final class PendingCheck {
        final Snapshot snapshot;
        final Collection<Class<?>> extraStatics;
        final long createdNanos;

        PendingCheck(Snapshot snapshot, Collection<Class<?>> extraStatics, long createdNanos) {
            this.snapshot = snapshot;
            this.extraStatics = extraStatics;
            this.createdNanos = createdNanos;
        }
    }

    private static final Object LOCK = new Object();
    private static final WeakHashMap<Object, Map<SlotKey, PinnedSlot>> PINNED_SLOTS = new WeakHashMap<>();
    private static final WeakHashMap<Object, PendingCheck> PENDING_SNAPSHOTS = new WeakHashMap<>();

    private DifferentialFieldProbe() {}

    static Snapshot capture(Object target, Collection<Class<?>> extraStaticClasses) {
        if (!StealthReflection.ensureUnsafe()) {
            return new Snapshot(List.of(), System.nanoTime());
        }
        List<CapturedSlot> captured = new ArrayList<>(64);
        Set<Object> visitedOwners = Collections.newSetFromMap(new IdentityHashMap<>());
        if (target != null && !StealthReflection.isSystemOrEngineClass(target.getClass())) {
            captureInstanceHierarchy(target, captured, visitedOwners, 0, true);
        }
        if (extraStaticClasses != null && !extraStaticClasses.isEmpty() && captured.size() < MAX_SLOTS_PER_SNAPSHOT) {
            int staticClasses = 0;
            for (Class<?> cls : extraStaticClasses) {
                if (staticClasses >= MAX_STATIC_CLASSES || captured.size() >= MAX_SLOTS_PER_SNAPSHOT) {
                    break;
                }
                if (cls == null || cls.isPrimitive() || cls.isArray()
                        || StealthReflection.isSystemOrEngineClass(cls)
                        || StealthReflection.isTrustedVanillaClass(cls)) {
                    continue;
                }
                staticClasses++;
                captureStaticClass(cls, captured, visitedOwners);
            }
        }
        return new Snapshot(captured.isEmpty() ? List.of() : List.copyOf(captured), System.nanoTime());
    }

    static int diffAndPinHostileMutations(
            Snapshot before, Object target, Collection<Class<?>> extraStaticClasses, boolean suppressNow) {
        if (before == null || before.slots.isEmpty() || !StealthReflection.ensureUnsafe()) {
            return 0;
        }
        Object bucketKey = target != null ? target : (before.slots.get(0).key().ownerBase);
        if (bucketKey == null) {
            return 0;
        }
        int detected = 0;
        for (CapturedSlot slot : before.slots) {
            long beforeBits = slot.bits64();
            long nowBits = readRawBits(slot.key());
            if ((beforeBits ^ nowBits) == 0L) {
                continue;
            }
            if (!isHostileTransition(slot.key().kind, beforeBits, nowBits)) {
                continue;
            }
            PinnedSlot pinned = new PinnedSlot(slot.key(), 0L);
            boolean alreadyPinned = isSlotPinned(bucketKey, slot.key());
            if (pinSlot(bucketKey, pinned)) {
                detected++;
                if (suppressNow) {
                    applySuppress(pinned);
                }
                if (slot.key().field != null) {
                    WriteSiteVaporizer.vaporizeWritesToField(slot.key().field, extraStaticClasses);
                    if (alreadyPinned && slot.key().ownerBase != null) {
                        HardwareWatchpointTrap.scheduleAsyncFieldWatch(
                                slot.key().ownerBase, slot.key().field, extraStaticClasses);
                    }
                }
            } else if (suppressNow) {
                applySuppress(pinned);
                detected++;
            }
        }
        if (detected > 0) {
            CombatHooks.mark("stealth.diff_fuzzer_slot_pinned");
        }
        return detected;
    }

    static int suppressPinnedSlots(Object target) {
        if (target == null || !StealthReflection.ensureUnsafe()) {
            return 0;
        }
        List<PinnedSlot> snapshot;
        synchronized (LOCK) {
            Map<SlotKey, PinnedSlot> map = PINNED_SLOTS.get(target);
            if (map == null || map.isEmpty()) {
                return 0;
            }
            snapshot = new ArrayList<>(map.values());
        }
        int applied = 0;
        for (PinnedSlot p : snapshot) {
            if (applySuppress(p)) {
                applied++;
            }
        }
        return applied;
    }

    static void recordPostStrikeSnapshot(Object target, Collection<Class<?>> extraStaticClasses) {
        if (target == null || StealthReflection.isSystemOrEngineClass(target.getClass())) {
            return;
        }
        Snapshot snap = capture(target, extraStaticClasses);
        if (snap.isEmpty()) {
            return;
        }
        long now = System.nanoTime();
        synchronized (LOCK) {
            if (PENDING_SNAPSHOTS.size() >= MAX_PENDING_SNAPSHOTS && !PENDING_SNAPSHOTS.containsKey(target)) {
                var it = PENDING_SNAPSHOTS.entrySet().iterator();
                while (it.hasNext() && PENDING_SNAPSHOTS.size() >= MAX_PENDING_SNAPSHOTS) {
                    it.next();
                    it.remove();
                }
            }
            PENDING_SNAPSHOTS.put(target, new PendingCheck(snap, extraStaticClasses, now));
        }
    }

    static int checkAndSuppressPendingSnapshots() {
        List<Map.Entry<Object, PendingCheck>> entries;
        synchronized (LOCK) {
            if (PENDING_SNAPSHOTS.isEmpty()) {
                return 0;
            }
            entries = new ArrayList<>(PENDING_SNAPSHOTS.entrySet());
        }
        long now = System.nanoTime();
        int total = 0;
        for (Map.Entry<Object, PendingCheck> e : entries) {
            Object target = e.getKey();
            PendingCheck check = e.getValue();
            if (target == null || check == null || now - check.createdNanos > PENDING_TTL_NANOS) {
                synchronized (LOCK) {
                    PENDING_SNAPSHOTS.remove(target);
                }
                continue;
            }
            total += diffAndPinHostileMutations(check.snapshot, target, check.extraStatics, true);
            total += suppressPinnedSlots(target);
        }
        return total;
    }

    static int pinnedSlotCount(Object target) {
        if (target == null) {
            return 0;
        }
        synchronized (LOCK) {
            Map<SlotKey, PinnedSlot> map = PINNED_SLOTS.get(target);
            return map != null ? map.size() : 0;
        }
    }

    static void clearPinnedSlots(Object target) {
        if (target == null) {
            return;
        }
        synchronized (LOCK) {
            PINNED_SLOTS.remove(target);
            PENDING_SNAPSHOTS.remove(target);
        }
    }

    private static boolean isSlotPinned(Object bucketKey, SlotKey key) {
        synchronized (LOCK) {
            Map<SlotKey, PinnedSlot> map = PINNED_SLOTS.get(bucketKey);
            return map != null && map.containsKey(key);
        }
    }

    private static boolean pinSlot(Object bucketKey, PinnedSlot pinned) {
        synchronized (LOCK) {
            if (PINNED_SLOTS.size() >= MAX_TRACKED_TARGETS && !PINNED_SLOTS.containsKey(bucketKey)) {
                var it = PINNED_SLOTS.entrySet().iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
            Map<SlotKey, PinnedSlot> map = PINNED_SLOTS.computeIfAbsent(bucketKey, ignored -> new LinkedHashMap<>());
            if (map.size() >= MAX_PINNED_PER_TARGET && !map.containsKey(pinned.key())) {
                return false;
            }
            map.put(pinned.key(), pinned);
            return true;
        }
    }

    private static void captureInstanceHierarchy(
            Object owner, List<CapturedSlot> out, Set<Object> visitedOwners, int subCount, boolean recurseSubs) {
        if (owner == null || !visitedOwners.add(owner) || out.size() >= MAX_SLOTS_PER_SNAPSHOT) {
            return;
        }
        List<Object> subObjects = recurseSubs ? new ArrayList<>(4) : null;
        for (Class<?> cur = owner.getClass(); cur != null && cur != Object.class
                && !StealthReflection.isTrustedVanillaClass(cur)
                && !StealthReflection.isSystemOrEngineClass(cur); cur = cur.getSuperclass()) {
            for (Field f : StealthReflection.declaredFieldsRaw(cur)) {
                if (out.size() >= MAX_SLOTS_PER_SNAPSHOT) {
                    return;
                }
                if (Modifier.isStatic(f.getModifiers())) {
                    continue;
                }
                long off = StealthReflection.objectFieldOffset(f);
                Class<?> type = f.getType();
                if (captureTypedField(owner, f, off, type, false, out)) {
                    continue;
                }
                if (subObjects != null && subObjects.size() + subCount < MAX_SUB_OBJECTS && !type.isPrimitive() && !type.isArray()) {
                    Object child = StealthReflection.readObjectFieldAny(owner, f, off);
                    if (child != null && child != owner && !visitedOwners.contains(child)
                            && !StealthReflection.isSystemOrEngineClass(child.getClass())
                            && !StealthReflection.isTrustedVanillaClass(child.getClass())) {
                        subObjects.add(child);
                    }
                }
            }
        }
        if (subObjects != null) {
            for (int i = 0; i < subObjects.size() && out.size() < MAX_SLOTS_PER_SNAPSHOT; i++) {
                captureInstanceHierarchy(subObjects.get(i), out, visitedOwners, subCount + i, false);
            }
        }
    }

    private static void captureStaticClass(Class<?> cls, List<CapturedSlot> out, Set<Object> visitedOwners) {
        for (Field f : StealthReflection.declaredFieldsRaw(cls)) {
            if (out.size() >= MAX_SLOTS_PER_SNAPSHOT) {
                return;
            }
            if (!Modifier.isStatic(f.getModifiers())) {
                continue;
            }
            Object base = null;
            long off = -1L;
            try {
                if (StealthReflection.mhStaticFieldBase != null && StealthReflection.mhStaticFieldOffset != null) {
                    base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, f);
                    off = (long) StealthReflection.mhStaticFieldOffset.invoke(StealthReflection.unsafeInstance, f);
                }
            } catch (Throwable ignored) {
                base = null;
                off = -1L;
            }
            if (base != null && off > 0L) {
                captureTypedField(base, f, off, f.getType(), true, out);
            }
        }
    }

    private static boolean captureTypedField(
            Object ownerBase, Field f, long off, Class<?> type, boolean isStatic, List<CapturedSlot> out) {
        if (type == float.class) {
            if (off > 0L) addSlot(new SlotKey(ownerBase, f, off, -1, SlotKind.FLOAT), out);
            return true;
        }
        if (type == double.class) {
            if (off > 0L) addSlot(new SlotKey(ownerBase, f, off, -1, SlotKind.DOUBLE), out);
            return true;
        }
        if (type == int.class) {
            if (off > 0L) addSlot(new SlotKey(ownerBase, f, off, -1, SlotKind.INT), out);
            return true;
        }
        if (type == long.class) {
            if (off > 0L) addSlot(new SlotKey(ownerBase, f, off, -1, SlotKind.LONG), out);
            return true;
        }
        if (type == boolean.class) {
            if (off > 0L) addSlot(new SlotKey(ownerBase, f, off, -1, SlotKind.BOOLEAN), out);
            return true;
        }
        Object obj = isStatic
                ? readBaseObject(ownerBase, f, off, true)
                : StealthReflection.readObjectFieldAny(ownerBase, f, off);
        if (obj == null) {
            return type == AtomicInteger.class || type == AtomicLong.class || type == AtomicBoolean.class || type.isArray();
        }
        if (obj instanceof AtomicInteger) {
            addSlot(new SlotKey(obj, null, -1L, -1, SlotKind.ATOMIC_INT), out);
            return true;
        }
        if (obj instanceof AtomicLong) {
            addSlot(new SlotKey(obj, null, -1L, -1, SlotKind.ATOMIC_LONG), out);
            return true;
        }
        if (obj instanceof AtomicBoolean) {
            addSlot(new SlotKey(obj, null, -1L, -1, SlotKind.ATOMIC_BOOL), out);
            return true;
        }
        if (obj instanceof float[] arr && arr.length > 0 && arr.length <= MAX_ARRAY_LEN) {
            for (int i = 0; i < arr.length && out.size() < MAX_SLOTS_PER_SNAPSHOT; i++) {
                addSlot(new SlotKey(arr, null, -1L, i, SlotKind.FLOAT_ARR), out);
            }
            return true;
        }
        if (obj instanceof double[] arr && arr.length > 0 && arr.length <= MAX_ARRAY_LEN) {
            for (int i = 0; i < arr.length && out.size() < MAX_SLOTS_PER_SNAPSHOT; i++) {
                addSlot(new SlotKey(arr, null, -1L, i, SlotKind.DOUBLE_ARR), out);
            }
            return true;
        }
        if (obj instanceof int[] arr && arr.length > 0 && arr.length <= MAX_ARRAY_LEN) {
            for (int i = 0; i < arr.length && out.size() < MAX_SLOTS_PER_SNAPSHOT; i++) {
                addSlot(new SlotKey(arr, null, -1L, i, SlotKind.INT_ARR), out);
            }
            return true;
        }
        if (obj instanceof long[] arr && arr.length > 0 && arr.length <= MAX_ARRAY_LEN) {
            for (int i = 0; i < arr.length && out.size() < MAX_SLOTS_PER_SNAPSHOT; i++) {
                addSlot(new SlotKey(arr, null, -1L, i, SlotKind.LONG_ARR), out);
            }
            return true;
        }
        if (obj instanceof boolean[] arr && arr.length > 0 && arr.length <= MAX_ARRAY_LEN) {
            for (int i = 0; i < arr.length && out.size() < MAX_SLOTS_PER_SNAPSHOT; i++) {
                addSlot(new SlotKey(arr, null, -1L, i, SlotKind.BOOL_ARR), out);
            }
            return true;
        }
        return false;
    }

    private static Object readBaseObject(Object base, Field f, long off, boolean isStatic) {
        if (base != null && off > 0L && StealthReflection.mhGetObject != null) {
            try {
                return StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, off);
            } catch (Throwable ignored) {
            }
        }
        return isStatic ? StealthReflection.readStaticFieldAny(f) : null;
    }

    private static void addSlot(SlotKey key, List<CapturedSlot> out) {
        if (out.size() >= MAX_SLOTS_PER_SNAPSHOT) {
            return;
        }
        out.add(new CapturedSlot(key, readRawBits(key)));
    }

    private static long readRawBits(SlotKey key) {
        try {
            return switch (key.kind) {
                case FLOAT -> StealthReflection.mhGetFloat != null && key.offset > 0L
                        ? Float.floatToRawIntBits((float) StealthReflection.mhGetFloat.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset)) & 0xFFFFFFFFL
                        : 0L;
                case DOUBLE -> StealthReflection.mhGetDouble != null && key.offset > 0L
                        ? Double.doubleToRawLongBits((double) StealthReflection.mhGetDouble.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset))
                        : 0L;
                case INT -> StealthReflection.mhGetInt != null && key.offset > 0L
                        ? (int) StealthReflection.mhGetInt.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset)
                        : 0L;
                case LONG -> StealthReflection.mhGetLong != null && key.offset > 0L
                        ? (long) StealthReflection.mhGetLong.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset)
                        : 0L;
                case BOOLEAN -> StealthReflection.mhGetBoolean != null && key.offset > 0L
                        ? ((boolean) StealthReflection.mhGetBoolean.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset) ? 1L : 0L)
                        : 0L;
                case ATOMIC_INT -> ((AtomicInteger) key.ownerBase).get();
                case ATOMIC_LONG -> ((AtomicLong) key.ownerBase).get();
                case ATOMIC_BOOL -> ((AtomicBoolean) key.ownerBase).get() ? 1L : 0L;
                case FLOAT_ARR -> Float.floatToRawIntBits(((float[]) key.ownerBase)[key.arrayIndex]) & 0xFFFFFFFFL;
                case DOUBLE_ARR -> Double.doubleToRawLongBits(((double[]) key.ownerBase)[key.arrayIndex]);
                case INT_ARR -> ((int[]) key.ownerBase)[key.arrayIndex];
                case LONG_ARR -> ((long[]) key.ownerBase)[key.arrayIndex];
                case BOOL_ARR -> ((boolean[]) key.ownerBase)[key.arrayIndex] ? 1L : 0L;
            };
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    private static boolean isHostileTransition(SlotKind kind, long beforeBits, long nowBits) {
        return switch (kind) {
            case FLOAT, FLOAT_ARR -> {
                float b = Float.intBitsToFloat((int) beforeBits);
                float n = Float.intBitsToFloat((int) nowBits);
                yield Float.isFinite(n) && ((b <= 0.0F && n > 0.0F) || (n > b && n > 0.0F) || (b > 0.0F && n > 0.0F && n < b));
            }
            case DOUBLE, DOUBLE_ARR -> {
                double b = Double.longBitsToDouble(beforeBits);
                double n = Double.longBitsToDouble(nowBits);
                yield Double.isFinite(n) && ((b <= 0.0D && n > 0.0D) || (n > b && n > 0.0D) || (b > 0.0D && n > 0.0D && n < b));
            }
            case INT, ATOMIC_INT, INT_ARR -> {
                int b = (int) beforeBits;
                int n = (int) nowBits;
                yield (b <= 0 && n > 0) || (b > 0 && n != b);
            }
            case LONG, ATOMIC_LONG, LONG_ARR -> (beforeBits <= 0L && nowBits > 0L) || (beforeBits > 0L && nowBits != beforeBits);
            case BOOLEAN, ATOMIC_BOOL, BOOL_ARR -> beforeBits == 0L && nowBits == 1L;
        };
    }

    private static boolean applySuppress(PinnedSlot p) {
        SlotKey key = p.key();
        try {
            switch (key.kind) {
                case FLOAT -> {
                    if (StealthReflection.mhPutFloat != null && key.offset > 0L) {
                        StealthReflection.mhPutFloat.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset,
                                Float.intBitsToFloat((int) p.suppressBits64()));
                        return true;
                    }
                }
                case DOUBLE -> {
                    if (StealthReflection.mhPutDouble != null && key.offset > 0L) {
                        StealthReflection.mhPutDouble.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset,
                                Double.longBitsToDouble(p.suppressBits64()));
                        return true;
                    }
                }
                case INT -> {
                    if (StealthReflection.mhPutInt != null && key.offset > 0L) {
                        StealthReflection.mhPutInt.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset, (int) p.suppressBits64());
                        return true;
                    }
                }
                case LONG -> {
                    if (StealthReflection.mhPutLong != null && key.offset > 0L) {
                        StealthReflection.mhPutLong.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset, p.suppressBits64());
                        return true;
                    }
                }
                case BOOLEAN -> {
                    if (StealthReflection.mhPutBoolean != null && key.offset > 0L) {
                        StealthReflection.mhPutBoolean.invoke(
                                StealthReflection.unsafeInstance, key.ownerBase, key.offset, p.suppressBits64() != 0L);
                        return true;
                    }
                }
                case ATOMIC_INT -> {
                    ((AtomicInteger) key.ownerBase).set((int) p.suppressBits64());
                    return true;
                }
                case ATOMIC_LONG -> {
                    ((AtomicLong) key.ownerBase).set(p.suppressBits64());
                    return true;
                }
                case ATOMIC_BOOL -> {
                    ((AtomicBoolean) key.ownerBase).set(p.suppressBits64() != 0L);
                    return true;
                }
                case FLOAT_ARR -> {
                    ((float[]) key.ownerBase)[key.arrayIndex] = Float.intBitsToFloat((int) p.suppressBits64());
                    return true;
                }
                case DOUBLE_ARR -> {
                    ((double[]) key.ownerBase)[key.arrayIndex] = Double.longBitsToDouble(p.suppressBits64());
                    return true;
                }
                case INT_ARR -> {
                    ((int[]) key.ownerBase)[key.arrayIndex] = (int) p.suppressBits64();
                    return true;
                }
                case LONG_ARR -> {
                    ((long[]) key.ownerBase)[key.arrayIndex] = p.suppressBits64();
                    return true;
                }
                case BOOL_ARR -> {
                    ((boolean[]) key.ownerBase)[key.arrayIndex] = p.suppressBits64() != 0L;
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }
}
