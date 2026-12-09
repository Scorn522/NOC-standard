package scorn.noc;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import net.minecraft.network.syncher.EntityDataAccessor;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.LivingEntity;

/** Field scrubbers, health zeroing bridges, static risk weights, and packed-UUID array cleaners. */
final class StealthFieldScrub {
    private static final ThreadLocal<Integer> APPLYING_ZERO_HEALTH = ThreadLocal.withInitial(() -> 0);
    private static volatile EntityDataAccessor<Float> cachedHealthAccessor;
    private static volatile boolean healthAccessorLookedUp;

    static final class FieldOp {
        static final byte FLOAT_ZERO = 1;
        static final byte DOUBLE_ZERO = 2;
        static final byte BOOL_FALSE = 3;
        static final byte BOOL_TRUE = 4;
        static final byte INT_ZERO = 5;
        static final byte BIG_DECIMAL_ZERO = 6;
        static final byte BIG_INTEGER_ZERO = 7;

        private final long offset;
        private final byte kind;

        FieldOp(long offset, byte kind) {
            this.offset = offset;
            this.kind = kind;
        }

        long offset() { return offset; }
        byte kind() { return kind; }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof FieldOp other && offset == other.offset && kind == other.kind);
        }

        @Override
        public int hashCode() {
            return 31 * Long.hashCode(offset) + kind;
        }
    }

    static final ClassValue<List<FieldOp>> FIELD_SCRUB_CACHE = new ClassValue<>() {
        @Override
        protected List<FieldOp> computeValue(Class<?> cls) {
            if (!StealthReflection.ensureUnsafe()) return List.of();
            List<FieldOp> ops = new ArrayList<>();
            for (Class<?> cur = cls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
                if (StealthReflection.isSystemOrEngineClass(cur)) break;
                for (Field f : StealthReflection.declaredFieldsRaw(cur)) {
                    if (Modifier.isStatic(f.getModifiers())) continue;
                    String fn = f.getName().toLowerCase(Locale.ROOT);
                    Class<?> ft = f.getType();
                    byte kind = 0;
                    if (ft == float.class && (fn.contains("health") || fn.contains("hp")
                            || fn.contains("shield") || fn.contains("barrier"))) {
                        kind = FieldOp.FLOAT_ZERO;
                    } else if (ft == double.class && (fn.contains("health") || fn.contains("hp")
                            || fn.contains("shield") || fn.contains("barrier"))) {
                        kind = FieldOp.DOUBLE_ZERO;
                    } else if (ft == java.math.BigDecimal.class && (fn.contains("health") || fn.contains("hp")
                            || fn.contains("shield") || fn.contains("barrier"))) {
                        kind = FieldOp.BIG_DECIMAL_ZERO;
                    } else if (ft == java.math.BigInteger.class && (fn.contains("health") || fn.contains("hp")
                            || fn.contains("shield") || fn.contains("barrier"))) {
                        kind = FieldOp.BIG_INTEGER_ZERO;
                    } else if (ft == boolean.class && (fn.contains("immortal") || fn.contains("invul")
                            || fn.contains("invincib") || fn.contains("undying") || fn.contains("god")
                            || fn.contains("reviv") || fn.contains("protect") || fn.contains("alive"))) {
                        kind = FieldOp.BOOL_FALSE;
                    } else if (ft == boolean.class && (fn.contains("dead") || fn.contains("killed")
                            || fn.contains("removed"))) {
                        kind = FieldOp.BOOL_TRUE;
                    } else if (ft == int.class && (fn.contains("shield") || fn.contains("immortal")
                            || fn.contains("invul") || fn.contains("revive"))) {
                        kind = FieldOp.INT_ZERO;
                    }
                    if (kind != 0) {
                        try {
                            long off = (long) StealthReflection.mhObjectFieldOffset.invoke(
                                    StealthReflection.unsafeInstance, f);
                            if (off > 0) ops.add(new FieldOp(off, kind));
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
            return List.copyOf(ops);
        }
    };

    private static final ClassValue<Optional<MethodHandle>> HEALTH_BRIDGE_CACHE = new ClassValue<>() {
        @Override
        protected Optional<MethodHandle> computeValue(Class<?> cls) {
            StealthReflection.ensureUnsafe();
            MethodHandles.Lookup trusted = StealthReflection.cachedImplLookup != null
                    ? StealthReflection.cachedImplLookup : KlassShadow.implLookup();
            MethodType bridgeType = MethodType.methodType(boolean.class, float.class);
            if (trusted != null) {
                try {
                    return Optional.of(trusted.findVirtual(cls, "noc$syncHealthBridge", bridgeType));
                } catch (Throwable ignored) {
                }
            }
            try {
                return Optional.of(MethodHandles.lookup().findVirtual(cls, "noc$syncHealthBridge", bridgeType));
            } catch (Throwable ignored) {
            }
            try {
                Method m = null;
                for (Method candidate : StealthReflection.declaredMethodsRaw(cls)) {
                    if ("noc$syncHealthBridge".equals(candidate.getName())
                            && candidate.getParameterCount() == 1
                            && candidate.getParameterTypes()[0] == float.class) {
                        m = candidate;
                        break;
                    }
                }
                if (m == null) {
                    return Optional.empty();
                }
                if (trusted != null) {
                    try {
                        return Optional.of(trusted.unreflect(m));
                    } catch (Throwable ignored) {
                    }
                }
                m.setAccessible(true);
                return Optional.of(MethodHandles.lookup().unreflect(m));
            } catch (Throwable ignored) {
                return Optional.empty();
            }
        }
    };

    private StealthFieldScrub() {}

    static boolean isApplyingZeroHealth() {
        return APPLYING_ZERO_HEALTH.get().intValue() > 0;
    }

    static <T> T runZeroHealthWrite(java.util.function.Supplier<T> action) {
        int depth = APPLYING_ZERO_HEALTH.get().intValue();
        APPLYING_ZERO_HEALTH.set(Integer.valueOf(depth + 1));
        try {
            return action.get();
        } finally {
            APPLYING_ZERO_HEALTH.set(Integer.valueOf(depth));
        }
    }

    static boolean isStartupEnvironmentElevated() {
        if (NativeBridge.hasStandardDirectEnvSuspect()) {
            return true;
        }
        Object raw = System.getProperties().get("scorn.noc.launch.startupAudit");
        return raw instanceof Map<?, ?> map && Boolean.TRUE.equals(map.get("elevated"));
    }

    @SuppressWarnings("unchecked")
    static Set<String> getStaticRiskTags(Class<?> cls) {
        if (cls == null) return Set.of();
        Object raw = System.getProperties().get("scorn.noc.launch.modRisks");
        if (!(raw instanceof Map<?, ?> map)) return Set.of();
        String internalName = cls.getName().replace('.', '/');
        Object direct = map.get(internalName);
        if (direct instanceof Set<?> s && !s.isEmpty()) {
            return (Set<String>) s;
        }
        int s1 = internalName.indexOf('/');
        int s2 = s1 > 0 ? internalName.indexOf('/', s1 + 1) : -1;
        int s3 = s2 > 0 ? internalName.indexOf('/', s2 + 1) : -1;
        if (s3 > 0) {
            Object pkg3 = map.get(internalName.substring(0, s3 + 1));
            if (pkg3 instanceof Set<?> s && !s.isEmpty()) {
                return (Set<String>) s;
            }
        }
        if (s2 > 0) {
            Object pkg = map.get(internalName.substring(0, s2 + 1));
            if (pkg instanceof Set<?> s && !s.isEmpty()) {
                return (Set<String>) s;
            }
        }
        return Set.of();
    }

    static int computeStaticRiskWeight(Class<?> cls) {
        Set<String> tags = getStaticRiskTags(cls);
        if (tags.isEmpty()) return 0;
        int weight = 0;
        for (String tag : tags) {
            if ("ATTACH_API".equals(tag) || "INSTRUMENTATION".equals(tag)) weight += 4;
            else if ("HIDDEN_CLASS".equals(tag) || "JAVASSIST".equals(tag) || "JNA".equals(tag)) weight += 3;
            else if ("NATIVE_LOAD".equals(tag) || "UNSAFE".equals(tag) || "MODLAUNCHER_SPI".equals(tag)
                    || tag.startsWith("SPI:")) weight += 2;
            else weight += 1;
        }
        return weight;
    }

    static void scrubTargetPrivateFields(Entity target) {
        if (target == null || (!NativeBridge.isStandardEdition()
                && !StealthReflection.hasAnomalousIdentityOrBounds(target))
                || !StealthReflection.ensureUnsafe()) {
            return;
        }
        List<FieldOp> ops = FIELD_SCRUB_CACHE.get(target.getClass());
        if (!ops.isEmpty()) {
            applyFieldScrub(target, ops);
            CombatHooks.mark("stealth.unsafe_scrub");
        }
        ConstMethodDataflow.scrubObject(target);
        scrubPendingDropCollections(target);
    }

    private static void scrubPendingDropCollections(Entity target) {
        if (target == null || StealthReflection.mhGetObject == null) return;
        for (Class<?> cur = target.getClass(); cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEngineClass(cur); cur = cur.getSuperclass()) {
            for (Field f : StealthReflection.declaredFieldsRaw(cur)) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                try {
                    long off = (long) StealthReflection.mhObjectFieldOffset.invoke(
                            StealthReflection.unsafeInstance, f);
                    if (off <= 0L) continue;
                    Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, target, off);
                    if (val instanceof Collection<?> col && !col.isEmpty()) {
                        boolean hasDropItem = false;
                        for (Object elem : col) {
                            if (elem instanceof net.minecraft.world.entity.item.ItemEntity
                                    || elem instanceof net.minecraft.world.entity.ExperienceOrb
                                    || elem instanceof net.minecraft.world.item.ItemStack) {
                                hasDropItem = true;
                                break;
                            }
                        }
                        if (hasDropItem) {
                            col.clear();
                            CombatHooks.mark("stealth.drop_collection_cleared");
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    static boolean scrubZeroHealthInstanceFields(LivingEntity target) {
        if (target == null || CombatHooks.isRealPlayer(target)
                || !StealthReflection.ensureUnsafe()) {
            return false;
        }
        List<FieldOp> ops = FIELD_SCRUB_CACHE.get(target.getClass());
        if (ops.isEmpty()) return false;
        boolean changed = false;
        for (FieldOp op : ops) {
            try {
                switch (op.kind()) {
                    case FieldOp.FLOAT_ZERO -> {
                        StealthReflection.mhPutFloat.invoke(StealthReflection.unsafeInstance, target, op.offset(), 0.0F);
                        changed = true;
                    }
                    case FieldOp.DOUBLE_ZERO -> {
                        StealthReflection.mhPutDouble.invoke(
                                StealthReflection.unsafeInstance, target, op.offset(), 0.0D);
                        changed = true;
                    }
                    case FieldOp.INT_ZERO -> {
                        StealthReflection.mhPutInt.invoke(StealthReflection.unsafeInstance, target, op.offset(), 0);
                        changed = true;
                    }
                    case FieldOp.BIG_DECIMAL_ZERO -> {
                        StealthReflection.mhPutObject.invoke(
                                StealthReflection.unsafeInstance, target, op.offset(), java.math.BigDecimal.ZERO);
                        changed = true;
                    }
                    case FieldOp.BIG_INTEGER_ZERO -> {
                        StealthReflection.mhPutObject.invoke(
                                StealthReflection.unsafeInstance, target, op.offset(), java.math.BigInteger.ZERO);
                        changed = true;
                    }
                    default -> {
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (ConstMethodDataflow.scrubNumericOnly(target) > 0) {
            changed = true;
        }
        return changed;
    }

    static void applyFieldScrub(Object instance, List<FieldOp> ops) {
        for (FieldOp op : ops) {
            try {
                switch (op.kind()) {
                    case FieldOp.FLOAT_ZERO ->
                            StealthReflection.mhPutFloat.invoke(
                                    StealthReflection.unsafeInstance, instance, op.offset(), 0.0F);
                    case FieldOp.DOUBLE_ZERO ->
                            StealthReflection.mhPutDouble.invoke(
                                    StealthReflection.unsafeInstance, instance, op.offset(), 0.0D);
                    case FieldOp.BOOL_FALSE ->
                            StealthReflection.mhPutBoolean.invoke(
                                    StealthReflection.unsafeInstance, instance, op.offset(), false);
                    case FieldOp.BOOL_TRUE ->
                            StealthReflection.mhPutBoolean.invoke(
                                    StealthReflection.unsafeInstance, instance, op.offset(), true);
                    case FieldOp.INT_ZERO ->
                            StealthReflection.mhPutInt.invoke(
                                    StealthReflection.unsafeInstance, instance, op.offset(), 0);
                    case FieldOp.BIG_DECIMAL_ZERO ->
                            StealthReflection.mhPutObject.invoke(
                                    StealthReflection.unsafeInstance, instance, op.offset(), java.math.BigDecimal.ZERO);
                    case FieldOp.BIG_INTEGER_ZERO ->
                            StealthReflection.mhPutObject.invoke(
                                    StealthReflection.unsafeInstance, instance, op.offset(), java.math.BigInteger.ZERO);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    static boolean invokeHealthWriteBridge(LivingEntity target, float health) {
        if (target == null || CombatHooks.isRealPlayer(target)) return false;
        Optional<MethodHandle> handle = HEALTH_BRIDGE_CACHE.get(target.getClass());
        if (handle.isEmpty()) return false;
        try {
            Object res = runZeroHealthWrite(() -> {
                try {
                    return handle.get().invoke(target, health);
                } catch (Throwable err) {
                    throw new RuntimeException(err);
                }
            });
            return Boolean.TRUE.equals(res);
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean zeroInstanceField(Entity target, String ownerClassName, String fieldName, float value) {
        if (target == null || fieldName == null || !StealthReflection.ensureUnsafe()) return false;
        Class<?> searchRoot = target.getClass();
        if (ownerClassName != null && !ownerClassName.isEmpty()) {
            ClassLoader cl = searchRoot.getClassLoader();
            try {
                Class<?> resolved = cl != null
                        ? Class.forName(ownerClassName, false, cl)
                        : Class.forName(ownerClassName);
                if (resolved.isInstance(target)) {
                    searchRoot = resolved;
                }
            } catch (Throwable ignored) {
            }
        }
        Field field = StealthReflection.findDeclaredFieldDeep(searchRoot, fieldName);
        if (field == null && searchRoot != target.getClass()) {
            field = StealthReflection.findDeclaredFieldDeep(target.getClass(), fieldName);
        }
        if (field == null || Modifier.isStatic(field.getModifiers())) return false;
        long off = StealthReflection.objectFieldOffset(field);
        if (off <= 0L) return false;
        Class<?> type = field.getType();
        try {
            if (type == float.class && StealthReflection.mhPutFloat != null) {
                StealthReflection.mhPutFloat.invoke(StealthReflection.unsafeInstance, target, off, value);
                return true;
            }
            if (type == double.class && StealthReflection.mhPutDouble != null) {
                StealthReflection.mhPutDouble.invoke(StealthReflection.unsafeInstance, target, off, (double) value);
                return true;
            }
            if (type == int.class && StealthReflection.mhPutInt != null) {
                StealthReflection.mhPutInt.invoke(StealthReflection.unsafeInstance, target, off, (int) value);
                return true;
            }
            if (type == long.class && StealthReflection.mhPutLong != null) {
                StealthReflection.mhPutLong.invoke(StealthReflection.unsafeInstance, target, off, (long) value);
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean writeSynchedHealthAccessor(Entity target, EntityDataAccessor<?> accessor, float health) {
        if (target == null || CombatHooks.isRealPlayer(target)
                || accessor == null || !StealthReflection.ensureUnsafe()) {
            return false;
        }
        net.minecraft.network.syncher.SynchedEntityData entityData;
        try {
            entityData = target.getEntityData();
        } catch (Throwable ignored) {
            return false;
        }
        if (entityData == null) return false;
        int id = accessor.getId();
        CombatHooks.recordZeroedHealthAccessor(entityData, id);
        Object rawItems = StealthReflection.readField(entityData, "f_135345_", "itemsById");
        if (!(rawItems instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap<?> items)) {
            return false;
        }
        Object rawItem = items.get(id);
        if (!(rawItem instanceof net.minecraft.network.syncher.SynchedEntityData.DataItem<?> item)) {
            return false;
        }
        CombatHooks.recordZeroedHealthItem(item);
        Object curVal = StealthReflection.readField(item, "f_135391_", "value");
        Object nextVal = coerceZeroDataValue(curVal, health, false, Float.NaN);
        if (nextVal == null) {
            return false;
        }
        if (StealthReflection.writeField(item, "f_135391_", "value", nextVal)) {
            StealthReflection.writeBooleanField(item, "f_135392_", "dirty", true);
            StealthReflection.writeBooleanField(entityData, "f_135347_", "isDirty", true);
            return true;
        }
        return false;
    }

    static Object coerceZeroDataValue(Object curVal, float targetHealth,
            boolean requireMatch, float priorHealth) {
        if (curVal instanceof java.math.BigDecimal bd && !requireMatch) {
            return bd.signum() > 0 ? java.math.BigDecimal.ZERO : null;
        }
        if (curVal instanceof java.math.BigInteger bi && !requireMatch) {
            return bi.signum() > 0 ? java.math.BigInteger.ZERO : null;
        }
        if (curVal instanceof Float fval) {
            float f = fval.floatValue();
            if (requireMatch && !(Float.isFinite(priorHealth) && priorHealth > 0.0F
                    && Math.abs(f - priorHealth) <= 1.0e-2F)) {
                return null;
            }
            return (!Float.isFinite(f) || f > targetHealth) ? Float.valueOf(targetHealth) : null;
        }
        if (curVal instanceof Double dval) {
            double d = dval.doubleValue();
            if (requireMatch && !(Float.isFinite(priorHealth) && priorHealth > 0.0F
                    && Math.abs(d - priorHealth) <= 1.0e-2D)) {
                return null;
            }
            return (!Double.isFinite(d) || d > targetHealth) ? Double.valueOf(targetHealth) : null;
        }
        if (curVal instanceof Integer ival) {
            int i = ival.intValue();
            if (requireMatch) {
                if (!(Float.isFinite(priorHealth) && priorHealth >= 1.0F)) return null;
                if (Math.abs(i - priorHealth) > 1.0F) return null;
            }
            return i > (int) targetHealth ? Integer.valueOf((int) targetHealth) : null;
        }
        if (curVal instanceof Long lval) {
            long l = lval.longValue();
            if (requireMatch) {
                if (!(Float.isFinite(priorHealth) && priorHealth >= 1.0F)) return null;
                if (Math.abs(l - priorHealth) > 1.0D) return null;
            }
            return l > (long) targetHealth ? Long.valueOf((long) targetHealth) : null;
        }
        if (curVal instanceof String s && !s.isEmpty() && s.length() <= 24) {
            String trimmed = s.trim();
            try {
                double parsed = Double.parseDouble(trimmed);
                if (!Double.isFinite(parsed) || parsed <= targetHealth) {
                    return null;
                }
                if (requireMatch && !(Float.isFinite(priorHealth) && priorHealth >= 1.0F
                        && Math.abs(parsed - priorHealth) <= 1.0e-2D)) {
                    return null;
                }
                return trimmed.indexOf('.') >= 0 ? Float.toString(targetHealth) : Integer.toString((int) targetHealth);
            } catch (NumberFormatException ignored) {
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    static EntityDataAccessor<Float> resolveLivingHealthAccessor() {
        if (healthAccessorLookedUp) return cachedHealthAccessor;
        healthAccessorLookedUp = true;
        for (String name : new String[]{"f_20961_", "DATA_HEALTH_ID"}) {
            try {
                Field f = LivingEntity.class.getDeclaredField(name);
                Object raw = StealthReflection.readStaticFieldAny(f);
                if (raw instanceof EntityDataAccessor<?> accessor) {
                    cachedHealthAccessor = (EntityDataAccessor<Float>) accessor;
                    return cachedHealthAccessor;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    static net.minecraft.network.syncher.SynchedEntityData readRawEntityData(Entity target) {
        if (target == null) return null;
        Object raw = StealthReflection.readField(target, "f_19804_", "entityData");
        if (raw instanceof net.minecraft.network.syncher.SynchedEntityData data) {
            return data;
        }
        if (CombatHooks.isRealPlayer(target)
                || StealthReflection.isTrustedVanillaClass(target.getClass())) {
            try {
                return target.getEntityData();
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    /** Reads living entity health straight from raw SynchedEntityData without invoking virtual getHealth(). */
    static Float readRawSynchedHealth(LivingEntity target) {
        if (target == null || !StealthReflection.ensureUnsafe()) {
            return null;
        }
        try {
            net.minecraft.network.syncher.SynchedEntityData entityData = readRawEntityData(target);
            if (entityData == null) return null;
            Object rawItems = StealthReflection.readField(entityData, "f_135345_", "itemsById");
            if (!(rawItems instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap<?> items)) {
                return null;
            }
            EntityDataAccessor<Float> healthAccessor = resolveLivingHealthAccessor();
            if (healthAccessor == null) return null;
            Object rawItem = items.get(healthAccessor.getId());
            if (rawItem == null) return null;
            Object curVal = StealthReflection.readField(rawItem, "f_135391_", "value");
            if (curVal instanceof Number n) {
                return Float.valueOf(n.floatValue());
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    static boolean forceZeroSynchedFloatHealth(LivingEntity target, float priorHealth) {
        if (target == null || CombatHooks.isRealPlayer(target)
                || !StealthReflection.ensureUnsafe()) {
            return false;
        }
        net.minecraft.network.syncher.SynchedEntityData entityData = readRawEntityData(target);
        if (entityData == null) return false;
        Object rawItems = StealthReflection.readField(entityData, "f_135345_", "itemsById");
        if (!(rawItems instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap<?> items) || items.isEmpty()) {
            return false;
        }
        EntityDataAccessor<Float> healthAccessor = resolveLivingHealthAccessor();
        int healthId = healthAccessor != null ? healthAccessor.getId() : -1;
        boolean updated = false;
        boolean matchesPrior = Float.isFinite(priorHealth) && priorHealth > 0.0F;
        for (var entry : items.int2ObjectEntrySet()) {
            Object rawItem = entry.getValue();
            if (!(rawItem instanceof net.minecraft.network.syncher.SynchedEntityData.DataItem<?> item)) continue;
            Object curVal = StealthReflection.readField(item, "f_135391_", "value");
            int entryId = entry.getIntKey();
            boolean isStandardHealth = healthId >= 0 && entryId == healthId;
            boolean isLockedCustom = CombatHooks.isLockedHealthAccessorId(entityData, entryId);
            boolean requireMatch = !isStandardHealth && !isLockedCustom;
            Object nextVal = coerceZeroDataValue(curVal, 0.0F, requireMatch, matchesPrior ? priorHealth : Float.NaN);
            if (nextVal == null) continue;
            CombatHooks.recordZeroedHealthAccessor(entityData, entryId);
            CombatHooks.recordZeroedHealthItem(item);
            if (StealthReflection.writeField(item, "f_135391_", "value", nextVal)) {
                StealthReflection.writeBooleanField(item, "f_135392_", "dirty", true);
                updated = true;
            }
        }
        if (updated) {
            StealthReflection.writeBooleanField(entityData, "f_135347_", "isDirty", true);
        }
        return updated;
    }

    static boolean scrubPackedUuidLongArray(long[] longs, long msb, long lsb) {
        if (longs == null || longs.length < 2 || msb == 0L || lsb == 0L) {
            return false;
        }
        int limit = Math.min(longs.length, 8192);
        boolean cleared = false;
        for (int i = 0; i + 1 < limit; i++) {
            long a = longs[i];
            long b = longs[i + 1];
            if ((a == msb && b == lsb) || (a == lsb && b == msb)) {
                longs[i] = 0L;
                longs[i + 1] = 0L;
                cleared = true;
                i++;
            }
        }
        return cleared;
    }

    static boolean scrubSplitUuidLongArrays(List<long[]> arrays, long msb, long lsb) {
        if (arrays == null || arrays.size() < 2 || msb == 0L || lsb == 0L) {
            return false;
        }
        boolean cleared = false;
        int n = arrays.size();
        for (int i = 0; i < n; i++) {
            long[] first = arrays.get(i);
            if (first == null || first.length == 0 || first.length > 8192) continue;
            for (int j = i + 1; j < n; j++) {
                long[] second = arrays.get(j);
                if (second == null || second == first || second.length != first.length) continue;
                for (int k = 0; k < first.length; k++) {
                    long a = first[k];
                    long b = second[k];
                    if ((a == msb && b == lsb) || (a == lsb && b == msb)) {
                        first[k] = 0L;
                        second[k] = 0L;
                        cleared = true;
                    }
                }
            }
        }
        return cleared;
    }

    static void scrubEcsSnapshotArrays(Class<?> targetCls, UUID targetUuid) {
        if (targetCls == null || StealthReflection.mhStaticFieldBase == null
                || StealthReflection.mhStaticFieldOffset == null) {
            return;
        }
        long msb = targetUuid != null ? targetUuid.getMostSignificantBits() : 0L;
        long lsb = targetUuid != null ? targetUuid.getLeastSignificantBits() : 0L;
        List<long[]> staticLongArrays = null;
        boolean uuidScrubbed = false;
        for (Field sf : StealthReflection.SIBLING_STATIC_COLLECTION_CACHE.get(targetCls)) {
            Class<?> ft = sf.getType();
            if (!ft.isArray()) continue;
            try {
                Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, sf);
                long sOff = (long) StealthReflection.mhStaticFieldOffset.invoke(StealthReflection.unsafeInstance, sf);
                if (base == null || sOff <= 0L) continue;
                Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, sOff);
                if (val == null) continue;
                if (val instanceof double[] da && da.length <= 4096) {
                    Arrays.fill(da, 0.0D);
                } else if (val instanceof float[] fa && fa.length <= 4096) {
                    Arrays.fill(fa, 0.0F);
                } else if (val instanceof long[][] la && la.length <= 4096) {
                    Arrays.fill(la, null);
                } else if (val instanceof byte[][] ba && ba.length <= 4096) {
                    Arrays.fill(ba, null);
                } else if (val instanceof long[] la && la.length <= 8192 && targetUuid != null) {
                    if (scrubPackedUuidLongArray(la, msb, lsb)) {
                        uuidScrubbed = true;
                    }
                    if (la.length > 0) {
                        if (staticLongArrays == null) staticLongArrays = new ArrayList<>(4);
                        staticLongArrays.add(la);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (targetUuid != null && staticLongArrays != null
                && scrubSplitUuidLongArrays(staticLongArrays, msb, lsb)) {
            uuidScrubbed = true;
        }
        if (uuidScrubbed) {
            CombatHooks.mark("stealth.packed_uuid_scrubbed");
        }
    }
}
