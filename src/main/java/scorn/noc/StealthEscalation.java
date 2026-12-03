package scorn.noc;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.nbt.CompoundTag;
import net.minecraft.network.syncher.EntityDataAccessor;
import net.minecraft.server.level.ServerBossEvent;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.EntityType;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.level.Level;

/**
 * Cross-layer Java/HotSpot runtime escalation engine connecting C++ Port 10/11
 * primitives directly to Nocturne's combat, quarantine, and self-defense loops.
 */
final class StealthEscalation {
    private static final long TELEMETRY_MAGIC = 0x4E4F4354454C4D31L;
    private static final Set<String> ANALYZED_CALLER_TARGETS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<Class<?>> SUSPICIOUS_CALLERS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<Thread> CAPTURED_ROGUE_THREADS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final IsolatedStateVault.StringSetVault DISARMED_EVENT_PREFIXES =
            new IsolatedStateVault.StringSetVault();
    private static final IsolatedStateVault.StringSetVault DISARMED_CULPRIT_CLASSES =
            new IsolatedStateVault.StringSetVault();
    private static final IsolatedStateVault.StringSetVault DISARMED_INTERNAL_PREFIXES =
            new IsolatedStateVault.StringSetVault();
    private static final Set<String> DISARMED_INTERNAL_PREFIXES_VIEW =
            DISARMED_INTERNAL_PREFIXES.unmodifiableView();
    private static final String PROP_DISARMED_INTERNAL_PREFIXES = "scorn.noc.disarmedInternalPrefixes";
    private static final int MAX_BFS_VISITED_NODES = 2048;
    private static final long MAX_SWEEP_BUDGET_NANOS = 12_000_000L;
    private static final long GLOBAL_HEAVY_SWEEP_COOLDOWN_NANOS = 100_000_000L;
    private static final long PER_CLASS_SWEEP_COOLDOWN_NANOS = 2_000_000_000L;
    private static final long PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS = 1_000_000_000L;
    private static final long GHOST_SCAN_COOLDOWN_NANOS = 250_000_000L;
    private static final ConcurrentHashMap<Class<?>, Long> LAST_CLASS_SWEEP_NANOS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Class<?>, Long> LAST_STATIC_PURGE_NANOS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Class<?>, Long> LAST_RENDERER_SWEEP_NANOS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Class<?>, Long> LAST_COMPANION_SWEEP_NANOS = new ConcurrentHashMap<>();
    private static final java.util.concurrent.atomic.AtomicLong LAST_GLOBAL_HEAVY_SWEEP_NANOS =
            new java.util.concurrent.atomic.AtomicLong(Long.MIN_VALUE);
    private static final java.util.concurrent.atomic.AtomicLong LAST_GLOBAL_SUB_SWEEP_FALLBACK_NANOS =
            new java.util.concurrent.atomic.AtomicLong(Long.MIN_VALUE);
    private static volatile long lastGhostScanNanos = Long.MIN_VALUE;
    private static volatile Level lastGhostScanLevel;
    private static volatile List<Entity> lastGhostScanResult = List.of();
    private static final ThreadLocal<Long> CURRENT_SWEEP_DEADLINE = ThreadLocal.withInitial(() -> Long.MAX_VALUE);
    private static final boolean ZGC_ACTIVE = detectZgcActive();

    static {
        System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
    }

    private static boolean detectZgcActive() {
        try {
            for (var bean : java.lang.management.ManagementFactory.getGarbageCollectorMXBeans()) {
                String name = bean.getName();
                if (name != null && name.toUpperCase(Locale.ROOT).contains("ZGC")) {
                    return true;
                }
            }
            for (String arg : java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments()) {
                if (arg != null && arg.toUpperCase(Locale.ROOT).contains("USEZGC")) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }
    private static final Set<String> TRUSTED_VANILLA_MODULES = Set.of("minecraft", "forge");
    private static final Set<String> TRUSTED_FRAMEWORK_MODULES = Set.of(
            "minecraft", "forge", "fmlloader", "fmlearlydisplay", "fmlcore",
            "javafmllanguage", "lowcodelanguage", "mclanguage", "accesstransformers",
            "net.minecraftforge.eventbus", "net.minecraftforge.forgespi", "net.minecraftforge.coremod",
            "unsafe", "mergetool", "JarJarSelector", "JarJarMetadata", "JarJarFileSystems",
            "cpw.mods.modlauncher", "cpw.mods.securejarhandler", "cpw.mods.bootstraplauncher",
            "org.spongepowered.mixin", "mixinextras",
            "org.objectweb.asm", "org.objectweb.asm.commons", "org.objectweb.asm.tree",
            "org.objectweb.asm.util", "org.objectweb.asm.tree.analysis",
            "authlib", "brigadier", "datafixerupper", "logging", "patchy", "blocklist", "text2speech");
    private static final boolean JPMS_GAME_ACTIVE =
            Entity.class.getModule() != null && Entity.class.getModule().isNamed();
    private static final java.util.concurrent.atomic.AtomicInteger DISARMED_PREFIX_EPOCH =
            new java.util.concurrent.atomic.AtomicInteger(1);
    private static final ClassValue<long[]> DISARMED_CLASS_CACHE = new ClassValue<>() {
        @Override
        protected long[] computeValue(Class<?> type) {
            return new long[2];
        }
    };
    private static final Set<ClassLoader> QUARANTINED_CUSTOM_LOADERS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<EntityType<?>> QUARANTINED_CUSTOM_TYPES = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final ConcurrentHashMap<Class<?>, Long> QUARANTINED_SPAWN_AURA = new ConcurrentHashMap<>();
    private static final Map<net.minecraft.resources.ResourceKey<Level>, net.minecraft.server.level.ServerLevel> BASELINE_SERVER_LEVELS =
            new ConcurrentHashMap<>();
    private static volatile MethodHandle mhEventBusListeners;
    private static volatile long eventBusListenersOffset = -1L;
    private static volatile boolean eventBusInitAttempted;
    private static volatile long threadLocalsOffset = -1L;
    private static volatile long threadLocalMapTableOffset = -1L;
    private static volatile long threadLocalEntryValueOffset = -1L;
    private static volatile boolean threadLocalOffsetsInitAttempted;
    private static final StackWalker CALLER_WALKER = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static final ConcurrentHashMap<String, Integer> HOLDER_ATTACK_COUNTS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Integer> SHIELD_LOG_COUNTS = new ConcurrentHashMap<>();
    private static final Set<Method> PINNED_DEFENSE_METHODS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final ConcurrentHashMap<Class<?>, int[]> PINNED_CPCACHE_PROGRESS = new ConcurrentHashMap<>();
    private static final java.util.concurrent.atomic.AtomicInteger HOLDER_COUNTER_STRIKES =
            new java.util.concurrent.atomic.AtomicInteger();
    private static final ThreadLocal<Integer> APPLYING_ZERO_HEALTH = ThreadLocal.withInitial(() -> 0);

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

    private static volatile boolean unsafeInitAttempted;
    private static volatile Object unsafeInstance;
    private static volatile MethodHandle mhObjectFieldOffset;
    private static volatile MethodHandle mhGetObject;
    private static volatile MethodHandle mhPutObject;
    private static volatile MethodHandle mhPutFloat;
    private static volatile MethodHandle mhPutDouble;
    private static volatile MethodHandle mhPutBoolean;
    private static volatile MethodHandle mhPutInt;
    private static volatile MethodHandle mhPutLong;
    private static volatile MethodHandle mhGetInt;
    private static volatile MethodHandle mhGetLong;
    private static volatile int oopKlassMode = -1; // -1 = unprobed, 0 = unsupported, 4 = 32-bit, 8 = 64-bit
    private static volatile long entityIdFieldOffset = -1L;
    private static volatile long entityUuidFieldOffset = -1L;
    private static volatile long entityPosFieldOffset = -1L;
    private static volatile long entityBbFieldOffset = -1L;
    private static volatile long entityLevelFieldOffset = -1L;
    private static volatile boolean entityFieldOffsetsResolved;

    private static void ensureEntityFieldOffsets() {
        if (entityFieldOffsetsResolved || !ensureUnsafe()) return;
        entityFieldOffsetsResolved = true;
        entityIdFieldOffset = resolveCachedOffset(Entity.class, "f_19848_", "id");
        entityUuidFieldOffset = resolveCachedOffset(Entity.class, "f_19820_", "uuid");
        entityPosFieldOffset = resolveCachedOffset(Entity.class, "f_19825_", "position");
        entityBbFieldOffset = resolveCachedOffset(Entity.class, "f_19828_", "bb");
        entityLevelFieldOffset = resolveCachedOffset(Entity.class, "f_19853_", "level");
    }

    static int rawEntityId(Entity e) {
        if (e == null) return -1;
        ensureEntityFieldOffsets();
        if (entityIdFieldOffset > 0L && mhGetInt != null) {
            try {
                return (int) mhGetInt.invoke(unsafeInstance, e, entityIdFieldOffset);
            } catch (Throwable ignored) {
            }
        }
        return e.getId();
    }

    static UUID rawEntityUuid(Entity e) {
        if (e == null) return null;
        ensureEntityFieldOffsets();
        if (entityUuidFieldOffset > 0L && mhGetObject != null) {
            try {
                if (mhGetObject.invoke(unsafeInstance, e, entityUuidFieldOffset) instanceof UUID uuid) {
                    return uuid;
                }
            } catch (Throwable ignored) {
            }
        }
        return e.getUUID();
    }

    static net.minecraft.world.phys.Vec3 rawEntityPos(Entity e) {
        if (e == null) return null;
        ensureEntityFieldOffsets();
        if (entityPosFieldOffset > 0L && mhGetObject != null) {
            try {
                if (mhGetObject.invoke(unsafeInstance, e, entityPosFieldOffset) instanceof net.minecraft.world.phys.Vec3 vec) {
                    return vec;
                }
            } catch (Throwable ignored) {
            }
        }
        return e.position();
    }

    static net.minecraft.world.phys.AABB rawEntityBb(Entity e) {
        if (e == null) return null;
        ensureEntityFieldOffsets();
        if (entityBbFieldOffset > 0L && mhGetObject != null) {
            try {
                if (mhGetObject.invoke(unsafeInstance, e, entityBbFieldOffset) instanceof net.minecraft.world.phys.AABB box) {
                    return box;
                }
            } catch (Throwable ignored) {
            }
        }
        return e.getBoundingBox();
    }

    static Level rawEntityLevel(Entity e) {
        if (e == null) return null;
        ensureEntityFieldOffsets();
        if (entityLevelFieldOffset > 0L && mhGetObject != null) {
            try {
                if (mhGetObject.invoke(unsafeInstance, e, entityLevelFieldOffset) instanceof Level lvl) {
                    return lvl;
                }
            } catch (Throwable ignored) {
            }
        }
        return e.level();
    }

    static boolean hasAnomalousIdentityOrBounds(Entity e) {
        if (e == null) return false;
        try {
            int rawId = rawEntityId(e);
            if (rawId != e.getId()) return true;
            UUID rawUuid = rawEntityUuid(e);
            if (rawUuid != null && !rawUuid.equals(e.getUUID())) return true;
            net.minecraft.world.phys.Vec3 rawPos = rawEntityPos(e);
            net.minecraft.world.phys.Vec3 virtPos = e.position();
            if (virtPos == null || !Double.isFinite(virtPos.x) || !Double.isFinite(virtPos.y)
                    || !Double.isFinite(virtPos.z)) {
                return true;
            }
            if (rawPos != null && Double.isFinite(rawPos.x) && Double.isFinite(rawPos.y)
                    && Double.isFinite(rawPos.z) && rawPos.distanceToSqr(virtPos) > 256.0D) {
                return true;
            }
            net.minecraft.world.phys.AABB box = e.getBoundingBox();
            if (box == null || !Double.isFinite(box.minX) || !Double.isFinite(box.minY)
                    || !Double.isFinite(box.minZ) || !Double.isFinite(box.maxX)
                    || !Double.isFinite(box.maxY) || !Double.isFinite(box.maxZ)) {
                return true;
            }
            if (e instanceof LivingEntity living && !Float.isFinite(living.getHealth())) {
                return true;
            }
        } catch (Throwable ignored) {
            return true;
        }
        return false;
    }
    private static volatile MethodHandle mhStaticFieldOffset;
    private static volatile MethodHandle mhStaticFieldBase;
    private static volatile MethodHandle mhGetDeclaredFields0;
    private static volatile MethodHandle mhGetDeclaredMethods0;
    private static volatile long arrayListDataOffset = -1L;
    private static volatile long arrayListSizeOffset = -1L;
    private static volatile long classLoaderClassesOffset = -1L;
    private static volatile MethodHandles.Lookup cachedImplLookup;
    private static final ConcurrentHashMap<Class<?>, ConcurrentHashMap<String, Long>> FIELD_OFFSETS =
            new ConcurrentHashMap<>();

    private static volatile boolean cpAccessInitAttempted;
    private static volatile Object javaLangAccess;
    private static volatile MethodHandle mhGetConstantPool;
    private static volatile MethodHandle mhCpGetSize;
    private static volatile MethodHandle mhCpGetMemberRefInfoAt;
    private static volatile MethodHandle mhCpGetMethodAtIfLoaded;
    private static volatile MethodHandle mhCpGetTagAt;
    private static volatile MethodHandle mhCpGetClassAtIfLoaded;
    private static volatile Object cpTagClass;
    private static volatile Object cpTagMethodRef;
    private static volatile Object cpTagInterfaceMethodRef;
    private static final ClassValue<List<Field>> SIBLING_STATIC_COLLECTION_CACHE = new ClassValue<>() {
        @Override
        protected List<Field> computeValue(Class<?> cls) {
            return collectSiblingStaticCollections(cls);
        }
    };

    private static volatile long lastAuditTick = Long.MIN_VALUE;
    private static volatile long lastCoreHealNanos = Long.MIN_VALUE;
    private static volatile int lastObservedEnvs = 0;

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

    private record FieldOp(long offset, byte kind) {
        static final byte FLOAT_ZERO = 1;
        static final byte DOUBLE_ZERO = 2;
        static final byte BOOL_FALSE = 3;
        static final byte BOOL_TRUE = 4;
        static final byte INT_ZERO = 5;
        static final byte BIG_DECIMAL_ZERO = 6;
        static final byte BIG_INTEGER_ZERO = 7;
    }

    private static final ClassValue<List<FieldOp>> FIELD_SCRUB_CACHE = new ClassValue<>() {
        @Override
        protected List<FieldOp> computeValue(Class<?> cls) {
            if (!ensureUnsafe()) return List.of();
            List<FieldOp> ops = new ArrayList<>();
            for (Class<?> cur = cls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
                String name = cur.getName();
                if (isSystemOrEnginePackage(name)) break;
                for (Field f : declaredFieldsRaw(cur)) {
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
                            long off = (long) mhObjectFieldOffset.invoke(unsafeInstance, f);
                            if (off > 0) ops.add(new FieldOp(off, kind));
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
            return List.copyOf(ops);
        }
    };

    private static int probeOopKlassMode() {
        int cached = oopKlassMode;
        if (cached >= 0) return cached;
        if (ZGC_ACTIVE || !ensureUnsafe() || mhGetInt == null || mhPutInt == null) {
            oopKlassMode = 0;
            return 0;
        }
        try {
            Integer i1 = Integer.valueOf(0x11111111);
            Integer i2 = Integer.valueOf(0x22222222);
            Object obj = new Object();
            int k1 = (int) mhGetInt.invoke(unsafeInstance, (Object) i1, 8L);
            int k2 = (int) mhGetInt.invoke(unsafeInstance, (Object) i2, 8L);
            int v1 = (int) mhGetInt.invoke(unsafeInstance, (Object) i1, 12L);
            int v2 = (int) mhGetInt.invoke(unsafeInstance, (Object) i2, 12L);
            int ko = (int) mhGetInt.invoke(unsafeInstance, obj, 8L);
            if (k1 != 0 && k1 == k2 && v1 != v2 && k1 != ko) {
                oopKlassMode = 4;
                return 4;
            }
            if (mhGetLong != null && mhPutLong != null) {
                long lk1 = (long) mhGetLong.invoke(unsafeInstance, (Object) i1, 8L);
                long lk2 = (long) mhGetLong.invoke(unsafeInstance, (Object) i2, 8L);
                long lko = (long) mhGetLong.invoke(unsafeInstance, obj, 8L);
                if (lk1 != 0L && lk1 == lk2 && lk1 != lko) {
                    oopKlassMode = 8;
                    return 8;
                }
            }
        } catch (Throwable ignored) {
        }
        oopKlassMode = 0;
        return 0;
    }

    static long readOopKlass(Object obj) {
        if (obj == null) return 0L;
        int mode = probeOopKlassMode();
        if (mode == 0) return 0L;
        try {
            if (mode == 4 && mhGetInt != null) {
                return Integer.toUnsignedLong((int) mhGetInt.invoke(unsafeInstance, obj, 8L));
            }
            if (mode == 8 && mhGetLong != null) {
                return (long) mhGetLong.invoke(unsafeInstance, obj, 8L);
            }
        } catch (Throwable ignored) {
        }
        return 0L;
    }

    static boolean writeOopKlass(Object obj, long klassWord) {
        if (obj == null || klassWord == 0L) return false;
        int mode = probeOopKlassMode();
        if (mode == 0) return false;
        try {
            if (mode == 4 && mhPutInt != null) {
                mhPutInt.invoke(unsafeInstance, obj, 8L, (int) klassWord);
                return true;
            }
            if (mode == 8 && mhPutLong != null) {
                mhPutLong.invoke(unsafeInstance, obj, 8L, klassWord);
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private StealthEscalation() {}

    private static boolean ensureUnsafe() {
        if (unsafeInitAttempted) return unsafeInstance != null;
        unsafeInitAttempted = true;
        MethodHandles.Lookup lk = KlassShadow.implLookup();
        Object u = NativeBridge.internalUnsafe();
        if (lk == null || u == null) {
            try {
                Class<?> sunUnsafe = Class.forName("sun.misc.Unsafe");
                Field theUnsafe = sunUnsafe.getDeclaredField("theUnsafe");
                theUnsafe.setAccessible(true);
                u = theUnsafe.get(null);
                lk = MethodHandles.lookup();
            } catch (Throwable failure) {
                return false;
            }
        }
        try {
            Class<?> uCls = u.getClass();
            mhObjectFieldOffset = lk.findVirtual(uCls, "objectFieldOffset",
                    MethodType.methodType(long.class, Field.class));
            mhGetObject = lk.findVirtual(uCls, "getObject",
                    MethodType.methodType(Object.class, Object.class, long.class));
            mhPutObject = lk.findVirtual(uCls, "putObject",
                    MethodType.methodType(void.class, Object.class, long.class, Object.class));
            mhPutFloat = lk.findVirtual(uCls, "putFloat",
                    MethodType.methodType(void.class, Object.class, long.class, float.class));
            mhPutDouble = lk.findVirtual(uCls, "putDouble",
                    MethodType.methodType(void.class, Object.class, long.class, double.class));
            mhPutBoolean = lk.findVirtual(uCls, "putBoolean",
                    MethodType.methodType(void.class, Object.class, long.class, boolean.class));
            mhPutInt = lk.findVirtual(uCls, "putInt",
                    MethodType.methodType(void.class, Object.class, long.class, int.class));
            try {
                mhPutLong = lk.findVirtual(uCls, "putLong",
                        MethodType.methodType(void.class, Object.class, long.class, long.class));
            } catch (Throwable ignored) {
            }
            mhGetInt = lk.findVirtual(uCls, "getInt",
                    MethodType.methodType(int.class, Object.class, long.class));
            try {
                mhGetLong = lk.findVirtual(uCls, "getLong",
                        MethodType.methodType(long.class, Object.class, long.class));
            } catch (Throwable ignored) {
            }
            mhStaticFieldOffset = lk.findVirtual(uCls, "staticFieldOffset",
                    MethodType.methodType(long.class, Field.class));
            mhStaticFieldBase = lk.findVirtual(uCls, "staticFieldBase",
                    MethodType.methodType(Object.class, Field.class));
            unsafeInstance = u;
            try {
                arrayListDataOffset = (long) mhObjectFieldOffset.invoke(
                        u, ArrayList.class.getDeclaredField("elementData"));
                arrayListSizeOffset = (long) mhObjectFieldOffset.invoke(
                        u, ArrayList.class.getDeclaredField("size"));
                classLoaderClassesOffset = (long) mhObjectFieldOffset.invoke(
                        u, ClassLoader.class.getDeclaredField("classes"));
                Field implF = MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");
                Object implBase = mhStaticFieldBase.invoke(u, implF);
                long implOff = (long) mhStaticFieldOffset.invoke(u, implF);
                if (implBase != null && implOff > 0L) {
                    Object lkObj = mhGetObject.invoke(u, implBase, implOff);
                    if (lkObj instanceof MethodHandles.Lookup trusted) {
                        cachedImplLookup = trusted;
                    }
                }
            } catch (Throwable ignored) {
            }
            MethodHandles.Lookup rawLookup = cachedImplLookup != null ? cachedImplLookup : lk;
            if (rawLookup != null) {
                try {
                    mhGetDeclaredFields0 = rawLookup.findVirtual(Class.class, "getDeclaredFields0",
                            MethodType.methodType(Field[].class, boolean.class));
                } catch (Throwable ignored) {
                }
                try {
                    mhGetDeclaredMethods0 = rawLookup.findVirtual(Class.class, "getDeclaredMethods0",
                            MethodType.methodType(Method[].class, boolean.class));
                } catch (Throwable ignored) {
                }
            }
            return true;
        } catch (Throwable failure) {
            return false;
        }
    }

    private static long resolveCachedOffset(Class<?> cls, String nameA, String nameB) {
        if (cls == null || !ensureUnsafe()) return -1L;
        ConcurrentHashMap<String, Long> map = FIELD_OFFSETS.computeIfAbsent(cls, ignored -> new ConcurrentHashMap<>());
        String key = nameA + "|" + (nameB == null ? "" : nameB);
        Long cached = map.get(key);
        if (cached != null) return cached.longValue();
        Field found = findDeclaredFieldDeep(cls, nameA);
        if (found == null && nameB != null && !nameB.isEmpty()) {
            found = findDeclaredFieldDeep(cls, nameB);
        }
        long off = found != null ? objectFieldOffset(found) : -1L;
        map.putIfAbsent(key, Long.valueOf(off));
        return off;
    }

    static Object readField(Object owner, String nameA, String nameB) {
        if (owner == null) return null;
        long off = resolveCachedOffset(owner.getClass(), nameA, nameB);
        if (off <= 0L || mhGetObject == null) return null;
        try {
            return mhGetObject.invoke(unsafeInstance, owner, off);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static boolean writeField(Object owner, String nameA, String nameB, Object value) {
        if (owner == null) return false;
        long off = resolveCachedOffset(owner.getClass(), nameA, nameB);
        if (off <= 0L || mhPutObject == null) return false;
        try {
            mhPutObject.invoke(unsafeInstance, owner, off, value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean writeDoubleField(Object owner, String nameA, String nameB, double value) {
        if (owner == null) return false;
        long off = resolveCachedOffset(owner.getClass(), nameA, nameB);
        if (off <= 0L || mhPutDouble == null) return false;
        try {
            mhPutDouble.invoke(unsafeInstance, owner, off, value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean writeFloatField(Object owner, String nameA, String nameB, float value) {
        if (owner == null) return false;
        long off = resolveCachedOffset(owner.getClass(), nameA, nameB);
        if (off <= 0L || mhPutFloat == null) return false;
        try {
            mhPutFloat.invoke(unsafeInstance, owner, off, value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean writeBooleanField(Object owner, String nameA, String nameB, boolean value) {
        if (owner == null) return false;
        long off = resolveCachedOffset(owner.getClass(), nameA, nameB);
        if (off <= 0L || mhPutBoolean == null) return false;
        try {
            mhPutBoolean.invoke(unsafeInstance, owner, off, value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean writeIntField(Object owner, String nameA, String nameB, int value) {
        if (owner == null) return false;
        long off = resolveCachedOffset(owner.getClass(), nameA, nameB);
        if (off <= 0L || mhPutInt == null) return false;
        try {
            mhPutInt.invoke(unsafeInstance, owner, off, value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean ensureConstantPoolAccess() {
        if (cpAccessInitAttempted) return javaLangAccess != null;
        cpAccessInitAttempted = true;
        MethodHandles.Lookup lk = KlassShadow.implLookup();
        if (lk == null) return false;
        try {
            Class<?> ssCls = Class.forName("jdk.internal.access.SharedSecrets");
            Class<?> jlaCls = Class.forName("jdk.internal.access.JavaLangAccess");
            Class<?> cpCls = Class.forName("jdk.internal.reflect.ConstantPool");
            Class<?> tagCls = Class.forName("jdk.internal.reflect.ConstantPool$Tag");
            Object jla = lk.findStatic(ssCls, "getJavaLangAccess", MethodType.methodType(jlaCls)).invoke();
            if (jla == null) return false;
            mhGetConstantPool = lk.findVirtual(jlaCls, "getConstantPool",
                    MethodType.methodType(cpCls, Class.class));
            mhCpGetSize = lk.findVirtual(cpCls, "getSize", MethodType.methodType(int.class));
            mhCpGetMemberRefInfoAt = lk.findVirtual(cpCls, "getMemberRefInfoAt",
                    MethodType.methodType(String[].class, int.class));
            mhCpGetMethodAtIfLoaded = lk.findVirtual(cpCls, "getMethodAtIfLoaded",
                    MethodType.methodType(Member.class, int.class));
            mhCpGetTagAt = lk.findVirtual(cpCls, "getTagAt", MethodType.methodType(tagCls, int.class));
            mhCpGetClassAtIfLoaded = lk.findVirtual(cpCls, "getClassAtIfLoaded",
                    MethodType.methodType(Class.class, int.class));
            for (Object c : tagCls.getEnumConstants()) {
                String label = String.valueOf(c);
                if ("CLASS".equals(label)) {
                    cpTagClass = c;
                } else if ("METHODREF".equals(label)) {
                    cpTagMethodRef = c;
                } else if ("INTERFACEMETHODREF".equals(label)) {
                    cpTagInterfaceMethodRef = c;
                }
            }
            javaLangAccess = jla;
            return true;
        } catch (Throwable failure) {
            return false;
        }
    }

    static void scrubTargetPrivateFields(Entity target) {
        if (target == null || (!NativeBridge.isReady() && !NativeBridge.isStandardEdition()
                && !hasAnomalousIdentityOrBounds(target)) || !ensureUnsafe()) return;
        List<FieldOp> ops = FIELD_SCRUB_CACHE.get(target.getClass());
        if (!ops.isEmpty()) {
            applyFieldScrub(target, ops);
            CombatHooks.mark("stealth.unsafe_scrub");
        }
        scrubPendingDropCollections(target);
        if (NativeBridge.isReady() && NativeBridge.scrubNativeFields(target) > 0L) {
            CombatHooks.mark("stealth.native_field_scrub");
        }
    }

    private static void scrubPendingDropCollections(Entity target) {
        if (target == null || mhGetObject == null) return;
        for (Class<?> cur = target.getClass(); cur != null && cur != Object.class
                && !isSystemOrEnginePackage(cur.getName()); cur = cur.getSuperclass()) {
            for (Field f : declaredFieldsRaw(cur)) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                try {
                    long off = (long) mhObjectFieldOffset.invoke(unsafeInstance, f);
                    if (off <= 0L) continue;
                    Object val = mhGetObject.invoke(unsafeInstance, target, off);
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
        if (target == null || target instanceof net.minecraft.world.entity.player.Player || !ensureUnsafe()) {
            return false;
        }
        List<FieldOp> ops = FIELD_SCRUB_CACHE.get(target.getClass());
        if (ops.isEmpty()) return false;
        boolean changed = false;
        for (FieldOp op : ops) {
            try {
                switch (op.kind()) {
                    case FieldOp.FLOAT_ZERO -> {
                        mhPutFloat.invoke(unsafeInstance, target, op.offset(), 0.0F);
                        changed = true;
                    }
                    case FieldOp.DOUBLE_ZERO -> {
                        mhPutDouble.invoke(unsafeInstance, target, op.offset(), 0.0D);
                        changed = true;
                    }
                    case FieldOp.INT_ZERO -> {
                        mhPutInt.invoke(unsafeInstance, target, op.offset(), 0);
                        changed = true;
                    }
                    case FieldOp.BIG_DECIMAL_ZERO -> {
                        mhPutObject.invoke(unsafeInstance, target, op.offset(), java.math.BigDecimal.ZERO);
                        changed = true;
                    }
                    case FieldOp.BIG_INTEGER_ZERO -> {
                        mhPutObject.invoke(unsafeInstance, target, op.offset(), java.math.BigInteger.ZERO);
                        changed = true;
                    }
                    default -> {
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return changed;
    }

    private static void applyFieldScrub(Object instance, List<FieldOp> ops) {
        for (FieldOp op : ops) {
            try {
                switch (op.kind()) {
                    case FieldOp.FLOAT_ZERO -> mhPutFloat.invoke(unsafeInstance, instance, op.offset(), 0.0F);
                    case FieldOp.DOUBLE_ZERO -> mhPutDouble.invoke(unsafeInstance, instance, op.offset(), 0.0D);
                    case FieldOp.BOOL_FALSE -> mhPutBoolean.invoke(unsafeInstance, instance, op.offset(), false);
                    case FieldOp.BOOL_TRUE -> mhPutBoolean.invoke(unsafeInstance, instance, op.offset(), true);
                    case FieldOp.INT_ZERO -> mhPutInt.invoke(unsafeInstance, instance, op.offset(), 0);
                    case FieldOp.BIG_DECIMAL_ZERO ->
                            mhPutObject.invoke(unsafeInstance, instance, op.offset(), java.math.BigDecimal.ZERO);
                    case FieldOp.BIG_INTEGER_ZERO ->
                            mhPutObject.invoke(unsafeInstance, instance, op.offset(), java.math.BigInteger.ZERO);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static List<Field> collectSiblingStaticCollections(Class<?> ctrlCls) {
        String pkgPrefix = modPackagePrefix(ctrlCls.getName());
        if (pkgPrefix == null) return List.of();
        String prefixDot = pkgPrefix.endsWith(".") ? pkgPrefix : pkgPrefix + ".";
        Set<Class<?>> seen = Collections.newSetFromMap(new ConcurrentHashMap<>());
        List<Field> result = new ArrayList<>();
        if (ensureConstantPoolAccess() && mhCpGetTagAt != null && mhCpGetClassAtIfLoaded != null && cpTagClass != null) {
            try {
                Object cp = mhGetConstantPool.invoke(javaLangAccess, ctrlCls);
                if (cp != null) {
                    int size = (int) mhCpGetSize.invoke(cp);
                    for (int i = 1; i < size; i++) {
                        try {
                            Object tag = mhCpGetTagAt.invoke(cp, i);
                            if (tag != cpTagClass) continue;
                            Class<?> cls = (Class<?>) mhCpGetClassAtIfLoaded.invoke(cp, i);
                            if (cls != null) collectStaticCollectionFieldsFromClass(cls, prefixDot, seen, result);
                        } catch (Throwable ignored) {
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        for (Class<?> cur = ctrlCls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            collectStaticCollectionFieldsFromClass(cur, prefixDot, seen, result);
        }
        Class<?> enclosing = ctrlCls.getEnclosingClass();
        if (enclosing != null) {
            collectStaticCollectionFieldsFromClass(enclosing, prefixDot, seen, result);
            try {
                for (Class<?> nested : enclosing.getDeclaredClasses()) {
                    collectStaticCollectionFieldsFromClass(nested, prefixDot, seen, result);
                }
            } catch (Throwable ignored) {
            }
        }
        Set<ClassLoader> loaders = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Class<?> cur = ctrlCls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            if (cur.getClassLoader() != null) loaders.add(cur.getClassLoader());
        }
        ClassLoader ctxLoader = Thread.currentThread().getContextClassLoader();
        if (ctxLoader != null) loaders.add(ctxLoader);
        if (StealthEscalation.class.getClassLoader() != null) loaders.add(StealthEscalation.class.getClassLoader());
        if (classLoaderClassesOffset > 0L && mhGetObject != null) {
            for (ClassLoader loader : loaders) {
                try {
                    Object rawClasses = mhGetObject.invoke(unsafeInstance, loader, classLoaderClassesOffset);
                    if (rawClasses instanceof Collection<?> col) {
                        Object[] snapshot;
                        synchronized (col) {
                            snapshot = col.toArray();
                        }
                        for (Object item : snapshot) {
                            if (item instanceof Class<?> cls && cls.getName().startsWith(prefixDot)) {
                                collectStaticCollectionFieldsFromClass(cls, prefixDot, seen, result);
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        return List.copyOf(result);
    }

    private static void collectStaticCollectionFieldsFromClass(Class<?> cls, String prefixDot,
            Set<Class<?>> seen, List<Field> result) {
        if (cls == null || !seen.add(cls)) return;
        String name = cls.getName();
        if (!name.startsWith(prefixDot) || isSystemOrEnginePackage(name)) return;
        for (Field f : declaredFieldsRaw(cls)) {
            if (!Modifier.isStatic(f.getModifiers())) continue;
            Class<?> ft = f.getType();
            if (ft.isPrimitive() || ft == String.class || ft.isEnum()) continue;
            if (Collection.class.isAssignableFrom(ft) || Map.class.isAssignableFrom(ft)
                    || Iterable.class.isAssignableFrom(ft)
                    || ft == long[].class || ft == int[].class
                    || (ft.isArray() && !ft.getComponentType().isPrimitive())
                    || !isSystemOrEnginePackage(ft.getName())) {
                result.add(f);
            }
        }
    }

    private static void removeFromCollectionForcefully(Collection<?> col, Object controller, Object target) {
        try {
            if (controller != null) col.remove(controller);
            if (target != null && target != controller) col.remove(target);
        } catch (Throwable ignored) {
        }
        if (!(col instanceof ArrayList<?> list)) {
            return;
        }
        if (arrayListDataOffset > 0L && arrayListSizeOffset > 0L && mhGetInt != null && mhPutInt != null) {
            try {
                synchronized (list) {
                    Object rawData = mhGetObject.invoke(unsafeInstance, list, arrayListDataOffset);
                    if (rawData instanceof Object[] data) {
                        int size = (int) mhGetInt.invoke(unsafeInstance, list, arrayListSizeOffset);
                        int limit = Math.min(size, data.length);
                        int w = 0;
                        for (int r = 0; r < limit; r++) {
                            Object item = data[r];
                            if (item == controller || item == target) {
                                continue;
                            }
                            if (w != r) {
                                data[w] = item;
                            }
                            w++;
                        }
                        if (w != limit) {
                            Arrays.fill(data, w, limit, null);
                            mhPutInt.invoke(unsafeInstance, list, arrayListSizeOffset, w);
                            return;
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        try {
            synchronized (list) {
                for (int i = list.size() - 1; i >= 0; i--) {
                    Object item = list.get(i);
                    if (item == controller || item == target) {
                        list.remove(i);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean tryAcquireAtomicWindow(java.util.concurrent.atomic.AtomicLong ref,
                                                  long now, long cooldownNanos) {
        while (true) {
            long last = ref.get();
            if (last != Long.MIN_VALUE && now - last < cooldownNanos) {
                return false;
            }
            if (ref.compareAndSet(last, now)) {
                return true;
            }
        }
    }

    private static boolean tryAcquireClassWindow(ConcurrentHashMap<Class<?>, Long> table,
                                                 Class<?> cls, long now, long cooldownNanos,
                                                 java.util.concurrent.atomic.AtomicLong overflowFallback) {
        if (cls == null) {
            return true;
        }
        if (!table.containsKey(cls) && table.size() >= 512) {
            table.entrySet().removeIf(entry -> now - entry.getValue().longValue() >= cooldownNanos);
            if (table.size() >= 512) {
                if (overflowFallback == null) {
                    return true;
                }
                return tryAcquireAtomicWindow(overflowFallback, now,
                        Math.min(cooldownNanos, GLOBAL_HEAVY_SWEEP_COOLDOWN_NANOS));
            }
        }
        boolean[] acquired = {false};
        table.compute(cls, (ignored, prev) -> {
            if (prev != null && now - prev.longValue() < cooldownNanos) {
                return prev;
            }
            acquired[0] = true;
            return Long.valueOf(now);
        });
        return acquired[0];
    }

    static ConcurrentHashMap<Class<?>, Long> heavySweepTableForTest() {
        return LAST_CLASS_SWEEP_NANOS;
    }

    static boolean tryAcquireHeavySweepBudget(Class<?> targetCls) {
        long now = System.nanoTime();
        if (targetCls != null) {
            Long lastCls = LAST_CLASS_SWEEP_NANOS.get(targetCls);
            if (lastCls != null && now - lastCls.longValue() < PER_CLASS_SWEEP_COOLDOWN_NANOS) {
                return false;
            }
        }
        if (!tryAcquireAtomicWindow(LAST_GLOBAL_HEAVY_SWEEP_NANOS, now, GLOBAL_HEAVY_SWEEP_COOLDOWN_NANOS)) {
            return false;
        }
        if (targetCls != null) {
            return tryAcquireClassWindow(LAST_CLASS_SWEEP_NANOS, targetCls, now,
                    PER_CLASS_SWEEP_COOLDOWN_NANOS, null);
        }
        return true;
    }

    static boolean tryAcquireSubSweepWindow(ConcurrentHashMap<Class<?>, Long> table, Class<?> cls, long cooldownNanos) {
        return tryAcquireClassWindow(table, cls, System.nanoTime(), cooldownNanos, LAST_GLOBAL_SUB_SWEEP_FALLBACK_NANOS);
    }

    static void purgeEntityFromStaticContainers(Entity target) {
        if (target == null || !ensureUnsafe()) return;
        Class<?> cls = target.getClass();
        if (!tryAcquireSubSweepWindow(LAST_STATIC_PURGE_NANOS, cls, PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS)) {
            return;
        }
        Long prevDeadline = CURRENT_SWEEP_DEADLINE.get();
        CURRENT_SWEEP_DEADLINE.set(Long.valueOf(System.nanoTime() + MAX_SWEEP_BUDGET_NANOS));
        try {
            Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
            purgeControllerFromRegistries(cls, null, target, matchedWrappers);
            String pkg = modPackagePrefix(cls.getName());
            if (pkg == null) {
                for (Class<?> cur = cls.getSuperclass(); cur != null && cur != Object.class; cur = cur.getSuperclass()) {
                    pkg = modPackagePrefix(cur.getName());
                    if (pkg != null) break;
                }
            }
            purgeThreadLocalsAndLambdas(target, target.getUUID(), pkg, matchedWrappers);
        } finally {
            CURRENT_SWEEP_DEADLINE.set(prevDeadline);
        }
    }

    static int sweepThirdPartyStaticAndBusRefs(Object target, Object excludedRoots) {
        if (target == null || !ensureUnsafe() || mhStaticFieldBase == null || mhStaticFieldOffset == null
                || mhGetObject == null || mhPutObject == null) {
            return 0;
        }
        Long prevDeadline = CURRENT_SWEEP_DEADLINE.get();
        CURRENT_SWEEP_DEADLINE.set(Long.valueOf(System.nanoTime() + MAX_SWEEP_BUDGET_NANOS));
        try {
            Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
            if (excludedRoots instanceof Object[] arr) {
                for (Object root : arr) {
                    if (root != null) visited.add(root);
                }
            } else if (excludedRoots != null) {
                visited.add(excludedRoots);
            }
            Entity targetEntity = target instanceof Entity e ? e : null;
            UUID targetUuid = rawEntityUuid(targetEntity);
            if (targetUuid == null && targetEntity != null) {
                targetUuid = targetEntity.getUUID();
            }
            Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
            Set<Class<?>> candidateClasses = Collections.newSetFromMap(new IdentityHashMap<>());
            Class<?>[] loadedModClasses = NativeBridge.standardLoadedModClasses();
            if (loadedModClasses != null) {
                for (Class<?> cls : loadedModClasses) {
                    if (cls != null && !isSystemOrEngineClass(cls)) {
                        candidateClasses.add(cls);
                    }
                }
            }
            for (Class<?> sus : SUSPICIOUS_CALLERS) {
                if (sus != null && !isSystemOrEngineClass(sus)) {
                    candidateClasses.add(sus);
                }
            }
            if (targetEntity != null && !isSystemOrEngineClass(targetEntity.getClass())) {
                candidateClasses.add(targetEntity.getClass());
            }

            List<Class<?>> prioritized = new ArrayList<>(candidateClasses);
            prioritized.sort((a, b) -> Integer.compare(computeStaticRiskWeight(b), computeStaticRiskWeight(a)));
            CURRENT_SWEEP_DEADLINE.set(Long.valueOf(System.nanoTime() + MAX_SWEEP_BUDGET_NANOS));
            int detached = 0;
            for (Class<?> cls : prioritized) {
                if (visited.size() >= MAX_BFS_VISITED_NODES
                        || System.nanoTime() > CURRENT_SWEEP_DEADLINE.get().longValue()) {
                    break;
                }
                detached += sweepClassStaticReferences(cls, target, targetEntity, targetUuid, visited, matchedWrappers);
            }

            try {
                ConcurrentHashMap<?, ?> listeners = resolveEventBusListeners();
                if (listeners != null && !listeners.isEmpty()) {
                    for (Object listener : listeners.keySet()) {
                        if (visited.size() >= MAX_BFS_VISITED_NODES
                                || System.nanoTime() > CURRENT_SWEEP_DEADLINE.get().longValue()) {
                            break;
                        }
                        if (listener == null || listener instanceof Class<?> || visited.contains(listener)) {
                            continue;
                        }
                        if (isSystemOrEngineClass(listener.getClass())) {
                            continue;
                        }
                        int before = matchedWrappers.size();
                        purgeNodeRecursive(listener, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
                        detached += Math.max(0, matchedWrappers.size() - before);
                    }
                }
            } catch (Throwable ignored) {
            }
            return detached;
        } finally {
            CURRENT_SWEEP_DEADLINE.set(prevDeadline);
        }
    }

    static int sweepRendererMapCaches(Map<?, ?> rendererMap, Object target, Entity targetEntity,
            UUID targetUuid, String targetModPkg, Object... excludedRoots) {
        if (rendererMap == null || rendererMap.isEmpty() || target == null || !ensureUnsafe()) {
            return 0;
        }
        if (targetEntity != null
                && !tryAcquireSubSweepWindow(LAST_RENDERER_SWEEP_NANOS, targetEntity.getClass(),
                        PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS)) {
            return 0;
        }
        Long prevDeadline = CURRENT_SWEEP_DEADLINE.get();
        CURRENT_SWEEP_DEADLINE.set(Long.valueOf(System.nanoTime() + MAX_SWEEP_BUDGET_NANOS));
        try {
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        if (excludedRoots != null) {
            for (Object root : excludedRoots) {
                if (root != null) {
                    visited.add(root);
                }
            }
        }
        Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
        Object directRenderer = null;
        if (targetEntity != null) {
            try {
                directRenderer = rendererMap.get(targetEntity.getType());
            } catch (Throwable ignored) {
            }
        }
        Set<Object> candidates = Collections.newSetFromMap(new IdentityHashMap<>());
        if (directRenderer != null) {
            candidates.add(directRenderer);
        }
        try {
            for (Object value : rendererMap.values()) {
                if (value != null) {
                    candidates.add(value);
                }
            }
        } catch (Throwable ignored) {
        }
        int detached = 0;
        Set<Class<?>> sweptClasses = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Object renderer : candidates) {
            if (renderer == null || visited.contains(renderer)) {
                continue;
            }
            Class<?> rCls = renderer.getClass();
            boolean shouldSweep = (renderer == directRenderer && !isTrustedVanillaClass(rCls))
                    || (!isSystemOrEngineClass(rCls) && (isDisarmedClassFast(rCls)
                            || (targetModPkg != null && targetModPkg.equals(modPackagePrefix(rCls.getName())))
                            || isDisguisedFrameworkClass(rCls)));
            if (!shouldSweep) {
                continue;
            }
            detached += sweepRendererInstanceCaches(renderer, rCls, target, targetEntity, targetUuid, visited, matchedWrappers);
            if (sweptClasses.add(rCls)) {
                detached += sweepClassStaticReferences(rCls, target, targetEntity, targetUuid, visited, matchedWrappers);
            }
        }
        return detached;
        } finally {
            CURRENT_SWEEP_DEADLINE.set(prevDeadline);
        }
    }

    private static int sweepRendererInstanceCaches(Object renderer, Class<?> rCls, Object target,
            Entity targetEntity, UUID targetUuid, Set<Object> visited, Set<Object> matchedWrappers) {
        int containerBefore = 0;
        List<Field> directContainers = null;
        for (Class<?> cur = rCls; cur != null && cur != Object.class && !isSystemOrEngineClass(cur);
             cur = cur.getSuperclass()) {
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                    continue;
                }
                long off = objectFieldOffset(f);
                Object val = readObjectFieldAny(renderer, f, off);
                if (val instanceof Collection<?> col) {
                    containerBefore += safeCollectionSize(col);
                    if (directContainers == null) directContainers = new ArrayList<>(4);
                    directContainers.add(f);
                } else if (val instanceof Map<?, ?> map) {
                    containerBefore += safeMapSize(map);
                    if (directContainers == null) directContainers = new ArrayList<>(4);
                    directContainers.add(f);
                }
            }
        }
        int wrappersBefore = matchedWrappers.size();
        boolean directMatched = purgeNodeRecursive(
                renderer, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
        int detached = Math.max(0, matchedWrappers.size() - wrappersBefore);
        if (detached == 0 && directMatched) {
            detached = 1;
        }
        if (directContainers != null) {
            int containerAfter = 0;
            for (Field f : directContainers) {
                long off = objectFieldOffset(f);
                Object val = readObjectFieldAny(renderer, f, off);
                if (val instanceof Collection<?> col) {
                    containerAfter += safeCollectionSize(col);
                } else if (val instanceof Map<?, ?> map) {
                    containerAfter += safeMapSize(map);
                }
            }
            detached += Math.max(0, containerBefore - containerAfter);
        }
        return detached;
    }

    private static int sweepClassStaticReferences(Class<?> cls, Object target, Entity targetEntity, UUID targetUuid,
            Set<Object> visited, Set<Object> matchedWrappers) {
        Field[] fields;
        try {
            fields = cls.getDeclaredFields();
        } catch (Throwable ignored) {
            return 0;
        }
        int detached = 0;
        for (Field f : fields) {
            int mod = f.getModifiers();
            if (!Modifier.isStatic(mod) || f.isSynthetic() || f.getType().isPrimitive()) {
                continue;
            }
            try {
                Object base = mhStaticFieldBase.invoke(unsafeInstance, f);
                long sOff = (long) mhStaticFieldOffset.invoke(unsafeInstance, f);
                if (base == null || sOff <= 0L) continue;
                Object val = mhGetObject.invoke(unsafeInstance, base, sOff);
                if (val == null || visited.contains(val)) continue;
                if (val == target || (targetUuid != null && targetUuid.equals(val))) {
                    if (!Modifier.isFinal(mod)) {
                        mhPutObject.invoke(unsafeInstance, base, sOff, null);
                        detached++;
                    }
                    continue;
                }
                if (val instanceof java.util.concurrent.atomic.AtomicReference<?> atom) {
                    Object inner = atom.get();
                    if (inner == target || (targetUuid != null && targetUuid.equals(inner))) {
                        if (clearAtomicReference(atom, inner)) {
                            detached++;
                        }
                        continue;
                    }
                    if (inner != null) {
                        int beforeW = matchedWrappers.size();
                        if (purgeNodeRecursive(inner, target, targetEntity, targetUuid, visited, matchedWrappers, 0)
                                && clearAtomicReference(atom, inner)) {
                            detached++;
                        }
                        detached += Math.max(0, matchedWrappers.size() - beforeW);
                    }
                    continue;
                }
                if (val instanceof Collection<?> col) {
                    int before = safeCollectionSize(col);
                    purgeNodeRecursive(col, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
                    detached += Math.max(0, before - safeCollectionSize(col));
                } else if (val instanceof Map<?, ?> map) {
                    int before = safeMapSize(map);
                    purgeNodeRecursive(map, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
                    detached += Math.max(0, before - safeMapSize(map));
                } else if (isTraversableContainerOrWrapper(val)) {
                    int beforeW = matchedWrappers.size();
                    boolean matched = purgeNodeRecursive(
                            val, target, targetEntity, targetUuid, visited, matchedWrappers, 0);
                    detached += Math.max(0, matchedWrappers.size() - beforeW);
                    if (matched && !Modifier.isFinal(mod)) {
                        mhPutObject.invoke(unsafeInstance, base, sOff, null);
                        detached++;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return detached;
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static boolean clearAtomicReference(java.util.concurrent.atomic.AtomicReference<?> atom, Object expected) {
        return ((java.util.concurrent.atomic.AtomicReference) atom).compareAndSet(expected, null);
    }

    private static int safeCollectionSize(Collection<?> col) {
        try {
            return col.size();
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static int safeMapSize(Map<?, ?> map) {
        try {
            return map.size();
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static Object readFirstStaticToken(Class<?> contextClass, String ownerClassName, String fieldName) {
        if (ownerClassName == null || fieldName == null || !ensureUnsafe()) return null;
        try {
            Class<?> owner = null;
            if (contextClass != null) {
                for (Class<?> cur = contextClass; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
                    if (ownerClassName.equals(cur.getName())) {
                        owner = cur;
                        break;
                    }
                }
                if (owner == null && contextClass.getClassLoader() != null) {
                    try {
                        owner = Class.forName(ownerClassName, false, contextClass.getClassLoader());
                    } catch (Throwable ignored) {
                    }
                }
            }
            if (owner == null) {
                ClassLoader ctxLoader = Thread.currentThread().getContextClassLoader();
                if (ctxLoader != null) {
                    try {
                        owner = Class.forName(ownerClassName, false, ctxLoader);
                    } catch (Throwable ignored) {
                    }
                }
            }
            Field f = owner != null ? findDeclaredFieldDeep(owner, fieldName) : null;
            if (f == null && contextClass != null && contextClass != owner) {
                f = findDeclaredFieldDeep(contextClass, fieldName);
            }
            if (f == null || !Modifier.isStatic(f.getModifiers())) return null;
            Object raw = readStaticFieldAny(f);
            if (raw instanceof List<?> list && !list.isEmpty()) {
                return list.get(0);
            }
            if (raw instanceof Object[] arr && arr.length > 0) {
                return arr[0];
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static Object readStaticFieldAny(Field f) {
        if (f == null) return null;
        try {
            if (mhStaticFieldBase != null && mhStaticFieldOffset != null && mhGetObject != null) {
                Object base = mhStaticFieldBase.invoke(unsafeInstance, f);
                long off = (long) mhStaticFieldOffset.invoke(unsafeInstance, f);
                if (base != null && off > 0L) {
                    return mhGetObject.invoke(unsafeInstance, base, off);
                }
            }
        } catch (Throwable ignored) {
        }
        MethodHandles.Lookup trusted = cachedImplLookup != null ? cachedImplLookup : KlassShadow.implLookup();
        if (trusted != null) {
            try {
                return trusted.unreflectGetter(f).invoke();
            } catch (Throwable ignored) {
            }
        }
        try {
            f.setAccessible(true);
            return f.get(null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static final ClassValue<Optional<MethodHandle>> HEALTH_BRIDGE_CACHE = new ClassValue<>() {
        @Override
        protected Optional<MethodHandle> computeValue(Class<?> cls) {
            ensureUnsafe();
            MethodHandles.Lookup trusted = cachedImplLookup != null ? cachedImplLookup : KlassShadow.implLookup();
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
                for (Method candidate : declaredMethodsRaw(cls)) {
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

    static boolean invokeHealthWriteBridge(LivingEntity target, float health) {
        if (target == null || target instanceof net.minecraft.world.entity.player.Player) return false;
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
        if (target == null || fieldName == null || !ensureUnsafe()) return false;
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
        Field field = findDeclaredFieldDeep(searchRoot, fieldName);
        if (field == null && searchRoot != target.getClass()) {
            field = findDeclaredFieldDeep(target.getClass(), fieldName);
        }
        if (field == null || Modifier.isStatic(field.getModifiers())) return false;
        long off = objectFieldOffset(field);
        if (off <= 0L) return false;
        Class<?> type = field.getType();
        try {
            if (type == float.class && mhPutFloat != null) {
                mhPutFloat.invoke(unsafeInstance, target, off, value);
                return true;
            }
            if (type == double.class && mhPutDouble != null) {
                mhPutDouble.invoke(unsafeInstance, target, off, (double) value);
                return true;
            }
            if (type == int.class && mhPutInt != null) {
                mhPutInt.invoke(unsafeInstance, target, off, (int) value);
                return true;
            }
            if (type == long.class && mhPutLong != null) {
                mhPutLong.invoke(unsafeInstance, target, off, (long) value);
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean writeSynchedHealthAccessor(Entity target, EntityDataAccessor<?> accessor, float health) {
        if (target == null || target instanceof net.minecraft.world.entity.player.Player || accessor == null || !ensureUnsafe()) {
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
        Object rawItems = readField(entityData, "f_135345_", "itemsById");
        if (!(rawItems instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap<?> items)) {
            return false;
        }
        Object rawItem = items.get(id);
        if (!(rawItem instanceof net.minecraft.network.syncher.SynchedEntityData.DataItem<?> item)) {
            return false;
        }
        CombatHooks.recordZeroedHealthItem(item);
        Object curVal = readField(item, "f_135391_", "value");
        Object nextVal = coerceZeroDataValue(curVal, health, false, Float.NaN);
        if (nextVal == null) {
            return false;
        }
        if (writeField(item, "f_135391_", "value", nextVal)) {
            writeBooleanField(item, "f_135392_", "dirty", true);
            writeBooleanField(entityData, "f_135347_", "isDirty", true);
            return true;
        }
        return false;
    }

    private static Object coerceZeroDataValue(Object curVal, float targetHealth, boolean requireMatch, float priorHealth) {
        if (curVal instanceof Float fval) {
            float f = fval.floatValue();
            if (requireMatch && !(Float.isFinite(priorHealth) && priorHealth > 0.0F && Math.abs(f - priorHealth) <= 1.0e-2F)) {
                return null;
            }
            return (!Float.isFinite(f) || f > targetHealth) ? Float.valueOf(targetHealth) : null;
        }
        if (curVal instanceof Double dval) {
            double d = dval.doubleValue();
            if (requireMatch && !(Float.isFinite(priorHealth) && priorHealth > 0.0F && Math.abs(d - priorHealth) <= 1.0e-2D)) {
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
                if (requireMatch && !(Float.isFinite(priorHealth) && priorHealth >= 1.0F && Math.abs(parsed - priorHealth) <= 1.0e-2D)) {
                    return null;
                }
                return trimmed.indexOf('.') >= 0 ? Float.toString(targetHealth) : Integer.toString((int) targetHealth);
            } catch (NumberFormatException ignored) {
            }
        }
        return null;
    }

    private static volatile EntityDataAccessor<Float> cachedHealthAccessor;
    private static volatile boolean healthAccessorLookedUp;

    @SuppressWarnings("unchecked")
    static EntityDataAccessor<Float> resolveLivingHealthAccessor() {
        if (healthAccessorLookedUp) return cachedHealthAccessor;
        healthAccessorLookedUp = true;
        for (String name : new String[]{"f_20961_", "DATA_HEALTH_ID"}) {
            try {
                Field f = LivingEntity.class.getDeclaredField(name);
                Object raw = readStaticFieldAny(f);
                if (raw instanceof EntityDataAccessor<?> accessor) {
                    cachedHealthAccessor = (EntityDataAccessor<Float>) accessor;
                    return cachedHealthAccessor;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    static boolean forceZeroSynchedFloatHealth(LivingEntity target, float priorHealth) {
        if (target == null || target instanceof net.minecraft.world.entity.player.Player || !ensureUnsafe()) return false;
        net.minecraft.network.syncher.SynchedEntityData entityData;
        try {
            entityData = target.getEntityData();
        } catch (Throwable ignored) {
            return false;
        }
        if (entityData == null) return false;
        Object rawItems = readField(entityData, "f_135345_", "itemsById");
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
            Object curVal = readField(item, "f_135391_", "value");
            int entryId = entry.getIntKey();
            boolean isStandardHealth = healthId >= 0 && entryId == healthId;
            boolean isLockedCustom = CombatHooks.isLockedHealthAccessorId(entityData, entryId);
            boolean requireMatch = !isStandardHealth && !isLockedCustom;
            Object nextVal = coerceZeroDataValue(curVal, 0.0F, requireMatch, matchesPrior ? priorHealth : Float.NaN);
            if (nextVal == null) continue;
            CombatHooks.recordZeroedHealthAccessor(entityData, entryId);
            CombatHooks.recordZeroedHealthItem(item);
            if (writeField(item, "f_135391_", "value", nextVal)) {
                writeBooleanField(item, "f_135392_", "dirty", true);
                updated = true;
            }
        }
        if (updated) {
            writeBooleanField(entityData, "f_135347_", "isDirty", true);
        }
        return updated;
    }

    private static void purgeControllerFromRegistries(Class<?> ctrlCls, Object controller, Entity target) {
        purgeControllerFromRegistries(ctrlCls, controller, target, null);
    }

    private static void purgeControllerFromRegistries(Class<?> ctrlCls, Object controller, Entity target,
            Set<Object> matchedWrappers) {
        if (mhStaticFieldBase == null || mhStaticFieldOffset == null) return;
        UUID targetUuid = rawEntityUuid(target);
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Field sf : SIBLING_STATIC_COLLECTION_CACHE.get(ctrlCls)) {
            try {
                Object base = mhStaticFieldBase.invoke(unsafeInstance, sf);
                long sOff = (long) mhStaticFieldOffset.invoke(unsafeInstance, sf);
                if (base == null || sOff <= 0L) continue;
                Object val = mhGetObject.invoke(unsafeInstance, base, sOff);
                if (val == null) continue;
                if (val == controller || val == target) {
                    mhPutObject.invoke(unsafeInstance, base, sOff, null);
                    continue;
                }
                purgeNodeRecursive(val, controller, target, targetUuid, visited, matchedWrappers, 0);
            } catch (Throwable ignored) {
            }
        }
    }

    private static boolean isClosureOrTask(Object obj, Class<?> cls) {
        if (cls == null) return false;
        String name = cls.getName();
        return cls.isHidden()
                || name.contains("$$Lambda$")
                || name.startsWith("java.lang.invoke.BoundMethodHandle")
                || obj instanceof java.util.concurrent.Future<?>
                || obj instanceof Runnable
                || obj instanceof java.util.concurrent.Callable<?>;
    }

    private static boolean isTraversableContainerOrWrapper(Object obj) {
        if (obj == null) return false;
        if (obj instanceof Collection<?> || obj instanceof Map<?, ?> || obj instanceof Object[]) {
            return true;
        }
        if (obj instanceof Entity || obj instanceof Level || obj instanceof Class<?>
                || obj instanceof ClassLoader || obj instanceof Thread || obj instanceof ByteBuffer) {
            return false;
        }
        Class<?> cls = obj.getClass();
        if (cls.isEnum() || cls.isPrimitive() || cls.isArray()) return false;
        if (isClosureOrTask(obj, cls)) return true;
        return obj instanceof Iterable<?> || !isSystemOrEngineClass(cls);
    }

    private static boolean purgeNodeRecursive(Object node, Object controller, Entity target,
            UUID targetUuid, Set<Object> visited, Set<Object> matchedWrappers, int depth) {
        if (node == null || depth > 4 || !isTraversableContainerOrWrapper(node)) return false;
        if (visited.size() >= MAX_BFS_VISITED_NODES
                || System.nanoTime() > CURRENT_SWEEP_DEADLINE.get().longValue()) {
            return false;
        }
        if (!visited.add(node)) return false;
        if (node instanceof Collection<?> col) {
            removeFromCollectionForcefully(col, controller, target);
            List<Object> extraDrop = null;
            try {
                for (Object item : col) {
                    if (item == null || item == controller || item == target) continue;
                    if ((targetUuid != null && targetUuid.equals(item))
                            || isWrapperMatchedOrPurged(item, controller, target, targetUuid, visited, matchedWrappers, depth + 1)) {
                        if (extraDrop == null) extraDrop = new ArrayList<>(4);
                        extraDrop.add(item);
                    }
                }
                if (extraDrop != null) {
                    for (Object drop : extraDrop) {
                        removeFromCollectionForcefully(col, drop, drop);
                    }
                }
            } catch (Throwable ignored) {
            }
            return false;
        }
        if (node instanceof Map<?, ?> map) {
            try {
                map.remove(controller);
                if (target != null) map.remove(target);
                if (targetUuid != null) map.remove(targetUuid);
                map.values().removeIf(v -> v == controller || v == target
                        || (targetUuid != null && targetUuid.equals(v))
                        || (v instanceof java.lang.ref.Reference<?> ref
                                && (ref.get() == controller || ref.get() == target
                                        || (targetUuid != null && targetUuid.equals(ref.get()))))
                        || (v != null && isWrapperMatchedOrPurged(v, controller, target, targetUuid, visited, matchedWrappers, depth + 1)));
            } catch (Throwable ignored) {
            }
            return false;
        }
        if (node instanceof Object[] arr) {
            int limit = Math.min(arr.length, 4096);
            for (int i = 0; i < limit; i++) {
                Object elem = arr[i];
                if (elem == null) continue;
                if (elem == controller || elem == target || (targetUuid != null && targetUuid.equals(elem))) {
                    arr[i] = null;
                    continue;
                }
                if (isWrapperMatchedOrPurged(elem, controller, target, targetUuid, visited, matchedWrappers, depth + 1)) {
                    arr[i] = null;
                }
            }
            return false;
        }
        return isWrapperMatchedOrPurged(node, controller, target, targetUuid, visited, matchedWrappers, depth);
    }

    private static boolean isWrapperMatchedOrPurged(Object candidate, Object controller, Entity target,
            UUID targetUuid, Set<Object> visited, Set<Object> matchedWrappers, int depth) {
        if (candidate == null || candidate == target || candidate == controller) {
            return candidate == target || candidate == controller;
        }
        if (matchedWrappers != null && matchedWrappers.contains(candidate)) {
            return true;
        }
        if (candidate instanceof Collection<?> || candidate instanceof Map<?, ?> || candidate instanceof Object[]) {
            purgeNodeRecursive(candidate, controller, target, targetUuid, visited, matchedWrappers, depth);
            return false;
        }
        if (!isTraversableContainerOrWrapper(candidate)) return false;

        Class<?> cls = candidate.getClass();
        boolean isClosure = isClosureOrTask(candidate, cls);
        boolean directMatch = false;
        long msb = targetUuid != null ? targetUuid.getMostSignificantBits() : 0L;
        long lsb = targetUuid != null ? targetUuid.getLeastSignificantBits() : 0L;
        List<long[]> candidateLongArrays = null;

        for (Class<?> cur = cls; cur != null && cur != Object.class
                && (isClosure || !isSystemOrEngineClass(cur));
             cur = cur.getSuperclass()) {
            String curName = cur.getName();
            if (isClosure && isSystemOrEngineClass(cur)
                    && !curName.startsWith("java.lang.invoke.BoundMethodHandle")
                    && !curName.startsWith("java.util.concurrent.FutureTask")
                    && !curName.startsWith("java.util.concurrent.Executors$")
                    && !curName.startsWith("java.util.concurrent.ScheduledThreadPoolExecutor")) {
                continue;
            }
            for (Field f : cur.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                long off = objectFieldOffset(f);
                Object val = readObjectFieldAny(candidate, f, off);
                if (val == null) continue;
                if (val == target || val == controller || (targetUuid != null && targetUuid.equals(val))) {
                    directMatch = true;
                    writeObjectFieldAny(candidate, f, off, null);
                } else if (val instanceof java.util.concurrent.atomic.AtomicReference<?> atom) {
                    Object inner = atom.get();
                    if (inner == target || inner == controller || (targetUuid != null && targetUuid.equals(inner))) {
                        directMatch = true;
                        clearAtomicReference(atom, inner);
                    }
                } else if (val instanceof java.lang.ref.Reference<?> ref) {
                    Object inner = ref.get();
                    if (inner == target || inner == controller || (targetUuid != null && targetUuid.equals(inner))) {
                        directMatch = true;
                        ref.clear();
                    }
                } else if (val instanceof Optional<?> opt) {
                    Object inner = opt.orElse(null);
                    if (inner == target || inner == controller || (targetUuid != null && targetUuid.equals(inner))) {
                        directMatch = true;
                        writeObjectFieldAny(candidate, f, off, Optional.empty());
                    }
                } else if (val instanceof java.util.concurrent.atomic.AtomicReferenceArray<?> atomArr) {
                    int limit = Math.min(atomArr.length(), 4096);
                    for (int idx = 0; idx < limit; idx++) {
                        Object inner = atomArr.get(idx);
                        if (inner == target || inner == controller || (targetUuid != null && targetUuid.equals(inner))) {
                            directMatch = true;
                            @SuppressWarnings("unchecked")
                            var rawArr = (java.util.concurrent.atomic.AtomicReferenceArray<Object>) atomArr;
                            rawArr.compareAndSet(idx, inner, null);
                        }
                    }
                } else if (targetUuid != null && val instanceof long[] longs) {
                    if (longs.length == 2
                            && ((longs[0] == msb && longs[1] == lsb) || (longs[1] == msb && longs[0] == lsb))) {
                        directMatch = true;
                        writeObjectFieldAny(candidate, f, off, null);
                    } else if (scrubPackedUuidLongArray(longs, msb, lsb)) {
                        directMatch = true;
                    } else if (longs.length > 0 && longs.length <= 8192) {
                        if (candidateLongArrays == null) candidateLongArrays = new ArrayList<>(4);
                        candidateLongArrays.add(longs);
                    }
                } else if (depth < 4 && isTraversableContainerOrWrapper(val)) {
                    if (purgeNodeRecursive(val, controller, target, targetUuid, visited, matchedWrappers, depth + 1)) {
                        directMatch = true;
                        writeObjectFieldAny(candidate, f, off, null);
                    }
                }
            }
        }
        if (targetUuid != null && candidateLongArrays != null
                && scrubSplitUuidLongArrays(candidateLongArrays, msb, lsb)) {
            directMatch = true;
        }
        if (directMatch) {
            if (candidate instanceof java.util.concurrent.Future<?> future) {
                try {
                    future.cancel(true);
                    CombatHooks.mark("stealth.future_canceled");
                } catch (Throwable ignored) {
                }
            }
            if (matchedWrappers != null) {
                matchedWrappers.add(candidate);
            }
            sterilizeWrapperSnapshot(candidate, cls);
            CombatHooks.mark("stealth.wrapper_sterilized");
        }
        return directMatch;
    }

    /** Wipes snapshot recreation state (EntityType, Level, NBT tags, transforms, arrays) on confirmed holders/closures. */
    private static void sterilizeWrapperSnapshot(Object wrapper, Class<?> wrapperCls) {
        if (wrapper == null || wrapperCls == null || !ensureUnsafe()) return;
        if (wrapper instanceof java.util.concurrent.Future<?> future) {
            try {
                future.cancel(true);
            } catch (Throwable ignored) {
            }
        }
        boolean isClosure = isClosureOrTask(wrapper, wrapperCls);
        for (Class<?> cur = wrapperCls; cur != null && cur != Object.class
                && (isClosure || !isSystemOrEngineClass(cur)); cur = cur.getSuperclass()) {
            String curName = cur.getName();
            if (isClosure && isSystemOrEngineClass(cur)
                    && !curName.startsWith("java.lang.invoke.BoundMethodHandle")
                    && !curName.startsWith("java.util.concurrent.FutureTask")
                    && !curName.startsWith("java.util.concurrent.Executors$")
                    && !curName.startsWith("java.util.concurrent.ScheduledThreadPoolExecutor")) {
                continue;
            }
            for (Field f : cur.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers())) continue;
                Class<?> ft = f.getType();
                long off = objectFieldOffset(f);
                if (off <= 0L) continue;
                if (ft.isPrimitive()) {
                    String fn = f.getName().toLowerCase(Locale.ROOT);
                    try {
                        if (ft == boolean.class && (fn.contains("dead") || fn.contains("remove") || fn.contains("discard"))) {
                            mhPutBoolean.invoke(unsafeInstance, wrapper, off, true);
                        } else if (ft == boolean.class && fn.contains("alive")) {
                            mhPutBoolean.invoke(unsafeInstance, wrapper, off, false);
                        } else if (ft == int.class && (fn.contains("eid") || fn.contains("id"))) {
                            mhPutInt.invoke(unsafeInstance, wrapper, off, -1);
                        }
                    } catch (Throwable ignored) {
                    }
                    continue;
                }
                Object val;
                try {
                    val = mhGetObject.invoke(unsafeInstance, wrapper, off);
                } catch (Throwable ignored) {
                    continue;
                }
                if (val == null) continue;
                if (val instanceof ServerBossEvent boss) {
                    try {
                        boss.setVisible(false);
                        boss.removeAllPlayers();
                    } catch (Throwable ignored) {
                    }
                }
                if (val instanceof long[] la && la.length <= 4096) {
                    Arrays.fill(la, 0L);
                } else if (val instanceof int[] ia && ia.length <= 4096) {
                    Arrays.fill(ia, 0);
                } else if (val instanceof double[] da && da.length <= 4096) {
                    Arrays.fill(da, 0.0D);
                } else if (val instanceof float[] fa && fa.length <= 4096) {
                    Arrays.fill(fa, 0.0F);
                }
                boolean wipeRef = isClosure
                        || val instanceof Entity || val instanceof EntityType<?> || val instanceof Level
                        || val instanceof UUID || val instanceof CompoundTag
                        || val instanceof ServerBossEvent || val instanceof net.minecraft.world.phys.Vec3
                        || val instanceof long[] || val instanceof int[]
                        || ft.getName().contains("Vector") || val instanceof String
                        || (val instanceof Object[] && !(val instanceof Entity[]));
                if (wipeRef) {
                    try {
                        mhPutObject.invoke(unsafeInstance, wrapper, off, null);
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
        if (NativeBridge.isReady()) {
            if (isClosure) {
                NativeBridge.neutralizeHiddenMethods(wrapperCls, false);
            } else if (Modifier.isFinal(wrapperCls.getModifiers())) {
                neutralizeControllerClassMethods(wrapperCls);
            } else {
                KlassShadow.shadowInstance(wrapper);
            }
        }
    }

    /** Neutralizes non-Entity controller proxies attached to custom entities (e.g. off-world tick/render drivers). */
    static void disarmAttachedControllers(Entity target, boolean hasNativeBridge) {
        if (target == null || !ensureUnsafe()) return;
        String targetPkg = modPackagePrefix(target.getClass().getName());
        if (targetPkg == null) return;
        for (Class<?> cur = target.getClass();
             cur != null && cur != Object.class && !isSystemOrEnginePackage(cur.getName());
             cur = cur.getSuperclass()) {
            for (Field f : cur.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive() || f.getType().isArray()) {
                    continue;
                }
                if (Entity.class.isAssignableFrom(f.getType()) || Level.class.isAssignableFrom(f.getType())) {
                    continue;
                }
                long off = objectFieldOffset(f);
                if (off <= 0L) continue;
                Object candidate;
                try {
                    candidate = mhGetObject.invoke(unsafeInstance, target, off);
                } catch (Throwable ignored) {
                    continue;
                }
                if (candidate == null || candidate == target) continue;
                Class<?> ctrlCls = candidate.getClass();
                String ctrlName = ctrlCls.getName();
                if (isSystemOrEnginePackage(ctrlName) || ctrlCls.isEnum() || ctrlCls.isArray()
                        || candidate instanceof Collection<?> || candidate instanceof Map<?, ?>) {
                    continue;
                }
                String ctrlPkg = modPackagePrefix(ctrlName);
                if (!targetPkg.equals(ctrlPkg)) continue;

                boolean pointsBackToTarget = false;
                List<Long> backRefOffsets = new ArrayList<>(2);
                List<Long> bossOffsets = new ArrayList<>(2);
                List<ServerBossEvent> bossEvents = new ArrayList<>(2);
                for (Class<?> cc = ctrlCls;
                     cc != null && cc != Object.class && !isSystemOrEnginePackage(cc.getName());
                     cc = cc.getSuperclass()) {
                    for (Field cf : cc.getDeclaredFields()) {
                        if (Modifier.isStatic(cf.getModifiers()) || cf.getType().isPrimitive()) continue;
                        long cOff = objectFieldOffset(cf);
                        if (cOff <= 0L) continue;
                        try {
                            Object val = mhGetObject.invoke(unsafeInstance, candidate, cOff);
                            if (val == target || (val instanceof java.util.UUID u && target.getUUID().equals(u))) {
                                pointsBackToTarget = true;
                                backRefOffsets.add(Long.valueOf(cOff));
                            } else if (val instanceof ServerBossEvent boss) {
                                bossOffsets.add(Long.valueOf(cOff));
                                bossEvents.add(boss);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
                if (!pointsBackToTarget) continue;

                for (Long bOff : backRefOffsets) {
                    try {
                        mhPutObject.invoke(unsafeInstance, candidate, bOff.longValue(), null);
                    } catch (Throwable ignored) {
                    }
                }
                for (int i = 0; i < bossEvents.size(); i++) {
                    try {
                        ServerBossEvent boss = bossEvents.get(i);
                        boss.setVisible(false);
                        boss.removeAllPlayers();
                        mhPutObject.invoke(unsafeInstance, candidate, bossOffsets.get(i).longValue(), null);
                    } catch (Throwable ignored) {
                    }
                }

                for (Class<?> cc = ctrlCls;
                     cc != null && cc != Object.class && !isSystemOrEnginePackage(cc.getName());
                     cc = cc.getSuperclass()) {
                    for (Field cf : cc.getDeclaredFields()) {
                        if (Modifier.isStatic(cf.getModifiers()) || cf.getType() != boolean.class) continue;
                        String n = cf.getName().toLowerCase(Locale.ROOT);
                        if (n.contains("remove") || n.contains("dead") || n.contains("discard")) {
                            long cOff = objectFieldOffset(cf);
                            if (cOff > 0L) {
                                try {
                                    mhPutBoolean.invoke(unsafeInstance, candidate, cOff, true);
                                } catch (Throwable ignored) {
                                }
                            }
                        }
                    }
                }
                applyFieldScrub(candidate, FIELD_SCRUB_CACHE.get(ctrlCls));
                sterilizeWrapperSnapshot(candidate, ctrlCls);
                purgeControllerFromRegistries(ctrlCls, candidate, target);
                if (hasNativeBridge) {
                    if (Modifier.isFinal(ctrlCls.getModifiers()) || ctrlCls.isHidden()) {
                        neutralizeControllerClassMethods(ctrlCls);
                    } else {
                        KlassShadow.shadowInstance(candidate);
                    }
                }
                try {
                    mhPutObject.invoke(unsafeInstance, target, off, null);
                } catch (Throwable ignored) {
                }
                CombatHooks.mark("stealth.controller_disarmed");
            }
        }
        Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
        purgeControllerFromRegistries(target.getClass(), null, target, matchedWrappers);
        purgeThreadLocalsAndLambdas(target, target.getUUID(), targetPkg, matchedWrappers);
    }

    static void recordSuspiciousCaller(Object target) {
        if ((!NativeBridge.isReady() && !NativeBridge.isStandardEdition()) || SUSPICIOUS_CALLERS.size() >= 64) return;
        Class<?> caller = CALLER_WALKER.walk(frames -> frames
                .map(StackWalker.StackFrame::getDeclaringClass)
                .filter(c -> !isSystemOrEnginePackage(c.getName()) && !c.isHidden())
                .findFirst()
                .orElse(null));
        if (caller != null && SUSPICIOUS_CALLERS.add(caller)) {
            CombatHooks.mark("stealth.caller_captured");
        }
        Thread current = Thread.currentThread();
        if (!isProtectedOrSystemThread(current) && CAPTURED_ROGUE_THREADS.size() < 32) {
            CAPTURED_ROGUE_THREADS.add(current);
        }
    }

    static void recordBaselineServerLevel(net.minecraft.server.level.ServerLevel level) {
        if (level != null && level.getClass().getName().startsWith("net.minecraft.")) {
            BASELINE_SERVER_LEVELS.put(level.dimension(), level);
        }
    }

    static void clearBaselineServerLevel(net.minecraft.server.level.ServerLevel level) {
        if (level != null) {
            BASELINE_SERVER_LEVELS.remove(level.dimension(), level);
        }
    }

    static void neutralizeHostileEntityMachinery(
            net.minecraft.server.level.ServerLevel level, Entity target, boolean hasNativeBridge) {
        if (target == null || target instanceof net.minecraft.world.entity.player.Player) return;
        Class<?> targetCls = target.getClass();
        String clsName = targetCls.getName();
        if (isSystemOrEngineClass(targetCls)) return;
        String modPkg = modPackagePrefix(clsName);
        neutralizeHostileMachineryCommon(targetCls, clsName, modPkg, hasNativeBridge);
        repairServerHostileTampering(level, targetCls, modPkg);
    }

    static void neutralizeHostileEntityMachineryClient(Entity target) {
        if (target == null || target instanceof net.minecraft.world.entity.player.Player) return;
        Class<?> targetCls = target.getClass();
        String clsName = targetCls.getName();
        if (isSystemOrEngineClass(targetCls)) return;
        String modPkg = modPackagePrefix(clsName);
        neutralizeHostileMachineryCommon(targetCls, clsName, modPkg, NativeBridge.isReady());
    }

    private static void neutralizeHostileMachineryCommon(
            Class<?> targetCls, String clsName, String modPkg, boolean hasNativeBridge) {
        resetHostileClassStaticState(targetCls, targetCls);
        for (Class<?> sus : SUSPICIOUS_CALLERS) {
            if (sus != null && sus != targetCls && !isSystemOrEngineClass(sus)
                    && modPkg != null && modPkg.equals(modPackagePrefix(sus.getName()))) {
                resetHostileClassStaticState(sus, targetCls);
            }
        }
        disarmEventBusAndMutePrefix(targetCls);
        if (modPkg != null && !modPkg.equals(exactPackagePrefix(clsName))) {
            if (DISARMED_EVENT_PREFIXES.addIfUnderLimit(modPkg, 128)) {
                DISARMED_PREFIX_EPOCH.incrementAndGet();
                mirrorDisarmedInternalPrefix(modPkg);
                if (NativeBridge.isReady() && modPkg.endsWith(".")) {
                    NativeBridge.registerCflhMutePrefix(modPkg.replace('.', '/'));
                }
            }
            unregisterEventBusListenersForPrefix(modPkg);
        }
        if (hasNativeBridge && NativeBridge.isReady()) {
            if (!isSystemOrEngineClass(targetCls)) {
                NativeBridge.tagExecutedEntityClass(targetCls);
            }
            if (targetCls.isHidden()) {
                escalateHiddenShellMethods(targetCls);
            } else {
                neutralizeControllerClassMethods(targetCls);
            }
            for (Class<?> sus : SUSPICIOUS_CALLERS) {
                if (sus != null && sus != targetCls && !sus.isHidden()
                        && !isSystemOrEnginePackage(sus.getName())
                        && modPkg != null && modPkg.equals(modPackagePrefix(sus.getName()))) {
                    neutralizeControllerClassMethods(sus);
                }
            }
            NativeBridge.freezeRogueThreadsNative();
        } else if (NativeBridge.isStandardAgentReady()) {
            if (!targetCls.isHidden()) {
                neutralizeControllerClassMethods(targetCls);
            }
            for (Class<?> sus : SUSPICIOUS_CALLERS) {
                if (sus != null && sus != targetCls && !sus.isHidden()
                        && !isSystemOrEnginePackage(sus.getName())
                        && modPkg != null && modPkg.equals(modPackagePrefix(sus.getName()))) {
                    neutralizeControllerClassMethods(sus);
                }
            }
        }
        neutralizeRogueThreadsForPrefix(targetCls, modPkg);
    }

    private static void resetHostileClassStaticState(Class<?> cls, Class<?> targetEntityCls) {
        if (cls == null || !ensureUnsafe() || mhStaticFieldBase == null || mhStaticFieldOffset == null) return;
        for (Class<?> cur = cls; cur != null && cur != Object.class && !isSystemOrEnginePackage(cur.getName());
             cur = cur.getSuperclass()) {
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                int mod = f.getModifiers();
                if (!Modifier.isStatic(mod) || Modifier.isFinal(mod) || f.isSynthetic()) continue;
                try {
                    Object base = mhStaticFieldBase.invoke(unsafeInstance, f);
                    long off = (long) mhStaticFieldOffset.invoke(unsafeInstance, f);
                    if (base == null || off <= 0L) continue;
                    Class<?> type = f.getType();
                    if (type == boolean.class && mhPutBoolean != null) {
                        mhPutBoolean.invoke(unsafeInstance, base, off, false);
                        CombatHooks.mark("stealth.static_flag_reset");
                    } else if (!type.isPrimitive() && mhGetObject != null && mhPutObject != null) {
                        Object val = mhGetObject.invoke(unsafeInstance, base, off);
                        if (val != null && (val instanceof Entity
                                || val instanceof Level
                                || val instanceof net.minecraft.server.MinecraftServer
                                || (targetEntityCls != null && targetEntityCls.isInstance(val)))) {
                            mhPutObject.invoke(unsafeInstance, base, off, null);
                            CombatHooks.mark("stealth.static_ref_cleared");
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void unregisterEventBusListenersForPrefix(String pkgPrefix) {
        if (pkgPrefix == null || isSystemOrEnginePackage(pkgPrefix)) return;
        try {
            var bus = net.minecraftforge.common.MinecraftForge.EVENT_BUS;
            ConcurrentHashMap<?, ?> listeners = resolveEventBusListeners();
            if (listeners == null || listeners.isEmpty()) return;
            List<Object> toUnregister = new ArrayList<>();
            for (Object key : listeners.keySet()) {
                Class<?> subCls = (key instanceof Class<?> c) ? c : key.getClass();
                String subName = subCls.getName();
                if (!isSystemOrEnginePackage(subName) && subName.startsWith(pkgPrefix)) {
                    toUnregister.add(key);
                }
            }
            boolean nativeReady = NativeBridge.isReady();
            boolean standardAgentReady = !nativeReady && NativeBridge.isStandardAgentReady();
            for (Object listener : toUnregister) {
                bus.unregister(listener);
                if (nativeReady) {
                    Class<?> subCls = (listener instanceof Class<?> c) ? c : listener.getClass();
                    for (Method m : subCls.getDeclaredMethods()) {
                        if (m.isAnnotationPresent(net.minecraftforge.eventbus.api.SubscribeEvent.class)) {
                            NativeBridge.neutralizeMethod(m);
                        }
                    }
                } else if (standardAgentReady) {
                    Class<?> subCls = (listener instanceof Class<?> c) ? c : listener.getClass();
                    if (!subCls.isHidden()) {
                        NativeBridge.neutralizeStandardMethods(subCls);
                    }
                }
                CombatHooks.mark("stealth.eventbus_disarmed");
            }
        } catch (Throwable ignored) {
        }
    }

    private static void neutralizeRogueThreadsForPrefix(Class<?> targetCls, String modPkg) {
        String clsPrefix = targetCls != null ? targetCls.getName() : null;
        if ((modPkg == null || isSystemOrEnginePackage(modPkg))
                && (clsPrefix == null || isSystemOrEnginePackage(clsPrefix))) {
            return;
        }
        try {
            for (var entry : Thread.getAllStackTraces().entrySet()) {
                Thread thread = entry.getKey();
                if (thread == null || thread == Thread.currentThread() || isProtectedOrSystemThread(thread)) {
                    continue;
                }
                String tCls = thread.getClass().getName();
                Object runnableTarget = readField(thread, "target", null);
                String rCls = runnableTarget != null ? runnableTarget.getClass().getName() : null;
                boolean match = (modPkg != null && (tCls.startsWith(modPkg) || (rCls != null && rCls.startsWith(modPkg))))
                        || (clsPrefix != null && (tCls.startsWith(clsPrefix) || (rCls != null && rCls.startsWith(clsPrefix))));
                if (!match && entry.getValue() != null) {
                    for (StackTraceElement ste : entry.getValue()) {
                        if (ste == null) continue;
                        String cn = ste.getClassName();
                        if ((modPkg != null && cn.startsWith(modPkg))
                                || (clsPrefix != null && cn.startsWith(clsPrefix))) {
                            match = true;
                            break;
                        }
                    }
                }
                if (!match) continue;
                if (runnableTarget != null && ensureUnsafe() && mhGetObject != null && mhPutObject != null) {
                    for (Class<?> cur = runnableTarget.getClass();
                         cur != null && cur != Object.class && !isSystemOrEnginePackage(cur.getName());
                         cur = cur.getSuperclass()) {
                        for (Field f : cur.getDeclaredFields()) {
                            if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                            long off = objectFieldOffset(f);
                            if (off <= 0L) continue;
                            try {
                                Object val = mhGetObject.invoke(unsafeInstance, runnableTarget, off);
                                if (val != null && (val instanceof Entity
                                        || val instanceof Level
                                        || val instanceof net.minecraft.world.entity.player.Inventory
                                        || (targetCls != null && targetCls.isInstance(val)))) {
                                    mhPutObject.invoke(unsafeInstance, runnableTarget, off, null);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                }
                try {
                    thread.setPriority(Thread.MIN_PRIORITY);
                } catch (Throwable ignored) {
                }
                try {
                    thread.interrupt();
                } catch (Throwable ignored) {
                }
                CombatHooks.mark("stealth.rogue_thread_disarmed");
            }
        } catch (Throwable ignored) {
        }
    }

    private static void repairServerHostileTampering(
            net.minecraft.server.level.ServerLevel level, Class<?> targetCls, String modPkg) {
        if (level == null) return;
        var server = level.getServer();
        if (server == null) return;
        var commands = server.getCommands();
        if (commands != null) {
            Object dispObj = readField(commands, "f_82090_", "dispatcher");
            if (dispObj instanceof com.mojang.brigadier.CommandDispatcher<?> disp
                    && disp.getClass() != com.mojang.brigadier.CommandDispatcher.class) {
                if (!isSystemOrEnginePackage(disp.getClass().getName())) {
                    resetHostileClassStaticState(disp.getClass(), targetCls);
                }
                @SuppressWarnings({"rawtypes", "unchecked"})
                var clean = new com.mojang.brigadier.CommandDispatcher(disp.getRoot());
                if (writeField(commands, "f_82090_", "dispatcher", clean)) {
                    CombatHooks.mark("stealth.commands_dispatcher_restored");
                }
            }
        }
        Object levelsObj = readField(server, "f_129762_", "levels");
        if (levelsObj instanceof Map<?, ?> rawLevels) {
            @SuppressWarnings("unchecked")
            Map<net.minecraft.resources.ResourceKey<Level>, net.minecraft.server.level.ServerLevel> levels =
                    (Map<net.minecraft.resources.ResourceKey<Level>, net.minecraft.server.level.ServerLevel>) rawLevels;
            try {
                if (level.getClass().getName().startsWith("net.minecraft.")) {
                    var current = levels.get(level.dimension());
                    if (current == null || !current.getClass().getName().startsWith("net.minecraft.")) {
                        if (current != null && !isSystemOrEnginePackage(current.getClass().getName())) {
                            resetHostileClassStaticState(current.getClass(), targetCls);
                        }
                        levels.put(level.dimension(), level);
                        CombatHooks.mark("stealth.server_level_restored");
                    }
                }
                for (var entry : BASELINE_SERVER_LEVELS.entrySet()) {
                    var baseLevel = entry.getValue();
                    if (baseLevel == null || baseLevel.getServer() != server) continue;
                    var current = levels.get(entry.getKey());
                    if (current == null || !current.getClass().getName().startsWith("net.minecraft.")) {
                        if (current != null && !isSystemOrEnginePackage(current.getClass().getName())) {
                            resetHostileClassStaticState(current.getClass(), targetCls);
                        }
                        levels.put(entry.getKey(), baseLevel);
                        CombatHooks.mark("stealth.server_level_restored");
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    static void onQuarantineTriggered(Entity target) {
        boolean nativeReady = NativeBridge.isReady();
        if (target == null || (!nativeReady && !NativeBridge.isStandardEdition())) return;
        scrubTargetPrivateFields(target);
        if (nativeReady) {
            KlassShadow.shadowInstance(target);
            if (NativeBridge.purgeOopReferences(target) > 0L) {
                CombatHooks.mark("stealth.oop_refs_purged");
            }
        }

        Class<?> targetCls = target.getClass();
        String targetPkg = modPackagePrefix(targetCls.getName());
        if (nativeReady) {
            NativeBridge.verifyAndSweepOffHeapInstance(target);
            if (!isSystemOrEnginePackage(targetCls.getName())) {
                NativeBridge.armOopKlassTrap(targetCls, true);
                NativeBridge.neutralizeForeignNativeMethods(targetCls, targetPkg);
            }
        }
        Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
        purgeControllerFromRegistries(targetCls, null, target, matchedWrappers);
        purgeThreadLocalsAndLambdas(target, target.getUUID(), targetPkg, matchedWrappers);
        recordQuarantinedLineage(target);
        if (!isSystemOrEnginePackage(targetCls.getName()) && target.level() != null && QUARANTINED_SPAWN_AURA.size() < 256) {
            QUARANTINED_SPAWN_AURA.put(targetCls, Long.valueOf(target.level().getGameTime() + 200L));
        }
        if (!isSystemOrEnginePackage(targetCls.getName())) {
            scrubEcsSnapshotArrays(targetCls, target.getUUID());
            neutralizeCompanionGettersAndRenderers(targetCls);
            if ((nativeReady || (!targetCls.isHidden() && NativeBridge.isStandardAgentReady()))
                    && Modifier.isFinal(targetCls.getModifiers())) {
                neutralizeControllerClassMethods(targetCls);
            }
        }
        if (targetCls.isHidden()) {
            if (nativeReady) {
                escalateHiddenShellMethods(targetCls);
            }
        } else if (!isSystemOrEnginePackage(targetCls.getName())) {
            SUSPICIOUS_CALLERS.add(targetCls);
            disarmEventBusAndMutePrefix(targetCls.getName());
        }
        if (nativeReady || NativeBridge.isStandardAgentReady()) {
            for (Class<?> callerCls : SUSPICIOUS_CALLERS) {
                analyzeAndRedirectCaller(callerCls, targetCls);
            }
        }
        if (nativeReady) {
            interveneCapturedThreads();
        }
    }

    private static void neutralizeControllerClassMethods(Class<?> ctrlCls) {
        if (ctrlCls == null || isSystemOrEnginePackage(ctrlCls.getName())) return;
        if (!NativeBridge.isReady()) {
            if (!ctrlCls.isHidden() && NativeBridge.isStandardAgentReady()
                    && NativeBridge.neutralizeStandardMethods(ctrlCls) > 0) {
                CombatHooks.mark("stealth.standard_retransform_neutralized");
            }
            return;
        }
        boolean nativeDone = false;
        for (Method m : ctrlCls.getDeclaredMethods()) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod)) continue;
            if (isIdentityOrSafeGetter(m.getName())) continue;
            if (Modifier.isNative(mod)) {
                if (!nativeDone) {
                    nativeDone = true;
                    NativeBridge.neutralizeForeignNativeMethods(ctrlCls, modPackagePrefix(ctrlCls.getName()));
                }
                continue;
            }
            Class<?> ret = m.getReturnType();
            if (ret == void.class || ret.isPrimitive()) {
                int mode = ret == void.class ? 1 : (ret == float.class ? 2 : 0);
                int retVal = (ret == boolean.class && ("isRemoved".equals(m.getName())
                        || "m_213877_".equals(m.getName())
                        || "isDeadOrDying".equals(m.getName())
                        || "m_21224_".equals(m.getName()))) ? 1 : 0;
                boolean swapped = false;
                if (retVal == 0) {
                    Class<?>[] rawParams = m.getParameterTypes();
                    Class<?>[] stubParams;
                    if (Modifier.isStatic(mod)) {
                        stubParams = rawParams;
                    } else {
                        stubParams = new Class<?>[rawParams.length + 1];
                        stubParams[0] = Object.class;
                        System.arraycopy(rawParams, 0, stubParams, 1, rawParams.length);
                    }
                    Method stub = KlassShadow.buildExactNoopStubMethod(ctrlCls, stubParams, ret);
                    swapped = stub != null && NativeBridge.swapMethodWithStub(m, stub);
                }
                if (swapped || NativeBridge.bindJitLeafStub(m, retVal, mode) != 0L) {
                    CombatHooks.mark("stealth.final_ctrl_stubbed");
                }
            }
        }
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

    private static void scrubEcsSnapshotArrays(Class<?> targetCls, UUID targetUuid) {
        if (targetCls == null || mhStaticFieldBase == null || mhStaticFieldOffset == null) return;
        long msb = targetUuid != null ? targetUuid.getMostSignificantBits() : 0L;
        long lsb = targetUuid != null ? targetUuid.getLeastSignificantBits() : 0L;
        List<long[]> staticLongArrays = null;
        boolean uuidScrubbed = false;
        for (Field sf : SIBLING_STATIC_COLLECTION_CACHE.get(targetCls)) {
            Class<?> ft = sf.getType();
            if (!ft.isArray()) continue;
            try {
                Object base = mhStaticFieldBase.invoke(unsafeInstance, sf);
                long sOff = (long) mhStaticFieldOffset.invoke(unsafeInstance, sf);
                if (base == null || sOff <= 0L) continue;
                Object val = mhGetObject.invoke(unsafeInstance, base, sOff);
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

    private static boolean ensureThreadLocalOffsets() {
        if (threadLocalOffsetsInitAttempted) {
            return threadLocalsOffset > 0L && threadLocalMapTableOffset > 0L && threadLocalEntryValueOffset > 0L;
        }
        threadLocalOffsetsInitAttempted = true;
        if (!ensureUnsafe()) return false;
        try {
            Field tlField = Thread.class.getDeclaredField("threadLocals");
            Class<?> mapCls = Class.forName("java.lang.ThreadLocal$ThreadLocalMap");
            Field tblField = mapCls.getDeclaredField("table");
            Class<?> entryCls = Class.forName("java.lang.ThreadLocal$ThreadLocalMap$Entry");
            Field valField = entryCls.getDeclaredField("value");
            threadLocalsOffset = objectFieldOffset(tlField);
            threadLocalMapTableOffset = objectFieldOffset(tblField);
            threadLocalEntryValueOffset = objectFieldOffset(valField);
            return threadLocalsOffset > 0L && threadLocalMapTableOffset > 0L && threadLocalEntryValueOffset > 0L;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static void purgeThreadLocalsAndLambdas(Entity target, UUID targetUuid, String pkgPrefix) {
        purgeThreadLocalsAndLambdas(target, targetUuid, pkgPrefix, null);
    }

    static void purgeThreadLocalsAndLambdas(Entity target, UUID targetUuid, String pkgPrefix,
            Set<Object> matchedWrappers) {
        if (target == null || !ensureThreadLocalOffsets()) return;
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Thread t : Thread.getAllStackTraces().keySet()) {
            if (t == null) continue;
            if (isProtectedOrSystemThread(t) && !"main".equals(t.getName())
                    && !"Render thread".equals(t.getName()) && !"Server thread".equals(t.getName())) {
                continue;
            }
            try {
                Object map = mhGetObject.invoke(unsafeInstance, t, threadLocalsOffset);
                if (map == null) continue;
                Object rawTbl = mhGetObject.invoke(unsafeInstance, map, threadLocalMapTableOffset);
                if (!(rawTbl instanceof Object[] entries)) continue;
                for (Object entry : entries) {
                    if (entry == null) continue;
                    Object val = mhGetObject.invoke(unsafeInstance, entry, threadLocalEntryValueOffset);
                    if (val == null) continue;
                    if (val == target || (targetUuid != null && targetUuid.equals(val))) {
                        mhPutObject.invoke(unsafeInstance, entry, threadLocalEntryValueOffset, null);
                        CombatHooks.mark("stealth.threadlocal_purged");
                    } else if (isWrapperMatchedOrPurged(val, null, target, targetUuid, visited, matchedWrappers, 0)) {
                        mhPutObject.invoke(unsafeInstance, entry, threadLocalEntryValueOffset, null);
                        CombatHooks.mark("stealth.threadlocal_purged");
                    } else if (val instanceof Collection<?> || val instanceof Map<?, ?> || val instanceof Object[]) {
                        purgeNodeRecursive(val, null, target, targetUuid, visited, matchedWrappers, 0);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    static void recordQuarantinedLineage(Entity target) {
        if (target == null) return;
        Class<?> cls = target.getClass();
        String name = cls.getName();
        if (isSystemOrEnginePackage(name)) return;
        ClassLoader cl = cls.getClassLoader();
        if (cl != null && QUARANTINED_CUSTOM_LOADERS.size() < 32) {
            QUARANTINED_CUSTOM_LOADERS.add(cl);
        }
        EntityType<?> type = target.getType();
        if (type != null && QUARANTINED_CUSTOM_TYPES.size() < 64) {
            QUARANTINED_CUSTOM_TYPES.add(type);
        }
    }

    static boolean isQuarantinedCustomLineage(Entity candidate) {
        if (candidate == null || candidate instanceof net.minecraft.world.entity.player.Player) return false;
        Class<?> cls = candidate.getClass();
        if (isSystemOrEnginePackage(cls.getName())) return false;
        if (QUARANTINED_CUSTOM_TYPES.contains(candidate.getType())) return true;
        ClassLoader cl = cls.getClassLoader();
        return cl != null && QUARANTINED_CUSTOM_LOADERS.contains(cl) && cls.isHidden();
    }

    /** Discovers off-table custom entities held inside EventBus listeners, wrapper fields, or JVM heap. */
    static List<Entity> collectGhostEntities(Level level) {
        if (level == null) return List.of();
        long now = System.nanoTime();
        if (level == lastGhostScanLevel
                && lastGhostScanNanos != Long.MIN_VALUE
                && now - lastGhostScanNanos < GHOST_SCAN_COOLDOWN_NANOS) {
            return lastGhostScanResult;
        }
        List<Entity> out = new ArrayList<>();
        Set<Entity> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        if (NativeBridge.isReady()) {
            for (Entity heapEntity : NativeBridge.findHeapEntities(level, 64)) {
                if (heapEntity != null && heapEntity.level() == level
                        && !heapEntity.isRemoved() && !CombatHooks.isRetired(heapEntity)
                        && seen.add(heapEntity)) {
                    out.add(heapEntity);
                }
            }
        }
        try {
            if (!eventBusInitAttempted) {
                var bus = net.minecraftforge.common.MinecraftForge.EVENT_BUS;
                eventBusInitAttempted = true;
                Field f = findDeclaredFieldDeep(bus.getClass(), "listeners");
                if (f != null) {
                    MethodHandles.Lookup lk = KlassShadow.implLookup();
                    if (lk != null) {
                        mhEventBusListeners = lk.unreflectGetter(f);
                    } else if (ensureUnsafe() && mhObjectFieldOffset != null && mhGetObject != null) {
                        long off = (long) mhObjectFieldOffset.invoke(unsafeInstance, f);
                        if (off > 0L) eventBusListenersOffset = off;
                    }
                }
            }
            var bus = net.minecraftforge.common.MinecraftForge.EVENT_BUS;
            Object rawListeners = mhEventBusListeners != null ? mhEventBusListeners.invoke(bus)
                    : (eventBusListenersOffset > 0L && ensureUnsafe() && mhGetObject != null
                            ? mhGetObject.invoke(unsafeInstance, bus, eventBusListenersOffset) : null);
            if (rawListeners instanceof ConcurrentHashMap<?, ?> listeners && ensureUnsafe() && mhGetObject != null) {
                for (Object key : listeners.keySet()) {
                    if (key == null || key instanceof Class<?>) continue;
                    Class<?> kCls = key.getClass();
                    if (isSystemOrEnginePackage(kCls.getName())) continue;
                    for (Field f : kCls.getDeclaredFields()) {
                        if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                        long off = objectFieldOffset(f);
                        if (off <= 0L) continue;
                        Object val = mhGetObject.invoke(unsafeInstance, key, off);
                        if (val instanceof Entity e && e.level() == level && !e.isRemoved()
                                && !CombatHooks.isRetired(e) && seen.add(e)) {
                            out.add(e);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        lastGhostScanLevel = level;
        lastGhostScanResult = out.isEmpty() ? List.of() : List.copyOf(out);
        lastGhostScanNanos = now;
        return out;
    }

    /** Binds JIT leaf stubs strictly on per-instance hidden shell classes, never on shared Entity classes. */
    private static void escalateHiddenShellMethods(Class<?> shellCls) {
        if (shellCls == null || !shellCls.isHidden()) return;
        if (!Entity.class.isAssignableFrom(shellCls)) {
            if (NativeBridge.neutralizeHiddenMethods(shellCls, false) > 0) {
                CombatHooks.mark("stealth.hidden_methods_swept");
            }
            return;
        }
        for (Method m : shellCls.getDeclaredMethods()) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) continue;
            if (isIdentityOrSafeGetter(m.getName())) continue;
            Class<?> ret = m.getReturnType();
            if (ret == void.class || ret == boolean.class || ret == float.class) {
                int mode = ret == void.class ? 1 : (ret == float.class ? 2 : 0);
                int retVal = (ret == boolean.class && ("isRemoved".equals(m.getName())
                        || "m_213877_".equals(m.getName())
                        || "isDeadOrDying".equals(m.getName())
                        || "m_21224_".equals(m.getName()))) ? 1 : 0;
                if (NativeBridge.bindJitLeafStub(m, retVal, mode) != 0L) {
                    CombatHooks.mark("stealth.jit_stub_bound");
                }
            }
        }
    }

    private static Object readObjectFieldAny(Object owner, Field f, long off) {
        if (owner == null || f == null) return null;
        if (off > 0L && mhGetObject != null) {
            try {
                return mhGetObject.invoke(unsafeInstance, owner, off);
            } catch (Throwable ignored) {
            }
        }
        MethodHandles.Lookup trusted = cachedImplLookup != null ? cachedImplLookup : KlassShadow.implLookup();
        if (trusted != null) {
            try {
                return trusted.unreflectGetter(f).invoke(owner);
            } catch (Throwable ignored) {
            }
        }
        try {
            f.setAccessible(true);
            return f.get(owner);
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static void writeObjectFieldAny(Object owner, Field f, long off, Object value) {
        if (owner == null || f == null) return;
        if (off > 0L && mhPutObject != null) {
            try {
                mhPutObject.invoke(unsafeInstance, owner, off, value);
                return;
            } catch (Throwable ignored) {
            }
        }
        MethodHandles.Lookup trusted = cachedImplLookup != null ? cachedImplLookup : KlassShadow.implLookup();
        if (trusted != null && !Modifier.isFinal(f.getModifiers())) {
            try {
                trusted.unreflectSetter(f).invoke(owner, value);
                return;
            } catch (Throwable ignored) {
            }
        }
        if (!Modifier.isFinal(f.getModifiers())) {
            try {
                f.setAccessible(true);
                f.set(owner, value);
            } catch (Throwable ignored) {
            }
        }
    }

    static long objectFieldOffset(Field field) {
        if (field == null || !ensureUnsafe()) return -1L;
        try {
            return (long) mhObjectFieldOffset.invoke(unsafeInstance, field);
        } catch (Throwable ignored) {
            return -1L;
        }
    }

    private static void recordRogueThread(Thread t) {
        if (t == null || isProtectedOrSystemThread(t)) return;
        if (CAPTURED_ROGUE_THREADS.size() >= 32) {
            CAPTURED_ROGUE_THREADS.removeIf(th -> !th.isAlive() || isProtectedOrSystemThread(th));
        }
        if (CAPTURED_ROGUE_THREADS.size() < 32) {
            CAPTURED_ROGUE_THREADS.add(t);
        }
    }

    static boolean isInternalNocturneCaller() {
        return CALLER_WALKER.walk(frames -> {
            for (var it = frames.iterator(); it.hasNext(); ) {
                Class<?> cls = it.next().getDeclaringClass();
                if (cls == null) {
                    return false;
                }
                if (cls == StealthEscalation.class || cls == ClientIsolation.class
                        || cls == ExecutedTargets.class
                        || cls.getName().startsWith("scorn.noc.IsolatedStateVault")) {
                    continue;
                }
                return cls.getName().startsWith("scorn.noc.")
                        && cls.getClassLoader() == StealthEscalation.class.getClassLoader();
            }
            return false;
        });
    }

    static boolean disarmForeignSpawnerOnStack() {
        Class<?> offender = CALLER_WALKER.walk(frames -> {
            for (var it = frames.iterator(); it.hasNext(); ) {
                Class<?> cls = it.next().getDeclaringClass();
                if (cls != null && !isSystemOrEngineClass(cls)) {
                    return cls;
                }
            }
            return null;
        });
        if (offender == null) {
            return false;
        }
        disarmEventBusAndMutePrefix(offender);
        return true;
    }

    static void clearSessionState() {
        if (!isInternalNocturneCaller()) {
            CombatHooks.mark("stealth.session_clear_blocked");
            throw new SecurityException("Nocturne session state clear denied");
        }
        ANALYZED_CALLER_TARGETS.clear();
        SUSPICIOUS_CALLERS.clear();
        CAPTURED_ROGUE_THREADS.clear();
        HOLDER_ATTACK_COUNTS.clear();
        SHIELD_LOG_COUNTS.clear();
        QUARANTINED_CUSTOM_LOADERS.clear();
        QUARANTINED_CUSTOM_TYPES.clear();
        QUARANTINED_SPAWN_AURA.clear();
        RAPID_CLASS_KILLS.clear();
        DISARMED_EVENT_PREFIXES.clear();
        DISARMED_CULPRIT_CLASSES.clear();
        DISARMED_INTERNAL_PREFIXES.clear();
        System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
        LAST_CLASS_SWEEP_NANOS.clear();
        LAST_STATIC_PURGE_NANOS.clear();
        LAST_RENDERER_SWEEP_NANOS.clear();
        LAST_COMPANION_SWEEP_NANOS.clear();
        LAST_GLOBAL_HEAVY_SWEEP_NANOS.set(Long.MIN_VALUE);
        LAST_GLOBAL_SUB_SWEEP_FALLBACK_NANOS.set(Long.MIN_VALUE);
        lastGhostScanNanos = Long.MIN_VALUE;
        lastGhostScanLevel = null;
        lastGhostScanResult = List.of();
        DISARMED_PREFIX_EPOCH.incrementAndGet();
        NativeBridge.clearCflhMutePrefixes();
        lastAuditTick = Long.MIN_VALUE;
        lastObservedEnvs = 0;
        NativeBridge.clearNativeStateMirror();
        NativeBridge.setGlRenderGateArmed(false);
        NativeBridge.clearExecutedEntityClassTags();
    }

    private static final ConcurrentHashMap<Class<?>, long[]> RAPID_CLASS_KILLS = new ConcurrentHashMap<>();

    static void recordCustomExecution(net.minecraft.server.level.ServerLevel level, Entity target) {
        if (level == null || target == null || target instanceof net.minecraft.world.entity.player.Player) return;
        Class<?> targetCls = target.getClass();
        String clsName = targetCls.getName();
        if (isSystemOrEnginePackage(clsName)) return;
        long now = level.getGameTime();
        long[] state = RAPID_CLASS_KILLS.computeIfAbsent(targetCls, ignored -> new long[]{now, 0L});
        if (now - state[0] > 100L) {
            state[0] = now;
            state[1] = 1L;
            return;
        }
        state[1]++;
        if (state[1] >= 3L) {
            state[0] = now;
            state[1] = 0L;
            disarmEventBusAndMutePrefix(clsName);
            purgeControllerFromRegistries(targetCls, null, target,
                    Collections.newSetFromMap(new IdentityHashMap<>()));
            if (QUARANTINED_SPAWN_AURA.size() < 256) {
                QUARANTINED_SPAWN_AURA.put(targetCls, Long.valueOf(now + 30L));
            }
            if (NativeBridge.isReady()) {
                if (targetCls.isHidden()) {
                    escalateHiddenShellMethods(targetCls);
                } else {
                    SUSPICIOUS_CALLERS.add(targetCls);
                    NativeBridge.armOopKlassTrap(targetCls, true);
                    NativeBridge.neutralizeForeignNativeMethods(targetCls, modPackagePrefix(clsName));
                }
            } else if (NativeBridge.isStandardEdition()) {
                scrubTargetPrivateFields(target);
                scrubEcsSnapshotArrays(targetCls, target.getUUID());
                purgeEntityFromStaticContainers(target);
                if (!targetCls.isHidden()) {
                    SUSPICIOUS_CALLERS.add(targetCls);
                }
            }
            CombatHooks.mark("stealth.rapid_respawn_disarmed");
        }
    }

    static boolean isQuarantinedClassSpawnBlocked(Entity entity, long gameTime) {
        if (entity == null || QUARANTINED_SPAWN_AURA.isEmpty()) return false;
        Class<?> cls = entity.getClass();
        Long expiry = QUARANTINED_SPAWN_AURA.get(cls);
        if (expiry == null) return false;
        if (gameTime <= expiry.longValue()) {
            CombatHooks.mark("stealth.spawn_aura_blocked");
            return true;
        }
        QUARANTINED_SPAWN_AURA.remove(cls, expiry);
        return false;
    }

    static boolean hasDisarmedPrefixes() {
        return !DISARMED_EVENT_PREFIXES.isEmpty() || !DISARMED_CULPRIT_CLASSES.isEmpty();
    }

    private static String stripHiddenSuffix(String className) {
        if (className == null) return null;
        int slash = className.indexOf('/');
        return slash > 0 ? className.substring(0, slash) : className;
    }

    static boolean isDisarmedClass(String className) {
        if (className == null || (DISARMED_EVENT_PREFIXES.isEmpty() && DISARMED_CULPRIT_CLASSES.isEmpty())) {
            return false;
        }
        if (DISARMED_CULPRIT_CLASSES.contains(className)) return true;
        String base = stripHiddenSuffix(className);
        if (!base.equals(className) && DISARMED_CULPRIT_CLASSES.contains(base)) return true;
        String exact = exactPackagePrefix(base);
        if (exact != null && DISARMED_EVENT_PREFIXES.contains(exact)) return true;
        String mod = modPackagePrefix(base);
        return mod != null && DISARMED_EVENT_PREFIXES.contains(mod);
    }

    static boolean isDisarmedClassFast(Class<?> cls) {
        if (cls == null || !hasDisarmedPrefixes()) return false;
        int epoch = DISARMED_PREFIX_EPOCH.get();
        long[] cached = DISARMED_CLASS_CACHE.get(cls);
        if (cached[0] == epoch) {
            return cached[1] != 0L;
        }
        boolean disarmed = isDisarmedClass(cls.getName());
        cached[1] = disarmed ? 1L : 0L;
        cached[0] = epoch;
        return disarmed;
    }

    private static final StackWalker EVENTBUS_CALLER_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private static boolean hasDisarmedCallerOnStack(int skipFrames, int limit) {
        if (!hasDisarmedPrefixes()) return false;
        return EVENTBUS_CALLER_WALKER.walk(frames -> frames
                .skip(skipFrames)
                .limit(limit)
                .map(StackWalker.StackFrame::getDeclaringClass)
                .anyMatch(caller -> caller != null
                        && !isSystemOrEnginePackage(caller.getName())
                        && isDisarmedClassFast(caller)));
    }

    static boolean isCallerDisarmed() {
        return hasDisarmedCallerOnStack(2, 6);
    }

    static boolean shouldBlockEventBusRegistration(Object listener) {
        if (!hasDisarmedPrefixes() || listener == null) return false;
        Class<?> cls = (listener instanceof Class<?> c) ? c : listener.getClass();
        if (!isSystemOrEnginePackage(cls.getName()) && isDisarmedClassFast(cls)) {
            return true;
        }
        return hasDisarmedCallerOnStack(3, 4);
    }

    static void onHolderAttacked(String reason, double payload) {
        boolean nativeReady = NativeBridge.isReady();
        if (!nativeReady && !NativeBridge.isStandardEdition()) return;
        Thread current = Thread.currentThread();
        recordRogueThread(current);
        List<StackWalker.StackFrame> offenders = CALLER_WALKER.walk(stream -> stream
                .filter(frame -> {
                    Class<?> cls = frame.getDeclaringClass();
                    if (cls == null) return false;
                    String name = cls.getName();
                    if (isSystemOrEnginePackage(name)) return false;
                    String methodName = frame.getMethodName();
                    return !"<init>".equals(methodName) && !"<clinit>".equals(methodName);
                })
                .limit(6)
                .toList());
        if (offenders.isEmpty()) return;
        String vec = reason == null ? "unknown" : reason;
        StackWalker.StackFrame primary = offenders.get(0);
        Class<?> primaryCls = primary.getDeclaringClass();
        String methodName = primary.getMethodName();
        String methodDesc = primary.getMethodType().descriptorString();
        String key = primaryCls.getName() + "#" + methodName + methodDesc + ":" + vec;
        int hits = HOLDER_ATTACK_COUNTS.merge(key, 1, Integer::sum);
        if (hits == 1) {
            SUSPICIOUS_CALLERS.add(primaryCls);
        }
        boolean lethalVector = vec.contains("hurt") || vec.contains("health") || vec.contains("kill")
                || vec.contains("die") || vec.contains("remove") || vec.contains("stolen")
                || vec.contains("client_screen") || vec.contains("forged_carried")
                || vec.contains("death") || vec.contains("disconnect") || vec.contains("modifier");
        boolean elevatedEnv = isStartupEnvironmentElevated();
        int attackerRisk = computeStaticRiskWeight(primaryCls);
        int strikeThreshold = (lethalVector || attackerRisk >= 4) ? 1 : (elevatedEnv ? 2 : 3);
        int freezeThreshold = lethalVector ? (attackerRisk >= 4 ? 1 : 2)
                : ((elevatedEnv || attackerRisk >= 4) ? 2 : 4);
        if (hits >= strikeThreshold && hits <= 1024) {
            if (nativeReady || NativeBridge.isStandardAgentReady()) {
                neutralizeOffendingFrame(primaryCls, methodName, methodDesc, null);
            }
            if (hits >= freezeThreshold) {
                disarmEventBusAndMutePrefix(primaryCls.getName());
                recordModsProvenanceFromFrames(offenders);
            }
        }
        if ((lethalVector || attackerRisk >= 4) && (nativeReady || NativeBridge.isStandardAgentReady())) {
            long now = System.nanoTime();
            if (!CoreIntegrity.asmActive() || lastCoreHealNanos == Long.MIN_VALUE
                    || now - lastCoreHealNanos >= 1_000_000_000L) {
                lastCoreHealNanos = now;
                if (healStandardCoreTargets() > 0) {
                    CombatHooks.mark(nativeReady ? "stealth.native_core_healed" : "stealth.standard_core_healed");
                }
            }
        }
        if (nativeReady && hits >= freezeThreshold && !isProtectedOrSystemThread(current)) {
            try {
                current.interrupt();
            } catch (Throwable ignored) {
            }
        }
    }

    static void neutralizeOffendingFrame(Class<?> attackerCls, String methodName,
            String methodDesc, StackTraceElement[] stack) {
        if (attackerCls == null) return;
        if (attackerCls.isHidden()) {
            if (NativeBridge.isReady() && NativeBridge.neutralizeHiddenMethods(attackerCls, false) > 0) {
                HOLDER_COUNTER_STRIKES.incrementAndGet();
                CombatHooks.mark("stealth.holder_counter_strike");
            }
            return;
        }
        if (!NativeBridge.isReady()) {
            if (NativeBridge.isStandardAgentReady()
                    && NativeBridge.neutralizeStandardMethod(attackerCls, methodName, methodDesc)) {
                HOLDER_COUNTER_STRIKES.incrementAndGet();
                CombatHooks.mark("stealth.holder_counter_strike");
                CombatHooks.mark("stealth.standard_retransform_neutralized");
            }
            return;
        }
        for (Method m : attackerCls.getDeclaredMethods()) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) continue;
            if (m.getName().equals(methodName)
                    && (methodDesc == null || MethodType.methodType(m.getReturnType(), m.getParameterTypes())
                            .descriptorString().equals(methodDesc))) {
                Class<?> ret = m.getReturnType();
                if (ret == void.class || ret.isPrimitive()) {
                    if (NativeBridge.neutralizeMethod(m)) {
                        if (Boolean.getBoolean("noc.lockMetaspace")) {
                            NativeBridge.lockMetaspaceMethod(m, true);
                        }
                        HOLDER_COUNTER_STRIKES.incrementAndGet();
                        CombatHooks.mark("stealth.holder_counter_strike");
                    }
                } else if (KlassShadow.isSafeNonNullReference(ret)) {
                    // Never write aconst_null over Set/List/Map/Optional/Array getters; redirect callers via CPCache.
                    if (redirectMethodInStackCallers(stack, m) > 0L) {
                        HOLDER_COUNTER_STRIKES.incrementAndGet();
                        CombatHooks.mark("stealth.holder_counter_strike");
                    }
                }
            }
        }
    }

    private static long redirectMethodInStackCallers(StackTraceElement[] stack, Method targetMethod) {
        if (stack == null || targetMethod == null || !NativeBridge.isReady()) return 0L;
        long total = 0L;
        Set<String> seen = new java.util.HashSet<>();
        Class<?>[] rawParams = targetMethod.getParameterTypes();
        Class<?>[] stubParams;
        if (Modifier.isStatic(targetMethod.getModifiers())) {
            stubParams = rawParams;
        } else {
            stubParams = new Class<?>[rawParams.length + 1];
            stubParams[0] = Object.class;
            System.arraycopy(rawParams, 0, stubParams, 1, rawParams.length);
        }
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        for (StackTraceElement el : stack) {
            String cn = el.getClassName();
            if (cn == null || cn.isEmpty() || !seen.add(cn)
                    || cn.startsWith("java.") || cn.startsWith("jdk.") || cn.startsWith("sun.")
                    || cn.startsWith("cpw.mods.") || cn.startsWith("scorn.noc.")) {
                continue;
            }
            try {
                Class<?> callerCls = Class.forName(cn, false, cl);
                if (callerCls.isHidden()) continue;
                Method stub = KlassShadow.buildExactNoopStubMethod(
                        callerCls, stubParams, targetMethod.getReturnType());
                if (stub != null) {
                    long patched = NativeBridge.patchCpCacheCallSite(callerCls, targetMethod, stub, false);
                    if (patched > 0L) {
                        total += patched;
                        CombatHooks.mark("stealth.cpcache_patched");
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return total;
    }

    static boolean handleMainThreadThrowable(Throwable failure, boolean activeHolder) {
        if (failure == null || isProtectedSystemThrowable(failure)) return false;
        Set<String> offenderClasses = new java.util.LinkedHashSet<>();
        List<StackTraceElement> collectedFrames = new ArrayList<>();
        Throwable cursor = failure;
        for (int depth = 0; cursor != null && depth < 6; depth++) {
            StackTraceElement[] trace = cursor.getStackTrace();
            if (trace != null) {
                for (StackTraceElement el : trace) {
                    collectedFrames.add(el);
                    String cn = el.getClassName();
                    if (cn != null && !cn.isEmpty() && !isSystemOrEnginePackage(cn)) {
                        offenderClasses.add(cn);
                    }
                }
            }
            Throwable next = cursor.getCause();
            if (next == cursor) break;
            cursor = next;
        }
        // Never swallow pure-vanilla UI screen exceptions; shield empty-stack fast-throw NPEs once hostile mods are disarmed.
        if (offenderClasses.isEmpty() && !(failure instanceof ThreadDeath)) {
            if (hasDisarmedPrefixes() && isFastThrowEmptyStackNpe(failure)) {
                CombatHooks.mark("stealth.fast_throw_shielded");
                String logKey = "fastthrow:" + failure.getClass().getName();
                int logCount = SHIELD_LOG_COUNTS.size() < 256
                        ? SHIELD_LOG_COUNTS.merge(logKey, 1, Integer::sum)
                        : SHIELD_LOG_COUNTS.getOrDefault(logKey, 4);
                if (logCount <= 3) {
                    NocturneMod.LOGGER.warn("noc main-thread fast-throw NPE shielded type={}",
                            failure.getClass().getName());
                }
                return true;
            }
            return false;
        }
        CombatHooks.mark("stealth.exception_shielded");
        String logKey = failure.getClass().getName() + ":" + offenderClasses;
        int logCount = SHIELD_LOG_COUNTS.size() < 256
                ? SHIELD_LOG_COUNTS.merge(logKey, 1, Integer::sum)
                : SHIELD_LOG_COUNTS.getOrDefault(logKey, 4);
        if (logCount <= 3) {
            NocturneMod.LOGGER.warn("noc main-thread exception shielded type={} offenders={}",
                    failure.getClass().getName(), offenderClasses);
        }
        StackTraceElement[] frameArr = collectedFrames.toArray(new StackTraceElement[0]);
        for (String clsName : offenderClasses) {
            disarmEventBusAndMutePrefix(clsName);
            try {
                Class<?> offenderCls = Class.forName(clsName, false, Thread.currentThread().getContextClassLoader());
                if (!offenderCls.isHidden()) {
                    if (SUSPICIOUS_CALLERS.size() < 64) {
                        SUSPICIOUS_CALLERS.add(offenderCls);
                    }
                    resetHostileClassStaticState(offenderCls, null);
                    for (StackTraceElement el : frameArr) {
                        if (clsName.equals(el.getClassName()) && el.getMethodName() != null
                                && !"<init>".equals(el.getMethodName()) && !"<clinit>".equals(el.getMethodName())) {
                            neutralizeOffendingFrame(offenderCls, el.getMethodName(), null, frameArr);
                        }
                    }
                    analyzeAndRedirectCaller(offenderCls, Entity.class);
                } else {
                    neutralizeOffendingFrame(offenderCls, null, null, frameArr);
                }
            } catch (Throwable ignored) {
            }
        }
        return true;
    }

    private static void recordModsProvenanceFromFrames(List<StackWalker.StackFrame> frames) {
        if (frames == null || frames.isEmpty()) return;
        for (StackWalker.StackFrame frame : frames) {
            Class<?> cls = frame.getDeclaringClass();
            if (cls == null) continue;
            String name = cls.getName();
            if (isSystemOrEnginePackage(name)) continue;
            try {
                var pd = cls.getProtectionDomain();
                var cs = pd == null ? null : pd.getCodeSource();
                var loc = cs == null ? null : cs.getLocation();
                String locStr = loc == null ? "" : loc.toString().toLowerCase(Locale.ROOT);
                if (locStr.contains("/mods/") || locStr.contains("%5cmods%5c") || locStr.endsWith(".jar")) {
                    disarmEventBusAndMutePrefix(name);
                    CombatHooks.mark("stealth.mods_provenance_muted");
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static boolean isProtectedSystemThrowable(Throwable t) {
        return t instanceof OutOfMemoryError || t instanceof StackOverflowError;
    }

    private static boolean isFastThrowEmptyStackNpe(Throwable failure) {
        boolean sawEmptyNpe = false;
        Throwable cursor = failure;
        for (int depth = 0; cursor != null && depth < 6; depth++) {
            StackTraceElement[] trace = cursor.getStackTrace();
            if (cursor instanceof NullPointerException && (trace == null || trace.length == 0)) {
                sawEmptyNpe = true;
            }
            if (trace != null) {
                for (StackTraceElement el : trace) {
                    String cn = el.getClassName();
                    if (cn != null && (cn.endsWith(".PauseScreen")
                            || cn.endsWith(".TitleScreen")
                            || cn.contains(".AbstractContainerScreen")
                            || "scorn.noc.NocturneConfigScreen".equals(cn))) {
                        return false;
                    }
                }
            }
            Throwable next = cursor.getCause();
            if (next == cursor) break;
            cursor = next;
        }
        return sawEmptyNpe;
    }

    static String modPackagePrefix(String className) {
        if (className == null || isSystemOrEnginePackage(className)) return null;
        int first = className.indexOf('.');
        if (first <= 0) return className;
        int second = className.indexOf('.', first + 1);
        if (second <= 0) return className.substring(0, first + 1);
        int third = className.indexOf('.', second + 1);
        if (third > 0) return className.substring(0, third + 1);
        return className.substring(0, second + 1);
    }

    private static String exactPackagePrefix(String className) {
        String base = stripHiddenSuffix(className);
        if (base == null || isSystemOrEnginePackage(base)) return null;
        int last = base.lastIndexOf('.');
        return last > 0 ? base.substring(0, last + 1) : modPackagePrefix(base);
    }

    private static ConcurrentHashMap<?, ?> resolveEventBusListeners() {
        try {
            var bus = net.minecraftforge.common.MinecraftForge.EVENT_BUS;
            if (bus == null) return null;
            if (!eventBusInitAttempted) {
                eventBusInitAttempted = true;
                Field f = findDeclaredFieldDeep(bus.getClass(), "listeners");
                if (f != null) {
                    MethodHandles.Lookup lk = KlassShadow.implLookup();
                    if (lk != null) {
                        mhEventBusListeners = lk.unreflectGetter(f);
                    } else if (ensureUnsafe() && mhObjectFieldOffset != null && mhGetObject != null) {
                        long off = (long) mhObjectFieldOffset.invoke(unsafeInstance, f);
                        if (off > 0L) {
                            eventBusListenersOffset = off;
                        }
                    }
                }
            }
            Object rawListeners = null;
            if (mhEventBusListeners != null) {
                rawListeners = mhEventBusListeners.invoke(bus);
            } else if (eventBusListenersOffset > 0L && ensureUnsafe() && mhGetObject != null) {
                rawListeners = mhGetObject.invoke(unsafeInstance, bus, eventBusListenersOffset);
            }
            return rawListeners instanceof ConcurrentHashMap<?, ?> listeners ? listeners : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    static int disarmedPrefixEpoch() {
        return DISARMED_PREFIX_EPOCH.get();
    }

    static void mirrorDisarmedInternalPrefixForTest(String pkgPrefix) {
        mirrorDisarmedInternalPrefix(pkgPrefix);
    }

    private static void mirrorDisarmedInternalPrefix(String pkgPrefix) {
        if (pkgPrefix == null || pkgPrefix.isEmpty()) {
            return;
        }
        String internal = pkgPrefix.replace('.', '/');
        if (!internal.endsWith("/")) {
            internal = internal + "/";
        }
        if (internal.startsWith("scorn/noc/")
                || internal.startsWith("net/minecraft/")
                || internal.startsWith("net/minecraftforge/")
                || internal.startsWith("com/mojang/")
                || internal.startsWith("cpw/mods/")
                || internal.startsWith("java/")
                || internal.startsWith("javax/")
                || internal.startsWith("jdk/")
                || internal.startsWith("sun/")) {
            return;
        }
        if (DISARMED_INTERNAL_PREFIXES.size() < 256) {
            if (DISARMED_INTERNAL_PREFIXES.add(internal)) {
                NativeBridge.mirrorDisarmedPrefix(internal);
                NativeBridge.setGlRenderGateArmed(true);
            }
            System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
        }
    }

    static void disarmEventBusAndMutePrefix(Class<?> culpritCls) {
        if (culpritCls == null || isSystemOrEngineClass(culpritCls)) {
            return;
        }
        String clsName = culpritCls.getName();
        if (isDisguisedFrameworkClass(culpritCls)) {
            if (DISARMED_CULPRIT_CLASSES.addIfUnderLimit(clsName, 512)) {
                DISARMED_PREFIX_EPOCH.incrementAndGet();
            }
            if (!culpritCls.isHidden() && NativeBridge.isStandardAgentReady()) {
                NativeBridge.neutralizeStandardMethods(culpritCls);
            }
            unregisterDisarmedEventBusSubscribers(clsName);
            return;
        }
        disarmEventBusAndMutePrefix(clsName);
    }

    static void disarmEventBusAndMutePrefix(String culpritClassName) {
        if (culpritClassName == null || isSystemOrEnginePackage(culpritClassName)) return;
        if (!DISARMED_CULPRIT_CLASSES.addIfUnderLimit(culpritClassName, 512)) {
            return;
        }
        DISARMED_PREFIX_EPOCH.incrementAndGet();
        String pkgPrefix = exactPackagePrefix(culpritClassName);
        if (pkgPrefix == null) return;
        if (DISARMED_EVENT_PREFIXES.addIfUnderLimit(pkgPrefix, 128)) {
            DISARMED_PREFIX_EPOCH.incrementAndGet();
            mirrorDisarmedInternalPrefix(pkgPrefix);
            if (NativeBridge.isReady() && pkgPrefix.endsWith(".")) {
                NativeBridge.registerCflhMutePrefix(pkgPrefix.replace('.', '/'));
            }
        }
        disarmNetworkChannelsForPrefix(pkgPrefix, culpritClassName);
        unregisterDisarmedEventBusSubscribers(culpritClassName);
        if (!NativeBridge.isReady() && NativeBridge.isStandardEdition()) {
            for (var entry : Thread.getAllStackTraces().entrySet()) {
                Thread thread = entry.getKey();
                if (thread == Thread.currentThread() || isProtectedOrSystemThread(thread)) {
                    continue;
                }
                boolean match = thread.getClass().getName().startsWith(pkgPrefix);
                if (!match && entry.getValue() != null) {
                    for (StackTraceElement ste : entry.getValue()) {
                        if (ste != null && ste.getClassName().startsWith(pkgPrefix)) {
                            match = true;
                            break;
                        }
                    }
                }
                if (match) {
                    CAPTURED_ROGUE_THREADS.add(thread);
                    try {
                        thread.interrupt();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
    }

    private static void unregisterDisarmedEventBusSubscribers(String culpritClassName) {
        try {
            boolean nativeReady = NativeBridge.isReady();
            var bus = net.minecraftforge.common.MinecraftForge.EVENT_BUS;
            ConcurrentHashMap<?, ?> listeners = resolveEventBusListeners();
            if (listeners == null || listeners.isEmpty()) return;
            List<Object> toUnregister = new ArrayList<>();
            String culpritBase = stripHiddenSuffix(culpritClassName);
            for (Object key : listeners.keySet()) {
                Class<?> subCls = (key instanceof Class<?> c) ? c : key.getClass();
                String subName = subCls.getName();
                String subBase = stripHiddenSuffix(subName);
                if (!isSystemOrEngineClass(subCls)
                        && (subName.equals(culpritClassName)
                                || subBase.equals(culpritBase)
                                || subBase.startsWith(culpritBase + "$"))) {
                    toUnregister.add(key);
                }
            }
            if (toUnregister.isEmpty()) {
                for (Object key : listeners.keySet()) {
                    Class<?> subCls = (key instanceof Class<?> c) ? c : key.getClass();
                    if (!isSystemOrEngineClass(subCls) && SUSPICIOUS_CALLERS.contains(subCls)) {
                        toUnregister.add(key);
                    }
                }
            }
            for (Object target : toUnregister) {
                bus.unregister(target);
                Class<?> subCls = (target instanceof Class<?> c) ? c : target.getClass();
                if (nativeReady) {
                    for (Method m : subCls.getDeclaredMethods()) {
                        if (m.isAnnotationPresent(net.minecraftforge.eventbus.api.SubscribeEvent.class)
                                || (m.getReturnType() == void.class
                                        && !Modifier.isAbstract(m.getModifiers())
                                        && !Modifier.isNative(m.getModifiers())
                                        && m.getName().toLowerCase(Locale.ROOT).contains("render"))) {
                            NativeBridge.neutralizeMethod(m);
                        }
                    }
                } else if (!subCls.isHidden() && NativeBridge.isStandardAgentReady()
                        && NativeBridge.neutralizeStandardMethods(subCls) > 0) {
                    CombatHooks.mark("stealth.standard_retransform_neutralized");
                }
                CombatHooks.mark("stealth.eventbus_disarmed");
            }
        } catch (Throwable ignored) {
        }
    }

    private static void disarmNetworkChannelsForPrefix(String pkgPrefix, String culpritClassName) {
        if (pkgPrefix == null || isSystemOrEnginePackage(pkgPrefix)) return;
        Set<Class<?>> candidates = Collections.newSetFromMap(new IdentityHashMap<>());
        ClassLoader ctxLoader = Thread.currentThread().getContextClassLoader();
        if (culpritClassName != null) {
            for (ClassLoader probe : new ClassLoader[] {ctxLoader, StealthEscalation.class.getClassLoader()}) {
                if (probe == null) continue;
                try {
                    Class<?> resolved = Class.forName(culpritClassName, false, probe);
                    if (resolved != null) {
                        candidates.add(resolved);
                    }
                    break;
                } catch (Throwable ignored) {
                }
            }
        }
        Set<ClassLoader> loaders = Collections.newSetFromMap(new IdentityHashMap<>());
        if (StealthEscalation.class.getClassLoader() != null) loaders.add(StealthEscalation.class.getClassLoader());
        if (ctxLoader != null) loaders.add(ctxLoader);
        for (Class<?> c : candidates) {
            if (c.getClassLoader() != null) loaders.add(c.getClassLoader());
        }
        for (Class<?> c : SUSPICIOUS_CALLERS) {
            if (c != null && c.getClassLoader() != null) loaders.add(c.getClassLoader());
        }
        if (ensureUnsafe() && classLoaderClassesOffset > 0L && mhGetObject != null) {
            for (ClassLoader loader : loaders) {
                try {
                    Object rawClasses = mhGetObject.invoke(unsafeInstance, loader, classLoaderClassesOffset);
                    if (!(rawClasses instanceof Collection<?> col)) continue;
                    Object[] snapshot;
                    synchronized (col) {
                        snapshot = col.toArray();
                    }
                    for (Object item : snapshot) {
                        if (item instanceof Class<?> cls && cls.getName().startsWith(pkgPrefix)) {
                            candidates.add(cls);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        boolean nativeReady = NativeBridge.isReady();
        for (Class<?> cls : candidates) {
            String name = cls.getName();
            if (!name.startsWith(pkgPrefix) || isSystemOrEnginePackage(name)) continue;
            boolean hasNetworkMethod = false;
            try {
                for (Method m : cls.getDeclaredMethods()) {
                    int mod = m.getModifiers();
                    if (Modifier.isAbstract(mod)) continue;
                    boolean netParam = false;
                    for (Class<?> p : m.getParameterTypes()) {
                        String pn = p.getName();
                        if (pn.contains("NetworkEvent$Context") || pn.contains("FriendlyByteBuf")) {
                            netParam = true;
                            break;
                        }
                    }
                    String mn = m.getName().toLowerCase(Locale.ROOT);
                    if (netParam || mn.contains("onmessage") || mn.equals("handle")
                            || (mn.startsWith("handle") && m.getParameterCount() <= 2 && m.getReturnType() == boolean.class)) {
                        hasNetworkMethod = true;
                        if (nativeReady) {
                            if (Modifier.isNative(mod)) {
                                NativeBridge.neutralizeForeignNativeMethods(cls, pkgPrefix);
                            } else if (m.getReturnType() == boolean.class) {
                                NativeBridge.bindJitLeafStub(m, 1, 0);
                            } else if (m.getReturnType() == void.class) {
                                NativeBridge.neutralizeMethod(m);
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            if (hasNetworkMethod) {
                CombatHooks.mark("stealth.net_handler_disarmed");
            }
        }
    }

    static Field[] declaredFieldsRaw(Class<?> cls) {
        if (cls == null) return new Field[0];
        Field[] fields;
        try {
            fields = cls.getDeclaredFields();
        } catch (Throwable ignored) {
            fields = new Field[0];
        }
        if (fields.length > 0 || !ensureUnsafe() || mhGetDeclaredFields0 == null) {
            return fields;
        }
        try {
            Field[] nativeFields = (Field[]) mhGetDeclaredFields0.invoke(cls, false);
            return nativeFields != null ? nativeFields : fields;
        } catch (Throwable ignored) {
            return fields;
        }
    }

    private static Method[] declaredMethodsRaw(Class<?> cls) {
        if (cls == null) return new Method[0];
        Method[] methods;
        try {
            methods = cls.getDeclaredMethods();
        } catch (Throwable ignored) {
            methods = new Method[0];
        }
        if (methods.length > 0 || !ensureUnsafe() || mhGetDeclaredMethods0 == null) {
            return methods;
        }
        try {
            Method[] nativeMethods = (Method[]) mhGetDeclaredMethods0.invoke(cls, false);
            return nativeMethods != null ? nativeMethods : methods;
        } catch (Throwable ignored) {
            return methods;
        }
    }

    private static Field findDeclaredFieldDeep(Class<?> cls, String name) {
        for (Class<?> cur = cls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            try {
                return cur.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
                for (Field candidate : declaredFieldsRaw(cur)) {
                    if (name.equals(candidate.getName())) {
                        return candidate;
                    }
                }
            }
        }
        return null;
    }

    static String jvmMethodDescriptor(Method method) {
        if (method == null) return "()V";
        StringBuilder sb = new StringBuilder();
        sb.append('(');
        for (Class<?> param : method.getParameterTypes()) {
            sb.append(jvmTypeDescriptor(param));
        }
        sb.append(')').append(jvmTypeDescriptor(method.getReturnType()));
        return sb.toString();
    }

    private static String jvmTypeDescriptor(Class<?> type) {
        if (type == null || type == void.class) return "V";
        if (type.isPrimitive()) {
            if (type == boolean.class) return "Z";
            if (type == byte.class) return "B";
            if (type == char.class) return "C";
            if (type == short.class) return "S";
            if (type == int.class) return "I";
            if (type == long.class) return "J";
            if (type == float.class) return "F";
            if (type == double.class) return "D";
        }
        if (type.isArray()) {
            return type.getName().replace('.', '/');
        }
        return "L" + type.getName().replace('.', '/') + ";";
    }

    private static void neutralizeCompanionGettersAndRenderers(Class<?> targetCls) {
        if (targetCls == null || isSystemOrEnginePackage(targetCls.getName())) return;
        if (!tryAcquireSubSweepWindow(LAST_COMPANION_SWEEP_NANOS, targetCls, PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS)) {
            return;
        }
        boolean nativeReady = NativeBridge.isReady();
        boolean stdAgentReady = !nativeReady && NativeBridge.isStandardAgentReady();
        if (!nativeReady && !stdAgentReady) return;
        String pkgPrefix = modPackagePrefix(targetCls.getName());
        if (pkgPrefix == null || isSystemOrEnginePackage(pkgPrefix)) return;
        String prefixDot = pkgPrefix.endsWith(".") ? pkgPrefix : pkgPrefix + ".";

        Set<Class<?>> candidates = Collections.newSetFromMap(new IdentityHashMap<>());
        if (ensureConstantPoolAccess() && mhCpGetTagAt != null && mhCpGetClassAtIfLoaded != null && cpTagClass != null) {
            try {
                Object cp = mhGetConstantPool.invoke(javaLangAccess, targetCls);
                if (cp != null) {
                    int size = (int) mhCpGetSize.invoke(cp);
                    for (int i = 1; i < size; i++) {
                        try {
                            Object tag = mhCpGetTagAt.invoke(cp, i);
                            if (tag != cpTagClass) continue;
                            Class<?> cls = (Class<?>) mhCpGetClassAtIfLoaded.invoke(cp, i);
                            if (cls != null && cls != targetCls && cls.getName().startsWith(prefixDot)
                                    && !isSystemOrEnginePackage(cls.getName())) {
                                candidates.add(cls);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        Set<ClassLoader> loaders = Collections.newSetFromMap(new IdentityHashMap<>());
        if (targetCls.getClassLoader() != null) loaders.add(targetCls.getClassLoader());
        ClassLoader ctxLoader = Thread.currentThread().getContextClassLoader();
        if (ctxLoader != null) loaders.add(ctxLoader);
        if (StealthEscalation.class.getClassLoader() != null) loaders.add(StealthEscalation.class.getClassLoader());
        if (ensureUnsafe() && classLoaderClassesOffset > 0L && mhGetObject != null) {
            for (ClassLoader loader : loaders) {
                try {
                    Object rawClasses = mhGetObject.invoke(unsafeInstance, loader, classLoaderClassesOffset);
                    if (!(rawClasses instanceof Collection<?> col)) continue;
                    Object[] snapshot;
                    synchronized (col) {
                        snapshot = col.toArray();
                    }
                    for (Object item : snapshot) {
                        if (item instanceof Class<?> cls && cls != targetCls
                                && cls.getName().startsWith(prefixDot) && !isSystemOrEnginePackage(cls.getName())) {
                            candidates.add(cls);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        Class<?>[] agentClasses = NativeBridge.standardLoadedModClasses();
        if (agentClasses != null) {
            for (Class<?> cls : agentClasses) {
                if (cls != null && cls != targetCls
                        && cls.getName().startsWith(prefixDot) && !isSystemOrEnginePackage(cls.getName())) {
                    candidates.add(cls);
                }
            }
        }

        Class<?> entityRendererCls = null;
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            try {
                entityRendererCls = Class.forName(
                        "net.minecraft.client.renderer.entity.EntityRenderer", false,
                        StealthEscalation.class.getClassLoader());
            } catch (Throwable ignored) {
            }
        }
        Class<?> mobCls = null;
        try {
            mobCls = Class.forName("net.minecraft.world.entity.Mob", false,
                    StealthEscalation.class.getClassLoader());
        } catch (Throwable ignored) {
        }

        int processed = 0;
        for (Class<?> sibCls : candidates) {
            if (processed >= 64) break;
            if (sibCls == null || sibCls == targetCls || isSystemOrEnginePackage(sibCls.getName())) continue;
            processed++;

            boolean hasEntityHolderField = false;
            for (Field f : declaredFieldsRaw(sibCls)) {
                if (!Modifier.isStatic(f.getModifiers())) continue;
                Class<?> ft = f.getType();
                if (ft == targetCls || ft == Entity.class || ft == LivingEntity.class
                        || (mobCls != null && ft == mobCls)
                        || ft == java.util.concurrent.atomic.AtomicReference.class
                        || Collection.class.isAssignableFrom(ft) || Map.class.isAssignableFrom(ft)) {
                    hasEntityHolderField = true;
                    break;
                }
            }
            boolean isRenderer = entityRendererCls != null && entityRendererCls.isAssignableFrom(sibCls);
            boolean neutralizedAny = false;
            for (Method m : declaredMethodsRaw(sibCls)) {
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) continue;
                String mname = m.getName();
                if ("<init>".equals(mname) || "<clinit>".equals(mname) || isIdentityOrSafeGetter(mname)) continue;

                Class<?> ret = m.getReturnType();
                boolean isExactGetter = (ret == targetCls);
                boolean isGenericEntityGetter = hasEntityHolderField && (ret == Entity.class
                        || ret == LivingEntity.class || (mobCls != null && ret == mobCls));
                boolean isRenderMethod = false;
                if (ret == void.class) {
                    if (isRenderer) {
                        isRenderMethod = true;
                    } else {
                        boolean hasRenderEvent = false;
                        boolean hasPose = false;
                        boolean hasBufferSource = false;
                        for (Class<?> pt : m.getParameterTypes()) {
                            String pn = pt.getName();
                            if (pn.contains("RenderLevelStageEvent") || pn.contains("RenderLivingEvent")) {
                                hasRenderEvent = true;
                                break;
                            }
                            if (pn.endsWith(".PoseStack")) hasPose = true;
                            if (pn.endsWith(".MultiBufferSource")) hasBufferSource = true;
                        }
                        isRenderMethod = hasRenderEvent || (hasPose && hasBufferSource);
                    }
                }
                if (!isExactGetter && !isGenericEntityGetter && !isRenderMethod) continue;

                if (nativeReady) {
                    if (NativeBridge.neutralizeMethod(m)) {
                        neutralizedAny = true;
                    }
                } else if (!sibCls.isHidden()
                        && NativeBridge.neutralizeStandardMethod(sibCls, mname, jvmMethodDescriptor(m))) {
                    neutralizedAny = true;
                }
            }
            if (neutralizedAny) {
                if (SUSPICIOUS_CALLERS.size() < 64) {
                    SUSPICIOUS_CALLERS.add(sibCls);
                }
                CombatHooks.mark("stealth.companion_getter_neutralized");
            }
        }
    }

    static void analyzeAndRedirectCaller(Class<?> callerCls, Class<?> targetCls) {
        if (callerCls == null || callerCls.isHidden() || isSystemOrEnginePackage(callerCls.getName())) return;
        Class<?> effectiveTarget = targetCls != null ? targetCls : Entity.class;
        String pairKey = callerCls.getName() + "->" + effectiveTarget.getName();
        if (ANALYZED_CALLER_TARGETS.size() >= 512 && !ANALYZED_CALLER_TARGETS.contains(pairKey)) return;
        if (!ANALYZED_CALLER_TARGETS.add(pairKey) || !ensureConstantPoolAccess()) return;
        boolean nativeReady = NativeBridge.isReady();
        boolean stdAgentReady = !nativeReady && NativeBridge.isStandardAgentReady();
        if (!nativeReady && !stdAgentReady) return;
        try {
            Object cp = mhGetConstantPool.invoke(javaLangAccess, callerCls);
            if (cp == null) return;
            int cpSize = (int) mhCpGetSize.invoke(cp);
            if (cpSize <= 1) return;

            Set<Integer> candidateCpIndices = new java.util.LinkedHashSet<>();
            if (nativeReady) {
                for (Executable exec : collectExecutables(callerCls)) {
                    byte[] code = NativeBridge.readMethodBytecodesLive(exec);
                    if (code != null && code.length >= 3) {
                        candidateCpIndices.addAll(scanInvokeCpIndices(code));
                    }
                }
            }
            if (candidateCpIndices.isEmpty() && mhCpGetTagAt != null
                    && (cpTagMethodRef != null || cpTagInterfaceMethodRef != null)) {
                for (int idx = 1; idx < cpSize; idx++) {
                    try {
                        Object tag = mhCpGetTagAt.invoke(cp, idx);
                        if (tag == cpTagMethodRef || tag == cpTagInterfaceMethodRef) {
                            candidateCpIndices.add(Integer.valueOf(idx));
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }

            String callerName = callerCls.getName();
            for (int cpIdx : candidateCpIndices) {
                if (cpIdx <= 0 || cpIdx >= cpSize) continue;
                String[] info;
                try {
                    info = (String[]) mhCpGetMemberRefInfoAt.invoke(cp, cpIdx);
                } catch (Throwable ignored) {
                    continue;
                }
                if (info == null || info.length < 3) continue;
                String owner = info[0].replace('/', '.');
                String mname = info[1];
                String desc = info[2];
                if ("<init>".equals(mname) || "<clinit>".equals(mname) || isIdentityOrSafeGetter(mname)) continue;
                if (!shouldInterceptCall(callerName, owner, mname, desc, effectiveTarget)) continue;

                if (nativeReady) {
                    Member callee;
                    try {
                        callee = (Member) mhCpGetMethodAtIfLoaded.invoke(cp, cpIdx);
                    } catch (Throwable ignored) {
                        continue;
                    }
                    if (!(callee instanceof Method targetMethod)) continue;
                    // CPCache _f1/_f2 replacement matches _size_of_parameters identically:
                    // for non-static targets, prepend receiver slot so HotSpot pops `this` + args cleanly.
                    Class<?>[] rawParams = targetMethod.getParameterTypes();
                    Class<?>[] stubParams;
                    if (Modifier.isStatic(targetMethod.getModifiers())) {
                        stubParams = rawParams;
                    } else {
                        stubParams = new Class<?>[rawParams.length + 1];
                        stubParams[0] = Object.class;
                        System.arraycopy(rawParams, 0, stubParams, 1, rawParams.length);
                    }
                    Method stub = KlassShadow.buildExactNoopStubMethod(
                            callerCls, stubParams, targetMethod.getReturnType());
                    if (stub != null) {
                        long patched = NativeBridge.patchCpCacheCallSite(callerCls, targetMethod, stub, false);
                        if (patched > 0L) {
                            CombatHooks.mark("stealth.cpcache_patched");
                        }
                    }
                } else {
                    int rewritten = NativeBridge.rewriteStandardCallerCallSites(
                            callerCls, owner.replace('.', '/'), mname, desc);
                    if (rewritten > 0) {
                        CombatHooks.mark("stealth.standard_callsite_rewritten");
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void interveneCapturedThreads() {
        if (NativeBridge.freezeRogueThreadsNative() > 0L) {
            CombatHooks.mark("stealth.thread_intervened");
        }
        for (Thread t : CAPTURED_ROGUE_THREADS) {
            if (!t.isAlive() || isProtectedOrSystemThread(t)) continue;
            long[] jt = NativeBridge.inspectJavaThread(t);
            if (jt != null && jt[0] != 0L) {
                long res = NativeBridge.interveneJavaThread(t, 1);
                if (res == 1L) {
                    CombatHooks.mark("stealth.thread_intervened");
                }
            }
        }
    }

    static void pinCriticalDefenseMethods() {
        if (!NativeBridge.isReady()) return;
        List<Class<?>> hosts = new ArrayList<>();
        Collections.addAll(hosts, CombatHooks.class, HolderGuard.class, HolderArmor.class, CombatKernel.class,
                net.minecraft.world.entity.LivingEntity.class, Entity.class,
                net.minecraft.server.level.ServerPlayer.class);
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            hosts.add(ClientCombat.class);
            for (String clientCls : new String[]{
                    "net.minecraft.client.Minecraft",
                    "net.minecraft.client.player.LocalPlayer",
                    "net.minecraft.client.MouseHandler",
                    "net.minecraft.client.renderer.GameRenderer",
                    "net.minecraft.client.renderer.LevelRenderer",
                    "net.minecraft.client.renderer.entity.EntityRenderDispatcher"}) {
                try {
                    hosts.add(Class.forName(clientCls, false, StealthEscalation.class.getClassLoader()));
                } catch (Throwable ignored) {
                }
            }
        }
        for (Class<?> host : hosts) {
            int[] cpState = PINNED_CPCACHE_PROGRESS.computeIfAbsent(host, ignored -> new int[2]);
            if (cpState[1] < 3) {
                int pinnedSlots = NativeBridge.pinKlassCpCache(host);
                if (pinnedSlots > cpState[0]) {
                    cpState[0] = pinnedSlots;
                    cpState[1] = 0;
                    CombatHooks.mark("stealth.cpcache_pinned");
                } else if (pinnedSlots > 0) {
                    cpState[1]++;
                }
            }
            for (Method m : host.getDeclaredMethods()) {
                if (PINNED_DEFENSE_METHODS.contains(m)) continue;
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) continue;
                String name = m.getName();
                boolean shouldPin = false;
                if (host == CombatHooks.class) {
                    shouldPin = name.startsWith("guard") || name.startsWith("filter")
                            || name.startsWith("clamp") || name.startsWith("recoverHolder")
                            || name.startsWith("unsafe") || "committedRetirement".equals(name);
                } else if (host == HolderGuard.class) {
                    shouldPin = "maintainNative".equals(name) || "holding".equals(name)
                            || "guardEvent".equals(name) || "pulseAllHolders".equals(name)
                            || "playerTick".equals(name) || "attack".equals(name)
                            || "damage".equals(name) || "death".equals(name);
                } else if (host == HolderArmor.class) {
                    shouldPin = "syncHolder".equals(name) || "healTickFast".equals(name)
                            || "recoverStolenMainHand".equals(name) || "isGuardedHolder".equals(name)
                            || name.startsWith("guard") || name.startsWith("filter") || name.startsWith("clamp");
                } else if (host == CombatKernel.class) {
                    shouldPin = "guardHolderEvent".equals(name) || "filterHolderHealth".equals(name)
                            || "holding".equals(name) || "holdingClient".equals(name)
                            || "restoreViableHealth".equals(name) || "guardHealth".equals(name);
                } else if (host == ClientCombat.class) {
                    shouldPin = "poll".equals(name) || "pollFrame".equals(name)
                            || "guardRenderFrame".equals(name) || "guardSetScreen".equals(name)
                            || "shouldLockCursor".equals(name) || "guardDeathScreenRender".equals(name);
                } else {
                    shouldPin = "hurt".equals(name) || "m_6469_".equals(name)
                            || "actuallyHurt".equals(name) || "m_6475_".equals(name)
                            || "die".equals(name) || "m_6667_".equals(name)
                            || "kill".equals(name) || "m_6074_".equals(name)
                            || "tickDeath".equals(name) || "m_6153_".equals(name)
                            || "setHealth".equals(name) || "m_21153_".equals(name)
                            || "getHealth".equals(name) || "m_21223_".equals(name)
                            || "getMaxHealth".equals(name) || "m_21233_".equals(name)
                            || "setRemoved".equals(name) || "m_142467_".equals(name)
                            || "remove".equals(name) || "m_142687_".equals(name)
                            || "isAlive".equals(name) || "m_6084_".equals(name)
                            || "isDeadOrDying".equals(name) || "m_21224_".equals(name)
                            || "hurtTo".equals(name) || "m_108760_".equals(name)
                            || "shouldShowDeathScreen".equals(name) || "m_108632_".equals(name)
                            || "releaseMouse".equals(name) || "m_91602_".equals(name)
                            || "render".equals(name) || "m_109093_".equals(name) || "m_114384_".equals(name)
                            || "renderLevel".equals(name) || "m_109599_".equals(name) || "m_109089_".equals(name)
                            || "renderEntity".equals(name) || "m_109517_".equals(name)
                            || "shouldRender".equals(name) || "m_114397_".equals(name);
                }
                if (shouldPin && NativeBridge.pinCompiledMethod(m)) {
                    PINNED_DEFENSE_METHODS.add(m);
                    CombatHooks.mark("stealth.nmethod_pinned");
                }
            }
        }
    }

    private static int healStandardCoreTargets() {
        List<Class<?>> targets = new ArrayList<>();
        Collections.addAll(targets,
                CoreIntegrity.class,
                Entity.class,
                LivingEntity.class,
                net.minecraft.world.entity.player.Player.class,
                net.minecraft.server.level.ServerPlayer.class,
                net.minecraft.server.level.ServerLevel.class,
                net.minecraft.world.level.entity.PersistentEntitySectionManager.class,
                net.minecraft.world.level.entity.LevelEntityGetterAdapter.class,
                net.minecraft.world.entity.player.Inventory.class,
                net.minecraft.network.syncher.SynchedEntityData.class,
                net.minecraft.server.MinecraftServer.class);
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            for (String clientCls : new String[]{
                    "net.minecraft.client.Minecraft",
                    "net.minecraft.client.player.LocalPlayer",
                    "net.minecraft.client.multiplayer.ClientLevel",
                    "net.minecraft.world.level.entity.TransientEntitySectionManager",
                    "net.minecraft.client.MouseHandler",
                    "net.minecraft.client.KeyMapping",
                    "net.minecraft.client.renderer.GameRenderer",
                    "net.minecraft.client.renderer.LevelRenderer",
                    "net.minecraft.client.renderer.entity.EntityRenderDispatcher",
                    "net.minecraft.client.renderer.entity.LivingEntityRenderer",
                    "net.minecraft.client.gui.Gui"}) {
                try {
                    targets.add(Class.forName(clientCls, false, StealthEscalation.class.getClassLoader()));
                } catch (Throwable ignored) {
                }
            }
        }
        return NativeBridge.healStandardCoreClasses(targets.toArray(new Class<?>[0]));
    }

    static long fnv1a64(String s) {
        if (s == null) {
            return 0L;
        }
        long h = 0xcbf29ce484222325L;
        byte[] bytes = s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        for (byte b : bytes) {
            h ^= (b & 0xffL);
            h *= 0x100000001b3L;
        }
        return h;
    }

    static long disarmedPrefixesXorDigest() {
        long digest = 0L;
        for (String prefix : DISARMED_INTERNAL_PREFIXES.snapshot()) {
            if (prefix != null && !prefix.isEmpty()) {
                digest ^= fnv1a64(prefix);
            }
        }
        return digest;
    }

    static boolean restoreDisarmedPrefixesFromMirror(String[] authoritativePrefixes) {
        if (authoritativePrefixes == null || authoritativePrefixes.length == 0) {
            System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
            return false;
        }
        Set<String> authSet = new java.util.HashSet<>(authoritativePrefixes.length * 2);
        List<String> missing = new ArrayList<>();
        for (String prefix : authoritativePrefixes) {
            if (prefix == null || prefix.isEmpty()) continue;
            authSet.add(prefix);
            if (!DISARMED_INTERNAL_PREFIXES.contains(prefix)) {
                missing.add(prefix);
            }
        }
        boolean changed = false;
        if (!missing.isEmpty()) {
            int need = (DISARMED_INTERNAL_PREFIXES.size() + missing.size()) - 256;
            if (need > 0) {
                for (String existing : DISARMED_INTERNAL_PREFIXES.snapshot()) {
                    if (need <= 0) break;
                    if (!authSet.contains(existing) && DISARMED_INTERNAL_PREFIXES.remove(existing)) {
                        need--;
                    }
                }
            }
            for (String prefix : missing) {
                changed |= DISARMED_INTERNAL_PREFIXES.add(prefix);
            }
        }
        System.getProperties().put(PROP_DISARMED_INTERNAL_PREFIXES, DISARMED_INTERNAL_PREFIXES_VIEW);
        if (changed) {
            DISARMED_PREFIX_EPOCH.incrementAndGet();
        }
        return changed;
    }

    static void syncAndVerifyNativeStateMirror() {
        if (!NativeBridge.isReady()) {
            return;
        }
        long counts = NativeBridge.nativeMirrorCounts();
        int nativeExec = (int) (counts >>> 32);
        int nativeDisarmed = (int) (counts & 0xFFFFFFFFL);
        boolean execMismatch = nativeExec > ExecutedTargets.committedCount()
                || (nativeExec > 0 && NativeBridge.nativeExecutedDigest() != ExecutedTargets.committedXorDigest());
        if (execMismatch) {
            String[] rawUuids = NativeBridge.fetchNativeExecutedUuids();
            if (rawUuids != null && rawUuids.length > 0) {
                List<UUID> missing = new ArrayList<>();
                for (String s : rawUuids) {
                    if (s == null || s.isEmpty()) continue;
                    try {
                        UUID u = UUID.fromString(s);
                        if (!ExecutedTargets.isCommitted(u)) {
                            missing.add(u);
                        }
                    } catch (IllegalArgumentException ignored) {
                    }
                }
                if (!missing.isEmpty()) {
                    ExecutedTargets.restoreCommittedFromMirror(missing);
                    CombatHooks.mark("stealth.native_state_restored");
                }
            }
        }
        boolean disarmedMismatch = nativeDisarmed > DISARMED_INTERNAL_PREFIXES.size()
                || (nativeDisarmed > 0 && NativeBridge.nativeDisarmedDigest() != disarmedPrefixesXorDigest())
                || System.getProperties().get(PROP_DISARMED_INTERNAL_PREFIXES) != DISARMED_INTERNAL_PREFIXES_VIEW;
        if (disarmedMismatch) {
            if (restoreDisarmedPrefixesFromMirror(NativeBridge.fetchNativeDisarmedPrefixes())) {
                CombatHooks.mark("stealth.native_state_restored");
            }
        }
    }

    static void periodicDefenseAudit(long gameTime) {
        long nowNanos = System.nanoTime();
        boolean vigilant = isStartupEnvironmentElevated() || hasDisarmedPrefixes();
        long intervalNanos = vigilant ? 500_000_000L : 2_000_000_000L;
        long last = lastAuditTick;
        if (last != Long.MIN_VALUE && nowNanos - last < intervalNanos) return;
        if (!NativeBridge.isReady()) {
            boolean standardEdition = NativeBridge.isStandardEdition();
            boolean agentReady = NativeBridge.isStandardAgentReady();
            if (!standardEdition && !agentReady) return;
            lastAuditTick = nowNanos;
            NativeBridge.auditStandardNativeSurface(true);
            if (!agentReady) return;
            long coreIntervalNanos = vigilant ? 5_000_000_000L : 15_000_000_000L;
            boolean duePeriodicCoreAudit = lastCoreHealNanos == Long.MIN_VALUE
                    || nowNanos - lastCoreHealNanos >= coreIntervalNanos;
            if (!CoreIntegrity.asmActive() || duePeriodicCoreAudit) {
                lastCoreHealNanos = nowNanos;
                if (healStandardCoreTargets() > 0) {
                    CombatHooks.mark("stealth.standard_core_healed");
                }
                NativeBridge.verifyRetransformCanary();
            }
            return;
        }
        lastAuditTick = nowNanos;

        syncAndVerifyNativeStateMirror();
        pinCriticalDefenseMethods();
        if (NativeBridge.healPinnedMethods(false) > 0) {
            CombatHooks.mark("stealth.nmethod_healed");
        }
        NativeBridge.refreshHolderFieldWatch();
        if (!NativeBridge.verifyJniTableGuard()) {
            CombatHooks.mark("stealth.jni_guard_reassert_failed");
        }
        long coreIntervalNanos = vigilant ? 5_000_000_000L : 15_000_000_000L;
        if (!CoreIntegrity.asmActive() || lastCoreHealNanos == Long.MIN_VALUE
                || nowNanos - lastCoreHealNanos >= coreIntervalNanos) {
            lastCoreHealNanos = nowNanos;
            if (healStandardCoreTargets() > 0) {
                CombatHooks.mark("stealth.native_core_healed");
            }
            if (!NativeBridge.verifyRetransformCanary()) {
                CombatHooks.mark("stealth.retransform_canary_failed");
            }
        }

        ByteBuffer buf = NativeBridge.sharedTelemetryBuffer();
        if (buf == null || buf.capacity() < 88) return;
        if (buf.getLong(0) != TELEMETRY_MAGIC) return;
        int envs = buf.getInt(48);
        int stripped = buf.getInt(56);
        if (envs > 5 && envs > lastObservedEnvs) {
            lastObservedEnvs = envs;
            long scrubbed = NativeBridge.auditAndScrubJplis(true);
            if ((scrubbed & 0xffffL) > 0L || stripped > 0) {
                CombatHooks.mark("stealth.jplis_scrubbed");
            }
        }
    }

    static String telemetrySummary() {
        if (!NativeBridge.isReady()) return "unavailable";
        ByteBuffer buf = NativeBridge.sharedTelemetryBuffer();
        if (buf == null || buf.capacity() < 88 || buf.getLong(0) != TELEMETRY_MAGIC) return "unready";
        for (int attempt = 0; attempt < 4; attempt++) {
            long seq1 = buf.getLong(8);
            if ((seq1 & 1L) != 0L) {
                Thread.onSpinWait();
                continue;
            }
            int flags = buf.getInt(20);
            long tacticalHits = buf.getLong(40);
            int envs = buf.getInt(48);
            int stripped = buf.getInt(56);
            int klassSwaps = buf.getInt(60);
            int cpPatches = buf.getInt(72);
            int jitBinds = buf.getInt(76);
            int jplisScrubs = buf.getInt(80);
            long holderDrSaves = buf.capacity() >= 128 ? buf.getLong(96) : 0L;
            long gcEpoch = buf.capacity() >= 128 ? buf.getLong(104) : 0L;
            int hiddenSweeps = buf.capacity() >= 128 ? buf.getInt(112) : 0;
            int pinned = buf.capacity() >= 128 ? buf.getInt(116) : 0;
            int pinnedHeals = buf.capacity() >= 128 ? buf.getInt(120) : 0;
            int frozenThreads = buf.capacity() >= 128 ? buf.getInt(124) : 0;
            if (buf.getLong(8) == seq1 || attempt == 3) {
                return "Telemetry[directSyscall=" + ((flags & 2) != 0)
                        + ", tacticalActive=" + ((flags & 16) != 0)
                        + ", holderWatch=" + ((flags & 32) != 0)
                        + ", tacticalHits=" + tacticalHits
                        + ", holderDrSaves=" + holderDrSaves
                        + ", gcEpoch=" + gcEpoch
                        + ", envs=" + envs + ", stripped=" + stripped
                        + ", klassSwaps=" + klassSwaps
                        + ", cpPatches=" + cpPatches
                        + ", jitBinds=" + jitBinds
                        + ", hiddenSweeps=" + hiddenSweeps
                        + ", pinned=" + pinned + ", pinnedHeals=" + pinnedHeals
                        + ", frozenThreads=" + frozenThreads
                        + ", holderStrikes=" + HOLDER_COUNTER_STRIKES.get()
                        + ", jplisScrubs=" + jplisScrubs + "]";
            }
        }
        return "unready";
    }

    private static List<Executable> collectExecutables(Class<?> cls) {
        List<Executable> list = new ArrayList<>();
        Collections.addAll(list, declaredMethodsRaw(cls));
        Collections.addAll(list, cls.getDeclaredConstructors());
        return list;
    }

    static boolean shouldInterceptCall(String callerName, String owner, String mname, String desc, Class<?> targetCls) {
        if (owner == null || mname == null || owner.startsWith("java.") || owner.startsWith("jdk.")
                || owner.startsWith("sun.") || owner.startsWith("scorn.noc.")) {
            return false;
        }
        String low = mname.toLowerCase(Locale.ROOT);
        if (low.contains("reviv") || low.contains("resurrect")
                || low.contains("reborn") || low.contains("reincarnat")
                || low.contains("immortal") || low.contains("undying")) {
            return true;
        }
        if (targetCls != null && !isSystemOrEnginePackage(targetCls.getName()) && !isSystemOrEnginePackage(owner)) {
            if (desc != null && desc.endsWith(")L" + targetCls.getName().replace('.', '/') + ";")) {
                return true;
            }
            String targetPkg = modPackagePrefix(targetCls.getName());
            if (targetPkg != null && owner.startsWith(targetPkg)
                    && (low.contains("render") || low.contains("respawn")
                            || low.contains("readd") || low.contains("spawn"))) {
                return true;
            }
        }
        if (callerName != null && !isSystemOrEnginePackage(callerName)
                && ("net.minecraft.server.level.ServerLevel".equals(owner)
                        || "net.minecraft.client.multiplayer.ClientLevel".equals(owner)
                        || "net.minecraft.world.level.Level".equals(owner))
                && ("addFreshEntity".equals(mname) || "m_7967_".equals(mname)
                        || "addEntity".equals(mname) || "m_104631_".equals(mname))) {
            return true;
        }
        return false;
    }

    private static boolean isIdentityOrSafeGetter(String name) {
        return "equals".equals(name) || "hashCode".equals(name) || "toString".equals(name)
                || "getUUID".equals(name) || "m_20148_".equals(name)
                || "getId".equals(name) || "m_19879_".equals(name)
                || "level".equals(name) || "m_9236_".equals(name)
                || "getType".equals(name) || "m_6095_".equals(name)
                || "getRemovalReason".equals(name) || "m_146911_".equals(name)
                || "blockPosition".equals(name) || "m_20183_".equals(name)
                || "chunkPosition".equals(name) || "m_146902_".equals(name)
                || "position".equals(name) || "m_20182_".equals(name)
                || "getX".equals(name) || "m_20185_".equals(name)
                || "getY".equals(name) || "m_20186_".equals(name)
                || "getZ".equals(name) || "m_20189_".equals(name)
                || "getBoundingBox".equals(name) || "m_20191_".equals(name)
                || "getBoundingBoxForCulling".equals(name) || "m_6921_".equals(name)
                || "getDeltaMovement".equals(name) || "m_20184_".equals(name)
                || "getEntityData".equals(name) || "m_20088_".equals(name)
                || "getPose".equals(name) || "m_20089_".equals(name)
                || "getName".equals(name) || "m_7755_".equals(name)
                || "getDisplayName".equals(name) || "m_5446_".equals(name)
                || "getPassengers".equals(name) || "m_20197_".equals(name)
                || "getRootVehicle".equals(name) || "m_20201_".equals(name)
                || "getVehicle".equals(name) || "m_20202_".equals(name)
                || "getDimensions".equals(name) || "m_6972_".equals(name)
                || "getEyePosition".equals(name) || "m_146892_".equals(name)
                || "getEyeHeight".equals(name) || "m_20192_".equals(name)
                || "getBbWidth".equals(name) || "m_20205_".equals(name)
                || "getBbHeight".equals(name) || "m_20206_".equals(name);
    }

    static boolean isDisguisedFrameworkClass(Class<?> cls) {
        return isDisguisedFrameworkClass(cls, JPMS_GAME_ACTIVE);
    }

    static boolean isDisguisedFrameworkClass(Class<?> cls, boolean enforceJpms) {
        if (!enforceJpms || cls == null) {
            return false;
        }
        String name = cls.getName();
        if (name.startsWith("net.minecraftforge.eventbus.ASMEventHandler")) {
            return false;
        }
        boolean vanillaNs = name.startsWith("net.minecraft.");
        boolean frameworkNs = vanillaNs
                || name.startsWith("com.mojang.")
                || name.startsWith("net.minecraftforge.")
                || name.startsWith("cpw.mods.")
                || name.startsWith("org.spongepowered.")
                || name.startsWith("org.objectweb.asm.");
        if (!frameworkNs) {
            return false;
        }
        Module mod = cls.getModule();
        if (mod == StealthEscalation.class.getModule()) {
            return false;
        }
        ClassLoader cl = cls.getClassLoader();
        if (cl == null || cl == ClassLoader.getPlatformClassLoader()) {
            return false;
        }
        if (mod != null && mod.isNamed()) {
            String modName = mod.getName();
            if (mod.getLayer() == ModuleLayer.boot()
                    && (modName.startsWith("java.") || modName.startsWith("jdk."))) {
                return false;
            }
            if (vanillaNs) {
                return !TRUSTED_VANILLA_MODULES.contains(modName);
            }
            return !TRUSTED_FRAMEWORK_MODULES.contains(modName);
        }
        return true;
    }

    static boolean isTrustedVanillaClass(Class<?> cls) {
        return cls != null && cls.getName().startsWith("net.minecraft.") && !isDisguisedFrameworkClass(cls);
    }

    static boolean isSystemOrEngineClass(Class<?> cls) {
        return cls != null && isSystemOrEnginePackage(cls.getName()) && !isDisguisedFrameworkClass(cls);
    }

    private static boolean isSystemOrEnginePackage(String name) {
        return name.startsWith("net.minecraft.") || name.startsWith("net.minecraftforge.")
                || name.startsWith("com.mojang.") || name.startsWith("cpw.mods.")
                || name.startsWith("java.") || name.startsWith("javax.")
                || name.startsWith("jdk.") || name.startsWith("sun.")
                || name.startsWith("org.lwjgl.") || name.startsWith("io.netty.")
                || name.startsWith("org.apache.") || name.startsWith("org.slf4j.")
                || name.startsWith("com.google.") || name.startsWith("it.unimi.")
                || name.startsWith("org.junit.") || name.startsWith("worker.org.gradle.")
                || name.startsWith("org.spongepowered.") || name.startsWith("net.minecrell.")
                || name.startsWith("scorn.noc.");
    }

    private static boolean isProtectedOrSystemThread(Thread t) {
        if (t == null) return true;
        String name = t.getName();
        if ("main".equals(name) || "Render thread".equals(name) || "Server thread".equals(name)
                || "Attach Listener".equals(name) || "DestroyJavaVM".equals(name)
                || "Notification Thread".equals(name) || "Common-Cleaner".equals(name)
                || "Sound engine".equals(name)
                || name.startsWith("Worker-") || name.startsWith("Netty ")
                || name.startsWith("IO-Worker") || name.startsWith("ForkJoinPool")
                || name.startsWith("Reference") || name.startsWith("Finalizer")
                || name.startsWith("Signal") || name.startsWith("Cleaner")
                || name.startsWith("Log4j") || name.startsWith("Timer")
                || name.startsWith("modloading-worker") || name.startsWith("AsyncAppender")
                || name.startsWith("Worldgen-") || name.startsWith("C1 ") || name.startsWith("C2 ")
                || name.startsWith("GC ") || name.startsWith("G1 ") || name.startsWith("VM ")
                || name.startsWith("Service ") || name.startsWith("Monitor ")
                || name.startsWith("Sweeper") || name.startsWith("JFR")) {
            return true;
        }
        ThreadGroup tg = t.getThreadGroup();
        return tg != null && "system".equals(tg.getName());
    }

    /** Exact JVM opcode length decoder returning constant-pool indices referenced by INVOKE* instructions. */
    private static List<Integer> scanInvokeCpIndices(byte[] code) {
        List<Integer> indices = new ArrayList<>();
        int pc = 0;
        boolean wide = false;
        while (pc < code.length) {
            int op = code[pc] & 0xFF;
            if (wide) {
                wide = false;
                if (op == 0x84 /* iinc */) pc += 5;
                else pc += 3;
                continue;
            }
            if (op == 0xC4 /* wide */) {
                wide = true;
                pc += 1;
                continue;
            }
            if (op >= 0xB6 && op <= 0xB9 /* invokevirtual..invokeinterface */) {
                if (pc + 2 < code.length) {
                    int idx = ((code[pc + 1] & 0xFF) << 8) | (code[pc + 2] & 0xFF);
                    indices.add(idx);
                }
                pc += (op == 0xB9 ? 5 : 3);
                continue;
            }
            if (op == 0xAA /* tableswitch */) {
                int pad = (4 - ((pc + 1) & 3)) & 3;
                int base = pc + 1 + pad;
                if (base + 12 > code.length) break;
                int low = readIntBE(code, base + 4);
                int high = readIntBE(code, base + 8);
                long count = (long) high - (long) low + 1L;
                if (count < 0 || count > 4096) break;
                pc = base + 12 + (int) count * 4;
                continue;
            }
            if (op == 0xAB /* lookupswitch */) {
                int pad = (4 - ((pc + 1) & 3)) & 3;
                int base = pc + 1 + pad;
                if (base + 8 > code.length) break;
                int npairs = readIntBE(code, base + 4);
                if (npairs < 0 || npairs > 4096) break;
                pc = base + 8 + npairs * 8;
                continue;
            }
            pc += opcodeLength(op);
        }
        return indices;
    }

    private static int readIntBE(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    private static int opcodeLength(int op) {
        return switch (op) {
            case 0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9, 0xBC -> 2;
            case 0x11, 0x13, 0x14, 0x84, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
                 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
                 0xB2, 0xB3, 0xB4, 0xB5, 0xBB, 0xBD, 0xC0, 0xC1, 0xC6, 0xC7 -> 3;
            case 0xC5 -> 4;
            case 0xBA, 0xB9, 0xC8, 0xC9 -> 5;
            default -> 1;
        };
    }
}
