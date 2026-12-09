package scorn.noc;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.level.Level;

/** Low-level Unsafe, ConstantPool, entity raw-field, reflection, and classification primitives for stealth escalation. */
final class StealthReflection {
    static final boolean ZGC_ACTIVE = detectZgcActive();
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
    static final StackWalker CALLER_WALKER = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static final StackWalker INTERNAL_CALLER_WALKER = StackWalker.getInstance(
            java.util.EnumSet.of(StackWalker.Option.RETAIN_CLASS_REFERENCE, StackWalker.Option.SHOW_HIDDEN_FRAMES));
    private static final Set<Class<?>> DYNAMIC_NOC_CLASSES = ConcurrentHashMap.newKeySet();
    private static final Set<Class<?>> GENUINE_NOC_CLASSES = buildGenuineNocturneClassRegistry();

    private static volatile boolean unsafeInitAttempted;
    static volatile Object unsafeInstance;
    private static volatile Object internalUnsafeInstance;
    private static volatile MethodHandle mhInternalObjectFieldOffset;
    static volatile MethodHandle mhObjectFieldOffset;
    static volatile MethodHandle mhGetObject;
    static volatile MethodHandle mhPutObject;
    static volatile MethodHandle mhGetBoolean;
    static volatile MethodHandle mhGetByte;
    static volatile MethodHandle mhGetShort;
    static volatile MethodHandle mhGetChar;
    static volatile MethodHandle mhGetFloat;
    static volatile MethodHandle mhGetDouble;
    static volatile MethodHandle mhPutFloat;
    static volatile MethodHandle mhPutDouble;
    static volatile MethodHandle mhPutBoolean;
    static volatile MethodHandle mhPutByte;
    static volatile MethodHandle mhPutShort;
    static volatile MethodHandle mhPutChar;
    static volatile MethodHandle mhPutInt;
    static volatile MethodHandle mhPutLong;
    static volatile MethodHandle mhGetInt;
    static volatile MethodHandle mhGetLong;
    static volatile MethodHandle mhStaticFieldOffset;
    static volatile MethodHandle mhStaticFieldBase;
    static volatile MethodHandle mhAllocateInstance;
    private static volatile MethodHandle mhGetDeclaredFields0;
    private static volatile MethodHandle mhGetDeclaredMethods0;
    static volatile long arrayListDataOffset = -1L;
    static volatile long arrayListSizeOffset = -1L;
    static volatile long classLoaderClassesOffset = -1L;
    static volatile MethodHandles.Lookup cachedImplLookup;

    private static final class FieldSlot {
        static final FieldSlot MISSING = new FieldSlot(-1L, null);
        private final long offset;
        private final Class<?> type;

        private FieldSlot(long offset, Class<?> type) {
            this.offset = offset;
            this.type = type;
        }

        long offset() { return offset; }
        Class<?> type() { return type; }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof FieldSlot other && offset == other.offset
                    && java.util.Objects.equals(type, other.type));
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(offset, type);
        }
    }

    private static final ConcurrentHashMap<Class<?>, ConcurrentHashMap<String, FieldSlot>> FIELD_SLOTS =
            new ConcurrentHashMap<>();

    private static volatile int oopKlassMode = -1; // -1 = unprobed, 0 = unsupported, 4 = 32-bit, 8 = 64-bit
    private static volatile long entityIdFieldOffset = -1L;
    private static volatile long entityUuidFieldOffset = -1L;
    private static volatile long entityPosFieldOffset = -1L;
    private static volatile long entityBbFieldOffset = -1L;
    private static volatile long entityLevelFieldOffset = -1L;
    private static volatile boolean entityFieldOffsetsResolved;

    private static volatile boolean cpAccessInitAttempted;
    static volatile Object javaLangAccess;
    static volatile MethodHandle mhGetConstantPool;
    static volatile MethodHandle mhCpGetSize;
    static volatile MethodHandle mhCpGetMemberRefInfoAt;
    static volatile MethodHandle mhCpGetMethodAtIfLoaded;
    static volatile MethodHandle mhCpGetTagAt;
    static volatile MethodHandle mhCpGetClassAtIfLoaded;
    static volatile Object cpTagClass;
    static volatile Object cpTagMethodRef;
    static volatile Object cpTagInterfaceMethodRef;
    static volatile Object cpTagFieldRef;

    private static volatile MethodHandle mhEventBusListeners;
    private static volatile long eventBusListenersOffset = -1L;
    private static volatile boolean eventBusInitAttempted;

    static final ClassValue<List<Field>> SIBLING_STATIC_COLLECTION_CACHE = new ClassValue<>() {
        @Override
        protected List<Field> computeValue(Class<?> cls) {
            return collectSiblingStaticCollections(cls);
        }
    };

    private StealthReflection() {}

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

    static boolean ensureUnsafe() {
        if (unsafeInitAttempted) return unsafeInstance != null;
        unsafeInitAttempted = true;
        MethodHandles.Lookup lk;
        Object u;
        try {
            Class<?> sunUnsafe = Class.forName("sun.misc.Unsafe");
            Field theUnsafe = sunUnsafe.getDeclaredField("theUnsafe");
            theUnsafe.setAccessible(true);
            u = theUnsafe.get(null);
            lk = MethodHandles.lookup();
        } catch (Throwable failure) {
            return false;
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
            mhPutLong = findUnsafeVirtual(lk, uCls, "putLong",
                    MethodType.methodType(void.class, Object.class, long.class, long.class));
            mhGetInt = lk.findVirtual(uCls, "getInt",
                    MethodType.methodType(int.class, Object.class, long.class));
            mhGetLong = findUnsafeVirtual(lk, uCls, "getLong",
                    MethodType.methodType(long.class, Object.class, long.class));
            mhGetBoolean = findUnsafeVirtual(lk, uCls, "getBoolean",
                    MethodType.methodType(boolean.class, Object.class, long.class));
            mhGetByte = findUnsafeVirtual(lk, uCls, "getByte",
                    MethodType.methodType(byte.class, Object.class, long.class));
            mhGetShort = findUnsafeVirtual(lk, uCls, "getShort",
                    MethodType.methodType(short.class, Object.class, long.class));
            mhGetChar = findUnsafeVirtual(lk, uCls, "getChar",
                    MethodType.methodType(char.class, Object.class, long.class));
            mhGetFloat = findUnsafeVirtual(lk, uCls, "getFloat",
                    MethodType.methodType(float.class, Object.class, long.class));
            mhGetDouble = findUnsafeVirtual(lk, uCls, "getDouble",
                    MethodType.methodType(double.class, Object.class, long.class));
            mhPutByte = findUnsafeVirtual(lk, uCls, "putByte",
                    MethodType.methodType(void.class, Object.class, long.class, byte.class));
            mhPutShort = findUnsafeVirtual(lk, uCls, "putShort",
                    MethodType.methodType(void.class, Object.class, long.class, short.class));
            mhPutChar = findUnsafeVirtual(lk, uCls, "putChar",
                    MethodType.methodType(void.class, Object.class, long.class, char.class));
            mhStaticFieldOffset = lk.findVirtual(uCls, "staticFieldOffset",
                    MethodType.methodType(long.class, Field.class));
            mhStaticFieldBase = lk.findVirtual(uCls, "staticFieldBase",
                    MethodType.methodType(Object.class, Field.class));
            mhAllocateInstance = findUnsafeVirtual(lk, uCls, "allocateInstance",
                    MethodType.methodType(Object.class, Class.class));
            unsafeInstance = u;
            try {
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
            if (cachedImplLookup != null) {
                try {
                    Class<?> iuCls = Class.forName("jdk.internal.misc.Unsafe");
                    Object iu = cachedImplLookup.findStatic(iuCls, "getUnsafe", MethodType.methodType(iuCls)).invoke();
                    MethodHandle mhIuOff = cachedImplLookup.findVirtual(
                            iuCls, "objectFieldOffset", MethodType.methodType(long.class, Field.class));
                    if (iu != null && mhIuOff != null) {
                        internalUnsafeInstance = iu;
                        mhInternalObjectFieldOffset = mhIuOff;
                    }
                } catch (Throwable ignored) {
                }
            }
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
            try {
                arrayListDataOffset = (long) mhObjectFieldOffset.invoke(
                        u, ArrayList.class.getDeclaredField("elementData"));
                arrayListSizeOffset = (long) mhObjectFieldOffset.invoke(
                        u, ArrayList.class.getDeclaredField("size"));
            } catch (Throwable ignored) {
            }
            try {
                Field clClasses = null;
                if (mhGetDeclaredFields0 != null) {
                    Field[] rawClFields = (Field[]) mhGetDeclaredFields0.invoke(ClassLoader.class, false);
                    for (Field cf : rawClFields) {
                        if ("classes".equals(cf.getName())) {
                            clClasses = cf;
                            break;
                        }
                    }
                }
                if (clClasses == null) {
                    clClasses = ClassLoader.class.getDeclaredField("classes");
                }
                classLoaderClassesOffset = (long) mhObjectFieldOffset.invoke(u, clClasses);
            } catch (Throwable ignored) {
            }
            return true;
        } catch (Throwable failure) {
            return false;
        }
    }

    static boolean ensureConstantPoolAccess() {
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
                } else if ("FIELDREF".equals(label)) {
                    cpTagFieldRef = c;
                }
            }
            javaLangAccess = jla;
            return true;
        } catch (Throwable failure) {
            return false;
        }
    }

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

    static MethodHandles.Lookup pureJavaImplLookup() {
        ensureUnsafe();
        return cachedImplLookup;
    }

    static Object allocateShellInstance(Class<?> cls) {
        if (cls == null || !ensureUnsafe() || mhAllocateInstance == null) {
            return null;
        }
        try {
            return mhAllocateInstance.invoke(unsafeInstance, cls);
        } catch (Throwable ignored) {
            return null;
        }
    }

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

    /** Reads entity health without invoking virtual getHealth() on untrusted non-vanilla subclasses. */
    static float safeReadEntityHealth(Entity e) {
        if (!(e instanceof LivingEntity living)) {
            return Float.NaN;
        }
        if (CombatHooks.isRealPlayer(e) || isTrustedVanillaClass(e.getClass())) {
            try {
                return living.getHealth();
            } catch (Throwable ignored) {
                return Float.NaN;
            }
        }
        Float raw = StealthFieldScrub.readRawSynchedHealth(living);
        return raw != null ? raw.floatValue() : Float.NaN;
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
            if (e instanceof LivingEntity living) {
                if (e instanceof net.minecraft.world.entity.player.Player || isTrustedVanillaClass(e.getClass())) {
                    if (!Float.isFinite(living.getHealth())) {
                        return true;
                    }
                } else {
                    Float rawHp = StealthFieldScrub.readRawSynchedHealth(living);
                    if (rawHp != null && !Float.isFinite(rawHp.floatValue())) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
            return true;
        }
        return false;
    }

    private static MethodHandle findUnsafeVirtual(
            MethodHandles.Lookup lk, Class<?> uCls, String name, MethodType type) {
        try {
            return lk.findVirtual(uCls, name, type);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static FieldSlot resolveCachedSlot(Class<?> cls, String nameA, String nameB) {
        if (cls == null || !ensureUnsafe()) return FieldSlot.MISSING;
        ConcurrentHashMap<String, FieldSlot> map =
                FIELD_SLOTS.computeIfAbsent(cls, ignored -> new ConcurrentHashMap<>());
        String key = nameA + "|" + (nameB == null ? "" : nameB);
        FieldSlot cached = map.get(key);
        if (cached != null) return cached;
        Field found = findDeclaredFieldDeep(cls, nameA);
        if (found == null && nameB != null && !nameB.isEmpty()) {
            found = findDeclaredFieldDeep(cls, nameB);
        }
        FieldSlot resolved = FieldSlot.MISSING;
        if (found != null && !Modifier.isStatic(found.getModifiers())) {
            long off = objectFieldOffset(found);
            if (off > 0L) {
                resolved = new FieldSlot(off, found.getType());
            }
        }
        FieldSlot prev = map.putIfAbsent(key, resolved);
        return prev != null ? prev : resolved;
    }

    static long resolveCachedOffset(Class<?> cls, String nameA, String nameB) {
        return resolveCachedSlot(cls, nameA, nameB).offset();
    }

    static Object readField(Object owner, String nameA, String nameB) {
        if (owner == null) return null;
        FieldSlot slot = resolveCachedSlot(owner.getClass(), nameA, nameB);
        long off = slot.offset();
        Class<?> type = slot.type();
        if (off <= 0L || type == null) return null;
        try {
            if (type.isPrimitive()) {
                if (type == boolean.class) {
                    return mhGetBoolean != null ? Boolean.valueOf((boolean) mhGetBoolean.invoke(unsafeInstance, owner, off)) : null;
                }
                if (type == int.class) {
                    return mhGetInt != null ? Integer.valueOf((int) mhGetInt.invoke(unsafeInstance, owner, off)) : null;
                }
                if (type == long.class) {
                    return mhGetLong != null ? Long.valueOf((long) mhGetLong.invoke(unsafeInstance, owner, off)) : null;
                }
                if (type == float.class) {
                    return mhGetFloat != null ? Float.valueOf((float) mhGetFloat.invoke(unsafeInstance, owner, off)) : null;
                }
                if (type == double.class) {
                    return mhGetDouble != null ? Double.valueOf((double) mhGetDouble.invoke(unsafeInstance, owner, off)) : null;
                }
                if (type == byte.class) {
                    return mhGetByte != null ? Byte.valueOf((byte) mhGetByte.invoke(unsafeInstance, owner, off)) : null;
                }
                if (type == short.class) {
                    return mhGetShort != null ? Short.valueOf((short) mhGetShort.invoke(unsafeInstance, owner, off)) : null;
                }
                if (type == char.class) {
                    return mhGetChar != null ? Character.valueOf((char) mhGetChar.invoke(unsafeInstance, owner, off)) : null;
                }
                return null;
            }
            return mhGetObject != null ? mhGetObject.invoke(unsafeInstance, owner, off) : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    static boolean readBooleanField(Object owner, String nameA, String nameB) {
        if (owner == null) return false;
        FieldSlot slot = resolveCachedSlot(owner.getClass(), nameA, nameB);
        if (slot.offset() <= 0L || slot.type() != boolean.class || mhGetBoolean == null) return false;
        try {
            return (boolean) mhGetBoolean.invoke(unsafeInstance, owner, slot.offset());
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean writeField(Object owner, String nameA, String nameB, Object value) {
        if (owner == null) return false;
        FieldSlot slot = resolveCachedSlot(owner.getClass(), nameA, nameB);
        long off = slot.offset();
        Class<?> type = slot.type();
        if (off <= 0L || type == null) return false;
        try {
            if (type.isPrimitive()) {
                if (type == boolean.class) {
                    if (!(value instanceof Boolean b) || mhPutBoolean == null) return false;
                    mhPutBoolean.invoke(unsafeInstance, owner, off, b.booleanValue());
                    return true;
                }
                if (type == int.class) {
                    if (!(value instanceof Integer i) || mhPutInt == null) return false;
                    mhPutInt.invoke(unsafeInstance, owner, off, i.intValue());
                    return true;
                }
                if (type == long.class) {
                    if (!(value instanceof Long l) || mhPutLong == null) return false;
                    mhPutLong.invoke(unsafeInstance, owner, off, l.longValue());
                    return true;
                }
                if (type == float.class) {
                    if (!(value instanceof Float f) || mhPutFloat == null) return false;
                    mhPutFloat.invoke(unsafeInstance, owner, off, f.floatValue());
                    return true;
                }
                if (type == double.class) {
                    if (!(value instanceof Double d) || mhPutDouble == null) return false;
                    mhPutDouble.invoke(unsafeInstance, owner, off, d.doubleValue());
                    return true;
                }
                if (type == byte.class) {
                    if (!(value instanceof Byte b) || mhPutByte == null) return false;
                    mhPutByte.invoke(unsafeInstance, owner, off, b.byteValue());
                    return true;
                }
                if (type == short.class) {
                    if (!(value instanceof Short s) || mhPutShort == null) return false;
                    mhPutShort.invoke(unsafeInstance, owner, off, s.shortValue());
                    return true;
                }
                if (type == char.class) {
                    if (!(value instanceof Character c) || mhPutChar == null) return false;
                    mhPutChar.invoke(unsafeInstance, owner, off, c.charValue());
                    return true;
                }
                return false;
            }
            if (mhPutObject == null) return false;
            mhPutObject.invoke(unsafeInstance, owner, off, value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean writeDoubleField(Object owner, String nameA, String nameB, double value) {
        if (owner == null) return false;
        FieldSlot slot = resolveCachedSlot(owner.getClass(), nameA, nameB);
        if (slot.offset() <= 0L || slot.type() != double.class || mhPutDouble == null) return false;
        try {
            mhPutDouble.invoke(unsafeInstance, owner, slot.offset(), value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean writeFloatField(Object owner, String nameA, String nameB, float value) {
        if (owner == null) return false;
        FieldSlot slot = resolveCachedSlot(owner.getClass(), nameA, nameB);
        if (slot.offset() <= 0L || slot.type() != float.class || mhPutFloat == null) return false;
        try {
            mhPutFloat.invoke(unsafeInstance, owner, slot.offset(), value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean writeBooleanField(Object owner, String nameA, String nameB, boolean value) {
        if (owner == null) return false;
        FieldSlot slot = resolveCachedSlot(owner.getClass(), nameA, nameB);
        if (slot.offset() <= 0L || slot.type() != boolean.class || mhPutBoolean == null) return false;
        try {
            mhPutBoolean.invoke(unsafeInstance, owner, slot.offset(), value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean writeIntField(Object owner, String nameA, String nameB, int value) {
        if (owner == null) return false;
        FieldSlot slot = resolveCachedSlot(owner.getClass(), nameA, nameB);
        if (slot.offset() <= 0L || slot.type() != int.class || mhPutInt == null) return false;
        try {
            mhPutInt.invoke(unsafeInstance, owner, slot.offset(), value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static long objectFieldOffset(Field field) {
        if (field == null || !ensureUnsafe()) return -1L;
        if (field.getDeclaringClass().isHidden()
                && internalUnsafeInstance != null && mhInternalObjectFieldOffset != null) {
            try {
                return (long) mhInternalObjectFieldOffset.invoke(internalUnsafeInstance, field);
            } catch (Throwable ignored) {
            }
        }
        try {
            return (long) mhObjectFieldOffset.invoke(unsafeInstance, field);
        } catch (Throwable ignored) {
            if (internalUnsafeInstance != null && mhInternalObjectFieldOffset != null) {
                try {
                    return (long) mhInternalObjectFieldOffset.invoke(internalUnsafeInstance, field);
                } catch (Throwable ignoredInner) {
                }
            }
            return -1L;
        }
    }

    static Object readObjectFieldAny(Object owner, Field f, long off) {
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

    static void writeObjectFieldAny(Object owner, Field f, long off, Object value) {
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

    static Object readStaticFieldAny(Field f) {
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

    static Method[] declaredMethodsRaw(Class<?> cls) {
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

    static Field findDeclaredFieldDeep(Class<?> cls, String name) {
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

    static List<Executable> collectExecutables(Class<?> cls) {
        List<Executable> list = new ArrayList<>();
        Collections.addAll(list, declaredMethodsRaw(cls));
        Collections.addAll(list, cls.getDeclaredConstructors());
        return list;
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
        if (StealthReflection.class.getClassLoader() != null) loaders.add(StealthReflection.class.getClassLoader());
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

    static ConcurrentHashMap<?, ?> resolveEventBusListeners() {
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

    private static final Set<String> GENERIC_ROOT_NAMESPACES = Set.of(
            "com", "net", "org", "io", "dev", "me", "co", "cn", "jp", "uk", "de", "fr", "ru",
            "gg", "tv", "cc", "xyz", "top", "info", "edu", "gov", "app", "pro", "tech",
            "site", "online", "cloud", "fun", "icu", "moe", "vip", "ltd", "inc", "club",
            "github", "gitlab", "bitbucket", "modrinth", "curseforge");

    private static final Set<String> COMMON_MOD_SUBPACKAGES = Set.of(
            "entity", "entities", "client", "server", "common", "util", "utils",
            "event", "events", "mixin", "mixins", "inject", "core", "world",
            "item", "items", "block", "blocks", "registry", "init", "network", "net",
            "render", "renderer", "renderers", "api", "field", "fields", "asm", "agent",
            "service", "launch", "data", "capability", "command", "commands", "config",
            "gui", "screen", "shader", "shaders", "sound", "effect", "effects",
            "enchantment", "compat", "integration", "internal", "impl",
            "handler", "handlers", "manager", "managers", "packet", "packets");

    static String modPackagePrefix(Class<?> cls) {
        if (cls == null || isSystemOrEngineClass(cls)) {
            return null;
        }
        String clean = stripHiddenSuffix(cls.getName());
        if (clean == null || clean.isEmpty()) {
            return null;
        }
        return computePackagePrefixFromName(clean);
    }

    static String modPackagePrefix(String className) {
        String clean = stripHiddenSuffix(className);
        if (clean == null || isSystemOrEnginePackage(clean)) return null;
        return computePackagePrefixFromName(clean);
    }

    private static String computePackagePrefixFromName(String clean) {
        int first = clean.indexOf('.');
        if (first <= 0) return clean;
        int second = clean.indexOf('.', first + 1);
        if (second <= 0) return clean.substring(0, first + 1);
        int third = clean.indexOf('.', second + 1);
        String seg1 = clean.substring(0, first).toLowerCase(Locale.ROOT);
        if (third > 0 && (GENERIC_ROOT_NAMESPACES.contains(seg1) || isBareRootSystemPrefix(clean.substring(0, second + 1)))) {
            String seg3 = clean.substring(second + 1, third).toLowerCase(Locale.ROOT);
            if (!COMMON_MOD_SUBPACKAGES.contains(seg3)) {
                return clean.substring(0, third + 1);
            }
        }
        return clean.substring(0, second + 1);
    }

    static boolean isBareRootSystemPrefix(String pkgPrefix) {
        if (pkgPrefix == null || pkgPrefix.isEmpty()) return false;
        String norm = pkgPrefix.endsWith(".") ? pkgPrefix : pkgPrefix + ".";
        return "net.minecraft.".equals(norm)
                || "net.minecraftforge.".equals(norm)
                || "net.neoforged.".equals(norm)
                || "com.mojang.".equals(norm)
                || "cpw.mods.".equals(norm)
                || "java.lang.".equals(norm)
                || "java.util.".equals(norm)
                || "java.".equals(norm)
                || "jdk.".equals(norm)
                || "sun.".equals(norm)
                || "org.spongepowered.".equals(norm)
                || "org.objectweb.".equals(norm)
                || "scorn.noc.".equals(norm);
    }

    /** Matches classes sharing the mod root package prefix or the same mod Module/.jar CodeSource. */
    static boolean belongsToSameMod(Class<?> candidate, Class<?> anchorCls, String pkgPrefix) {
        if (candidate == null || candidate.isArray() || candidate.isPrimitive()) return false;
        String name = candidate.getName();
        if (isSystemOrEngineClass(candidate)) return false;
        if (pkgPrefix != null && !pkgPrefix.isEmpty() && !isBareRootSystemPrefix(pkgPrefix)) {
            String dot = pkgPrefix.endsWith(".") ? pkgPrefix : pkgPrefix + ".";
            if (name.startsWith(dot)) return true;
        }
        if (anchorCls == null) return false;
        Class<?> effAnchor = (anchorCls.isHidden() && anchorCls.getSuperclass() != null)
                ? anchorCls.getSuperclass() : anchorCls;
        if (effAnchor == StealthReflection.class || isSystemOrEngineClass(effAnchor)) {
            return false;
        }
        Module am = effAnchor.getModule();
        Module cm = candidate.getModule();
        if (am != null && am == cm && am.isNamed() && am != StealthReflection.class.getModule()) {
            String mn = am.getName();
            if (mn != null && !mn.startsWith("java.") && !mn.startsWith("jdk.")
                    && !mn.startsWith("cpw.") && !mn.startsWith("org.")
                    && !mn.startsWith("com.mojang") && !mn.startsWith("minecraft")
                    && !mn.startsWith("forge") && !mn.startsWith("fml")
                    && !mn.startsWith("noc") && !TRUSTED_FRAMEWORK_MODULES.contains(mn)) {
                return true;
            }
        }
        try {
            var aPd = effAnchor.getProtectionDomain();
            var cPd = candidate.getProtectionDomain();
            var sPd = StealthReflection.class.getProtectionDomain();
            var aCs = aPd == null ? null : aPd.getCodeSource();
            var cCs = cPd == null ? null : cPd.getCodeSource();
            var sCs = sPd == null ? null : sPd.getCodeSource();
            java.net.URL aUrl = aCs == null ? null : aCs.getLocation();
            java.net.URL cUrl = cCs == null ? null : cCs.getLocation();
            java.net.URL sUrl = sCs == null ? null : sCs.getLocation();
            if (aUrl != null && aUrl.equals(cUrl) && !aUrl.equals(sUrl)
                    && aUrl.getPath() != null && aUrl.getPath().toLowerCase(Locale.ROOT).endsWith(".jar")) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static String exactPackagePrefix(String className) {
        String base = stripHiddenSuffix(className);
        if (base == null || isSystemOrEnginePackage(base)) return null;
        int last = base.lastIndexOf('.');
        return last > 0 ? base.substring(0, last + 1) : modPackagePrefix(base);
    }

    static String stripHiddenSuffix(String className) {
        if (className == null) return null;
        int slash = className.indexOf('/');
        return slash > 0 ? className.substring(0, slash) : className;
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

    private static Set<Class<?>> buildGenuineNocturneClassRegistry() {
        Set<Class<?>> reg = Collections.newSetFromMap(new IdentityHashMap<>());
        ClassLoader selfLoader = StealthReflection.class.getClassLoader();
        registerNocturneClassTree(reg, StealthReflection.class);
        registerNocturneCoreClasses(reg, selfLoader);
        registerNocturneModuleClasses(reg, StealthReflection.class.getModule(), selfLoader, "scorn/noc/");
        registerNocturneCodeSourceClasses(reg, StealthReflection.class, selfLoader, "scorn/noc/", false);

        if (!JPMS_GAME_ACTIVE) {
            try {
                Class<?> regressionEntry = Class.forName("scorn.noc.StandardPureJavaTest", false, selfLoader);
                registerNocturneClassTree(reg, regressionEntry);
                registerNocturneCodeSourceClasses(reg, regressionEntry, selfLoader, "scorn/noc/", true);
            } catch (Throwable ignored) {
            }
        }

        String[] serviceAnchors = {
                "scorn.noc.launch.EarlyBridge",
                "scorn.noc.launch.LaunchPipelineGuard",
                "scorn.noc.launch.NocTransformer",
                "scorn.noc.runtime.NocStandardPlugin",
                "scorn.noc.runtime.NocTransformer"
        };
        ClassLoader[] serviceLoaders = {
                selfLoader,
                Thread.currentThread().getContextClassLoader(),
                ClassLoader.getSystemClassLoader()
        };
        for (String anchorName : serviceAnchors) {
            for (ClassLoader loader : serviceLoaders) {
                if (loader == null) {
                    continue;
                }
                try {
                    Class<?> svcCls = Class.forName(anchorName, false, loader);
                    registerNocturneClassTree(reg, svcCls);
                    registerNocturneModuleClasses(reg, svcCls.getModule(), loader, "scorn/noc/");
                    registerNocturneCodeSourceClasses(reg, svcCls, loader, "scorn/noc/", false);
                    break;
                } catch (Throwable ignored) {
                }
            }
        }
        return Collections.unmodifiableSet(reg);
    }

    private static void registerNocturneCoreClasses(Set<Class<?>> reg, ClassLoader loader) {
        Class<?>[] coreClasses = {
                StealthReflection.class,
                StealthFieldScrub.class,
                MonotonicHealthProbe.class,
                StealthDisarmEngine.class,
                StealthContainerSweep.class,
                StealthEscalation.class,
                ClientIsolation.class,
                ExecutedTargets.class,
                IsolatedStateVault.class,
                HiddenStateCarrier.class,
                CombatHooks.class,
                Combat.class,
                HolderArmor.class,
                HolderGuard.class,
                HolderConnectionGuard.class,
                BladeNetwork.class,
                DeathExecutionEngine.class,
                NocturneMod.class,
                NativeBridge.class,
                StandardNativeShield.class,
                MetaspaceSurgery.class,
                KlassShadow.class,
                MethodDefense.class,
                LevelWriteGuards.class,
                InventoryItemsGuard.class,
                HoneypotDecoy.class,
                EventRegistrationAudit.class,
                AuthoritativeTopology.class,
                RetiredEntities.class,
                RetirementQuarantine.class,
                RevivalLinks.class,
                Aim.class,
                NocConfig.class,
                HotSpotFlagShield.class,
                ConstantPoolCacheSurgery.class,
                JvmtiEnvShield.class,
                PageGuardAndThreadShield.class,
                SingletonKlassShields.class
        };
        for (Class<?> cls : coreClasses) {
            registerNocturneClassTree(reg, cls);
        }
        String[] distOrInnerNames = {
                "scorn.noc.CombatKernel",
                "scorn.noc.StandardHotSpotProber",
                "scorn.noc.ClientCombat",
                "scorn.noc.DeathExecutionClient",
                "scorn.noc.DeathExecutionClient$LockedDeathScreen",
                "scorn.noc.NocturneBladeClient",
                "scorn.noc.NocturneBladeItem",
                "scorn.noc.NocturneDeathItem",
                "scorn.noc.NocturneConfigScreen",
                "scorn.noc.NocturneConfigScreenHost",
                "scorn.noc.SingletonKlassShields$CleanListenerList",
                "scorn.noc.SingletonKlassShields$BossOverlayShield",
                "scorn.noc.SingletonKlassShields$BossOverlayShield$CleanBossHealthOverlay"
        };
        for (String name : distOrInnerNames) {
            try {
                registerNocturneClassTree(reg, Class.forName(name, false, loader));
            } catch (Throwable ignored) {
            }
        }
    }

    private static void registerNocturneClassTree(Set<Class<?>> reg, Class<?> cls) {
        if (cls == null || cls.isHidden() || cls.isPrimitive() || cls.isArray()) {
            return;
        }
        if (!cls.getName().startsWith("scorn.noc.")) {
            return;
        }
        if (reg.add(cls)) {
            try {
                for (Class<?> inner : cls.getDeclaredClasses()) {
                    registerNocturneClassTree(reg, inner);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void registerNocturneModuleClasses(
            Set<Class<?>> reg, Module mod, ClassLoader loader, String internalPrefix) {
        if (mod == null || !mod.isNamed() || loader == null) {
            return;
        }
        ModuleLayer layer = mod.getLayer();
        if (layer == null) {
            return;
        }
        try {
            var resolvedOpt = layer.configuration().findModule(mod.getName());
            if (resolvedOpt.isEmpty()) {
                return;
            }
            try (var reader = resolvedOpt.get().reference().open()) {
                reader.list().forEach(entry -> {
                    if (entry.startsWith(internalPrefix) && entry.endsWith(".class") && !entry.endsWith("/module-info.class")) {
                        String dotName = entry.substring(0, entry.length() - 6).replace('/', '.');
                        try {
                            registerNocturneClassTree(reg, Class.forName(dotName, false, loader));
                        } catch (Throwable ignored) {
                        }
                    }
                });
            }
        } catch (Throwable ignored) {
        }
    }

    private static void registerNocturneCodeSourceClasses(
            Set<Class<?>> reg, Class<?> anchor, ClassLoader loader, String internalPrefix, boolean dirOnly) {
        if (anchor == null || loader == null) {
            return;
        }
        try {
            var pd = anchor.getProtectionDomain();
            var cs = pd != null ? pd.getCodeSource() : null;
            java.net.URL url = cs != null ? cs.getLocation() : null;
            if (url == null) {
                return;
            }
            java.nio.file.Path root = java.nio.file.Path.of(url.toURI());
            if (java.nio.file.Files.isDirectory(root)) {
                java.nio.file.Path sub = root.resolve(internalPrefix);
                if (java.nio.file.Files.isDirectory(sub)) {
                    try (var stream = java.nio.file.Files.walk(sub)) {
                        stream.filter(p -> java.nio.file.Files.isRegularFile(p)
                                        && p.getFileName().toString().endsWith(".class"))
                                .forEach(p -> {
                                    String rel = root.relativize(p).toString().replace('\\', '/');
                                    if (rel.startsWith(internalPrefix) && rel.endsWith(".class")) {
                                        String dot = rel.substring(0, rel.length() - 6).replace('/', '.');
                                        try {
                                            registerNocturneClassTree(reg, Class.forName(dot, false, loader));
                                        } catch (Throwable ignored) {
                                        }
                                    }
                                });
                    }
                }
            } else if (!dirOnly && java.nio.file.Files.isRegularFile(root)
                    && root.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".jar")) {
                try (var jar = new java.util.jar.JarFile(root.toFile())) {
                    var en = jar.entries();
                    while (en.hasMoreElements()) {
                        String name = en.nextElement().getName();
                        if (name.startsWith(internalPrefix) && name.endsWith(".class")) {
                            String dot = name.substring(0, name.length() - 6).replace('/', '.');
                            try {
                                registerNocturneClassTree(reg, Class.forName(dot, false, loader));
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    static void registerRuntimeNocturneClass(Class<?> cls) {
        if (!isInternalNocturneCaller()) {
            throw new SecurityException("Nocturne runtime class registration denied");
        }
        if (net.minecraftforge.fml.loading.FMLEnvironment.production) {
            Class<?> caller = INTERNAL_CALLER_WALKER.walk(frames -> frames
                    .map(StackWalker.StackFrame::getDeclaringClass)
                    .filter(c -> c != StealthReflection.class)
                    .findFirst()
                    .orElse(null));
            if (caller != NativeBridge.class) {
                throw new SecurityException("Nocturne runtime class registration denied");
            }
        }
        if (cls == null || cls.isHidden() || cls.getClassLoader() != StealthReflection.class.getClassLoader()) {
            return;
        }
        registerNocturneClassTree(DYNAMIC_NOC_CLASSES, cls);
    }

    static boolean isGenuineNocturneClass(Class<?> cls) {
        if (cls == null) {
            return false;
        }
        if (cls.isHidden()) {
            return HiddenStateCarrier.isRegisteredHiddenCarrier(cls);
        }
        return GENUINE_NOC_CLASSES.contains(cls) || DYNAMIC_NOC_CLASSES.contains(cls);
    }

    static boolean isInternalNocturneCaller() {
        return INTERNAL_CALLER_WALKER.walk(frames -> {
            for (var it = frames.iterator(); it.hasNext(); ) {
                Class<?> cls = it.next().getDeclaringClass();
                if (cls == null) {
                    return false;
                }
                if (cls == StealthReflection.class
                        || cls == StealthFieldScrub.class
                        || cls == MonotonicHealthProbe.class
                        || cls == StealthDisarmEngine.class
                        || cls == StealthContainerSweep.class
                        || cls == StealthEscalation.class
                        || cls == ClientIsolation.class
                        || cls == ExecutedTargets.class
                        || cls == IsolatedStateVault.class
                        || cls == HiddenStateCarrier.class
                        || cls == CombatHooks.class
                        || cls == NativeBridge.class
                        || cls.getEnclosingClass() == IsolatedStateVault.class) {
                    continue;
                }
                return isGenuineNocturneClass(cls);
            }
            return false;
        });
    }

    static boolean isDisguisedFrameworkClass(Class<?> cls) {
        return isDisguisedFrameworkClass(cls, JPMS_GAME_ACTIVE);
    }

    static boolean isDisguisedFrameworkClass(Class<?> cls, boolean enforceJpms) {
        if (cls == null) {
            return false;
        }
        String name = cls.getName();
        if (name.startsWith("scorn.noc.")) {
            if (isGenuineNocturneClass(cls)) {
                return false;
            }
            if (!cls.isHidden() && name.startsWith("scorn.noc.__")) {
                ClassLoader cl = cls.getClassLoader();
                if (cl != null && cl.getClass().getName().startsWith("net.minecraftforge.eventbus.")) {
                    return false;
                }
            }
            return true;
        }
        if (!enforceJpms) {
            return false;
        }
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
        if (mod == StealthReflection.class.getModule()) {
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
        if (cls == null || isDisguisedFrameworkClass(cls)) {
            return false;
        }
        if (isSystemOrEnginePackage(cls.getName())) {
            return true;
        }
        ClassLoader cl = cls.getClassLoader();
        if (cl == null || cl == ClassLoader.getPlatformClassLoader()) {
            return true;
        }
        return isLibraryJarCodeSource(cls);
    }

    private static boolean isLibraryJarCodeSource(Class<?> cls) {
        try {
            var pd = cls.getProtectionDomain();
            var cs = pd != null ? pd.getCodeSource() : null;
            var url = cs != null ? cs.getLocation() : null;
            if (url == null) {
                return false;
            }
            String path = url.getPath();
            if (path == null) {
                return false;
            }
            String norm = path.replace('\\', '/').toLowerCase(Locale.ROOT);
            return norm.contains("/libraries/") && norm.endsWith(".jar");
        } catch (Throwable ignored) {
            return false;
        }
    }

    static Set<Class<?>> collectLoadedModClasses(
            Class<?> anchorCls, String pkgPrefix, Collection<Class<?>> extraAnchors, int maxClasses) {
        Set<Class<?>> out = Collections.newSetFromMap(new IdentityHashMap<>());
        if (maxClasses <= 0 || !ensureUnsafe() || classLoaderClassesOffset <= 0L || mhGetObject == null) {
            return out;
        }
        Set<ClassLoader> loaders = Collections.newSetFromMap(new IdentityHashMap<>());
        if (anchorCls != null && anchorCls.getClassLoader() != null) {
            loaders.add(anchorCls.getClassLoader());
        }
        ClassLoader ctxLoader = Thread.currentThread().getContextClassLoader();
        if (ctxLoader != null) {
            loaders.add(ctxLoader);
        }
        if (StealthReflection.class.getClassLoader() != null) {
            loaders.add(StealthReflection.class.getClassLoader());
        }
        if (extraAnchors != null) {
            for (Class<?> extra : extraAnchors) {
                if (extra != null && extra.getClassLoader() != null) {
                    loaders.add(extra.getClassLoader());
                }
            }
        }
        String filter = (pkgPrefix != null && !pkgPrefix.isEmpty()) ? pkgPrefix : null;
        for (ClassLoader loader : loaders) {
            if (out.size() >= maxClasses) {
                break;
            }
            try {
                Object rawClasses = mhGetObject.invoke(unsafeInstance, loader, classLoaderClassesOffset);
                if (!(rawClasses instanceof Collection<?> col)) {
                    continue;
                }
                Object[] snapshot;
                synchronized (col) {
                    snapshot = col.toArray();
                }
                for (Object item : snapshot) {
                    if (out.size() >= maxClasses) {
                        break;
                    }
                    if (!(item instanceof Class<?> cls) || cls.isHidden() || cls.isArray() || cls.isPrimitive()) {
                        continue;
                    }
                    if (isSystemOrEngineClass(cls)) {
                        continue;
                    }
                    if (filter == null || belongsToSameMod(cls, anchorCls, filter)) {
                        out.add(cls);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return out;
    }

    static boolean isSystemOrEnginePackage(String name) {
        return name.startsWith("net.minecraft.") || name.startsWith("net.minecraftforge.")
                || name.startsWith("net.neoforged.")
                || name.startsWith("com.mojang.") || name.startsWith("cpw.mods.")
                || name.startsWith("java.") || name.startsWith("javax.")
                || name.startsWith("jdk.") || name.startsWith("sun.")
                || name.startsWith("com.sun.")
                || name.startsWith("org.lwjgl.") || name.startsWith("io.netty.")
                || name.startsWith("org.apache.") || name.startsWith("org.slf4j.")
                || name.startsWith("com.google.") || name.startsWith("it.unimi.")
                || name.startsWith("org.junit.") || name.startsWith("worker.org.gradle.")
                || name.startsWith("org.spongepowered.") || name.startsWith("net.minecrell.")
                || name.startsWith("org.objectweb.asm.")
                || name.startsWith("org.joml.") || name.startsWith("com.electronwill.")
                || name.startsWith("oshi.") || name.startsWith("org.openjdk.")
                || name.startsWith("org.antlr.") || name.startsWith("org.jline.")
                || name.startsWith("joptsimple.") || name.startsWith("org.lz4.")
                || name.startsWith("net.jodah.") || name.startsWith("org.jcraft.")
                || name.startsWith("com.ibm.icu.") || name.startsWith("org.jetbrains.")
                || name.startsWith("org.checkerframework.") || name.startsWith("org.jspecify.")
                || name.startsWith("org.w3c.") || name.startsWith("org.xml.")
                || name.startsWith("org.ietf.") || name.startsWith("org.jcp.")
                || name.startsWith("com.typesafe.") || name.startsWith("org.codehaus.")
                || name.startsWith("trove.") || name.startsWith("gnu.trove.")
                || name.startsWith("scorn.noc.");
    }

    static boolean isProtectedOrSystemThread(Thread t) {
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
                || name.startsWith("Sweeper") || name.startsWith("JFR")
                || name.startsWith("Noc-")) {
            return true;
        }
        ThreadGroup tg = t.getThreadGroup();
        return tg != null && "system".equals(tg.getName());
    }

    /** Exact JVM opcode length decoder returning constant-pool indices referenced by INVOKE* instructions. */
    static List<Integer> scanInvokeCpIndices(byte[] code) {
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
