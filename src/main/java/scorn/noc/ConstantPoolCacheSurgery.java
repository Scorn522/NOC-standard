package scorn.noc;

import java.lang.invoke.CallSite;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Predicate;
import sun.misc.Unsafe;

/**
 * Caller-side {@code ConstantPoolCache} call-site redirection and permanent HotSpot JIT compilation
 * banishment ({@code not_c1_compilable | not_c2_compilable | not_osr_compilable}).
 */
final class ConstantPoolCacheSurgery {
    private static final Unsafe UNSAFE = StandardNativeShield.sharedUnsafe();
    private static final Object INIT_LOCK = new Object();

    private static volatile boolean initialized;
    private static volatile boolean cpCacheReady;

    private static int flagNotC1 = 0x04000000;
    private static int flagNotC2 = 0x08000000;
    private static int flagNotOsr = 0x10000000;

    private static long offInstanceKlassConstants = -1L;
    private static long offConstantPoolCache = -1L;
    private static long offCpCacheLength = -1L;
    private static long offCpCacheResolvedRefs = -1L;
    private static long sizeofCpCache = -1L;
    private static long offCpcEntryF1 = -1L;
    private static long offCpcEntryF2 = -1L;
    private static long offCpcEntryIndices = -1L;
    private static long sizeofCpcEntry = -1L;

    private static final Set<Class<?>> DEOPTED_CALLER_CLASSES =
            Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private static final Set<Class<?>> RETAINED_DONOR_CLASSES =
            Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<>());
    private static final Set<Class<?>> NEUTERED_RESOLVED_REFS_CLASSES =
            Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));

    private static final Runnable NOOP_RUNNABLE = () -> {};
    private static final Consumer<Object> NOOP_CONSUMER = x -> {};
    private static final BiConsumer<Object, Object> NOOP_BICONSUMER = (x, y) -> {};
    private static final Predicate<Object> FALSE_PREDICATE = x -> false;
    private static final BooleanSupplier FALSE_BOOL_SUPPLIER = () -> false;

    private ConstantPoolCacheSurgery() {}

    static boolean isCpCacheReady() {
        ensureInitialized();
        return cpCacheReady;
    }

    private static void ensureInitialized() {
        if (initialized) {
            return;
        }
        synchronized (INIT_LOCK) {
            if (initialized) {
                return;
            }
            try {
                cpCacheReady = probeLayout();
            } catch (Throwable ignored) {
                cpCacheReady = false;
            } finally {
                initialized = true;
            }
        }
    }

    private static boolean probeLayout() {
        if (UNSAFE == null || !StandardNativeShield.isWindows64() || !MetaspaceSurgery.ensureInitialized()) {
            return false;
        }
        long pIntConsts = MetaspaceSurgery.readExportGlobalPtr("gHotSpotVMIntConstants");
        int iNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMIntConstantEntryNameOffset");
        int iValOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMIntConstantEntryValueOffset");
        int iStride = MetaspaceSurgery.readExportSmallInt("gHotSpotVMIntConstantEntryArrayStride");
        if (pIntConsts != 0L && iNameOff >= 0 && iValOff >= 0 && iStride > 0) {
            for (int i = 0; i < 4096; i++) {
                long entry = pIntConsts + (long) i * iStride;
                if (!StandardNativeShield.isMemoryAccessible(entry, iStride, false)) {
                    break;
                }
                long namePtr = UNSAFE.getLong(entry + iNameOff);
                if (namePtr == 0L) {
                    break;
                }
                String name = MetaspaceSurgery.readCString(namePtr);
                if (name == null) {
                    continue;
                }
                int val = UNSAFE.getInt(entry + iValOff);
                switch (name) {
                    case "JVM_ACC_NOT_C1_COMPILABLE" -> flagNotC1 = val;
                    case "JVM_ACC_NOT_C2_COMPILABLE" -> flagNotC2 = val;
                    case "JVM_ACC_NOT_OSR_COMPILABLE" -> flagNotOsr = val;
                    default -> {}
                }
            }
        }

        long pStructs = MetaspaceSurgery.readExportGlobalPtr("gHotSpotVMStructs");
        long pTypes = MetaspaceSurgery.readExportGlobalPtr("gHotSpotVMTypes");
        if (pStructs == 0L || pTypes == 0L) {
            return false;
        }
        int sTypeNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryTypeNameOffset");
        int sFieldNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryFieldNameOffset");
        int sIsStaticOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryIsStaticOffset");
        int sOffsetOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryOffsetOffset");
        int sStride = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryArrayStride");
        int tTypeNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMTypeEntryTypeNameOffset");
        int tSizeOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMTypeEntrySizeOffset");
        int tStride = MetaspaceSurgery.readExportSmallInt("gHotSpotVMTypeEntryArrayStride");
        if (sTypeNameOff < 0 || sFieldNameOff < 0 || sIsStaticOff < 0 || sOffsetOff < 0
                || sStride <= 0 || tTypeNameOff < 0 || tSizeOff < 0 || tStride <= 0) {
            return false;
        }

        for (int i = 0; i < 16384; i++) {
            long entry = pStructs + (long) i * sStride;
            if (!StandardNativeShield.isMemoryAccessible(entry, sStride, false)) {
                break;
            }
            long fieldNamePtr = UNSAFE.getLong(entry + sFieldNameOff);
            if (fieldNamePtr == 0L) {
                break;
            }
            if (UNSAFE.getInt(entry + sIsStaticOff) != 0) {
                continue;
            }
            String typeName = MetaspaceSurgery.readCString(UNSAFE.getLong(entry + sTypeNameOff));
            String fieldName = MetaspaceSurgery.readCString(fieldNamePtr);
            if (typeName == null || fieldName == null) {
                continue;
            }
            long off = UNSAFE.getLong(entry + sOffsetOff);
            switch (typeName) {
                case "InstanceKlass" -> {
                    if ("_constants".equals(fieldName)) {
                        offInstanceKlassConstants = off;
                    }
                }
                case "ConstantPool" -> {
                    if ("_cache".equals(fieldName)) {
                        offConstantPoolCache = off;
                    }
                }
                case "ConstantPoolCache" -> {
                    if ("_length".equals(fieldName)) {
                        offCpCacheLength = off;
                    } else if ("_resolved_references".equals(fieldName)) {
                        offCpCacheResolvedRefs = off;
                    }
                }
                case "ConstantPoolCacheEntry" -> {
                    if ("_f1".equals(fieldName)) {
                        offCpcEntryF1 = off;
                    } else if ("_f2".equals(fieldName)) {
                        offCpcEntryF2 = off;
                    } else if ("_indices".equals(fieldName)) {
                        offCpcEntryIndices = off;
                    }
                }
                default -> {}
            }
        }
        for (int i = 0; i < 8192; i++) {
            long entry = pTypes + (long) i * tStride;
            if (!StandardNativeShield.isMemoryAccessible(entry, tStride, false)) {
                break;
            }
            long typeNamePtr = UNSAFE.getLong(entry + tTypeNameOff);
            if (typeNamePtr == 0L) {
                break;
            }
            String typeName = MetaspaceSurgery.readCString(typeNamePtr);
            if ("ConstantPoolCache".equals(typeName)) {
                sizeofCpCache = UNSAFE.getLong(entry + tSizeOff);
            } else if ("ConstantPoolCacheEntry".equals(typeName)) {
                sizeofCpcEntry = UNSAFE.getLong(entry + tSizeOff);
            }
        }
        return offConstantPoolCache >= 0L
                && offCpCacheLength >= 0L
                && sizeofCpCache > 0L
                && offCpcEntryF1 >= 0L
                && sizeofCpcEntry >= 8L;
    }

    static boolean banishMethodFromJit(Class<?> cls, String name, String desc) {
        if (cls == null || name == null || name.isEmpty()
                || StealthReflection.isTrustedVanillaClass(cls)
                || StealthReflection.isSystemOrEngineClass(cls)
                || !MetaspaceSurgery.ensureInitialized()) {
            return false;
        }
        ensureInitialized();
        long methodPtr = MetaspaceSurgery.methodAddress(cls, name, desc);
        if (methodPtr == 0L) {
            return false;
        }
        return banishMethodPtrFromJit(methodPtr, cls, desc, true);
    }

    static boolean banishMethodPtrFromJit(long methodPtr, Class<?> ownerCls, String desc, boolean deoptExistingCode) {
        if (methodPtr == 0L || ownerCls == null || UNSAFE == null
                || StealthReflection.isTrustedVanillaClass(ownerCls)
                || StealthReflection.isSystemOrEngineClass(ownerCls)
                || !MetaspaceSurgery.ensureInitialized()) {
            return false;
        }
        ensureInitialized();
        long offAcc = MetaspaceSurgery.offMethodAccessFlags();
        if (offAcc < 0L || !StandardNativeShield.isMemoryAccessible(methodPtr + offAcc, 4L, true)) {
            return false;
        }
        long accOffset = offAcc + MetaspaceSurgery.offAccessFlagsFlags();
        int flags = UNSAFE.getInt(methodPtr + accOffset);
        int banishBits = flagNotC1 | flagNotC2 | flagNotOsr;
        boolean updated = false;
        if ((flags & banishBits) != banishBits) {
            UNSAFE.putInt(methodPtr + accOffset, flags | banishBits);
            updated = true;
        }
        if (deoptExistingCode) {
            deoptSingleMethod(methodPtr, ownerCls, desc);
        }
        if (updated || deoptExistingCode) {
            CombatHooks.mark("standard.method_jit_banished");
            return true;
        }
        return false;
    }

    private static void deoptSingleMethod(long methodPtr, Class<?> ownerCls, String desc) {
        long offCode = MetaspaceSurgery.offMethodCode();
        long offState = MetaspaceSurgery.offCompiledState();
        long offComp = MetaspaceSurgery.offMethodFromCompiled();
        long offInterp = MetaspaceSurgery.offMethodFromInterpreted();
        long offI2i = MetaspaceSurgery.offMethodI2iEntry();
        if (offCode < 0L || !StandardNativeShield.isMemoryAccessible(methodPtr + offCode, 8L, true)) {
            return;
        }
        long curCode = UNSAFE.getLong(methodPtr + offCode);
        if (curCode != 0L) {
            UNSAFE.putLong(methodPtr + offCode, 0L);
            if (offState >= 0L && StandardNativeShield.isMemoryAccessible(curCode + offState, 1L, true)) {
                byte st = UNSAFE.getByte(curCode + offState);
                if (st == 0 || st == 1) {
                    UNSAFE.putByte(curCode + offState, (byte) 2);
                }
            }
            if (offI2i >= 0L && offInterp >= 0L && StandardNativeShield.isMemoryAccessible(methodPtr + offI2i, 8L, false)) {
                long i2i = UNSAFE.getLong(methodPtr + offI2i);
                if (i2i != 0L && StandardNativeShield.isMemoryAccessible(methodPtr + offInterp, 8L, true)) {
                    UNSAFE.putLong(methodPtr + offInterp, i2i);
                }
            }
            if (offComp >= 0L && StandardNativeShield.isMemoryAccessible(methodPtr + offComp, 8L, true)) {
                long c2i = MetaspaceSurgery.resolveCompatibleC2i(ownerCls, methodPtr, desc);
                if (c2i != 0L) {
                    UNSAFE.putLong(methodPtr + offComp, c2i);
                }
            }
        }
    }

    private static long resolveConstantPoolOfClass(Class<?> cls) {
        if (cls == null || UNSAFE == null || !MetaspaceSurgery.ensureInitialized()) {
            return 0L;
        }
        long ik = MetaspaceSurgery.klassOf(cls);
        if (ik != 0L && offInstanceKlassConstants >= 0L
                && StandardNativeShield.isMemoryAccessible(ik + offInstanceKlassConstants, 8L, false)) {
            long cp = UNSAFE.getLong(ik + offInstanceKlassConstants);
            if (cp != 0L && StandardNativeShield.isMemoryAccessible(cp, 16L, false)) {
                return cp;
            }
        }
        long offCm = MetaspaceSurgery.offMethodConstMethod();
        long offConst = MetaspaceSurgery.offConstMethodConstants();
        if (offCm >= 0L && offConst >= 0L) {
            for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
                long mp = MetaspaceSurgery.methodAddress(cls, m.getName(), StealthReflection.jvmMethodDescriptor(m));
                if (mp != 0L && StandardNativeShield.isMemoryAccessible(mp + offCm, 8L, false)) {
                    long cm = UNSAFE.getLong(mp + offCm);
                    if (cm != 0L && StandardNativeShield.isMemoryAccessible(cm + offConst, 8L, false)) {
                        long cp = UNSAFE.getLong(cm + offConst);
                        if (cp != 0L) {
                            return cp;
                        }
                    }
                }
            }
        }
        return 0L;
    }

    static int redirectCallerCpCacheToExistingDonor(
            Class<?> callerCls, long targetMethodPtr, long donorMethodPtr) {
        if (callerCls == null || targetMethodPtr == 0L || donorMethodPtr == 0L
                || targetMethodPtr == donorMethodPtr
                || callerCls.isInterface() || callerCls.isPrimitive() || callerCls.isArray()
                || StealthReflection.isTrustedVanillaClass(callerCls)
                || StealthReflection.isSystemOrEngineClass(callerCls)
                || !isCpCacheReady()) {
            return 0;
        }
        long cp = resolveConstantPoolOfClass(callerCls);
        if (cp == 0L || !StandardNativeShield.isMemoryAccessible(cp + offConstantPoolCache, 8L, false)) {
            return 0;
        }
        long cpCache = UNSAFE.getLong(cp + offConstantPoolCache);
        if (cpCache == 0L || !StandardNativeShield.isMemoryAccessible(cpCache + offCpCacheLength, 4L, false)) {
            return 0;
        }
        int length = UNSAFE.getInt(cpCache + offCpCacheLength);
        if (length <= 0 || length > 16384) {
            return 0;
        }
        long baseAddr = (cpCache + sizeofCpCache + 7L) & ~7L;
        int redirected = 0;
        for (int i = 0; i < length; i++) {
            long entryAddr = baseAddr + (long) i * sizeofCpcEntry;
            if (!StandardNativeShield.isMemoryAccessible(entryAddr, sizeofCpcEntry, false)) {
                break;
            }
            if (UNSAFE.getLong(entryAddr + offCpcEntryF1) == targetMethodPtr
                    && StandardNativeShield.isMemoryAccessible(entryAddr + offCpcEntryF1, 8L, true)) {
                UNSAFE.putLong(entryAddr + offCpcEntryF1, donorMethodPtr);
                redirected++;
            }
            if (offCpcEntryF2 >= 0L && Long.compareUnsigned(targetMethodPtr, 0x10000L) > 0
                    && UNSAFE.getLong(entryAddr + offCpcEntryF2) == targetMethodPtr
                    && StandardNativeShield.isMemoryAccessible(entryAddr + offCpcEntryF2, 8L, true)) {
                UNSAFE.putLong(entryAddr + offCpcEntryF2, donorMethodPtr);
                redirected++;
            }
        }
        if (redirected > 0) {
            CombatHooks.mark("standard.cpcache_redirected");
        }
        return redirected;
    }

    /**
     * Redirects resolved {@code ConstantPoolCacheEntry::_f1} call-site pointers inside {@code callerCls}
     * pointing to {@code targetOwner.targetMethodName(targetDesc)} toward an isolated signature-matched
     * no-op donor {@code Method*}, leaving {@code targetOwner}'s own Metaspace {@code Method}/{@code ConstMethod}
     * completely unmodified.
     */
    static int redirectCallerCpCache(
            Class<?> callerCls, Class<?> targetOwner, String targetMethodName, String targetDesc, boolean returnTrue) {
        if (callerCls == null || targetOwner == null || targetMethodName == null || targetDesc == null
                || callerCls.isInterface() || callerCls.isPrimitive() || callerCls.isArray()
                || StealthReflection.isTrustedVanillaClass(callerCls)
                || StealthReflection.isSystemOrEngineClass(callerCls)
                || StealthReflection.isTrustedVanillaClass(targetOwner)
                || StealthReflection.isSystemOrEngineClass(targetOwner)
                || !isCpCacheReady()) {
            return 0;
        }
        long targetMethodPtr = MetaspaceSurgery.methodAddress(targetOwner, targetMethodName, targetDesc);
        if (targetMethodPtr == 0L) {
            return 0;
        }
        Method targetReflect = findReflectMethod(targetOwner, targetMethodName, targetDesc);
        if (targetReflect == null) {
            return 0;
        }
        long cp = resolveConstantPoolOfClass(callerCls);
        if (cp == 0L || !StandardNativeShield.isMemoryAccessible(cp + offConstantPoolCache, 8L, false)) {
            return 0;
        }
        long cpCache = UNSAFE.getLong(cp + offConstantPoolCache);
        if (cpCache == 0L || !StandardNativeShield.isMemoryAccessible(cpCache + offCpCacheLength, 4L, false)) {
            return 0;
        }
        int length = UNSAFE.getInt(cpCache + offCpCacheLength);
        if (length <= 0 || length > 16384) {
            return 0;
        }
        long baseAddr = (cpCache + sizeofCpCache + 7L) & ~7L;
        long donorMethodPtr = 0L;
        int redirected = 0;
        for (int i = 0; i < length; i++) {
            long entryAddr = baseAddr + (long) i * sizeofCpcEntry;
            if (!StandardNativeShield.isMemoryAccessible(entryAddr, sizeofCpcEntry, false)) {
                break;
            }
            long f1 = UNSAFE.getLong(entryAddr + offCpcEntryF1);
            if (f1 != targetMethodPtr) {
                continue;
            }
            if (donorMethodPtr == 0L) {
                Method donor = KlassShadow.buildFreshIsolatedDonorMethod(
                        targetOwner,
                        targetMethodName,
                        targetReflect.getParameterTypes(),
                        targetReflect.getReturnType(),
                        Modifier.isStatic(targetReflect.getModifiers()),
                        returnTrue);
                if (donor == null) {
                    return redirected;
                }
                RETAINED_DONOR_CLASSES.add(donor.getDeclaringClass());
                donorMethodPtr = MetaspaceSurgery.methodAddress(
                        donor.getDeclaringClass(), donor.getName(), targetDesc);
                if (donorMethodPtr == 0L) {
                    return redirected;
                }
            }
            if (StandardNativeShield.isMemoryAccessible(entryAddr + offCpcEntryF1, 8L, true)) {
                UNSAFE.putLong(entryAddr + offCpcEntryF1, donorMethodPtr);
                redirected++;
            }
        }
        if (redirected > 0) {
            if (DEOPTED_CALLER_CLASSES.size() < 256 && DEOPTED_CALLER_CLASSES.add(callerCls)) {
                for (Method m : StealthReflection.declaredMethodsRaw(callerCls)) {
                    if (Modifier.isAbstract(m.getModifiers()) || Modifier.isNative(m.getModifiers())) {
                        continue;
                    }
                    String desc = StealthReflection.jvmMethodDescriptor(m);
                    long mp = MetaspaceSurgery.methodAddress(callerCls, m.getName(), desc);
                    if (mp != 0L) {
                        deoptSingleMethod(mp, callerCls, desc);
                    }
                }
            }
            CombatHooks.mark("standard.cpcache_redirected");
        }
        return redirected;
    }

    static boolean hasCpCache(Class<?> cls) {
        if (cls == null || !isCpCacheReady() || offCpcEntryIndices < 0L) {
            return false;
        }
        long cp = resolveConstantPoolOfClass(cls);
        if (cp == 0L || !StandardNativeShield.isMemoryAccessible(cp + offConstantPoolCache, 8L, false)) {
            return false;
        }
        long cpCache = UNSAFE.getLong(cp + offConstantPoolCache);
        if (cpCache == 0L || !StandardNativeShield.isMemoryAccessible(cpCache + offCpCacheLength, 4L, false)) {
            return false;
        }
        int length = UNSAFE.getInt(cpCache + offCpCacheLength);
        return length > 0 && length <= 16384;
    }

    static int resolveCpIndexFromCacheIndex(Class<?> cls, int cpCacheIdx) {
        if (cls == null || cpCacheIdx < 0 || !isCpCacheReady() || offCpcEntryIndices < 0L) {
            return -1;
        }
        long cp = resolveConstantPoolOfClass(cls);
        if (cp == 0L || !StandardNativeShield.isMemoryAccessible(cp + offConstantPoolCache, 8L, false)) {
            return -1;
        }
        long cpCache = UNSAFE.getLong(cp + offConstantPoolCache);
        if (cpCache == 0L || !StandardNativeShield.isMemoryAccessible(cpCache + offCpCacheLength, 4L, false)) {
            return -1;
        }
        int length = UNSAFE.getInt(cpCache + offCpCacheLength);
        if (length <= 0 || length > 16384 || cpCacheIdx >= length) {
            return -1;
        }
        long baseAddr = (cpCache + sizeofCpCache + 7L) & ~7L;
        long entryAddr = baseAddr + (long) cpCacheIdx * sizeofCpcEntry;
        if (!StandardNativeShield.isMemoryAccessible(entryAddr, sizeofCpcEntry, false)) {
            return -1;
        }
        int cpIdx = UNSAFE.getShort(entryAddr + offCpcEntryIndices) & 0xFFFF;
        return cpIdx > 0 ? cpIdx : -1;
    }

    static Object[] readResolvedReferencesArray(Class<?> cls) {
        if (cls == null || !isCpCacheReady() || offCpCacheResolvedRefs < 0L) {
            return null;
        }
        long cp = resolveConstantPoolOfClass(cls);
        if (cp == 0L || !StandardNativeShield.isMemoryAccessible(cp + offConstantPoolCache, 8L, false)) {
            return null;
        }
        long cpCache = UNSAFE.getLong(cp + offConstantPoolCache);
        if (cpCache == 0L || !StandardNativeShield.isMemoryAccessible(cpCache + offCpCacheResolvedRefs, 8L, false)) {
            return null;
        }
        long oopHandleObjPtr = UNSAFE.getLong(cpCache + offCpCacheResolvedRefs);
        if (Long.compareUnsigned(oopHandleObjPtr, 0x10000L) <= 0
                || (oopHandleObjPtr & 7L) != 0L
                || !StandardNativeShield.isMemoryAccessible(oopHandleObjPtr, 8L, false)) {
            return null;
        }
        long rawOop = UNSAFE.getLong(oopHandleObjPtr);
        Object obj = HardwareWatchpointTrap.materializeHeapObject(rawOop);
        return obj instanceof Object[] arr ? arr : null;
    }

    static int neuterResolvedLambdaReferences(Class<?> cls) {
        if (cls == null || cls.isInterface() || cls.isArray() || cls.isPrimitive()
                || StealthReflection.isTrustedVanillaClass(cls)
                || StealthReflection.isSystemOrEngineClass(cls)) {
            return 0;
        }
        if (NEUTERED_RESOLVED_REFS_CLASSES.size() >= 512 || !NEUTERED_RESOLVED_REFS_CLASSES.add(cls)) {
            return 0;
        }
        Object[] refs = readResolvedReferencesArray(cls);
        if (refs == null || refs.length == 0) {
            return 0;
        }
        int neutered = 0;
        for (int i = 0; i < refs.length; i++) {
            Object elem = refs[i];
            if (elem == null) {
                continue;
            }
            if (elem instanceof CallSite cs) {
                MethodType mt = cs.type();
                if (mt.returnType() == String.class) {
                    continue;
                }
                MethodHandle noop = buildNoopHandleForType(mt);
                if (noop != null) {
                    boolean updated = false;
                    try {
                        cs.setTarget(noop);
                        updated = true;
                    } catch (Throwable ignored) {
                    }
                    if (!updated) {
                        var targetField = StealthReflection.findDeclaredFieldDeep(CallSite.class, "target");
                        if (targetField != null) {
                            long off = StealthReflection.objectFieldOffset(targetField);
                            if (off > 0L) {
                                UNSAFE.putObject(cs, off, noop);
                                UNSAFE.storeFence();
                                updated = true;
                            }
                        }
                    }
                    if (updated) {
                        neutered++;
                    }
                }
            } else if (elem instanceof MethodHandle mh) {
                MethodType mt = mh.type();
                if (mt.returnType() == String.class) {
                    continue;
                }
                MethodHandle noop = buildNoopHandleForType(mt);
                if (noop != null) {
                    refs[i] = noop;
                    neutered++;
                }
            } else if (elem.getClass().isSynthetic() || elem.getClass().isHidden()) {
                if (elem instanceof Runnable) {
                    refs[i] = NOOP_RUNNABLE;
                    neutered++;
                } else if (elem instanceof BooleanSupplier) {
                    refs[i] = FALSE_BOOL_SUPPLIER;
                    neutered++;
                } else if (elem instanceof Predicate<?>) {
                    refs[i] = FALSE_PREDICATE;
                    neutered++;
                } else if (elem instanceof Consumer<?>) {
                    refs[i] = NOOP_CONSUMER;
                    neutered++;
                } else if (elem instanceof BiConsumer<?, ?>) {
                    refs[i] = NOOP_BICONSUMER;
                    neutered++;
                }
            }
        }
        if (neutered > 0) {
            for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
                if (Modifier.isAbstract(m.getModifiers()) || Modifier.isNative(m.getModifiers())) {
                    continue;
                }
                String desc = StealthReflection.jvmMethodDescriptor(m);
                long mp = MetaspaceSurgery.methodAddress(cls, m.getName(), desc);
                if (mp != 0L) {
                    deoptSingleMethod(mp, cls, desc);
                }
            }
            CombatHooks.mark("standard.resolved_refs_neutered");
        }
        return neutered;
    }

    private static MethodHandle buildNoopHandleForType(MethodType mt) {
        if (mt == null) {
            return null;
        }
        try {
            Class<?> ret = mt.returnType();
            if (ret == void.class) {
                return MethodHandles.empty(mt);
            }
            if (ret == boolean.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(boolean.class, Boolean.FALSE), 0, mt.parameterList());
            }
            if (ret == float.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(float.class, 0.0F), 0, mt.parameterList());
            }
            if (ret == double.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(double.class, 0.0D), 0, mt.parameterList());
            }
            if (ret == int.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(int.class, 0), 0, mt.parameterList());
            }
            if (ret == long.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(long.class, 0L), 0, mt.parameterList());
            }
            if (ret == Runnable.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(Runnable.class, NOOP_RUNNABLE), 0, mt.parameterList());
            }
            if (ret == Consumer.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(Consumer.class, NOOP_CONSUMER), 0, mt.parameterList());
            }
            if (ret == BiConsumer.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(BiConsumer.class, NOOP_BICONSUMER), 0, mt.parameterList());
            }
            if (ret == Predicate.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(Predicate.class, FALSE_PREDICATE), 0, mt.parameterList());
            }
            if (ret == BooleanSupplier.class) {
                return MethodHandles.dropArguments(
                        MethodHandles.constant(BooleanSupplier.class, FALSE_BOOL_SUPPLIER), 0, mt.parameterList());
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static Method findReflectMethod(Class<?> owner, String name, String desc) {
        for (Method m : StealthReflection.declaredMethodsRaw(owner)) {
            if (name.equals(m.getName()) && desc.equals(StealthReflection.jvmMethodDescriptor(m))) {
                return m;
            }
        }
        return null;
    }
}
