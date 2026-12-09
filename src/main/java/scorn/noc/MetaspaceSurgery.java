package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import sun.misc.Unsafe;

/**
 * Pure-Java HotSpot JDK 17 x64 Metaspace ConstMethod, Method, and CompiledMethod patcher.
 * Uses jvm.dll VMStructs exports and self-calibrates on an internal sentinel class
 * before mutating any non-system third-party target methods, completely bypassing JVMTI.
 */
final class MetaspaceSurgery {
    private static final Unsafe UNSAFE = resolveUnsafe();
    private static final Object INIT_LOCK = new Object();
    private static final Set<String> STUBBED_KEYS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<Class<?>> NEUTRALIZED_ENTITY_CLASSES =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<Class<?>> CHA_DEOPTED_CLASSES =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<Class<?>> RETAINED_DONOR_CLASSES =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<Long> CONSUMED_DONOR_CPS =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final ConcurrentHashMap<Class<?>, Long> PROTOTYPE_KLASS_WORDS = new ConcurrentHashMap<>();
    private static final Set<Class<?>> EXORCISED_SUBCLASSES =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Object HIDDEN_UNFLAG_LOCK = new Object();
    private static final StackWalker STACK_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static final ConcurrentLinkedQueue<PendingOffStackFinalize> PENDING_OFFSTACK_FINALIZATIONS =
            new ConcurrentLinkedQueue<>();
    private static final Set<Long> PENDING_OFFSTACK_PTRS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final List<SelfMethodBaseline> SELF_METHOD_BASELINES = new CopyOnWriteArrayList<>();
    private static final Set<Long> SELF_METHOD_PTRS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final List<SelfNativeBaseline> SELF_NATIVE_BASELINES = new CopyOnWriteArrayList<>();
    private static final Set<Long> SELF_NATIVE_METHOD_PTRS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final AtomicInteger SELF_METHODS_HEALED = new AtomicInteger();
    private static final String EVENT_BUS_CLASS = "net.minecraftforge.eventbus.EventBus";
    private static final String EVENT_BUS_POST_1_DESC = "(Lnet/minecraftforge/eventbus/api/Event;)Z";
    private static final String EVENT_BUS_POST_2_DESC =
            "(Lnet/minecraftforge/eventbus/api/Event;Lnet/minecraftforge/eventbus/api/IEventBusInvokeDispatcher;)Z";
    private static final String ENTITY_TICK_LIST_CLASS = "net.minecraft.world.level.entity.EntityTickList";
    private static final String ENTITY_TICK_LIST_FOREACH_DESC = "(Ljava/util/function/Consumer;)V";
    private static final List<EventBusPostBaseline> EVENT_BUS_POST_BASELINES = new CopyOnWriteArrayList<>();
    private static volatile EntityTickListBaseline entityTickListBaseline;
    private static final AtomicInteger EVENT_BUS_HEALS = new AtomicInteger();
    private static volatile boolean selfGuardArmed;
    private static volatile boolean kernelGuardArmed;
    private static volatile boolean defineClass0Snapshotted;
    private static volatile boolean defineClass1Snapshotted;
    private static volatile boolean defineClass2Snapshotted;
    private static final Set<String> SAFE_SKIP_NAMES = Set.of(
            "<init>", "<clinit>",
            "equals", "hashCode", "toString", "clone",
            "getId", "m_19879_", "getUUID", "m_20148_", "getStringUUID", "m_20149_",
            "level", "m_9236_", "getLevel", "getType", "m_6095_",
            "getRemovalReason", "m_146911_",
            "position", "m_20182_", "blockPosition", "m_20183_",
            "getName", "m_7755_", "getDisplayName", "m_5446_",
            "getEntityData", "m_20088_"
    );

    private static volatile boolean initialized;
    private static volatile boolean ready;
    private static volatile boolean nativeRedirectReady;
    private static volatile String initStatus = "uninitialized";

    private static long javaLangClassKlassOffset = -1L;
    private static long offInstanceKlassMethods = -1L;
    private static long offInstanceKlassConstants = -1L;
    private static long offMethodConstMethod = -1L;
    private static long offMethodCode = -1L;
    private static long offMethodFromCompiled = -1L;
    private static long offMethodFromInterpreted = -1L;
    private static long offMethodI2iEntry = -1L;
    private static long offMethodAccessFlags = -1L;
    private static long sizeofMethod = -1L;
    private static long offConstMethodConstants = -1L;
    private static long offConstMethodCodeSize = -1L;
    private static long offConstMethodNameIndex = -1L;
    private static long offConstMethodSigIndex = -1L;
    private static long offSymbolLength = -1L;
    private static long offSymbolBody = -1L;
    private static long offCompiledVerifiedEntry = -1L;
    private static long offCompiledState = -1L;
    private static long sizeofConstMethod = -1L;
    private static long sizeofConstantPool = -1L;
    private static long sizeofInstanceKlass = -1L;
    private static long offKlassVtableLen = -1L;
    private static long offKlassItableLen = -1L;
    private static long offKlassLayoutHelper = -1L;
    private static long offKlassName = -1L;
    private static long offKlassCld = -1L;
    private static long offKlassNextLink = -1L;
    private static long offCldKlasses = -1L;
    private static long offMethodMethodData = -1L;
    private static long offMdoDataSize = -1L;
    private static long offMdoData = -1L;
    private static long offKlassSubklass = -1L;
    private static long offKlassNextSibling = -1L;
    private static long offKlassAccessFlags = -1L;
    private static long offAccessFlagsFlags = 0L;
    private static long offMethodVtableIndex = -1L;
    private static long offConstMethodParamsSize = -1L;
    private static long offConstMethodMethodIdnum = -1L;
    private static long offConstantPoolHolder = -1L;
    private static long offConstantPoolCache = -1L;
    private static long arrayMethodDataOffset = 8L;
    private static volatile long lastRedefineReassertNanos;
    private static volatile long offClassRedefinedCount = Long.MIN_VALUE;

    private static int readClassRedefinedCount(Class<?> cls) {
        if (cls == null || UNSAFE == null) {
            return -1;
        }
        long off = offClassRedefinedCount;
        if (off == Long.MIN_VALUE) {
            long resolved = -1L;
            try {
                java.lang.reflect.Field f = StealthReflection.findDeclaredFieldDeep(
                        Class.class, "classRedefinedCount");
                if (f != null) {
                    resolved = StealthReflection.objectFieldOffset(f);
                }
            } catch (Throwable ignored) {
            }
            offClassRedefinedCount = resolved;
            off = resolved;
        }
        return off > 0L ? UNSAFE.getInt(cls, off) : -1;
    }

    private static final class SelfMethodBaseline {
        final Class<?> ownerClass;
        final String methodName;
        final String desc;
        volatile long methodPtr;
        volatile long origConstMethod;
        volatile long origConstantPool;
        volatile long codeAddr;
        volatile int codeSize;
        volatile byte[] expectedHead;
        final long expectedI2i;
        final long initialC2i;
        volatile long lastCleanCode;
        volatile long lastCleanVep;
        volatile byte[] lastCleanVepHead;
        volatile int redefinedCount;

        SelfMethodBaseline(Class<?> ownerClass, String methodName, String desc, long methodPtr,
                           long origConstMethod, long origConstantPool,
                           long codeAddr, int codeSize, byte[] expectedHead,
                           long expectedI2i, long initialC2i,
                           long lastCleanCode, long lastCleanVep, byte[] lastCleanVepHead,
                           int redefinedCount) {
            this.ownerClass = ownerClass;
            this.methodName = methodName;
            this.desc = desc;
            this.methodPtr = methodPtr;
            this.origConstMethod = origConstMethod;
            this.origConstantPool = origConstantPool;
            this.codeAddr = codeAddr;
            this.codeSize = codeSize;
            this.expectedHead = expectedHead;
            this.expectedI2i = expectedI2i;
            this.initialC2i = initialC2i;
            this.lastCleanCode = lastCleanCode;
            this.lastCleanVep = lastCleanVep;
            this.lastCleanVepHead = lastCleanVepHead;
            this.redefinedCount = redefinedCount;
        }
    }

    private static final class SelfNativeBaseline {
        final Method method;
        final long methodPtr;
        final long fnSlotAddr;
        final long expectedFn;

        SelfNativeBaseline(Method method, long methodPtr, long fnSlotAddr, long expectedFn) {
            this.method = method;
            this.methodPtr = methodPtr;
            this.fnSlotAddr = fnSlotAddr;
            this.expectedFn = expectedFn;
        }
    }

    private static final class EventBusPostBaseline {
        final Class<?> ownerClass;
        final String desc;
        final boolean twoArg;
        final long origMethodPtr;
        final long origConstMethod;
        final int origCodeSize;
        final byte[] origHead;

        EventBusPostBaseline(Class<?> ownerClass, String desc, boolean twoArg,
                             long origMethodPtr, long origConstMethod, int origCodeSize, byte[] origHead) {
            this.ownerClass = ownerClass;
            this.desc = desc;
            this.twoArg = twoArg;
            this.origMethodPtr = origMethodPtr;
            this.origConstMethod = origConstMethod;
            this.origCodeSize = origCodeSize;
            this.origHead = origHead;
        }
    }

    private static final class EntityTickListBaseline {
        final Class<?> ownerClass;
        final String methodName;
        final String desc;
        final long origMethodPtr;
        final long origConstMethod;
        final int origCodeSize;
        final byte[] origHead;

        EntityTickListBaseline(Class<?> ownerClass, String methodName, String desc,
                               long origMethodPtr, long origConstMethod, int origCodeSize, byte[] origHead) {
            this.ownerClass = ownerClass;
            this.methodName = methodName;
            this.desc = desc;
            this.origMethodPtr = origMethodPtr;
            this.origConstMethod = origConstMethod;
            this.origCodeSize = origCodeSize;
            this.origHead = origHead;
        }
    }

    private MetaspaceSurgery() {}

    private static Unsafe resolveUnsafe() {
        Unsafe shared = StandardNativeShield.sharedUnsafe();
        if (shared != null) {
            return shared;
        }
        try {
            var f = Unsafe.class.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            return (Unsafe) f.get(null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** Non-static stub donor methods whose _size_of_parameters (1 = this) matches 0-arg entity instance methods. */
    private static final class EntityVtableStubs {
        @SuppressWarnings("unused")
        public void stubVoid() {}

        @SuppressWarnings("unused")
        public float stubZeroFloat() {
            return 0.0F;
        }

        @SuppressWarnings("unused")
        public boolean stubFalse() {
            return false;
        }

        @SuppressWarnings("unused")
        public boolean stubTrue() {
            return true;
        }
    }

    private static final Method ENTITY_STUB_VOID = resolveEntityStub("stubVoid");
    private static final Method ENTITY_STUB_ZERO_FLOAT = resolveEntityStub("stubZeroFloat");
    private static final Method ENTITY_STUB_FALSE = resolveEntityStub("stubFalse");
    private static final Method ENTITY_STUB_TRUE = resolveEntityStub("stubTrue");

    private static Method resolveEntityStub(String name) {
        try {
            return EntityVtableStubs.class.getDeclaredMethod(name);
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** Self-test target used once at init to validate VMStructs offsets and JIT deoptimization. */
    private static final class SentinelTarget {
        static void sentinelVoid(int[] flag) {
            flag[0] = 42;
        }

        static boolean sentinelBool() {
            return true;
        }

        static int sentinelInt() {
            return 12345;
        }

        static Object sentinelObj() {
            return "alive";
        }

        int sentinelHot(int x) {
            return x + 7;
        }
    }

    static boolean isReady() {
        ensureInitialized();
        return ready;
    }

    static boolean isNativeRedirectReady() {
        ensureInitialized();
        return nativeRedirectReady;
    }

    static long nativeFunctionOffset() {
        return sizeofMethod;
    }

    static long klassOf(Class<?> cls) {
        return ensureInitialized() ? resolveInstanceKlass(cls) : 0L;
    }

    static long methodAddress(Class<?> cls, String name, String desc) {
        return ensureInitialized() ? findMethodPtr(cls, name, desc) : 0L;
    }

    static long offMethodAccessFlags() {
        return offMethodAccessFlags;
    }

    static long offAccessFlagsFlags() {
        return offAccessFlagsFlags;
    }

    static long offMethodCode() {
        return offMethodCode;
    }

    static long offMethodFromCompiled() {
        return offMethodFromCompiled;
    }

    static long offMethodFromInterpreted() {
        return offMethodFromInterpreted;
    }

    static long offMethodI2iEntry() {
        return offMethodI2iEntry;
    }

    static long offCompiledState() {
        return offCompiledState;
    }

    static long offMethodConstMethod() {
        return offMethodConstMethod;
    }

    static long offConstMethodConstants() {
        return offConstMethodConstants;
    }

    static long offConstMethodCodeSize() {
        return offConstMethodCodeSize;
    }

    static boolean isSafeSkipMethodName(String name) {
        return name == null || SAFE_SKIP_NAMES.contains(name);
    }

    static byte[] readMethodLiveBytecode(Class<?> cls, String methodName, String desc) {
        if (cls == null || methodName == null || !ensureInitialized()) {
            return null;
        }
        long mp = findMethodPtr(cls, methodName, desc);
        return mp != 0L ? readMethodLiveBytecode(mp) : null;
    }

    static long methodCodeAddress(Class<?> cls, String methodName, String desc) {
        if (cls == null || methodName == null || !ensureInitialized()) {
            return 0L;
        }
        long mp = findMethodPtr(cls, methodName, desc);
        return mp != 0L ? methodCodeAddress(mp) : 0L;
    }

    static long methodCodeAddress(long methodPtr) {
        if (methodPtr == 0L || !ensureInitialized()
                || offMethodConstMethod < 0L || sizeofConstMethod <= 0L) {
            return 0L;
        }
        if (!StandardNativeShield.isMemoryAccessible(methodPtr + offMethodConstMethod, 8L, false)) {
            return 0L;
        }
        long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
        if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
            return 0L;
        }
        return cm + sizeofConstMethod;
    }

    static byte[] readMethodLiveBytecode(long methodPtr) {
        if (methodPtr == 0L || !ensureInitialized()
                || offMethodConstMethod < 0L || offConstMethodCodeSize < 0L || sizeofConstMethod <= 0L) {
            return null;
        }
        if (!StandardNativeShield.isMemoryAccessible(methodPtr + offMethodConstMethod, 8L, false)) {
            return null;
        }
        long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
        if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
            return null;
        }
        int codeSize = UNSAFE.getShort(cm + offConstMethodCodeSize) & 0xFFFF;
        if (codeSize <= 0 || codeSize > 16384) {
            return null;
        }
        long codeAddr = cm + sizeofConstMethod;
        if (!StandardNativeShield.isMemoryAccessible(codeAddr, codeSize, false)) {
            return null;
        }
        byte[] bytes = new byte[codeSize];
        for (int i = 0; i < codeSize; i++) {
            bytes[i] = UNSAFE.getByte(codeAddr + i);
        }
        return bytes;
    }

    static long resolveCompatibleC2i(Class<?> cls, long targetMethodPtr, String desc) {
        return resolveCompatibleC2iEntry(cls, targetMethodPtr, desc);
    }

    static String status() {
        return initStatus;
    }

    static boolean ensureInitialized() {
        if (initialized) {
            return ready;
        }
        synchronized (INIT_LOCK) {
            if (initialized) {
                return ready;
            }
            try {
                ready = initializeAndCalibrate();
            } catch (Throwable failure) {
                ready = false;
                initStatus = "error:" + failure.getClass().getSimpleName();
                NocturneMod.LOGGER.debug("MetaspaceSurgery init failed cleanly", failure);
            } finally {
                initialized = true;
            }
            return ready;
        }
    }

    private static boolean initializeAndCalibrate() {
        if (UNSAFE == null || !StandardNativeShield.isWindows64() || StealthReflection.ZGC_ACTIVE) {
            initStatus = "unsupported_env";
            return false;
        }
        long pStructs = readExportGlobalPtr("gHotSpotVMStructs");
        long pTypes = readExportGlobalPtr("gHotSpotVMTypes");
        if (pStructs == 0L || pTypes == 0L) {
            return calibrateFromDynamicProber("missing_vmstructs_exports");
        }
        int sTypeNameOff = readExportSmallInt("gHotSpotVMStructEntryTypeNameOffset");
        int sFieldNameOff = readExportSmallInt("gHotSpotVMStructEntryFieldNameOffset");
        int sIsStaticOff = readExportSmallInt("gHotSpotVMStructEntryIsStaticOffset");
        int sOffsetOff = readExportSmallInt("gHotSpotVMStructEntryOffsetOffset");
        int sAddrOff = readExportSmallInt("gHotSpotVMStructEntryAddressOffset");
        int sStride = readExportSmallInt("gHotSpotVMStructEntryArrayStride");
        int tTypeNameOff = readExportSmallInt("gHotSpotVMTypeEntryTypeNameOffset");
        int tSizeOff = readExportSmallInt("gHotSpotVMTypeEntrySizeOffset");
        int tStride = readExportSmallInt("gHotSpotVMTypeEntryArrayStride");
        if (sTypeNameOff < 0 || sFieldNameOff < 0 || sIsStaticOff < 0 || sOffsetOff < 0
                || sAddrOff < 0 || sStride <= 0 || tTypeNameOff < 0 || tSizeOff < 0 || tStride <= 0) {
            initStatus = "invalid_vmstructs_layout";
            return false;
        }

        long nmethodVerifiedEntry = -1L;
        long nmethodState = -1L;
        for (int i = 0; i < 16384; i++) {
            long entry = pStructs + (long) i * sStride;
            if (!StandardNativeShield.isMemoryAccessible(entry, sStride, false)) {
                break;
            }
            long fieldNamePtr = UNSAFE.getLong(entry + sFieldNameOff);
            if (fieldNamePtr == 0L) {
                break;
            }
            long typeNamePtr = UNSAFE.getLong(entry + sTypeNameOff);
            String typeName = readCString(typeNamePtr);
            String fieldName = readCString(fieldNamePtr);
            if (typeName == null || fieldName == null) {
                continue;
            }
            boolean isStatic = UNSAFE.getInt(entry + sIsStaticOff) != 0;
            long val = isStatic ? UNSAFE.getLong(entry + sAddrOff) : UNSAFE.getLong(entry + sOffsetOff);
            if ("java_lang_Class".equals(typeName) && "_klass_offset".equals(fieldName) && isStatic) {
                if (val != 0L && StandardNativeShield.isMemoryAccessible(val, 4L, false)) {
                    javaLangClassKlassOffset = UNSAFE.getInt(val);
                }
            } else if (!isStatic) {
                switch (typeName) {
                    case "InstanceKlass" -> {
                        if ("_methods".equals(fieldName)) {
                            offInstanceKlassMethods = val;
                        } else if ("_constants".equals(fieldName)) {
                            offInstanceKlassConstants = val;
                        } else if ("_itable_len".equals(fieldName)) {
                            offKlassItableLen = val;
                        }
                    }
                    case "Klass" -> {
                        switch (fieldName) {
                            case "_vtable_len" -> offKlassVtableLen = val;
                            case "_layout_helper" -> offKlassLayoutHelper = val;
                            case "_name" -> offKlassName = val;
                            case "_class_loader_data" -> offKlassCld = val;
                            case "_next_link" -> offKlassNextLink = val;
                            case "_subklass" -> offKlassSubklass = val;
                            case "_next_sibling" -> offKlassNextSibling = val;
                            case "_access_flags" -> offKlassAccessFlags = val;
                            default -> {}
                        }
                    }
                    case "ClassLoaderData" -> {
                        if ("_klasses".equals(fieldName)) {
                            offCldKlasses = val;
                        }
                    }
                    case "AccessFlags" -> {
                        if ("_flags".equals(fieldName)) offAccessFlagsFlags = val;
                    }
                    case "Method" -> {
                        switch (fieldName) {
                            case "_constMethod" -> offMethodConstMethod = val;
                            case "_code" -> offMethodCode = val;
                            case "_from_compiled_entry" -> offMethodFromCompiled = val;
                            case "_from_interpreted_entry" -> offMethodFromInterpreted = val;
                            case "_i2i_entry" -> offMethodI2iEntry = val;
                            case "_access_flags" -> offMethodAccessFlags = val;
                            case "_vtable_index" -> offMethodVtableIndex = val;
                            case "_method_data" -> offMethodMethodData = val;
                            default -> {}
                        }
                    }
                    case "MethodData" -> {
                        if ("_data_size".equals(fieldName)) {
                            offMdoDataSize = val;
                        } else if ("_data[0]".equals(fieldName) || "_data".equals(fieldName)) {
                            offMdoData = val;
                        }
                    }
                    case "ConstMethod" -> {
                        switch (fieldName) {
                            case "_constants" -> offConstMethodConstants = val;
                            case "_code_size" -> offConstMethodCodeSize = val;
                            case "_size_of_parameters" -> offConstMethodParamsSize = val;
                            case "_method_idnum" -> offConstMethodMethodIdnum = val;
                            case "_name_index" -> offConstMethodNameIndex = val;
                            case "_signature_index" -> offConstMethodSigIndex = val;
                            default -> {}
                        }
                    }
                    case "ConstantPool" -> {
                        if ("_pool_holder".equals(fieldName)) {
                            offConstantPoolHolder = val;
                        } else if ("_cache".equals(fieldName)) {
                            offConstantPoolCache = val;
                        }
                    }
                    case "Symbol" -> {
                        if ("_length".equals(fieldName)) {
                            offSymbolLength = val;
                        } else if ("_body".equals(fieldName)) {
                            offSymbolBody = val;
                        }
                    }
                    case "CompiledMethod" -> {
                        if ("_verified_entry_point".equals(fieldName)) {
                            offCompiledVerifiedEntry = val;
                        } else if ("_state".equals(fieldName)) {
                            offCompiledState = val;
                        }
                    }
                    case "nmethod" -> {
                        if ("_verified_entry_point".equals(fieldName)) {
                            nmethodVerifiedEntry = val;
                        } else if ("_state".equals(fieldName)) {
                            nmethodState = val;
                        }
                    }
                    default -> {}
                }
            }
        }
        if (offCompiledVerifiedEntry < 0L) {
            offCompiledVerifiedEntry = nmethodVerifiedEntry;
        }
        if (offCompiledState < 0L) {
            offCompiledState = nmethodState;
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
            String typeName = readCString(typeNamePtr);
            if (typeName == null) {
                continue;
            }
            long sz = UNSAFE.getLong(entry + tSizeOff);
            if ("ConstMethod".equals(typeName)) {
                sizeofConstMethod = sz;
            } else if ("ConstantPool".equals(typeName)) {
                sizeofConstantPool = sz;
            } else if ("Method".equals(typeName)) {
                sizeofMethod = sz;
            } else if ("InstanceKlass".equals(typeName)) {
                sizeofInstanceKlass = sz;
            }
        }

        if (javaLangClassKlassOffset <= 0L || offInstanceKlassMethods < 0L
                || offMethodConstMethod < 0L || offMethodCode < 0L
                || offMethodFromCompiled < 0L || offMethodFromInterpreted < 0L || offMethodI2iEntry < 0L
                || offConstMethodConstants < 0L || offConstMethodCodeSize < 0L
                || offConstMethodNameIndex < 0L || offConstMethodSigIndex < 0L
                || offSymbolLength < 0L || offSymbolBody < 0L
                || sizeofConstMethod <= 0L || sizeofConstantPool <= 0L) {
            return calibrateFromDynamicProber("incomplete_vmstructs_offsets");
        }

        if (!calibrateOnSentinel()) {
            return calibrateFromDynamicProber("sentinel_calibration_failed");
        }
        calibrateNativeFunctionSlot();
        if (!nativeRedirectReady && StandardHotSpotProber.isReady()) {
            sizeofMethod = StandardHotSpotProber.nativeFunctionOffset();
            calibrateNativeFunctionSlot();
        }
        initStatus = "ready";
        return true;
    }

    private static boolean calibrateFromDynamicProber(String vmStructsFailure) {
        if (!StandardHotSpotProber.isReady()) {
            initStatus = vmStructsFailure;
            return false;
        }
        javaLangClassKlassOffset = StandardHotSpotProber.classKlassOffset();
        offInstanceKlassMethods = StandardHotSpotProber.instanceKlassMethodsOffset();
        arrayMethodDataOffset = StandardHotSpotProber.arrayDataOffset();
        sizeofMethod = StandardHotSpotProber.nativeFunctionOffset();
        if (StandardNativeShield.nativeReturnStub('V', false) != 0L) {
            nativeRedirectReady = true;
        }
        initStatus = "prober_only:" + vmStructsFailure;
        return false;
    }

    private static void calibrateNativeFunctionSlot() {
        if (sizeofMethod <= 0L || (sizeofMethod & 7L) != 0L
                || StandardNativeShield.nativeReturnStub('V', false) == 0L) {
            return;
        }
        try {
            long probe = System.nanoTime() ^ (long) System.identityHashCode(MetaspaceSurgery.class);
            if (probe == 0L) {
                System.currentTimeMillis();
            }
            long nanoPtr = findMethodPtr(System.class, "nanoTime", "()J");
            long hashPtr = findMethodPtr(Object.class, "hashCode", "()I");
            for (long methodPtr : new long[]{nanoPtr, hashPtr}) {
                if (methodPtr == 0L
                        || !StandardNativeShield.isMemoryAccessible(methodPtr + sizeofMethod, 8L, true)) {
                    continue;
                }
                long boundFn = UNSAFE.getLong(methodPtr + sizeofMethod);
                if (boundFn != 0L && StandardNativeShield.isMemoryAccessible(boundFn, 8L, false)) {
                    nativeRedirectReady = true;
                    return;
                }
            }
        } catch (Throwable ignored) {
        }
    }

    static long readExportGlobalPtr(String exportName) {
        long addr = StandardNativeShield.resolveJvmExport(exportName);
        if (addr == 0L || !StandardNativeShield.isMemoryAccessible(addr, 8L, false)) {
            return 0L;
        }
        long val = UNSAFE.getLong(addr);
        return StandardNativeShield.isMemoryAccessible(val, 8L, false) ? val : 0L;
    }

    static int readExportSmallInt(String exportName) {
        long addr = StandardNativeShield.resolveJvmExport(exportName);
        if (addr == 0L || !StandardNativeShield.isMemoryAccessible(addr, 8L, false)) {
            return -1;
        }
        long raw = UNSAFE.getLong(addr);
        if (raw >= 0L && raw <= 512L) {
            return (int) raw;
        }
        int raw32 = UNSAFE.getInt(addr);
        return (raw32 >= 0 && raw32 <= 512) ? raw32 : -1;
    }

    static String readCString(long ptr) {
        if (ptr == 0L || !StandardNativeShield.isMemoryAccessible(ptr, 1L, false)) {
            return null;
        }
        byte[] buf = new byte[128];
        int len = 0;
        for (int i = 0; i < 256; i++) {
            if ((i & 63) == 0 && !StandardNativeShield.isMemoryAccessible(ptr + i, 1L, false)) {
                return null;
            }
            byte b = UNSAFE.getByte(ptr + i);
            if (b == 0) {
                return new String(buf, 0, len, StandardCharsets.UTF_8);
            }
            if (len == buf.length) {
                buf = java.util.Arrays.copyOf(buf, buf.length * 2);
            }
            buf[len++] = b;
        }
        return null;
    }

    private static String readSymbolUtf8(long symbolPtr) {
        if (symbolPtr == 0L || !StandardNativeShield.isMemoryAccessible(symbolPtr, offSymbolBody + 1L, false)) {
            return null;
        }
        int len = UNSAFE.getShort(symbolPtr + offSymbolLength) & 0xFFFF;
        if (len <= 0 || len > 4096) {
            return len == 0 ? "" : null;
        }
        long bodyAddr = symbolPtr + offSymbolBody;
        if (!StandardNativeShield.isMemoryAccessible(bodyAddr, len, false)) {
            return null;
        }
        byte[] bytes = new byte[len];
        for (int i = 0; i < len; i++) {
            bytes[i] = UNSAFE.getByte(bodyAddr + i);
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static long resolveInstanceKlass(Class<?> cls) {
        if (cls == null || javaLangClassKlassOffset <= 0L) {
            return 0L;
        }
        long ik = UNSAFE.getLong(cls, javaLangClassKlassOffset);
        return StandardNativeShield.isMemoryAccessible(ik, offInstanceKlassMethods + 8L, false) ? ik : 0L;
    }

    private static long findMethodPtr(Class<?> cls, String methodName, String methodDescriptor) {
        long[] matches = findMatchingMethodPtrs(cls, methodName, methodDescriptor, true);
        return matches.length > 0 ? matches[0] : 0L;
    }

    private static long[] findMatchingMethodPtrs(Class<?> cls, String methodName, String methodDescriptor,
            boolean firstOnly) {
        long ik = resolveInstanceKlass(cls);
        if (ik == 0L || offConstMethodConstants < 0L || offSymbolLength < 0L || offSymbolBody < 0L
                || sizeofConstMethod <= 0L || sizeofConstantPool <= 0L) {
            return findMatchingMethodPtrsViaProber(cls, methodName, methodDescriptor, firstOnly);
        }
        long methodsArray = UNSAFE.getLong(ik + offInstanceKlassMethods);
        if (methodsArray == 0L || !StandardNativeShield.isMemoryAccessible(methodsArray, 16L, false)) {
            return new long[0];
        }
        int count = UNSAFE.getInt(methodsArray);
        if (count <= 0 || count > 16384) {
            return new long[0];
        }
        long dataBase = methodsArray + arrayMethodDataOffset;
        if (!StandardNativeShield.isMemoryAccessible(dataBase, (long) count * 8L, false)) {
            return new long[0];
        }
        List<Long> matches = null;
        for (int i = 0; i < count; i++) {
            long methodPtr = UNSAFE.getLong(dataBase + (long) i * 8L);
            if (methodPtr == 0L || !StandardNativeShield.isMemoryAccessible(methodPtr, offMethodI2iEntry + 8L, false)) {
                continue;
            }
            long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
            if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
                continue;
            }
            long cp = UNSAFE.getLong(cm + offConstMethodConstants);
            if (cp == 0L || !StandardNativeShield.isMemoryAccessible(cp, sizeofConstantPool, false)) {
                continue;
            }
            int nameIdx = UNSAFE.getShort(cm + offConstMethodNameIndex) & 0xFFFF;
            int sigIdx = UNSAFE.getShort(cm + offConstMethodSigIndex) & 0xFFFF;
            if (nameIdx <= 0 || sigIdx <= 0) {
                continue;
            }
            long nameSlotAddr = cp + sizeofConstantPool + (long) nameIdx * 8L;
            long sigSlotAddr = cp + sizeofConstantPool + (long) sigIdx * 8L;
            if (!StandardNativeShield.isMemoryAccessible(nameSlotAddr, 8L, false)
                    || !StandardNativeShield.isMemoryAccessible(sigSlotAddr, 8L, false)) {
                continue;
            }
            long nameSym = UNSAFE.getLong(nameSlotAddr) & ~1L;
            long sigSym = UNSAFE.getLong(sigSlotAddr) & ~1L;
            String mName = readSymbolUtf8(nameSym);
            if (!methodName.equals(mName)) {
                continue;
            }
            if (methodDescriptor == null || methodDescriptor.equals(readSymbolUtf8(sigSym))) {
                if (firstOnly) {
                    return new long[]{methodPtr};
                }
                if (matches == null) {
                    matches = new ArrayList<>(4);
                }
                matches.add(methodPtr);
            }
        }
        if (matches != null && !matches.isEmpty()) {
            long[] out = new long[matches.size()];
            for (int i = 0; i < matches.size(); i++) {
                out[i] = matches.get(i);
            }
            return out;
        }
        return findMatchingMethodPtrsViaProber(cls, methodName, methodDescriptor, firstOnly);
    }

    private static long[] findMatchingMethodPtrsViaProber(Class<?> cls, String methodName, String methodDescriptor,
            boolean firstOnly) {
        if (cls == null || methodName == null || !StandardHotSpotProber.isReady()) {
            return new long[0];
        }
        List<Long> matches = null;
        try {
            for (Method m : cls.getDeclaredMethods()) {
                if (!methodName.equals(m.getName())) {
                    continue;
                }
                if (methodDescriptor == null || methodDescriptor.equals(StealthReflection.jvmMethodDescriptor(m))) {
                    long ptr = StandardHotSpotProber.methodAddress(m);
                    if (ptr != 0L) {
                        if (firstOnly) {
                            return new long[]{ptr};
                        }
                        if (matches == null) {
                            matches = new ArrayList<>(4);
                        }
                        matches.add(ptr);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        if (matches == null || matches.isEmpty()) {
            return new long[0];
        }
        long[] out = new long[matches.size()];
        for (int i = 0; i < matches.size(); i++) {
            out[i] = matches.get(i);
        }
        return out;
    }

    private static boolean calibrateOnSentinel() {
        // Verify arrayMethodDataOffset (8 vs 4) on SentinelTarget before writing anything.
        long testMethod = findMethodPtr(SentinelTarget.class, "sentinelInt", "()I");
        if (testMethod == 0L) {
            arrayMethodDataOffset = 4L;
            testMethod = findMethodPtr(SentinelTarget.class, "sentinelInt", "()I");
            if (testMethod == 0L) {
                arrayMethodDataOffset = 8L;
                return false;
            }
        }
        SentinelTarget hotInstance = new SentinelTarget();
        int warmAcc = 0;
        for (int i = 0; i < 25000; i++) {
            warmAcc += hotInstance.sentinelHot(i & 31);
        }
        if (warmAcc == 0) {
            return false;
        }
        int[] flag = new int[]{0};
        SentinelTarget.sentinelVoid(flag);
        if (flag[0] != 42 || !SentinelTarget.sentinelBool() || SentinelTarget.sentinelInt() != 12345
                || !"alive".equals(SentinelTarget.sentinelObj()) || hotInstance.sentinelHot(5) != 12) {
            return false;
        }
        if (!patchMethodInternal(SentinelTarget.class, "sentinelVoid", "([I)V", false, true)
                || !patchMethodInternal(SentinelTarget.class, "sentinelBool", "()Z", false, true)
                || !patchMethodInternal(SentinelTarget.class, "sentinelInt", "()I", false, true)
                || !patchMethodInternal(SentinelTarget.class, "sentinelObj", "()Ljava/lang/Object;", false, true)
                || !patchMethodInternal(SentinelTarget.class, "sentinelHot", "(I)I", false, true)) {
            return false;
        }
        flag[0] = 0;
        SentinelTarget.sentinelVoid(flag);
        return flag[0] == 0
                && !SentinelTarget.sentinelBool()
                && SentinelTarget.sentinelInt() == 0
                && SentinelTarget.sentinelObj() == null
                && hotInstance.sentinelHot(5) == 0;
    }

    static boolean stubMethod(Class<?> cls, String name, String descriptor, boolean returnTrue) {
        if (cls == null || name == null || name.isEmpty()
                || cls.isPrimitive() || cls.isArray() || cls.isInterface()
                || StealthReflection.isSystemOrEngineClass(cls)
                || SAFE_SKIP_NAMES.contains(name)) {
            return false;
        }
        String key = cls.getName() + "#" + name + (descriptor == null ? "" : descriptor) + "#" + returnTrue;
        if (STUBBED_KEYS.contains(key)) {
            return true;
        }
        if (!ensureInitialized()) {
            if (isNativeRedirectReady() && stubMatchingNativeViaProber(cls, name, descriptor, returnTrue)) {
                if (STUBBED_KEYS.size() < 4096) {
                    STUBBED_KEYS.add(key);
                    CombatHooks.mark("standard.metaspace_method_stubbed");
                }
                return true;
            }
            return false;
        }
        Class<?> vanillaSuper = findNearestVanillaDataComponentSuper(cls);
        if (vanillaSuper != null && descriptor != null) {
            long superPtr = findConcreteMethodPtrInHierarchy(vanillaSuper, name, descriptor);
            long subPtr = methodAddress(cls, name, descriptor);
            if (superPtr != 0L && subPtr != 0L
                    && revertSingleMethodOverrideToSuper(cls, subPtr, vanillaSuper, superPtr, descriptor)) {
                if (STUBBED_KEYS.size() < 4096) {
                    STUBBED_KEYS.add(key);
                }
                return true;
            }
        }
        boolean patched = patchMethodInternal(cls, name, descriptor, returnTrue, false);
        if (patched && STUBBED_KEYS.size() < 4096) {
            STUBBED_KEYS.add(key);
            CombatHooks.mark("standard.metaspace_method_stubbed");
        }
        return patched;
    }

    private static boolean stubMatchingNativeViaProber(Class<?> cls, String name, String descriptor, boolean returnTrue) {
        if (!StandardHotSpotProber.isReady()) {
            return false;
        }
        boolean patched = false;
        for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
            if (!Modifier.isNative(m.getModifiers()) || Modifier.isAbstract(m.getModifiers())) {
                continue;
            }
            if (!name.equals(m.getName())) {
                continue;
            }
            String desc = StealthReflection.jvmMethodDescriptor(m);
            if (descriptor != null && !descriptor.equals(desc)) {
                continue;
            }
            if (stubNativeMethodViaProber(m, returnTrue)) {
                patched = true;
                if (descriptor != null) {
                    return true;
                }
            }
        }
        return patched;
    }

    private static boolean stubNativeMethodViaProber(Method m, boolean returnTrue) {
        if (m == null || !Modifier.isNative(m.getModifiers()) || !StandardHotSpotProber.isReady()) {
            return false;
        }
        String desc = StealthReflection.jvmMethodDescriptor(m);
        char retKind = returnTypeKind(desc);
        long stubAddr = StandardNativeShield.nativeReturnStub(retKind, returnTrue);
        return stubAddr != 0L && StandardHotSpotProber.writeNativeFunction(m, stubAddr);
    }

    static boolean isAllowedForeignMixinHandler(Class<?> cls, String name, String descriptor, boolean returnTrue) {
        if (cls == null || name == null || name.isEmpty() || descriptor == null || name.contains("noc$")) {
            return false;
        }
        boolean allowedHost = StealthReflection.isTrustedVanillaClass(cls)
                || cls.getName().startsWith("net.minecraftforge.");
        if (!allowedHost) {
            return false;
        }
        char retKind = returnTypeKind(descriptor);
        if (name.startsWith("handler$") || name.startsWith("inject$") || name.startsWith("mixin$")) {
            return !returnTrue
                    && retKind == 'V'
                    && descriptor.contains("Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo");
        }
        if (name.startsWith("wrapWithCondition$")) {
            return returnTrue && retKind == 'Z';
        }
        return false;
    }

    static boolean isMixinInjectedMethod(Class<?> hostCls, Method m) {
        if (hostCls == null || m == null) {
            return false;
        }
        String name = m.getName();
        if (name.contains("noc$")) {
            return false;
        }
        try {
            for (java.lang.annotation.Annotation ann : m.getDeclaredAnnotations()) {
                Class<?> aType = ann.annotationType();
                if ("org.spongepowered.asm.mixin.transformer.meta.MixinMerged".equals(aType.getName())) {
                    try {
                        Method mixinAcc = aType.getMethod("mixin");
                        Object origin = mixinAcc.invoke(ann);
                        if (origin instanceof String s && s.startsWith("scorn.noc.")) {
                            return false;
                        }
                    } catch (Throwable ignored) {
                    }
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return name.startsWith("handler$")
                || name.startsWith("inject$")
                || name.startsWith("wrapWithCondition$")
                || name.startsWith("modifyVariable$")
                || name.startsWith("localvar$")
                || name.startsWith("modifyArg$")
                || name.startsWith("modifyConstant$")
                || name.startsWith("modifyReturnValue$")
                || name.startsWith("redirect$")
                || name.startsWith("wrapOperation$")
                || name.startsWith("mixin$");
    }

    private static byte[] identityPassThroughBytecodeFor(Class<?> retType, int localSlot) {
        if (retType == null || retType == void.class || localSlot < 0 || localSlot > 255) {
            return null;
        }
        if (retType == long.class) {
            return localSlot <= 3
                    ? new byte[]{(byte) (0x1E + localSlot), (byte) 0xAD}
                    : new byte[]{0x16, (byte) localSlot, (byte) 0xAD};
        }
        if (retType == float.class) {
            return localSlot <= 3
                    ? new byte[]{(byte) (0x22 + localSlot), (byte) 0xAE}
                    : new byte[]{0x17, (byte) localSlot, (byte) 0xAE};
        }
        if (retType == double.class) {
            return localSlot <= 3
                    ? new byte[]{(byte) (0x26 + localSlot), (byte) 0xAF}
                    : new byte[]{0x18, (byte) localSlot, (byte) 0xAF};
        }
        if (retType.isPrimitive()) {
            return localSlot <= 3
                    ? new byte[]{(byte) (0x1A + localSlot), (byte) 0xAC}
                    : new byte[]{0x15, (byte) localSlot, (byte) 0xAC};
        }
        return localSlot <= 3
                ? new byte[]{(byte) (0x2A + localSlot), (byte) 0xB0}
                : new byte[]{0x19, (byte) localSlot, (byte) 0xB0};
    }

    private static boolean replaceMixinMethodWithIsolatedDonor(
            Class<?> targetCls, Method targetMethod, Method isolatedDonorMethod) {
        if (!ensureInitialized() || targetCls == null || targetMethod == null || isolatedDonorMethod == null) {
            return false;
        }
        boolean isStatic = Modifier.isStatic(targetMethod.getModifiers());
        if (isStatic != Modifier.isStatic(isolatedDonorMethod.getModifiers())) {
            return false;
        }
        String targetDesc = StealthReflection.jvmMethodDescriptor(targetMethod);
        long targetIk = resolveInstanceKlass(targetCls);
        long donorIk = resolveInstanceKlass(isolatedDonorMethod.getDeclaringClass());
        long targetPtr = findMethodPtr(targetCls, targetMethod.getName(), targetDesc);
        long donorPtr = findMethodPtr(isolatedDonorMethod.getDeclaringClass(), isolatedDonorMethod.getName(), targetDesc);
        if (targetIk == 0L || donorIk == 0L || targetIk == donorIk
                || targetPtr == 0L || donorPtr == 0L || targetPtr == donorPtr) {
            return false;
        }
        int pTarget = readParamSize(targetPtr);
        if (pTarget < 0 || pTarget != readParamSize(donorPtr)) {
            return false;
        }
        long targetCm = UNSAFE.getLong(targetPtr + offMethodConstMethod);
        long donorCm = UNSAFE.getLong(donorPtr + offMethodConstMethod);
        if (targetCm == 0L || donorCm == 0L
                || !StandardNativeShield.isMemoryAccessible(targetCm, sizeofConstMethod, false)
                || !StandardNativeShield.isMemoryAccessible(donorCm, sizeofConstMethod, false)) {
            return false;
        }
        long donorCp = UNSAFE.getLong(donorCm + offConstMethodConstants);
        if (donorCp == 0L || !StandardNativeShield.isMemoryAccessible(donorCp + offConstantPoolHolder, 8L, true)
                || !StandardNativeShield.isMemoryAccessible(targetPtr + offMethodConstMethod, 8L, true)) {
            return false;
        }
        if (CONSUMED_DONOR_CPS.size() >= 256 || !CONSUMED_DONOR_CPS.add(Long.valueOf(donorCp))) {
            return false;
        }
        retainDonorClass(isolatedDonorMethod.getDeclaringClass());
        if (offConstMethodMethodIdnum >= 0L
                && StandardNativeShield.isMemoryAccessible(donorCm + offConstMethodMethodIdnum, 2L, true)) {
            short origIdnum = UNSAFE.getShort(targetCm + offConstMethodMethodIdnum);
            UNSAFE.putShort(donorCm + offConstMethodMethodIdnum, origIdnum);
        }
        UNSAFE.putLong(donorCp + offConstantPoolHolder, targetIk);
        if (isMethodActiveOnAnyStack(targetCls, targetMethod.getName())) {
            swapMethodSlotInInstanceKlass(targetIk, targetPtr, donorPtr);
            if (!isStatic && sizeofInstanceKlass > 0L && offKlassVtableLen >= 0L && offMethodVtableIndex >= 0L
                    && StandardNativeShield.isMemoryAccessible(targetPtr + offMethodVtableIndex, 4L, false)
                    && StandardNativeShield.isMemoryAccessible(targetIk + offKlassVtableLen, 4L, false)) {
                int vtableIdx = UNSAFE.getInt(targetPtr + offMethodVtableIndex);
                int vlen = UNSAFE.getInt(targetIk + offKlassVtableLen);
                if (vtableIdx >= 0 && vtableIdx < vlen && vlen <= 4096) {
                    long slotAddr = targetIk + sizeofInstanceKlass + (long) vtableIdx * 8L;
                    if (StandardNativeShield.isMemoryAccessible(slotAddr, 8L, true)
                            && UNSAFE.getLong(slotAddr) == targetPtr) {
                        UNSAFE.putLong(slotAddr, donorPtr);
                        cascadeVtableSlotPtrs(targetIk, vtableIdx, targetPtr, donorPtr, pTarget, true);
                    }
                }
            }
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    targetCls, targetMethod.getName(), targetPtr, donorPtr, donorCm,
                    targetDesc, isStatic, false, 0));
            triggerChaDeoptIfEligible(targetCls, isStatic, false);
            return true;
        }
        UNSAFE.putLong(targetPtr + offMethodConstMethod, donorCm);
        long oldCode = UNSAFE.getLong(targetPtr + offMethodCode);
        long donorI2i = UNSAFE.getLong(donorPtr + offMethodI2iEntry);
        long donorFromInterp = UNSAFE.getLong(donorPtr + offMethodFromInterpreted);
        long donorFromComp = UNSAFE.getLong(donorPtr + offMethodFromCompiled);
        UNSAFE.putLong(targetPtr + offMethodCode, 0L);
        if (oldCode != 0L && offCompiledState >= 0L
                && StandardNativeShield.isMemoryAccessible(oldCode + offCompiledState, 1L, true)) {
            byte st = UNSAFE.getByte(oldCode + offCompiledState);
            if (st == 0 || st == 1) {
                UNSAFE.putByte(oldCode + offCompiledState, (byte) 2);
            }
        }
        if (donorI2i != 0L) {
            UNSAFE.putLong(targetPtr + offMethodI2iEntry, donorI2i);
            UNSAFE.putLong(targetPtr + offMethodFromInterpreted, donorFromInterp != 0L ? donorFromInterp : donorI2i);
        }
        if (donorFromComp != 0L) {
            UNSAFE.putLong(targetPtr + offMethodFromCompiled, donorFromComp);
        }
        triggerChaDeoptIfEligible(targetCls, isStatic, false);
        return true;
    }

    static boolean passThroughForeignMixinModifier(Class<?> hostCls, Method targetMethod, int passThroughParamIndex) {
        if (!ensureInitialized() || hostCls == null || targetMethod == null
                || !isMixinInjectedMethod(hostCls, targetMethod)) {
            return false;
        }
        Class<?>[] params = targetMethod.getParameterTypes();
        Class<?> retType = targetMethod.getReturnType();
        if (retType == void.class || passThroughParamIndex < 0 || passThroughParamIndex >= params.length) {
            return false;
        }
        Class<?> paramType = params[passThroughParamIndex];
        boolean compatible = (retType == paramType)
                || (!retType.isPrimitive() && !paramType.isPrimitive() && retType.isAssignableFrom(paramType));
        if (!compatible) {
            return false;
        }
        String name = targetMethod.getName();
        String desc = StealthReflection.jvmMethodDescriptor(targetMethod);
        String key = hostCls.getName() + "#" + name + desc + "#id:" + passThroughParamIndex;
        if (STUBBED_KEYS.contains(key)) {
            return true;
        }
        long methodPtr = findMethodPtr(hostCls, name, desc);
        if (methodPtr == 0L) {
            return false;
        }
        boolean isStatic = Modifier.isStatic(targetMethod.getModifiers());
        int localSlot = isStatic ? 0 : 1;
        for (int i = 0; i < passThroughParamIndex; i++) {
            localSlot += (params[i] == long.class || params[i] == double.class) ? 2 : 1;
        }
        if (localSlot > 255) {
            return false;
        }
        if (isMethodActiveOnAnyStack(hostCls, name)) {
            Method donor = KlassShadow.buildFreshIdentityDonorMethod(
                    hostCls, name, params, retType, isStatic, passThroughParamIndex);
            if (donor == null || !replaceMixinMethodWithIsolatedDonor(hostCls, targetMethod, donor)) {
                return false;
            }
            if (STUBBED_KEYS.size() < 4096) {
                STUBBED_KEYS.add(key);
            }
            CombatHooks.mark("standard.metaspace_mixin_passthrough");
            return true;
        }
        long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
        if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
            return false;
        }
        int codeSize = UNSAFE.getShort(cm + offConstMethodCodeSize) & 0xFFFF;
        long codeAddr = cm + sizeofConstMethod;
        byte[] patch = identityPassThroughBytecodeFor(retType, localSlot);
        int alignedCoverLen = patch != null ? computeAlignedHeadCoverLength(codeAddr, codeSize, patch.length) : -1;
        if (patch != null && alignedCoverLen >= patch.length
                && StandardNativeShield.isMemoryAccessible(codeAddr, alignedCoverLen, true)) {
            writeAlignedBytecodeStub(codeAddr, patch, alignedCoverLen);
            long oldCode = UNSAFE.getLong(methodPtr + offMethodCode);
            if (oldCode != 0L) {
                if (offCompiledState >= 0L
                        && StandardNativeShield.isMemoryAccessible(oldCode + offCompiledState, 1L, true)) {
                    byte st = UNSAFE.getByte(oldCode + offCompiledState);
                    if (st == 0 || st == 1) {
                        UNSAFE.putByte(oldCode + offCompiledState, (byte) 2);
                    }
                }
                UNSAFE.putLong(methodPtr + offMethodCode, 0L);
                long i2i = UNSAFE.getLong(methodPtr + offMethodI2iEntry);
                long stubC2i = resolveCompatibleC2iEntry(hostCls, methodPtr, desc);
                if (stubC2i != 0L) {
                    UNSAFE.putLong(methodPtr + offMethodFromCompiled, stubC2i);
                }
                if (i2i != 0L) {
                    UNSAFE.putLong(methodPtr + offMethodFromInterpreted, i2i);
                }
            }
            triggerChaDeoptIfEligible(hostCls, isStatic, false);
        } else {
            Method donor = KlassShadow.buildFreshIdentityDonorMethod(
                    hostCls, name, params, retType, isStatic, passThroughParamIndex);
            if (donor == null || !replaceMixinMethodWithIsolatedDonor(hostCls, targetMethod, donor)) {
                return false;
            }
        }
        if (STUBBED_KEYS.size() < 4096) {
            STUBBED_KEYS.add(key);
        }
        CombatHooks.mark("standard.metaspace_mixin_passthrough");
        return true;
    }

    static int disarmAllForeignMixinsOnHost(Class<?> hostCls) {
        if (!ensureInitialized() || hostCls == null || hostCls == Object.class) {
            return 0;
        }
        boolean trustedHost = StealthReflection.isTrustedVanillaClass(hostCls)
                || hostCls.getName().startsWith("net.minecraftforge.");
        if (!trustedHost) {
            return 0;
        }
        int actions = 0;
        for (Method m : StealthReflection.declaredMethodsRaw(hostCls)) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod) || !isMixinInjectedMethod(hostCls, m)) {
                continue;
            }
            String mname = m.getName();
            String desc = StealthReflection.jvmMethodDescriptor(m);
            Class<?> ret = m.getReturnType();
            if (ret == void.class
                    && desc.contains("Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo")
                    && (mname.startsWith("handler$") || mname.startsWith("inject$") || mname.startsWith("mixin$"))) {
                if (stubForeignMixinHandler(hostCls, mname, desc, false)) {
                    actions++;
                }
            } else if (mname.startsWith("wrapWithCondition$") && ret == boolean.class) {
                if (stubForeignMixinHandler(hostCls, mname, desc, true)) {
                    actions++;
                }
            } else if (ret != void.class
                    && !mname.startsWith("redirect$")
                    && !mname.startsWith("wrapOperation$")
                    && (mname.startsWith("modifyVariable$")
                            || mname.startsWith("localvar$")
                            || mname.startsWith("modifyArg$")
                            || mname.startsWith("modifyConstant$")
                            || mname.startsWith("modifyReturnValue$")
                            || m.getDeclaredAnnotations().length > 0)) {
                Class<?>[] params = m.getParameterTypes();
                int idx = -1;
                for (int i = 0; i < params.length; i++) {
                    if (params[i] == ret) {
                        idx = i;
                        break;
                    }
                }
                if (idx < 0 && !ret.isPrimitive()) {
                    for (int i = 0; i < params.length; i++) {
                        if (!params[i].isPrimitive()
                                && !params[i].getName().startsWith("org.spongepowered.asm.mixin.")
                                && ret.isAssignableFrom(params[i])) {
                            idx = i;
                            break;
                        }
                    }
                }
                if (idx >= 0 && passThroughForeignMixinModifier(hostCls, m, idx)) {
                    actions++;
                }
            }
        }
        return actions;
    }

    static boolean stubForeignMixinHandler(Class<?> cls, String name, String descriptor, boolean returnTrue) {
        if (!ensureInitialized() || !isAllowedForeignMixinHandler(cls, name, descriptor, returnTrue)) {
            return false;
        }
        String key = cls.getName() + "#" + name + descriptor + "#" + returnTrue;
        if (STUBBED_KEYS.contains(key)) {
            return true;
        }
        Class<?> vanillaSuper = findNearestVanillaDataComponentSuper(cls);
        if (vanillaSuper != null && descriptor != null) {
            long superPtr = findConcreteMethodPtrInHierarchy(vanillaSuper, name, descriptor);
            long subPtr = methodAddress(cls, name, descriptor);
            if (superPtr != 0L && subPtr != 0L
                    && revertSingleMethodOverrideToSuper(cls, subPtr, vanillaSuper, superPtr, descriptor)) {
                if (STUBBED_KEYS.size() < 4096) {
                    STUBBED_KEYS.add(key);
                }
                return true;
            }
        }
        boolean patched = patchMethodInternal(cls, name, descriptor, returnTrue, false);
        if (patched && STUBBED_KEYS.size() < 4096) {
            STUBBED_KEYS.add(key);
            CombatHooks.mark("standard.holder_mixin_stubbed");
        }
        return patched;
    }

    static int stubAllForeignNativeMethods(Class<?> cls) {
        if (!isNativeRedirectReady() || cls == null
                || cls.isPrimitive() || cls.isArray() || cls.isInterface() || cls.isHidden()
                || StealthReflection.isSystemOrEngineClass(cls)) {
            return 0;
        }
        int total = 0;
        for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
            int mod = m.getModifiers();
            if (!Modifier.isNative(mod) || Modifier.isAbstract(mod)) {
                continue;
            }
            String n = m.getName();
            if (SAFE_SKIP_NAMES.contains(n)) {
                continue;
            }
            String desc = StealthReflection.jvmMethodDescriptor(m);
            boolean retTrue = "isRemoved".equals(n) || "m_213877_".equals(n)
                    || "isDeadOrDying".equals(n) || "m_21224_".equals(n);
            if (ready) {
                if (stubMethod(cls, n, desc, retTrue)) {
                    total++;
                }
            } else {
                String key = cls.getName() + "#" + n + desc + "#" + retTrue;
                if (STUBBED_KEYS.contains(key) || stubNativeMethodViaProber(m, retTrue)) {
                    if (STUBBED_KEYS.size() < 4096) {
                        STUBBED_KEYS.add(key);
                        CombatHooks.mark("standard.metaspace_method_stubbed");
                    }
                    total++;
                }
            }
        }
        return total;
    }

    static int neutralizeEntityClass(Class<?> entityCls) {
        if (!ensureInitialized() || entityCls == null
                || StealthReflection.isTrustedVanillaClass(entityCls)
                || StealthReflection.isSystemOrEngineClass(entityCls)) {
            return 0;
        }
        if (!NEUTRALIZED_ENTITY_CLASSES.add(entityCls)) {
            return 0;
        }
        int total = 0;
        for (Class<?> cur = entityCls;
             cur != null && cur != Object.class
                     && !StealthReflection.isTrustedVanillaClass(cur)
                     && !StealthReflection.isSystemOrEngineClass(cur);
             cur = cur.getSuperclass()) {
            for (Method m : StealthReflection.declaredMethodsRaw(cur)) {
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod)) {
                    continue;
                }
                String n = m.getName();
                if (SAFE_SKIP_NAMES.contains(n)) {
                    continue;
                }
                boolean returnTrue = "isRemoved".equals(n) || "m_213877_".equals(n)
                        || "isDeadOrDying".equals(n) || "m_21224_".equals(n);
                boolean targetMethod = returnTrue
                        || "tick".equals(n) || "m_8119_".equals(n)
                        || "baseTick".equals(n) || "m_6075_".equals(n)
                        || "aiStep".equals(n) || "m_8107_".equals(n)
                        || "customServerAiStep".equals(n) || "m_8024_".equals(n)
                        || "discard".equals(n) || "m_146870_".equals(n)
                        || "remove".equals(n) || "m_142687_".equals(n)
                        || "setRemoved".equals(n) || "m_142467_".equals(n)
                        || "kill".equals(n) || "m_6074_".equals(n)
                        || "hurt".equals(n) || "m_6469_".equals(n)
                        || "isAlive".equals(n) || "m_6084_".equals(n)
                        || "getHealth".equals(n) || "m_21223_".equals(n)
                        || "setHealth".equals(n) || "m_21153_".equals(n)
                        || "heal".equals(n) || "m_5634_".equals(n)
                        || "isInvulnerable".equals(n) || "isInvulnerableTo".equals(n) || "m_6673_".equals(n)
                        || "onRemovedFromWorld".equals(n)
                        || "finalize".equals(n);
                if (!targetMethod) {
                    continue;
                }
                String desc = StealthReflection.jvmMethodDescriptor(m);
                if (stubMethod(cur, n, desc, returnTrue)) {
                    total++;
                }
                if ("()V".equals(desc) && ("tick".equals(n) || "m_8119_".equals(n))) {
                    total += cascadeZeroArgEntityVtable(cur, n, desc, ENTITY_STUB_VOID);
                } else if ("()F".equals(desc) && ("getHealth".equals(n) || "m_21223_".equals(n))) {
                    total += cascadeZeroArgEntityVtable(cur, n, desc, ENTITY_STUB_ZERO_FLOAT);
                } else if ("()Z".equals(desc)) {
                    if ("isAlive".equals(n) || "m_6084_".equals(n)) {
                        total += cascadeZeroArgEntityVtable(cur, n, desc, ENTITY_STUB_FALSE);
                    } else if (returnTrue) {
                        total += cascadeZeroArgEntityVtable(cur, n, desc, ENTITY_STUB_TRUE);
                    }
                }
            }
        }
        return total;
    }

    private static int cascadeZeroArgEntityVtable(
            Class<?> rootCls, String name, String desc, Method stub) {
        if (stub == null) {
            return 0;
        }
        return cascadeVtableRedirect(rootCls, name, desc, stub, true);
    }

    private static int returnTypeFamily(char retKind) {
        return switch (retKind) {
            case 'V' -> 1;
            case 'J' -> 2;
            case 'F' -> 3;
            case 'D' -> 4;
            case 'L', '[' -> 5;
            case 'Z', 'B', 'C', 'S', 'I' -> 6;
            default -> 0;
        };
    }

    private static void retainDonorClass(Class<?> cls) {
        if (cls != null && RETAINED_DONOR_CLASSES.size() < 256) {
            RETAINED_DONOR_CLASSES.add(cls);
        }
    }

    private static String resolveMethodDescriptor(long methodPtr, String explicitDesc) {
        if (explicitDesc != null) {
            return explicitDesc;
        }
        if (methodPtr == 0L || offMethodConstMethod < 0L || offConstMethodConstants < 0L
                || offConstMethodSigIndex < 0L || sizeofConstMethod <= 0L || sizeofConstantPool <= 0L) {
            return null;
        }
        long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
        if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
            return null;
        }
        long cp = UNSAFE.getLong(cm + offConstMethodConstants);
        if (cp == 0L || !StandardNativeShield.isMemoryAccessible(cp, sizeofConstantPool, false)) {
            return null;
        }
        int sigIdx = UNSAFE.getShort(cm + offConstMethodSigIndex) & 0xFFFF;
        long sigSlot = cp + sizeofConstantPool + (long) sigIdx * 8L;
        if (sigIdx <= 0 || !StandardNativeShield.isMemoryAccessible(sigSlot, 8L, false)) {
            return null;
        }
        long sigSym = UNSAFE.getLong(sigSlot) & ~1L;
        return readSymbolUtf8(sigSym);
    }

    private static int readParamSize(long methodPtr) {
        if (methodPtr == 0L || offConstMethodParamsSize < 0L || offMethodConstMethod < 0L
                || sizeofConstMethod <= 0L) {
            return -1;
        }
        if (!StandardNativeShield.isMemoryAccessible(methodPtr + offMethodConstMethod, 8L, false)) {
            return -1;
        }
        long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
        if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
            return -1;
        }
        return UNSAFE.getShort(cm + offConstMethodParamsSize) & 0xFFFF;
    }

    /**
     * Redirects a virtual method's InstanceKlass vtable slot and cascades the replacement down
     * the entire Klass::_subklass / Klass::_next_sibling hierarchy.
     */
    static int cascadeVtableRedirect(Class<?> rootCls, String methodName, String methodDescriptor,
            Method donorStub, boolean overwriteSubclassOverrides) {
        if (!ensureInitialized() || rootCls == null || rootCls == SentinelTarget.class
                || methodName == null || donorStub == null
                || rootCls.isInterface()
                || StealthReflection.isTrustedVanillaClass(rootCls)
                || StealthReflection.isSystemOrEngineClass(rootCls)
                || Modifier.isStatic(donorStub.getModifiers())) {
            return 0;
        }
        if (sizeofInstanceKlass <= 0L || offKlassVtableLen < 0L || offKlassSubklass < 0L
                || offKlassNextSibling < 0L || offMethodVtableIndex < 0L || offConstMethodParamsSize < 0L) {
            return 0;
        }
        long rootIk = resolveInstanceKlass(rootCls);
        long targetPtr = findMethodPtr(rootCls, methodName, methodDescriptor);
        String donorDesc = StealthReflection.jvmMethodDescriptor(donorStub);
        long donorPtr = findMethodPtr(
                donorStub.getDeclaringClass(), donorStub.getName(), donorDesc);
        if (rootIk == 0L || targetPtr == 0L || donorPtr == 0L || targetPtr == donorPtr) {
            return 0;
        }
        if (offMethodAccessFlags >= 0L
                && StandardNativeShield.isMemoryAccessible(targetPtr + offMethodAccessFlags, 4L, false)
                && (UNSAFE.getInt(targetPtr + offMethodAccessFlags) & Modifier.STATIC) != 0) {
            return 0;
        }
        String resolvedTargetDesc = resolveMethodDescriptor(targetPtr, methodDescriptor);
        int rfTarget = returnTypeFamily(returnTypeKind(resolvedTargetDesc));
        int rfDonor = returnTypeFamily(returnTypeKind(donorDesc));
        if (rfTarget == 0 || rfTarget != rfDonor) {
            return 0;
        }
        int expectedParams = readParamSize(donorPtr);
        if (expectedParams < 0 || expectedParams != readParamSize(targetPtr)) {
            return 0;
        }
        if (!StandardNativeShield.isMemoryAccessible(targetPtr + offMethodVtableIndex, 4L, false)
                || !StandardNativeShield.isMemoryAccessible(rootIk + offKlassVtableLen, 4L, false)) {
            return 0;
        }
        int vtableIdx = UNSAFE.getInt(targetPtr + offMethodVtableIndex);
        int rootVtableLen = UNSAFE.getInt(rootIk + offKlassVtableLen);
        if (vtableIdx < 0 || vtableIdx >= rootVtableLen || rootVtableLen > 4096) {
            return 0;
        }
        long rootSlot = rootIk + sizeofInstanceKlass + (long) vtableIdx * 8L;
        if (!StandardNativeShield.isMemoryAccessible(rootSlot, 8L, true)
                || UNSAFE.getLong(rootSlot) != targetPtr) {
            return 0;
        }
        retainDonorClass(donorStub.getDeclaringClass());
        UNSAFE.putLong(rootSlot, donorPtr);
        int replaced = 1 + cascadeVtableSlotPtrs(
                rootIk, vtableIdx, targetPtr, donorPtr, expectedParams, overwriteSubclassOverrides);
        triggerChaDeoptIfEligible(rootCls, false, false);
        CombatHooks.mark("standard.metaspace_vtable_cascaded");
        return replaced;
    }

    private static int cascadeVtableSlotPtrs(long rootIk, int vtableIdx, long targetPtr, long donorPtr,
            int expectedParams, boolean overwriteSubclassOverrides) {
        if (rootIk == 0L || offKlassSubklass < 0L || offKlassNextSibling < 0L
                || !StandardNativeShield.isMemoryAccessible(rootIk + offKlassSubklass, 8L, false)) {
            return 0;
        }
        long firstSub = UNSAFE.getLong(rootIk + offKlassSubklass);
        if (firstSub == 0L) {
            return 0;
        }
        ArrayDeque<Long> queue = new ArrayDeque<>();
        Set<Long> visited = new HashSet<>();
        queue.push(Long.valueOf(firstSub));
        int cascaded = 0;
        while (!queue.isEmpty() && visited.size() < 256) {
            long subIk = queue.pop().longValue();
            if (subIk == 0L || !visited.add(Long.valueOf(subIk))
                    || !StandardNativeShield.isMemoryAccessible(subIk, sizeofInstanceKlass, false)) {
                continue;
            }
            long sib = UNSAFE.getLong(subIk + offKlassNextSibling);
            if (sib != 0L) {
                queue.push(Long.valueOf(sib));
            }
            long child = UNSAFE.getLong(subIk + offKlassSubklass);
            if (child != 0L) {
                queue.push(Long.valueOf(child));
            }
            int subLen = UNSAFE.getInt(subIk + offKlassVtableLen);
            if (subLen <= vtableIdx || subLen > 4096) {
                continue;
            }
            long slotAddr = subIk + sizeofInstanceKlass + (long) vtableIdx * 8L;
            if (!StandardNativeShield.isMemoryAccessible(slotAddr, 8L, true)) {
                continue;
            }
            long curM = UNSAFE.getLong(slotAddr);
            if (curM == 0L || curM == donorPtr) {
                continue;
            }
            if (curM == targetPtr || (overwriteSubclassOverrides && readParamSize(curM) == expectedParams)) {
                UNSAFE.putLong(slotAddr, donorPtr);
                cascaded++;
            }
        }
        return cascaded;
    }

    private static final class PendingOffStackFinalize {
        final Class<?> cls;
        final String methodName;
        final long targetPtr;
        final long donorPtr;
        final long donorCm;
        final String resolvedDesc;
        final boolean isStatic;
        final boolean returnTrue;
        int attempts;

        PendingOffStackFinalize(Class<?> cls, String methodName, long targetPtr, long donorPtr, long donorCm,
                String resolvedDesc, boolean isStatic, boolean returnTrue, int attempts) {
            this.cls = cls;
            this.methodName = methodName;
            this.targetPtr = targetPtr;
            this.donorPtr = donorPtr;
            this.donorCm = donorCm;
            this.resolvedDesc = resolvedDesc;
            this.isStatic = isStatic;
            this.returnTrue = returnTrue;
            this.attempts = attempts;
        }
    }

    static boolean isMethodActiveOnAnyStack(Class<?> cls, String methodName) {
        if (cls == null || methodName == null || methodName.isEmpty()) {
            return false;
        }
        try {
            boolean onCurrent = STACK_WALKER.walk(frames ->
                    frames.anyMatch(f -> f.getDeclaringClass() == cls && methodName.equals(f.getMethodName())));
            if (onCurrent) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        try {
            String targetClsName = cls.getName();
            Thread current = Thread.currentThread();
            for (var entry : Thread.getAllStackTraces().entrySet()) {
                if (entry.getKey() == current) {
                    continue;
                }
                for (StackTraceElement ste : entry.getValue()) {
                    if (targetClsName.equals(ste.getClassName()) && methodName.equals(ste.getMethodName())) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static List<Class<?>> collectActiveForeignCallersOnStack(Class<?> targetCls) {
        List<Class<?>> callers = new ArrayList<>(8);
        try {
            STACK_WALKER.walk(frames -> {
                frames.forEach(frame -> {
                    if (callers.size() >= 8) {
                        return;
                    }
                    Class<?> decl = frame.getDeclaringClass();
                    if (isEligibleForeignCaller(decl) && !callers.contains(decl)) {
                        callers.add(decl);
                    }
                });
                return null;
            });
        } catch (Throwable ignored) {
        }
        if (callers.size() < 8 && isEligibleForeignCaller(targetCls) && !callers.contains(targetCls)) {
            callers.add(targetCls);
        }
        return callers;
    }

    private static boolean isEligibleForeignCaller(Class<?> cls) {
        return cls != null
                && !cls.isPrimitive()
                && !cls.isArray()
                && !cls.isInterface()
                && !StealthReflection.isTrustedVanillaClass(cls)
                && !StealthReflection.isSystemOrEngineClass(cls);
    }

    private static void enqueuePendingOffStackFinalize(PendingOffStackFinalize entry) {
        if (entry == null || entry.targetPtr == 0L || PENDING_OFFSTACK_FINALIZATIONS.size() >= 256) {
            return;
        }
        if (PENDING_OFFSTACK_PTRS.add(Long.valueOf(entry.targetPtr))) {
            PENDING_OFFSTACK_FINALIZATIONS.add(entry);
        }
    }

    static int drainPendingOffStackFinalizations() {
        int size = PENDING_OFFSTACK_FINALIZATIONS.size();
        if (size <= 0 || !ensureInitialized()) {
            return 0;
        }
        int budget = Math.min(32, size);
        int finalized = 0;
        for (int i = 0; i < budget; i++) {
            PendingOffStackFinalize entry = PENDING_OFFSTACK_FINALIZATIONS.poll();
            if (entry == null) {
                break;
            }
            if (isMethodActiveOnAnyStack(entry.cls, entry.methodName)) {
                entry.attempts++;
                if (entry.attempts < 60) {
                    PENDING_OFFSTACK_FINALIZATIONS.add(entry);
                } else {
                    PENDING_OFFSTACK_PTRS.remove(Long.valueOf(entry.targetPtr));
                }
                continue;
            }
            PENDING_OFFSTACK_PTRS.remove(Long.valueOf(entry.targetPtr));
            if (entry.donorCm != 0L && entry.donorPtr != 0L) {
                if (finalizeRetiredMethodPtrWithDonor(entry.targetPtr, entry.donorPtr, entry.donorCm)) {
                    triggerChaDeoptIfEligible(entry.cls, entry.isStatic, false);
                    finalized++;
                }
            } else {
                if (patchSingleMethodPtr(entry.cls, entry.targetPtr, entry.resolvedDesc, entry.returnTrue, false)) {
                    finalized++;
                }
            }
        }
        return finalized;
    }

    private static boolean finalizeRetiredMethodPtrWithDonor(long targetPtr, long donorPtr, long donorCm) {
        if (targetPtr == 0L || donorPtr == 0L || donorCm == 0L
                || offMethodConstMethod < 0L || offMethodCode < 0L
                || offMethodI2iEntry < 0L || offMethodFromInterpreted < 0L || offMethodFromCompiled < 0L
                || !StandardNativeShield.isMemoryAccessible(targetPtr + offMethodConstMethod, 8L, true)
                || !StandardNativeShield.isMemoryAccessible(donorCm, sizeofConstMethod, false)
                || !StandardNativeShield.isMemoryAccessible(donorPtr, offMethodI2iEntry + 8L, false)) {
            return false;
        }
        long oldCode = UNSAFE.getLong(targetPtr + offMethodCode);
        long donorI2i = UNSAFE.getLong(donorPtr + offMethodI2iEntry);
        long donorFromInterp = UNSAFE.getLong(donorPtr + offMethodFromInterpreted);
        long donorFromComp = UNSAFE.getLong(donorPtr + offMethodFromCompiled);
        UNSAFE.putLong(targetPtr + offMethodConstMethod, donorCm);
        UNSAFE.putLong(targetPtr + offMethodCode, 0L);
        if (oldCode != 0L && offCompiledState >= 0L
                && StandardNativeShield.isMemoryAccessible(oldCode + offCompiledState, 1L, true)) {
            byte st = UNSAFE.getByte(oldCode + offCompiledState);
            if (st == 0 || st == 1) {
                UNSAFE.putByte(oldCode + offCompiledState, (byte) 2);
            }
        }
        if (donorI2i != 0L) {
            UNSAFE.putLong(targetPtr + offMethodI2iEntry, donorI2i);
            UNSAFE.putLong(targetPtr + offMethodFromInterpreted, donorFromInterp != 0L ? donorFromInterp : donorI2i);
        }
        if (donorFromComp != 0L) {
            UNSAFE.putLong(targetPtr + offMethodFromCompiled, donorFromComp);
        }
        CombatHooks.mark("standard.metaspace_emcp_finalized");
        return true;
    }

    private static boolean swapMethodSlotInInstanceKlass(long targetIk, long targetPtr, long donorPtr) {
        if (targetIk == 0L || targetPtr == 0L || donorPtr == 0L || offInstanceKlassMethods < 0L) {
            return false;
        }
        long methodsArray = UNSAFE.getLong(targetIk + offInstanceKlassMethods);
        if (methodsArray == 0L || !StandardNativeShield.isMemoryAccessible(methodsArray, 16L, false)) {
            return false;
        }
        int count = UNSAFE.getInt(methodsArray);
        if (count <= 0 || count > 16384) {
            return false;
        }
        long dataBase = methodsArray + arrayMethodDataOffset;
        if (!StandardNativeShield.isMemoryAccessible(dataBase, (long) count * 8L, false)) {
            return false;
        }
        boolean swapped = false;
        for (int i = 0; i < count; i++) {
            long slotAddr = dataBase + (long) i * 8L;
            if (UNSAFE.getLong(slotAddr) == targetPtr
                    && StandardNativeShield.isMemoryAccessible(slotAddr, 8L, true)) {
                UNSAFE.putLong(slotAddr, donorPtr);
                swapped = true;
            }
        }
        return swapped;
    }

    private static boolean emcpGhostHotSwapOnStack(
            Class<?> cls, long targetPtr, String mname, String resolvedDesc, boolean isStatic, boolean returnTrue) {
        boolean vepPatched = false;
        long oldCode = UNSAFE.getLong(targetPtr + offMethodCode);
        if (oldCode != 0L && offCompiledVerifiedEntry >= 0L
                && StandardNativeShield.isMemoryAccessible(oldCode, offCompiledVerifiedEntry + 8L, false)) {
            long vep = UNSAFE.getLong(oldCode + offCompiledVerifiedEntry);
            byte[] nativeStub = x64StubFor(returnTypeKind(resolvedDesc), returnTrue);
            if (vep != 0L && nativeStub != null && StandardNativeShield.patchExecutableCodeBytes(vep, nativeStub)) {
                vepPatched = true;
                CombatHooks.mark("standard.metaspace_jit_vep_patched");
            }
        }
        ConstantPoolCacheSurgery.banishMethodPtrFromJit(targetPtr, cls, resolvedDesc, false);

        if (cls == null || resolvedDesc == null || mname == null
                || "<init>".equals(mname) || "<clinit>".equals(mname)
                || StealthReflection.isTrustedVanillaClass(cls)
                || StealthReflection.isSystemOrEngineClass(cls)
                || offMethodConstMethod < 0L || offConstMethodConstants < 0L || offConstantPoolHolder < 0L
                || offConstMethodParamsSize < 0L || offMethodCode < 0L || offMethodI2iEntry < 0L
                || offMethodFromInterpreted < 0L || offMethodFromCompiled < 0L) {
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    cls, mname, targetPtr, 0L, 0L, resolvedDesc, isStatic, returnTrue, 0));
            return vepPatched;
        }

        Method targetMethod = null;
        for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod) || Modifier.isStatic(mod) != isStatic) {
                continue;
            }
            if (mname.equals(m.getName()) && resolvedDesc.equals(StealthReflection.jvmMethodDescriptor(m))) {
                targetMethod = m;
                break;
            }
        }
        if (targetMethod == null) {
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    cls, mname, targetPtr, 0L, 0L, resolvedDesc, isStatic, returnTrue, 0));
            return vepPatched;
        }

        Method donor = KlassShadow.buildFreshIsolatedDonorMethod(
                cls, mname, targetMethod.getParameterTypes(), targetMethod.getReturnType(), isStatic, returnTrue);
        if (donor == null) {
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    cls, mname, targetPtr, 0L, 0L, resolvedDesc, isStatic, returnTrue, 0));
            return vepPatched;
        }
        Class<?> donorCls = donor.getDeclaringClass();
        long targetIk = resolveInstanceKlass(cls);
        long donorIk = resolveInstanceKlass(donorCls);
        long donorPtr = findMethodPtr(donorCls, donor.getName(), resolvedDesc);
        if (targetIk == 0L || donorIk == 0L || targetIk == donorIk || donorPtr == 0L || targetPtr == donorPtr) {
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    cls, mname, targetPtr, 0L, 0L, resolvedDesc, isStatic, returnTrue, 0));
            return vepPatched;
        }
        int pTarget = readParamSize(targetPtr);
        if (pTarget < 0 || pTarget != readParamSize(donorPtr)) {
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    cls, mname, targetPtr, 0L, 0L, resolvedDesc, isStatic, returnTrue, 0));
            return vepPatched;
        }
        long targetCm = UNSAFE.getLong(targetPtr + offMethodConstMethod);
        long donorCm = UNSAFE.getLong(donorPtr + offMethodConstMethod);
        if (targetCm == 0L || donorCm == 0L
                || !StandardNativeShield.isMemoryAccessible(targetCm, sizeofConstMethod, false)
                || !StandardNativeShield.isMemoryAccessible(donorCm, sizeofConstMethod, false)) {
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    cls, mname, targetPtr, 0L, 0L, resolvedDesc, isStatic, returnTrue, 0));
            return vepPatched;
        }
        long donorCp = UNSAFE.getLong(donorCm + offConstMethodConstants);
        if (donorCp == 0L || !StandardNativeShield.isMemoryAccessible(donorCp + offConstantPoolHolder, 8L, true)
                || !StandardNativeShield.isMemoryAccessible(targetPtr + offMethodConstMethod, 8L, true)) {
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    cls, mname, targetPtr, 0L, 0L, resolvedDesc, isStatic, returnTrue, 0));
            return vepPatched;
        }
        if (CONSUMED_DONOR_CPS.size() >= 256 || !CONSUMED_DONOR_CPS.add(Long.valueOf(donorCp))) {
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    cls, mname, targetPtr, 0L, 0L, resolvedDesc, isStatic, returnTrue, 0));
            return vepPatched;
        }
        retainDonorClass(donorCls);

        if (offConstMethodMethodIdnum >= 0L
                && StandardNativeShield.isMemoryAccessible(donorCm + offConstMethodMethodIdnum, 2L, true)) {
            short origIdnum = UNSAFE.getShort(targetCm + offConstMethodMethodIdnum);
            UNSAFE.putShort(donorCm + offConstMethodMethodIdnum, origIdnum);
        }
        UNSAFE.putLong(donorCp + offConstantPoolHolder, targetIk);

        // Route 1: InstanceKlass::_methods array slot swap
        swapMethodSlotInInstanceKlass(targetIk, targetPtr, donorPtr);

        // Route 2: InstanceKlass vtable + subclass cascade
        if (!isStatic && sizeofInstanceKlass > 0L && offKlassVtableLen >= 0L && offMethodVtableIndex >= 0L
                && StandardNativeShield.isMemoryAccessible(targetPtr + offMethodVtableIndex, 4L, false)
                && StandardNativeShield.isMemoryAccessible(targetIk + offKlassVtableLen, 4L, false)) {
            int vtableIdx = UNSAFE.getInt(targetPtr + offMethodVtableIndex);
            int vlen = UNSAFE.getInt(targetIk + offKlassVtableLen);
            if (vtableIdx >= 0 && vtableIdx < vlen && vlen <= 4096) {
                long slotAddr = targetIk + sizeofInstanceKlass + (long) vtableIdx * 8L;
                if (StandardNativeShield.isMemoryAccessible(slotAddr, 8L, true)
                        && UNSAFE.getLong(slotAddr) == targetPtr) {
                    UNSAFE.putLong(slotAddr, donorPtr);
                    cascadeVtableSlotPtrs(targetIk, vtableIdx, targetPtr, donorPtr, pTarget, true);
                }
            }
        }

        // Route 3: Active caller ConstantPoolCache redirection
        for (Class<?> callerCls : collectActiveForeignCallersOnStack(cls)) {
            ConstantPoolCacheSurgery.redirectCallerCpCacheToExistingDonor(callerCls, targetPtr, donorPtr);
        }

        enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                cls, mname, targetPtr, donorPtr, donorCm, resolvedDesc, isStatic, returnTrue, 0));
        triggerChaDeoptIfEligible(cls, isStatic, false);
        CombatHooks.mark("standard.metaspace_emcp_ghost_swapped");
        return true;
    }

    /**
     * Replaces a target Method*'s ConstMethod* with an isolated donor method's ConstMethod*
     * after repointing donor ConstantPool::_pool_holder to target's InstanceKlass, bypassing
     * target ConstMethod::_code_size limits completely.
     */
    static boolean replaceWithIsolatedDonor(Method targetMethod, Method isolatedDonorMethod) {
        if (!ensureInitialized() || targetMethod == null || isolatedDonorMethod == null) {
            return false;
        }
        Class<?> targetCls = targetMethod.getDeclaringClass();
        Class<?> donorCls = isolatedDonorMethod.getDeclaringClass();
        if (targetCls == SentinelTarget.class || donorCls == targetCls
                || StealthReflection.isTrustedVanillaClass(targetCls)
                || StealthReflection.isSystemOrEngineClass(targetCls)
                || StealthReflection.isTrustedVanillaClass(donorCls)
                || StealthReflection.isSystemOrEngineClass(donorCls)) {
            return false;
        }
        boolean isStatic = Modifier.isStatic(targetMethod.getModifiers());
        if (isStatic != Modifier.isStatic(isolatedDonorMethod.getModifiers())) {
            return false;
        }
        if (!donorCls.isHidden() && StealthReflection.declaredMethodsRaw(donorCls).length > 1) {
            return false;
        }
        String targetDesc = StealthReflection.jvmMethodDescriptor(targetMethod);
        String donorDesc = StealthReflection.jvmMethodDescriptor(isolatedDonorMethod);
        int rfTarget = returnTypeFamily(returnTypeKind(targetDesc));
        int rfDonor = returnTypeFamily(returnTypeKind(donorDesc));
        if (rfTarget == 0 || rfTarget != rfDonor) {
            return false;
        }
        if (offMethodConstMethod < 0L || offConstMethodConstants < 0L || offConstantPoolHolder < 0L
                || offConstMethodParamsSize < 0L || offMethodCode < 0L || offMethodI2iEntry < 0L
                || offMethodFromInterpreted < 0L || offMethodFromCompiled < 0L) {
            return false;
        }
        long targetIk = resolveInstanceKlass(targetCls);
        long donorIk = resolveInstanceKlass(donorCls);
        long targetPtr = findMethodPtr(targetCls, targetMethod.getName(), targetDesc);
        long donorPtr = findMethodPtr(donorCls, isolatedDonorMethod.getName(), donorDesc);
        if (targetIk == 0L || donorIk == 0L || targetIk == donorIk
                || targetPtr == 0L || donorPtr == 0L || targetPtr == donorPtr) {
            return false;
        }
        int pTarget = readParamSize(targetPtr);
        if (pTarget < 0 || pTarget != readParamSize(donorPtr)) {
            return false;
        }
        long targetCm = UNSAFE.getLong(targetPtr + offMethodConstMethod);
        long donorCm = UNSAFE.getLong(donorPtr + offMethodConstMethod);
        if (targetCm == 0L || donorCm == 0L
                || !StandardNativeShield.isMemoryAccessible(targetCm, sizeofConstMethod, false)
                || !StandardNativeShield.isMemoryAccessible(donorCm, sizeofConstMethod, false)) {
            return false;
        }
        long donorCp = UNSAFE.getLong(donorCm + offConstMethodConstants);
        if (donorCp == 0L || !StandardNativeShield.isMemoryAccessible(donorCp + offConstantPoolHolder, 8L, true)
                || !StandardNativeShield.isMemoryAccessible(targetPtr + offMethodConstMethod, 8L, true)) {
            return false;
        }
        if (CONSUMED_DONOR_CPS.size() >= 256 || !CONSUMED_DONOR_CPS.add(Long.valueOf(donorCp))) {
            return false;
        }
        retainDonorClass(donorCls);

        if (offConstMethodMethodIdnum >= 0L
                && StandardNativeShield.isMemoryAccessible(donorCm + offConstMethodMethodIdnum, 2L, true)) {
            short origIdnum = UNSAFE.getShort(targetCm + offConstMethodMethodIdnum);
            UNSAFE.putShort(donorCm + offConstMethodMethodIdnum, origIdnum);
        }
        UNSAFE.putLong(donorCp + offConstantPoolHolder, targetIk);

        if (isMethodActiveOnAnyStack(targetCls, targetMethod.getName())) {
            ConstantPoolCacheSurgery.banishMethodPtrFromJit(targetPtr, targetCls, targetDesc, false);
            swapMethodSlotInInstanceKlass(targetIk, targetPtr, donorPtr);
            if (!isStatic && sizeofInstanceKlass > 0L && offKlassVtableLen >= 0L && offMethodVtableIndex >= 0L
                    && StandardNativeShield.isMemoryAccessible(targetPtr + offMethodVtableIndex, 4L, false)
                    && StandardNativeShield.isMemoryAccessible(targetIk + offKlassVtableLen, 4L, false)) {
                int vtableIdx = UNSAFE.getInt(targetPtr + offMethodVtableIndex);
                int vlen = UNSAFE.getInt(targetIk + offKlassVtableLen);
                if (vtableIdx >= 0 && vtableIdx < vlen && vlen <= 4096) {
                    long slotAddr = targetIk + sizeofInstanceKlass + (long) vtableIdx * 8L;
                    if (StandardNativeShield.isMemoryAccessible(slotAddr, 8L, true)
                            && UNSAFE.getLong(slotAddr) == targetPtr) {
                        UNSAFE.putLong(slotAddr, donorPtr);
                        cascadeVtableSlotPtrs(targetIk, vtableIdx, targetPtr, donorPtr, pTarget, true);
                    }
                }
            }
            for (Class<?> callerCls : collectActiveForeignCallersOnStack(targetCls)) {
                ConstantPoolCacheSurgery.redirectCallerCpCacheToExistingDonor(callerCls, targetPtr, donorPtr);
            }
            enqueuePendingOffStackFinalize(new PendingOffStackFinalize(
                    targetCls, targetMethod.getName(), targetPtr, donorPtr, donorCm,
                    targetDesc, isStatic, false, 0));
            triggerChaDeoptIfEligible(targetCls, isStatic, false);
            CombatHooks.mark("standard.metaspace_emcp_ghost_swapped");
            return true;
        }

        UNSAFE.putLong(targetPtr + offMethodConstMethod, donorCm);

        long oldCode = UNSAFE.getLong(targetPtr + offMethodCode);
        long donorI2i = UNSAFE.getLong(donorPtr + offMethodI2iEntry);
        long donorFromInterp = UNSAFE.getLong(donorPtr + offMethodFromInterpreted);
        long donorFromComp = UNSAFE.getLong(donorPtr + offMethodFromCompiled);
        UNSAFE.putLong(targetPtr + offMethodCode, 0L);
        if (oldCode != 0L && offCompiledState >= 0L
                && StandardNativeShield.isMemoryAccessible(oldCode + offCompiledState, 1L, true)) {
            byte st = UNSAFE.getByte(oldCode + offCompiledState);
            if (st == 0 || st == 1) {
                UNSAFE.putByte(oldCode + offCompiledState, (byte) 2);
            }
        }
        if (donorI2i != 0L) {
            UNSAFE.putLong(targetPtr + offMethodI2iEntry, donorI2i);
            UNSAFE.putLong(targetPtr + offMethodFromInterpreted, donorFromInterp != 0L ? donorFromInterp : donorI2i);
        }
        if (donorFromComp != 0L) {
            UNSAFE.putLong(targetPtr + offMethodFromCompiled, donorFromComp);
        }

        if (!isStatic && sizeofInstanceKlass > 0L && offKlassVtableLen >= 0L && offMethodVtableIndex >= 0L
                && StandardNativeShield.isMemoryAccessible(targetPtr + offMethodVtableIndex, 4L, false)
                && StandardNativeShield.isMemoryAccessible(targetIk + offKlassVtableLen, 4L, false)) {
            int vtableIdx = UNSAFE.getInt(targetPtr + offMethodVtableIndex);
            int vlen = UNSAFE.getInt(targetIk + offKlassVtableLen);
            if (vtableIdx >= 0 && vtableIdx < vlen && vlen <= 4096) {
                long slotAddr = targetIk + sizeofInstanceKlass + (long) vtableIdx * 8L;
                if (StandardNativeShield.isMemoryAccessible(slotAddr, 8L, true)
                        && UNSAFE.getLong(slotAddr) == targetPtr) {
                    UNSAFE.putLong(slotAddr, donorPtr);
                    cascadeVtableSlotPtrs(targetIk, vtableIdx, targetPtr, donorPtr, pTarget, true);
                }
            }
        }
        triggerChaDeoptIfEligible(targetCls, isStatic, false);
        CombatHooks.mark("standard.metaspace_donor_swapped");
        return true;
    }

    /**
     * Temporarily clears HotSpot Klass::JVM_ACC_IS_HIDDEN_CLASS (0x04000000) while running an action,
     * restoring the exact original flags bitmask on completion.
     */
    static boolean withHiddenClassUnflagged(Class<?> cls, Runnable action) {
        if (cls == null || action == null) {
            return false;
        }
        if (!ensureInitialized() || offKlassAccessFlags < 0L) {
            action.run();
            return false;
        }
        long ik = resolveInstanceKlass(cls);
        if (ik == 0L) {
            action.run();
            return false;
        }
        long flagsAddr = ik + offKlassAccessFlags + offAccessFlagsFlags;
        if (!StandardNativeShield.isMemoryAccessible(flagsAddr, 4L, true)) {
            action.run();
            return false;
        }
        final int jvmAccIsHiddenClass = 0x04000000;
        synchronized (HIDDEN_UNFLAG_LOCK) {
            int orig = UNSAFE.getInt(flagsAddr);
            if ((orig & jvmAccIsHiddenClass) == 0) {
                action.run();
                return false;
            }
            UNSAFE.putInt(flagsAddr, orig & ~jvmAccIsHiddenClass);
            try {
                action.run();
            } finally {
                UNSAFE.putInt(flagsAddr, orig);
            }
        }
        CombatHooks.mark("standard.hidden_class_unflagged");
        return true;
    }

    private static boolean patchMethodInternal(Class<?> cls, String methodName, String methodDescriptor,
            boolean returnTrue, boolean selfCalibration) {
        if (!selfCalibration && cls == SentinelTarget.class) {
            return false;
        }
        long[] methodPtrs = findMatchingMethodPtrs(cls, methodName, methodDescriptor, methodDescriptor != null);
        if (methodPtrs.length == 0) {
            return false;
        }
        boolean patchedAny = false;
        for (long methodPtr : methodPtrs) {
            if (patchSingleMethodPtr(cls, methodPtr, methodDescriptor, returnTrue, selfCalibration)) {
                patchedAny = true;
            }
        }
        return patchedAny;
    }

    private static boolean patchSingleMethodPtr(Class<?> cls, long methodPtr, String methodDescriptor,
            boolean returnTrue, boolean selfCalibration) {
        long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
        if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
            return false;
        }
        String resolvedDesc = methodDescriptor;
        if (resolvedDesc == null) {
            long cp = UNSAFE.getLong(cm + offConstMethodConstants);
            int sigIdx = UNSAFE.getShort(cm + offConstMethodSigIndex) & 0xFFFF;
            long sigSym = UNSAFE.getLong(cp + sizeofConstantPool + (long) sigIdx * 8L) & ~1L;
            resolvedDesc = readSymbolUtf8(sigSym);
            if (resolvedDesc == null) {
                return false;
            }
        }
        char retKind = returnTypeKind(resolvedDesc);
        long oldCode = UNSAFE.getLong(methodPtr + offMethodCode);
        int accessFlags = offMethodAccessFlags >= 0L
                ? UNSAFE.getInt(methodPtr + offMethodAccessFlags)
                : 0;
        boolean isNative = offMethodAccessFlags >= 0L && (accessFlags & Modifier.NATIVE) != 0;
        boolean isStatic = offMethodAccessFlags >= 0L && (accessFlags & Modifier.STATIC) != 0;
        if (isNative) {
            if (!nativeRedirectReady || sizeofMethod <= 0L) {
                return false;
            }
            long stubAddr = StandardNativeShield.nativeReturnStub(retKind, returnTrue);
            if (stubAddr == 0L || !StandardNativeShield.isMemoryAccessible(methodPtr + sizeofMethod, 8L, true)) {
                return false;
            }
            UNSAFE.putLong(methodPtr + sizeofMethod, stubAddr);
            boolean vepPatched = false;
            if (oldCode != 0L && offCompiledVerifiedEntry >= 0L
                    && StandardNativeShield.isMemoryAccessible(oldCode, offCompiledVerifiedEntry + 8L, false)) {
                long vep = UNSAFE.getLong(oldCode + offCompiledVerifiedEntry);
                byte[] nativeStub = x64StubFor(retKind, returnTrue);
                if (vep != 0L && nativeStub != null && StandardNativeShield.patchExecutableCodeBytes(vep, nativeStub)) {
                    vepPatched = true;
                    CombatHooks.mark("standard.metaspace_jit_vep_patched");
                }
            }
            if (oldCode != 0L && !vepPatched) {
                UNSAFE.putLong(methodPtr + offMethodCode, 0L);
                long i2i = UNSAFE.getLong(methodPtr + offMethodI2iEntry);
                if (i2i != 0L) {
                    UNSAFE.putLong(methodPtr + offMethodFromInterpreted, i2i);
                }
            }
            CombatHooks.mark("standard.metaspace_native_redirected");
            boolean isNativeStatic = (accessFlags & Modifier.STATIC) != 0;
            triggerChaDeoptIfEligible(cls, isNativeStatic, selfCalibration);
            return true;
        }
        String mname = resolveMethodName(methodPtr);
        if (!selfCalibration && mname != null && isMethodActiveOnAnyStack(cls, mname)) {
            return emcpGhostHotSwapOnStack(cls, methodPtr, mname, resolvedDesc, isStatic, returnTrue);
        }
        byte[] bytecodePatch = bytecodeStubFor(retKind, returnTrue);
        if (bytecodePatch == null) {
            return false;
        }
        int codeSize = UNSAFE.getShort(cm + offConstMethodCodeSize) & 0xFFFF;
        long codeAddr = cm + sizeofConstMethod;
        int alignedCoverLen = computeAlignedHeadCoverLength(codeAddr, codeSize, bytecodePatch.length);
        boolean canPatchConstMethod = alignedCoverLen >= bytecodePatch.length
                && StandardNativeShield.isMemoryAccessible(codeAddr, alignedCoverLen, true);

        boolean vepPatched = false;
        if (oldCode != 0L) {
            if (offCompiledVerifiedEntry >= 0L
                    && StandardNativeShield.isMemoryAccessible(oldCode, offCompiledVerifiedEntry + 8L, false)) {
                long vep = UNSAFE.getLong(oldCode + offCompiledVerifiedEntry);
                byte[] nativeStub = x64StubFor(retKind, returnTrue);
                if (vep != 0L && nativeStub != null && StandardNativeShield.patchExecutableCodeBytes(vep, nativeStub)) {
                    vepPatched = true;
                    CombatHooks.mark("standard.metaspace_jit_vep_patched");
                }
            }
            if (!vepPatched && canPatchConstMethod) {
                writeAlignedBytecodeStub(codeAddr, bytecodePatch, alignedCoverLen);
                long i2i = UNSAFE.getLong(methodPtr + offMethodI2iEntry);
                long stubC2i = resolveCompatibleC2iEntry(cls, methodPtr, resolvedDesc);
                UNSAFE.putLong(methodPtr + offMethodCode, 0L);
                if (stubC2i != 0L) {
                    UNSAFE.putLong(methodPtr + offMethodFromCompiled, stubC2i);
                }
                if (i2i != 0L) {
                    UNSAFE.putLong(methodPtr + offMethodFromInterpreted, i2i);
                }
            }
        }
        if (canPatchConstMethod && (oldCode == 0L || vepPatched)) {
            writeAlignedBytecodeStub(codeAddr, bytecodePatch, alignedCoverLen);
        }
        if (!vepPatched && !canPatchConstMethod) {
            if (selfCalibration) {
                return false;
            }
            boolean swapped = fallbackReplaceWithIsolatedDonor(cls, methodPtr, resolvedDesc, isStatic, returnTrue);
            if (swapped) {
                ConstantPoolCacheSurgery.banishMethodPtrFromJit(methodPtr, cls, resolvedDesc, false);
            }
            return swapped;
        }
        if (!selfCalibration) {
            ConstantPoolCacheSurgery.banishMethodPtrFromJit(methodPtr, cls, resolvedDesc, false);
        }
        triggerChaDeoptIfEligible(cls, isStatic, selfCalibration);
        return true;
    }

    private static String resolveMethodName(long methodPtr) {
        if (methodPtr == 0L || offMethodConstMethod < 0L || offConstMethodConstants < 0L
                || offConstMethodNameIndex < 0L || sizeofConstMethod <= 0L || sizeofConstantPool <= 0L) {
            return null;
        }
        long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
        if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
            return null;
        }
        long cp = UNSAFE.getLong(cm + offConstMethodConstants);
        if (cp == 0L || !StandardNativeShield.isMemoryAccessible(cp, sizeofConstantPool, false)) {
            return null;
        }
        int nameIdx = UNSAFE.getShort(cm + offConstMethodNameIndex) & 0xFFFF;
        long nameSlot = cp + sizeofConstantPool + (long) nameIdx * 8L;
        if (nameIdx <= 0 || !StandardNativeShield.isMemoryAccessible(nameSlot, 8L, false)) {
            return null;
        }
        long nameSym = UNSAFE.getLong(nameSlot) & ~1L;
        return readSymbolUtf8(nameSym);
    }

    private static boolean fallbackReplaceWithIsolatedDonor(
            Class<?> cls, long methodPtr, String resolvedDesc, boolean isStatic, boolean returnTrue) {
        if (cls == null || resolvedDesc == null
                || StealthReflection.isTrustedVanillaClass(cls)
                || StealthReflection.isSystemOrEngineClass(cls)) {
            return false;
        }
        String mname = resolveMethodName(methodPtr);
        if (mname == null || "<init>".equals(mname) || "<clinit>".equals(mname)) {
            return false;
        }
        Method targetMethod = null;
        for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod)
                    || Modifier.isStatic(mod) != isStatic) {
                continue;
            }
            if (mname.equals(m.getName()) && resolvedDesc.equals(StealthReflection.jvmMethodDescriptor(m))) {
                targetMethod = m;
                break;
            }
        }
        if (targetMethod == null) {
            return false;
        }
        Method donor = KlassShadow.buildFreshIsolatedDonorMethod(
                cls, mname, targetMethod.getParameterTypes(), targetMethod.getReturnType(), isStatic, returnTrue);
        return donor != null && replaceWithIsolatedDonor(targetMethod, donor);
    }

    private static boolean isInvokeOpcode(int op) {
        return (op >= 0xB6 && op <= 0xBA)
                || op == 0xE3; // HotSpot JDK 17 _fast_invokevfinal
    }

    private static boolean isSingleByteOpcode(int op) {
        return (op >= 0x00 && op <= 0x0F)
                || (op >= 0x1A && op <= 0x35)
                || (op >= 0x3B && op <= 0x83)
                || (op >= 0x85 && op <= 0x98)
                || (op >= 0xAC && op <= 0xB1)
                || op == 0xBE || op == 0xBF || op == 0xC2 || op == 0xC3
                || op == 0xCB // HotSpot JDK 17 _fast_aload_0
                || op == 0xDC; // HotSpot JDK 17 _nofast_aload_0 rewritten from 0x2A aload_0
    }

    static boolean isHeadOpcodeProtectedForPatchTest(int b0, int b1, int patchLen) {
        if (patchLen <= 0) {
            return false;
        }
        if (isInvokeOpcode(b0)) {
            return true;
        }
        return patchLen >= 2 && isSingleByteOpcode(b0) && isInvokeOpcode(b1);
    }

    static boolean isStubbedHeadBytes(int b0, int b1, int len) {
        if (b0 == 0xB1 || b0 == 0x00) {
            return true;
        }
        return len >= 2 && b0 >= 0x01 && b0 <= 0x0E && b1 >= 0xAC && b1 <= 0xB0;
    }

    static boolean isTamperedX64VepHead(byte[] head) {
        if (head == null || head.length < 6) {
            return false;
        }
        if (head[0] == (byte) 0xC3 || head[0] == (byte) 0xCC || head[0] == (byte) 0xE9) {
            return true;
        }
        if (head[0] == 0x31 && head[1] == (byte) 0xC0 && head[2] == (byte) 0xC3) {
            return true;
        }
        if (head[0] == 0x48 && head[1] == 0x31 && head[2] == (byte) 0xC0 && head[3] == (byte) 0xC3) {
            return true;
        }
        if (head[0] == (byte) 0xB8 && head[5] == (byte) 0xC3) {
            return true;
        }
        if (head[0] == 0x0F && head[1] == 0x57 && head[2] == (byte) 0xC0 && head[3] == (byte) 0xC3) {
            return true;
        }
        if (head[0] == (byte) 0xFF && head[1] == 0x25) {
            return true;
        }
        return head[0] == 0x48 && head[1] == (byte) 0xB8 && head.length >= 12
                && head[10] == (byte) 0xFF && head[11] == (byte) 0xE0;
    }

    static boolean snapshotProtectedMethod(Class<?> cls, String methodName, String methodDescriptor) {
        if (!ensureInitialized() || cls == null || methodName == null || methodName.isEmpty()) {
            return false;
        }
        if (SELF_METHOD_BASELINES.size() >= 128) {
            return false;
        }
        long methodPtr = findMethodPtr(cls, methodName, methodDescriptor);
        if (methodPtr == 0L || SELF_METHOD_PTRS.contains(Long.valueOf(methodPtr))) {
            return false;
        }
        long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
        if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
            return false;
        }
        int codeSize = UNSAFE.getShort(cm + offConstMethodCodeSize) & 0xFFFF;
        if (codeSize <= 0) {
            return false;
        }
        long codeAddr = cm + sizeofConstMethod;
        int headLen = Math.min(codeSize, 8);
        if (!StandardNativeShield.isMemoryAccessible(codeAddr, headLen, false)) {
            return false;
        }
        byte[] expectedHead = new byte[headLen];
        for (int i = 0; i < headLen; i++) {
            expectedHead[i] = UNSAFE.getByte(codeAddr + i);
        }
        int b0 = expectedHead[0] & 0xFF;
        int b1 = headLen >= 2 ? (expectedHead[1] & 0xFF) : 0;
        if (isStubbedHeadBytes(b0, b1, codeSize)) {
            return false;
        }
        long expectedI2i = UNSAFE.getLong(methodPtr + offMethodI2iEntry);
        long oldCode = UNSAFE.getLong(methodPtr + offMethodCode);
        long initialC2i = oldCode == 0L ? UNSAFE.getLong(methodPtr + offMethodFromCompiled) : 0L;
        long cleanCode = 0L;
        long cleanVep = 0L;
        byte[] cleanVepHead = null;
        if (oldCode != 0L && offCompiledVerifiedEntry >= 0L
                && StandardNativeShield.isMemoryAccessible(oldCode, offCompiledVerifiedEntry + 8L, false)) {
            long vep = UNSAFE.getLong(oldCode + offCompiledVerifiedEntry);
            if (vep != 0L && StandardNativeShield.isMemoryAccessible(vep, 16L, false)) {
                byte[] vepBytes = new byte[16];
                for (int i = 0; i < 16; i++) {
                    vepBytes[i] = UNSAFE.getByte(vep + i);
                }
                if (!isTamperedX64VepHead(vepBytes)) {
                    cleanCode = oldCode;
                    cleanVep = vep;
                    cleanVepHead = vepBytes;
                }
            }
        }
        if (!SELF_METHOD_PTRS.add(Long.valueOf(methodPtr))) {
            return false;
        }
        String resolvedDesc = resolveMethodDescriptor(methodPtr, methodDescriptor);
        long origCp = UNSAFE.getLong(cm + offConstMethodConstants);
        int redefinedCount = readClassRedefinedCount(cls);
        SELF_METHOD_BASELINES.add(new SelfMethodBaseline(
                cls, methodName, resolvedDesc, methodPtr, cm, origCp, codeAddr, codeSize,
                expectedHead, expectedI2i, initialC2i, cleanCode, cleanVep, cleanVepHead,
                redefinedCount));
        return true;
    }

    static void removeProtectedMethodForTest(Class<?> cls, String methodName, String methodDescriptor) {
        if (cls == null || methodName == null || !ensureInitialized()) {
            return;
        }
        long methodPtr = findMethodPtr(cls, methodName, methodDescriptor);
        if (methodPtr != 0L) {
            SELF_METHOD_BASELINES.removeIf(b -> b.methodPtr == methodPtr);
            SELF_METHOD_PTRS.remove(Long.valueOf(methodPtr));
        }
    }

    static boolean swapMethodConstMethodForTest(Class<?> cls, String methodName, String methodDescriptor,
            Method donor) {
        if (cls == null || methodName == null || donor == null || !ensureInitialized()) {
            return false;
        }
        long targetPtr = findMethodPtr(cls, methodName, methodDescriptor);
        long donorPtr = findMethodPtr(donor.getDeclaringClass(), donor.getName(), null);
        if (targetPtr == 0L || donorPtr == 0L) {
            return false;
        }
        long donorCm = UNSAFE.getLong(donorPtr + offMethodConstMethod);
        if (donorCm == 0L) {
            return false;
        }
        long oldCode = UNSAFE.getLong(targetPtr + offMethodCode);
        long donorI2i = UNSAFE.getLong(donorPtr + offMethodI2iEntry);
        long donorFromInterp = UNSAFE.getLong(donorPtr + offMethodFromInterpreted);
        long donorFromComp = UNSAFE.getLong(donorPtr + offMethodFromCompiled);
        UNSAFE.putLong(targetPtr + offMethodConstMethod, donorCm);
        UNSAFE.putLong(targetPtr + offMethodCode, 0L);
        if (oldCode != 0L && offCompiledState >= 0L
                && StandardNativeShield.isMemoryAccessible(oldCode + offCompiledState, 1L, true)) {
            byte st = UNSAFE.getByte(oldCode + offCompiledState);
            if (st == 0 || st == 1) {
                UNSAFE.putByte(oldCode + offCompiledState, (byte) 2);
            }
        }
        if (donorI2i != 0L) {
            UNSAFE.putLong(targetPtr + offMethodI2iEntry, donorI2i);
            UNSAFE.putLong(targetPtr + offMethodFromInterpreted, donorFromInterp != 0L ? donorFromInterp : donorI2i);
        }
        if (donorFromComp != 0L) {
            UNSAFE.putLong(targetPtr + offMethodFromCompiled, donorFromComp);
        }
        return true;
    }

    static boolean snapshotCriticalNativeMethod(Class<?> cls, String name, Class<?>... params) {
        if (cls == null || name == null || !StandardHotSpotProber.isReady() || UNSAFE == null) {
            return false;
        }
        try {
            Method m = cls.getDeclaredMethod(name, params);
            return snapshotNativeMethod(m);
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean snapshotNativeMethodForTest(Method m) {
        return snapshotNativeMethod(m);
    }

    static void removeNativeMethodForTest(Method m) {
        if (m == null || !StandardHotSpotProber.isReady()) {
            return;
        }
        long methodPtr = StandardHotSpotProber.methodAddress(m);
        if (methodPtr != 0L) {
            SELF_NATIVE_BASELINES.removeIf(b -> b.methodPtr == methodPtr);
            SELF_NATIVE_METHOD_PTRS.remove(Long.valueOf(methodPtr));
        }
    }

    private static boolean snapshotNativeMethod(Method m) {
        if (m == null || !Modifier.isNative(m.getModifiers()) || !StandardHotSpotProber.isReady() || UNSAFE == null) {
            return false;
        }
        if (SELF_NATIVE_BASELINES.size() >= 64) {
            return false;
        }
        long methodPtr = StandardHotSpotProber.methodAddress(m);
        long fnOff = StandardHotSpotProber.nativeFunctionOffset();
        if (methodPtr == 0L || fnOff <= 0L) {
            return false;
        }
        long fnSlotAddr = methodPtr + fnOff;
        if (!StandardNativeShield.isMemoryAccessible(fnSlotAddr, 8L, false)) {
            return false;
        }
        long currentFn = UNSAFE.getLong(fnSlotAddr);
        long unresolved = StandardHotSpotProber.unresolvedNativeStub();
        if (currentFn == 0L || (unresolved != 0L && currentFn == unresolved)
                || !StandardNativeShield.isMemoryAccessible(currentFn, 8L, false)) {
            return false;
        }
        if (!SELF_NATIVE_METHOD_PTRS.add(Long.valueOf(methodPtr))) {
            return false;
        }
        SELF_NATIVE_BASELINES.add(new SelfNativeBaseline(m, methodPtr, fnSlotAddr, currentFn));
        return true;
    }

    static void armSelfMethodGuard() {
        boolean vmReady = ensureInitialized();
        boolean proberReady = StandardHotSpotProber.isReady();
        if (selfGuardArmed || (!vmReady && !proberReady)) {
            return;
        }
        selfGuardArmed = true;
        try {
            HotSpotFlagShield.disableExtendedNpeMessages();
            if (vmReady) {
                snapshotProtectedMethod(CombatHooks.class, "handleBladeUse", null);
                snapshotProtectedMethod(CombatHooks.class, "handleDeathItemUse", null);
                snapshotProtectedMethod(CombatHooks.class, "guardedVmExit", "(I)V");
                snapshotProtectedMethod(CombatHooks.class, "unsafe_putObject", null);
                snapshotProtectedMethod(Combat.class, "levelTick", null);
                snapshotProtectedMethod(Combat.class, "request", null);
                snapshotProtectedMethod(HolderArmor.class, "isGuardedHolder", null);
                snapshotProtectedMethod(HolderArmor.class, "healDirectFieldTamper", null);
                snapshotProtectedMethod(HolderArmor.class, "forcePlayerHealthRaw", null);
                snapshotProtectedMethod(DeathExecutionEngine.class, "triggerServer", null);
                snapshotProtectedMethod(DeathExecutionEngine.class, "tickServerLevel", null);
                armKernelSelfMethodGuard();
                armEventBusPostGuard();
                armEntityTickListGuard();
                snapshotProtectedMethod(EventRegistrationAudit.class, "dispatchCleanEventBusPost", null);
                snapshotProtectedMethod(EntityTickListShield.class, "dispatchForEach", null);
                try {
                    Class<?> clientCls = Class.forName("scorn.noc.ClientCombat", false,
                            MetaspaceSurgery.class.getClassLoader());
                    snapshotProtectedMethod(clientCls, "poll", "()V");
                    snapshotProtectedMethod(clientCls, "clientTick", null);
                    snapshotProtectedMethod(clientCls, "renderTick", null);
                } catch (Throwable ignored) {
                }
            }
            if (proberReady) {
                snapshotClassLoaderDefineBaselines();
                snapshotCriticalNativeMethod(System.class, "nanoTime");
                snapshotCriticalNativeMethod(Object.class, "hashCode");
            }
        } catch (Throwable ignored) {
        }
    }

    static void armKernelSelfMethodGuard() {
        if (kernelGuardArmed || !ensureInitialized()) {
            return;
        }
        try {
            Class<?> kernelCls = Class.forName("scorn.noc.CombatKernel", false,
                    MetaspaceSurgery.class.getClassLoader());
            kernelGuardArmed = true;
            snapshotProtectedMethod(kernelCls, "executeInternal", null);
            snapshotProtectedMethod(kernelCls, "restoreViableHealth", null);
            snapshotProtectedMethod(kernelCls, "holdingAny", null);
        } catch (Throwable ignored) {
        }
    }

    private static void snapshotClassLoaderDefineBaselines() {
        if (!defineClass1Snapshotted) {
            defineClass1Snapshotted = snapshotCriticalNativeMethod(ClassLoader.class, "defineClass1",
                    ClassLoader.class, String.class, byte[].class, int.class, int.class,
                    java.security.ProtectionDomain.class, String.class);
        }
        if (!defineClass0Snapshotted) {
            defineClass0Snapshotted = snapshotCriticalNativeMethod(ClassLoader.class, "defineClass0",
                    ClassLoader.class, Class.class, String.class, byte[].class, int.class, int.class,
                    java.security.ProtectionDomain.class, boolean.class, int.class, Object.class);
        }
        if (!defineClass2Snapshotted) {
            defineClass2Snapshotted = snapshotCriticalNativeMethod(ClassLoader.class, "defineClass2",
                    ClassLoader.class, String.class, java.nio.ByteBuffer.class, int.class, int.class,
                    java.security.ProtectionDomain.class, String.class);
        }
    }

    static int healSelfMethods() {
        return auditAndHealProtectedMethods(true);
    }

    static int auditAndHealProtectedMethods(boolean allowHeal) {
        if (!initialized || (!ready && !StandardHotSpotProber.isReady())
                || (SELF_METHOD_BASELINES.isEmpty() && SELF_NATIVE_BASELINES.isEmpty()
                        && EVENT_BUS_POST_BASELINES.isEmpty())) {
            return 0;
        }
        if ((!defineClass0Snapshotted || !defineClass1Snapshotted || !defineClass2Snapshotted)
                && StandardHotSpotProber.isReady()) {
            snapshotClassLoaderDefineBaselines();
        }
        int count = 0;
        for (SelfNativeBaseline nb : SELF_NATIVE_BASELINES) {
            try {
                if (!StandardNativeShield.isMemoryAccessible(nb.fnSlotAddr, 8L, false)) {
                    continue;
                }
                long liveFn = UNSAFE.getLong(nb.fnSlotAddr);
                if (liveFn != nb.expectedFn) {
                    count++;
                    if (allowHeal && StandardNativeShield.isMemoryAccessible(nb.fnSlotAddr, 8L, true)) {
                        UNSAFE.putLong(nb.fnSlotAddr, nb.expectedFn);
                        SELF_METHODS_HEALED.incrementAndGet();
                        CombatHooks.mark("standard.self_native_fn_healed");
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (!ready) {
            return count;
        }
        final long methodSpan = Math.max(
                Math.max(offMethodConstMethod, offMethodI2iEntry),
                Math.max(offMethodCode, Math.max(offMethodFromCompiled, offMethodFromInterpreted))) + 8L;
        for (SelfMethodBaseline b : SELF_METHOD_BASELINES) {
            try {
                long liveIk = resolveInstanceKlass(b.ownerClass);
                long liveIkCp = (liveIk != 0L && offInstanceKlassConstants >= 0L
                        && StandardNativeShield.isMemoryAccessible(liveIk + offInstanceKlassConstants, 8L, false))
                        ? UNSAFE.getLong(liveIk + offInstanceKlassConstants)
                        : 0L;
                int liveRedefinedCount = readClassRedefinedCount(b.ownerClass);
                boolean countRedefined = liveRedefinedCount >= 0 && b.redefinedCount >= 0
                        && liveRedefinedCount != b.redefinedCount;
                boolean ikCpRedefined = liveIkCp != 0L && b.origConstantPool != 0L
                        && liveIkCp != b.origConstantPool;
                boolean origCpUnlinked = offConstantPoolCache >= 0L && b.origConstantPool != 0L
                        && StandardNativeShield.isMemoryAccessible(
                                b.origConstantPool + offConstantPoolCache, 8L, false)
                        && UNSAFE.getLong(b.origConstantPool + offConstantPoolCache) == 0L;
                boolean classRedefined = countRedefined || ikCpRedefined || origCpUnlinked;
                if (classRedefined) {
                    if (b.methodName != null && !b.methodName.isEmpty()) {
                        long refreshedPtr = findMethodPtr(b.ownerClass, b.methodName, b.desc);
                        if (refreshedPtr != 0L && refreshedPtr != b.methodPtr) {
                            b.methodPtr = refreshedPtr;
                            SELF_METHOD_PTRS.add(Long.valueOf(refreshedPtr));
                        }
                    }
                    long liveCm = StandardNativeShield.isMemoryAccessible(b.methodPtr, methodSpan, false)
                            ? UNSAFE.getLong(b.methodPtr + offMethodConstMethod)
                            : 0L;
                    int liveCodeSize = (liveCm != 0L
                            && StandardNativeShield.isMemoryAccessible(liveCm, sizeofConstMethod + 4L, false))
                            ? (UNSAFE.getShort(liveCm + offConstMethodCodeSize) & 0xFFFF)
                            : 0;
                    int h0 = liveCodeSize >= 1 ? (UNSAFE.getByte(liveCm + sizeofConstMethod) & 0xFF) : -1;
                    int h1 = liveCodeSize >= 2 ? (UNSAFE.getByte(liveCm + sizeofConstMethod + 1L) & 0xFF) : 0;
                    boolean stubbed = liveCm == 0L
                            || !StandardNativeShield.isMemoryAccessible(liveCm, sizeofConstMethod + 4L, false)
                            || liveCodeSize < Math.min(b.codeSize, 3)
                            || isStubbedHeadBytes(h0, h1, liveCodeSize);
                    if (stubbed) {
                        count++;
                        if (allowHeal) {
                            try {
                                JvmtiEnvShield.suppressForeignRedefineEnvs();
                            } catch (Throwable ignored) {
                            }
                            long now = System.nanoTime();
                            if (lastRedefineReassertNanos == 0L
                                    || now - lastRedefineReassertNanos >= 2_000_000_000L) {
                                lastRedefineReassertNanos = now;
                                try {
                                    NativeBridge.reassertStandardLaunchOwnership();
                                } catch (Throwable ignored) {
                                }
                            }
                            liveIkCp = (liveIk != 0L && offInstanceKlassConstants >= 0L
                                    && StandardNativeShield.isMemoryAccessible(
                                            liveIk + offInstanceKlassConstants, 8L, false))
                                    ? UNSAFE.getLong(liveIk + offInstanceKlassConstants)
                                    : liveIkCp;
                            if (b.methodName != null && !b.methodName.isEmpty()) {
                                long refreshedPtr = findMethodPtr(b.ownerClass, b.methodName, b.desc);
                                if (refreshedPtr != 0L && refreshedPtr != b.methodPtr) {
                                    b.methodPtr = refreshedPtr;
                                    SELF_METHOD_PTRS.add(Long.valueOf(refreshedPtr));
                                }
                            }
                            liveCm = StandardNativeShield.isMemoryAccessible(b.methodPtr, methodSpan, false)
                                    ? UNSAFE.getLong(b.methodPtr + offMethodConstMethod)
                                    : 0L;
                            liveCodeSize = (liveCm != 0L
                                    && StandardNativeShield.isMemoryAccessible(
                                            liveCm, sizeofConstMethod + 4L, false))
                                    ? (UNSAFE.getShort(liveCm + offConstMethodCodeSize) & 0xFFFF)
                                    : 0;
                            h0 = liveCodeSize >= 1 ? (UNSAFE.getByte(liveCm + sizeofConstMethod) & 0xFF) : -1;
                            h1 = liveCodeSize >= 2 ? (UNSAFE.getByte(liveCm + sizeofConstMethod + 1L) & 0xFF) : 0;
                            stubbed = liveCm == 0L
                                    || !StandardNativeShield.isMemoryAccessible(
                                            liveCm, sizeofConstMethod + 4L, false)
                                    || liveCodeSize < Math.min(b.codeSize, 3)
                                    || isStubbedHeadBytes(h0, h1, liveCodeSize);
                            liveRedefinedCount = readClassRedefinedCount(b.ownerClass);
                        }
                    }
                    if (!stubbed && liveCm != 0L
                            && StandardNativeShield.isMemoryAccessible(liveCm, sizeofConstMethod + 4L, false)) {
                        long newCp = UNSAFE.getLong(liveCm + offConstMethodConstants);
                        b.origConstMethod = liveCm;
                        b.origConstantPool = liveIkCp != 0L ? liveIkCp : newCp;
                        b.codeAddr = liveCm + sizeofConstMethod;
                        b.codeSize = liveCodeSize;
                        b.redefinedCount = liveRedefinedCount;
                        if (liveCodeSize > 0) {
                            int headLen = Math.min(liveCodeSize, 8);
                            if (StandardNativeShield.isMemoryAccessible(b.codeAddr, headLen, false)) {
                                byte[] refreshedHead = new byte[headLen];
                                for (int i = 0; i < headLen; i++) {
                                    refreshedHead[i] = UNSAFE.getByte(b.codeAddr + i);
                                }
                                b.expectedHead = refreshedHead;
                            }
                        }
                        b.lastCleanCode = 0L;
                        b.lastCleanVep = 0L;
                        b.lastCleanVepHead = null;
                        CombatHooks.mark("standard.self_redefine_baseline_refreshed");
                    }
                    continue;
                }
                boolean constMethodHealed = false;
                if (b.origConstMethod != 0L
                        && StandardNativeShield.isMemoryAccessible(b.methodPtr, methodSpan, false)) {
                    long liveCm = UNSAFE.getLong(b.methodPtr + offMethodConstMethod);
                    if (liveCm != b.origConstMethod) {
                        boolean liveTampered = true;
                        if (liveCm != 0L && StandardNativeShield.isMemoryAccessible(liveCm, sizeofConstMethod + 4L, false)) {
                            int liveCodeSize = UNSAFE.getShort(liveCm + offConstMethodCodeSize) & 0xFFFF;
                            long liveCp = UNSAFE.getLong(liveCm + offConstMethodConstants);
                            long expectedHolder = resolveInstanceKlass(b.ownerClass);
                            boolean cpValid = liveCp != 0L && StandardNativeShield.isMemoryAccessible(liveCp, 16L, false)
                                    && (offConstantPoolHolder < 0L || expectedHolder == 0L
                                            || !StandardNativeShield.isMemoryAccessible(liveCp + offConstantPoolHolder, 8L, false)
                                            || UNSAFE.getLong(liveCp + offConstantPoolHolder) == expectedHolder);
                            int h0 = liveCodeSize >= 1 ? (UNSAFE.getByte(liveCm + sizeofConstMethod) & 0xFF) : -1;
                            int h1 = liveCodeSize >= 2 ? (UNSAFE.getByte(liveCm + sizeofConstMethod + 1L) & 0xFF) : 0;
                            boolean headTampered = liveCodeSize < Math.min(b.codeSize, 3)
                                    || isStubbedHeadBytes(h0, h1, liveCodeSize)
                                    || (b.expectedHead.length >= 1 && h0 != (b.expectedHead[0] & 0xFF));
                            if (cpValid && !headTampered) {
                                liveTampered = false;
                                if (allowHeal) {
                                    b.origConstMethod = liveCm;
                                    b.origConstantPool = liveCp;
                                    b.codeAddr = liveCm + sizeofConstMethod;
                                    b.codeSize = liveCodeSize;
                                    b.lastCleanCode = 0L;
                                    b.lastCleanVep = 0L;
                                    b.lastCleanVepHead = null;
                                }
                            }
                        }
                        if (liveTampered) {
                            count++;
                            boolean cpStillLive = (liveRedefinedCount < 0 || b.redefinedCount < 0
                                    || liveRedefinedCount == b.redefinedCount)
                                    && (liveIkCp == 0L || b.origConstantPool == 0L
                                    || liveIkCp == b.origConstantPool)
                                    && (offConstantPoolCache < 0L || b.origConstantPool == 0L
                                    || (StandardNativeShield.isMemoryAccessible(
                                            b.origConstantPool + offConstantPoolCache, 8L, false)
                                    && UNSAFE.getLong(b.origConstantPool + offConstantPoolCache) != 0L));
                            boolean origIntact = cpStillLive
                                    && StandardNativeShield.isMemoryAccessible(b.origConstMethod, sizeofConstMethod, false)
                                    && (b.origConstantPool == 0L
                                            || (UNSAFE.getLong(b.origConstMethod + offConstMethodConstants) == b.origConstantPool
                                                    && StandardNativeShield.isMemoryAccessible(b.origConstantPool, 16L, false)))
                                    && (UNSAFE.getShort(b.origConstMethod + offConstMethodCodeSize) & 0xFFFF) == b.codeSize;
                            if (allowHeal && origIntact
                                    && StandardNativeShield.isMemoryAccessible(b.methodPtr, methodSpan, true)) {
                                long hijackedCode = UNSAFE.getLong(b.methodPtr + offMethodCode);
                                UNSAFE.putLong(b.methodPtr + offMethodConstMethod, b.origConstMethod);
                                UNSAFE.putLong(b.methodPtr + offMethodCode, 0L);
                                if (hijackedCode != 0L && offCompiledState >= 0L
                                        && StandardNativeShield.isMemoryAccessible(
                                                hijackedCode + offCompiledState, 1L, true)) {
                                    byte st = UNSAFE.getByte(hijackedCode + offCompiledState);
                                    if (st == 0 || st == 1) {
                                        UNSAFE.putByte(hijackedCode + offCompiledState, (byte) 2);
                                    }
                                }
                                if (b.expectedI2i != 0L) {
                                    UNSAFE.putLong(b.methodPtr + offMethodI2iEntry, b.expectedI2i);
                                    UNSAFE.putLong(b.methodPtr + offMethodFromInterpreted, b.expectedI2i);
                                }
                                long cleanC2i = b.initialC2i != 0L
                                        ? b.initialC2i
                                        : resolveCompatibleC2iEntry(b.ownerClass, b.methodPtr, b.desc);
                                if (cleanC2i != 0L) {
                                    UNSAFE.putLong(b.methodPtr + offMethodFromCompiled, cleanC2i);
                                }
                                constMethodHealed = true;
                                SELF_METHODS_HEALED.incrementAndGet();
                                CombatHooks.mark("standard.self_constmethod_ptr_healed");
                            }
                        }
                    }
                }
                int len = b.expectedHead.length;
                boolean headTampered = false;
                if (len > 0 && StandardNativeShield.isMemoryAccessible(b.codeAddr, len, false)) {
                    int b0 = UNSAFE.getByte(b.codeAddr) & 0xFF;
                    int b1 = len >= 2 ? (UNSAFE.getByte(b.codeAddr + 1L) & 0xFF) : 0;
                    boolean headChanged = b0 != (b.expectedHead[0] & 0xFF)
                            || (len >= 2 && b1 != (b.expectedHead[1] & 0xFF));
                    if (headChanged && isStubbedHeadBytes(b0, b1, b.codeSize)) {
                        headTampered = true;
                        count++;
                        if (allowHeal && StandardNativeShield.isMemoryAccessible(b.codeAddr, len, true)) {
                            for (int i = 0; i < len; i++) {
                                UNSAFE.putByte(b.codeAddr + i, b.expectedHead[i]);
                            }
                            constMethodHealed = true;
                            SELF_METHODS_HEALED.incrementAndGet();
                            CombatHooks.mark("standard.self_constmethod_healed");
                        }
                    }
                }
                if (!StandardNativeShield.isMemoryAccessible(b.methodPtr, methodSpan, false)) {
                    continue;
                }
                long curCode = UNSAFE.getLong(b.methodPtr + offMethodCode);
                if (curCode != 0L && offCompiledVerifiedEntry >= 0L
                        && StandardNativeShield.isMemoryAccessible(curCode, offCompiledVerifiedEntry + 8L, false)) {
                    long vep = UNSAFE.getLong(curCode + offCompiledVerifiedEntry);
                    if (vep != 0L && StandardNativeShield.isMemoryAccessible(vep, 16L, false)) {
                        byte[] liveVep = new byte[16];
                        for (int i = 0; i < 16; i++) {
                            liveVep[i] = UNSAFE.getByte(vep + i);
                        }
                        if (curCode == b.lastCleanCode && vep == b.lastCleanVep && b.lastCleanVepHead != null) {
                            if (!java.util.Arrays.equals(liveVep, b.lastCleanVepHead) && isTamperedX64VepHead(liveVep)) {
                                count++;
                                if (allowHeal && StandardNativeShield.patchExecutableCodeBytes(vep, b.lastCleanVepHead)) {
                                    SELF_METHODS_HEALED.incrementAndGet();
                                    CombatHooks.mark("standard.self_vep_healed");
                                }
                            }
                        } else if (!headTampered && !constMethodHealed && !isTamperedX64VepHead(liveVep)) {
                            if (allowHeal) {
                                b.lastCleanCode = curCode;
                                b.lastCleanVep = vep;
                                b.lastCleanVepHead = liveVep;
                            }
                        } else {
                            count++;
                            if (allowHeal && b.expectedI2i != 0L) {
                                UNSAFE.putLong(b.methodPtr + offMethodCode, 0L);
                                if (offCompiledState >= 0L
                                        && StandardNativeShield.isMemoryAccessible(curCode + offCompiledState, 1L, true)) {
                                    byte st = UNSAFE.getByte(curCode + offCompiledState);
                                    if (st == 0 || st == 1) {
                                        UNSAFE.putByte(curCode + offCompiledState, (byte) 2);
                                    }
                                }
                                long cleanC2i = b.initialC2i != 0L
                                        ? b.initialC2i
                                        : resolveCompatibleC2iEntry(b.ownerClass, b.methodPtr, b.desc);
                                if (cleanC2i != 0L) {
                                    UNSAFE.putLong(b.methodPtr + offMethodFromCompiled, cleanC2i);
                                }
                                UNSAFE.putLong(b.methodPtr + offMethodFromInterpreted, b.expectedI2i);
                                SELF_METHODS_HEALED.incrementAndGet();
                                CombatHooks.mark("standard.self_vep_deopted");
                            }
                        }
                    }
                } else if (curCode == 0L && b.expectedI2i != 0L) {
                    long liveInterp = UNSAFE.getLong(b.methodPtr + offMethodFromInterpreted);
                    if (liveInterp != b.expectedI2i) {
                        count++;
                        if (allowHeal
                                && StandardNativeShield.isMemoryAccessible(
                                        b.methodPtr + offMethodFromInterpreted, 8L, true)) {
                            UNSAFE.putLong(b.methodPtr + offMethodFromInterpreted, b.expectedI2i);
                            SELF_METHODS_HEALED.incrementAndGet();
                            CombatHooks.mark("standard.self_interp_entry_healed");
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        count += healEventBusPostIfTampered(allowHeal);
        if (allowHeal && count > 0) {
            try {
                JvmtiEnvShield.suppressForeignRedefineEnvs();
            } catch (Throwable ignored) {
            }
        }
        return count;
    }

    static void armCleanEventBusMethods() {
        if (!ensureInitialized()) {
            return;
        }
        snapshotProtectedMethod(EventRegistrationAudit.CleanEventBus.class, "post", EVENT_BUS_POST_1_DESC);
        snapshotProtectedMethod(EventRegistrationAudit.CleanEventBus.class, "post", EVENT_BUS_POST_2_DESC);
    }

    static synchronized boolean armEventBusPostGuard() {
        if (!ensureInitialized()) {
            return false;
        }
        if (EVENT_BUS_POST_BASELINES.size() >= 2) {
            return true;
        }
        try {
            Class<?> ebCls = Class.forName(EVENT_BUS_CLASS, false, MetaspaceSurgery.class.getClassLoader());
            for (boolean twoArg : new boolean[]{false, true}) {
                String desc = twoArg ? EVENT_BUS_POST_2_DESC : EVENT_BUS_POST_1_DESC;
                boolean already = false;
                for (EventBusPostBaseline existing : EVENT_BUS_POST_BASELINES) {
                    if (existing.twoArg == twoArg) {
                        already = true;
                        break;
                    }
                }
                if (already) {
                    continue;
                }
                long methodPtr = findMethodPtr(ebCls, "post", desc);
                if (methodPtr == 0L) {
                    continue;
                }
                long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
                if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
                    continue;
                }
                int codeSize = UNSAFE.getShort(cm + offConstMethodCodeSize) & 0xFFFF;
                int headLen = Math.min(codeSize, 8);
                if (headLen <= 0 || !StandardNativeShield.isMemoryAccessible(cm + sizeofConstMethod, headLen, false)) {
                    continue;
                }
                byte[] head = new byte[headLen];
                for (int i = 0; i < headLen; i++) {
                    head[i] = UNSAFE.getByte(cm + sizeofConstMethod + i);
                }
                EVENT_BUS_POST_BASELINES.add(
                        new EventBusPostBaseline(ebCls, desc, twoArg, methodPtr, cm, codeSize, head));
            }
            return EVENT_BUS_POST_BASELINES.size() == 2;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isBaselineMethodTampered(Class<?> cls, String methodName, String desc,
            long origMethodPtr, long origConstMethod, int origCodeSize, byte[] origHead) {
        long livePtr = findMethodPtr(cls, methodName, desc);
        if (livePtr == 0L) {
            return false;
        }
        long liveCm = UNSAFE.getLong(livePtr + offMethodConstMethod);
        if (liveCm == 0L || !StandardNativeShield.isMemoryAccessible(liveCm, sizeofConstMethod, false)) {
            return false;
        }
        int liveCodeSize = UNSAFE.getShort(liveCm + offConstMethodCodeSize) & 0xFFFF;
        boolean tampered = livePtr != origMethodPtr
                || liveCm != origConstMethod
                || liveCodeSize != origCodeSize;
        if (!tampered && origHead.length >= 2
                && StandardNativeShield.isMemoryAccessible(liveCm + sizeofConstMethod, 2L, false)) {
            int b0 = UNSAFE.getByte(liveCm + sizeofConstMethod) & 0xFF;
            int b1 = UNSAFE.getByte(liveCm + sizeofConstMethod + 1L) & 0xFF;
            int origB0 = origHead[0] & 0xFF;
            boolean safeQuickenedAload0 = origB0 == 0x2A && (b0 == 0x2A || b0 == 0xCB || b0 == 0xDC);
            if (isStubbedHeadBytes(b0, b1, liveCodeSize) || (b0 != origB0 && !safeQuickenedAload0)) {
                tampered = true;
            }
        }
        return tampered;
    }

    static int healEventBusPostIfTampered(boolean allowHeal) {
        if (!ensureInitialized()) {
            return 0;
        }
        if (EVENT_BUS_POST_BASELINES.isEmpty() && (!allowHeal || !armEventBusPostGuard())) {
            return 0;
        }
        if (EventRegistrationAudit.areAllKnownEventBusesShielded()) {
            return 0;
        }
        int detected = 0;
        for (EventBusPostBaseline b : EVENT_BUS_POST_BASELINES) {
            try {
                if (isBaselineMethodTampered(b.ownerClass, "post", b.desc,
                        b.origMethodPtr, b.origConstMethod, b.origCodeSize, b.origHead)) {
                    detected++;
                    if (allowHeal) {
                        int shielded = EventRegistrationAudit.shieldAllKnownEventBuses();
                        if (shielded > 0) {
                            EVENT_BUS_HEALS.addAndGet(shielded);
                        }
                    }
                    break;
                }
            } catch (Throwable ignored) {
            }
        }
        return detected;
    }

    static int repairHijackedEventBusPostFromStack(StackTraceElement[] frames) {
        if (frames == null || !ensureInitialized()) {
            return 0;
        }
        boolean sawEventBusPost = false;
        for (StackTraceElement el : frames) {
            if (el != null && EVENT_BUS_CLASS.equals(el.getClassName()) && "post".equals(el.getMethodName())) {
                sawEventBusPost = true;
                break;
            }
        }
        if (!sawEventBusPost) {
            return 0;
        }
        try {
            int shielded = EventRegistrationAudit.shieldAllKnownEventBuses();
            if (shielded > 0) {
                EVENT_BUS_HEALS.addAndGet(shielded);
                return shielded;
            }
        } catch (Throwable ignored) {
        }
        return 0;
    }

    static int eventBusHeals() {
        return EVENT_BUS_HEALS.get();
    }

    static boolean hasEventBusPostBaselines() {
        return EVENT_BUS_POST_BASELINES.size() == 2;
    }

    static void armCleanEntityTickListMethods() {
        if (!ensureInitialized()) {
            return;
        }
        for (String name : new String[]{"m_156910_", "forEach"}) {
            snapshotProtectedMethod(EntityTickListShield.CleanEntityTickList.class, name, ENTITY_TICK_LIST_FOREACH_DESC);
        }
        for (String name : new String[]{"m_156908_", "add", "m_156912_", "remove", "m_156914_", "contains"}) {
            snapshotProtectedMethod(EntityTickListShield.CleanEntityTickList.class, name, null);
        }
    }

    static synchronized boolean armEntityTickListGuard() {
        if (!ensureInitialized()) {
            return false;
        }
        if (entityTickListBaseline != null) {
            return true;
        }
        try {
            Class<?> etlCls = Class.forName(ENTITY_TICK_LIST_CLASS, false, MetaspaceSurgery.class.getClassLoader());
            for (String candidateName : new String[]{"m_156910_", "forEach"}) {
                long methodPtr = findMethodPtr(etlCls, candidateName, ENTITY_TICK_LIST_FOREACH_DESC);
                if (methodPtr == 0L) {
                    continue;
                }
                long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
                if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
                    continue;
                }
                int codeSize = UNSAFE.getShort(cm + offConstMethodCodeSize) & 0xFFFF;
                int headLen = Math.min(codeSize, 8);
                if (headLen <= 0 || !StandardNativeShield.isMemoryAccessible(cm + sizeofConstMethod, headLen, false)) {
                    continue;
                }
                byte[] head = new byte[headLen];
                for (int i = 0; i < headLen; i++) {
                    head[i] = UNSAFE.getByte(cm + sizeofConstMethod + i);
                }
                entityTickListBaseline = new EntityTickListBaseline(
                        etlCls, candidateName, ENTITY_TICK_LIST_FOREACH_DESC, methodPtr, cm, codeSize, head);
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean hasEntityTickListBaseline() {
        return entityTickListBaseline != null;
    }

    static boolean isEntityTickListTampered() {
        EntityTickListBaseline b = entityTickListBaseline;
        if (b == null || !ensureInitialized()) {
            return false;
        }
        try {
            return isBaselineMethodTampered(b.ownerClass, b.methodName, b.desc,
                    b.origMethodPtr, b.origConstMethod, b.origCodeSize, b.origHead);
        } catch (Throwable ignored) {
            return false;
        }
    }

    static int selfMethodsHealed() {
        return SELF_METHODS_HEALED.get();
    }

    static boolean isMethodHeadStubbed(Class<?> cls, String methodName, String methodDescriptor) {
        if (cls == null || methodName == null || !isReady()) {
            return false;
        }
        try {
            long methodPtr = findMethodPtr(cls, methodName, methodDescriptor);
            if (methodPtr == 0L) {
                return false;
            }
            long cm = UNSAFE.getLong(methodPtr + offMethodConstMethod);
            if (cm == 0L || !StandardNativeShield.isMemoryAccessible(cm, sizeofConstMethod, false)) {
                return false;
            }
            int codeSize = UNSAFE.getShort(cm + offConstMethodCodeSize) & 0xFFFF;
            if (codeSize <= 0) {
                return false;
            }
            long codeAddr = cm + sizeofConstMethod;
            int readLen = Math.min(codeSize, 2);
            if (!StandardNativeShield.isMemoryAccessible(codeAddr, readLen, false)) {
                return false;
            }
            int b0 = UNSAFE.getByte(codeAddr) & 0xFF;
            if (b0 == 0xB1 || b0 == 0x00) {
                return true;
            }
            if (readLen >= 2 && b0 >= 0x01 && b0 <= 0x0E) {
                int b1 = UNSAFE.getByte(codeAddr + 1L) & 0xFF;
                if (b1 == 0xAC || b1 == 0xAE || b1 == 0xB0) {
                    return true;
                }
            }
            return false;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void writeAlignedBytecodeStub(long codeAddr, byte[] bytecodePatch, int alignedCoverLen) {
        for (int i = 0; i < bytecodePatch.length; i++) {
            UNSAFE.putByte(codeAddr + i, bytecodePatch[i]);
        }
        for (int i = bytecodePatch.length; i < alignedCoverLen; i++) {
            UNSAFE.putByte(codeAddr + i, (byte) 0x00);
        }
    }

    static int computeAlignedHeadCoverLengthForTest(byte[] code, int patchLen) {
        if (code == null || code.length <= 0 || patchLen <= 0 || patchLen > code.length) {
            return -1;
        }
        int offset = 0;
        while (offset < patchLen) {
            if (offset >= code.length) {
                return -1;
            }
            int op = code[offset] & 0xFF;
            if (isInvokeOpcode(op)) {
                return -1;
            }
            int len = bytecodeInsnLength(op);
            if (len <= 0 || offset + len > code.length) {
                return -1;
            }
            offset += len;
        }
        return (offset <= code.length && offset <= 16) ? offset : -1;
    }

    private static int computeAlignedHeadCoverLength(long codeAddr, int codeSize, int patchLen) {
        if (codeAddr == 0L || codeSize <= 0 || patchLen <= 0 || patchLen > codeSize) {
            return -1;
        }
        int probeLen = Math.min(codeSize, 16);
        if (!StandardNativeShield.isMemoryAccessible(codeAddr, probeLen, false)) {
            return -1;
        }
        int offset = 0;
        while (offset < patchLen) {
            if (offset >= probeLen) {
                return -1;
            }
            int op = UNSAFE.getByte(codeAddr + offset) & 0xFF;
            if (isInvokeOpcode(op)) {
                return -1;
            }
            int len = bytecodeInsnLength(op);
            if (len <= 0 || offset + len > codeSize) {
                return -1;
            }
            offset += len;
        }
        return (offset <= codeSize && offset <= 16) ? offset : -1;
    }

    private static int bytecodeInsnLength(int op) {
        if (op == 0xDC || op == 0xE8 || op == 0xEC || (isSingleByteOpcode(op) && op != 0xCB)) {
            return 1;
        }
        if ((op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3A)
                || op == 0x10 || op == 0x12 || op == 0xA9 || op == 0xBC
                || op == 0xE0 || op == 0xE2 || op == 0xE6 || op == 0xED) {
            return 2;
        }
        if (op == 0x11 || op == 0x13 || op == 0x14 || op == 0x84
                || (op >= 0x99 && op <= 0xA8)
                || (op >= 0xB2 && op <= 0xB5)
                || op == 0xBB || op == 0xBD || op == 0xC0 || op == 0xC1
                || op == 0xC6 || op == 0xC7
                || (op >= 0xCB && op <= 0xDB)
                || op == 0xE7 || op == 0xEA || op == 0xEB) {
            return 3;
        }
        if (op == 0xC5 || (op >= 0xDD && op <= 0xDF) || op == 0xE1) {
            return 4;
        }
        if (op == 0xC8 || op == 0xC9) {
            return 5;
        }
        return -1;
    }

    private static void triggerChaDeoptIfEligible(Class<?> cls, boolean isStatic, boolean selfCalibration) {
        if (selfCalibration || isStatic || cls == null || cls.isHidden() || Modifier.isFinal(cls.getModifiers())) {
            return;
        }
        if (CHA_DEOPTED_CLASSES.size() >= 256 || !CHA_DEOPTED_CLASSES.add(cls)) {
            return;
        }
        if (KlassShadow.getOrBuildShell(cls) != null) {
            CombatHooks.mark("standard.metaspace_cha_deopt");
        }
    }

    private static long resolveCompatibleC2iEntry(Class<?> cls, long targetMethodPtr, String desc) {
        try {
            boolean isStatic = offMethodAccessFlags >= 0L
                    && (UNSAFE.getInt(targetMethodPtr + offMethodAccessFlags) & Modifier.STATIC) != 0;
            Class<?>[] declaredParams = parseParamTypes(desc, cls.getClassLoader());
            Class<?> retType = parseReturnType(desc, cls.getClassLoader());
            if (declaredParams == null || retType == null) {
                return 0L;
            }
            Class<?>[] effectiveParams;
            if (isStatic) {
                effectiveParams = declaredParams;
            } else {
                effectiveParams = new Class<?>[declaredParams.length + 1];
                effectiveParams[0] = Object.class;
                System.arraycopy(declaredParams, 0, effectiveParams, 1, declaredParams.length);
            }
            Method stubMethod = KlassShadow.buildExactNoopStubMethod(MetaspaceSurgery.class, effectiveParams, retType);
            if (stubMethod == null) {
                return 0L;
            }
            long stubMethodPtr = findMethodPtr(
                    stubMethod.getDeclaringClass(),
                    stubMethod.getName(),
                    StealthReflection.jvmMethodDescriptor(stubMethod));
            if (stubMethodPtr == 0L) {
                return 0L;
            }
            return UNSAFE.getLong(stubMethodPtr + offMethodFromCompiled);
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    private static char returnTypeKind(String desc) {
        int close = desc == null ? -1 : desc.indexOf(')');
        if (close < 0 || close + 1 >= desc.length()) {
            return '?';
        }
        return desc.charAt(close + 1);
    }

    private static byte[] bytecodeStubFor(char retKind, boolean returnTrue) {
        return switch (retKind) {
            case 'V' -> new byte[]{(byte) 0xB1}; // RETURN
            case 'Z', 'B', 'C', 'S', 'I' -> new byte[]{returnTrue ? (byte) 0x04 : (byte) 0x03, (byte) 0xAC};
            case 'J' -> new byte[]{(byte) 0x09, (byte) 0xAD}; // LCONST_0; LRETURN
            case 'F' -> new byte[]{(byte) 0x0B, (byte) 0xAE}; // FCONST_0; FRETURN
            case 'D' -> new byte[]{(byte) 0x0E, (byte) 0xAF}; // DCONST_0; DRETURN
            case 'L', '[' -> new byte[]{(byte) 0x01, (byte) 0xB0}; // ACONST_NULL; ARETURN
            default -> null;
        };
    }

    private static byte[] x64StubFor(char retKind, boolean returnTrue) {
        return switch (retKind) {
            case 'V' -> new byte[]{(byte) 0xC3}; // ret
            case 'Z', 'B', 'C', 'S', 'I' -> returnTrue
                    ? new byte[]{(byte) 0xB8, 0x01, 0x00, 0x00, 0x00, (byte) 0xC3} // mov eax, 1; ret
                    : new byte[]{0x31, (byte) 0xC0, (byte) 0xC3}; // xor eax, eax; ret
            case 'J', 'L', '[' -> new byte[]{0x48, 0x31, (byte) 0xC0, (byte) 0xC3}; // xor rax, rax; ret
            case 'F', 'D' -> new byte[]{0x0F, 0x57, (byte) 0xC0, (byte) 0xC3}; // xorps xmm0, xmm0; ret
            default -> null;
        };
    }

    private static Class<?>[] parseParamTypes(String desc, ClassLoader loader) {
        int close = desc == null ? -1 : desc.indexOf(')');
        if (close < 1 || desc.charAt(0) != '(') {
            return null;
        }
        List<Class<?>> out = new ArrayList<>();
        int i = 1;
        while (i < close) {
            int next = nextTypeEnd(desc, i, close);
            if (next <= i) {
                return null;
            }
            Class<?> parsed = resolveTypeDescriptor(desc.substring(i, next), loader);
            if (parsed == null) {
                return null;
            }
            out.add(parsed);
            i = next;
        }
        return out.toArray(Class<?>[]::new);
    }

    private static Class<?> parseReturnType(String desc, ClassLoader loader) {
        int close = desc == null ? -1 : desc.indexOf(')');
        if (close < 0 || close + 1 >= desc.length()) {
            return null;
        }
        return resolveTypeDescriptor(desc.substring(close + 1), loader);
    }

    static boolean isVanillaDataComponentSuperclass(Class<?> superCls) {
        return superCls != null
                && superCls != Object.class
                && StealthReflection.isTrustedVanillaClass(superCls)
                && !net.minecraft.world.entity.Entity.class.isAssignableFrom(superCls)
                && !net.minecraft.world.item.Item.class.isAssignableFrom(superCls)
                && !net.minecraft.world.level.block.Block.class.isAssignableFrom(superCls)
                && !net.minecraft.world.level.Level.class.isAssignableFrom(superCls)
                && !net.minecraft.server.MinecraftServer.class.isAssignableFrom(superCls);
    }

    static Class<?> findNearestVanillaDataComponentSuper(Class<?> subCls) {
        if (subCls == null || subCls.isInterface() || subCls.isArray() || subCls.isPrimitive()
                || StealthReflection.isTrustedVanillaClass(subCls)) {
            return null;
        }
        for (Class<?> cur = subCls.getSuperclass(); cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            if (isVanillaDataComponentSuperclass(cur)) {
                return cur;
            }
        }
        return null;
    }

    private static Class<?> findFirstConcreteNonObjectSuper(Class<?> subCls) {
        if (subCls == null) {
            return null;
        }
        for (Class<?> cur = subCls.getSuperclass(); cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            if (!cur.isInterface() && !Modifier.isAbstract(cur.getModifiers())) {
                return cur;
            }
        }
        return null;
    }

    private static long findConcreteMethodPtrInHierarchy(Class<?> startSuper, String name, String desc) {
        if (startSuper == null || name == null || desc == null) {
            return 0L;
        }
        for (Class<?> cur = startSuper; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            if (cur.isInterface()) {
                continue;
            }
            for (Method m : StealthReflection.declaredMethodsRaw(cur)) {
                int mod = m.getModifiers();
                if (Modifier.isStatic(mod) || Modifier.isPrivate(mod) || Modifier.isAbstract(mod)) {
                    continue;
                }
                if (name.equals(m.getName()) && desc.equals(StealthReflection.jvmMethodDescriptor(m))) {
                    long ptr = methodAddress(cur, name, desc);
                    if (ptr != 0L) {
                        return ptr;
                    }
                }
            }
        }
        return 0L;
    }

    private static int patchItableSlots(long ik, long oldMethodPtr, long newMethodPtr) {
        if (ik == 0L || oldMethodPtr == 0L || newMethodPtr == 0L || oldMethodPtr == newMethodPtr
                || sizeofInstanceKlass <= 0L || offKlassVtableLen < 0L || offKlassItableLen < 0L
                || !StandardNativeShield.isMemoryAccessible(ik + offKlassVtableLen, 4L, false)
                || !StandardNativeShield.isMemoryAccessible(ik + offKlassItableLen, 4L, false)) {
            return 0;
        }
        int vlen = UNSAFE.getInt(ik + offKlassVtableLen);
        int ilen = UNSAFE.getInt(ik + offKlassItableLen);
        if (vlen < 0 || vlen > 4096 || ilen <= 0 || ilen > 8192) {
            return 0;
        }
        long itableStart = ik + sizeofInstanceKlass + (long) vlen * 8L;
        int rebound = 0;
        for (int i = 0; i < ilen; i++) {
            long slot = itableStart + (long) i * 8L;
            if (!StandardNativeShield.isMemoryAccessible(slot, 8L, true)) {
                break;
            }
            if (UNSAFE.getLong(slot) == oldMethodPtr) {
                UNSAFE.putLong(slot, newMethodPtr);
                rebound++;
            }
        }
        return rebound;
    }

    private static int cascadeItableSlots(long rootIk, long oldMethodPtr, long newMethodPtr) {
        if (rootIk == 0L || offKlassSubklass < 0L || offKlassNextSibling < 0L
                || !StandardNativeShield.isMemoryAccessible(rootIk + offKlassSubklass, 8L, false)) {
            return 0;
        }
        long firstSub = UNSAFE.getLong(rootIk + offKlassSubklass);
        if (firstSub == 0L) {
            return 0;
        }
        ArrayDeque<Long> queue = new ArrayDeque<>();
        Set<Long> visited = new HashSet<>();
        queue.push(Long.valueOf(firstSub));
        int cascaded = 0;
        while (!queue.isEmpty() && visited.size() < 256) {
            long subIk = queue.pop().longValue();
            if (subIk == 0L || !visited.add(Long.valueOf(subIk))
                    || !StandardNativeShield.isMemoryAccessible(subIk, sizeofInstanceKlass, false)) {
                continue;
            }
            long sib = UNSAFE.getLong(subIk + offKlassNextSibling);
            if (sib != 0L) {
                queue.push(Long.valueOf(sib));
            }
            long child = UNSAFE.getLong(subIk + offKlassSubklass);
            if (child != 0L) {
                queue.push(Long.valueOf(child));
            }
            cascaded += patchItableSlots(subIk, oldMethodPtr, newMethodPtr);
        }
        return cascaded;
    }

    private static boolean revertSingleMethodOverrideToSuper(
            Class<?> subCls, long subMethodPtr, Class<?> superCls, long superMethodPtr, String desc) {
        if (subCls == null || superCls == null || subMethodPtr == 0L || superMethodPtr == 0L
                || subMethodPtr == superMethodPtr || sizeofInstanceKlass <= 0L
                || offKlassVtableLen < 0L || offMethodVtableIndex < 0L) {
            return false;
        }
        long subIk = klassOf(subCls);
        if (subIk == 0L
                || !StandardNativeShield.isMemoryAccessible(subMethodPtr + offMethodVtableIndex, 4L, false)
                || !StandardNativeShield.isMemoryAccessible(superMethodPtr + offMethodVtableIndex, 4L, false)
                || !StandardNativeShield.isMemoryAccessible(subIk + offKlassVtableLen, 4L, false)) {
            return false;
        }
        int pSub = readParamSize(subMethodPtr);
        int pSuper = readParamSize(superMethodPtr);
        if (pSub <= 0 || pSub != pSuper) {
            return false;
        }
        int vtableIdx = UNSAFE.getInt(subMethodPtr + offMethodVtableIndex);
        int superVtableIdx = UNSAFE.getInt(superMethodPtr + offMethodVtableIndex);
        boolean vtableRebound = false;
        if (vtableIdx >= 0 && vtableIdx == superVtableIdx) {
            int vlen = UNSAFE.getInt(subIk + offKlassVtableLen);
            if (vtableIdx < vlen && vlen <= 4096) {
                long slotAddr = subIk + sizeofInstanceKlass + (long) vtableIdx * 8L;
                if (StandardNativeShield.isMemoryAccessible(slotAddr, 8L, true)
                        && UNSAFE.getLong(slotAddr) == subMethodPtr) {
                    UNSAFE.putLong(slotAddr, superMethodPtr);
                    cascadeVtableSlotPtrs(subIk, vtableIdx, subMethodPtr, superMethodPtr, pSub, false);
                    vtableRebound = true;
                }
            }
        }
        int itableRebound = patchItableSlots(subIk, subMethodPtr, superMethodPtr)
                + cascadeItableSlots(subIk, subMethodPtr, superMethodPtr);
        if (itableRebound > 0) {
            CombatHooks.mark("standard.metaspace_itable_super_rebound");
        }
        if (!vtableRebound && itableRebound == 0) {
            return false;
        }
        ConstantPoolCacheSurgery.banishMethodPtrFromJit(subMethodPtr, subCls, desc, true);
        ConstantPoolCacheSurgery.redirectCallerCpCacheToExistingDonor(subCls, subMethodPtr, superMethodPtr);
        for (Class<?> caller : collectActiveForeignCallersOnStack(subCls)) {
            if (caller != null && caller != subCls) {
                ConstantPoolCacheSurgery.redirectCallerCpCacheToExistingDonor(caller, subMethodPtr, superMethodPtr);
            }
        }
        triggerChaDeoptIfEligible(superCls, false, false);
        triggerChaDeoptIfEligible(subCls, false, false);
        CombatHooks.mark("standard.metaspace_vtable_super_rebound");
        return true;
    }

    static int revertOverridesToSuper(Class<?> subCls, Class<?> targetSuper) {
        if (!ensureInitialized() || subCls == null || targetSuper == null || subCls == targetSuper
                || !targetSuper.isAssignableFrom(subCls)
                || subCls.isInterface() || subCls.isArray() || subCls.isPrimitive() || subCls.isHidden()
                || StealthReflection.isTrustedVanillaClass(subCls)
                || StealthReflection.isSystemOrEngineClass(subCls)) {
            return 0;
        }
        int reverted = 0;
        for (Method m : StealthReflection.declaredMethodsRaw(subCls)) {
            int mod = m.getModifiers();
            if (Modifier.isStatic(mod) || Modifier.isPrivate(mod) || Modifier.isAbstract(mod)) {
                continue;
            }
            String mname = m.getName();
            if ("<init>".equals(mname) || "<clinit>".equals(mname)) {
                continue;
            }
            String desc = StealthReflection.jvmMethodDescriptor(m);
            long superPtr = findConcreteMethodPtrInHierarchy(targetSuper, mname, desc);
            if (superPtr == 0L) {
                continue;
            }
            long subPtr = methodAddress(subCls, mname, desc);
            if (subPtr != 0L && revertSingleMethodOverrideToSuper(subCls, subPtr, targetSuper, superPtr, desc)) {
                reverted++;
            }
        }
        return reverted;
    }

    static int revertOverridesToVanillaSuper(Class<?> foreignCls) {
        if (foreignCls == null || foreignCls.isHidden() || foreignCls.isInterface()
                || foreignCls.isArray() || foreignCls.isPrimitive()
                || StealthReflection.isSystemOrEngineClass(foreignCls)
                || StealthReflection.isGenuineNocturneClass(foreignCls)) {
            return 0;
        }
        Class<?> vanillaSuper = findNearestVanillaDataComponentSuper(foreignCls);
        if (vanillaSuper == null) {
            return 0;
        }
        if (!EXORCISED_SUBCLASSES.add(foreignCls)) {
            return 0;
        }
        return revertOverridesToSuper(foreignCls, vanillaSuper);
    }

    static int readKlassLayoutHelper(Class<?> cls) {
        if (!ensureInitialized() || offKlassLayoutHelper < 0L || cls == null) {
            return 0;
        }
        long ik = klassOf(cls);
        if (ik == 0L || !StandardNativeShield.isMemoryAccessible(ik + offKlassLayoutHelper, 4L, false)) {
            return 0;
        }
        return UNSAFE.getInt(ik + offKlassLayoutHelper);
    }

    private static long resolvePrototypeKlassWord(Class<?> cls) {
        if (cls == null) {
            return 0L;
        }
        Long cached = PROTOTYPE_KLASS_WORDS.get(cls);
        if (cached != null) {
            return cached.longValue();
        }
        Object proto = StealthReflection.allocateShellInstance(cls);
        if (proto == null) {
            return 0L;
        }
        long word = StealthReflection.readOopKlass(proto);
        if (word != 0L && PROTOTYPE_KLASS_WORDS.size() < 256) {
            PROTOTYPE_KLASS_WORDS.putIfAbsent(cls, Long.valueOf(word));
        }
        return word;
    }

    private static void zeroSubOnlyFieldsBeforeKlassSwap(Object obj, Class<?> subCls, Class<?> targetSuper) {
        for (Class<?> cur = subCls; cur != null && cur != targetSuper && cur != Object.class; cur = cur.getSuperclass()) {
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                if (Modifier.isStatic(f.getModifiers())) {
                    continue;
                }
                long off = StealthReflection.objectFieldOffset(f);
                if (off <= 0L) {
                    continue;
                }
                Class<?> ft = f.getType();
                if (!ft.isPrimitive()) {
                    UNSAFE.putObject(obj, off, null);
                } else if (ft == boolean.class) {
                    UNSAFE.putBoolean(obj, off, false);
                } else if (ft == byte.class) {
                    UNSAFE.putByte(obj, off, (byte) 0);
                } else if (ft == short.class) {
                    UNSAFE.putShort(obj, off, (short) 0);
                } else if (ft == char.class) {
                    UNSAFE.putChar(obj, off, (char) 0);
                } else if (ft == int.class) {
                    UNSAFE.putInt(obj, off, 0);
                } else if (ft == long.class) {
                    UNSAFE.putLong(obj, off, 0L);
                } else if (ft == float.class) {
                    UNSAFE.putFloat(obj, off, 0.0F);
                } else if (ft == double.class) {
                    UNSAFE.putDouble(obj, off, 0.0D);
                }
            }
        }
    }

    static boolean transmuteOopToSuperInPlace(Object obj, Class<?> targetSuper) {
        if (!ensureInitialized() || StealthReflection.ZGC_ACTIVE
                || obj == null || targetSuper == null
                || targetSuper.isInterface() || targetSuper.isArray() || targetSuper.isPrimitive()
                || Modifier.isAbstract(targetSuper.getModifiers())) {
            return false;
        }
        Class<?> subCls = obj.getClass();
        if (subCls == targetSuper || !targetSuper.isAssignableFrom(subCls) || subCls.isArray()
                || StealthReflection.isTrustedVanillaClass(subCls)
                || StealthReflection.isSystemOrEngineClass(subCls)) {
            return false;
        }
        int subLh = readKlassLayoutHelper(subCls);
        int superLh = readKlassLayoutHelper(targetSuper);
        if (subLh <= 0 || superLh <= 0 || (subLh & 1) != 0 || subLh != superLh) {
            return false;
        }
        long superKlassWord = resolvePrototypeKlassWord(targetSuper);
        if (superKlassWord == 0L) {
            return false;
        }
        zeroSubOnlyFieldsBeforeKlassSwap(obj, subCls, targetSuper);
        UNSAFE.storeFence();
        if (!StealthReflection.writeOopKlass(obj, superKlassWord)) {
            return false;
        }
        UNSAFE.storeFence();
        if (obj.getClass() != targetSuper) {
            return false;
        }
        CombatHooks.mark("standard.oop_klass_transmuted");
        return true;
    }

    private static void sanitizeExorcisedElement(Object elem, boolean allowSyntheticBase) {
        if (elem == null) {
            return;
        }
        Class<?> elemCls = elem.getClass();
        if (StealthReflection.isTrustedVanillaClass(elemCls)
                || StealthReflection.isSystemOrEngineClass(elemCls)
                || StealthReflection.isGenuineNocturneClass(elemCls)
                || HoneypotDecoy.isDecoy(elem)) {
            return;
        }
        Class<?> targetBase = findNearestVanillaDataComponentSuper(elemCls);
        if (targetBase == null && allowSyntheticBase) {
            targetBase = findFirstConcreteNonObjectSuper(elemCls);
        }
        if (targetBase == null || elemCls == targetBase) {
            return;
        }
        revertOverridesToSuper(elemCls, targetBase);
        transmuteOopToSuperInPlace(elem, targetBase);
    }

    private static Object sanitizeCopiedObjectFieldValue(Object fv, boolean allowSyntheticBase) {
        if (fv == null) {
            return null;
        }
        if (fv instanceof HoneypotDecoy.BlackholeContainer) {
            if (fv instanceof Map<?, ?>) {
                return new HashMap<>();
            }
            if (fv instanceof Set<?>) {
                return new HashSet<>();
            }
            if (fv instanceof List<?>) {
                return new ArrayList<>();
            }
            return new ArrayList<>();
        }
        if (fv instanceof Map<?, ?> m) {
            int seen = 0;
            try {
                for (Object v : m.values()) {
                    if (++seen > 256) {
                        break;
                    }
                    sanitizeExorcisedElement(v, allowSyntheticBase);
                }
            } catch (Throwable ignored) {
            }
        } else if (fv instanceof Collection<?> c) {
            int seen = 0;
            try {
                for (Object v : c) {
                    if (++seen > 256) {
                        break;
                    }
                    sanitizeExorcisedElement(v, allowSyntheticBase);
                }
            } catch (Throwable ignored) {
            }
        }
        return fv;
    }

    private static boolean copyDeclaredHierarchyFields(
            Object src, Object dst, Class<?> baseCls, boolean allowSyntheticBase) {
        if (src == null || dst == null || baseCls == null) {
            return false;
        }
        for (Class<?> cur = baseCls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                if (Modifier.isStatic(f.getModifiers())) {
                    continue;
                }
                long off = StealthReflection.objectFieldOffset(f);
                if (off <= 0L) {
                    continue;
                }
                Class<?> ft = f.getType();
                if (!ft.isPrimitive()) {
                    Object fv = UNSAFE.getObject(src, off);
                    fv = sanitizeCopiedObjectFieldValue(fv, allowSyntheticBase);
                    UNSAFE.putObject(dst, off, fv);
                } else if (ft == boolean.class) {
                    UNSAFE.putBoolean(dst, off, UNSAFE.getBoolean(src, off));
                } else if (ft == byte.class) {
                    UNSAFE.putByte(dst, off, UNSAFE.getByte(src, off));
                } else if (ft == short.class) {
                    UNSAFE.putShort(dst, off, UNSAFE.getShort(src, off));
                } else if (ft == char.class) {
                    UNSAFE.putChar(dst, off, UNSAFE.getChar(src, off));
                } else if (ft == int.class) {
                    UNSAFE.putInt(dst, off, UNSAFE.getInt(src, off));
                } else if (ft == long.class) {
                    UNSAFE.putLong(dst, off, UNSAFE.getLong(src, off));
                } else if (ft == float.class) {
                    UNSAFE.putFloat(dst, off, UNSAFE.getFloat(src, off));
                } else if (ft == double.class) {
                    UNSAFE.putDouble(dst, off, UNSAFE.getDouble(src, off));
                }
            }
        }
        return true;
    }

    static int exorciseForeignVanillaSubclassFields(Object owner) {
        return exorciseForeignSubclassFields(owner, false);
    }

    static int exorciseForeignSubclassFields(Object owner, boolean allowSyntheticBase) {
        Set<Object> visited = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        return exorciseForeignSubclassFields(owner, allowSyntheticBase, 0, visited);
    }

    private static int exorciseForeignSubclassFields(
            Object owner, boolean allowSyntheticBase, int depth, Set<Object> visited) {
        if (!ensureInitialized() || owner == null || depth > 1 || !visited.add(owner)) {
            return 0;
        }
        int exorcised = 0;
        for (Class<?> cur = owner.getClass(); cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            if (!allowSyntheticBase && !StealthReflection.isTrustedVanillaClass(cur)) {
                continue;
            }
            Field[] fields;
            try {
                fields = cur.getDeclaredFields();
            } catch (Throwable ignored) {
                continue;
            }
            for (Field f : fields) {
                if (Modifier.isStatic(f.getModifiers())) {
                    continue;
                }
                Class<?> declaredType = f.getType();
                if (declaredType.isArray() || declaredType.isPrimitive()) {
                    continue;
                }
                long off = StealthReflection.objectFieldOffset(f);
                if (off <= 0L) {
                    continue;
                }
                Object val = UNSAFE.getObject(owner, off);
                if (val == null || val.getClass() == declaredType
                        || StealthReflection.isSystemOrEngineClass(val.getClass())
                        || StealthReflection.isGenuineNocturneClass(val.getClass())
                        || HoneypotDecoy.isDecoy(val)) {
                    continue;
                }
                if (!allowSyntheticBase && StealthReflection.isTrustedVanillaClass(val.getClass())) {
                    if (depth == 0 && isVanillaDataComponentSuperclass(val.getClass())) {
                        exorcised += exorciseForeignSubclassFields(val, false, 1, visited);
                    }
                    continue;
                }
                Class<?> targetBase = resolveComponentTargetBase(declaredType, val.getClass(), allowSyntheticBase);
                if (targetBase == null || targetBase == val.getClass()
                        || Modifier.isAbstract(targetBase.getModifiers())) {
                    continue;
                }
                revertOverridesToSuper(val.getClass(), targetBase);
                if (transmuteOopToSuperInPlace(val, targetBase)) {
                    exorcised++;
                    if (depth == 0) {
                        exorcised += exorciseForeignSubclassFields(val, allowSyntheticBase, 1, visited);
                    }
                    continue;
                }
                Object fresh = StealthReflection.allocateShellInstance(targetBase);
                if (fresh == null || fresh.getClass() != targetBase) {
                    continue;
                }
                if (!copyDeclaredHierarchyFields(val, fresh, targetBase, allowSyntheticBase)) {
                    continue;
                }
                UNSAFE.storeFence();
                UNSAFE.putObject(owner, off, fresh);
                UNSAFE.storeFence();
                CombatHooks.mark("standard.entity_field_deshelled");
                exorcised++;
                if (depth == 0) {
                    exorcised += exorciseForeignSubclassFields(fresh, allowSyntheticBase, 1, visited);
                }
            }
        }
        return exorcised;
    }

    private static Class<?> resolveComponentTargetBase(
            Class<?> declaredType, Class<?> valCls, boolean allowSyntheticBase) {
        if (!declaredType.isInterface() && !Modifier.isAbstract(declaredType.getModifiers())) {
            if (allowSyntheticBase) {
                return declaredType != Object.class ? declaredType : null;
            }
            return isVanillaDataComponentSuperclass(declaredType) ? declaredType : null;
        }
        if (!allowSyntheticBase) {
            Class<?> candidate = findNearestVanillaDataComponentSuper(valCls);
            if (candidate != null && !Modifier.isAbstract(candidate.getModifiers())
                    && declaredType.isAssignableFrom(candidate)) {
                return candidate;
            }
            return null;
        }
        for (Class<?> c = valCls.getSuperclass(); c != null && c != Object.class
                && declaredType.isAssignableFrom(c); c = c.getSuperclass()) {
            if (!Modifier.isAbstract(c.getModifiers())) {
                return c;
            }
        }
        return null;
    }

    static String readKlassInternalName(long ik) {
        if (ik == 0L || offKlassName < 0L
                || !StandardNativeShield.isMemoryAccessible(ik + offKlassName, 8L, false)) {
            return null;
        }
        long nameSym = UNSAFE.getLong(ik + offKlassName) & ~1L;
        return readSymbolUtf8(nameSym);
    }

    private static boolean isValidJavaInternalName(String name) {
        if (name == null || name.isEmpty() || name.length() > 512) {
            return false;
        }
        char first = name.charAt(0);
        if (first == '[' || name.indexOf('+') >= 0) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '/' || c == '$' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static Class<?> resolveValidatedInstanceKlass(long k, ClassLoader preferredLoader) {
        if (Long.compareUnsigned(k, 0x10000L) < 0 || k >= 0x00007FFFFFFFFFFFL || (k & 7L) != 0L
                || sizeofInstanceKlass <= 0L || offKlassLayoutHelper < 0L
                || offKlassCld < 0L || offCldKlasses < 0L || offKlassName < 0L) {
            return null;
        }
        if (!StandardNativeShield.isMemoryAccessible(k, sizeofInstanceKlass, false)) {
            return null;
        }
        int lh = UNSAFE.getInt(k + offKlassLayoutHelper);
        if (lh < 16 || lh > 65536 || (lh & 1) != 0) {
            return null;
        }
        long cld = UNSAFE.getLong(k + offKlassCld);
        if (Long.compareUnsigned(cld, 0x10000L) < 0 || (cld & 7L) != 0L
                || !StandardNativeShield.isMemoryAccessible(cld + offCldKlasses, 8L, false)) {
            return null;
        }
        String internal = readKlassInternalName(k);
        if (!isValidJavaInternalName(internal)) {
            return null;
        }
        String dotName = internal.replace('/', '.');
        try {
            ClassLoader primary = preferredLoader != null ? preferredLoader : MetaspaceSurgery.class.getClassLoader();
            Class<?> c = Class.forName(dotName, false, primary);
            if (klassOf(c) == k) {
                return c;
            }
        } catch (Throwable ignored) {
        }
        if (preferredLoader != null) {
            try {
                Class<?> c = Class.forName(dotName, false, MetaspaceSurgery.class.getClassLoader());
                if (klassOf(c) == k) {
                    return c;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    static Set<Class<?>> collectClassesSharingModViaCld(Class<?> anchorCls, int maxClasses) {
        Set<Class<?>> out = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        if (!ensureInitialized() || anchorCls == null || maxClasses <= 0
                || offKlassCld < 0L || offCldKlasses < 0L || offKlassNextLink < 0L || offKlassName < 0L
                || StealthReflection.isSystemOrEngineClass(anchorCls)) {
            return out;
        }
        long anchorIk = klassOf(anchorCls);
        if (anchorIk == 0L || !StandardNativeShield.isMemoryAccessible(anchorIk + offKlassCld, 8L, false)) {
            return out;
        }
        long cld = UNSAFE.getLong(anchorIk + offKlassCld);
        if (Long.compareUnsigned(cld, 0x10000L) < 0
                || !StandardNativeShield.isMemoryAccessible(cld + offCldKlasses, 8L, false)) {
            return out;
        }
        long cur = UNSAFE.getLong(cld + offCldKlasses);
        String modPkg = StealthReflection.modPackagePrefix(anchorCls);
        ClassLoader loader = anchorCls.getClassLoader();
        if (loader == null) {
            loader = MetaspaceSurgery.class.getClassLoader();
        }
        Set<Long> visited = new HashSet<>();
        int steps = 0;
        while (cur != 0L && steps++ < 16384 && out.size() < maxClasses) {
            if ((cur & 7L) != 0L || Long.compareUnsigned(cur, 0x10000L) < 0
                    || !visited.add(Long.valueOf(cur))
                    || !StandardNativeShield.isMemoryAccessible(cur + offKlassNextLink, 8L, false)) {
                break;
            }
            long next = UNSAFE.getLong(cur + offKlassNextLink);
            if (offKlassLayoutHelper < 0L || StandardNativeShield.isMemoryAccessible(cur + offKlassLayoutHelper, 4L, false)) {
                int lh = offKlassLayoutHelper >= 0L ? UNSAFE.getInt(cur + offKlassLayoutHelper) : 16;
                if (lh >= 16 && (lh & 1) == 0) {
                    String internal = readKlassInternalName(cur);
                    if (isValidJavaInternalName(internal)
                            && !internal.startsWith("java/")
                            && !internal.startsWith("jdk/")
                            && !internal.startsWith("sun/")
                            && !internal.startsWith("scorn/noc/")) {
                        String dotName = internal.replace('/', '.');
                        try {
                            Class<?> resolved = Class.forName(dotName, false, loader);
                            if (StealthReflection.belongsToSameMod(resolved, anchorCls, modPkg)) {
                                out.add(resolved);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
            cur = next;
        }
        if (!out.isEmpty()) {
            CombatHooks.mark("standard.cld_graph_enumerated");
        }
        return out;
    }

    static Set<Class<?>> scanMethodDataForeignReceivers(
            Class<?> hostCls, String methodName, String desc, int maxResults) {
        Set<Class<?>> out = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        if (!ensureInitialized() || hostCls == null || methodName == null || desc == null || maxResults <= 0
                || offMethodMethodData < 0L || offMdoDataSize < 0L || offMdoData < 0L
                || offKlassName < 0L || offKlassLayoutHelper < 0L) {
            return out;
        }
        long methodPtr = findMethodPtr(hostCls, methodName, desc);
        if (methodPtr == 0L) {
            return out;
        }
        Set<Long> seenKlasses = new HashSet<>();
        scanMethodPtrMdoReceivers(methodPtr, hostCls.getClassLoader(), maxResults, seenKlasses, out);
        if (!out.isEmpty()) {
            CombatHooks.mark("standard.mdo_radar_hit");
        }
        return out;
    }

    static Set<Class<?>> scanClassMethodDataForeignReceivers(Class<?> hostCls, int maxResults) {
        Set<Class<?>> out = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        if (!ensureInitialized() || hostCls == null || maxResults <= 0
                || offMethodMethodData < 0L || offMdoDataSize < 0L || offMdoData < 0L
                || offKlassName < 0L || offKlassLayoutHelper < 0L || offInstanceKlassMethods < 0L) {
            return out;
        }
        long ik = resolveInstanceKlass(hostCls);
        if (ik == 0L) {
            return out;
        }
        long methodsArray = UNSAFE.getLong(ik + offInstanceKlassMethods);
        if (methodsArray == 0L || !StandardNativeShield.isMemoryAccessible(methodsArray, 16L, false)) {
            return out;
        }
        int count = Math.min(UNSAFE.getInt(methodsArray), 512);
        if (count <= 0) {
            return out;
        }
        long dataBase = methodsArray + arrayMethodDataOffset;
        if (!StandardNativeShield.isMemoryAccessible(dataBase, (long) count * 8L, false)) {
            return out;
        }
        Set<Long> seenKlasses = new HashSet<>();
        ClassLoader loader = hostCls.getClassLoader();
        for (int i = 0; i < count && out.size() < maxResults; i++) {
            long mp = UNSAFE.getLong(dataBase + (long) i * 8L);
            if (mp != 0L) {
                scanMethodPtrMdoReceivers(mp, loader, maxResults, seenKlasses, out);
            }
        }
        if (!out.isEmpty()) {
            CombatHooks.mark("standard.mdo_radar_hit");
        }
        return out;
    }

    private static void scanMethodPtrMdoReceivers(
            long methodPtr, ClassLoader preferredLoader, int maxResults,
            Set<Long> seenKlasses, Set<Class<?>> out) {
        if (methodPtr == 0L || out.size() >= maxResults
                || !StandardNativeShield.isMemoryAccessible(methodPtr + offMethodMethodData, 8L, false)) {
            return;
        }
        long mdo = UNSAFE.getLong(methodPtr + offMethodMethodData);
        if (mdo == 0L || !StandardNativeShield.isMemoryAccessible(mdo + offMdoDataSize, 4L, false)) {
            return;
        }
        int dataSize = UNSAFE.getInt(mdo + offMdoDataSize);
        if (dataSize < 8 || dataSize > 262144) {
            return;
        }
        long dataStart = mdo + offMdoData;
        if (!StandardNativeShield.isMemoryAccessible(dataStart, dataSize, false)) {
            return;
        }
        for (int off = 0; off + 8 <= dataSize && out.size() < maxResults; off += 8) {
            long raw = UNSAFE.getLong(dataStart + off);
            long cand = raw & ~3L;
            if (Long.compareUnsigned(cand, 0x10000L) < 0 || cand >= 0x00007FFFFFFFFFFFL || (cand & 7L) != 0L) {
                continue;
            }
            if (!seenKlasses.add(Long.valueOf(cand))) {
                continue;
            }
            Class<?> resolved = resolveValidatedInstanceKlass(cand, preferredLoader);
            if (resolved != null
                    && !StealthReflection.isSystemOrEngineClass(resolved)
                    && !StealthReflection.isGenuineNocturneClass(resolved)) {
                out.add(resolved);
            }
        }
    }

    private static int nextTypeEnd(String desc, int start, int limit) {
        int i = start;
        while (i < limit && desc.charAt(i) == '[') {
            i++;
        }
        if (i >= limit) {
            return -1;
        }
        char c = desc.charAt(i);
        if (c == 'L') {
            int semi = desc.indexOf(';', i + 1);
            return (semi < 0 || semi >= limit) ? -1 : semi + 1;
        }
        return i + 1;
    }

    private static Class<?> resolveTypeDescriptor(String typeDesc, ClassLoader loader) {
        if (typeDesc == null || typeDesc.isEmpty()) {
            return null;
        }
        return switch (typeDesc) {
            case "V" -> void.class;
            case "Z" -> boolean.class;
            case "B" -> byte.class;
            case "C" -> char.class;
            case "S" -> short.class;
            case "I" -> int.class;
            case "J" -> long.class;
            case "F" -> float.class;
            case "D" -> double.class;
            default -> {
                String clsName = typeDesc.charAt(0) == '['
                        ? typeDesc.replace('/', '.')
                        : typeDesc.substring(1, typeDesc.length() - 1).replace('/', '.');
                try {
                    ClassLoader cl = loader != null ? loader : MetaspaceSurgery.class.getClassLoader();
                    yield Class.forName(clsName, false, cl);
                } catch (Throwable ignored) {
                    yield null;
                }
            }
        };
    }
}
