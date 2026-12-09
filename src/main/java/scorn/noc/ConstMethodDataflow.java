package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import net.minecraft.world.entity.Entity;

/**
 * Technique 3: Metaspace {@code ConstMethod} live bytecode dataflow tracer.
 *
 * <p>Reads live JVM-rewritten bytecode directly from HotSpot {@code ConstMethod}, resolves
 * quickened {@code ConstantPoolCacheEntry::_indices} back to original {@code ConstantPool}
 * member refs via {@code ConstantPool.getMemberRefInfoAt}, peels wrapper/array reads, infers
 * boolean polarity from branch/return shapes, and zeroes discovered state without any
 * {@code .class} file I/O or English field-name matching.
 */
final class ConstMethodDataflow {
    private static final int MAX_TARGETS_PER_CLASS = 233;
    private static final int MAX_CALL_DEPTH = 7;
    private static final int MAX_CONTROLLER_METHODS = 91;
    private static final int MAX_SEMANTIC_METHODS_PER_CLASS = 514;
    private static final Set<Class<?>> SEMANTIC_SCANNED_CLASSES =
            Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));

    enum MethodRole {
        HEALTH_GETTER,
        ALIVE_PREDICATE,
        DEAD_PREDICATE,
        DAMAGE_GUARD
    }

    enum TargetKind {
        FLOAT_ZERO,
        DOUBLE_ZERO,
        INT_ZERO,
        LONG_ZERO,
        BOOL_SET,
        ATOMIC_INT_ZERO,
        ATOMIC_LONG_ZERO,
        ATOMIC_BOOL_SET,
        ATOMIC_REF_SCRUB,
        FLOAT_ARR_ZERO,
        DOUBLE_ARR_ZERO,
        INT_ARR_ZERO,
        LONG_ARR_ZERO,
        BOOL_ARR_SET,
        BIG_DECIMAL_ZERO,
        BIG_INTEGER_ZERO
    }

    private enum BranchReturnShape {
        RET_TRUE,
        RET_FALSE,
        RET_ABORT,
        RET_OTHER
    }

    record DataflowFieldTarget(
            Class<?> ownerClass,
            Field field,
            boolean isStatic,
            Object staticBase,
            long offset,
            TargetKind kind,
            boolean boolValue,
            int priority) {

        boolean isBooleanKind() {
            return kind == TargetKind.BOOL_SET
                    || kind == TargetKind.ATOMIC_BOOL_SET
                    || kind == TargetKind.BOOL_ARR_SET;
        }

        boolean isNumericKind() {
            return !isBooleanKind();
        }
    }

    private record Insn(int pc, int op, int len, int cpCacheOrCpIdx, int branchTargetPc) {}

    private record TargetKey(Class<?> ownerClass, long offset, Field field, boolean isStatic, TargetKind kind) {
        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof TargetKey other)) return false;
            if (ownerClass != other.ownerClass || isStatic != other.isStatic || kind != other.kind) {
                return false;
            }
            if (offset > 0L && other.offset > 0L) {
                return offset == other.offset;
            }
            return Objects.equals(field, other.field);
        }

        @Override
        public int hashCode() {
            int h = System.identityHashCode(ownerClass);
            h = 31 * h + Boolean.hashCode(isStatic);
            h = 31 * h + kind.hashCode();
            h = 31 * h + (offset > 0L ? Long.hashCode(offset) : Objects.hashCode(field));
            return h;
        }
    }

    private static final ClassValue<List<DataflowFieldTarget>> DATAFLOW_CACHE = new ClassValue<>() {
        @Override
        protected List<DataflowFieldTarget> computeValue(Class<?> cls) {
            return discoverForClass(cls);
        }
    };

    private ConstMethodDataflow() {}

    static List<DataflowFieldTarget> inspectTargetsForTest(Class<?> cls) {
        return cls == null ? List.of() : DATAFLOW_CACHE.get(cls);
    }

    static int scrubObject(Object target) {
        if (target == null || !StealthReflection.ensureUnsafe() || !StealthReflection.ensureConstantPoolAccess()) {
            return 0;
        }
        Class<?> cls = target.getClass();
        if (StealthReflection.isSystemOrEngineClass(cls)) {
            return 0;
        }
        List<DataflowFieldTarget> targets = DATAFLOW_CACHE.get(cls);
        if (targets.isEmpty()) {
            return 0;
        }
        int scrubbed = applyTargets(target, targets, false);
        if (scrubbed > 0) {
            CombatHooks.mark("standard.constmethod_dataflow_scrubbed");
            for (DataflowFieldTarget t : targets) {
                if (t.field() != null && (t.kind() == TargetKind.FLOAT_ZERO
                        || t.kind() == TargetKind.DOUBLE_ZERO
                        || t.kind() == TargetKind.INT_ZERO
                        || t.kind() == TargetKind.LONG_ZERO
                        || t.kind() == TargetKind.BOOL_SET)) {
                    WriteSiteVaporizer.vaporizeWritesToField(t.field(), null);
                }
            }
        }
        return scrubbed;
    }

    static int scrubNumericOnly(Object target) {
        if (target == null || !StealthReflection.ensureUnsafe() || !StealthReflection.ensureConstantPoolAccess()) {
            return 0;
        }
        Class<?> cls = target.getClass();
        if (StealthReflection.isSystemOrEngineClass(cls)) {
            return 0;
        }
        List<DataflowFieldTarget> targets = DATAFLOW_CACHE.get(cls);
        if (targets.isEmpty()) {
            return 0;
        }
        int scrubbed = applyTargets(target, targets, true);
        if (scrubbed > 0) {
            CombatHooks.mark("standard.constmethod_dataflow_scrubbed");
        }
        return scrubbed;
    }

    static int neutralizeSemanticDefenseMethods(Class<?> cls) {
        if (cls == null || cls.isInterface() || cls.isArray() || cls.isPrimitive()
                || StealthReflection.isTrustedVanillaClass(cls)
                || StealthReflection.isSystemOrEngineClass(cls)
                || !MetaspaceSurgery.ensureInitialized()
                || !StealthReflection.ensureConstantPoolAccess()) {
            return 0;
        }
        if (SEMANTIC_SCANNED_CLASSES.size() >= 1919 || !SEMANTIC_SCANNED_CLASSES.add(cls)) {
            return 0;
        }
        Object javaCp;
        int cpSize;
        try {
            javaCp = StealthReflection.mhGetConstantPool.invoke(StealthReflection.javaLangAccess, cls);
            if (javaCp == null) {
                return 0;
            }
            cpSize = (int) StealthReflection.mhCpGetSize.invoke(javaCp);
        } catch (Throwable ignored) {
            return 0;
        }
        boolean usesCpCache = ConstantPoolCacheSurgery.hasCpCache(cls);
        int neutralized = 0;
        int inspected = 0;
        for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
            if (inspected >= MAX_SEMANTIC_METHODS_PER_CLASS) {
                break;
            }
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) {
                continue;
            }
            String mName = m.getName();
            if (MetaspaceSurgery.isSafeSkipMethodName(mName)) {
                continue;
            }
            Class<?> ret = m.getReturnType();
            if (ret != void.class && ret != boolean.class
                    && ret != float.class && ret != double.class
                    && ret != int.class && ret != long.class) {
                continue;
            }
            inspected++;
            String mDesc = StealthReflection.jvmMethodDescriptor(m);
            byte[] code = MetaspaceSurgery.readMethodLiveBytecode(cls, mName, mDesc);
            if (code == null || code.length == 0) {
                continue;
            }
            List<Insn> insns = decodeInstructions(code, usesCpCache);
            boolean matched = false;
            for (Insn insn : insns) {
                int op = insn.op();
                boolean isInvoke = isInvokeMemberOpcode(op);
                boolean isWrite = isFieldWriteOpcode(op);
                if (!isInvoke && !isWrite) {
                    continue;
                }
                int cpIdx = usesCpCache
                        ? ConstantPoolCacheSurgery.resolveCpIndexFromCacheIndex(cls, insn.cpCacheOrCpIdx())
                        : insn.cpCacheOrCpIdx();
                if (cpIdx <= 0 || cpIdx >= cpSize) {
                    continue;
                }
                String[] ref = readMemberRef(javaCp, cpIdx);
                if (ref == null || ref.length < 3) {
                    continue;
                }
                if (isInvoke && isHostileSemanticInvoke(ref[0], ref[1], ref[2])) {
                    matched = true;
                    break;
                }
                if (isWrite && isHostileSemanticFieldWrite(ref[0], ref[1])) {
                    matched = true;
                    break;
                }
            }
            if (matched) {
                boolean retTrue = ret == boolean.class && DeathExecutionEngine.deathBooleanStubValue(mName);
                if (MetaspaceSurgery.stubMethod(cls, mName, mDesc, retTrue)) {
                    ConstantPoolCacheSurgery.banishMethodFromJit(cls, mName, mDesc);
                    neutralized++;
                }
            }
        }
        if (neutralized > 0) {
            CombatHooks.mark("standard.semantic_radar_neutralized");
        }
        return neutralized;
    }

    private static boolean isHostileSemanticInvoke(String ownerInternal, String name, String desc) {
        if (name == null || desc == null) {
            return false;
        }
        if (("setHealth".equals(name) || "m_21153_".equals(name)) && "(F)V".equals(desc)) {
            return true;
        }
        if (("heal".equals(name) || "m_5634_".equals(name)) && "(F)V".equals(desc)) {
            return true;
        }
        if (("setAbsorptionAmount".equals(name) || "m_7911_".equals(name)) && "(F)V".equals(desc)) {
            return true;
        }
        if (("unsetRemoved".equals(name) || "m_146912_".equals(name)) && "()V".equals(desc)) {
            return true;
        }
        if (("setScreen".equals(name) || "m_91152_".equals(name))
                && (desc.contains("Screen;") || (ownerInternal != null && ownerInternal.endsWith("Minecraft")))) {
            return true;
        }
        if (("set".equals(name) || "m_135381_".equals(name))
                && ownerInternal != null && ownerInternal.contains("SynchedEntityData")) {
            return true;
        }
        if ("cancel".equals(name) && "()V".equals(desc)
                && ownerInternal != null && ownerInternal.contains("CallbackInfo")) {
            return true;
        }
        if ("setReturnValue".equals(name)
                && ownerInternal != null && ownerInternal.contains("CallbackInfoReturnable")) {
            return true;
        }
        return "setCanceled".equals(name) && "(Z)V".equals(desc)
                && ownerInternal != null && ownerInternal.contains("eventbus");
    }

    private static boolean isHostileSemanticFieldWrite(String ownerInternal, String name) {
        if (ownerInternal == null || name == null) {
            return false;
        }
        if (ownerInternal.startsWith("net/minecraft/")) {
            return "dead".equals(name) || "f_20890_".equals(name)
                    || "deathTime".equals(name) || "f_20919_".equals(name)
                    || "removalReason".equals(name) || "f_146795_".equals(name)
                    || "screen".equals(name) || "f_91080_".equals(name);
        }
        return false;
    }

    private static int applyTargets(Object target, List<DataflowFieldTarget> targets, boolean numericOnly) {
        int count = 0;
        for (DataflowFieldTarget t : targets) {
            if (numericOnly && !t.isNumericKind()) {
                continue;
            }
            if (!t.isStatic() && t.ownerClass() != null && !t.ownerClass().isInstance(target)) {
                continue;
            }
            if (applySingleTarget(target, t, numericOnly)) {
                count++;
            }
        }
        return count;
    }

    private static boolean applySingleTarget(Object target, DataflowFieldTarget t, boolean numericOnly) {
        Object base = t.isStatic() ? t.staticBase() : target;
        long off = t.offset();
        try {
            switch (t.kind()) {
                case FLOAT_ZERO -> {
                    if (base != null && off > 0L && StealthReflection.mhPutFloat != null) {
                        StealthReflection.mhPutFloat.invoke(StealthReflection.unsafeInstance, base, off, 0.0F);
                        return true;
                    }
                    return writeViaReflectFallback(t.isStatic() ? null : target, t.field(), 0.0F);
                }
                case DOUBLE_ZERO -> {
                    if (base != null && off > 0L && StealthReflection.mhPutDouble != null) {
                        StealthReflection.mhPutDouble.invoke(StealthReflection.unsafeInstance, base, off, 0.0D);
                        return true;
                    }
                    return writeViaReflectFallback(t.isStatic() ? null : target, t.field(), 0.0D);
                }
                case INT_ZERO -> {
                    if (base != null && off > 0L && StealthReflection.mhPutInt != null) {
                        StealthReflection.mhPutInt.invoke(StealthReflection.unsafeInstance, base, off, 0);
                        return true;
                    }
                    return writeViaReflectFallback(t.isStatic() ? null : target, t.field(), 0);
                }
                case LONG_ZERO -> {
                    if (base != null && off > 0L && StealthReflection.mhPutLong != null) {
                        StealthReflection.mhPutLong.invoke(StealthReflection.unsafeInstance, base, off, 0L);
                        return true;
                    }
                    return writeViaReflectFallback(t.isStatic() ? null : target, t.field(), 0L);
                }
                case BOOL_SET -> {
                    if (base != null && off > 0L && StealthReflection.mhPutBoolean != null) {
                        StealthReflection.mhPutBoolean.invoke(StealthReflection.unsafeInstance, base, off, t.boolValue());
                        return true;
                    }
                    return writeViaReflectFallback(t.isStatic() ? null : target, t.field(), t.boolValue());
                }
                case BIG_DECIMAL_ZERO -> {
                    if (base != null && off > 0L && StealthReflection.mhPutObject != null) {
                        StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, base, off, BigDecimal.ZERO);
                        return true;
                    }
                    return writeViaReflectFallback(t.isStatic() ? null : target, t.field(), BigDecimal.ZERO);
                }
                case BIG_INTEGER_ZERO -> {
                    if (base != null && off > 0L && StealthReflection.mhPutObject != null) {
                        StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, base, off, BigInteger.ZERO);
                        return true;
                    }
                    return writeViaReflectFallback(t.isStatic() ? null : target, t.field(), BigInteger.ZERO);
                }
                case ATOMIC_INT_ZERO -> {
                    Object val = readFieldObject(t.isStatic() ? null : target, t.field(), base, off);
                    if (val instanceof AtomicInteger ai) {
                        ai.set(0);
                        return true;
                    }
                }
                case ATOMIC_LONG_ZERO -> {
                    Object val = readFieldObject(t.isStatic() ? null : target, t.field(), base, off);
                    if (val instanceof AtomicLong al) {
                        al.set(0L);
                        return true;
                    }
                }
                case ATOMIC_BOOL_SET -> {
                    Object val = readFieldObject(t.isStatic() ? null : target, t.field(), base, off);
                    if (val instanceof AtomicBoolean ab) {
                        ab.set(t.boolValue());
                        return true;
                    }
                }
                case ATOMIC_REF_SCRUB -> {
                    Object val = readFieldObject(t.isStatic() ? null : target, t.field(), base, off);
                    if (val instanceof AtomicReference<?> ar) {
                        Object cur = ar.get();
                        if (numericOnly && !(cur instanceof Number)) {
                            return false;
                        }
                        if (cur instanceof Float) {
                            @SuppressWarnings("unchecked")
                            AtomicReference<Object> raw = (AtomicReference<Object>) ar;
                            raw.set(0.0F);
                            return true;
                        }
                        if (cur instanceof Double) {
                            @SuppressWarnings("unchecked")
                            AtomicReference<Object> raw = (AtomicReference<Object>) ar;
                            raw.set(0.0D);
                            return true;
                        }
                        if (cur instanceof Integer) {
                            @SuppressWarnings("unchecked")
                            AtomicReference<Object> raw = (AtomicReference<Object>) ar;
                            raw.set(0);
                            return true;
                        }
                        if (cur instanceof Long) {
                            @SuppressWarnings("unchecked")
                            AtomicReference<Object> raw = (AtomicReference<Object>) ar;
                            raw.set(0L);
                            return true;
                        }
                        if (cur instanceof BigDecimal) {
                            @SuppressWarnings("unchecked")
                            AtomicReference<Object> raw = (AtomicReference<Object>) ar;
                            raw.set(BigDecimal.ZERO);
                            return true;
                        }
                        if (cur instanceof BigInteger) {
                            @SuppressWarnings("unchecked")
                            AtomicReference<Object> raw = (AtomicReference<Object>) ar;
                            raw.set(BigInteger.ZERO);
                            return true;
                        }
                        if (cur instanceof Boolean) {
                            @SuppressWarnings("unchecked")
                            AtomicReference<Object> raw = (AtomicReference<Object>) ar;
                            raw.set(t.boolValue());
                            return true;
                        }
                        return false;
                    }
                }
                case FLOAT_ARR_ZERO -> {
                    Object val = readFieldObject(t.isStatic() ? null : target, t.field(), base, off);
                    if (val instanceof float[] arr && arr.length > 0 && arr.length <= 1919) {
                        java.util.Arrays.fill(arr, 0.0F);
                        return true;
                    }
                }
                case DOUBLE_ARR_ZERO -> {
                    Object val = readFieldObject(t.isStatic() ? null : target, t.field(), base, off);
                    if (val instanceof double[] arr && arr.length > 0 && arr.length <= 1919) {
                        java.util.Arrays.fill(arr, 0.0D);
                        return true;
                    }
                }
                case INT_ARR_ZERO -> {
                    Object val = readFieldObject(t.isStatic() ? null : target, t.field(), base, off);
                    if (val instanceof int[] arr && arr.length > 0 && arr.length <= 1919) {
                        java.util.Arrays.fill(arr, 0);
                        return true;
                    }
                }
                case LONG_ARR_ZERO -> {
                    Object val = readFieldObject(t.isStatic() ? null : target, t.field(), base, off);
                    if (val instanceof long[] arr && arr.length > 0 && arr.length <= 1919) {
                        java.util.Arrays.fill(arr, 0L);
                        return true;
                    }
                }
                case BOOL_ARR_SET -> {
                    Object val = readFieldObject(t.isStatic() ? null : target, t.field(), base, off);
                    if (val instanceof boolean[] arr && arr.length > 0 && arr.length <= 1919) {
                        java.util.Arrays.fill(arr, t.boolValue());
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static Object readFieldObject(Object instance, Field f, Object staticOrObjBase, long off) {
        if (staticOrObjBase != null && off > 0L && StealthReflection.mhGetObject != null) {
            try {
                return StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, staticOrObjBase, off);
            } catch (Throwable ignored) {
            }
        }
        if (f == null) {
            return null;
        }
        if (Modifier.isStatic(f.getModifiers())) {
            return StealthReflection.readStaticFieldAny(f);
        }
        return StealthReflection.readObjectFieldAny(instance, f, off);
    }

    private static boolean writeViaReflectFallback(Object instance, Field f, Object value) {
        if (f == null) {
            return false;
        }
        try {
            if (StealthReflection.cachedImplLookup != null) {
                if (Modifier.isStatic(f.getModifiers())) {
                    StealthReflection.cachedImplLookup.unreflectSetter(f).invoke(value);
                } else {
                    StealthReflection.cachedImplLookup.unreflectSetter(f).invoke(instance, value);
                }
                return true;
            }
        } catch (Throwable ignored) {
        }
        if (Modifier.isFinal(f.getModifiers())) {
            return false;
        }
        try {
            f.setAccessible(true);
            f.set(instance, value);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static List<DataflowFieldTarget> discoverForClass(Class<?> cls) {
        if (cls == null || cls.isPrimitive() || cls.isArray() || cls.isInterface()
                || StealthReflection.isSystemOrEngineClass(cls)
                || StealthReflection.isTrustedVanillaClass(cls)
                || !MetaspaceSurgery.ensureInitialized()
                || !StealthReflection.ensureUnsafe()
                || !StealthReflection.ensureConstantPoolAccess()) {
            return List.of();
        }
        Map<TargetKey, DataflowFieldTarget> found = new LinkedHashMap<>();
        Set<String> visitedMethods = new HashSet<>();
        boolean isEntityHierarchy = Entity.class.isAssignableFrom(cls);

        for (Class<?> cur = cls; cur != null && cur != Object.class
                && !StealthReflection.isTrustedVanillaClass(cur)
                && !StealthReflection.isSystemOrEngineClass(cur); cur = cur.getSuperclass()) {
            int nonSeedBudget = MAX_CONTROLLER_METHODS;
            for (Method m : StealthReflection.declaredMethodsRaw(cur)) {
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) {
                    continue;
                }
                String name = m.getName();
                String desc = StealthReflection.jvmMethodDescriptor(m);
                MethodRole role = classifySeedMethodRole(name, desc, isEntityHierarchy);
                if (role == null) {
                    if (isEntityHierarchy || nonSeedBudget <= 0 || !isInspectableReturnDesc(desc)) {
                        continue;
                    }
                    role = inferHeuristicRole(name, desc);
                    if (role == null) {
                        continue;
                    }
                    nonSeedBudget--;
                }
                traceMethod(cur, name, desc, role, 0, visitedMethods, found);
                if (found.size() >= MAX_TARGETS_PER_CLASS) {
                    return List.copyOf(found.values());
                }
            }
        }
        return found.isEmpty() ? List.of() : List.copyOf(found.values());
    }

    private static MethodRole classifySeedMethodRole(String name, String desc, boolean isEntityHierarchy) {
        if (name == null || desc == null) {
            return null;
        }
        if ("getHealth".equals(name) || "m_21223_".equals(name)) {
            if ("()F".equals(desc) || "()D".equals(desc) || "()I".equals(desc) || "()J".equals(desc)) {
                return MethodRole.HEALTH_GETTER;
            }
        }
        if ("isAlive".equals(name) || "m_6084_".equals(name)) {
            if ("()Z".equals(desc)) {
                return MethodRole.ALIVE_PREDICATE;
            }
        }
        if ("isDeadOrDying".equals(name) || "m_21224_".equals(name)) {
            if ("()Z".equals(desc)) {
                return MethodRole.DEAD_PREDICATE;
            }
        }
        if ("hurt".equals(name) || "m_6469_".equals(name)
                || "actuallyHurt".equals(name) || "m_6475_".equals(name)
                || "die".equals(name) || "m_6667_".equals(name)
                || "setHealth".equals(name) || "m_21153_".equals(name)
                || "remove".equals(name) || "m_142687_".equals(name)
                || "kill".equals(name) || "m_6074_".equals(name)) {
            return MethodRole.DAMAGE_GUARD;
        }
        return null;
    }

    private static boolean isInspectableReturnDesc(String desc) {
        return desc != null && (desc.endsWith(")Z") || desc.endsWith(")F") || desc.endsWith(")D")
                || desc.endsWith(")I") || desc.endsWith(")J") || desc.endsWith(")V"));
    }

    private static MethodRole inferHeuristicRole(String name, String desc) {
        if ("<init>".equals(name) || "<clinit>".equals(name)) {
            return null;
        }
        String low = name.toLowerCase(Locale.ROOT);
        if (desc.equals("()F") || desc.equals("()D") || desc.equals("()I") || desc.equals("()J")) {
            return MethodRole.HEALTH_GETTER;
        }
        if (desc.equals("()Z")) {
            if (low.contains("dead") || low.contains("dying")) {
                return MethodRole.DEAD_PREDICATE;
            }
            if (low.contains("alive")) {
                return MethodRole.ALIVE_PREDICATE;
            }
            return MethodRole.DAMAGE_GUARD;
        }
        return MethodRole.DAMAGE_GUARD;
    }

    private static void traceMethod(
            Class<?> ownerCls,
            String methodName,
            String desc,
            MethodRole role,
            int depth,
            Set<String> visitedMethods,
            Map<TargetKey, DataflowFieldTarget> outTargets) {
        if (ownerCls == null || depth > MAX_CALL_DEPTH || outTargets.size() >= MAX_TARGETS_PER_CLASS
                || StealthReflection.isSystemOrEngineClass(ownerCls)
                || StealthReflection.isTrustedVanillaClass(ownerCls)) {
            return;
        }
        String visitKey = ownerCls.getName() + "#" + methodName + desc + "|" + role.name();
        if (!visitedMethods.add(visitKey)) {
            return;
        }
        byte[] code = MetaspaceSurgery.readMethodLiveBytecode(ownerCls, methodName, desc);
        if (code == null || code.length == 0) {
            return;
        }
        Object javaCp;
        int cpSize;
        try {
            javaCp = StealthReflection.mhGetConstantPool.invoke(StealthReflection.javaLangAccess, ownerCls);
            if (javaCp == null) {
                return;
            }
            cpSize = (int) StealthReflection.mhCpGetSize.invoke(javaCp);
        } catch (Throwable ignored) {
            return;
        }
        boolean usesCpCache = ConstantPoolCacheSurgery.hasCpCache(ownerCls);
        List<Insn> insns = decodeInstructions(code, usesCpCache);
        if (insns.isEmpty()) {
            return;
        }
        Map<Integer, Integer> pcToIndex = new HashMap<>(insns.size() * 2);
        for (int i = 0; i < insns.size(); i++) {
            pcToIndex.put(insns.get(i).pc(), i);
        }

        for (int idx = 0; idx < insns.size(); idx++) {
            if (outTargets.size() >= MAX_TARGETS_PER_CLASS) {
                return;
            }
            Insn insn = insns.get(idx);
            int op = insn.op();
            if (isFieldReadOpcode(op)) {
                int cpIdx = usesCpCache
                        ? ConstantPoolCacheSurgery.resolveCpIndexFromCacheIndex(ownerCls, insn.cpCacheOrCpIdx())
                        : insn.cpCacheOrCpIdx();
                if (cpIdx <= 0 || cpIdx >= cpSize) {
                    continue;
                }
                String[] ref = readMemberRef(javaCp, cpIdx);
                if (ref == null || ref.length < 3) {
                    continue;
                }
                Class<?> refOwner = resolveMemberOwnerClass(ownerCls, ref[0]);
                if (refOwner == null || StealthReflection.isSystemOrEngineClass(refOwner)
                        || StealthReflection.isTrustedVanillaClass(refOwner)) {
                    continue;
                }
                Field fld = findExactDeclaredField(refOwner, ref[1]);
                if (fld == null) {
                    continue;
                }
                Class<?> actualOwner = fld.getDeclaringClass();
                if (StealthReflection.isSystemOrEngineClass(actualOwner)
                        || StealthReflection.isTrustedVanillaClass(actualOwner)) {
                    continue;
                }
                TargetKind kind = classifyFieldTargetKind(fld.getType());
                if (kind == null) {
                    continue;
                }
                boolean isStatic = Modifier.isStatic(fld.getModifiers());
                boolean boolVal = false;
                if (isBooleanTargetKind(kind)) {
                    int postIdx = advancePastWrapperOrArrayRead(
                            insns, idx, kind, ownerCls, javaCp, cpSize, usesCpCache);
                    boolVal = inferBooleanPolarity(insns, pcToIndex, postIdx, role);
                }
                Object staticBase = null;
                long offset = -1L;
                if (isStatic) {
                    try {
                        if (StealthReflection.mhStaticFieldBase != null && StealthReflection.mhStaticFieldOffset != null) {
                            staticBase = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, fld);
                            offset = (long) StealthReflection.mhStaticFieldOffset.invoke(StealthReflection.unsafeInstance, fld);
                        }
                    } catch (Throwable ignored) {
                        staticBase = null;
                        offset = -1L;
                    }
                } else {
                    offset = StealthReflection.objectFieldOffset(fld);
                }
                int priority = rolePriority(role);
                TargetKey key = new TargetKey(actualOwner, offset, fld, isStatic, kind);
                DataflowFieldTarget nextTarget = new DataflowFieldTarget(
                        actualOwner, fld, isStatic, staticBase, offset, kind, boolVal, priority);
                DataflowFieldTarget existing = outTargets.get(key);
                if (existing == null || priority > existing.priority()) {
                    outTargets.put(key, nextTarget);
                }
            } else if (isInvokeMemberOpcode(op) && depth < MAX_CALL_DEPTH) {
                int cpIdx = usesCpCache
                        ? ConstantPoolCacheSurgery.resolveCpIndexFromCacheIndex(ownerCls, insn.cpCacheOrCpIdx())
                        : insn.cpCacheOrCpIdx();
                if (cpIdx <= 0 || cpIdx >= cpSize) {
                    continue;
                }
                String[] ref = readMemberRef(javaCp, cpIdx);
                if (ref == null || ref.length < 3) {
                    continue;
                }
                String mName = ref[1];
                String mDesc = ref[2];
                if ("<init>".equals(mName) || "<clinit>".equals(mName)) {
                    continue;
                }
                Class<?> calleeOwner = resolveMemberOwnerClass(ownerCls, ref[0]);
                if (calleeOwner == null || StealthReflection.isSystemOrEngineClass(calleeOwner)
                        || StealthReflection.isTrustedVanillaClass(calleeOwner)) {
                    continue;
                }
                Class<?> implOwner = findDeclaredMethodOwner(calleeOwner, mName, mDesc);
                if (implOwner == null || StealthReflection.isSystemOrEngineClass(implOwner)
                        || StealthReflection.isTrustedVanillaClass(implOwner)) {
                    continue;
                }
                MethodRole nextRole = propagateRoleThroughCall(insns, pcToIndex, idx, role, mDesc);
                traceMethod(implOwner, mName, mDesc, nextRole, depth + 1, visitedMethods, outTargets);
            }
        }
    }

    private static int rolePriority(MethodRole role) {
        return switch (role) {
            case ALIVE_PREDICATE, DEAD_PREDICATE -> 3;
            case HEALTH_GETTER -> 2;
            case DAMAGE_GUARD -> 1;
        };
    }

    private static MethodRole propagateRoleThroughCall(
            List<Insn> insns, Map<Integer, Integer> pcToIndex, int callIdx, MethodRole callerRole, String calleeDesc) {
        if (calleeDesc == null || !calleeDesc.endsWith(")Z")) {
            return callerRole;
        }
        if (callerRole == MethodRole.ALIVE_PREDICATE || callerRole == MethodRole.DEAD_PREDICATE) {
            boolean inverted = isNegatedAfterValue(insns, pcToIndex, callIdx + 1);
            if (inverted) {
                return callerRole == MethodRole.ALIVE_PREDICATE
                        ? MethodRole.DEAD_PREDICATE
                        : MethodRole.ALIVE_PREDICATE;
            }
        }
        return callerRole;
    }

    private static boolean isNegatedAfterValue(List<Insn> insns, Map<Integer, Integer> pcToIndex, int postIdx) {
        if (postIdx < 0 || postIdx >= insns.size()) {
            return false;
        }
        Insn br = insns.get(postIdx);
        if (br.op() != 0x99 && br.op() != 0x9A) {
            return false;
        }
        BranchReturnShape fallShape = classifyReturnBlock(insns, postIdx + 1);
        Integer targetIdx = pcToIndex.get(br.branchTargetPc());
        BranchReturnShape jumpShape = targetIdx != null ? classifyReturnBlock(insns, targetIdx) : BranchReturnShape.RET_OTHER;
        if (br.op() == 0x99 /* ifeq */) {
            return fallShape == BranchReturnShape.RET_FALSE || jumpShape == BranchReturnShape.RET_TRUE;
        }
        return fallShape == BranchReturnShape.RET_TRUE || jumpShape == BranchReturnShape.RET_FALSE;
    }

    private static int advancePastWrapperOrArrayRead(
            List<Insn> insns,
            int fieldReadIdx,
            TargetKind kind,
            Class<?> ownerCls,
            Object javaCp,
            int cpSize,
            boolean usesCpCache) {
        int post = fieldReadIdx + 1;
        if (kind == TargetKind.BOOL_ARR_SET) {
            for (int look = post; look < Math.min(insns.size(), fieldReadIdx + 4); look++) {
                int op = insns.get(look).op();
                if (op == 0x33 /* baload */) {
                    return look + 1;
                }
            }
            return post;
        }
        if (kind == TargetKind.ATOMIC_BOOL_SET || kind == TargetKind.ATOMIC_REF_SCRUB) {
            for (int look = post; look < Math.min(insns.size(), fieldReadIdx + 4); look++) {
                Insn next = insns.get(look);
                if (isInvokeMemberOpcode(next.op())) {
                    int cpIdx = usesCpCache
                            ? ConstantPoolCacheSurgery.resolveCpIndexFromCacheIndex(ownerCls, next.cpCacheOrCpIdx())
                            : next.cpCacheOrCpIdx();
                    String[] ref = (cpIdx > 0 && cpIdx < cpSize) ? readMemberRef(javaCp, cpIdx) : null;
                    if (ref != null && ref.length >= 2
                            && ("get".equals(ref[1]) || "booleanValue".equals(ref[1]))) {
                        return look + 1;
                    }
                    if ("get".equals(ref != null && ref.length >= 2 ? ref[1] : null)) {
                        return look + 1;
                    }
                }
            }
        }
        return post;
    }

    private static boolean inferBooleanPolarity(
            List<Insn> insns, Map<Integer, Integer> pcToIndex, int postIdx, MethodRole role) {
        if (postIdx < 0 || postIdx >= insns.size()) {
            return role == MethodRole.DEAD_PREDICATE;
        }
        Insn next = insns.get(postIdx);
        int op = next.op();
        if (op == 0xAC /* ireturn */) {
            return role == MethodRole.DEAD_PREDICATE;
        }
        if (op == 0x99 /* ifeq: jump on 0/false, fallthrough on 1/true */
                || op == 0x9A /* ifne: jump on 1/true, fallthrough on 0/false */) {
            BranchReturnShape fallShape = classifyReturnBlock(insns, postIdx + 1);
            Integer targetIdx = pcToIndex.get(next.branchTargetPc());
            BranchReturnShape jumpShape = targetIdx != null
                    ? classifyReturnBlock(insns, targetIdx)
                    : BranchReturnShape.RET_OTHER;
            if (role == MethodRole.ALIVE_PREDICATE) {
                if (op == 0x99) {
                    return fallShape == BranchReturnShape.RET_FALSE || jumpShape == BranchReturnShape.RET_TRUE;
                }
                return fallShape == BranchReturnShape.RET_TRUE || jumpShape == BranchReturnShape.RET_FALSE;
            }
            if (role == MethodRole.DEAD_PREDICATE) {
                boolean invertedAliveFlag;
                if (op == 0x99) {
                    invertedAliveFlag = fallShape == BranchReturnShape.RET_FALSE || jumpShape == BranchReturnShape.RET_TRUE;
                } else {
                    invertedAliveFlag = fallShape == BranchReturnShape.RET_TRUE || jumpShape == BranchReturnShape.RET_FALSE;
                }
                return !invertedAliveFlag;
            }
            // DAMAGE_GUARD: pick boolean value that avoids abort/cancel/return-false
            if (op == 0x99) {
                if (isAbortOrFalse(fallShape)) return false;
                if (isAbortOrFalse(jumpShape)) return true;
                return false;
            } else {
                if (isAbortOrFalse(jumpShape)) return false;
                if (isAbortOrFalse(fallShape)) return true;
                return false;
            }
        }
        return role == MethodRole.DEAD_PREDICATE;
    }

    private static boolean isAbortOrFalse(BranchReturnShape shape) {
        return shape == BranchReturnShape.RET_ABORT || shape == BranchReturnShape.RET_FALSE;
    }

    private static BranchReturnShape classifyReturnBlock(List<Insn> insns, int startIdx) {
        if (startIdx < 0 || startIdx >= insns.size()) {
            return BranchReturnShape.RET_OTHER;
        }
        int end = Math.min(insns.size(), startIdx + 4);
        int pushedConst = -1;
        for (int i = startIdx; i < end; i++) {
            Insn cur = insns.get(i);
            int op = cur.op();
            if (op == 0x03 /* iconst_0 */) {
                pushedConst = 0;
            } else if (op == 0x04 /* iconst_1 */) {
                pushedConst = 1;
            } else if (op == 0xB1 /* return */) {
                return BranchReturnShape.RET_ABORT;
            } else if (op == 0xAC /* ireturn */) {
                if (pushedConst == 1) return BranchReturnShape.RET_TRUE;
                if (pushedConst == 0) return BranchReturnShape.RET_FALSE;
                return BranchReturnShape.RET_OTHER;
            } else if (op == 0xA7 /* goto */) {
                // javac compiles `return !flag;` as `iconst_1; goto L; ... L: ireturn`
                int targetPc = cur.branchTargetPc();
                for (int j = 0; j < insns.size(); j++) {
                    if (insns.get(j).pc() == targetPc) {
                        int gop = insns.get(j).op();
                        if (gop == 0xAC && pushedConst == 1) return BranchReturnShape.RET_TRUE;
                        if (gop == 0xAC && pushedConst == 0) return BranchReturnShape.RET_FALSE;
                        if (gop == 0xB1) return BranchReturnShape.RET_ABORT;
                        break;
                    }
                }
                return BranchReturnShape.RET_OTHER;
            }
        }
        return BranchReturnShape.RET_OTHER;
    }

    private static List<Insn> decodeInstructions(byte[] code, boolean littleEndianCpCache) {
        List<Insn> list = new ArrayList<>(Math.max(8, code.length / 2));
        int pc = 0;
        boolean wide = false;
        while (pc < code.length) {
            int op = code[pc] & 0xFF;
            if (wide) {
                wide = false;
                int len = (op == 0x84 /* iinc */) ? 5 : 3;
                if (pc + len > code.length) break;
                list.add(new Insn(pc, op, len, -1, -1));
                pc += len;
                continue;
            }
            if (op == 0xC4 /* wide */) {
                wide = true;
                list.add(new Insn(pc, op, 1, -1, -1));
                pc += 1;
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
                int totalLen = (base - pc) + 12 + (int) count * 4;
                if (pc + totalLen > code.length) break;
                list.add(new Insn(pc, op, totalLen, -1, -1));
                pc += totalLen;
                continue;
            }
            if (op == 0xAB /* lookupswitch */ || op == 0xE4 /* _fast_linearswitch */ || op == 0xE5 /* _fast_binaryswitch */) {
                int pad = (4 - ((pc + 1) & 3)) & 3;
                int base = pc + 1 + pad;
                if (base + 8 > code.length) break;
                int npairs = readIntBE(code, base + 4);
                if (npairs < 0 || npairs > 4096) break;
                int totalLen = (base - pc) + 8 + npairs * 8;
                if (pc + totalLen > code.length) break;
                list.add(new Insn(pc, op, totalLen, -1, -1));
                pc += totalLen;
                continue;
            }

            int len = rewrittenOpcodeLength(op);
            if (len <= 0 || pc + len > code.length) {
                break;
            }

            int cpOrCacheIdx = -1;
            int branchTargetPc = -1;
            if (isFieldReadOpcode(op) || isFieldWriteOpcode(op) || isInvokeMemberOpcode(op)) {
                if (isFastAccess0Opcode(op)) {
                    // HotSpot _fast_*access_0: 4 bytes [op, aload_0_ignored, idx_lo, idx_hi]
                    cpOrCacheIdx = readU16(code, pc + 2, true);
                } else {
                    boolean useLe = littleEndianCpCache || isHotspotFastOpcode(op);
                    cpOrCacheIdx = readU16(code, pc + 1, useLe);
                }
            } else if ((op >= 0x99 && op <= 0xA8) || op == 0xC6 || op == 0xC7) {
                int rel = (short) (((code[pc + 1] & 0xFF) << 8) | (code[pc + 2] & 0xFF));
                branchTargetPc = pc + rel;
            }
            list.add(new Insn(pc, op, len, cpOrCacheIdx, branchTargetPc));
            pc += len;
        }
        return list;
    }

    private static int readU16(byte[] b, int off, boolean littleEndian) {
        if (off + 1 >= b.length) return -1;
        return littleEndian
                ? ((b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8))
                : (((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF));
    }

    private static int readIntBE(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    private static boolean isFieldReadOpcode(int op) {
        return op == 0xB2 || op == 0xB4 || (op >= 0xCB && op <= 0xD2)
                || (op >= 0xDD && op <= 0xDF) || op == 0xEA;
    }

    private static boolean isFieldWriteOpcode(int op) {
        return op == 0xB3 || op == 0xB5 || (op >= 0xD3 && op <= 0xDB) || op == 0xEB;
    }

    private static boolean isFastAccess0Opcode(int op) {
        return op >= 0xDD && op <= 0xDF;
    }

    private static boolean isInvokeMemberOpcode(int op) {
        return (op >= 0xB6 && op <= 0xB9) || op == 0xE3 || op == 0xE9;
    }

    private static boolean isHotspotFastOpcode(int op) {
        return op >= 0xCB && op <= 0xED;
    }

    private static int rewrittenOpcodeLength(int op) {
        if (op == 0xDC || op == 0xE8 || op == 0xEC) {
            return 1;
        }
        if ((op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3A)
                || op == 0x10 || op == 0x12 || op == 0xA9 || op == 0xBC
                || op == 0xE0 || op == 0xE2 || op == 0xE6 || op == 0xED) {
            return 2;
        }
        if (op == 0x11 || op == 0x13 || op == 0x14 || op == 0x84
                || (op >= 0x99 && op <= 0xA8)
                || (op >= 0xB2 && op <= 0xB8)
                || op == 0xBB || op == 0xBD || op == 0xC0 || op == 0xC1
                || op == 0xC6 || op == 0xC7
                || (op >= 0xCB && op <= 0xDB)
                || op == 0xE3 || op == 0xE7 || op == 0xE9 || op == 0xEA || op == 0xEB) {
            return 3;
        }
        if (op == 0xC5 || (op >= 0xDD && op <= 0xDF) || op == 0xE1) {
            return 4;
        }
        if (op == 0xB9 || op == 0xBA || op == 0xC8 || op == 0xC9) {
            return 5;
        }
        return (op <= 0xFF) ? 1 : -1;
    }

    private static String[] readMemberRef(Object javaCp, int cpIdx) {
        try {
            Object raw = StealthReflection.mhCpGetMemberRefInfoAt.invoke(javaCp, cpIdx);
            return raw instanceof String[] arr ? arr : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Class<?> resolveMemberOwnerClass(Class<?> contextCls, String ownerInternal) {
        if (contextCls == null || ownerInternal == null || ownerInternal.isEmpty()) {
            return null;
        }
        String normOwner = stripInternalHiddenSuffix(ownerInternal);
        for (Class<?> cur = contextCls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            String curInternal = StealthReflection.stripHiddenSuffix(cur.getName()).replace('.', '/');
            if (ownerInternal.equals(curInternal)
                    || normOwner.equals(curInternal)
                    || ownerInternal.equals(cur.getName().replace('.', '/'))) {
                return cur;
            }
        }
        String dotName = ownerInternal.replace('/', '.');
        ClassLoader cl = contextCls.getClassLoader();
        if (cl != null) {
            try {
                return Class.forName(dotName, false, cl);
            } catch (Throwable ignored) {
            }
        }
        try {
            return Class.forName(dotName, false, ConstMethodDataflow.class.getClassLoader());
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String stripInternalHiddenSuffix(String internalName) {
        int plus = internalName.lastIndexOf('+');
        if (plus > 0 && internalName.regionMatches(plus + 1, "0x", 0, 2)) {
            return internalName.substring(0, plus);
        }
        int slashHex = internalName.indexOf("/0x");
        if (slashHex > 0) {
            return internalName.substring(0, slashHex);
        }
        return internalName;
    }

    private static Field findExactDeclaredField(Class<?> cls, String name) {
        for (Class<?> cur = cls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            for (Field f : StealthReflection.declaredFieldsRaw(cur)) {
                if (name.equals(f.getName())) {
                    return f;
                }
            }
        }
        return null;
    }

    private static Class<?> findDeclaredMethodOwner(Class<?> cls, String name, String desc) {
        for (Class<?> cur = cls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            for (Method m : StealthReflection.declaredMethodsRaw(cur)) {
                if (name.equals(m.getName()) && desc.equals(StealthReflection.jvmMethodDescriptor(m))) {
                    return cur;
                }
            }
        }
        return null;
    }

    private static boolean isBooleanTargetKind(TargetKind kind) {
        return kind == TargetKind.BOOL_SET || kind == TargetKind.ATOMIC_BOOL_SET || kind == TargetKind.BOOL_ARR_SET;
    }

    private static TargetKind classifyFieldTargetKind(Class<?> type) {
        if (type == null) return null;
        if (type == float.class) return TargetKind.FLOAT_ZERO;
        if (type == double.class) return TargetKind.DOUBLE_ZERO;
        if (type == int.class) return TargetKind.INT_ZERO;
        if (type == long.class) return TargetKind.LONG_ZERO;
        if (type == boolean.class) return TargetKind.BOOL_SET;
        if (type == AtomicInteger.class) return TargetKind.ATOMIC_INT_ZERO;
        if (type == AtomicLong.class) return TargetKind.ATOMIC_LONG_ZERO;
        if (type == AtomicBoolean.class) return TargetKind.ATOMIC_BOOL_SET;
        if (type == AtomicReference.class) return TargetKind.ATOMIC_REF_SCRUB;
        if (type == float[].class) return TargetKind.FLOAT_ARR_ZERO;
        if (type == double[].class) return TargetKind.DOUBLE_ARR_ZERO;
        if (type == int[].class) return TargetKind.INT_ARR_ZERO;
        if (type == long[].class) return TargetKind.LONG_ARR_ZERO;
        if (type == boolean[].class) return TargetKind.BOOL_ARR_SET;
        if (type == BigDecimal.class) return TargetKind.BIG_DECIMAL_ZERO;
        if (type == BigInteger.class) return TargetKind.BIG_INTEGER_ZERO;
        return null;
    }
}
