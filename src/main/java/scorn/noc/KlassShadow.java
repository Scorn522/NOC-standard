package scorn.noc;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Dynamic per-instance HotSpot Klass* shadowing builder.
 * Synthesizes an exact-layout, zero-field hidden subclass in the target's package/module
 * via C++-supplied IMPL_LOOKUP, then swaps only the single instance's compressed Klass word.
 */
final class KlassShadow {
    private static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(KlassShadow.class);
    private static final int MAGIC = 0xCAFEBABE;
    private static final int MAJOR_JAVA17 = 61;
    private static final int ACC_PUBLIC = 0x0001;
    private static final int ACC_PRIVATE = 0x0002;
    private static final int ACC_STATIC = 0x0008;
    private static final int ACC_FINAL = 0x0010;
    private static final int ACC_SUPER = 0x0020;

    private static final Map<Class<?>, Class<?>> SHELL_CACHE = new LinkedHashMap<>(32, 0.75f, true);
    private static final Map<String, Method> EXACT_STUB_CACHE = new LinkedHashMap<>(64, 0.75f, true);
    private static final java.util.concurrent.ConcurrentHashMap<Class<?>, Long> SHELL_KLASS_WORDS =
            new java.util.concurrent.ConcurrentHashMap<>();
    private static final Set<Class<?>> SKIPPED_SHADOW_LOGS = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private static final AtomicReference<MethodHandles.Lookup> CACHED_IMPL_LOOKUP = new AtomicReference<>();

    private static final Set<String> PRESERVED_METHODS = Set.of(
            "equals", "hashCode", "toString", "clone", "finalize",
            "getId", "m_19879_", "getUUID", "m_20148_", "getStringUUID", "m_20149_",
            "level", "m_9236_", "getLevel", "getType", "m_6095_",
            "getRemovalReason", "m_146911_", "position", "m_20182_", "blockPosition", "m_20183_",
            "chunkPosition", "m_146902_", "getX", "m_20185_", "getY", "m_20186_", "getZ", "m_20189_",
            "getBoundingBox", "m_20191_", "getBoundingBoxForCulling", "m_6921_",
            "getDeltaMovement", "m_20184_", "getEntityData", "m_20088_",
            "getPose", "m_20089_", "getName", "m_7755_", "getDisplayName", "m_5446_",
            "getPassengers", "m_20197_", "getRootVehicle", "m_20201_", "getVehicle", "m_20202_",
            "getDimensions", "m_6972_", "getEyePosition", "m_146892_", "getEyeHeight", "m_20192_",
            "getBbWidth", "m_20205_", "getBbHeight", "m_20206_",
            "getNavigation", "m_21573_"
    );

    private static final Set<String> STUB_ENTITY_METHODS = Set.of(
            "tick", "m_8119_", "baseTick", "m_6075_", "aiStep", "m_8107_",
            "customServerAiStep", "m_8024_", "serverAiStep", "m_6140_",
            "isAlive", "m_6084_", "isRemoved", "m_213877_", "isDeadOrDying", "m_21224_",
            "getHealth", "m_21223_", "setHealth", "m_21153_", "heal", "m_5634_",
            "hurt", "m_6469_", "kill", "m_6074_",
            "isInvulnerable", "isInvulnerableTo", "m_6673_",
            "remove", "m_142687_", "setRemoved", "m_142467_", "discard", "m_146870_",
            "onAddedToWorld", "onRemovedFromWorld",
            "canBeSeenAsEnemy", "m_142066_"
    );

    private static final Set<String> RETURN_TRUE_METHODS = Set.of(
            "isRemoved", "m_213877_", "isDeadOrDying", "m_21224_"
    );

    private KlassShadow() {}

    static MethodHandles.Lookup implLookup() {
        MethodHandles.Lookup cached = CACHED_IMPL_LOOKUP.get();
        if (cached == null) {
            cached = StealthReflection.pureJavaImplLookup();
            if (cached != null) {
                CACHED_IMPL_LOOKUP.compareAndSet(null, cached);
                cached = CACHED_IMPL_LOOKUP.get();
            }
        }
        return cached;
    }

    private static long resolveShellKlassWord(Class<?> shell) {
        if (shell == null) {
            return 0L;
        }
        Long cached = SHELL_KLASS_WORDS.get(shell);
        if (cached != null && cached.longValue() != 0L) {
            return cached.longValue();
        }
        Object sample = StealthReflection.allocateShellInstance(shell);
        if (sample == null) {
            return 0L;
        }
        long word = StealthReflection.readOopKlass(sample);
        if (word != 0L) {
            if (SHELL_KLASS_WORDS.size() >= 128) {
                var it = SHELL_KLASS_WORDS.keySet().iterator();
                if (it.hasNext()) {
                    SHELL_KLASS_WORDS.remove(it.next());
                }
            }
            SHELL_KLASS_WORDS.putIfAbsent(shell, Long.valueOf(word));
        }
        return word;
    }

    static boolean shadowInstance(Object target) {
        if (target == null || !NativeBridge.isStandardEdition()) {
            return false;
        }
        Class<?> targetCls = target.getClass();
        if (targetCls.isHidden()) {
            String clsName = targetCls.getName();
            return clsName.contains("NocShadowShell") || clsName.contains("NocSiblingShell");
        }
        Class<?> shell = getOrBuildShell(targetCls);
        if (shell == null) {
            if (SKIPPED_SHADOW_LOGS.add(targetCls)) {
                LOGGER.debug("Nocturne KlassShadow skipped for {} (final={}, implLookup={})",
                        targetCls.getName(), Modifier.isFinal(targetCls.getModifiers()), implLookup() != null);
            }
            return false;
        }
        long origKlass = StealthReflection.readOopKlass(target);
        long shellKlass = resolveShellKlassWord(shell);
        if (origKlass == 0L || shellKlass == 0L || shellKlass == origKlass) {
            return false;
        }
        if (!StealthReflection.writeOopKlass(target, shellKlass)) {
            return false;
        }
        if (target.getClass() == shell) {
            CombatHooks.mark("standard.klass_shadowed");
            return true;
        }
        StealthReflection.writeOopKlass(target, origKlass);
        return false;
    }

    static synchronized Class<?> getOrBuildShell(Class<?> targetCls) {
        Class<?> existing = SHELL_CACHE.get(targetCls);
        if (existing != null) {
            return existing;
        }
        MethodHandles.Lookup rootLookup = implLookup();
        if (rootLookup == null) {
            return null;
        }
        try {
            if (targetCls == null || targetCls == Object.class || targetCls.isArray()
                    || targetCls.isInterface() || targetCls.isPrimitive()) {
                return null;
            }
            boolean isFinal = Modifier.isFinal(targetCls.getModifiers());
            Class<?> superCls;
            Class<?> lookupAnchor;
            List<Field> siblingFields = new ArrayList<>();
            if (isFinal) {
                superCls = targetCls.getSuperclass();
                if (superCls == null || superCls == Object.class || Modifier.isFinal(superCls.getModifiers())) {
                    return null;
                }
                Set<String> seenNames = new HashSet<>();
                for (Field f : targetCls.getDeclaredFields()) {
                    if (!Modifier.isStatic(f.getModifiers())) {
                        if (!seenNames.add(f.getName())) {
                            return null;
                        }
                        siblingFields.add(f);
                    }
                }
                Constructor<?> ctor = chooseSuperCtor(superCls);
                boolean superCtorPkgPrivate = ctor != null
                        && !Modifier.isPublic(ctor.getModifiers())
                        && !Modifier.isProtected(ctor.getModifiers());
                lookupAnchor = (superCtorPkgPrivate && !targetCls.getPackageName().equals(superCls.getPackageName()))
                        ? superCls
                        : targetCls;
            } else {
                superCls = targetCls;
                lookupAnchor = superCls;
            }
            byte[] classBytes = synthesizeSubclass(lookupAnchor, superCls, siblingFields);
            MethodHandles.Lookup scoped = MethodHandles.privateLookupIn(lookupAnchor, rootLookup);
            MethodHandles.Lookup defined = scoped.defineHiddenClass(classBytes, false);
            Class<?> shell = defined.lookupClass();
            if (isFinal && !verifySiblingLayoutMatches(targetCls, shell, siblingFields)) {
                return null;
            }
            if (SHELL_CACHE.size() >= 64) {
                var it = SHELL_CACHE.keySet().iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
            SHELL_CACHE.put(targetCls, shell);
            return shell;
        } catch (Throwable failure) {
            LOGGER.warn("Nocturne KlassShadow shell build failed for {}", targetCls.getName(), failure);
            return null;
        }
    }

    private static boolean verifySiblingLayoutMatches(Class<?> targetCls, Class<?> shell, List<Field> siblingFields) {
        Field[] shellDeclared = shell.getDeclaredFields();
        int nonStaticCount = 0;
        Map<String, Field> shellByName = new HashMap<>();
        for (Field sf : shellDeclared) {
            if (!Modifier.isStatic(sf.getModifiers())) {
                nonStaticCount++;
                shellByName.put(sf.getName(), sf);
            }
        }
        if (nonStaticCount != siblingFields.size()) {
            LOGGER.debug("KlassShadow sibling field count mismatch for {}: {} vs {}",
                    targetCls.getName(), nonStaticCount, siblingFields.size());
            return false;
        }
        for (Field orig : siblingFields) {
            Field sf = shellByName.get(orig.getName());
            if (sf == null || orig.getType().isPrimitive() != sf.getType().isPrimitive()) {
                return false;
            }
            long origOff = StealthReflection.objectFieldOffset(orig);
            long shellOff = StealthReflection.objectFieldOffset(sf);
            if (origOff <= 0L || shellOff <= 0L || origOff != shellOff) {
                LOGGER.debug("KlassShadow sibling offset mismatch for {}.{}: orig={} shell={}",
                        targetCls.getName(), orig.getName(), origOff, shellOff);
                return false;
            }
        }
        return true;
    }

    static synchronized Method buildExactNoopStubMethod(Class<?> pkgAnchor, Class<?>[] params, Class<?> retType) {
        if (pkgAnchor == null || params == null || retType == null) {
            return null;
        }
        String desc = buildDescriptor(params, retType);
        String pkg = pkgAnchor.getPackageName();
        String cacheKey = pkg + "#" + desc;
        Method cached = EXACT_STUB_CACHE.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        Method m = buildNoopStubMethodInternal(pkgAnchor, "nocStub", params, retType, true, false);
        if (m == null) {
            return null;
        }
        if (EXACT_STUB_CACHE.size() >= 128) {
            var it = EXACT_STUB_CACHE.keySet().iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }
        EXACT_STUB_CACHE.put(cacheKey, m);
        return m;
    }

    static Method buildFreshIsolatedDonorMethod(
            Class<?> pkgAnchor, String methodName, Class<?>[] params, Class<?> retType,
            boolean isStatic, boolean returnTrue) {
        if (pkgAnchor == null || methodName == null || methodName.isEmpty() || params == null || retType == null) {
            return null;
        }
        return buildNoopStubMethodInternal(pkgAnchor, methodName, params, retType, isStatic, returnTrue);
    }

    static Method buildFreshIdentityDonorMethod(
            Class<?> pkgAnchor, String methodName, Class<?>[] params, Class<?> retType,
            boolean isStatic, int passThroughParamIndex) {
        if (pkgAnchor == null || methodName == null || methodName.isEmpty()
                || params == null || retType == null || retType == void.class
                || passThroughParamIndex < 0 || passThroughParamIndex >= params.length) {
            return null;
        }
        Class<?> paramType = params[passThroughParamIndex];
        boolean compatible = (retType == paramType)
                || (!retType.isPrimitive() && !paramType.isPrimitive() && retType.isAssignableFrom(paramType));
        if (!compatible) {
            return null;
        }
        int targetSlot = isStatic ? 0 : 1;
        for (int i = 0; i < passThroughParamIndex; i++) {
            targetSlot += (params[i] == long.class || params[i] == double.class) ? 2 : 1;
        }
        int totalLocals = isStatic ? 0 : 1;
        for (Class<?> p : params) {
            totalLocals += (p == long.class || p == double.class) ? 2 : 1;
        }
        if (targetSlot > 255) {
            return null;
        }
        MethodHandles.Lookup rootLookup = implLookup();
        if (rootLookup == null) {
            return null;
        }
        try {
            Class<?> lookupAnchor = (StealthReflection.isTrustedVanillaClass(pkgAnchor)
                    || StealthReflection.isSystemOrEngineClass(pkgAnchor))
                    ? KlassShadow.class : pkgAnchor;
            String pkg = lookupAnchor.getPackageName();
            String prefix = pkg.isEmpty() ? "" : pkg.replace('.', '/') + "/";
            String thisInternal = prefix + "NocIdDonor";
            String desc = buildDescriptor(params, retType);
            byte[] code = identityLoadReturnBytecode(retType, targetSlot);
            int maxStack = (retType == long.class || retType == double.class) ? 2 : 1;

            ConstantPool cp = new ConstantPool();
            int thisIdx = cp.addClass(thisInternal);
            int superIdx = cp.addClass("java/lang/Object");
            int codeAttrIdx = cp.addUtf8("Code");
            int nameIdx = cp.addUtf8(methodName);
            int descIdx = cp.addUtf8(desc);

            ByteArrayOutputStream baos = new ByteArrayOutputStream(512);
            DataOutputStream out = new DataOutputStream(baos);
            out.writeInt(MAGIC);
            out.writeShort(0);
            out.writeShort(MAJOR_JAVA17);
            cp.writeTo(out);
            out.writeShort(ACC_FINAL | ACC_SUPER);
            out.writeShort(thisIdx);
            out.writeShort(superIdx);
            out.writeShort(0);
            out.writeShort(0);
            out.writeShort(1);
            out.writeShort(isStatic ? (ACC_PUBLIC | ACC_STATIC) : ACC_PUBLIC);
            out.writeShort(nameIdx);
            out.writeShort(descIdx);
            out.writeShort(1);
            out.writeShort(codeAttrIdx);
            out.writeInt(12 + code.length);
            out.writeShort(maxStack);
            out.writeShort(totalLocals);
            out.writeInt(code.length);
            out.write(code);
            out.writeShort(0);
            out.writeShort(0);
            out.writeShort(0);
            out.flush();

            MethodHandles.Lookup scoped = MethodHandles.privateLookupIn(lookupAnchor, rootLookup);
            Class<?> stubCls = scoped.defineHiddenClass(baos.toByteArray(), true).lookupClass();
            return stubCls.getDeclaredMethod(methodName, params);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static byte[] identityLoadReturnBytecode(Class<?> ret, int slot) {
        if (ret == long.class) {
            return slot <= 3
                    ? new byte[]{(byte) (0x1E + slot), (byte) 0xAD}
                    : new byte[]{0x16, (byte) slot, (byte) 0xAD};
        }
        if (ret == float.class) {
            return slot <= 3
                    ? new byte[]{(byte) (0x22 + slot), (byte) 0xAE}
                    : new byte[]{0x17, (byte) slot, (byte) 0xAE};
        }
        if (ret == double.class) {
            return slot <= 3
                    ? new byte[]{(byte) (0x26 + slot), (byte) 0xAF}
                    : new byte[]{0x18, (byte) slot, (byte) 0xAF};
        }
        if (ret.isPrimitive()) {
            return slot <= 3
                    ? new byte[]{(byte) (0x1A + slot), (byte) 0xAC}
                    : new byte[]{0x15, (byte) slot, (byte) 0xAC};
        }
        return slot <= 3
                ? new byte[]{(byte) (0x2A + slot), (byte) 0xB0}
                : new byte[]{0x19, (byte) slot, (byte) 0xB0};
    }

    private static Method buildNoopStubMethodInternal(
            Class<?> pkgAnchor, String methodName, Class<?>[] params, Class<?> retType,
            boolean isStatic, boolean returnTrue) {
        MethodHandles.Lookup rootLookup = implLookup();
        if (rootLookup == null) {
            return null;
        }
        try {
            String desc = buildDescriptor(params, retType);
            String pkg = pkgAnchor.getPackageName();
            String prefix = pkg.isEmpty() ? "" : pkg.replace('.', '/') + "/";
            String thisInternal = prefix + "NocCpStub";
            String superInternal = "java/lang/Object";

            ConstantPool cp = new ConstantPool();
            int thisIdx = cp.addClass(thisInternal);
            int superIdx = cp.addClass(superInternal);
            int codeAttrIdx = cp.addUtf8("Code");
            int nameIdx = cp.addUtf8(methodName);
            int descIdx = cp.addUtf8(desc);
            MethodStubSpec stubSpec = buildMethodStubImpl(methodName, desc, retType, params, isStatic, cp, returnTrue);

            ByteArrayOutputStream baos = new ByteArrayOutputStream(512);
            DataOutputStream out = new DataOutputStream(baos);
            out.writeInt(MAGIC);
            out.writeShort(0);
            out.writeShort(MAJOR_JAVA17);
            cp.writeTo(out);
            out.writeShort(ACC_FINAL | ACC_SUPER);
            out.writeShort(thisIdx);
            out.writeShort(superIdx);
            out.writeShort(0);
            out.writeShort(0);
            out.writeShort(1);
            out.writeShort(isStatic ? (ACC_PUBLIC | ACC_STATIC) : ACC_PUBLIC);
            out.writeShort(nameIdx);
            out.writeShort(descIdx);
            out.writeShort(1);
            out.writeShort(codeAttrIdx);
            out.writeInt(12 + stubSpec.code().length);
            out.writeShort(stubSpec.maxStack());
            out.writeShort(stubSpec.maxLocals());
            out.writeInt(stubSpec.code().length);
            out.write(stubSpec.code());
            out.writeShort(0);
            out.writeShort(0);
            out.writeShort(0);
            out.flush();

            MethodHandles.Lookup scoped = MethodHandles.privateLookupIn(pkgAnchor, rootLookup);
            Class<?> stubCls = scoped.defineHiddenClass(baos.toByteArray(), true).lookupClass();
            return stubCls.getDeclaredMethod(methodName, params);
        } catch (Throwable failure) {
            return null;
        }
    }

    private static final class MethodStubSpec {
        private final String name;
        private final String desc;
        private final int maxStack;
        private final int maxLocals;
        private final byte[] code;

        private MethodStubSpec(String name, String desc, int maxStack, int maxLocals, byte[] code) {
            this.name = name;
            this.desc = desc;
            this.maxStack = maxStack;
            this.maxLocals = maxLocals;
            this.code = code;
        }

        String name() { return name; }
        String desc() { return desc; }
        int maxStack() { return maxStack; }
        int maxLocals() { return maxLocals; }
        byte[] code() { return code; }
    }

    private static byte[] synthesizeSubclass(Class<?> pkgAnchor, Class<?> superCls, List<Field> copiedFields)
            throws IOException {
        String pkg = pkgAnchor.getPackageName();
        String internalPrefix = pkg.isEmpty() ? "" : pkg.replace('.', '/') + "/";
        String thisInternal = internalPrefix + (copiedFields.isEmpty() ? "NocShadowShell" : "NocSiblingShell");
        String superInternal = superCls.getName().replace('.', '/');

        ConstantPool cp = new ConstantPool();
        int thisIdx = cp.addClass(thisInternal);
        int superIdx = cp.addClass(superInternal);
        int codeAttrIdx = cp.addUtf8("Code");
        int[] fieldNameIdxs = new int[copiedFields.size()];
        int[] fieldDescIdxs = new int[copiedFields.size()];
        for (int i = 0; i < copiedFields.size(); i++) {
            Field f = copiedFields.get(i);
            fieldNameIdxs[i] = cp.addUtf8(f.getName());
            fieldDescIdxs[i] = cp.addUtf8(
                    f.getType().isPrimitive() ? typeDescriptor(f.getType()) : "Ljava/lang/Object;");
        }

        List<MethodStubSpec> stubs = new ArrayList<>();
        Constructor<?> chosenCtor = chooseSuperCtor(superCls);
        if (chosenCtor != null) {
            stubs.add(buildCtorStub(superInternal, chosenCtor));
        }

        Set<String> seenSigs = new HashSet<>();
        boolean aboveEntityBase = true;
        for (Class<?> cur = superCls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            String cname = cur.getName();
            if (cname.startsWith("net.minecraft.world.entity.")) {
                aboveEntityBase = false;
            }
            for (Method m : cur.getDeclaredMethods()) {
                String mname = m.getName();
                String desc = methodDescriptor(m);
                String key = mname + desc;
                if (!seenSigs.add(key)) {
                    continue;
                }
                int mod = m.getModifiers();
                if (Modifier.isStatic(mod) || Modifier.isFinal(mod) || Modifier.isPrivate(mod)
                        || Modifier.isNative(mod) || m.isBridge() || m.isSynthetic()) {
                    continue;
                }
                if (PRESERVED_METHODS.contains(mname)) {
                    continue;
                }
                if (!aboveEntityBase && !STUB_ENTITY_METHODS.contains(mname)) {
                    continue;
                }
                stubs.add(buildMethodStubImpl(mname, desc, m.getReturnType(), m.getParameterTypes(), false, cp, false));
            }
        }
        int[] nameIdxs = new int[stubs.size()];
        int[] descIdxs = new int[stubs.size()];
        for (int i = 0; i < stubs.size(); i++) {
            nameIdxs[i] = cp.addUtf8(stubs.get(i).name());
            descIdxs[i] = cp.addUtf8(stubs.get(i).desc());
        }
        int superCtorRefIdx = -1;
        if (chosenCtor != null) {
            superCtorRefIdx = cp.addMethodRef(superIdx, "<init>", ctorDescriptor(chosenCtor));
        }

        ByteArrayOutputStream baos = new ByteArrayOutputStream(2048);
        DataOutputStream out = new DataOutputStream(baos);
        out.writeInt(MAGIC);
        out.writeShort(0);
        out.writeShort(MAJOR_JAVA17);
        cp.writeTo(out);
        out.writeShort(ACC_FINAL | ACC_SUPER);
        out.writeShort(thisIdx);
        out.writeShort(superIdx);
        out.writeShort(0); // interfaces_count
        out.writeShort(copiedFields.size());
        for (int i = 0; i < copiedFields.size(); i++) {
            out.writeShort(ACC_PRIVATE);
            out.writeShort(fieldNameIdxs[i]);
            out.writeShort(fieldDescIdxs[i]);
            out.writeShort(0);
        }
        out.writeShort(stubs.size());
        for (int i = 0; i < stubs.size(); i++) {
            MethodStubSpec s = stubs.get(i);
            byte[] code = s.code();
            if (i == 0 && chosenCtor != null && superCtorRefIdx > 0) {
                int refOff = code.length - 3;
                code = code.clone();
                code[refOff] = (byte) ((superCtorRefIdx >>> 8) & 0xFF);
                code[refOff + 1] = (byte) (superCtorRefIdx & 0xFF);
            }
            out.writeShort(ACC_PUBLIC);
            out.writeShort(nameIdxs[i]);
            out.writeShort(descIdxs[i]);
            out.writeShort(1); // attributes_count: Code
            out.writeShort(codeAttrIdx);
            out.writeInt(12 + code.length);
            out.writeShort(s.maxStack());
            out.writeShort(s.maxLocals());
            out.writeInt(code.length);
            out.write(code);
            out.writeShort(0); // exception_table_length
            out.writeShort(0); // attributes_count
        }
        out.writeShort(0); // class attributes_count
        out.flush();
        return baos.toByteArray();
    }

    private static Constructor<?> chooseSuperCtor(Class<?> cls) {
        for (Constructor<?> c : cls.getDeclaredConstructors()) {
            if (!Modifier.isPrivate(c.getModifiers())) {
                return c;
            }
        }
        return null;
    }

    private static MethodStubSpec buildCtorStub(String superInternal, Constructor<?> superCtor) {
        ByteArrayOutputStream code = new ByteArrayOutputStream();
        code.write(0x2A); // aload_0
        int stack = 1;
        for (Class<?> p : superCtor.getParameterTypes()) {
            if (p == long.class) {
                code.write(0x09); // lconst_0
                stack += 2;
            } else if (p == double.class) {
                code.write(0x0E); // dconst_0
                stack += 2;
            } else if (p == float.class) {
                code.write(0x0B); // fconst_0
                stack += 1;
            } else if (p.isPrimitive()) {
                code.write(0x03); // iconst_0
                stack += 1;
            } else {
                code.write(0x01); // aconst_null
                stack += 1;
            }
        }
        code.write(0xB7); // invokespecial
        code.write(0x00); // placeholder high byte (patched at serialization)
        code.write(0x00); // placeholder low byte
        code.write(0xB1); // return
        return new MethodStubSpec("<init>", "()V", stack, 1, code.toByteArray());
    }

    static boolean isSafeNonNullReference(Class<?> ret) {
        if (ret == null || ret.isPrimitive() || ret == void.class) {
            return false;
        }
        return ret == Set.class || ret == List.class || ret == java.util.Collection.class
                || ret == Iterable.class || ret == Map.class || ret == java.util.Iterator.class
                || ret == java.util.Optional.class || ret == java.util.stream.Stream.class
                || ret == String.class || (ret.isArray() && !ret.getComponentType().isArray());
    }

    private static MethodStubSpec buildMethodStubImpl(String name, String desc, Class<?> ret,
            Class<?>[] params, boolean isStatic, ConstantPool cp, boolean forceReturnTrue) throws IOException {
        int locals = isStatic ? 0 : 1;
        for (Class<?> p : params) {
            locals += (p == long.class || p == double.class) ? 2 : 1;
        }
        byte[] code;
        int maxStack;
        if (ret == void.class) {
            code = new byte[]{(byte) 0xB1}; // return
            maxStack = 0;
        } else if (ret == boolean.class) {
            byte c = (forceReturnTrue || RETURN_TRUE_METHODS.contains(name)) ? (byte) 0x04 : (byte) 0x03; // iconst_1 / iconst_0
            code = new byte[]{c, (byte) 0xAC}; // ireturn
            maxStack = 1;
        } else if (ret == float.class) {
            code = new byte[]{0x0B, (byte) 0xAE}; // fconst_0, freturn
            maxStack = 1;
        } else if (ret == double.class) {
            code = new byte[]{0x0E, (byte) 0xAF}; // dconst_0, dreturn
            maxStack = 2;
        } else if (ret == long.class) {
            code = new byte[]{0x09, (byte) 0xAD}; // lconst_0, lreturn
            maxStack = 2;
        } else if (ret.isPrimitive()) {
            code = new byte[]{0x03, (byte) 0xAC}; // iconst_0, ireturn
            maxStack = 1;
        } else {
            code = emitSafeReferenceReturn(ret, cp);
            maxStack = 1;
        }
        return new MethodStubSpec(name, desc, maxStack, locals, code);
    }

    private static byte[] emitSafeReferenceReturn(Class<?> ret, ConstantPool cp) throws IOException {
        if (cp != null) {
            if (ret == Set.class) {
                int ref = cp.addStaticMethod("java/util/Collections", "emptySet", "()Ljava/util/Set;");
                return new byte[]{(byte) 0xB8, (byte) (ref >>> 8), (byte) ref, (byte) 0xB0};
            }
            if (ret == List.class || ret == java.util.Collection.class || ret == Iterable.class) {
                int ref = cp.addStaticMethod("java/util/Collections", "emptyList", "()Ljava/util/List;");
                return new byte[]{(byte) 0xB8, (byte) (ref >>> 8), (byte) ref, (byte) 0xB0};
            }
            if (ret == Map.class) {
                int ref = cp.addStaticMethod("java/util/Collections", "emptyMap", "()Ljava/util/Map;");
                return new byte[]{(byte) 0xB8, (byte) (ref >>> 8), (byte) ref, (byte) 0xB0};
            }
            if (ret == java.util.Iterator.class) {
                int ref = cp.addStaticMethod("java/util/Collections", "emptyIterator", "()Ljava/util/Iterator;");
                return new byte[]{(byte) 0xB8, (byte) (ref >>> 8), (byte) ref, (byte) 0xB0};
            }
            if (ret == java.util.Optional.class) {
                int ref = cp.addStaticMethod("java/util/Optional", "empty", "()Ljava/util/Optional;");
                return new byte[]{(byte) 0xB8, (byte) (ref >>> 8), (byte) ref, (byte) 0xB0};
            }
            if (ret == java.util.stream.Stream.class) {
                int ref = cp.addStaticMethod("java/util/stream/Stream", "empty", "()Ljava/util/stream/Stream;");
                return new byte[]{(byte) 0xB8, (byte) (ref >>> 8), (byte) ref, (byte) 0xB0};
            }
            if (ret == String.class) {
                int strIdx = cp.addString("");
                return new byte[]{0x13, (byte) (strIdx >>> 8), (byte) strIdx, (byte) 0xB0};
            }
            if (ret.isArray() && !ret.getComponentType().isArray()) {
                Class<?> comp = ret.getComponentType();
                if (comp.isPrimitive()) {
                    byte atype = primitiveArrayType(comp);
                    return new byte[]{0x03, (byte) 0xBC, atype, (byte) 0xB0};
                }
                int clsIdx = cp.addClass(comp.getName().replace('.', '/'));
                return new byte[]{0x03, (byte) 0xBD, (byte) (clsIdx >>> 8), (byte) clsIdx, (byte) 0xB0};
            }
        }
        return new byte[]{0x01, (byte) 0xB0}; // aconst_null, areturn
    }

    private static byte primitiveArrayType(Class<?> comp) {
        if (comp == boolean.class) return 4;
        if (comp == char.class) return 5;
        if (comp == float.class) return 6;
        if (comp == double.class) return 7;
        if (comp == byte.class) return 8;
        if (comp == short.class) return 9;
        if (comp == int.class) return 10;
        return 11; // long
    }

    private static String methodDescriptor(Method m) {
        return buildDescriptor(m.getParameterTypes(), m.getReturnType());
    }

    private static String buildDescriptor(Class<?>[] params, Class<?> ret) {
        StringBuilder sb = new StringBuilder("(");
        for (Class<?> p : params) {
            sb.append(typeDescriptor(p));
        }
        sb.append(')').append(typeDescriptor(ret));
        return sb.toString();
    }

    private static String ctorDescriptor(Constructor<?> c) {
        StringBuilder sb = new StringBuilder("(");
        for (Class<?> p : c.getParameterTypes()) {
            sb.append(typeDescriptor(p));
        }
        sb.append(")V");
        return sb.toString();
    }

    private static String typeDescriptor(Class<?> type) {
        if (type == void.class) return "V";
        if (type == boolean.class) return "Z";
        if (type == byte.class) return "B";
        if (type == short.class) return "S";
        if (type == char.class) return "C";
        if (type == int.class) return "I";
        if (type == long.class) return "J";
        if (type == float.class) return "F";
        if (type == double.class) return "D";
        if (type.isArray()) return type.getName().replace('.', '/');
        return 'L' + type.getName().replace('.', '/') + ';';
    }

    private static final class ConstantPool {
        private final ByteArrayOutputStream entries = new ByteArrayOutputStream(1024);
        private final Map<String, Integer> utf8Cache = new HashMap<>();
        private final Map<String, Integer> classCache = new HashMap<>();
        private int count = 1;

        int addUtf8(String value) throws IOException {
            Integer cached = utf8Cache.get(value);
            if (cached != null) return cached;
            int idx = count++;
            DataOutputStream dos = new DataOutputStream(entries);
            dos.writeByte(1); // CONSTANT_Utf8
            dos.writeUTF(value);
            utf8Cache.put(value, idx);
            return idx;
        }

        int addClass(String internalName) throws IOException {
            Integer cached = classCache.get(internalName);
            if (cached != null) return cached;
            int utf8 = addUtf8(internalName);
            int idx = count++;
            DataOutputStream dos = new DataOutputStream(entries);
            dos.writeByte(7); // CONSTANT_Class
            dos.writeShort(utf8);
            classCache.put(internalName, idx);
            return idx;
        }

        int addNameAndType(String name, String desc) throws IOException {
            int nIdx = addUtf8(name);
            int dIdx = addUtf8(desc);
            int idx = count++;
            DataOutputStream dos = new DataOutputStream(entries);
            dos.writeByte(12); // CONSTANT_NameAndType
            dos.writeShort(nIdx);
            dos.writeShort(dIdx);
            return idx;
        }

        int addMethodRef(int classIdx, String name, String desc) throws IOException {
            int natIdx = addNameAndType(name, desc);
            int idx = count++;
            DataOutputStream dos = new DataOutputStream(entries);
            dos.writeByte(10); // CONSTANT_Methodref
            dos.writeShort(classIdx);
            dos.writeShort(natIdx);
            return idx;
        }

        int addStaticMethod(String ownerInternal, String name, String desc) throws IOException {
            int clsIdx = addClass(ownerInternal);
            return addMethodRef(clsIdx, name, desc);
        }

        int addString(String value) throws IOException {
            int utf8 = addUtf8(value);
            int idx = count++;
            DataOutputStream dos = new DataOutputStream(entries);
            dos.writeByte(8); // CONSTANT_String
            dos.writeShort(utf8);
            return idx;
        }

        void writeTo(DataOutputStream out) throws IOException {
            out.writeShort(count);
            entries.writeTo(out);
        }
    }
}
