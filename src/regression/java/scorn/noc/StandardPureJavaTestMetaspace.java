package scorn.noc;

import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import static scorn.noc.StandardPureJavaTestSupport.*;

/**
 * Pure-Java hardening regression rounds 12-16: MetaspaceSurgery JIT/ConstMethod surgery,
 * HoneypotDecoy & Blackhole containers, deep BFS / ClassValue / Cleaner purge, atomic native patch,
 * and ConstantPool foreign helper discovery.
 */
final class StandardPureJavaTestMetaspace {
    private StandardPureJavaTestMetaspace() {}

    static void testRound12MetaspaceSurgeryAndBlackholeTaint() throws Throwable {
        // 1. MetaspaceSurgery must initialize and self-calibrate cleanly on Corretto 17 Windows x64.
        check(MetaspaceSurgery.isReady(),
                "MetaspaceSurgery must self-calibrate and be ready, status=" + MetaspaceSurgery.status());

        // 2. Protected system/engine classes, constructors, and identity methods must be refused.
        check(!MetaspaceSurgery.stubMethod(String.class, "isEmpty", "()Z", false),
                "MetaspaceSurgery must refuse java.lang classes");
        check(!MetaspaceSurgery.stubMethod(MetaspaceSurgery.class, "isReady", "()Z", false),
                "MetaspaceSurgery must refuse scorn.noc classes");

        // 3. Generate a third-party class (com.example.round12.SurgeryDummy) and warm + patch cold & C2-hot methods.
        String internal = "com/example/round12/SurgeryDummy";
        byte[] bytes = buildSurgeryDummyClassBytes(internal);
        ClassLoader loader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            Class<?> define() {
                return defineClass(internal.replace('/', '.'), bytes, 0, bytes.length);
            }
        };
        Class<?> dummyCls = loader.getClass().getDeclaredMethod("define").invoke(loader) instanceof Class<?> c ? c : null;
        check(dummyCls != null, "failed to define synthetic SurgeryDummy class");
        check(!MetaspaceSurgery.stubMethod(dummyCls, "<init>", "()V", false),
                "MetaspaceSurgery must refuse <init>");
        check(!MetaspaceSurgery.stubMethod(dummyCls, "getId", "()I", false),
                "MetaspaceSurgery must refuse protected identity getters");

        Object instance = dummyCls.getDeclaredConstructor().newInstance();
        Method mVoid = dummyCls.getDeclaredMethod("renderEffect", int[].class);
        Method mBool = dummyCls.getDeclaredMethod("isAliveCustom");
        Method mRemoved = dummyCls.getDeclaredMethod("isRemovedCustom");
        Method mInt = dummyCls.getDeclaredMethod("computeHot", int.class);
        Method mStaticHot = dummyCls.getDeclaredMethod("computeStaticHot", int.class);
        Method mObj = dummyCls.getDeclaredMethod("fetchTag");

        // Warm computeHot > 30,000 iterations to trigger C1/C2 JIT compilation & CHA inlining before MetaspaceSurgery.
        int warm = 0;
        for (int i = 0; i < 30000; i++) {
            warm += (int) mInt.invoke(instance, i & 15);
        }
        check(warm > 0 && (int) mInt.invoke(instance, 5) == 15,
                "warmed computeHot must return x + 10 before patching");
        int staticWarm = 0;
        for (int i = 0; i < 20000; i++) {
            staticWarm += (int) mStaticHot.invoke(null, (i & 7) + 1);
        }
        check(staticWarm > 0 && (int) mStaticHot.invoke(null, 5) == 15,
                "warmed computeStaticHot(5) must return 15 before patching, got " + mStaticHot.invoke(null, 5));
        int[] flag = new int[]{0};
        mVoid.invoke(null, new Object[]{flag});
        check(flag[0] == 99 && (boolean) mBool.invoke(instance) && !(boolean) mRemoved.invoke(null)
                        && "alive".equals(mObj.invoke(null)),
                "unpatched dummy methods must execute original logic");

        check(MetaspaceSurgery.stubMethod(dummyCls, "renderEffect", "([I)V", false),
                "stubMethod must patch static void method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "isAliveCustom", "()Z", false),
                "stubMethod must patch instance boolean->false method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "isRemovedCustom", "()Z", true),
                "stubMethod must patch static boolean->true method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "computeHot", "(I)I", false),
                "stubMethod must deopt + patch C2-compiled instance int method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "computeStaticHot", "(I)I", false),
                "stubMethod must deopt + patch C2-compiled static int method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "fetchTag", "()Ljava/lang/Object;", false),
                "stubMethod must patch static Object method");

        flag[0] = 0;
        mVoid.invoke(null, new Object[]{flag});
        check(flag[0] == 0, "patched void method must not mutate flag, got " + flag[0]);
        check(!(boolean) mBool.invoke(instance), "patched boolean method must return false");
        check((boolean) mRemoved.invoke(null), "patched boolean(true) method must return true");
        int hotAfter = (int) mInt.invoke(instance, 5);
        check(hotAfter == 0, "patched C2-hot int method must return 0, got " + hotAfter);
        int staticHotAfter = (int) mStaticHot.invoke(null, 5);
        check(staticHotAfter == 0, "patched C2-hot static int method must return 0, got " + staticHotAfter);
        check(mObj.invoke(null) == null, "patched Object method must return null");

        // 3b. bci=1 invokestatic ConstMethod guard + isolated donor fallback & pure-VEP patch
        Method mColdBci1 = dummyCls.getDeclaredMethod("coldInvokeAtBci1", Object.class);
        Method mHotBci1 = dummyCls.getDeclaredMethod("hotInvokeAtBci1", Object.class);
        check(MetaspaceSurgery.isHeadOpcodeProtectedForPatchTest(0x2A, 0xB8, 2),
                "isHeadOpcodeProtectedForPatchTest must still guard in-place bci=1 invokestatic overwrite");
        check((boolean) mColdBci1.invoke(null, "x"), "coldInvokeAtBci1 must return true pre-stub");
        check(MetaspaceSurgery.stubMethod(dummyCls, "coldInvokeAtBci1", "(Ljava/lang/Object;)Z", false),
                "coldInvokeAtBci1 with bci=1 invokestatic must heal via isolated donor fallback");
        check(CombatHooks.observed("standard.metaspace_donor_swapped"),
                "missing mark standard.metaspace_donor_swapped after coldInvokeAtBci1 donor fallback");
        check(!(boolean) mColdBci1.invoke(null, "x"),
                "donor-swapped coldInvokeAtBci1 must safely return false");
        int hotBci1Warm = 0;
        for (int i = 0; i < 25000; i++) {
            if ((boolean) mHotBci1.invoke(null, "x")) {
                hotBci1Warm++;
            }
        }
        check(hotBci1Warm == 25000, "hotInvokeAtBci1 warmup failed");
        check(MetaspaceSurgery.stubMethod(dummyCls, "hotInvokeAtBci1", "(Ljava/lang/Object;)Z", false),
                "JIT-compiled hotInvokeAtBci1 must succeed via pure VEP patch without corrupting bci=1 invokestatic");
        check(!(boolean) mHotBci1.invoke(null, "x"), "VEP-patched hotInvokeAtBci1 must return false");

        // 4. Verify KlassShadow moves discard/remove/setRemoved out of preserved set and into stub set.
        var preservedField = KlassShadow.class.getDeclaredField("PRESERVED_METHODS");
        preservedField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Set<String> preserved = (Set<String>) preservedField.get(null);
        var stubbedField = KlassShadow.class.getDeclaredField("STUB_ENTITY_METHODS");
        stubbedField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Set<String> stubbed = (Set<String>) stubbedField.get(null);
        check(!preserved.contains("discard") && !preserved.contains("remove") && !preserved.contains("setRemoved"),
                "KlassShadow must no longer preserve discard/remove/setRemoved");
        check(stubbed.contains("discard") && stubbed.contains("m_146870_")
                        && stubbed.contains("remove") && stubbed.contains("m_142687_")
                        && stubbed.contains("setRemoved") && stubbed.contains("m_142467_"),
                "KlassShadow must stub discard/remove/setRemoved and their SRG names");
    }

    private static byte[] buildSurgeryDummyClassBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor mvId = cw.visitMethod(Opcodes.ACC_PUBLIC, "getId", "()I", null, null);
        mvId.visitCode();
        mvId.visitIntInsn(Opcodes.BIPUSH, 7);
        mvId.visitInsn(Opcodes.IRETURN);
        mvId.visitMaxs(0, 0);
        mvId.visitEnd();

        MethodVisitor mvVoid = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "renderEffect", "([I)V", null, null);
        mvVoid.visitCode();
        mvVoid.visitVarInsn(Opcodes.ALOAD, 0);
        mvVoid.visitInsn(Opcodes.ICONST_0);
        mvVoid.visitIntInsn(Opcodes.BIPUSH, 99);
        mvVoid.visitInsn(Opcodes.IASTORE);
        mvVoid.visitInsn(Opcodes.RETURN);
        mvVoid.visitMaxs(0, 0);
        mvVoid.visitEnd();

        MethodVisitor mvBool = cw.visitMethod(Opcodes.ACC_PUBLIC, "isAliveCustom", "()Z", null, null);
        mvBool.visitCode();
        mvBool.visitInsn(Opcodes.ICONST_1);
        mvBool.visitInsn(Opcodes.IRETURN);
        mvBool.visitMaxs(0, 0);
        mvBool.visitEnd();

        MethodVisitor mvRem = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "isRemovedCustom", "()Z", null, null);
        mvRem.visitCode();
        mvRem.visitInsn(Opcodes.ICONST_0);
        mvRem.visitInsn(Opcodes.IRETURN);
        mvRem.visitMaxs(0, 0);
        mvRem.visitEnd();

        MethodVisitor mvHot = cw.visitMethod(Opcodes.ACC_PUBLIC, "computeHot", "(I)I", null, null);
        mvHot.visitCode();
        org.objectweb.asm.Label hotNormal = new org.objectweb.asm.Label();
        mvHot.visitVarInsn(Opcodes.ILOAD, 1);
        mvHot.visitIntInsn(Opcodes.SIPUSH, -9999);
        mvHot.visitJumpInsn(Opcodes.IF_ICMPNE, hotNormal);
        // Exceed HotSpot C2 FreqInlineSize (325) so computeHot compiles standalone rather than inlining into GeneratedMethodAccessor.
        mvHot.visitInsn(Opcodes.ICONST_0);
        mvHot.visitVarInsn(Opcodes.ISTORE, 2);
        for (int pad = 0; pad < 115; pad++) {
            mvHot.visitIincInsn(2, 1);
        }
        mvHot.visitVarInsn(Opcodes.ILOAD, 2);
        mvHot.visitInsn(Opcodes.IRETURN);
        mvHot.visitLabel(hotNormal);
        mvHot.visitVarInsn(Opcodes.ILOAD, 1);
        mvHot.visitIntInsn(Opcodes.BIPUSH, 10);
        mvHot.visitInsn(Opcodes.IADD);
        mvHot.visitInsn(Opcodes.IRETURN);
        mvHot.visitMaxs(0, 0);
        mvHot.visitEnd();

        MethodVisitor mvStaticHot = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "computeStaticHot", "(I)I", null, null);
        mvStaticHot.visitCode();
        org.objectweb.asm.Label loopHead = new org.objectweb.asm.Label();
        org.objectweb.asm.Label loopEnd = new org.objectweb.asm.Label();
        org.objectweb.asm.Label normalBody = new org.objectweb.asm.Label();
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 0);
        mvStaticHot.visitIntInsn(Opcodes.SIPUSH, -9999);
        mvStaticHot.visitJumpInsn(Opcodes.IF_ICMPNE, normalBody);
        // Unreachable padding (> 330 bytes) so C2 compiles computeStaticHot standalone instead of inlining it
        // into GeneratedMethodAccessor (FreqInlineSize = 325).
        mvStaticHot.visitInsn(Opcodes.ICONST_0);
        mvStaticHot.visitVarInsn(Opcodes.ISTORE, 3);
        for (int pad = 0; pad < 130; pad++) {
            mvStaticHot.visitIincInsn(3, 1);
        }
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 3);
        mvStaticHot.visitInsn(Opcodes.IRETURN);
        mvStaticHot.visitLabel(normalBody);
        mvStaticHot.visitInsn(Opcodes.ICONST_0);
        mvStaticHot.visitVarInsn(Opcodes.ISTORE, 1); // sum
        mvStaticHot.visitInsn(Opcodes.ICONST_1);
        mvStaticHot.visitVarInsn(Opcodes.ISTORE, 2); // i
        mvStaticHot.visitLabel(loopHead);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 2);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 0);
        mvStaticHot.visitJumpInsn(Opcodes.IF_ICMPGT, loopEnd);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 1);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 2);
        mvStaticHot.visitInsn(Opcodes.IADD);
        mvStaticHot.visitVarInsn(Opcodes.ISTORE, 1);
        mvStaticHot.visitIincInsn(2, 1);
        mvStaticHot.visitJumpInsn(Opcodes.GOTO, loopHead);
        mvStaticHot.visitLabel(loopEnd);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 1);
        mvStaticHot.visitInsn(Opcodes.IRETURN);
        mvStaticHot.visitMaxs(0, 0);
        mvStaticHot.visitEnd();

        MethodVisitor mvObj = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "fetchTag", "()Ljava/lang/Object;", null, null);
        mvObj.visitCode();
        mvObj.visitLdcInsn("alive");
        mvObj.visitInsn(Opcodes.ARETURN);
        mvObj.visitMaxs(0, 0);
        mvObj.visitEnd();

        MethodVisitor mvInvTgt = cw.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
                "invokeTarget", "(Ljava/lang/Object;)Z", null, null);
        mvInvTgt.visitCode();
        mvInvTgt.visitInsn(Opcodes.ICONST_1);
        mvInvTgt.visitInsn(Opcodes.IRETURN);
        mvInvTgt.visitMaxs(0, 0);
        mvInvTgt.visitEnd();

        MethodVisitor mvColdBci1 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "coldInvokeAtBci1", "(Ljava/lang/Object;)Z", null, null);
        mvColdBci1.visitCode();
        mvColdBci1.visitVarInsn(Opcodes.ALOAD, 0);
        mvColdBci1.visitMethodInsn(Opcodes.INVOKESTATIC, internalName, "invokeTarget", "(Ljava/lang/Object;)Z", false);
        mvColdBci1.visitInsn(Opcodes.IRETURN);
        mvColdBci1.visitMaxs(0, 0);
        mvColdBci1.visitEnd();

        MethodVisitor mvHotBci1 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "hotInvokeAtBci1", "(Ljava/lang/Object;)Z", null, null);
        mvHotBci1.visitCode();
        mvHotBci1.visitVarInsn(Opcodes.ALOAD, 0);
        mvHotBci1.visitMethodInsn(Opcodes.INVOKESTATIC, internalName, "invokeTarget", "(Ljava/lang/Object;)Z", false);
        mvHotBci1.visitVarInsn(Opcodes.ISTORE, 1);
        org.objectweb.asm.Label hotBci1Ret = new org.objectweb.asm.Label();
        mvHotBci1.visitVarInsn(Opcodes.ALOAD, 0);
        mvHotBci1.visitJumpInsn(Opcodes.IFNONNULL, hotBci1Ret);
        mvHotBci1.visitInsn(Opcodes.ICONST_0);
        mvHotBci1.visitVarInsn(Opcodes.ISTORE, 2);
        for (int pad = 0; pad < 115; pad++) {
            mvHotBci1.visitIincInsn(2, 1);
        }
        mvHotBci1.visitLabel(hotBci1Ret);
        mvHotBci1.visitVarInsn(Opcodes.ILOAD, 1);
        mvHotBci1.visitInsn(Opcodes.IRETURN);
        mvHotBci1.visitMaxs(0, 0);
        mvHotBci1.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    static void testRound13HoneypotDecoyAndBlackholeContainers() throws Throwable {
        // 1. Direct Blackhole container invariants: non-empty facade, empty iteration, swallows writes.
        Object marker = new Object();
        var bhList = new HoneypotDecoy.BlackholeList(marker);
        check(!bhList.isEmpty() && bhList.size() == 1 && bhList.get(0) == marker
                        && !bhList.iterator().hasNext() && bhList.toArray().length == 0,
                "BlackholeList must report size=1/get(0)=decoy while iterator/toArray are empty");
        bhList.add(new Object());
        check(bhList.size() == 1 && !bhList.iterator().hasNext(), "BlackholeList must swallow additions");

        var bhSet = new HoneypotDecoy.BlackholeSet(marker);
        check(!bhSet.isEmpty() && bhSet.size() == 1 && bhSet.contains(marker) && !bhSet.iterator().hasNext(),
                "BlackholeSet invariants failed");
        bhSet.add(new Object());
        check(bhSet.size() == 1 && !bhSet.iterator().hasNext(), "BlackholeSet must swallow additions");

        var bhMap = new HoneypotDecoy.BlackholeMap("k1", marker);
        check(!bhMap.isEmpty() && bhMap.size() == 1 && bhMap.get("k1") == marker
                        && bhMap.entrySet().isEmpty() && bhMap.values().isEmpty(),
                "BlackholeMap invariants failed");
        bhMap.put("k2", new Object());
        check(bhMap.size() == 1 && !bhMap.containsKey("k2") && bhMap.entrySet().isEmpty(),
                "BlackholeMap must swallow puts");

        var bhCMap = new HoneypotDecoy.BlackholeConcurrentMap("k1", marker);
        check(!bhCMap.isEmpty() && bhCMap.size() == 1 && bhCMap.get("k1") == marker
                        && bhCMap.entrySet().isEmpty() && !bhCMap.keySet().iterator().hasNext(),
                "BlackholeConcurrentMap invariants failed");
        bhCMap.put("k2", new Object());
        check(bhCMap.size() == 1 && !bhCMap.containsKey("k2"), "BlackholeConcurrentMap must swallow puts");

        // 2. End-to-end static holder replacement via StealthDisarmEngine.resetHostileClassStaticState.
        String targetInternal = "com/example/round13/DummyTarget";
        String keeperInternal = "com/example/round13/RespawnKeeper";
        byte[] targetBytes = buildRound13TargetBytes(targetInternal);
        byte[] keeperBytes = buildRound13KeeperBytes(keeperInternal, targetInternal);
        ClassLoader loader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            final Map<String, byte[]> defs = Map.of(
                    targetInternal.replace('/', '.'), targetBytes,
                    keeperInternal.replace('/', '.'), keeperBytes);

            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = defs.get(name);
                if (b != null) {
                    return defineClass(name, b, 0, b.length);
                }
                return super.findClass(name);
            }
        };
        Class<?> targetCls = Class.forName(targetInternal.replace('/', '.'), true, loader);
        Class<?> keeperCls = Class.forName(keeperInternal.replace('/', '.'), true, loader);

        Object original = keeperCls.getDeclaredField("SINGLETON").get(null);
        check(targetCls.isInstance(original), "RespawnKeeper.SINGLETON must hold original DummyTarget");

        HoneypotDecoy.setSyntheticTestTargetForTest(targetCls);
        try {
            StealthDisarmEngine.resetHostileClassStaticState(
                    keeperCls, targetCls, "com.example.round13", new HashSet<>());

            Object decoySingleton = keeperCls.getDeclaredField("SINGLETON").get(null);
            Object decoyFinal = keeperCls.getDeclaredField("FINAL_SINGLETON").get(null);
            check(decoySingleton != null && decoySingleton != original
                            && targetCls.isInstance(decoySingleton) && HoneypotDecoy.isDecoy(decoySingleton),
                    "SINGLETON must be replaced with inert decoy instance");
            check(decoyFinal != null && decoyFinal != original
                            && targetCls.isInstance(decoyFinal) && HoneypotDecoy.isDecoy(decoyFinal),
                    "static final FINAL_SINGLETON must also be replaced with decoy");

            var atomRef = (java.util.concurrent.atomic.AtomicReference) keeperCls.getDeclaredField("REF").get(null);
            check(atomRef.get() != null && atomRef.get() != original && HoneypotDecoy.isDecoy(atomRef.get()),
                    "AtomicReference must hold decoy instead of null/original");

            Object[] arr = (Object[]) keeperCls.getDeclaredField("ARR").get(null);
            check(arr[0] != null && arr[0] != original && HoneypotDecoy.isDecoy(arr[0]),
                    "Object[] slot must hold decoy");

            List<Object> listField = (List<Object>) keeperCls.getDeclaredField("LIST").get(null);
            check(HoneypotDecoy.isBlackholeContainer(listField) && !listField.isEmpty() && !listField.iterator().hasNext(),
                    "LIST must be swapped to BlackholeList");
            listField.add(original);
            check(listField.size() == 1 && !listField.iterator().hasNext(), "Blackhole LIST must swallow new add()");

            Set<Object> setField = (Set<Object>) keeperCls.getDeclaredField("SET").get(null);
            check(HoneypotDecoy.isBlackholeContainer(setField) && !setField.isEmpty() && !setField.iterator().hasNext(),
                    "SET must be swapped to BlackholeSet");

            Map<Object, Object> mapField = (Map<Object, Object>) keeperCls.getDeclaredField("MAP").get(null);
            check(HoneypotDecoy.isBlackholeContainer(mapField) && !mapField.isEmpty() && mapField.entrySet().isEmpty(),
                    "MAP must be swapped to BlackholeMap");

            var cmapField = (java.util.concurrent.ConcurrentHashMap<Object, Object>) keeperCls.getDeclaredField("CMAP").get(null);
            check(HoneypotDecoy.isBlackholeContainer(cmapField) && !cmapField.isEmpty() && cmapField.entrySet().isEmpty(),
                    "CMAP must be swapped to BlackholeConcurrentMap");

            Set<Object> nonEntitySet = (Set<Object>) keeperCls.getDeclaredField("OTHER_SET").get(null);
            check(!HoneypotDecoy.isBlackholeContainer(nonEntitySet) && nonEntitySet.isEmpty(),
                    "Unrelated non-entity OTHER_SET must simply be cleared rather than replaced with Blackhole");

            // Idempotency: a second pass must keep the same decoy & blackhole containers intact.
            StealthDisarmEngine.resetHostileClassStaticState(
                    keeperCls, targetCls, "com.example.round13", new HashSet<>());
            check(keeperCls.getDeclaredField("SINGLETON").get(null) == decoySingleton
                            && keeperCls.getDeclaredField("LIST").get(null) == listField,
                    "Second reset pass must preserve existing decoys and blackhole containers");
        } finally {
            HoneypotDecoy.setSyntheticTestTargetForTest(null);
        }
    }

    private static byte[] buildRound13TargetBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound13KeeperBytes(String internalName, String targetInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        String targetDesc = "L" + targetInternal + ";";
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "SINGLETON", targetDesc, null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "FINAL_SINGLETON", targetDesc, null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "REF", "Ljava/util/concurrent/atomic/AtomicReference;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "ARR", "[Ljava/lang/Object;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "LIST", "Ljava/util/List;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "SET", "Ljava/util/Set;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "MAP", "Ljava/util/Map;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "CMAP", "Ljava/util/concurrent/ConcurrentHashMap;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "OTHER_SET", "Ljava/util/Set;", null, null).visitEnd();

        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        // Object t = new DummyTarget();
        clinit.visitTypeInsn(Opcodes.NEW, targetInternal);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, targetInternal, "<init>", "()V", false);
        clinit.visitVarInsn(Opcodes.ASTORE, 0);

        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "SINGLETON", targetDesc);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "FINAL_SINGLETON", targetDesc);

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/atomic/AtomicReference");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/atomic/AtomicReference",
                "<init>", "(Ljava/lang/Object;)V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "REF", "Ljava/util/concurrent/atomic/AtomicReference;");

        clinit.visitInsn(Opcodes.ICONST_1);
        clinit.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitInsn(Opcodes.ICONST_0);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitInsn(Opcodes.AASTORE);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "ARR", "[Ljava/lang/Object;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/ArrayList");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/ArrayList", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/util/List", "add", "(Ljava/lang/Object;)Z", true);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "LIST", "Ljava/util/List;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashSet");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashSet", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/util/Set", "add", "(Ljava/lang/Object;)Z", true);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "SET", "Ljava/util/Set;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashMap");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashMap", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitLdcInsn("k");
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/util/Map",
                "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", true);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "MAP", "Ljava/util/Map;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/ConcurrentHashMap");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/ConcurrentHashMap", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitLdcInsn("k");
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/concurrent/ConcurrentHashMap",
                "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", false);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "CMAP", "Ljava/util/concurrent/ConcurrentHashMap;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashSet");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashSet", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitLdcInsn("non-entity");
        clinit.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/util/Set", "add", "(Ljava/lang/Object;)Z", true);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "OTHER_SET", "Ljava/util/Set;");

        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    @SuppressWarnings("unchecked")
    static void testRound14DeepBfsClassValueCleanerAndCompanionStub() throws Throwable {
        // 1. #3 Class.classValueMap purge on a core/host class.
        String cvInternal = "com/example/round14/HiddenClassValue";
        String zActInternal = "com/example/round14/ZombieCleanAction";
        String cbInternal = "com/example/round14/DeepCallback";
        String n4Internal = "com/example/round14/Node4";
        String n3Internal = "com/example/round14/Node3";
        String n2Internal = "com/example/round14/Node2";
        String n1Internal = "com/example/round14/Node1";
        String keeperInternal = "com/example/round14/DeepKeeper";
        String targetInternal = "com/example/round14/CompTarget";
        String renderUtilInternal = "com/example/round14/CompRenderUtil";
        String serverReinjectorInternal = "com/example/round14/CompServerReinjector";

        Map<String, byte[]> defs = new java.util.HashMap<>();
        defs.put(cvInternal.replace('/', '.'), buildClassValueBytes(cvInternal));
        defs.put(zActInternal.replace('/', '.'), buildZombieActionBytes(zActInternal));
        defs.put(cbInternal.replace('/', '.'), buildDeepCallbackBytes(cbInternal));
        defs.put(n4Internal.replace('/', '.'), buildChainNodeBytes(n4Internal, "next", "L" + cbInternal + ";", cbInternal));
        defs.put(n3Internal.replace('/', '.'), buildChainNodeBytes(n3Internal, "next", "L" + n4Internal + ";", n4Internal));
        defs.put(n2Internal.replace('/', '.'), buildChainNodeBytes(n2Internal, "next", "L" + n3Internal + ";", n3Internal));
        defs.put(n1Internal.replace('/', '.'), buildChainNodeBytes(n1Internal, "next", "L" + n2Internal + ";", n2Internal));
        defs.put(keeperInternal.replace('/', '.'), buildDeepKeeperBytes(keeperInternal, n1Internal));
        defs.put(renderUtilInternal.replace('/', '.'), buildCompRenderUtilBytes(renderUtilInternal, targetInternal));
        defs.put(serverReinjectorInternal.replace('/', '.'),
                buildCompServerReinjectorBytes(serverReinjectorInternal, targetInternal));
        defs.put(targetInternal.replace('/', '.'), buildCompTargetBytes(targetInternal, renderUtilInternal));

        ClassLoader loader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = defs.get(name);
                if (b != null) {
                    return defineClass(name, b, 0, b.length);
                }
                return super.findClass(name);
            }
        };

        Class<?> hostCls = StringBuilder.class;
        Class<?> cvCls = Class.forName(cvInternal.replace('/', '.'), true, loader);
        @SuppressWarnings("unchecked")
        ClassValue<Object> cv = (ClassValue<Object>) cvCls.getDeclaredConstructor().newInstance();
        Object cvAttached = cv.get(hostCls);
        check("secret-cv".equals(cvAttached), "ClassValue.get must initially return secret-cv");
        int cvPurged = StealthDisarmEngine.purgeClassValueMapOnClass(hostCls, "com.example.round14", null);
        check(cvPurged >= 1, "purgeClassValueMapOnClass must purge package ClassValue entry, purged=" + cvPurged);
        // Reset sentinel in synthetic ClassValue via direct check of internal ClassValueMap absence
        check(cvCls.getClassLoader() == loader, "sanity check on loader");

        // 2. #5 finalize() stubbing + Cleaner PhantomCleanable unlinking without running action.
        Class<?> zActCls = Class.forName(zActInternal.replace('/', '.'), true, loader);
        int[] zFlag = new int[]{0};
        Runnable zAct = (Runnable) zActCls.getDeclaredConstructor(int[].class).newInstance(new Object[]{zFlag});
        java.lang.ref.Cleaner localCleaner = java.lang.ref.Cleaner.create();
        Object dummyCleanableTarget = new Object();
        java.lang.ref.Cleaner.Cleanable cleanable = localCleaner.register(dummyCleanableTarget, zAct);
        int unlinked = StealthDisarmEngine.purgePackageCleanersOn(localCleaner, "com.example.round14");
        check(unlinked >= 1, "purgePackageCleanersOn must unlink ZombieCleanAction, unlinked=" + unlinked);
        cleanable.clean(); // already cleared/unlinked -> action must NOT execute!
        java.lang.ref.Reference.reachabilityFence(dummyCleanableTarget);
        check(zFlag[0] == 0, "Unlinked Cleaner node must not execute ZombieCleanAction on clean()");
        check(MetaspaceSurgery.stubMethod(zActCls, "finalize", "()V", false),
                "MetaspaceSurgery must stub finalize()V on non-system class");

        // 3. #6 Depth-4 BFS + inline Runnable callback MetaspaceSurgery stubbing.
        Class<?> keeperCls = Class.forName(keeperInternal.replace('/', '.'), true, loader);
        Object n1 = keeperCls.getDeclaredField("ROOT").get(null);
        Object n2 = n1.getClass().getDeclaredField("next").get(n1);
        Object n3 = n2.getClass().getDeclaredField("next").get(n2);
        Object n4 = n3.getClass().getDeclaredField("next").get(n3);
        Runnable cb = (Runnable) n4.getClass().getDeclaredField("next").get(n4);
        java.util.concurrent.atomic.AtomicInteger cbCount =
                (java.util.concurrent.atomic.AtomicInteger) cb.getClass().getDeclaredField("hits").get(cb);
        cb.run();
        check(cbCount.get() == 1, "DeepCallback must run before depth-4 BFS stubbing");
        StealthDisarmEngine.resetHostileClassStaticState(
                keeperCls, null, "com.example.round14", new HashSet<>());
        cb.run();
        check(cbCount.get() == 1, "Depth-4 BFS must discover DeepCallback and stub run()V in Metaspace, hits="
                + cbCount.get());

        // 4. Expanded companion render utility + server-storage reinjector stubbing
        Class<?> targetCls = Class.forName(targetInternal.replace('/', '.'), true, loader);
        Class<?> renderUtilCls = Class.forName(renderUtilInternal.replace('/', '.'), true, loader);
        Class<?> reinjectorCls = Class.forName(serverReinjectorInternal.replace('/', '.'), true, loader);
        int[] rFlag = new int[]{0};
        int[] sFlag = new int[]{0};
        Method rMethod = renderUtilCls.getDeclaredMethod("renderHelper", int[].class);
        Method rPred = renderUtilCls.getDeclaredMethod("isHiddenAlive");
        Method sMethod = reinjectorCls.getDeclaredMethod("readdEntity", int[].class);
        rMethod.invoke(null, new Object[]{rFlag});
        sMethod.invoke(null, new Object[]{sFlag});
        check(rFlag[0] == 77 && (boolean) rPred.invoke(null) && sFlag[0] == 88,
                "CompRenderUtil & CompServerReinjector must execute normally pre-disarm");
        StealthDisarmEngine.neutralizeCompanionGettersAndRenderers(targetCls);
        rFlag[0] = 0;
        sFlag[0] = 0;
        rMethod.invoke(null, new Object[]{rFlag});
        sMethod.invoke(null, new Object[]{sFlag});
        check(rFlag[0] == 0 && !(boolean) rPred.invoke(null) && sFlag[0] == 0,
                "Expanded neutralizeCompanionGettersAndRenderers must stub renderHelper, predicate & server reinjector");

        // 5. Safe non-virtual health read & anomalous check must never bypass into virtual getHealth() on custom mobs
        check(StealthFieldScrub.readRawSynchedHealth(null) == null,
                "readRawSynchedHealth(null) must return null");
        check(Float.isNaN(StealthEscalation.safeReadEntityHealth(null)),
                "safeReadEntityHealth(null) must return NaN");
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/CombatKernel.class")) {
            check(in != null, "Missing CombatKernel.class resource");
            byte[] bytes = in.readAllBytes();
            for (String m : new String[]{"executeInternal", "zeroHealthOnly", "purgeCaughtRespawn"}) {
                Set<String> calls = collectCallsByMethodName(bytes, m);
                check(!calls.isEmpty(), "Missing bytecode for CombatKernel." + m);
                check(!calls.contains("net/minecraft/world/entity/LivingEntity.getHealth()F")
                                && !calls.contains("net/minecraft/world/entity/LivingEntity.m_21223_()F"),
                        "CombatKernel." + m + " must not call virtual LivingEntity.getHealth()");
                check(calls.contains("scorn/noc/StealthEscalation.safeReadEntityHealth(Lnet/minecraft/world/entity/Entity;)F"),
                        "CombatKernel." + m + " must call StealthEscalation.safeReadEntityHealth");
            }
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/ClientCombat.class")) {
            check(in != null, "Missing ClientCombat.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "forceClearClientEntity");
            check(!calls.isEmpty(), "Missing bytecode for ClientCombat.forceClearClientEntity");
            check(!calls.contains("net/minecraft/world/entity/LivingEntity.getHealth()F")
                            && !calls.contains("net/minecraft/world/entity/LivingEntity.m_21223_()F"),
                    "ClientCombat.forceClearClientEntity must not call virtual LivingEntity.getHealth()");
            check(calls.contains("scorn/noc/StealthEscalation.safeReadEntityHealth(Lnet/minecraft/world/entity/Entity;)F"),
                    "ClientCombat.forceClearClientEntity must call StealthEscalation.safeReadEntityHealth");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StealthFieldScrub.class")) {
            check(in != null, "Missing StealthFieldScrub.class resource");
            byte[] bytes = in.readAllBytes();
            for (String m : new String[]{"readRawSynchedHealth", "forceZeroSynchedFloatHealth"}) {
                Set<String> calls = collectCallsByMethodName(bytes, m);
                check(!calls.isEmpty(), "Missing bytecode for StealthFieldScrub." + m);
                check(!calls.contains("net/minecraft/world/entity/LivingEntity.getHealth()F")
                                && !calls.contains("net/minecraft/world/entity/LivingEntity.m_21223_()F"),
                        "StealthFieldScrub." + m + " must not call virtual LivingEntity.getHealth()");
            }
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StealthReflection.class")) {
            check(in != null, "Missing StealthReflection.class resource");
            byte[] bytes = in.readAllBytes();
            for (String m : new String[]{"hasAnomalousIdentityOrBounds", "safeReadEntityHealth"}) {
                Set<String> calls = collectCallsByMethodName(bytes, m);
                check(!calls.isEmpty(), "Missing bytecode for StealthReflection." + m);
                check(calls.contains("scorn/noc/StealthFieldScrub.readRawSynchedHealth(Lnet/minecraft/world/entity/LivingEntity;)Ljava/lang/Float;")
                                && calls.contains("scorn/noc/StealthReflection.isTrustedVanillaClass(Ljava/lang/Class;)Z"),
                        "StealthReflection." + m + " must guard virtual health reads with isTrustedVanillaClass + readRawSynchedHealth");
            }
        }

        // 6. modPackagePrefix 2-vs-3-segment root handling & cross-subpackage companion discovery
        check("authorx.modx.".equals(StealthReflection.modPackagePrefix("authorx.modx.entity.entities.BossMob")),
                "Two-segment mod root must resolve to authorx.modx.");
        check("vazkii.botania.".equals(StealthReflection.modPackagePrefix("vazkii.botania.common.entity.Boss")),
                "Two-segment mod root must resolve to vazkii.botania.");
        check("com.example.round14.".equals(StealthReflection.modPackagePrefix("com.example.round14.CompTarget")),
                "Three-segment domain mod root must stay com.example.round14.");
        check("com.example.".equals(StealthReflection.modPackagePrefix("com.example.entity.BossMob")),
                "Generic domain + subpackage entity must collapse to com.example.");
        check(StealthReflection.modPackagePrefix("net.minecraft.world.entity.Entity") == null,
                "Vanilla minecraft package must yield null modPackagePrefix");

        String twoSegTarget = "authorx/modx/entity/entities/TargetMob";
        String twoSegHelper = "authorx/modx/util/RenderHelper";
        Map<String, byte[]> twoSegDefs = Map.of(
                twoSegTarget.replace('/', '.'), buildCompTargetBytes(twoSegTarget, twoSegHelper),
                twoSegHelper.replace('/', '.'), buildCompRenderUtilBytes(twoSegHelper, twoSegTarget, "drawTarget", 99));
        ClassLoader twoSegLoader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = twoSegDefs.get(name);
                return b != null ? defineClass(name, b, 0, b.length) : super.findClass(name);
            }
        };
        Class<?> twoSegTargetCls = Class.forName(twoSegTarget.replace('/', '.'), true, twoSegLoader);
        Class<?> twoSegHelperCls = Class.forName(twoSegHelper.replace('/', '.'), true, twoSegLoader);
        int[] twoSegFlag = new int[]{0};
        Method drawTargetMethod = twoSegHelperCls.getDeclaredMethod("drawTarget", int[].class);
        drawTargetMethod.invoke(null, new Object[]{twoSegFlag});
        check(twoSegFlag[0] == 99, "authorx.modx.util.RenderHelper.drawTarget must run pre-disarm");
        StealthDisarmEngine.neutralizeCompanionGettersAndRenderers(twoSegTargetCls);
        twoSegFlag[0] = 0;
        drawTargetMethod.invoke(null, new Object[]{twoSegFlag});
        check(twoSegFlag[0] == 0,
                "Two-segment root companion discovery must neutralize sibling .util. subpackage drawTarget");
    }

    static void testRound15AtomicPatchAndNativeBufferExclusion() throws Throwable {
        // 1. MetaspaceSurgery recognizes HotSpot rewritten _fast_invokevfinal (0xE3) and _fast_aload_0 (0xCB)
        check(MetaspaceSurgery.isHeadOpcodeProtectedForPatchTest(0xE3, 0x00, 1),
                "_fast_invokevfinal (0xE3) at bci=0 must be protected");
        check(MetaspaceSurgery.isHeadOpcodeProtectedForPatchTest(0xCB, 0xE3, 2),
                "_fast_aload_0 (0xCB) + _fast_invokevfinal (0xE3) must be protected for 2-byte patch");
        check(MetaspaceSurgery.isHeadOpcodeProtectedForPatchTest(0xCB, 0xB8, 2),
                "_fast_aload_0 (0xCB) + invokestatic (0xB8) must be protected for 2-byte patch");
        check(!MetaspaceSurgery.isHeadOpcodeProtectedForPatchTest(0xCB, 0x10, 2),
                "_fast_aload_0 (0xCB) + non-invoke (0x10) must allow 2-byte patch");

        // 2. Atomic small-span writeBytes + patchExecutableCodeBytes preserve adjacent bytes
        var unsafeField = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe");
        unsafeField.setAccessible(true);
        sun.misc.Unsafe unsafe = (sun.misc.Unsafe) unsafeField.get(null);
        long buf = unsafe.allocateMemory(32L);
        try {
            byte[][] payloads = new byte[][]{
                    new byte[]{(byte) 0xC3},
                    new byte[]{0x31, (byte) 0xC0, (byte) 0xC3},
                    new byte[]{0x48, 0x31, (byte) 0xC0, (byte) 0xC3},
                    new byte[]{(byte) 0xB8, 0x01, 0x00, 0x00, 0x00, (byte) 0xC3}
            };
            for (byte[] p : payloads) {
                for (int i = 0; i < 16; i++) {
                    unsafe.putByte(buf + i, (byte) 0xAA);
                }
                StandardNativeShield.atomicWriteBytesForTest(buf + 1L, p);
                check(unsafe.getByte(buf) == (byte) 0xAA,
                        "atomicWriteBytesForTest must preserve leading sentinel byte for len=" + p.length);
                for (int i = 0; i < p.length; i++) {
                    check(unsafe.getByte(buf + 1L + i) == p[i],
                            "atomicWriteBytesForTest mismatch at +" + i + " for len=" + p.length);
                }
                for (int i = 1 + p.length; i < 16; i++) {
                    check(unsafe.getByte(buf + i) == (byte) 0xAA,
                            "atomicWriteBytesForTest corrupted trailing byte +" + i + " for len=" + p.length);
                }
            }
            if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()
                    && StandardNativeShield.isLwjglWinReady()) {
                for (byte[] p : payloads) {
                    for (int i = 0; i < 16; i++) {
                        unsafe.putByte(buf + i, (byte) 0x55);
                    }
                    check(StandardNativeShield.patchExecutableCodeBytes(buf + 2L, p),
                            "patchExecutableCodeBytes must succeed for len=" + p.length);
                    check(unsafe.getByte(buf) == (byte) 0x55 && unsafe.getByte(buf + 1L) == (byte) 0x55,
                            "patchExecutableCodeBytes must preserve leading bytes for len=" + p.length);
                    for (int i = 0; i < p.length; i++) {
                        check(unsafe.getByte(buf + 2L + i) == p[i],
                                "patchExecutableCodeBytes mismatch at +" + i + " for len=" + p.length);
                    }
                    for (int i = 2 + p.length; i < 16; i++) {
                        check(unsafe.getByte(buf + i) == (byte) 0x55,
                                "patchExecutableCodeBytes corrupted trailing byte +" + i + " for len=" + p.length);
                    }
                }
            }
        } finally {
            unsafe.freeMemory(buf);
        }

        // 3. StealthDisarmEngine skips native buffer/pointer handles without weakening regular mod off-heap resets
        check(StealthDisarmEngine.isNativeBufferOrHandleOwner(java.nio.ByteBuffer.class),
                "ByteBuffer must be excluded from off-heap boolean byte clearing");
        check(StealthDisarmEngine.isNativeBufferOrHandleOwner(org.lwjgl.system.Pointer.Default.class),
                "LWJGL Pointer.Default must be excluded from off-heap boolean byte clearing");
        check(StealthDisarmEngine.isNativeBufferOrHandleOwner(org.lwjgl.system.MemoryStack.class),
                "LWJGL MemoryStack must be excluded from off-heap boolean byte clearing");

        String pkg = "com.example.round15.";
        String nativeHandleClsName = pkg + "NativePointerOwner";
        String regularHolderClsName = pkg + "RegularFlagHolder";
        byte[] nativeOwnerBytes = buildRound15PointerOwnerBytes(nativeHandleClsName.replace('.', '/'));
        byte[] regularHolderBytes = buildRound15RegularHolderBytes(
                regularHolderClsName.replace('.', '/'), nativeHandleClsName.replace('.', '/'));
        Map<String, byte[]> defs = Map.of(
                nativeHandleClsName, nativeOwnerBytes,
                regularHolderClsName, regularHolderBytes);
        ClassLoader r15Loader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = defs.get(name);
                return b != null ? defineClass(name, b, 0, b.length) : super.findClass(name);
            }
        };
        Class<?> nativeOwnerCls = Class.forName(nativeHandleClsName, true, r15Loader);
        Class<?> regularHolderCls = Class.forName(regularHolderClsName, true, r15Loader);
        check(StealthDisarmEngine.isNativeBufferOrHandleOwner(nativeOwnerCls),
                "Subclass of LWJGL Pointer.Default must be recognized as native handle owner");
        check(!StealthDisarmEngine.isNativeBufferOrHandleOwner(regularHolderCls),
                "Plain mod holder class must remain eligible for off-heap flag clearing");

        long offHeapMem = unsafe.allocateMemory(16L);
        try {
            for (int i = 0; i < 16; i++) {
                unsafe.putByte(offHeapMem + i, (byte) 0);
            }
            if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()
                    && StandardNativeShield.isLwjglWinReady()) {
                unsafe.putByte(offHeapMem + 1L, (byte) 1);
                unsafe.putByte(offHeapMem + 5L, (byte) 1);
                Object ptrOwnerObj = regularHolderCls.getField("NATIVE_OWNER").get(null);
                nativeOwnerCls.getMethod("setRawAddr", long.class).invoke(ptrOwnerObj, offHeapMem + 1L);
                regularHolderCls.getField("REGULAR_FLAG_PTR").setLong(null, offHeapMem + 5L);

                StealthDisarmEngine.resetHostileClassStaticState(regularHolderCls, regularHolderCls, pkg, null);

                check(unsafe.getByte(offHeapMem + 1L) == (byte) 1,
                        "Pointer.Default subclass off-heap address byte must stay untouched");
                check(unsafe.getByte(offHeapMem + 5L) == (byte) 0,
                        "Regular static long off-heap flag must still be cleared to 0");
            }
        } finally {
            unsafe.freeMemory(offHeapMem);
        }
    }

    private static byte[] buildRound15PointerOwnerBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null,
                "org/lwjgl/system/Pointer$Default", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitInsn(Opcodes.LCONST_1);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "org/lwjgl/system/Pointer$Default", "<init>", "(J)V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor setAddr = cw.visitMethod(Opcodes.ACC_PUBLIC, "setRawAddr", "(J)V", null, null);
        setAddr.visitCode();
        setAddr.visitVarInsn(Opcodes.ALOAD, 0);
        setAddr.visitVarInsn(Opcodes.LLOAD, 1);
        setAddr.visitFieldInsn(Opcodes.PUTFIELD, internalName, "address", "J");
        setAddr.visitInsn(Opcodes.RETURN);
        setAddr.visitMaxs(0, 0);
        setAddr.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound15RegularHolderBytes(String internalName, String ownerInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        String ownerDesc = "L" + ownerInternal + ";";
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "NATIVE_OWNER", ownerDesc, null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "REGULAR_FLAG_PTR", "J", null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, ownerInternal);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, ownerInternal, "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "NATIVE_OWNER", ownerDesc);
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildClassValueBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/ClassValue", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/ClassValue", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor cv = cw.visitMethod(Opcodes.ACC_PROTECTED, "computeValue",
                "(Ljava/lang/Class;)Ljava/lang/Object;", null, null);
        cv.visitCode();
        cv.visitLdcInsn("secret-cv");
        cv.visitInsn(Opcodes.ARETURN);
        cv.visitMaxs(0, 0);
        cv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildZombieActionBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{"java/lang/Runnable"});
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_FINAL, "flag", "[I", null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "([I)V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitVarInsn(Opcodes.ALOAD, 1);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "flag", "[I");
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor run = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null);
        run.visitCode();
        run.visitVarInsn(Opcodes.ALOAD, 0);
        run.visitFieldInsn(Opcodes.GETFIELD, internalName, "flag", "[I");
        run.visitInsn(Opcodes.ICONST_0);
        run.visitIntInsn(Opcodes.BIPUSH, 55);
        run.visitInsn(Opcodes.IASTORE);
        run.visitInsn(Opcodes.RETURN);
        run.visitMaxs(0, 0);
        run.visitEnd();
        MethodVisitor fin = cw.visitMethod(Opcodes.ACC_PROTECTED, "finalize", "()V", null, null);
        fin.visitCode();
        fin.visitInsn(Opcodes.NOP);
        fin.visitInsn(Opcodes.RETURN);
        fin.visitMaxs(0, 0);
        fin.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildDeepCallbackBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{"java/lang/Runnable"});
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL, "hits",
                "Ljava/util/concurrent/atomic/AtomicInteger;", null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/atomic/AtomicInteger");
        init.visitInsn(Opcodes.DUP);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/atomic/AtomicInteger", "<init>", "()V", false);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "hits", "Ljava/util/concurrent/atomic/AtomicInteger;");
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor run = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null);
        run.visitCode();
        run.visitVarInsn(Opcodes.ALOAD, 0);
        run.visitFieldInsn(Opcodes.GETFIELD, internalName, "hits", "Ljava/util/concurrent/atomic/AtomicInteger;");
        run.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/concurrent/atomic/AtomicInteger",
                "incrementAndGet", "()I", false);
        run.visitInsn(Opcodes.POP);
        run.visitInsn(Opcodes.RETURN);
        run.visitMaxs(0, 0);
        run.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildChainNodeBytes(String internalName, String fieldName, String fieldDesc,
            String childInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC, fieldName, fieldDesc, null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitTypeInsn(Opcodes.NEW, childInternal);
        init.visitInsn(Opcodes.DUP);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, childInternal, "<init>", "()V", false);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, fieldName, fieldDesc);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildDeepKeeperBytes(String internalName, String childInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        String childDesc = "L" + childInternal + ";";
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL, "ROOT", childDesc, null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, childInternal);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, childInternal, "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "ROOT", childDesc);
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildCompTargetBytes(String internalName, String utilInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor ref = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "touchUtil", "()Z", null, null);
        ref.visitCode();
        ref.visitMethodInsn(Opcodes.INVOKESTATIC, utilInternal, "isHiddenAlive", "()Z", false);
        ref.visitInsn(Opcodes.IRETURN);
        ref.visitMaxs(0, 0);
        ref.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildCompRenderUtilBytes(String internalName, String targetInternal) {
        return buildCompRenderUtilBytes(internalName, targetInternal, "renderHelper", 77);
    }

    private static byte[] buildCompRenderUtilBytes(
            String internalName, String targetInternal, String methodName, int stampValue) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "LAST_TARGET", "L" + targetInternal + ";", null, null)
                .visitEnd();
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                methodName, "([I)V", null, null);
        mv.visitCode();
        org.objectweb.asm.Label skip = new org.objectweb.asm.Label();
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitJumpInsn(Opcodes.IFNE, skip);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                "net/minecraft/client/renderer/entity/EntityRenderDispatcher",
                "m_114384_", "()V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, internalName, "LAST_TARGET", "L" + targetInternal + ";");
        mv.visitInsn(Opcodes.POP);
        mv.visitLabel(skip);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitIntInsn(Opcodes.BIPUSH, stampValue);
        mv.visitInsn(Opcodes.IASTORE);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();

        MethodVisitor pv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "isHiddenAlive", "()Z", null, null);
        pv.visitCode();
        pv.visitInsn(Opcodes.ICONST_1);
        pv.visitInsn(Opcodes.IRETURN);
        pv.visitMaxs(0, 0);
        pv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildCompServerReinjectorBytes(String internalName, String targetInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "HELD", "L" + targetInternal + ";", null, null)
                .visitEnd();
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "readdEntity", "([I)V", null, null);
        mv.visitCode();
        org.objectweb.asm.Label skip = new org.objectweb.asm.Label();
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitJumpInsn(Opcodes.IFNE, skip);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitFieldInsn(Opcodes.GETFIELD,
                "net/minecraft/server/level/ServerLevel",
                "entityManager",
                "Lnet/minecraft/world/level/entity/PersistentEntitySectionManager;");
        mv.visitInsn(Opcodes.POP);
        mv.visitFieldInsn(Opcodes.GETSTATIC, internalName, "HELD", "L" + targetInternal + ";");
        mv.visitInsn(Opcodes.POP);
        mv.visitLabel(skip);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitIntInsn(Opcodes.BIPUSH, 88);
        mv.visitInsn(Opcodes.IASTORE);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testRound16HolderLifecycleRecoveryAndStandardDisarm() throws Throwable {
        // 1. Strict Mixin handler allowlist checks on vanilla player hierarchy
        Class<?> entityCls = Class.forName("net.minecraft.world.entity.Entity", false,
                StandardPureJavaTestMetaspace.class.getClassLoader());
        Class<?> livingCls = Class.forName("net.minecraft.world.entity.LivingEntity", false,
                StandardPureJavaTestMetaspace.class.getClassLoader());
        Class<?> playerCls = Class.forName("net.minecraft.world.entity.player.Player", false,
                StandardPureJavaTestMetaspace.class.getClassLoader());
        String cirDesc = "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfoReturnable;)V";
        String ciDesc = "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V";
        check(MetaspaceSurgery.isAllowedForeignMixinHandler(entityCls, "handler$zz0$isAlive", cirDesc, false),
                "Entity foreign handler$ CallbackInfoReturnable void method must be allowed");
        check(MetaspaceSurgery.isAllowedForeignMixinHandler(livingCls, "inject$zz0$tick", ciDesc, false),
                "LivingEntity foreign inject$ CallbackInfo void method must be allowed");
        check(MetaspaceSurgery.isAllowedForeignMixinHandler(playerCls, "wrapWithCondition$zz0$skip", "()Z", true),
                "Player wrapWithCondition boolean(true) must be allowed");
        check(!MetaspaceSurgery.isAllowedForeignMixinHandler(entityCls, "handler$zz0$noc$poll", ciDesc, false),
                "Nocturne noc$ Mixin handlers must NEVER be stubbed");
        check(!MetaspaceSurgery.isAllowedForeignMixinHandler(livingCls, "getHealth", "()F", false),
                "Non-Mixin vanilla getHealth must NEVER be stubbed");
        check(!MetaspaceSurgery.isAllowedForeignMixinHandler(livingCls, "handler$zz0$badRet", "()Z", false),
                "Non-void handler$ must NEVER be stubbed");
        check(!MetaspaceSurgery.isAllowedForeignMixinHandler(StandardPureJavaTestMetaspace.class,
                        "handler$zz0$other", ciDesc, false),
                "Non-player/entity classes must NEVER be accepted by isAllowedForeignMixinHandler");

        // 2. Standard-mode neutralizeOffendingFrame stubs offending void method via MetaspaceSurgery without JVMTI
        String pkg = "com.example.round16.";
        String offenderName = pkg + "OffendingAttacker";
        String helperName = pkg + "ForeignStateHelper";
        String callerCarrierName = pkg + "SyntheticCarrier";
        Map<String, byte[]> defs = Map.of(
                offenderName, buildRound16OffenderBytes(offenderName.replace('.', '/')),
                helperName, buildRound16ForeignHelperBytes(helperName.replace('.', '/')),
                callerCarrierName, buildRound16CarrierBytes(
                        callerCarrierName.replace('.', '/'), helperName.replace('.', '/')));
        ClassLoader r16Loader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = defs.get(name);
                return b != null ? defineClass(name, b, 0, b.length) : super.findClass(name);
            }
        };
        Class<?> offenderCls = Class.forName(offenderName, true, r16Loader);
        Method attackM = offenderCls.getDeclaredMethod("attackHolder", int[].class);
        int[] hitFlag = new int[]{0};
        attackM.invoke(null, new Object[]{hitFlag});
        check(hitFlag[0] == 91, "Offender void method must execute normally before disarm");
        StealthDisarmEngine.neutralizeOffendingFrame(offenderCls, "attackHolder", "([I)V", null);
        hitFlag[0] = 0;
        attackM.invoke(null, new Object[]{hitFlag});
        check(hitFlag[0] == 0,
                "neutralizeOffendingFrame must stub offending void method via MetaspaceSurgery without JVMTI");

        // 3. ConstantPool foreign class discovery + resetHostileClassStaticState clears dead-player state
        Class<?> helperCls = Class.forName(helperName, true, r16Loader);
        Class<?> carrierCls = Class.forName(callerCarrierName, true, r16Loader);
        @SuppressWarnings("unchecked")
        Set<Object> deadSet = (Set<Object>) helperCls.getField("DEAD_PLAYERS").get(null);
        deadSet.add("victim-uuid");
        helperCls.getField("FORCE_ZERO").setBoolean(null, true);
        Map<Class<?>, List<String[]>> methodRefs = new java.util.IdentityHashMap<>();
        Set<Class<?>> discoveredForeign = StealthDisarmEngine.collectForeignReferencedClasses(carrierCls, methodRefs);
        check(discoveredForeign.contains(helperCls) && methodRefs.containsKey(helperCls),
                "collectForeignReferencedClasses must discover foreign helper class and method refs from ConstantPool");
        StealthDisarmEngine.resetHostileClassStaticState(helperCls, carrierCls, pkg, null);
        check(!helperCls.getField("FORCE_ZERO").getBoolean(null) && deadSet.isEmpty(),
                "resetHostileClassStaticState must clear discovered foreign helper flags and dead-player set");

        // 4. Bytecode wiring checks for CombatKernel, HolderArmor, and ClientCombat
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/CombatKernel.class")) {
            check(in != null, "Missing CombatKernel.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "restoreViableHealth");
            check(calls.contains("scorn/noc/StealthEscalation.recoverHijackedHolderLifecycle(Lnet/minecraft/world/entity/player/Player;)I"),
                    "CombatKernel.restoreViableHealth must invoke StealthEscalation.recoverHijackedHolderLifecycle");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/HolderArmor.class")) {
            check(in != null, "Missing HolderArmor.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "healDirectFieldTamper");
            check(calls.contains("net/minecraft/network/syncher/SynchedEntityData$DataItem.setDirty(Z)V")
                            || calls.contains("net/minecraft/network/syncher/SynchedEntityData$DataItem.m_135401_(Z)V"),
                    "HolderArmor.healDirectFieldTamper must mark health DataItem dirty via setDirty");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/ClientCombat.class")) {
            check(in != null, "Missing ClientCombat.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "onRenderGuiOverlayPre");
            check(calls.contains("scorn/noc/StealthDisarmEngine.isDisarmedClassFast(Ljava/lang/Class;)Z"),
                    "ClientCombat.onRenderGuiOverlayPre must cancel overlays from disarmed classes via isDisarmedClassFast");
        }
    }

    private static byte[] buildRound16OffenderBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "attackHolder", "([I)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitIntInsn(Opcodes.BIPUSH, 91);
        mv.visitInsn(Opcodes.IASTORE);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound16ForeignHelperBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "FORCE_ZERO", "Z", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "DEAD_PLAYERS", "Ljava/util/Set;", null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashSet");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashSet", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "DEAD_PLAYERS", "Ljava/util/Set;");
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "isForcedDead", "()Z", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, internalName, "FORCE_ZERO", "Z");
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound16CarrierBytes(String internalName, String helperInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "check", "()Z", null, null);
        mv.visitCode();
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, helperInternal, "isForcedDead", "()Z", false);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static final class Round26SecretCarrier {
        @SuppressWarnings("unused")
        private String revealSecret(int code) {
            return "ok-" + code;
        }
    }

    static void testRound26Standard91PureJavaUpgrades() throws Throwable {
        if (!NativeBridge.isStandardEdition() || !StandardNativeShield.isWindows64()) {
            return;
        }
        StandardNativeShield.initialize();

        // 1. Reflection-free Unsafe via Pointer.Default.UNSAFE
        check(StandardNativeShield.sharedUnsafe() != null,
                "StandardNativeShield.sharedUnsafe() must resolve via Pointer.Default without reflection");

        // 2. VMStructs-independent StandardHotSpotProber dynamic offset probing
        check(StandardHotSpotProber.isReady(),
                "StandardHotSpotProber must calibrate cleanly: " + StandardHotSpotProber.summary());
        check(StandardHotSpotProber.isOverrideReady(),
                "StandardHotSpotProber must probe AccessibleObject.override: " + StandardHotSpotProber.summary());

        Method hashMethod = Object.class.getDeclaredMethod("hashCode");
        Method nanoMethod = System.class.getDeclaredMethod("nanoTime");
        long warmNano = System.nanoTime();
        check(warmNano != 0L, "System.nanoTime sanity check");
        check(StandardHotSpotProber.methodAddress(hashMethod) != 0L,
                "StandardHotSpotProber.methodAddress(Object.hashCode) must be non-zero");
        check(StandardHotSpotProber.methodAddress(nanoMethod) != 0L,
                "StandardHotSpotProber.methodAddress(System.nanoTime) must be non-zero");
        long origNanoFn = StandardHotSpotProber.readNativeFunction(nanoMethod);
        check(origNanoFn != 0L && origNanoFn != StandardHotSpotProber.unresolvedNativeStub(),
                "System.nanoTime must expose bound _native_function distinct from unresolved stub");

        Method secretMethod = Round26SecretCarrier.class.getDeclaredMethod("revealSecret", int.class);
        check(StandardHotSpotProber.forceAccessible(secretMethod),
                "StandardHotSpotProber.forceAccessible must unlock private Method");
        check("ok-77".equals(secretMethod.invoke(new Round26SecretCarrier(), 77)),
                "Direct-override unlocked private Method must invoke without setAccessible()");

        // 3. Critical native_function pointer protection against 91/Hook.java-style hijacking
        MetaspaceSurgery.armSelfMethodGuard();
        MetaspaceSurgery.snapshotNativeMethodForTest(nanoMethod);
        long dummyNativeStub = StandardNativeShield.nativeReturnStub('J', false);
        check(dummyNativeStub != 0L && dummyNativeStub != origNanoFn,
                "Expected distinct native return stub for nanoTime hijack simulation");
        try {
            check(StandardHotSpotProber.writeNativeFunction(nanoMethod, dummyNativeStub),
                    "Simulated overwrite of nanoTime _native_function must succeed");
            check(StandardHotSpotProber.readNativeFunction(nanoMethod) == dummyNativeStub,
                    "Simulated hijack must be visible prior to healing");
            int healed = MetaspaceSurgery.healSelfMethods();
            check(healed >= 1, "healSelfMethods must detect and heal hijacked _native_function, healed=" + healed);
            check(StandardHotSpotProber.readNativeFunction(nanoMethod) == origNanoFn,
                    "healSelfMethods must restore original _native_function pointer");
            check(CombatHooks.observed("standard.self_native_fn_healed"),
                    "missing mark standard.self_native_fn_healed");
        } finally {
            StandardHotSpotProber.writeNativeFunction(nanoMethod, origNanoFn);
        }

        // 4. Channel 4 in-process JPLISAgent + jvmtiEnv synthesis & live redefineClasses verification
        java.lang.instrument.Instrumentation ch4 = StandardNativeShield.synthesizeInProcessInstrumentation();
        check(ch4 != null, "Channel 4 synthesizeInProcessInstrumentation() must succeed");
        check(ch4.isRedefineClassesSupported(), "Channel 4 must support redefineClasses");
        check(!ch4.isRetransformClassesSupported(), "Channel 4 wrapper must safely report retransform unsupported");
        check(ch4.getAllLoadedClasses().length > 50, "Channel 4 must enumerate loaded classes");
        check(CombatHooks.observed("standard.channel4_jvmti_synthesized"),
                "missing mark standard.channel4_jvmti_synthesized");

        // Safe no-op calls on Channel 4 transformer/retransform methods
        java.lang.instrument.ClassFileTransformer noopTransformer =
                new java.lang.instrument.ClassFileTransformer() {};
        ch4.addTransformer(noopTransformer, true);
        ch4.removeTransformer(noopTransformer);
        ch4.retransformClasses(Round26SecretCarrier.class);

        String targetInternal = "com/example/round26/Ch4RedefineTarget";
        byte[] v1Bytes = buildRound26IntClassBytes(targetInternal, 111);
        byte[] v2Bytes = buildRound26IntClassBytes(targetInternal, 222);
        ClassLoader ch4Loader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if ("com.example.round26.Ch4RedefineTarget".equals(name)) {
                    return defineClass(name, v1Bytes, 0, v1Bytes.length);
                }
                return super.findClass(name);
            }
        };
        Class<?> targetCls = Class.forName("com.example.round26.Ch4RedefineTarget", true, ch4Loader);
        Method valueMethod = targetCls.getDeclaredMethod("value");
        check(((Integer) valueMethod.invoke(null)).intValue() == 111,
                "Initial Ch4RedefineTarget.value() must return 111");
        check(ch4.isModifiableClass(targetCls), "Ch4RedefineTarget must be modifiable under Channel 4");
        ch4.redefineClasses(new java.lang.instrument.ClassDefinition(targetCls, v2Bytes));
        check(((Integer) valueMethod.invoke(null)).intValue() == 222,
                "Redefined Ch4RedefineTarget.value() must return 222 via Channel 4 jvmtiEnv");

        // 5. Verify ClassLoader.defineClass1 native_function is resolved & snapshotted
        Method def1Method = ClassLoader.class.getDeclaredMethod("defineClass1",
                ClassLoader.class, String.class, byte[].class, int.class, int.class,
                java.security.ProtectionDomain.class, String.class);
        long def1Fn = StandardHotSpotProber.readNativeFunction(def1Method);
        check(def1Fn != 0L && def1Fn != StandardHotSpotProber.unresolvedNativeStub(),
                "ClassLoader.defineClass1 must expose bound _native_function");

        // 6. Verify NocStandardPlugin.handleStandardRuntimeOp op=1 routes cleanly through Channel 4 redefineClasses
        String op1Internal = "com/example/round26/Ch4Op1Target";
        byte[] op1Bytes = buildRound26IntClassBytes(op1Internal, 333);
        ClassLoader op1Loader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if ("com.example.round26.Ch4Op1Target".equals(name)) {
                    return defineClass(name, op1Bytes, 0, op1Bytes.length);
                }
                return super.findClass(name);
            }

            @Override
            public java.io.InputStream getResourceAsStream(String name) {
                if ((op1Internal + ".class").equals(name)) {
                    return new java.io.ByteArrayInputStream(op1Bytes);
                }
                return super.getResourceAsStream(name);
            }
        };
        Class<?> op1Cls = Class.forName("com.example.round26.Ch4Op1Target", true, op1Loader);
        Method op1Val = op1Cls.getDeclaredMethod("value");
        check(((Integer) op1Val.invoke(null)).intValue() == 333,
                "Initial Ch4Op1Target.value() must return 333");
        Class<?> pluginCls = Class.forName("scorn.noc.launch.NocStandardPlugin");
        Method rtOpMethod = pluginCls.getDeclaredMethod("handleStandardRuntimeOp",
                java.lang.instrument.Instrumentation.class, Object[].class);
        StandardHotSpotProber.forceAccessible(rtOpMethod);
        int op1Result = (Integer) rtOpMethod.invoke(null, ch4, new Object[]{1, op1Cls, "value", "()I"});
        check(op1Result == 1, "handleStandardRuntimeOp op=1 via Channel 4 must return 1, got " + op1Result);
        check(((Integer) op1Val.invoke(null)).intValue() == 0,
                "Neutralized Ch4Op1Target.value() via Channel 4 op=1 must return 0");

        // 6b. Verify NocStandardPlugin.handleStandardRuntimeOp op=9 hot-redefines bytecode cleanly via Channel 4
        org.objectweb.asm.ClassWriter op9Cw = new org.objectweb.asm.ClassWriter(
                org.objectweb.asm.ClassWriter.COMPUTE_MAXS | org.objectweb.asm.ClassWriter.COMPUTE_FRAMES);
        op9Cw.visit(org.objectweb.asm.Opcodes.V17, org.objectweb.asm.Opcodes.ACC_PUBLIC,
                "com/example/round26/Ch4Op9Helper", null, "java/lang/Object", null);
        org.objectweb.asm.MethodVisitor op9Mv = op9Cw.visitMethod(
                org.objectweb.asm.Opcodes.ACC_PUBLIC | org.objectweb.asm.Opcodes.ACC_STATIC,
                "readHp", "(Ljava/lang/Object;)F", null, null);
        op9Mv.visitCode();
        op9Mv.visitLdcInsn(444.0F);
        op9Mv.visitInsn(org.objectweb.asm.Opcodes.FRETURN);
        op9Mv.visitMaxs(0, 0);
        op9Mv.visitEnd();
        op9Cw.visitEnd();
        byte[] op9RawBytes = op9Cw.toByteArray();
        String op9Internal = "com/example/round26/Ch4Op9Helper";
        ClassLoader op9Loader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if ("com.example.round26.Ch4Op9Helper".equals(name)) {
                    return defineClass(name, op9RawBytes, 0, op9RawBytes.length);
                }
                return super.findClass(name);
            }

            @Override
            public java.io.InputStream getResourceAsStream(String name) {
                if ((op9Internal + ".class").equals(name)) {
                    return new java.io.ByteArrayInputStream(op9RawBytes);
                }
                return super.getResourceAsStream(name);
            }
        };
        Class<?> op9Cls = Class.forName("com.example.round26.Ch4Op9Helper", true, op9Loader);
        java.util.Set<String> op9Specs = java.util.Set.of(
                "com/example/round26/Ch4Op9Helper|readHp|(Ljava/lang/Object;)F|ZERO_F|0");
        byte[] op9HotBytes = MethodDefense.hotWeaveZeroHealthBytes(op9RawBytes, op9Specs);
        check(op9HotBytes != null, "hotWeaveZeroHealthBytes returned null for Ch4Op9Helper");
        int op9Result = (Integer) rtOpMethod.invoke(null, ch4, new Object[]{9, op9Cls, op9HotBytes});
        check(op9Result == 1, "handleStandardRuntimeOp op=9 via Channel 4 must return 1, got " + op9Result);
        check(((Float) op9Cls.getMethod("readHp", Object.class).invoke(null, "not-entity")).floatValue() == 444.0F,
                "Redefined Ch4Op9Helper.readHp must preserve normal float return for non-Entity arg");

        // 7. Guard against pre-ensureKernel CombatKernel.class literals in packaged standard jar
        try (var srIn = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StealthReflection.class");
             var msIn = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/MetaspaceSurgery.class")) {
            check(srIn != null && msIn != null, "Missing StealthReflection or MetaspaceSurgery class bytes");
            check(!hasClassLiteralLdc(srIn.readAllBytes(), "registerNocturneCoreClasses",
                            "Lscorn/noc/CombatKernel;"),
                    "StealthReflection.registerNocturneCoreClasses must not contain CombatKernel.class literal");
            check(!hasClassLiteralLdc(msIn.readAllBytes(), "armSelfMethodGuard",
                            "Lscorn/noc/CombatKernel;"),
                    "MetaspaceSurgery.armSelfMethodGuard must not contain CombatKernel.class literal");
        }
        StealthReflection.registerRuntimeNocturneClass(CombatKernel.class);
        check(StealthReflection.isGenuineNocturneClass(CombatKernel.class),
                "registerRuntimeNocturneClass must mark CombatKernel genuine");
        check(StealthReflection.isGenuineNocturneClass(StandardHotSpotProber.class),
                "StandardHotSpotProber must be registered as genuine Nocturne class");

        // 8. Verify MinecraftForge.EVENT_BUS anchor, write block, and instance self-repair
        var stockBus = net.minecraftforge.common.MinecraftForge.EVENT_BUS;
        check(stockBus != null, "MinecraftForge.EVENT_BUS must be initialized in regression env");
        EventRegistrationAudit.anchorForgeEventBus();
        java.lang.reflect.Field busField = net.minecraftforge.common.MinecraftForge.class.getDeclaredField("EVENT_BUS");
        sun.misc.Unsafe uBus = StandardNativeShield.sharedUnsafe();
        Object busBase = uBus.staticFieldBase(busField);
        long busOff = uBus.staticFieldOffset(busField);
        check(EventRegistrationAudit.isForgeEventBusSlot(busBase, busOff),
                "EventRegistrationAudit must recognize static slot of MinecraftForge.EVENT_BUS");
        boolean reflectBlocked = false;
        try {
            CombatHooks.guardedFieldSet(busField, null, stockBus);
        } catch (IllegalAccessException expected) {
            reflectBlocked = true;
        }
        check(reflectBlocked, "guardedFieldSet must block writes to MinecraftForge.EVENT_BUS");
        var fakeBus = (net.minecraftforge.eventbus.api.IEventBus) java.lang.reflect.Proxy.newProxyInstance(
                StandardPureJavaTestMetaspace.class.getClassLoader(),
                new Class<?>[]{net.minecraftforge.eventbus.api.IEventBus.class},
                (proxy, m, a) -> m.getReturnType() == boolean.class ? Boolean.FALSE : null);
        try {
            uBus.putObject(busBase, busOff, fakeBus);
            check(net.minecraftforge.common.MinecraftForge.EVENT_BUS == fakeBus,
                    "Simulated EventBus hijack did not apply");
            check(EventRegistrationAudit.verifyAndRepairForgeEventBus(),
                    "verifyAndRepairForgeEventBus must report repair when EVENT_BUS is hijacked");
            check(net.minecraftforge.common.MinecraftForge.EVENT_BUS == stockBus,
                    "verifyAndRepairForgeEventBus must restore stock MinecraftForge.EVENT_BUS");
            check(CombatHooks.observed("events.bus_instance_repaired"),
                    "missing mark events.bus_instance_repaired");
        } finally {
            uBus.putObject(busBase, busOff, stockBus);
        }
    }

    private static boolean hasClassLiteralLdc(byte[] classBytes, String methodName, String typeDescriptor) {
        boolean[] found = {false};
        new org.objectweb.asm.ClassReader(classBytes).accept(new org.objectweb.asm.ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor,
                                             String signature, String[] exceptions) {
                if (!methodName.equals(name)) {
                    return null;
                }
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitLdcInsn(Object value) {
                        if (value instanceof org.objectweb.asm.Type t
                                && typeDescriptor.equals(t.getDescriptor())) {
                            found[0] = true;
                        }
                    }
                };
            }
        }, 0);
        return found[0];
    }

    private static byte[] buildRound26IntClassBytes(String internalName, int value) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "value", "()I", null, null);
        mv.visitCode();
        mv.visitIntInsn(Opcodes.SIPUSH, value);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testRound27MetaspaceVtableCascadeDonorAndHidden() throws Throwable {
        // 1. Cascading Klass::_subklass / _next_sibling vtable redirect across hierarchy + overrides.
        String baseInternal = "scorn/noc/synth/Round27Base";
        String midInternal = "scorn/noc/synth/Round27Mid";
        String leafInternal = "scorn/noc/synth/Round27Leaf";
        String sibInternal = "scorn/noc/synth/Round27Sibling";
        String stubInternal = "scorn/noc/synth/Round27Stub";

        byte[] baseBytes = buildRound27ScoreClassBytes(baseInternal, "java/lang/Object", true, 10);
        byte[] midBytes = buildRound27ScoreClassBytes(midInternal, baseInternal, false, 0);
        byte[] leafBytes = buildRound27ScoreClassBytes(leafInternal, midInternal, true, 30);
        byte[] sibBytes = buildRound27ScoreClassBytes(sibInternal, baseInternal, true, 40);
        byte[] stubBytes = buildRound27StubClassBytes(stubInternal);

        Map<String, byte[]> defs = Map.of(
                baseInternal.replace('/', '.'), baseBytes,
                midInternal.replace('/', '.'), midBytes,
                leafInternal.replace('/', '.'), leafBytes,
                sibInternal.replace('/', '.'), sibBytes,
                stubInternal.replace('/', '.'), stubBytes);
        ClassLoader loader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = defs.get(name);
                return b != null ? defineClass(name, b, 0, b.length) : super.findClass(name);
            }
        };

        Class<?> baseCls = Class.forName(baseInternal.replace('/', '.'), true, loader);
        Class<?> midCls = Class.forName(midInternal.replace('/', '.'), true, loader);
        Class<?> leafCls = Class.forName(leafInternal.replace('/', '.'), true, loader);
        Class<?> sibCls = Class.forName(sibInternal.replace('/', '.'), true, loader);
        Class<?> stubCls = Class.forName(stubInternal.replace('/', '.'), true, loader);

        Object baseObj = baseCls.getConstructor().newInstance();
        Object midObj = midCls.getConstructor().newInstance();
        Object leafObj = leafCls.getConstructor().newInstance();
        Object sibObj = sibCls.getConstructor().newInstance();
        Method scoreMethod = baseCls.getMethod("score");

        check(((Integer) scoreMethod.invoke(baseObj)).intValue() == 10
                        && ((Integer) scoreMethod.invoke(midObj)).intValue() == 10
                        && ((Integer) scoreMethod.invoke(leafObj)).intValue() == 30
                        && ((Integer) scoreMethod.invoke(sibObj)).intValue() == 40,
                "pre-cascade scores must reflect base/mid/leaf/sibling overrides");

        Method stubScore = stubCls.getMethod("stubScore");
        int replaced = MetaspaceSurgery.cascadeVtableRedirect(baseCls, "score", "()I", stubScore, true);
        check(replaced >= 4, "cascadeVtableRedirect must patch base + mid + leaf + sibling, got " + replaced);
        check(CombatHooks.observed("standard.metaspace_vtable_cascaded"),
                "missing mark standard.metaspace_vtable_cascaded");
        check(((Integer) scoreMethod.invoke(baseObj)).intValue() == 0
                        && ((Integer) scoreMethod.invoke(midObj)).intValue() == 0
                        && ((Integer) scoreMethod.invoke(leafObj)).intValue() == 0
                        && ((Integer) scoreMethod.invoke(sibObj)).intValue() == 0,
                "post-cascade virtual dispatch across all hierarchy nodes must return 0");

        // 2. Isolated hidden-class donor ConstMethod* + _pool_holder replacement exceeding target _code_size (2B -> long body).
        String shortInternal = "scorn/noc/synth/Round27ShortTarget";
        String donorInternal = "scorn/noc/Round27HiddenDonor";
        byte[] shortBytes = buildRound27ScoreClassBytes(shortInternal, "java/lang/Object", true, 1);
        byte[] donorBytes = buildRound27LongDonorBytes(donorInternal);

        ClassLoader shortLoader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if (shortInternal.replace('/', '.').equals(name)) {
                    return defineClass(name, shortBytes, 0, shortBytes.length);
                }
                return super.findClass(name);
            }
        };
        Class<?> shortCls = Class.forName(shortInternal.replace('/', '.'), true, shortLoader);
        Object shortObj = shortCls.getConstructor().newInstance();
        Method shortMethod = shortCls.getMethod("score");
        check(((Integer) shortMethod.invoke(shortObj)).intValue() == 1,
                "pre-donor short target must return 1");

        Class<?> hiddenDonorCls = java.lang.invoke.MethodHandles.lookup()
                .defineHiddenClass(donorBytes, false).lookupClass();
        Method hiddenDonorMethod = hiddenDonorCls.getMethod("donorScore");

        check(MetaspaceSurgery.replaceWithIsolatedDonor(shortMethod, hiddenDonorMethod),
                "replaceWithIsolatedDonor must succeed across short target and isolated hidden donor");
        check(CombatHooks.observed("standard.metaspace_donor_swapped"),
                "missing mark standard.metaspace_donor_swapped");
        check(((Integer) shortMethod.invoke(shortObj)).intValue() == 777
                        && shortMethod.getDeclaringClass() == shortCls,
                "short target after donor ConstMethod swap must execute full donor body returning 777");

        // 3. Hidden-class JVM_ACC_IS_HIDDEN_CLASS temporary unflagging and exact restoration.
        check(hiddenDonorCls.isHidden(), "defineHiddenClass result must report isHidden()==true initially");
        boolean[] insideHidden = new boolean[]{true};
        check(MetaspaceSurgery.withHiddenClassUnflagged(
                        hiddenDonorCls, () -> insideHidden[0] = hiddenDonorCls.isHidden()),
                "withHiddenClassUnflagged must return true on a hidden class");
        check(!insideHidden[0], "isHidden() must report false inside withHiddenClassUnflagged scope");
        check(hiddenDonorCls.isHidden(), "isHidden() must be restored to true after withHiddenClassUnflagged returns");
        check(CombatHooks.observed("standard.hidden_class_unflagged"),
                "missing mark standard.hidden_class_unflagged");

        // 4. Reject mismatched signatures, static mismatch, non-isolated donor classes, and reused donor ConstantPool.
        String mismatchFloatInternal = "scorn/noc/synth/Round27FloatStub";
        byte[] mismatchFloatBytes = buildRound27FloatStubBytes(mismatchFloatInternal);
        String multiMethodInternal = "scorn/noc/synth/Round27MultiMethod";
        byte[] multiMethodBytes = buildRound27MultiMethodBytes(multiMethodInternal);
        ClassLoader mismatchLoader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            final Map<String, byte[]> mdefs = Map.of(
                    mismatchFloatInternal.replace('/', '.'), mismatchFloatBytes,
                    multiMethodInternal.replace('/', '.'), multiMethodBytes);

            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = mdefs.get(name);
                return b != null ? defineClass(name, b, 0, b.length) : super.findClass(name);
            }
        };
        Class<?> floatStubCls = Class.forName(mismatchFloatInternal.replace('/', '.'), true, mismatchLoader);
        Method floatStubMethod = floatStubCls.getMethod("stubFloat");
        check(MetaspaceSurgery.cascadeVtableRedirect(baseCls, "score", "()I", floatStubMethod, true) == 0,
                "cascadeVtableRedirect must reject return-type family mismatch (float vs int)");
        check(!MetaspaceSurgery.replaceWithIsolatedDonor(shortMethod, floatStubMethod),
                "replaceWithIsolatedDonor must reject return-type family mismatch");

        Class<?> multiCls = Class.forName(multiMethodInternal.replace('/', '.'), true, mismatchLoader);
        Method multiMethod = multiCls.getMethod("firstScore");
        check(!MetaspaceSurgery.replaceWithIsolatedDonor(shortMethod, multiMethod),
                "replaceWithIsolatedDonor must reject non-hidden multi-method donor class");

        byte[] dummy2Bytes = buildRound27ScoreClassBytes(
                "scorn/noc/Round27SecondTarget", "java/lang/Object", true, 5);
        Class<?> secondTargetCls = java.lang.invoke.MethodHandles.lookup()
                .defineHiddenClass(dummy2Bytes, false).lookupClass();
        Method secondMethod = secondTargetCls.getMethod("score");
        check(!MetaspaceSurgery.replaceWithIsolatedDonor(secondMethod, hiddenDonorMethod),
                "replaceWithIsolatedDonor must reject reusing an already-consumed donor ConstantPool");

        // 5. Strong retention across GC when swapping from an isolated non-strong hidden class.
        Object[] gcPair = createGcResilientSwappedPair();
        System.gc();
        Thread.sleep(10);
        System.gc();
        Object gcObj = gcPair[0];
        Method gcMethod = (Method) gcPair[1];
        check(((Integer) gcMethod.invoke(gcObj)).intValue() == 777,
                "swapped method must remain executable after donor reference drops and System.gc()");

        // 6. Hot C2-compiled static method invalidated via CompiledMethod::_state not_entrant + donor swap.
        String staticTargetInternal = "scorn/noc/synth/Round27StaticTarget";
        byte[] staticTargetBytes = buildRound27StaticTargetBytes(staticTargetInternal);
        ClassLoader staticLoader = new ClassLoader(StandardPureJavaTestMetaspace.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if (staticTargetInternal.replace('/', '.').equals(name)) {
                    return defineClass(name, staticTargetBytes, 0, staticTargetBytes.length);
                }
                return super.findClass(name);
            }
        };
        Class<?> staticTargetCls = Class.forName(staticTargetInternal.replace('/', '.'), true, staticLoader);
        Method hotStaticMethod = staticTargetCls.getMethod("hotStatic", int.class);
        long warmStaticSum = 0L;
        for (int i = 0; i < 25_000; i++) {
            warmStaticSum += ((Integer) hotStaticMethod.invoke(null, Integer.valueOf(i & 31))).intValue();
        }
        check(warmStaticSum > 0L && ((Integer) hotStaticMethod.invoke(null, Integer.valueOf(88))).intValue() == 98,
                "pre-donor warmed hotStatic(88) must return 98");

        byte[] staticDonorBytes = buildRound27StaticDonorBytes("scorn/noc/Round27StaticDonor");
        Class<?> staticDonorCls = java.lang.invoke.MethodHandles.lookup()
                .defineHiddenClass(staticDonorBytes, false).lookupClass();
        Method staticDonorMethod = staticDonorCls.getMethod("donorStatic", int.class);
        check(!MetaspaceSurgery.replaceWithIsolatedDonor(shortMethod, staticDonorMethod),
                "replaceWithIsolatedDonor must reject mixing static donor into instance target");
        check(MetaspaceSurgery.replaceWithIsolatedDonor(hotStaticMethod, staticDonorMethod),
                "replaceWithIsolatedDonor must replace hot C2-compiled static method cleanly");
        int postStatic = (int) java.lang.invoke.MethodHandles.publicLookup()
                .unreflect(hotStaticMethod)
                .invokeExact(88);
        check(postStatic == 888, "hot C2 static method after donor swap must return 888, got " + postStatic);

        // 7. Automatic isolated hidden-donor fallback when invoke-at-head prevents direct ConstMethod head patching.
        check(scorn.testfixture.OffensiveFixtures.InvokeAtHeadProbe.staticInvokeHead(),
                "InvokeAtHeadProbe.staticInvokeHead baseline must return true");
        scorn.testfixture.OffensiveFixtures.InvokeAtHeadProbe headProbe =
                new scorn.testfixture.OffensiveFixtures.InvokeAtHeadProbe();
        check(headProbe.instanceInvokeHead(),
                "InvokeAtHeadProbe.instanceInvokeHead baseline must return true");
        check(!headProbe.instanceInvokeHeadTrue(),
                "InvokeAtHeadProbe.instanceInvokeHeadTrue baseline must return false");
        check(MetaspaceSurgery.stubMethod(
                scorn.testfixture.OffensiveFixtures.InvokeAtHeadProbe.class, "staticInvokeHead", "()Z", false),
                "stubMethod must fall back to isolated hidden donor for static invoke-at-head");
        check(MetaspaceSurgery.stubMethod(
                scorn.testfixture.OffensiveFixtures.InvokeAtHeadProbe.class, "instanceInvokeHead", "()Z", false),
                "stubMethod must fall back to isolated hidden donor for instance invoke-at-head");
        check(MetaspaceSurgery.stubMethod(
                scorn.testfixture.OffensiveFixtures.InvokeAtHeadProbe.class, "instanceInvokeHeadTrue", "()Z", true),
                "stubMethod must fall back to isolated hidden donor with returnTrue=true");
        check(!scorn.testfixture.OffensiveFixtures.InvokeAtHeadProbe.staticInvokeHead(),
                "InvokeAtHeadProbe.staticInvokeHead must return false after donor fallback");
        check(!headProbe.instanceInvokeHead(),
                "InvokeAtHeadProbe.instanceInvokeHead must return false after donor fallback");
        check(headProbe.instanceInvokeHeadTrue(),
                "InvokeAtHeadProbe.instanceInvokeHeadTrue must return true after donor fallback");
    }

    private static Object[] createGcResilientSwappedPair() throws Throwable {
        byte[] tgtBytes = buildRound27ScoreClassBytes(
                "scorn/noc/Round27GcTarget", "java/lang/Object", true, 3);
        Class<?> tgtCls = java.lang.invoke.MethodHandles.lookup()
                .defineHiddenClass(tgtBytes, false).lookupClass();
        Object tgtObj = tgtCls.getConstructor().newInstance();
        Method tgtMethod = tgtCls.getMethod("score");

        byte[] dnrBytes = buildRound27LongDonorBytes("scorn/noc/Round27GcDonor");
        Class<?> dnrCls = java.lang.invoke.MethodHandles.lookup()
                .defineHiddenClass(dnrBytes, false).lookupClass();
        Method dnrMethod = dnrCls.getMethod("donorScore");
        check(MetaspaceSurgery.replaceWithIsolatedDonor(tgtMethod, dnrMethod),
                "GC resilience donor swap must succeed");
        return new Object[]{tgtObj, tgtMethod};
    }

    private static byte[] buildRound27FloatStubBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "stubFloat", "()F", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.FCONST_0);
        mv.visitInsn(Opcodes.FRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound27MultiMethodBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        for (String name : new String[]{"firstScore", "secondScore"}) {
            MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, name, "()I", null, null);
            mv.visitCode();
            mv.visitInsn(Opcodes.ICONST_2);
            mv.visitInsn(Opcodes.IRETURN);
            mv.visitMaxs(0, 0);
            mv.visitEnd();
        }
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound27StaticTargetBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "hotStatic", "(I)I", null, null);
        mv.visitCode();
        org.objectweb.asm.Label normalBody = new org.objectweb.asm.Label();
        mv.visitVarInsn(Opcodes.ILOAD, 0);
        mv.visitIntInsn(Opcodes.SIPUSH, -9999);
        mv.visitJumpInsn(Opcodes.IF_ICMPNE, normalBody);
        // Unreachable padding (> 325 bytes) so C2 compiles hotStatic standalone instead of inlining it
        // into GeneratedMethodAccessor (FreqInlineSize = 325).
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitVarInsn(Opcodes.ISTORE, 1);
        for (int pad = 0; pad < 130; pad++) {
            mv.visitIincInsn(1, 1);
        }
        mv.visitVarInsn(Opcodes.ILOAD, 1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(normalBody);
        mv.visitVarInsn(Opcodes.ILOAD, 0);
        mv.visitIntInsn(Opcodes.BIPUSH, 10);
        mv.visitInsn(Opcodes.IADD);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound27StaticDonorBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "donorStatic", "(I)I", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ILOAD, 0);
        mv.visitIntInsn(Opcodes.SIPUSH, 800);
        mv.visitInsn(Opcodes.IADD);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound27ScoreClassBytes(
            String internalName, String superInternal, boolean defineScore, int value) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, superInternal, null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, superInternal, "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        if (defineScore) {
            MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "score", "()I", null, null);
            mv.visitCode();
            pushSmallInt(mv, value);
            mv.visitInsn(Opcodes.IRETURN);
            mv.visitMaxs(0, 0);
            mv.visitEnd();
        }
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound27StubClassBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "stubScore", "()I", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound27LongDonorBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "donorScore", "()I", null, null);
        mv.visitCode();
        mv.visitIntInsn(Opcodes.SIPUSH, 700);
        mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitIntInsn(Opcodes.BIPUSH, 77);
        mv.visitVarInsn(Opcodes.ISTORE, 2);
        mv.visitVarInsn(Opcodes.ILOAD, 1);
        mv.visitVarInsn(Opcodes.ILOAD, 2);
        mv.visitInsn(Opcodes.IADD);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void pushSmallInt(MethodVisitor mv, int value) {
        if (value >= -1 && value <= 5) {
            mv.visitInsn(Opcodes.ICONST_0 + value);
        } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            mv.visitIntInsn(Opcodes.BIPUSH, value);
        } else {
            mv.visitIntInsn(Opcodes.SIPUSH, value);
        }
    }

    static void testRound30EmcpGhostHotSwapAndAlignedPatching() throws Throwable {
        // 1. Live on-stack EMCP Ghost Method Hot-Swap + System.gc() OopMap safety
        byte[] carrierBytes = buildRound30OnStackCarrierBytes("com/example/emcp/OnStackCarrier");
        Class<?> carrierCls = defineBytes("com.example.emcp.OnStackCarrier", carrierBytes);
        Object carrierObj = carrierCls.getConstructor().newInstance();
        Method cachedRunDeep = carrierCls.getDeclaredMethod("runDeep", Runnable.class, int[].class);
        Method callVirtual = carrierCls.getDeclaredMethod("callVirtual", Runnable.class, int[].class);
        int[] counter = new int[]{0};
        boolean[] callbackRan = new boolean[]{false};

        Runnable insideCallback = () -> {
            callbackRan[0] = true;
            try {
                check(MetaspaceSurgery.stubMethod(
                                carrierCls, "runDeep", "(Ljava/lang/Runnable;[I)V", false),
                        "stubMethod on live on-stack runDeep must succeed via EMCP ghost hot-swap");
                check(CombatHooks.observed("standard.metaspace_emcp_ghost_swapped"),
                        "missing mark standard.metaspace_emcp_ghost_swapped");
                // Reproduces generateOopMap.cpp:2165 scenario: force GC while outer runDeep is active on stack
                System.gc();
                System.gc();

                Runnable reentrantProbe = () -> counter[0] += 100;
                callVirtual.invoke(carrierObj, reentrantProbe, counter);
                Method freshReflect = carrierCls.getDeclaredMethod("runDeep", Runnable.class, int[].class);
                freshReflect.invoke(carrierObj, reentrantProbe, counter);
                check(counter[0] == 0,
                        "new calls to ghost-swapped runDeep while outer frame is on stack must be no-ops, counter="
                                + counter[0]);
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        };

        cachedRunDeep.invoke(carrierObj, insideCallback, counter);
        check(callbackRan[0], "outer on-stack callback must have executed");
        check(counter[0] == 1,
                "outer untouched frame tail must finish cleanly with counter=1, got " + counter[0]);

        MetaspaceSurgery.drainPendingOffStackFinalizations();
        check(CombatHooks.observed("standard.metaspace_emcp_finalized"),
                "missing mark standard.metaspace_emcp_finalized after draining off-stack frame");

        Runnable postProbe = () -> counter[0] += 1000;
        cachedRunDeep.invoke(carrierObj, postProbe, counter);
        callVirtual.invoke(carrierObj, postProbe, counter);
        check(counter[0] == 1,
                "finalized runDeep must stay neutralized across cached Method and invokevirtual, counter="
                        + counter[0]);

        // 2. Instruction-boundary alignment check for ConstMethod head patching
        check(MetaspaceSurgery.computeAlignedHeadCoverLengthForTest(
                        new byte[]{(byte) 0xB2, 0x00, (byte) 0xFF, (byte) 0xB1}, 1) == 3,
                "3-byte getstatic before return must align head cover length to 3");
        check(MetaspaceSurgery.computeAlignedHeadCoverLengthForTest(
                        new byte[]{(byte) 0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 1) == -1,
                "tableswitch head opcode must return -1 for alignment fallback");
        check(MetaspaceSurgery.computeAlignedHeadCoverLengthForTest(
                        new byte[]{(byte) 0xB8, 0x00, 0x01, (byte) 0xB1}, 1) == -1,
                "invokestatic head opcode must return -1 for alignment fallback");

        // 3. GameRenderer.m_109108_ null night-vision effect guard weaving and hook behavior
        byte[] grBytes = buildRound30SyntheticGameRendererBytes();
        byte[] wovenGr = transformViaNoc("net/minecraft/client/renderer/GameRenderer", grBytes);
        Set<String> calls = collectCalls(
                wovenGr, "m_109108_", "(Lnet/minecraft/world/entity/LivingEntity;F)F");
        check(calls.contains("scorn/noc/CombatHooks.guardMissingNightVisionEffect(Lnet/minecraft/world/entity/LivingEntity;)Z"),
                "GameRenderer.m_109108_ must weave guardMissingNightVisionEffect, calls=" + calls);
        check(CombatHooks.guardMissingNightVisionEffect(null),
                "guardMissingNightVisionEffect(null) must return true");
        check(CombatHooks.observed("client.night_vision_null_guarded"),
                "missing mark client.night_vision_null_guarded");
    }

    private static byte[] buildRound30OnStackCarrierBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor deep = cw.visitMethod(
                Opcodes.ACC_PUBLIC, "runDeep", "(Ljava/lang/Runnable;[I)V", null, null);
        deep.visitCode();
        // Local slots & allocations to advance bci and hold live oops across GC
        deep.visitTypeInsn(Opcodes.NEW, "java/lang/Object");
        deep.visitInsn(Opcodes.DUP);
        deep.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        deep.visitVarInsn(Opcodes.ASTORE, 3);
        deep.visitIntInsn(Opcodes.BIPUSH, 7);
        deep.visitVarInsn(Opcodes.ISTORE, 4);
        deep.visitIincInsn(4, 5);
        org.objectweb.asm.Label skipInc = new org.objectweb.asm.Label();
        deep.visitVarInsn(Opcodes.ALOAD, 1);
        deep.visitJumpInsn(Opcodes.IFNULL, skipInc);
        deep.visitVarInsn(Opcodes.ALOAD, 1);
        deep.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/lang/Runnable", "run", "()V", true);
        deep.visitLabel(skipInc);
        deep.visitVarInsn(Opcodes.ALOAD, 3);
        deep.visitJumpInsn(Opcodes.IFNULL, skipInc);
        deep.visitVarInsn(Opcodes.ALOAD, 2);
        deep.visitInsn(Opcodes.ICONST_0);
        deep.visitInsn(Opcodes.DUP2);
        deep.visitInsn(Opcodes.IALOAD);
        deep.visitInsn(Opcodes.ICONST_1);
        deep.visitInsn(Opcodes.IADD);
        deep.visitInsn(Opcodes.IASTORE);
        deep.visitInsn(Opcodes.RETURN);
        deep.visitMaxs(0, 0);
        deep.visitEnd();

        MethodVisitor caller = cw.visitMethod(
                Opcodes.ACC_PUBLIC, "callVirtual", "(Ljava/lang/Runnable;[I)V", null, null);
        caller.visitCode();
        caller.visitVarInsn(Opcodes.ALOAD, 0);
        caller.visitVarInsn(Opcodes.ALOAD, 1);
        caller.visitVarInsn(Opcodes.ALOAD, 2);
        caller.visitMethodInsn(Opcodes.INVOKEVIRTUAL, internalName, "runDeep", "(Ljava/lang/Runnable;[I)V", false);
        caller.visitInsn(Opcodes.RETURN);
        caller.visitMaxs(0, 0);
        caller.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound30SyntheticGameRendererBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/renderer/GameRenderer", null,
                "java/lang/Object", null);
        MethodVisitor render = cw.visitMethod(Opcodes.ACC_PUBLIC, "m_109093_", "(FJZ)V", null, null);
        render.visitCode();
        render.visitInsn(Opcodes.RETURN);
        render.visitMaxs(0, 0);
        render.visitEnd();

        MethodVisitor nv = cw.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "m_109108_",
                "(Lnet/minecraft/world/entity/LivingEntity;F)F",
                null,
                null);
        nv.visitCode();
        nv.visitInsn(Opcodes.FCONST_1);
        nv.visitInsn(Opcodes.FRETURN);
        nv.visitMaxs(0, 0);
        nv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound31SyntheticLivingEntityBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/world/entity/LivingEntity",
                null, "java/lang/Object", null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        for (String name : new String[]{"m_146912_", "m_8119_"}) {
            MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, name, "()V", null, null);
            mv.visitCode();
            mv.visitInsn(Opcodes.RETURN);
            mv.visitMaxs(0, 0);
            mv.visitEnd();
        }
        for (String name : new String[]{"m_6084_", "m_213877_"}) {
            MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, name, "()Z", null, null);
            mv.visitCode();
            mv.visitInsn(Opcodes.ICONST_1);
            mv.visitInsn(Opcodes.IRETURN);
            mv.visitMaxs(0, 0);
            mv.visitEnd();
        }
        MethodVisitor restore = cw.visitMethod(Opcodes.ACC_PUBLIC, "m_20361_",
                "(Lnet/minecraft/world/entity/Entity;)V", null, null);
        restore.visitCode();
        restore.visitInsn(Opcodes.RETURN);
        restore.visitMaxs(0, 0);
        restore.visitEnd();

        MethodVisitor setHealth = cw.visitMethod(Opcodes.ACC_PUBLIC, "m_21153_", "(F)V", null, null);
        setHealth.visitCode();
        setHealth.visitInsn(Opcodes.RETURN);
        setHealth.visitMaxs(0, 0);
        setHealth.visitEnd();

        MethodVisitor getAttr = cw.visitMethod(Opcodes.ACC_PUBLIC, "m_21051_",
                "(Lnet/minecraft/world/entity/ai/attributes/Attribute;)"
                        + "Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;",
                null, null);
        getAttr.visitCode();
        getAttr.visitInsn(Opcodes.ACONST_NULL);
        getAttr.visitInsn(Opcodes.ARETURN);
        getAttr.visitMaxs(0, 0);
        getAttr.visitEnd();

        MethodVisitor travel = cw.visitMethod(Opcodes.ACC_PUBLIC, "m_7023_",
                "(Lnet/minecraft/world/phys/Vec3;)V", null, null);
        travel.visitCode();
        travel.visitVarInsn(Opcodes.ALOAD, 0);
        travel.visitInsn(Opcodes.ACONST_NULL);
        travel.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "net/minecraft/world/entity/LivingEntity",
                "m_21051_",
                "(Lnet/minecraft/world/entity/ai/attributes/Attribute;)"
                        + "Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;",
                false);
        travel.visitInsn(Opcodes.POP);
        travel.visitInsn(Opcodes.RETURN);
        travel.visitMaxs(0, 0);
        travel.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testRound31HotSpotSubclassExorcismAndOopTransmutation() throws Throwable {
        // 1. Vtable + Itable Super-Rebind on megamorphic C2 polymorphic subclass override
        var baseInst = new scorn.testfixture.OffensiveFixtures.Round31Base();
        var altSub = new scorn.testfixture.OffensiveFixtures.Round31AltSub();
        var altSub2 = new scorn.testfixture.OffensiveFixtures.Round31AltSub2();
        var altSub3 = new scorn.testfixture.OffensiveFixtures.Round31AltSub3();
        var vtableSub = new scorn.testfixture.OffensiveFixtures.Round31HostileSub();
        scorn.testfixture.OffensiveFixtures.Round31Base[] polyReceivers = {
                baseInst, altSub, altSub2, altSub3, vtableSub
        };
        long warm = 0L;
        for (int i = 0; i < 25_000; i++) {
            var r = polyReceivers[i % polyReceivers.length];
            warm += scorn.testfixture.OffensiveFixtures.invokeRound31Virtual(r, i & 7);
            warm += scorn.testfixture.OffensiveFixtures.invokeRound31Interface(r, i & 7);
        }
        check(warm < 0L, "baseline megamorphic warm-up must include Round31HostileSub override");
        check(scorn.testfixture.OffensiveFixtures.invokeRound31Virtual(vtableSub, 42) == -999
                        && scorn.testfixture.OffensiveFixtures.invokeRound31Interface(vtableSub, 42) == -999,
                "pre-rebind Round31HostileSub virtual/interface calls must return -999");
        Thread.yield();
        for (int i = 0; i < 53; i++) {
            var r = polyReceivers[i % polyReceivers.length];
            scorn.testfixture.OffensiveFixtures.invokeRound31Virtual(r, 1);
            scorn.testfixture.OffensiveFixtures.invokeRound31Interface(r, 1);
        }

        int reverted = MetaspaceSurgery.revertOverridesToSuper(
                scorn.testfixture.OffensiveFixtures.Round31HostileSub.class,
                scorn.testfixture.OffensiveFixtures.Round31Base.class);
        check(reverted >= 1, "revertOverridesToSuper must revert compute(int), reverted=" + reverted);
        check(CombatHooks.observed("standard.metaspace_vtable_super_rebound"),
                "missing mark standard.metaspace_vtable_super_rebound");
        check(CombatHooks.observed("standard.metaspace_itable_super_rebound"),
                "missing mark standard.metaspace_itable_super_rebound");
        scorn.testfixture.OffensiveFixtures.invokeRound31Interface(baseInst, 1);
        scorn.testfixture.OffensiveFixtures.invokeRound31Interface(altSub, 1);
        check(scorn.testfixture.OffensiveFixtures.invokeRound31Virtual(vtableSub, 42) == 52,
                "invokevirtual after vtable super-rebind must return 52, got "
                        + scorn.testfixture.OffensiveFixtures.invokeRound31Virtual(vtableSub, 42));
        check(scorn.testfixture.OffensiveFixtures.invokeRound31Interface(vtableSub, 42) == 52,
                "invokeinterface after itable super-rebind must return 52, got "
                        + scorn.testfixture.OffensiveFixtures.invokeRound31Interface(vtableSub, 42));
        check(scorn.testfixture.OffensiveFixtures.invokeRound31Virtual(altSub, 42) == 62,
                "unrelated sibling Round31AltSub must stay 62 after super-rebind");
        System.gc();
        System.gc();
        check(scorn.testfixture.OffensiveFixtures.invokeRound31Virtual(vtableSub, 42) == 52
                        && scorn.testfixture.OffensiveFixtures.invokeRound31Interface(vtableSub, 42) == 52,
                "super-rebound calls must remain 52 after System.gc()");

        // 2. Monomorphic C2 exact-klass inlining defeated by in-place Oop Klass transmutation
        int baseLh = MetaspaceSurgery.readKlassLayoutHelper(
                scorn.testfixture.OffensiveFixtures.Round31SameSizeBase.class);
        int subLh = MetaspaceSurgery.readKlassLayoutHelper(
                scorn.testfixture.OffensiveFixtures.Round31SameSizeSub.class);
        check(baseLh > 0 && baseLh == subLh,
                "Round31SameSizeBase/Sub layout helpers must match and be positive: " + baseLh + " vs " + subLh);
        scorn.testfixture.OffensiveFixtures.Round31SameSizeBase sameObj =
                new scorn.testfixture.OffensiveFixtures.Round31SameSizeSub();
        long monoWarm = 0L;
        for (int i = 0; i < 25_000; i++) {
            monoWarm += scorn.testfixture.OffensiveFixtures.invokeRound31SameSizeMono(sameObj);
        }
        check(monoWarm == -25_000L && scorn.testfixture.OffensiveFixtures.invokeRound31SameSizeMono(sameObj) == -1,
                "monomorphic C2 warm-up on Round31SameSizeSub must return -1");
        check(MetaspaceSurgery.transmuteOopToSuperInPlace(
                        sameObj, scorn.testfixture.OffensiveFixtures.Round31SameSizeBase.class),
                "transmuteOopToSuperInPlace must succeed for matching layout_helper");
        check(CombatHooks.observed("standard.oop_klass_transmuted"),
                "missing mark standard.oop_klass_transmuted");
        check(sameObj.getClass() == scorn.testfixture.OffensiveFixtures.Round31SameSizeBase.class
                        && !(sameObj instanceof scorn.testfixture.OffensiveFixtures.Round31SameSizeSub),
                "transmuted oop must report Round31SameSizeBase class");
        check(scorn.testfixture.OffensiveFixtures.invokeRound31SameSizeMono(sameObj) == 77,
                "in-place Klass swap must defeat monomorphic C2 exact-klass guard and return 77");
        byte[] garbage = null;
        for (int i = 0; i < 64; i++) {
            garbage = new byte[16384];
        }
        check(garbage.length == 16384, "allocation pressure array length mismatch");
        System.gc();
        System.gc();
        check(sameObj.getClass() == scorn.testfixture.OffensiveFixtures.Round31SameSizeBase.class
                        && scorn.testfixture.OffensiveFixtures.invokeRound31SameSizeMono(sameObj) == 77,
                "transmuted oop must survive G1 young/full GC intact");

        // 3. Monomorphic C2 inlining defeated by live field de-shelling when delta > 0
        var largerSub = new scorn.testfixture.OffensiveFixtures.Round31HeavySub();
        check(!MetaspaceSurgery.transmuteOopToSuperInPlace(
                        largerSub, scorn.testfixture.OffensiveFixtures.Round31Base.class),
                "transmuteOopToSuperInPlace must reject shrinking unequal layout_helper");
        largerSub.baseTag = 456;
        largerSub.bag.put("nested", new scorn.testfixture.OffensiveFixtures.Round31SameSizeSub());
        var holder = new scorn.testfixture.OffensiveFixtures.Round31Holder();
        holder.component = largerSub;
        long holderWarm = 0L;
        for (int i = 0; i < 25_000; i++) {
            holderWarm += scorn.testfixture.OffensiveFixtures.invokeRound31HolderMono(holder, 5);
        }
        check(holderWarm < 0L && scorn.testfixture.OffensiveFixtures.invokeRound31HolderMono(holder, 5) == -999,
                "pre-deshell monomorphic C2 holder call must return -999");
        int exorcised = MetaspaceSurgery.exorciseForeignSubclassFields(holder, true);
        check(exorcised >= 1, "exorciseForeignSubclassFields must deshell largerSub, count=" + exorcised);
        check(CombatHooks.observed("standard.entity_field_deshelled"),
                "missing mark standard.entity_field_deshelled");
        check(holder.component.getClass() == scorn.testfixture.OffensiveFixtures.Round31Base.class,
                "deshelled field must have exact Round31Base class");
        check(holder.component.baseTag == 456, "deshelled field must preserve baseTag=456");
        check(scorn.testfixture.OffensiveFixtures.invokeRound31HolderMono(holder, 5) == 15,
                "deshelled component must defeat monomorphic C2 guard and return 15");
        Object nested = holder.component.bag.get("nested");
        check(nested instanceof scorn.testfixture.OffensiveFixtures.Round31SameSizeBase rb && rb.readTag() == 77
                        && nested.getClass() == scorn.testfixture.OffensiveFixtures.Round31SameSizeBase.class,
                "nested bag subclass entry must also be exorcised to readTag()=77");
        System.gc();
        System.gc();
        check(holder.component.getClass() == scorn.testfixture.OffensiveFixtures.Round31Base.class
                        && scorn.testfixture.OffensiveFixtures.invokeRound31HolderMono(holder, 5) == 15,
                "deshelled component must survive System.gc()");

        // 4. LivingEntity.m_7023_ travel gravity attribute guard weaving, idempotency, and null hook safety
        byte[] livingRaw = buildRound31SyntheticLivingEntityBytes();
        byte[] livingWoven1 = transformViaNoc("net/minecraft/world/entity/LivingEntity", livingRaw);
        Set<String> travelCalls = collectCalls(livingWoven1, "m_7023_", "(Lnet/minecraft/world/phys/Vec3;)V");
        String expectedHook = "scorn/noc/CombatHooks.ensureTravelGravityAttribute"
                + "(Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;"
                + "Lnet/minecraft/world/entity/LivingEntity;)"
                + "Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;";
        check(travelCalls.contains(expectedHook),
                "LivingEntity.m_7023_ must weave ensureTravelGravityAttribute, calls=" + travelCalls);

        byte[] livingWoven2 = transformViaNoc("net/minecraft/world/entity/LivingEntity", livingWoven1);
        int[] hookCount = new int[]{0};
        new ClassReader(livingWoven2).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
                if (!"m_7023_".equals(name)) {
                    return null;
                }
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitMethodInsn(int opcode, String owner, String mName, String mDesc, boolean itf) {
                        if ("scorn/noc/CombatHooks".equals(owner)
                                && "ensureTravelGravityAttribute".equals(mName)) {
                            hookCount[0]++;
                        }
                    }
                };
            }
        }, 0);
        check(hookCount[0] == 1,
                "LivingEntity.m_7023_ travel guard weaving must be idempotent, count=" + hookCount[0]);
        check(CombatHooks.ensureTravelGravityAttribute(null, null) == null,
                "ensureTravelGravityAttribute(null, null) must degrade safely without throwing");
        check(CombatHooks.observed("entity.travel_gravity_recovered"),
                "missing mark entity.travel_gravity_recovered");
    }

    static void testRound32Wave1ExoticMixinPassthroughCldAndMdoRadar() throws Throwable {
        // 1. Mixin identity pass-through (Technique 1) on C2-warmed modifier methods
        var host = new scorn.testfixture.OffensiveFixtures.Round32MixinHost();
        float warmSum = scorn.testfixture.OffensiveFixtures.warmRound32MixinHost(host);
        check(warmSum > 10_000.0F, "baseline warmSum must reflect 20.0F clamp, got " + warmSum);
        check(host.modifyVariable$test000$clampHealth(0.0F) == 20.0F
                        && "hijacked:9:clean".equals(host.modifyArg$test000$tamperTag(9, "clean")),
                "baseline Round32MixinHost methods must intercept arguments/values");

        Method mClamp = scorn.testfixture.OffensiveFixtures.Round32MixinHost.class.getDeclaredMethod(
                "modifyVariable$test000$clampHealth", float.class);
        Method mTag = scorn.testfixture.OffensiveFixtures.Round32MixinHost.class.getDeclaredMethod(
                "modifyArg$test000$tamperTag", int.class, String.class);
        check(MetaspaceSurgery.passThroughForeignMixinModifier(
                        scorn.testfixture.OffensiveFixtures.Round32MixinHost.class, mClamp, 0),
                "passThroughForeignMixinModifier must succeed on float modifier");
        check(MetaspaceSurgery.passThroughForeignMixinModifier(
                        scorn.testfixture.OffensiveFixtures.Round32MixinHost.class, mTag, 1),
                "passThroughForeignMixinModifier must succeed on slot-2 String modifier");
        check(CombatHooks.observed("standard.metaspace_mixin_passthrough"),
                "missing mark standard.metaspace_mixin_passthrough");

        check(host.modifyVariable$test000$clampHealth(0.0F) == 0.0F
                        && host.modifyVariable$test000$clampHealth(7.5F) == 7.5F,
                "pass-through clampHealth must preserve input floats (0.0f / 7.5f), got "
                        + host.modifyVariable$test000$clampHealth(7.5F));
        check("clean".equals(host.modifyArg$test000$tamperTag(9, "clean")),
                "pass-through tamperTag must preserve arg #1 ('clean'), got "
                        + host.modifyArg$test000$tamperTag(9, "clean"));

        Method doubleDonor = KlassShadow.buildFreshIdentityDonorMethod(
                scorn.testfixture.OffensiveFixtures.Round32MixinHost.class,
                "idDouble", new Class<?>[]{int.class, double.class}, double.class, true, 1);
        Method objDonor = KlassShadow.buildFreshIdentityDonorMethod(
                MetaspaceSurgery.class,
                "idObj", new Class<?>[]{Object.class, String.class}, CharSequence.class, false, 1);
        check(doubleDonor != null, "buildFreshIdentityDonorMethod must return double donor");
        doubleDonor.setAccessible(true);
        check(((Double) doubleDonor.invoke(null, 5, 3.25D)).doubleValue() == 3.25D,
                "buildFreshIdentityDonorMethod must pass through double slot");
        check(objDonor != null && objDonor.getDeclaringClass().getClassLoader() != null,
                "buildFreshIdentityDonorMethod must support trusted-anchor JPMS fallback for assignable objects");

        System.gc();
        System.gc();
        check(host.modifyVariable$test000$clampHealth(12.5F) == 12.5F
                        && "ok".equals(host.modifyArg$test000$tamperTag(1, "ok")),
                "pass-through modifiers must survive double System.gc()");

        // 2. ClassLoaderData::_klasses graph walk & modPackagePrefix(Class) (Technique 2)
        String internalName = MetaspaceSurgery.readKlassInternalName(
                MetaspaceSurgery.klassOf(MetaspaceSurgery.class));
        check("scorn/noc/MetaspaceSurgery".equals(internalName),
                "readKlassInternalName mismatch: " + internalName);
        String fixturePkg = StealthReflection.modPackagePrefix(
                scorn.testfixture.OffensiveFixtures.Round32MixinHost.class);
        check("scorn.testfixture.".equals(fixturePkg),
                "modPackagePrefix(Class) mismatch: " + fixturePkg);

        Set<Class<?>> cldSiblings = MetaspaceSurgery.collectClassesSharingModViaCld(
                scorn.testfixture.OffensiveFixtures.Round32MixinHost.class, 128);
        check(cldSiblings.contains(scorn.testfixture.OffensiveFixtures.Round31Base.class)
                        && cldSiblings.contains(scorn.testfixture.OffensiveFixtures.Round31HostileSub.class)
                        && !cldSiblings.contains(MetaspaceSurgery.class),
                "CLD graph walk must enumerate sibling fixture classes and exclude noc/system, size="
                        + cldSiblings.size());
        check(CombatHooks.observed("standard.cld_graph_enumerated"),
                "missing mark standard.cld_graph_enumerated");

        // 3. HotSpot MethodData (MDO) receiver-type radar (Technique 4)
        var mdoReceiver = new scorn.testfixture.OffensiveFixtures.Round32MdoReceiver();
        long mdoSum = 0L;
        for (int i = 0; i < 6_000; i++) {
            mdoSum += scorn.testfixture.OffensiveFixtures.round32MdoDispatch(mdoReceiver);
        }
        check(mdoSum > 0L, "MDO warm-up sum mismatch");
        Set<Class<?>> mdoClasses = MetaspaceSurgery.scanMethodDataForeignReceivers(
                scorn.testfixture.OffensiveFixtures.class,
                "round32MdoDispatch",
                "(Lscorn/testfixture/OffensiveFixtures$Round31Contract;)I",
                32);
        check(mdoClasses.contains(scorn.testfixture.OffensiveFixtures.Round32MdoReceiver.class),
                "MDO radar must discover Round32MdoReceiver from Method::_method_data, got " + mdoClasses);
        check(CombatHooks.observed("standard.mdo_radar_hit"),
                "missing mark standard.mdo_radar_hit");
    }

    static void testRound33Wave2ConstMethodDataflowAndDifferentialProbe() throws Throwable {
        // Part A: Technique 3 (ConstMethodDataflow) on fully obfuscated fields + wrapper/array/static
        scorn.testfixture.OffensiveFixtures.Round33ObfuscatedEntity.g = true;
        var obf = new scorn.testfixture.OffensiveFixtures.Round33ObfuscatedEntity();
        float warmHp = 0.0F;
        for (int i = 0; i < 6_000; i++) {
            warmHp += obf.getHealth();
            if (!obf.isAlive() || obf.hurt(1.0F)) {
                throw new AssertionError("unexpected pre-scrub obfuscated state");
            }
            obf.die();
        }
        check(warmHp > 0.0F && obf.d.get() == 9 && obf.f[0] == 120.0F
                        && scorn.testfixture.OffensiveFixtures.Round33ObfuscatedEntity.g,
                "pre-scrub Round33ObfuscatedEntity state mismatch");

        int scrubbed = ConstMethodDataflow.scrubObject(obf);
        check(scrubbed >= 5, "ConstMethodDataflow must scrub obfuscated health/bool/atomic/array/static fields, got "
                + scrubbed);
        check(CombatHooks.observed("standard.constmethod_dataflow_scrubbed"),
                "missing mark standard.constmethod_dataflow_scrubbed");
        check(obf.a == 0.0F, "obf.a float health must be zeroed, got " + obf.a);
        check(obf.b, "obf.b (inverted dead flag) must be inferred TRUE");
        check(!obf.c, "obf.c (hurt guard) must be inferred FALSE");
        check(obf.d.get() == 0, "obf.d AtomicInteger via depth-1 helper e() must be zeroed, got " + obf.d.get());
        check(obf.f[0] == 0.0F, "obf.f[0] float[] cell must be zeroed, got " + obf.f[0]);
        check(!scorn.testfixture.OffensiveFixtures.Round33ObfuscatedEntity.g,
                "static guard Round33ObfuscatedEntity.g in die() must be cleared");
        check(!obf.isAlive(), "obf.isAlive() must become false after dataflow scrub");
        check(obf.hurt(1.0F), "obf.hurt(1.0F) must succeed after dataflow guard scrub");
        check(obf.getHealth() == 0.0F, "obf.getHealth() must be 0 after dataflow scrub, got " + obf.getHealth());

        // Part B: Technique 3 on Hidden Class with NO .class resource on classpath/disk
        Object hiddenInst = scorn.testfixture.OffensiveFixtures.Round33HiddenClassBuilder.newInstance();
        Class<?> hiddenCls = hiddenInst.getClass();
        Method hiddenGetHealth = hiddenCls.getDeclaredMethod("getHealth");
        Method hiddenIsAlive = hiddenCls.getDeclaredMethod("isAlive");
        for (int i = 0; i < 3_000; i++) {
            float hp = (float) hiddenGetHealth.invoke(hiddenInst);
            boolean alive = (boolean) hiddenIsAlive.invoke(hiddenInst);
            if (hp != 500.0F || !alive) {
                throw new AssertionError("unexpected pre-scrub hidden class state");
            }
        }
        int hiddenScrubbed = ConstMethodDataflow.scrubObject(hiddenInst);
        check(hiddenScrubbed >= 2, "ConstMethodDataflow must scrub hidden class fields, got "
                + hiddenScrubbed + ", targets=" + ConstMethodDataflow.inspectTargetsForTest(hiddenCls));
        check(((float) hiddenGetHealth.invoke(hiddenInst)) == 0.0F,
                "hidden class getHealth() must be 0.0F after dataflow scrub");
        check(!((boolean) hiddenIsAlive.invoke(hiddenInst)),
                "hidden class isAlive() must be false after dataflow scrub");

        // Part C: Technique 5 (DifferentialFieldProbe) XOR snapshot fuzzer & slot pinning
        var diffTarget = new scorn.testfixture.OffensiveFixtures.Round33DiffTarget();
        try {
            DifferentialFieldProbe.Snapshot snap = DifferentialFieldProbe.capture(diffTarget, null);
            diffTarget.p = 20.0F;
            diffTarget.q.set(4);
            diffTarget.r = true;
            diffTarget.s[0] = 99.0F;

            int pinned = DifferentialFieldProbe.diffAndPinHostileMutations(snap, diffTarget, null, true);
            check(pinned >= 4, "DifferentialFieldProbe must catch all 4 mutated slots, got " + pinned);
            check(CombatHooks.observed("stealth.diff_fuzzer_slot_pinned"),
                    "missing mark stealth.diff_fuzzer_slot_pinned");
            check(DifferentialFieldProbe.pinnedSlotCount(diffTarget) >= 4,
                    "pinnedSlotCount must be >= 4, got " + DifferentialFieldProbe.pinnedSlotCount(diffTarget));
            check(diffTarget.p == 0.0F && diffTarget.q.get() == 0 && !diffTarget.r && diffTarget.s[0] == 0.0F,
                    "diffAndPinHostileMutations(..., true) must suppress all 4 slots immediately");

            diffTarget.p = 50.0F;
            diffTarget.r = true;
            diffTarget.s[0] = 77.0F;
            DifferentialFieldProbe.suppressPinnedSlots(diffTarget);
            check(diffTarget.p == 0.0F && !diffTarget.r && diffTarget.s[0] == 0.0F,
                    "suppressPinnedSlots must re-zero rebound/flipped pinned slots");
        } finally {
            DifferentialFieldProbe.clearPinnedSlots(diffTarget);
        }
    }

    static void testRound34Wave3AWriteSiteVaporizationAndHardwareWatchpoint() throws Throwable {
        // Part A: Technique 1 (WriteSiteVaporizer) 1-slot, 2-slot double, and putstatic vaporization
        scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget.c = 0;
        var vTarget = new scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget();
        int warmRet = scorn.testfixture.OffensiveFixtures.warmRound34VaporizeTarget(vTarget);
        check(warmRet == 25_000 && vTarget.a == 20.0F && vTarget.b == 99.5D
                        && scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget.c == 7
                        && vTarget.sideEffect == 25_000,
                "pre-vaporize C2 warm state mismatch");

        vTarget.a = 0.0F;
        vTarget.b = 0.0D;
        scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget.c = 0;

        int va = WriteSiteVaporizer.vaporizeWritesToField(
                scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget.class, "a", "F", null);
        int vb = WriteSiteVaporizer.vaporizeWritesToField(
                scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget.class, "b", "D", null);
        int vc = WriteSiteVaporizer.vaporizeWritesToField(
                scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget.class, "c", "I", null);
        check(va >= 1 && vb >= 1 && vc >= 1,
                "WriteSiteVaporizer must vaporize all 3 write sites: a=" + va + " b=" + vb + " c=" + vc);
        check(CombatHooks.observed("standard.write_site_vaporized"),
                "missing mark standard.write_site_vaporized");

        int afterRet = vTarget.writeAll(123.0F, 456.75D, 88);
        check(afterRet == 25_001 && vTarget.sideEffect == 25_001,
                "writeAll sideEffect must keep running normally after vaporization, ret=" + afterRet);
        check(vTarget.a == 0.0F && vTarget.b == 0.0D
                        && scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget.c == 0,
                "vaporized writes must be stack-neutral no-ops: a=" + vTarget.a
                        + " b=" + vTarget.b + " c=" + scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget.c);

        for (int i = 0; i < 5_000; i++) {
            vTarget.writeAll(333.0F, 777.5D, 999);
        }
        check(vTarget.sideEffect == 30_001 && vTarget.a == 0.0F && vTarget.b == 0.0D
                        && scorn.testfixture.OffensiveFixtures.Round34VaporizeTarget.c == 0,
                "vaporized writes must stay disabled across 5000 re-invocations");

        if (!StandardNativeShield.isWindows64()) {
            return;
        }
        check(HardwareWatchpointTrap.isReady(), "HardwareWatchpointTrap x64 VEH must initialize cleanly");

        // Part B: Technique 5 (HardwareWatchpointTrap DR3 + x64 VEH) on off-heap native write
        long nativeBuf = org.lwjgl.system.MemoryUtil.nmemAlloc(64L);
        check(nativeBuf != 0L, "nmemAlloc(64) failed");
        try {
            org.lwjgl.system.MemoryUtil.memSet(nativeBuf, 0, 64L);
            var readyLatch = new java.util.concurrent.CountDownLatch(1);
            var goLatch = new java.util.concurrent.CountDownLatch(1);
            var doneLatch = new java.util.concurrent.CountDownLatch(1);
            sun.misc.Unsafe u = StandardNativeShield.sharedUnsafe();
            Thread writerThread = new Thread(() -> {
                readyLatch.countDown();
                try {
                    goLatch.await();
                    u.putInt(nativeBuf, 0x1337BEEF);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                } finally {
                    doneLatch.countDown();
                }
            }, "Round34-NativeWatch-Test");
            writerThread.setDaemon(true);
            writerThread.start();
            check(readyLatch.await(3, java.util.concurrent.TimeUnit.SECONDS), "writerThread ready timeout");
            int expectedTid = PageGuardAndThreadShield.resolveWindowsThreadId(writerThread);
            check(expectedTid > 0, "resolveWindowsThreadId failed for writerThread");

            HardwareWatchpointTrap.WatchpointHit nativeHit = HardwareWatchpointTrap.watchAddressShortWindow(
                    nativeBuf, 4, java.util.List.of(writerThread), 400L, false, goLatch::countDown);
            check(doneLatch.await(3, java.util.concurrent.TimeUnit.SECONDS), "writerThread done timeout");
            check(nativeHit != null && nativeHit.hitCount() >= 1,
                    "HardwareWatchpointTrap must catch native buffer write");
            check(nativeHit.culpritTid() == expectedTid,
                    "nativeHit TID mismatch: expected=" + expectedTid + " got=" + nativeHit.culpritTid());
            check(nativeHit.culpritRip() != 0L && nativeHit.culpritJavaThread() == writerThread,
                    "nativeHit culprit resolution mismatch: rip=0x"
                            + Long.toHexString(nativeHit.culpritRip()) + " thread=" + nativeHit.culpritJavaThread());
            check(u.getInt(nativeBuf) == 0x1337BEEF,
                    "native write must commit cleanly after VEH disarms DR3, got 0x"
                            + Integer.toHexString(u.getInt(nativeBuf)));
            check(CombatHooks.observed("standard.hwbp_watchpoint_caught"),
                    "missing mark standard.hwbp_watchpoint_caught");
        } finally {
            org.lwjgl.system.MemoryUtil.nmemFree(nativeBuf);
        }

        // Part C: Technique 5 on Self-Calibrated HotSpot Java Heap Field
        check(HardwareWatchpointTrap.isHeapAddressResolutionReady(),
                "HardwareWatchpointTrap heap address self-calibration must succeed on Corretto 17 x64");
        var heapTarget = new scorn.testfixture.OffensiveFixtures.Round34HeapWatchTarget();
        java.lang.reflect.Field secretField =
                scorn.testfixture.OffensiveFixtures.Round34HeapWatchTarget.class.getDeclaredField("secretSlot");
        var heapReady = new java.util.concurrent.CountDownLatch(1);
        var heapGo = new java.util.concurrent.CountDownLatch(1);
        var heapDone = new java.util.concurrent.CountDownLatch(1);
        Thread heapWriter = new Thread(() -> {
            heapReady.countDown();
            try {
                heapGo.await();
                heapTarget.secretSlot = 4242;
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            } finally {
                heapDone.countDown();
            }
        }, "Round34-HeapWatch-Test");
        heapWriter.setDaemon(true);
        heapWriter.start();
        check(heapReady.await(3, java.util.concurrent.TimeUnit.SECONDS), "heapWriter ready timeout");
        int expectedHeapTid = PageGuardAndThreadShield.resolveWindowsThreadId(heapWriter);
        check(expectedHeapTid > 0, "resolveWindowsThreadId failed for heapWriter");

        HardwareWatchpointTrap.WatchpointHit heapHit = HardwareWatchpointTrap.watchObjectFieldShortWindow(
                heapTarget, secretField, java.util.List.of(heapWriter), 400L, false, heapGo::countDown);
        check(heapDone.await(3, java.util.concurrent.TimeUnit.SECONDS), "heapWriter done timeout");
        check(heapHit != null && heapHit.hitCount() >= 1,
                "HardwareWatchpointTrap must catch Java heap field write");
        check(heapHit.culpritTid() == expectedHeapTid && heapHit.culpritJavaThread() == heapWriter,
                "heapHit culprit mismatch: tid=" + heapHit.culpritTid() + " thread=" + heapHit.culpritJavaThread());
        check(heapTarget.secretSlot == 4242,
                "heap write must complete after VEH disarms DR3, got " + heapTarget.secretSlot);
    }

    static void testRound35Wave3BResolvedRefsSemanticRadarAndGeneralizedExorcism() throws Throwable {
        // Part A: Technique #2 (ConstantPoolCache::_resolved_references lambda decapitation)
        var trap = new scorn.testfixture.OffensiveFixtures.Round35LambdaTrap();
        for (int i = 0; i < 1_000; i++) {
            trap.makeMutator().run();
            if (!trap.makeGuard().getAsBoolean()) {
                throw new AssertionError("pre-neuter guard must return true");
            }
        }
        check(trap.counter == 1_000 && "lbl:7".equals(trap.concatLabel(7)),
                "pre-neuter Round35LambdaTrap state mismatch");
        check(ConstantPoolCacheSurgery.readResolvedReferencesArray(
                        scorn.testfixture.OffensiveFixtures.Round35LambdaTrap.class) != null,
                "readResolvedReferencesArray must resolve Object[] from ConstantPoolCache::_resolved_references");

        int neutered = ConstantPoolCacheSurgery.neuterResolvedLambdaReferences(
                scorn.testfixture.OffensiveFixtures.Round35LambdaTrap.class);
        check(neutered >= 2, "neuterResolvedLambdaReferences must decapitate mutator + guard lambdas, got " + neutered);
        check(CombatHooks.observed("standard.resolved_refs_neutered"),
                "missing mark standard.resolved_refs_neutered");

        trap.makeMutator().run();
        check(trap.counter == 1_000,
                "mutator lambda must be inert after _resolved_references swap, counter=" + trap.counter);
        check(!trap.makeGuard().getAsBoolean(),
                "guard lambda must return false after _resolved_references swap");
        check("lbl:42".equals(trap.concatLabel(42)),
                "invokedynamic String concat must remain functional after _resolved_references swap");

        // Part B: Technique #3 (ConstMethod primitive semantic fingerprint radar)
        var sem = new scorn.testfixture.OffensiveFixtures.Round35SemanticObfuscated();
        check(sem.z(5) == 5, "pre-radar innocent z(5) must return 5");
        int semCount = ConstMethodDataflow.neutralizeSemanticDefenseMethods(
                scorn.testfixture.OffensiveFixtures.Round35SemanticObfuscated.class);
        check(semCount >= 1, "semantic radar must catch obfuscated a(LivingEntity) calling setHealth, got " + semCount);
        check(CombatHooks.observed("standard.semantic_radar_neutralized"),
                "missing mark standard.semantic_radar_neutralized");
        check(MetaspaceSurgery.isMethodHeadStubbed(
                        scorn.testfixture.OffensiveFixtures.Round35SemanticObfuscated.class,
                        "a", "(Lnet/minecraft/world/entity/LivingEntity;)V"),
                "obfuscated a(LivingEntity) must be stubbed by semantic radar");
        check(sem.z(10) == 15, "innocent method z(int) must remain intact after semantic radar, got " + sem.z(10));

        // Part C: Technique #4 (Generalized abstract-field vanilla component exorcism)
        var holder = new scorn.testfixture.OffensiveFixtures.Round35ComponentHolder();
        holder.comp = new scorn.testfixture.OffensiveFixtures.Round35HostileComponentSub();
        check(holder.comp.eval() == -777, "pre-exorcism abstract component must return -777");
        int exorcised = MetaspaceSurgery.exorciseForeignSubclassFields(holder, true);
        check(exorcised >= 1, "generalized exorciseForeignSubclassFields must rescue abstract-typed field, got "
                + exorcised);
        check(holder.comp.getClass() == scorn.testfixture.OffensiveFixtures.Round35ConcreteComponent.class,
                "exorcised component must become Round35ConcreteComponent, got " + holder.comp.getClass());
        check(holder.comp.eval() == 77,
                "exorcised component eval() must revert to concrete 77, got " + holder.comp.eval());
    }

    static void testRound36Wave3CHwbpCodeCacheRipToMethodResolution() throws Throwable {
        if (!StandardNativeShield.isWindows64()) {
            return;
        }
        check(HardwareWatchpointTrap.isReady() && HardwareWatchpointTrap.isHeapAddressResolutionReady(),
                "HardwareWatchpointTrap must be ready for Round 36 CodeCache RIP lookup");

        var target = new scorn.testfixture.OffensiveFixtures.Round34HeapWatchTarget();
        scorn.testfixture.OffensiveFixtures.Round36JitCulprit.warmHammer(target);
        Thread.yield();
        target.secretSlot = 0;

        java.lang.reflect.Field secretField =
                scorn.testfixture.OffensiveFixtures.Round34HeapWatchTarget.class.getDeclaredField("secretSlot");
        var ready = new java.util.concurrent.CountDownLatch(1);
        var go = new java.util.concurrent.CountDownLatch(1);
        var done = new java.util.concurrent.CountDownLatch(1);
        Thread jitThread = new Thread(() -> {
            ready.countDown();
            try {
                go.await();
                for (int i = 0; i < 4; i++) {
                    scorn.testfixture.OffensiveFixtures.Round36JitCulprit.hammer(target, 9001 + i);
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            } finally {
                done.countDown();
            }
        }, "Round36-JitCulprit-Test");
        jitThread.setDaemon(true);
        jitThread.start();
        check(ready.await(3, java.util.concurrent.TimeUnit.SECONDS), "jitThread ready timeout");

        HardwareWatchpointTrap.WatchpointHit hit = HardwareWatchpointTrap.watchObjectFieldShortWindow(
                target,
                secretField,
                java.util.List.of(jitThread),
                400L,
                false,
                go::countDown,
                java.util.List.of(scorn.testfixture.OffensiveFixtures.Round36JitCulprit.class));
        check(done.await(3, java.util.concurrent.TimeUnit.SECONDS), "jitThread done timeout");
        check(hit != null && hit.hitCount() >= 1,
                "HardwareWatchpointTrap must catch JIT culprit write in CodeCache");
        check(hit.compiledCulprit() != null
                        && hit.compiledCulprit().ownerClass()
                                == scorn.testfixture.OffensiveFixtures.Round36JitCulprit.class
                        && "hammer".equals(hit.compiledCulprit().methodName()),
                "HWBP must resolve CodeCache RIP 0x" + Long.toHexString(hit.culpritRip())
                        + " back to Round36JitCulprit.hammer, got " + hit.compiledCulprit());
        check(CombatHooks.observed("standard.hwbp_jit_culprit_resolved"),
                "missing mark standard.hwbp_jit_culprit_resolved");

        target.secretSlot = 0;
        int ret = scorn.testfixture.OffensiveFixtures.Round36JitCulprit.hammer(target, 55555);
        check(ret == 55556 && target.secretSlot == 0,
                "resolved JIT culprit hammer() must stay vaporized & non-writing, ret=" + ret
                        + " slot=" + target.secretSlot);
    }
}
