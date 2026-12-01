package scorn.noc;

import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * Pure-Java verification suite for standard/noarg ASM weaving,
 * Unsafe/VarHandle interception, EventBus disarming, and runtime retransform contracts.
 */
public final class StandardPureJavaTest {
    private StandardPureJavaTest() {}

    private record WovenSpec(String owner, String name, String desc, boolean itf, String expectedHook) {}

    private static final List<WovenSpec> FOREIGN_SPECS = List.of(
            new WovenSpec("sun/misc/Unsafe", "putFloat", "(Ljava/lang/Object;JF)V", false,
                    "scorn/noc/CombatHooks.unsafe_putFloat(Ljava/lang/Object;Ljava/lang/Object;JF)V"),
            new WovenSpec("sun/misc/Unsafe", "putByte", "(Ljava/lang/Object;JB)V", false,
                    "scorn/noc/CombatHooks.unsafe_putByte(Ljava/lang/Object;Ljava/lang/Object;JB)V"),
            new WovenSpec("sun/misc/Unsafe", "getAndSetLong", "(Ljava/lang/Object;JJ)J", false,
                    "scorn/noc/CombatHooks.unsafe_getAndSetLong(Ljava/lang/Object;Ljava/lang/Object;JJ)J"),
            new WovenSpec("sun/misc/Unsafe", "copyMemory", "(Ljava/lang/Object;JLjava/lang/Object;JJ)V", false,
                    "scorn/noc/CombatHooks.unsafe_copyMemory(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;JJ)V"),
            new WovenSpec("sun/misc/Unsafe", "setMemory", "(Ljava/lang/Object;JJB)V", false,
                    "scorn/noc/CombatHooks.unsafe_setMemory(Ljava/lang/Object;Ljava/lang/Object;JJB)V"),
            new WovenSpec("jdk/internal/misc/Unsafe", "putShortOpaque", "(Ljava/lang/Object;JS)V", false,
                    "scorn/noc/CombatHooks.unsafe_putShortOpaque(Ljava/lang/Object;Ljava/lang/Object;JS)V"),
            new WovenSpec("jdk/internal/misc/Unsafe", "compareAndExchangeInt", "(Ljava/lang/Object;JII)I", false,
                    "scorn/noc/CombatHooks.unsafe_compareAndExchangeInt(Ljava/lang/Object;Ljava/lang/Object;JII)I"),
            new WovenSpec("jdk/internal/misc/Unsafe", "getAndAddInt", "(Ljava/lang/Object;JI)I", false,
                    "scorn/noc/CombatHooks.unsafe_getAndAddInt(Ljava/lang/Object;Ljava/lang/Object;JI)I"),
            new WovenSpec("java/lang/invoke/MethodHandles$Lookup", "findVarHandle",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;", false,
                    "scorn/noc/CombatHooks.guardedFindVarHandle(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"),
            new WovenSpec("java/lang/invoke/MethodHandles$Lookup", "unreflectVarHandle",
                    "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;", false,
                    "scorn/noc/CombatHooks.guardedUnreflectVarHandle(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;"),
            new WovenSpec("java/lang/invoke/MethodHandles$Lookup", "findSetter",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;", false,
                    "scorn/noc/CombatHooks.guardedFindSetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"),
            new WovenSpec("java/lang/invoke/MethodHandles$Lookup", "unreflectSetter",
                    "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;", false,
                    "scorn/noc/CombatHooks.guardedUnreflectSetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;"),
            new WovenSpec("net/minecraftforge/eventbus/api/IEventBus", "register", "(Ljava/lang/Object;)V", true,
                    "scorn/noc/CombatHooks.safeEventBusRegister(Ljava/lang/Object;Ljava/lang/Object;)V"),
            new WovenSpec("net/minecraftforge/eventbus/api/IEventBus", "shutdown", "()V", true,
                    "scorn/noc/CombatHooks.safeEventBusShutdown(Ljava/lang/Object;)V")
    );

    public static void main(String[] args) throws Throwable {
        testForeignAndRuntimeWeaving();
        testCoreMcWeaving();
        testLookupGuardsAndEventBusDisarm();
        testStandardBridgeContract();
        testThirdPartyStaticAndBusSweep();
        testServiceTraceConcealment();
        System.out.println("verifyStandard: ALL PASSED");
    }

    private static void check(boolean cond, String message) {
        if (!cond) throw new AssertionError("Assertion failed: " + message);
    }

    private static Object invokeTransformer(String methodName, Class<?>[] types, Object... args) throws Throwable {
        Method m = Class.forName("scorn.noc.launch.NocTransformer").getDeclaredMethod(methodName, types);
        m.setAccessible(true);
        return m.invoke(null, args);
    }

    private static byte[] transformViaNoc(String internalName, byte[] raw) throws Throwable {
        return (byte[]) invokeTransformer("transform",
                new Class<?>[]{String.class, byte[].class, boolean.class, byte[].class},
                internalName, raw, Boolean.FALSE, null);
    }

    private static Set<String> collectCalls(byte[] classBytes, String targetMethod, String targetDesc) {
        Set<String> calls = new HashSet<>();
        new ClassReader(classBytes).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
                if (targetMethod != null && (!targetMethod.equals(name) || !targetDesc.equals(desc))) return null;
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitMethodInsn(int opcode, String owner, String mName, String mDesc, boolean itf) {
                        calls.add(owner + "." + mName + mDesc);
                    }
                };
            }
        }, 0);
        return calls;
    }

    private static void pushDefault(MethodVisitor mv, Type type) {
        switch (type.getSort()) {
            case Type.BOOLEAN, Type.BYTE, Type.SHORT, Type.CHAR, Type.INT -> mv.visitInsn(Opcodes.ICONST_0);
            case Type.LONG -> mv.visitInsn(Opcodes.LCONST_0);
            case Type.FLOAT -> mv.visitInsn(Opcodes.FCONST_0);
            case Type.DOUBLE -> mv.visitInsn(Opcodes.DCONST_0);
            default -> mv.visitInsn(Opcodes.ACONST_NULL);
        }
    }

    private static byte[] buildForeignAttackerClass() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        String name = "com/example/hostile/Attacker";
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "HIT_COUNT", "I", null, 0).visitEnd();

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor strike = cw.visitMethod(Opcodes.ACC_PUBLIC, "strike", "()V", null, null);
        strike.visitCode();
        strike.visitFieldInsn(Opcodes.GETSTATIC, name, "HIT_COUNT", "I");
        strike.visitInsn(Opcodes.ICONST_1);
        strike.visitInsn(Opcodes.IADD);
        strike.visitFieldInsn(Opcodes.PUTSTATIC, name, "HIT_COUNT", "I");
        strike.visitInsn(Opcodes.RETURN);
        strike.visitMaxs(0, 0);
        strike.visitEnd();

        MethodVisitor isRemoved = cw.visitMethod(Opcodes.ACC_PUBLIC, "isRemoved", "()Z", null, null);
        isRemoved.visitCode();
        isRemoved.visitInsn(Opcodes.ICONST_0);
        isRemoved.visitInsn(Opcodes.IRETURN);
        isRemoved.visitMaxs(0, 0);
        isRemoved.visitEnd();

        MethodVisitor toStr = cw.visitMethod(Opcodes.ACC_PUBLIC, "toString", "()Ljava/lang/String;", null, null);
        toStr.visitCode();
        toStr.visitLdcInsn("attacker-alive");
        toStr.visitInsn(Opcodes.ARETURN);
        toStr.visitMaxs(0, 0);
        toStr.visitEnd();

        MethodVisitor abuse = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "abuse", "()V", null, null);
        abuse.visitCode();
        for (WovenSpec spec : FOREIGN_SPECS) {
            abuse.visitInsn(Opcodes.ACONST_NULL);
            for (Type arg : Type.getArgumentTypes(spec.desc)) {
                pushDefault(abuse, arg);
            }
            abuse.visitMethodInsn(spec.itf ? Opcodes.INVOKEINTERFACE : Opcodes.INVOKEVIRTUAL,
                    spec.owner, spec.name, spec.desc, spec.itf);
            int retSize = Type.getReturnType(spec.desc).getSize();
            if (retSize == 1) abuse.visitInsn(Opcodes.POP);
            else if (retSize == 2) abuse.visitInsn(Opcodes.POP2);
        }
        abuse.visitInsn(Opcodes.RETURN);
        abuse.visitMaxs(0, 0);
        abuse.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static Class<?> defineBytes(String name, byte[] bytes) {
        try {
            return new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
                @Override
                protected Class<?> findClass(String n) {
                    if (n.equals(name)) return defineClass(n, bytes, 0, bytes.length);
                    throw new NoClassDefFoundError(n);
                }
            }.loadClass(name);
        } catch (ClassNotFoundException e) {
            throw new AssertionError(e);
        }
    }

    private static void testForeignAndRuntimeWeaving() throws Throwable {
        byte[] raw = buildForeignAttackerClass();
        Set<String> calls = collectCalls(transformViaNoc("com/example/hostile/Attacker", raw), null, null);
        for (WovenSpec spec : FOREIGN_SPECS) {
            check(calls.contains(spec.expectedHook), "Missing woven call: " + spec.expectedHook);
        }

        byte[] singleMethod = (byte[]) invokeTransformer("neutralizeLoadedClass",
                new Class<?>[]{byte[].class, String.class, String.class}, raw, "strike", "()V");
        check(singleMethod != null, "single-method neutralization returned null");
        Class<?> cls1 = defineBytes("com.example.hostile.Attacker", singleMethod);
        Object inst1 = cls1.getDeclaredConstructor().newInstance();
        cls1.getMethod("strike").invoke(inst1);
        check(cls1.getField("HIT_COUNT").getInt(null) == 0, "neutralized strike() still ran");
        check(!(boolean) cls1.getMethod("isRemoved").invoke(inst1), "untargeted isRemoved() altered");

        byte[] classWide = (byte[]) invokeTransformer("neutralizeLoadedClass",
                new Class<?>[]{byte[].class, String.class, String.class}, raw, null, null);
        check(classWide != null, "class-wide neutralization returned null");
        Class<?> cls2 = defineBytes("com.example.hostile.Attacker", classWide);
        Object inst2 = cls2.getDeclaredConstructor().newInstance();
        cls2.getMethod("strike").invoke(inst2);
        check(cls2.getField("HIT_COUNT").getInt(null) == 0, "class-wide strike() still ran");
        check((boolean) cls2.getMethod("isRemoved").invoke(inst2), "stubDeadQueryTrue should force true");
        check("attacker-alive".equals(inst2.toString()), "toString() should be preserved");
    }

    private static void assertWoven(String internalName, String method, String desc, String expectedHook) throws Throwable {
        byte[] raw;
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/" + internalName + ".class")) {
            check(in != null, "Missing class resource: " + internalName);
            raw = in.readAllBytes();
        }
        check(collectCalls(transformViaNoc(internalName, raw), method, desc).contains(expectedHook),
                internalName + "." + method + " missing " + expectedHook);
    }

    private static void testCoreMcWeaving() throws Throwable {
        assertWoven("net/minecraft/client/KeyMapping", "releaseAll", "()V",
                "scorn/noc/CombatHooks.guardKeyReleaseAll()Z");
        String posHook = "scorn/noc/CombatHooks.guardFinitePosition(Lnet/minecraft/world/entity/Entity;DDD)Z";
        assertWoven("net/minecraft/world/entity/Entity", "absMoveTo", "(DDDFF)V", posHook);
        assertWoven("net/minecraft/world/entity/Entity", "moveTo", "(DDDFF)V", posHook);
        assertWoven("net/minecraft/world/entity/LivingEntity", "heal", "(F)V",
                "scorn/noc/CombatHooks.guardHeal(Lnet/minecraft/world/entity/Entity;F)Z");
    }

    private static void testLookupGuardsAndEventBusDisarm() throws Throwable {
        boolean blockedVh = false, blockedSetter = false;
        try {
            CombatHooks.guardedFindVarHandle(MethodHandles.lookup(), CombatHooks.class, "UNSAFE_DISPATCH",
                    ConcurrentHashMap.class);
        } catch (IllegalAccessException expected) {
            blockedVh = true;
        }
        check(blockedVh, "guardedFindVarHandle did not block scorn.noc target");

        try {
            CombatHooks.guardedFindSetter(MethodHandles.lookup(), CombatHooks.class, "UNSAFE_DISPATCH",
                    ConcurrentHashMap.class);
        } catch (IllegalAccessException expected) {
            blockedSetter = true;
        }
        check(blockedSetter, "guardedFindSetter did not block scorn.noc target");

        StealthEscalation.disarmEventBusAndMutePrefix("com.example.hostile.RogueHandler");
        check(!StealthEscalation.shouldBlockEventBusRegistration(String.class), "control class blocked");
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/RogueHandler", null, "java/lang/Object", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        cw.visitEnd();
        check(StealthEscalation.shouldBlockEventBusRegistration(
                defineBytes("com.example.hostile.RogueHandler", cw.toByteArray())),
                "disarmed prefix should block registration");
    }

    private static void testStandardBridgeContract() throws Throwable {
        String key = "scorn.noc.standard.rtBridge";
        Object prev = System.getProperties().remove(key);
        try {
            check(!NativeBridge.isStandardAgentReady(), "isStandardAgentReady must be false without bridge");
            AtomicInteger calls = new AtomicInteger();
            AtomicBoolean sawOp2 = new AtomicBoolean();
            Function<Object[], Integer> bridge = bridgeArgs -> {
                calls.incrementAndGet();
                int op = (Integer) bridgeArgs[0];
                if (op == 1) return "strike".equals(bridgeArgs[2]) ? 1 : 0;
                if (op == 2) {
                    sawOp2.set(true);
                    return ((Class<?>[]) bridgeArgs[1]).length;
                }
                return 0;
            };
            System.getProperties().put(key, bridge);
            if (NativeBridge.isStandardEdition()) {
                check(NativeBridge.isStandardAgentReady(), "isStandardAgentReady should claim Function bridge");
                check(NativeBridge.neutralizeStandardMethod(StandardPureJavaTest.class, "strike", "()V"),
                        "neutralizeStandardMethod should return true");
                int healed = NativeBridge.healStandardCoreClasses(StandardPureJavaTest.class, CombatHooks.class);
                check(healed == 2 && sawOp2.get() && calls.get() == 2,
                        "unexpected healStandardCoreClasses result: " + healed);
                Class<?>[] loaded = NativeBridge.standardLoadedModClasses();
                check(loaded == null || loaded.length == 0, "unexpected op=3 default result");
            } else {
                check(!NativeBridge.isStandardAgentReady(), "isStandardAgentReady must stay false outside standard");
                check(!NativeBridge.neutralizeStandardMethod(StandardPureJavaTest.class, "strike", "()V"),
                        "neutralizeStandardMethod must return false outside standard");
                check(NativeBridge.healStandardCoreClasses(StandardPureJavaTest.class) == 0,
                        "healStandardCoreClasses must return 0 outside standard");
            }
        } finally {
            var field = NativeBridge.class.getDeclaredField("standardRuntimeOps");
            field.setAccessible(true);
            field.set(null, null);
            if (prev != null) System.getProperties().put(key, prev);
            else System.getProperties().remove(key);
        }
    }

    private static void testServiceTraceConcealment() throws Throwable {
        Class<?> guardCls = Class.forName("scorn.noc.launch.LaunchPipelineGuard");
        Class<?> namedPathCls = Class.forName("cpw.mods.modlauncher.api.NamedPath");
        var ctor = namedPathCls.getConstructor(String.class, java.nio.file.Path[].class);
        Object keep = ctor.newInstance("keep", new java.nio.file.Path[]{java.nio.file.Path.of("mods/other-mod.jar")});
        Object hide = ctor.newInstance("hide", new java.nio.file.Path[]{java.nio.file.Path.of("mods/noc-0.1.4-standard.jar")});
        Method scrubFound = guardCls.getDeclaredMethod("scrubFoundList", List.class, java.nio.file.Path.class);
        scrubFound.setAccessible(true);
        @SuppressWarnings("unchecked")
        List<?> filtered = (List<?>) scrubFound.invoke(null, List.of(keep, hide),
                java.nio.file.Path.of("D:/game/mods/noc-0.1.4-standard.jar"));
        check(filtered != null && filtered.size() == 1 && filtered.get(0) == keep,
                "scrubFoundList should drop target jar and keep unrelated entries");

        java.lang.module.Configuration cfg = java.lang.module.Configuration.empty().resolve(
                java.lang.module.ModuleFinder.ofSystem(),
                java.lang.module.ModuleFinder.of(),
                Set.of("java.logging"));
        check(cfg.findModule("java.logging").isPresent(), "test Configuration should initially contain java.logging");
        Method scrubCfg = guardCls.getDeclaredMethod("scrubConfigurationModules",
                java.lang.module.Configuration.class, String.class);
        scrubCfg.setAccessible(true);
        check(Boolean.TRUE.equals(scrubCfg.invoke(null, cfg, "java.logging")),
                "scrubConfigurationModules should report modification");
        check(cfg.findModule("java.logging").isEmpty()
                        && cfg.modules().stream().noneMatch(m -> "java.logging".equals(m.name())),
                "scrubConfigurationModules should remove module from both modules and nameToModule");
    }

    private static Class<?> buildHiddenHolderClass(Object target) throws Throwable {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        String name = "com/example/thirdparty/SecretHolder";
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "DIRECT", "Ljava/lang/Object;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL, "LIST", "Ljava/util/List;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL, "MAP", "Ljava/util/Map;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL, "ATOM",
                "Ljava/util/concurrent/atomic/AtomicReference;", null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/ArrayList");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/ArrayList", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, name, "LIST", "Ljava/util/List;");
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashMap");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashMap", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, name, "MAP", "Ljava/util/Map;");
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/atomic/AtomicReference");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/atomic/AtomicReference", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, name, "ATOM", "Ljava/util/concurrent/atomic/AtomicReference;");
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        Class<?> cls = defineBytes("com.example.thirdparty.SecretHolder", cw.toByteArray());
        cls.getField("DIRECT").set(null, target);
        @SuppressWarnings("unchecked")
        List<Object> list = (List<Object>) cls.getField("LIST").get(null);
        list.add(target);
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> map = (java.util.Map<String, Object>) cls.getField("MAP").get(null);
        map.put("backup", target);
        @SuppressWarnings("unchecked")
        java.util.concurrent.atomic.AtomicReference<Object> atom =
                (java.util.concurrent.atomic.AtomicReference<Object>) cls.getField("ATOM").get(null);
        atom.set(target);
        return cls;
    }

    @SuppressWarnings("unchecked")
    private static void testThirdPartyStaticAndBusSweep() throws Throwable {
        if (!NativeBridge.isStandardEdition()) {
            check(StealthEscalation.sweepThirdPartyStaticAndBusRefs(new Object(), null) == 0,
                    "sweep without standard bridge returns 0 cleanly");
            return;
        }
        Object sentinel = new Object();
        Class<?> holderCls = buildHiddenHolderClass(sentinel);
        String key = "scorn.noc.standard.rtBridge";
        Object prev = System.getProperties().remove(key);
        try {
            Function<Object[], Integer> bridge = bridgeArgs -> {
                if ((Integer) bridgeArgs[0] == 3) {
                    Class<?>[] arr = new Class<?>[]{holderCls};
                    bridgeArgs[1] = arr;
                    return arr.length;
                }
                return 0;
            };
            System.getProperties().put(key, bridge);
            int detached = CombatKernel.sweepHeapRefs(sentinel, null);
            check(detached >= 4, "expected >= 4 detached refs, got " + detached);
            check(holderCls.getField("DIRECT").get(null) == null, "DIRECT static ref not cleared");
            check(((List<Object>) holderCls.getField("LIST").get(null)).isEmpty(), "LIST ref not cleared");
            check(((java.util.Map<String, Object>) holderCls.getField("MAP").get(null)).isEmpty(), "MAP ref not cleared");
            check(((java.util.concurrent.atomic.AtomicReference<Object>) holderCls.getField("ATOM").get(null)).get() == null,
                    "AtomicReference not cleared");
        } finally {
            var field = NativeBridge.class.getDeclaredField("standardRuntimeOps");
            field.setAccessible(true);
            field.set(null, null);
            if (prev != null) System.getProperties().put(key, prev);
            else System.getProperties().remove(key);
        }
    }
}
