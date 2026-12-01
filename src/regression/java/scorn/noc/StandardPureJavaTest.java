package scorn.noc;

import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Pure-Java verification suite for standard-edition bytecode weaving,
 * Unsafe/VarHandle interception, EventBus disarming, and runtime retransform contracts.
 */
public final class StandardPureJavaTest {
    private StandardPureJavaTest() {}

    public static void main(String[] args) throws Throwable {
        testForeignUnsafeAndLookupWeaving();
        testRuntimeNeutralizeLoadedClass();
        testKeyMappingAndEntityWeaving();
        testLookupGuardsAndEventBusDisarm();
        testStandardBridgeContract();
        System.out.println("verifyStandard: ALL PASSED");
    }

    private static void check(boolean cond, String message) {
        if (!cond) {
            throw new AssertionError("Assertion failed: " + message);
        }
    }

    private static byte[] transformViaNoc(String internalName, byte[] raw) throws Throwable {
        Class<?> transformer = Class.forName("scorn.noc.launch.NocTransformer");
        Method m = transformer.getDeclaredMethod("transform", String.class, byte[].class, boolean.class, byte[].class);
        m.setAccessible(true);
        return (byte[]) m.invoke(null, internalName, raw, Boolean.FALSE, null);
    }

    private static byte[] neutralizeViaNoc(byte[] raw, String name, String desc) throws Throwable {
        Class<?> transformer = Class.forName("scorn.noc.launch.NocTransformer");
        Method m = transformer.getDeclaredMethod("neutralizeLoadedClass", byte[].class, String.class, String.class);
        m.setAccessible(true);
        return (byte[]) m.invoke(null, raw, name, desc);
    }

    private static Set<String> collectHookTargets(byte[] classBytes) {
        Set<String> calls = new HashSet<>();
        new ClassReader(classBytes).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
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

        MethodVisitor abuse = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "abuse",
                "(Lsun/misc/Unsafe;Ljdk/internal/misc/Unsafe;Ljava/lang/invoke/MethodHandles$Lookup;"
                        + "Lnet/minecraftforge/eventbus/api/IEventBus;Ljava/lang/Object;JLjava/lang/reflect/Field;)V",
                null, null);
        abuse.visitCode();
        // sun/misc/Unsafe putFloat, putByte, getAndSetLong, copyMemory, setMemory
        abuse.visitVarInsn(Opcodes.ALOAD, 0);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitVarInsn(Opcodes.LLOAD, 5);
        abuse.visitInsn(Opcodes.FCONST_0);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "sun/misc/Unsafe", "putFloat", "(Ljava/lang/Object;JF)V", false);

        abuse.visitVarInsn(Opcodes.ALOAD, 0);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitVarInsn(Opcodes.LLOAD, 5);
        abuse.visitInsn(Opcodes.ICONST_1);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "sun/misc/Unsafe", "putByte", "(Ljava/lang/Object;JB)V", false);

        abuse.visitVarInsn(Opcodes.ALOAD, 0);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitVarInsn(Opcodes.LLOAD, 5);
        abuse.visitInsn(Opcodes.LCONST_0);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "sun/misc/Unsafe", "getAndSetLong", "(Ljava/lang/Object;JJ)J", false);
        abuse.visitInsn(Opcodes.POP2);

        abuse.visitVarInsn(Opcodes.ALOAD, 0);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitVarInsn(Opcodes.LLOAD, 5);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitVarInsn(Opcodes.LLOAD, 5);
        abuse.visitInsn(Opcodes.LCONST_1);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "sun/misc/Unsafe", "copyMemory",
                "(Ljava/lang/Object;JLjava/lang/Object;JJ)V", false);

        abuse.visitVarInsn(Opcodes.ALOAD, 0);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitVarInsn(Opcodes.LLOAD, 5);
        abuse.visitInsn(Opcodes.LCONST_1);
        abuse.visitInsn(Opcodes.ICONST_0);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "sun/misc/Unsafe", "setMemory", "(Ljava/lang/Object;JJB)V", false);

        // jdk/internal/misc/Unsafe putShortOpaque, compareAndExchangeInt, getAndAddInt
        abuse.visitVarInsn(Opcodes.ALOAD, 1);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitVarInsn(Opcodes.LLOAD, 5);
        abuse.visitInsn(Opcodes.ICONST_2);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "jdk/internal/misc/Unsafe", "putShortOpaque", "(Ljava/lang/Object;JS)V", false);

        abuse.visitVarInsn(Opcodes.ALOAD, 1);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitVarInsn(Opcodes.LLOAD, 5);
        abuse.visitInsn(Opcodes.ICONST_1);
        abuse.visitInsn(Opcodes.ICONST_2);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "jdk/internal/misc/Unsafe", "compareAndExchangeInt", "(Ljava/lang/Object;JII)I", false);
        abuse.visitInsn(Opcodes.POP);

        abuse.visitVarInsn(Opcodes.ALOAD, 1);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitVarInsn(Opcodes.LLOAD, 5);
        abuse.visitInsn(Opcodes.ICONST_1);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "jdk/internal/misc/Unsafe", "getAndAddInt", "(Ljava/lang/Object;JI)I", false);
        abuse.visitInsn(Opcodes.POP);

        // MethodHandles$Lookup findVarHandle, unreflectVarHandle, findSetter, unreflectSetter
        abuse.visitVarInsn(Opcodes.ALOAD, 2);
        abuse.visitLdcInsn(org.objectweb.asm.Type.getObjectType("java/lang/Object"));
        abuse.visitLdcInsn("x");
        abuse.visitLdcInsn(org.objectweb.asm.Type.getObjectType("java/lang/Object"));
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "findVarHandle",
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;", false);
        abuse.visitInsn(Opcodes.POP);

        abuse.visitVarInsn(Opcodes.ALOAD, 2);
        abuse.visitVarInsn(Opcodes.ALOAD, 7);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "unreflectVarHandle",
                "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;", false);
        abuse.visitInsn(Opcodes.POP);

        abuse.visitVarInsn(Opcodes.ALOAD, 2);
        abuse.visitLdcInsn(org.objectweb.asm.Type.getObjectType("java/lang/Object"));
        abuse.visitLdcInsn("x");
        abuse.visitLdcInsn(org.objectweb.asm.Type.getObjectType("java/lang/Object"));
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "findSetter",
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;", false);
        abuse.visitInsn(Opcodes.POP);

        abuse.visitVarInsn(Opcodes.ALOAD, 2);
        abuse.visitVarInsn(Opcodes.ALOAD, 7);
        abuse.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "unreflectSetter",
                "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;", false);
        abuse.visitInsn(Opcodes.POP);

        // IEventBus register + shutdown
        abuse.visitVarInsn(Opcodes.ALOAD, 3);
        abuse.visitVarInsn(Opcodes.ALOAD, 4);
        abuse.visitMethodInsn(Opcodes.INVOKEINTERFACE, "net/minecraftforge/eventbus/api/IEventBus", "register",
                "(Ljava/lang/Object;)V", true);

        abuse.visitVarInsn(Opcodes.ALOAD, 3);
        abuse.visitMethodInsn(Opcodes.INVOKEINTERFACE, "net/minecraftforge/eventbus/api/IEventBus", "shutdown",
                "()V", true);

        abuse.visitInsn(Opcodes.RETURN);
        abuse.visitMaxs(0, 0);
        abuse.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void testForeignUnsafeAndLookupWeaving() throws Throwable {
        byte[] woven = transformViaNoc("com/example/hostile/Attacker", buildForeignAttackerClass());
        Set<String> calls = collectHookTargets(woven);
        for (String expected : new String[]{
                "scorn/noc/CombatHooks.unsafe_putFloat(Ljava/lang/Object;Ljava/lang/Object;JF)V",
                "scorn/noc/CombatHooks.unsafe_putByte(Ljava/lang/Object;Ljava/lang/Object;JB)V",
                "scorn/noc/CombatHooks.unsafe_getAndSetLong(Ljava/lang/Object;Ljava/lang/Object;JJ)J",
                "scorn/noc/CombatHooks.unsafe_copyMemory(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;JJ)V",
                "scorn/noc/CombatHooks.unsafe_setMemory(Ljava/lang/Object;Ljava/lang/Object;JJB)V",
                "scorn/noc/CombatHooks.unsafe_putShortOpaque(Ljava/lang/Object;Ljava/lang/Object;JS)V",
                "scorn/noc/CombatHooks.unsafe_compareAndExchangeInt(Ljava/lang/Object;Ljava/lang/Object;JII)I",
                "scorn/noc/CombatHooks.unsafe_getAndAddInt(Ljava/lang/Object;Ljava/lang/Object;JI)I",
                "scorn/noc/CombatHooks.guardedFindVarHandle(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;",
                "scorn/noc/CombatHooks.guardedUnreflectVarHandle(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;",
                "scorn/noc/CombatHooks.guardedFindSetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;",
                "scorn/noc/CombatHooks.guardedUnreflectSetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;",
                "scorn/noc/CombatHooks.safeEventBusRegister(Ljava/lang/Object;Ljava/lang/Object;)V",
                "scorn/noc/CombatHooks.safeEventBusShutdown(Ljava/lang/Object;)V"
        }) {
            check(calls.contains(expected), "Missing woven call: " + expected);
        }
    }

    private static void testRuntimeNeutralizeLoadedClass() throws Throwable {
        byte[] raw = buildForeignAttackerClass();
        byte[] singleMethodStubbed = neutralizeViaNoc(raw, "strike", "()V");
        check(singleMethodStubbed != null, "single-method neutralization returned null");
        Class<?> cls1 = defineBytes("com.example.hostile.Attacker", singleMethodStubbed);
        Object inst1 = cls1.getDeclaredConstructor().newInstance();
        cls1.getMethod("strike").invoke(inst1);
        check(cls1.getField("HIT_COUNT").getInt(null) == 0, "neutralized strike() still ran");
        check(!(boolean) cls1.getMethod("isRemoved").invoke(inst1), "untargeted isRemoved() altered");

        byte[] classWideStubbed = neutralizeViaNoc(raw, null, null);
        check(classWideStubbed != null, "class-wide neutralization returned null");
        Class<?> cls2 = defineBytes("com.example.hostile.Attacker", classWideStubbed);
        Object inst2 = cls2.getDeclaredConstructor().newInstance();
        cls2.getMethod("strike").invoke(inst2);
        check(cls2.getField("HIT_COUNT").getInt(null) == 0, "class-wide strike() still ran");
        check((boolean) cls2.getMethod("isRemoved").invoke(inst2), "stubDeadQueryTrue should force true");
        check("attacker-alive".equals(inst2.toString()), "toString() should be preserved");
    }

    private static Class<?> defineBytes(String name, byte[] bytes) {
        ClassLoader cl = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String n) {
                if (n.equals(name)) {
                    return defineClass(n, bytes, 0, bytes.length);
                }
                throw new NoClassDefFoundError(n);
            }
        };
        try {
            return cl.loadClass(name);
        } catch (ClassNotFoundException e) {
            throw new AssertionError(e);
        }
    }

    private static void addVoidMethod(ClassWriter cw, String name, String desc, int access) {
        MethodVisitor mv = cw.visitMethod(access, name, desc, null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private static byte[] readClasspathClass(String internalName) throws Throwable {
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/" + internalName + ".class")) {
            check(in != null, "Missing class resource: " + internalName);
            return in.readAllBytes();
        }
    }

    private static Set<String> collectMethodHookTargets(byte[] classBytes, String targetMethod, String targetDesc) {
        Set<String> calls = new HashSet<>();
        new ClassReader(classBytes).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
                if (!targetMethod.equals(name) || !targetDesc.equals(desc)) {
                    return null;
                }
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

    private static void testKeyMappingAndEntityWeaving() throws Throwable {
        byte[] kmWoven = transformViaNoc("net/minecraft/client/KeyMapping",
                readClasspathClass("net/minecraft/client/KeyMapping"));
        check(collectMethodHookTargets(kmWoven, "releaseAll", "()V")
                        .contains("scorn/noc/CombatHooks.guardKeyReleaseAll()Z"),
                "KeyMapping.releaseAll missing guardKeyReleaseAll");

        byte[] entWoven = transformViaNoc("net/minecraft/world/entity/Entity",
                readClasspathClass("net/minecraft/world/entity/Entity"));
        String posHook = "scorn/noc/CombatHooks.guardFinitePosition(Lnet/minecraft/world/entity/Entity;DDD)Z";
        check(collectMethodHookTargets(entWoven, "absMoveTo", "(DDDFF)V").contains(posHook),
                "Entity.absMoveTo missing guardFinitePosition");
        check(collectMethodHookTargets(entWoven, "moveTo", "(DDDFF)V").contains(posHook),
                "Entity.moveTo missing guardFinitePosition");

        byte[] livingWoven = transformViaNoc("net/minecraft/world/entity/LivingEntity",
                readClasspathClass("net/minecraft/world/entity/LivingEntity"));
        check(collectMethodHookTargets(livingWoven, "heal", "(F)V")
                        .contains("scorn/noc/CombatHooks.guardHeal(Lnet/minecraft/world/entity/Entity;F)Z"),
                "LivingEntity.heal missing guardHeal");
    }

    private static void testLookupGuardsAndEventBusDisarm() {
        boolean blockedVarHandle = false;
        try {
            CombatHooks.guardedFindVarHandle(MethodHandles.lookup(), CombatHooks.class, "UNSAFE_DISPATCH",
                    java.util.concurrent.ConcurrentHashMap.class);
        } catch (IllegalAccessException expected) {
            blockedVarHandle = true;
        } catch (Throwable other) {
            throw new AssertionError("Unexpected exception from guardedFindVarHandle", other);
        }
        check(blockedVarHandle, "guardedFindVarHandle did not block scorn.noc target");

        boolean blockedSetter = false;
        try {
            CombatHooks.guardedFindSetter(MethodHandles.lookup(), CombatHooks.class, "UNSAFE_DISPATCH",
                    java.util.concurrent.ConcurrentHashMap.class);
        } catch (IllegalAccessException expected) {
            blockedSetter = true;
        } catch (Throwable other) {
            throw new AssertionError("Unexpected exception from guardedFindSetter", other);
        }
        check(blockedSetter, "guardedFindSetter did not block scorn.noc target");

        StealthEscalation.disarmEventBusAndMutePrefix("com.example.hostile.RogueHandler");
        check(StealthEscalation.shouldBlockEventBusRegistration("com.example.hostile.RogueHandler".getClass()) == false,
                "control String.class should not be blocked");
        Class<?> rogue = defineBytes("com.example.hostile.RogueHandler",
                buildSimpleClass("com/example/hostile/RogueHandler"));
        check(StealthEscalation.shouldBlockEventBusRegistration(rogue),
                "disarmed prefix should block registration of RogueHandler");
    }

    private static byte[] buildSimpleClass(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        addVoidMethod(cw, "<init>", "()V", Opcodes.ACC_PUBLIC);
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void testStandardBridgeContract() throws Throwable {
        String key = "scorn.noc.standard.rtBridge";
        Object prev = System.getProperties().remove(key);
        try {
            check(!NativeBridge.isStandardAgentReady(), "isStandardAgentReady must be false without bridge");
            AtomicInteger calls = new AtomicInteger();
            AtomicBoolean sawOp2 = new AtomicBoolean();
            java.util.function.Function<Object[], Integer> bridge = bridgeArgs -> {
                calls.incrementAndGet();
                int op = (Integer) bridgeArgs[0];
                if (op == 1) {
                    return "strike".equals(bridgeArgs[2]) ? 1 : 0;
                }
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
                        "neutralizeStandardMethod should return true for positive count");
                int healed = NativeBridge.healStandardCoreClasses(StandardPureJavaTest.class, CombatHooks.class);
                check(healed == 2 && sawOp2.get() && calls.get() == 2,
                        "unexpected healStandardCoreClasses result: healed=" + healed + ", calls=" + calls.get());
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
            if (prev != null) {
                System.getProperties().put(key, prev);
            } else {
                System.getProperties().remove(key);
            }
        }
    }
}
