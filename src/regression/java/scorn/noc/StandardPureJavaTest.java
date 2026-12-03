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

    private record WovenSpec(int opcode, String owner, String name, String desc, boolean itf, String expectedHook) {}

    private static WovenSpec virtualSpec(String owner, String name, String desc, String expectedHook) {
        return new WovenSpec(Opcodes.INVOKEVIRTUAL, owner, name, desc, false, expectedHook);
    }

    private static WovenSpec interfaceSpec(String owner, String name, String desc, String expectedHook) {
        return new WovenSpec(Opcodes.INVOKEINTERFACE, owner, name, desc, true, expectedHook);
    }

    private static WovenSpec staticSpec(String owner, String name, String desc, String expectedHook) {
        return new WovenSpec(Opcodes.INVOKESTATIC, owner, name, desc, false, expectedHook);
    }

    private static final List<WovenSpec> FOREIGN_SPECS = List.of(
            virtualSpec("sun/misc/Unsafe", "putFloat", "(Ljava/lang/Object;JF)V",
                    "scorn/noc/CombatHooks.unsafe_putFloat(Ljava/lang/Object;Ljava/lang/Object;JF)V"),
            virtualSpec("sun/misc/Unsafe", "putByte", "(Ljava/lang/Object;JB)V",
                    "scorn/noc/CombatHooks.unsafe_putByte(Ljava/lang/Object;Ljava/lang/Object;JB)V"),
            virtualSpec("sun/misc/Unsafe", "getAndSetLong", "(Ljava/lang/Object;JJ)J",
                    "scorn/noc/CombatHooks.unsafe_getAndSetLong(Ljava/lang/Object;Ljava/lang/Object;JJ)J"),
            virtualSpec("sun/misc/Unsafe", "copyMemory", "(Ljava/lang/Object;JLjava/lang/Object;JJ)V",
                    "scorn/noc/CombatHooks.unsafe_copyMemory(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;JJ)V"),
            virtualSpec("sun/misc/Unsafe", "setMemory", "(Ljava/lang/Object;JJB)V",
                    "scorn/noc/CombatHooks.unsafe_setMemory(Ljava/lang/Object;Ljava/lang/Object;JJB)V"),
            virtualSpec("jdk/internal/misc/Unsafe", "putShortOpaque", "(Ljava/lang/Object;JS)V",
                    "scorn/noc/CombatHooks.unsafe_putShortOpaque(Ljava/lang/Object;Ljava/lang/Object;JS)V"),
            virtualSpec("jdk/internal/misc/Unsafe", "compareAndExchangeInt", "(Ljava/lang/Object;JII)I",
                    "scorn/noc/CombatHooks.unsafe_compareAndExchangeInt(Ljava/lang/Object;Ljava/lang/Object;JII)I"),
            virtualSpec("jdk/internal/misc/Unsafe", "getAndAddInt", "(Ljava/lang/Object;JI)I",
                    "scorn/noc/CombatHooks.unsafe_getAndAddInt(Ljava/lang/Object;Ljava/lang/Object;JI)I"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findVarHandle",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;",
                    "scorn/noc/CombatHooks.guardedFindVarHandle(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findStaticVarHandle",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;",
                    "scorn/noc/CombatHooks.guardedFindStaticVarHandle(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "unreflectVarHandle",
                    "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;",
                    "scorn/noc/CombatHooks.guardedUnreflectVarHandle(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findSetter",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedFindSetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findStaticSetter",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedFindStaticSetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "unreflectSetter",
                    "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedUnreflectSetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findSpecial",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedFindSpecial(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "unreflectSpecial",
                    "(Ljava/lang/reflect/Method;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedUnreflectSpecial(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Method;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"),
            interfaceSpec("net/minecraftforge/eventbus/api/IEventBus", "register", "(Ljava/lang/Object;)V",
                    "scorn/noc/CombatHooks.safeEventBusRegister(Ljava/lang/Object;Ljava/lang/Object;)V"),
            interfaceSpec("net/minecraftforge/eventbus/api/IEventBus", "shutdown", "()V",
                    "scorn/noc/CombatHooks.safeEventBusShutdown(Ljava/lang/Object;)V"),
            virtualSpec("java/lang/Thread", "start", "()V",
                    "scorn/noc/CombatHooks.guardForeignThreadStart(Ljava/lang/Thread;)V"),
            staticSpec("java/lang/System", "load", "(Ljava/lang/String;)V",
                    "scorn/noc/CombatHooks.guardNativeLibraryLoad(Ljava/lang/String;)V"),
            virtualSpec("java/lang/Runtime", "loadLibrary", "(Ljava/lang/String;)V",
                    "scorn/noc/CombatHooks.guardNativeLibraryLoad(Ljava/lang/String;)V"),
            staticSpec("com/sun/jna/NativeLibrary", "getInstance", "(Ljava/lang/String;)Lcom/sun/jna/NativeLibrary;",
                    "scorn/noc/CombatHooks.guardNativeLibraryLoad(Ljava/lang/String;)V"),
            virtualSpec("com/sun/jna/NativeLibrary", "getFunction", "(Ljava/lang/String;)Lcom/sun/jna/Function;",
                    "scorn/noc/CombatHooks.guardJnaSymbolLookup(Ljava/lang/String;)V"),
            staticSpec("com/sun/jna/Function", "getFunction", "(Ljava/lang/String;Ljava/lang/String;)Lcom/sun/jna/Function;",
                    "scorn/noc/CombatHooks.guardJnaSymbolLookup(Ljava/lang/String;)V"),
            virtualSpec("com/sun/jna/NativeLibrary", "dispose", "()V",
                    "scorn/noc/CombatHooks.guardJnaDispose()V"),
            virtualSpec("javassist/ClassPool", "get", "(Ljava/lang/String;)Ljavassist/CtClass;",
                    "scorn/noc/CombatHooks.guardJavassistTarget(Ljava/lang/String;)V"),
            virtualSpec("javassist/CtClass", "toClass", "()Ljava/lang/Class;",
                    "scorn/noc/CombatHooks.guardJavassistOp(Ljava/lang/String;)V"),
            virtualSpec("javassist/CtClass", "toBytecode", "()[B",
                    "scorn/noc/CombatHooks.sanitizeClassBytes([B)[B"),
            staticSpec("java/nio/file/Files", "delete", "(Ljava/nio/file/Path;)V",
                    "scorn/noc/CombatHooks.guardedFilesDelete(Ljava/nio/file/Path;)V"),
            staticSpec("java/nio/file/Files", "newOutputStream",
                    "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/OutputStream;",
                    "scorn/noc/CombatHooks.guardedFilesNewOutputStream(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/OutputStream;"),
            staticSpec("java/nio/file/Files", "write", "(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;",
                    "scorn/noc/CombatHooks.guardedFilesWrite(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;"),
            staticSpec("java/nio/file/Files", "copy",
                    "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;",
                    "scorn/noc/CombatHooks.guardedFilesCopy(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;"),
            staticSpec("java/nio/file/Files", "writeString",
                    "(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;",
                    "scorn/noc/CombatHooks.guardedFilesWriteString(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;"),
            staticSpec("java/nio/channels/FileChannel", "open",
                    "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
                    "scorn/noc/CombatHooks.guardedFileChannelOpen(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;"),
            staticSpec("java/nio/file/FileSystems", "newFileSystem",
                    "(Ljava/net/URI;Ljava/util/Map;)Ljava/nio/file/FileSystem;",
                    "scorn/noc/CombatHooks.guardedNewFileSystem(Ljava/net/URI;Ljava/util/Map;)Ljava/nio/file/FileSystem;"),
            virtualSpec("java/io/File", "delete", "()Z",
                    "scorn/noc/CombatHooks.guardProtectedFileTarget(Ljava/lang/Object;)V"),
            virtualSpec("java/io/File", "renameTo", "(Ljava/io/File;)Z",
                    "scorn/noc/CombatHooks.guardedFileRenameTo(Ljava/io/File;Ljava/io/File;)Z"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findGetter",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedFindGetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findStaticGetter",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedFindStaticGetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "unreflectGetter",
                    "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedUnreflectGetter(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;"),
            staticSpec("java/lang/invoke/MethodHandles", "privateLookupIn",
                    "(Ljava/lang/Class;Ljava/lang/invoke/MethodHandles$Lookup;)Ljava/lang/invoke/MethodHandles$Lookup;",
                    "scorn/noc/CombatHooks.guardedPrivateLookupIn(Ljava/lang/Class;Ljava/lang/invoke/MethodHandles$Lookup;)Ljava/lang/invoke/MethodHandles$Lookup;"),
            virtualSpec("java/lang/reflect/Field", "setAccessible", "(Z)V",
                    "scorn/noc/CombatHooks.guardedSetAccessible(Ljava/lang/reflect/AccessibleObject;Z)V"),
            virtualSpec("java/lang/reflect/Field", "trySetAccessible", "()Z",
                    "scorn/noc/CombatHooks.guardedTrySetAccessible(Ljava/lang/reflect/AccessibleObject;)Z"),
            virtualSpec("java/lang/reflect/Field", "get", "(Ljava/lang/Object;)Ljava/lang/Object;",
                    "scorn/noc/CombatHooks.guardedFieldGet(Ljava/lang/reflect/Field;Ljava/lang/Object;)Ljava/lang/Object;"),
            virtualSpec("java/lang/reflect/Field", "set", "(Ljava/lang/Object;Ljava/lang/Object;)V",
                    "scorn/noc/CombatHooks.guardedFieldSet(Ljava/lang/reflect/Field;Ljava/lang/Object;Ljava/lang/Object;)V"),
            virtualSpec("java/lang/reflect/Field", "getFloat", "(Ljava/lang/Object;)F",
                    "scorn/noc/CombatHooks.guardedFieldGetFloat(Ljava/lang/reflect/Field;Ljava/lang/Object;)F"),
            virtualSpec("java/lang/reflect/Field", "setFloat", "(Ljava/lang/Object;F)V",
                    "scorn/noc/CombatHooks.guardedFieldSetFloat(Ljava/lang/reflect/Field;Ljava/lang/Object;F)V"),
            virtualSpec("java/lang/reflect/Field", "getBoolean", "(Ljava/lang/Object;)Z",
                    "scorn/noc/CombatHooks.guardedFieldGetBoolean(Ljava/lang/reflect/Field;Ljava/lang/Object;)Z"),
            virtualSpec("java/lang/reflect/Field", "setBoolean", "(Ljava/lang/Object;Z)V",
                    "scorn/noc/CombatHooks.guardedFieldSetBoolean(Ljava/lang/reflect/Field;Ljava/lang/Object;Z)V"),
            virtualSpec("java/lang/reflect/Field", "getInt", "(Ljava/lang/Object;)I",
                    "scorn/noc/CombatHooks.guardedFieldGetInt(Ljava/lang/reflect/Field;Ljava/lang/Object;)I"),
            virtualSpec("java/lang/reflect/Field", "setInt", "(Ljava/lang/Object;I)V",
                    "scorn/noc/CombatHooks.guardedFieldSetInt(Ljava/lang/reflect/Field;Ljava/lang/Object;I)V"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findVirtual",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedFindVirtual(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findStatic",
                    "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedFindStatic(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "unreflect",
                    "(Ljava/lang/reflect/Method;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedUnreflect(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Method;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/reflect/Method", "invoke",
                    "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
                    "scorn/noc/CombatHooks.guardedMethodInvoke(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"),
            virtualSpec("java/lang/reflect/Constructor", "newInstance",
                    "([Ljava/lang/Object;)Ljava/lang/Object;",
                    "scorn/noc/CombatHooks.guardConstructorNewInstance(Ljava/lang/reflect/Constructor;)V"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "findConstructor",
                    "(Ljava/lang/Class;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedFindConstructor(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "unreflectConstructor",
                    "(Ljava/lang/reflect/Constructor;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedUnreflectConstructor(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Constructor;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("java/lang/invoke/VarHandle", "toMethodHandle",
                    "(Ljava/lang/invoke/VarHandle$AccessMode;)Ljava/lang/invoke/MethodHandle;",
                    "scorn/noc/CombatHooks.guardedVarHandleToMethodHandle(Ljava/lang/invoke/VarHandle;Ljava/lang/invoke/VarHandle$AccessMode;)Ljava/lang/invoke/MethodHandle;"),
            virtualSpec("sun/reflect/ReflectionFactory", "newConstructorForSerialization",
                    "(Ljava/lang/Class;Ljava/lang/reflect/Constructor;)Ljava/lang/reflect/Constructor;",
                    "scorn/noc/CombatHooks.guardedNewConstructorForSerialization(Ljava/lang/Object;Ljava/lang/Class;Ljava/lang/reflect/Constructor;)Ljava/lang/reflect/Constructor;"),
            virtualSpec("java/lang/Class", "getDeclaredFields",
                    "()[Ljava/lang/reflect/Field;",
                    "scorn/noc/CombatHooks.guardedGetDeclaredFields(Ljava/lang/Class;)[Ljava/lang/reflect/Field;"),
            virtualSpec("java/lang/Class", "getDeclaredField",
                    "(Ljava/lang/String;)Ljava/lang/reflect/Field;",
                    "scorn/noc/CombatHooks.guardedGetDeclaredField(Ljava/lang/Class;Ljava/lang/String;)Ljava/lang/reflect/Field;"),
            virtualSpec("java/lang/Class", "getDeclaredMethods",
                    "()[Ljava/lang/reflect/Method;",
                    "scorn/noc/CombatHooks.guardedGetDeclaredMethods(Ljava/lang/Class;)[Ljava/lang/reflect/Method;"),
            staticSpec("java/lang/reflect/AccessibleObject", "setAccessible",
                    "([Ljava/lang/reflect/AccessibleObject;Z)V",
                    "scorn/noc/CombatHooks.guardedSetAccessibleBatch([Ljava/lang/reflect/AccessibleObject;Z)V"),
            virtualSpec("sun/misc/Unsafe", "allocateInstance",
                    "(Ljava/lang/Class;)Ljava/lang/Object;",
                    "scorn/noc/CombatHooks.unsafe_allocateInstance(Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/Object;"),
            virtualSpec("java/lang/invoke/MethodHandles$Lookup", "in",
                    "(Ljava/lang/Class;)Ljava/lang/invoke/MethodHandles$Lookup;",
                    "scorn/noc/CombatHooks.guardedLookupIn(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandles$Lookup;"),
            staticSpec("java/lang/System", "exit", "(I)V",
                    "scorn/noc/CombatHooks.guardedVmExit(I)V"),
            virtualSpec("java/lang/Runtime", "exit", "(I)V",
                    "scorn/noc/CombatHooks.guardedRuntimeExit(Ljava/lang/Runtime;I)V"),
            virtualSpec("java/lang/Runtime", "halt", "(I)V",
                    "scorn/noc/CombatHooks.guardedRuntimeHalt(Ljava/lang/Runtime;I)V")
    );

    public static void main(String[] args) throws Throwable {
        testForeignAndRuntimeWeaving();
        testCoreMcWeaving();
        testLookupGuardsAndEventBusDisarm();
        testExtendedRuntimeAndJdkGuards();
        testStandardBridgeContract();
        testThirdPartyStaticAndBusSweep();
        testServiceTraceConcealment();
        testStartupAuditAndStaticJarScanner();
        testForgeFirstBaselineAndStubRestore();
        testLookupGetterAndScopedFieldGuards();
        testEntityGetterIntegrityGuard();
        testStartupRiskFeedbackAndClientManager();
        testExpandedHierarchyAndPrimitiveReflectGuards();
        testStandardNativeShield();
        testBatchOneHardeningFixes();
        testBatchTwoHardeningFixes();
        testPureJavaDefenseUpgrades();
        testRedTeamHardeningFixes();
        testRound4OffenseDefenseUpgrades();
        testRound5SymmetryUpgrades();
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
            if (spec.opcode != Opcodes.INVOKESTATIC) {
                abuse.visitInsn(Opcodes.ACONST_NULL);
            }
            for (Type arg : Type.getArgumentTypes(spec.desc)) {
                pushDefault(abuse, arg);
            }
            abuse.visitMethodInsn(spec.opcode, spec.owner, spec.name, spec.desc, spec.itf);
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
        String shutdownHook = "scorn/noc/CombatHooks.guardClientExternalShutdown()Z";
        assertWoven("net/minecraft/client/Minecraft", "stop", "()V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "delayCrash", "(Lnet/minecraft/CrashReport;)V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "delayCrashRaw", "(Lnet/minecraft/CrashReport;)V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "crash", "(Lnet/minecraft/CrashReport;)V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "destroy", "()V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "close", "()V", shutdownHook);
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
                if (op == 6) {
                    return "secret".equals(bridgeArgs[3]) ? 1 : 0;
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
                check(NativeBridge.rewriteStandardCallerCallSites(
                                StandardPureJavaTest.class, "com/example/Mod", "secret", "()V") == 1,
                        "rewriteStandardCallerCallSites must delegate to op=6");
            } else {
                check(!NativeBridge.isStandardAgentReady(), "isStandardAgentReady must stay false outside standard");
                check(!NativeBridge.neutralizeStandardMethod(StandardPureJavaTest.class, "strike", "()V"),
                        "neutralizeStandardMethod must return false outside standard");
                check(NativeBridge.healStandardCoreClasses(StandardPureJavaTest.class) == 0,
                        "healStandardCoreClasses must return 0 outside standard");
                check(NativeBridge.rewriteStandardCallerCallSites(
                                StandardPureJavaTest.class, "com/example/Mod", "secret", "()V") == 0,
                        "rewriteStandardCallerCallSites must return 0 outside standard");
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

    private static void expectSecurityBlock(Runnable action, String message) {
        try {
            action.run();
        } catch (SecurityException expected) {
            return;
        }
        throw new AssertionError("Expected SecurityException: " + message);
    }

    private static byte[] buildMinimalAttachClass(String internalName, String methodName, String methodDesc,
            boolean isStatic) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        int access = Opcodes.ACC_PUBLIC | (isStatic ? Opcodes.ACC_STATIC : 0);
        MethodVisitor mv = cw.visitMethod(access, methodName, methodDesc, null, null);
        mv.visitCode();
        mv.visitInsn(Type.getReturnType(methodDesc).getSort() == Type.VOID ? Opcodes.RETURN : Opcodes.ACONST_NULL);
        if (Type.getReturnType(methodDesc).getSort() != Type.VOID) {
            mv.visitInsn(Opcodes.ARETURN);
        }
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void testExtendedRuntimeAndJdkGuards() throws Throwable {
        // 1) Attach & NativeLibraries JDK guard instrumentation + MagicAccessor / allowedModes early neutralization
        String[][] jdkCases = {
                {"com/sun/tools/attach/VirtualMachine", "attach",
                        "(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;", "true"},
                {"sun/tools/attach/AttachProviderImpl", "attachVirtualMachine",
                        "(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;", "false"},
                {"sun/tools/attach/HotSpotVirtualMachine", "loadAgent",
                        "(Ljava/lang/String;Ljava/lang/String;)V", "false"},
                {"jdk/internal/loader/NativeLibraries", "unload",
                        "(Ljdk/internal/loader/NativeLibrary;)V", "false"},
                {"java/lang/Thread", "stop", "()V", "false"},
                {"java/lang/Shutdown", "exit", "(I)V", "true"},
                {"java/lang/Shutdown", "halt", "(I)V", "true"}
        };
        for (String[] c : jdkCases) {
            byte[] src = buildMinimalAttachClass(c[0], c[1], c[2], Boolean.parseBoolean(c[3]));
            byte[] guarded = (byte[]) invokeTransformer("guardJdkClass",
                    new Class<?>[]{String.class, byte[].class, boolean.class, boolean.class, String.class},
                    c[0], src, Boolean.TRUE, Boolean.TRUE, "noc.test.prop");
            check(guarded != null, "guardJdkClass did not patch " + c[0] + "." + c[1]);
            Set<String> calls = collectCalls(guarded, c[1], c[2]);
            check(calls.contains("java/lang/SecurityException.<init>(Ljava/lang/String;)V"),
                    "Missing SecurityException throw in " + c[0] + "." + c[1]);
        }

        // MagicAccessorImpl subclass neutralization works even when standardGuards == false
        var sgField = Class.forName("scorn.noc.launch.NocTransformer").getDeclaredField("standardGuards");
        sgField.setAccessible(true);
        boolean prevStandardGuards = sgField.getBoolean(null);
        sgField.setBoolean(null, false);
        try {
            ClassWriter magicCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
            magicCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/MagicBypass", null,
                    "sun/reflect/MagicAccessorImpl", null);
            MethodVisitor mInit = magicCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
            mInit.visitCode();
            mInit.visitVarInsn(Opcodes.ALOAD, 0);
            mInit.visitMethodInsn(Opcodes.INVOKESPECIAL, "sun/reflect/MagicAccessorImpl", "<init>", "()V", false);
            mInit.visitInsn(Opcodes.RETURN);
            mInit.visitMaxs(0, 0);
            mInit.visitEnd();
            MethodVisitor mMv = magicCw.visitMethod(Opcodes.ACC_PUBLIC, "poke", "()Z", null, null);
            mMv.visitCode();
            mMv.visitInsn(Opcodes.ICONST_1);
            mMv.visitInsn(Opcodes.IRETURN);
            mMv.visitMaxs(0, 0);
            mMv.visitEnd();
            magicCw.visitEnd();
            byte[] neutralizedMagic = transformViaNoc("com/example/hostile/MagicBypass", magicCw.toByteArray());
            check(neutralizedMagic != null, "MagicAccessorImpl subclass should be rewritten when standardGuards=false");
            check(collectCalls(neutralizedMagic, "poke", "()Z").isEmpty(),
                    "MagicAccessorImpl subclass method should be stripped/stubbed");
        } finally {
            sgField.setBoolean(null, prevStandardGuards);
        }

        // 2) Unsafe low-offset object header (klassptr) & scoped Member/Lookup meta write protection
        var unsafeField = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe");
        unsafeField.setAccessible(true);
        Object unsafe = unsafeField.get(null);
        int[] holderBox = new int[]{42};
        long arrBase = ((Number) unsafe.getClass().getMethod("arrayBaseOffset", Class.class)
                .invoke(unsafe, int[].class)).longValue();
        record HeaderSample(int value) {}
        HeaderSample sample = new HeaderSample(77);
        CombatHooks.unsafe_putInt(unsafe, sample, 8L, 0x12345678);
        CombatHooks.unsafe_putInt(unsafe, MethodHandles.lookup(), 12L, -1);
        CombatHooks.unsafe_putInt(unsafe, holderBox, arrBase, 99);
        check(sample.value() == 77 && holderBox[0] == 99,
                "Header sample must stay intact and normal array write must still work");

        Method blockUnsafeMethod = CombatHooks.class.getDeclaredMethod("blockUnsafeWrite", Object.class, long.class);
        blockUnsafeMethod.setAccessible(true);
        ClassWriter plainCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        plainCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/thirdparty/PlainBean", null, "java/lang/Object", null);
        plainCw.visitField(Opcodes.ACC_PRIVATE, "secret", "I", null, 0).visitEnd();
        plainCw.visitEnd();
        Class<?> plainBeanCls = defineBytes("com.example.thirdparty.PlainBean", plainCw.toByteArray());
        java.lang.reflect.Field benignField = plainBeanCls.getDeclaredField("secret");
        java.lang.reflect.Field protectedField = CombatHooks.class.getDeclaredField("UNSAFE_DISPATCH");
        check(Boolean.FALSE.equals(blockUnsafeMethod.invoke(null, benignField, 12L)),
                "Benign non-protected Member must not be blocked at offset >= 12");
        check(Boolean.TRUE.equals(blockUnsafeMethod.invoke(null, protectedField, 12L)),
                "Protected CombatHooks Member must be blocked");

        // 3) findSpecial / findStaticVarHandle / NativeLibrary / JNA / Javassist / File target checks
        boolean specialBlocked = false;
        try {
            CombatHooks.guardedFindSpecial(MethodHandles.lookup(), Thread.class, "stop",
                    java.lang.invoke.MethodType.methodType(void.class), StandardPureJavaTest.class);
        } catch (IllegalAccessException expected) {
            specialBlocked = true;
        }
        check(specialBlocked, "guardedFindSpecial should deny Thread target");

        for (Class<?> protectedStaticCls : new Class<?>[]{
                Class.forName("jdk.internal.loader.NativeLibraries"),
                java.lang.module.Configuration.class}) {
            boolean blockedStaticVh = false;
            try {
                CombatHooks.guardedFindStaticVarHandle(MethodHandles.lookup(), protectedStaticCls,
                        "modules", Set.class);
            } catch (IllegalAccessException expected) {
                blockedStaticVh = true;
            }
            check(blockedStaticVh, "guardedFindStaticVarHandle did not block " + protectedStaticCls.getName());
        }

        CombatHooks.guardNativeLibraryLoad("kernel32");
        CombatHooks.guardNativeLibraryLoad("music_instrument.dll");
        CombatHooks.guardJnaSymbolLookup("GetCurrentProcessId");
        CombatHooks.guardJavassistTarget("com.example.NormalModHelper");
        CombatHooks.guardProtectedFileTarget("config/my-mod.toml");
        expectSecurityBlock(() -> CombatHooks.guardNativeLibraryLoad("instrument.dll"), "instrument.dll load");
        expectSecurityBlock(() -> CombatHooks.guardNativeLibraryLoad("C:/jdk/bin/instrument.dll"), "bin/instrument.dll load");
        expectSecurityBlock(() -> CombatHooks.guardNativeLibraryLoad("C:/Temp/evil.sys"), ".sys load");
        expectSecurityBlock(() -> CombatHooks.guardNativeLibraryLoad("jvm"), "jvm native load");
        expectSecurityBlock(() -> CombatHooks.guardJnaSymbolLookup("JNI_GetCreatedJavaVMs"), "JNI_GetCreatedJavaVMs");
        expectSecurityBlock(() -> CombatHooks.guardJnaSymbolLookup("Agent_OnAttach"), "Agent_OnAttach");
        expectSecurityBlock(() -> CombatHooks.guardJavassistTarget("net.minecraft.world.entity.LivingEntity"),
                "Javassist MC target");
        expectSecurityBlock(() -> CombatHooks.guardProtectedFileTarget("D:/MC/mods/other-mod.jar"), "mods jar write");
        expectSecurityBlock(() -> CombatHooks.guardProtectedFileTarget("D:/MC/config/../mods/other.jar"),
                "normalized mods jar traversal write");
        expectSecurityBlock(() -> CombatHooks.guardedFileRenameTo(
                new java.io.File("D:/MC/mods/a.jar"), new java.io.File("D:/MC/mods/a.jar.disabled")),
                "mods jar renameTo disabled");
        expectSecurityBlock(() -> CombatHooks.guardRandomAccessFile("D:/MC/mods/noc-0.1.4.jar", "rw"),
                "RandomAccessFile rw mods jar");
        CombatHooks.guardRandomAccessFile("D:/MC/mods/noc-0.1.4.jar", "r");
        expectSecurityBlock(() -> CombatHooks.guardProtectedFileTarget("C:/Windows/Temp/k.sys"), "sys file write");
        expectSecurityBlock(() -> {
            try {
                CombatHooks.guardedNewFileSystem(
                        java.net.URI.create("jar:file:/D:/MC/mods/other.jar!/"),
                        java.util.Map.of("create", "true"));
            } catch (java.io.IOException e) {
                throw new RuntimeException(e);
            }
        }, "zipfs newFileSystem create on mods jar");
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

    private static void testStartupAuditAndStaticJarScanner() throws Throwable {
        Class<?> guardCls = Class.forName("scorn.noc.launch.LaunchPipelineGuard");
        var auditFn = guardCls.getMethod("auditStartupEnvironment",
                List.class, java.util.Map.class, java.util.Map.class, java.util.Map.class, java.nio.file.Path.class);
        java.nio.file.Path selfJar = java.nio.file.Path.of("mods", "noc-0.1.4-standard.jar");
        @SuppressWarnings("unchecked")
        var cleanAudit = (java.util.Map<String, Object>) auditFn.invoke(null,
                List.of("-Xmx4G", "-javaagent:mods/noc-0.1.4-standard.jar"),
                java.util.Map.of("PATH", "C:/Windows"),
                java.util.Map.of(),
                java.util.Map.of(),
                selfJar);
        check(Boolean.FALSE.equals(cleanAudit.get("elevated")), "self-agent must not trigger elevated audit");

        @SuppressWarnings("unchecked")
        var riskyAudit = (java.util.Map<String, Object>) auditFn.invoke(null,
                List.of("-javaagent:evil-agent.jar", "-agentlib:jdwp=transport=dt_socket,server=y"),
                java.util.Map.of("JAVA_TOOL_OPTIONS", "-javaagent:x.jar"),
                java.util.Map.of(),
                java.util.Map.of(),
                selfJar);
        check(Boolean.TRUE.equals(riskyAudit.get("elevated")), "external agent & JAVA_TOOL_OPTIONS must flag elevated");
        @SuppressWarnings("unchecked")
        var findings = (List<String>) riskyAudit.get("findings");
        check(findings.contains("jvm:javaagent") && findings.contains("env:JAVA_TOOL_OPTIONS"),
                "expected jvm:javaagent & env:JAVA_TOOL_OPTIONS in " + findings);

        // Zero-load ASM static scanner on a temporary mod jar whose <clinit> throws if loaded
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/scan/ProbeEntity", null,
                "net/minecraft/world/entity/Entity", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "probe", "()V", null, null);
        mv.visitCode();
        mv.visitLdcInsn("x");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "com/sun/tools/attach/VirtualMachine", "attach",
                "(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;", false);
        mv.visitInsn(Opcodes.POP);
        mv.visitLdcInsn("evil");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "loadLibrary", "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(2, 0);
        mv.visitEnd();
        cw.visitEnd();

        java.nio.file.Path tempJar = java.nio.file.Files.createTempFile("noc-scan-", ".jar");
        try {
            try (var zos = new java.util.zip.ZipOutputStream(java.nio.file.Files.newOutputStream(tempJar))) {
                zos.putNextEntry(new java.util.zip.ZipEntry("com/example/scan/ProbeEntity.class"));
                zos.write(cw.toByteArray());
                zos.closeEntry();
            }
            java.util.Map<String, Set<String>> children = new ConcurrentHashMap<>();
            java.util.Map<String, Set<String>> risks = new ConcurrentHashMap<>();
            var scanFn = guardCls.getMethod("scanJarHeadersAndRisks",
                    java.nio.file.Path.class, java.util.Map.class, java.util.Map.class);
            int scanned = (Integer) scanFn.invoke(null, tempJar, children, risks);
            check(scanned == 1, "expected 1 scanned class, got " + scanned);
            check(children.getOrDefault("net/minecraft/world/entity/Entity", Set.of())
                    .contains("com/example/scan/ProbeEntity"), "parent->child index missing ProbeEntity");
            Set<String> tags = risks.getOrDefault("com/example/scan/ProbeEntity", Set.of());
            check(tags.contains("ATTACH_API") && tags.contains("NATIVE_LOAD"),
                    "missing ATTACH_API/NATIVE_LOAD tags: " + tags);
        } finally {
            java.nio.file.Files.deleteIfExists(tempJar);
        }
    }

    private static void testForgeFirstBaselineAndStubRestore() throws Throwable {
        Class<?> replayCls = Class.forName("scorn.noc.launch.LaunchPipelineReplay");
        var selectFn = replayCls.getDeclaredMethod("selectCompatibleBaselineEntry",
                List.class, String.class, int.class);
        selectFn.setAccessible(true);

        byte[] futureMajor = new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0x03, (byte) 0xE7, 0, 1};
        byte[] forgeBytes = new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0x00, 61, 1, 2, 3, 4};
        byte[] vanillaBytes = new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0x00, 61, 9, 9, 9, 9};

        java.nio.file.Path futJar = java.nio.file.Files.createTempFile("noc-fut-", ".jar");
        java.nio.file.Path forgeJar = java.nio.file.Files.createTempFile("forge-1.20.1-47.4.0-client", ".jar");
        java.nio.file.Path vanJar = java.nio.file.Files.createTempFile("client-1.20.1-srg", ".jar");
        try {
            writeSingleEntryJar(futJar, "net/minecraft/client/Minecraft.class", futureMajor);
            writeSingleEntryJar(forgeJar, "net/minecraft/client/Minecraft.class", forgeBytes);
            writeSingleEntryJar(vanJar, "net/minecraft/client/Minecraft.class", vanillaBytes);
            writeSingleEntryJar(vanJar, "net/minecraft/world/entity/VanillaOnly.class", vanillaBytes);

            byte[] chosenMc = (byte[]) selectFn.invoke(null,
                    List.of(futJar, forgeJar, vanJar), "net/minecraft/client/Minecraft.class", 65);
            check(java.util.Arrays.equals(forgeBytes, chosenMc), "expected Forge-patched jar over future & vanilla jars");

            byte[] fallbackOnly = (byte[]) selectFn.invoke(null,
                    List.of(futJar, forgeJar, vanJar), "net/minecraft/world/entity/VanillaOnly", 65);
            check(java.util.Arrays.equals(vanillaBytes, fallbackOnly), "expected vanilla fallback when absent in Forge jar");
        } finally {
            java.nio.file.Files.deleteIfExists(futJar);
            java.nio.file.Files.deleteIfExists(forgeJar);
            java.nio.file.Files.deleteIfExists(vanJar);
        }

        // Verify restoreStubbedCoreBodies restores a stubbed ServerLevel.tick body from baseline
        ClassWriter baseCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        baseCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/server/level/ServerLevel", null, "java/lang/Object", null);
        MethodVisitor bm = baseCw.visitMethod(Opcodes.ACC_PUBLIC, "tick", "(Ljava/util/function/BooleanSupplier;)V", null, null);
        bm.visitCode();
        bm.visitVarInsn(Opcodes.ALOAD, 0);
        bm.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/CleanBaselineMarker", "ran", "(Ljava/lang/Object;)V", false);
        bm.visitInsn(Opcodes.RETURN);
        bm.visitMaxs(1, 2);
        bm.visitEnd();
        baseCw.visitEnd();

        ClassWriter stubCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        stubCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/server/level/ServerLevel", null, "java/lang/Object", null);
        MethodVisitor sm = stubCw.visitMethod(Opcodes.ACC_PUBLIC, "tick", "(Ljava/util/function/BooleanSupplier;)V", null, null);
        sm.visitCode();
        sm.visitInsn(Opcodes.RETURN);
        sm.visitMaxs(0, 2);
        sm.visitEnd();
        stubCw.visitEnd();

        var restoreMethod = Class.forName("scorn.noc.launch.NocTransformer").getDeclaredMethod(
                "transform", String.class, byte[].class, boolean.class, byte[].class);
        restoreMethod.setAccessible(true);
        byte[] restored = (byte[]) restoreMethod.invoke(null,
                "net/minecraft/server/level/ServerLevel", stubCw.toByteArray(), Boolean.TRUE, baseCw.toByteArray());
        Set<String> calls = collectCalls(restored, "tick", "(Ljava/util/function/BooleanSupplier;)V");
        check(calls.stream().anyMatch(c -> c.startsWith("com/example/CleanBaselineMarker.ran")),
                "stubbed ServerLevel.tick was not restored from clean baseline: " + calls);
    }

    private static void writeSingleEntryJar(java.nio.file.Path jar, String entryName, byte[] data) throws java.io.IOException {
        try (var zos = new java.util.zip.ZipOutputStream(java.nio.file.Files.newOutputStream(jar))) {
            zos.putNextEntry(new java.util.zip.ZipEntry(entryName));
            zos.write(data);
            zos.closeEntry();
        }
    }

    @FunctionalInterface
    private interface ThrowingAction {
        void run() throws Throwable;
    }

    private static void expectIllegalAccess(ThrowingAction action, String message) throws Throwable {
        try {
            action.run();
        } catch (IllegalAccessException expected) {
            return;
        }
        throw new AssertionError("Expected IllegalAccessException: " + message);
    }

    private static Class<?> cachedBenignConfigCls;

    private static Class<?> benignConfigClass() throws Throwable {
        if (cachedBenignConfigCls != null) return cachedBenignConfigCls;
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/benign/BenignConfig", null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC, "label", "Ljava/lang/String;", null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitLdcInsn("ok");
        init.visitFieldInsn(Opcodes.PUTFIELD, "com/example/benign/BenignConfig", "label", "Ljava/lang/String;");
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(2, 1);
        init.visitEnd();
        cw.visitEnd();
        cachedBenignConfigCls = defineBytes("com.example.benign.BenignConfig", cw.toByteArray());
        return cachedBenignConfigCls;
    }

    private static void testLookupGetterAndScopedFieldGuards() throws Throwable {
        MethodHandles.Lookup lk = MethodHandles.lookup();
        expectIllegalAccess(() -> CombatHooks.guardedPrivateLookupIn(cpw.mods.modlauncher.Launcher.class, lk),
                "privateLookupIn Launcher blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindGetter(lk, java.lang.module.Configuration.class, "parents", List.class),
                "findGetter Configuration blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindStaticGetter(lk,
                        net.minecraftforge.fml.loading.ModDirTransformerDiscoverer.class, "found", List.class),
                "findStaticGetter ModDirTransformerDiscoverer blocked");

        // Benign third-party mod class outside protected packages must still reflectively read/write freely
        Class<?> benignCls = benignConfigClass();
        Object cfg = benignCls.getConstructor().newInstance();
        var cfgField = benignCls.getDeclaredField("label");
        CombatHooks.guardedSetAccessible(cfgField, true);
        check("ok".equals(CombatHooks.guardedFieldGet(cfgField, cfg)), "benign mod Field.get must succeed");
        CombatHooks.guardedFieldSet(cfgField, cfg, "updated");
        check("updated".equals(cfgField.get(cfg)), "benign mod Field.set must succeed");

        var launcherInstField = cpw.mods.modlauncher.Launcher.class.getDeclaredField("INSTANCE");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(launcherInstField, true),
                "setAccessible Launcher.INSTANCE blocked");
        check(!CombatHooks.guardedTrySetAccessible(launcherInstField),
                "trySetAccessible Launcher.INSTANCE must return false");
        expectIllegalAccess(() -> CombatHooks.guardedFieldGet(launcherInstField, null),
                "Field.get Launcher.INSTANCE blocked");
        var getterField = net.minecraft.world.level.entity.PersistentEntitySectionManager.class
                .getDeclaredField("entityGetter");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(getterField, true),
                "setAccessible entityGetter blocked");
    }

    private static void testEntityGetterIntegrityGuard() throws Throwable {
        var uField = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
        uField.setAccessible(true);
        sun.misc.Unsafe u = (sun.misc.Unsafe) uField.get(null);
        @SuppressWarnings("unchecked")
        var mgr = (net.minecraft.world.level.entity.PersistentEntitySectionManager<net.minecraft.world.entity.Entity>)
                u.allocateInstance(net.minecraft.world.level.entity.PersistentEntitySectionManager.class);
        var lookup = new net.minecraft.world.level.entity.EntityLookup<net.minecraft.world.entity.Entity>();
        var sections = (net.minecraft.world.level.entity.EntitySectionStorage<net.minecraft.world.entity.Entity>)
                u.allocateInstance(net.minecraft.world.level.entity.EntitySectionStorage.class);
        StealthEscalation.writeField(mgr, "f_157494_", "visibleEntityStorage", lookup);
        StealthEscalation.writeField(mgr, "f_157495_", "sectionStorage", sections);

        // 1. Tampered proxy replacing entityGetter with an anonymous LevelEntityGetter
        var fakeGetter = new net.minecraft.world.level.entity.LevelEntityGetter<net.minecraft.world.entity.Entity>() {
            @Override public net.minecraft.world.entity.Entity get(int id) { return null; }
            @Override public net.minecraft.world.entity.Entity get(java.util.UUID uuid) { return null; }
            @Override public Iterable<net.minecraft.world.entity.Entity> getAll() { return List.of(); }
            @Override public <U extends net.minecraft.world.entity.Entity> void get(
                    net.minecraft.world.level.entity.EntityTypeTest<net.minecraft.world.entity.Entity, U> test,
                    net.minecraft.util.AbortableIterationConsumer<U> consumer) {}
            @Override public void get(net.minecraft.world.phys.AABB box,
                    java.util.function.Consumer<net.minecraft.world.entity.Entity> consumer) {}
            @Override public <U extends net.minecraft.world.entity.Entity> void get(
                    net.minecraft.world.level.entity.EntityTypeTest<net.minecraft.world.entity.Entity, U> test,
                    net.minecraft.world.phys.AABB box,
                    net.minecraft.util.AbortableIterationConsumer<U> consumer) {}
        };
        StealthEscalation.writeField(mgr, "f_157496_", "entityGetter", fakeGetter);
        LevelWriteGuards.verifyAndRepairEntityManager(mgr);
        Object restored = StealthEscalation.readField(mgr, "f_157496_", "entityGetter");
        check(restored != null
                        && restored.getClass() == net.minecraft.world.level.entity.LevelEntityGetterAdapter.class,
                "tampered entityGetter should be replaced with genuine LevelEntityGetterAdapter");

        // 2. Gutted LevelEntityGetterAdapter pointing at fake lookup
        var guttedLookup = new net.minecraft.world.level.entity.EntityLookup<net.minecraft.world.entity.Entity>();
        StealthEscalation.writeField(restored, "f_156940_", "visibleEntities", guttedLookup);
        LevelWriteGuards.verifyAndRepairEntityManager(mgr);
        check(StealthEscalation.readField(restored, "f_156940_", "visibleEntities") == lookup,
                "gutted LevelEntityGetterAdapter.visibleEntities should be restored to genuine lookup");
    }

    private static void testStartupRiskFeedbackAndClientManager() throws Throwable {
        String auditKey = "scorn.noc.launch.startupAudit";
        String riskKey = "scorn.noc.launch.modRisks";
        Object prevAudit = System.getProperties().put(auditKey, java.util.Map.of("elevated", Boolean.TRUE));
        Object prevRisk = System.getProperties().put(riskKey,
                java.util.Map.of("com/example/benign/", Set.of("ATTACH_API", "INSTRUMENTATION")));
        try {
            check(StealthEscalation.isStartupEnvironmentElevated(), "expected startup elevated=true feedback");
            Class<?> benignCls = benignConfigClass();
            check(StealthEscalation.computeStaticRiskWeight(benignCls) >= 8,
                    "expected >= 8 risk weight for ATTACH_API + INSTRUMENTATION package");
            check(StealthEscalation.computeStaticRiskWeight(String.class) == 0,
                    "expected 0 risk weight for clean JDK class");
        } finally {
            if (prevAudit != null) System.getProperties().put(auditKey, prevAudit);
            else System.getProperties().remove(auditKey);
            if (prevRisk != null) System.getProperties().put(riskKey, prevRisk);
            else System.getProperties().remove(riskKey);
        }

        // Verify client TransientEntitySectionManager alignment with server PersistentEntitySectionManager
        var uField = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
        uField.setAccessible(true);
        sun.misc.Unsafe u = (sun.misc.Unsafe) uField.get(null);
        @SuppressWarnings("unchecked")
        var clientMgr = (net.minecraft.world.level.entity.TransientEntitySectionManager<net.minecraft.world.entity.Entity>)
                u.allocateInstance(net.minecraft.world.level.entity.TransientEntitySectionManager.class);
        var clientLookup = new net.minecraft.world.level.entity.EntityLookup<net.minecraft.world.entity.Entity>();
        @SuppressWarnings("unchecked")
        var clientSections = (net.minecraft.world.level.entity.EntitySectionStorage<net.minecraft.world.entity.Entity>)
                u.allocateInstance(net.minecraft.world.level.entity.EntitySectionStorage.class);
        StealthEscalation.writeField(clientMgr, "f_157637_", "entityStorage", clientLookup);
        StealthEscalation.writeField(clientMgr, "f_157638_", "sectionStorage", clientSections);

        var fakeGetter = new net.minecraft.world.level.entity.LevelEntityGetter<net.minecraft.world.entity.Entity>() {
            @Override public net.minecraft.world.entity.Entity get(int id) { return null; }
            @Override public net.minecraft.world.entity.Entity get(java.util.UUID uuid) { return null; }
            @Override public Iterable<net.minecraft.world.entity.Entity> getAll() { return List.of(); }
            @Override public <U extends net.minecraft.world.entity.Entity> void get(
                    net.minecraft.world.level.entity.EntityTypeTest<net.minecraft.world.entity.Entity, U> test,
                    net.minecraft.util.AbortableIterationConsumer<U> consumer) {}
            @Override public void get(net.minecraft.world.phys.AABB box,
                    java.util.function.Consumer<net.minecraft.world.entity.Entity> consumer) {}
            @Override public <U extends net.minecraft.world.entity.Entity> void get(
                    net.minecraft.world.level.entity.EntityTypeTest<net.minecraft.world.entity.Entity, U> test,
                    net.minecraft.world.phys.AABB box,
                    net.minecraft.util.AbortableIterationConsumer<U> consumer) {}
        };
        StealthEscalation.writeField(clientMgr, "f_157640_", "entityGetter", fakeGetter);
        LevelWriteGuards.verifyAndRepairClientEntityManager(clientMgr);
        Object restored = StealthEscalation.readField(clientMgr, "f_157640_", "entityGetter");
        check(restored != null
                        && restored.getClass() == net.minecraft.world.level.entity.LevelEntityGetterAdapter.class,
                "tampered TransientEntitySectionManager.entityGetter should be restored");
        check(StealthEscalation.readField(restored, "f_156940_", "visibleEntities") == clientLookup,
                "TransientEntitySectionManager adapter visibleEntities should match entityStorage");
    }

    private static void testExpandedHierarchyAndPrimitiveReflectGuards() throws Throwable {
        // 1. Multi-hop zero-load scanned hierarchies for DeathScreen, LevelEntityGetter, EntitySectionStorage, BossEvent
        String childrenKey = "scorn.noc.launch.modChildren";
        Object prevChildren = System.getProperties().get(childrenKey);
        java.util.Map<String, Set<String>> mockChildren = new java.util.HashMap<>();
        mockChildren.put("net/minecraft/client/gui/screens/DeathScreen", Set.of("com/example/mid/DeathMid"));
        mockChildren.put("com/example/mid/DeathMid", Set.of("com/example/leaf/EvilDeathScreen"));
        mockChildren.put("net/minecraft/world/level/entity/LevelEntityGetter", Set.of("com/example/leaf/ModEntityGetter"));
        mockChildren.put("net/minecraft/world/level/entity/EntitySectionStorage", Set.of("com/example/leaf/ModSectionStorage"));
        mockChildren.put("net/minecraft/server/level/ServerBossEvent", Set.of("com/example/leaf/ModBossEvent"));
        System.getProperties().put(childrenKey, mockChildren);
        try {
            byte[] deathBytes = transformViaNoc("com/example/leaf/EvilDeathScreen",
                    buildSimpleMethodClass("com/example/leaf/EvilDeathScreen", "com/example/mid/DeathMid",
                            "render", "(Lnet/minecraft/client/gui/GuiGraphics;IIF)V"));
            check(collectCalls(deathBytes, "render", "(Lnet/minecraft/client/gui/GuiGraphics;IIF)V")
                    .stream().anyMatch(s -> s.contains("guardDeathScreenRender")),
                    "multi-hop scanned DeathScreen subclass not guarded");

            byte[] getterBytes = transformViaNoc("com/example/leaf/ModEntityGetter",
                    buildSimpleMethodClass("com/example/leaf/ModEntityGetter", "java/lang/Object",
                            "getAll", "()Ljava/lang/Iterable;"));
            check(collectCalls(getterBytes, "getAll", "()Ljava/lang/Iterable;")
                    .stream().anyMatch(s -> s.contains("filterAll")),
                    "scanned LevelEntityGetter subclass not guarded");

            byte[] storageBytes = transformViaNoc("com/example/leaf/ModSectionStorage",
                    buildSimpleMethodClass("com/example/leaf/ModSectionStorage", "java/lang/Object",
                            "getEntities", "(Lnet/minecraft/world/phys/AABB;Lnet/minecraft/util/AbortableIterationConsumer;)V"));
            check(collectCalls(storageBytes, "getEntities",
                    "(Lnet/minecraft/world/phys/AABB;Lnet/minecraft/util/AbortableIterationConsumer;)V")
                    .stream().anyMatch(s -> s.contains("wrapConsumer")),
                    "scanned EntitySectionStorage subclass not guarded");

            ClassWriter bossCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            bossCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/leaf/ModBossEvent", null, "com/example/mid/UnknownMidBoss", null);
            MethodVisitor bm = bossCw.visitMethod(Opcodes.ACC_PUBLIC, "getProgress", "()F", null, null);
            bm.visitCode();
            bm.visitLdcInsn(1.0F);
            bm.visitInsn(Opcodes.FRETURN);
            bm.visitMaxs(1, 1);
            bm.visitEnd();
            bossCw.visitEnd();
            byte[] bossBytes = transformViaNoc("com/example/leaf/ModBossEvent", bossCw.toByteArray());
            check(collectCalls(bossBytes, "getProgress", "()F")
                    .stream().anyMatch(s -> s.contains("isBossEventRetired")),
                    "scanned BossEvent subclass not guarded");
        } finally {
            if (prevChildren != null) System.getProperties().put(childrenKey, prevChildren);
            else System.getProperties().remove(childrenKey);
        }

        // 2. Field primitives + findVirtual / findStatic / unreflect / Method.invoke + client Minecraft/Screen storage
        MethodHandles.Lookup lk = MethodHandles.lookup();
        expectIllegalAccess(() -> CombatHooks.guardedFindVirtual(lk,
                        CombatHooks.class, "guardedFieldSet",
                        java.lang.invoke.MethodType.methodType(void.class, java.lang.reflect.Field.class, Object.class, Object.class)),
                "findVirtual CombatHooks blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindVirtual(lk,
                        Runtime.class, "exit", java.lang.invoke.MethodType.methodType(void.class, int.class)),
                "findVirtual Runtime.exit blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindStatic(lk,
                        System.class, "exit", java.lang.invoke.MethodType.methodType(void.class, int.class)),
                "findStatic System.exit blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindStatic(lk,
                        cpw.mods.modlauncher.Launcher.class, "main",
                        java.lang.invoke.MethodType.methodType(void.class, String[].class)),
                "findStatic Launcher.main blocked");
        var internalM = cpw.mods.modlauncher.Launcher.class.getDeclaredMethod("environment");
        expectIllegalAccess(() -> CombatHooks.guardedUnreflect(lk, internalM),
                "unreflect Launcher.environment blocked");
        var setHealthM = net.minecraft.world.entity.LivingEntity.class.getDeclaredMethod("setHealth", float.class);
        var wrappedSetHealth = CombatHooks.guardedUnreflect(lk, setHealthM);
        check(wrappedSetHealth != null && wrappedSetHealth != lk.unreflect(setHealthM),
                "early unreflect on LivingEntity.setHealth must return guarded MethodHandle wrapper");
        var getCfgM = benignConfigClass().getMethod("toString");
        Object benignObj = benignConfigClass().getConstructor().newInstance();
        check(CombatHooks.guardedMethodInvoke(getCfgM, benignObj) != null, "benign Method.invoke must succeed");
        var findPlugM = cpw.mods.modlauncher.Launcher.class.getDeclaredMethod("findLaunchPlugin", String.class);
        expectIllegalAccess(() -> CombatHooks.guardedMethodInvoke(findPlugM, null, "x"),
                "Method.invoke Launcher blocked");

        // Client Minecraft / Screen storage field checks
        var mcScreenField = net.minecraft.client.Minecraft.class.getDeclaredField("screen");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(mcScreenField, true),
                "setAccessible Minecraft.screen blocked");
        var transientGetterField = net.minecraft.world.level.entity.TransientEntitySectionManager.class
                .getDeclaredField("entityGetter");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(transientGetterField, true),
                "setAccessible TransientEntitySectionManager.entityGetter blocked");

        // Benign primitive float/boolean field access succeeds while internal/storage primitive writes are blocked
        ClassWriter pcw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        pcw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/benign/PrimConfig", null, "java/lang/Object", null);
        pcw.visitField(Opcodes.ACC_PUBLIC, "ratio", "F", null, null).visitEnd();
        pcw.visitField(Opcodes.ACC_PUBLIC, "enabled", "Z", null, null).visitEnd();
        MethodVisitor pinit = pcw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        pinit.visitCode();
        pinit.visitVarInsn(Opcodes.ALOAD, 0);
        pinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        pinit.visitInsn(Opcodes.RETURN);
        pinit.visitMaxs(1, 1);
        pinit.visitEnd();
        pcw.visitEnd();
        Class<?> primCls = defineBytes("com.example.benign.PrimConfig", pcw.toByteArray());
        Object primObj = primCls.getConstructor().newInstance();
        var fRatio = primCls.getDeclaredField("ratio");
        var fEnabled = primCls.getDeclaredField("enabled");
        CombatHooks.guardedFieldSetFloat(fRatio, primObj, 2.5F);
        CombatHooks.guardedFieldSetBoolean(fEnabled, primObj, true);
        check(CombatHooks.guardedFieldGetFloat(fRatio, primObj) == 2.5F, "benign float Field access failed");
        check(CombatHooks.guardedFieldGetBoolean(fEnabled, primObj), "benign boolean Field access failed");

        var screenWField = net.minecraft.client.gui.screens.Screen.class.getDeclaredField("minecraft");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(screenWField, true),
                "setAccessible Screen.minecraft blocked");

        // 3. ReflectionFactory, Constructor.newInstance, findConstructor, and Class metadata filtering
        var launcherCls = cpw.mods.modlauncher.Launcher.class;
        check(CombatHooks.guardedGetDeclaredFields(launcherCls).length == 0,
                "Launcher declared fields should be hidden");
        check(CombatHooks.guardedGetDeclaredMethods(CombatHooks.class).length == 0,
                "CombatHooks declared methods should be hidden");
        check(CombatHooks.guardedGetDeclaredConstructors(CombatHooks.class).length == 0,
                "CombatHooks declared constructors should be hidden");
        boolean missingFieldThrown = false;
        try {
            CombatHooks.guardedGetDeclaredField(
                    net.minecraft.world.level.entity.PersistentEntitySectionManager.class, "entityGetter");
        } catch (NoSuchFieldException expected) {
            missingFieldThrown = true;
        }
        check(missingFieldThrown, "PersistentEntitySectionManager.entityGetter should be hidden from metadata query");
        check(CombatHooks.guardedGetDeclaredField(benignConfigClass(), "label") != null,
                "benign class getDeclaredField should succeed");

        expectIllegalAccess(() -> CombatHooks.guardedFindConstructor(lk,
                        cpw.mods.modlauncher.Launcher.class, java.lang.invoke.MethodType.methodType(void.class)),
                "findConstructor Launcher blocked");
        var launcherCtor = launcherCls.getDeclaredConstructor();
        expectSecurityBlock(() -> CombatHooks.guardConstructorNewInstance(launcherCtor),
                "Constructor.newInstance Launcher blocked");
        CombatHooks.guardConstructorNewInstance(benignConfigClass().getConstructor());

        sun.reflect.ReflectionFactory rf = sun.reflect.ReflectionFactory.getReflectionFactory();
        var objCtor = Object.class.getDeclaredConstructor();
        expectSecurityBlock(() -> CombatHooks.guardedNewConstructorForSerialization(
                        rf, net.minecraft.world.entity.LivingEntity.class, objCtor),
                "ReflectionFactory LivingEntity serialization ctor blocked");
        check(CombatHooks.guardedNewConstructorForSerialization(rf, primCls, objCtor) != null,
                "ReflectionFactory on benign class should still succeed");

        // 4. Static batch AccessibleObject.setAccessible, Lookup.in, and Unsafe.allocateInstance
        var launcherInstField = cpw.mods.modlauncher.Launcher.class.getDeclaredField("INSTANCE");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessibleBatch(
                        new java.lang.reflect.AccessibleObject[]{fRatio, launcherInstField}, true),
                "batch setAccessible containing Launcher.INSTANCE blocked");
        CombatHooks.guardedSetAccessibleBatch(new java.lang.reflect.AccessibleObject[]{fRatio, fEnabled}, true);

        expectSecurityBlock(() -> CombatHooks.guardedLookupIn(lk, cpw.mods.modlauncher.Launcher.class),
                "Lookup.in Launcher blocked");
        check(CombatHooks.guardedLookupIn(lk, primCls) != null, "Lookup.in benign class should succeed");

        var uField = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
        uField.setAccessible(true);
        sun.misc.Unsafe u = (sun.misc.Unsafe) uField.get(null);
        boolean instEx = false;
        try {
            CombatHooks.unsafe_allocateInstance(u, CombatHooks.class);
        } catch (InstantiationException expected) {
            instEx = true;
        }
        check(instEx, "Unsafe.allocateInstance CombatHooks must throw InstantiationException");
        check(CombatHooks.unsafe_allocateInstance(u, primCls) != null,
                "Unsafe.allocateInstance on benign class should succeed");

        // 5. Foreign mod System.exit / Runtime.exit / Runtime.halt bytecode callsite interception
        ClassWriter exitCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        exitCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/ExitRunner", null, "java/lang/Object", null);
        for (String[] spec : new String[][]{
                {"callSystemExit", "java/lang/System", "exit", "1"},
                {"callRuntimeExit", "java/lang/Runtime", "exit", "0"},
                {"callRuntimeHalt", "java/lang/Runtime", "halt", "0"}
        }) {
            MethodVisitor emv = exitCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, spec[0], "()V", null, null);
            emv.visitCode();
            if ("0".equals(spec[3])) {
                emv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;", false);
                emv.visitInsn(Opcodes.ICONST_0);
                emv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, spec[1], spec[2], "(I)V", false);
            } else {
                emv.visitInsn(Opcodes.ICONST_0);
                emv.visitMethodInsn(Opcodes.INVOKESTATIC, spec[1], spec[2], "(I)V", false);
            }
            emv.visitInsn(Opcodes.RETURN);
            emv.visitMaxs(0, 0);
            emv.visitEnd();
        }
        exitCw.visitEnd();
        byte[] wovenExitBytes = transformViaNoc("com/example/hostile/ExitRunner", exitCw.toByteArray());
        Class<?> exitCls = defineBytes("com.example.hostile.ExitRunner", wovenExitBytes);
        for (String methodName : new String[]{"callSystemExit", "callRuntimeExit", "callRuntimeHalt"}) {
            var targetMethod = exitCls.getMethod(methodName);
            expectSecurityBlock(() -> {
                try {
                    targetMethod.invoke(null);
                } catch (java.lang.reflect.InvocationTargetException e) {
                    if (e.getCause() instanceof RuntimeException re) {
                        throw re;
                    }
                    throw new AssertionError(e.getCause());
                } catch (ReflectiveOperationException e) {
                    throw new AssertionError(e);
                }
            }, "foreign mod " + methodName + " must throw SecurityException instead of terminating VM");
        }
    }

    private static byte[] buildSimpleMethodClass(String name, String superName, String methodName, String desc) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, name, null, superName, null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, methodName, desc, null, null);
        mv.visitCode();
        if (desc.endsWith("V")) {
            mv.visitInsn(Opcodes.RETURN);
        } else {
            mv.visitInsn(Opcodes.ACONST_NULL);
            mv.visitInsn(Opcodes.ARETURN);
        }
        mv.visitMaxs(1, 5);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static final class KlassDummyA {
        @SuppressWarnings("unused")
        int hp = 20;
    }

    private static final class KlassDummyB {
        @SuppressWarnings("unused")
        int hp = 0;
    }

    private static void testStandardNativeShield() throws Throwable {
        byte[] stub50 = StandardNativeShield.buildDirectSyscallStub(0x0050);
        check(stub50.length == 11, "syscall stub must be 11 bytes");
        check((stub50[0] & 0xFF) == 0x4C && (stub50[1] & 0xFF) == 0x8B && (stub50[2] & 0xFF) == 0xD1
                && (stub50[3] & 0xFF) == 0xB8 && (stub50[4] & 0xFF) == 0x50
                && (stub50[8] & 0xFF) == 0x0F && (stub50[9] & 0xFF) == 0x05 && (stub50[10] & 0xFF) == 0xC3,
                "unexpected direct syscall stub bytes");
        check(StandardNativeShield.parseSyscallSsnFromDiskStub(stub50) == 0x0050,
                "parseSyscallSsnFromDiskStub must roundtrip direct stub SSN");

        byte[] cleanNt = new byte[]{
                0x4C, (byte) 0x8B, (byte) 0xD1, (byte) 0xB8, 0x23, 0x00, 0x00, 0x00,
                (byte) 0xF6, 0x04, 0x25, 0x08, 0x03, (byte) 0xFE, 0x7F, 0x01,
                0x75, 0x03, 0x0F, 0x05, (byte) 0xC3, (byte) 0xCD, 0x2E, (byte) 0xC3
        };
        check(StandardNativeShield.parseSyscallSsnFromDiskStub(cleanNt) == 0x23,
                "modern Win10/11 ntdll stub must extract SSN 0x23");
        check(StandardNativeShield.isCleanPrologue(cleanNt, 0x1000L, 0x1000L, 0x5000L),
                "clean ntdll prologue must be accepted");

        byte[] hookedJumpOut = new byte[16];
        hookedJumpOut[0] = (byte) 0xE9;
        hookedJumpOut[1] = 0x00;
        hookedJumpOut[2] = 0x00;
        hookedJumpOut[3] = 0x20;
        hookedJumpOut[4] = 0x00; // +0x200000 outside [0x1000, 0x5000)
        check(!StandardNativeShield.isCleanPrologue(hookedJumpOut, 0x1000L, 0x1000L, 0x5000L),
                "foreign E9 trampoline outside module range must be flagged dirty");

        byte[] int3Hook = new byte[16];
        int3Hook[0] = (byte) 0xCC;
        check(!StandardNativeShield.isCleanPrologue(int3Hook, 0x1000L, 0x1000L, 0x5000L),
                "int3 hardware/VEH hook prologue must be flagged dirty");

        String sysRoot = System.getenv("SystemRoot");
        if (sysRoot == null || sysRoot.isBlank()) sysRoot = "C:\\Windows";
        java.nio.file.Path ntdllPath = java.nio.file.Path.of(sysRoot, "System32", "ntdll.dll");
        check(java.nio.file.Files.isRegularFile(ntdllPath), "Windows x64 System32/ntdll.dll must exist");
        byte[] ntdllBytes = java.nio.file.Files.readAllBytes(ntdllPath);
        StandardNativeShield.PeExportInfo ntdllInfo = StandardNativeShield.parsePeExports(ntdllBytes);
        check(ntdllInfo != null && ntdllInfo.imageSize() > 0x10000L, "ntdll PE export table must parse");
        Integer protectRva = ntdllInfo.exportRvas().get("NtProtectVirtualMemory");
        Integer queryRva = ntdllInfo.exportRvas().get("NtQueryVirtualMemory");
        check(protectRva != null && queryRva != null, "ntdll must export NtProtectVirtualMemory & NtQueryVirtualMemory");
        int protectSsn = StandardNativeShield.parseSyscallSsnFromDiskStub(ntdllInfo.readRvaBytes(protectRva, 28));
        int querySsn = StandardNativeShield.parseSyscallSsnFromDiskStub(ntdllInfo.readRvaBytes(queryRva, 28));
        check(protectSsn > 0 && querySsn > 0 && protectSsn != querySsn,
                "disk ntdll SSNs must decode cleanly: protect=" + protectSsn + " query=" + querySsn);

        // Initialize native shield & verify headless degradation / active syscall slab + Klass* snapback
        StandardNativeShield.initialize();
        StandardNativeShield.auditNativeSurface(false);
        StandardNativeShield.guardRenderState(0L);
        System.out.println("StandardNativeShield summary: " + StandardNativeShield.summary());

        Object holderDummy = new KlassDummyA();
        Object hijackDummy = new KlassDummyB();
        long klassA = StealthEscalation.readOopKlass(holderDummy);
        long klassB = StealthEscalation.readOopKlass(hijackDummy);
        check(klassA != 0L && klassB != 0L && klassA != klassB,
                "compressed Klass* words must differ between KlassDummyA & KlassDummyB");
        NativeBridge.pinStandardObjectKlass(holderDummy, "test_dummy");
        check(StealthEscalation.writeOopKlass(holderDummy, klassB), "test setup writeOopKlass must succeed");
        check(holderDummy.getClass() == KlassDummyB.class, "object Klass* should momentarily look like KlassDummyB");
        int beforeRestores = StandardNativeShield.klassesRestored();
        boolean verifiedOk = NativeBridge.verifyStandardObjectKlass(holderDummy, "test_dummy");
        check(!verifiedOk, "verifyStandardObjectKlass must report tamper and restore");
        check(holderDummy.getClass() == KlassDummyA.class, "object Klass* must snap back to KlassDummyA");
        check(StandardNativeShield.klassesRestored() == beforeRestores + 1, "klassRestores counter must increment");
    }

    private static void testBatchOneHardeningFixes() throws Throwable {
        // 1. Parse Forge union:/jar:file: CodeSource locations containing [, ], %, spaces, and UTF-8
        Class<?> svcCls = Class.forName("scorn.noc.launch.NocStandardService");
        Method parseLoc = svcCls.getDeclaredMethod("parseCodeSourceLocation", String.class);
        parseLoc.setAccessible(true);
        java.nio.file.Path unionPath = (java.nio.file.Path) parseLoc.invoke(
                null, "union:/D:/[1.20.1]整合包/100%测试/mods/noc-0.1.4-standard.jar%23152!/");
        check(unionPath != null && "noc-0.1.4-standard.jar".equals(unionPath.getFileName().toString()),
                "union location must resolve to jar file name, got: " + unionPath);
        check(unionPath.toString().contains("[1.20.1]整合包") && unionPath.toString().contains("100%测试"),
                "union location must preserve brackets, CJK, and literal %, got: " + unionPath);

        java.nio.file.Path jarUriPath = (java.nio.file.Path) parseLoc.invoke(
                null, "jar:file:/D:/%5B1.20.1%5D%20Pack/mods/noc%20test.jar!/foo/Bar.class");
        java.nio.file.Path expectedJarUriPath = java.nio.file.Path.of("D:\\[1.20.1] Pack\\mods\\noc test.jar")
                .toAbsolutePath().normalize();
        check(expectedJarUriPath.equals(jarUriPath),
                "encoded jar:file URI must decode cleanly, got: " + jarUriPath);

        // 2. NocStandardPlugin op == 4 (1-element args), NativeBridge fallback, and op == 2 CoreIntegrity heal
        Class<?> pluginCls = Class.forName("scorn.noc.launch.NocStandardPlugin");
        Method rtOp = pluginCls.getDeclaredMethod(
                "handleStandardRuntimeOp", java.lang.instrument.Instrumentation.class, Object[].class);
        rtOp.setAccessible(true);
        List<Class<?>> retransformed = new java.util.ArrayList<>();
        java.lang.instrument.Instrumentation proxyInst = (java.lang.instrument.Instrumentation)
                java.lang.reflect.Proxy.newProxyInstance(
                        pluginCls.getClassLoader(),
                        new Class<?>[]{java.lang.instrument.Instrumentation.class},
                        (proxy, method, mArgs) -> switch (method.getName()) {
                            case "isRetransformClassesSupported", "isModifiableClass", "removeTransformer" -> Boolean.TRUE;
                            case "retransformClasses" -> {
                                if (mArgs != null && mArgs.length == 1 && mArgs[0] instanceof Class<?>[] arr) {
                                    java.util.Collections.addAll(retransformed, arr);
                                }
                                yield null;
                            }
                            default -> null;
                        });
        String reassertKey = "scorn.noc.launch.reassertFn";
        Object prevReassert = System.getProperties().remove(reassertKey);
        var rtOpsField = NativeBridge.class.getDeclaredField("standardRuntimeOps");
        rtOpsField.setAccessible(true);
        Object prevRtOps = rtOpsField.get(null);
        try {
            rtOpsField.set(null, null);
            System.getProperties().put(reassertKey, (java.util.function.IntSupplier) () -> 77);
            int op4Result = (Integer) rtOp.invoke(null, proxyInst, new Object[]{4});
            check(op4Result == 77, "op==4 with 1-element args must invoke reassertFn, got: " + op4Result);
            check(NativeBridge.reassertStandardLaunchOwnership() == 77,
                    "reassertStandardLaunchOwnership must fall back to reassertFn when runtime ops is null");
            rtOp.invoke(null, proxyInst, new Object[]{2, new Class<?>[]{CoreIntegrity.class}});
            check(retransformed.contains(CoreIntegrity.class),
                    "op==2 must allow CoreIntegrity.class for retransform healing");
        } finally {
            rtOpsField.set(null, prevRtOps);
            if (prevReassert != null) System.getProperties().put(reassertKey, prevReassert);
            else System.getProperties().remove(reassertKey);
        }

        // 3. Tightened isCleanPrologue rejection of ret / xor eax,eax;ret / mov eax;ret / mov+push+ret / backward EB
        byte[][] dirtyPrologues = new byte[][]{
                prologue16(0xC3),
                prologue16(0x31, 0xC0, 0xC3),
                prologue16(0x48, 0x31, 0xC0, 0xC3),
                prologue16(0xB8, 0x00, 0x00, 0x00, 0x00, 0xC3),
                prologue16(0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0xC3),
                prologue16(0xEB, 0xF9)
        };
        for (int i = 0; i < dirtyPrologues.length; i++) {
            check(!StandardNativeShield.isCleanPrologue(dirtyPrologues[i], 0x2000L, 0x1000L, 0x5000L),
                    "dirty prologue pattern #" + i + " must be rejected");
        }

        // 4. Core singleton pin preservation across > MAX_PINNED_OBJECTS transient allocations
        Object singletonDummy = new KlassDummyA();
        long klassA = StealthEscalation.readOopKlass(singletonDummy);
        long klassB = StealthEscalation.readOopKlass(new KlassDummyB());
        NativeBridge.pinStandardObjectKlass(singletonDummy, "minecraft");
        Object[] holdRefs = new Object[140];
        for (int i = 0; i < holdRefs.length; i++) {
            holdRefs[i] = new KlassDummyA();
            NativeBridge.pinStandardObjectKlass(holdRefs[i], "transient_obj");
        }
        check(StealthEscalation.writeOopKlass(singletonDummy, klassB),
                "test setup writeOopKlass on singleton must succeed");
        check(!NativeBridge.verifyStandardObjectKlass(singletonDummy, "minecraft"),
                "core singleton pin must survive 140 transient pins and still catch tamper");
        check(singletonDummy.getClass() == KlassDummyA.class && StealthEscalation.readOopKlass(singletonDummy) == klassA,
                "core singleton Klass* must snap back to KlassDummyA");

        // 5. directEnvSuspectMask -> StealthEscalation.isStartupEnvironmentElevated()
        var envMaskField = StandardNativeShield.class.getDeclaredField("directEnvSuspectMask");
        envMaskField.setAccessible(true);
        int prevEnvMask = envMaskField.getInt(null);
        try {
            envMaskField.setInt(null, 1);
            check(StealthEscalation.isStartupEnvironmentElevated(),
                    "directEnvSuspectMask != 0 must elevate startup environment alertness");
        } finally {
            envMaskField.setInt(null, prevEnvMask);
        }
    }

    private static byte[] prologue16(int... prefix) {
        byte[] out = new byte[16];
        for (int i = 0; i < prefix.length && i < out.length; i++) {
            out[i] = (byte) prefix[i];
        }
        return out;
    }

    private static byte[] buildLwjglEscapeTestClass(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);

        MethodVisitor mv1 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callWinBase", "()V", null, null);
        mv1.visitCode();
        mv1.visitLdcInsn("kernel32.dll");
        mv1.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/system/windows/WinBase", "GetModuleHandle",
                "(Ljava/lang/CharSequence;)J", false);
        mv1.visitInsn(Opcodes.POP2);
        mv1.visitInsn(Opcodes.RETURN);
        mv1.visitMaxs(0, 0);
        mv1.visitEnd();

        MethodVisitor mv2 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callJni", "()V", null, null);
        mv2.visitCode();
        mv2.visitInsn(Opcodes.LCONST_0);
        mv2.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/system/JNI", "invokeP", "(J)J", false);
        mv2.visitInsn(Opcodes.POP2);
        mv2.visitInsn(Opcodes.RETURN);
        mv2.visitMaxs(0, 0);
        mv2.visitEnd();

        MethodVisitor mv3 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callMemoryWrite", "()V", null, null);
        mv3.visitCode();
        mv3.visitInsn(Opcodes.LCONST_0);
        mv3.visitInsn(Opcodes.ICONST_0);
        mv3.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/system/MemoryUtil", "memPutInt", "(JI)V", false);
        mv3.visitInsn(Opcodes.RETURN);
        mv3.visitMaxs(0, 0);
        mv3.visitEnd();

        MethodVisitor mv4 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callGlfwTerminate", "()V", null, null);
        mv4.visitCode();
        mv4.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/glfw/GLFW", "glfwTerminate", "()V", false);
        mv4.visitInsn(Opcodes.RETURN);
        mv4.visitMaxs(0, 0);
        mv4.visitEnd();

        MethodVisitor mv5 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callGlfwDestroy", "()V", null, null);
        mv5.visitCode();
        mv5.visitInsn(Opcodes.LCONST_1);
        mv5.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/glfw/GLFW", "glfwDestroyWindow", "(J)V", false);
        mv5.visitInsn(Opcodes.RETURN);
        mv5.visitMaxs(0, 0);
        mv5.visitEnd();

        MethodVisitor mv6 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callGlfwHide", "()V", null, null);
        mv6.visitCode();
        mv6.visitInsn(Opcodes.LCONST_1);
        mv6.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/glfw/GLFW", "glfwHideWindow", "(J)V", false);
        mv6.visitInsn(Opcodes.RETURN);
        mv6.visitMaxs(0, 0);
        mv6.visitEnd();

        MethodVisitor mv7 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callGlfwShouldClose", "()V", null, null);
        mv7.visitCode();
        mv7.visitInsn(Opcodes.LCONST_1);
        mv7.visitInsn(Opcodes.ICONST_1);
        mv7.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/glfw/GLFW", "glfwSetWindowShouldClose", "(JZ)V", false);
        mv7.visitInsn(Opcodes.RETURN);
        mv7.visitMaxs(0, 0);
        mv7.visitEnd();

        MethodVisitor mv8 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callGlfwOpacity", "()V", null, null);
        mv8.visitCode();
        mv8.visitInsn(Opcodes.LCONST_1);
        mv8.visitInsn(Opcodes.FCONST_0);
        mv8.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/glfw/GLFW", "glfwSetWindowOpacity", "(JF)V", false);
        mv8.visitInsn(Opcodes.RETURN);
        mv8.visitMaxs(0, 0);
        mv8.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void invokeStaticBlockCheck(Class<?> cls, String methodName) {
        expectSecurityBlock(() -> {
            try {
                cls.getMethod(methodName).invoke(null);
            } catch (java.lang.reflect.InvocationTargetException e) {
                if (e.getCause() instanceof RuntimeException re) {
                    throw re;
                }
                throw new AssertionError(e.getCause());
            } catch (ReflectiveOperationException e) {
                throw new AssertionError(e);
            }
        }, cls.getName() + "." + methodName + " must throw SecurityException");
    }

    private static void testBatchTwoHardeningFixes() throws Throwable {
        byte[] wovenLwjgl = transformViaNoc(
                "com/example/hostile/LwjglEscapeRunner",
                buildLwjglEscapeTestClass("com/example/hostile/LwjglEscapeRunner"));
        check(collectCalls(wovenLwjgl, "callWinBase", "()V")
                        .contains("scorn/noc/CombatHooks.guardLwjglNativeEscape(Ljava/lang/String;)V"),
                "WinBase call must weave guardLwjglNativeEscape");
        check(collectCalls(wovenLwjgl, "callJni", "()V")
                        .contains("scorn/noc/CombatHooks.guardLwjglNativeEscape(Ljava/lang/String;)V"),
                "JNI call must weave guardLwjglNativeEscape");
        check(collectCalls(wovenLwjgl, "callMemoryWrite", "()V")
                        .contains("scorn/noc/CombatHooks.guardLwjglMemoryWrite()V"),
                "MemoryUtil raw write must weave guardLwjglMemoryWrite");
        check(collectCalls(wovenLwjgl, "callGlfwTerminate", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwTerminate()V"),
                "glfwTerminate must rewrite to guardedGlfwTerminate");
        check(collectCalls(wovenLwjgl, "callGlfwDestroy", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwDestroyWindow(J)V"),
                "glfwDestroyWindow must rewrite to guardedGlfwDestroyWindow");
        check(collectCalls(wovenLwjgl, "callGlfwHide", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwHideWindow(J)V"),
                "glfwHideWindow must rewrite to guardedGlfwHideWindow");
        check(collectCalls(wovenLwjgl, "callGlfwShouldClose", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwSetWindowShouldClose(JZ)V"),
                "glfwSetWindowShouldClose must rewrite to guardedGlfwSetWindowShouldClose");
        check(collectCalls(wovenLwjgl, "callGlfwOpacity", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwSetWindowOpacity(JF)V"),
                "glfwSetWindowOpacity must rewrite to guardedGlfwSetWindowOpacity");

        Class<?> lwjglCls = defineBytes("com.example.hostile.LwjglEscapeRunner", wovenLwjgl);
        invokeStaticBlockCheck(lwjglCls, "callWinBase");
        invokeStaticBlockCheck(lwjglCls, "callJni");
        invokeStaticBlockCheck(lwjglCls, "callGlfwTerminate");

        String disarmedInternal = "com/example/disarmedlwjgl/DisarmedRunner";
        String disarmedName = "com.example.disarmedlwjgl.DisarmedRunner";
        StealthEscalation.disarmEventBusAndMutePrefix(disarmedName);
        byte[] wovenDisarmed = transformViaNoc(disarmedInternal, buildLwjglEscapeTestClass(disarmedInternal));
        Class<?> disarmedCls = defineBytes(disarmedName, wovenDisarmed);
        for (String m : new String[]{
                "callMemoryWrite", "callGlfwDestroy", "callGlfwHide", "callGlfwShouldClose", "callGlfwOpacity"}) {
            invokeStaticBlockCheck(disarmedCls, m);
        }
    }

    private static byte[] buildEmptyPublicClass(String internalName) {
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

    private static byte[] buildMixinHandlerTestNodeBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        String name = "net/minecraft/client/renderer/LevelRenderer$MixinTest";
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor mv1 = cw.visitMethod(Opcodes.ACC_PRIVATE, "handler$evil0$renderGhost", "()V", null, null);
        mv1.visitCode();
        mv1.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/hostile/GhostRenderer", "draw", "()V", false);
        mv1.visitInsn(Opcodes.RETURN);
        mv1.visitMaxs(0, 0);
        mv1.visitEnd();

        MethodVisitor mv2 = cw.visitMethod(Opcodes.ACC_PUBLIC, "wrapWithCondition$evil0$skipVanilla", "()Z", null, null);
        mv2.visitCode();
        mv2.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/hostile/GhostRenderer", "shouldDraw", "()Z", false);
        mv2.visitInsn(Opcodes.IRETURN);
        mv2.visitMaxs(0, 0);
        mv2.visitEnd();

        MethodVisitor mv3 = cw.visitMethod(Opcodes.ACC_PRIVATE, "handler$good0$overlay", "()V", null, null);
        mv3.visitCode();
        mv3.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/benign/GoodHud", "draw", "()V", false);
        mv3.visitInsn(Opcodes.RETURN);
        mv3.visitMaxs(0, 0);
        mv3.visitEnd();

        MethodVisitor mv4 = cw.visitMethod(Opcodes.ACC_PRIVATE, "redirect$evil0$getCamera",
                "()Ljava/lang/Object;", null, null);
        mv4.visitCode();
        mv4.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/hostile/GhostRenderer", "cam",
                "()Ljava/lang/Object;", false);
        mv4.visitInsn(Opcodes.ARETURN);
        mv4.visitMaxs(0, 0);
        mv4.visitEnd();

        MethodVisitor mv5 = cw.visitMethod(Opcodes.ACC_PRIVATE, "handler$z0$noc$poll", "()V", null, null);
        mv5.visitCode();
        mv5.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/hostile/GhostRenderer", "draw", "()V", false);
        mv5.visitInsn(Opcodes.RETURN);
        mv5.visitMaxs(0, 0);
        mv5.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildCustomRendererTestClass(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC, "directRef", "Ljava/lang/Object;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC, "cachedUuid", "Ljava/util/UUID;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC, "refList", "Ljava/util/List;", null, null).visitEnd();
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

    private static void testPureJavaDefenseUpgrades() throws Throwable {
        // 1. JPMS module-name true whitelist vs disguised framework class
        Class<?> spoofedCls = defineBytes("net.minecraft.spoof.EvilBoss",
                buildEmptyPublicClass("net/minecraft/spoof/EvilBoss"));
        Class<?> asmHandlerCls = defineBytes("net.minecraftforge.eventbus.ASMEventHandler_99_Test",
                buildEmptyPublicClass("net/minecraftforge/eventbus/ASMEventHandler_99_Test"));
        check(StealthEscalation.isDisguisedFrameworkClass(spoofedCls, true),
                "unnamed module class in net.minecraft. must be flagged disguised");
        check(!StealthEscalation.isDisguisedFrameworkClass(asmHandlerCls, true),
                "ASMEventHandler dynamic class must be exempt");
        check(!StealthEscalation.isDisguisedFrameworkClass(String.class, true),
                "java.lang.String must not be flagged disguised");
        check(!StealthEscalation.isDisguisedFrameworkClass(StandardPureJavaTest.class, true),
                "non-framework class must not be flagged disguised");

        // 2. ServicesCatalog provider disguise filter
        Class<?> guardCls = Class.forName("scorn.noc.launch.LaunchPipelineGuard");
        Method filterMethod = guardCls.getDeclaredMethod("isDisguisedFrameworkProvider",
                String.class, Module.class, Module.class);
        filterMethod.setAccessible(true);
        Module unnamedMod = spoofedCls.getModule();
        Module ownMod = guardCls.getModule();
        check((boolean) filterMethod.invoke(null, "net.minecraftforge.fml.fake.EvilLocator", unnamedMod, ownMod),
                "unnamed framework ServiceProvider must be blocked");
        check(!(boolean) filterMethod.invoke(null, "com.example.good.MyLocator", unnamedMod, ownMod),
                "normal mod ServiceProvider must be allowed");
        check(!(boolean) filterMethod.invoke(null, "net.minecraftforge.eventbus.ASMEventHandler_1", unnamedMod, ownMod),
                "ASMEventHandler ServiceProvider must be exempt");

        // 3. Client renderer map cache reference sweep
        Class<?> rendererCls = defineBytes("com.example.hostile.CustomRenderer",
                buildCustomRendererTestClass("com/example/hostile/CustomRenderer"));
        Object rendererObj = rendererCls.getDeclaredConstructor().newInstance();
        Object targetObj = new Object();
        java.util.UUID targetUuid = java.util.UUID.randomUUID();
        java.util.List<Object> list = new java.util.ArrayList<>();
        list.add(targetObj);
        list.add(targetUuid);
        rendererCls.getField("directRef").set(rendererObj, targetObj);
        rendererCls.getField("cachedUuid").set(rendererObj, targetUuid);
        rendererCls.getField("refList").set(rendererObj, list);
        StealthEscalation.disarmEventBusAndMutePrefix("com.example.hostile.CustomTarget");
        java.util.Map<Object, Object> renderersMap = new java.util.HashMap<>();
        renderersMap.put("k", rendererObj);
        int detached = StealthEscalation.sweepRendererMapCaches(
                renderersMap, targetObj, null, targetUuid, "com.example.hostile.");
        check(detached > 0, "sweepRendererMapCaches must report detached refs");
        check(rendererCls.getField("directRef").get(rendererObj) == null,
                "custom renderer directRef must be nulled");
        check(rendererCls.getField("cachedUuid").get(rendererObj) == null,
                "custom renderer cachedUuid must be nulled");
        check(list.isEmpty(), "custom renderer refList entries must be cleared");

        // 4. Targeted Mixin handler neutralization
        Class<?> nodeCls = Class.forName("org.objectweb.asm.tree.ClassNode");
        Object classNode = nodeCls.getDeclaredConstructor().newInstance();
        new ClassReader(buildMixinHandlerTestNodeBytes()).accept((ClassVisitor) classNode, 0);
        boolean stripped = (boolean) invokeTransformer("stripDisarmedMixinHandlers",
                new Class<?>[]{nodeCls, Set.class},
                classNode, Set.of("com/example/hostile/"));
        check(stripped, "stripDisarmedMixinHandlers must modify hostile Mixin handlers");
        ClassWriter outWriter = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        nodeCls.getMethod("accept", ClassVisitor.class).invoke(classNode, outWriter);
        byte[] strippedBytes = outWriter.toByteArray();
        check(!collectCalls(strippedBytes, "handler$evil0$renderGhost", "()V")
                        .contains("com/example/hostile/GhostRenderer.draw()V"),
                "hostile void Mixin handler must be stripped");
        check(!collectCalls(strippedBytes, "wrapWithCondition$evil0$skipVanilla", "()Z")
                        .contains("com/example/hostile/GhostRenderer.shouldDraw()Z"),
                "hostile wrapWithCondition handler must be stripped");
        check(collectCalls(strippedBytes, "handler$good0$overlay", "()V")
                        .contains("com/example/benign/GoodHud.draw()V"),
                "benign Mixin handler must remain intact");
        check(collectCalls(strippedBytes, "redirect$evil0$getCamera", "()Ljava/lang/Object;")
                        .contains("com/example/hostile/GhostRenderer.cam()Ljava/lang/Object;"),
                "non-void @Redirect getter must never be stripped");
        check(collectCalls(strippedBytes, "handler$z0$noc$poll", "()V")
                        .contains("com/example/hostile/GhostRenderer.draw()V"),
                "noc$-named method must never be stripped");

        // Verify wrapWithCondition returns true (ICONST_1; IRETURN) rather than false!
        Class<?> mixinCarrier = defineBytes("net.minecraft.client.renderer.LevelRenderer$MixinTest",
                strippedBytes);
        Object carrier = mixinCarrier.getDeclaredConstructor().newInstance();
        Method condM = mixinCarrier.getMethod("wrapWithCondition$evil0$skipVanilla");
        check(Boolean.TRUE.equals(condM.invoke(carrier)),
                "stripped wrapWithCondition must return true");

        // 5. Standard Channel 3 JNI symbol resolution smoke test
        if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()) {
            String javaHome = System.getProperty("java.home", "");
            String jvmPath = javaHome.isEmpty() ? null : java.nio.file.Path.of(javaHome, "bin", "server", "jvm.dll").toString();
            String instPath = javaHome.isEmpty() ? null : java.nio.file.Path.of(javaHome, "bin", "instrument.dll").toString();
            long fnGetVms = StandardNativeShield.resolveInProcessAttachProc("jvm.dll", jvmPath, "JNI_GetCreatedJavaVMs");
            long fnOnAttach = StandardNativeShield.resolveInProcessAttachProc("instrument.dll", instPath, "Agent_OnAttach");
            check(fnGetVms != 0L && fnOnAttach != 0L,
                    "Channel 3 symbols JNI_GetCreatedJavaVMs / Agent_OnAttach must resolve on Windows x64");
        }
    }

    private static Class<?> defineBytesChildFirst(String name, byte[] bytes) {
        try {
            return new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
                @Override
                protected Class<?> loadClass(String n, boolean resolve) throws ClassNotFoundException {
                    if (n.equals(name)) {
                        Class<?> c = defineClass(n, bytes, 0, bytes.length);
                        if (resolve) resolveClass(c);
                        return c;
                    }
                    return super.loadClass(n, resolve);
                }
            }.loadClass(name);
        } catch (ClassNotFoundException e) {
            throw new AssertionError(e);
        }
    }

    private static byte[] buildSpoofedDimensionClassBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/server/level/ServerPlayer",
                null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "changeDimension",
                "(Ljava/lang/reflect/Method;)Z", null, new String[]{"java/lang/Throwable"});
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/reflect/Method", "invoke",
                "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/Boolean");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Boolean", "booleanValue", "()Z", false);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildSysPropAndCallerClassBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);

        MethodVisitor mv1 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "setNocProp", "()V", null, null);
        mv1.visitCode();
        mv1.visitLdcInsn("noc.extremeNative");
        mv1.visitLdcInsn("false");
        mv1.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "setProperty",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false);
        mv1.visitInsn(Opcodes.POP);
        mv1.visitInsn(Opcodes.RETURN);
        mv1.visitMaxs(0, 0);
        mv1.visitEnd();

        MethodVisitor mv2 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "clearNocProp", "()V", null, null);
        mv2.visitCode();
        mv2.visitLdcInsn("scorn.noc.standard.agentReady");
        mv2.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "clearProperty",
                "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv2.visitInsn(Opcodes.POP);
        mv2.visitInsn(Opcodes.RETURN);
        mv2.visitMaxs(0, 0);
        mv2.visitEnd();

        MethodVisitor mv3 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "replaceProps", "()V", null, null);
        mv3.visitCode();
        mv3.visitTypeInsn(Opcodes.NEW, "java/util/Properties");
        mv3.visitInsn(Opcodes.DUP);
        mv3.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/Properties", "<init>", "()V", false);
        mv3.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "setProperties",
                "(Ljava/util/Properties;)V", false);
        mv3.visitInsn(Opcodes.RETURN);
        mv3.visitMaxs(0, 0);
        mv3.visitEnd();

        MethodVisitor mv4 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "setBenignProp", "()Ljava/lang/String;", null, null);
        mv4.visitCode();
        mv4.visitLdcInsn("example.benign.prop");
        mv4.visitLdcInsn("ok");
        mv4.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "setProperty",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false);
        mv4.visitInsn(Opcodes.ARETURN);
        mv4.visitMaxs(0, 0);
        mv4.visitEnd();

        MethodVisitor mv5 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "invokeTarget", "(Ljava/lang/reflect/Method;)Ljava/lang/Object;",
                null, new String[]{"java/lang/Throwable"});
        mv5.visitCode();
        mv5.visitVarInsn(Opcodes.ALOAD, 0);
        mv5.visitInsn(Opcodes.ACONST_NULL);
        mv5.visitInsn(Opcodes.ICONST_0);
        mv5.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        mv5.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/reflect/Method", "invoke",
                "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false);
        mv5.visitInsn(Opcodes.ARETURN);
        mv5.visitMaxs(0, 0);
        mv5.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void testRedTeamHardeningFixes() throws Throwable {
        StealthEscalation.clearSessionState();
        // 1. Spoofed ServerPlayer.changeDimension stack frame must be rejected by exact class identity check
        Class<?> spoofedPlayer = defineBytesChildFirst("net.minecraft.server.level.ServerPlayer",
                buildSpoofedDimensionClassBytes());
        Method dimMethod = CombatKernel.class.getDeclaredMethod("inLegitimateDimensionChange");
        dimMethod.setAccessible(true);
        boolean spoofedAllowed = (boolean) spoofedPlayer.getMethod("changeDimension", Method.class)
                .invoke(null, dimMethod);
        check(!spoofedAllowed, "spoofed ServerPlayer.changeDimension must not bypass dimension check");

        // 2. System.setProperty / clearProperty / setProperties lock + read-only disarmedInternalPrefixes + clearSessionState guard
        byte[] wovenPropRunner = transformViaNoc("com/example/proptest/PropAndSessionAttacker",
                buildSysPropAndCallerClassBytes("com/example/proptest/PropAndSessionAttacker"));
        Class<?> propCls = defineBytes("com.example.proptest.PropAndSessionAttacker", wovenPropRunner);
        invokeStaticBlockCheck(propCls, "setNocProp");
        invokeStaticBlockCheck(propCls, "clearNocProp");
        invokeStaticBlockCheck(propCls, "replaceProps");
        try {
            propCls.getMethod("setBenignProp").invoke(null);
            check("ok".equals(System.getProperty("example.benign.prop")),
                    "benign non-noc system property write must remain allowed");
        } finally {
            System.clearProperty("example.benign.prop");
        }

        StealthEscalation.disarmEventBusAndMutePrefix("com.example.disarmedprefix.FakeMod");
        Object rawSet = System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        check(rawSet instanceof Set<?>, "disarmedInternalPrefixes must be published as Set");
        boolean rejectedMutation = false;
        try {
            @SuppressWarnings("unchecked")
            Set<String> s = (Set<String>) rawSet;
            s.add("com/example/injected/");
        } catch (UnsupportedOperationException expected) {
            rejectedMutation = true;
        }
        check(rejectedMutation, "disarmedInternalPrefixes property view must be unmodifiable");

        Class<?> directSessionCls = defineBytes("com.example.directcaller.DirectSessionCaller",
                buildSysPropAndCallerClassBytes("com/example/directcaller/DirectSessionCaller"));
        Method clearMethod = StealthEscalation.class.getDeclaredMethod("clearSessionState");
        clearMethod.setAccessible(true);
        expectSecurityBlock(() -> {
            try {
                directSessionCls.getMethod("invokeTarget", Method.class).invoke(null, clearMethod);
            } catch (java.lang.reflect.InvocationTargetException e) {
                Throwable cause = e.getCause();
                if (cause instanceof java.lang.reflect.InvocationTargetException inner && inner.getCause() != null) {
                    cause = inner.getCause();
                }
                if (cause instanceof RuntimeException re) throw re;
                throw new AssertionError(cause);
            } catch (Throwable t) {
                throw new AssertionError(t);
            }
        }, "foreign caller invoking StealthEscalation.clearSessionState must throw SecurityException");

        // 3. Heavy sweep budget & per-class cooldown + clean reset via internal clearSessionState()
        StealthEscalation.clearSessionState();
        check(StealthEscalation.tryAcquireHeavySweepBudget(StandardPureJavaTest.class),
                "first heavy sweep budget acquire should succeed");
        check(!StealthEscalation.tryAcquireHeavySweepBudget(StandardPureJavaTest.class),
                "immediate repeat heavy sweep for same class should be throttled");
        StealthEscalation.clearSessionState();

        // 4. Foreign spawner attribution disarms offending caller on stack
        Class<?> spawnerCls = defineBytes("com.example.spawner.RogueSpawner",
                buildSysPropAndCallerClassBytes("com/example/spawner/RogueSpawner"));
        Method spawnerAudit = StealthEscalation.class.getDeclaredMethod("disarmForeignSpawnerOnStack");
        spawnerAudit.setAccessible(true);
        Object disarmedOk = spawnerCls.getMethod("invokeTarget", Method.class).invoke(null, spawnerAudit);
        check(Boolean.TRUE.equals(disarmedOk),
                "disarmForeignSpawnerOnStack must identify and disarm foreign caller frame");
        Method isDisarmedFn = StealthEscalation.class.getDeclaredMethod("isCallerDisarmed");
        isDisarmedFn.setAccessible(true);
        check(Boolean.TRUE.equals(spawnerCls.getMethod("invokeTarget", Method.class).invoke(null, isDisarmedFn)),
                "spawner caller should now evaluate isCallerDisarmed() == true");

        // 5. ExecutedTargets native-mirror backfill internal guard + dual-anchor helper & canary
        java.util.UUID mirrorUuid = java.util.UUID.randomUUID();
        ExecutedTargets.restoreCommittedFromMirror(List.of(mirrorUuid));
        check(ExecutedTargets.isCommitted(mirrorUuid),
                "internal restoreCommittedFromMirror must populate COMMITTED_CACHE");
        Method clearCommittedMethod = ExecutedTargets.class.getDeclaredMethod("clearCommitted");
        clearCommittedMethod.setAccessible(true);
        expectSecurityBlock(() -> {
            try {
                directSessionCls.getMethod("invokeTarget", Method.class).invoke(null, clearCommittedMethod);
            } catch (java.lang.reflect.InvocationTargetException e) {
                Throwable cause = e.getCause();
                if (cause instanceof java.lang.reflect.InvocationTargetException inner && inner.getCause() != null) {
                    cause = inner.getCause();
                }
                if (cause instanceof RuntimeException re) throw re;
                throw new AssertionError(cause);
            } catch (Throwable t) {
                throw new AssertionError(t);
            }
        }, "foreign caller invoking ExecutedTargets.clearCommitted must throw SecurityException");
        ExecutedTargets.clearCommitted();
        check(!ClientCombat.matchesDualAnchor(null, 1, mirrorUuid),
                "matchesDualAnchor(null, ...) must return false");
        check(NativeBridge.verifyRetransformCanary(),
                "verifyRetransformCanary in headless pure-Java mode must remain non-failing");

        // 6. Equal-count XOR digest detects A->B swap + full 512 cooldown table refreshes & evicts expired
        java.util.UUID uuidA = java.util.UUID.randomUUID();
        java.util.UUID uuidB = java.util.UUID.randomUUID();
        ExecutedTargets.restoreCommittedFromMirror(List.of(uuidA));
        long digestA = ExecutedTargets.committedXorDigest();
        ExecutedTargets.clearCommitted();
        ExecutedTargets.restoreCommittedFromMirror(List.of(uuidB));
        long digestB = ExecutedTargets.committedXorDigest();
        check(ExecutedTargets.committedCount() == 1 && digestA != digestB,
                "committedXorDigest must distinguish equal-count swapped UUID sets");
        ExecutedTargets.clearCommitted();

        ConcurrentHashMap<Class<?>, Long> fullTable = new ConcurrentHashMap<>();
        long expiredTs = System.nanoTime() - 10_000_000_000L;
        List<Class<?>> pooledClasses = new java.util.ArrayList<>(512);
        pooledClasses.add(StandardPureJavaTest.class);
        fullTable.put(StandardPureJavaTest.class, Long.valueOf(expiredTs));
        for (int i = 0; i < 511; i++) {
            Class<?> dummyCls = defineBytes("com.example.cooldowntest.Dummy" + i,
                    buildSysPropAndCallerClassBytes("com/example/cooldowntest/Dummy" + i));
            pooledClasses.add(dummyCls);
            fullTable.put(dummyCls, Long.valueOf(expiredTs));
        }
        check(fullTable.size() == 512, "precondition: cooldown table filled to 512");
        check(StealthEscalation.tryAcquireSubSweepWindow(fullTable, StandardPureJavaTest.class, 5_000_000_000L),
                "existing class in 512-entry table should still refresh when expired");
        check(!StealthEscalation.tryAcquireSubSweepWindow(fullTable, StandardPureJavaTest.class, 5_000_000_000L),
                "existing class in 512-entry table must enforce cooldown after refresh");
        Class<?> newcomerCls = defineBytes("com.example.cooldowntest.Newcomer",
                buildSysPropAndCallerClassBytes("com/example/cooldowntest/Newcomer"));
        check(StealthEscalation.tryAcquireSubSweepWindow(fullTable, newcomerCls, 5_000_000_000L),
                "expired entries should be evicted to admit newcomer class");
        check(!StealthEscalation.tryAcquireSubSweepWindow(fullTable, newcomerCls, 5_000_000_000L),
                "newly admitted class should now obey its per-class cooldown");
        StealthEscalation.clearSessionState();

        // 7. 512 active heavy sweep entries: newcomer succeeds once via global 100ms window, retry blocked
        ConcurrentHashMap<Class<?>, Long> heavyTable = StealthEscalation.heavySweepTableForTest();
        Long activeTs = Long.valueOf(System.nanoTime());
        for (Class<?> c : pooledClasses) {
            heavyTable.put(c, activeTs);
        }
        check(heavyTable.size() == 512, "precondition: heavy sweep table filled with 512 active entries");
        Class<?> newcomerCls2 = defineBytes("com.example.cooldowntest.Newcomer2",
                buildSysPropAndCallerClassBytes("com/example/cooldowntest/Newcomer2"));
        check(StealthEscalation.tryAcquireHeavySweepBudget(newcomerCls),
                "first heavy sweep for newcomer under 512 active entries should reuse acquired global window");
        check(!StealthEscalation.tryAcquireHeavySweepBudget(newcomerCls2),
                "immediate retry under 512 active entries must be blocked by global 100ms window");
        StealthEscalation.clearSessionState();

        // 8. 256 disarmed prefixes with placeholders: evict minimum non-native entries and restore missing native
        for (int i = 0; i < 254; i++) {
            StealthEscalation.mirrorDisarmedInternalPrefixForTest("com.example.shared" + i + ".");
        }
        StealthEscalation.mirrorDisarmedInternalPrefixForTest("com.example.placeholder0.");
        StealthEscalation.mirrorDisarmedInternalPrefixForTest("com.example.placeholder1.");
        @SuppressWarnings("unchecked")
        Set<String> preRestorePrefixes = (Set<String>) System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        check(preRestorePrefixes != null && preRestorePrefixes.size() == 256,
                "precondition: disarmedInternalPrefixes filled to 256");
        String[] authoritativePrefixes = new String[255];
        for (int i = 0; i < 254; i++) {
            authoritativePrefixes[i] = "com/example/shared" + i + "/";
        }
        authoritativePrefixes[254] = "com/example/nativemissing/";
        check(StealthEscalation.restoreDisarmedPrefixesFromMirror(authoritativePrefixes),
                "restoreDisarmedPrefixesFromMirror must report true when restoring missing native prefix");
        @SuppressWarnings("unchecked")
        Set<String> restoredPrefixes = (Set<String>) System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        check(restoredPrefixes != null && restoredPrefixes.contains("com/example/nativemissing/"),
                "missing native disarmed prefix must be restored even when table was at 256 cap");
        int remainingPlaceholders = (restoredPrefixes.contains("com/example/placeholder0/") ? 1 : 0)
                + (restoredPrefixes.contains("com/example/placeholder1/") ? 1 : 0);
        check(restoredPrefixes.size() == 256 && remainingPlaceholders == 1,
                "only the minimum 1 non-native placeholder should be evicted when restoring 1 missing prefix");
        StealthEscalation.clearSessionState();

        // 9. ClientCombat.REMOVED LRU eviction retains recently refreshed Boss UUID past 4096 and clears together
        ClientCombat.clearRemovedUuids();
        java.util.UUID bossUuid = java.util.UUID.randomUUID();
        java.util.UUID oldestVictimUuid = java.util.UUID.randomUUID();
        ClientCombat.recordRemovedUuid(bossUuid);
        ClientCombat.recordRemovedUuid(oldestVictimUuid);
        for (int i = 0; i < 4094; i++) {
            ClientCombat.recordRemovedUuid(java.util.UUID.randomUUID());
        }
        ClientCombat.recordRemovedUuid(bossUuid); // Refresh active Boss UUID to LRU tail
        for (int i = 0; i < 5; i++) {
            ClientCombat.recordRemovedUuid(java.util.UUID.randomUUID());
        }
        check(ClientCombat.isRemovedUuid(bossUuid),
                "recently refreshed Boss UUID must not be evicted past 4096 REMOVED cap");
        check(!ClientCombat.isRemovedUuid(oldestVictimUuid),
                "oldest unrefreshed UUID should be evicted past 4096 REMOVED cap");
        check(ClientCombat.removedSetSizeForTest() == 4096 && ClientCombat.removedLruSizeForTest() == 4096,
                "REMOVED set and LRU queue must stay lockstep at 4096");
        ClientCombat.clearRemovedUuids();
        check(ClientCombat.removedSetSizeForTest() == 0 && ClientCombat.removedLruSizeForTest() == 0,
                "clearRemovedUuids must zero both REMOVED set and LRU queue together");

        // B1/C1: PatchLedger, validateSchema, restoreAgainstBaseline INVOKESPECIAL, IsolatedStateVault & SelfTestTarget
        check(CoreIntegrity.SelfTestTarget.verify(),
                "SelfTestTarget.verify() must succeed in pure-Java non-ready mode");
        check(CoreIntegrity.SelfTestTarget.report().contains("probes="),
                "SelfTestTarget.report() must include probes count");
        String initialSubsystems = CoreIntegrity.subsystemSummary();
        check(initialSubsystems.contains("patchLedger=") && initialSubsystems.contains("asmSelfTest=true"),
                "subsystemSummary must report patchLedger and asmSelfTest=true");
        check(CoreIntegrity.snapshot().report().contains("subsystems="),
                "CoreIntegrity.snapshot().report() must embed subsystems telemetry");

        Class<?> replayCls = Class.forName("scorn.noc.launch.LaunchPipelineReplay");
        replayCls.getMethod("publishHelpers").invoke(null);
        Class<?> ledgerCls = Class.forName("scorn.noc.launch.PatchLedger");
        String baseInternal = TestBaseProbe.class.getName().replace('.', '/');
        String subInternal = "scorn/noc/DynamicProbeSub";
        byte[] baselineSub = buildProbeSubclassBytes(subInternal, baseInternal, 42, false, false);
        byte[] tamperedSub = buildProbeSubclassBytes(subInternal, baseInternal, 999, true, false);
        byte[] driftedSub = buildProbeSubclassBytes(subInternal, baseInternal, 42, false, true);
        check(MethodDefense.validateSchema(baselineSub, baselineSub, subInternal),
                "PatchLedger.validateSchema must accept matching schema");
        check(!MethodDefense.validateSchema(baselineSub, driftedSub, subInternal),
                "PatchLedger.validateSchema must reject added field drift");
        ledgerCls.getMethod("recordSchemaRejected", String.class, String.class)
                .invoke(null, subInternal, "test_drift");
        check(((Integer) ledgerCls.getMethod("schemaRejectedCount").invoke(null)).intValue() >= 1,
                "PatchLedger.schemaRejectedCount must increment on rejected schema");
        byte[] restoredSub = MethodDefense.restoreAgainstBaseline(
                StandardPureJavaTest.class.getClassLoader(), tamperedSub, baselineSub);
        check(MethodDefense.validateSchema(tamperedSub, restoredSub, subInternal),
                "MethodDefense.validateSchema must pass for restored bytecode");
        check(((Integer) ledgerCls.getMethod("restoredCount").invoke(null)).intValue() >= 1,
                "PatchLedger.restoredCount must increment after baseline restoration");
        check(MethodDefense.patchLedgerSummary().contains("restored="),
                "MethodDefense.patchLedgerSummary must report ledger counters");
        Class<?> restoredCls = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            Class<?> define() {
                return defineClass(subInternal.replace('/', '.'), restoredSub, 0, restoredSub.length);
            }
        }.define();
        TestBaseProbe restoredInst = (TestBaseProbe) restoredCls.getDeclaredConstructor().newInstance();
        check(restoredInst.value() == 42,
                "Restored method must execute baseline return 42 instead of tampered 999");
        check(restoredInst.hookTarget() == 11,
                "Added override method must be delegated via INVOKESPECIAL to parent return 11");
        IsolatedStateVault.RemovedUuidVault lruVault = new IsolatedStateVault.RemovedUuidVault(2);
        java.util.UUID u1 = java.util.UUID.randomUUID();
        java.util.UUID u2 = java.util.UUID.randomUUID();
        java.util.UUID u3 = java.util.UUID.randomUUID();
        lruVault.record(u1);
        lruVault.record(u2);
        lruVault.record(u3);
        check(!lruVault.contains(u1) && lruVault.contains(u2) && lruVault.contains(u3) && lruVault.size() == 2,
                "RemovedUuidVault must enforce bounded eviction");
        lruVault.clear();
        check(lruVault.size() == 0, "Internal caller must be allowed to clear RemovedUuidVault");

        // B2: AuthoritativeTopology atomic full-table rebuild over hostile collections
        long rebuildBefore = AuthoritativeTopology.rebuildCount();
        TopologyTestHolder holder = new TopologyTestHolder();
        java.util.UUID targetUuid = java.util.UUID.randomUUID();
        net.minecraft.world.level.entity.EntityAccess fakeEntity =
                (net.minecraft.world.level.entity.EntityAccess) java.lang.reflect.Proxy.newProxyInstance(
                        StandardPureJavaTest.class.getClassLoader(),
                        new Class<?>[]{net.minecraft.world.level.entity.EntityAccess.class},
                        (proxy, m, a) -> switch (m.getName()) {
                            case "getId", "m_19879_" -> 77;
                            case "getUUID", "m_20148_" -> targetUuid;
                            case "equals" -> proxy == a[0];
                            case "hashCode" -> System.identityHashCode(proxy);
                            default -> null;
                        });
        Set<java.util.UUID> hostileUuids = new HostileUuidSet(targetUuid);
        holder.knownUuids = hostileUuids;
        check(AuthoritativeTopology.rebuildKnownUuids(holder, targetUuid, false),
                "AuthoritativeTopology.rebuildKnownUuids must replace hostile UUID set");
        check(holder.knownUuids.getClass() == HashSet.class && !holder.knownUuids.contains(targetUuid),
                "Rebuilt knownUuids must be genuine HashSet without target UUID");

        it.unimi.dsi.fastutil.ints.Int2ObjectMap<net.minecraft.world.level.entity.EntityAccess> hostileById =
                new HostileIntMap(77, fakeEntity);
        holder.byId = hostileById;
        check(AuthoritativeTopology.rebuildIntLookupIfNeeded(holder, "byId", "byId", null, 77, fakeEntity, false),
                "AuthoritativeTopology.rebuildIntLookupIfNeeded must replace hostile byId map");
        check(holder.byId.getClass() == it.unimi.dsi.fastutil.ints.Int2ObjectLinkedOpenHashMap.class
                        && holder.byId.get(77) == null,
                "Rebuilt byId must be genuine Int2ObjectLinkedOpenHashMap without target entity");

        java.util.Map<java.util.UUID, net.minecraft.world.level.entity.EntityAccess> hostileByUuid =
                new HostileUuidMap(targetUuid, fakeEntity);
        holder.byUuid = hostileByUuid;
        check(AuthoritativeTopology.rebuildUuidLookupIfNeeded(holder, "byUuid", "byUuid", null, targetUuid, fakeEntity, false),
                "AuthoritativeTopology.rebuildUuidLookupIfNeeded must replace hostile byUuid map");
        check(holder.byUuid.getClass() == java.util.HashMap.class && holder.byUuid.get(targetUuid) == null,
                "Rebuilt byUuid must be genuine HashMap without target entity");
        check(AuthoritativeTopology.rebuildCount() >= rebuildBefore + 3,
                "AuthoritativeTopology.rebuildCount must advance across all 3 rebuilds");

        String refreshedSubsystems = CoreIntegrity.subsystemSummary();
        check(refreshedSubsystems.contains("patchLedger=") && refreshedSubsystems.contains("topologyRebuilds="),
                "subsystemSummary must report patchLedger and topologyRebuilds telemetry");
    }

    public static class TestBaseProbe {
        public TestBaseProbe() {}

        public int value() {
            return 7;
        }

        public int hookTarget() {
            return 11;
        }
    }

    private static final class TopologyTestHolder {
        Set<java.util.UUID> knownUuids;
        it.unimi.dsi.fastutil.ints.Int2ObjectMap<net.minecraft.world.level.entity.EntityAccess> byId;
        java.util.Map<java.util.UUID, net.minecraft.world.level.entity.EntityAccess> byUuid;
    }

    private static final class HostileUuidSet extends HashSet<java.util.UUID> {
        HostileUuidSet(java.util.UUID pinned) {
            super.add(pinned);
        }

        @Override
        public boolean remove(Object o) {
            return false;
        }
    }

    private static final class HostileIntMap
            extends it.unimi.dsi.fastutil.ints.Int2ObjectOpenHashMap<net.minecraft.world.level.entity.EntityAccess> {
        HostileIntMap(int id, net.minecraft.world.level.entity.EntityAccess e) {
            super.put(id, e);
        }

        @Override
        public net.minecraft.world.level.entity.EntityAccess remove(int k) {
            return null;
        }
    }

    private static final class HostileUuidMap
            extends java.util.HashMap<java.util.UUID, net.minecraft.world.level.entity.EntityAccess> {
        HostileUuidMap(java.util.UUID u, net.minecraft.world.level.entity.EntityAccess e) {
            super.put(u, e);
        }

        @Override
        public net.minecraft.world.level.entity.EntityAccess remove(Object key) {
            return null;
        }
    }

    private static byte[] buildProbeSubclassBytes(String internalName, String superInternalName,
            int returnVal, boolean includeHookOverride, boolean includeExtraField) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, superInternalName, null);
        if (includeExtraField) {
            cw.visitField(Opcodes.ACC_PUBLIC, "evilField", "I", null, null).visitEnd();
        }
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, superInternalName, "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "value", "()I", null, null);
        mv.visitCode();
        mv.visitIntInsn(Opcodes.SIPUSH, returnVal);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();

        if (includeHookOverride) {
            MethodVisitor hv = cw.visitMethod(Opcodes.ACC_PUBLIC, "hookTarget", "()I", null, null);
            hv.visitCode();
            hv.visitIntInsn(Opcodes.SIPUSH, returnVal);
            hv.visitInsn(Opcodes.IRETURN);
            hv.visitMaxs(0, 0);
            hv.visitEnd();
        }
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void testRound4OffenseDefenseUpgrades() throws Throwable {
        // 1. Verify NocTransformer.rewriteCallerCallSites strips static + virtual invokes with wide args cleanly.
        ClassWriter targetCw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        String targetInternal = "com/example/r4/TargetApi";
        targetCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, targetInternal, null, "java/lang/Object", null);
        targetCw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "CALLS", "I", null, 0).visitEnd();
        MethodVisitor tInit = targetCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        tInit.visitCode();
        tInit.visitVarInsn(Opcodes.ALOAD, 0);
        tInit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        tInit.visitInsn(Opcodes.RETURN);
        tInit.visitMaxs(0, 0);
        tInit.visitEnd();

        MethodVisitor mStaticInt = targetCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "secretInt", "(DJ)I", null, null);
        mStaticInt.visitCode();
        mStaticInt.visitFieldInsn(Opcodes.GETSTATIC, targetInternal, "CALLS", "I");
        mStaticInt.visitInsn(Opcodes.ICONST_1);
        mStaticInt.visitInsn(Opcodes.IADD);
        mStaticInt.visitFieldInsn(Opcodes.PUTSTATIC, targetInternal, "CALLS", "I");
        mStaticInt.visitIntInsn(Opcodes.BIPUSH, 42);
        mStaticInt.visitInsn(Opcodes.IRETURN);
        mStaticInt.visitMaxs(0, 0);
        mStaticInt.visitEnd();

        MethodVisitor mVirtLong = targetCw.visitMethod(Opcodes.ACC_PUBLIC, "virtLong", "(I)J", null, null);
        mVirtLong.visitCode();
        mVirtLong.visitFieldInsn(Opcodes.GETSTATIC, targetInternal, "CALLS", "I");
        mVirtLong.visitInsn(Opcodes.ICONST_1);
        mVirtLong.visitInsn(Opcodes.IADD);
        mVirtLong.visitFieldInsn(Opcodes.PUTSTATIC, targetInternal, "CALLS", "I");
        mVirtLong.visitLdcInsn(99L);
        mVirtLong.visitInsn(Opcodes.LRETURN);
        mVirtLong.visitMaxs(0, 0);
        mVirtLong.visitEnd();

        MethodVisitor mVirtStr = targetCw.visitMethod(Opcodes.ACC_PUBLIC, "virtStr", "()Ljava/lang/String;", null, null);
        mVirtStr.visitCode();
        mVirtStr.visitFieldInsn(Opcodes.GETSTATIC, targetInternal, "CALLS", "I");
        mVirtStr.visitInsn(Opcodes.ICONST_1);
        mVirtStr.visitInsn(Opcodes.IADD);
        mVirtStr.visitFieldInsn(Opcodes.PUTSTATIC, targetInternal, "CALLS", "I");
        mVirtStr.visitLdcInsn("ok");
        mVirtStr.visitInsn(Opcodes.ARETURN);
        mVirtStr.visitMaxs(0, 0);
        mVirtStr.visitEnd();

        MethodVisitor mVirtVoid = targetCw.visitMethod(Opcodes.ACC_PUBLIC, "virtVoid", "(F)V", null, null);
        mVirtVoid.visitCode();
        mVirtVoid.visitFieldInsn(Opcodes.GETSTATIC, targetInternal, "CALLS", "I");
        mVirtVoid.visitInsn(Opcodes.ICONST_1);
        mVirtVoid.visitInsn(Opcodes.IADD);
        mVirtVoid.visitFieldInsn(Opcodes.PUTSTATIC, targetInternal, "CALLS", "I");
        mVirtVoid.visitInsn(Opcodes.RETURN);
        mVirtVoid.visitMaxs(0, 0);
        mVirtVoid.visitEnd();
        targetCw.visitEnd();

        ClassWriter callerCw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        String callerInternal = "com/example/r4/CallerProbe";
        callerCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, callerInternal, null, "java/lang/Object", null);
        MethodVisitor cInit = callerCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        cInit.visitCode();
        cInit.visitVarInsn(Opcodes.ALOAD, 0);
        cInit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        cInit.visitInsn(Opcodes.RETURN);
        cInit.visitMaxs(0, 0);
        cInit.visitEnd();

        MethodVisitor runInt = callerCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "runInt", "()I", null, null);
        runInt.visitCode();
        runInt.visitInsn(Opcodes.DCONST_1);
        runInt.visitInsn(Opcodes.LCONST_1);
        runInt.visitMethodInsn(Opcodes.INVOKESTATIC, targetInternal, "secretInt", "(DJ)I", false);
        runInt.visitInsn(Opcodes.IRETURN);
        runInt.visitMaxs(0, 0);
        runInt.visitEnd();

        MethodVisitor runLong = callerCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "runLong", "()J", null, null);
        runLong.visitCode();
        runLong.visitTypeInsn(Opcodes.NEW, targetInternal);
        runLong.visitInsn(Opcodes.DUP);
        runLong.visitMethodInsn(Opcodes.INVOKESPECIAL, targetInternal, "<init>", "()V", false);
        runLong.visitIntInsn(Opcodes.BIPUSH, 7);
        runLong.visitMethodInsn(Opcodes.INVOKEVIRTUAL, targetInternal, "virtLong", "(I)J", false);
        runLong.visitInsn(Opcodes.LRETURN);
        runLong.visitMaxs(0, 0);
        runLong.visitEnd();

        MethodVisitor runStr = callerCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "runStr", "()Ljava/lang/String;", null, null);
        runStr.visitCode();
        runStr.visitTypeInsn(Opcodes.NEW, targetInternal);
        runStr.visitInsn(Opcodes.DUP);
        runStr.visitMethodInsn(Opcodes.INVOKESPECIAL, targetInternal, "<init>", "()V", false);
        runStr.visitMethodInsn(Opcodes.INVOKEVIRTUAL, targetInternal, "virtStr", "()Ljava/lang/String;", false);
        runStr.visitInsn(Opcodes.ARETURN);
        runStr.visitMaxs(0, 0);
        runStr.visitEnd();

        MethodVisitor runVoid = callerCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "runVoid", "()V", null, null);
        runVoid.visitCode();
        runVoid.visitTypeInsn(Opcodes.NEW, targetInternal);
        runVoid.visitInsn(Opcodes.DUP);
        runVoid.visitMethodInsn(Opcodes.INVOKESPECIAL, targetInternal, "<init>", "()V", false);
        runVoid.visitInsn(Opcodes.FCONST_1);
        runVoid.visitMethodInsn(Opcodes.INVOKEVIRTUAL, targetInternal, "virtVoid", "(F)V", false);
        runVoid.visitInsn(Opcodes.RETURN);
        runVoid.visitMaxs(0, 0);
        runVoid.visitEnd();
        callerCw.visitEnd();

        byte[] rewrittenCaller = (byte[]) invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                callerCw.toByteArray(), targetInternal, "secretInt", "(DJ)I");
        check(rewrittenCaller != null, "rewriteCallerCallSites must rewrite static int call");
        rewrittenCaller = (byte[]) invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                rewrittenCaller, targetInternal, "virtLong", "(I)J");
        check(rewrittenCaller != null, "rewriteCallerCallSites must rewrite virtual long call");
        rewrittenCaller = (byte[]) invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                rewrittenCaller, targetInternal, "virtStr", "()Ljava/lang/String;");
        check(rewrittenCaller != null, "rewriteCallerCallSites must rewrite virtual String call");
        rewrittenCaller = (byte[]) invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                rewrittenCaller, targetInternal, "virtVoid", "(F)V");
        check(rewrittenCaller != null, "rewriteCallerCallSites must rewrite virtual void call");

        final byte[] finalTargetBytes = targetCw.toByteArray();
        final byte[] finalCallerBytes = rewrittenCaller;
        ClassLoader memLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if ("com.example.r4.TargetApi".equals(name)) {
                    return defineClass(name, finalTargetBytes, 0, finalTargetBytes.length);
                }
                if ("com.example.r4.CallerProbe".equals(name)) {
                    return defineClass(name, finalCallerBytes, 0, finalCallerBytes.length);
                }
                return super.findClass(name);
            }
        };
        Class<?> targetCls = Class.forName("com.example.r4.TargetApi", true, memLoader);
        Class<?> callerCls = Class.forName("com.example.r4.CallerProbe", true, memLoader);
        check(((Integer) callerCls.getMethod("runInt").invoke(null)).intValue() == 0,
                "rewritten secretInt call must return 0");
        check(((Long) callerCls.getMethod("runLong").invoke(null)).longValue() == 0L,
                "rewritten virtLong call must return 0L");
        check(callerCls.getMethod("runStr").invoke(null) == null,
                "rewritten virtStr call must return null");
        callerCls.getMethod("runVoid").invoke(null);
        check(targetCls.getField("CALLS").getInt(null) == 0,
                "rewritten caller must never invoke TargetApi methods");

        // Protected vanilla/self owner refusal check
        ClassWriter protCw = new ClassWriter(0);
        protCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/Minecraft", null, "java/lang/Object", null);
        protCw.visitEnd();
        Object refused = invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                protCw.toByteArray(), targetInternal, "secretInt", "(DJ)I");
        check(refused == null, "rewriteCallerCallSites must refuse protected net/minecraft/* classes");

        // 2. Verify restoreStubbedCoreBodies restores callsite-redirected LevelRenderer and Gui bodies
        ClassWriter baseRenderCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        baseRenderCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/renderer/LevelRenderer", null, "java/lang/Object", null);
        MethodVisitor br = baseRenderCw.visitMethod(Opcodes.ACC_PUBLIC, "renderLevel", "(I)V", null, null);
        br.visitCode();
        for (int k = 0; k < 10; k++) {
            br.visitInsn(Opcodes.NOP);
        }
        br.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/CleanRenderMarker", "ran", "()V", false);
        br.visitInsn(Opcodes.RETURN);
        br.visitMaxs(0, 2);
        br.visitEnd();
        baseRenderCw.visitEnd();

        ClassWriter hackedRenderCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        hackedRenderCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/renderer/LevelRenderer", null, "java/lang/Object", null);
        MethodVisitor hr = hackedRenderCw.visitMethod(Opcodes.ACC_PUBLIC, "renderLevel", "(I)V", null, null);
        hr.visitCode();
        hr.visitVarInsn(Opcodes.ILOAD, 1);
        hr.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/hostile/RenderHijack", "instead", "(I)V", false);
        hr.visitInsn(Opcodes.RETURN);
        hr.visitMaxs(0, 2);
        hr.visitEnd();
        hackedRenderCw.visitEnd();

        byte[] restoredRender = (byte[]) invokeTransformer("transform",
                new Class<?>[]{String.class, byte[].class, boolean.class, byte[].class},
                "net/minecraft/client/renderer/LevelRenderer", hackedRenderCw.toByteArray(), Boolean.TRUE, baseRenderCw.toByteArray());
        Set<String> restoredRenderCalls = collectCalls(restoredRender, "renderLevel", "(I)V");
        check(restoredRenderCalls.contains("com/example/CleanRenderMarker.ran()V"),
                "callsite-redirected LevelRenderer.renderLevel must be restored from clean baseline: " + restoredRenderCalls);

        // Verify disarmedInternalPrefixes triggers restoreStubbedCoreBodies even on larger callsite rewrites
        @SuppressWarnings("unchecked")
        Set<String> prevDisarmed = (Set<String>) System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        try {
            System.getProperties().put("scorn.noc.disarmedInternalPrefixes", Set.of("com/example/evilmod/"));
            ClassWriter baseGuiCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            baseGuiCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/gui/Gui", null, "java/lang/Object", null);
            MethodVisitor bg = baseGuiCw.visitMethod(Opcodes.ACC_PUBLIC, "render", "(I)V", null, null);
            bg.visitCode();
            bg.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/CleanGuiMarker", "draw", "()V", false);
            bg.visitInsn(Opcodes.RETURN);
            bg.visitMaxs(0, 2);
            bg.visitEnd();
            baseGuiCw.visitEnd();

            ClassWriter hackedGuiCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            hackedGuiCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/gui/Gui", null, "java/lang/Object", null);
            MethodVisitor hg = hackedGuiCw.visitMethod(Opcodes.ACC_PUBLIC, "render", "(I)V", null, null);
            hg.visitCode();
            for (int k = 0; k < 12; k++) {
                hg.visitInsn(Opcodes.NOP);
            }
            hg.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/evilmod/GuiHook", "hijack", "()V", false);
            hg.visitInsn(Opcodes.RETURN);
            hg.visitMaxs(0, 2);
            hg.visitEnd();
            hackedGuiCw.visitEnd();

            byte[] restoredGui = (byte[]) invokeTransformer("transform",
                    new Class<?>[]{String.class, byte[].class, boolean.class, byte[].class},
                    "net/minecraft/client/gui/Gui", hackedGuiCw.toByteArray(), Boolean.TRUE, baseGuiCw.toByteArray());
            Set<String> restoredGuiCalls = collectCalls(restoredGui, "render", "(I)V");
            check(restoredGuiCalls.contains("com/example/CleanGuiMarker.draw()V"),
                    "Gui.render referencing disarmed prefix must be restored from clean baseline: " + restoredGuiCalls);
        } finally {
            if (prevDisarmed != null) {
                System.getProperties().put("scorn.noc.disarmedInternalPrefixes", prevDisarmed);
            } else {
                System.getProperties().remove("scorn.noc.disarmedInternalPrefixes");
            }
        }

        // 3. Verify StealthEscalation.jvmMethodDescriptor and StealthEscalation.shouldInterceptCall
        Method descProbe = StandardPureJavaTest.class.getDeclaredMethod("collectCalls", byte[].class, String.class, String.class);
        check("([BLjava/lang/String;Ljava/lang/String;)Ljava/util/Set;".equals(StealthEscalation.jvmMethodDescriptor(descProbe)),
                "jvmMethodDescriptor must produce exact JVM descriptor");
        check(StealthEscalation.shouldInterceptCall("com.example.mod.Tick", "com.example.mod.Helper", "m_a",
                        "()Lcom/example/r4/TargetApi;", targetCls),
                "shouldInterceptCall must match obfuscated getter returning third-party targetCls");
        check(StealthEscalation.shouldInterceptCall("com.example.mod.Tick", "com.example.r4.Renderer", "renderCustom",
                        "()V", targetCls),
                "shouldInterceptCall must match same-package render helper call");
        check(StealthEscalation.shouldInterceptCall("com.example.mod.Tick", "net.minecraft.server.level.ServerLevel",
                        "addFreshEntity", "(Lnet/minecraft/world/entity/Entity;)Z", null),
                "third-party caller invoking ServerLevel.addFreshEntity must be interceptable");
        check(!StealthEscalation.shouldInterceptCall("net.minecraft.server.level.ServerLevel",
                        "net.minecraft.world.entity.LivingEntity", "getHealth", "()F", null),
                "vanilla caller invoking LivingEntity.getHealth must never be intercepted");
        check(!StealthEscalation.shouldInterceptCall("com.example.mod.Tick",
                        "scorn.noc.CombatHooks", "anything", "()V", null),
                "scorn.noc.* must never be intercepted");
    }

    private static void testRound5SymmetryUpgrades() {
        long msb = 0x1122334455667788L;
        long lsb = 0x99AABBCCDDEEFF00L;
        long keepMsb = 0xCAFEBABECAFED00DL;
        long keepLsb = 0x123456789ABCDEF0L;

        long[] packed = new long[16];
        packed[0] = keepMsb;
        packed[1] = keepLsb;
        packed[4] = msb;
        packed[5] = lsb;
        packed[8] = msb;
        packed[10] = lsb;
        packed[11] = msb;
        check(StealthEscalation.scrubPackedUuidLongArray(packed, msb, lsb),
                "scrubPackedUuidLongArray must clear adjacent (msb, lsb) and (lsb, msb) pairs");
        check(packed[0] == keepMsb && packed[1] == keepLsb, "unrelated UUID slots must remain intact");
        check(packed[4] == 0L && packed[5] == 0L && packed[10] == 0L && packed[11] == 0L,
                "matched packed UUID pairs must be zeroed");
        check(packed[8] == msb, "lone half-UUID slot must not be false-positived");
        check(!StealthEscalation.scrubPackedUuidLongArray(packed, msb, lsb),
                "second pass on cleared array must return false");

        long[] highArr = new long[]{keepMsb, msb, 0L, keepMsb};
        long[] lowArr = new long[]{keepLsb, lsb, keepLsb, 0L};
        check(StealthEscalation.scrubSplitUuidLongArrays(List.of(highArr, lowArr), msb, lsb),
                "scrubSplitUuidLongArrays must clear matched split index");
        check(highArr[1] == 0L && lowArr[1] == 0L, "matched split index must be zeroed");
        check(highArr[0] == keepMsb && lowArr[0] == keepLsb && highArr[3] == keepMsb,
                "unmatched split indices must remain intact");

        check(!StealthEscalation.scrubPackedUuidLongArray(packed, 0L, lsb),
                "zero MSB must safely abort packed scrub");
        check(!StealthEscalation.scrubSplitUuidLongArrays(List.of(highArr, lowArr), msb, 0L),
                "zero LSB must safely abort split scrub");
    }
}
