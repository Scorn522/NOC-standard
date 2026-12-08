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


/** Shared pure-Java regression assertions, ASM fixtures, and test classloaders. */
final class StandardPureJavaTestSupport {
    private StandardPureJavaTestSupport() {}
    record WovenSpec(int opcode, String owner, String name, String desc, boolean itf, String expectedHook) {}

    private static WovenSpec virtualSpec(String owner, String name, String desc, String expectedHook) {
        return new WovenSpec(Opcodes.INVOKEVIRTUAL, owner, name, desc, false, expectedHook);
    }

    private static WovenSpec interfaceSpec(String owner, String name, String desc, String expectedHook) {
        return new WovenSpec(Opcodes.INVOKEINTERFACE, owner, name, desc, true, expectedHook);
    }

    private static WovenSpec staticSpec(String owner, String name, String desc, String expectedHook) {
        return new WovenSpec(Opcodes.INVOKESTATIC, owner, name, desc, false, expectedHook);
    }

    static final List<WovenSpec> FOREIGN_SPECS = List.of(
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

    static void check(boolean cond, String message) {
        if (!cond) throw new AssertionError("Assertion failed: " + message);
    }

    static Object invokeTransformer(String methodName, Class<?>[] types, Object... args) throws Throwable {
        Method m = Class.forName("scorn.noc.launch.NocTransformer").getDeclaredMethod(methodName, types);
        m.setAccessible(true);
        return m.invoke(null, args);
    }

    static byte[] transformViaNoc(String internalName, byte[] raw) throws Throwable {
        return (byte[]) invokeTransformer("transform",
                new Class<?>[]{String.class, byte[].class, boolean.class, byte[].class},
                internalName, raw, Boolean.FALSE, null);
    }

    static Set<String> collectCalls(byte[] classBytes, String targetMethod, String targetDesc) {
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

    static Set<String> collectCallsByMethodName(byte[] classBytes, String methodName) {
        Set<String> calls = new HashSet<>();
        new ClassReader(classBytes).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
                if (!methodName.equals(name)) return null;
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

    static void pushDefault(MethodVisitor mv, Type type) {
        switch (type.getSort()) {
            case Type.BOOLEAN, Type.BYTE, Type.SHORT, Type.CHAR, Type.INT -> mv.visitInsn(Opcodes.ICONST_0);
            case Type.LONG -> mv.visitInsn(Opcodes.LCONST_0);
            case Type.FLOAT -> mv.visitInsn(Opcodes.FCONST_0);
            case Type.DOUBLE -> mv.visitInsn(Opcodes.DCONST_0);
            default -> mv.visitInsn(Opcodes.ACONST_NULL);
        }
    }

    static byte[] buildForeignAttackerClass() {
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

    static Class<?> defineBytes(String name, byte[] bytes) {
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

    static void expectSecurityBlock(Runnable action, String message) {
        try {
            action.run();
        } catch (SecurityException expected) {
            return;
        }
        throw new AssertionError("Expected SecurityException: " + message);
    }

    static void writeSingleEntryJar(java.nio.file.Path jar, String entryName, byte[] data) throws java.io.IOException {
        try (var zos = new java.util.zip.ZipOutputStream(java.nio.file.Files.newOutputStream(jar))) {
            zos.putNextEntry(new java.util.zip.ZipEntry(entryName));
            zos.write(data);
            zos.closeEntry();
        }
    }

    @FunctionalInterface
    interface ThrowingAction {
        void run() throws Throwable;
    }

    static void expectIllegalAccess(ThrowingAction action, String message) throws Throwable {
        try {
            action.run();
        } catch (IllegalAccessException expected) {
            return;
        }
        throw new AssertionError("Expected IllegalAccessException: " + message);
    }

    static Class<?> cachedBenignConfigCls;

    static Class<?> benignConfigClass() throws Throwable {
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

    static byte[] buildSimpleMethodClass(String name, String superName, String methodName, String desc) {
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

    static byte[] buildLwjglEscapeTestClass(String internalName) {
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

        MethodVisitor mv9 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callLibraryLoadNative", "()V", null, null);
        mv9.visitCode();
        mv9.visitLdcInsn(Type.getObjectType(internalName));
        mv9.visitLdcInsn("fake");
        mv9.visitLdcInsn("fake.dll");
        mv9.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/system/Library", "loadNative",
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/String;)Lorg/lwjgl/system/SharedLibrary;", false);
        mv9.visitInsn(Opcodes.POP);
        mv9.visitInsn(Opcodes.RETURN);
        mv9.visitMaxs(0, 0);
        mv9.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    static void invokeStaticBlockCheck(Class<?> cls, String methodName) {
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

    static byte[] buildEmptyPublicClass(String internalName) {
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

    static byte[] buildMixinHandlerTestNodeBytes() {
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

    static byte[] buildCustomRendererTestClass(String internalName) {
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

    static Class<?> defineBytesChildFirst(String name, byte[] bytes) {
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

    static byte[] buildSpoofedDimensionClassBytes() {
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

    static byte[] buildSysPropAndCallerClassBytes(String internalName) {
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
}
