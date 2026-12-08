package scorn.noc.launch;

import java.util.Map;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Bytecode call-site rewriters for non-trusted third-party mod classes:
 * Unsafe/VarHandle/Reflection/Class-metadata access, EventBus safety, native/LWJGL/Netty/Gson/IO interception.
 */
final class NocTransformerForeignGuards implements Opcodes {
    private static final String HOOKS = NocTransformerSupport.HOOKS;

    private NocTransformerForeignGuards() {}

    static boolean isTrustedUnsafeCaller(String internalName) {
        if (internalName == null) return true;
        return internalName.startsWith("java/") || internalName.startsWith("jdk/")
                || internalName.startsWith("sun/") || internalName.startsWith("net/minecraft/")
                || internalName.startsWith("net/minecraftforge/") || internalName.startsWith("com/mojang/")
                || internalName.startsWith("scorn/noc/") || internalName.startsWith("scorn/noc/runtime/")
                || internalName.startsWith("cpw/mods/")
                || internalName.startsWith("io/netty/") || internalName.startsWith("it/unimi/")
                || internalName.startsWith("org/lwjgl/") || internalName.startsWith("org/objectweb/")
                || internalName.startsWith("org/spongepowered/") || internalName.startsWith("com/google/")
                || internalName.startsWith("org/apache/") || internalName.startsWith("org/slf4j/")
                || internalName.startsWith("com/electronwill/") || internalName.startsWith("net/minecrell/")
                || internalName.startsWith("org/jline/") || internalName.startsWith("org/antlr/")
                || internalName.startsWith("com/lmax/") || internalName.startsWith("org/openjdk/");
    }

    private static String matchUnsafeWrapperDesc(String methodName, String desc) {
        if (desc == null || !desc.startsWith("(Ljava/lang/Object;J")) return null;
        return switch (methodName) {
            case "putObject", "putObjectVolatile", "putOrderedObject", "putObjectOpaque",
                 "putReference", "putReferenceVolatile", "putReferenceRelease", "putReferenceOpaque" ->
                    "(Ljava/lang/Object;JLjava/lang/Object;)V".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;)V" : null;
            case "putFloat", "putFloatVolatile", "putFloatOpaque" ->
                    "(Ljava/lang/Object;JF)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JF)V" : null;
            case "putInt", "putIntVolatile", "putOrderedInt", "putIntRelease", "putIntOpaque" ->
                    "(Ljava/lang/Object;JI)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JI)V" : null;
            case "putBoolean", "putBooleanVolatile", "putBooleanOpaque" ->
                    "(Ljava/lang/Object;JZ)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JZ)V" : null;
            case "putDouble", "putDoubleVolatile", "putDoubleOpaque" ->
                    "(Ljava/lang/Object;JD)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JD)V" : null;
            case "putLong", "putLongVolatile", "putOrderedLong", "putLongRelease", "putLongOpaque" ->
                    "(Ljava/lang/Object;JJ)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JJ)V" : null;
            case "putByte", "putByteVolatile", "putByteOpaque" ->
                    "(Ljava/lang/Object;JB)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JB)V" : null;
            case "putShort", "putShortVolatile", "putShortOpaque" ->
                    "(Ljava/lang/Object;JS)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JS)V" : null;
            case "putChar", "putCharVolatile", "putCharOpaque" ->
                    "(Ljava/lang/Object;JC)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JC)V" : null;
            case "compareAndSwapObject", "compareAndSetReference" ->
                    "(Ljava/lang/Object;JLjava/lang/Object;Ljava/lang/Object;)Z".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;Ljava/lang/Object;)Z" : null;
            case "compareAndSwapInt", "compareAndSetInt" ->
                    "(Ljava/lang/Object;JII)Z".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JII)Z" : null;
            case "compareAndSwapLong", "compareAndSetLong" ->
                    "(Ljava/lang/Object;JJJ)Z".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JJJ)Z" : null;
            case "compareAndExchangeObject", "compareAndExchangeReference" ->
                    "(Ljava/lang/Object;JLjava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;" : null;
            case "compareAndExchangeInt" ->
                    "(Ljava/lang/Object;JII)I".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JII)I" : null;
            case "compareAndExchangeLong" ->
                    "(Ljava/lang/Object;JJJ)J".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JJJ)J" : null;
            case "getAndSetObject", "getAndSetReference" ->
                    "(Ljava/lang/Object;JLjava/lang/Object;)Ljava/lang/Object;".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;)Ljava/lang/Object;" : null;
            case "getAndSetInt", "getAndAddInt" ->
                    "(Ljava/lang/Object;JI)I".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JI)I" : null;
            case "getAndSetLong", "getAndAddLong" ->
                    "(Ljava/lang/Object;JJ)J".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JJ)J" : null;
            case "copyMemory" ->
                    "(Ljava/lang/Object;JLjava/lang/Object;JJ)V".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;JJ)V" : null;
            case "setMemory" ->
                    "(Ljava/lang/Object;JJB)V".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JJB)V" : null;
            default -> null;
        };
    }

    private static boolean guardForeignRuntimeCall(MethodNode m, MethodInsnNode call) {
        if (call.getOpcode() == INVOKESTATIC && "java/lang/System".equals(call.owner)) {
            if ("exit".equals(call.name) && "(I)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedVmExit", "(I)V"));
                return true;
            }
            if ("setProperty".equals(call.name)
                    && "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedSystemSetProperty",
                        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"));
                return true;
            }
            if ("clearProperty".equals(call.name)
                    && "(Ljava/lang/String;)Ljava/lang/String;".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedSystemClearProperty",
                        "(Ljava/lang/String;)Ljava/lang/String;"));
                return true;
            }
            if ("setProperties".equals(call.name)
                    && "(Ljava/util/Properties;)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedSystemSetProperties",
                        "(Ljava/util/Properties;)V"));
                return true;
            }
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "java/lang/Runtime".equals(call.owner)
                && "(I)V".equals(call.desc)) {
            if ("exit".equals(call.name)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedRuntimeExit",
                        "(Ljava/lang/Runtime;I)V"));
                return true;
            }
            if ("halt".equals(call.name)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedRuntimeHalt",
                        "(Ljava/lang/Runtime;I)V"));
                return true;
            }
        }
        if (call.getOpcode() == INVOKESTATIC && "org/lwjgl/system/windows/WinBase".equals(call.owner)
                && ("GetModuleHandle".equals(call.name) || "nGetModuleHandle".equals(call.name)
                        || "LoadLibrary".equals(call.name) || "nLoadLibrary".equals(call.name)
                        || "GetProcAddress".equals(call.name) || "nGetProcAddress".equals(call.name)
                        || "FreeLibrary".equals(call.name) || "nFreeLibrary".equals(call.name))) {
            AbstractInsnNode prev = NocTransformerSupport.previousOpcodeInsn(call);
            if (prev == null || !NocTransformerSupport.calls(prev, HOOKS, "guardLwjglNativeEscape",
                    "(Ljava/lang/String;)V")) {
                InsnList pre = new InsnList();
                pre.add(new LdcInsnNode("WinBase." + call.name));
                pre.add(NocTransformerSupport.invoke(HOOKS, "guardLwjglNativeEscape", "(Ljava/lang/String;)V"));
                m.instructions.insertBefore(call, pre);
                return true;
            }
            return false;
        }
        if (call.getOpcode() == INVOKESTATIC && "org/lwjgl/system/JNI".equals(call.owner)
                && (call.name.startsWith("invoke") || call.name.startsWith("call"))) {
            AbstractInsnNode prev = NocTransformerSupport.previousOpcodeInsn(call);
            if (prev == null || !NocTransformerSupport.calls(prev, HOOKS, "guardLwjglNativeEscape",
                    "(Ljava/lang/String;)V")) {
                InsnList pre = new InsnList();
                pre.add(new LdcInsnNode("JNI." + call.name));
                pre.add(NocTransformerSupport.invoke(HOOKS, "guardLwjglNativeEscape", "(Ljava/lang/String;)V"));
                m.instructions.insertBefore(call, pre);
                return true;
            }
            return false;
        }
        if (call.getOpcode() == INVOKESTATIC && "org/lwjgl/system/Library".equals(call.owner)
                && ("loadNative".equals(call.name) || "loadSystem".equals(call.name)
                        || "loadSystemFromLibraryPath".equals(call.name))) {
            AbstractInsnNode prev = NocTransformerSupport.previousOpcodeInsn(call);
            if (prev == null || !NocTransformerSupport.calls(prev, HOOKS, "guardLwjglNativeEscape",
                    "(Ljava/lang/String;)V")) {
                InsnList pre = new InsnList();
                pre.add(new LdcInsnNode("Library." + call.name));
                pre.add(NocTransformerSupport.invoke(HOOKS, "guardLwjglNativeEscape", "(Ljava/lang/String;)V"));
                m.instructions.insertBefore(call, pre);
                return true;
            }
            return false;
        }
        if (call.getOpcode() == INVOKESTATIC && "org/lwjgl/system/MemoryUtil".equals(call.owner)
                && ("memPutByte".equals(call.name) || "memPutShort".equals(call.name)
                        || "memPutInt".equals(call.name) || "memPutLong".equals(call.name)
                        || "memPutFloat".equals(call.name) || "memPutDouble".equals(call.name)
                        || "memPutAddress".equals(call.name)
                        || ("memCopy".equals(call.name) && "(JJJ)V".equals(call.desc))
                        || ("memSet".equals(call.name) && "(JIJ)V".equals(call.desc)))) {
            AbstractInsnNode prev = NocTransformerSupport.previousOpcodeInsn(call);
            if (prev == null || !NocTransformerSupport.calls(prev, HOOKS, "guardLwjglMemoryWrite", "()V")) {
                m.instructions.insertBefore(call, NocTransformerSupport.invoke(HOOKS, "guardLwjglMemoryWrite", "()V"));
                return true;
            }
            return false;
        }
        if (call.getOpcode() == INVOKESTATIC && "org/lwjgl/glfw/GLFW".equals(call.owner)) {
            if ("glfwTerminate".equals(call.name) && "()V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedGlfwTerminate", "()V"));
                return true;
            }
            if ("glfwDestroyWindow".equals(call.name) && "(J)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedGlfwDestroyWindow", "(J)V"));
                return true;
            }
            if ("glfwHideWindow".equals(call.name) && "(J)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedGlfwHideWindow", "(J)V"));
                return true;
            }
            if ("glfwIconifyWindow".equals(call.name) && "(J)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedGlfwIconifyWindow", "(J)V"));
                return true;
            }
            if ("glfwSetWindowShouldClose".equals(call.name) && "(JZ)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedGlfwSetWindowShouldClose", "(JZ)V"));
                return true;
            }
            if ("glfwSetWindowOpacity".equals(call.name) && "(JF)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedGlfwSetWindowOpacity", "(JF)V"));
                return true;
            }
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "java/lang/Thread".equals(call.owner)
                && "start".equals(call.name) && "()V".equals(call.desc)) {
            return NocTransformerSupport.insertStackArgGuard(
                    m, call, false, false, "guardForeignThreadStart", "(Ljava/lang/Thread;)V");
        }
        if (((call.getOpcode() == INVOKESTATIC && "java/lang/System".equals(call.owner))
                || (call.getOpcode() == INVOKEVIRTUAL && "java/lang/Runtime".equals(call.owner)))
                && ("load".equals(call.name) || "loadLibrary".equals(call.name))
                && "(Ljava/lang/String;)V".equals(call.desc)) {
            return NocTransformerSupport.insertStackArgGuard(
                    m, call, false, false, "guardNativeLibraryLoad", "(Ljava/lang/String;)V");
        }
        if (call.getOpcode() == INVOKESTATIC && "com/sun/jna/NativeLibrary".equals(call.owner)
                && "getInstance".equals(call.name)) {
            if ("(Ljava/lang/String;)Lcom/sun/jna/NativeLibrary;".equals(call.desc)) {
                return NocTransformerSupport.insertStackArgGuard(
                        m, call, false, false, "guardNativeLibraryLoad", "(Ljava/lang/String;)V");
            }
            if ("(Ljava/lang/String;Ljava/lang/ClassLoader;)Lcom/sun/jna/NativeLibrary;".equals(call.desc)
                    || "(Ljava/lang/String;Ljava/util/Map;)Lcom/sun/jna/NativeLibrary;".equals(call.desc)) {
                return NocTransformerSupport.insertStackArgGuard(
                        m, call, true, true, "guardNativeLibraryLoad", "(Ljava/lang/String;)V");
            }
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "com/sun/jna/NativeLibrary".equals(call.owner)
                && "getFunction".equals(call.name) && "(Ljava/lang/String;)Lcom/sun/jna/Function;".equals(call.desc)) {
            return NocTransformerSupport.insertStackArgGuard(
                    m, call, false, false, "guardJnaSymbolLookup", "(Ljava/lang/String;)V");
        }
        if (call.getOpcode() == INVOKESTATIC && "com/sun/jna/Function".equals(call.owner)
                && "getFunction".equals(call.name)) {
            if ("(Ljava/lang/String;Ljava/lang/String;)Lcom/sun/jna/Function;".equals(call.desc)) {
                return NocTransformerSupport.insertStackArgGuard(
                        m, call, false, false, "guardJnaSymbolLookup", "(Ljava/lang/String;)V");
            }
            if ("(Lcom/sun/jna/Pointer;)Lcom/sun/jna/Function;".equals(call.desc)) {
                return NocTransformerSupport.insertStackArgGuard(
                        m, call, false, false, "guardJnaPointerFunction", "(Ljava/lang/Object;)V");
            }
            if ("(Lcom/sun/jna/Pointer;I)Lcom/sun/jna/Function;".equals(call.desc)) {
                return NocTransformerSupport.insertStackArgGuard(
                        m, call, true, true, "guardJnaPointerFunction", "(Ljava/lang/Object;)V");
            }
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "com/sun/jna/NativeLibrary".equals(call.owner)
                && "dispose".equals(call.name) && "()V".equals(call.desc)) {
            AbstractInsnNode prev = NocTransformerSupport.previousOpcodeInsn(call);
            if (prev != null && NocTransformerSupport.calls(prev, HOOKS, "guardJnaDispose", "()V")) {
                return false;
            }
            m.instructions.insertBefore(call, NocTransformerSupport.invoke(HOOKS, "guardJnaDispose", "()V"));
            return true;
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "javassist/ClassPool".equals(call.owner)
                && ("get".equals(call.name) || "getOrNull".equals(call.name) || "makeClass".equals(call.name))
                && "(Ljava/lang/String;)Ljavassist/CtClass;".equals(call.desc)) {
            return NocTransformerSupport.insertStackArgGuard(
                    m, call, false, false, "guardJavassistTarget", "(Ljava/lang/String;)V");
        }
        if (("javassist/CtClass".equals(call.owner)
                && ("toClass".equals(call.name) || "toBytecode".equals(call.name) || "writeFile".equals(call.name)))
                || ("javassist/CtBehavior".equals(call.owner)
                        && ("addCatch".equals(call.name) || "setBody".equals(call.name)
                                || "insertBefore".equals(call.name) || "insertAfter".equals(call.name)))) {
            boolean changed = false;
            AbstractInsnNode prev = NocTransformerSupport.previousOpcodeInsn(call);
            if (prev == null || !NocTransformerSupport.calls(prev, HOOKS, "guardJavassistOp", "(Ljava/lang/String;)V")) {
                InsnList pre = new InsnList();
                pre.add(new LdcInsnNode(call.owner + "." + call.name));
                pre.add(NocTransformerSupport.invoke(HOOKS, "guardJavassistOp", "(Ljava/lang/String;)V"));
                m.instructions.insertBefore(call, pre);
                changed = true;
            }
            if ("javassist/CtClass".equals(call.owner) && "toBytecode".equals(call.name) && "()[B".equals(call.desc)) {
                AbstractInsnNode next = call.getNext();
                while (next != null && next.getOpcode() < 0) {
                    next = next.getNext();
                }
                if (next == null || !NocTransformerSupport.calls(next, HOOKS, "sanitizeClassBytes", "([B)[B")) {
                    m.instructions.insert(call, NocTransformerSupport.invoke(HOOKS, "sanitizeClassBytes", "([B)[B"));
                    changed = true;
                }
            }
            return changed;
        }
        if (call.getOpcode() == INVOKESTATIC && "java/nio/file/Files".equals(call.owner)) {
            if ("delete".equals(call.name) && "(Ljava/nio/file/Path;)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedFilesDelete", call.desc));
                return true;
            }
            if ("deleteIfExists".equals(call.name) && "(Ljava/nio/file/Path;)Z".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedFilesDeleteIfExists", call.desc));
                return true;
            }
            if ("newOutputStream".equals(call.name)
                    && "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/OutputStream;".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedFilesNewOutputStream", call.desc));
                return true;
            }
            if ("newByteChannel".equals(call.name)
                    && "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/SeekableByteChannel;"
                            .equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedFilesNewByteChannel", call.desc));
                return true;
            }
            if ("write".equals(call.name)
                    && "(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedFilesWrite", call.desc));
                return true;
            }
            if ("move".equals(call.name)
                    && "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;"
                            .equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedFilesMove", call.desc));
                return true;
            }
            if ("copy".equals(call.name)
                    && "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;"
                            .equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedFilesCopy", call.desc));
                return true;
            }
            if ("writeString".equals(call.name)
                    && ("(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;"
                            .equals(call.desc)
                            || "(Ljava/nio/file/Path;Ljava/lang/CharSequence;Ljava/nio/charset/Charset;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;"
                                    .equals(call.desc))) {
                m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedFilesWriteString", call.desc));
                return true;
            }
        }
        if (call.getOpcode() == INVOKESTATIC && "java/nio/channels/FileChannel".equals(call.owner)
                && "open".equals(call.name)
                && ("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;".equals(call.desc)
                        || "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/FileChannel;"
                                .equals(call.desc))) {
            m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedFileChannelOpen", call.desc));
            return true;
        }
        if (call.getOpcode() == INVOKESTATIC && "java/nio/file/FileSystems".equals(call.owner)
                && "newFileSystem".equals(call.name)
                && "(Ljava/net/URI;Ljava/util/Map;)Ljava/nio/file/FileSystem;".equals(call.desc)) {
            m.instructions.set(call, NocTransformerSupport.invoke(HOOKS, "guardedNewFileSystem", call.desc));
            return true;
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "java/io/File".equals(call.owner)) {
            if (("delete".equals(call.name) && "()Z".equals(call.desc))
                    || ("deleteOnExit".equals(call.name) && "()V".equals(call.desc))) {
                return NocTransformerSupport.insertStackArgGuard(
                        m, call, false, false, "guardProtectedFileTarget", "(Ljava/lang/Object;)V");
            }
            if ("renameTo".equals(call.name) && "(Ljava/io/File;)Z".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(
                        HOOKS, "guardedFileRenameTo", "(Ljava/io/File;Ljava/io/File;)Z"));
                return true;
            }
        }
        if (call.getOpcode() == INVOKESPECIAL && "java/io/FileOutputStream".equals(call.owner)
                && "<init>".equals(call.name)) {
            if ("(Ljava/io/File;)V".equals(call.desc) || "(Ljava/lang/String;)V".equals(call.desc)) {
                return NocTransformerSupport.insertStackArgGuard(
                        m, call, false, false, "guardProtectedFileTarget", "(Ljava/lang/Object;)V");
            }
            if ("(Ljava/io/File;Z)V".equals(call.desc) || "(Ljava/lang/String;Z)V".equals(call.desc)) {
                return NocTransformerSupport.insertStackArgGuard(
                        m, call, true, true, "guardProtectedFileTarget", "(Ljava/lang/Object;)V");
            }
        }
        if (call.getOpcode() == INVOKESPECIAL && "java/io/RandomAccessFile".equals(call.owner)
                && "<init>".equals(call.name)
                && ("(Ljava/io/File;Ljava/lang/String;)V".equals(call.desc)
                        || "(Ljava/lang/String;Ljava/lang/String;)V".equals(call.desc))) {
            return NocTransformerSupport.insertStackArgGuard(m, call, true, false,
                    "guardRandomAccessFile", "(Ljava/lang/Object;Ljava/lang/String;)V");
        }
        if (call.getOpcode() == INVOKESTATIC
                && ("io/netty/util/internal/PlatformDependent".equals(call.owner)
                        || "io/netty/util/internal/PlatformDependent0".equals(call.owner))) {
            if ("putObject".equals(call.name) && "(Ljava/lang/Object;JLjava/lang/Object;)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(
                        HOOKS, "guardedNettyPutObject", "(Ljava/lang/Object;JLjava/lang/Object;)V"));
                return true;
            }
            if ("putByte".equals(call.name) && "(Ljava/lang/Object;JB)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(
                        HOOKS, "guardedNettyPutByte", "(Ljava/lang/Object;JB)V"));
                return true;
            }
            if ("copyMemory".equals(call.name)
                    && "(Ljava/lang/Object;JLjava/lang/Object;JJ)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(
                        HOOKS, "guardedNettyCopyMemoryObj", "(Ljava/lang/Object;JLjava/lang/Object;JJ)V"));
                return true;
            }
            if ("setMemory".equals(call.name) && "(Ljava/lang/Object;JJB)V".equals(call.desc)) {
                m.instructions.set(call, NocTransformerSupport.invoke(
                        HOOKS, "guardedNettySetMemoryObj", "(Ljava/lang/Object;JJB)V"));
                return true;
            }
            if (("putByte".equals(call.name) && "(JB)V".equals(call.desc))
                    || ("putShort".equals(call.name) && "(JS)V".equals(call.desc))
                    || ("putInt".equals(call.name) && "(JI)V".equals(call.desc))
                    || ("putIntOrdered".equals(call.name) && "(JI)V".equals(call.desc))
                    || ("putLong".equals(call.name) && "(JJ)V".equals(call.desc))
                    || ("copyMemory".equals(call.name) && "(JJJ)V".equals(call.desc))
                    || ("setMemory".equals(call.name) && "(JJB)V".equals(call.desc))
                    || ("freeMemory".equals(call.name) && "(J)V".equals(call.desc))) {
                AbstractInsnNode prev = NocTransformerSupport.previousOpcodeInsn(call);
                if (prev == null || !NocTransformerSupport.calls(prev, HOOKS, "guardNettyRawMemoryWrite", "()V")) {
                    m.instructions.insertBefore(call,
                            NocTransformerSupport.invoke(HOOKS, "guardNettyRawMemoryWrite", "()V"));
                    return true;
                }
                return false;
            }
        }
        if (call.getOpcode() == INVOKEVIRTUAL
                && "com/google/gson/internal/UnsafeAllocator".equals(call.owner)
                && "newInstance".equals(call.name)
                && "(Ljava/lang/Class;)Ljava/lang/Object;".equals(call.desc)) {
            m.instructions.set(call, NocTransformerSupport.invoke(
                    HOOKS, "guardedGsonUnsafeAllocate", "(Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/Object;"));
            return true;
        }
        if (call.getOpcode() == INVOKESTATIC
                && "com/google/gson/internal/reflect/ReflectionHelper".equals(call.owner)
                && (("makeAccessible".equals(call.name) && "(Ljava/lang/reflect/AccessibleObject;)V".equals(call.desc))
                        || ("tryMakeAccessible".equals(call.name)
                                && "(Ljava/lang/reflect/Constructor;)Ljava/lang/String;".equals(call.desc)))) {
            return NocTransformerSupport.insertStackArgGuard(m, call, false, false,
                    "guardProtectedAccessibleObject", "(Ljava/lang/reflect/AccessibleObject;)V");
        }
        if (call.getOpcode() == INVOKESTATIC && "com/sun/jna/Native".equals(call.owner)) {
            if (("load".equals(call.name) || "loadLibrary".equals(call.name))
                    && ("(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;".equals(call.desc)
                            || "(Ljava/lang/String;Ljava/lang/Class;)Lcom/sun/jna/Library;".equals(call.desc))) {
                return NocTransformerSupport.insertStackArgGuard(m, call, true, true,
                        "guardNativeLibraryLoad", "(Ljava/lang/String;)V");
            }
            if ("register".equals(call.name)
                    && ("(Ljava/lang/String;)V".equals(call.desc)
                            || "(Ljava/lang/Class;Ljava/lang/String;)V".equals(call.desc))) {
                return NocTransformerSupport.insertStackArgGuard(m, call, false, false,
                        "guardNativeLibraryLoad", "(Ljava/lang/String;)V");
            }
        }
        if (call.getOpcode() == INVOKEVIRTUAL
                && ("com/sun/jna/Pointer".equals(call.owner) || "com/sun/jna/Memory".equals(call.owner))
                && ("setByte".equals(call.name) || "setShort".equals(call.name)
                        || "setInt".equals(call.name) || "setLong".equals(call.name)
                        || "setFloat".equals(call.name) || "setDouble".equals(call.name)
                        || "setPointer".equals(call.name) || "setMemory".equals(call.name)
                        || "write".equals(call.name))) {
            AbstractInsnNode prev = NocTransformerSupport.previousOpcodeInsn(call);
            if (prev == null || !NocTransformerSupport.calls(prev, HOOKS, "guardLwjglMemoryWrite", "()V")) {
                m.instructions.insertBefore(call, NocTransformerSupport.invoke(HOOKS, "guardLwjglMemoryWrite", "()V"));
                return true;
            }
            return false;
        }
        if (call.getOpcode() == INVOKESTATIC && "org/lwjgl/system/windows/User32".equals(call.owner)
                && ("ShowWindow".equals(call.name) || "SetWindowPos".equals(call.name)
                        || "SetWindowLongPtr".equals(call.name) || "nSetWindowLongPtr".equals(call.name)
                        || "SetLayeredWindowAttributes".equals(call.name)
                        || "nSetLayeredWindowAttributes".equals(call.name)
                        || "DestroyWindow".equals(call.name) || "PostMessage".equals(call.name)
                        || "SendMessage".equals(call.name) || "PostQuitMessage".equals(call.name)
                        || "ShowCursor".equals(call.name) || "ClipCursor".equals(call.name)
                        || "SetCursor".equals(call.name) || "SetWindowDisplayAffinity".equals(call.name))) {
            AbstractInsnNode prev = NocTransformerSupport.previousOpcodeInsn(call);
            if (prev == null || !NocTransformerSupport.calls(prev, HOOKS, "guardLwjglNativeEscape",
                    "(Ljava/lang/String;)V")) {
                InsnList pre = new InsnList();
                pre.add(new LdcInsnNode("User32." + call.name));
                pre.add(NocTransformerSupport.invoke(HOOKS, "guardLwjglNativeEscape", "(Ljava/lang/String;)V"));
                m.instructions.insertBefore(call, pre);
                return true;
            }
            return false;
        }
        return false;
    }

    static boolean guardForeignUnsafeCalls(ClassNode node) {
        if (node == null || isTrustedUnsafeCaller(node.name)) return false;
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if ((m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() == 0) continue;
            for (AbstractInsnNode insn : m.instructions.toArray()) {
                if (insn instanceof MethodInsnNode call) {
                    if (call.getOpcode() == INVOKEVIRTUAL
                            && ("sun/misc/Unsafe".equals(call.owner) || "jdk/internal/misc/Unsafe".equals(call.owner))) {
                        if ("allocateInstance".equals(call.name)
                                && "(Ljava/lang/Class;)Ljava/lang/Object;".equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "unsafe_allocateInstance",
                                    "(Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/Object;"));
                            modified = true;
                        } else {
                            String mappedDesc = matchUnsafeWrapperDesc(call.name, call.desc);
                            if (mappedDesc != null) {
                                m.instructions.set(insn, NocTransformerSupport.invoke(
                                        HOOKS, "unsafe_" + call.name, mappedDesc));
                                modified = true;
                            }
                        }
                    } else if (call.getOpcode() == INVOKEVIRTUAL
                            && "java/lang/invoke/MethodHandles$Lookup".equals(call.owner)) {
                        if ("findVarHandle".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindVarHandle",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"));
                            modified = true;
                        } else if ("findStaticVarHandle".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindStaticVarHandle",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"));
                            modified = true;
                        } else if ("unreflectVarHandle".equals(call.name)
                                && "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;".equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedUnreflectVarHandle",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;"));
                            modified = true;
                        } else if ("findSetter".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindSetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findStaticSetter".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindStaticSetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflectSetter".equals(call.name)
                                && "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedUnreflectSetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findSpecial".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindSpecial",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflectSpecial".equals(call.name)
                                && "(Ljava/lang/reflect/Method;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedUnreflectSpecial",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Method;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findGetter".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindGetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findStaticGetter".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindStaticGetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflectGetter".equals(call.name)
                                && "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedUnreflectGetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findVirtual".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindVirtual",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findStatic".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindStatic",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflect".equals(call.name)
                                && "(Ljava/lang/reflect/Method;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedUnreflect",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Method;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findConstructor".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedFindConstructor",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflectConstructor".equals(call.name)
                                && "(Ljava/lang/reflect/Constructor;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedUnreflectConstructor",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Constructor;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("in".equals(call.name)
                                && "(Ljava/lang/Class;)Ljava/lang/invoke/MethodHandles$Lookup;".equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedLookupIn",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandles$Lookup;"));
                            modified = true;
                        } else if ("bind".equals(call.name)
                                && "(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"
                                        .equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedBind",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Object;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        }
                    } else if (call.getOpcode() == INVOKESTATIC
                            && "java/lang/invoke/MethodHandles".equals(call.owner)
                            && "privateLookupIn".equals(call.name)
                            && "(Ljava/lang/Class;Ljava/lang/invoke/MethodHandles$Lookup;)Ljava/lang/invoke/MethodHandles$Lookup;"
                                    .equals(call.desc)) {
                        m.instructions.set(insn, NocTransformerSupport.invoke(
                                HOOKS, "guardedPrivateLookupIn", call.desc));
                        modified = true;
                    } else if (call.getOpcode() == INVOKESTATIC
                            && ("java/lang/reflect/AccessibleObject".equals(call.owner)
                                    || "java/lang/reflect/Field".equals(call.owner)
                                    || "java/lang/reflect/Method".equals(call.owner)
                                    || "java/lang/reflect/Constructor".equals(call.owner))
                            && "setAccessible".equals(call.name)
                            && "([Ljava/lang/reflect/AccessibleObject;Z)V".equals(call.desc)) {
                        m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedSetAccessibleBatch",
                                "([Ljava/lang/reflect/AccessibleObject;Z)V"));
                        modified = true;
                    } else if (rewriteReflectMemberCall(m, insn, call)) {
                        modified = true;
                    } else if (("net/minecraftforge/eventbus/api/IEventBus".equals(call.owner)
                            || "net/minecraftforge/eventbus/EventBus".equals(call.owner))) {
                        if ("register".equals(call.name) && "(Ljava/lang/Object;)V".equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "safeEventBusRegister",
                                    "(Ljava/lang/Object;Ljava/lang/Object;)V"));
                            modified = true;
                        } else if ("addListener".equals(call.name) && (
                                "(Ljava/util/function/Consumer;)V".equals(call.desc)
                                || "(Lnet/minecraftforge/eventbus/api/EventPriority;Ljava/util/function/Consumer;)V"
                                        .equals(call.desc)
                                || "(Lnet/minecraftforge/eventbus/api/EventPriority;ZLjava/util/function/Consumer;)V"
                                        .equals(call.desc)
                                || "(Lnet/minecraftforge/eventbus/api/EventPriority;ZLjava/lang/Class;Ljava/util/function/Consumer;)V"
                                        .equals(call.desc))) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "safeEventBusAddListener",
                                    "(Ljava/lang/Object;" + call.desc.substring(1)));
                            modified = true;
                        } else if ("unregister".equals(call.name) && "(Ljava/lang/Object;)V".equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "safeEventBusUnregister",
                                    "(Ljava/lang/Object;Ljava/lang/Object;)V"));
                            modified = true;
                        } else if ("shutdown".equals(call.name) && "()V".equals(call.desc)) {
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "safeEventBusShutdown",
                                    "(Ljava/lang/Object;)V"));
                            modified = true;
                        }
                    } else {
                        modified |= guardForeignRuntimeCall(m, call);
                    }
                }
            }
        }
        return modified;
    }

    private static final Map<String, String[]> FIELD_PRIMITIVE_REWRITES = Map.ofEntries(
            Map.entry("get:(Ljava/lang/Object;)Ljava/lang/Object;",
                    new String[]{"guardedFieldGet", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)Ljava/lang/Object;"}),
            Map.entry("getBoolean:(Ljava/lang/Object;)Z",
                    new String[]{"guardedFieldGetBoolean", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)Z"}),
            Map.entry("getByte:(Ljava/lang/Object;)B",
                    new String[]{"guardedFieldGetByte", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)B"}),
            Map.entry("getShort:(Ljava/lang/Object;)S",
                    new String[]{"guardedFieldGetShort", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)S"}),
            Map.entry("getChar:(Ljava/lang/Object;)C",
                    new String[]{"guardedFieldGetChar", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)C"}),
            Map.entry("getInt:(Ljava/lang/Object;)I",
                    new String[]{"guardedFieldGetInt", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)I"}),
            Map.entry("getLong:(Ljava/lang/Object;)J",
                    new String[]{"guardedFieldGetLong", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)J"}),
            Map.entry("getFloat:(Ljava/lang/Object;)F",
                    new String[]{"guardedFieldGetFloat", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)F"}),
            Map.entry("getDouble:(Ljava/lang/Object;)D",
                    new String[]{"guardedFieldGetDouble", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)D"}),
            Map.entry("set:(Ljava/lang/Object;Ljava/lang/Object;)V",
                    new String[]{"guardedFieldSet", "(Ljava/lang/reflect/Field;Ljava/lang/Object;Ljava/lang/Object;)V"}),
            Map.entry("setBoolean:(Ljava/lang/Object;Z)V",
                    new String[]{"guardedFieldSetBoolean", "(Ljava/lang/reflect/Field;Ljava/lang/Object;Z)V"}),
            Map.entry("setByte:(Ljava/lang/Object;B)V",
                    new String[]{"guardedFieldSetByte", "(Ljava/lang/reflect/Field;Ljava/lang/Object;B)V"}),
            Map.entry("setShort:(Ljava/lang/Object;S)V",
                    new String[]{"guardedFieldSetShort", "(Ljava/lang/reflect/Field;Ljava/lang/Object;S)V"}),
            Map.entry("setChar:(Ljava/lang/Object;C)V",
                    new String[]{"guardedFieldSetChar", "(Ljava/lang/reflect/Field;Ljava/lang/Object;C)V"}),
            Map.entry("setInt:(Ljava/lang/Object;I)V",
                    new String[]{"guardedFieldSetInt", "(Ljava/lang/reflect/Field;Ljava/lang/Object;I)V"}),
            Map.entry("setLong:(Ljava/lang/Object;J)V",
                    new String[]{"guardedFieldSetLong", "(Ljava/lang/reflect/Field;Ljava/lang/Object;J)V"}),
            Map.entry("setFloat:(Ljava/lang/Object;F)V",
                    new String[]{"guardedFieldSetFloat", "(Ljava/lang/reflect/Field;Ljava/lang/Object;F)V"}),
            Map.entry("setDouble:(Ljava/lang/Object;D)V",
                    new String[]{"guardedFieldSetDouble", "(Ljava/lang/reflect/Field;Ljava/lang/Object;D)V"})
    );

    private static final Map<String, String[]> CLASS_METADATA_REWRITES = Map.of(
            "getDeclaredFields:()[Ljava/lang/reflect/Field;",
            new String[]{"guardedGetDeclaredFields", "(Ljava/lang/Class;)[Ljava/lang/reflect/Field;"},
            "getFields:()[Ljava/lang/reflect/Field;",
            new String[]{"guardedGetFields", "(Ljava/lang/Class;)[Ljava/lang/reflect/Field;"},
            "getDeclaredField:(Ljava/lang/String;)Ljava/lang/reflect/Field;",
            new String[]{"guardedGetDeclaredField", "(Ljava/lang/Class;Ljava/lang/String;)Ljava/lang/reflect/Field;"},
            "getField:(Ljava/lang/String;)Ljava/lang/reflect/Field;",
            new String[]{"guardedGetField", "(Ljava/lang/Class;Ljava/lang/String;)Ljava/lang/reflect/Field;"},
            "getDeclaredMethods:()[Ljava/lang/reflect/Method;",
            new String[]{"guardedGetDeclaredMethods", "(Ljava/lang/Class;)[Ljava/lang/reflect/Method;"},
            "getMethods:()[Ljava/lang/reflect/Method;",
            new String[]{"guardedGetMethods", "(Ljava/lang/Class;)[Ljava/lang/reflect/Method;"},
            "getDeclaredMethod:(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;",
            new String[]{"guardedGetDeclaredMethod",
                    "(Ljava/lang/Class;Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;"},
            "getMethod:(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;",
            new String[]{"guardedGetMethod",
                    "(Ljava/lang/Class;Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;"},
            "getDeclaredConstructors:()[Ljava/lang/reflect/Constructor;",
            new String[]{"guardedGetDeclaredConstructors", "(Ljava/lang/Class;)[Ljava/lang/reflect/Constructor;"},
            "getDeclaredConstructor:([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;",
            new String[]{"guardedGetDeclaredConstructor",
                    "(Ljava/lang/Class;[Ljava/lang/Class;)Ljava/lang/reflect/Constructor;"}
    );

    private static boolean rewriteReflectMemberCall(MethodNode m, AbstractInsnNode insn, MethodInsnNode call) {
        if (call.getOpcode() != INVOKEVIRTUAL) return false;
        if (("java/lang/reflect/AccessibleObject".equals(call.owner)
                || "java/lang/reflect/Field".equals(call.owner)
                || "java/lang/reflect/Method".equals(call.owner)
                || "java/lang/reflect/Constructor".equals(call.owner))) {
            if ("setAccessible".equals(call.name) && "(Z)V".equals(call.desc)) {
                m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedSetAccessible",
                        "(Ljava/lang/reflect/AccessibleObject;Z)V"));
                return true;
            }
            if ("trySetAccessible".equals(call.name) && "()Z".equals(call.desc)) {
                m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedTrySetAccessible",
                        "(Ljava/lang/reflect/AccessibleObject;)Z"));
                return true;
            }
        }
        if ("java/lang/reflect/Field".equals(call.owner)) {
            String[] spec = FIELD_PRIMITIVE_REWRITES.get(call.name + ":" + call.desc);
            if (spec != null) {
                m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, spec[0], spec[1]));
                return true;
            }
        }
        if ("java/lang/reflect/Method".equals(call.owner)
                && "invoke".equals(call.name)
                && "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;".equals(call.desc)) {
            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedMethodInvoke",
                    "(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"));
            return true;
        }
        if ("java/lang/reflect/Constructor".equals(call.owner)
                && "newInstance".equals(call.name)
                && "([Ljava/lang/Object;)Ljava/lang/Object;".equals(call.desc)) {
            return NocTransformerSupport.insertStackArgGuard(m, call, true, true,
                    "guardConstructorNewInstance", "(Ljava/lang/reflect/Constructor;)V");
        }
        if ("java/lang/invoke/VarHandle".equals(call.owner)
                && "toMethodHandle".equals(call.name)
                && "(Ljava/lang/invoke/VarHandle$AccessMode;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedVarHandleToMethodHandle",
                    "(Ljava/lang/invoke/VarHandle;Ljava/lang/invoke/VarHandle$AccessMode;)Ljava/lang/invoke/MethodHandle;"));
            return true;
        }
        if ("sun/reflect/ReflectionFactory".equals(call.owner)
                || "jdk/internal/reflect/ReflectionFactory".equals(call.owner)) {
            if ("newConstructorForSerialization".equals(call.name)
                    && "(Ljava/lang/Class;Ljava/lang/reflect/Constructor;)Ljava/lang/reflect/Constructor;"
                            .equals(call.desc)) {
                m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedNewConstructorForSerialization",
                        "(Ljava/lang/Object;Ljava/lang/Class;Ljava/lang/reflect/Constructor;)Ljava/lang/reflect/Constructor;"));
                return true;
            }
            if ("newConstructorForSerialization".equals(call.name)
                    && "(Ljava/lang/Class;)Ljava/lang/reflect/Constructor;".equals(call.desc)) {
                m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedNewConstructorForSerialization1",
                        "(Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/reflect/Constructor;"));
                return true;
            }
        }
        if ("java/lang/Class".equals(call.owner)) {
            String[] spec = CLASS_METADATA_REWRITES.get(call.name + ":" + call.desc);
            if (spec != null) {
                m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, spec[0], spec[1]));
                return true;
            }
        }
        return false;
    }

    static boolean guardForeignInventoryMutations(ClassNode node) {
        if (node == null || isTrustedUnsafeCaller(node.name)) return false;
        String playerCls = "net/minecraft/world/entity/player/Player";
        String invCls = "net/minecraft/world/entity/player/Inventory";
        String invDesc = "L" + invCls + ";";
        String nonNullListCls = "net/minecraft/core/NonNullList";
        String nonNullListDesc = "L" + nonNullListCls + ";";
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if ((m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() == 0) continue;
            for (AbstractInsnNode insn : m.instructions.toArray()) {
                if (insn.getOpcode() == PUTFIELD && insn instanceof FieldInsnNode field) {
                    if (playerCls.equals(field.owner)
                            && ("f_36093_".equals(field.name) || "inventory".equals(field.name))
                            && invDesc.equals(field.desc)) {
                        m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedPutPlayerInventory",
                                "(L" + playerCls + ";" + invDesc + ")V"));
                        modified = true;
                    } else if (invCls.equals(field.owner) && nonNullListDesc.equals(field.desc)) {
                        int kind = -1;
                        if ("f_35974_".equals(field.name) || "items".equals(field.name)) kind = 0;
                        else if ("f_35975_".equals(field.name) || "armor".equals(field.name)) kind = 1;
                        else if ("f_35976_".equals(field.name) || "offhand".equals(field.name)) kind = 2;
                        if (kind >= 0) {
                            m.instructions.insertBefore(insn, new InsnNode(ICONST_0 + kind));
                            m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedPutInventoryList",
                                    "(" + invDesc + nonNullListDesc + "I)V"));
                            modified = true;
                        }
                    } else if (invCls.equals(field.owner)
                            && ("f_35979_".equals(field.name) || "compartments".equals(field.name))
                            && "Ljava/util/List;".equals(field.desc)) {
                        m.instructions.set(insn, NocTransformerSupport.invoke(HOOKS, "guardedPutInventoryCompartments",
                                "(" + invDesc + "Ljava/util/List;)V"));
                        modified = true;
                    }
                } else if (insn instanceof MethodInsnNode call && "clear".equals(call.name) && "()V".equals(call.desc)) {
                    if ((call.getOpcode() == INVOKEVIRTUAL && nonNullListCls.equals(call.owner))
                            || (call.getOpcode() == INVOKEINTERFACE && "java/util/List".equals(call.owner)
                                    && NocTransformerSupport.isEntityHierarchy(node.name, node.superName))) {
                        m.instructions.set(insn, NocTransformerSupport.invoke(
                                HOOKS, "guardedClearList", "(Ljava/util/List;)V"));
                        modified = true;
                    }
                }
            }
        }
        return modified;
    }
}
