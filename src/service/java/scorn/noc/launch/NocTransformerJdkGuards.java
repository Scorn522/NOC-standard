package scorn.noc.launch;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Runtime JDK/Attach/Instrumentation/File/Process bytecode guards loaded into JDK classes
 * before foreign mods can invoke reflection, agent attach, process spawning, or mod file mutations.
 */
final class NocTransformerJdkGuards implements Opcodes {
    private NocTransformerJdkGuards() {}

    static byte[] guardJdkClass(String name, byte[] source, boolean guardExit, boolean blockAttach,
                                String postTransformPropKey) {
        if (name == null || source == null) return null;
        ClassReader reader = new ClassReader(source);
        ClassNode node = new ClassNode();
        reader.accept(node, 0);
        boolean changed = false;
        switch (name) {
            case "java/lang/Runtime" -> {
                if (guardExit || postTransformPropKey != null) {
                    changed |= guardCallerStack(NocTransformerSupport.method(node, "exit", null, "(I)V"),
                            true, true, "Blocked unauthorized VM exit");
                    changed |= guardCallerStack(NocTransformerSupport.method(node, "halt", null, "(I)V"),
                            true, false, "Blocked unauthorized VM halt");
                }
            }
            case "java/lang/Shutdown" -> {
                if (guardExit || postTransformPropKey != null) {
                    changed |= guardCallerStack(
                            NocTransformerSupport.optionalMethod(node, "exit", "exit", "(I)V"),
                            true, true, "Blocked unauthorized VM shutdown");
                    changed |= guardCallerStack(
                            NocTransformerSupport.optionalMethod(node, "halt", "halt", "(I)V"),
                            true, true, "Blocked unauthorized VM shutdown halt");
                }
            }
            case "java/lang/Thread" -> {
                if (guardExit) {
                    changed |= guardCallerStack(NocTransformerSupport.method(node, "stop", null, "()V"),
                            false, false, "Blocked unauthorized Thread.stop");
                }
            }
            case "java/lang/ProcessImpl" -> {
                if (guardExit || blockAttach || postTransformPropKey != null) {
                    changed |= guardJvmLaunch(NocTransformerSupport.method(node, "start", null,
                            "([Ljava/lang/String;Ljava/util/Map;Ljava/lang/String;[Ljava/lang/ProcessBuilder$Redirect;Z)Ljava/lang/Process;"),
                            "Blocked unauthorized child JVM launch");
                }
            }
            case "java/io/File" -> {
                if (guardExit || blockAttach || postTransformPropKey != null) {
                    changed |= guardJdkModFileMutation(
                            NocTransformerSupport.optionalMethod(node, "delete", "delete", "()Z"),
                            0, true, "Blocked unauthorized mod archive mutation[file.delete]",
                            "Blocked unauthorized mod archive mutation");
                    changed |= guardJdkModFileMutation(
                            NocTransformerSupport.optionalMethod(node, "deleteOnExit", "deleteOnExit", "()V"),
                            0, true, "Blocked unauthorized mod archive mutation[file.deleteOnExit]",
                            "Blocked unauthorized mod archive mutation");
                    MethodNode renameTo = NocTransformerSupport.optionalMethod(
                            node, "renameTo", "renameTo", "(Ljava/io/File;)Z");
                    changed |= guardJdkModFileMutation(renameTo, 0, true,
                            "Blocked unauthorized mod archive mutation[file.rename.src]",
                            "Blocked unauthorized mod archive mutation");
                    changed |= guardJdkModFileMutation(renameTo, 1, true,
                            "Blocked unauthorized mod archive mutation[file.rename.dst]",
                            "Blocked unauthorized mod archive mutation");
                }
            }
            case "java/nio/file/Files" -> {
                if (guardExit || blockAttach || postTransformPropKey != null) {
                    changed |= guardJdkModFileMutation(
                            NocTransformerSupport.optionalMethod(node, "delete", "delete", "(Ljava/nio/file/Path;)V"),
                            0, false, "Blocked unauthorized mod archive mutation[files.delete]",
                            "Blocked unauthorized mod archive mutation");
                    changed |= guardJdkModFileMutation(
                            NocTransformerSupport.optionalMethod(node, "deleteIfExists", "deleteIfExists",
                                    "(Ljava/nio/file/Path;)Z"),
                            0, false, "Blocked unauthorized mod archive mutation[files.deleteIfExists]",
                            "Blocked unauthorized mod archive mutation");
                    MethodNode move = NocTransformerSupport.optionalMethod(
                            node, "move", "move",
                            "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;");
                    changed |= guardJdkModFileMutation(move, 0, false,
                            "Blocked unauthorized mod archive mutation[files.move.src]",
                            "Blocked unauthorized mod archive mutation");
                    changed |= guardJdkModFileMutation(move, 1, false,
                            "Blocked unauthorized mod archive mutation[files.move.dst]",
                            "Blocked unauthorized mod archive mutation");
                }
            }
            case "sun/instrument/InstrumentationImpl" -> {
                if (blockAttach) {
                    changed |= returnVoidMethod(NocTransformerSupport.method(
                            node, "loadClassAndCallAgentmain", null, "(Ljava/lang/String;Ljava/lang/String;)V"));
                    changed |= blockAgentMethod(NocTransformerSupport.method(
                            node, "loadAgent", null, "(Ljava/lang/String;)V"));
                    MethodNode startAgent = NocTransformerSupport.optionalMethod(
                            node, "loadClassAndStartAgent", "loadClassAndStartAgent",
                            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
                    if (startAgent != null) {
                        changed |= guardCallerStack(startAgent, false, false,
                                "Blocked unauthorized dynamic agent attach");
                    }
                }
                if (postTransformPropKey != null && !postTransformPropKey.isEmpty()) {
                    changed |= protectRemoveTransformer(NocTransformerSupport.method(
                            node, "removeTransformer", null, "(Ljava/lang/instrument/ClassFileTransformer;)Z"));
                    changed |= protectRetransformClasses(NocTransformerSupport.method(
                            node, "retransformClasses", null, "([Ljava/lang/Class;)V"));
                    changed |= protectRedefineClasses(NocTransformerSupport.optionalMethod(
                            node, "redefineClasses", "redefineClasses",
                            "([Ljava/lang/instrument/ClassDefinition;)V"));
                    changed |= hookInstrumentationTransform(NocTransformerSupport.method(node, "transform", null,
                            "(Ljava/lang/Module;Ljava/lang/ClassLoader;Ljava/lang/String;Ljava/lang/Class;Ljava/security/ProtectionDomain;[BZ)[B"),
                            postTransformPropKey);
                }
            }
            case "com/sun/tools/attach/VirtualMachine",
                 "sun/tools/attach/AttachProviderImpl",
                 "sun/tools/attach/HotSpotAttachProvider",
                 "sun/tools/attach/HotSpotVirtualMachine" -> {
                if (blockAttach) {
                    for (MethodNode m : node.methods) {
                        if ((m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() == 0) {
                            continue;
                        }
                        if ("attach".equals(m.name)
                                || "attachVirtualMachine".equals(m.name)
                                || "loadAgent".equals(m.name)
                                || "loadAgentLibrary".equals(m.name)
                                || "loadAgentPath".equals(m.name)) {
                            changed |= guardCallerStack(m, false, false,
                                    "Blocked unauthorized dynamic VM attach");
                        }
                    }
                }
            }
            case "jdk/internal/loader/NativeLibraries" -> {
                if (guardExit || blockAttach || postTransformPropKey != null) {
                    MethodNode unload = NocTransformerSupport.optionalMethod(node, "unload", "unload",
                            "(Ljdk/internal/loader/NativeLibrary;)V");
                    if (unload != null) {
                        changed |= guardCallerStack(unload, false, false,
                                "Blocked unauthorized native library unload");
                    }
                }
            }
            default -> {
                return null;
            }
        }
        if (!changed) return null;
        ClassWriter writer = new NocTransformerSupport.SafeClassWriter(
                reader, ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        node.accept(writer);
        return writer.toByteArray();
    }

    private static boolean protectRemoveTransformer(MethodNode method) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if (NocTransformerSupport.hasLdc(method, "scorn.noc.")) return false;
        LabelNode allowLabel = new LabelNode();
        InsnList code = new InsnList();
        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, 1),
                new JumpInsnNode(IFNULL, allowLabel),
                new VarInsnNode(ALOAD, 1),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Object", "getClass", "()Ljava/lang/Class;", false),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Class", "getName", "()Ljava/lang/String;", false),
                new LdcInsnNode("scorn.noc."),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFEQ, allowLabel),
                new InsnNode(ICONST_0),
                new InsnNode(IRETURN),
                allowLabel);
        method.instructions.insert(code);
        return true;
    }

    private static boolean protectRetransformClasses(MethodNode method) {
        return protectClassArrayMutation(method, false);
    }

    private static boolean protectRedefineClasses(MethodNode method) {
        return protectClassArrayMutation(method, true);
    }

    private static boolean protectClassArrayMutation(MethodNode method, boolean isRedefine) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if (NocTransformerSupport.hasLdc(method, "sun.instrument.InstrumentationImpl")) return false;
        int base = Math.max(method.maxLocals, 2);
        int lenVar = base;
        int keptVar = base + 1;
        int idxVar = base + 2;
        int elemVar = base + 3;
        int clsVar = base + 4;
        int nameVar = base + 5;
        int outVar = base + 6;
        int outIdxVar = base + 7;

        String elemInternal = isRedefine ? "java/lang/instrument/ClassDefinition" : "java/lang/Class";
        String[] protectedJdk = isRedefine
                ? new String[]{
                        "java.lang.ProcessImpl",
                        "sun.instrument.InstrumentationImpl",
                        "java.lang.Runtime",
                        "java.lang.Shutdown",
                        "java.lang.Thread",
                        "java.io.File",
                        "java.nio.file.Files"
                }
                : new String[]{
                        "java.lang.ProcessImpl",
                        "sun.instrument.InstrumentationImpl",
                        "java.lang.Runtime",
                        "java.lang.Thread"
                };

        LabelNode allowLabel = new LabelNode();
        LabelNode loop1 = new LabelNode();
        LabelNode incKept1 = new LabelNode();
        LabelNode next1 = new LabelNode();
        LabelNode afterLoop1 = new LabelNode();
        LabelNode loop2 = new LabelNode();
        LabelNode loop2Start = new LabelNode();
        LabelNode copyNull2 = new LabelNode();
        LabelNode copyElem2 = new LabelNode();
        LabelNode next2 = new LabelNode();
        LabelNode afterLoop2 = new LabelNode();

        InsnList code = new InsnList();
        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, 1),
                new JumpInsnNode(IFNULL, allowLabel),
                new VarInsnNode(ALOAD, 1),
                new InsnNode(ARRAYLENGTH),
                new InsnNode(DUP),
                new VarInsnNode(ISTORE, lenVar),
                new JumpInsnNode(IFEQ, allowLabel),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, keptVar),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, idxVar),
                loop1,
                new VarInsnNode(ILOAD, idxVar),
                new VarInsnNode(ILOAD, lenVar),
                new JumpInsnNode(IF_ICMPGE, afterLoop1),
                new VarInsnNode(ALOAD, 1),
                new VarInsnNode(ILOAD, idxVar),
                new InsnNode(AALOAD),
                new VarInsnNode(ASTORE, elemVar),
                new VarInsnNode(ALOAD, elemVar),
                new JumpInsnNode(IFNULL, incKept1));
        if (isRedefine) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, elemVar),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/instrument/ClassDefinition",
                            "getDefinitionClass", "()Ljava/lang/Class;", false),
                    new VarInsnNode(ASTORE, clsVar),
                    new VarInsnNode(ALOAD, clsVar),
                    new JumpInsnNode(IFNULL, incKept1));
        } else {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, elemVar),
                    new VarInsnNode(ASTORE, clsVar));
        }
        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, clsVar),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Class", "getName", "()Ljava/lang/String;", false),
                new VarInsnNode(ASTORE, nameVar),
                new VarInsnNode(ALOAD, nameVar),
                new LdcInsnNode("scorn.noc.runtime.NocStandardPlugin$RetransformCanary"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                new JumpInsnNode(IFNE, incKept1),
                new VarInsnNode(ALOAD, nameVar),
                new LdcInsnNode("scorn.noc.launch.NocStandardPlugin$RetransformCanary"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                new JumpInsnNode(IFNE, incKept1),
                new VarInsnNode(ALOAD, nameVar),
                new LdcInsnNode("scorn.noc."),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, next1));
        for (String target : protectedJdk) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, nameVar),
                    new LdcInsnNode(target),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                    new JumpInsnNode(IFNE, next1));
        }
        NocTransformerSupport.append(code,
                incKept1,
                new IincInsnNode(keptVar, 1),
                next1,
                new IincInsnNode(idxVar, 1),
                new JumpInsnNode(GOTO, loop1),
                afterLoop1,
                new VarInsnNode(ILOAD, keptVar),
                new VarInsnNode(ILOAD, lenVar),
                new JumpInsnNode(IF_ICMPEQ, allowLabel),
                new VarInsnNode(ILOAD, keptVar),
                new JumpInsnNode(IFNE, loop2),
                new InsnNode(RETURN),
                loop2);
        InsnList prefix2 = new InsnList();
        NocTransformerSupport.append(prefix2,
                new VarInsnNode(ILOAD, keptVar),
                new TypeInsnNode(ANEWARRAY, elemInternal),
                new VarInsnNode(ASTORE, outVar),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, outIdxVar),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, idxVar),
                loop2Start,
                new VarInsnNode(ILOAD, idxVar),
                new VarInsnNode(ILOAD, lenVar),
                new JumpInsnNode(IF_ICMPGE, afterLoop2),
                new VarInsnNode(ALOAD, 1),
                new VarInsnNode(ILOAD, idxVar),
                new InsnNode(AALOAD),
                new VarInsnNode(ASTORE, elemVar),
                new VarInsnNode(ALOAD, elemVar),
                new JumpInsnNode(IFNULL, copyNull2));
        if (isRedefine) {
            NocTransformerSupport.append(prefix2,
                    new VarInsnNode(ALOAD, elemVar),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/instrument/ClassDefinition",
                            "getDefinitionClass", "()Ljava/lang/Class;", false),
                    new VarInsnNode(ASTORE, clsVar),
                    new VarInsnNode(ALOAD, clsVar),
                    new JumpInsnNode(IFNULL, copyElem2));
        } else {
            NocTransformerSupport.append(prefix2,
                    new VarInsnNode(ALOAD, elemVar),
                    new VarInsnNode(ASTORE, clsVar));
        }
        NocTransformerSupport.append(prefix2,
                new VarInsnNode(ALOAD, clsVar),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Class", "getName", "()Ljava/lang/String;", false),
                new VarInsnNode(ASTORE, nameVar),
                new VarInsnNode(ALOAD, nameVar),
                new LdcInsnNode("scorn.noc.runtime.NocStandardPlugin$RetransformCanary"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                new JumpInsnNode(IFNE, copyElem2),
                new VarInsnNode(ALOAD, nameVar),
                new LdcInsnNode("scorn.noc.launch.NocStandardPlugin$RetransformCanary"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                new JumpInsnNode(IFNE, copyElem2),
                new VarInsnNode(ALOAD, nameVar),
                new LdcInsnNode("scorn.noc."),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, next2));
        for (String target : protectedJdk) {
            NocTransformerSupport.append(prefix2,
                    new VarInsnNode(ALOAD, nameVar),
                    new LdcInsnNode(target),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                    new JumpInsnNode(IFNE, next2));
        }
        NocTransformerSupport.append(prefix2,
                new JumpInsnNode(GOTO, copyElem2),
                copyNull2,
                new VarInsnNode(ALOAD, outVar),
                new VarInsnNode(ILOAD, outIdxVar),
                new InsnNode(ACONST_NULL),
                new InsnNode(AASTORE),
                new IincInsnNode(outIdxVar, 1),
                new JumpInsnNode(GOTO, next2),
                copyElem2,
                new VarInsnNode(ALOAD, outVar),
                new VarInsnNode(ILOAD, outIdxVar),
                new VarInsnNode(ALOAD, elemVar),
                new InsnNode(AASTORE),
                new IincInsnNode(outIdxVar, 1),
                next2,
                new IincInsnNode(idxVar, 1),
                new JumpInsnNode(GOTO, loop2Start),
                afterLoop2,
                new VarInsnNode(ALOAD, outVar),
                new VarInsnNode(ASTORE, 1),
                allowLabel);
        code.add(prefix2);
        method.instructions.insert(code);
        return true;
    }

    private static boolean hookInstrumentationTransform(MethodNode method, String propKey) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if (NocTransformerSupport.hasLdc(method, propKey)) return false;
        int base = Math.max(method.maxLocals, 9);
        int resVar = base;
        int fnVar = base + 1;
        int outObjVar = base + 2;
        boolean modified = false;
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (insn.getOpcode() != ARETURN) continue;
            LabelNode passThrough = new LabelNode();
            LabelNode fastReturn = new LabelNode();
            InsnList hook = new InsnList();
            NocTransformerSupport.append(hook,
                    new VarInsnNode(ASTORE, resVar),
                    new VarInsnNode(ILOAD, 7),
                    new JumpInsnNode(IFEQ, passThrough),
                    new VarInsnNode(ALOAD, resVar),
                    new JumpInsnNode(IFNULL, passThrough),
                    new VarInsnNode(ALOAD, 3),
                    new JumpInsnNode(IFNULL, passThrough),
                    new VarInsnNode(ALOAD, 3),
                    new LdcInsnNode("java/"),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, passThrough),
                    new VarInsnNode(ALOAD, 3),
                    new LdcInsnNode("jdk/"),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, passThrough),
                    new VarInsnNode(ALOAD, 3),
                    new LdcInsnNode("sun/"),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, passThrough),
                    new VarInsnNode(ALOAD, 3),
                    new LdcInsnNode("com/sun/"),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, passThrough),
                    new MethodInsnNode(INVOKESTATIC, "java/lang/System", "getProperties", "()Ljava/util/Properties;",
                            false),
                    new LdcInsnNode(propKey),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/util/Properties", "get",
                            "(Ljava/lang/Object;)Ljava/lang/Object;", false),
                    new VarInsnNode(ASTORE, fnVar),
                    new VarInsnNode(ALOAD, fnVar),
                    new TypeInsnNode(INSTANCEOF, "java/util/function/Function"),
                    new JumpInsnNode(IFEQ, passThrough),
                    new VarInsnNode(ALOAD, fnVar),
                    new TypeInsnNode(CHECKCAST, "java/util/function/Function"),
                    new IntInsnNode(BIPUSH, 6),
                    new TypeInsnNode(ANEWARRAY, "java/lang/Object"),
                    new InsnNode(DUP),
                    new InsnNode(ICONST_0),
                    new VarInsnNode(ALOAD, 3),
                    new InsnNode(AASTORE),
                    new InsnNode(DUP),
                    new InsnNode(ICONST_1),
                    new VarInsnNode(ALOAD, resVar),
                    new InsnNode(AASTORE),
                    new InsnNode(DUP),
                    new InsnNode(ICONST_2),
                    new VarInsnNode(ALOAD, 6),
                    new InsnNode(AASTORE),
                    new InsnNode(DUP),
                    new InsnNode(ICONST_3),
                    new VarInsnNode(ALOAD, 4),
                    new InsnNode(AASTORE),
                    new InsnNode(DUP),
                    new InsnNode(ICONST_4),
                    new VarInsnNode(ALOAD, 2),
                    new InsnNode(AASTORE),
                    new InsnNode(DUP),
                    new InsnNode(ICONST_5),
                    new VarInsnNode(ALOAD, 1),
                    new InsnNode(AASTORE),
                    new MethodInsnNode(INVOKEINTERFACE, "java/util/function/Function", "apply",
                            "(Ljava/lang/Object;)Ljava/lang/Object;", true),
                    new VarInsnNode(ASTORE, outObjVar),
                    new VarInsnNode(ALOAD, outObjVar),
                    new TypeInsnNode(INSTANCEOF, "[B"),
                    new JumpInsnNode(IFEQ, passThrough),
                    new VarInsnNode(ALOAD, outObjVar),
                    new TypeInsnNode(CHECKCAST, "[B"),
                    new JumpInsnNode(GOTO, fastReturn),
                    passThrough,
                    new VarInsnNode(ALOAD, resVar),
                    fastReturn);
            method.instructions.insertBefore(insn, hook);
            modified = true;
        }
        return modified;
    }

    private static void emitCallerWhitelistCheck(InsnList code, int base, boolean allowFml,
                                                 boolean allowMinecraft, LabelNode allowLabel,
                                                 LabelNode denyLabel) {
        int stackVar = base;
        int lenVar = base + 1;
        int idxVar = base + 2;
        int clsVar = base + 3;

        LabelNode loopHead = new LabelNode();
        LabelNode loopNext = new LabelNode();

        NocTransformerSupport.append(code,
                new MethodInsnNode(INVOKESTATIC, "java/lang/Thread", "currentThread", "()Ljava/lang/Thread;", false),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Thread", "getStackTrace",
                        "()[Ljava/lang/StackTraceElement;", false),
                new VarInsnNode(ASTORE, stackVar),
                new VarInsnNode(ALOAD, stackVar),
                new InsnNode(ARRAYLENGTH),
                new VarInsnNode(ISTORE, lenVar),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, idxVar),
                loopHead,
                new VarInsnNode(ILOAD, idxVar),
                new VarInsnNode(ILOAD, lenVar),
                new JumpInsnNode(IF_ICMPGE, denyLabel),
                new VarInsnNode(ALOAD, stackVar),
                new VarInsnNode(ILOAD, idxVar),
                new InsnNode(AALOAD),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StackTraceElement", "getClassName",
                        "()Ljava/lang/String;", false),
                new VarInsnNode(ASTORE, clsVar),
                new VarInsnNode(ALOAD, clsVar),
                new LdcInsnNode("java."),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, loopNext),
                new VarInsnNode(ALOAD, clsVar),
                new LdcInsnNode("jdk."),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, loopNext),
                new VarInsnNode(ALOAD, clsVar),
                new LdcInsnNode("sun."),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, loopNext),
                new VarInsnNode(ALOAD, clsVar),
                new LdcInsnNode("com.sun.tools.attach."),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, loopNext),
                new VarInsnNode(ALOAD, clsVar),
                new LdcInsnNode("scorn.noc."),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, allowLabel));
        if (allowFml) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, clsVar),
                    new LdcInsnNode("cpw.mods."),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, allowLabel),
                    new VarInsnNode(ALOAD, clsVar),
                    new LdcInsnNode("net.minecraftforge.fml."),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, allowLabel),
                    new VarInsnNode(ALOAD, clsVar),
                    new LdcInsnNode("net.minecraftforge.server.ServerLifecycleHooks"),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, allowLabel));
        }
        if (allowMinecraft) {
            for (String target : new String[]{
                    "net.minecraft.client.main.Main",
                    "net.minecraft.server.Main",
                    "net.minecraft.client.Minecraft"}) {
                NocTransformerSupport.append(code,
                        new VarInsnNode(ALOAD, clsVar),
                        new LdcInsnNode(target),
                        new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                        new JumpInsnNode(IFNE, allowLabel));
            }
        }
        NocTransformerSupport.append(code,
                new JumpInsnNode(GOTO, denyLabel),
                loopNext,
                new VarInsnNode(ILOAD, idxVar),
                new InsnNode(ICONST_1),
                new InsnNode(IADD),
                new VarInsnNode(ISTORE, idxVar),
                new JumpInsnNode(GOTO, loopHead));
    }

    private static boolean guardCallerStack(MethodNode method, boolean allowFml,
                                            boolean allowMinecraft, String message) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if (NocTransformerSupport.hasLdc(method, message)) return false;
        int base = Math.max(method.maxLocals, 4);
        LabelNode denyLabel = new LabelNode();
        LabelNode allowLabel = new LabelNode();
        InsnList code = new InsnList();

        emitCallerWhitelistCheck(code, base, allowFml, allowMinecraft, allowLabel, denyLabel);
        NocTransformerSupport.append(code,
                denyLabel,
                new TypeInsnNode(NEW, "java/lang/SecurityException"),
                new InsnNode(DUP),
                new LdcInsnNode(message),
                new MethodInsnNode(INVOKESPECIAL, "java/lang/SecurityException", "<init>", "(Ljava/lang/String;)V", false),
                new InsnNode(ATHROW),
                allowLabel);
        method.instructions.insert(code);
        return true;
    }

    private static boolean guardJdkModFileMutation(
            MethodNode method, int pathSlot, boolean isFileObj, String guardTag, String message) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if (NocTransformerSupport.hasLdc(method, guardTag)) return false;
        int base = Math.max(method.maxLocals, pathSlot + 2);
        int normVar = base;
        LabelNode modMatchLabel = new LabelNode();
        LabelNode denyLabel = new LabelNode();
        LabelNode allowLabel = new LabelNode();
        InsnList code = new InsnList();

        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, pathSlot),
                new JumpInsnNode(IFNULL, allowLabel),
                new VarInsnNode(ALOAD, pathSlot),
                isFileObj
                        ? new MethodInsnNode(INVOKEVIRTUAL, "java/io/File", "getPath", "()Ljava/lang/String;", false)
                        : new MethodInsnNode(INVOKEINTERFACE, "java/nio/file/Path", "toString", "()Ljava/lang/String;", true),
                new VarInsnNode(ASTORE, normVar),
                new VarInsnNode(ALOAD, normVar),
                new JumpInsnNode(IFNULL, allowLabel),
                new VarInsnNode(ALOAD, normVar),
                new IntInsnNode(BIPUSH, '\\'),
                new IntInsnNode(BIPUSH, '/'),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "replace", "(CC)Ljava/lang/String;", false),
                new FieldInsnNode(GETSTATIC, "java/util/Locale", "ROOT", "Ljava/util/Locale;"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "toLowerCase",
                        "(Ljava/util/Locale;)Ljava/lang/String;", false),
                new VarInsnNode(ASTORE, normVar));

        LabelNode checkArchiveType = new LabelNode();
        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, normVar),
                new LdcInsnNode("/mods/"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "contains", "(Ljava/lang/CharSequence;)Z", false),
                new JumpInsnNode(IFNE, checkArchiveType),
                new VarInsnNode(ALOAD, normVar),
                new LdcInsnNode("mods/"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFEQ, allowLabel),
                checkArchiveType,
                new VarInsnNode(ALOAD, normVar),
                new LdcInsnNode(".jar"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "endsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, modMatchLabel),
                new VarInsnNode(ALOAD, normVar),
                new LdcInsnNode(".jar.disabled"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "endsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, modMatchLabel),
                new VarInsnNode(ALOAD, normVar),
                new LdcInsnNode("mods.toml"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "contains", "(Ljava/lang/CharSequence;)Z", false),
                new JumpInsnNode(IFEQ, allowLabel),
                modMatchLabel);

        emitCallerWhitelistCheck(code, base + 1, true, false, allowLabel, denyLabel);
        NocTransformerSupport.append(code,
                denyLabel,
                new LdcInsnNode(guardTag),
                new InsnNode(POP),
                new TypeInsnNode(NEW, "java/lang/SecurityException"),
                new InsnNode(DUP),
                new LdcInsnNode(message),
                new MethodInsnNode(INVOKESPECIAL, "java/lang/SecurityException", "<init>", "(Ljava/lang/String;)V", false),
                new InsnNode(ATHROW),
                allowLabel);
        method.instructions.insert(code);
        return true;
    }

    private static boolean guardJvmLaunch(MethodNode method, String message) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if (NocTransformerSupport.hasLdc(method, message)) return false;
        int base = Math.max(method.maxLocals, 6);
        int idxVar = base;
        int lenVar = base + 1;
        int itemVar = base + 2;
        int sawShellVar = base + 3;
        int sawModsVar = base + 4;
        int sawArchiveVar = base + 5;

        LabelNode loopHead = new LabelNode();
        LabelNode loopNext = new LabelNode();
        LabelNode argChecks = new LabelNode();
        LabelNode afterShellExec = new LabelNode();
        LabelNode markMods = new LabelNode();
        LabelNode checkArchiveArg = new LabelNode();
        LabelNode checkPostLoop = new LabelNode();
        LabelNode checkCallerLabel = new LabelNode();
        LabelNode denyLabel = new LabelNode();
        LabelNode allowLabel = new LabelNode();
        InsnList code = new InsnList();

        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, 0),
                new JumpInsnNode(IFNULL, allowLabel),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, sawShellVar),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, sawModsVar),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, sawArchiveVar),
                new VarInsnNode(ALOAD, 0),
                new InsnNode(ARRAYLENGTH),
                new VarInsnNode(ISTORE, lenVar),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, idxVar),
                loopHead,
                new VarInsnNode(ILOAD, idxVar),
                new VarInsnNode(ILOAD, lenVar),
                new JumpInsnNode(IF_ICMPGE, checkPostLoop),
                new VarInsnNode(ALOAD, 0),
                new VarInsnNode(ILOAD, idxVar),
                new InsnNode(AALOAD),
                new VarInsnNode(ASTORE, itemVar),
                new VarInsnNode(ALOAD, itemVar),
                new JumpInsnNode(IFNULL, loopNext),
                new VarInsnNode(ALOAD, itemVar),
                new FieldInsnNode(GETSTATIC, "java/util/Locale", "ROOT", "Ljava/util/Locale;"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "toLowerCase",
                        "(Ljava/util/Locale;)Ljava/lang/String;", false),
                new VarInsnNode(ASTORE, itemVar),
                new VarInsnNode(ILOAD, idxVar),
                new JumpInsnNode(IFNE, argChecks));
        for (String exact : new String[]{"java", "javaw", "java.exe", "javaw.exe"}) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(exact),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                    new JumpInsnNode(IFNE, checkCallerLabel));
        }
        for (String suffix : new String[]{
                "\\java", "\\javaw", "\\java.exe", "\\javaw.exe",
                "/java", "/javaw", "/java.exe", "/javaw.exe"}) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(suffix),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "endsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, checkCallerLabel));
        }
        LabelNode markShell = new LabelNode();
        for (String shell : new String[]{
                "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
                "wscript", "wscript.exe", "cscript", "cscript.exe", "mshta", "mshta.exe",
                "explorer", "explorer.exe", "robocopy", "robocopy.exe", "takeown", "takeown.exe",
                "icacls", "icacls.exe"}) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(shell),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                    new JumpInsnNode(IFNE, markShell),
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode("\\" + shell),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "endsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, markShell),
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode("/" + shell),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "endsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, markShell));
        }
        NocTransformerSupport.append(code,
                new JumpInsnNode(GOTO, afterShellExec),
                markShell,
                new InsnNode(ICONST_1),
                new VarInsnNode(ISTORE, sawShellVar),
                afterShellExec,
                argChecks);
        for (String prefix : new String[]{"-javaagent:", "-agentpath:", "-agentlib:"}) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(prefix),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, checkCallerLabel));
        }
        for (String token : new String[]{"bootstraplauncher", "--fml.forgeversion"}) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(token),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "contains",
                            "(Ljava/lang/CharSequence;)Z", false),
                    new JumpInsnNode(IFNE, checkCallerLabel));
        }
        for (String modsTok : new String[]{"\\mods\\", "/mods/", "mods\\", "mods/"}) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(modsTok),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "contains",
                            "(Ljava/lang/CharSequence;)Z", false),
                    new JumpInsnNode(IFNE, markMods));
        }
        for (String modsSuffix : new String[]{"\\mods", "/mods"}) {
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(modsSuffix),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "endsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, markMods));
        }
        LabelNode markArchive = new LabelNode();
        NocTransformerSupport.append(code,
                new JumpInsnNode(GOTO, checkArchiveArg),
                markMods,
                new InsnNode(ICONST_1),
                new VarInsnNode(ISTORE, sawModsVar),
                checkArchiveArg,
                new VarInsnNode(ALOAD, itemVar),
                new LdcInsnNode(".jar"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "contains", "(Ljava/lang/CharSequence;)Z", false),
                new JumpInsnNode(IFNE, markArchive),
                new VarInsnNode(ALOAD, itemVar),
                new LdcInsnNode("mods.toml"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "contains", "(Ljava/lang/CharSequence;)Z", false),
                new JumpInsnNode(IFEQ, loopNext),
                markArchive,
                new InsnNode(ICONST_1),
                new VarInsnNode(ISTORE, sawArchiveVar));
        NocTransformerSupport.append(code,
                loopNext,
                new VarInsnNode(ILOAD, idxVar),
                new InsnNode(ICONST_1),
                new InsnNode(IADD),
                new VarInsnNode(ISTORE, idxVar),
                new JumpInsnNode(GOTO, loopHead),
                checkPostLoop,
                new VarInsnNode(ILOAD, sawModsVar),
                new JumpInsnNode(IFEQ, allowLabel),
                new VarInsnNode(ILOAD, sawShellVar),
                new JumpInsnNode(IFNE, checkCallerLabel),
                new VarInsnNode(ILOAD, sawArchiveVar),
                new JumpInsnNode(IFEQ, allowLabel),
                checkCallerLabel);
        emitCallerWhitelistCheck(code, base + 6, false, false, allowLabel, denyLabel);
        NocTransformerSupport.append(code,
                denyLabel,
                new TypeInsnNode(NEW, "java/lang/SecurityException"),
                new InsnNode(DUP),
                new LdcInsnNode(message),
                new MethodInsnNode(INVOKESPECIAL, "java/lang/SecurityException", "<init>", "(Ljava/lang/String;)V", false),
                new InsnNode(ATHROW),
                allowLabel);
        method.instructions.insert(code);
        return true;
    }

    private static boolean returnVoidMethod(MethodNode method) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        for (AbstractInsnNode insn : method.instructions) {
            if (insn.getOpcode() == RETURN) return false;
            if (insn.getOpcode() >= 0) break;
        }
        method.instructions.insert(new InsnNode(RETURN));
        return true;
    }

    private static boolean blockAgentMethod(MethodNode method) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        for (AbstractInsnNode insn : method.instructions) {
            if (insn instanceof TypeInsnNode type && type.getOpcode() == NEW
                    && "java/lang/SecurityException".equals(type.desc)) {
                return false;
            }
            if (insn.getOpcode() >= 0) break;
        }
        InsnList code = new InsnList();
        NocTransformerSupport.append(code,
                new TypeInsnNode(NEW, "java/lang/SecurityException"),
                new InsnNode(DUP),
                new LdcInsnNode("Blocked dynamic agent attach"),
                new MethodInsnNode(INVOKESPECIAL, "java/lang/SecurityException", "<init>", "(Ljava/lang/String;)V", false),
                new InsnNode(ATHROW));
        method.instructions.insert(code);
        return true;
    }
}
