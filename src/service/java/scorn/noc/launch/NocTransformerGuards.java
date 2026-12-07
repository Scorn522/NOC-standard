package scorn.noc.launch;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

final class NocTransformerGuards implements Opcodes {
    private static final Logger LOGGER = LoggerFactory.getLogger(NocTransformerGuards.class);
    private static final String HOOKS = NocTransformerSupport.HOOKS;
    private static final String MIXIN_MERGED_DESC = "Lorg/spongepowered/asm/mixin/transformer/meta/MixinMerged;";
    private static final String CALLBACK_INFO_DESC = "Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;";

    static final Map<String, Set<String>> CORE_RESTORE_METHODS = Map.ofEntries(
            Map.entry("net/minecraft/client/Minecraft", Set.of(
                    "tick", "m_91398_", "runTick", "m_91383_",
                    "setScreen", "m_91152_", "forceSetScreen", "m_91346_",
                    "setOverlay", "m_91150_", "handleKeybinds", "m_91279_",
                    "startAttack", "m_202354_")),
            Map.entry("net/minecraft/world/entity/Entity", Set.of(
                    "getId", "m_19879_", "getUUID", "m_20148_",
                    "isRemoved", "m_213877_", "isAlive", "m_6084_",
                    "setRemoved", "m_142467_", "tick", "m_8119_")),
            Map.entry("net/minecraft/world/entity/LivingEntity", Set.of(
                    "getHealth", "m_21223_", "setHealth", "m_21153_",
                    "isAlive", "m_6084_", "isDeadOrDying", "m_21224_",
                    "hurt", "m_6469_", "actuallyHurt", "m_6475_", "die", "m_6667_")),
            Map.entry("net/minecraft/server/level/ServerPlayer", Set.of(
                    "tick", "m_8119_", "doTick", "m_9240_",
                    "hurt", "m_6469_", "die", "m_6667_", "setHealth", "m_21153_")),
            Map.entry("net/minecraft/server/level/ServerLevel", Set.of(
                    "tick", "m_8793_", "getEntities", "m_142646_", "getEntity", "m_8791_")),
            Map.entry("net/minecraft/client/multiplayer/ClientLevel", Set.of(
                    "tickEntities", "m_104805_", "entitiesForRendering", "m_104735_", "getEntity", "m_6815_")),
            Map.entry("net/minecraft/client/renderer/LevelRenderer", Set.of(
                    "renderLevel", "m_109599_", "renderEntity", "m_109517_")),
            Map.entry("net/minecraft/client/renderer/GameRenderer", Set.of(
                    "render", "m_109093_", "renderLevel", "m_109089_", "pick", "m_109087_")),
            Map.entry("net/minecraft/client/renderer/entity/EntityRenderDispatcher", Set.of(
                    "render", "m_114384_", "shouldRender", "m_114397_", "getRenderer", "m_114382_")),
            Map.entry("net/minecraft/client/renderer/entity/LivingEntityRenderer", Set.of(
                    "render", "m_7392_")),
            Map.entry("net/minecraft/client/gui/Gui", Set.of(
                    "render", "m_280652_", "renderHearts", "m_168688_"))
    );

    private NocTransformerGuards() {}

    static boolean stripDisarmedMixinHandlers(ClassNode node, Set<String> disarmedInternalPrefixes) {
        if (node == null || node.name == null
                || disarmedInternalPrefixes == null || disarmedInternalPrefixes.isEmpty()) {
            return false;
        }
        if (!node.name.startsWith("net/minecraft/") && !node.name.startsWith("com/mojang/")) {
            return false;
        }
        if (node.methods == null || node.methods.isEmpty()) {
            return false;
        }
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if (m == null || m.name == null || m.desc == null || m.instructions == null) {
                continue;
            }
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)
                    || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0
                    || m.name.contains("noc$")) {
                continue;
            }
            boolean hasMixinMerged = hasMixinMergedAnnotation(m);
            boolean isVoidHandler = m.desc.endsWith(")V")
                    && (m.name.startsWith("handler$") || m.name.startsWith("mixin$")
                            || (hasMixinMerged && m.desc.contains(CALLBACK_INFO_DESC)));
            boolean isWrapCond = m.name.startsWith("wrapWithCondition$") && m.desc.endsWith(")Z");
            if (!isVoidHandler && !isWrapCond) {
                continue;
            }
            if (!matchesMixinMergedAnnotation(m, disarmedInternalPrefixes)
                    && !referencesDisarmedPrefix(m, disarmedInternalPrefixes)) {
                continue;
            }
            m.instructions.clear();
            if (m.tryCatchBlocks != null) {
                m.tryCatchBlocks.clear();
            }
            if (m.localVariables != null) {
                m.localVariables.clear();
            }
            if (isVoidHandler) {
                m.instructions.add(new InsnNode(RETURN));
            } else {
                m.instructions.add(new InsnNode(ICONST_1));
                m.instructions.add(new InsnNode(IRETURN));
            }
            modified = true;
        }
        return modified;
    }

    static boolean guardForeignMergedMixins(ClassNode node) {
        if (node == null || node.name == null || node.methods == null || node.methods.isEmpty()) {
            return false;
        }
        if (!node.name.startsWith("net/minecraft/") && !node.name.startsWith("com/mojang/")) {
            return false;
        }
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if (m == null || m.name == null || m.desc == null || m.instructions == null) {
                continue;
            }
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)
                    || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0
                    || m.name.contains("noc$")) {
                continue;
            }
            boolean hasMixinMerged = hasMixinMergedAnnotation(m);
            boolean isVoidHandler = m.desc.endsWith(")V")
                    && (m.name.startsWith("handler$") || m.name.startsWith("mixin$")
                            || (hasMixinMerged && m.desc.contains(CALLBACK_INFO_DESC)));
            boolean isWrapCond = m.name.startsWith("wrapWithCondition$") && m.desc.endsWith(")Z");
            if (!isVoidHandler && !isWrapCond) {
                continue;
            }
            String mixinSource = extractForeignMixinSource(m);
            if (mixinSource == null) {
                continue;
            }
            if (NocTransformerSupport.startsWithCall(m, HOOKS, "isMixinSourceDisarmed", "(Ljava/lang/String;)Z")) {
                continue;
            }
            if (isVoidHandler) {
                modified |= NocTransformerSupport.guardOn(
                        m, HOOKS, null, "isMixinSourceDisarmed", "(Ljava/lang/String;)Z",
                        RETURN, new LdcInsnNode(mixinSource));
            } else {
                InsnList code = new InsnList();
                LabelNode resume = new LabelNode();
                NocTransformerSupport.append(code,
                        new LdcInsnNode(mixinSource),
                        NocTransformerSupport.invoke(HOOKS, "isMixinSourceDisarmed", "(Ljava/lang/String;)Z"),
                        new JumpInsnNode(IFEQ, resume),
                        new InsnNode(ICONST_1),
                        new InsnNode(IRETURN),
                        resume);
                NocTransformerSupport.insertGuard(m, code);
                modified = true;
            }
        }
        return modified;
    }

    private static boolean hasMixinMergedAnnotation(MethodNode m) {
        return findMixinMergedAnnotation(m) != null;
    }

    private static AnnotationNode findMixinMergedAnnotation(MethodNode m) {
        if (m == null) return null;
        if (m.visibleAnnotations != null) {
            for (AnnotationNode ann : m.visibleAnnotations) {
                if (ann != null && MIXIN_MERGED_DESC.equals(ann.desc)) return ann;
            }
        }
        if (m.invisibleAnnotations != null) {
            for (AnnotationNode ann : m.invisibleAnnotations) {
                if (ann != null && MIXIN_MERGED_DESC.equals(ann.desc)) return ann;
            }
        }
        return null;
    }

    private static String extractMixinMergedClassName(MethodNode m) {
        AnnotationNode ann = findMixinMergedAnnotation(m);
        if (ann == null || ann.values == null) return null;
        for (int i = 0; i + 1 < ann.values.size(); i += 2) {
            if ("mixin".equals(ann.values.get(i)) && ann.values.get(i + 1) instanceof String s && !s.isEmpty()) {
                return s;
            }
        }
        return null;
    }

    private static boolean matchesMixinMergedAnnotation(MethodNode m, Set<String> prefixes) {
        String mixinClass = extractMixinMergedClassName(m);
        if (mixinClass == null) return false;
        return matchesInternalPrefix(mixinClass.replace('.', '/'), prefixes);
    }

    private static boolean isForeignInternalName(String internalName) {
        return internalName != null && !internalName.isEmpty()
                && !internalName.startsWith("[")
                && !isProtectedRewriteOwner(internalName);
    }

    private static String extractForeignMixinSource(MethodNode m) {
        String mixinClass = extractMixinMergedClassName(m);
        if (mixinClass != null) {
            String internal = mixinClass.replace('.', '/');
            return isForeignInternalName(internal) ? mixinClass : null;
        }
        for (AbstractInsnNode insn : m.instructions) {
            String candidate = firstForeignInsnOwner(insn);
            if (candidate != null) {
                return candidate.replace('/', '.');
            }
        }
        return null;
    }

    private static String firstForeignInsnOwner(AbstractInsnNode insn) {
        if (insn instanceof MethodInsnNode mi && isForeignInternalName(mi.owner)) {
            return mi.owner;
        }
        if (insn instanceof FieldInsnNode fi && isForeignInternalName(fi.owner)) {
            return fi.owner;
        }
        if (insn instanceof TypeInsnNode ti && isForeignInternalName(ti.desc)) {
            return ti.desc;
        }
        if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Type t && t.getSort() == Type.OBJECT
                && isForeignInternalName(t.getInternalName())) {
            return t.getInternalName();
        }
        if (insn instanceof InvokeDynamicInsnNode indy) {
            if (indy.bsm != null && isForeignInternalName(indy.bsm.getOwner())) {
                return indy.bsm.getOwner();
            }
            if (indy.bsmArgs != null) {
                for (Object arg : indy.bsmArgs) {
                    if (arg instanceof Handle h && isForeignInternalName(h.getOwner())) {
                        return h.getOwner();
                    }
                    if (arg instanceof Type t && t.getSort() == Type.OBJECT
                            && isForeignInternalName(t.getInternalName())) {
                        return t.getInternalName();
                    }
                }
            }
        }
        return null;
    }

    private static boolean referencesDisarmedPrefix(MethodNode m, Set<String> prefixes) {
        for (AbstractInsnNode insn : m.instructions) {
            if (insn instanceof MethodInsnNode mi && matchesInternalPrefix(mi.owner, prefixes)) {
                return true;
            }
            if (insn instanceof FieldInsnNode fi && matchesInternalPrefix(fi.owner, prefixes)) {
                return true;
            }
            if (insn instanceof TypeInsnNode ti && matchesInternalPrefix(ti.desc, prefixes)) {
                return true;
            }
            if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Type t
                    && t.getSort() == Type.OBJECT && matchesInternalPrefix(t.getInternalName(), prefixes)) {
                return true;
            }
            if (insn instanceof InvokeDynamicInsnNode indy) {
                if (indy.bsm != null && matchesInternalPrefix(indy.bsm.getOwner(), prefixes)) {
                    return true;
                }
                if (indy.bsmArgs != null) {
                    for (Object arg : indy.bsmArgs) {
                        if (arg instanceof Handle h && matchesInternalPrefix(h.getOwner(), prefixes)) {
                            return true;
                        }
                        if (arg instanceof Type t && t.getSort() == Type.OBJECT
                                && matchesInternalPrefix(t.getInternalName(), prefixes)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private static boolean matchesInternalPrefix(String internalName, Set<String> prefixes) {
        if (internalName == null || internalName.isEmpty() || internalName.startsWith("scorn/noc/")) {
            return false;
        }
        for (String prefix : prefixes) {
            if (prefix != null && !prefix.isEmpty() && !prefix.startsWith("scorn/noc/")
                    && internalName.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static int countEffectiveOpcodes(MethodNode m) {
        if (m == null || m.instructions == null) return 0;
        int n = 0;
        for (AbstractInsnNode insn : m.instructions) {
            if (insn.getOpcode() >= 0) n++;
        }
        return n;
    }

    private static boolean isProtectedRewriteOwner(String ownerInternal) {
        return ownerInternal == null || ownerInternal.isEmpty()
                || ownerInternal.startsWith("java/") || ownerInternal.startsWith("javax/")
                || ownerInternal.startsWith("jdk/") || ownerInternal.startsWith("sun/")
                || ownerInternal.startsWith("com/sun/")
                || ownerInternal.startsWith("net/minecraft/") || ownerInternal.startsWith("net/minecraftforge/")
                || ownerInternal.startsWith("com/mojang/") || ownerInternal.startsWith("scorn/noc/")
                || ownerInternal.startsWith("cpw/mods/") || ownerInternal.startsWith("net/minecrell/")
                || ownerInternal.startsWith("org/apache/") || ownerInternal.startsWith("org/slf4j/")
                || ownerInternal.startsWith("org/spongepowered/") || ownerInternal.startsWith("org/lwjgl/")
                || ownerInternal.startsWith("org/objectweb/") || ownerInternal.startsWith("org/junit/")
                || ownerInternal.startsWith("org/openjdk/")
                || ownerInternal.startsWith("com/google/") || ownerInternal.startsWith("io/netty/")
                || ownerInternal.startsWith("it/unimi/");
    }

    private static boolean hasForeignCallSiteReplacement(MethodNode target, MethodNode original) {
        if (target == null || original == null || target.instructions == null) return false;
        int targetOps = countEffectiveOpcodes(target);
        int origOps = countEffectiveOpcodes(original);
        if (targetOps > 10 || origOps <= targetOps) return false;
        java.util.HashSet<String> origCalls = new java.util.HashSet<>();
        if (original.instructions != null) {
            for (AbstractInsnNode insn : original.instructions) {
                if (insn instanceof MethodInsnNode mi) {
                    origCalls.add(mi.owner + "#" + mi.name + mi.desc);
                }
            }
        }
        for (AbstractInsnNode insn : target.instructions) {
            if (insn instanceof MethodInsnNode mi && !isProtectedRewriteOwner(mi.owner)) {
                String sig = mi.owner + "#" + mi.name + mi.desc;
                if (!origCalls.contains(sig)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static Set<String> readDisarmedInternalPrefixes() {
        Object rawDisarmed = System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        if (!(rawDisarmed instanceof Set<?> rawSet) || rawSet.isEmpty()) {
            return Collections.emptySet();
        }
        java.util.HashSet<String> disarmed = new java.util.HashSet<>();
        for (Object item : rawSet) {
            if (item instanceof String s && !s.isEmpty() && !s.startsWith("scorn/noc/")) {
                disarmed.add(s);
            }
        }
        return disarmed;
    }

    static void restoreStubbedCoreBodies(ClassNode node, byte[] firstLoad, Set<String> targetMethods) {
        if (targetMethods == null || targetMethods.isEmpty()) return;
        Set<String> disarmedPrefixes = readDisarmedInternalPrefixes();
        if (firstLoad == null) {
            boolean suspicious = false;
            for (MethodNode candidate : node.methods) {
                if (!targetMethods.contains(candidate.name) || candidate.instructions == null) continue;
                AbstractInsnNode first = NocTransformerSupport.opcode(candidate.instructions.getFirst(), true);
                if (first == null) continue;
                if (first.getOpcode() == RETURN) {
                    suspicious = true;
                    break;
                }
                if ((first.getOpcode() >= ICONST_M1 && first.getOpcode() <= ICONST_5)
                        || first.getOpcode() == ACONST_NULL || first.getOpcode() == FCONST_0
                        || first.getOpcode() == FCONST_1 || first.getOpcode() == FCONST_2) {
                    AbstractInsnNode second = NocTransformerSupport.opcode(first.getNext(), true);
                    if (second != null && (second.getOpcode() == IRETURN
                            || second.getOpcode() == FRETURN || second.getOpcode() == ARETURN)) {
                        suspicious = true;
                        break;
                    }
                }
                if (!disarmedPrefixes.isEmpty() && referencesDisarmedPrefix(candidate, disarmedPrefixes)) {
                    suspicious = true;
                    break;
                }
                if (countEffectiveOpcodes(candidate) <= 10) {
                    for (AbstractInsnNode insn : candidate.instructions) {
                        if (insn instanceof MethodInsnNode mi && !isProtectedRewriteOwner(mi.owner)) {
                            suspicious = true;
                            break;
                        }
                    }
                    if (suspicious) break;
                }
            }
            if (!suspicious) return;
            firstLoad = LaunchPipelineReplay.replayPluginsOnly(
                    node.name, Thread.currentThread().getContextClassLoader(), false);
        }
        if (firstLoad == null || firstLoad.length < 16) return;
        ClassNode baseline = new ClassNode();
        new ClassReader(firstLoad).accept(baseline, 0);
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        for (MethodNode target : node.methods) {
            if (!targetMethods.contains(target.name)) continue;
            MethodNode original = NocTransformerSupport.optionalMethod(baseline, target.name, target.name, target.desc);
            if (original == null) {
                if ((target.access & (ACC_STATIC | ACC_ABSTRACT | ACC_NATIVE)) == 0
                        && !"<init>".equals(target.name) && !"<clinit>".equals(target.name)
                        && !target.name.startsWith("noc$")) {
                    LaunchPipelineReplay.delegateToInheritedSuper(node, target, loader);
                }
                continue;
            }
            AbstractInsnNode first = NocTransformerSupport.opcode(target.instructions.getFirst(), true);
            if (first == null) continue;
            boolean stubbedVoid = first.getOpcode() == RETURN;
            boolean stubbedConstRet = false;
            if ((first.getOpcode() >= ICONST_M1 && first.getOpcode() <= ICONST_5)
                    || first.getOpcode() == ACONST_NULL || first.getOpcode() == FCONST_0
                    || first.getOpcode() == FCONST_1 || first.getOpcode() == FCONST_2) {
                AbstractInsnNode second = NocTransformerSupport.opcode(first.getNext(), true);
                stubbedConstRet = second != null && (second.getOpcode() == IRETURN
                        || second.getOpcode() == FRETURN || second.getOpcode() == ARETURN);
            }
            boolean disarmedRef = !disarmedPrefixes.isEmpty()
                    && referencesDisarmedPrefix(target, disarmedPrefixes)
                    && !referencesDisarmedPrefix(original, disarmedPrefixes);
            boolean foreignRedirect = hasForeignCallSiteReplacement(target, original);
            if (!stubbedVoid && !stubbedConstRet && !disarmedRef && !foreignRedirect) continue;
            target.instructions = original.instructions;
            target.tryCatchBlocks = original.tryCatchBlocks;
            target.localVariables = original.localVariables;
            target.visibleLocalVariableAnnotations = original.visibleLocalVariableAnnotations;
            target.invisibleLocalVariableAnnotations = original.invisibleLocalVariableAnnotations;
            target.maxLocals = original.maxLocals;
            target.maxStack = original.maxStack;
            String ledgerTag = disarmedRef ? "core_callsite_restore"
                    : (foreignRedirect ? "core_redirect_restore" : "core_stub_restore");
            PatchLedger.recordRestored(node.name, ledgerTag, null, null);
        }
    }

    static byte[] rewriteCallerCallSites(byte[] bytes, String targetOwnerInternal,
            String targetName, String targetDesc) {
        if (bytes == null || bytes.length < 16 || targetOwnerInternal == null || targetName == null
                || "<init>".equals(targetName) || "<clinit>".equals(targetName)) {
            return null;
        }
        ClassReader reader = new ClassReader(bytes);
        ClassNode node = new ClassNode(ASM9);
        reader.accept(node, 0);
        if (isProtectedRewriteOwner(node.name)
                && !node.name.startsWith("org/example/") && !node.name.startsWith("com/example/")) {
            return null;
        }
        boolean modified = false;
        if (node.methods != null) {
            for (MethodNode m : node.methods) {
                if (m == null || m.instructions == null || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) {
                    continue;
                }
                List<MethodInsnNode> hits = new ArrayList<>();
                for (AbstractInsnNode insn : m.instructions) {
                    if (insn instanceof MethodInsnNode mi
                            && mi.owner.equals(targetOwnerInternal)
                            && mi.name.equals(targetName)
                            && (targetDesc == null || mi.desc.equals(targetDesc))) {
                        hits.add(mi);
                    }
                }
                if (hits.isEmpty()) continue;
                for (MethodInsnNode mi : hits) {
                    InsnList repl = new InsnList();
                    Type[] argTypes = Type.getArgumentTypes(mi.desc);
                    for (int i = argTypes.length - 1; i >= 0; i--) {
                        repl.add(new InsnNode(argTypes[i].getSize() == 2 ? POP2 : POP));
                    }
                    if (mi.getOpcode() != INVOKESTATIC) {
                        repl.add(new InsnNode(POP));
                    }
                    Type retType = Type.getReturnType(mi.desc);
                    switch (retType.getSort()) {
                        case Type.VOID -> {
                        }
                        case Type.BOOLEAN, Type.BYTE, Type.CHAR, Type.SHORT, Type.INT -> repl.add(new InsnNode(ICONST_0));
                        case Type.LONG -> repl.add(new InsnNode(LCONST_0));
                        case Type.FLOAT -> repl.add(new InsnNode(FCONST_0));
                        case Type.DOUBLE -> repl.add(new InsnNode(DCONST_0));
                        default -> repl.add(new InsnNode(ACONST_NULL));
                    }
                    m.instructions.insertBefore(mi, repl);
                    m.instructions.remove(mi);
                    modified = true;
                }
            }
        }
        if (!modified) return null;
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        node.accept(writer);
        return writer.toByteArray();
    }

    private static boolean isTrustedUnsafeCaller(String internalName) {
        if (internalName == null) return true;
        return internalName.startsWith("java/") || internalName.startsWith("jdk/")
                || internalName.startsWith("sun/") || internalName.startsWith("net/minecraft/")
                || internalName.startsWith("net/minecraftforge/") || internalName.startsWith("com/mojang/")
                || internalName.startsWith("scorn/noc/") || internalName.startsWith("scorn/noc/runtime/")
                || internalName.startsWith("cpw/mods/")
                || internalName.startsWith("io/netty/") || internalName.startsWith("it/unimi/")
                || internalName.startsWith("org/lwjgl/") || internalName.startsWith("org/objectweb/")
                || internalName.startsWith("org/spongepowered/") || internalName.startsWith("com/google/")
                || internalName.startsWith("org/apache/") || internalName.startsWith("org/slf4j/");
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
                && "getFunction".equals(call.name)
                && "(Ljava/lang/String;Ljava/lang/String;)Lcom/sun/jna/Function;".equals(call.desc)) {
            return NocTransformerSupport.insertStackArgGuard(
                    m, call, false, false, "guardJnaSymbolLookup", "(Ljava/lang/String;)V");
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

    private static boolean isInstrumentationMethod(MethodNode m, boolean isClassFileTransformer,
            Set<String> flaggedFields) {
        if (isClassFileTransformer && "transform".equals(m.name)) {
            return true;
        }
        if (m.desc != null && (m.desc.contains("Ljava/lang/instrument/Instrumentation;")
                || m.desc.contains("Ljava/lang/instrument/ClassFileTransformer;")
                || m.desc.endsWith(")[Ljava/lang/Class;"))) {
            return true;
        }
        for (AbstractInsnNode insn : m.instructions) {
            if (insn instanceof MethodInsnNode call && ("java/lang/instrument/Instrumentation".equals(call.owner)
                    || "sun/instrument/InstrumentationImpl".equals(call.owner)
                    || "java/lang/instrument/ClassFileTransformer".equals(call.owner)
                    || "java/lang/invoke/MethodHandle".equals(call.owner)
                    || "java/lang/invoke/VarHandle".equals(call.owner)
                    || ("sun/misc/Unsafe".equals(call.owner) && "allocateInstance".equals(call.name)))) {
                return true;
            }
            if (insn instanceof FieldInsnNode field && flaggedFields.contains(field.name)) {
                return true;
            }
            if (insn instanceof TypeInsnNode type && ("java/lang/instrument/Instrumentation".equals(type.desc)
                    || "sun/instrument/InstrumentationImpl".equals(type.desc))) {
                return true;
            }
            if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                    && ("Agent-Class".equals(s) || "Can-Retransform-Classes".equals(s)
                            || "Can-Redefine-Classes".equals(s) || s.contains("InstrumentationImpl")
                            || s.contains("TransformerManager") || "getAllLoadedClasses0".equals(s)
                            || "loadAgent0".equals(s) || "ALLOW_ATTACH_SELF".equals(s)
                            || "JNI_GetCreatedJavaVMs".equals(s) || "Agent_OnAttach".equals(s))) {
                return true;
            }
        }
        return false;
    }

    private static boolean isAlwaysBlockedTamperMethod(ClassNode owner, MethodNode m) {
        if (owner == null || m == null) return false;
        if ("sun/reflect/MagicAccessorImpl".equals(owner.superName)
                || "jdk/internal/reflect/MagicAccessorImpl".equals(owner.superName)) {
            return true;
        }
        boolean hasAllowedModes = false;
        boolean usesLowLevelHandle = false;
        for (AbstractInsnNode insn : m.instructions) {
            if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s && "allowedModes".equals(s)) {
                hasAllowedModes = true;
            } else if (insn instanceof MethodInsnNode call && ("java/lang/invoke/MethodHandle".equals(call.owner)
                    || "java/lang/invoke/VarHandle".equals(call.owner)
                    || "java/lang/invoke/MethodHandles$Lookup".equals(call.owner)
                    || "sun/misc/Unsafe".equals(call.owner)
                    || "jdk/internal/misc/Unsafe".equals(call.owner))) {
                usesLowLevelHandle = true;
            }
            if (hasAllowedModes && usesLowLevelHandle) {
                return true;
            }
        }
        return false;
    }

    static boolean guardAlwaysBlockedTamper(ClassNode node) {
        if (node == null || isTrustedUnsafeCaller(node.name)) return false;
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)
                    || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() < 2) {
                continue;
            }
            if (isAlwaysBlockedTamperMethod(node, m)) {
                modified |= stubMethodDefaultReturn(m);
            }
        }
        if (modified) {
            LOGGER.info("Nocturne always-tamper guard stubbed targeted methods in class={}", node.name);
        }
        return modified;
    }

    private static boolean isTamperMethod(ClassNode owner, MethodNode m) {
        if ("cpw/mods/modlauncher/LaunchPluginHandler".equals(owner.superName)
                || isAlwaysBlockedTamperMethod(owner, m)) {
            return true;
        }
        boolean hasInternalUnsafe = false;
        boolean hasModuleConfig = false;
        boolean hasNameToModule = false;
        boolean hasModulesField = false;
        boolean hasCompletedLayers = false;
        boolean hasModuleLayerHandler = false;
        boolean hasTransformationServicesHandler = false;
        boolean hasServiceLookup = false;
        boolean hasLaunchPlugins = false;
        boolean hasPlugins = false;
        for (AbstractInsnNode insn : m.instructions) {
            if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Type t
                    && "java/lang/module/Configuration".equals(t.getInternalName())) {
                hasModuleConfig = true;
            } else if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s) {
                if ("jdk.internal.misc.Unsafe".equals(s) || "jdk/internal/misc/Unsafe".equals(s)) {
                    hasInternalUnsafe = true;
                } else if ("java.lang.module.Configuration".equals(s) || "java/lang/module/Configuration".equals(s)) {
                    hasModuleConfig = true;
                } else if ("nameToModule".equals(s)) {
                    hasNameToModule = true;
                } else if ("modules".equals(s)) {
                    hasModulesField = true;
                } else if ("completedLayers".equals(s)) {
                    hasCompletedLayers = true;
                } else if ("cpw.mods.modlauncher.ModuleLayerHandler".equals(s)
                        || "cpw/mods/modlauncher/ModuleLayerHandler".equals(s)
                        || "moduleLayerHandler".equals(s)) {
                    hasModuleLayerHandler = true;
                } else if ("transformationServicesHandler".equals(s)) {
                    hasTransformationServicesHandler = true;
                } else if ("serviceLookup".equals(s)) {
                    hasServiceLookup = true;
                } else if ("launchPlugins".equals(s)) {
                    hasLaunchPlugins = true;
                } else if ("plugins".equals(s)) {
                    hasPlugins = true;
                }
            }
        }
        return (hasInternalUnsafe && !hasModuleConfig && !hasCompletedLayers)
                || (hasTransformationServicesHandler && hasServiceLookup)
                || (hasLaunchPlugins && hasPlugins);
    }

    private static Set<String> collectInstrumentationFields(ClassNode node) {
        Set<String> flagged = new java.util.HashSet<>();
        if (node.fields != null) {
            for (FieldNode f : node.fields) {
                if (f.desc == null) continue;
                if (f.desc.contains("Ljava/lang/instrument/")
                        || "Ljava/lang/invoke/MethodHandle;".equals(f.desc)
                        || "Ljava/lang/invoke/VarHandle;".equals(f.desc)) {
                    flagged.add(f.name);
                    continue;
                }
                if ("J".equals(f.desc)) {
                    String lower = f.name.toLowerCase(java.util.Locale.ROOT);
                    if (lower.contains("agent") || lower.contains("ti")) {
                        flagged.add(f.name);
                    }
                }
            }
        }
        for (MethodNode m : node.methods) {
            if (!"<clinit>".equals(m.name)) continue;
            boolean seesInstrumentConst = false;
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                        && (s.contains("InstrumentationImpl") || s.contains("TransformerManager")
                                || "mNativeAgent".equals(s) || "getAllLoadedClasses0".equals(s))) {
                    seesInstrumentConst = true;
                }
                if (seesInstrumentConst && insn instanceof FieldInsnNode field
                        && (field.getOpcode() == PUTSTATIC || field.getOpcode() == PUTFIELD)
                        && field.owner.equals(node.name)) {
                    flagged.add(field.name);
                }
            }
        }
        return flagged;
    }

    static boolean guardDynamicInstrumentation(ClassNode node, boolean allowCombatHooks, boolean standardGuards) {
        if (!standardGuards || node == null || node.name == null
                || node.name.startsWith("net/minecraft/")
                || node.name.startsWith("net/minecraftforge/")
                || node.name.startsWith("com/mojang/")
                || node.name.startsWith("scorn/noc/")
                || node.name.startsWith("scorn/noc/runtime/")) {
            return false;
        }
        boolean controllerClass = node.interfaces != null
                && node.interfaces.contains("java/lang/instrument/ClassFileTransformer");
        boolean dynamicLoaderClass = false;
        if (!controllerClass && node.fields != null) {
            for (FieldNode f : node.fields) {
                if (f.desc != null && (f.desc.contains("Ljava/lang/instrument/Instrumentation;")
                        || f.desc.contains("Ljava/lang/instrument/ClassFileTransformer;"))) {
                    controllerClass = true;
                    break;
                }
            }
        }
        for (MethodNode m : node.methods) {
            if (m.desc != null && (m.desc.contains("Ljava/lang/instrument/Instrumentation;")
                    || m.desc.contains("Ljava/lang/instrument/ClassFileTransformer;"))) {
                controllerClass = true;
                break;
            }
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s) {
                    if ("Agent-Class".equals(s) || "Can-Retransform-Classes".equals(s)
                            || "Can-Redefine-Classes".equals(s)
                            || s.contains("InstrumentationImpl")
                            || s.contains("TransformerManager")
                            || "getAllLoadedClasses0".equals(s)
                            || "loadAgent0".equals(s)
                            || "ALLOW_ATTACH_SELF".equals(s)
                            || "JNI_GetCreatedJavaVMs".equals(s)
                            || "Agent_OnAttach".equals(s)) {
                        controllerClass = true;
                        break;
                    }
                    if ("defineClass0".equals(s) || "defineClass1".equals(s) || "defineClass2".equals(s)
                            || "defineHiddenClass".equals(s) || "defineHiddenClassWithClassData".equals(s)) {
                        dynamicLoaderClass = true;
                    }
                } else if (insn instanceof MethodInsnNode call) {
                    if ("java/lang/instrument/Instrumentation".equals(call.owner)
                            || "sun/instrument/InstrumentationImpl".equals(call.owner)) {
                        controllerClass = true;
                        break;
                    }
                    if (("defineClass".equals(call.name) || "defineHiddenClass".equals(call.name)
                            || "defineHiddenClassWithClassData".equals(call.name))
                            && ("java/lang/invoke/MethodHandles$Lookup".equals(call.owner)
                                    || "sun/misc/Unsafe".equals(call.owner)
                                    || "jdk/internal/misc/Unsafe".equals(call.owner))) {
                        dynamicLoaderClass = true;
                    }
                } else if (insn instanceof TypeInsnNode type
                        && ("java/lang/instrument/Instrumentation".equals(type.desc)
                                || "sun/instrument/InstrumentationImpl".equals(type.desc))) {
                    controllerClass = true;
                    break;
                }
            }
            if (controllerClass) break;
        }
        if (controllerClass) {
            boolean modified = false;
            boolean isCft = node.interfaces != null
                    && node.interfaces.contains("java/lang/instrument/ClassFileTransformer");
            Set<String> flaggedFields = collectInstrumentationFields(node);
            Set<MethodNode> toStub = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
            Set<String> stubKeys = new java.util.HashSet<>();
            for (MethodNode m : node.methods) {
                if ("<init>".equals(m.name) || "<clinit>".equals(m.name)
                        || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() < 2) {
                    continue;
                }
                if (isInstrumentationMethod(m, isCft, flaggedFields) || isTamperMethod(node, m)) {
                    toStub.add(m);
                    stubKeys.add(m.name + m.desc);
                }
            }
            // Fixed-point propagation: stub controller helpers that delegate into flagged methods so partial
            // stubbing never invokes half-initialized native handles (e.g. InstrumentationImpl with agent == 0).
            boolean added;
            do {
                added = false;
                for (MethodNode m : node.methods) {
                    if (toStub.contains(m) || "<init>".equals(m.name) || "<clinit>".equals(m.name)
                            || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() < 2) {
                        continue;
                    }
                    for (AbstractInsnNode insn : m.instructions) {
                        if (insn instanceof MethodInsnNode call && call.owner.equals(node.name)
                                && stubKeys.contains(call.name + call.desc)) {
                            toStub.add(m);
                            stubKeys.add(m.name + m.desc);
                            added = true;
                            break;
                        }
                    }
                }
            } while (added);
            for (MethodNode m : node.methods) {
                if (toStub.contains(m)) {
                    modified |= stubMethodDefaultReturn(m);
                } else if ("<clinit>".equals(m.name)
                        && (m.access & (ACC_ABSTRACT | ACC_NATIVE)) == 0
                        && (isInstrumentationMethod(m, isCft, flaggedFields) || isTamperMethod(node, m))) {
                    modified |= wrapClinitCatchThrowable(m);
                }
            }
            if (modified) {
                LOGGER.info("Nocturne instrumentation guard stubbed targeted methods in class={}", node.name);
            }
            return modified;
        }
        boolean tamperModified = false;
        for (MethodNode m : node.methods) {
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)
                    || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() < 2) {
                continue;
            }
            if (isTamperMethod(node, m)) {
                tamperModified |= stubMethodDefaultReturn(m);
            }
        }
        if (tamperModified) {
            LOGGER.info("Nocturne tamper guard stubbed targeted methods in class={}", node.name);
        }
        if (!allowCombatHooks || !dynamicLoaderClass) {
            return tamperModified;
        }
        boolean wrapped = false;
        for (MethodNode m : node.methods) {
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)
                    || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) {
                continue;
            }
            wrapped |= wrapDynamicDefineCallSites(m);
            if (m.desc == null || !m.desc.contains("[B")
                    || NocTransformerSupport.startsWithCall(m, HOOKS, "sanitizeClassBytes", "([B)[B")) {
                continue;
            }
            Type[] args = Type.getArgumentTypes(m.desc);
            int slot = (m.access & ACC_STATIC) == 0 ? 1 : 0;
            InsnList head = new InsnList();
            for (Type arg : args) {
                if (arg.getSort() == Type.ARRAY && "[B".equals(arg.getDescriptor())) {
                    NocTransformerSupport.append(head, new VarInsnNode(ALOAD, slot),
                            NocTransformerSupport.invoke(HOOKS, "sanitizeClassBytes", "([B)[B"),
                            new VarInsnNode(ASTORE, slot));
                }
                slot += arg.getSize();
            }
            if (head.size() > 0) {
                m.instructions.insert(head);
                wrapped = true;
            }
        }
        if (wrapped) {
            LOGGER.info("Nocturne dynamic loader guard wrapped class={}", node.name);
        }
        return wrapped || tamperModified;
    }

    private static boolean wrapClinitCatchThrowable(MethodNode clinit) {
        if (clinit == null || clinit.instructions == null || clinit.instructions.size() == 0) {
            return false;
        }
        if (clinit.tryCatchBlocks != null) {
            for (TryCatchBlockNode tcb : clinit.tryCatchBlocks) {
                if (!"java/lang/Throwable".equals(tcb.type) || tcb.handler == null) {
                    continue;
                }
                AbstractInsnNode first = tcb.handler.getNext();
                while (first != null && first.getOpcode() < 0) {
                    first = first.getNext();
                }
                if (first != null && first.getOpcode() == POP) {
                    AbstractInsnNode second = first.getNext();
                    while (second != null && second.getOpcode() < 0) {
                        second = second.getNext();
                    }
                    if (second != null && second.getOpcode() == RETURN) {
                        return false;
                    }
                }
            }
        }
        LabelNode tryStart = new LabelNode();
        LabelNode tryEnd = new LabelNode();
        LabelNode catchHandler = new LabelNode();
        clinit.instructions.insert(tryStart);
        NocTransformerSupport.append(clinit.instructions,
                tryEnd,
                catchHandler,
                new FrameNode(F_FULL, 0, new Object[0], 1, new Object[]{"java/lang/Throwable"}),
                new InsnNode(POP),
                new InsnNode(RETURN));
        if (clinit.tryCatchBlocks == null) {
            clinit.tryCatchBlocks = new ArrayList<>();
        }
        clinit.tryCatchBlocks.add(new TryCatchBlockNode(tryStart, tryEnd, catchHandler, "java/lang/Throwable"));
        return true;
    }

    private static boolean stubMethodDefaultReturn(MethodNode m) {
        if (m == null || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) {
            return false;
        }
        m.instructions.clear();
        m.tryCatchBlocks = new ArrayList<>();
        m.localVariables = null;
        m.visibleLocalVariableAnnotations = null;
        m.invisibleLocalVariableAnnotations = null;
        Type ret = Type.getReturnType(m.desc);
        switch (ret.getSort()) {
            case Type.VOID -> m.instructions.add(new InsnNode(RETURN));
            case Type.BOOLEAN, Type.BYTE, Type.CHAR, Type.SHORT, Type.INT -> {
                m.instructions.add(new InsnNode(ICONST_0));
                m.instructions.add(new InsnNode(IRETURN));
            }
            case Type.LONG -> {
                m.instructions.add(new InsnNode(LCONST_0));
                m.instructions.add(new InsnNode(LRETURN));
            }
            case Type.FLOAT -> {
                m.instructions.add(new InsnNode(FCONST_0));
                m.instructions.add(new InsnNode(FRETURN));
            }
            case Type.DOUBLE -> {
                m.instructions.add(new InsnNode(DCONST_0));
                m.instructions.add(new InsnNode(DRETURN));
            }
            case Type.ARRAY -> {
                int dims = ret.getDimensions();
                for (int i = 0; i < dims; i++) {
                    m.instructions.add(new InsnNode(ICONST_0));
                }
                if (dims == 1) {
                    Type elem = ret.getElementType();
                    int primitiveType = switch (elem.getSort()) {
                        case Type.BOOLEAN -> T_BOOLEAN;
                        case Type.CHAR -> T_CHAR;
                        case Type.FLOAT -> T_FLOAT;
                        case Type.DOUBLE -> T_DOUBLE;
                        case Type.BYTE -> T_BYTE;
                        case Type.SHORT -> T_SHORT;
                        case Type.INT -> T_INT;
                        case Type.LONG -> T_LONG;
                        default -> -1;
                    };
                    if (primitiveType != -1) {
                        m.instructions.add(new IntInsnNode(NEWARRAY, primitiveType));
                    } else {
                        m.instructions.add(new TypeInsnNode(ANEWARRAY, elem.getInternalName()));
                    }
                } else {
                    m.instructions.add(new MultiANewArrayInsnNode(ret.getDescriptor(), dims));
                }
                m.instructions.add(new InsnNode(ARETURN));
            }
            default -> {
                String desc = ret.getDescriptor();
                if ("Ljava/util/Set;".equals(desc)) {
                    m.instructions.add(new MethodInsnNode(INVOKESTATIC, "java/util/Collections",
                            "emptySet", "()Ljava/util/Set;", false));
                } else if ("Ljava/util/List;".equals(desc) || "Ljava/util/Collection;".equals(desc)
                        || "Ljava/lang/Iterable;".equals(desc)) {
                    m.instructions.add(new MethodInsnNode(INVOKESTATIC, "java/util/Collections",
                            "emptyList", "()Ljava/util/List;", false));
                } else if ("Ljava/util/Map;".equals(desc)) {
                    m.instructions.add(new MethodInsnNode(INVOKESTATIC, "java/util/Collections",
                            "emptyMap", "()Ljava/util/Map;", false));
                } else if ("Ljava/util/Iterator;".equals(desc)) {
                    m.instructions.add(new MethodInsnNode(INVOKESTATIC, "java/util/Collections",
                            "emptyIterator", "()Ljava/util/Iterator;", false));
                } else if ("Ljava/util/Optional;".equals(desc)) {
                    m.instructions.add(new MethodInsnNode(INVOKESTATIC, "java/util/Optional",
                            "empty", "()Ljava/util/Optional;", false));
                } else if ("Ljava/util/stream/Stream;".equals(desc)) {
                    m.instructions.add(new MethodInsnNode(INVOKESTATIC, "java/util/stream/Stream",
                            "empty", "()Ljava/util/stream/Stream;", false));
                } else if ("Ljava/lang/String;".equals(desc)) {
                    m.instructions.add(new LdcInsnNode(""));
                } else if ("Lnet/minecraft/network/chat/Component;".equals(desc)
                        || "Lnet/minecraft/network/chat/MutableComponent;".equals(desc)) {
                    m.instructions.add(new MethodInsnNode(INVOKESTATIC, NocTransformerSupport.HOOKS,
                            "emptyComponent", "()Lnet/minecraft/network/chat/MutableComponent;", false));
                } else {
                    m.instructions.add(new InsnNode(ACONST_NULL));
                }
                m.instructions.add(new InsnNode(ARETURN));
            }
        }
        return true;
    }

    private static boolean isPreservedIdentityMethod(String name) {
        return "<init>".equals(name) || "<clinit>".equals(name)
                || "equals".equals(name) || "hashCode".equals(name)
                || "toString".equals(name) || "clone".equals(name) || "finalize".equals(name)
                || "getId".equals(name) || "m_19879_".equals(name)
                || "getUUID".equals(name) || "m_20148_".equals(name)
                || "getStringUUID".equals(name) || "m_20149_".equals(name)
                || "level".equals(name) || "m_9236_".equals(name)
                || "getType".equals(name) || "m_6095_".equals(name)
                || "getRemovalReason".equals(name) || "m_146911_".equals(name)
                || "position".equals(name) || "m_20182_".equals(name)
                || "getBoundingBox".equals(name) || "m_20191_".equals(name)
                || "getEntityData".equals(name) || "m_20088_".equals(name)
                || "getName".equals(name) || "m_7755_".equals(name)
                || "getDisplayName".equals(name) || "m_5446_".equals(name);
    }

    private static boolean stubDeadQueryTrue(MethodNode m) {
        if (m == null || !"()Z".equals(m.desc) || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) {
            return false;
        }
        m.instructions.clear();
        m.tryCatchBlocks = new ArrayList<>();
        m.localVariables = null;
        m.visibleLocalVariableAnnotations = null;
        m.invisibleLocalVariableAnnotations = null;
        m.instructions.add(new InsnNode(ICONST_1));
        m.instructions.add(new InsnNode(IRETURN));
        return true;
    }

    static byte[] neutralizeLoadedClass(byte[] source, String targetMethodName, String targetMethodDesc) {
        if (source == null || source.length < 16) return null;
        ClassNode node = new ClassNode();
        new ClassReader(source).accept(node, 0);
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if ((m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() < 2) {
                continue;
            }
            if (targetMethodName != null) {
                if (!targetMethodName.equals(m.name)
                        || (targetMethodDesc != null && !targetMethodDesc.equals(m.desc))) {
                    continue;
                }
                if ("<init>".equals(m.name) || "<clinit>".equals(m.name)) continue;
            } else if (isPreservedIdentityMethod(m.name)) {
                continue;
            }
            if ("isRemoved".equals(m.name) || "m_213877_".equals(m.name)
                    || "isDeadOrDying".equals(m.name) || "m_21224_".equals(m.name)) {
                modified |= stubDeadQueryTrue(m);
            } else {
                modified |= stubMethodDefaultReturn(m);
            }
        }
        if (!modified) return null;
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        node.accept(writer);
        return writer.toByteArray();
    }

    private static boolean wrapDynamicDefineCallSites(MethodNode m) {
        if (m == null || m.instructions == null || m.instructions.size() == 0) return false;
        boolean modified = false;
        int nextLocal = -1;
        for (AbstractInsnNode insn : m.instructions.toArray()) {
            if (!(insn instanceof MethodInsnNode call)) continue;
            AbstractInsnNode prev = insn.getPrevious();
            while (prev != null && prev.getOpcode() < 0) prev = prev.getPrevious();
            if ("java/lang/invoke/MethodHandles$Lookup".equals(call.owner)
                    && "defineClass".equals(call.name) && "([B)Ljava/lang/Class;".equals(call.desc)) {
                if (prev != null && NocTransformerSupport.calls(prev, HOOKS, "sanitizeClassBytes", "([B)[B")) {
                    continue;
                }
                m.instructions.insertBefore(insn, NocTransformerSupport.invoke(HOOKS, "sanitizeClassBytes", "([B)[B"));
                modified = true;
            } else if ("java/lang/invoke/MethodHandles$Lookup".equals(call.owner)
                    && "defineHiddenClass".equals(call.name) && call.desc != null && call.desc.startsWith("([BZ")) {
                if (nextLocal < 0) nextLocal = NocTransformerSupport.computeMaxLocalSlot(m);
                InsnList patch = new InsnList();
                NocTransformerSupport.append(patch,
                        new VarInsnNode(ASTORE, nextLocal),
                        new VarInsnNode(ISTORE, nextLocal + 1),
                        NocTransformerSupport.invoke(HOOKS, "sanitizeClassBytes", "([B)[B"),
                        new VarInsnNode(ILOAD, nextLocal + 1),
                        new VarInsnNode(ALOAD, nextLocal));
                m.instructions.insertBefore(insn, patch);
                nextLocal += 2;
                m.maxLocals = Math.max(m.maxLocals, nextLocal);
                modified = true;
            } else if ("java/lang/invoke/MethodHandles$Lookup".equals(call.owner)
                    && "defineHiddenClassWithClassData".equals(call.name)
                    && call.desc != null && call.desc.startsWith("([BLjava/lang/Object;Z")) {
                if (nextLocal < 0) nextLocal = NocTransformerSupport.computeMaxLocalSlot(m);
                InsnList patch = new InsnList();
                NocTransformerSupport.append(patch,
                        new VarInsnNode(ASTORE, nextLocal),
                        new VarInsnNode(ISTORE, nextLocal + 1),
                        new VarInsnNode(ASTORE, nextLocal + 2),
                        NocTransformerSupport.invoke(HOOKS, "sanitizeClassBytes", "([B)[B"),
                        new VarInsnNode(ALOAD, nextLocal + 2),
                        new VarInsnNode(ILOAD, nextLocal + 1),
                        new VarInsnNode(ALOAD, nextLocal));
                m.instructions.insertBefore(insn, patch);
                nextLocal += 3;
                m.maxLocals = Math.max(m.maxLocals, nextLocal);
                modified = true;
            } else if ("java/lang/reflect/Method".equals(call.owner) && "invoke".equals(call.name)
                    && "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;".equals(call.desc)) {
                if (prev != null && NocTransformerSupport.calls(prev, HOOKS, "sanitizeReflectiveDefineArgs",
                        "([Ljava/lang/Object;)[Ljava/lang/Object;")) {
                    continue;
                }
                m.instructions.insertBefore(insn, NocTransformerSupport.invoke(
                        HOOKS, "sanitizeReflectiveDefineArgs", "([Ljava/lang/Object;)[Ljava/lang/Object;"));
                modified = true;
            }
        }
        return modified;
    }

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
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if (NocTransformerSupport.hasLdc(method, "sun.instrument.InstrumentationImpl")) return false;
        int base = Math.max(method.maxLocals, 2);
        int lenVar = base;
        int keptVar = base + 1;
        int idxVar = base + 2;
        int clsVar = base + 3;
        int nameVar = base + 4;
        int outVar = base + 5;
        int outIdxVar = base + 6;

        LabelNode allowLabel = new LabelNode();
        LabelNode loop1 = new LabelNode();
        LabelNode incKept1 = new LabelNode();
        LabelNode next1 = new LabelNode();
        LabelNode afterLoop1 = new LabelNode();
        LabelNode loop2 = new LabelNode();
        LabelNode copyNull2 = new LabelNode();
        LabelNode copyCls2 = new LabelNode();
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
                new VarInsnNode(ASTORE, clsVar),
                new VarInsnNode(ALOAD, clsVar),
                new JumpInsnNode(IFNULL, incKept1),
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
        String[] protectedJdk = new String[]{
                "java.lang.ProcessImpl",
                "sun.instrument.InstrumentationImpl",
                "java.lang.Runtime",
                "java.lang.Thread"
        };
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
        LabelNode loop2Start = new LabelNode();
        NocTransformerSupport.append(prefix2,
                new VarInsnNode(ILOAD, keptVar),
                new TypeInsnNode(ANEWARRAY, "java/lang/Class"),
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
                new VarInsnNode(ASTORE, clsVar),
                new VarInsnNode(ALOAD, clsVar),
                new JumpInsnNode(IFNULL, copyNull2),
                new VarInsnNode(ALOAD, clsVar),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Class", "getName", "()Ljava/lang/String;", false),
                new VarInsnNode(ASTORE, nameVar),
                new VarInsnNode(ALOAD, nameVar),
                new LdcInsnNode("scorn.noc.runtime.NocStandardPlugin$RetransformCanary"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                new JumpInsnNode(IFNE, copyCls2),
                new VarInsnNode(ALOAD, nameVar),
                new LdcInsnNode("scorn.noc.launch.NocStandardPlugin$RetransformCanary"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                new JumpInsnNode(IFNE, copyCls2),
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
                new JumpInsnNode(GOTO, copyCls2),
                copyNull2,
                new VarInsnNode(ALOAD, outVar),
                new VarInsnNode(ILOAD, outIdxVar),
                new InsnNode(ACONST_NULL),
                new InsnNode(AASTORE),
                new IincInsnNode(outIdxVar, 1),
                new JumpInsnNode(GOTO, next2),
                copyCls2,
                new VarInsnNode(ALOAD, outVar),
                new VarInsnNode(ILOAD, outIdxVar),
                new VarInsnNode(ALOAD, clsVar),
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
                    new InsnNode(ICONST_4),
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
