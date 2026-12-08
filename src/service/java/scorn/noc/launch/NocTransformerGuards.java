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
                    "render", "m_114384_", "shouldRender", "m_114397_", "getRenderer", "m_114382_",
                    "distanceToSqr", "m_114471_", "m_114378_")),
            Map.entry("net/minecraft/client/renderer/entity/LivingEntityRenderer", Set.of(
                    "render", "m_7392_")),
            Map.entry("net/minecraft/client/gui/Gui", Set.of(
                    "render", "m_280652_", "renderHearts", "m_168688_")),
            Map.entry("net/minecraft/world/item/ItemStack", Set.of(
                    "getUseAnimation", "m_41780_", "getUseDuration", "m_41779_", "use", "m_41682_",
                    "releaseUsing", "m_41674_", "finishUsingItem", "m_41671_",
                    "useOn", "m_41661_", "interactLivingEntity", "m_41647_",
                    "hurtEnemy", "m_41640_", "inventoryTick", "m_41666_")),
            Map.entry("net/minecraft/client/renderer/ItemInHandRenderer", Set.of(
                    "renderArmWithItem", "m_109371_")),
            Map.entry("net/minecraft/client/renderer/entity/player/PlayerRenderer", Set.of(
                    "getArmPose", "m_117794_"))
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

    private static boolean hasSuspiciousCoreTargetBody(
            ClassNode node, Set<String> targetMethods, Set<String> disarmedPrefixes) {
        if (node == null || node.methods == null || targetMethods == null || targetMethods.isEmpty()) {
            return false;
        }
        for (MethodNode target : node.methods) {
            if (!targetMethods.contains(target.name) || target.instructions == null) {
                continue;
            }
            AbstractInsnNode first = NocTransformerSupport.opcode(target.instructions.getFirst(), true);
            if (first == null) {
                continue;
            }
            if (first.getOpcode() == RETURN) {
                return true;
            }
            if ((first.getOpcode() >= ICONST_M1 && first.getOpcode() <= ICONST_5)
                    || first.getOpcode() == ACONST_NULL || first.getOpcode() == FCONST_0
                    || first.getOpcode() == FCONST_1 || first.getOpcode() == FCONST_2) {
                AbstractInsnNode second = NocTransformerSupport.opcode(first.getNext(), true);
                if (second != null && (second.getOpcode() == IRETURN
                        || second.getOpcode() == FRETURN || second.getOpcode() == ARETURN)) {
                    return true;
                }
            }
            if (!disarmedPrefixes.isEmpty() && referencesDisarmedPrefix(target, disarmedPrefixes)) {
                return true;
            }
            if (countEffectiveOpcodes(target) <= 10) {
                for (AbstractInsnNode insn : target.instructions) {
                    if (insn instanceof MethodInsnNode mi && !isProtectedRewriteOwner(mi.owner)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    static void restoreStubbedCoreBodies(ClassNode node, byte[] firstLoad, Set<String> targetMethods) {
        if (targetMethods == null || targetMethods.isEmpty()) return;
        Set<String> disarmedPrefixes = readDisarmedInternalPrefixes();
        if (firstLoad == null) {
            if (!hasSuspiciousCoreTargetBody(node, targetMethods, disarmedPrefixes)) {
                return;
            }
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

    static boolean guardForeignUnsafeCalls(ClassNode node) {
        return NocTransformerForeignGuards.guardForeignUnsafeCalls(node);
    }

    static boolean guardForeignInventoryMutations(ClassNode node) {
        return NocTransformerForeignGuards.guardForeignInventoryMutations(node);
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
        if (node == null || NocTransformerForeignGuards.isTrustedUnsafeCaller(node.name)) return false;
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
        boolean hasModsPath = false;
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
                } else if ("/mods/".equals(s)) {
                    hasModsPath = true;
                }
            }
        }
        return (hasInternalUnsafe && !hasModuleConfig && !hasCompletedLayers)
                || (hasModuleConfig && hasNameToModule && hasModulesField && hasCompletedLayers && hasModsPath)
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
        return NocTransformerJdkGuards.guardJdkClass(name, source, guardExit, blockAttach, postTransformPropKey);
    }

}
