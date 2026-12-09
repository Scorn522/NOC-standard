package scorn.noc.launch;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;

final class NocTransformerSupport implements Opcodes {
    static final String NOC = "scorn/noc/";
    static final String HOOKS = NOC + "CombatHooks";
    static final String HOLDER = NOC + "HolderGuard";
    static final String ENTITY = "Lnet/minecraft/world/entity/Entity;";
    static final String ACCESS = "Lnet/minecraft/world/level/entity/EntityAccess;";
    static final String SERVER_LEVEL = "(Lnet/minecraft/server/level/ServerLevel;)V";
    static final String ENTITY_DATA_ACCESSOR_DESC = "Lnet/minecraft/network/syncher/EntityDataAccessor;";
    static final String HEALTH_BRIDGE_METHOD = "noc$syncHealthBridge";

    static final ConcurrentHashMap<String, Boolean> ENTITY_HIERARCHY = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, Boolean> BOSS_EVENT_HIERARCHY = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, Boolean> LEVEL_HIERARCHY = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, Boolean> GETTER_HIERARCHY = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, Boolean> SECTION_STORAGE_HIERARCHY = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, String> SUPER_NAME_CACHE = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, Set<String>> HEALTH_DELEGATES_BY_OWNER = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, List<FieldRefSpec>> HEALTH_ACCESSORS_BY_OWNER = new ConcurrentHashMap<>();
    static final ConcurrentHashMap<String, List<FieldRefSpec>> HEALTH_FIELDS_BY_OWNER = new ConcurrentHashMap<>();
    static final Set<String> HEALTH_BRIDGE_OWNERS = ConcurrentHashMap.newKeySet();

    static {
        for (String base : new String[]{
                "net/minecraft/world/entity/Entity",
                "net/minecraft/world/entity/LivingEntity",
                "net/minecraft/world/entity/Mob",
                "net/minecraft/world/entity/PathfinderMob",
                "net/minecraft/world/entity/AgeableMob",
                "net/minecraft/world/entity/TamableAnimal",
                "net/minecraft/world/entity/FlyingMob",
                "net/minecraft/world/entity/animal/Animal",
                "net/minecraft/world/entity/animal/Pig",
                "net/minecraft/world/entity/monster/Monster",
                "net/minecraft/world/entity/projectile/Projectile",
                "net/minecraft/world/entity/projectile/ThrowableProjectile",
                "net/minecraft/world/entity/projectile/AbstractArrow",
                "net/minecraft/world/entity/item/ItemEntity",
                "net/minecraft/world/entity/player/Player",
                "net/minecraft/client/player/AbstractClientPlayer",
                "net/minecraft/client/player/LocalPlayer",
                "net/minecraft/server/level/ServerPlayer"
        }) {
            ENTITY_HIERARCHY.put(base, Boolean.TRUE);
        }
    }

    static final class FieldRefSpec {
        private final String owner;
        private final String name;
        private final String desc;

        FieldRefSpec(String owner, String name, String desc) {
            this.owner = owner;
            this.name = name;
            this.desc = desc;
        }

        String owner() { return owner; }
        String name() { return name; }
        String desc() { return desc; }

        String key() {
            return owner + "." + name + ":" + desc;
        }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof FieldRefSpec other
                    && java.util.Objects.equals(owner, other.owner)
                    && java.util.Objects.equals(name, other.name)
                    && java.util.Objects.equals(desc, other.desc));
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(owner, name, desc);
        }
    }

    static final class SafeClassWriter extends ClassWriter {
        SafeClassWriter(ClassReader reader, int flags) {
            super(reader, flags);
        }

        @Override
        protected String getCommonSuperClass(String type1, String type2) {
            try {
                Class<?> class1 = Class.forName(type1.replace('/', '.'), false, null);
                Class<?> class2 = Class.forName(type2.replace('/', '.'), false, null);
                if (class1.isAssignableFrom(class2)) return type1;
                if (class2.isAssignableFrom(class1)) return type2;
                if (class1.isInterface() || class2.isInterface()) return "java/lang/Object";
                do {
                    class1 = class1.getSuperclass();
                } while (class1 != null && !class1.isAssignableFrom(class2));
                return class1 == null ? "java/lang/Object" : class1.getName().replace('.', '/');
            } catch (Throwable ignored) {
                return "java/lang/Object";
            }
        }
    }

    private NocTransformerSupport() {}

    static MethodNode optionalMethod(ClassNode node, String official, String srg, String descriptor) {
        for (MethodNode method : node.methods) {
            if ((method.access & (ACC_ABSTRACT | ACC_NATIVE)) == 0 && method.instructions.size() > 0
                    && method.desc.equals(descriptor) && (method.name.equals(srg) || method.name.equals(official))) {
                return method;
            }
        }
        return null;
    }

    static MethodNode method(ClassNode node, String official, String srg, String descriptor) {
        MethodNode found = optionalMethod(node, official, srg, descriptor);
        if (found != null) return found;
        throw new IllegalStateException("Missing Nocturne ASM target " + node.name + "." + srg + descriptor);
    }

    static boolean isEntityHierarchy(String internalName, String superName) {
        if (internalName == null) return false;
        Boolean cached = ENTITY_HIERARCHY.get(internalName);
        if (cached != null) return cached.booleanValue();
        if (isPreScannedSubclassOf(internalName, Set.of("net/minecraft/world/entity/Entity"))) {
            ENTITY_HIERARCHY.putIfAbsent(internalName, Boolean.TRUE);
            return true;
        }
        List<String> chain = new ArrayList<>();
        chain.add(internalName);
        String cur = superName;
        Boolean resolved = null;
        ClassLoader ctxLoader = Thread.currentThread().getContextClassLoader();
        ClassLoader selfLoader = NocTransformerSupport.class.getClassLoader();
        for (int depth = 0; depth < 24 && cur != null; depth++) {
            Boolean known = ENTITY_HIERARCHY.get(cur);
            if (known != null) {
                resolved = known;
                break;
            }
            if ("java/lang/Object".equals(cur) || cur.startsWith("java/") || cur.startsWith("javax/")
                    || cur.startsWith("net/minecraft/client/gui/")) {
                resolved = Boolean.FALSE;
                break;
            }
            chain.add(cur);
            cur = readSuperName(cur, ctxLoader, selfLoader);
        }
        if (resolved != null) {
            for (String cls : chain) {
                ENTITY_HIERARCHY.putIfAbsent(cls, resolved);
            }
            return resolved.booleanValue();
        }
        return false;
    }

    static boolean isPreScannedSubclassOf(String internalName, Set<String> roots) {
        if (internalName == null || roots == null || roots.isEmpty()) return false;
        Object raw = System.getProperties().get("scorn.noc.launch.modChildren");
        if (!(raw instanceof Map<?, ?> childrenMap)) return false;
        java.util.HashSet<String> visited = new java.util.HashSet<>(roots);
        List<String> queue = new ArrayList<>(roots);
        for (int i = 0; i < queue.size(); i++) {
            Object kids = childrenMap.get(queue.get(i));
            if (!(kids instanceof Set<?> set)) continue;
            for (Object ko : set) {
                if (!(ko instanceof String child)) continue;
                if (internalName.equals(child)) return true;
                if (visited.add(child)) queue.add(child);
            }
        }
        return false;
    }

    static boolean isClassHierarchy(
            String internalName,
            String superName,
            ConcurrentHashMap<String, Boolean> cache,
            Set<String> roots) {
        if (internalName == null || !isCustomNonVanillaEntity(internalName)) {
            return false;
        }
        Boolean cached = cache.get(internalName);
        if (cached != null) return cached.booleanValue();
        if (isPreScannedSubclassOf(internalName, roots)) {
            cache.putIfAbsent(internalName, Boolean.TRUE);
            return true;
        }
        if (superName == null) return false;
        List<String> chain = new ArrayList<>();
        chain.add(internalName);
        String cur = superName;
        Boolean resolved = null;
        ClassLoader ctxLoader = Thread.currentThread().getContextClassLoader();
        ClassLoader selfLoader = NocTransformerSupport.class.getClassLoader();
        for (int depth = 0; depth < 16 && cur != null; depth++) {
            if (roots.contains(cur)) {
                resolved = Boolean.TRUE;
                break;
            }
            Boolean known = cache.get(cur);
            if (known != null) {
                resolved = known;
                break;
            }
            if ("java/lang/Object".equals(cur) || cur.startsWith("java/") || cur.startsWith("net/minecraft/")) {
                resolved = Boolean.FALSE;
                break;
            }
            chain.add(cur);
            cur = readSuperName(cur, ctxLoader, selfLoader);
        }
        if (resolved != null) {
            for (String cls : chain) {
                cache.putIfAbsent(cls, resolved);
            }
            return resolved.booleanValue();
        }
        return false;
    }

    static boolean isLevelGetterHierarchy(ClassNode node) {
        if (node == null || !isCustomNonVanillaEntity(node.name)) return false;
        if (node.interfaces != null && node.interfaces.contains("net/minecraft/world/level/entity/LevelEntityGetter")) {
            GETTER_HIERARCHY.putIfAbsent(node.name, Boolean.TRUE);
            return true;
        }
        return isClassHierarchy(node.name, node.superName, GETTER_HIERARCHY,
                Set.of("net/minecraft/world/level/entity/LevelEntityGetter",
                        "net/minecraft/world/level/entity/LevelEntityGetterAdapter"));
    }

    static boolean isSectionStorageHierarchy(ClassNode node) {
        if (node == null || !isCustomNonVanillaEntity(node.name)) return false;
        return isClassHierarchy(node.name, node.superName, SECTION_STORAGE_HIERARCHY,
                Set.of("net/minecraft/world/level/entity/EntitySectionStorage"));
    }

    static boolean isLevelHierarchy(String internalName, String superName) {
        return isClassHierarchy(internalName, superName, LEVEL_HIERARCHY,
                Set.of("net/minecraft/server/level/ServerLevel",
                        "net/minecraft/client/multiplayer/ClientLevel",
                        "net/minecraft/world/level/Level"));
    }

    static String readSuperName(String internalName, ClassLoader primary, ClassLoader fallback) {
        String cachedSuper = SUPER_NAME_CACHE.get(internalName);
        if (cachedSuper != null) {
            return cachedSuper;
        }
        String resource = internalName + ".class";
        for (ClassLoader loader : new ClassLoader[]{primary, fallback}) {
            if (loader == null) continue;
            try (InputStream in = loader.getResourceAsStream(resource)) {
                if (in != null) {
                    String resolved = new ClassReader(in).getSuperName();
                    if (resolved != null) {
                        SUPER_NAME_CACHE.putIfAbsent(internalName, resolved);
                    }
                    return resolved;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    static boolean isCustomNonVanillaEntity(String internalName) {
        return internalName != null
                && !internalName.startsWith("net/minecraft/")
                && !internalName.startsWith("net/minecraftforge/")
                && !internalName.startsWith("com/mojang/")
                && !internalName.startsWith("scorn/noc/")
                && !internalName.startsWith("java/")
                && !internalName.startsWith("javax/");
    }

    static boolean isBossEventSubclass(String internalName, String superName) {
        return isClassHierarchy(internalName, superName, BOSS_EVENT_HIERARCHY,
                Set.of("net/minecraft/world/BossEvent",
                        "net/minecraft/server/level/ServerBossEvent"));
    }

    static boolean guardDirectScreenAccess(ClassNode node) {
        boolean changed = false;
        String screenDesc = "Lnet/minecraft/client/gui/screens/Screen;";
        String mcName = "net/minecraft/client/Minecraft";
        for (MethodNode method : node.methods) {
            boolean hasPutScreen = false;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn.getOpcode() == PUTFIELD && insn instanceof FieldInsnNode field
                        && field.owner.equals(mcName)
                        && (field.name.equals("f_91080_") || field.name.equals("screen"))
                        && field.desc.equals(screenDesc)) {
                    method.instructions.set(insn, invoke(NOC + "ClientCombat", "directSetScreen",
                            "(L" + mcName + ";" + screenDesc + ")V"));
                    hasPutScreen = true;
                    changed = true;
                }
            }
            if (hasPutScreen && method.desc.startsWith("(" + screenDesc) && method.desc.endsWith(")V")) {
                int slot = (method.access & ACC_STATIC) != 0 ? 0 : 1;
                guardOn(method, NOC + "ClientCombat", null, "guardSetScreen",
                        "(" + screenDesc + ")Z", RETURN, new VarInsnNode(ALOAD, slot));
            }
        }
        return changed;
    }

    static void wrapMainThreadExceptionShield(ClassNode owner, MethodNode method) {
        if (method == null || method.instructions.size() == 0) return;
        for (AbstractInsnNode insn : method.instructions) {
            if (calls(insn, HOOKS, "guardMainThreadThrowable", "(Ljava/lang/Throwable;)Z")) {
                return;
            }
        }
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        LabelNode rethrow = new LabelNode();
        method.instructions.insert(start);
        InsnList tail = new InsnList();
        tail.add(end);
        tail.add(handler);
        tail.add(new FrameNode(F_FULL, 1, new Object[]{owner.name}, 1, new Object[]{"java/lang/Throwable"}));
        tail.add(new InsnNode(DUP));
        tail.add(invoke(HOOKS, "guardMainThreadThrowable", "(Ljava/lang/Throwable;)Z"));
        tail.add(new JumpInsnNode(IFEQ, rethrow));
        tail.add(new InsnNode(POP));
        tail.add(new InsnNode(RETURN));
        tail.add(rethrow);
        tail.add(new FrameNode(F_FULL, 1, new Object[]{owner.name}, 1, new Object[]{"java/lang/Throwable"}));
        tail.add(new InsnNode(ATHROW));
        method.instructions.add(tail);
        if (method.tryCatchBlocks == null) {
            method.tryCatchBlocks = new ArrayList<>();
        }
        method.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/Throwable"));
    }

    static boolean guardRetired(MethodNode method, int result) {
        return guard(method, null, "guardRetired", "(" + ENTITY + ")Z", result, new VarInsnNode(ALOAD, 0));
    }

    static boolean guardRetiredBoolean(MethodNode method, boolean returnValue) {
        if (startsWithCall(method, HOOKS, "guardRetired", "(" + ENTITY + ")Z")) return false;
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        append(code, new VarInsnNode(ALOAD, 0), invoke(HOOKS, "guardRetired", "(" + ENTITY + ")Z"),
                new JumpInsnNode(IFEQ, resume), new InsnNode(returnValue ? ICONST_1 : ICONST_0),
                new InsnNode(IRETURN), resume);
        insertGuard(method, code);
        return true;
    }

    static boolean guardDeadOrRetiredBoolean(MethodNode method, boolean returnValue) {
        if (startsWithCall(method, HOOKS, "guardDeadOrRetired", "(" + ENTITY + ")Z")) return false;
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        append(code, new VarInsnNode(ALOAD, 0), invoke(HOOKS, "guardDeadOrRetired", "(" + ENTITY + ")Z"),
                new JumpInsnNode(IFEQ, resume), new InsnNode(returnValue ? ICONST_1 : ICONST_0),
                new InsnNode(IRETURN), resume);
        insertGuard(method, code);
        return true;
    }

    static boolean guardRetiredZeroFloat(MethodNode method) {
        if (startsWithCall(method, HOOKS, "guardRetiredHealth", "(" + ENTITY + ")Z")) return false;
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        append(code, new VarInsnNode(ALOAD, 0), invoke(HOOKS, "guardRetiredHealth", "(" + ENTITY + ")Z"),
                new JumpInsnNode(IFEQ, resume), new InsnNode(FCONST_0), new InsnNode(FRETURN), resume);
        insertGuard(method, code);
        return true;
    }

    static void indexGuard(MethodNode method, String marker, String hook, String kind, int result) {
        guard(method, marker, hook, "(" + kind + ")Z", result, new VarInsnNode(ALOAD, 1));
    }

    static boolean guard(MethodNode method, String marker, String hook, String descriptor, int result,
            VarInsnNode... loads) {
        return guardOn(method, HOOKS, marker, hook, descriptor, result, loads);
    }

    static boolean guardOn(MethodNode method, String owner, String marker, String hook, String descriptor,
            int result, AbstractInsnNode... loads) {
        if (startsWithCall(method, owner, hook, descriptor)) return false;
        InsnList code = marker == null ? new InsnList() : marker(marker);
        for (AbstractInsnNode load : loads) code.add(load);
        LabelNode resume = new LabelNode();
        append(code, invoke(owner, hook, descriptor), new JumpInsnNode(IFEQ, resume));
        if (result == IRETURN) code.add(new InsnNode(ICONST_0));
        if (result == FRETURN) code.add(new InsnNode(FCONST_0));
        if (result == ARETURN) code.add(invoke(HOLDER, "emptyStack", "()Lnet/minecraft/world/item/ItemStack;"));
        append(code, new InsnNode(result), resume);
        insertGuard(method, code);
        return true;
    }

    static boolean startsWithCall(MethodNode method, String owner, String name, String descriptor) {
        int remaining = 24;
        for (AbstractInsnNode node = method.instructions.getFirst(); node != null && remaining > 0; node = node.getNext()) {
            if (node.getOpcode() < 0) continue;
            remaining--;
            if (calls(node, owner, name, descriptor)) return true;
        }
        return false;
    }

    static void insertGuard(MethodNode method, InsnList code) {
        for (AbstractInsnNode beginning = method.instructions.getFirst();
                beginning != null && beginning.getOpcode() < 0; beginning = beginning.getNext()) {
            if (beginning instanceof FrameNode) {
                method.instructions.insert(code);
                return;
            }
        }
        code.add(new FrameNode(F_SAME, 0, null, 0, null));
        method.instructions.insert(code);
    }

    static boolean startsWithMarker(MethodNode method, String name) {
        int remaining = 24;
        for (AbstractInsnNode node = method.instructions.getFirst(); node != null && remaining > 0; node = node.getNext()) {
            if (node.getOpcode() < 0) continue;
            remaining--;
            if (node instanceof LdcInsnNode ldc && name.equals(ldc.cst)) return true;
        }
        return false;
    }

    static void filter(MethodNode method, String name, String hook, String type) {
        if (startsWithMarker(method, name)) return;
        method.instructions.insert(marker(name));
        for (AbstractInsnNode instruction : method.instructions.toArray()) {
            if (instruction.getOpcode() == ARETURN) {
                method.instructions.insertBefore(instruction, invoke(HOOKS, hook, "(" + type + ")" + type));
            }
        }
    }

    static void purgeListOnReturn(MethodNode method, String name, int listSlot) {
        if (startsWithMarker(method, name)) return;
        method.instructions.insert(marker(name));
        for (AbstractInsnNode instruction : method.instructions.toArray()) {
            if (instruction.getOpcode() == RETURN) {
                InsnList tail = new InsnList();
                append(tail, new VarInsnNode(ALOAD, listSlot),
                        invoke(HOOKS, "purgeList", "(Ljava/util/List;)V"));
                method.instructions.insertBefore(instruction, tail);
            }
        }
    }

    static void wrapConsumerParam(MethodNode method, int slot) {
        String desc = "(Lnet/minecraft/util/AbortableIterationConsumer;)Lnet/minecraft/util/AbortableIterationConsumer;";
        if (startsWithCall(method, HOOKS, "wrapConsumer", desc)) return;
        InsnList head = new InsnList();
        append(head, new VarInsnNode(ALOAD, slot), invoke(HOOKS, "wrapConsumer", desc), new VarInsnNode(ASTORE, slot));
        method.instructions.insert(head);
    }

    static void wrapJavaConsumerParam(MethodNode method, int slot) {
        String desc = "(Ljava/util/function/Consumer;)Ljava/util/function/Consumer;";
        if (startsWithCall(method, HOOKS, "wrapJavaConsumer", desc)) return;
        InsnList head = new InsnList();
        append(head, new VarInsnNode(ALOAD, slot), invoke(HOOKS, "wrapJavaConsumer", desc), new VarInsnNode(ASTORE, slot));
        method.instructions.insert(head);
    }

    static void appendCallBeforeReturns(MethodNode method, String owner, String name, String desc) {
        if (method == null) return;
        for (AbstractInsnNode insn : method.instructions) {
            if (calls(insn, owner, name, desc)) return;
        }
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            int op = insn.getOpcode();
            if (op == RETURN || op == IRETURN) {
                InsnList tail = new InsnList();
                append(tail, new VarInsnNode(ALOAD, 0), invoke(owner, name, desc));
                method.instructions.insertBefore(insn, tail);
            }
        }
    }

    static AbstractInsnNode opcode(AbstractInsnNode instruction, boolean forward) {
        while (instruction != null && instruction.getOpcode() < 0) {
            instruction = forward ? instruction.getNext() : instruction.getPrevious();
        }
        return instruction;
    }

    static boolean calls(AbstractInsnNode instruction, String owner, String name, String descriptor) {
        return instruction instanceof MethodInsnNode call && call.getOpcode() == INVOKESTATIC
                && call.owner.equals(owner) && call.name.equals(name) && call.desc.equals(descriptor);
    }

    static InsnList marker(String name) {
        InsnList code = new InsnList();
        append(code, new LdcInsnNode(name), invoke(HOOKS, "mark", "(Ljava/lang/String;)V"));
        return code;
    }

    static MethodInsnNode invoke(String owner, String method, String descriptor) {
        return new MethodInsnNode(INVOKESTATIC, owner, method, descriptor, false);
    }

    static void append(InsnList into, AbstractInsnNode... instructions) {
        for (AbstractInsnNode instruction : instructions) into.add(instruction);
    }

    static int computeMaxLocalSlot(MethodNode m) {
        int next = (m.access & ACC_STATIC) == 0 ? 1 : 0;
        if (m.desc != null) {
            for (Type arg : Type.getArgumentTypes(m.desc)) {
                next += arg.getSize();
            }
        }
        next = Math.max(next, m.maxLocals);
        if (m.instructions != null) {
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof VarInsnNode varInsn) {
                    int op = varInsn.getOpcode();
                    int width = (op == LLOAD || op == DLOAD || op == LSTORE || op == DSTORE) ? 2 : 1;
                    next = Math.max(next, varInsn.var + width);
                } else if (insn instanceof IincInsnNode iinc) {
                    next = Math.max(next, iinc.var + 1);
                }
            }
        }
        return next;
    }

    static boolean hasLdc(MethodNode method, String literal) {
        for (AbstractInsnNode node = method.instructions.getFirst(); node != null; node = node.getNext()) {
            if (node instanceof LdcInsnNode ldc && literal.equals(ldc.cst)) {
                return true;
            }
        }
        return false;
    }

    static AbstractInsnNode previousOpcodeInsn(AbstractInsnNode insn) {
        AbstractInsnNode prev = insn == null ? null : insn.getPrevious();
        while (prev != null && prev.getOpcode() < 0) {
            prev = prev.getPrevious();
        }
        return prev;
    }

    static boolean insertStackArgGuard(MethodNode method, AbstractInsnNode callInsn,
            boolean dupTwo, boolean popSecond, String hookName, String hookDesc) {
        AbstractInsnNode prev = previousOpcodeInsn(callInsn);
        if (prev != null && calls(prev, HOOKS, hookName, hookDesc)) {
            return false;
        }
        InsnList prefix = new InsnList();
        prefix.add(new InsnNode(dupTwo ? DUP2 : DUP));
        if (popSecond) {
            prefix.add(new InsnNode(POP));
        }
        prefix.add(invoke(HOOKS, hookName, hookDesc));
        method.instructions.insertBefore(callInsn, prefix);
        return true;
    }
}
