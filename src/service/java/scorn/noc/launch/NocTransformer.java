package scorn.noc.launch;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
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

final class NocTransformer implements Opcodes {
    private static final Logger LOGGER = LoggerFactory.getLogger(NocTransformer.class);
    private static volatile boolean standardGuards;
    private static final ConcurrentHashMap<String, Boolean> ENTITY_HIERARCHY = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Boolean> BOSS_EVENT_HIERARCHY = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Boolean> LEVEL_HIERARCHY = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Boolean> GETTER_HIERARCHY = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Boolean> SECTION_STORAGE_HIERARCHY = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, String> SUPER_NAME_CACHE = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, java.util.Set<String>> HEALTH_DELEGATES_BY_OWNER =
            new ConcurrentHashMap<>();
    private static final String ENTITY_DATA_ACCESSOR_DESC = "Lnet/minecraft/network/syncher/EntityDataAccessor;";
    private static final ConcurrentHashMap<String, List<FieldRefSpec>> HEALTH_ACCESSORS_BY_OWNER =
            new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, List<FieldRefSpec>> HEALTH_FIELDS_BY_OWNER =
            new ConcurrentHashMap<>();
    private static final java.util.Set<String> HEALTH_BRIDGE_OWNERS = ConcurrentHashMap.newKeySet();
    private static final String HEALTH_BRIDGE_METHOD = "noc$syncHealthBridge";

    private record FieldRefSpec(String owner, String name, String desc) {
        String key() {
            return owner + "." + name + ":" + desc;
        }
    }

    static void enableStandardGuards() {
        standardGuards = true;
    }

    static {
        LaunchPipelineReplay.publishHelpers();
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
    private static final String NOC = "scorn/noc/";
    private static final String HOOKS = NOC + "CombatHooks";
    private static final String HOLDER = NOC + "HolderGuard";
    private static final String ENTITY = "Lnet/minecraft/world/entity/Entity;";
    private static final String ACCESS = "Lnet/minecraft/world/level/entity/EntityAccess;";
    private static final String SERVER_LEVEL = "(Lnet/minecraft/server/level/ServerLevel;)V";
    private static final String[] TARGETS = {
            "scorn/noc/CoreIntegrity", "net/minecraft/world/entity/Entity",
            "net/minecraft/world/entity/LivingEntity", "net/minecraft/server/level/ServerLevel",
            "net/minecraft/world/level/Level",
            "net/minecraft/client/Minecraft", "net/minecraft/client/renderer/entity/EntityRenderDispatcher",
            "net/minecraft/client/renderer/entity/EntityRenderer",
            "net/minecraft/client/renderer/entity/LivingEntityRenderer",
            "net/minecraft/client/renderer/MultiBufferSource$BufferSource",
            "net/minecraft/client/gui/components/BossHealthOverlay",
            "net/minecraft/world/level/entity/EntityLookup", "net/minecraft/world/level/entity/EntitySection",
            "net/minecraft/world/level/entity/EntitySectionStorage",
            "net/minecraft/commands/arguments/selector/EntitySelector",
            "net/minecraft/client/renderer/LevelRenderer",
            "net/minecraft/client/gui/Gui",
            "net/minecraft/client/KeyboardHandler",
            "net/minecraft/world/level/entity/LevelEntityGetterAdapter",
            "net/minecraft/world/level/entity/PersistentEntitySectionManager",
            "net/minecraft/world/level/entity/TransientEntitySectionManager",
            "net/minecraft/world/level/entity/EntityTickList", "net/minecraft/world/entity/player/Inventory",
            "net/minecraft/world/entity/player/Player", "net/minecraft/server/level/ServerPlayer",
            "net/minecraft/server/level/ServerBossEvent",
            "net/minecraft/server/network/ServerGamePacketListenerImpl",
            "net/minecraft/network/Connection", "net/minecraft/server/players/PlayerList", "net/minecraft/server/level/ChunkMap",
            "net/minecraft/server/level/ChunkMap$TrackedEntity", "net/minecraft/server/level/ServerEntity",
            "net/minecraft/world/entity/ai/attributes/AttributeInstance",
            "net/minecraft/network/syncher/SynchedEntityData",
            "net/minecraft/network/syncher/SynchedEntityData$DataItem",
            "net/minecraft/client/multiplayer/ClientLevel",
            "net/minecraft/client/multiplayer/ClientPacketListener",
            "net/minecraft/network/protocol/game/ClientboundSetHealthPacket",
            "net/minecraft/network/protocol/game/ClientboundPlayerCombatKillPacket",
            "net/minecraft/server/MinecraftServer",
            "net/minecraft/client/MouseHandler",
            "net/minecraft/client/KeyMapping",
            "net/minecraft/client/renderer/GameRenderer",
            "net/minecraft/client/player/LocalPlayer",
            "net/minecraft/client/multiplayer/MultiPlayerGameMode"};

    static String[] targets() {
        return TARGETS.clone();
    }

    static byte[] transform(String name, byte[] source, boolean rewriting, byte[] firstLoad) {
        ClassReader reader = new ClassReader(source);
        String actualName = reader.getClassName();
        if (name == null || (!name.equals(actualName) && !name.replace('.', '/').startsWith(actualName))) {
            throw new IllegalArgumentException("Unexpected class " + actualName);
        }
        name = actualName;
        ClassNode node = new ClassNode();
        reader.accept(node, 0);
        if (!transformNode(node, name, rewriting, firstLoad)) {
            return null;
        }
        // The added branches resume at the original entry point. Preserve existing frames
        // to avoid resolving game classes recursively from the JVM class-load callback.
        ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
        node.accept(writer);
        byte[] out = writer.toByteArray();
        if (rewriting && !PatchLedger.validateSchema(source, out, name)) {
            PatchLedger.recordSchemaRejected(name, "retransform");
            return null;
        }
        PatchLedger.recordApplied(name, rewriting ? "retransform" : "load", source, out);
        return out;
    }

    static byte[] guardEarlyClass(String name, byte[] source) {
        if (name == null || source == null || !standardGuards) {
            return null;
        }
        ClassReader reader = new ClassReader(source);
        String actualName = reader.getClassName();
        if (actualName == null) {
            return null;
        }
        ClassNode node = new ClassNode();
        reader.accept(node, 0);
        if (!guardDynamicInstrumentation(node, false)) {
            return null;
        }
        ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
        node.accept(writer);
        return writer.toByteArray();
    }

    static boolean transformNode(ClassNode node, String name, boolean rewriting, byte[] firstLoad) {
        if (name != null && node.superName != null) {
            SUPER_NAME_CACHE.putIfAbsent(name, node.superName);
        }
        if (rewriting && CORE_RESTORE_METHODS.containsKey(name)) {
            restoreStubbedCoreBodies(node, firstLoad, CORE_RESTORE_METHODS.get(name));
        }
        boolean downgradedAllSuper = LaunchPipelineReplay.isAllSuperTarget(name)
                && LaunchPipelineReplay.allSuperDowngrade(node);
        boolean changed = true;
        // Hidden classes cannot be linked by name from LambdaMetafactory-generated helpers.
        switch (name) {
            case "scorn/noc/CoreIntegrity" -> integrity(node);
            case "net/minecraft/world/entity/Entity" -> entity(node, rewriting);
            case "net/minecraft/world/entity/LivingEntity" -> livingEntity(node);
            case "net/minecraft/server/level/ServerLevel" -> serverLevel(node);
            case "net/minecraft/world/level/Level" -> level(node);
            case "net/minecraft/client/Minecraft" -> client(node);
            case "net/minecraft/client/renderer/entity/EntityRenderDispatcher" -> renderer(node);
            case "net/minecraft/client/renderer/LevelRenderer" -> levelRenderer(node);
            case "net/minecraft/client/gui/Gui" -> gui(node);
            case "net/minecraft/client/KeyboardHandler" -> keyboardHandler(node);
            case "net/minecraft/commands/arguments/selector/EntitySelector" -> entitySelector(node);
            case "net/minecraft/world/level/entity/EntitySectionStorage" -> sectionStorage(node);
            case "net/minecraft/client/renderer/entity/EntityRenderer" -> entityRenderer(node);
            case "net/minecraft/client/renderer/entity/LivingEntityRenderer" -> livingEntityRenderer(node);
            case "net/minecraft/client/renderer/MultiBufferSource$BufferSource" -> bufferSource(node);
            case "net/minecraft/client/gui/components/BossHealthOverlay" -> bossHealthOverlay(node);
            case "net/minecraft/world/level/entity/EntityLookup" -> lookup(node);
            case "net/minecraft/world/level/entity/EntitySection" -> section(node);
            case "net/minecraft/world/level/entity/LevelEntityGetterAdapter" -> levelGetter(node);
            case "net/minecraft/world/level/entity/PersistentEntitySectionManager" -> manager(node);
            case "net/minecraft/world/level/entity/TransientEntitySectionManager" -> transientManager(node);
            case "net/minecraft/world/level/entity/EntityTickList" -> tickList(node);
            case "net/minecraft/server/level/ServerBossEvent" -> serverBossEvent(node);
            case "net/minecraft/world/entity/player/Inventory" -> inventory(node);
            case "net/minecraft/world/entity/player/Player" -> {
                guardDirectScreenAccess(node);
                entitySubclass(node);
            }
            case "net/minecraft/server/network/ServerGamePacketListenerImpl" -> packetListener(node);
            case "net/minecraft/server/players/PlayerList" -> playerList(node);
            case "net/minecraft/network/Connection" -> connection(node);
            case "net/minecraft/server/level/ChunkMap" -> trackingMap(node);
            case "net/minecraft/server/level/ChunkMap$TrackedEntity" -> trackedEntity(node);
            case "net/minecraft/server/level/ServerEntity" -> syncEntity(node);
            case "net/minecraft/world/entity/ai/attributes/AttributeInstance" -> attributeInstance(node);
            case "net/minecraft/network/syncher/SynchedEntityData" -> synchedEntityData(node);
            case "net/minecraft/network/syncher/SynchedEntityData$DataItem" -> dataItem(node);
            case "net/minecraft/server/level/ServerPlayer" -> serverPlayer(node);
            case "net/minecraft/client/multiplayer/ClientLevel" -> clientLevel(node);
            case "net/minecraft/client/multiplayer/ClientPacketListener" -> clientPacketListener(node);
            case "net/minecraft/network/protocol/game/ClientboundSetHealthPacket" -> clientSetHealthPacket(node);
            case "net/minecraft/network/protocol/game/ClientboundPlayerCombatKillPacket" -> clientCombatKillPacket(node);
            case "net/minecraft/server/MinecraftServer" -> minecraftServer(node);
            case "net/minecraft/client/MouseHandler" -> mouseHandler(node);
            case "net/minecraft/client/KeyMapping" -> keyMapping(node);
            case "net/minecraft/client/renderer/GameRenderer" -> gameRenderer(node);
            case "net/minecraft/client/player/LocalPlayer" -> localPlayer(node);
            case "net/minecraft/client/multiplayer/MultiPlayerGameMode" -> multiPlayerGameMode(node);
            default -> {
                changed = guardDirectScreenAccess(node);
                changed |= guardDynamicInstrumentation(node);
                changed |= guardAlwaysBlockedTamper(node);
                changed |= guardForeignUnsafeCalls(node);
                changed |= guardForeignInventoryMutations(node);
                if ("net/minecraft/client/gui/screens/DeathScreen".equals(name)
                        || "net/minecraft/client/gui/screens/DeathScreen".equals(node.superName)
                        || isPreScannedSubclassOf(name, Set.of("net/minecraft/client/gui/screens/DeathScreen"))) {
                    changed |= deathScreen(node);
                }
                if (isEntityHierarchy(node.name, node.superName)) {
                    changed |= entitySubclass(node);
                }
                if (isBossEventSubclass(node.name, node.superName)) {
                    changed |= guardCustomBossEvent(node);
                }
                if (isLevelHierarchy(node.name, node.superName)) {
                    changed |= levelSubclass(node);
                }
                if (isLevelGetterHierarchy(node)) {
                    changed |= levelGetter(node);
                }
                if (isSectionStorageHierarchy(node)) {
                    changed |= sectionStorage(node);
                }
                changed |= downgradedAllSuper;
            }
        }
        if (rewriting && name != null
                && (name.startsWith("net/minecraft/") || name.startsWith("com/mojang/"))) {
            Object rawDisarmed = System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
            if (rawDisarmed instanceof Set<?> rawSet && !rawSet.isEmpty()) {
                java.util.HashSet<String> disarmed = new java.util.HashSet<>();
                for (Object item : rawSet) {
                    if (item instanceof String s && !s.isEmpty() && !s.startsWith("scorn/noc/")) {
                        disarmed.add(s);
                    }
                }
                if (!disarmed.isEmpty()) {
                    changed |= stripDisarmedMixinHandlers(node, disarmed);
                }
            }
        }
        if (changed && "net/minecraft/client/Minecraft".equals(name)) {
            MethodNode tick = method(node, "tick", "m_91398_", "()V");
            boolean mixin = false;
            for (AbstractInsnNode instruction : tick.instructions) {
                if (instruction instanceof MethodInsnNode call && call.owner.equals(node.name)
                        && call.name.endsWith("noc$poll")) {
                    mixin = true;
                    break;
                }
            }
            LOGGER.info("Nocturne client ASM phase={} mixinTickCall={}", rewriting ? "rewrite" : "load", mixin);
        }
        return changed;
    }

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
            boolean isVoidHandler = (m.name.startsWith("handler$") || m.name.startsWith("mixin$"))
                    && m.desc.endsWith(")V");
            boolean isWrapCond = m.name.startsWith("wrapWithCondition$") && m.desc.endsWith(")Z");
            if (!isVoidHandler && !isWrapCond) {
                continue;
            }
            if (!referencesDisarmedPrefix(m, disarmedInternalPrefixes)) {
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

    private static final Map<String, Set<String>> CORE_RESTORE_METHODS = Map.ofEntries(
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

    private static void restoreStubbedCoreBodies(ClassNode node, byte[] firstLoad, Set<String> targetMethods) {
        if (targetMethods == null || targetMethods.isEmpty()) return;
        if (firstLoad == null) {
            firstLoad = LaunchPipelineReplay.replayPluginsOnly(node.name, Thread.currentThread().getContextClassLoader());
        }
        if (firstLoad == null || firstLoad.length < 16) return;
        ClassNode baseline = new ClassNode();
        new ClassReader(firstLoad).accept(baseline, 0);
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        Set<String> disarmedPrefixes = readDisarmedInternalPrefixes();
        for (MethodNode target : node.methods) {
            if (!targetMethods.contains(target.name)) continue;
            MethodNode original = optionalMethod(baseline, target.name, target.name, target.desc);
            if (original == null) {
                if ((target.access & (ACC_STATIC | ACC_ABSTRACT | ACC_NATIVE)) == 0
                        && !"<init>".equals(target.name) && !"<clinit>".equals(target.name)
                        && !target.name.startsWith("noc$")) {
                    LaunchPipelineReplay.delegateToInheritedSuper(node, target, loader);
                }
                continue;
            }
            AbstractInsnNode first = opcode(target.instructions.getFirst(), true);
            if (first == null) continue;
            boolean stubbedVoid = first.getOpcode() == RETURN;
            boolean stubbedConstRet = false;
            if ((first.getOpcode() >= ICONST_M1 && first.getOpcode() <= ICONST_5)
                    || first.getOpcode() == ACONST_NULL || first.getOpcode() == FCONST_0
                    || first.getOpcode() == FCONST_1 || first.getOpcode() == FCONST_2) {
                AbstractInsnNode second = opcode(first.getNext(), true);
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

    public static byte[] rewriteCallerCallSites(byte[] bytes, String targetOwnerInternal,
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

    private static void integrity(ClassNode node) {
        MethodNode probe = method(node, "asmMarker", "asmMarker", "(I)I");
        probe.instructions.clear();
        probe.localVariables = null;
        probe.instructions.add(new VarInsnNode(ILOAD, 0));
        probe.instructions.add(new IntInsnNode(SIPUSH, 0x4567));
        probe.instructions.add(new InsnNode(IXOR));
        probe.instructions.add(new InsnNode(IRETURN));
    }

    private static void installEntityState(ClassNode node) {
        node.interfaces.add(NOC + "EntityExecutionState");
        String field = "noc$retired";
        node.fields.add(new FieldNode(ACC_PRIVATE, field, "Z", null, null));

        MethodNode read = new MethodNode(ACC_PUBLIC | ACC_FINAL, "noc$isRetired", "()Z", null, null);
        append(read.instructions, new VarInsnNode(ALOAD, 0), new FieldInsnNode(GETFIELD, node.name, field, "Z"),
                new InsnNode(IRETURN));
        node.methods.add(read);

        MethodNode retire = new MethodNode(ACC_PUBLIC | ACC_FINAL, "noc$retire", "()V", null, null);
        append(retire.instructions, new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_1),
                new FieldInsnNode(PUTFIELD, node.name, field, "Z"), new InsnNode(RETURN));
        node.methods.add(retire);
    }

    private static void entity(ClassNode node, boolean rewriting) {
        isolation(node);
        holderLife(node);
        // The class-file hook sees bytes after Mixin has applied its own implementation.
        // Never mutate interfaces/fields/methods during RetransformClasses (error 63/64/66).
        if (!rewriting && !node.interfaces.contains(NOC + "EntityExecutionState")) {
            installEntityState(node);
        }
        String reason = "Lnet/minecraft/world/entity/Entity$RemovalReason;";
        guard(method(node, "setRemoved", "m_142467_", "(" + reason + ")V"), null,
                "guardRemoval", "(" + ENTITY + reason + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        MethodNode remove = optionalMethod(node, "remove", "m_142687_", "(" + reason + ")V");
        if (remove != null) {
            guard(remove, null, "guardRemoval", "(" + ENTITY + reason + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        guardRetired(method(node, "unsetRemoved", "m_146912_", "()V"), RETURN);
        guardRetired(method(node, "tick", "m_8119_", "()V"), RETURN);
        guardRetiredBoolean(method(node, "isAlive", "m_6084_", "()Z"), false);
        guardRetiredBoolean(method(node, "isRemoved", "m_213877_", "()Z"), true);
        MethodNode setPose = optionalMethod(node, "setPose", "m_20124_", "(Lnet/minecraft/world/entity/Pose;)V");
        if (setPose != null) {
            guard(setPose, "holder.pose.woven", "guardPose",
                    "(" + ENTITY + "Lnet/minecraft/world/entity/Pose;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode setPosRaw = optionalMethod(node, "setPosRaw", "m_20343_", "(DDD)V");
        if (setPosRaw != null) {
            guard(setPosRaw, null, "guardFinitePosition", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode absMoveTo = optionalMethod(node, "absMoveTo", "m_19890_", "(DDDFF)V");
        if (absMoveTo != null) {
            guard(absMoveTo, null, "guardFinitePosition", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode moveTo = optionalMethod(node, "moveTo", "m_7678_", "(DDDFF)V");
        if (moveTo != null) {
            guard(moveTo, null, "guardFinitePosition", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode setDeltaVec = optionalMethod(node, "setDeltaMovement", "m_20256_",
                "(Lnet/minecraft/world/phys/Vec3;)V");
        if (setDeltaVec != null) {
            guard(setDeltaVec, null, "guardFiniteMotion",
                    "(" + ENTITY + "Lnet/minecraft/world/phys/Vec3;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode setDeltaDdd = optionalMethod(node, "setDeltaMovement", "m_20334_", "(DDD)V");
        if (setDeltaDdd != null) {
            guard(setDeltaDdd, null, "guardFiniteMotion", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode lerpMotion = optionalMethod(node, "lerpMotion", "m_6001_", "(DDD)V");
        if (lerpMotion != null) {
            guard(lerpMotion, null, "guardFiniteMotion", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode teleportDdd = optionalMethod(node, "teleportTo", "m_6021_", "(DDD)V");
        if (teleportDdd != null) {
            guard(teleportDdd, null, "guardForeignTeleport", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode teleportFull = optionalMethod(node, "teleportTo", "m_264318_",
                "(Lnet/minecraft/server/level/ServerLevel;DDDLjava/util/Set;FF)Z");
        if (teleportFull != null) {
            guard(teleportFull, null, "guardForeignTeleport", "(" + ENTITY + "DDD)Z", IRETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 2),
                    new VarInsnNode(DLOAD, 4), new VarInsnNode(DLOAD, 6));
        }
        MethodNode restore = method(node, "restoreFrom", "m_20361_", "(" + ENTITY + ")V");
        if (!startsWithCall(restore, NOC + "RevivalLinks", "retireReplacement", "(" + ENTITY + ENTITY + ")Z")) {
            InsnList code = new InsnList();
            append(code, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1),
                    invoke(NOC + "RevivalLinks", "retireReplacement", "(" + ENTITY + ENTITY + ")Z"),
                    new InsnNode(POP));
            restore.instructions.insert(code);
        }
    }

    private static void livingEntity(ClassNode node) {
        isolation(node);
        holderLife(node);
        guard(method(node, "setHealth", "m_21153_", "(F)V"), null, "guardHealth",
                "(" + ENTITY + "F)Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        MethodNode heal = optionalMethod(node, "heal", "m_5634_", "(F)V");
        if (heal != null) {
            guard(heal, "holder.heal.woven", "guardHeal", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        MethodNode hurt = optionalMethod(node, "hurt", "m_6469_",
                "(Lnet/minecraft/world/damagesource/DamageSource;F)Z");
        if (hurt != null) {
            guard(hurt, "holder.hurt.woven", "guardHolderHurt", "(" + ENTITY + "F)Z", IRETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 2));
        }
        MethodNode actuallyHurt = optionalMethod(node, "actuallyHurt", "m_6475_",
                "(Lnet/minecraft/world/damagesource/DamageSource;F)V");
        if (actuallyHurt != null) {
            guard(actuallyHurt, "holder.actually_hurt.woven", "guardHolderHurt", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 2));
        }
        MethodNode knockback = optionalMethod(node, "knockback", "m_147240_", "(DDD)V");
        if (knockback != null) {
            guardOn(knockback, HOOKS, "holder.knockback.woven", "guardHolderLife", "(" + ENTITY + "Z)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_0));
        }
        MethodNode setAbs = optionalMethod(node, "setAbsorptionAmount", "m_7911_", "(F)V");
        if (setAbs != null) {
            guard(setAbs, null, "guardAbsorption", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        MethodNode isImmobile = optionalMethod(node, "isImmobile", "m_6107_", "()Z");
        if (isImmobile != null) {
            guard(isImmobile, "holder.immobile.woven", "guardImmobile", "(" + ENTITY + ")Z", IRETURN,
                    new VarInsnNode(ALOAD, 0));
        }
        for (MethodNode swing : new MethodNode[]{
                optionalMethod(node, "swing", "m_6674_", "(Lnet/minecraft/world/InteractionHand;)V"),
                optionalMethod(node, "swing", "m_21011_", "(Lnet/minecraft/world/InteractionHand;Z)V")}) {
            if (swing != null) {
                guard(swing, "holder.swing.woven", "guardHolderSwing", "(" + ENTITY + ")Z", RETURN,
                        new VarInsnNode(ALOAD, 0));
            }
        }
        String mobEffectDesc = "(Lnet/minecraft/world/effect/MobEffectInstance;)Z";
        String mobEffectHookDesc = "(" + ENTITY + "Lnet/minecraft/world/effect/MobEffectInstance;)Z";
        for (MethodNode m : new MethodNode[]{
                optionalMethod(node, "canBeAffected", "m_7301_", mobEffectDesc),
                optionalMethod(node, "addEffect", "m_7292_", mobEffectDesc),
                optionalMethod(node, "addEffect", "m_147207_",
                        "(Lnet/minecraft/world/effect/MobEffectInstance;" + ENTITY + ")Z")}) {
            if (m != null) {
                guard(m, "holder.harmful_effect.woven", "guardHarmfulEffect", mobEffectHookDesc, IRETURN,
                        new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
            }
        }
        MethodNode forceAddEffect = optionalMethod(node, "forceAddEffect", "m_147215_",
                "(Lnet/minecraft/world/effect/MobEffectInstance;" + ENTITY + ")V");
        if (forceAddEffect != null) {
            guard(forceAddEffect, "holder.force_harmful_effect.woven", "guardHarmfulEffect", mobEffectHookDesc,
                    RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode getMaxHealth = optionalMethod(node, "getMaxHealth", "m_21233_", "()F");
        if (getMaxHealth != null && !startsWithMarker(getMaxHealth, "owner.getMaxHealth")) {
            getMaxHealth.instructions.insert(marker("owner.getMaxHealth"));
            for (AbstractInsnNode instruction : getMaxHealth.instructions.toArray()) {
                if (instruction.getOpcode() == FRETURN) {
                    InsnList filter = new InsnList();
                    append(filter, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP),
                            invoke(HOOKS, "filterHolderMaxHealth", "(Lnet/minecraft/world/entity/LivingEntity;F)F"));
                    getMaxHealth.instructions.insertBefore(instruction, filter);
                }
            }
            wrapHolderFloatNpeShield(node, getMaxHealth, "recoverHolderMaxHealthOnNpe");
        }
        MethodNode getHealth = optionalMethod(node, "getHealth", "m_21223_", "()F");
        if (getHealth != null && !startsWithMarker(getHealth, "owner.getHealth")) {
            getHealth.instructions.insert(marker("owner.getHealth"));
            for (AbstractInsnNode instruction : getHealth.instructions.toArray()) {
                if (instruction.getOpcode() == FRETURN) {
                    InsnList filter = new InsnList();
                    append(filter, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP),
                            invoke(HOOKS, "filterHolderHealth", "(Lnet/minecraft/world/entity/LivingEntity;F)F"));
                    getHealth.instructions.insertBefore(instruction, filter);
                }
            }
            wrapHolderFloatNpeShield(node, getHealth, "recoverHolderHealthOnNpe");
        }
        if (getHealth != null) {
            guardRetiredZeroFloat(getHealth);
        }
        guardRetired(method(node, "tick", "m_8119_", "()V"), RETURN);
        guardRetiredBoolean(method(node, "isAlive", "m_6084_", "()Z"), false);
    }

    private static boolean holderLife(ClassNode node) {
        boolean changed = holderLife(optionalMethod(node, "kill", "m_6074_", "()V"), "owner.kill", RETURN);
        changed |= holderLife(optionalMethod(node, "die", "m_6667_", "(Lnet/minecraft/world/damagesource/DamageSource;)V"),
                "owner.die", RETURN);
        changed |= holderLife(optionalMethod(node, "tickDeath", "m_6153_", "()V"),
                "owner.tick_death", RETURN);
        changed |= holderLife(optionalMethod(node, "isDeadOrDying", "m_21224_", "()Z"), "owner.death_query", IRETURN);
        changed |= holderLifeBoolean(optionalMethod(node, "isAlive", "m_6084_", "()Z"), "owner.alive_query", true);
        changed |= holderLifeBoolean(optionalMethod(node, "isRemoved", "m_213877_", "()Z"), "owner.removed_query", false);
        return changed;
    }

    private static boolean holderLife(MethodNode method, String marker, int result) {
        if (method == null) return false;
        return guardOn(method, HOOKS, marker, "guardHolderLife", "(" + ENTITY + "Z)Z", result,
                new VarInsnNode(ALOAD, 0), new InsnNode(result == RETURN ? ICONST_1 : ICONST_0));
    }

    private static boolean holderLifeBoolean(MethodNode method, String marker, boolean returnValue) {
        if (method == null || startsWithMarker(method, marker)) return false;
        InsnList code = marker(marker);
        LabelNode resume = new LabelNode();
        append(code, new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_0),
                invoke(HOOKS, "guardHolderLife", "(" + ENTITY + "Z)Z"),
                new JumpInsnNode(IFEQ, resume), new InsnNode(returnValue ? ICONST_1 : ICONST_0),
                new InsnNode(IRETURN), resume);
        insertGuard(method, code);
        return true;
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

    private static AbstractInsnNode previousOpcodeInsn(AbstractInsnNode insn) {
        AbstractInsnNode prev = insn == null ? null : insn.getPrevious();
        while (prev != null && prev.getOpcode() < 0) {
            prev = prev.getPrevious();
        }
        return prev;
    }

    private static boolean insertStackArgGuard(MethodNode method, AbstractInsnNode callInsn,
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

    private static boolean guardForeignRuntimeCall(MethodNode m, MethodInsnNode call) {
        if (call.getOpcode() == INVOKESTATIC && "java/lang/System".equals(call.owner)) {
            if ("exit".equals(call.name) && "(I)V".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedVmExit", "(I)V"));
                return true;
            }
            if ("setProperty".equals(call.name)
                    && "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedSystemSetProperty",
                        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"));
                return true;
            }
            if ("clearProperty".equals(call.name)
                    && "(Ljava/lang/String;)Ljava/lang/String;".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedSystemClearProperty",
                        "(Ljava/lang/String;)Ljava/lang/String;"));
                return true;
            }
            if ("setProperties".equals(call.name)
                    && "(Ljava/util/Properties;)V".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedSystemSetProperties",
                        "(Ljava/util/Properties;)V"));
                return true;
            }
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "java/lang/Runtime".equals(call.owner)
                && "(I)V".equals(call.desc)) {
            if ("exit".equals(call.name)) {
                m.instructions.set(call, invoke(HOOKS, "guardedRuntimeExit", "(Ljava/lang/Runtime;I)V"));
                return true;
            }
            if ("halt".equals(call.name)) {
                m.instructions.set(call, invoke(HOOKS, "guardedRuntimeHalt", "(Ljava/lang/Runtime;I)V"));
                return true;
            }
        }
        if (call.getOpcode() == INVOKESTATIC && "org/lwjgl/system/windows/WinBase".equals(call.owner)
                && ("GetModuleHandle".equals(call.name) || "nGetModuleHandle".equals(call.name)
                        || "LoadLibrary".equals(call.name) || "nLoadLibrary".equals(call.name)
                        || "GetProcAddress".equals(call.name) || "nGetProcAddress".equals(call.name)
                        || "FreeLibrary".equals(call.name) || "nFreeLibrary".equals(call.name))) {
            AbstractInsnNode prev = previousOpcodeInsn(call);
            if (prev == null || !calls(prev, HOOKS, "guardLwjglNativeEscape", "(Ljava/lang/String;)V")) {
                InsnList pre = new InsnList();
                pre.add(new LdcInsnNode("WinBase." + call.name));
                pre.add(invoke(HOOKS, "guardLwjglNativeEscape", "(Ljava/lang/String;)V"));
                m.instructions.insertBefore(call, pre);
                return true;
            }
            return false;
        }
        if (call.getOpcode() == INVOKESTATIC && "org/lwjgl/system/JNI".equals(call.owner)
                && (call.name.startsWith("invoke") || call.name.startsWith("call"))) {
            AbstractInsnNode prev = previousOpcodeInsn(call);
            if (prev == null || !calls(prev, HOOKS, "guardLwjglNativeEscape", "(Ljava/lang/String;)V")) {
                InsnList pre = new InsnList();
                pre.add(new LdcInsnNode("JNI." + call.name));
                pre.add(invoke(HOOKS, "guardLwjglNativeEscape", "(Ljava/lang/String;)V"));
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
            AbstractInsnNode prev = previousOpcodeInsn(call);
            if (prev == null || !calls(prev, HOOKS, "guardLwjglMemoryWrite", "()V")) {
                m.instructions.insertBefore(call, invoke(HOOKS, "guardLwjglMemoryWrite", "()V"));
                return true;
            }
            return false;
        }
        if (call.getOpcode() == INVOKESTATIC && "org/lwjgl/glfw/GLFW".equals(call.owner)) {
            if ("glfwTerminate".equals(call.name) && "()V".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedGlfwTerminate", "()V"));
                return true;
            }
            if ("glfwDestroyWindow".equals(call.name) && "(J)V".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedGlfwDestroyWindow", "(J)V"));
                return true;
            }
            if ("glfwHideWindow".equals(call.name) && "(J)V".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedGlfwHideWindow", "(J)V"));
                return true;
            }
            if ("glfwIconifyWindow".equals(call.name) && "(J)V".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedGlfwIconifyWindow", "(J)V"));
                return true;
            }
            if ("glfwSetWindowShouldClose".equals(call.name) && "(JZ)V".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedGlfwSetWindowShouldClose", "(JZ)V"));
                return true;
            }
            if ("glfwSetWindowOpacity".equals(call.name) && "(JF)V".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedGlfwSetWindowOpacity", "(JF)V"));
                return true;
            }
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "java/lang/Thread".equals(call.owner)
                && "start".equals(call.name) && "()V".equals(call.desc)) {
            return insertStackArgGuard(m, call, false, false, "guardForeignThreadStart", "(Ljava/lang/Thread;)V");
        }
        if (((call.getOpcode() == INVOKESTATIC && "java/lang/System".equals(call.owner))
                || (call.getOpcode() == INVOKEVIRTUAL && "java/lang/Runtime".equals(call.owner)))
                && ("load".equals(call.name) || "loadLibrary".equals(call.name))
                && "(Ljava/lang/String;)V".equals(call.desc)) {
            return insertStackArgGuard(m, call, false, false, "guardNativeLibraryLoad", "(Ljava/lang/String;)V");
        }
        if (call.getOpcode() == INVOKESTATIC && "com/sun/jna/NativeLibrary".equals(call.owner)
                && "getInstance".equals(call.name)) {
            if ("(Ljava/lang/String;)Lcom/sun/jna/NativeLibrary;".equals(call.desc)) {
                return insertStackArgGuard(m, call, false, false, "guardNativeLibraryLoad", "(Ljava/lang/String;)V");
            }
            if ("(Ljava/lang/String;Ljava/lang/ClassLoader;)Lcom/sun/jna/NativeLibrary;".equals(call.desc)
                    || "(Ljava/lang/String;Ljava/util/Map;)Lcom/sun/jna/NativeLibrary;".equals(call.desc)) {
                return insertStackArgGuard(m, call, true, true, "guardNativeLibraryLoad", "(Ljava/lang/String;)V");
            }
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "com/sun/jna/NativeLibrary".equals(call.owner)
                && "getFunction".equals(call.name) && "(Ljava/lang/String;)Lcom/sun/jna/Function;".equals(call.desc)) {
            return insertStackArgGuard(m, call, false, false, "guardJnaSymbolLookup", "(Ljava/lang/String;)V");
        }
        if (call.getOpcode() == INVOKESTATIC && "com/sun/jna/Function".equals(call.owner)
                && "getFunction".equals(call.name)
                && "(Ljava/lang/String;Ljava/lang/String;)Lcom/sun/jna/Function;".equals(call.desc)) {
            return insertStackArgGuard(m, call, false, false, "guardJnaSymbolLookup", "(Ljava/lang/String;)V");
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "com/sun/jna/NativeLibrary".equals(call.owner)
                && "dispose".equals(call.name) && "()V".equals(call.desc)) {
            AbstractInsnNode prev = previousOpcodeInsn(call);
            if (prev != null && calls(prev, HOOKS, "guardJnaDispose", "()V")) {
                return false;
            }
            m.instructions.insertBefore(call, invoke(HOOKS, "guardJnaDispose", "()V"));
            return true;
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "javassist/ClassPool".equals(call.owner)
                && ("get".equals(call.name) || "getOrNull".equals(call.name) || "makeClass".equals(call.name))
                && "(Ljava/lang/String;)Ljavassist/CtClass;".equals(call.desc)) {
            return insertStackArgGuard(m, call, false, false, "guardJavassistTarget", "(Ljava/lang/String;)V");
        }
        if (("javassist/CtClass".equals(call.owner)
                && ("toClass".equals(call.name) || "toBytecode".equals(call.name) || "writeFile".equals(call.name)))
                || ("javassist/CtBehavior".equals(call.owner)
                        && ("addCatch".equals(call.name) || "setBody".equals(call.name)
                                || "insertBefore".equals(call.name) || "insertAfter".equals(call.name)))) {
            boolean changed = false;
            AbstractInsnNode prev = previousOpcodeInsn(call);
            if (prev == null || !calls(prev, HOOKS, "guardJavassistOp", "(Ljava/lang/String;)V")) {
                InsnList pre = new InsnList();
                pre.add(new LdcInsnNode(call.owner + "." + call.name));
                pre.add(invoke(HOOKS, "guardJavassistOp", "(Ljava/lang/String;)V"));
                m.instructions.insertBefore(call, pre);
                changed = true;
            }
            if ("javassist/CtClass".equals(call.owner) && "toBytecode".equals(call.name) && "()[B".equals(call.desc)) {
                AbstractInsnNode next = call.getNext();
                while (next != null && next.getOpcode() < 0) {
                    next = next.getNext();
                }
                if (next == null || !calls(next, HOOKS, "sanitizeClassBytes", "([B)[B")) {
                    m.instructions.insert(call, invoke(HOOKS, "sanitizeClassBytes", "([B)[B"));
                    changed = true;
                }
            }
            return changed;
        }
        if (call.getOpcode() == INVOKESTATIC && "java/nio/file/Files".equals(call.owner)) {
            if ("delete".equals(call.name) && "(Ljava/nio/file/Path;)V".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedFilesDelete", call.desc));
                return true;
            }
            if ("deleteIfExists".equals(call.name) && "(Ljava/nio/file/Path;)Z".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedFilesDeleteIfExists", call.desc));
                return true;
            }
            if ("newOutputStream".equals(call.name)
                    && "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/OutputStream;".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedFilesNewOutputStream", call.desc));
                return true;
            }
            if ("newByteChannel".equals(call.name)
                    && "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/SeekableByteChannel;".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedFilesNewByteChannel", call.desc));
                return true;
            }
            if ("write".equals(call.name)
                    && "(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedFilesWrite", call.desc));
                return true;
            }
            if ("move".equals(call.name)
                    && "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedFilesMove", call.desc));
                return true;
            }
            if ("copy".equals(call.name)
                    && "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedFilesCopy", call.desc));
                return true;
            }
            if ("writeString".equals(call.name)
                    && ("(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;".equals(call.desc)
                            || "(Ljava/nio/file/Path;Ljava/lang/CharSequence;Ljava/nio/charset/Charset;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;".equals(call.desc))) {
                m.instructions.set(call, invoke(HOOKS, "guardedFilesWriteString", call.desc));
                return true;
            }
        }
        if (call.getOpcode() == INVOKESTATIC && "java/nio/channels/FileChannel".equals(call.owner)
                && "open".equals(call.name)
                && ("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;".equals(call.desc)
                        || "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/FileChannel;".equals(call.desc))) {
            m.instructions.set(call, invoke(HOOKS, "guardedFileChannelOpen", call.desc));
            return true;
        }
        if (call.getOpcode() == INVOKESTATIC && "java/nio/file/FileSystems".equals(call.owner)
                && "newFileSystem".equals(call.name)
                && "(Ljava/net/URI;Ljava/util/Map;)Ljava/nio/file/FileSystem;".equals(call.desc)) {
            m.instructions.set(call, invoke(HOOKS, "guardedNewFileSystem", call.desc));
            return true;
        }
        if (call.getOpcode() == INVOKEVIRTUAL && "java/io/File".equals(call.owner)) {
            if (("delete".equals(call.name) && "()Z".equals(call.desc))
                    || ("deleteOnExit".equals(call.name) && "()V".equals(call.desc))) {
                return insertStackArgGuard(m, call, false, false, "guardProtectedFileTarget", "(Ljava/lang/Object;)V");
            }
            if ("renameTo".equals(call.name) && "(Ljava/io/File;)Z".equals(call.desc)) {
                m.instructions.set(call, invoke(HOOKS, "guardedFileRenameTo", "(Ljava/io/File;Ljava/io/File;)Z"));
                return true;
            }
        }
        if (call.getOpcode() == INVOKESPECIAL && "java/io/FileOutputStream".equals(call.owner)
                && "<init>".equals(call.name)) {
            if ("(Ljava/io/File;)V".equals(call.desc) || "(Ljava/lang/String;)V".equals(call.desc)) {
                return insertStackArgGuard(m, call, false, false, "guardProtectedFileTarget", "(Ljava/lang/Object;)V");
            }
            if ("(Ljava/io/File;Z)V".equals(call.desc) || "(Ljava/lang/String;Z)V".equals(call.desc)) {
                return insertStackArgGuard(m, call, true, true, "guardProtectedFileTarget", "(Ljava/lang/Object;)V");
            }
        }
        if (call.getOpcode() == INVOKESPECIAL && "java/io/RandomAccessFile".equals(call.owner)
                && "<init>".equals(call.name)
                && ("(Ljava/io/File;Ljava/lang/String;)V".equals(call.desc)
                        || "(Ljava/lang/String;Ljava/lang/String;)V".equals(call.desc))) {
            return insertStackArgGuard(m, call, true, false,
                    "guardRandomAccessFile", "(Ljava/lang/Object;Ljava/lang/String;)V");
        }
        return false;
    }

    private static boolean guardForeignUnsafeCalls(ClassNode node) {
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
                            m.instructions.set(insn, invoke(HOOKS, "unsafe_allocateInstance",
                                    "(Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/Object;"));
                            modified = true;
                        } else {
                            String mappedDesc = matchUnsafeWrapperDesc(call.name, call.desc);
                            if (mappedDesc != null) {
                                m.instructions.set(insn, invoke(HOOKS, "unsafe_" + call.name, mappedDesc));
                                modified = true;
                            }
                        }
                    } else if (call.getOpcode() == INVOKEVIRTUAL
                            && "java/lang/invoke/MethodHandles$Lookup".equals(call.owner)) {
                        if ("findVarHandle".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindVarHandle",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"));
                            modified = true;
                        } else if ("findStaticVarHandle".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindStaticVarHandle",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;"));
                            modified = true;
                        } else if ("unreflectVarHandle".equals(call.name)
                                && "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedUnreflectVarHandle",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/VarHandle;"));
                            modified = true;
                        } else if ("findSetter".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindSetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findStaticSetter".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindStaticSetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflectSetter".equals(call.name)
                                && "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedUnreflectSetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findSpecial".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindSpecial",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflectSpecial".equals(call.name)
                                && "(Ljava/lang/reflect/Method;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedUnreflectSpecial",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Method;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findGetter".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindGetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findStaticGetter".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindStaticGetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflectGetter".equals(call.name)
                                && "(Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedUnreflectGetter",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Field;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findVirtual".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindVirtual",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findStatic".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindStatic",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflect".equals(call.name)
                                && "(Ljava/lang/reflect/Method;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedUnreflect",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Method;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("findConstructor".equals(call.name)
                                && "(Ljava/lang/Class;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedFindConstructor",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("unreflectConstructor".equals(call.name)
                                && "(Ljava/lang/reflect/Constructor;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedUnreflectConstructor",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/reflect/Constructor;)Ljava/lang/invoke/MethodHandle;"));
                            modified = true;
                        } else if ("in".equals(call.name)
                                && "(Ljava/lang/Class;)Ljava/lang/invoke/MethodHandles$Lookup;".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "guardedLookupIn",
                                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandles$Lookup;"));
                            modified = true;
                        }
                    } else if (call.getOpcode() == INVOKESTATIC
                            && "java/lang/invoke/MethodHandles".equals(call.owner)
                            && "privateLookupIn".equals(call.name)
                            && "(Ljava/lang/Class;Ljava/lang/invoke/MethodHandles$Lookup;)Ljava/lang/invoke/MethodHandles$Lookup;".equals(call.desc)) {
                        m.instructions.set(insn, invoke(HOOKS, "guardedPrivateLookupIn", call.desc));
                        modified = true;
                    } else if (call.getOpcode() == INVOKESTATIC
                            && ("java/lang/reflect/AccessibleObject".equals(call.owner)
                                    || "java/lang/reflect/Field".equals(call.owner)
                                    || "java/lang/reflect/Method".equals(call.owner)
                                    || "java/lang/reflect/Constructor".equals(call.owner))
                            && "setAccessible".equals(call.name)
                            && "([Ljava/lang/reflect/AccessibleObject;Z)V".equals(call.desc)) {
                        m.instructions.set(insn, invoke(HOOKS, "guardedSetAccessibleBatch",
                                "([Ljava/lang/reflect/AccessibleObject;Z)V"));
                        modified = true;
                    } else if (rewriteReflectMemberCall(m, insn, call)) {
                        modified = true;
                    } else if (("net/minecraftforge/eventbus/api/IEventBus".equals(call.owner)
                            || "net/minecraftforge/eventbus/EventBus".equals(call.owner))) {
                        if ("register".equals(call.name) && "(Ljava/lang/Object;)V".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "safeEventBusRegister",
                                    "(Ljava/lang/Object;Ljava/lang/Object;)V"));
                            modified = true;
                        } else if ("addListener".equals(call.name) && (
                                "(Ljava/util/function/Consumer;)V".equals(call.desc)
                                || "(Lnet/minecraftforge/eventbus/api/EventPriority;Ljava/util/function/Consumer;)V".equals(call.desc)
                                || "(Lnet/minecraftforge/eventbus/api/EventPriority;ZLjava/util/function/Consumer;)V".equals(call.desc)
                                || "(Lnet/minecraftforge/eventbus/api/EventPriority;ZLjava/lang/Class;Ljava/util/function/Consumer;)V".equals(call.desc))) {
                            m.instructions.set(insn, invoke(HOOKS, "safeEventBusAddListener",
                                    "(Ljava/lang/Object;" + call.desc.substring(1)));
                            modified = true;
                        } else if ("unregister".equals(call.name) && "(Ljava/lang/Object;)V".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "safeEventBusUnregister",
                                    "(Ljava/lang/Object;Ljava/lang/Object;)V"));
                            modified = true;
                        } else if ("shutdown".equals(call.name) && "()V".equals(call.desc)) {
                            m.instructions.set(insn, invoke(HOOKS, "safeEventBusShutdown",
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

    private static final java.util.Map<String, String[]> FIELD_PRIMITIVE_REWRITES = java.util.Map.ofEntries(
            java.util.Map.entry("get:(Ljava/lang/Object;)Ljava/lang/Object;",
                    new String[]{"guardedFieldGet", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)Ljava/lang/Object;"}),
            java.util.Map.entry("getBoolean:(Ljava/lang/Object;)Z",
                    new String[]{"guardedFieldGetBoolean", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)Z"}),
            java.util.Map.entry("getByte:(Ljava/lang/Object;)B",
                    new String[]{"guardedFieldGetByte", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)B"}),
            java.util.Map.entry("getShort:(Ljava/lang/Object;)S",
                    new String[]{"guardedFieldGetShort", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)S"}),
            java.util.Map.entry("getChar:(Ljava/lang/Object;)C",
                    new String[]{"guardedFieldGetChar", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)C"}),
            java.util.Map.entry("getInt:(Ljava/lang/Object;)I",
                    new String[]{"guardedFieldGetInt", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)I"}),
            java.util.Map.entry("getLong:(Ljava/lang/Object;)J",
                    new String[]{"guardedFieldGetLong", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)J"}),
            java.util.Map.entry("getFloat:(Ljava/lang/Object;)F",
                    new String[]{"guardedFieldGetFloat", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)F"}),
            java.util.Map.entry("getDouble:(Ljava/lang/Object;)D",
                    new String[]{"guardedFieldGetDouble", "(Ljava/lang/reflect/Field;Ljava/lang/Object;)D"}),
            java.util.Map.entry("set:(Ljava/lang/Object;Ljava/lang/Object;)V",
                    new String[]{"guardedFieldSet", "(Ljava/lang/reflect/Field;Ljava/lang/Object;Ljava/lang/Object;)V"}),
            java.util.Map.entry("setBoolean:(Ljava/lang/Object;Z)V",
                    new String[]{"guardedFieldSetBoolean", "(Ljava/lang/reflect/Field;Ljava/lang/Object;Z)V"}),
            java.util.Map.entry("setByte:(Ljava/lang/Object;B)V",
                    new String[]{"guardedFieldSetByte", "(Ljava/lang/reflect/Field;Ljava/lang/Object;B)V"}),
            java.util.Map.entry("setShort:(Ljava/lang/Object;S)V",
                    new String[]{"guardedFieldSetShort", "(Ljava/lang/reflect/Field;Ljava/lang/Object;S)V"}),
            java.util.Map.entry("setChar:(Ljava/lang/Object;C)V",
                    new String[]{"guardedFieldSetChar", "(Ljava/lang/reflect/Field;Ljava/lang/Object;C)V"}),
            java.util.Map.entry("setInt:(Ljava/lang/Object;I)V",
                    new String[]{"guardedFieldSetInt", "(Ljava/lang/reflect/Field;Ljava/lang/Object;I)V"}),
            java.util.Map.entry("setLong:(Ljava/lang/Object;J)V",
                    new String[]{"guardedFieldSetLong", "(Ljava/lang/reflect/Field;Ljava/lang/Object;J)V"}),
            java.util.Map.entry("setFloat:(Ljava/lang/Object;F)V",
                    new String[]{"guardedFieldSetFloat", "(Ljava/lang/reflect/Field;Ljava/lang/Object;F)V"}),
            java.util.Map.entry("setDouble:(Ljava/lang/Object;D)V",
                    new String[]{"guardedFieldSetDouble", "(Ljava/lang/reflect/Field;Ljava/lang/Object;D)V"})
    );

    private static final java.util.Map<String, String[]> CLASS_METADATA_REWRITES = java.util.Map.of(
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
            new String[]{"guardedGetDeclaredMethod", "(Ljava/lang/Class;Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;"},
            "getMethod:(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;",
            new String[]{"guardedGetMethod", "(Ljava/lang/Class;Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;"},
            "getDeclaredConstructors:()[Ljava/lang/reflect/Constructor;",
            new String[]{"guardedGetDeclaredConstructors", "(Ljava/lang/Class;)[Ljava/lang/reflect/Constructor;"},
            "getDeclaredConstructor:([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;",
            new String[]{"guardedGetDeclaredConstructor", "(Ljava/lang/Class;[Ljava/lang/Class;)Ljava/lang/reflect/Constructor;"}
    );

    private static boolean rewriteReflectMemberCall(MethodNode m, AbstractInsnNode insn, MethodInsnNode call) {
        if (call.getOpcode() != INVOKEVIRTUAL) return false;
        if (("java/lang/reflect/AccessibleObject".equals(call.owner)
                || "java/lang/reflect/Field".equals(call.owner)
                || "java/lang/reflect/Method".equals(call.owner)
                || "java/lang/reflect/Constructor".equals(call.owner))) {
            if ("setAccessible".equals(call.name) && "(Z)V".equals(call.desc)) {
                m.instructions.set(insn, invoke(HOOKS, "guardedSetAccessible",
                        "(Ljava/lang/reflect/AccessibleObject;Z)V"));
                return true;
            }
            if ("trySetAccessible".equals(call.name) && "()Z".equals(call.desc)) {
                m.instructions.set(insn, invoke(HOOKS, "guardedTrySetAccessible",
                        "(Ljava/lang/reflect/AccessibleObject;)Z"));
                return true;
            }
        }
        if ("java/lang/reflect/Field".equals(call.owner)) {
            String[] spec = FIELD_PRIMITIVE_REWRITES.get(call.name + ":" + call.desc);
            if (spec != null) {
                m.instructions.set(insn, invoke(HOOKS, spec[0], spec[1]));
                return true;
            }
        }
        if ("java/lang/reflect/Method".equals(call.owner)
                && "invoke".equals(call.name)
                && "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;".equals(call.desc)) {
            m.instructions.set(insn, invoke(HOOKS, "guardedMethodInvoke",
                    "(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"));
            return true;
        }
        if ("java/lang/reflect/Constructor".equals(call.owner)
                && "newInstance".equals(call.name)
                && "([Ljava/lang/Object;)Ljava/lang/Object;".equals(call.desc)) {
            return insertStackArgGuard(m, call, true, true,
                    "guardConstructorNewInstance", "(Ljava/lang/reflect/Constructor;)V");
        }
        if ("java/lang/invoke/VarHandle".equals(call.owner)
                && "toMethodHandle".equals(call.name)
                && "(Ljava/lang/invoke/VarHandle$AccessMode;)Ljava/lang/invoke/MethodHandle;".equals(call.desc)) {
            m.instructions.set(insn, invoke(HOOKS, "guardedVarHandleToMethodHandle",
                    "(Ljava/lang/invoke/VarHandle;Ljava/lang/invoke/VarHandle$AccessMode;)Ljava/lang/invoke/MethodHandle;"));
            return true;
        }
        if ("sun/reflect/ReflectionFactory".equals(call.owner)
                || "jdk/internal/reflect/ReflectionFactory".equals(call.owner)) {
            if ("newConstructorForSerialization".equals(call.name)
                    && "(Ljava/lang/Class;Ljava/lang/reflect/Constructor;)Ljava/lang/reflect/Constructor;".equals(call.desc)) {
                m.instructions.set(insn, invoke(HOOKS, "guardedNewConstructorForSerialization",
                        "(Ljava/lang/Object;Ljava/lang/Class;Ljava/lang/reflect/Constructor;)Ljava/lang/reflect/Constructor;"));
                return true;
            }
            if ("newConstructorForSerialization".equals(call.name)
                    && "(Ljava/lang/Class;)Ljava/lang/reflect/Constructor;".equals(call.desc)) {
                m.instructions.set(insn, invoke(HOOKS, "guardedNewConstructorForSerialization1",
                        "(Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/reflect/Constructor;"));
                return true;
            }
        }
        if ("java/lang/Class".equals(call.owner)) {
            String[] spec = CLASS_METADATA_REWRITES.get(call.name + ":" + call.desc);
            if (spec != null) {
                m.instructions.set(insn, invoke(HOOKS, spec[0], spec[1]));
                return true;
            }
        }
        return false;
    }

    private static boolean guardForeignInventoryMutations(ClassNode node) {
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
                        m.instructions.set(insn, invoke(HOOKS, "guardedPutPlayerInventory",
                                "(L" + playerCls + ";" + invDesc + ")V"));
                        modified = true;
                    } else if (invCls.equals(field.owner) && nonNullListDesc.equals(field.desc)) {
                        int kind = -1;
                        if ("f_35974_".equals(field.name) || "items".equals(field.name)) kind = 0;
                        else if ("f_35975_".equals(field.name) || "armor".equals(field.name)) kind = 1;
                        else if ("f_35976_".equals(field.name) || "offhand".equals(field.name)) kind = 2;
                        if (kind >= 0) {
                            m.instructions.insertBefore(insn, new InsnNode(ICONST_0 + kind));
                            m.instructions.set(insn, invoke(HOOKS, "guardedPutInventoryList",
                                    "(" + invDesc + nonNullListDesc + "I)V"));
                            modified = true;
                        }
                    } else if (invCls.equals(field.owner)
                            && ("f_35979_".equals(field.name) || "compartments".equals(field.name))
                            && "Ljava/util/List;".equals(field.desc)) {
                        m.instructions.set(insn, invoke(HOOKS, "guardedPutInventoryCompartments",
                                "(" + invDesc + "Ljava/util/List;)V"));
                        modified = true;
                    }
                } else if (insn instanceof MethodInsnNode call && "clear".equals(call.name) && "()V".equals(call.desc)) {
                    if ((call.getOpcode() == INVOKEVIRTUAL && nonNullListCls.equals(call.owner))
                            || (call.getOpcode() == INVOKEINTERFACE && "java/util/List".equals(call.owner)
                                    && isEntityHierarchy(node.name, node.superName))) {
                        m.instructions.set(insn, invoke(HOOKS, "guardedClearList", "(Ljava/util/List;)V"));
                        modified = true;
                    }
                }
            }
        }
        return modified;
    }

    private static boolean guardDirectScreenAccess(ClassNode node) {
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

    private static boolean entitySubclass(ClassNode node) {
        boolean changed = false;
        MethodNode tick = optionalMethod(node, "tick", "m_8119_", "()V");
        if (tick != null) changed |= guardRetired(tick, RETURN);
        MethodNode baseTick = optionalMethod(node, "baseTick", "m_6075_", "()V");
        if (baseTick != null) changed |= guardRetired(baseTick, RETURN);
        MethodNode aiStep = optionalMethod(node, "aiStep", "m_8107_", "()V");
        if (aiStep != null) changed |= guardRetired(aiStep, RETURN);
        MethodNode unset = optionalMethod(node, "unsetRemoved", "m_146912_", "()V");
        if (unset != null) changed |= guardRetired(unset, RETURN);
        MethodNode onRemovedFromWorld = optionalMethod(node, "onRemovedFromWorld", "onRemovedFromWorld", "()V");
        if (onRemovedFromWorld != null) changed |= guardRetired(onRemovedFromWorld, RETURN);
        MethodNode alive = optionalMethod(node, "isAlive", "m_6084_", "()Z");
        if (alive != null) changed |= guardRetiredBoolean(alive, false);
        MethodNode removed = optionalMethod(node, "isRemoved", "m_213877_", "()Z");
        if (removed != null) changed |= guardRetiredBoolean(removed, true);
        MethodNode dead = optionalMethod(node, "isDeadOrDying", "m_21224_", "()Z");
        if (dead != null) changed |= guardRetiredBoolean(dead, true);
        MethodNode getHealth = optionalMethod(node, "getHealth", "m_21223_", "()F");
        if (getHealth != null) {
            changed |= guardRetiredZeroFloat(getHealth);
            changed |= filterHolderFloatReturn(getHealth, "owner.getHealth", "filterHolderHealth");
            wrapHolderFloatNpeShield(node, getHealth, "recoverHolderHealthOnNpe");
        }
        if (isCustomNonVanillaEntity(node.name)) {
            changed |= guardHealthDelegates(node, getHealth);
            changed |= weaveHealthWriteBridge(node);
        }
        MethodNode getMaxHealth = optionalMethod(node, "getMaxHealth", "m_21233_", "()F");
        if (getMaxHealth != null) {
            changed |= filterHolderFloatReturn(getMaxHealth, "owner.getMaxHealth", "filterHolderMaxHealth");
            wrapHolderFloatNpeShield(node, getMaxHealth, "recoverHolderMaxHealthOnNpe");
        }
        String reason = "Lnet/minecraft/world/entity/Entity$RemovalReason;";
        MethodNode setRemoved = optionalMethod(node, "setRemoved", "m_142467_", "(" + reason + ")V");
        if (setRemoved != null) {
            changed |= guard(setRemoved, null, "guardRemoval", "(" + ENTITY + reason + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode remove = optionalMethod(node, "remove", "m_142687_", "(" + reason + ")V");
        if (remove != null) {
            changed |= guard(remove, null, "guardRemoval", "(" + ENTITY + reason + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode setHealth = optionalMethod(node, "setHealth", "m_21153_", "(F)V");
        if (setHealth != null) {
            changed |= guard(setHealth, null, "guardHealth", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        MethodNode hurt = optionalMethod(node, "hurt", "m_6469_",
                "(Lnet/minecraft/world/damagesource/DamageSource;F)Z");
        if (hurt != null) {
            changed |= guard(hurt, "holder.hurt.woven", "guardHolderHurt", "(" + ENTITY + "F)Z", IRETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 2));
        }
        MethodNode actuallyHurt = optionalMethod(node, "actuallyHurt", "m_6475_",
                "(Lnet/minecraft/world/damagesource/DamageSource;F)V");
        if (actuallyHurt != null) {
            changed |= guard(actuallyHurt, "holder.actually_hurt.woven", "guardHolderHurt", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 2));
        }
        MethodNode knockback = optionalMethod(node, "knockback", "m_147240_", "(DDD)V");
        if (knockback != null) {
            changed |= guardOn(knockback, HOOKS, "holder.knockback.woven", "guardHolderLife", "(" + ENTITY + "Z)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_0));
        }
        MethodNode setAbs = optionalMethod(node, "setAbsorptionAmount", "m_7911_", "(F)V");
        if (setAbs != null) {
            changed |= guard(setAbs, null, "guardAbsorption", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        for (MethodNode swing : new MethodNode[]{
                optionalMethod(node, "swing", "m_6674_", "(Lnet/minecraft/world/InteractionHand;)V"),
                optionalMethod(node, "swing", "m_21011_", "(Lnet/minecraft/world/InteractionHand;Z)V")}) {
            if (swing != null) {
                changed |= guard(swing, "holder.swing.woven", "guardHolderSwing", "(" + ENTITY + ")Z", RETURN,
                        new VarInsnNode(ALOAD, 0));
            }
        }
        if (isCustomNonVanillaEntity(node.name)) {
            MethodNode getId = optionalMethod(node, "getId", "m_19879_", "()I");
            if (getId != null && !startsWithMarker(getId, "noc.raw_id")) {
                getId.instructions.insert(marker("noc.raw_id"));
                for (AbstractInsnNode insn : getId.instructions.toArray()) {
                    if (insn.getOpcode() == IRETURN) {
                        InsnList wrap = new InsnList();
                        append(wrap, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP),
                                invoke(HOOKS, "filterEntityId", "(" + ENTITY + "I)I"));
                        getId.instructions.insertBefore(insn, wrap);
                    }
                }
                changed = true;
            }
            MethodNode getUuid = optionalMethod(node, "getUUID", "m_20148_", "()Ljava/util/UUID;");
            if (getUuid != null && !startsWithMarker(getUuid, "noc.raw_uuid")) {
                getUuid.instructions.insert(marker("noc.raw_uuid"));
                for (AbstractInsnNode insn : getUuid.instructions.toArray()) {
                    if (insn.getOpcode() == ARETURN) {
                        InsnList wrap = new InsnList();
                        append(wrap, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP),
                                invoke(HOOKS, "filterEntityUuid", "(" + ENTITY + "Ljava/util/UUID;)Ljava/util/UUID;"));
                        getUuid.instructions.insertBefore(insn, wrap);
                    }
                }
                changed = true;
            }
        }
        changed |= holderLife(node);
        changed |= isolation(node);
        return changed;
    }

    private static boolean filterHolderFloatReturn(MethodNode method, String markerName, String hookName) {
        if (method == null || startsWithMarker(method, markerName)) return false;
        String desc = "(Lnet/minecraft/world/entity/LivingEntity;F)F";
        for (AbstractInsnNode insn : method.instructions) {
            if (calls(insn, HOOKS, hookName, desc)) return false;
        }
        method.instructions.insert(marker(markerName));
        for (AbstractInsnNode instruction : method.instructions.toArray()) {
            if (instruction.getOpcode() == FRETURN) {
                InsnList filter = new InsnList();
                append(filter, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP), invoke(HOOKS, hookName, desc));
                method.instructions.insertBefore(instruction, filter);
            }
        }
        return true;
    }

    private static void wrapHolderFloatNpeShield(ClassNode owner, MethodNode method, String recoveryHook) {
        if (method == null || method.instructions.size() == 0) return;
        String desc = "(Lnet/minecraft/world/entity/LivingEntity;Ljava/lang/NullPointerException;)F";
        for (AbstractInsnNode insn : method.instructions) {
            if (calls(insn, HOOKS, recoveryHook, desc)) return;
        }
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        method.instructions.insert(start);
        InsnList tail = new InsnList();
        tail.add(end);
        tail.add(handler);
        tail.add(new FrameNode(F_FULL, 1, new Object[]{owner.name}, 1, new Object[]{"java/lang/NullPointerException"}));
        tail.add(new VarInsnNode(ALOAD, 0));
        tail.add(new InsnNode(SWAP));
        tail.add(invoke(HOOKS, recoveryHook, desc));
        tail.add(new InsnNode(FRETURN));
        method.instructions.add(tail);
        if (method.tryCatchBlocks == null) {
            method.tryCatchBlocks = new ArrayList<>();
        }
        method.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/NullPointerException"));
    }

    private static void localPlayer(ClassNode node) {
        guardDirectScreenAccess(node);
        entitySubclass(node);
        MethodNode hurtTo = optionalMethod(node, "hurtTo", "m_108760_", "(F)V");
        if (hurtTo != null) {
            guard(hurtTo, "holder.local_hurt_to.woven", "guardHealth", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        MethodNode showDeath = optionalMethod(node, "shouldShowDeathScreen", "m_108632_", "()Z");
        if (showDeath != null) {
            guard(showDeath, "holder.show_death_screen.woven", "guardShowDeathScreen", "()Z", IRETURN);
        }
        MethodNode drop = optionalMethod(node, "drop", "m_108700_", "(Z)Z");
        appendCallBeforeReturns(drop, HOOKS, "onClientPlayerDrop", "(Ljava/lang/Object;)V");
    }

    private static void multiPlayerGameMode(ClassNode node) {
        MethodNode click = optionalMethod(node, "handleInventoryMouseClick", "m_171799_",
                "(IIILnet/minecraft/world/inventory/ClickType;Lnet/minecraft/world/entity/player/Player;)V");
        appendCallBeforeReturns(click, HOOKS, "onClientKeybindActivity", "(Ljava/lang/Object;)V");
    }

    private static void mouseHandler(ClassNode node) {
        MethodNode releaseMouse = optionalMethod(node, "releaseMouse", "m_91602_", "()V");
        if (releaseMouse != null) {
            guard(releaseMouse, "holder.mouse_release.woven", "guardMouseRelease", "()Z", RETURN);
        }
    }

    private static void keyMapping(ClassNode node) {
        MethodNode releaseAll = optionalMethod(node, "releaseAll", "m_90831_", "()V");
        if (releaseAll != null) {
            guard(releaseAll, "holder.key_release.woven", "guardKeyReleaseAll", "()Z", RETURN);
        }
    }

    private static void gameRenderer(ClassNode node) {
        MethodNode render = optionalMethod(node, "render", "m_109093_", "(FJZ)V");
        if (render != null && !startsWithCall(render, HOOKS, "guardClientRenderFrame", "()V")) {
            render.instructions.insert(invoke(HOOKS, "guardClientRenderFrame", "()V"));
        }
    }

    private static boolean deathScreen(ClassNode node) {
        boolean changed = false;
        MethodNode render = optionalMethod(node, "render", "m_88315_",
                "(Lnet/minecraft/client/gui/GuiGraphics;IIF)V");
        if (render != null) {
            changed |= guard(render, "holder.death_screen_render.woven", "guardDeathScreenRender", "()Z", RETURN);
        }
        MethodNode init = optionalMethod(node, "init", "m_7856_", "()V");
        if (init != null) {
            changed |= guard(init, "holder.death_screen_init.woven", "guardDeathScreenRender", "()Z", RETURN);
        }
        MethodNode tick = optionalMethod(node, "tick", "m_86600_", "()V");
        if (tick != null) {
            changed |= guard(tick, "holder.death_screen_tick.woven", "guardDeathScreenRender", "()Z", RETURN);
        }
        return changed;
    }

    private static boolean isolation(ClassNode node) {
        boolean changed = false;
        for (String[] entry : new String[][]{{"tick", "m_8119_"}, {"aiStep", "m_8107_"},
                {"serverAiStep", "m_6140_"}, {"customServerAiStep", "m_8024_"}}) {
            MethodNode target = optionalMethod(node, entry[0], entry[1], "()V");
            if (target != null) changed |= guard(target, null, "guardIsolation", "(" + ENTITY + ")Z",
                    RETURN, new VarInsnNode(ALOAD, 0));
        }
        String interaction = "(Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResult;";
        MethodNode target = optionalMethod(node, "interact", "m_6096_", interaction);
        if (target != null && !startsWithCall(target, HOOKS, "guardIsolation", "(" + ENTITY + ")Z")) {
            InsnList code = new InsnList();
            LabelNode resume = new LabelNode();
            append(code, new VarInsnNode(ALOAD, 0), invoke(HOOKS, "guardIsolation", "(" + ENTITY + ")Z"),
                    new JumpInsnNode(IFEQ, resume), invoke(HOOKS, "isolationPass", "()Lnet/minecraft/world/InteractionResult;"),
                    new InsnNode(ARETURN), resume);
            insertGuard(target, code);
            changed = true;
        }
        return changed;
    }

    private static void serverLevel(ClassNode node) {
        MethodNode tick = method(node, "tick", "m_8793_", "(Ljava/util/function/BooleanSupplier;)V");
        if (!startsWithCall(tick, NOC + "Combat", "levelTick", SERVER_LEVEL)) {
            InsnList head = new InsnList();
            append(head, new VarInsnNode(ALOAD, 0), invoke(NOC + "Combat", "levelTick", SERVER_LEVEL));
            tick.instructions.insert(head);
            for (AbstractInsnNode instruction : tick.instructions.toArray()) {
                if (instruction.getOpcode() != RETURN) continue;
                InsnList tail = new InsnList();
                append(tail, new VarInsnNode(ALOAD, 0), invoke(NOC + "Combat", "levelTick", SERVER_LEVEL));
                tick.instructions.insertBefore(instruction, tail);
            }
        }
        MethodNode byId = optionalMethod(node, "getEntity", "m_6815_", "(I)" + ENTITY);
        if (byId != null) filter(byId, "level.id", "filterEntity", ENTITY);
        MethodNode byUuid = optionalMethod(node, "getEntity", "m_8791_", "(Ljava/util/UUID;)" + ENTITY);
        if (byUuid != null) filter(byUuid, "level.uuid", "filterEntity", ENTITY);
        MethodNode all = optionalMethod(node, "getAllEntities", "m_8583_", "()Ljava/lang/Iterable;");
        if (all != null) filter(all, "level.all", "filterAll", "Ljava/lang/Iterable;");
        MethodNode listQuery = optionalMethod(node, "getEntities", "m_261178_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Ljava/util/function/Predicate;Ljava/util/List;I)V");
        if (listQuery != null) purgeListOnReturn(listQuery, "level.entities", 3);
    }

    private static void level(ClassNode node) {
        MethodNode aabbQuery = optionalMethod(node, "getEntities", "m_260826_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;Ljava/util/List;I)V");
        if (aabbQuery != null) purgeListOnReturn(aabbQuery, "baselevel.entities", 4);
        MethodNode typedList = optionalMethod(node, "getEntities", "m_142425_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;)Ljava/util/List;");
        if (typedList != null) filter(typedList, "baselevel.typed_list", "filterList", "Ljava/util/List;");
        MethodNode predList = optionalMethod(node, "getEntities", "m_6249_",
                "(" + ENTITY + "Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;)Ljava/util/List;");
        if (predList != null) filter(predList, "baselevel.pred_list", "filterList", "Ljava/util/List;");
    }

    private static boolean levelGetter(ClassNode node) {
        boolean changed = false;
        MethodNode byId = optionalMethod(node, "get", "m_142597_", "(I)" + ACCESS);
        if (byId != null) { filter(byId, "getter.id", "filter", ACCESS); changed = true; }
        MethodNode byUuid = optionalMethod(node, "get", "m_142694_", "(Ljava/util/UUID;)" + ACCESS);
        if (byUuid != null) { filter(byUuid, "getter.uuid", "filter", ACCESS); changed = true; }
        MethodNode all = optionalMethod(node, "getAll", "m_142273_", "()Ljava/lang/Iterable;");
        if (all != null) { filter(all, "getter.all", "filterAll", "Ljava/lang/Iterable;"); changed = true; }
        String consumer = "Lnet/minecraft/util/AbortableIterationConsumer;";
        MethodNode byType = optionalMethod(node, "get", "m_142690_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;" + consumer + ")V");
        if (byType != null) { wrapConsumerParam(byType, 2); changed = true; }
        MethodNode byAabb = optionalMethod(node, "get", "m_142137_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;" + consumer + ")V");
        if (byAabb != null) { wrapConsumerParam(byAabb, 3); changed = true; }
        return changed;
    }

    private static void client(ClassNode node) {
        String combat = NOC + "ClientCombat";
        MethodNode frame = method(node, "runTick", "m_91383_", "(Z)V");
        if (!calls(opcode(frame.instructions.getFirst(), true), combat, "pollFrame", "()V")) {
            frame.instructions.insert(invoke(combat, "pollFrame", "()V"));
        }

        MethodNode tick = method(node, "tick", "m_91398_", "()V");
        AbstractInsnNode start = opcode(tick.instructions.getFirst(), true);
        if (!(start instanceof LdcInsnNode marker && "client.tick".equals(marker.cst)
                && calls(opcode(start.getNext(), true), HOOKS, "mark", "(Ljava/lang/String;)V"))) {
            tick.instructions.insert(marker("client.tick"));
        }
        for (AbstractInsnNode instruction : tick.instructions.toArray()) {
            if (instruction.getOpcode() == RETURN && !calls(opcode(instruction.getPrevious(), false), combat, "poll", "()V")) {
                tick.instructions.insertBefore(instruction, invoke(combat, "poll", "()V"));
            }
        }
        MethodNode setScreen = optionalMethod(node, "setScreen", "m_91152_", "(Lnet/minecraft/client/gui/screens/Screen;)V");
        if (setScreen != null) {
            guardOn(setScreen, combat, null, "guardSetScreen", "(Lnet/minecraft/client/gui/screens/Screen;)Z",
                    RETURN, new VarInsnNode(ALOAD, 1));
        }
        MethodNode forceSetScreen = optionalMethod(node, "forceSetScreen", "m_91346_",
                "(Lnet/minecraft/client/gui/screens/Screen;)V");
        if (forceSetScreen != null) {
            guardOn(forceSetScreen, combat, null, "guardSetScreen", "(Lnet/minecraft/client/gui/screens/Screen;)Z",
                    RETURN, new VarInsnNode(ALOAD, 1));
        }
        MethodNode setOverlay = optionalMethod(node, "setOverlay", "m_91150_",
                "(Lnet/minecraft/client/gui/screens/Overlay;)V");
        if (setOverlay != null) {
            guardOn(setOverlay, HOOKS, null, "guardClientSetOverlay", "(Ljava/lang/Object;)Z",
                    RETURN, new VarInsnNode(ALOAD, 1));
        }
        MethodNode startAttack = optionalMethod(node, "startAttack", "m_202354_", "()Z");
        if (startAttack != null) {
            guardOn(startAttack, HOOKS, null, "guardClientAttack", "()Z", IRETURN);
        }
        MethodNode handleKeybinds = optionalMethod(node, "handleKeybinds", "m_91279_", "()V");
        if (handleKeybinds != null) {
            appendCallBeforeReturns(handleKeybinds, HOOKS, "onClientKeybindActivity", "(Ljava/lang/Object;)V");
        }
        MethodNode stop = optionalMethod(node, "stop", "m_91395_", "()V");
        if (stop != null) {
            guard(stop, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        String crashReportDesc = "(Lnet/minecraft/CrashReport;)V";
        MethodNode delayCrash = optionalMethod(node, "delayCrash", "m_231412_", crashReportDesc);
        if (delayCrash != null) {
            guard(delayCrash, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        MethodNode delayCrashRaw = optionalMethod(node, "delayCrashRaw", "m_231439_", crashReportDesc);
        if (delayCrashRaw != null) {
            guard(delayCrashRaw, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        MethodNode crash = optionalMethod(node, "crash", "m_91332_", crashReportDesc);
        if (crash != null) {
            guard(crash, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        MethodNode destroy = optionalMethod(node, "destroy", "m_91393_", "()V");
        if (destroy != null) {
            guard(destroy, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        MethodNode close = optionalMethod(node, "close", "close", "()V");
        if (close != null) {
            guard(close, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        wrapMainThreadExceptionShield(node, frame);
    }

    private static void levelRenderer(ClassNode node) {
        String desc = "(" + ENTITY + "DDDFLcom/mojang/blaze3d/vertex/PoseStack;"
                + "Lnet/minecraft/client/renderer/MultiBufferSource;)V";
        MethodNode renderEntity = optionalMethod(node, "renderEntity", "m_109517_", desc);
        if (renderEntity != null) {
            guardOn(renderEntity, NOC + "ClientCombat", null, "suppressRender", "(" + ENTITY + ")Z",
                    RETURN, new VarInsnNode(ALOAD, 1));
        }
    }

    private static void gui(ClassNode node) {
        MethodNode renderHealth = optionalMethod(node, "renderPlayerHealth", "m_280173_",
                "(Lnet/minecraft/client/gui/GuiGraphics;)V");
        if (renderHealth != null && !startsWithCall(renderHealth, HOOKS, "onClientRenderPlayerHealth", "()V")) {
            renderHealth.instructions.insert(invoke(HOOKS, "onClientRenderPlayerHealth", "()V"));
        }
        MethodNode renderHearts = optionalMethod(node, "renderHearts", "m_168688_",
                "(Lnet/minecraft/client/gui/GuiGraphics;Lnet/minecraft/world/entity/player/Player;IIIIFIIIZ)V");
        if (renderHearts != null && !startsWithCall(renderHearts, HOOKS, "onClientRenderPlayerHealth", "()V")) {
            renderHearts.instructions.insert(invoke(HOOKS, "onClientRenderPlayerHealth", "()V"));
        }
    }

    private static void keyboardHandler(ClassNode node) {
        MethodNode keyPress = optionalMethod(node, "keyPress", "m_90893_", "(JIIII)V");
        if (keyPress != null) {
            appendCallBeforeReturns(keyPress, HOOKS, "onClientKeybindActivity", "(Ljava/lang/Object;)V");
        }
    }

    private static void entitySelector(ClassNode node) {
        String desc = "(Lnet/minecraft/commands/CommandSourceStack;)Ljava/util/List;";
        for (MethodNode m : new MethodNode[]{
                optionalMethod(node, "findEntities", "m_121160_", desc),
                optionalMethod(node, "findEntitiesRaw", "m_245733_", desc)}) {
            if (m != null) {
                filter(m, "selector.entities", "filterEntityList", "Ljava/util/List;");
            }
        }
    }

    private static boolean sectionStorage(ClassNode node) {
        boolean changed = false;
        MethodNode getByAabb = optionalMethod(node, "getEntities", "m_261111_",
                "(Lnet/minecraft/world/phys/AABB;Lnet/minecraft/util/AbortableIterationConsumer;)V");
        if (getByAabb != null) {
            wrapConsumerParam(getByAabb, 2);
            changed = true;
        }
        MethodNode getByType = optionalMethod(node, "getEntities", "m_261191_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;"
                        + "Lnet/minecraft/util/AbortableIterationConsumer;)V");
        if (getByType != null) {
            wrapConsumerParam(getByType, 3);
            changed = true;
        }
        return changed;
    }

    private static void appendCallBeforeReturns(MethodNode method, String owner, String name, String desc) {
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

    private static AbstractInsnNode opcode(AbstractInsnNode instruction, boolean forward) {
        while (instruction != null && instruction.getOpcode() < 0) {
            instruction = forward ? instruction.getNext() : instruction.getPrevious();
        }
        return instruction;
    }

    private static boolean calls(AbstractInsnNode instruction, String owner, String name, String descriptor) {
        return instruction instanceof MethodInsnNode call && call.getOpcode() == INVOKESTATIC
                && call.owner.equals(owner) && call.name.equals(name) && call.desc.equals(descriptor);
    }

    private static void renderer(ClassNode node) {
        String descriptor = "(" + ENTITY + "DDDFFLcom/mojang/blaze3d/vertex/PoseStack;"
                + "Lnet/minecraft/client/renderer/MultiBufferSource;I)V";
        MethodNode render = method(node, "render", "m_114384_", descriptor);
        if (startsWithCall(render, NOC + "ClientCombat", "suppressRender", "(" + ENTITY + ")Z")) return;
        InsnList code = new InsnList();
        LabelNode visible = new LabelNode();
        append(code, new VarInsnNode(ALOAD, 1), invoke(NOC + "ClientCombat", "suppressRender", "(" + ENTITY + ")Z"),
                new JumpInsnNode(IFEQ, visible), new InsnNode(RETURN), visible);
        insertGuard(render, code);
    }

    private static void entityRenderer(ClassNode node) {
        MethodNode shouldRender = optionalMethod(node, "shouldRender", "m_5523_",
                "(" + ENTITY + "Lnet/minecraft/client/renderer/culling/Frustum;DDD)Z");
        if (shouldRender != null) {
            guardOn(shouldRender, NOC + "ClientCombat", null, "suppressRender", "(" + ENTITY + ")Z",
                    IRETURN, new VarInsnNode(ALOAD, 1));
        }
        MethodNode render = optionalMethod(node, "render", "m_7392_",
                "(" + ENTITY + "FFLcom/mojang/blaze3d/vertex/PoseStack;"
                        + "Lnet/minecraft/client/renderer/MultiBufferSource;I)V");
        if (render != null) {
            guardOn(render, NOC + "ClientCombat", null, "suppressRender", "(" + ENTITY + ")Z",
                    RETURN, new VarInsnNode(ALOAD, 1));
        }
    }

    private static void livingEntityRenderer(ClassNode node) {
        MethodNode render = optionalMethod(node, "render", "m_7392_",
                "(Lnet/minecraft/world/entity/LivingEntity;FFLcom/mojang/blaze3d/vertex/PoseStack;"
                        + "Lnet/minecraft/client/renderer/MultiBufferSource;I)V");
        if (render != null) {
            guardOn(render, NOC + "ClientCombat", null, "suppressRender", "(" + ENTITY + ")Z",
                    RETURN, new VarInsnNode(ALOAD, 1));
        }
    }

    private static void bufferSource(ClassNode node) {
        String vc = "Lcom/mojang/blaze3d/vertex/VertexConsumer;";
        MethodNode getBuffer = optionalMethod(node, "getBuffer", "m_6299_",
                "(Lnet/minecraft/client/renderer/RenderType;)" + vc);
        if (getBuffer == null) return;
        String desc = "(" + vc + ")" + vc;
        for (AbstractInsnNode insn : getBuffer.instructions) {
            if (calls(insn, NOC + "ClientCombat", "wrapBuffer", desc)) return;
        }
        for (AbstractInsnNode insn : getBuffer.instructions.toArray()) {
            if (insn.getOpcode() == ARETURN) {
                getBuffer.instructions.insertBefore(insn, invoke(NOC + "ClientCombat", "wrapBuffer", desc));
            }
        }
    }

    private static void bossHealthOverlay(ClassNode node) {
        MethodNode update = optionalMethod(node, "update", "m_93711_",
                "(Lnet/minecraft/network/protocol/game/ClientboundBossEventPacket;)V");
        if (update != null) {
            guardOn(update, HOOKS, null, "guardBossHealthUpdate", "(Ljava/lang/Object;)Z",
                    RETURN, new VarInsnNode(ALOAD, 1));
        }
        FieldNode eventsField = null;
        for (FieldNode f : node.fields) {
            if ("Ljava/util/Map;".equals(f.desc) && ("f_93699_".equals(f.name) || "events".equals(f.name))) {
                eventsField = f;
                break;
            }
        }
        MethodNode render = optionalMethod(node, "render", "m_280652_", "(Lnet/minecraft/client/gui/GuiGraphics;)V");
        if (eventsField != null && render != null
                && !startsWithCall(render, HOOKS, "pruneBossOverlay", "(Ljava/lang/Object;)V")) {
            InsnList head = new InsnList();
            append(head, new VarInsnNode(ALOAD, 0),
                    new FieldInsnNode(GETFIELD, node.name, eventsField.name, "Ljava/util/Map;"),
                    invoke(HOOKS, "pruneBossOverlay", "(Ljava/lang/Object;)V"));
            render.instructions.insert(head);
        }
    }

    private static void transientManager(ClassNode node) {
        MethodNode addEntity = optionalMethod(node, "addEntity", "m_157653_", "(" + ACCESS + ")V");
        if (addEntity != null) {
            indexGuard(addEntity, "transient.add", "blockInsertion", ACCESS, RETURN);
        }
    }

    private static void serverBossEvent(ClassNode node) {
        for (MethodNode m : new MethodNode[]{
                optionalMethod(node, "addPlayer", "m_6543_", "(Lnet/minecraft/server/level/ServerPlayer;)V"),
                optionalMethod(node, "setName", "m_6456_", "(Lnet/minecraft/network/chat/Component;)V")}) {
            if (m != null && !startsWithCall(m, HOOKS, "trackServerBossEvent", "(Ljava/lang/Object;)V")) {
                InsnList head = new InsnList();
                append(head, new VarInsnNode(ALOAD, 0), invoke(HOOKS, "trackServerBossEvent", "(Ljava/lang/Object;)V"));
                m.instructions.insert(head);
            }
        }
    }

    private static void lookup(ClassNode node) {
        filter(method(node, "getEntity", "m_156812_", "(I)" + ACCESS), "lookup.id", "filter", ACCESS);
        filter(method(node, "getEntity", "m_156819_", "(Ljava/util/UUID;)" + ACCESS), "lookup.uuid", "filter", ACCESS);
        String iterable = "Ljava/lang/Iterable;";
        filter(method(node, "getAllEntities", "m_156811_", "()" + iterable), "lookup.all", "filterAll", iterable);
        indexGuard(method(node, "add", "m_156814_", "(" + ACCESS + ")V"), "lookup.add", "blockInsertion", ACCESS, RETURN);
        indexGuard(method(node, "remove", "m_156822_", "(" + ACCESS + ")V"), "lookup.remove", "guardIndexRemoval", ACCESS, RETURN);
        MethodNode byType = optionalMethod(node, "getEntities", "m_260822_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/util/AbortableIterationConsumer;)V");
        if (byType != null) wrapConsumerParam(byType, 2);
    }

    private static void section(ClassNode node) {
        indexGuard(method(node, "add", "m_188346_", "(" + ACCESS + ")V"), "section.add", "blockInsertion", ACCESS, RETURN);
        MethodNode remove = optionalMethod(node, "remove", "m_188355_", "(" + ACCESS + ")Z");
        if (remove != null) {
            indexGuard(remove, "section.remove", "guardSectionRemoval", ACCESS, IRETURN);
        }
        MethodNode stream = optionalMethod(node, "getEntities", "m_156845_", "()Ljava/util/stream/Stream;");
        if (stream != null) filter(stream, "section.stream", "filterStream", "Ljava/util/stream/Stream;");
    }

    private static void manager(ClassNode node) {
        indexGuard(method(node, "addEntity", "m_157538_", "(" + ACCESS + "Z)Z"),
                "manager.add", "blockWorldEntry", ACCESS, IRETURN);
    }

    private static void tickList(ClassNode node) {
        indexGuard(method(node, "add", "m_156908_", "(" + ENTITY + ")V"), "tick.add", "blockInsertion", ENTITY, RETURN);
        indexGuard(method(node, "remove", "m_156912_", "(" + ENTITY + ")V"), "tick.remove", "guardIndexRemoval", ENTITY, RETURN);
    }

    private static void inventory(ClassNode node) {
        String inventory = "Lnet/minecraft/world/entity/player/Inventory;";
        String stack = "Lnet/minecraft/world/item/ItemStack;";
        guard(method(node, "setItem", "m_6836_", "(I" + stack + ")V"), null, "guardInventory",
                "(" + inventory + "I" + stack + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1), new VarInsnNode(ALOAD, 2));

        guardOn(method(node, "removeItem", "m_7407_", "(II)" + stack), HOLDER, null,
                "protectInventorySlot", "(" + inventory + "I)Z", ARETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1));
        guardOn(method(node, "removeItemNoUpdate", "m_8016_", "(I)" + stack), HOLDER, null,
                "protectInventorySlot", "(" + inventory + "I)Z", ARETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1));
        guardOn(method(node, "removeItem", "m_36057_", "(" + stack + ")V"), HOLDER, null,
                "protectInventoryStack", "(" + inventory + stack + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        // removeFromSelected delegates to removeItem(int, int) on both runtime mappings.
        guardOn(method(node, "clearContent", "m_6211_", "()V"), HOLDER, null,
                "clearInventory", "(" + inventory + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        guardOn(method(node, "dropAll", "m_36071_", "()V"), HOLDER, null,
                "dropInventory", "(" + inventory + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        guardOn(method(node, "replaceWith", "m_36006_", "(" + inventory + ")V"), HOLDER, null,
                "replaceInventory", "(" + inventory + inventory + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));

        String predicate = "Ljava/util/function/Predicate;";
        MethodNode clear = method(node, "clearOrCountMatchingItems", "m_36022_",
                "(" + predicate + "ILnet/minecraft/world/Container;)I");
        String filter = "(" + inventory + predicate + "I)" + predicate;
        if (!startsWithCall(clear, HOLDER, "filterInventoryRemoval", filter)) {
            InsnList head = new InsnList();
            append(head, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1), new VarInsnNode(ILOAD, 2),
                    invoke(HOLDER, "filterInventoryRemoval", filter), new VarInsnNode(ASTORE, 1));
            clear.instructions.insert(head);
        }
        MethodNode swapPaint = optionalMethod(node, "swapPaint", "m_35988_", "(D)V");
        appendCallBeforeReturns(swapPaint, HOOKS, "onClientInventorySlotActivity", "(" + inventory + ")V");
        MethodNode pickSlot = optionalMethod(node, "pickSlot", "m_36038_", "(I)V");
        appendCallBeforeReturns(pickSlot, HOOKS, "onClientInventorySlotActivity", "(" + inventory + ")V");
    }

    private static void connection(ClassNode node) {
        guard(method(node, "disconnect", "m_129507_", "(Lnet/minecraft/network/chat/Component;)V"),
                "owner.connection_disconnect.woven", "guardConnectionDisconnect",
                "(Lnet/minecraft/network/Connection;)Z", RETURN, new VarInsnNode(ALOAD, 0));
    }

    private static void packetListener(ClassNode node) {
        String listener = "Lnet/minecraft/server/network/ServerGamePacketListenerImpl;";
        String component = "(Lnet/minecraft/network/chat/Component;)V";
        guard(method(node, "disconnect", "m_9942_", component), null,
                "guardListenerDisconnect", "(" + listener + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        guard(method(node, "onDisconnect", "m_7026_", component), null,
                "guardListenerDisconnect", "(" + listener + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        String carriedPacket = "Lnet/minecraft/network/protocol/game/ServerboundSetCarriedItemPacket;";
        MethodNode handleCarried = optionalMethod(node, "handleSetCarriedItem", "m_7798_",
                "(" + carriedPacket + ")V");
        if (handleCarried != null) {
            guard(handleCarried, "holder.carried_packet.woven", "guardSetCarriedItem",
                    "(" + listener + carriedPacket + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        String clickDesc = "(Lnet/minecraft/network/protocol/game/ServerboundContainerClickPacket;)V";
        appendCallBeforeReturns(optionalMethod(node, "handleContainerClick", "m_5914_", clickDesc),
                HOOKS, "onServerPacketInventoryActivity", "(" + listener + ")V");
        String creativeDesc = "(Lnet/minecraft/network/protocol/game/ServerboundSetCreativeModeSlotPacket;)V";
        appendCallBeforeReturns(optionalMethod(node, "handleSetCreativeModeSlot", "m_5964_", creativeDesc),
                HOOKS, "onServerPacketInventoryActivity", "(" + listener + ")V");
        String actionDesc = "(Lnet/minecraft/network/protocol/game/ServerboundPlayerActionPacket;)V";
        appendCallBeforeReturns(optionalMethod(node, "handlePlayerAction", "m_7502_", actionDesc),
                HOOKS, "onServerPacketInventoryActivity", "(" + listener + ")V");
    }

    private static void attributeInstance(ClassNode node) {
        String attrInst = "Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;";
        MethodNode setBase = optionalMethod(node, "setBaseValue", "m_22100_", "(D)V");
        if (setBase != null && !startsWithCall(setBase, HOOKS, "clampHolderAttributeBase", "(" + attrInst + "D)D")) {
            InsnList head = new InsnList();
            append(head, new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    invoke(HOOKS, "clampHolderAttributeBase", "(" + attrInst + "D)D"),
                    new VarInsnNode(DSTORE, 1));
            setBase.instructions.insert(head);
        }
        MethodNode addTransient = optionalMethod(node, "addTransientModifier", "m_22118_",
                "(Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)V");
        if (addTransient != null) {
            guard(addTransient, "holder.attr_mod.woven", "guardHolderAttributeModifier",
                    "(" + attrInst + "Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode addPermanent = optionalMethod(node, "addPermanentModifier", "m_22125_",
                "(Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)V");
        if (addPermanent != null) {
            guard(addPermanent, "holder.attr_mod.woven", "guardHolderAttributeModifier",
                    "(" + attrInst + "Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        for (MethodNode getter : new MethodNode[]{
                optionalMethod(node, "getValue", "m_22135_", "()D"),
                optionalMethod(node, "getBaseValue", "m_22115_", "()D")}) {
            if (getter == null || startsWithMarker(getter, "holder.attr_filter.woven")) continue;
            getter.instructions.insert(marker("holder.attr_filter.woven"));
            for (AbstractInsnNode insn : getter.instructions.toArray()) {
                if (insn.getOpcode() == DRETURN) {
                    InsnList wrap = new InsnList();
                    append(wrap, new VarInsnNode(ALOAD, 0),
                            invoke(HOOKS, "filterHolderAttributeValue", "(D" + attrInst + ")D"));
                    getter.instructions.insertBefore(insn, wrap);
                }
            }
        }
    }

    private static void synchedEntityData(ClassNode node) {
        String data = "Lnet/minecraft/network/syncher/SynchedEntityData;";
        String accessor = "Lnet/minecraft/network/syncher/EntityDataAccessor;";
        String desc = "(" + data + accessor + "Ljava/lang/Object;)Z";
        for (MethodNode setMethod : new MethodNode[]{
                optionalMethod(node, "set", "m_135381_", "(" + accessor + "Ljava/lang/Object;)V"),
                optionalMethod(node, "set", "m_276349_", "(" + accessor + "Ljava/lang/Object;Z)V")}) {
            if (setMethod != null) {
                guard(setMethod, "holder.synched_set.woven", "guardSynchedDataSet", desc, RETURN,
                        new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1), new VarInsnNode(ALOAD, 2));
            }
        }
        MethodNode assignValues = optionalMethod(node, "assignValues", "m_135356_", "(Ljava/util/List;)V");
        if (assignValues != null && !startsWithCall(assignValues, HOOKS, "filterSynchedAssignValues",
                "(" + data + "Ljava/util/List;)Ljava/util/List;")) {
            InsnList head = new InsnList();
            append(head, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1),
                    invoke(HOOKS, "filterSynchedAssignValues", "(" + data + "Ljava/util/List;)Ljava/util/List;"),
                    new VarInsnNode(ASTORE, 1));
            assignValues.instructions.insert(head);
        }
        MethodNode getMethod = optionalMethod(node, "get", "m_135370_",
                "(" + accessor + ")Ljava/lang/Object;");
        if (getMethod != null && !startsWithMarker(getMethod, "holder.synched_get.woven")) {
            getMethod.instructions.insert(marker("holder.synched_get.woven"));
            int valSlot = getMethod.maxLocals++;
            for (AbstractInsnNode insn : getMethod.instructions.toArray()) {
                if (insn.getOpcode() == ARETURN) {
                    InsnList filter = new InsnList();
                    append(filter, new VarInsnNode(ASTORE, valSlot),
                            new VarInsnNode(ALOAD, 0),
                            new VarInsnNode(ALOAD, 1),
                            new VarInsnNode(ALOAD, valSlot),
                            invoke(HOOKS, "filterSynchedDataGet",
                                    "(" + data + accessor + "Ljava/lang/Object;)Ljava/lang/Object;"));
                    getMethod.instructions.insertBefore(insn, filter);
                }
            }
        }
    }

    private static void dataItem(ClassNode node) {
        String item = "Lnet/minecraft/network/syncher/SynchedEntityData$DataItem;";
        MethodNode setValue = optionalMethod(node, "setValue", "m_135397_", "(Ljava/lang/Object;)V");
        if (setValue != null) {
            guard(setValue, "holder.dataitem_set.woven", "guardDataItemSetValue",
                    "(" + item + "Ljava/lang/Object;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
    }

    private static void serverPlayer(ClassNode node) {
        guardDirectScreenAccess(node);
        entitySubclass(node);
        MethodNode setGameMode = optionalMethod(node, "setGameMode", "m_143403_",
                "(Lnet/minecraft/world/level/GameType;)Z");
        if (setGameMode != null) {
            guard(setGameMode, "holder.gamemode.woven", "guardGameMode",
                    "(" + ENTITY + "Lnet/minecraft/world/level/GameType;)Z", IRETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
    }

    private static void clientLevel(ClassNode node) {
        String reason = "Lnet/minecraft/world/entity/Entity$RemovalReason;";
        MethodNode removeEntity = optionalMethod(node, "removeEntity", "m_171642_", "(I" + reason + ")V");
        if (removeEntity != null) {
            guard(removeEntity, "holder.client_remove.woven", "guardClientRemoveEntity",
                    "(Lnet/minecraft/world/level/Level;I" + reason + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1), new VarInsnNode(ALOAD, 2));
        }
        MethodNode addEntity = optionalMethod(node, "addEntity", "m_104739_", "(I" + ENTITY + ")V");
        if (addEntity != null) {
            guardOn(addEntity, NOC + "ClientCombat", null, "suppressRender", "(" + ENTITY + ")Z",
                    RETURN, new VarInsnNode(ALOAD, 2));
        }
        MethodNode entitiesForRendering = optionalMethod(node, "entitiesForRendering", "m_104735_",
                "()Ljava/lang/Iterable;");
        if (entitiesForRendering != null) {
            String desc = "(Ljava/lang/Iterable;)Ljava/lang/Iterable;";
            boolean already = false;
            for (AbstractInsnNode insn : entitiesForRendering.instructions) {
                if (calls(insn, NOC + "ClientCombat", "filterClientEntities", desc)) {
                    already = true;
                    break;
                }
            }
            if (!already) {
                for (AbstractInsnNode insn : entitiesForRendering.instructions.toArray()) {
                    if (insn.getOpcode() == ARETURN) {
                        entitiesForRendering.instructions.insertBefore(
                                insn, invoke(NOC + "ClientCombat", "filterClientEntities", desc));
                    }
                }
            }
        }
    }

    private static void clientPacketListener(ClassNode node) {
        String pkt = "Lnet/minecraft/network/protocol/game/ClientboundRemoveEntitiesPacket;";
        MethodNode handle = optionalMethod(node, "handleRemoveEntities", "m_182047_", "(" + pkt + ")V");
        if (handle != null) {
            String desc = "(" + pkt + ")V";
            boolean wrapped = false;
            for (AbstractInsnNode insn : handle.instructions) {
                if (calls(insn, NOC + "ClientCombat", "onVanillaRemovePost", desc)) {
                    wrapped = true;
                    break;
                }
            }
            if (!wrapped) {
                for (AbstractInsnNode insn : handle.instructions.toArray()) {
                    if (insn.getOpcode() == RETURN) {
                        InsnList tail = new InsnList();
                        append(tail, new VarInsnNode(ALOAD, 1), invoke(NOC + "ClientCombat", "onVanillaRemovePost", desc));
                        handle.instructions.insertBefore(insn, tail);
                    }
                }
            }
        }
        MethodNode entityEvent = optionalMethod(node, "handleEntityEvent", "m_7628_",
                "(Lnet/minecraft/network/protocol/game/ClientboundEntityEventPacket;)V");
        if (entityEvent != null) {
            guard(entityEvent, "holder.client_entity_event.woven", "guardClientEntityEventPacket",
                    "(Lnet/minecraft/network/protocol/game/ClientboundEntityEventPacket;)Z", RETURN,
                    new VarInsnNode(ALOAD, 1));
        }
        MethodNode setSlot = optionalMethod(node, "handleContainerSetSlot", "m_5735_",
                "(Lnet/minecraft/network/protocol/game/ClientboundContainerSetSlotPacket;)V");
        if (setSlot != null) {
            guard(setSlot, "holder.client_set_slot.woven", "guardClientSetSlotPacket",
                    "(Lnet/minecraft/network/protocol/game/ClientboundContainerSetSlotPacket;)Z", RETURN,
                    new VarInsnNode(ALOAD, 1));
        }
        MethodNode setContent = optionalMethod(node, "handleContainerSetContent", "m_6837_",
                "(Lnet/minecraft/network/protocol/game/ClientboundContainerSetContentPacket;)V");
        if (setContent != null) {
            guard(setContent, "holder.client_set_content.woven", "guardClientSetContentPacket",
                    "(Lnet/minecraft/network/protocol/game/ClientboundContainerSetContentPacket;)Z", RETURN,
                    new VarInsnNode(ALOAD, 1));
        }
    }

    private static void clientSetHealthPacket(ClassNode node) {
        FieldNode healthField = null;
        for (FieldNode f : node.fields) {
            if ("F".equals(f.desc) && ("f_133233_".equals(f.name) || "health".equals(f.name))) {
                healthField = f;
                break;
            }
        }
        MethodNode handle = optionalMethod(node, "handle", "m_5797_",
                "(Lnet/minecraft/network/protocol/game/ClientGamePacketListener;)V");
        if (healthField != null && handle != null) {
            guardOn(handle, HOOKS, null, "guardClientHealthPacket", "(F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new FieldInsnNode(GETFIELD, node.name, healthField.name, "F"));
        }
    }

    private static void clientCombatKillPacket(ClassNode node) {
        FieldNode idField = null;
        for (FieldNode f : node.fields) {
            if ("I".equals(f.desc) && ("f_179058_".equals(f.name) || "playerId".equals(f.name))) {
                idField = f;
                break;
            }
        }
        MethodNode handle = optionalMethod(node, "handle", "m_5797_",
                "(Lnet/minecraft/network/protocol/game/ClientGamePacketListener;)V");
        if (idField != null && handle != null) {
            guardOn(handle, HOOKS, null, "guardClientCombatKillPacket", "(I)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new FieldInsnNode(GETFIELD, node.name, idField.name, "I"));
        }
    }

    private static void minecraftServer(ClassNode node) {
        MethodNode tickServer = optionalMethod(node, "tickServer", "m_5705_",
                "(Ljava/util/function/BooleanSupplier;)V");
        if (tickServer != null) {
            if (!startsWithCall(tickServer, HOOKS, "pulseHolderServerTick", "(Lnet/minecraft/server/MinecraftServer;)V")) {
                InsnList head = new InsnList();
                append(head, new VarInsnNode(ALOAD, 0),
                        invoke(HOOKS, "pulseHolderServerTick", "(Lnet/minecraft/server/MinecraftServer;)V"));
                tickServer.instructions.insert(head);
            }
            wrapMainThreadExceptionShield(node, tickServer);
        }
    }

    private static void wrapMainThreadExceptionShield(ClassNode owner, MethodNode method) {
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

    private static boolean isInstrumentationMethod(MethodNode m, boolean isClassFileTransformer,
            java.util.Set<String> flaggedFields) {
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

    private static boolean guardAlwaysBlockedTamper(ClassNode node) {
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
            if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof org.objectweb.asm.Type t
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

    private static java.util.Set<String> collectInstrumentationFields(ClassNode node) {
        java.util.Set<String> flagged = new java.util.HashSet<>();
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

    private static boolean guardDynamicInstrumentation(ClassNode node) {
        return guardDynamicInstrumentation(node, true);
    }

    private static boolean guardDynamicInstrumentation(ClassNode node, boolean allowCombatHooks) {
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
            java.util.Set<String> flaggedFields = collectInstrumentationFields(node);
            java.util.Set<MethodNode> toStub = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
            java.util.Set<String> stubKeys = new java.util.HashSet<>();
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
                    || startsWithCall(m, HOOKS, "sanitizeClassBytes", "([B)[B")) {
                continue;
            }
            org.objectweb.asm.Type[] args = org.objectweb.asm.Type.getArgumentTypes(m.desc);
            int slot = (m.access & ACC_STATIC) == 0 ? 1 : 0;
            InsnList head = new InsnList();
            for (org.objectweb.asm.Type arg : args) {
                if (arg.getSort() == org.objectweb.asm.Type.ARRAY && "[B".equals(arg.getDescriptor())) {
                    append(head, new VarInsnNode(ALOAD, slot),
                            invoke(HOOKS, "sanitizeClassBytes", "([B)[B"),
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

    public static byte[] sanitizeLoadedBytes(byte[] source) {
        if (source == null || source.length < 16) {
            return null;
        }
        try {
            String internalName = new ClassReader(source).getClassName();
            if (internalName == null || internalName.startsWith("scorn/noc/")
                    || internalName.startsWith("scorn/noc/runtime/")) {
                return null;
            }
            return transform(internalName, source, false, null);
        } catch (Throwable ignored) {
            return null;
        }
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
        org.objectweb.asm.Type ret = org.objectweb.asm.Type.getReturnType(m.desc);
        switch (ret.getSort()) {
            case org.objectweb.asm.Type.VOID -> m.instructions.add(new InsnNode(RETURN));
            case org.objectweb.asm.Type.BOOLEAN, org.objectweb.asm.Type.BYTE,
                 org.objectweb.asm.Type.CHAR, org.objectweb.asm.Type.SHORT,
                 org.objectweb.asm.Type.INT -> {
                m.instructions.add(new InsnNode(ICONST_0));
                m.instructions.add(new InsnNode(IRETURN));
            }
            case org.objectweb.asm.Type.LONG -> {
                m.instructions.add(new InsnNode(LCONST_0));
                m.instructions.add(new InsnNode(LRETURN));
            }
            case org.objectweb.asm.Type.FLOAT -> {
                m.instructions.add(new InsnNode(FCONST_0));
                m.instructions.add(new InsnNode(FRETURN));
            }
            case org.objectweb.asm.Type.DOUBLE -> {
                m.instructions.add(new InsnNode(DCONST_0));
                m.instructions.add(new InsnNode(DRETURN));
            }
            case org.objectweb.asm.Type.ARRAY -> {
                int dims = ret.getDimensions();
                for (int i = 0; i < dims; i++) {
                    m.instructions.add(new InsnNode(ICONST_0));
                }
                if (dims == 1) {
                    org.objectweb.asm.Type elem = ret.getElementType();
                    int primitiveType = switch (elem.getSort()) {
                        case org.objectweb.asm.Type.BOOLEAN -> T_BOOLEAN;
                        case org.objectweb.asm.Type.CHAR -> T_CHAR;
                        case org.objectweb.asm.Type.FLOAT -> T_FLOAT;
                        case org.objectweb.asm.Type.DOUBLE -> T_DOUBLE;
                        case org.objectweb.asm.Type.BYTE -> T_BYTE;
                        case org.objectweb.asm.Type.SHORT -> T_SHORT;
                        case org.objectweb.asm.Type.INT -> T_INT;
                        case org.objectweb.asm.Type.LONG -> T_LONG;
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

    public static byte[] neutralizeLoadedClass(byte[] source) {
        return neutralizeLoadedClass(source, null, null);
    }

    public static byte[] neutralizeLoadedClass(byte[] source, String targetMethodName, String targetMethodDesc) {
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

    private static void trackingMap(ClassNode node) {
        String packet = "Lnet/minecraft/network/protocol/Packet;";
        guard(method(node, "addEntity", "m_140199_", "(" + ENTITY + ")V"), null,
                "committedRetirement", "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
        guard(method(node, "broadcast", "m_140201_", "(" + ENTITY + packet + ")V"), null,
                "committedRetirement", "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
        guard(method(node, "broadcastAndSend", "m_140333_", "(" + ENTITY + packet + ")V"), null,
                "committedRetirement", "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
    }

    private static void trackedEntity(ClassNode node) {
        trackingGuard(node, "broadcast", "m_140489_", "(Lnet/minecraft/network/protocol/Packet;)V", "f_140472_");
        trackingGuard(node, "broadcastAndSend", "m_140499_", "(Lnet/minecraft/network/protocol/Packet;)V", "f_140472_");
        trackingGuard(node, "updatePlayer", "m_140497_", "(Lnet/minecraft/server/level/ServerPlayer;)V", "f_140472_");
    }

    private static void syncEntity(ClassNode node) {
        trackingGuard(node, "sendChanges", "m_8533_", "()V", "f_8510_");
        trackingGuard(node, "addPairing", "m_8541_", "(Lnet/minecraft/server/level/ServerPlayer;)V", "f_8510_");
        trackingGuard(node, "sendPairingData", "m_289200_",
                "(Lnet/minecraft/server/level/ServerPlayer;Ljava/util/function/Consumer;)V", "f_8510_");
    }

    private static void trackingGuard(ClassNode node, String official, String srg, String descriptor, String field) {
        String entityField = null;
        for (FieldNode candidate : node.fields) {
            if (candidate.desc.equals(ENTITY) && (candidate.name.equals(field) || candidate.name.equals("entity"))) {
                entityField = candidate.name;
                break;
            }
        }
        if (entityField == null) throw new IllegalStateException("Missing tracking entity field " + node.name);
        guardOn(method(node, official, srg, descriptor), HOOKS, null, "committedRetirement", "(" + ENTITY + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new FieldInsnNode(GETFIELD, node.name, entityField, ENTITY));
    }

    private static void playerList(ClassNode node) {
        String serverPlayer = "Lnet/minecraft/server/level/ServerPlayer;";
        guard(method(node, "remove", "m_11286_", "(" + serverPlayer + ")V"), null,
                "guardPlayerListRemove", "(" + serverPlayer + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
    }

    private static MethodNode optionalMethod(ClassNode node, String official, String srg, String descriptor) {
        for (MethodNode method : node.methods) {
            if ((method.access & (ACC_ABSTRACT | ACC_NATIVE)) == 0 && method.instructions.size() > 0
                    && method.desc.equals(descriptor) && (method.name.equals(srg) || method.name.equals(official))) {
                return method;
            }
        }
        return null;
    }

    private static MethodNode method(ClassNode node, String official, String srg, String descriptor) {
        MethodNode found = optionalMethod(node, official, srg, descriptor);
        if (found != null) return found;
        throw new IllegalStateException("Missing Nocturne ASM target " + node.name + "." + srg + descriptor);
    }

    private static boolean isEntityHierarchy(String internalName, String superName) {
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
        ClassLoader selfLoader = NocTransformer.class.getClassLoader();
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

    private static boolean isPreScannedSubclassOf(String internalName, Set<String> roots) {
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

    private static boolean isClassHierarchy(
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
        ClassLoader selfLoader = NocTransformer.class.getClassLoader();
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

    private static boolean isLevelGetterHierarchy(ClassNode node) {
        if (node == null || !isCustomNonVanillaEntity(node.name)) return false;
        if (node.interfaces != null && node.interfaces.contains("net/minecraft/world/level/entity/LevelEntityGetter")) {
            GETTER_HIERARCHY.putIfAbsent(node.name, Boolean.TRUE);
            return true;
        }
        return isClassHierarchy(node.name, node.superName, GETTER_HIERARCHY,
                Set.of("net/minecraft/world/level/entity/LevelEntityGetter",
                        "net/minecraft/world/level/entity/LevelEntityGetterAdapter"));
    }

    private static boolean isSectionStorageHierarchy(ClassNode node) {
        if (node == null || !isCustomNonVanillaEntity(node.name)) return false;
        return isClassHierarchy(node.name, node.superName, SECTION_STORAGE_HIERARCHY,
                Set.of("net/minecraft/world/level/entity/EntitySectionStorage"));
    }

    private static boolean isLevelHierarchy(String internalName, String superName) {
        return isClassHierarchy(internalName, superName, LEVEL_HIERARCHY,
                Set.of("net/minecraft/server/level/ServerLevel",
                        "net/minecraft/client/multiplayer/ClientLevel",
                        "net/minecraft/world/level/Level"));
    }

    private static boolean levelSubclass(ClassNode node) {
        boolean changed = false;
        MethodNode byId = optionalMethod(node, "getEntity", "m_6815_", "(I)" + ENTITY);
        if (byId != null && !startsWithMarker(byId, "level.id")) {
            filter(byId, "level.id", "filterEntity", ENTITY);
            changed = true;
        }
        MethodNode byUuid = optionalMethod(node, "getEntity", "m_8791_", "(Ljava/util/UUID;)" + ENTITY);
        if (byUuid != null && !startsWithMarker(byUuid, "level.uuid")) {
            filter(byUuid, "level.uuid", "filterEntity", ENTITY);
            changed = true;
        }
        MethodNode all = optionalMethod(node, "getAllEntities", "m_8583_", "()Ljava/lang/Iterable;");
        if (all != null && !startsWithMarker(all, "level.all")) {
            filter(all, "level.all", "filterAll", "Ljava/lang/Iterable;");
            changed = true;
        }
        MethodNode forRender = optionalMethod(node, "entitiesForRendering", "m_104735_", "()Ljava/lang/Iterable;");
        if (forRender != null && !startsWithMarker(forRender, "level.render_all")) {
            filter(forRender, "level.render_all", "filterAll", "Ljava/lang/Iterable;");
            changed = true;
        }
        MethodNode listQuery = optionalMethod(node, "getEntities", "m_261178_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Ljava/util/function/Predicate;Ljava/util/List;I)V");
        if (listQuery != null && !startsWithMarker(listQuery, "level.entities")) {
            purgeListOnReturn(listQuery, "level.entities", 3);
            changed = true;
        }
        MethodNode aabbQuery = optionalMethod(node, "getEntities", "m_260826_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;Ljava/util/List;I)V");
        if (aabbQuery != null && !startsWithMarker(aabbQuery, "baselevel.entities")) {
            purgeListOnReturn(aabbQuery, "baselevel.entities", 4);
            changed = true;
        }
        MethodNode typedList = optionalMethod(node, "getEntities", "m_142425_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;)Ljava/util/List;");
        if (typedList != null && !startsWithMarker(typedList, "baselevel.typed_list")) {
            filter(typedList, "baselevel.typed_list", "filterList", "Ljava/util/List;");
            changed = true;
        }
        MethodNode predList = optionalMethod(node, "getEntities", "m_6249_",
                "(" + ENTITY + "Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;)Ljava/util/List;");
        if (predList != null && !startsWithMarker(predList, "baselevel.pred_list")) {
            filter(predList, "baselevel.pred_list", "filterList", "Ljava/util/List;");
            changed = true;
        }
        String reason = "Lnet/minecraft/world/entity/Entity$RemovalReason;";
        MethodNode removeEntity = optionalMethod(node, "removeEntity", "m_171642_", "(I" + reason + ")V");
        if (removeEntity != null) {
            changed |= guard(removeEntity, "holder.client_remove.woven", "guardClientRemoveEntity",
                    "(Lnet/minecraft/world/level/Level;I" + reason + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1), new VarInsnNode(ALOAD, 2));
        }
        return changed;
    }

    private static String readSuperName(String internalName, ClassLoader primary, ClassLoader fallback) {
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

    private static boolean isCustomNonVanillaEntity(String internalName) {
        return internalName != null
                && !internalName.startsWith("net/minecraft/")
                && !internalName.startsWith("net/minecraftforge/")
                && !internalName.startsWith("com/mojang/")
                && !internalName.startsWith("scorn/noc/")
                && !internalName.startsWith("java/")
                && !internalName.startsWith("javax/");
    }

    private static boolean isBossEventSubclass(String internalName, String superName) {
        return isClassHierarchy(internalName, superName, BOSS_EVENT_HIERARCHY,
                Set.of("net/minecraft/world/BossEvent",
                        "net/minecraft/server/level/ServerBossEvent"));
    }

    private static boolean guardCustomBossEvent(ClassNode node) {
        MethodNode progress = optionalMethod(node, "getProgress", "m_142717_", "()F");
        if (progress == null || startsWithCall(progress, HOOKS, "isBossEventRetired", "(Ljava/lang/Object;)Z")) {
            return false;
        }
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        append(code,
                new VarInsnNode(ALOAD, 0),
                invoke(HOOKS, "isBossEventRetired", "(Ljava/lang/Object;)Z"),
                new JumpInsnNode(IFEQ, resume),
                new InsnNode(FCONST_0),
                new InsnNode(FRETURN),
                resume);
        insertGuard(progress, code);
        return true;
    }

    private static boolean guardHealthDelegates(ClassNode node, MethodNode getHealth) {
        if (node == null || !isCustomNonVanillaEntity(node.name)) return false;
        java.util.Set<String> candidateKeys = new java.util.HashSet<>();
        java.util.Set<String> pending = HEALTH_DELEGATES_BY_OWNER.get(node.name);
        if (pending != null) {
            candidateKeys.addAll(pending);
        }
        if (getHealth != null && getHealth.instructions != null) {
            for (AbstractInsnNode insn : getHealth.instructions) {
                if (!(insn instanceof MethodInsnNode call)) continue;
                int op = call.getOpcode();
                if ((op != INVOKEVIRTUAL && op != INVOKESPECIAL) || call.name == null || call.desc == null) {
                    continue;
                }
                if (!call.owner.equals(node.name) && !call.owner.equals(node.superName)) {
                    continue;
                }
                if ("<init>".equals(call.name) || "<clinit>".equals(call.name)
                        || "getHealth".equals(call.name) || "m_21223_".equals(call.name)
                        || "getMaxHealth".equals(call.name) || "m_21233_".equals(call.name)
                        || "getAbsorptionAmount".equals(call.name) || "m_6103_".equals(call.name)) {
                    continue;
                }
                if (!isSupportedHealthDelegateDesc(call.desc)) {
                    continue;
                }
                String key = call.name + call.desc;
                candidateKeys.add(key);
                if (call.owner.equals(node.superName) && isCustomNonVanillaEntity(call.owner)) {
                    HEALTH_DELEGATES_BY_OWNER
                            .computeIfAbsent(call.owner, ignored -> ConcurrentHashMap.newKeySet())
                            .add(key);
                }
            }
        }
        if (candidateKeys.isEmpty()) return false;
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if ((m.access & (ACC_STATIC | ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() == 0) {
                continue;
            }
            if (candidateKeys.contains(m.name + m.desc)) {
                modified |= guardRetiredZeroDelegate(node, m);
            }
        }
        return modified;
    }

    private static boolean isSupportedHealthDelegateDesc(String desc) {
        return "()F".equals(desc)
                || "()D".equals(desc)
                || "()Ljava/lang/Float;".equals(desc)
                || "()Ljava/lang/Double;".equals(desc)
                || "()[F".equals(desc)
                || "()[Ljava/lang/Object;".equals(desc)
                || "([Ljava/lang/Object;)F".equals(desc)
                || "([Ljava/lang/Object;)Ljava/lang/Float;".equals(desc)
                || "([Ljava/lang/Object;)Ljava/lang/Object;".equals(desc)
                || "([Ljava/lang/Object;)[Ljava/lang/Object;".equals(desc);
    }

    private static boolean guardRetiredZeroDelegate(ClassNode owner, MethodNode method) {
        if (startsWithCall(method, HOOKS, "guardRetiredHealth", "(" + ENTITY + ")Z")) {
            return false;
        }
        boolean hasVarargsObjArray = method.desc != null && method.desc.startsWith("([Ljava/lang/Object;)");
        String retDesc = org.objectweb.asm.Type.getReturnType(method.desc).getDescriptor();
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        append(code,
                new VarInsnNode(ALOAD, 0),
                invoke(HOOKS, "guardRetiredHealth", "(" + ENTITY + ")Z"),
                new JumpInsnNode(IFEQ, resume));
        if (hasVarargsObjArray) {
            LabelNode returnZero = new LabelNode();
            append(code,
                    new VarInsnNode(ALOAD, 1),
                    new JumpInsnNode(IFNULL, returnZero),
                    new VarInsnNode(ALOAD, 1),
                    new InsnNode(ARRAYLENGTH),
                    new JumpInsnNode(IFNE, resume),
                    returnZero);
            if ((owner.version & 0xFFFF) >= V1_6) {
                code.add(new FrameNode(F_SAME, 0, null, 0, null));
            }
        }
        switch (retDesc) {
            case "F" -> {
                code.add(new InsnNode(FCONST_0));
                code.add(new InsnNode(FRETURN));
            }
            case "D" -> {
                code.add(new InsnNode(DCONST_0));
                code.add(new InsnNode(DRETURN));
            }
            case "Ljava/lang/Float;" -> {
                code.add(invoke(HOOKS, "zeroDelegateBoxedFloat", "()Ljava/lang/Float;"));
                code.add(new InsnNode(ARETURN));
            }
            case "Ljava/lang/Double;" -> {
                code.add(invoke(HOOKS, "zeroDelegateBoxedDouble", "()Ljava/lang/Double;"));
                code.add(new InsnNode(ARETURN));
            }
            case "[F" -> {
                code.add(invoke(HOOKS, "zeroDelegateFloatArray", "()[F"));
                code.add(new InsnNode(ARETURN));
            }
            case "[Ljava/lang/Object;", "Ljava/lang/Object;" -> {
                code.add(invoke(HOOKS, "zeroDelegateObjectArray", "()[Ljava/lang/Object;"));
                code.add(new InsnNode(ARETURN));
            }
            default -> {
                return false;
            }
        }
        code.add(resume);
        insertGuard(method, code);
        return true;
    }

    private static boolean weaveHealthWriteBridge(ClassNode node) {
        if (node == null || !isCustomNonVanillaEntity(node.name)) return false;
        for (MethodNode existing : node.methods) {
            if (HEALTH_BRIDGE_METHOD.equals(existing.name) && "(F)Z".equals(existing.desc)) {
                return false;
            }
        }

        List<FieldRefSpec> healthAccessors = new ArrayList<>();
        List<FieldRefSpec> healthFields = new ArrayList<>();
        collectHealthBackingSources(node, healthAccessors, healthFields);

        java.util.Set<String> knownAccessorKeys = new java.util.HashSet<>();
        for (FieldRefSpec acc : healthAccessors) {
            knownAccessorKeys.add(acc.key());
        }
        java.util.Set<String> knownFieldKeys = new java.util.HashSet<>();
        for (FieldRefSpec fld : healthFields) {
            knownFieldKeys.add(fld.key());
        }

        MethodNode bestTarget = null;
        FieldInsnNode bestTokenField = null;
        int bestPriority = 0; // 4 = confirmed health accessor/field write, 3 = tokenized synched write, 2 = health-named setter

        for (MethodNode m : node.methods) {
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)
                    || (m.access & (ACC_STATIC | ACC_ABSTRACT | ACC_NATIVE)) != 0
                    || m.instructions == null || m.instructions.size() == 0) {
                continue;
            }
            if ("setHealth".equals(m.name) || "m_21153_".equals(m.name)
                    || "setAbsorptionAmount".equals(m.name) || "m_7911_".equals(m.name)
                    || "heal".equals(m.name) || "m_5634_".equals(m.name)) {
                continue;
            }
            if (!isSupportedHealthSetterDesc(m.desc)) {
                continue;
            }
            boolean callsSynchedSet = false;
            boolean writesKnownAccessor = false;
            boolean writesKnownField = false;
            boolean writesAnyNumericField = false;
            FieldInsnNode staticToken = null;
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof MethodInsnNode call
                        && "net/minecraft/network/syncher/SynchedEntityData".equals(call.owner)
                        && ("set".equals(call.name) || "m_135381_".equals(call.name) || "m_276349_".equals(call.name))) {
                    callsSynchedSet = true;
                } else if (insn instanceof FieldInsnNode field && field.getOpcode() == GETSTATIC) {
                    if (ENTITY_DATA_ACCESSOR_DESC.equals(field.desc)
                            && knownAccessorKeys.contains(new FieldRefSpec(field.owner, field.name, field.desc).key())) {
                        writesKnownAccessor = true;
                    } else if (staticToken == null
                            && isCustomNonVanillaEntity(field.owner)
                            && ("Ljava/util/List;".equals(field.desc) || "[Ljava/lang/String;".equals(field.desc))) {
                        staticToken = field;
                    }
                } else if (insn instanceof FieldInsnNode field && field.getOpcode() == PUTFIELD) {
                    if ("F".equals(field.desc) || "D".equals(field.desc) || "I".equals(field.desc)) {
                        writesAnyNumericField = true;
                    }
                    if (knownFieldKeys.contains(new FieldRefSpec(field.owner, field.name, field.desc).key())) {
                        writesKnownField = true;
                    }
                }
            }

            int score = 0;
            FieldInsnNode tokenForCandidate = null;
            if ((callsSynchedSet && writesKnownAccessor) || writesKnownField) {
                score = staticToken != null && isTokenizedHealthSetterDesc(m.desc) ? 5 : 4;
                tokenForCandidate = staticToken;
            } else if (callsSynchedSet && staticToken != null && isTokenizedHealthSetterDesc(m.desc)) {
                score = 3;
                tokenForCandidate = staticToken;
            } else if ((callsSynchedSet || writesAnyNumericField)
                    && isNumericHealthSetterDesc(m.desc) && isExplicitHealthSetterName(m.name)) {
                score = 2;
            }
            if (score > bestPriority) {
                bestTarget = m;
                bestTokenField = tokenForCandidate;
                bestPriority = score;
            }
        }

        boolean hasSuperBridge = node.superName != null && HEALTH_BRIDGE_OWNERS.contains(node.superName);
        if (healthAccessors.isEmpty() && healthFields.isEmpty() && bestTarget == null) {
            return false;
        }

        MethodNode bridge = new MethodNode(ACC_PUBLIC | ACC_SYNTHETIC, HEALTH_BRIDGE_METHOD, "(F)Z", null, null);
        InsnList insns = bridge.instructions;
        append(insns,
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, 2),
                new InsnNode(ACONST_NULL),
                new VarInsnNode(ASTORE, 3));

        for (FieldRefSpec acc : healthAccessors) {
            append(insns,
                    new VarInsnNode(ALOAD, 0),
                    new FieldInsnNode(GETSTATIC, acc.owner(), acc.name(), acc.desc()),
                    new VarInsnNode(FLOAD, 1),
                    invoke(HOOKS, "writeSynchedHealthAccessor",
                            "(" + ENTITY + ENTITY_DATA_ACCESSOR_DESC + "F)Z"),
                    new VarInsnNode(ILOAD, 2),
                    new InsnNode(IOR),
                    new VarInsnNode(ISTORE, 2));
        }

        for (FieldRefSpec fld : healthFields) {
            if (isOwnedNonFinalInstanceField(node, fld)) {
                insns.add(new VarInsnNode(ALOAD, 0));
                insns.add(new VarInsnNode(FLOAD, 1));
                if ("D".equals(fld.desc())) {
                    insns.add(new InsnNode(F2D));
                } else if ("I".equals(fld.desc())) {
                    insns.add(new InsnNode(F2I));
                } else if ("J".equals(fld.desc())) {
                    insns.add(new InsnNode(F2L));
                }
                append(insns,
                        new FieldInsnNode(PUTFIELD, fld.owner(), fld.name(), fld.desc()),
                        new InsnNode(ICONST_1),
                        new VarInsnNode(ILOAD, 2),
                        new InsnNode(IOR),
                        new VarInsnNode(ISTORE, 2));
            } else {
                append(insns,
                        new VarInsnNode(ALOAD, 0),
                        new LdcInsnNode(fld.owner().replace('/', '.')),
                        new LdcInsnNode(fld.name()),
                        new VarInsnNode(FLOAD, 1),
                        invoke(HOOKS, "zeroInstanceField",
                                "(" + ENTITY + "Ljava/lang/String;Ljava/lang/String;F)Z"),
                        new VarInsnNode(ILOAD, 2),
                        new InsnNode(IOR),
                        new VarInsnNode(ISTORE, 2));
            }
        }

        if (bestTarget != null) {
            int invokeOp = (bestTarget.access & ACC_PRIVATE) != 0 ? INVOKESPECIAL : INVOKEVIRTUAL;
            LabelNode skipBest = null;
            if (isTokenizedHealthSetterDesc(bestTarget.desc) && bestTokenField != null) {
                skipBest = new LabelNode();
                append(insns,
                        new FieldInsnNode(GETSTATIC, bestTokenField.owner, bestTokenField.name, bestTokenField.desc),
                        invoke(HOOKS, "firstStaticTokenElement", "(Ljava/lang/Object;)Ljava/lang/Object;"),
                        new VarInsnNode(ASTORE, 3),
                        new VarInsnNode(ALOAD, 3),
                        new JumpInsnNode(IFNULL, skipBest));
                if (bestTarget.desc.startsWith("([Ljava/lang/Object;)")) {
                    append(insns,
                            new VarInsnNode(ALOAD, 0),
                            new InsnNode(ICONST_2),
                            new TypeInsnNode(ANEWARRAY, "java/lang/Object"),
                            new InsnNode(DUP),
                            new InsnNode(ICONST_0),
                            new VarInsnNode(ALOAD, 3),
                            new InsnNode(AASTORE),
                            new InsnNode(DUP),
                            new InsnNode(ICONST_1),
                            new VarInsnNode(FLOAD, 1),
                            new MethodInsnNode(INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false),
                            new InsnNode(AASTORE),
                            new MethodInsnNode(invokeOp, node.name, bestTarget.name, bestTarget.desc, false));
                } else {
                    append(insns, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 3));
                    if (bestTarget.desc.startsWith("(Ljava/lang/String;")) {
                        insns.add(new TypeInsnNode(CHECKCAST, "java/lang/String"));
                    }
                    insns.add(new VarInsnNode(FLOAD, 1));
                    insns.add(new MethodInsnNode(invokeOp, node.name, bestTarget.name, bestTarget.desc, false));
                }
            } else {
                append(insns, new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
                switch (bestTarget.desc) {
                    case "(D)V" -> insns.add(new InsnNode(F2D));
                    case "(I)V" -> insns.add(new InsnNode(F2I));
                    case "(Ljava/lang/Float;)V" -> insns.add(
                            new MethodInsnNode(INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false));
                    case "(Ljava/lang/Double;)V" -> append(insns,
                            new InsnNode(F2D),
                            new MethodInsnNode(INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false));
                    default -> {
                    }
                }
                insns.add(new MethodInsnNode(invokeOp, node.name, bestTarget.name, bestTarget.desc, false));
            }
            int retSize = org.objectweb.asm.Type.getReturnType(bestTarget.desc).getSize();
            if (retSize == 1) {
                insns.add(new InsnNode(POP));
            } else if (retSize == 2) {
                insns.add(new InsnNode(POP2));
            }
            append(insns,
                    new InsnNode(ICONST_1),
                    new VarInsnNode(ILOAD, 2),
                    new InsnNode(IOR),
                    new VarInsnNode(ISTORE, 2));
            if (skipBest != null) {
                insns.add(skipBest);
                if ((node.version & 0xFFFF) >= V1_6) {
                    insns.add(new FrameNode(F_APPEND, 2, new Object[]{INTEGER, "java/lang/Object"}, 0, null));
                }
            }
        }

        if (hasSuperBridge) {
            append(insns,
                    new VarInsnNode(ALOAD, 0),
                    new VarInsnNode(FLOAD, 1),
                    new MethodInsnNode(INVOKESPECIAL, node.superName, HEALTH_BRIDGE_METHOD, "(F)Z", false),
                    new VarInsnNode(ILOAD, 2),
                    new InsnNode(IOR),
                    new VarInsnNode(ISTORE, 2));
        }

        append(insns, new VarInsnNode(ILOAD, 2), new InsnNode(IRETURN));
        node.methods.add(bridge);
        HEALTH_BRIDGE_OWNERS.add(node.name);
        return true;
    }

    private static void collectHealthBackingSources(ClassNode node, List<FieldRefSpec> accessorsOut,
            List<FieldRefSpec> fieldsOut) {
        java.util.Set<String> seenAccKeys = new java.util.HashSet<>();
        java.util.Set<String> seenFldKeys = new java.util.HashSet<>();
        for (String cur = node.superName; cur != null && isCustomNonVanillaEntity(cur); cur = SUPER_NAME_CACHE.get(cur)) {
            List<FieldRefSpec> inheritedAcc = HEALTH_ACCESSORS_BY_OWNER.get(cur);
            if (inheritedAcc != null) {
                for (FieldRefSpec acc : inheritedAcc) {
                    if (seenAccKeys.add(acc.key())) accessorsOut.add(acc);
                }
            }
            List<FieldRefSpec> inheritedFlds = HEALTH_FIELDS_BY_OWNER.get(cur);
            if (inheritedFlds != null) {
                for (FieldRefSpec fld : inheritedFlds) {
                    if (seenFldKeys.add(fld.key())) fieldsOut.add(fld);
                }
            }
        }

        java.util.Map<String, MethodNode> methodsByKey = new java.util.HashMap<>();
        for (MethodNode m : node.methods) {
            methodsByKey.put(m.name + m.desc, m);
        }
        java.util.ArrayDeque<MethodNode> queue = new java.util.ArrayDeque<>();
        java.util.Set<String> visited = new java.util.HashSet<>();
        MethodNode getHealth = optionalMethod(node, "getHealth", "m_21223_", "()F");
        if (getHealth != null) {
            queue.add(getHealth);
            visited.add(getHealth.name + getHealth.desc);
        }
        java.util.Set<String> delegateKeys = HEALTH_DELEGATES_BY_OWNER.get(node.name);
        if (delegateKeys != null) {
            for (String key : delegateKeys) {
                MethodNode dm = methodsByKey.get(key);
                if (dm != null && visited.add(key)) {
                    queue.add(dm);
                }
            }
        }

        int inspected = 0;
        while (!queue.isEmpty() && inspected < 10) {
            MethodNode m = queue.poll();
            if (m == null || m.instructions == null) continue;
            inspected++;
            boolean readsSynched = false;
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof MethodInsnNode call
                        && "net/minecraft/network/syncher/SynchedEntityData".equals(call.owner)
                        && ("get".equals(call.name) || "m_135370_".equals(call.name))) {
                    readsSynched = true;
                }
            }
            for (AbstractInsnNode insn : m.instructions) {
                if (readsSynched && insn instanceof FieldInsnNode gf && gf.getOpcode() == GETSTATIC
                        && ENTITY_DATA_ACCESSOR_DESC.equals(gf.desc)) {
                    FieldRefSpec spec = new FieldRefSpec(gf.owner, gf.name, gf.desc);
                    if (seenAccKeys.add(spec.key())) {
                        accessorsOut.add(spec);
                    }
                } else if (insn instanceof FieldInsnNode gf && gf.getOpcode() == GETFIELD
                        && (gf.owner.equals(node.name) || isCustomNonVanillaEntity(gf.owner))
                        && isCandidateHealthBackingField(node, gf)) {
                    FieldRefSpec spec = new FieldRefSpec(gf.owner, gf.name, gf.desc);
                    if (seenFldKeys.add(spec.key())) {
                        fieldsOut.add(spec);
                    }
                } else if (insn instanceof MethodInsnNode call
                        && (call.getOpcode() == INVOKEVIRTUAL || call.getOpcode() == INVOKESPECIAL)
                        && call.owner.equals(node.name)
                        && !isSkippedHealthHelperName(call.name)) {
                    String key = call.name + call.desc;
                    MethodNode target = methodsByKey.get(key);
                    if (target != null && visited.add(key)) {
                        queue.add(target);
                    }
                }
            }
        }

        if (!accessorsOut.isEmpty()) {
            HEALTH_ACCESSORS_BY_OWNER.put(node.name, List.copyOf(accessorsOut));
        }
        if (!fieldsOut.isEmpty()) {
            HEALTH_FIELDS_BY_OWNER.put(node.name, List.copyOf(fieldsOut));
        }
    }

    private static boolean isSkippedHealthHelperName(String name) {
        return "<init>".equals(name) || "<clinit>".equals(name)
                || "getHealth".equals(name) || "m_21223_".equals(name)
                || "getMaxHealth".equals(name) || "m_21233_".equals(name)
                || "getAbsorptionAmount".equals(name) || "m_6103_".equals(name)
                || "isAlive".equals(name) || "m_6084_".equals(name)
                || "isRemoved".equals(name) || "m_213877_".equals(name)
                || "isDeadOrDying".equals(name) || "m_21224_".equals(name);
    }

    private static boolean isCandidateHealthBackingField(ClassNode node, FieldInsnNode gf) {
        if (!"F".equals(gf.desc) && !"D".equals(gf.desc) && !"I".equals(gf.desc) && !"J".equals(gf.desc)) {
            return false;
        }
        if (gf.owner.equals(node.name) && node.fields != null) {
            for (FieldNode fn : node.fields) {
                if (gf.name.equals(fn.name) && gf.desc.equals(fn.desc)
                        && (fn.access & (ACC_STATIC | ACC_FINAL)) != 0) {
                    return false;
                }
            }
        }
        String low = gf.name.toLowerCase(java.util.Locale.ROOT);
        if (low.contains("max") || low.contains("cap") || low.contains("limit")
                || low.contains("scale") || low.contains("ratio") || low.contains("tick")
                || low.contains("time") || low.contains("cooldown") || low.contains("delay")
                || low.contains("phase") || low.contains("stage") || low.contains("state")
                || low.contains("mode") || low.contains("type") || low.contains("index")
                || low.contains("count") || low.contains("anim") || low.contains("render")) {
            return false;
        }
        if ("I".equals(gf.desc) || "J".equals(gf.desc)) {
            return gf.name.length() <= 3 || low.contains("health") || low.contains("hp")
                    || low.contains("life") || low.contains("shield") || low.contains("barrier");
        }
        return true;
    }

    private static boolean isOwnedNonFinalInstanceField(ClassNode node, FieldRefSpec fld) {
        if (!fld.owner().equals(node.name) || node.fields == null) {
            return false;
        }
        for (FieldNode fn : node.fields) {
            if (fld.name().equals(fn.name) && fld.desc().equals(fn.desc)) {
                return (fn.access & (ACC_STATIC | ACC_FINAL)) == 0;
            }
        }
        return false;
    }

    private static boolean isTokenizedHealthSetterDesc(String desc) {
        return desc != null && (desc.startsWith("([Ljava/lang/Object;)")
                || "(Ljava/lang/String;F)V".equals(desc)
                || "(Ljava/lang/Object;F)V".equals(desc));
    }

    private static boolean isNumericHealthSetterDesc(String desc) {
        return "(F)V".equals(desc) || "(Ljava/lang/Float;)V".equals(desc)
                || "(D)V".equals(desc) || "(Ljava/lang/Double;)V".equals(desc)
                || "(I)V".equals(desc);
    }

    private static boolean isSupportedHealthSetterDesc(String desc) {
        return isTokenizedHealthSetterDesc(desc) || isNumericHealthSetterDesc(desc);
    }

    private static boolean isExplicitHealthSetterName(String name) {
        if (name == null) return false;
        String low = name.toLowerCase(java.util.Locale.ROOT);
        return low.contains("health") || low.contains("hp") || low.contains("life")
                || low.contains("vital") || low.contains("blood");
    }

    private static int computeMaxLocalSlot(MethodNode m) {
        int next = (m.access & ACC_STATIC) == 0 ? 1 : 0;
        if (m.desc != null) {
            for (org.objectweb.asm.Type arg : org.objectweb.asm.Type.getArgumentTypes(m.desc)) {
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
                if (prev != null && calls(prev, HOOKS, "sanitizeClassBytes", "([B)[B")) continue;
                m.instructions.insertBefore(insn, invoke(HOOKS, "sanitizeClassBytes", "([B)[B"));
                modified = true;
            } else if ("java/lang/invoke/MethodHandles$Lookup".equals(call.owner)
                    && "defineHiddenClass".equals(call.name) && call.desc != null && call.desc.startsWith("([BZ")) {
                if (nextLocal < 0) nextLocal = computeMaxLocalSlot(m);
                InsnList patch = new InsnList();
                append(patch,
                        new VarInsnNode(ASTORE, nextLocal),
                        new VarInsnNode(ISTORE, nextLocal + 1),
                        invoke(HOOKS, "sanitizeClassBytes", "([B)[B"),
                        new VarInsnNode(ILOAD, nextLocal + 1),
                        new VarInsnNode(ALOAD, nextLocal));
                m.instructions.insertBefore(insn, patch);
                nextLocal += 2;
                m.maxLocals = Math.max(m.maxLocals, nextLocal);
                modified = true;
            } else if ("java/lang/invoke/MethodHandles$Lookup".equals(call.owner)
                    && "defineHiddenClassWithClassData".equals(call.name)
                    && call.desc != null && call.desc.startsWith("([BLjava/lang/Object;Z")) {
                if (nextLocal < 0) nextLocal = computeMaxLocalSlot(m);
                InsnList patch = new InsnList();
                append(patch,
                        new VarInsnNode(ASTORE, nextLocal),
                        new VarInsnNode(ISTORE, nextLocal + 1),
                        new VarInsnNode(ASTORE, nextLocal + 2),
                        invoke(HOOKS, "sanitizeClassBytes", "([B)[B"),
                        new VarInsnNode(ALOAD, nextLocal + 2),
                        new VarInsnNode(ILOAD, nextLocal + 1),
                        new VarInsnNode(ALOAD, nextLocal));
                m.instructions.insertBefore(insn, patch);
                nextLocal += 3;
                m.maxLocals = Math.max(m.maxLocals, nextLocal);
                modified = true;
            } else if ("java/lang/reflect/Method".equals(call.owner) && "invoke".equals(call.name)
                    && "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;".equals(call.desc)) {
                if (prev != null && calls(prev, HOOKS, "sanitizeReflectiveDefineArgs",
                        "([Ljava/lang/Object;)[Ljava/lang/Object;")) {
                    continue;
                }
                m.instructions.insertBefore(insn,
                        invoke(HOOKS, "sanitizeReflectiveDefineArgs", "([Ljava/lang/Object;)[Ljava/lang/Object;"));
                modified = true;
            }
        }
        return modified;
    }

    private static boolean guardRetired(MethodNode method, int result) {
        return guard(method, null, "guardRetired", "(" + ENTITY + ")Z", result, new VarInsnNode(ALOAD, 0));
    }

    private static boolean guardRetiredBoolean(MethodNode method, boolean returnValue) {
        if (startsWithCall(method, HOOKS, "guardRetired", "(" + ENTITY + ")Z")) return false;
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        append(code, new VarInsnNode(ALOAD, 0), invoke(HOOKS, "guardRetired", "(" + ENTITY + ")Z"),
                new JumpInsnNode(IFEQ, resume), new InsnNode(returnValue ? ICONST_1 : ICONST_0),
                new InsnNode(IRETURN), resume);
        insertGuard(method, code);
        return true;
    }

    private static boolean guardRetiredZeroFloat(MethodNode method) {
        if (startsWithCall(method, HOOKS, "guardRetiredHealth", "(" + ENTITY + ")Z")) return false;
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        append(code, new VarInsnNode(ALOAD, 0), invoke(HOOKS, "guardRetiredHealth", "(" + ENTITY + ")Z"),
                new JumpInsnNode(IFEQ, resume), new InsnNode(FCONST_0), new InsnNode(FRETURN), resume);
        insertGuard(method, code);
        return true;
    }

    private static void indexGuard(MethodNode method, String marker, String hook, String kind, int result) {
        guard(method, marker, hook, "(" + kind + ")Z", result, new VarInsnNode(ALOAD, 1));
    }

    private static boolean guard(MethodNode method, String marker, String hook, String descriptor, int result,
            VarInsnNode... loads) {
        return guardOn(method, HOOKS, marker, hook, descriptor, result, loads);
    }

    private static boolean guardOn(MethodNode method, String owner, String marker, String hook, String descriptor,
            int result, AbstractInsnNode... loads) {
        if (startsWithCall(method, owner, hook, descriptor)) return false;
        InsnList code = marker == null ? new InsnList() : marker(marker);
        for (AbstractInsnNode load : loads) code.add(load);
        LabelNode resume = new LabelNode();
        append(code, invoke(owner, hook, descriptor), new JumpInsnNode(IFEQ, resume));
        if (result == IRETURN) code.add(new InsnNode(ICONST_0));
        if (result == ARETURN) code.add(invoke(HOLDER, "emptyStack", "()Lnet/minecraft/world/item/ItemStack;"));
        append(code, new InsnNode(result), resume);
        insertGuard(method, code);
        return true;
    }

    private static boolean startsWithCall(MethodNode method, String owner, String name, String descriptor) {
        int remaining = 24;
        for (AbstractInsnNode node = method.instructions.getFirst(); node != null && remaining > 0; node = node.getNext()) {
            if (node.getOpcode() < 0) continue;
            remaining--;
            if (calls(node, owner, name, descriptor)) return true;
        }
        return false;
    }

    private static void insertGuard(MethodNode method, InsnList code) {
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

    private static boolean startsWithMarker(MethodNode method, String name) {
        int remaining = 24;
        for (AbstractInsnNode node = method.instructions.getFirst(); node != null && remaining > 0; node = node.getNext()) {
            if (node.getOpcode() < 0) continue;
            remaining--;
            if (node instanceof LdcInsnNode ldc && name.equals(ldc.cst)) return true;
        }
        return false;
    }

    private static void filter(MethodNode method, String name, String hook, String type) {
        if (startsWithMarker(method, name)) return;
        method.instructions.insert(marker(name));
        for (AbstractInsnNode instruction : method.instructions.toArray()) {
            if (instruction.getOpcode() == ARETURN) {
                method.instructions.insertBefore(instruction, invoke(HOOKS, hook, "(" + type + ")" + type));
            }
        }
    }

    private static void purgeListOnReturn(MethodNode method, String name, int listSlot) {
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

    private static void wrapConsumerParam(MethodNode method, int slot) {
        String desc = "(Lnet/minecraft/util/AbortableIterationConsumer;)Lnet/minecraft/util/AbortableIterationConsumer;";
        if (startsWithCall(method, HOOKS, "wrapConsumer", desc)) return;
        InsnList head = new InsnList();
        append(head, new VarInsnNode(ALOAD, slot), invoke(HOOKS, "wrapConsumer", desc), new VarInsnNode(ASTORE, slot));
        method.instructions.insert(head);
    }

    private static InsnList marker(String name) {
        InsnList code = new InsnList();
        append(code, new LdcInsnNode(name), invoke(HOOKS, "mark", "(Ljava/lang/String;)V"));
        return code;
    }

    private static MethodInsnNode invoke(String owner, String method, String descriptor) {
        return new MethodInsnNode(INVOKESTATIC, owner, method, descriptor, false);
    }

    private static void append(InsnList into, AbstractInsnNode... instructions) {
        for (AbstractInsnNode instruction : instructions) into.add(instruction);
    }

    static byte[] guardJdkClass(String name, byte[] source, boolean guardExit, boolean blockAttach) {
        return guardJdkClass(name, source, guardExit, blockAttach, null);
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
                    changed |= guardCallerStack(method(node, "exit", null, "(I)V"),
                            true, true, "Blocked unauthorized VM exit");
                    changed |= guardCallerStack(method(node, "halt", null, "(I)V"),
                            true, false, "Blocked unauthorized VM halt");
                }
            }
            case "java/lang/Shutdown" -> {
                if (guardExit || postTransformPropKey != null) {
                    changed |= guardCallerStack(optionalMethod(node, "exit", "exit", "(I)V"),
                            true, true, "Blocked unauthorized VM shutdown");
                    changed |= guardCallerStack(optionalMethod(node, "halt", "halt", "(I)V"),
                            true, true, "Blocked unauthorized VM shutdown halt");
                }
            }
            case "java/lang/Thread" -> {
                if (guardExit) {
                    changed |= guardCallerStack(method(node, "stop", null, "()V"),
                            false, false, "Blocked unauthorized Thread.stop");
                }
            }
            case "java/lang/ProcessImpl" -> {
                if (guardExit || blockAttach || postTransformPropKey != null) {
                    changed |= guardJvmLaunch(method(node, "start", null,
                            "([Ljava/lang/String;Ljava/util/Map;Ljava/lang/String;[Ljava/lang/ProcessBuilder$Redirect;Z)Ljava/lang/Process;"),
                            "Blocked unauthorized child JVM launch");
                }
            }
            case "sun/instrument/InstrumentationImpl" -> {
                if (blockAttach) {
                    changed |= returnVoidMethod(method(node, "loadClassAndCallAgentmain", null,
                            "(Ljava/lang/String;Ljava/lang/String;)V"));
                    changed |= blockAgentMethod(method(node, "loadAgent", null, "(Ljava/lang/String;)V"));
                    MethodNode startAgent = optionalMethod(node, "loadClassAndStartAgent", "loadClassAndStartAgent",
                            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
                    if (startAgent != null) {
                        changed |= guardCallerStack(startAgent, false, false,
                                "Blocked unauthorized dynamic agent attach");
                    }
                }
                if (postTransformPropKey != null && !postTransformPropKey.isEmpty()) {
                    changed |= protectRemoveTransformer(method(node, "removeTransformer", null,
                            "(Ljava/lang/instrument/ClassFileTransformer;)Z"));
                    changed |= protectRetransformClasses(method(node, "retransformClasses", null,
                            "([Ljava/lang/Class;)V"));
                    changed |= hookInstrumentationTransform(method(node, "transform", null,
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
                    MethodNode unload = optionalMethod(node, "unload", "unload",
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
        ClassWriter writer = new SafeClassWriter(reader, ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        node.accept(writer);
        return writer.toByteArray();
    }

    private static boolean protectRemoveTransformer(MethodNode method) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if (hasLdc(method, "scorn.noc.")) return false;
        LabelNode allowLabel = new LabelNode();
        InsnList code = new InsnList();
        append(code,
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
        if (hasLdc(method, "sun.instrument.InstrumentationImpl")) return false;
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
        append(code,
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
            append(code,
                    new VarInsnNode(ALOAD, nameVar),
                    new LdcInsnNode(target),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                    new JumpInsnNode(IFNE, next1));
        }
        append(code,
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
        // Replace loop2 target: initialize outVar, outIdxVar, idxVar before loop2
        InsnList prefix2 = new InsnList();
        LabelNode loop2Start = new LabelNode();
        append(prefix2,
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
                new LdcInsnNode("scorn.noc."),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                new JumpInsnNode(IFNE, next2));
        for (String target : protectedJdk) {
            append(prefix2,
                    new VarInsnNode(ALOAD, nameVar),
                    new LdcInsnNode(target),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                    new JumpInsnNode(IFNE, next2));
        }
        append(prefix2,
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
        if (hasLdc(method, propKey)) return false;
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
            append(hook,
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
                    new MethodInsnNode(INVOKESTATIC, "java/lang/System", "getProperties", "()Ljava/util/Properties;", false),
                    new LdcInsnNode(propKey),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/util/Properties", "get", "(Ljava/lang/Object;)Ljava/lang/Object;", false),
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
                    new MethodInsnNode(INVOKEINTERFACE, "java/util/function/Function", "apply", "(Ljava/lang/Object;)Ljava/lang/Object;", true),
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

    private static boolean hasLdc(MethodNode method, String literal) {
        for (AbstractInsnNode node = method.instructions.getFirst(); node != null; node = node.getNext()) {
            if (node instanceof LdcInsnNode ldc && literal.equals(ldc.cst)) {
                return true;
            }
        }
        return false;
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

        append(code,
                new MethodInsnNode(INVOKESTATIC, "java/lang/Thread", "currentThread", "()Ljava/lang/Thread;", false),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Thread", "getStackTrace", "()[Ljava/lang/StackTraceElement;", false),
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
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StackTraceElement", "getClassName", "()Ljava/lang/String;", false),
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
            append(code,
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
                append(code,
                        new VarInsnNode(ALOAD, clsVar),
                        new LdcInsnNode(target),
                        new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                        new JumpInsnNode(IFNE, allowLabel));
            }
        }
        append(code,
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
        if (hasLdc(method, message)) return false;
        int base = Math.max(method.maxLocals, 4);
        LabelNode denyLabel = new LabelNode();
        LabelNode allowLabel = new LabelNode();
        InsnList code = new InsnList();

        emitCallerWhitelistCheck(code, base, allowFml, allowMinecraft, allowLabel, denyLabel);
        append(code,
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

    private static boolean guardJvmLaunch(MethodNode method, String message) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if (hasLdc(method, message)) return false;
        int base = Math.max(method.maxLocals, 6);
        int idxVar = base;
        int lenVar = base + 1;
        int itemVar = base + 2;

        LabelNode loopHead = new LabelNode();
        LabelNode loopNext = new LabelNode();
        LabelNode argChecks = new LabelNode();
        LabelNode checkCallerLabel = new LabelNode();
        LabelNode denyLabel = new LabelNode();
        LabelNode allowLabel = new LabelNode();
        InsnList code = new InsnList();

        append(code,
                new VarInsnNode(ALOAD, 0),
                new JumpInsnNode(IFNULL, allowLabel),
                new VarInsnNode(ALOAD, 0),
                new InsnNode(ARRAYLENGTH),
                new VarInsnNode(ISTORE, lenVar),
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, idxVar),
                loopHead,
                new VarInsnNode(ILOAD, idxVar),
                new VarInsnNode(ILOAD, lenVar),
                new JumpInsnNode(IF_ICMPGE, allowLabel),
                new VarInsnNode(ALOAD, 0),
                new VarInsnNode(ILOAD, idxVar),
                new InsnNode(AALOAD),
                new VarInsnNode(ASTORE, itemVar),
                new VarInsnNode(ALOAD, itemVar),
                new JumpInsnNode(IFNULL, loopNext),
                new VarInsnNode(ALOAD, itemVar),
                new FieldInsnNode(GETSTATIC, "java/util/Locale", "ROOT", "Ljava/util/Locale;"),
                new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "toLowerCase", "(Ljava/util/Locale;)Ljava/lang/String;", false),
                new VarInsnNode(ASTORE, itemVar),
                new VarInsnNode(ILOAD, idxVar),
                new JumpInsnNode(IFNE, argChecks));
        for (String exact : new String[]{"java", "javaw", "java.exe", "javaw.exe"}) {
            append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(exact),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false),
                    new JumpInsnNode(IFNE, checkCallerLabel));
        }
        for (String suffix : new String[]{
                "\\java", "\\javaw", "\\java.exe", "\\javaw.exe",
                "/java", "/javaw", "/java.exe", "/javaw.exe"}) {
            append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(suffix),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "endsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, checkCallerLabel));
        }
        append(code, argChecks);
        for (String prefix : new String[]{"-javaagent:", "-agentpath:", "-agentlib:"}) {
            append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(prefix),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false),
                    new JumpInsnNode(IFNE, checkCallerLabel));
        }
        for (String token : new String[]{"bootstraplauncher", "--fml.forgeversion"}) {
            append(code,
                    new VarInsnNode(ALOAD, itemVar),
                    new LdcInsnNode(token),
                    new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "contains", "(Ljava/lang/CharSequence;)Z", false),
                    new JumpInsnNode(IFNE, checkCallerLabel));
        }
        append(code,
                loopNext,
                new VarInsnNode(ILOAD, idxVar),
                new InsnNode(ICONST_1),
                new InsnNode(IADD),
                new VarInsnNode(ISTORE, idxVar),
                new JumpInsnNode(GOTO, loopHead),
                checkCallerLabel);
        emitCallerWhitelistCheck(code, base + 3, false, false, allowLabel, denyLabel);
        append(code,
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
        append(code,
                new TypeInsnNode(NEW, "java/lang/SecurityException"),
                new InsnNode(DUP),
                new LdcInsnNode("Blocked dynamic agent attach"),
                new MethodInsnNode(INVOKESPECIAL, "java/lang/SecurityException", "<init>", "(Ljava/lang/String;)V", false),
                new InsnNode(ATHROW));
        method.instructions.insert(code);
        return true;
    }

    private static final class SafeClassWriter extends ClassWriter {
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
}
