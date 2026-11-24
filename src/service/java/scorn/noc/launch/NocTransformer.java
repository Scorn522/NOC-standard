package scorn.noc.launch;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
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

    static void enableStandardGuards() {
        standardGuards = true;
    }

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
        return writer.toByteArray();
    }

    static boolean transformNode(ClassNode node, String name, boolean rewriting, byte[] firstLoad) {
        if (rewriting && firstLoad != null && "net/minecraft/client/Minecraft".equals(name)) {
            restoreClientBodies(node, firstLoad);
        }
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
            case "net/minecraft/client/renderer/GameRenderer" -> gameRenderer(node);
            case "net/minecraft/client/player/LocalPlayer" -> localPlayer(node);
            case "net/minecraft/client/multiplayer/MultiPlayerGameMode" -> multiPlayerGameMode(node);
            default -> {
                changed = guardDirectScreenAccess(node);
                changed |= guardDynamicInstrumentation(node);
                changed |= guardForeignUnsafeCalls(node);
                if ("net/minecraft/client/gui/screens/DeathScreen".equals(name)
                        || "net/minecraft/client/gui/screens/DeathScreen".equals(node.superName)) {
                    changed |= deathScreen(node);
                }
                if (isEntityHierarchy(node.name, node.superName)) {
                    changed |= entitySubclass(node);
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

    private static void restoreClientBodies(ClassNode node, byte[] firstLoad) {
        ClassNode baseline = new ClassNode();
        new ClassReader(firstLoad).accept(baseline, 0);
        for (MethodNode target : node.methods) {
            if (!(target.name.equals("tick") || target.name.equals("m_91398_")
                    || target.name.equals("runTick") || target.name.equals("m_91383_")
                    || target.name.equals("setScreen") || target.name.equals("m_91152_"))) continue;
            AbstractInsnNode first = opcode(target.instructions.getFirst(), true);
            if (first == null || first.getOpcode() != RETURN) continue;
            MethodNode original = method(baseline, target.name, target.name, target.desc);
            target.instructions = original.instructions;
            target.tryCatchBlocks = original.tryCatchBlocks;
            target.localVariables = original.localVariables;
            target.visibleLocalVariableAnnotations = original.visibleLocalVariableAnnotations;
            target.invisibleLocalVariableAnnotations = original.invisibleLocalVariableAnnotations;
            target.maxLocals = original.maxLocals;
            target.maxStack = original.maxStack;
        }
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
                || internalName.startsWith("scorn/noc/") || internalName.startsWith("cpw/mods/")
                || internalName.startsWith("io/netty/") || internalName.startsWith("it/unimi/")
                || internalName.startsWith("org/lwjgl/") || internalName.startsWith("org/objectweb/")
                || internalName.startsWith("org/spongepowered/") || internalName.startsWith("com/google/")
                || internalName.startsWith("org/apache/") || internalName.startsWith("org/slf4j/");
    }

    private static String matchUnsafeWrapperDesc(String methodName, String desc) {
        if (desc == null || !desc.startsWith("(Ljava/lang/Object;J")) return null;
        return switch (methodName) {
            case "putObject", "putObjectVolatile", "putOrderedObject",
                 "putReference", "putReferenceVolatile", "putReferenceRelease" ->
                    "(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;)V".equals(
                            "(Ljava/lang/Object;" + desc.substring(1))
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;)V" : null;
            case "putFloat", "putFloatVolatile" ->
                    "(Ljava/lang/Object;JF)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JF)V" : null;
            case "putInt", "putIntVolatile", "putOrderedInt", "putIntRelease" ->
                    "(Ljava/lang/Object;JI)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JI)V" : null;
            case "putBoolean", "putBooleanVolatile" ->
                    "(Ljava/lang/Object;JZ)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JZ)V" : null;
            case "putDouble", "putDoubleVolatile" ->
                    "(Ljava/lang/Object;JD)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JD)V" : null;
            case "putLong", "putLongVolatile", "putOrderedLong", "putLongRelease" ->
                    "(Ljava/lang/Object;JJ)V".equals(desc) ? "(Ljava/lang/Object;Ljava/lang/Object;JJ)V" : null;
            case "compareAndSwapObject", "compareAndSetReference" ->
                    "(Ljava/lang/Object;JLjava/lang/Object;Ljava/lang/Object;)Z".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;Ljava/lang/Object;)Z" : null;
            case "compareAndSwapInt", "compareAndSetInt" ->
                    "(Ljava/lang/Object;JII)Z".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JII)Z" : null;
            case "compareAndSwapLong", "compareAndSetLong" ->
                    "(Ljava/lang/Object;JJJ)Z".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JJJ)Z" : null;
            case "getAndSetObject", "getAndSetReference" ->
                    "(Ljava/lang/Object;JLjava/lang/Object;)Ljava/lang/Object;".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JLjava/lang/Object;)Ljava/lang/Object;" : null;
            case "getAndSetInt" ->
                    "(Ljava/lang/Object;JI)I".equals(desc)
                            ? "(Ljava/lang/Object;Ljava/lang/Object;JI)I" : null;
            default -> null;
        };
    }

    private static boolean guardForeignUnsafeCalls(ClassNode node) {
        if (node == null || isTrustedUnsafeCaller(node.name)) return false;
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if ((m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() == 0) continue;
            for (AbstractInsnNode insn : m.instructions.toArray()) {
                if (insn instanceof MethodInsnNode call && call.getOpcode() == INVOKEVIRTUAL
                        && ("sun/misc/Unsafe".equals(call.owner) || "jdk/internal/misc/Unsafe".equals(call.owner))) {
                    String mappedDesc = matchUnsafeWrapperDesc(call.name, call.desc);
                    if (mappedDesc != null) {
                        m.instructions.set(insn, invoke(HOOKS, "unsafe_" + call.name, mappedDesc));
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

    private static void levelGetter(ClassNode node) {
        MethodNode byId = optionalMethod(node, "get", "m_142597_", "(I)" + ACCESS);
        if (byId != null) filter(byId, "getter.id", "filter", ACCESS);
        MethodNode byUuid = optionalMethod(node, "get", "m_142694_", "(Ljava/util/UUID;)" + ACCESS);
        if (byUuid != null) filter(byUuid, "getter.uuid", "filter", ACCESS);
        MethodNode all = optionalMethod(node, "getAll", "m_142273_", "()Ljava/lang/Iterable;");
        if (all != null) filter(all, "getter.all", "filterAll", "Ljava/lang/Iterable;");
        String consumer = "Lnet/minecraft/util/AbortableIterationConsumer;";
        MethodNode byType = optionalMethod(node, "get", "m_142690_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;" + consumer + ")V");
        if (byType != null) wrapConsumerParam(byType, 2);
        MethodNode byAabb = optionalMethod(node, "get", "m_142137_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;" + consumer + ")V");
        if (byAabb != null) wrapConsumerParam(byAabb, 3);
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
        MethodNode startAttack = optionalMethod(node, "startAttack", "m_202354_", "()Z");
        if (startAttack != null) {
            guardOn(startAttack, HOOKS, null, "guardClientAttack", "()Z", IRETURN);
        }
        MethodNode handleKeybinds = optionalMethod(node, "handleKeybinds", "m_91279_", "()V");
        if (handleKeybinds != null) {
            appendCallBeforeReturns(handleKeybinds, HOOKS, "onClientKeybindActivity", "(Ljava/lang/Object;)V");
        }
        wrapMainThreadExceptionShield(node, frame);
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
                            || s.contains("TransformerManager") || "getAllLoadedClasses0".equals(s))) {
                return true;
            }
        }
        return false;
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
        if (!standardGuards || node == null || node.name == null
                || node.name.startsWith("net/minecraft/")
                || node.name.startsWith("net/minecraftforge/")
                || node.name.startsWith("com/mojang/")
                || node.name.startsWith("scorn/noc/")) {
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
                            || "getAllLoadedClasses0".equals(s)) {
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
                if (isInstrumentationMethod(m, isCft, flaggedFields)) {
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
        if (!dynamicLoaderClass) {
            return false;
        }
        boolean wrapped = false;
        for (MethodNode m : node.methods) {
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)
                    || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0
                    || m.desc == null || !m.desc.contains("[B")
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
        return wrapped;
    }

    public static byte[] sanitizeLoadedBytes(byte[] source) {
        if (source == null || source.length < 16) {
            return null;
        }
        try {
            String internalName = new ClassReader(source).getClassName();
            if (internalName == null || internalName.startsWith("scorn/noc/")) {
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

    public static byte[] neutralizeLoadedClass(byte[] source) {
        if (source == null || source.length < 16) return null;
        ClassNode node = new ClassNode();
        new ClassReader(source).accept(node, 0);
        boolean modified = false;
        for (MethodNode m : node.methods) {
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)
                    || (m.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0 || m.instructions.size() < 2) {
                continue;
            }
            modified |= stubMethodDefaultReturn(m);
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

    private static String readSuperName(String internalName, ClassLoader primary, ClassLoader fallback) {
        String resource = internalName + ".class";
        for (ClassLoader loader : new ClassLoader[]{primary, fallback}) {
            if (loader == null) continue;
            try (InputStream in = loader.getResourceAsStream(resource)) {
                if (in != null) {
                    return new ClassReader(in).getSuperName();
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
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
        if (startsWithCall(method, HOOKS, "guardRetired", "(" + ENTITY + ")Z")) return false;
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        append(code, new VarInsnNode(ALOAD, 0), invoke(HOOKS, "guardRetired", "(" + ENTITY + ")Z"),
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
        if (name == null || source == null) return null;
        ClassReader reader = new ClassReader(source);
        ClassNode node = new ClassNode();
        reader.accept(node, 0);
        boolean changed = false;
        switch (name) {
            case "java/lang/Runtime" -> {
                if (guardExit) {
                    changed |= guardCallerStack(method(node, "exit", null, "(I)V"),
                            true, true, "Blocked unauthorized VM exit");
                    changed |= guardCallerStack(method(node, "halt", null, "(I)V"),
                            true, false, "Blocked unauthorized VM halt");
                }
            }
            case "java/lang/Thread" -> {
                if (guardExit) {
                    changed |= guardCallerStack(method(node, "stop", null, "()V"),
                            false, false, "Blocked unauthorized Thread.stop");
                }
            }
            case "java/lang/ProcessImpl" -> {
                if (guardExit || blockAttach) {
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
