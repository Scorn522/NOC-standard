package scorn.noc.launch;

import java.util.ArrayList;
import java.util.List;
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
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

final class NocTransformerEntityWeaves implements Opcodes {
    private static final String NOC = NocTransformerSupport.NOC;
    private static final String HOOKS = NocTransformerSupport.HOOKS;
    private static final String HOLDER = NocTransformerSupport.HOLDER;
    private static final String ENTITY = NocTransformerSupport.ENTITY;
    private static final String ACCESS = NocTransformerSupport.ACCESS;
    private static final String SERVER_LEVEL = NocTransformerSupport.SERVER_LEVEL;
    private static final String ENTITY_DATA_ACCESSOR_DESC = NocTransformerSupport.ENTITY_DATA_ACCESSOR_DESC;
    private static final String HEALTH_BRIDGE_METHOD = NocTransformerSupport.HEALTH_BRIDGE_METHOD;

    private NocTransformerEntityWeaves() {}

    static void integrity(ClassNode node) {
        MethodNode probe = NocTransformerSupport.method(node, "asmMarker", "asmMarker", "(I)I");
        probe.instructions.clear();
        probe.localVariables = null;
        probe.instructions.add(new VarInsnNode(ILOAD, 0));
        probe.instructions.add(new IntInsnNode(SIPUSH, 0x4567));
        probe.instructions.add(new InsnNode(IXOR));
        probe.instructions.add(new InsnNode(IRETURN));
    }

    static void installEntityState(ClassNode node) {
        node.interfaces.add(NOC + "EntityExecutionState");
        String field = "noc$retired";
        node.fields.add(new FieldNode(ACC_PRIVATE, field, "Z", null, null));

        MethodNode read = new MethodNode(ACC_PUBLIC | ACC_FINAL, "noc$isRetired", "()Z", null, null);
        NocTransformerSupport.append(read.instructions, new VarInsnNode(ALOAD, 0),
                new FieldInsnNode(GETFIELD, node.name, field, "Z"), new InsnNode(IRETURN));
        node.methods.add(read);

        MethodNode retire = new MethodNode(ACC_PUBLIC | ACC_FINAL, "noc$retire", "()V", null, null);
        NocTransformerSupport.append(retire.instructions, new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_1),
                new FieldInsnNode(PUTFIELD, node.name, field, "Z"), new InsnNode(RETURN));
        node.methods.add(retire);
    }

    static void itemStack(ClassNode node) {
        String isBladeDesc = "(Lnet/minecraft/world/item/ItemStack;)Z";
        MethodNode getUseAnim = NocTransformerSupport.optionalMethod(
                node, "getUseAnimation", "m_41780_", "()Lnet/minecraft/world/item/UseAnim;");
        if (getUseAnim != null && !NocTransformerSupport.startsWithCall(getUseAnim, HOOKS, "isBladeStack", isBladeDesc)) {
            InsnList code = new InsnList();
            LabelNode orig = new LabelNode();
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(HOOKS, "isBladeStack", isBladeDesc),
                    new JumpInsnNode(IFEQ, orig),
                    NocTransformerSupport.invoke(HOOKS, "bladeUseAnim", "()Lnet/minecraft/world/item/UseAnim;"),
                    new InsnNode(ARETURN),
                    orig);
            NocTransformerSupport.insertGuard(getUseAnim, code);
        }
        MethodNode getUseDuration = NocTransformerSupport.optionalMethod(node, "getUseDuration", "m_41779_", "()I");
        if (getUseDuration != null
                && !NocTransformerSupport.startsWithCall(getUseDuration, HOOKS, "isBladeStack", isBladeDesc)) {
            InsnList code = new InsnList();
            LabelNode checkDisarmed = new LabelNode();
            LabelNode orig = new LabelNode();
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(HOOKS, "isBladeStack", isBladeDesc),
                    new JumpInsnNode(IFEQ, checkDisarmed),
                    NocTransformerSupport.invoke(HOOKS, "bladeUseDuration", "()I"),
                    new InsnNode(IRETURN),
                    checkDisarmed,
                    new FrameNode(F_SAME, 0, null, 0, null),
                    new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(HOOKS, "shouldBlockDisarmedItemStack", isBladeDesc),
                    new JumpInsnNode(IFEQ, orig),
                    new InsnNode(ICONST_0),
                    new InsnNode(IRETURN),
                    orig);
            NocTransformerSupport.insertGuard(getUseDuration, code);
        }
        MethodNode use = NocTransformerSupport.optionalMethod(node, "use", "m_41682_",
                "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResultHolder;");
        if (use != null && !NocTransformerSupport.startsWithCall(use, HOOKS, "isBladeStack", isBladeDesc)) {
            String useHandleDesc = "(Lnet/minecraft/world/item/ItemStack;Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResultHolder;";
            String passUseDesc = "(Lnet/minecraft/world/item/ItemStack;)Lnet/minecraft/world/InteractionResultHolder;";
            InsnList code = new InsnList();
            LabelNode checkDeath = new LabelNode();
            LabelNode checkDisarmed = new LabelNode();
            LabelNode orig = new LabelNode();
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(HOOKS, "isBladeStack", isBladeDesc),
                    new JumpInsnNode(IFEQ, checkDeath),
                    new VarInsnNode(ALOAD, 0),
                    new VarInsnNode(ALOAD, 1),
                    new VarInsnNode(ALOAD, 2),
                    new VarInsnNode(ALOAD, 3),
                    NocTransformerSupport.invoke(HOOKS, "handleBladeUse", useHandleDesc),
                    new InsnNode(ARETURN),
                    checkDeath,
                    new FrameNode(F_SAME, 0, null, 0, null),
                    new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(HOOKS, "isDeathItemStack", isBladeDesc),
                    new JumpInsnNode(IFEQ, checkDisarmed),
                    new VarInsnNode(ALOAD, 0),
                    new VarInsnNode(ALOAD, 1),
                    new VarInsnNode(ALOAD, 2),
                    new VarInsnNode(ALOAD, 3),
                    NocTransformerSupport.invoke(HOOKS, "handleDeathItemUse", useHandleDesc),
                    new InsnNode(ARETURN),
                    checkDisarmed,
                    new FrameNode(F_SAME, 0, null, 0, null),
                    new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(HOOKS, "shouldBlockDisarmedItemStack", isBladeDesc),
                    new JumpInsnNode(IFEQ, orig),
                    new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(HOOKS, "passDisarmedItemUse", passUseDesc),
                    new InsnNode(ARETURN),
                    orig);
            NocTransformerSupport.insertGuard(use, code);
        }
        guardDisarmedItemStackVoid(
                NocTransformerSupport.optionalMethod(node, "releaseUsing", "m_41674_",
                        "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/LivingEntity;I)V"),
                "shouldBlockDisarmedItemStack", isBladeDesc);
        MethodNode finishUsing = NocTransformerSupport.optionalMethod(node, "finishUsingItem", "m_41671_",
                "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/LivingEntity;)Lnet/minecraft/world/item/ItemStack;");
        if (finishUsing != null
                && !NocTransformerSupport.startsWithCall(finishUsing, HOOKS, "shouldBlockDisarmedItemStack", isBladeDesc)) {
            InsnList code = new InsnList();
            LabelNode orig = new LabelNode();
            NocTransformerSupport.append(code,
                    new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(HOOKS, "shouldBlockDisarmedItemStack", isBladeDesc),
                    new JumpInsnNode(IFEQ, orig),
                    new VarInsnNode(ALOAD, 0),
                    new InsnNode(ARETURN),
                    orig);
            NocTransformerSupport.insertGuard(finishUsing, code);
        }
        guardDisarmedItemStackPassResult(
                NocTransformerSupport.optionalMethod(node, "useOn", "m_41661_",
                        "(Lnet/minecraft/world/item/context/UseOnContext;)Lnet/minecraft/world/InteractionResult;"),
                isBladeDesc);
        guardDisarmedItemStackPassResult(
                NocTransformerSupport.optionalMethod(node, "interactLivingEntity", "m_41647_",
                        "(Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/entity/LivingEntity;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResult;"),
                isBladeDesc);
        guardDisarmedItemStackVoid(
                NocTransformerSupport.optionalMethod(node, "hurtEnemy", "m_41640_",
                        "(Lnet/minecraft/world/entity/LivingEntity;Lnet/minecraft/world/entity/player/Player;)V"),
                "shouldBlockDisarmedItemStack", isBladeDesc);
        guardDisarmedItemStackVoid(
                NocTransformerSupport.optionalMethod(node, "inventoryTick", "m_41666_",
                        "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/Entity;IZ)V"),
                "shouldBlockDisarmedItemStackFast", isBladeDesc);
    }

    private static void guardDisarmedItemStackVoid(MethodNode method, String hookName, String isBladeDesc) {
        if (method == null || NocTransformerSupport.startsWithCall(method, HOOKS, hookName, isBladeDesc)) {
            return;
        }
        InsnList code = new InsnList();
        LabelNode orig = new LabelNode();
        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, 0),
                NocTransformerSupport.invoke(HOOKS, hookName, isBladeDesc),
                new JumpInsnNode(IFEQ, orig),
                new InsnNode(RETURN),
                orig);
        NocTransformerSupport.insertGuard(method, code);
    }

    private static void guardDisarmedItemStackPassResult(MethodNode method, String isBladeDesc) {
        if (method == null
                || NocTransformerSupport.startsWithCall(method, HOOKS, "shouldBlockDisarmedItemStack", isBladeDesc)) {
            return;
        }
        InsnList code = new InsnList();
        LabelNode orig = new LabelNode();
        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, 0),
                NocTransformerSupport.invoke(HOOKS, "shouldBlockDisarmedItemStack", isBladeDesc),
                new JumpInsnNode(IFEQ, orig),
                NocTransformerSupport.invoke(HOOKS, "passDisarmedResult", "()Lnet/minecraft/world/InteractionResult;"),
                new InsnNode(ARETURN),
                orig);
        NocTransformerSupport.insertGuard(method, code);
    }

    static void entity(ClassNode node, boolean rewriting) {
        isolation(node);
        holderLife(node);
        // The class-file hook sees bytes after Mixin has applied its own implementation.
        // Never mutate interfaces/fields/methods during RetransformClasses (error 63/64/66).
        if (!rewriting && !node.interfaces.contains(NOC + "EntityExecutionState")) {
            installEntityState(node);
        }
        String reason = "Lnet/minecraft/world/entity/Entity$RemovalReason;";
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "setRemoved", "m_142467_", "(" + reason + ")V"), null,
                "guardRemoval", "(" + ENTITY + reason + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        MethodNode remove = NocTransformerSupport.optionalMethod(node, "remove", "m_142687_", "(" + reason + ")V");
        if (remove != null) {
            NocTransformerSupport.guard(remove, null, "guardRemoval", "(" + ENTITY + reason + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        NocTransformerSupport.guardRetired(
                NocTransformerSupport.method(node, "unsetRemoved", "m_146912_", "()V"), RETURN);
        NocTransformerSupport.guardRetired(
                NocTransformerSupport.method(node, "tick", "m_8119_", "()V"), RETURN);
        NocTransformerSupport.guardRetiredBoolean(
                NocTransformerSupport.method(node, "isAlive", "m_6084_", "()Z"), false);
        NocTransformerSupport.guardRetiredBoolean(
                NocTransformerSupport.method(node, "isRemoved", "m_213877_", "()Z"), true);
        MethodNode setPose = NocTransformerSupport.optionalMethod(node, "setPose", "m_20124_",
                "(Lnet/minecraft/world/entity/Pose;)V");
        if (setPose != null) {
            NocTransformerSupport.guard(setPose, "holder.pose.woven", "guardPose",
                    "(" + ENTITY + "Lnet/minecraft/world/entity/Pose;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode setPosRaw = NocTransformerSupport.optionalMethod(node, "setPosRaw", "m_20343_", "(DDD)V");
        if (setPosRaw != null) {
            NocTransformerSupport.guard(setPosRaw, null, "guardFinitePosition", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode absMoveTo = NocTransformerSupport.optionalMethod(node, "absMoveTo", "m_19890_", "(DDDFF)V");
        if (absMoveTo != null) {
            NocTransformerSupport.guard(absMoveTo, null, "guardFinitePosition", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode moveTo = NocTransformerSupport.optionalMethod(node, "moveTo", "m_7678_", "(DDDFF)V");
        if (moveTo != null) {
            NocTransformerSupport.guard(moveTo, null, "guardFinitePosition", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode setDeltaVec = NocTransformerSupport.optionalMethod(node, "setDeltaMovement", "m_20256_",
                "(Lnet/minecraft/world/phys/Vec3;)V");
        if (setDeltaVec != null) {
            NocTransformerSupport.guard(setDeltaVec, null, "guardFiniteMotion",
                    "(" + ENTITY + "Lnet/minecraft/world/phys/Vec3;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode setDeltaDdd = NocTransformerSupport.optionalMethod(node, "setDeltaMovement", "m_20334_", "(DDD)V");
        if (setDeltaDdd != null) {
            NocTransformerSupport.guard(setDeltaDdd, null, "guardFiniteMotion", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode lerpMotion = NocTransformerSupport.optionalMethod(node, "lerpMotion", "m_6001_", "(DDD)V");
        if (lerpMotion != null) {
            NocTransformerSupport.guard(lerpMotion, null, "guardFiniteMotion", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode teleportDdd = NocTransformerSupport.optionalMethod(node, "teleportTo", "m_6021_", "(DDD)V");
        if (teleportDdd != null) {
            NocTransformerSupport.guard(teleportDdd, null, "guardForeignTeleport", "(" + ENTITY + "DDD)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    new VarInsnNode(DLOAD, 3), new VarInsnNode(DLOAD, 5));
        }
        MethodNode teleportFull = NocTransformerSupport.optionalMethod(node, "teleportTo", "m_264318_",
                "(Lnet/minecraft/server/level/ServerLevel;DDDLjava/util/Set;FF)Z");
        if (teleportFull != null) {
            NocTransformerSupport.guard(teleportFull, null, "guardForeignTeleport", "(" + ENTITY + "DDD)Z", IRETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 2),
                    new VarInsnNode(DLOAD, 4), new VarInsnNode(DLOAD, 6));
        }
        MethodNode restore = NocTransformerSupport.method(node, "restoreFrom", "m_20361_", "(" + ENTITY + ")V");
        if (!NocTransformerSupport.startsWithCall(restore, NOC + "RevivalLinks", "retireReplacement",
                "(" + ENTITY + ENTITY + ")Z")) {
            InsnList code = new InsnList();
            NocTransformerSupport.append(code, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1),
                    NocTransformerSupport.invoke(NOC + "RevivalLinks", "retireReplacement",
                            "(" + ENTITY + ENTITY + ")Z"),
                    new InsnNode(POP));
            restore.instructions.insert(code);
        }
        String compoundTag = "Lnet/minecraft/nbt/CompoundTag;";
        MethodNode nbtLoad = NocTransformerSupport.optionalMethod(node, "load", "m_20258_",
                "(" + compoundTag + ")V");
        if (nbtLoad != null) {
            NocTransformerSupport.guard(nbtLoad, "entity.nbt_load.woven", "guardEntityNbtLoad",
                    "(" + ENTITY + compoundTag + ")Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode setUuid = NocTransformerSupport.optionalMethod(node, "setUUID", "m_20084_",
                "(Ljava/util/UUID;)V");
        if (setUuid != null) {
            NocTransformerSupport.guard(setUuid, "entity.uuid_write.woven", "guardEntityUuidWrite",
                    "(" + ENTITY + "Ljava/util/UUID;)Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
    }

    static void livingEntity(ClassNode node) {
        isolation(node);
        holderLife(node);
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "setHealth", "m_21153_", "(F)V"), null, "guardHealth",
                "(" + ENTITY + "F)Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        MethodNode heal = NocTransformerSupport.optionalMethod(node, "heal", "m_5634_", "(F)V");
        if (heal != null) {
            NocTransformerSupport.guard(heal, "holder.heal.woven", "guardHeal", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        MethodNode hurt = NocTransformerSupport.optionalMethod(node, "hurt", "m_6469_",
                "(Lnet/minecraft/world/damagesource/DamageSource;F)Z");
        if (hurt != null) {
            NocTransformerSupport.guard(hurt, "holder.hurt.woven", "guardHolderHurt", "(" + ENTITY + "F)Z", IRETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 2));
        }
        MethodNode actuallyHurt = NocTransformerSupport.optionalMethod(node, "actuallyHurt", "m_6475_",
                "(Lnet/minecraft/world/damagesource/DamageSource;F)V");
        if (actuallyHurt != null) {
            NocTransformerSupport.guard(actuallyHurt, "holder.actually_hurt.woven", "guardHolderHurt",
                    "(" + ENTITY + "F)Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 2));
        }
        MethodNode knockback = NocTransformerSupport.optionalMethod(node, "knockback", "m_147240_", "(DDD)V");
        if (knockback != null) {
            NocTransformerSupport.guardOn(knockback, HOOKS, "holder.knockback.woven", "guardHolderLife",
                    "(" + ENTITY + "Z)Z", RETURN, new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_0));
        }
        MethodNode setAbs = NocTransformerSupport.optionalMethod(node, "setAbsorptionAmount", "m_7911_", "(F)V");
        if (setAbs != null) {
            NocTransformerSupport.guard(setAbs, null, "guardAbsorption", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        MethodNode isImmobile = NocTransformerSupport.optionalMethod(node, "isImmobile", "m_6107_", "()Z");
        if (isImmobile != null) {
            NocTransformerSupport.guard(isImmobile, "holder.immobile.woven", "guardImmobile", "(" + ENTITY + ")Z",
                    IRETURN, new VarInsnNode(ALOAD, 0));
        }
        for (MethodNode swing : new MethodNode[]{
                NocTransformerSupport.optionalMethod(node, "swing", "m_6674_",
                        "(Lnet/minecraft/world/InteractionHand;)V"),
                NocTransformerSupport.optionalMethod(node, "swing", "m_21011_",
                        "(Lnet/minecraft/world/InteractionHand;Z)V")}) {
            if (swing != null) {
                NocTransformerSupport.guard(swing, "holder.swing.woven", "guardHolderSwing", "(" + ENTITY + ")Z",
                        RETURN, new VarInsnNode(ALOAD, 0));
            }
        }
        String mobEffectDesc = "(Lnet/minecraft/world/effect/MobEffectInstance;)Z";
        String mobEffectHookDesc = "(" + ENTITY + "Lnet/minecraft/world/effect/MobEffectInstance;)Z";
        for (MethodNode m : new MethodNode[]{
                NocTransformerSupport.optionalMethod(node, "canBeAffected", "m_7301_", mobEffectDesc),
                NocTransformerSupport.optionalMethod(node, "addEffect", "m_7292_", mobEffectDesc),
                NocTransformerSupport.optionalMethod(node, "addEffect", "m_147207_",
                        "(Lnet/minecraft/world/effect/MobEffectInstance;" + ENTITY + ")Z")}) {
            if (m != null) {
                NocTransformerSupport.guard(m, "holder.harmful_effect.woven", "guardHarmfulEffect", mobEffectHookDesc,
                        IRETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
            }
        }
        MethodNode forceAddEffect = NocTransformerSupport.optionalMethod(node, "forceAddEffect", "m_147215_",
                "(Lnet/minecraft/world/effect/MobEffectInstance;" + ENTITY + ")V");
        if (forceAddEffect != null) {
            NocTransformerSupport.guard(forceAddEffect, "holder.force_harmful_effect.woven", "guardHarmfulEffect",
                    mobEffectHookDesc, RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode getMaxHealth = NocTransformerSupport.optionalMethod(node, "getMaxHealth", "m_21233_", "()F");
        if (getMaxHealth != null && !NocTransformerSupport.startsWithMarker(getMaxHealth, "owner.getMaxHealth")) {
            getMaxHealth.instructions.insert(NocTransformerSupport.marker("owner.getMaxHealth"));
            for (AbstractInsnNode instruction : getMaxHealth.instructions.toArray()) {
                if (instruction.getOpcode() == FRETURN) {
                    InsnList filter = new InsnList();
                    NocTransformerSupport.append(filter, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP),
                            NocTransformerSupport.invoke(HOOKS, "filterHolderMaxHealth",
                                    "(Lnet/minecraft/world/entity/LivingEntity;F)F"));
                    getMaxHealth.instructions.insertBefore(instruction, filter);
                }
            }
            wrapHolderFloatNpeShield(node, getMaxHealth, "recoverHolderMaxHealthOnNpe");
        }
        MethodNode getHealth = NocTransformerSupport.optionalMethod(node, "getHealth", "m_21223_", "()F");
        if (getHealth != null && !NocTransformerSupport.startsWithMarker(getHealth, "owner.getHealth")) {
            getHealth.instructions.insert(NocTransformerSupport.marker("owner.getHealth"));
            for (AbstractInsnNode instruction : getHealth.instructions.toArray()) {
                if (instruction.getOpcode() == FRETURN) {
                    InsnList filter = new InsnList();
                    NocTransformerSupport.append(filter, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP),
                            NocTransformerSupport.invoke(HOOKS, "filterHolderHealth",
                                    "(Lnet/minecraft/world/entity/LivingEntity;F)F"));
                    getHealth.instructions.insertBefore(instruction, filter);
                }
            }
            wrapHolderFloatNpeShield(node, getHealth, "recoverHolderHealthOnNpe");
        }
        if (getHealth != null) {
            NocTransformerSupport.guardRetiredZeroFloat(getHealth);
        }
        NocTransformerSupport.guardRetired(
                NocTransformerSupport.method(node, "tick", "m_8119_", "()V"), RETURN);
        NocTransformerSupport.guardRetiredBoolean(
                NocTransformerSupport.method(node, "isAlive", "m_6084_", "()Z"), false);
        String compoundTag = "Lnet/minecraft/nbt/CompoundTag;";
        MethodNode readSaveData = NocTransformerSupport.optionalMethod(
                node, "readAdditionalSaveData", "m_7378_", "(" + compoundTag + ")V");
        if (readSaveData != null) {
            NocTransformerSupport.guard(readSaveData, "entity.nbt_read.woven", "guardEntityNbtLoad",
                    "(" + ENTITY + compoundTag + ")Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode travel = NocTransformerSupport.optionalMethod(
                node, "travel", "m_7023_", "(Lnet/minecraft/world/phys/Vec3;)V");
        if (travel != null) {
            String guardDesc = "(Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;"
                    + "Lnet/minecraft/world/entity/LivingEntity;)"
                    + "Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;";
            boolean alreadyWoven = false;
            for (AbstractInsnNode insn : travel.instructions.toArray()) {
                if (NocTransformerSupport.calls(insn, HOOKS, "ensureTravelGravityAttribute", guardDesc)) {
                    alreadyWoven = true;
                    break;
                }
            }
            if (!alreadyWoven) {
                boolean woven = false;
                for (AbstractInsnNode insn : travel.instructions.toArray()) {
                    if (insn instanceof MethodInsnNode call
                            && call.getOpcode() == INVOKEVIRTUAL
                            && ("getAttribute".equals(call.name) || "m_21051_".equals(call.name))
                            && "(Lnet/minecraft/world/entity/ai/attributes/Attribute;)Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;"
                                    .equals(call.desc)) {
                        InsnList recover = new InsnList();
                        recover.add(new VarInsnNode(ALOAD, 0));
                        recover.add(NocTransformerSupport.invoke(HOOKS, "ensureTravelGravityAttribute", guardDesc));
                        travel.instructions.insert(call, recover);
                        woven = true;
                    }
                }
                if (woven && !NocTransformerSupport.startsWithMarker(travel, "entity.travel_gravity_guard.woven")) {
                    travel.instructions.insert(NocTransformerSupport.marker("entity.travel_gravity_guard.woven"));
                }
            }
        }
    }

    static boolean holderLife(ClassNode node) {
        boolean changed = holderLife(NocTransformerSupport.optionalMethod(node, "kill", "m_6074_", "()V"),
                "owner.kill", RETURN);
        changed |= holderLife(NocTransformerSupport.optionalMethod(node, "die", "m_6667_",
                "(Lnet/minecraft/world/damagesource/DamageSource;)V"), "owner.die", RETURN);
        changed |= holderLife(NocTransformerSupport.optionalMethod(node, "tickDeath", "m_6153_", "()V"),
                "owner.tick_death", RETURN);
        changed |= holderLife(NocTransformerSupport.optionalMethod(node, "isDeadOrDying", "m_21224_", "()Z"),
                "owner.death_query", IRETURN);
        changed |= holderLifeBoolean(NocTransformerSupport.optionalMethod(node, "isAlive", "m_6084_", "()Z"),
                "owner.alive_query", true);
        changed |= holderLifeBoolean(NocTransformerSupport.optionalMethod(node, "isRemoved", "m_213877_", "()Z"),
                "owner.removed_query", false);
        return changed;
    }

    private static boolean holderLife(MethodNode method, String marker, int result) {
        if (method == null) return false;
        return NocTransformerSupport.guardOn(method, HOOKS, marker, "guardHolderLife", "(" + ENTITY + "Z)Z", result,
                new VarInsnNode(ALOAD, 0), new InsnNode(result == RETURN ? ICONST_1 : ICONST_0));
    }

    private static boolean holderLifeBoolean(MethodNode method, String marker, boolean returnValue) {
        if (method == null || NocTransformerSupport.startsWithMarker(method, marker)) return false;
        InsnList code = NocTransformerSupport.marker(marker);
        LabelNode resume = new LabelNode();
        NocTransformerSupport.append(code, new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_0),
                NocTransformerSupport.invoke(HOOKS, "guardHolderLife", "(" + ENTITY + "Z)Z"),
                new JumpInsnNode(IFEQ, resume), new InsnNode(returnValue ? ICONST_1 : ICONST_0),
                new InsnNode(IRETURN), resume);
        NocTransformerSupport.insertGuard(method, code);
        return true;
    }

    static boolean entitySubclass(ClassNode node) {
        boolean changed = false;
        MethodNode tick = NocTransformerSupport.optionalMethod(node, "tick", "m_8119_", "()V");
        if (tick != null) changed |= NocTransformerSupport.guardRetired(tick, RETURN);
        MethodNode baseTick = NocTransformerSupport.optionalMethod(node, "baseTick", "m_6075_", "()V");
        if (baseTick != null) changed |= NocTransformerSupport.guardRetired(baseTick, RETURN);
        MethodNode aiStep = NocTransformerSupport.optionalMethod(node, "aiStep", "m_8107_", "()V");
        if (aiStep != null) changed |= NocTransformerSupport.guardRetired(aiStep, RETURN);
        MethodNode unset = NocTransformerSupport.optionalMethod(node, "unsetRemoved", "m_146912_", "()V");
        if (unset != null) changed |= NocTransformerSupport.guardRetired(unset, RETURN);
        MethodNode onRemovedFromWorld = NocTransformerSupport.optionalMethod(
                node, "onRemovedFromWorld", "onRemovedFromWorld", "()V");
        if (onRemovedFromWorld != null) changed |= NocTransformerSupport.guardRetired(onRemovedFromWorld, RETURN);
        MethodNode alive = NocTransformerSupport.optionalMethod(node, "isAlive", "m_6084_", "()Z");
        if (alive != null) changed |= NocTransformerSupport.guardDeadOrRetiredBoolean(alive, false);
        MethodNode removed = NocTransformerSupport.optionalMethod(node, "isRemoved", "m_213877_", "()Z");
        if (removed != null) changed |= NocTransformerSupport.guardRetiredBoolean(removed, true);
        MethodNode dead = NocTransformerSupport.optionalMethod(node, "isDeadOrDying", "m_21224_", "()Z");
        if (dead != null) changed |= NocTransformerSupport.guardDeadOrRetiredBoolean(dead, true);
        MethodNode getHealth = NocTransformerSupport.optionalMethod(node, "getHealth", "m_21223_", "()F");
        if (getHealth != null) {
            changed |= NocTransformerSupport.guardRetiredZeroFloat(getHealth);
            changed |= filterHolderFloatReturn(getHealth, "owner.getHealth", "filterHolderHealth");
            wrapHolderFloatNpeShield(node, getHealth, "recoverHolderHealthOnNpe");
        }
        if (NocTransformerSupport.isCustomNonVanillaEntity(node.name)) {
            changed |= guardHealthDelegates(node, getHealth);
            changed |= weaveHealthWriteBridge(node);
        }
        MethodNode getMaxHealth = NocTransformerSupport.optionalMethod(node, "getMaxHealth", "m_21233_", "()F");
        if (getMaxHealth != null) {
            changed |= filterHolderFloatReturn(getMaxHealth, "owner.getMaxHealth", "filterHolderMaxHealth");
            wrapHolderFloatNpeShield(node, getMaxHealth, "recoverHolderMaxHealthOnNpe");
        }
        String reason = "Lnet/minecraft/world/entity/Entity$RemovalReason;";
        MethodNode setRemoved = NocTransformerSupport.optionalMethod(
                node, "setRemoved", "m_142467_", "(" + reason + ")V");
        if (setRemoved != null) {
            changed |= NocTransformerSupport.guard(setRemoved, null, "guardRemoval", "(" + ENTITY + reason + ")Z",
                    RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode remove = NocTransformerSupport.optionalMethod(
                node, "remove", "m_142687_", "(" + reason + ")V");
        if (remove != null) {
            changed |= NocTransformerSupport.guard(remove, null, "guardRemoval", "(" + ENTITY + reason + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode setHealth = NocTransformerSupport.optionalMethod(node, "setHealth", "m_21153_", "(F)V");
        if (setHealth != null) {
            changed |= NocTransformerSupport.guard(setHealth, null, "guardHealth", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        MethodNode hurt = NocTransformerSupport.optionalMethod(node, "hurt", "m_6469_",
                "(Lnet/minecraft/world/damagesource/DamageSource;F)Z");
        if (hurt != null) {
            changed |= NocTransformerSupport.guard(hurt, "holder.hurt.woven", "guardHolderHurt",
                    "(" + ENTITY + "F)Z", IRETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 2));
        }
        MethodNode actuallyHurt = NocTransformerSupport.optionalMethod(node, "actuallyHurt", "m_6475_",
                "(Lnet/minecraft/world/damagesource/DamageSource;F)V");
        if (actuallyHurt != null) {
            changed |= NocTransformerSupport.guard(actuallyHurt, "holder.actually_hurt.woven", "guardHolderHurt",
                    "(" + ENTITY + "F)Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 2));
        }
        MethodNode knockback = NocTransformerSupport.optionalMethod(node, "knockback", "m_147240_", "(DDD)V");
        if (knockback != null) {
            changed |= NocTransformerSupport.guardOn(knockback, HOOKS, "holder.knockback.woven", "guardHolderLife",
                    "(" + ENTITY + "Z)Z", RETURN, new VarInsnNode(ALOAD, 0), new InsnNode(ICONST_0));
        }
        MethodNode setAbs = NocTransformerSupport.optionalMethod(node, "setAbsorptionAmount", "m_7911_", "(F)V");
        if (setAbs != null) {
            changed |= NocTransformerSupport.guard(setAbs, null, "guardAbsorption", "(" + ENTITY + "F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        for (MethodNode swing : new MethodNode[]{
                NocTransformerSupport.optionalMethod(node, "swing", "m_6674_",
                        "(Lnet/minecraft/world/InteractionHand;)V"),
                NocTransformerSupport.optionalMethod(node, "swing", "m_21011_",
                        "(Lnet/minecraft/world/InteractionHand;Z)V")}) {
            if (swing != null) {
                changed |= NocTransformerSupport.guard(swing, "holder.swing.woven", "guardHolderSwing",
                        "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
            }
        }
        if (NocTransformerSupport.isCustomNonVanillaEntity(node.name)) {
            MethodNode getId = NocTransformerSupport.optionalMethod(node, "getId", "m_19879_", "()I");
            if (getId != null && !NocTransformerSupport.startsWithMarker(getId, "noc.raw_id")) {
                getId.instructions.insert(NocTransformerSupport.marker("noc.raw_id"));
                for (AbstractInsnNode insn : getId.instructions.toArray()) {
                    if (insn.getOpcode() == IRETURN) {
                        InsnList wrap = new InsnList();
                        NocTransformerSupport.append(wrap, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP),
                                NocTransformerSupport.invoke(HOOKS, "filterEntityId", "(" + ENTITY + "I)I"));
                        getId.instructions.insertBefore(insn, wrap);
                    }
                }
                changed = true;
            }
            MethodNode getUuid = NocTransformerSupport.optionalMethod(node, "getUUID", "m_20148_",
                    "()Ljava/util/UUID;");
            if (getUuid != null && !NocTransformerSupport.startsWithMarker(getUuid, "noc.raw_uuid")) {
                getUuid.instructions.insert(NocTransformerSupport.marker("noc.raw_uuid"));
                for (AbstractInsnNode insn : getUuid.instructions.toArray()) {
                    if (insn.getOpcode() == ARETURN) {
                        InsnList wrap = new InsnList();
                        NocTransformerSupport.append(wrap, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP),
                                NocTransformerSupport.invoke(HOOKS, "filterEntityUuid",
                                        "(" + ENTITY + "Ljava/util/UUID;)Ljava/util/UUID;"));
                        getUuid.instructions.insertBefore(insn, wrap);
                    }
                }
                changed = true;
            }
        }
        changed |= holderLife(node);
        changed |= isolation(node);
        String compoundTag = "Lnet/minecraft/nbt/CompoundTag;";
        MethodNode subLoad = NocTransformerSupport.optionalMethod(node, "load", "m_20258_",
                "(" + compoundTag + ")V");
        if (subLoad != null) {
            changed |= NocTransformerSupport.guard(subLoad, "entity.nbt_load.woven", "guardEntityNbtLoad",
                    "(" + ENTITY + compoundTag + ")Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode subReadSaveData = NocTransformerSupport.optionalMethod(
                node, "readAdditionalSaveData", "m_7378_", "(" + compoundTag + ")V");
        if (subReadSaveData != null) {
            changed |= NocTransformerSupport.guard(subReadSaveData, "entity.nbt_read.woven", "guardEntityNbtLoad",
                    "(" + ENTITY + compoundTag + ")Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        return changed;
    }

    static boolean filterHolderFloatReturn(MethodNode method, String markerName, String hookName) {
        if (method == null || NocTransformerSupport.startsWithMarker(method, markerName)) return false;
        String desc = "(Lnet/minecraft/world/entity/LivingEntity;F)F";
        for (AbstractInsnNode insn : method.instructions) {
            if (NocTransformerSupport.calls(insn, HOOKS, hookName, desc)) return false;
        }
        method.instructions.insert(NocTransformerSupport.marker(markerName));
        for (AbstractInsnNode instruction : method.instructions.toArray()) {
            if (instruction.getOpcode() == FRETURN) {
                InsnList filter = new InsnList();
                NocTransformerSupport.append(filter, new VarInsnNode(ALOAD, 0), new InsnNode(SWAP),
                        NocTransformerSupport.invoke(HOOKS, hookName, desc));
                method.instructions.insertBefore(instruction, filter);
            }
        }
        return true;
    }

    static void wrapHolderFloatNpeShield(ClassNode owner, MethodNode method, String recoveryHook) {
        if (method == null || method.instructions.size() == 0) return;
        String desc = "(Lnet/minecraft/world/entity/LivingEntity;Ljava/lang/NullPointerException;)F";
        for (AbstractInsnNode insn : method.instructions) {
            if (NocTransformerSupport.calls(insn, HOOKS, recoveryHook, desc)) return;
        }
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        method.instructions.insert(start);
        InsnList tail = new InsnList();
        tail.add(end);
        tail.add(handler);
        tail.add(new FrameNode(F_FULL, 1, new Object[]{owner.name}, 1,
                new Object[]{"java/lang/NullPointerException"}));
        tail.add(new VarInsnNode(ALOAD, 0));
        tail.add(new InsnNode(SWAP));
        tail.add(NocTransformerSupport.invoke(HOOKS, recoveryHook, desc));
        tail.add(new InsnNode(FRETURN));
        method.instructions.add(tail);
        if (method.tryCatchBlocks == null) {
            method.tryCatchBlocks = new ArrayList<>();
        }
        method.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/NullPointerException"));
    }

    static boolean isolation(ClassNode node) {
        boolean changed = false;
        for (String[] entry : new String[][]{{"tick", "m_8119_"}, {"aiStep", "m_8107_"},
                {"serverAiStep", "m_6140_"}, {"customServerAiStep", "m_8024_"}}) {
            MethodNode target = NocTransformerSupport.optionalMethod(node, entry[0], entry[1], "()V");
            if (target != null) changed |= NocTransformerSupport.guard(target, null, "guardIsolation",
                    "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        }
        String interaction = "(Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResult;";
        MethodNode target = NocTransformerSupport.optionalMethod(node, "interact", "m_6096_", interaction);
        if (target != null && !NocTransformerSupport.startsWithCall(target, HOOKS, "guardIsolation",
                "(" + ENTITY + ")Z")) {
            InsnList code = new InsnList();
            LabelNode resume = new LabelNode();
            NocTransformerSupport.append(code, new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(HOOKS, "guardIsolation", "(" + ENTITY + ")Z"),
                    new JumpInsnNode(IFEQ, resume),
                    NocTransformerSupport.invoke(HOOKS, "isolationPass",
                            "()Lnet/minecraft/world/InteractionResult;"),
                    new InsnNode(ARETURN), resume);
            NocTransformerSupport.insertGuard(target, code);
            changed = true;
        }
        return changed;
    }

    static void serverLevel(ClassNode node) {
        MethodNode tick = NocTransformerSupport.method(node, "tick", "m_8793_",
                "(Ljava/util/function/BooleanSupplier;)V");
        if (!NocTransformerSupport.startsWithCall(tick, NOC + "Combat", "levelTick", SERVER_LEVEL)) {
            InsnList head = new InsnList();
            NocTransformerSupport.append(head, new VarInsnNode(ALOAD, 0),
                    NocTransformerSupport.invoke(NOC + "Combat", "levelTick", SERVER_LEVEL));
            tick.instructions.insert(head);
            for (AbstractInsnNode instruction : tick.instructions.toArray()) {
                if (instruction.getOpcode() != RETURN) continue;
                InsnList tail = new InsnList();
                NocTransformerSupport.append(tail, new VarInsnNode(ALOAD, 0),
                        NocTransformerSupport.invoke(NOC + "Combat", "levelTick", SERVER_LEVEL));
                tick.instructions.insertBefore(instruction, tail);
            }
        }
        MethodNode byId = NocTransformerSupport.optionalMethod(node, "getEntity", "m_6815_", "(I)" + ENTITY);
        if (byId != null) NocTransformerSupport.filter(byId, "level.id", "filterEntity", ENTITY);
        MethodNode byUuid = NocTransformerSupport.optionalMethod(node, "getEntity", "m_8791_",
                "(Ljava/util/UUID;)" + ENTITY);
        if (byUuid != null) NocTransformerSupport.filter(byUuid, "level.uuid", "filterEntity", ENTITY);
        MethodNode all = NocTransformerSupport.optionalMethod(node, "getAllEntities", "m_8583_",
                "()Ljava/lang/Iterable;");
        if (all != null) NocTransformerSupport.filter(all, "level.all", "filterAll", "Ljava/lang/Iterable;");
        MethodNode listQuery = NocTransformerSupport.optionalMethod(node, "getEntities", "m_261178_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Ljava/util/function/Predicate;Ljava/util/List;I)V");
        if (listQuery != null) NocTransformerSupport.purgeListOnReturn(listQuery, "level.entities", 3);
    }

    static void level(ClassNode node) {
        MethodNode aabbQuery = NocTransformerSupport.optionalMethod(node, "getEntities", "m_260826_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;Ljava/util/List;I)V");
        if (aabbQuery != null) NocTransformerSupport.purgeListOnReturn(aabbQuery, "baselevel.entities", 4);
        MethodNode typedList = NocTransformerSupport.optionalMethod(node, "getEntities", "m_142425_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;)Ljava/util/List;");
        if (typedList != null) NocTransformerSupport.filter(
                typedList, "baselevel.typed_list", "filterList", "Ljava/util/List;");
        MethodNode predList = NocTransformerSupport.optionalMethod(node, "getEntities", "m_6249_",
                "(" + ENTITY + "Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;)Ljava/util/List;");
        if (predList != null) NocTransformerSupport.filter(
                predList, "baselevel.pred_list", "filterList", "Ljava/util/List;");
    }

    static boolean levelGetter(ClassNode node) {
        boolean changed = false;
        String lookupDesc = "Lnet/minecraft/world/level/entity/EntityLookup;";
        String sectionDesc = "Lnet/minecraft/world/level/entity/EntitySectionStorage;";
        String lookupField = null;
        String sectionField = null;
        for (FieldNode f : node.fields) {
            if (lookupField == null && lookupDesc.equals(f.desc)) {
                lookupField = f.name;
            } else if (sectionField == null && sectionDesc.equals(f.desc)) {
                sectionField = f.name;
            }
        }
        MethodNode init = NocTransformerSupport.optionalMethod(node, "<init>", "<init>",
                "(" + lookupDesc + sectionDesc + ")V");
        if (init != null && anchorLevelGetterInit(init)) {
            changed = true;
        }
        MethodNode byId = NocTransformerSupport.optionalMethod(node, "get", "m_142597_", "(I)" + ACCESS);
        if (byId != null) {
            NocTransformerSupport.filter(byId, "getter.id", "filter", ACCESS);
            guardLevelGetterField(node, byId, lookupField, lookupDesc,
                    "net/minecraft/world/level/entity/EntityLookup", "repairLevelEntityGetterLookup", 1);
            changed = true;
        }
        MethodNode byUuid = NocTransformerSupport.optionalMethod(node, "get", "m_142694_",
                "(Ljava/util/UUID;)" + ACCESS);
        if (byUuid != null) {
            NocTransformerSupport.filter(byUuid, "getter.uuid", "filter", ACCESS);
            guardLevelGetterField(node, byUuid, lookupField, lookupDesc,
                    "net/minecraft/world/level/entity/EntityLookup", "repairLevelEntityGetterLookup", 1);
            changed = true;
        }
        MethodNode all = NocTransformerSupport.optionalMethod(node, "getAll", "m_142273_",
                "()Ljava/lang/Iterable;");
        if (all != null) {
            NocTransformerSupport.filter(all, "getter.all", "filterAll", "Ljava/lang/Iterable;");
            guardLevelGetterField(node, all, lookupField, lookupDesc,
                    "net/minecraft/world/level/entity/EntityLookup", "repairLevelEntityGetterLookup", 2);
            changed = true;
        }
        String consumer = "Lnet/minecraft/util/AbortableIterationConsumer;";
        MethodNode byType = NocTransformerSupport.optionalMethod(node, "get", "m_142690_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;" + consumer + ")V");
        if (byType != null) {
            NocTransformerSupport.wrapConsumerParam(byType, 2);
            guardLevelGetterField(node, byType, lookupField, lookupDesc,
                    "net/minecraft/world/level/entity/EntityLookup", "repairLevelEntityGetterLookup", 0);
            changed = true;
        }
        MethodNode byAabb = NocTransformerSupport.optionalMethod(node, "get", "m_142137_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;" + consumer + ")V");
        if (byAabb != null) {
            NocTransformerSupport.wrapConsumerParam(byAabb, 3);
            guardLevelGetterField(node, byAabb, sectionField, sectionDesc,
                    "net/minecraft/world/level/entity/EntitySectionStorage", "repairLevelEntityGetterSection", 0);
            changed = true;
        }
        MethodNode byAabbConsumer = NocTransformerSupport.optionalMethod(node, "get", "m_142232_",
                "(Lnet/minecraft/world/phys/AABB;Ljava/util/function/Consumer;)V");
        if (byAabbConsumer != null) {
            NocTransformerSupport.wrapJavaConsumerParam(byAabbConsumer, 2);
            guardLevelGetterField(node, byAabbConsumer, sectionField, sectionDesc,
                    "net/minecraft/world/level/entity/EntitySectionStorage", "repairLevelEntityGetterSection", 0);
            changed = true;
        }
        return changed;
    }

    private static boolean anchorLevelGetterInit(MethodNode init) {
        String desc = "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V";
        for (AbstractInsnNode insn : init.instructions) {
            if (NocTransformerSupport.calls(insn, HOOKS, "anchorLevelEntityGetter", desc)) {
                return false;
            }
        }
        boolean inserted = false;
        for (AbstractInsnNode insn : init.instructions.toArray()) {
            if (insn.getOpcode() == RETURN) {
                InsnList tail = new InsnList();
                NocTransformerSupport.append(tail,
                        new VarInsnNode(ALOAD, 0),
                        new VarInsnNode(ALOAD, 1),
                        new VarInsnNode(ALOAD, 2),
                        NocTransformerSupport.invoke(HOOKS, "anchorLevelEntityGetter", desc));
                init.instructions.insertBefore(insn, tail);
                inserted = true;
            }
        }
        return inserted;
    }

    private static void guardLevelGetterField(ClassNode owner, MethodNode method,
            String fieldName, String fieldDesc, String expectedInternal,
            String repairHookName, int fallbackMode) {
        if (method == null || fieldName == null) return;
        String repairDesc = "(Ljava/lang/Object;)Z";
        if (NocTransformerSupport.startsWithCall(method, HOOKS, repairHookName, repairDesc)) {
            return;
        }
        InsnList code = new InsnList();
        LabelNode ok = new LabelNode();
        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, 0),
                new FieldInsnNode(GETFIELD, owner.name, fieldName, fieldDesc),
                new TypeInsnNode(INSTANCEOF, expectedInternal),
                new JumpInsnNode(IFNE, ok),
                new VarInsnNode(ALOAD, 0),
                NocTransformerSupport.invoke(HOOKS, repairHookName, repairDesc),
                new JumpInsnNode(IFNE, ok));
        if (fallbackMode == 1) {
            NocTransformerSupport.append(code, new InsnNode(ACONST_NULL), new InsnNode(ARETURN));
        } else if (fallbackMode == 2) {
            NocTransformerSupport.append(code,
                    new MethodInsnNode(INVOKESTATIC, "java/util/Collections", "emptyList", "()Ljava/util/List;", false),
                    new InsnNode(ARETURN));
        } else {
            code.add(new InsnNode(RETURN));
        }
        code.add(ok);
        NocTransformerSupport.insertGuard(method, code);
    }

    static void entitySelector(ClassNode node) {
        String desc = "(Lnet/minecraft/commands/CommandSourceStack;)Ljava/util/List;";
        for (MethodNode m : new MethodNode[]{
                NocTransformerSupport.optionalMethod(node, "findEntities", "m_121160_", desc),
                NocTransformerSupport.optionalMethod(node, "findEntitiesRaw", "m_245733_", desc)}) {
            if (m != null) {
                NocTransformerSupport.filter(m, "selector.entities", "filterEntityList", "Ljava/util/List;");
            }
        }
    }

    static boolean sectionStorage(ClassNode node) {
        boolean changed = false;
        MethodNode getByAabb = NocTransformerSupport.optionalMethod(node, "getEntities", "m_261111_",
                "(Lnet/minecraft/world/phys/AABB;Lnet/minecraft/util/AbortableIterationConsumer;)V");
        if (getByAabb != null) {
            NocTransformerSupport.wrapConsumerParam(getByAabb, 2);
            changed = true;
        }
        MethodNode getByType = NocTransformerSupport.optionalMethod(node, "getEntities", "m_261191_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;"
                        + "Lnet/minecraft/util/AbortableIterationConsumer;)V");
        if (getByType != null) {
            NocTransformerSupport.wrapConsumerParam(getByType, 3);
            changed = true;
        }
        return changed;
    }

    static void transientManager(ClassNode node) {
        MethodNode addEntity = NocTransformerSupport.optionalMethod(node, "addEntity", "m_157653_",
                "(" + ACCESS + ")V");
        if (addEntity != null) {
            NocTransformerSupport.indexGuard(addEntity, "transient.add", "blockInsertion", ACCESS, RETURN);
        }
    }

    static void serverBossEvent(ClassNode node) {
        for (MethodNode m : new MethodNode[]{
                NocTransformerSupport.optionalMethod(node, "addPlayer", "m_6543_",
                        "(Lnet/minecraft/server/level/ServerPlayer;)V"),
                NocTransformerSupport.optionalMethod(node, "setName", "m_6456_",
                        "(Lnet/minecraft/network/chat/Component;)V")}) {
            if (m != null && !NocTransformerSupport.startsWithCall(
                    m, HOOKS, "trackServerBossEvent", "(Ljava/lang/Object;)V")) {
                InsnList head = new InsnList();
                NocTransformerSupport.append(head, new VarInsnNode(ALOAD, 0),
                        NocTransformerSupport.invoke(HOOKS, "trackServerBossEvent", "(Ljava/lang/Object;)V"));
                m.instructions.insert(head);
            }
        }
    }

    static void lookup(ClassNode node) {
        NocTransformerSupport.filter(
                NocTransformerSupport.method(node, "getEntity", "m_156812_", "(I)" + ACCESS),
                "lookup.id", "filter", ACCESS);
        NocTransformerSupport.filter(
                NocTransformerSupport.method(node, "getEntity", "m_156819_", "(Ljava/util/UUID;)" + ACCESS),
                "lookup.uuid", "filter", ACCESS);
        String iterable = "Ljava/lang/Iterable;";
        NocTransformerSupport.filter(
                NocTransformerSupport.method(node, "getAllEntities", "m_156811_", "()" + iterable),
                "lookup.all", "filterAll", iterable);
        NocTransformerSupport.indexGuard(
                NocTransformerSupport.method(node, "add", "m_156814_", "(" + ACCESS + ")V"),
                "lookup.add", "blockInsertion", ACCESS, RETURN);
        NocTransformerSupport.indexGuard(
                NocTransformerSupport.method(node, "remove", "m_156822_", "(" + ACCESS + ")V"),
                "lookup.remove", "guardIndexRemoval", ACCESS, RETURN);
        MethodNode byType = NocTransformerSupport.optionalMethod(node, "getEntities", "m_260822_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/util/AbortableIterationConsumer;)V");
        if (byType != null) NocTransformerSupport.wrapConsumerParam(byType, 2);
    }

    static void section(ClassNode node) {
        NocTransformerSupport.indexGuard(
                NocTransformerSupport.method(node, "add", "m_188346_", "(" + ACCESS + ")V"),
                "section.add", "blockInsertion", ACCESS, RETURN);
        MethodNode remove = NocTransformerSupport.optionalMethod(node, "remove", "m_188355_", "(" + ACCESS + ")Z");
        if (remove != null) {
            NocTransformerSupport.indexGuard(remove, "section.remove", "guardSectionRemoval", ACCESS, IRETURN);
        }
        MethodNode stream = NocTransformerSupport.optionalMethod(node, "getEntities", "m_156845_",
                "()Ljava/util/stream/Stream;");
        if (stream != null) {
            NocTransformerSupport.filter(stream, "section.stream", "filterStream", "Ljava/util/stream/Stream;");
        }
    }

    static void manager(ClassNode node) {
        NocTransformerSupport.indexGuard(
                NocTransformerSupport.method(node, "addEntity", "m_157538_", "(" + ACCESS + "Z)Z"),
                "manager.add", "blockWorldEntry", ACCESS, IRETURN);
        MethodNode addWithoutEvent = NocTransformerSupport.optionalMethod(
                node, "addEntityWithoutEvent", "addEntityWithoutEvent", "(" + ACCESS + "Z)Z");
        if (addWithoutEvent != null) {
            NocTransformerSupport.indexGuard(addWithoutEvent, "manager.add_no_event", "blockWorldEntry", ACCESS, IRETURN);
        }
        MethodNode startTracking = NocTransformerSupport.optionalMethod(
                node, "startTracking", "m_157575_", "(" + ACCESS + ")V");
        if (startTracking != null) {
            NocTransformerSupport.indexGuard(startTracking, "manager.start_tracking", "blockWorldEntry", ACCESS, RETURN);
        }
        MethodNode startTicking = NocTransformerSupport.optionalMethod(
                node, "startTicking", "m_157564_", "(" + ACCESS + ")V");
        if (startTicking != null) {
            NocTransformerSupport.indexGuard(startTicking, "manager.start_ticking", "blockWorldEntry", ACCESS, RETURN);
        }
    }

    static void tickList(ClassNode node) {
        NocTransformerSupport.indexGuard(
                NocTransformerSupport.method(node, "add", "m_156908_", "(" + ENTITY + ")V"),
                "tick.add", "blockInsertion", ENTITY, RETURN);
        NocTransformerSupport.indexGuard(
                NocTransformerSupport.method(node, "remove", "m_156912_", "(" + ENTITY + ")V"),
                "tick.remove", "guardIndexRemoval", ENTITY, RETURN);
    }

    static void inventory(ClassNode node) {
        String inventory = "Lnet/minecraft/world/entity/player/Inventory;";
        String stack = "Lnet/minecraft/world/item/ItemStack;";
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "setItem", "m_6836_", "(I" + stack + ")V"), null, "guardInventory",
                "(" + inventory + "I" + stack + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1), new VarInsnNode(ALOAD, 2));

        NocTransformerSupport.guardOn(
                NocTransformerSupport.method(node, "removeItem", "m_7407_", "(II)" + stack), HOLDER, null,
                "protectInventorySlot", "(" + inventory + "I)Z", ARETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1));
        NocTransformerSupport.guardOn(
                NocTransformerSupport.method(node, "removeItemNoUpdate", "m_8016_", "(I)" + stack), HOLDER, null,
                "protectInventorySlot", "(" + inventory + "I)Z", ARETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1));
        NocTransformerSupport.guardOn(
                NocTransformerSupport.method(node, "removeItem", "m_36057_", "(" + stack + ")V"), HOLDER, null,
                "protectInventoryStack", "(" + inventory + stack + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        // removeFromSelected delegates to removeItem(int, int) on both runtime mappings.
        NocTransformerSupport.guardOn(
                NocTransformerSupport.method(node, "clearContent", "m_6211_", "()V"), HOLDER, null,
                "clearInventory", "(" + inventory + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        NocTransformerSupport.guardOn(
                NocTransformerSupport.method(node, "dropAll", "m_36071_", "()V"), HOLDER, null,
                "dropInventory", "(" + inventory + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        NocTransformerSupport.guardOn(
                NocTransformerSupport.method(node, "replaceWith", "m_36006_", "(" + inventory + ")V"), HOLDER, null,
                "replaceInventory", "(" + inventory + inventory + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));

        String predicate = "Ljava/util/function/Predicate;";
        MethodNode clear = NocTransformerSupport.method(node, "clearOrCountMatchingItems", "m_36022_",
                "(" + predicate + "ILnet/minecraft/world/Container;)I");
        String filter = "(" + inventory + predicate + "I)" + predicate;
        if (!NocTransformerSupport.startsWithCall(clear, HOLDER, "filterInventoryRemoval", filter)) {
            InsnList head = new InsnList();
            NocTransformerSupport.append(head, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1),
                    new VarInsnNode(ILOAD, 2),
                    NocTransformerSupport.invoke(HOLDER, "filterInventoryRemoval", filter),
                    new VarInsnNode(ASTORE, 1));
            clear.instructions.insert(head);
        }
        MethodNode swapPaint = NocTransformerSupport.optionalMethod(node, "swapPaint", "m_35988_", "(D)V");
        NocTransformerSupport.appendCallBeforeReturns(
                swapPaint, HOOKS, "onClientInventorySlotActivity", "(" + inventory + ")V");
        MethodNode pickSlot = NocTransformerSupport.optionalMethod(node, "pickSlot", "m_36038_", "(I)V");
        NocTransformerSupport.appendCallBeforeReturns(
                pickSlot, HOOKS, "onClientInventorySlotActivity", "(" + inventory + ")V");
        MethodNode invLoad = NocTransformerSupport.optionalMethod(
                node, "load", "m_36035_", "(Lnet/minecraft/nbt/ListTag;)V");
        if (invLoad != null) {
            NocTransformerSupport.guardOn(invLoad, HOLDER, "holder.inv_load.woven", "guardInventoryLoad",
                    "(" + inventory + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        }
    }

    static void connection(ClassNode node) {
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "disconnect", "m_129507_",
                        "(Lnet/minecraft/network/chat/Component;)V"),
                "owner.connection_disconnect.woven", "guardConnectionDisconnect",
                "(Lnet/minecraft/network/Connection;)Z", RETURN, new VarInsnNode(ALOAD, 0));
    }

    static void packetListener(ClassNode node) {
        String listener = "Lnet/minecraft/server/network/ServerGamePacketListenerImpl;";
        String component = "(Lnet/minecraft/network/chat/Component;)V";
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "disconnect", "m_9942_", component), null,
                "guardListenerDisconnect", "(" + listener + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "onDisconnect", "m_7026_", component), null,
                "guardListenerDisconnect", "(" + listener + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        String carriedPacket = "Lnet/minecraft/network/protocol/game/ServerboundSetCarriedItemPacket;";
        MethodNode handleCarried = NocTransformerSupport.optionalMethod(node, "handleSetCarriedItem", "m_7798_",
                "(" + carriedPacket + ")V");
        if (handleCarried != null) {
            NocTransformerSupport.guard(handleCarried, "holder.carried_packet.woven", "guardSetCarriedItem",
                    "(" + listener + carriedPacket + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        String clickDesc = "(Lnet/minecraft/network/protocol/game/ServerboundContainerClickPacket;)V";
        NocTransformerSupport.appendCallBeforeReturns(
                NocTransformerSupport.optionalMethod(node, "handleContainerClick", "m_5914_", clickDesc),
                HOOKS, "onServerPacketInventoryActivity", "(" + listener + ")V");
        String creativeDesc = "(Lnet/minecraft/network/protocol/game/ServerboundSetCreativeModeSlotPacket;)V";
        NocTransformerSupport.appendCallBeforeReturns(
                NocTransformerSupport.optionalMethod(node, "handleSetCreativeModeSlot", "m_5964_", creativeDesc),
                HOOKS, "onServerPacketInventoryActivity", "(" + listener + ")V");
        String actionDesc = "(Lnet/minecraft/network/protocol/game/ServerboundPlayerActionPacket;)V";
        NocTransformerSupport.appendCallBeforeReturns(
                NocTransformerSupport.optionalMethod(node, "handlePlayerAction", "m_7502_", actionDesc),
                HOOKS, "onServerPacketInventoryActivity", "(" + listener + ")V");
    }

    static void attributeInstance(ClassNode node) {
        String attrInst = "Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;";
        MethodNode setBase = NocTransformerSupport.optionalMethod(node, "setBaseValue", "m_22100_", "(D)V");
        if (setBase != null && !NocTransformerSupport.startsWithCall(setBase, HOOKS, "clampHolderAttributeBase",
                "(" + attrInst + "D)D")) {
            InsnList head = new InsnList();
            NocTransformerSupport.append(head, new VarInsnNode(ALOAD, 0), new VarInsnNode(DLOAD, 1),
                    NocTransformerSupport.invoke(HOOKS, "clampHolderAttributeBase", "(" + attrInst + "D)D"),
                    new VarInsnNode(DSTORE, 1));
            setBase.instructions.insert(head);
        }
        MethodNode addTransient = NocTransformerSupport.optionalMethod(node, "addTransientModifier", "m_22118_",
                "(Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)V");
        if (addTransient != null) {
            NocTransformerSupport.guard(addTransient, "holder.attr_mod.woven", "guardHolderAttributeModifier",
                    "(" + attrInst + "Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode addPermanent = NocTransformerSupport.optionalMethod(node, "addPermanentModifier", "m_22125_",
                "(Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)V");
        if (addPermanent != null) {
            NocTransformerSupport.guard(addPermanent, "holder.attr_mod.woven", "guardHolderAttributeModifier",
                    "(" + attrInst + "Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode addModifier = NocTransformerSupport.optionalMethod(node, "addModifier", "m_22133_",
                "(Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)V");
        if (addModifier != null) {
            NocTransformerSupport.guard(addModifier, "holder.attr_mod.woven", "guardHolderAttributeModifier",
                    "(" + attrInst + "Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        MethodNode attrLoad = NocTransformerSupport.optionalMethod(node, "load", "m_22113_",
                "(Lnet/minecraft/nbt/CompoundTag;)V");
        if (attrLoad != null) {
            NocTransformerSupport.guard(attrLoad, "holder.attr_load.woven", "guardHolderAttributeLoad",
                    "(" + attrInst + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        }
        MethodNode attrReplaceFrom = NocTransformerSupport.optionalMethod(node, "replaceFrom", "m_22102_",
                "(" + attrInst + ")V");
        if (attrReplaceFrom != null) {
            NocTransformerSupport.guard(attrReplaceFrom, "holder.attr_replace.woven", "guardHolderAttributeLoad",
                    "(" + attrInst + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
        }
        for (MethodNode getter : new MethodNode[]{
                NocTransformerSupport.optionalMethod(node, "getValue", "m_22135_", "()D"),
                NocTransformerSupport.optionalMethod(node, "getBaseValue", "m_22115_", "()D")}) {
            if (getter == null || NocTransformerSupport.startsWithMarker(getter, "holder.attr_filter.woven")) continue;
            getter.instructions.insert(NocTransformerSupport.marker("holder.attr_filter.woven"));
            for (AbstractInsnNode insn : getter.instructions.toArray()) {
                if (insn.getOpcode() == DRETURN) {
                    InsnList wrap = new InsnList();
                    NocTransformerSupport.append(wrap, new VarInsnNode(ALOAD, 0),
                            NocTransformerSupport.invoke(HOOKS, "filterHolderAttributeValue",
                                    "(D" + attrInst + ")D"));
                    getter.instructions.insertBefore(insn, wrap);
                }
            }
        }
    }

    static void synchedEntityData(ClassNode node) {
        String data = "Lnet/minecraft/network/syncher/SynchedEntityData;";
        String accessor = ENTITY_DATA_ACCESSOR_DESC;
        String desc = "(" + data + accessor + "Ljava/lang/Object;)Z";
        for (MethodNode setMethod : new MethodNode[]{
                NocTransformerSupport.optionalMethod(node, "set", "m_135381_", "(" + accessor + "Ljava/lang/Object;)V"),
                NocTransformerSupport.optionalMethod(node, "set", "m_276349_",
                        "(" + accessor + "Ljava/lang/Object;Z)V")}) {
            if (setMethod != null) {
                NocTransformerSupport.guard(setMethod, "holder.synched_set.woven", "guardSynchedDataSet", desc, RETURN,
                        new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1), new VarInsnNode(ALOAD, 2));
            }
        }
        MethodNode assignValues = NocTransformerSupport.optionalMethod(node, "assignValues", "m_135356_",
                "(Ljava/util/List;)V");
        if (assignValues != null && !NocTransformerSupport.startsWithCall(assignValues, HOOKS,
                "filterSynchedAssignValues", "(" + data + "Ljava/util/List;)Ljava/util/List;")) {
            InsnList head = new InsnList();
            NocTransformerSupport.append(head, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1),
                    NocTransformerSupport.invoke(HOOKS, "filterSynchedAssignValues",
                            "(" + data + "Ljava/util/List;)Ljava/util/List;"),
                    new VarInsnNode(ASTORE, 1));
            assignValues.instructions.insert(head);
        }
        MethodNode assignValue = NocTransformerSupport.optionalMethod(node, "assignValue", "m_135375_",
                "(Lnet/minecraft/network/syncher/SynchedEntityData$DataItem;Lnet/minecraft/network/syncher/SynchedEntityData$DataValue;)V");
        if (assignValue != null) {
            NocTransformerSupport.guard(assignValue, "holder.synched_assign_val.woven", "guardSynchedAssignValue",
                    "(" + data + "Lnet/minecraft/network/syncher/SynchedEntityData$DataItem;Lnet/minecraft/network/syncher/SynchedEntityData$DataValue;)Z",
                    RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1), new VarInsnNode(ALOAD, 2));
        }
        MethodNode getMethod = NocTransformerSupport.optionalMethod(node, "get", "m_135370_",
                "(" + accessor + ")Ljava/lang/Object;");
        if (getMethod != null && !NocTransformerSupport.startsWithMarker(getMethod, "holder.synched_get.woven")) {
            getMethod.instructions.insert(NocTransformerSupport.marker("holder.synched_get.woven"));
            int valSlot = getMethod.maxLocals++;
            for (AbstractInsnNode insn : getMethod.instructions.toArray()) {
                if (insn.getOpcode() == ARETURN) {
                    InsnList filter = new InsnList();
                    NocTransformerSupport.append(filter, new VarInsnNode(ASTORE, valSlot),
                            new VarInsnNode(ALOAD, 0),
                            new VarInsnNode(ALOAD, 1),
                            new VarInsnNode(ALOAD, valSlot),
                            NocTransformerSupport.invoke(HOOKS, "filterSynchedDataGet",
                                    "(" + data + accessor + "Ljava/lang/Object;)Ljava/lang/Object;"));
                    getMethod.instructions.insertBefore(insn, filter);
                }
            }
        }
    }

    static void dataItem(ClassNode node) {
        String item = "Lnet/minecraft/network/syncher/SynchedEntityData$DataItem;";
        MethodNode setValue = NocTransformerSupport.optionalMethod(node, "setValue", "m_135397_",
                "(Ljava/lang/Object;)V");
        if (setValue != null) {
            NocTransformerSupport.guard(setValue, "holder.dataitem_set.woven", "guardDataItemSetValue",
                    "(" + item + "Ljava/lang/Object;)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
    }

    static void serverPlayer(ClassNode node) {
        NocTransformerSupport.guardDirectScreenAccess(node);
        entitySubclass(node);
        MethodNode setGameMode = NocTransformerSupport.optionalMethod(node, "setGameMode", "m_143403_",
                "(Lnet/minecraft/world/level/GameType;)Z");
        if (setGameMode != null) {
            NocTransformerSupport.guard(setGameMode, "holder.gamemode.woven", "guardGameMode",
                    "(" + ENTITY + "Lnet/minecraft/world/level/GameType;)Z", IRETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
        String compoundTag = "Lnet/minecraft/nbt/CompoundTag;";
        MethodNode loadGameTypes = NocTransformerSupport.optionalMethod(node, "loadGameTypes", "m_143427_",
                "(" + compoundTag + ")V");
        if (loadGameTypes != null) {
            NocTransformerSupport.guard(loadGameTypes, "holder.load_gametypes.woven", "guardEntityNbtLoad",
                    "(" + ENTITY + compoundTag + ")Z", RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 1));
        }
    }

    static void minecraftServer(ClassNode node) {
        MethodNode tickServer = NocTransformerSupport.optionalMethod(node, "tickServer", "m_5705_",
                "(Ljava/util/function/BooleanSupplier;)V");
        if (tickServer != null) {
            if (!NocTransformerSupport.startsWithCall(tickServer, HOOKS, "pulseHolderServerTick",
                    "(Lnet/minecraft/server/MinecraftServer;)V")) {
                InsnList head = new InsnList();
                NocTransformerSupport.append(head, new VarInsnNode(ALOAD, 0),
                        NocTransformerSupport.invoke(HOOKS, "pulseHolderServerTick",
                                "(Lnet/minecraft/server/MinecraftServer;)V"));
                tickServer.instructions.insert(head);
            }
            NocTransformerSupport.wrapMainThreadExceptionShield(node, tickServer);
        }
    }

    static void trackingMap(ClassNode node) {
        String packet = "Lnet/minecraft/network/protocol/Packet;";
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "addEntity", "m_140199_", "(" + ENTITY + ")V"), null,
                "committedRetirement", "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "broadcast", "m_140201_", "(" + ENTITY + packet + ")V"), null,
                "committedRetirement", "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "broadcastAndSend", "m_140333_", "(" + ENTITY + packet + ")V"),
                null, "committedRetirement", "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
    }

    static void trackedEntity(ClassNode node) {
        trackingGuard(node, "broadcast", "m_140489_", "(Lnet/minecraft/network/protocol/Packet;)V", "f_140472_");
        trackingGuard(node, "broadcastAndSend", "m_140499_", "(Lnet/minecraft/network/protocol/Packet;)V", "f_140472_");
        trackingGuard(node, "updatePlayer", "m_140497_", "(Lnet/minecraft/server/level/ServerPlayer;)V", "f_140472_");
    }

    static void syncEntity(ClassNode node) {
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
        NocTransformerSupport.guardOn(
                NocTransformerSupport.method(node, official, srg, descriptor), HOOKS, null,
                "committedRetirement", "(" + ENTITY + ")Z", RETURN,
                new VarInsnNode(ALOAD, 0), new FieldInsnNode(GETFIELD, node.name, entityField, ENTITY));
    }

    static void playerList(ClassNode node) {
        String serverPlayer = "Lnet/minecraft/server/level/ServerPlayer;";
        NocTransformerSupport.guard(
                NocTransformerSupport.method(node, "remove", "m_11286_", "(" + serverPlayer + ")V"), null,
                "guardPlayerListRemove", "(" + serverPlayer + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
    }

    static boolean levelSubclass(ClassNode node) {
        boolean changed = false;
        MethodNode byId = NocTransformerSupport.optionalMethod(node, "getEntity", "m_6815_", "(I)" + ENTITY);
        if (byId != null && !NocTransformerSupport.startsWithMarker(byId, "level.id")) {
            NocTransformerSupport.filter(byId, "level.id", "filterEntity", ENTITY);
            changed = true;
        }
        MethodNode byUuid = NocTransformerSupport.optionalMethod(node, "getEntity", "m_8791_",
                "(Ljava/util/UUID;)" + ENTITY);
        if (byUuid != null && !NocTransformerSupport.startsWithMarker(byUuid, "level.uuid")) {
            NocTransformerSupport.filter(byUuid, "level.uuid", "filterEntity", ENTITY);
            changed = true;
        }
        MethodNode all = NocTransformerSupport.optionalMethod(node, "getAllEntities", "m_8583_",
                "()Ljava/lang/Iterable;");
        if (all != null && !NocTransformerSupport.startsWithMarker(all, "level.all")) {
            NocTransformerSupport.filter(all, "level.all", "filterAll", "Ljava/lang/Iterable;");
            changed = true;
        }
        MethodNode forRender = NocTransformerSupport.optionalMethod(node, "entitiesForRendering", "m_104735_",
                "()Ljava/lang/Iterable;");
        if (forRender != null && !NocTransformerSupport.startsWithMarker(forRender, "level.render_all")) {
            NocTransformerSupport.filter(forRender, "level.render_all", "filterAll", "Ljava/lang/Iterable;");
            changed = true;
        }
        MethodNode listQuery = NocTransformerSupport.optionalMethod(node, "getEntities", "m_261178_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Ljava/util/function/Predicate;Ljava/util/List;I)V");
        if (listQuery != null && !NocTransformerSupport.startsWithMarker(listQuery, "level.entities")) {
            NocTransformerSupport.purgeListOnReturn(listQuery, "level.entities", 3);
            changed = true;
        }
        MethodNode aabbQuery = NocTransformerSupport.optionalMethod(node, "getEntities", "m_260826_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;Ljava/util/List;I)V");
        if (aabbQuery != null && !NocTransformerSupport.startsWithMarker(aabbQuery, "baselevel.entities")) {
            NocTransformerSupport.purgeListOnReturn(aabbQuery, "baselevel.entities", 4);
            changed = true;
        }
        MethodNode typedList = NocTransformerSupport.optionalMethod(node, "getEntities", "m_142425_",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;)Ljava/util/List;");
        if (typedList != null && !NocTransformerSupport.startsWithMarker(typedList, "baselevel.typed_list")) {
            NocTransformerSupport.filter(typedList, "baselevel.typed_list", "filterList", "Ljava/util/List;");
            changed = true;
        }
        MethodNode predList = NocTransformerSupport.optionalMethod(node, "getEntities", "m_6249_",
                "(" + ENTITY + "Lnet/minecraft/world/phys/AABB;Ljava/util/function/Predicate;)Ljava/util/List;");
        if (predList != null && !NocTransformerSupport.startsWithMarker(predList, "baselevel.pred_list")) {
            NocTransformerSupport.filter(predList, "baselevel.pred_list", "filterList", "Ljava/util/List;");
            changed = true;
        }
        String reason = "Lnet/minecraft/world/entity/Entity$RemovalReason;";
        MethodNode removeEntity = NocTransformerSupport.optionalMethod(node, "removeEntity", "m_171642_",
                "(I" + reason + ")V");
        if (removeEntity != null) {
            changed |= NocTransformerSupport.guard(removeEntity, "holder.client_remove.woven",
                    "guardClientRemoveEntity", "(Lnet/minecraft/world/level/Level;I" + reason + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1), new VarInsnNode(ALOAD, 2));
        }
        return changed;
    }

    static boolean guardCustomBossEvent(ClassNode node) {
        MethodNode progress = NocTransformerSupport.optionalMethod(node, "getProgress", "m_142717_", "()F");
        if (progress == null || NocTransformerSupport.startsWithCall(
                progress, HOOKS, "isBossEventRetired", "(Ljava/lang/Object;)Z")) {
            return false;
        }
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, 0),
                NocTransformerSupport.invoke(HOOKS, "isBossEventRetired", "(Ljava/lang/Object;)Z"),
                new JumpInsnNode(IFEQ, resume),
                new InsnNode(FCONST_0),
                new InsnNode(FRETURN),
                resume);
        NocTransformerSupport.insertGuard(progress, code);
        return true;
    }

    private static boolean guardHealthDelegates(ClassNode node, MethodNode getHealth) {
        if (node == null || !NocTransformerSupport.isCustomNonVanillaEntity(node.name)) return false;
        java.util.Set<String> candidateKeys = new java.util.HashSet<>();
        java.util.Set<String> pending = NocTransformerSupport.HEALTH_DELEGATES_BY_OWNER.get(node.name);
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
                if (call.owner.equals(node.superName) && NocTransformerSupport.isCustomNonVanillaEntity(call.owner)) {
                    NocTransformerSupport.HEALTH_DELEGATES_BY_OWNER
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
        if (NocTransformerSupport.startsWithCall(method, HOOKS, "guardRetiredHealth", "(" + ENTITY + ")Z")) {
            return false;
        }
        boolean hasVarargsObjArray = method.desc != null && method.desc.startsWith("([Ljava/lang/Object;)");
        String retDesc = Type.getReturnType(method.desc).getDescriptor();
        InsnList code = new InsnList();
        LabelNode resume = new LabelNode();
        NocTransformerSupport.append(code,
                new VarInsnNode(ALOAD, 0),
                NocTransformerSupport.invoke(HOOKS, "guardRetiredHealth", "(" + ENTITY + ")Z"),
                new JumpInsnNode(IFEQ, resume));
        if (hasVarargsObjArray) {
            LabelNode returnZero = new LabelNode();
            NocTransformerSupport.append(code,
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
                code.add(NocTransformerSupport.invoke(HOOKS, "zeroDelegateBoxedFloat", "()Ljava/lang/Float;"));
                code.add(new InsnNode(ARETURN));
            }
            case "Ljava/lang/Double;" -> {
                code.add(NocTransformerSupport.invoke(HOOKS, "zeroDelegateBoxedDouble", "()Ljava/lang/Double;"));
                code.add(new InsnNode(ARETURN));
            }
            case "[F" -> {
                code.add(NocTransformerSupport.invoke(HOOKS, "zeroDelegateFloatArray", "()[F"));
                code.add(new InsnNode(ARETURN));
            }
            case "[Ljava/lang/Object;", "Ljava/lang/Object;" -> {
                code.add(NocTransformerSupport.invoke(HOOKS, "zeroDelegateObjectArray", "()[Ljava/lang/Object;"));
                code.add(new InsnNode(ARETURN));
            }
            default -> {
                return false;
            }
        }
        code.add(resume);
        NocTransformerSupport.insertGuard(method, code);
        return true;
    }

    private static boolean weaveHealthWriteBridge(ClassNode node) {
        if (node == null || !NocTransformerSupport.isCustomNonVanillaEntity(node.name)) return false;
        for (MethodNode existing : node.methods) {
            if (HEALTH_BRIDGE_METHOD.equals(existing.name) && "(F)Z".equals(existing.desc)) {
                return false;
            }
        }

        List<NocTransformerSupport.FieldRefSpec> healthAccessors = new ArrayList<>();
        List<NocTransformerSupport.FieldRefSpec> healthFields = new ArrayList<>();
        collectHealthBackingSources(node, healthAccessors, healthFields);

        java.util.Set<String> knownAccessorKeys = new java.util.HashSet<>();
        for (NocTransformerSupport.FieldRefSpec acc : healthAccessors) {
            knownAccessorKeys.add(acc.key());
        }
        java.util.Set<String> knownFieldKeys = new java.util.HashSet<>();
        for (NocTransformerSupport.FieldRefSpec fld : healthFields) {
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
                            && knownAccessorKeys.contains(
                                    new NocTransformerSupport.FieldRefSpec(field.owner, field.name, field.desc).key())) {
                        writesKnownAccessor = true;
                    } else if (staticToken == null
                            && NocTransformerSupport.isCustomNonVanillaEntity(field.owner)
                            && ("Ljava/util/List;".equals(field.desc) || "[Ljava/lang/String;".equals(field.desc))) {
                        staticToken = field;
                    }
                } else if (insn instanceof FieldInsnNode field && field.getOpcode() == PUTFIELD) {
                    if ("F".equals(field.desc) || "D".equals(field.desc) || "I".equals(field.desc)) {
                        writesAnyNumericField = true;
                    }
                    if (knownFieldKeys.contains(
                            new NocTransformerSupport.FieldRefSpec(field.owner, field.name, field.desc).key())) {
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

        boolean hasSuperBridge = node.superName != null
                && NocTransformerSupport.HEALTH_BRIDGE_OWNERS.contains(node.superName);
        if (healthAccessors.isEmpty() && healthFields.isEmpty() && bestTarget == null) {
            return false;
        }

        MethodNode bridge = new MethodNode(ACC_PUBLIC | ACC_SYNTHETIC, HEALTH_BRIDGE_METHOD, "(F)Z", null, null);
        InsnList insns = bridge.instructions;
        NocTransformerSupport.append(insns,
                new InsnNode(ICONST_0),
                new VarInsnNode(ISTORE, 2),
                new InsnNode(ACONST_NULL),
                new VarInsnNode(ASTORE, 3));

        for (NocTransformerSupport.FieldRefSpec acc : healthAccessors) {
            NocTransformerSupport.append(insns,
                    new VarInsnNode(ALOAD, 0),
                    new FieldInsnNode(GETSTATIC, acc.owner(), acc.name(), acc.desc()),
                    new VarInsnNode(FLOAD, 1),
                    NocTransformerSupport.invoke(HOOKS, "writeSynchedHealthAccessor",
                            "(" + ENTITY + ENTITY_DATA_ACCESSOR_DESC + "F)Z"),
                    new VarInsnNode(ILOAD, 2),
                    new InsnNode(IOR),
                    new VarInsnNode(ISTORE, 2));
        }

        for (NocTransformerSupport.FieldRefSpec fld : healthFields) {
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
                NocTransformerSupport.append(insns,
                        new FieldInsnNode(PUTFIELD, fld.owner(), fld.name(), fld.desc()),
                        new InsnNode(ICONST_1),
                        new VarInsnNode(ILOAD, 2),
                        new InsnNode(IOR),
                        new VarInsnNode(ISTORE, 2));
            } else {
                NocTransformerSupport.append(insns,
                        new VarInsnNode(ALOAD, 0),
                        new LdcInsnNode(fld.owner().replace('/', '.')),
                        new LdcInsnNode(fld.name()),
                        new VarInsnNode(FLOAD, 1),
                        NocTransformerSupport.invoke(HOOKS, "zeroInstanceField",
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
                NocTransformerSupport.append(insns,
                        new FieldInsnNode(GETSTATIC, bestTokenField.owner, bestTokenField.name, bestTokenField.desc),
                        NocTransformerSupport.invoke(HOOKS, "firstStaticTokenElement",
                                "(Ljava/lang/Object;)Ljava/lang/Object;"),
                        new VarInsnNode(ASTORE, 3),
                        new VarInsnNode(ALOAD, 3),
                        new JumpInsnNode(IFNULL, skipBest));
                if (bestTarget.desc.startsWith("([Ljava/lang/Object;)")) {
                    NocTransformerSupport.append(insns,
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
                            new MethodInsnNode(INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;",
                                    false),
                            new InsnNode(AASTORE),
                            new MethodInsnNode(invokeOp, node.name, bestTarget.name, bestTarget.desc, false));
                } else {
                    NocTransformerSupport.append(insns, new VarInsnNode(ALOAD, 0), new VarInsnNode(ALOAD, 3));
                    if (bestTarget.desc.startsWith("(Ljava/lang/String;")) {
                        insns.add(new TypeInsnNode(CHECKCAST, "java/lang/String"));
                    }
                    insns.add(new VarInsnNode(FLOAD, 1));
                    insns.add(new MethodInsnNode(invokeOp, node.name, bestTarget.name, bestTarget.desc, false));
                }
            } else {
                NocTransformerSupport.append(insns, new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
                switch (bestTarget.desc) {
                    case "(D)V" -> insns.add(new InsnNode(F2D));
                    case "(I)V" -> insns.add(new InsnNode(F2I));
                    case "(Ljava/lang/Float;)V" -> insns.add(
                            new MethodInsnNode(INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;",
                                    false));
                    case "(Ljava/lang/Double;)V" -> NocTransformerSupport.append(insns,
                            new InsnNode(F2D),
                            new MethodInsnNode(INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;",
                                    false));
                    default -> {
                    }
                }
                insns.add(new MethodInsnNode(invokeOp, node.name, bestTarget.name, bestTarget.desc, false));
            }
            int retSize = Type.getReturnType(bestTarget.desc).getSize();
            if (retSize == 1) {
                insns.add(new InsnNode(POP));
            } else if (retSize == 2) {
                insns.add(new InsnNode(POP2));
            }
            NocTransformerSupport.append(insns,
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
            NocTransformerSupport.append(insns,
                    new VarInsnNode(ALOAD, 0),
                    new VarInsnNode(FLOAD, 1),
                    new MethodInsnNode(INVOKESPECIAL, node.superName, HEALTH_BRIDGE_METHOD, "(F)Z", false),
                    new VarInsnNode(ILOAD, 2),
                    new InsnNode(IOR),
                    new VarInsnNode(ISTORE, 2));
        }

        NocTransformerSupport.append(insns, new VarInsnNode(ILOAD, 2), new InsnNode(IRETURN));
        node.methods.add(bridge);
        NocTransformerSupport.HEALTH_BRIDGE_OWNERS.add(node.name);
        return true;
    }

    private static void collectHealthBackingSources(ClassNode node,
            List<NocTransformerSupport.FieldRefSpec> accessorsOut,
            List<NocTransformerSupport.FieldRefSpec> fieldsOut) {
        java.util.Set<String> seenAccKeys = new java.util.HashSet<>();
        java.util.Set<String> seenFldKeys = new java.util.HashSet<>();
        for (String cur = node.superName; cur != null && NocTransformerSupport.isCustomNonVanillaEntity(cur);
             cur = NocTransformerSupport.SUPER_NAME_CACHE.get(cur)) {
            List<NocTransformerSupport.FieldRefSpec> inheritedAcc =
                    NocTransformerSupport.HEALTH_ACCESSORS_BY_OWNER.get(cur);
            if (inheritedAcc != null) {
                for (NocTransformerSupport.FieldRefSpec acc : inheritedAcc) {
                    if (seenAccKeys.add(acc.key())) accessorsOut.add(acc);
                }
            }
            List<NocTransformerSupport.FieldRefSpec> inheritedFlds =
                    NocTransformerSupport.HEALTH_FIELDS_BY_OWNER.get(cur);
            if (inheritedFlds != null) {
                for (NocTransformerSupport.FieldRefSpec fld : inheritedFlds) {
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
        MethodNode getHealth = NocTransformerSupport.optionalMethod(node, "getHealth", "m_21223_", "()F");
        if (getHealth != null) {
            queue.add(getHealth);
            visited.add(getHealth.name + getHealth.desc);
        }
        java.util.Set<String> delegateKeys = NocTransformerSupport.HEALTH_DELEGATES_BY_OWNER.get(node.name);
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
                    NocTransformerSupport.FieldRefSpec spec =
                            new NocTransformerSupport.FieldRefSpec(gf.owner, gf.name, gf.desc);
                    if (seenAccKeys.add(spec.key())) {
                        accessorsOut.add(spec);
                    }
                } else if (insn instanceof FieldInsnNode gf && gf.getOpcode() == GETFIELD
                        && (gf.owner.equals(node.name) || NocTransformerSupport.isCustomNonVanillaEntity(gf.owner))
                        && isCandidateHealthBackingField(node, gf)) {
                    NocTransformerSupport.FieldRefSpec spec =
                            new NocTransformerSupport.FieldRefSpec(gf.owner, gf.name, gf.desc);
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
            NocTransformerSupport.HEALTH_ACCESSORS_BY_OWNER.put(node.name, List.copyOf(accessorsOut));
        }
        if (!fieldsOut.isEmpty()) {
            NocTransformerSupport.HEALTH_FIELDS_BY_OWNER.put(node.name, List.copyOf(fieldsOut));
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

    private static boolean isOwnedNonFinalInstanceField(ClassNode node, NocTransformerSupport.FieldRefSpec fld) {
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

    private static boolean isSystemOrEngineInternal(String internalName) {
        if (internalName == null || internalName.isEmpty()) return true;
        return internalName.startsWith("java/") || internalName.startsWith("javax/")
                || internalName.startsWith("jdk/") || internalName.startsWith("sun/")
                || internalName.startsWith("com/sun/")
                || internalName.startsWith("net/minecraft/") || internalName.startsWith("net/minecraftforge/")
                || internalName.startsWith("com/mojang/") || internalName.startsWith("cpw/mods/")
                || internalName.startsWith("org/spongepowered/") || internalName.startsWith("org/lwjgl/")
                || internalName.startsWith("org/objectweb/") || internalName.startsWith("org/apache/")
                || internalName.startsWith("org/slf4j/") || internalName.startsWith("com/google/")
                || internalName.startsWith("it/unimi/") || internalName.startsWith("io/netty/")
                || internalName.startsWith("org/joml/") || internalName.startsWith("scorn/noc/");
    }

    private static void recordInternalTypeIfMod(Type type, Set<String> out) {
        if (type == null || out == null) return;
        Type cur = type;
        while (cur.getSort() == Type.ARRAY) {
            cur = cur.getElementType();
        }
        if (cur.getSort() == Type.OBJECT) {
            String internal = cur.getInternalName();
            if (!isSystemOrEngineInternal(internal)) {
                out.add(internal);
            }
        }
    }

    private static int findEntityLikeArgIndex(Type[] argTypes) {
        if (argTypes == null) return -1;
        for (int i = 0; i < argTypes.length; i++) {
            if (argTypes[i].getSort() != Type.OBJECT) continue;
            String n = argTypes[i].getInternalName();
            if ("java/lang/String".equals(n) || "java/lang/Class".equals(n)
                    || "java/util/UUID".equals(n) || "java/util/Map".equals(n)
                    || "java/util/List".equals(n) || "java/util/Collection".equals(n)
                    || "net/minecraft/world/level/Level".equals(n)
                    || "net/minecraft/server/level/ServerLevel".equals(n)) {
                continue;
            }
            return i;
        }
        return -1;
    }

    static int analyzeZeroHealthBytecode(byte[] rawBytes, Set<String> outReferencedInternalClasses,
            Set<String> outStaticHelperSpecs, int[] outOverrideMask) {
        if (rawBytes == null || rawBytes.length < 16) return 0;
        ClassNode node = new ClassNode(ASM9);
        new ClassReader(rawBytes).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        int mask = 0;
        if (node.fields != null && outReferencedInternalClasses != null) {
            for (FieldNode f : node.fields) {
                if (f.desc != null) {
                    recordInternalTypeIfMod(Type.getType(f.desc), outReferencedInternalClasses);
                }
            }
        }
        if (node.methods != null) {
            for (MethodNode m : node.methods) {
                String n = m.name;
                String d = m.desc;
                boolean isGetHealth = ("getHealth".equals(n) || "m_21223_".equals(n)) && "()F".equals(d);
                boolean isAlive = ("isAlive".equals(n) || "m_6084_".equals(n)) && "()Z".equals(d);
                boolean isDeadOrDying = ("isDeadOrDying".equals(n) || "m_21224_".equals(n)) && "()Z".equals(d);
                boolean isTickDeath = ("tickDeath".equals(n) || "m_6153_".equals(n)) && "()V".equals(d);
                boolean isRemove = ("remove".equals(n) || "m_142687_".equals(n))
                        && "(Lnet/minecraft/world/entity/Entity$RemovalReason;)V".equals(d);
                boolean isTick = ("tick".equals(n) || "m_8119_".equals(n)) && "()V".equals(d);
                boolean isSetHealth = ("setHealth".equals(n) || "m_21153_".equals(n)) && "(F)V".equals(d);

                if (isGetHealth) mask |= 1;
                if (isAlive) mask |= 2;
                if (isDeadOrDying) mask |= 4;
                if (isTickDeath) mask |= 8;
                if (isRemove) mask |= 16;

                if (!(isGetHealth || isAlive || isDeadOrDying || isTickDeath || isRemove || isTick || isSetHealth)) {
                    continue;
                }
                if (m.instructions == null) continue;
                for (AbstractInsnNode insn : m.instructions) {
                    if (insn instanceof FieldInsnNode fi) {
                        if (outReferencedInternalClasses != null && !isSystemOrEngineInternal(fi.owner)) {
                            outReferencedInternalClasses.add(fi.owner);
                        }
                        if (outReferencedInternalClasses != null && fi.desc != null) {
                            recordInternalTypeIfMod(Type.getType(fi.desc), outReferencedInternalClasses);
                        }
                    } else if (insn instanceof MethodInsnNode call) {
                        if (outReferencedInternalClasses != null && !isSystemOrEngineInternal(call.owner)) {
                            outReferencedInternalClasses.add(call.owner);
                        }
                        if (outReferencedInternalClasses != null && call.desc != null) {
                            recordInternalTypeIfMod(Type.getReturnType(call.desc), outReferencedInternalClasses);
                        }
                        if (outStaticHelperSpecs != null && call.getOpcode() == INVOKESTATIC
                                && !isSystemOrEngineInternal(call.owner) && call.desc != null
                                && (isGetHealth || isAlive || isDeadOrDying || isTickDeath)) {
                            Type ret = Type.getReturnType(call.desc);
                            Type[] argTypes = Type.getArgumentTypes(call.desc);
                            int argIdx = findEntityLikeArgIndex(argTypes);
                            if (argIdx >= 0) {
                                String kind = null;
                                if ((isGetHealth || isTickDeath) && ret.getSort() == Type.FLOAT) {
                                    kind = "ZERO_F";
                                } else if ((isGetHealth || isTickDeath) && ret.getSort() == Type.DOUBLE) {
                                    kind = "ZERO_D";
                                } else if (isAlive && ret.getSort() == Type.BOOLEAN) {
                                    kind = "FALSE_Z";
                                } else if (isDeadOrDying && ret.getSort() == Type.BOOLEAN) {
                                    kind = "TRUE_Z";
                                }
                                if (kind != null) {
                                    outStaticHelperSpecs.add(
                                            call.owner + "|" + call.name + "|" + call.desc + "|" + kind + "|" + argIdx);
                                }
                            }
                        }
                    } else if (insn instanceof InvokeDynamicInsnNode indy && outReferencedInternalClasses != null) {
                        if (indy.bsmArgs != null) {
                            for (Object arg : indy.bsmArgs) {
                                if (arg instanceof Handle h && !isSystemOrEngineInternal(h.getOwner())) {
                                    outReferencedInternalClasses.add(h.getOwner());
                                }
                            }
                        }
                    }
                }
            }
        }
        if (outOverrideMask != null && outOverrideMask.length > 0) {
            outOverrideMask[0] = mask;
        }
        return mask;
    }

    static int analyzeHelperClassRefs(byte[] rawBytes, Set<String> outReferencedInternalClasses) {
        if (rawBytes == null || rawBytes.length < 16 || outReferencedInternalClasses == null) return 0;
        int before = outReferencedInternalClasses.size();
        ClassNode node = new ClassNode(ASM9);
        new ClassReader(rawBytes).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        if (node.fields != null) {
            for (FieldNode f : node.fields) {
                if (f.desc != null) {
                    recordInternalTypeIfMod(Type.getType(f.desc), outReferencedInternalClasses);
                }
            }
        }
        if (node.methods != null) {
            for (MethodNode m : node.methods) {
                if (m.instructions == null) continue;
                for (AbstractInsnNode insn : m.instructions) {
                    if (insn instanceof FieldInsnNode fi && !isSystemOrEngineInternal(fi.owner)) {
                        outReferencedInternalClasses.add(fi.owner);
                        if (fi.desc != null) {
                            recordInternalTypeIfMod(Type.getType(fi.desc), outReferencedInternalClasses);
                        }
                    } else if (insn instanceof MethodInsnNode call && !isSystemOrEngineInternal(call.owner)) {
                        outReferencedInternalClasses.add(call.owner);
                        if (call.desc != null) {
                            recordInternalTypeIfMod(Type.getReturnType(call.desc), outReferencedInternalClasses);
                        }
                    } else if (insn instanceof InvokeDynamicInsnNode indy && indy.bsmArgs != null) {
                        for (Object arg : indy.bsmArgs) {
                            if (arg instanceof Handle h && !isSystemOrEngineInternal(h.getOwner())) {
                                outReferencedInternalClasses.add(h.getOwner());
                            }
                        }
                    }
                }
            }
        }
        return Math.max(0, outReferencedInternalClasses.size() - before);
    }

    static byte[] hotWeaveZeroHealthClass(byte[] rawBytes, Set<String> staticHelperSpecs) {
        if (rawBytes == null || rawBytes.length < 16) return null;
        ClassReader reader = new ClassReader(rawBytes);
        ClassNode node = new ClassNode(ASM9);
        reader.accept(node, 0);
        boolean modified = false;
        if (staticHelperSpecs == null || staticHelperSpecs.isEmpty()) {
            MethodNode getHealth = NocTransformerSupport.optionalMethod(node, "getHealth", "m_21223_", "()F");
            if (getHealth != null) {
                modified |= NocTransformerSupport.guardRetiredZeroFloat(getHealth);
            }
            MethodNode isAlive = NocTransformerSupport.optionalMethod(node, "isAlive", "m_6084_", "()Z");
            if (isAlive != null) {
                modified |= NocTransformerSupport.guardDeadOrRetiredBoolean(isAlive, false);
            }
            MethodNode isDeadOrDying = NocTransformerSupport.optionalMethod(node, "isDeadOrDying", "m_21224_", "()Z");
            if (isDeadOrDying != null) {
                modified |= NocTransformerSupport.guardDeadOrRetiredBoolean(isDeadOrDying, true);
            }
            MethodNode setHealth = NocTransformerSupport.optionalMethod(node, "setHealth", "m_21153_", "(F)V");
            if (setHealth != null) {
                modified |= NocTransformerSupport.guard(setHealth, null, "guardHealth", "(" + ENTITY + "F)Z", RETURN,
                        new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
            }
            MethodNode heal = NocTransformerSupport.optionalMethod(node, "heal", "m_5634_", "(F)V");
            if (heal != null) {
                modified |= NocTransformerSupport.guard(heal, null, "guardHeal", "(" + ENTITY + "F)Z", RETURN,
                        new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
            }
            MethodNode tickDeath = NocTransformerSupport.optionalMethod(node, "tickDeath", "m_6153_", "()V");
            if (tickDeath != null && (tickDeath.access & (ACC_STATIC | ACC_ABSTRACT | ACC_NATIVE)) == 0) {
                modified |= NocTransformerSupport.guard(tickDeath, null,
                        "interceptZeroHealthTickDeath", "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 0));
            }
            String reasonDesc = "Lnet/minecraft/world/entity/Entity$RemovalReason;";
            MethodNode remove = NocTransformerSupport.optionalMethod(
                    node, "remove", "m_142687_", "(" + reasonDesc + ")V");
            if (remove != null && (remove.access & (ACC_STATIC | ACC_ABSTRACT | ACC_NATIVE)) == 0
                    && node.superName != null && !"java/lang/Object".equals(node.superName)
                    && !NocTransformerSupport.startsWithCall(
                            remove, HOOKS, "shouldBypassCustomRemove", "(" + ENTITY + reasonDesc + ")Z")) {
                InsnList code = new InsnList();
                LabelNode resume = new LabelNode();
                NocTransformerSupport.append(code,
                        new VarInsnNode(ALOAD, 0),
                        new VarInsnNode(ALOAD, 1),
                        NocTransformerSupport.invoke(HOOKS, "shouldBypassCustomRemove", "(" + ENTITY + reasonDesc + ")Z"),
                        new JumpInsnNode(IFEQ, resume),
                        new VarInsnNode(ALOAD, 0),
                        new VarInsnNode(ALOAD, 1),
                        new MethodInsnNode(INVOKESPECIAL, node.superName, remove.name, remove.desc, false),
                        new InsnNode(RETURN),
                        resume);
                NocTransformerSupport.insertGuard(remove, code);
                modified = true;
            }
        } else {
            for (String spec : staticHelperSpecs) {
                if (spec == null || spec.isEmpty()) continue;
                String[] parts = spec.split("\\|");
                String mName;
                String mDesc;
                String kind;
                int argIdx;
                if (parts.length == 5) {
                    if (!node.name.equals(parts[0])) continue;
                    mName = parts[1];
                    mDesc = parts[2];
                    kind = parts[3];
                    argIdx = Integer.parseInt(parts[4]);
                } else if (parts.length == 4) {
                    mName = parts[0];
                    mDesc = parts[1];
                    kind = parts[2];
                    argIdx = Integer.parseInt(parts[3]);
                } else {
                    continue;
                }
                MethodNode target = NocTransformerSupport.optionalMethod(node, mName, mName, mDesc);
                if (target == null || (target.access & ACC_STATIC) == 0
                        || (target.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0
                        || "<init>".equals(target.name) || "<clinit>".equals(target.name)) {
                    continue;
                }
                Type[] argTypes = Type.getArgumentTypes(target.desc);
                if (argIdx < 0 || argIdx >= argTypes.length || argTypes[argIdx].getSort() != Type.OBJECT) {
                    continue;
                }
                int slot = 0;
                for (int i = 0; i < argIdx; i++) {
                    slot += argTypes[i].getSize();
                }
                String hookName = ("FALSE_Z".equals(kind) || "TRUE_Z".equals(kind))
                        ? "guardDeadOrRetired" : "guardRetiredHealth";
                if (NocTransformerSupport.startsWithCall(target, HOOKS, hookName, "(" + ENTITY + ")Z")) {
                    continue;
                }
                Type retType = Type.getReturnType(target.desc);
                InsnList code = new InsnList();
                LabelNode resume = new LabelNode();
                NocTransformerSupport.append(code,
                        new VarInsnNode(ALOAD, slot),
                        new TypeInsnNode(INSTANCEOF, "net/minecraft/world/entity/Entity"),
                        new JumpInsnNode(IFEQ, resume),
                        new VarInsnNode(ALOAD, slot),
                        new TypeInsnNode(CHECKCAST, "net/minecraft/world/entity/Entity"),
                        NocTransformerSupport.invoke(HOOKS, hookName, "(" + ENTITY + ")Z"),
                        new JumpInsnNode(IFEQ, resume));
                if ("ZERO_F".equals(kind) && retType.getSort() == Type.FLOAT) {
                    code.add(new InsnNode(FCONST_0));
                    code.add(new InsnNode(FRETURN));
                } else if ("ZERO_D".equals(kind) && retType.getSort() == Type.DOUBLE) {
                    code.add(new InsnNode(DCONST_0));
                    code.add(new InsnNode(DRETURN));
                } else if ("FALSE_Z".equals(kind) && retType.getSort() == Type.BOOLEAN) {
                    code.add(new InsnNode(ICONST_0));
                    code.add(new InsnNode(IRETURN));
                } else if ("TRUE_Z".equals(kind) && retType.getSort() == Type.BOOLEAN) {
                    code.add(new InsnNode(ICONST_1));
                    code.add(new InsnNode(IRETURN));
                } else {
                    continue;
                }
                code.add(resume);
                NocTransformerSupport.insertGuard(target, code);
                modified = true;
            }
        }
        if (!modified) return null;
        ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
        node.accept(writer);
        return writer.toByteArray();
    }
}
