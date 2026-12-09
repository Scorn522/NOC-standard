package scorn.noc.launch;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

final class NocTransformerClientWeaves implements Opcodes {
    private static final String NOC = NocTransformerSupport.NOC;
    private static final String HOOKS = NocTransformerSupport.HOOKS;
    private static final String ENTITY = NocTransformerSupport.ENTITY;

    private NocTransformerClientWeaves() {}

    static void localPlayer(ClassNode node) {
        NocTransformerSupport.guardDirectScreenAccess(node);
        NocTransformerEntityWeaves.entitySubclass(node);
        MethodNode hurtTo = NocTransformerSupport.optionalMethod(node, "hurtTo", "m_108760_", "(F)V");
        if (hurtTo != null) {
            NocTransformerSupport.guard(hurtTo, "holder.local_hurt_to.woven", "guardHealth", "(" + ENTITY + "F)Z",
                    RETURN, new VarInsnNode(ALOAD, 0), new VarInsnNode(FLOAD, 1));
        }
        MethodNode showDeath = NocTransformerSupport.optionalMethod(node, "shouldShowDeathScreen", "m_108632_", "()Z");
        if (showDeath != null) {
            NocTransformerSupport.guard(showDeath, "holder.show_death_screen.woven", "guardShowDeathScreen", "()Z",
                    IRETURN);
        }
        MethodNode drop = NocTransformerSupport.optionalMethod(node, "drop", "m_108700_", "(Z)Z");
        NocTransformerSupport.appendCallBeforeReturns(drop, HOOKS, "onClientPlayerDrop", "(Ljava/lang/Object;)V");
    }

    static void multiPlayerGameMode(ClassNode node) {
        MethodNode click = NocTransformerSupport.optionalMethod(node, "handleInventoryMouseClick", "m_171799_",
                "(IIILnet/minecraft/world/inventory/ClickType;Lnet/minecraft/world/entity/player/Player;)V");
        NocTransformerSupport.appendCallBeforeReturns(click, HOOKS, "onClientKeybindActivity",
                "(Ljava/lang/Object;)V");
    }

    static void mouseHandler(ClassNode node) {
        MethodNode releaseMouse = NocTransformerSupport.optionalMethod(node, "releaseMouse", "m_91602_", "()V");
        if (releaseMouse != null) {
            NocTransformerSupport.guard(releaseMouse, "holder.mouse_release.woven", "guardMouseRelease", "()Z",
                    RETURN);
        }
    }

    static void keyMapping(ClassNode node) {
        MethodNode releaseAll = NocTransformerSupport.optionalMethod(node, "releaseAll", "m_90831_", "()V");
        if (releaseAll != null) {
            NocTransformerSupport.guard(releaseAll, "holder.key_release.woven", "guardKeyReleaseAll", "()Z", RETURN);
        }
    }

    static void gameRenderer(ClassNode node) {
        MethodNode render = NocTransformerSupport.optionalMethod(node, "render", "m_109093_", "(FJZ)V");
        if (render != null && !NocTransformerSupport.startsWithCall(render, HOOKS, "guardClientRenderFrame", "()V")) {
            render.instructions.insert(NocTransformerSupport.invoke(HOOKS, "guardClientRenderFrame", "()V"));
        }
        MethodNode nightVision = NocTransformerSupport.optionalMethod(
                node,
                "getNightVisionScale",
                "m_109108_",
                "(Lnet/minecraft/world/entity/LivingEntity;F)F");
        if (nightVision != null) {
            NocTransformerSupport.guard(
                    nightVision,
                    "client.night_vision_guard.woven",
                    "guardMissingNightVisionEffect",
                    "(Lnet/minecraft/world/entity/LivingEntity;)Z",
                    FRETURN,
                    new VarInsnNode(ALOAD, 0));
        }
    }

    static void itemInHandRenderer(ClassNode node) {
        MethodNode renderArmWithItem = NocTransformerSupport.optionalMethod(
                node, "renderArmWithItem", "m_109371_",
                "(Lnet/minecraft/client/player/AbstractClientPlayer;FFLnet/minecraft/world/InteractionHand;FLnet/minecraft/world/item/ItemStack;FLcom/mojang/blaze3d/vertex/PoseStack;Lnet/minecraft/client/renderer/MultiBufferSource;I)V");
        if (renderArmWithItem == null) {
            return;
        }
        String itfOwner = "net/minecraftforge/client/extensions/common/IClientItemExtensions";
        String itfDesc = "(Lcom/mojang/blaze3d/vertex/PoseStack;Lnet/minecraft/client/player/LocalPlayer;Lnet/minecraft/world/entity/HumanoidArm;Lnet/minecraft/world/item/ItemStack;FFF)Z";
        String staticDesc = "(L" + itfOwner + ";" + itfDesc.substring(1);
        for (AbstractInsnNode insn : renderArmWithItem.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call
                    && call.getOpcode() == INVOKEINTERFACE
                    && itfOwner.equals(call.owner)
                    && "applyForgeHandTransform".equals(call.name)
                    && itfDesc.equals(call.desc)) {
                renderArmWithItem.instructions.set(call, new MethodInsnNode(
                        INVOKESTATIC, NOC + "NocturneBladeClient", "dispatchForgeHandTransform", staticDesc, false));
            }
        }
    }

    static void playerRenderer(ClassNode node) {
        MethodNode getArmPose = NocTransformerSupport.optionalMethod(
                node, "getArmPose", "m_117794_",
                "(Lnet/minecraft/client/player/AbstractClientPlayer;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/client/model/HumanoidModel$ArmPose;");
        if (getArmPose == null) {
            return;
        }
        String itfOwner = "net/minecraftforge/client/extensions/common/IClientItemExtensions";
        String itfDesc = "(Lnet/minecraft/world/entity/LivingEntity;Lnet/minecraft/world/InteractionHand;Lnet/minecraft/world/item/ItemStack;)Lnet/minecraft/client/model/HumanoidModel$ArmPose;";
        String staticDesc = "(L" + itfOwner + ";" + itfDesc.substring(1);
        for (AbstractInsnNode insn : getArmPose.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call
                    && call.getOpcode() == INVOKEINTERFACE
                    && itfOwner.equals(call.owner)
                    && "getArmPose".equals(call.name)
                    && itfDesc.equals(call.desc)) {
                getArmPose.instructions.set(call, new MethodInsnNode(
                        INVOKESTATIC, NOC + "NocturneBladeClient", "dispatchArmPose", staticDesc, false));
            }
        }
    }

    static boolean deathScreen(ClassNode node) {
        boolean changed = false;
        MethodNode render = NocTransformerSupport.optionalMethod(node, "render", "m_88315_",
                "(Lnet/minecraft/client/gui/GuiGraphics;IIF)V");
        if (render != null) {
            changed |= NocTransformerSupport.guard(render, "holder.death_screen_render.woven",
                    "guardDeathScreenRender", "()Z", RETURN);
        }
        MethodNode init = NocTransformerSupport.optionalMethod(node, "init", "m_7856_", "()V");
        if (init != null) {
            changed |= NocTransformerSupport.guard(init, "holder.death_screen_init.woven",
                    "guardDeathScreenRender", "()Z", RETURN);
        }
        MethodNode tick = NocTransformerSupport.optionalMethod(node, "tick", "m_86600_", "()V");
        if (tick != null) {
            changed |= NocTransformerSupport.guard(tick, "holder.death_screen_tick.woven",
                    "guardDeathScreenRender", "()Z", RETURN);
        }
        return changed;
    }

    static void client(ClassNode node) {
        String combat = NOC + "ClientCombat";
        MethodNode frame = NocTransformerSupport.method(node, "runTick", "m_91383_", "(Z)V");
        if (!NocTransformerSupport.calls(
                NocTransformerSupport.opcode(frame.instructions.getFirst(), true), combat, "pollFrame", "()V")) {
            frame.instructions.insert(NocTransformerSupport.invoke(combat, "pollFrame", "()V"));
        }

        MethodNode tick = NocTransformerSupport.method(node, "tick", "m_91398_", "()V");
        AbstractInsnNode start = NocTransformerSupport.opcode(tick.instructions.getFirst(), true);
        if (!(start instanceof LdcInsnNode marker && "client.tick".equals(marker.cst)
                && NocTransformerSupport.calls(
                        NocTransformerSupport.opcode(start.getNext(), true), HOOKS, "mark", "(Ljava/lang/String;)V"))) {
            tick.instructions.insert(NocTransformerSupport.marker("client.tick"));
        }
        for (AbstractInsnNode instruction : tick.instructions.toArray()) {
            if (instruction.getOpcode() == RETURN && !NocTransformerSupport.calls(
                    NocTransformerSupport.opcode(instruction.getPrevious(), false), combat, "poll", "()V")) {
                tick.instructions.insertBefore(instruction, NocTransformerSupport.invoke(combat, "poll", "()V"));
            }
        }
        MethodNode setScreen = NocTransformerSupport.optionalMethod(node, "setScreen", "m_91152_",
                "(Lnet/minecraft/client/gui/screens/Screen;)V");
        if (setScreen != null) {
            NocTransformerSupport.guardOn(setScreen, combat, null, "guardSetScreen",
                    "(Lnet/minecraft/client/gui/screens/Screen;)Z", RETURN, new VarInsnNode(ALOAD, 1));
        }
        MethodNode forceSetScreen = NocTransformerSupport.optionalMethod(node, "forceSetScreen", "m_91346_",
                "(Lnet/minecraft/client/gui/screens/Screen;)V");
        if (forceSetScreen != null) {
            NocTransformerSupport.guardOn(forceSetScreen, combat, null, "guardSetScreen",
                    "(Lnet/minecraft/client/gui/screens/Screen;)Z", RETURN, new VarInsnNode(ALOAD, 1));
        }
        MethodNode setOverlay = NocTransformerSupport.optionalMethod(node, "setOverlay", "m_91150_",
                "(Lnet/minecraft/client/gui/screens/Overlay;)V");
        if (setOverlay != null) {
            NocTransformerSupport.guardOn(setOverlay, HOOKS, null, "guardClientSetOverlay",
                    "(Ljava/lang/Object;)Z", RETURN, new VarInsnNode(ALOAD, 1));
        }
        MethodNode startAttack = NocTransformerSupport.optionalMethod(node, "startAttack", "m_202354_", "()Z");
        if (startAttack != null) {
            NocTransformerSupport.guardOn(startAttack, HOOKS, null, "guardClientAttack", "()Z", IRETURN);
        }
        MethodNode handleKeybinds = NocTransformerSupport.optionalMethod(node, "handleKeybinds", "m_91279_", "()V");
        if (handleKeybinds != null) {
            NocTransformerSupport.appendCallBeforeReturns(
                    handleKeybinds, HOOKS, "onClientKeybindActivity", "(Ljava/lang/Object;)V");
        }
        MethodNode stop = NocTransformerSupport.optionalMethod(node, "stop", "m_91395_", "()V");
        if (stop != null) {
            NocTransformerSupport.guard(stop, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        String crashReportDesc = "(Lnet/minecraft/CrashReport;)V";
        MethodNode delayCrash = NocTransformerSupport.optionalMethod(node, "delayCrash", "m_231412_", crashReportDesc);
        if (delayCrash != null) {
            NocTransformerSupport.guard(delayCrash, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        MethodNode delayCrashRaw = NocTransformerSupport.optionalMethod(node, "delayCrashRaw", "m_231439_",
                crashReportDesc);
        if (delayCrashRaw != null) {
            NocTransformerSupport.guard(delayCrashRaw, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        MethodNode crash = NocTransformerSupport.optionalMethod(node, "crash", "m_91332_", crashReportDesc);
        if (crash != null) {
            NocTransformerSupport.guard(crash, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        MethodNode destroy = NocTransformerSupport.optionalMethod(node, "destroy", "m_91393_", "()V");
        if (destroy != null) {
            NocTransformerSupport.guard(destroy, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        MethodNode close = NocTransformerSupport.optionalMethod(node, "close", "close", "()V");
        if (close != null) {
            NocTransformerSupport.guard(close, null, "guardClientExternalShutdown", "()Z", RETURN);
        }
        NocTransformerSupport.wrapMainThreadExceptionShield(node, frame);
    }

    static void levelRenderer(ClassNode node) {
        String desc = "(" + ENTITY + "DDDFLcom/mojang/blaze3d/vertex/PoseStack;"
                + "Lnet/minecraft/client/renderer/MultiBufferSource;)V";
        MethodNode renderEntity = NocTransformerSupport.optionalMethod(node, "renderEntity", "m_109517_", desc);
        if (renderEntity != null) {
            NocTransformerSupport.guardOn(renderEntity, NOC + "ClientCombat", null, "suppressRender",
                    "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
        }
    }

    static void gui(ClassNode node) {
        MethodNode renderHealth = NocTransformerSupport.optionalMethod(node, "renderPlayerHealth", "m_280173_",
                "(Lnet/minecraft/client/gui/GuiGraphics;)V");
        if (renderHealth != null && !NocTransformerSupport.startsWithCall(
                renderHealth, HOOKS, "onClientRenderPlayerHealth", "()V")) {
            renderHealth.instructions.insert(
                    NocTransformerSupport.invoke(HOOKS, "onClientRenderPlayerHealth", "()V"));
        }
        MethodNode renderHearts = NocTransformerSupport.optionalMethod(node, "renderHearts", "m_168688_",
                "(Lnet/minecraft/client/gui/GuiGraphics;Lnet/minecraft/world/entity/player/Player;IIIIFIIIZ)V");
        if (renderHearts != null && !NocTransformerSupport.startsWithCall(
                renderHearts, HOOKS, "onClientRenderPlayerHealth", "()V")) {
            renderHearts.instructions.insert(
                    NocTransformerSupport.invoke(HOOKS, "onClientRenderPlayerHealth", "()V"));
        }
    }

    static void keyboardHandler(ClassNode node) {
        MethodNode keyPress = NocTransformerSupport.optionalMethod(node, "keyPress", "m_90893_", "(JIIII)V");
        if (keyPress != null) {
            NocTransformerSupport.appendCallBeforeReturns(
                    keyPress, HOOKS, "onClientKeybindActivity", "(Ljava/lang/Object;)V");
        }
    }

    static void renderer(ClassNode node) {
        String descriptor = "(" + ENTITY + "DDDFFLcom/mojang/blaze3d/vertex/PoseStack;"
                + "Lnet/minecraft/client/renderer/MultiBufferSource;I)V";
        MethodNode render = NocTransformerSupport.method(node, "render", "m_114384_", descriptor);
        String cameraFieldName = findCameraFieldName(node);
        boolean hasSuppress = false;
        boolean hasCameraGuard = false;
        int remaining = 16;
        for (AbstractInsnNode insn = render.instructions.getFirst();
                insn != null && remaining > 0;
                insn = insn.getNext()) {
            if (insn.getOpcode() < 0) {
                continue;
            }
            remaining--;
            if (NocTransformerSupport.calls(insn, NOC + "ClientCombat", "suppressRender", "(" + ENTITY + ")Z")) {
                hasSuppress = true;
            }
            if (cameraFieldName != null
                    && insn instanceof FieldInsnNode fi
                    && fi.getOpcode() == GETFIELD
                    && node.name.equals(fi.owner)
                    && cameraFieldName.equals(fi.name)
                    && "Lnet/minecraft/client/Camera;".equals(fi.desc)) {
                AbstractInsnNode next = NocTransformerSupport.opcode(fi.getNext(), true);
                if (next != null && next.getOpcode() == IFNONNULL) {
                    hasCameraGuard = true;
                }
            }
        }
        if (!hasSuppress) {
            InsnList code = new InsnList();
            LabelNode visible = new LabelNode();
            NocTransformerSupport.append(code, new VarInsnNode(ALOAD, 1),
                    NocTransformerSupport.invoke(NOC + "ClientCombat", "suppressRender", "(" + ENTITY + ")Z"),
                    new JumpInsnNode(IFEQ, visible), new InsnNode(RETURN), visible);
            NocTransformerSupport.insertGuard(render, code);
        }
        if (!hasCameraGuard && cameraFieldName != null) {
            InsnList camGuard = new InsnList();
            LabelNode hasCam = new LabelNode();
            NocTransformerSupport.append(camGuard,
                    new VarInsnNode(ALOAD, 0),
                    new FieldInsnNode(GETFIELD, node.name, cameraFieldName, "Lnet/minecraft/client/Camera;"),
                    new JumpInsnNode(IFNONNULL, hasCam),
                    new InsnNode(RETURN),
                    hasCam);
            NocTransformerSupport.insertGuard(render, camGuard);
        }
        if (cameraFieldName != null) {
            guardCameraDistanceMethod(node, cameraFieldName, "distanceToSqr", "m_114471_", "(" + ENTITY + ")D");
            guardCameraDistanceMethod(node, cameraFieldName, "distanceToSqr", "m_114378_", "(DDD)D");
        }
    }

    private static boolean hasCameraNullGuard(ClassNode node, MethodNode method, String cameraFieldName) {
        if (method == null || method.instructions == null || cameraFieldName == null) {
            return false;
        }
        int remaining = 12;
        for (AbstractInsnNode insn = method.instructions.getFirst();
                insn != null && remaining > 0;
                insn = insn.getNext()) {
            if (insn.getOpcode() < 0) {
                continue;
            }
            remaining--;
            if (insn instanceof FieldInsnNode fi
                    && fi.getOpcode() == GETFIELD
                    && node.name.equals(fi.owner)
                    && cameraFieldName.equals(fi.name)
                    && "Lnet/minecraft/client/Camera;".equals(fi.desc)) {
                AbstractInsnNode next = NocTransformerSupport.opcode(fi.getNext(), true);
                if (next != null && next.getOpcode() == IFNONNULL) {
                    return true;
                }
            }
        }
        return false;
    }

    private static void guardCameraDistanceMethod(
            ClassNode node, String cameraFieldName, String name, String srg, String desc) {
        MethodNode m = NocTransformerSupport.optionalMethod(node, name, srg, desc);
        if (m == null || hasCameraNullGuard(node, m, cameraFieldName)) {
            return;
        }
        InsnList camGuard = new InsnList();
        LabelNode hasCam = new LabelNode();
        NocTransformerSupport.append(camGuard,
                new VarInsnNode(ALOAD, 0),
                new FieldInsnNode(GETFIELD, node.name, cameraFieldName, "Lnet/minecraft/client/Camera;"),
                new JumpInsnNode(IFNONNULL, hasCam),
                new LdcInsnNode(Double.valueOf(Double.MAX_VALUE)),
                new InsnNode(DRETURN),
                hasCam);
        NocTransformerSupport.insertGuard(m, camGuard);
    }

    private static String findCameraFieldName(ClassNode node) {
        if (node == null || node.fields == null) {
            return null;
        }
        String fallback = null;
        for (FieldNode fn : node.fields) {
            if ((fn.access & ACC_STATIC) == 0 && "Lnet/minecraft/client/Camera;".equals(fn.desc)) {
                if ("f_114358_".equals(fn.name) || "camera".equals(fn.name)) {
                    return fn.name;
                }
                if (fallback == null) {
                    fallback = fn.name;
                }
            }
        }
        return fallback;
    }

    static void entityRenderer(ClassNode node) {
        MethodNode shouldRender = NocTransformerSupport.optionalMethod(node, "shouldRender", "m_5523_",
                "(" + ENTITY + "Lnet/minecraft/client/renderer/culling/Frustum;DDD)Z");
        if (shouldRender != null) {
            NocTransformerSupport.guardOn(shouldRender, NOC + "ClientCombat", null, "suppressRender",
                    "(" + ENTITY + ")Z", IRETURN, new VarInsnNode(ALOAD, 1));
        }
        MethodNode render = NocTransformerSupport.optionalMethod(node, "render", "m_7392_",
                "(" + ENTITY + "FFLcom/mojang/blaze3d/vertex/PoseStack;"
                        + "Lnet/minecraft/client/renderer/MultiBufferSource;I)V");
        if (render != null) {
            NocTransformerSupport.guardOn(render, NOC + "ClientCombat", null, "suppressRender",
                    "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
        }
    }

    static void livingEntityRenderer(ClassNode node) {
        MethodNode render = NocTransformerSupport.optionalMethod(node, "render", "m_7392_",
                "(Lnet/minecraft/world/entity/LivingEntity;FFLcom/mojang/blaze3d/vertex/PoseStack;"
                        + "Lnet/minecraft/client/renderer/MultiBufferSource;I)V");
        if (render != null) {
            NocTransformerSupport.guardOn(render, NOC + "ClientCombat", null, "suppressRender",
                    "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 1));
        }
    }

    static void bufferSource(ClassNode node) {
        String vc = "Lcom/mojang/blaze3d/vertex/VertexConsumer;";
        MethodNode getBuffer = NocTransformerSupport.optionalMethod(node, "getBuffer", "m_6299_",
                "(Lnet/minecraft/client/renderer/RenderType;)" + vc);
        if (getBuffer == null) return;
        String desc = "(" + vc + ")" + vc;
        for (AbstractInsnNode insn : getBuffer.instructions) {
            if (NocTransformerSupport.calls(insn, NOC + "ClientCombat", "wrapBuffer", desc)) return;
        }
        for (AbstractInsnNode insn : getBuffer.instructions.toArray()) {
            if (insn.getOpcode() == ARETURN) {
                getBuffer.instructions.insertBefore(
                        insn, NocTransformerSupport.invoke(NOC + "ClientCombat", "wrapBuffer", desc));
            }
        }
    }

    static void bossHealthOverlay(ClassNode node) {
        MethodNode update = NocTransformerSupport.optionalMethod(node, "update", "m_93711_",
                "(Lnet/minecraft/network/protocol/game/ClientboundBossEventPacket;)V");
        if (update != null) {
            NocTransformerSupport.guardOn(update, HOOKS, null, "guardBossHealthUpdate", "(Ljava/lang/Object;)Z",
                    RETURN, new VarInsnNode(ALOAD, 1));
        }
        FieldNode eventsField = null;
        for (FieldNode f : node.fields) {
            if ("Ljava/util/Map;".equals(f.desc) && ("f_93699_".equals(f.name) || "events".equals(f.name))) {
                eventsField = f;
                break;
            }
        }
        MethodNode render = NocTransformerSupport.optionalMethod(node, "render", "m_280652_",
                "(Lnet/minecraft/client/gui/GuiGraphics;)V");
        if (eventsField != null && render != null
                && !NocTransformerSupport.startsWithCall(render, HOOKS, "pruneBossOverlay", "(Ljava/lang/Object;)V")) {
            InsnList head = new InsnList();
            NocTransformerSupport.append(head, new VarInsnNode(ALOAD, 0),
                    new FieldInsnNode(GETFIELD, node.name, eventsField.name, "Ljava/util/Map;"),
                    NocTransformerSupport.invoke(HOOKS, "pruneBossOverlay", "(Ljava/lang/Object;)V"));
            render.instructions.insert(head);
        }
    }

    static void clientLevel(ClassNode node) {
        String reason = "Lnet/minecraft/world/entity/Entity$RemovalReason;";
        MethodNode removeEntity = NocTransformerSupport.optionalMethod(node, "removeEntity", "m_171642_",
                "(I" + reason + ")V");
        if (removeEntity != null) {
            NocTransformerSupport.guard(removeEntity, "holder.client_remove.woven", "guardClientRemoveEntity",
                    "(Lnet/minecraft/world/level/Level;I" + reason + ")Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new VarInsnNode(ILOAD, 1), new VarInsnNode(ALOAD, 2));
        }
        MethodNode addEntity = NocTransformerSupport.optionalMethod(node, "addEntity", "m_104739_",
                "(I" + ENTITY + ")V");
        if (addEntity != null) {
            NocTransformerSupport.guardOn(addEntity, NOC + "ClientCombat", null, "suppressRender",
                    "(" + ENTITY + ")Z", RETURN, new VarInsnNode(ALOAD, 2));
        }
        MethodNode entitiesForRendering = NocTransformerSupport.optionalMethod(node, "entitiesForRendering",
                "m_104735_", "()Ljava/lang/Iterable;");
        if (entitiesForRendering != null) {
            String desc = "(Ljava/lang/Iterable;)Ljava/lang/Iterable;";
            boolean already = false;
            for (AbstractInsnNode insn : entitiesForRendering.instructions) {
                if (NocTransformerSupport.calls(insn, NOC + "ClientCombat", "filterClientEntities", desc)) {
                    already = true;
                    break;
                }
            }
            if (!already) {
                for (AbstractInsnNode insn : entitiesForRendering.instructions.toArray()) {
                    if (insn.getOpcode() == ARETURN) {
                        entitiesForRendering.instructions.insertBefore(
                                insn, NocTransformerSupport.invoke(NOC + "ClientCombat", "filterClientEntities", desc));
                    }
                }
            }
        }
    }

    static void clientPacketListener(ClassNode node) {
        String pkt = "Lnet/minecraft/network/protocol/game/ClientboundRemoveEntitiesPacket;";
        MethodNode handle = NocTransformerSupport.optionalMethod(node, "handleRemoveEntities", "m_182047_",
                "(" + pkt + ")V");
        if (handle != null) {
            String desc = "(" + pkt + ")V";
            boolean wrapped = false;
            for (AbstractInsnNode insn : handle.instructions) {
                if (NocTransformerSupport.calls(insn, NOC + "ClientCombat", "onVanillaRemovePost", desc)) {
                    wrapped = true;
                    break;
                }
            }
            if (!wrapped) {
                for (AbstractInsnNode insn : handle.instructions.toArray()) {
                    if (insn.getOpcode() == RETURN) {
                        InsnList tail = new InsnList();
                        NocTransformerSupport.append(tail, new VarInsnNode(ALOAD, 1),
                                NocTransformerSupport.invoke(NOC + "ClientCombat", "onVanillaRemovePost", desc));
                        handle.instructions.insertBefore(insn, tail);
                    }
                }
            }
        }
        MethodNode entityEvent = NocTransformerSupport.optionalMethod(node, "handleEntityEvent", "m_7628_",
                "(Lnet/minecraft/network/protocol/game/ClientboundEntityEventPacket;)V");
        if (entityEvent != null) {
            NocTransformerSupport.guard(entityEvent, "holder.client_entity_event.woven",
                    "guardClientEntityEventPacket",
                    "(Lnet/minecraft/network/protocol/game/ClientboundEntityEventPacket;)Z", RETURN,
                    new VarInsnNode(ALOAD, 1));
        }
        MethodNode setSlot = NocTransformerSupport.optionalMethod(node, "handleContainerSetSlot", "m_5735_",
                "(Lnet/minecraft/network/protocol/game/ClientboundContainerSetSlotPacket;)V");
        if (setSlot != null) {
            NocTransformerSupport.guard(setSlot, "holder.client_set_slot.woven", "guardClientSetSlotPacket",
                    "(Lnet/minecraft/network/protocol/game/ClientboundContainerSetSlotPacket;)Z", RETURN,
                    new VarInsnNode(ALOAD, 1));
        }
        MethodNode setContent = NocTransformerSupport.optionalMethod(node, "handleContainerSetContent", "m_6837_",
                "(Lnet/minecraft/network/protocol/game/ClientboundContainerSetContentPacket;)V");
        if (setContent != null) {
            NocTransformerSupport.guard(setContent, "holder.client_set_content.woven",
                    "guardClientSetContentPacket",
                    "(Lnet/minecraft/network/protocol/game/ClientboundContainerSetContentPacket;)Z", RETURN,
                    new VarInsnNode(ALOAD, 1));
        }
    }

    static void clientSetHealthPacket(ClassNode node) {
        FieldNode healthField = null;
        for (FieldNode f : node.fields) {
            if ("F".equals(f.desc) && ("f_133233_".equals(f.name) || "health".equals(f.name))) {
                healthField = f;
                break;
            }
        }
        MethodNode handle = NocTransformerSupport.optionalMethod(node, "handle", "m_5797_",
                "(Lnet/minecraft/network/protocol/game/ClientGamePacketListener;)V");
        if (healthField != null && handle != null) {
            NocTransformerSupport.guardOn(handle, HOOKS, null, "guardClientHealthPacket", "(F)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new FieldInsnNode(GETFIELD, node.name, healthField.name, "F"));
        }
    }

    static void clientCombatKillPacket(ClassNode node) {
        FieldNode idField = null;
        for (FieldNode f : node.fields) {
            if ("I".equals(f.desc) && ("f_179058_".equals(f.name) || "playerId".equals(f.name))) {
                idField = f;
                break;
            }
        }
        MethodNode handle = NocTransformerSupport.optionalMethod(node, "handle", "m_5797_",
                "(Lnet/minecraft/network/protocol/game/ClientGamePacketListener;)V");
        if (idField != null && handle != null) {
            NocTransformerSupport.guardOn(handle, HOOKS, null, "guardClientCombatKillPacket", "(I)Z", RETURN,
                    new VarInsnNode(ALOAD, 0), new FieldInsnNode(GETFIELD, node.name, idField.name, "I"));
        }
    }

    static void forgeHooksClient(ClassNode node) {
        MethodNode gather = NocTransformerSupport.optionalMethod(node,
                "gatherTooltipComponentsFromElements", "gatherTooltipComponentsFromElements",
                "(Lnet/minecraft/world/item/ItemStack;Ljava/util/List;IIILnet/minecraft/client/gui/Font;)Ljava/util/List;");
        if (gather != null && !NocTransformerSupport.startsWithCall(
                gather, HOOKS, "sanitizeTooltipElements", "(Ljava/util/List;)V")) {
            InsnList head = new InsnList();
            NocTransformerSupport.append(head,
                    new VarInsnNode(ALOAD, 1),
                    NocTransformerSupport.invoke(HOOKS, "sanitizeTooltipElements", "(Ljava/util/List;)V"));
            gather.instructions.insert(head);
        }
    }
}
