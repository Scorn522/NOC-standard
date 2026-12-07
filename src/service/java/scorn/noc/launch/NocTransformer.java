package scorn.noc.launch;

import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

final class NocTransformer implements Opcodes {
    private static final Logger LOGGER = LoggerFactory.getLogger(NocTransformer.class);
    private static volatile boolean standardGuards;
    private static final java.util.concurrent.ConcurrentHashMap<String, byte[]> CORE_FIRST_LOAD_SNAPSHOTS =
            new java.util.concurrent.ConcurrentHashMap<>();

    static {
        LaunchPipelineReplay.publishHelpers();
    }

    private NocTransformer() {}

    static void enableStandardGuards() {
        standardGuards = true;
    }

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
            "net/minecraft/network/Connection", "net/minecraft/server/players/PlayerList",
            "net/minecraft/server/level/ChunkMap",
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
            "net/minecraft/client/multiplayer/MultiPlayerGameMode",
            "net/minecraft/world/item/ItemStack",
            "net/minecraft/client/renderer/ItemInHandRenderer",
            "net/minecraft/client/renderer/entity/player/PlayerRenderer",
            "net/minecraftforge/client/ForgeHooksClient"};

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
        if (!rewriting && NocTransformerGuards.CORE_RESTORE_METHODS.containsKey(name)
                && source != null && source.length >= 16) {
            CORE_FIRST_LOAD_SNAPSHOTS.putIfAbsent(name, source.clone());
        }
        if (rewriting && firstLoad == null && NocTransformerGuards.CORE_RESTORE_METHODS.containsKey(name)) {
            firstLoad = CORE_FIRST_LOAD_SNAPSHOTS.get(name);
        }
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
        if (!NocTransformerGuards.guardDynamicInstrumentation(node, false, standardGuards)) {
            return null;
        }
        ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
        node.accept(writer);
        return writer.toByteArray();
    }

    static boolean transformNode(ClassNode node, String name, boolean rewriting, byte[] firstLoad) {
        if (name != null && node.superName != null) {
            NocTransformerSupport.SUPER_NAME_CACHE.putIfAbsent(name, node.superName);
        }
        if (rewriting && NocTransformerGuards.CORE_RESTORE_METHODS.containsKey(name)) {
            NocTransformerGuards.restoreStubbedCoreBodies(
                    node, firstLoad, NocTransformerGuards.CORE_RESTORE_METHODS.get(name));
        }
        boolean downgradedAllSuper = LaunchPipelineReplay.isAllSuperTarget(name)
                && LaunchPipelineReplay.allSuperDowngrade(node);
        boolean changed = true;
        // Hidden classes cannot be linked by name from LambdaMetafactory-generated helpers.
        switch (name) {
            case "scorn/noc/CoreIntegrity" -> NocTransformerEntityWeaves.integrity(node);
            case "net/minecraft/world/entity/Entity" -> NocTransformerEntityWeaves.entity(node, rewriting);
            case "net/minecraft/world/entity/LivingEntity" -> NocTransformerEntityWeaves.livingEntity(node);
            case "net/minecraft/server/level/ServerLevel" -> NocTransformerEntityWeaves.serverLevel(node);
            case "net/minecraft/world/level/Level" -> NocTransformerEntityWeaves.level(node);
            case "net/minecraft/client/Minecraft" -> NocTransformerClientWeaves.client(node);
            case "net/minecraft/client/renderer/entity/EntityRenderDispatcher" ->
                    NocTransformerClientWeaves.renderer(node);
            case "net/minecraft/client/renderer/LevelRenderer" -> NocTransformerClientWeaves.levelRenderer(node);
            case "net/minecraft/client/gui/Gui" -> NocTransformerClientWeaves.gui(node);
            case "net/minecraft/client/KeyboardHandler" -> NocTransformerClientWeaves.keyboardHandler(node);
            case "net/minecraft/commands/arguments/selector/EntitySelector" ->
                    NocTransformerEntityWeaves.entitySelector(node);
            case "net/minecraft/world/level/entity/EntitySectionStorage" ->
                    NocTransformerEntityWeaves.sectionStorage(node);
            case "net/minecraft/client/renderer/entity/EntityRenderer" ->
                    NocTransformerClientWeaves.entityRenderer(node);
            case "net/minecraft/client/renderer/entity/LivingEntityRenderer" ->
                    NocTransformerClientWeaves.livingEntityRenderer(node);
            case "net/minecraft/client/renderer/MultiBufferSource$BufferSource" ->
                    NocTransformerClientWeaves.bufferSource(node);
            case "net/minecraft/client/gui/components/BossHealthOverlay" ->
                    NocTransformerClientWeaves.bossHealthOverlay(node);
            case "net/minecraft/world/level/entity/EntityLookup" -> NocTransformerEntityWeaves.lookup(node);
            case "net/minecraft/world/level/entity/EntitySection" -> NocTransformerEntityWeaves.section(node);
            case "net/minecraft/world/level/entity/LevelEntityGetterAdapter" ->
                    NocTransformerEntityWeaves.levelGetter(node);
            case "net/minecraft/world/level/entity/PersistentEntitySectionManager" ->
                    NocTransformerEntityWeaves.manager(node);
            case "net/minecraft/world/level/entity/TransientEntitySectionManager" ->
                    NocTransformerEntityWeaves.transientManager(node);
            case "net/minecraft/world/level/entity/EntityTickList" -> NocTransformerEntityWeaves.tickList(node);
            case "net/minecraft/server/level/ServerBossEvent" -> NocTransformerEntityWeaves.serverBossEvent(node);
            case "net/minecraft/world/entity/player/Inventory" -> NocTransformerEntityWeaves.inventory(node);
            case "net/minecraft/world/entity/player/Player" -> {
                NocTransformerSupport.guardDirectScreenAccess(node);
                NocTransformerEntityWeaves.entitySubclass(node);
            }
            case "net/minecraft/server/network/ServerGamePacketListenerImpl" ->
                    NocTransformerEntityWeaves.packetListener(node);
            case "net/minecraft/server/players/PlayerList" -> NocTransformerEntityWeaves.playerList(node);
            case "net/minecraft/network/Connection" -> NocTransformerEntityWeaves.connection(node);
            case "net/minecraft/server/level/ChunkMap" -> NocTransformerEntityWeaves.trackingMap(node);
            case "net/minecraft/server/level/ChunkMap$TrackedEntity" ->
                    NocTransformerEntityWeaves.trackedEntity(node);
            case "net/minecraft/server/level/ServerEntity" -> NocTransformerEntityWeaves.syncEntity(node);
            case "net/minecraft/world/entity/ai/attributes/AttributeInstance" ->
                    NocTransformerEntityWeaves.attributeInstance(node);
            case "net/minecraft/network/syncher/SynchedEntityData" ->
                    NocTransformerEntityWeaves.synchedEntityData(node);
            case "net/minecraft/network/syncher/SynchedEntityData$DataItem" ->
                    NocTransformerEntityWeaves.dataItem(node);
            case "net/minecraft/server/level/ServerPlayer" -> NocTransformerEntityWeaves.serverPlayer(node);
            case "net/minecraft/client/multiplayer/ClientLevel" -> NocTransformerClientWeaves.clientLevel(node);
            case "net/minecraft/client/multiplayer/ClientPacketListener" ->
                    NocTransformerClientWeaves.clientPacketListener(node);
            case "net/minecraft/network/protocol/game/ClientboundSetHealthPacket" ->
                    NocTransformerClientWeaves.clientSetHealthPacket(node);
            case "net/minecraft/network/protocol/game/ClientboundPlayerCombatKillPacket" ->
                    NocTransformerClientWeaves.clientCombatKillPacket(node);
            case "net/minecraft/server/MinecraftServer" -> NocTransformerEntityWeaves.minecraftServer(node);
            case "net/minecraft/client/MouseHandler" -> NocTransformerClientWeaves.mouseHandler(node);
            case "net/minecraft/client/KeyMapping" -> NocTransformerClientWeaves.keyMapping(node);
            case "net/minecraft/client/renderer/GameRenderer" -> NocTransformerClientWeaves.gameRenderer(node);
            case "net/minecraft/client/player/LocalPlayer" -> NocTransformerClientWeaves.localPlayer(node);
            case "net/minecraft/client/multiplayer/MultiPlayerGameMode" ->
                    NocTransformerClientWeaves.multiPlayerGameMode(node);
            case "net/minecraft/world/item/ItemStack" -> NocTransformerEntityWeaves.itemStack(node);
            case "net/minecraft/client/renderer/ItemInHandRenderer" -> NocTransformerClientWeaves.itemInHandRenderer(node);
            case "net/minecraft/client/renderer/entity/player/PlayerRenderer" ->
                    NocTransformerClientWeaves.playerRenderer(node);
            case "net/minecraftforge/client/ForgeHooksClient" ->
                    NocTransformerClientWeaves.forgeHooksClient(node);
            default -> {
                changed = NocTransformerSupport.guardDirectScreenAccess(node);
                changed |= NocTransformerGuards.guardDynamicInstrumentation(node, true, standardGuards);
                changed |= NocTransformerGuards.guardAlwaysBlockedTamper(node);
                changed |= NocTransformerGuards.guardForeignUnsafeCalls(node);
                changed |= NocTransformerGuards.guardForeignInventoryMutations(node);
                if ("net/minecraft/client/gui/screens/DeathScreen".equals(name)
                        || "net/minecraft/client/gui/screens/DeathScreen".equals(node.superName)
                        || NocTransformerSupport.isPreScannedSubclassOf(
                                name, Set.of("net/minecraft/client/gui/screens/DeathScreen"))) {
                    changed |= NocTransformerClientWeaves.deathScreen(node);
                }
                if (NocTransformerSupport.isEntityHierarchy(node.name, node.superName)) {
                    changed |= NocTransformerEntityWeaves.entitySubclass(node);
                }
                if (NocTransformerSupport.isBossEventSubclass(node.name, node.superName)) {
                    changed |= NocTransformerEntityWeaves.guardCustomBossEvent(node);
                }
                if (NocTransformerSupport.isLevelHierarchy(node.name, node.superName)) {
                    changed |= NocTransformerEntityWeaves.levelSubclass(node);
                }
                if (NocTransformerSupport.isLevelGetterHierarchy(node)) {
                    changed |= NocTransformerEntityWeaves.levelGetter(node);
                }
                if (NocTransformerSupport.isSectionStorageHierarchy(node)) {
                    changed |= NocTransformerEntityWeaves.sectionStorage(node);
                }
                changed |= downgradedAllSuper;
            }
        }
        if (name != null && (name.startsWith("net/minecraft/") || name.startsWith("com/mojang/"))) {
            changed |= NocTransformerGuards.guardForeignMergedMixins(node);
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
                    changed |= NocTransformerGuards.stripDisarmedMixinHandlers(node, disarmed);
                }
            }
        }
        if (changed && "net/minecraft/client/Minecraft".equals(name)) {
            MethodNode tick = NocTransformerSupport.method(node, "tick", "m_91398_", "()V");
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
        return NocTransformerGuards.stripDisarmedMixinHandlers(node, disarmedInternalPrefixes);
    }

    public static byte[] rewriteCallerCallSites(byte[] bytes, String targetOwnerInternal,
            String targetName, String targetDesc) {
        return NocTransformerGuards.rewriteCallerCallSites(bytes, targetOwnerInternal, targetName, targetDesc);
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

    public static byte[] neutralizeLoadedClass(byte[] source) {
        return neutralizeLoadedClass(source, null, null);
    }

    public static byte[] neutralizeLoadedClass(byte[] source, String targetMethodName, String targetMethodDesc) {
        return NocTransformerGuards.neutralizeLoadedClass(source, targetMethodName, targetMethodDesc);
    }

    static byte[] guardJdkClass(String name, byte[] source, boolean guardExit, boolean blockAttach) {
        return guardJdkClass(name, source, guardExit, blockAttach, null);
    }

    static byte[] guardJdkClass(String name, byte[] source, boolean guardExit, boolean blockAttach,
                                String postTransformPropKey) {
        return NocTransformerGuards.guardJdkClass(name, source, guardExit, blockAttach, postTransformPropKey);
    }
}
