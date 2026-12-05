package scorn.noc;

import com.mojang.blaze3d.vertex.VertexConsumer;
import io.netty.channel.Channel;
import io.netty.channel.ChannelDuplexHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.ChannelPromise;
import it.unimi.dsi.fastutil.ints.Int2ObjectLinkedOpenHashMap;
import it.unimi.dsi.fastutil.ints.Int2ObjectMap;
import it.unimi.dsi.fastutil.ints.IntArrayList;
import it.unimi.dsi.fastutil.longs.Long2ObjectMap;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.components.BossHealthOverlay;
import net.minecraft.client.gui.components.LerpingBossEvent;
import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.client.multiplayer.ClientPacketListener;
import net.minecraft.client.renderer.MultiBufferSource;
import net.minecraft.core.SectionPos;
import net.minecraft.network.Connection;
import net.minecraft.network.protocol.game.ClientboundAddEntityPacket;
import net.minecraft.network.protocol.game.ClientboundBossEventPacket;
import net.minecraft.network.protocol.game.ClientboundContainerSetContentPacket;
import net.minecraft.network.protocol.game.ClientboundContainerSetSlotPacket;
import net.minecraft.network.protocol.game.ClientboundDamageEventPacket;
import net.minecraft.network.protocol.game.ClientboundDisconnectPacket;
import net.minecraft.network.protocol.game.ClientboundEntityEventPacket;
import net.minecraft.network.protocol.game.ClientboundPlayerCombatKillPacket;
import net.minecraft.network.protocol.game.ClientboundRemoveEntitiesPacket;
import net.minecraft.network.protocol.game.ClientboundRespawnPacket;
import net.minecraft.network.protocol.game.ClientboundSetEntityMotionPacket;
import net.minecraft.network.protocol.game.ClientboundSetHealthPacket;
import net.minecraft.network.protocol.game.ServerboundInteractPacket;
import net.minecraft.world.BossEvent;
import net.minecraft.world.effect.MobEffects;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.EntityDimensions;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.entity.Pose;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.level.entity.EntitySection;
import net.minecraft.world.phys.AABB;
import net.minecraft.world.phys.Vec3;

/**
 * Client-side physical isolation helpers shared by Standard and Extreme builds:
 * bypasses Mixin removal locks, collapses residual geometry, purges BossBars,
 * drops offending Netty traffic, and voids disarmed custom render buffers.
 */
final class ClientIsolation {
    private static final String PIPELINE_HANDLER = "noc_client_guard";
    private static final AABB COLLAPSED_AABB = new AABB(0.0, -1.0E9, 0.0, 0.0, -1.0E9, 0.0);
    private static final Vec3 COLLAPSED_POS = new Vec3(0.0, -1.0E9, 0.0);
    private static final EntityDimensions COLLAPSED_DIMS = EntityDimensions.fixed(0.0F, 0.0F);
    private static final StackWalker RENDER_WALKER =
            StackWalker.getInstance(java.util.Set.of(StackWalker.Option.RETAIN_CLASS_REFERENCE), 8);

    private static final class VoidVertexConsumer implements VertexConsumer {
        @Override
        public VertexConsumer vertex(double x, double y, double z) {
            return this;
        }

        @Override
        public VertexConsumer color(int r, int g, int b, int a) {
            return this;
        }

        @Override
        public VertexConsumer uv(float u, float v) {
            return this;
        }

        @Override
        public VertexConsumer overlayCoords(int u, int v) {
            return this;
        }

        @Override
        public VertexConsumer uv2(int u, int v) {
            return this;
        }

        @Override
        public VertexConsumer normal(float x, float y, float z) {
            return this;
        }

        @Override
        public void endVertex() {}

        @Override
        public void defaultColor(int r, int g, int b, int a) {}

        @Override
        public void unsetDefaultColor() {}
    }

    static final MultiBufferSource VOID_BUFFERS = renderType -> new VoidVertexConsumer();

    private static final Set<UUID> SUPPRESSED_BOSS_UUIDS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<Integer> SUPPRESSED_BOSS_ENTITY_IDS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<String> SUPPRESSED_BOSS_LABELS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Map<net.minecraft.world.entity.EntityType<?>, net.minecraft.client.renderer.entity.EntityRenderer<?>> ORIGINAL_RENDERERS =
            Collections.synchronizedMap(new java.util.IdentityHashMap<>());
    private static final Map<net.minecraft.world.entity.EntityType<?>, BlackholeSpyRenderer> BLACKHOLE_RENDERERS =
            Collections.synchronizedMap(new java.util.IdentityHashMap<>());
    private static final Set<String> BLACKHOLE_SPOTTED_CALLERS = ConcurrentHashMap.newKeySet();
    private static volatile Object removeOpSentinel;
    private static volatile boolean removeOpResolved;
    private static volatile Object attackActionSentinel;
    private static volatile boolean attackSentinelResolved;
    private static volatile Field clientEntityEventIdField;
    private static volatile boolean clientEntityEventFieldResolved;
    private static volatile net.minecraft.client.renderer.LevelRenderer baselineLevelRenderer;
    private static volatile net.minecraft.client.renderer.GameRenderer baselineGameRenderer;
    private static volatile net.minecraft.client.renderer.entity.EntityRenderDispatcher baselineEntityRenderDispatcher;
    private static volatile net.minecraft.client.gui.Gui baselineGui;
    private static volatile com.mojang.blaze3d.pipeline.RenderTarget baselineMainRenderTarget;
    private static volatile net.minecraft.client.renderer.RenderBuffers baselineRenderBuffers;
    private static volatile ClientLevel baselineClientLevel;
    private static volatile net.minecraft.client.player.LocalPlayer baselineClientPlayer;

    private ClientIsolation() {}

    private static int readEntityEventId(ClientboundEntityEventPacket packet) {
        if (!clientEntityEventFieldResolved) {
            clientEntityEventFieldResolved = true;
            for (String name : new String[]{"f_132088_", "entityId"}) {
                try {
                    Field f = ClientboundEntityEventPacket.class.getDeclaredField(name);
                    f.setAccessible(true);
                    clientEntityEventIdField = f;
                    break;
                } catch (Throwable ignored) {
                }
            }
        }
        if (clientEntityEventIdField != null) {
            try {
                return clientEntityEventIdField.getInt(packet);
            } catch (Throwable ignored) {
            }
        }
        return -1;
    }

    static void clearSessionState() {
        if (!StealthEscalation.isInternalNocturneCaller()) {
            CombatHooks.mark("stealth.session_clear_blocked");
            throw new SecurityException("Nocturne session state clear denied");
        }
        SUPPRESSED_BOSS_UUIDS.clear();
        SUPPRESSED_BOSS_ENTITY_IDS.clear();
        SUPPRESSED_BOSS_LABELS.clear();
        baselineClientLevel = null;
        baselineClientPlayer = null;
    }

    static void recordRemovedTarget(int id, UUID uuid, String label) {
        recordRemovedTarget(id, uuid, label, "", java.util.List.of());
    }

    static void recordRemovedTarget(int id, UUID uuid, String label, String fallbackLabel,
                                    java.util.List<UUID> bossUuids) {
        if (uuid != null && SUPPRESSED_BOSS_UUIDS.size() < 2048) {
            SUPPRESSED_BOSS_UUIDS.add(uuid);
        }
        if (bossUuids != null) {
            for (UUID bossUuid : bossUuids) {
                if (bossUuid != null && SUPPRESSED_BOSS_UUIDS.size() < 2048) {
                    SUPPRESSED_BOSS_UUIDS.add(bossUuid);
                }
            }
        }
        if (id > 0 && SUPPRESSED_BOSS_ENTITY_IDS.size() < 2048) {
            SUPPRESSED_BOSS_ENTITY_IDS.add(Integer.valueOf(id));
        }
        addSuppressedBossLabel(label);
        addSuppressedBossLabel(fallbackLabel);
    }

    private static void addSuppressedBossLabel(String label) {
        if (label != null) {
            String trimmed = label.trim();
            if (trimmed.length() >= 2 && SUPPRESSED_BOSS_LABELS.size() < 512) {
                SUPPRESSED_BOSS_LABELS.add(trimmed);
            }
        }
    }

    /** Detaches only the UUID lookup entry when an arriving removal packet does not match the current ID owner. */
    static void detachClientUuidOnly(ClientLevel level, UUID uuid) {
        if (level == null || uuid == null) return;
        Object entityStorage = StealthEscalation.readField(level, "f_171631_", "entityStorage");
        Object lookup = entityStorage == null ? null
                : StealthEscalation.readField(entityStorage, "f_157637_", "entityStorage");
        Object rawByUuid = unwrapUuidMap(StealthEscalation.readField(lookup, "f_156808_", "byUuid"));
        safeUuidMapRemove(rawByUuid, uuid, null);
        sanitizeClientUuidMapIfBlocked(lookup, rawByUuid, uuid, null);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    static void detachClientSlots(ClientLevel level, Entity target, int id, UUID uuid) {
        if (level == null || target == null || (target instanceof Player)) {
            return;
        }
        Object tickList = StealthEscalation.readField(level, "f_171630_", "tickingEntities");
        Object rawTickActive = tickList == null ? null
                : unwrapIntMap(StealthEscalation.readField(tickList, "f_156903_", "active"));
        Object rawTickPassive = tickList == null ? null
                : unwrapIntMap(StealthEscalation.readField(tickList, "f_156904_", "passive"));

        Object sectionManager = StealthEscalation.readField(level, "f_171631_", "entityStorage");
        Object lookup = sectionManager == null ? null
                : StealthEscalation.readField(sectionManager, "f_157637_", "entityStorage");
        Object rawById = lookup == null ? null
                : unwrapIntMap(StealthEscalation.readField(lookup, "f_156807_", "byId"));
        Object rawByUuid = lookup == null ? null
                : unwrapUuidMap(StealthEscalation.readField(lookup, "f_156808_", "byUuid"));

        Object sectionStorage = sectionManager == null ? null
                : StealthEscalation.readField(sectionManager, "f_157638_", "sectionStorage");
        Object sectionsMap = sectionStorage == null ? null
                : StealthEscalation.readField(sectionStorage, "f_156852_", "sections");

        EntitySection<?> predictedSection = null;
        if (target != null && sectionsMap instanceof Long2ObjectMap<?> map) {
            try {
                long secKey = SectionPos.asLong(target.blockPosition());
                predictedSection = map.get(secKey) instanceof EntitySection<?> s ? s : null;
            } catch (Throwable ignored) {
            }
        }
        Object predictedStorage = predictedSection == null ? null
                : StealthEscalation.readField(predictedSection, "f_156827_", "storage");
        Object sectionAll = predictedStorage == null ? null
                : StealthEscalation.readField(predictedStorage, "f_13529_", "allInstances");
        Object sectionByClass = predictedStorage == null ? null
                : StealthEscalation.readField(predictedStorage, "f_13527_", "byClass");

        if (NativeBridge.isReady()) {
            NativeBridge.detachSlotsNative(rawById, rawByUuid, rawTickActive, null,
                    sectionAll, sectionByClass, target, id, uuid);
            if (rawTickPassive != null && rawTickPassive != rawTickActive) {
                NativeBridge.detachSlotsNative(null, null, rawTickPassive, null, null, null, target, id, null);
            }
        }

        safeIntMapRemove(rawTickActive, id, target);
        safeIntMapRemove(rawTickPassive, id, target);
        safeIntMapRemove(rawById, id, target);
        safeUuidMapRemove(rawByUuid, uuid, target);
        sanitizeClientIntMapIfBlocked(tickList, "f_156903_", "active", rawTickActive, id, target);
        sanitizeClientIntMapIfBlocked(tickList, "f_156904_", "passive", rawTickPassive, id, target);
        sanitizeClientIntMapIfBlocked(lookup, "f_156807_", "byId", rawById, id, target);
        sanitizeClientUuidMapIfBlocked(lookup, rawByUuid, uuid, target);
        if (predictedSection != null) {
            detachFromSection(predictedSection, target);
        }
        if (target != null && sectionsMap instanceof Long2ObjectMap<?> lmap) {
            try {
                for (Object val : lmap.values()) {
                    if (val instanceof EntitySection<?> sec && sec != predictedSection) {
                        detachFromSection(sec, target);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        sanitizeClientPartEntities(level, target);
        AuthoritativeTopology.atomicPurgeClientTopology(level, target, id, uuid);
    }

    private static void sanitizeClientPartEntities(ClientLevel level, Entity target) {
        if (level == null) return;
        Object rawPartsObj = StealthEscalation.readField(level, "partEntities", "partEntities");
        if (!(rawPartsObj instanceof Int2ObjectMap<?> rawParts)) return;
        if (rawParts.isEmpty() && LevelWriteGuards.isStandardIntMap(rawParts)) return;
        boolean dirty = !LevelWriteGuards.isStandardIntMap(rawParts);
        if (!dirty) {
            for (Object val : rawParts.values()) {
                if (val == null || (val instanceof net.minecraftforge.entity.PartEntity<?> part
                        && (part.getParent() == target || CombatHooks.isRetired(part.getParent())))) {
                    dirty = true;
                    break;
                }
            }
        }
        if (!dirty) return;
        Int2ObjectLinkedOpenHashMap<Object> clean = new Int2ObjectLinkedOpenHashMap<>();
        for (Int2ObjectMap.Entry<?> entry : rawParts.int2ObjectEntrySet()) {
            Object val = entry.getValue();
            if (val == null) continue;
            if (val instanceof net.minecraftforge.entity.PartEntity<?> part) {
                Entity parent = part.getParent();
                if (parent == target || CombatHooks.isRetired(parent)) continue;
            }
            clean.put(entry.getIntKey(), val);
        }
        StealthEscalation.writeField(level, "partEntities", "partEntities", clean);
    }

    private static boolean containsIntMapTarget(Int2ObjectMap<?> map, Entity target) {
        if (target == null) return false;
        try {
            for (Object val : map.values()) {
                if (val == target) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean containsUuidMapTarget(Map<?, ?> map, Entity target) {
        if (target == null) return false;
        try {
            for (Object val : map.values()) {
                if (val == target) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static void sanitizeClientIntMapIfBlocked(Object owner, String fieldA, String fieldB,
            Object maybeMap, int id, Entity target) {
        if (owner == null || !(maybeMap instanceof Int2ObjectMap<?> map)) return;
        try {
            boolean stillPresent = (target != null && map.get(id) == target) || containsIntMapTarget(map, target);
            if (!stillPresent && LevelWriteGuards.isStandardIntMap(map)) return;
            Int2ObjectLinkedOpenHashMap<Object> clean = new Int2ObjectLinkedOpenHashMap<>();
            for (Int2ObjectMap.Entry<?> entry : map.int2ObjectEntrySet()) {
                Object val = entry.getValue();
                if (val == null || val == target || CombatHooks.isRetired(val)) continue;
                clean.put(entry.getIntKey(), val);
            }
            StealthEscalation.writeField(owner, fieldA, fieldB, clean);
        } catch (Throwable ignored) {
        }
    }

    private static void sanitizeClientUuidMapIfBlocked(Object lookup, Object maybeMap, UUID uuid, Entity target) {
        if (lookup == null || !(maybeMap instanceof Map<?, ?> map)) return;
        try {
            boolean stillPresent = (uuid != null && (target == null ? map.containsKey(uuid) : map.get(uuid) == target))
                    || containsUuidMapTarget(map, target);
            if (!stillPresent && LevelWriteGuards.isStandardUuidMap(map)) return;
            HashMap<Object, Object> clean = new HashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                Object key = entry.getKey();
                Object val = entry.getValue();
                if (key == null || val == null || val == target || (uuid != null && uuid.equals(key))) continue;
                if (CombatHooks.isRetired(val)) continue;
                clean.put(key, val);
            }
            StealthEscalation.writeField(lookup, "f_156808_", "byUuid", clean);
        } catch (Throwable ignored) {
        }
    }

    private static Object unwrapIntMap(Object candidate) {
        if (candidate instanceof Int2ObjectMap<?> intMap) {
            return LevelWriteGuards.raw(intMap);
        }
        return candidate;
    }

    @SuppressWarnings("unchecked")
    private static Object unwrapUuidMap(Object candidate) {
        if (candidate instanceof Map<?, ?> map) {
            return LevelWriteGuards.raw((Map<UUID, net.minecraft.world.level.entity.EntityAccess>) map);
        }
        return candidate;
    }

    private static void safeIntMapRemove(Object maybeMap, int id, Entity target) {
        if (!(maybeMap instanceof Int2ObjectMap<?> map)) return;
        try {
            Object cur = map.get(id);
            if (target == null || cur == target) {
                map.remove(id);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void safeUuidMapRemove(Object maybeMap, UUID uuid, Entity target) {
        if (uuid == null || !(maybeMap instanceof Map<?, ?> map)) return;
        try {
            Object cur = map.get(uuid);
            if (target == null || cur == target) {
                map.remove(uuid);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void detachFromSection(EntitySection<?> section, Entity target) {
        if (section == null || target == null) return;
        Object rawStorage = StealthEscalation.readField(section, "f_156827_", "storage");
        if (rawStorage == null) return;
        Object all = StealthEscalation.readField(rawStorage, "f_13529_", "allInstances");
        Object byClass = StealthEscalation.readField(rawStorage, "f_13527_", "byClass");
        if (NativeBridge.isReady()) {
            NativeBridge.detachSlotsNative(null, null, null, null, all, byClass, target, 0, null);
        }
        removeIdentityFromList(all, target);
        if (byClass instanceof Map<?, ?> classMap) {
            try {
                for (Object col : classMap.values()) {
                    removeIdentityFromList(col, target);
                }
            } catch (Throwable ignored) {
            }
        }
        boolean stillInSection = containsIdentity(all, target);
        boolean foreignStorage = (all != null && all.getClass() != ArrayList.class)
                || (byClass != null && byClass.getClass() != HashMap.class);
        if (stillInSection || foreignStorage) {
            if (all instanceof Collection<?> allCol) {
                ArrayList<Object> cleanAll = new ArrayList<>(allCol.size());
                for (Object item : allCol) {
                    if (item != null && item != target && !CombatHooks.isRetired(item)) {
                        cleanAll.add(item);
                    }
                }
                StealthEscalation.writeField(rawStorage, "f_13529_", "allInstances", cleanAll);
            }
            if (byClass instanceof Map<?, ?> classMap) {
                HashMap<Object, Object> cleanByClass = new HashMap<>();
                for (Map.Entry<?, ?> entry : classMap.entrySet()) {
                    if (entry.getKey() == null || !(entry.getValue() instanceof Collection<?> srcCol)) continue;
                    ArrayList<Object> dstList = new ArrayList<>(srcCol.size());
                    for (Object item : srcCol) {
                        if (item != null && item != target && !CombatHooks.isRetired(item)) {
                            dstList.add(item);
                        }
                    }
                    cleanByClass.put(entry.getKey(), dstList);
                }
                StealthEscalation.writeField(rawStorage, "f_13527_", "byClass", cleanByClass);
            }
        }
    }

    private static boolean containsIdentity(Object collection, Entity target) {
        if (!(collection instanceof Collection<?> col) || target == null) return false;
        try {
            for (Object item : col) {
                if (item == target) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static void removeIdentityFromList(Object collection, Entity target) {
        if (!(collection instanceof Collection<?> col)) return;
        try {
            Iterator<?> it = col.iterator();
            while (it.hasNext()) {
                if (it.next() == target) {
                    it.remove();
                }
            }
        } catch (Throwable ignored) {
        }
    }

    static void collapseEntityGeometry(Entity target) {
        if (target == null || target instanceof Player
                || StealthEscalation.rawEntityLevel(target) instanceof net.minecraft.server.level.ServerLevel) {
            return;
        }
        StealthEscalation.writeField(target, "f_19825_", "position", COLLAPSED_POS);
        StealthEscalation.writeField(target, "f_19828_", "bb", COLLAPSED_AABB);
        StealthEscalation.writeField(target, "f_19815_", "dimensions", COLLAPSED_DIMS);
        StealthEscalation.writeDoubleField(target, "f_19854_", "xo", 0.0);
        StealthEscalation.writeDoubleField(target, "f_19855_", "yo", -1.0E9);
        StealthEscalation.writeDoubleField(target, "f_19856_", "zo", 0.0);
        StealthEscalation.writeDoubleField(target, "f_19790_", "xOld", 0.0);
        StealthEscalation.writeDoubleField(target, "f_19791_", "yOld", -1.0E9);
        StealthEscalation.writeDoubleField(target, "f_19792_", "zOld", 0.0);
        StealthEscalation.writeBooleanField(target, "f_19811_", "noCulling", false);
        StealthEscalation.writeIntField(target, "f_19802_", "invulnerableTime", 0);
        if (target instanceof LivingEntity) {
            StealthEscalation.writeIntField(target, "f_20916_", "hurtTime", 0);
            StealthEscalation.writeIntField(target, "f_20919_", "deathTime", 0);
        }
    }

    static void lockHolderVisuals(Player player) {
        if (player == null) return;
        if (player.dead) {
            player.dead = false;
        }
        if (player.removalReason != null) {
            player.removalReason = null;
        }
        if (player.getPose() == Pose.DYING) {
            player.setPose(Pose.STANDING);
        }
        if (player.isInvisible() && !player.hasEffect(MobEffects.INVISIBILITY)) {
            player.setInvisible(false);
        }
        if (player.hurtTime != 0) {
            player.hurtTime = 0;
        }
        if (player.hurtDuration != 0) {
            player.hurtDuration = 0;
        }
        if (player.deathTime != 0) {
            player.deathTime = 0;
        }
        if (player.hurtMarked) {
            player.hurtMarked = false;
        }
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    static void ensureClientEntityAnchored(ClientLevel level, Player player) {
        if (level == null || player == null) return;
        Object playersObj = StealthEscalation.readField(level, "f_104566_", "players");
        if (playersObj instanceof List list && !list.contains(player)) {
            list.add(player);
            CombatHooks.mark("holder.client_list_reanchored");
        }
        Object tickList = StealthEscalation.readField(level, "f_171630_", "tickingEntities");
        Object rawTickActive = tickList == null ? null
                : unwrapIntMap(StealthEscalation.readField(tickList, "f_156903_", "active"));
        if (rawTickActive instanceof Int2ObjectMap map && map.get(player.getId()) != player) {
            map.put(player.getId(), player);
            CombatHooks.mark("holder.client_tick_reanchored");
        }
        Object sectionManager = StealthEscalation.readField(level, "f_171631_", "entityStorage");
        Object lookup = sectionManager == null ? null
                : StealthEscalation.readField(sectionManager, "f_157637_", "entityStorage");
        Object rawById = lookup == null ? null
                : unwrapIntMap(StealthEscalation.readField(lookup, "f_156807_", "byId"));
        if (rawById instanceof Int2ObjectMap map && map.get(player.getId()) != player) {
            map.put(player.getId(), player);
            CombatHooks.mark("holder.client_lookup_reanchored");
        }
        Object rawByUuid = lookup == null ? null
                : unwrapUuidMap(StealthEscalation.readField(lookup, "f_156808_", "byUuid"));
        if (rawByUuid instanceof Map map && player.getUUID() != null && map.get(player.getUUID()) != player) {
            map.put(player.getUUID(), player);
        }
        Object sectionStorage = sectionManager == null ? null
                : StealthEscalation.readField(sectionManager, "f_157638_", "sectionStorage");
        if (sectionStorage instanceof net.minecraft.world.level.entity.EntitySectionStorage<?> rawStorage) {
            var storage = (net.minecraft.world.level.entity.EntitySectionStorage<Entity>) rawStorage;
            long secKey = SectionPos.asLong(player.blockPosition());
            var section = storage.getOrCreateSection(secKey);
            if (section != null && section.getEntities().noneMatch(e -> e == player)) {
                section.add(player);
                CombatHooks.mark("holder.client_section_reanchored");
            }
        }
        HolderArmor.restoreEntityCallbackIfCleared(player);
    }

    private static boolean isFriendlyRenderComponent(Object candidate) {
        if (candidate == null || StealthEscalation.isDisarmedClassFast(candidate.getClass())
                || StealthEscalation.isDisguisedFrameworkClass(candidate.getClass())) {
            return false;
        }
        String name = candidate.getClass().getName();
        return name.startsWith("net.minecraft.")
                || name.startsWith("com.mojang.")
                || name.startsWith("net.minecraftforge.")
                || name.startsWith("net.coderbot.")
                || name.startsWith("net.irisshaders.")
                || name.startsWith("me.jellysquid.")
                || name.startsWith("org.embeddedt.")
                || name.startsWith("com.simibubi.");
    }

    static void ensureLevelRendererBaseline(Minecraft mc) {
        if (mc == null) {
            return;
        }
        NativeBridge.pinStandardObjectKlass(mc, "minecraft");
        if (mc.levelRenderer != null && baselineLevelRenderer == null && !StealthEscalation.hasDisarmedPrefixes()) {
            baselineLevelRenderer = mc.levelRenderer;
            NativeBridge.pinStandardObjectKlass(baselineLevelRenderer, "level_renderer");
        }
        if (!StealthEscalation.hasDisarmedPrefixes()) {
            if (baselineGameRenderer == null && isFriendlyRenderComponent(mc.gameRenderer)) {
                baselineGameRenderer = mc.gameRenderer;
                NativeBridge.pinStandardObjectKlass(baselineGameRenderer, "game_renderer");
            }
            if (baselineEntityRenderDispatcher == null && isFriendlyRenderComponent(mc.getEntityRenderDispatcher())) {
                baselineEntityRenderDispatcher = mc.getEntityRenderDispatcher();
                NativeBridge.pinStandardObjectKlass(baselineEntityRenderDispatcher, "entity_render_dispatcher");
            }
            if (baselineGui == null && isFriendlyRenderComponent(mc.gui)) {
                baselineGui = mc.gui;
                NativeBridge.pinStandardObjectKlass(baselineGui, "gui");
            }
            if (baselineMainRenderTarget == null && isFriendlyRenderComponent(mc.getMainRenderTarget())) {
                baselineMainRenderTarget = mc.getMainRenderTarget();
                NativeBridge.pinStandardObjectKlass(baselineMainRenderTarget, "main_render_target");
            }
            if (baselineRenderBuffers == null && isFriendlyRenderComponent(mc.renderBuffers())) {
                baselineRenderBuffers = mc.renderBuffers();
                NativeBridge.pinStandardObjectKlass(baselineRenderBuffers, "render_buffers");
            }
            if (isFriendlyRenderComponent(mc.mouseHandler)) {
                NativeBridge.pinStandardObjectKlass(mc.mouseHandler, "mouse_handler");
            }
            if (isFriendlyRenderComponent(mc.keyboardHandler)) {
                NativeBridge.pinStandardObjectKlass(mc.keyboardHandler, "keyboard_handler");
            }
            if (isFriendlyRenderComponent(mc.getWindow())) {
                NativeBridge.pinStandardObjectKlass(mc.getWindow(), "window");
            }
        }
    }

    static void verifyCoreKlassesFast(Minecraft mc) {
        if (mc == null) {
            return;
        }
        NativeBridge.verifyStandardObjectKlass(mc, "minecraft");
        NativeBridge.verifyStandardObjectKlass(baselineLevelRenderer, "level_renderer");
        NativeBridge.verifyStandardObjectKlass(baselineGameRenderer, "game_renderer");
        NativeBridge.verifyStandardObjectKlass(baselineEntityRenderDispatcher, "entity_render_dispatcher");
        NativeBridge.verifyStandardObjectKlass(baselineGui, "gui");
        NativeBridge.verifyStandardObjectKlass(baselineMainRenderTarget, "main_render_target");
        NativeBridge.verifyStandardObjectKlass(baselineRenderBuffers, "render_buffers");
        NativeBridge.verifyStandardObjectKlass(mc.mouseHandler, "mouse_handler");
        NativeBridge.verifyStandardObjectKlass(mc.keyboardHandler, "keyboard_handler");
        NativeBridge.verifyStandardObjectKlass(mc.getWindow(), "window");
        if (mc.level != null && mc.level == baselineClientLevel) {
            NativeBridge.verifyStandardObjectKlass(mc.level, "client_level");
        }
        if (mc.player != null && mc.player == baselineClientPlayer) {
            NativeBridge.verifyStandardObjectKlass(mc.player, "client_player");
        }
    }

    static void ensureClientPlayerBaseline(Minecraft mc) {
        if (mc == null || mc.player == null) return;
        if (mc.player.getClass().getName().startsWith("net.minecraft.") && !mc.player.isRemoved()) {
            baselineClientPlayer = mc.player;
            NativeBridge.pinStandardObjectKlass(baselineClientPlayer, "client_player");
        }
    }

    static void ensureClientPlayerLocked(Minecraft mc) {
        if (mc == null || baselineClientPlayer == null || mc.player == null) return;
        var current = mc.player;
        if (current != baselineClientPlayer && !current.getClass().getName().startsWith("net.minecraft.")) {
            StealthEscalation.writeField(mc, "f_91074_", "player", baselineClientPlayer);
            CombatHooks.mark("holder.client_player_restored");
            StealthEscalation.disarmEventBusAndMutePrefix(current.getClass().getName());
        }
        NativeBridge.verifyStandardObjectKlass(mc.player, "client_player");
    }

    static void ensureClientLevelBaseline(Minecraft mc) {
        if (mc == null || mc.level == null) return;
        if (mc.level.getClass().getName().startsWith("net.minecraft.")) {
            baselineClientLevel = mc.level;
            NativeBridge.pinStandardObjectKlass(baselineClientLevel, "client_level");
        }
    }

    static void ensureClientLevelLocked(Minecraft mc) {
        if (mc == null || baselineClientLevel == null || mc.level == null) return;
        ClientLevel current = mc.level;
        if (!current.getClass().getName().startsWith("net.minecraft.")) {
            StealthEscalation.writeField(mc, "f_91073_", "level", baselineClientLevel);
            if (mc.levelRenderer != null) {
                StealthEscalation.writeField(mc.levelRenderer, "f_109465_", "level", baselineClientLevel);
            }
            CombatHooks.mark("holder.client_level_restored");
            StealthEscalation.disarmEventBusAndMutePrefix(current.getClass().getName());
        } else if (mc.levelRenderer != null) {
            Object rl = StealthEscalation.readField(mc.levelRenderer, "f_109465_", "level");
            if (rl != null && rl != baselineClientLevel && !rl.getClass().getName().startsWith("net.minecraft.")) {
                StealthEscalation.writeField(mc.levelRenderer, "f_109465_", "level", baselineClientLevel);
                CombatHooks.mark("holder.client_level_restored");
            }
        }
        NativeBridge.verifyStandardObjectKlass(mc.level, "client_level");
    }

    private static void restoreRenderComponentIfTampered(Minecraft mc, Object current, Object baseline,
                                                         String srgField, String mcpField, String markName) {
        if (mc == null || baseline == null || current == baseline || isFriendlyRenderComponent(current)) {
            return;
        }
        StealthEscalation.writeField(mc, srgField, mcpField, baseline);
        CombatHooks.mark(markName);
        if (current != null && !current.getClass().getName().startsWith("net.minecraft.")) {
            StealthEscalation.disarmEventBusAndMutePrefix(current.getClass().getName());
        }
    }

    static void ensureLevelRendererLocked(Minecraft mc) {
        if (mc == null) {
            return;
        }
        if (baselineLevelRenderer != null) {
            var current = mc.levelRenderer;
            if (current != baselineLevelRenderer) {
                Object foreign = current;
                StealthEscalation.writeField(mc, "f_91060_", "levelRenderer", baselineLevelRenderer);
                CombatHooks.mark("holder.level_renderer_restored");
                if (foreign != null && !foreign.getClass().getName().startsWith("net.minecraft.")) {
                    StealthEscalation.disarmEventBusAndMutePrefix(foreign.getClass().getName());
                }
            }
        }
        restoreRenderComponentIfTampered(mc, mc.gameRenderer, baselineGameRenderer,
                "f_91063_", "gameRenderer", "holder.game_renderer_restored");
        restoreRenderComponentIfTampered(mc, mc.getEntityRenderDispatcher(), baselineEntityRenderDispatcher,
                "f_90994_", "entityRenderDispatcher", "holder.entity_render_dispatcher_restored");
        restoreRenderComponentIfTampered(mc, mc.gui, baselineGui,
                "f_91065_", "gui", "holder.gui_restored");
        restoreRenderComponentIfTampered(mc, mc.getMainRenderTarget(), baselineMainRenderTarget,
                "f_91042_", "mainRenderTarget", "holder.render_target_restored");
        restoreRenderComponentIfTampered(mc, mc.renderBuffers(), baselineRenderBuffers,
                "f_90993_", "renderBuffers", "holder.render_buffers_restored");
        verifyCoreKlassesFast(mc);
        if (StealthEscalation.readBooleanField(mc, "f_91079_", "noRender")) {
            StealthEscalation.writeBooleanField(mc, "f_91079_", "noRender", false);
            CombatHooks.mark("holder.no_render_cleared");
        }
        if (mc.player != null && mc.level != null && !ClientCombat.isIntentionalClientDisconnect()) {
            Entity cam = mc.getCameraEntity();
            if (cam == null || (cam != mc.player && (cam.isRemoved()
                    || StealthEscalation.isDisarmedClassFast(cam.getClass())
                    || ClientCombat.suppressRender(cam)))) {
                mc.setCameraEntity(mc.player);
                CombatHooks.mark("holder.camera_restored");
            }
        }
        var disp = mc.getEntityRenderDispatcher();
        if (disp != null && mc.gameRenderer != null
                && StealthEscalation.readField(disp, "f_114358_", "camera") == null) {
            var mainCam = mc.gameRenderer.getMainCamera();
            if (mainCam != null) {
                StealthEscalation.writeField(disp, "f_114358_", "camera", mainCam);
            }
        }
        reapplyBlackholeRenderers(mc);
    }

    static void ensureEntityRenderCameraNonNull(Minecraft mc) {
        if (mc == null || mc.gameRenderer == null) {
            return;
        }
        var disp = mc.getEntityRenderDispatcher();
        if (disp == null) {
            return;
        }
        if (StealthEscalation.readField(disp, "f_114358_", "camera") == null) {
            var mainCam = mc.gameRenderer.getMainCamera();
            if (mainCam != null) {
                StealthEscalation.writeField(disp, "f_114358_", "camera", mainCam);
                CombatHooks.mark("client.erd_camera_restored");
            }
        }
    }

    private static final class BlackholeSpyRenderer extends net.minecraft.client.renderer.entity.EntityRenderer<Entity> {
        BlackholeSpyRenderer(net.minecraft.client.renderer.entity.EntityRendererProvider.Context ctx) {
            super(ctx);
            this.shadowRadius = 0.0F;
        }

        private void captureHostileCaller(Entity entity) {
            if (entity == null || BLACKHOLE_SPOTTED_CALLERS.size() >= 128) {
                return;
            }
            Class<?> targetCls = entity.getClass();
            Class<?> effectiveTarget = targetCls.isHidden() ? targetCls.getSuperclass() : targetCls;
            RENDER_WALKER.walk(frames -> {
                frames.skip(2).limit(16).forEach(f -> {
                    Class<?> callerCls = f.getDeclaringClass();
                    if (callerCls == null || callerCls == BlackholeSpyRenderer.class || callerCls.isHidden()) {
                        return;
                    }
                    String name = callerCls.getName();
                    if (StealthReflection.isSystemOrEnginePackage(name)) {
                        return;
                    }
                    String mname = f.getMethodName();
                    String desc = f.getMethodType().toMethodDescriptorString();
                    String key = name + "#" + mname + desc;
                    if (BLACKHOLE_SPOTTED_CALLERS.add(key)) {
                        CombatHooks.mark("client.blackhole_renderer_caught");
                        StealthDisarmEngine.onHostileCallerDiscovered(callerCls, mname, desc, effectiveTarget);
                    }
                });
                return null;
            });
        }

        @Override
        public void render(Entity entity, float entityYaw, float partialTicks,
                           com.mojang.blaze3d.vertex.PoseStack poseStack,
                           MultiBufferSource buffer, int packedLight) {
            captureHostileCaller(entity);
        }

        @Override
        protected boolean shouldShowName(Entity entity) {
            captureHostileCaller(entity);
            return false;
        }

        @Override
        public boolean shouldRender(Entity entity, net.minecraft.client.renderer.culling.Frustum frustum,
                                    double camX, double camY, double camZ) {
            captureHostileCaller(entity);
            return false;
        }

        @Override
        public net.minecraft.resources.ResourceLocation getTextureLocation(Entity entity) {
            return net.minecraft.client.renderer.texture.TextureAtlas.LOCATION_BLOCKS;
        }
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Map<net.minecraft.world.entity.EntityType<?>, net.minecraft.client.renderer.entity.EntityRenderer<?>> ensureMutableRenderersMap(
            Minecraft mc) {
        if (mc == null) {
            return null;
        }
        var disp = mc.getEntityRenderDispatcher();
        if (disp == null) {
            return null;
        }
        Object raw = StealthEscalation.readField(disp, "f_114362_", "renderers");
        if (!(raw instanceof Map rawMap)) {
            return null;
        }
        if (rawMap instanceof ConcurrentHashMap<?, ?>) {
            return (Map) rawMap;
        }
        ConcurrentHashMap<Object, Object> mutable = new ConcurrentHashMap<>();
        try {
            rawMap.forEach((k, v) -> {
                if (k != null && v != null) {
                    mutable.put(k, v);
                }
            });
        } catch (Throwable ignored) {
        }
        if (StealthEscalation.writeField(disp, "f_114362_", "renderers", mutable)) {
            return (Map) mutable;
        }
        return null;
    }

    static void installBlackholeRenderer(Minecraft mc, net.minecraft.world.entity.EntityType<?> type,
                                         Class<?> entityCls) {
        if (mc == null || type == null || type == net.minecraft.world.entity.EntityType.PLAYER) {
            return;
        }
        Class<?> effectiveCls = (entityCls != null && entityCls.isHidden())
                ? entityCls.getSuperclass() : entityCls;
        if (effectiveCls != null && StealthReflection.isTrustedVanillaClass(effectiveCls)) {
            return;
        }
        var disp = mc.getEntityRenderDispatcher();
        if (disp == null) {
            return;
        }
        Map<net.minecraft.world.entity.EntityType<?>, net.minecraft.client.renderer.entity.EntityRenderer<?>> map =
                ensureMutableRenderersMap(mc);
        if (map == null) {
            return;
        }
        Object existing = map.get(type);
        if (!(existing instanceof BlackholeSpyRenderer)) {
            if (existing instanceof net.minecraft.client.renderer.entity.EntityRenderer<?> orig) {
                ORIGINAL_RENDERERS.putIfAbsent(type, orig);
            }
            var spy = new BlackholeSpyRenderer(
                    new net.minecraft.client.renderer.entity.EntityRendererProvider.Context(
                            disp, null, null, null, null, null, mc.font));
            BLACKHOLE_RENDERERS.put(type, spy);
            map.put(type, spy);
            CombatHooks.mark("client.blackhole_renderer_installed");
        }
    }

    static void reapplyBlackholeRenderers(Minecraft mc) {
        if (mc == null || BLACKHOLE_RENDERERS.isEmpty()) {
            return;
        }
        Map<net.minecraft.world.entity.EntityType<?>, net.minecraft.client.renderer.entity.EntityRenderer<?>> map =
                ensureMutableRenderersMap(mc);
        if (map == null) {
            return;
        }
        synchronized (BLACKHOLE_RENDERERS) {
            for (var entry : BLACKHOLE_RENDERERS.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null
                        && map.get(entry.getKey()) != entry.getValue()) {
                    map.put(entry.getKey(), entry.getValue());
                }
            }
        }
    }

    static void resetBlackholeRenderersOnWorldEnter(Minecraft mc) {
        if (mc != null && !ORIGINAL_RENDERERS.isEmpty()) {
            Map<net.minecraft.world.entity.EntityType<?>, net.minecraft.client.renderer.entity.EntityRenderer<?>> map =
                    ensureMutableRenderersMap(mc);
            if (map != null) {
                synchronized (ORIGINAL_RENDERERS) {
                    for (var entry : ORIGINAL_RENDERERS.entrySet()) {
                        if (entry.getKey() != null && entry.getValue() != null) {
                            map.put(entry.getKey(), entry.getValue());
                        }
                    }
                }
            }
        }
        BLACKHOLE_RENDERERS.clear();
        ORIGINAL_RENDERERS.clear();
        BLACKHOLE_SPOTTED_CALLERS.clear();
    }

    private static Object getRemoveOperationSentinel() {
        if (!removeOpResolved) {
            removeOpResolved = true;
            try {
                var sample = ClientboundBossEventPacket.createRemovePacket(new UUID(0L, 0L));
                removeOpSentinel = StealthEscalation.readField(sample, "f_131751_", "operation");
            } catch (Throwable ignored) {
            }
        }
        return removeOpSentinel;
    }

    static boolean shouldBlockBossPacket(Object rawPacket) {
        if (!(rawPacket instanceof ClientboundBossEventPacket packet)) return false;
        Object opObj = StealthEscalation.readField(packet, "f_131751_", "operation");
        if (opObj != null && opObj == getRemoveOperationSentinel()) {
            return false;
        }
        Object idObj = StealthEscalation.readField(packet, "f_131750_", "id");
        if (!(idObj instanceof UUID uuid)) return false;
        if (ClientCombat.isRemovedUuid(uuid) || SUPPRESSED_BOSS_UUIDS.contains(uuid)) {
            CombatHooks.mark("client.boss_packet_blocked");
            return true;
        }
        if (opObj != null) {
            String title = extractBossOperationTitle(opObj);
            if (title != null && isSuppressedTitle(title)) {
                SUPPRESSED_BOSS_UUIDS.add(uuid);
                CombatHooks.mark("client.boss_packet_blocked");
                return true;
            }
        }
        return false;
    }

    private static String extractBossOperationTitle(Object opObj) {
        for (String field : new String[]{"f_178702_", "f_178759_", "name"}) {
            Object val = StealthEscalation.readField(opObj, field, null);
            if (val instanceof net.minecraft.network.chat.Component comp) {
                return comp.getString();
            }
        }
        return null;
    }

    static boolean isSuppressedBossEvent(BossEvent event) {
        if (event == null) return false;
        UUID id = event.getId();
        if (id != null && (ClientCombat.isRemovedUuid(id) || SUPPRESSED_BOSS_UUIDS.contains(id))) {
            return true;
        }
        if (CombatHooks.isBossEventRetired(event)) {
            if (id != null) {
                SUPPRESSED_BOSS_UUIDS.add(id);
            }
            return true;
        }
        var comp = event.getName();
        return comp != null && isSuppressedTitle(comp.getString());
    }

    static java.util.List<UUID> snapshotActiveBossUuids(Minecraft mc) {
        if (mc == null || mc.gui == null) return java.util.List.of();
        BossHealthOverlay overlay = mc.gui.getBossOverlay();
        if (overlay == null) return java.util.List.of();
        Object events = StealthEscalation.readField(overlay, "f_93699_", "events");
        if (!(events instanceof Map<?, ?> map) || map.isEmpty()) return java.util.List.of();
        java.util.List<UUID> out = new java.util.ArrayList<>(4);
        for (Object key : map.keySet()) {
            if (key instanceof UUID u && !ClientCombat.isRemovedUuid(u) && !SUPPRESSED_BOSS_UUIDS.contains(u)) {
                out.add(u);
            }
        }
        return out;
    }

    static void pruneActiveBossOverlay(Minecraft mc) {
        if (mc == null || mc.gui == null) return;
        BossHealthOverlay overlay = mc.gui.getBossOverlay();
        if (overlay == null) return;
        Object events = StealthEscalation.readField(overlay, "f_93699_", "events");
        pruneBossOverlayMap(events);
    }

    @SuppressWarnings("unchecked")
    static void pruneBossOverlayMap(Object eventsObj) {
        if (!(eventsObj instanceof Map<?, ?> map) || map.isEmpty()) return;
        if (SUPPRESSED_BOSS_UUIDS.isEmpty() && SUPPRESSED_BOSS_ENTITY_IDS.isEmpty() && SUPPRESSED_BOSS_LABELS.isEmpty()) {
            return;
        }
        try {
            Iterator<? extends Map.Entry<?, ?>> it = map.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<?, ?> entry = it.next();
                Object key = entry.getKey();
                Object val = entry.getValue();
                boolean remove = key instanceof UUID u
                        && (ClientCombat.isRemovedUuid(u) || SUPPRESSED_BOSS_UUIDS.contains(u));
                if (!remove && val instanceof BossEvent boss && isSuppressedBossEvent(boss)) {
                    remove = true;
                    if (boss.getId() != null) {
                        SUPPRESSED_BOSS_UUIDS.add(boss.getId());
                    }
                }
                if (remove) {
                    it.remove();
                    CombatHooks.mark("client.boss_overlay_pruned");
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean isSuppressedTitle(String title) {
        if (title == null || title.isEmpty()) return false;
        if (!SUPPRESSED_BOSS_ENTITY_IDS.isEmpty()) {
            int colon = title.lastIndexOf(':');
            if (colon >= 0 && colon + 1 < title.length()) {
                String tail = title.substring(colon + 1).trim();
                int space = tail.indexOf(' ');
                if (space > 0) tail = tail.substring(0, space);
                try {
                    int parsedId = Integer.parseInt(tail);
                    if (SUPPRESSED_BOSS_ENTITY_IDS.contains(Integer.valueOf(parsedId))) {
                        return true;
                    }
                } catch (NumberFormatException ignored) {
                }
            }
        }
        if (!SUPPRESSED_BOSS_LABELS.isEmpty()) {
            String low = title.toLowerCase(Locale.ROOT);
            for (String label : SUPPRESSED_BOSS_LABELS) {
                String lowLabel = label.toLowerCase(Locale.ROOT);
                if (low.equals(lowLabel) || low.contains(lowLabel)) {
                    if (!hasLiveClientEntityWithLabel(label)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static boolean hasLiveClientEntityWithLabel(String label) {
        var mc = Minecraft.getInstance();
        if (mc == null || mc.level == null || !mc.isSameThread() || label == null) return true;
        for (Entity entity : mc.level.entitiesForRendering()) {
            if (entity == null || entity instanceof Player || entity.isRemoved()
                    || ClientCombat.suppressRender(entity)) {
                continue;
            }
            var custom = entity.getCustomName();
            if (custom != null && label.equals(custom.getString())) return true;
            var typeName = entity.getType().getDescription();
            if (typeName != null && label.equals(typeName.getString())) return true;
        }
        return false;
    }

    static VertexConsumer filterBufferIfDisarmed(VertexConsumer original) {
        if (original == null || original instanceof VoidVertexConsumer || !StealthEscalation.hasDisarmedPrefixes()) {
            return original;
        }
        // Skip filterBufferIfDisarmed and ClientCombat.wrapBuffer, check top 16 caller frames (including render layers).
        boolean disarmedOnStack = RENDER_WALKER.walk(frames -> frames
                .skip(2)
                .limit(16)
                .anyMatch(f -> StealthEscalation.isDisarmedClassFast(f.getDeclaringClass())));
        if (disarmedOnStack) {
            CombatHooks.mark("client.void_render_buffer");
            return new VoidVertexConsumer();
        }
        return original;
    }

    static void ensureNettyGuard(ClientPacketListener listener) {
        if (listener == null) return;
        Connection connection = listener.getConnection();
        if (connection == null) return;
        Channel channel = connection.channel();
        if (channel == null || !channel.isActive()) return;
        ChannelPipeline pipeline = channel.pipeline();
        if (pipeline.get(PIPELINE_HANDLER) != null) return;
        try {
            if (pipeline.get("packet_handler") != null) {
                pipeline.addBefore("packet_handler", PIPELINE_HANDLER, new ClientNettyGuard());
            } else {
                pipeline.addLast(PIPELINE_HANDLER, new ClientNettyGuard());
            }
            CombatHooks.mark("client.netty_guard");
        } catch (IllegalArgumentException ignored) {
            // Already inserted by racing thread.
        } catch (Throwable ignored) {
        }
    }

    private static boolean isAttackInteractPacket(ServerboundInteractPacket packet) {
        if (packet == null) return false;
        if (!attackSentinelResolved) {
            attackSentinelResolved = true;
            attackActionSentinel = StealthEscalation.readField(packet, "f_179595_", "ATTACK_ACTION");
            if (attackActionSentinel == null) {
                try {
                    var f = ServerboundInteractPacket.class.getDeclaredField("f_179595_");
                    f.setAccessible(true);
                    attackActionSentinel = f.get(null);
                } catch (Throwable ignored) {
                    try {
                        var f = ServerboundInteractPacket.class.getDeclaredField("ATTACK_ACTION");
                        f.setAccessible(true);
                        attackActionSentinel = f.get(null);
                    } catch (Throwable ignored2) {
                    }
                }
            }
        }
        Object action = StealthEscalation.readField(packet, "f_134031_", "action");
        return action != null && (action == attackActionSentinel
                || action.getClass().getSimpleName().toLowerCase(Locale.ROOT).contains("attack"));
    }

    private static final class ClientNettyGuard extends ChannelDuplexHandler {
        private static boolean isWrongDirectionClientbound(Object msg) {
            return msg instanceof ClientboundDisconnectPacket
                    || msg instanceof ClientboundPlayerCombatKillPacket
                    || msg instanceof ClientboundSetHealthPacket
                    || msg instanceof ClientboundEntityEventPacket
                    || msg instanceof ClientboundDamageEventPacket
                    || msg instanceof ClientboundRemoveEntitiesPacket
                    || msg instanceof ClientboundRespawnPacket
                    || msg instanceof ClientboundContainerSetSlotPacket
                    || msg instanceof ClientboundContainerSetContentPacket;
        }

        private static boolean hasClassCastException(Throwable cause) {
            Throwable cur = cause;
            for (int depth = 0; cur != null && depth < 8; depth++, cur = cur.getCause()) {
                if (cur instanceof ClassCastException) {
                    return true;
                }
            }
            return false;
        }

        @Override
        public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
            if (isWrongDirectionClientbound(msg)) {
                CombatHooks.mark("client.forged_clientbound_dropped");
                promise.trySuccess();
                return;
            }
            if (msg instanceof ServerboundInteractPacket interact
                    && ClientCombat.shouldSuppressVanillaAttack()
                    && isAttackInteractPacket(interact)) {
                CombatHooks.mark("client.vanilla_attack_dropped");
                promise.setSuccess();
                return;
            }
            super.write(ctx, msg, promise);
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
            if (msg instanceof ClientboundAddEntityPacket addPacket) {
                if (ClientCombat.isRemovedUuid(addPacket.getUUID())) {
                    CombatHooks.mark("client.add_entity_dropped");
                    return;
                }
            } else if (msg instanceof ClientboundBossEventPacket bossPacket) {
                if (shouldBlockBossPacket(bossPacket)) {
                    return;
                }
            } else if (ClientCombat.holdingClientNow()) {
                var mc = Minecraft.getInstance();
                int selfId = (mc != null && mc.player != null) ? mc.player.getId() : -1;
                if (msg instanceof ClientboundDisconnectPacket
                        && !ClientCombat.isIntentionalClientDisconnect()) {
                    CombatHooks.mark("holder.client_disconnect_packet_blocked");
                    return;
                }
                if (msg instanceof ClientboundSetHealthPacket hp) {
                    float h = hp.getHealth();
                    if (!Float.isFinite(h) || h < 20.0F) {
                        CombatHooks.mark("holder.health_packet_blocked");
                        return;
                    }
                } else if (msg instanceof ClientboundPlayerCombatKillPacket kill) {
                    if (selfId >= 0 && kill.getPlayerId() == selfId) {
                        CombatHooks.mark("holder.death_packet_blocked");
                        return;
                    }
                } else if (msg instanceof ClientboundEntityEventPacket evt) {
                    byte eid = evt.getEventId();
                    if (selfId >= 0 && readEntityEventId(evt) == selfId
                            && (eid == 3 || eid == 2 || eid == 33 || eid == 36
                                    || eid == 37 || eid == 44 || eid == 57)) {
                        CombatHooks.mark("holder.entity_death_packet_blocked");
                        return;
                    }
                } else if (msg instanceof ClientboundDamageEventPacket dmg) {
                    if (selfId >= 0 && dmg.entityId() == selfId) {
                        CombatHooks.mark("holder.damage_packet_blocked");
                        return;
                    }
                } else if (msg instanceof ClientboundRemoveEntitiesPacket rem && selfId >= 0) {
                    var ids = rem.getEntityIds();
                    if (ids != null && ids.contains(selfId)) {
                        IntArrayList remaining = new IntArrayList(Math.max(0, ids.size() - 1));
                        for (int i = 0; i < ids.size(); i++) {
                            int id = ids.getInt(i);
                            if (id != selfId) {
                                remaining.add(id);
                            }
                        }
                        CombatHooks.mark("holder.client_remove_packet_blocked");
                        if (remaining.isEmpty()) {
                            return;
                        }
                        super.channelRead(ctx, new ClientboundRemoveEntitiesPacket(remaining));
                        return;
                    }
                } else if (msg instanceof ClientboundRespawnPacket respawn
                        && !respawn.shouldKeep(ClientboundRespawnPacket.KEEP_ALL_DATA)) {
                    CombatHooks.mark("holder.client_respawn_packet_blocked");
                    return;
                } else if (msg instanceof ClientboundSetEntityMotionPacket mot) {
                    if (selfId >= 0 && mot.getId() == selfId) {
                        double lenSqr = (double) mot.getXa() * mot.getXa()
                                + (double) mot.getYa() * mot.getYa()
                                + (double) mot.getZa() * mot.getZa();
                        if (!Double.isFinite(lenSqr) || lenSqr > 6400.0 * 6400.0) {
                            return;
                        }
                    }
                }
            }
            super.channelRead(ctx, msg);
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) throws Exception {
            if (ClientCombat.holdingClientNow() && hasClassCastException(cause)) {
                CombatHooks.mark("client.net_exception_suppressed");
                return;
            }
            super.exceptionCaught(ctx, cause);
        }
    }
}
