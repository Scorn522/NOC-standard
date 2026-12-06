package scorn.noc;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.ExperienceOrb;
import net.minecraft.world.entity.item.ItemEntity;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.entity.projectile.ProjectileUtil;
import net.minecraft.world.level.ClipContext;
import net.minecraft.world.phys.AABB;
import net.minecraft.world.phys.HitResult;
import net.minecraft.world.phys.Vec3;
import net.minecraftforge.entity.PartEntity;

final class Aim {
    private static final double CONE_COS = Math.cos(Math.toRadians(32));

    private Aim() {}

    static Entity unwrap(Entity entity) {
        return entity instanceof PartEntity<?> part ? part.getParent() : entity;
    }

    static Entity pick(Player player) {
        Iterable<Entity> fallback = player.level() instanceof ServerLevel serverLevel
                ? serverLevel.getAllEntities() : List.of();
        return pick(player, fallback);
    }

    static Entity pick(Player player, Iterable<Entity> fallbackPool) {
        return pick(player, fallbackPool, NocConfig.range(), NocConfig.coneReach());
    }

    static Entity pick(Player player, Iterable<Entity> fallbackPool, double reach, double coneReach) {
        double safeReach = NocConfig.clampQueryRange(reach);
        double safeCone = Math.min(safeReach, NocConfig.clampConeReach(coneReach));
        Vec3 start = player.getEyePosition();
        Vec3 look = player.getLookAngle();
        Vec3 end = start.add(look.scale(safeReach));
        var block = player.level().clip(new ClipContext(start, end, ClipContext.Block.COLLIDER,
                ClipContext.Fluid.NONE, player));
        double limit = block.getType() == HitResult.Type.MISS ? safeReach * safeReach : start.distanceToSqr(block.getLocation());
        var hit = ProjectileUtil.getEntityHitResult(player, start, end,
                player.getBoundingBox().expandTowards(look.scale(safeReach)).inflate(1),
                candidate -> !candidate.isSpectator() && (eligible(player, candidate) || candidate.isPickable()), limit);
        if (hit != null && start.distanceToSqr(hit.getLocation()) < limit) {
            Entity target = unwrap(hit.getEntity());
            return eligible(player, target) ? target : null;
        }
        if (safeCone <= 0.0) {
            return null;
        }
        Entity nearest = selectConeCandidate(player, start, look,
                player.level().getEntities(player, new AABB(start, start).inflate(safeCone),
                        entity -> eligible(player, entity)),
                safeCone);
        if (nearest != null) {
            return nearest;
        }
        // Fallback over all loaded entities defeats zero-size or displaced bounding boxes within cone reach.
        nearest = selectConeCandidate(player, start, look, fallbackPool, safeCone);
        if (nearest != null) {
            return nearest;
        }
        Iterable<Entity> rawPool = rawLevelEntities(player.level());
        nearest = selectConeCandidate(player, start, look, rawPool, safeCone);
        if (nearest != null) {
            return nearest;
        }
        return selectAnomalousCandidate(player, start, rawPool, safeReach);
    }

    /** Reads raw underlying storage maps (byId, byUuid, EntityTickList active/passive, EntitySection, ChunkMap) via Unsafe/raw refs. */
    static Iterable<Entity> rawLevelEntities(net.minecraft.world.level.Level level) {
        if (level == null) return List.of();
        List<Entity> out = new ArrayList<>();
        Set<Entity> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        Object entityStorage = level instanceof ServerLevel sl ? sl.entityManager
                : StealthEscalation.readField(level, "f_171631_", "entityStorage");
        Object lookup = level instanceof ServerLevel sl ? sl.entityManager.visibleEntityStorage
                : (entityStorage == null ? null : StealthEscalation.readField(entityStorage, "f_157637_", "entityStorage"));
        if (lookup != null) {
            collectMapEntities(StealthEscalation.readField(lookup, "f_156807_", "byId"), seen, out);
            collectMapEntities(StealthEscalation.readField(lookup, "f_156808_", "byUuid"), seen, out);
            if (level instanceof ServerLevel sl && sl.entityManager != null && sl.entityManager.visibleEntityStorage != null) {
                collectMapEntities(LevelWriteGuards.raw(sl.entityManager.visibleEntityStorage.byId), seen, out);
                collectMapEntities(LevelWriteGuards.raw(sl.entityManager.visibleEntityStorage.byUuid), seen, out);
            }
        }
        Object sectionStorage = level instanceof ServerLevel sl && sl.entityManager != null
                ? sl.entityManager.sectionStorage
                : (entityStorage == null ? null : StealthEscalation.readField(entityStorage, "f_157638_", "sectionStorage"));
        Object sectionsObj = sectionStorage == null ? null
                : StealthEscalation.readField(sectionStorage, "f_156852_", "sections");
        if (sectionsObj instanceof it.unimi.dsi.fastutil.longs.Long2ObjectMap<?> sectionsMap) {
            try {
                for (Object secObj : sectionsMap.values()) {
                    if (!(secObj instanceof net.minecraft.world.level.entity.EntitySection<?> sec)) continue;
                    Object rawStore = LevelWriteGuards.unwrapAny(
                            StealthEscalation.readField(sec, "f_156827_", "storage"));
                    Object all = rawStore == null ? null : StealthEscalation.readField(rawStore, "f_13529_", "allInstances");
                    if (all instanceof java.util.Collection<?> col) {
                        for (Object o : col) {
                            if (o instanceof Entity e && seen.add(e)) out.add(e);
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (level instanceof ServerLevel sl) {
            try {
                Object chunkMap = sl.getChunkSource().chunkMap;
                Object entityMapObj = LevelWriteGuards.unwrapAny(
                        StealthEscalation.readField(chunkMap, "f_140150_", "entityMap"));
                if (entityMapObj instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap<?> trackedMap) {
                    for (Object tracked : trackedMap.values()) {
                        if (tracked == null) continue;
                        Object ent = StealthEscalation.readField(tracked, "f_140472_", "entity");
                        if (ent instanceof Entity e && seen.add(e)) out.add(e);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        Object tickList = level instanceof ServerLevel sl ? sl.entityTickList
                : StealthEscalation.readField(level, "f_171630_", "tickingEntities");
        if (tickList != null) {
            collectMapEntities(StealthEscalation.readField(tickList, "f_156903_", "active"), seen, out);
            collectMapEntities(StealthEscalation.readField(tickList, "f_156904_", "passive"), seen, out);
            if (level instanceof ServerLevel sl && sl.entityTickList != null) {
                collectMapEntities(LevelWriteGuards.raw(sl.entityTickList.active), seen, out);
                collectMapEntities(LevelWriteGuards.raw(sl.entityTickList.passive), seen, out);
            }
        }
        for (Entity ghost : StealthEscalation.collectGhostEntities(level)) {
            if (ghost != null && seen.add(ghost)) {
                out.add(ghost);
            }
        }
        return out;
    }

    private static void collectMapEntities(Object rawObj, Set<Entity> seen, List<Entity> out) {
        if (rawObj == null) return;
        Object unwrapped = LevelWriteGuards.unwrapAny(rawObj);
        if (unwrapped instanceof it.unimi.dsi.fastutil.ints.Int2ObjectMap<?> intMap) {
            for (Object val : intMap.values()) {
                if (val instanceof Entity e && seen.add(e)) out.add(e);
            }
        } else if (unwrapped instanceof java.util.Map<?, ?> map) {
            for (Object val : map.values()) {
                if (val instanceof Entity e && seen.add(e)) out.add(e);
            }
        }
    }

    /** Verifies a client-reported fallback entity under line-of-sight, view-cone, and bounded reach checks. */
    static boolean verifyFallbackTarget(Player actor, Entity candidate, double reach) {
        if (actor == null || !eligible(actor, candidate)) {
            return false;
        }
        if (!CombatHooks.isRealPlayer(candidate)
                && !candidate.getClass().getName().startsWith("net.minecraft.")
                && StealthEscalation.hasAnomalousIdentityOrBounds(candidate)) {
            return true;
        }
        double maxReach = NocConfig.clampQueryRange(reach) + 2.0;
        Vec3 start = actor.getEyePosition();
        Vec3 look = actor.getLookAngle();
        Vec3 anchor = anchorPoint(candidate);
        Vec3 offset = anchor.subtract(start);
        double distSqr = offset.lengthSqr();
        if (distSqr > maxReach * maxReach) {
            return false;
        }
        if (distSqr > 1.0E-4 && look.dot(offset) < CONE_COS * Math.sqrt(distSqr)) {
            return false;
        }
        return actor.level().clip(new ClipContext(start, anchor, ClipContext.Block.COLLIDER,
                ClipContext.Fluid.NONE, actor)).getType() == HitResult.Type.MISS;
    }

    /** Collects distinct live targets (including other players and fake players) within sweep radius, ordered nearest-first. */
    static List<Entity> sweepTargets(ServerPlayer actor, double radius) {
        double safeRadius = NocConfig.clampQueryRange(radius);
        Vec3 origin = actor.getEyePosition();
        double limitSqr = safeRadius * safeRadius;
        AABB bounds = new AABB(origin, origin).inflate(safeRadius + 2.0);
        Set<Entity> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        List<Entity> candidates = new ArrayList<>();
        for (Entity raw : actor.serverLevel().getEntities(actor, bounds, candidate -> eligible(actor, candidate))) {
            Entity target = unwrap(raw);
            if (target != null && target != actor && seen.add(target) && anchorDistanceSqr(origin, target) <= limitSqr) {
                candidates.add(target);
            }
        }
        for (Entity raw : rawLevelEntities(actor.serverLevel())) {
            collectSweepCandidate(actor, origin, limitSqr, raw, seen, candidates);
        }
        try {
            for (Entity raw : actor.serverLevel().getAllEntities()) {
                collectSweepCandidate(actor, origin, limitSqr, raw, seen, candidates);
            }
        } catch (Throwable ignored) {
        }
        if (candidates.size() > 1) {
            java.util.Map<Entity, Double> distances = new java.util.IdentityHashMap<>(candidates.size());
            for (Entity candidate : candidates) {
                distances.put(candidate, anchorDistanceSqr(origin, candidate));
            }
            candidates.sort(Comparator.comparingDouble(distances::get));
        }
        return candidates;
    }

    private static void collectSweepCandidate(ServerPlayer actor, Vec3 origin, double limitSqr,
            Entity raw, Set<Entity> seen, List<Entity> candidates) {
        Entity target = unwrap(raw);
        if (target == null || target == actor || !seen.add(target) || !eligible(actor, target)) {
            return;
        }
        boolean anomalousCustom = !CombatHooks.isRealPlayer(target)
                && !target.getClass().getName().startsWith("net.minecraft.")
                && (StealthEscalation.hasAnomalousIdentityOrBounds(target)
                        || target.getClass().isHidden()
                        || CombatHooks.isRetired(target)
                        || target.removalReason != null
                        || StealthEscalation.isDisarmedClassFast(target.getClass()));
        if (anomalousCustom || anchorDistanceSqr(origin, target) <= limitSqr) {
            candidates.add(target);
        }
    }

    /** Collects dropped items and experience orbs within the unified clear radius. */
    static List<Entity> dropTargets(ServerPlayer actor, double radius) {
        double safeRadius = NocConfig.clampQueryRange(radius);
        Vec3 origin = actor.getEyePosition();
        double limitSqr = safeRadius * safeRadius;
        AABB bounds = new AABB(origin, origin).inflate(safeRadius + 2.0);
        List<Entity> candidates = new ArrayList<>();
        Set<Entity> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        for (Entity entity : actor.serverLevel().getEntities(actor, bounds,
                e -> (e instanceof ItemEntity || e instanceof ExperienceOrb) && !e.isRemoved() && e.removalReason == null)) {
            if (seen.add(entity) && anchorDistanceSqr(origin, entity) <= limitSqr) {
                candidates.add(entity);
            }
        }
        for (Entity entity : rawLevelEntities(actor.serverLevel())) {
            if (!seen.add(entity)) continue;
            if (!(entity instanceof ItemEntity || entity instanceof ExperienceOrb)) {
                continue;
            }
            if (entity.isRemoved() || entity.removalReason != null) {
                continue;
            }
            if (anchorDistanceSqr(origin, entity) <= limitSqr) {
                candidates.add(entity);
            }
        }
        return candidates;
    }

    private static Entity selectConeCandidate(Player player, Vec3 start, Vec3 look, Iterable<Entity> pool, double coneReach) {
        if (pool == null || coneReach <= 0.0) {
            return null;
        }
        Entity nearest = null;
        double bestDistance = coneReach * coneReach;
        Set<Entity> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        for (Entity raw : pool) {
            Entity candidate = unwrap(raw);
            if (candidate == null || !seen.add(candidate) || !eligible(player, candidate)) {
                continue;
            }
            Vec3 anchor = anchorPoint(candidate);
            Vec3 offset = anchor.subtract(start);
            double distance = offset.lengthSqr();
            if (distance >= bestDistance || distance == 0 || look.dot(offset) < CONE_COS * Math.sqrt(distance)) {
                continue;
            }
            if (player.level().clip(new ClipContext(start, anchor, ClipContext.Block.COLLIDER,
                    ClipContext.Fluid.NONE, player)).getType() == HitResult.Type.MISS) {
                nearest = candidate;
                bestDistance = distance;
            }
        }
        return nearest;
    }

    private static Entity selectAnomalousCandidate(Player player, Vec3 start, Iterable<Entity> pool, double reach) {
        if (pool == null) return null;
        Entity nearest = null;
        double bestDistance = Double.MAX_VALUE;
        for (Entity raw : pool) {
            Entity candidate = unwrap(raw);
            if (candidate == null || !eligible(player, candidate) || CombatHooks.isRealPlayer(candidate)) continue;
            if (candidate.getClass().getName().startsWith("net.minecraft.")) continue;
            if (!StealthEscalation.hasAnomalousIdentityOrBounds(candidate)) continue;
            Vec3 anchor = anchorPoint(candidate);
            double dist = anchor == null ? bestDistance : anchor.distanceToSqr(start);
            if (nearest == null || dist < bestDistance) {
                nearest = candidate;
                bestDistance = dist;
            }
        }
        return nearest;
    }

    private static Vec3 anchorPoint(Entity target) {
        AABB box = StealthEscalation.rawEntityBb(target);
        if (box == null || !Double.isFinite(box.minX) || !Double.isFinite(box.minY) || !Double.isFinite(box.minZ)
                || !Double.isFinite(box.maxX) || !Double.isFinite(box.maxY) || !Double.isFinite(box.maxZ)) {
            box = target.getBoundingBox();
        }
        if (box != null && Double.isFinite(box.minX) && Double.isFinite(box.maxX) && box.getSize() > 1.0E-4) {
            return box.getCenter();
        }
        Vec3 pos = StealthEscalation.rawEntityPos(target);
        if (pos == null || !Double.isFinite(pos.x) || !Double.isFinite(pos.y) || !Double.isFinite(pos.z)) {
            pos = target.position();
        }
        return pos.add(0.0, target.getBbHeight() * 0.5, 0.0);
    }

    private static double anchorDistanceSqr(Vec3 origin, Entity target) {
        return Math.min(origin.distanceToSqr(anchorPoint(target)), origin.distanceToSqr(target.position()));
    }

    static boolean eligible(Player actor, Entity rawCandidate) {
        Entity candidate = unwrap(rawCandidate);
        if (candidate == null || candidate == actor || candidate.isSpectator()
                || candidate instanceof ItemEntity || candidate instanceof ExperienceOrb) {
            return false;
        }
        boolean trustedOrPlayer = CombatHooks.isRealPlayer(candidate)
                || StealthEscalation.isTrustedVanillaClass(candidate.getClass());
        if (trustedOrPlayer) {
            if (CombatHooks.isRetired(candidate) || candidate.removalReason != null || candidate.isRemoved()) {
                return false;
            }
        } else {
            boolean stillIndexed = isStillIndexedInLevel(actor, candidate);
            if (!stillIndexed) {
                if (CombatHooks.isRetired(candidate) || candidate.removalReason != null) {
                    return false;
                }
                java.util.UUID rawUuid = StealthEscalation.rawEntityUuid(candidate);
                if (rawUuid != null) {
                    if (candidate.level() instanceof ServerLevel sl && ExecutedTargets.contains(sl, rawUuid)) {
                        return false;
                    }
                    if (actor != null && actor.level() instanceof ServerLevel actorSl
                            && actorSl != candidate.level() && ExecutedTargets.contains(actorSl, rawUuid)) {
                        return false;
                    }
                }
            }
        }
        return actor == null || candidate.getRootVehicle() != actor.getRootVehicle();
    }

    private static boolean isIndexedInServerLevel(ServerLevel sl, Entity candidate, int rawId, java.util.UUID rawUuid) {
        if (sl.getEntity(rawId) == candidate
                || (rawUuid != null && sl.getEntity(rawUuid) == candidate)
                || !EntitySlots.read(sl, candidate, rawId, rawUuid).empty()) {
            return true;
        }
        if (!StealthEscalation.isTrustedVanillaClass(candidate.getClass())) {
            try {
                for (Entity e : sl.getAllEntities()) {
                    if (e == candidate) {
                        return true;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return false;
    }

    private static boolean isStillIndexedInLevel(Player actor, Entity candidate) {
        if (candidate == null) return false;
        int rawId = StealthEscalation.rawEntityId(candidate);
        java.util.UUID rawUuid = StealthEscalation.rawEntityUuid(candidate);
        var level = candidate.level();
        if (level instanceof ServerLevel sl && isIndexedInServerLevel(sl, candidate, rawId, rawUuid)) {
            return true;
        }
        if (actor != null && actor.level() instanceof ServerLevel actorSl && actorSl != level
                && isIndexedInServerLevel(actorSl, candidate, rawId, rawUuid)) {
            return true;
        }
        if (level != null && level.isClientSide()) {
            if (level.getEntity(rawId) == candidate) {
                return true;
            }
            return candidate.levelCallback != null
                    && candidate.levelCallback != net.minecraft.world.level.entity.EntityInLevelCallback.NULL;
        }
        return false;
    }
}
