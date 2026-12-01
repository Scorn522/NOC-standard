package scorn.noc;

import java.util.UUID;
import net.minecraft.core.BlockPos;
import net.minecraft.core.SectionPos;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.phys.Vec3;

final class EntitySlots {
    private EntitySlots() {}

    static State read(ServerLevel level, Entity target, int id, UUID uuid) {
        var lookup = level.entityManager.visibleEntityStorage;
        var ticks = level.entityTickList;
        var byIdMap = LevelWriteGuards.raw(lookup.byId);
        var byUuidMap = LevelWriteGuards.raw(lookup.byUuid);
        var activeMap = LevelWriteGuards.raw(ticks.active);
        var entityMap = LevelWriteGuards.raw(level.getChunkSource().chunkMap.entityMap);
        var tracker = entityMap.get(id);
        Vec3 rawPos = StealthEscalation.rawEntityPos(target);
        BlockPos bp = rawPos != null && Double.isFinite(rawPos.x) && Double.isFinite(rawPos.y) && Double.isFinite(rawPos.z)
                ? BlockPos.containing(rawPos)
                : target.blockPosition();
        var section = bp == null ? null : level.entityManager.sectionStorage.getSection(SectionPos.asLong(bp));
        boolean idHit = byIdMap.get(id) == target || LevelWriteGuards.containsIntMapIdentity(byIdMap, target);
        boolean uuidHit = byUuidMap.get(uuid) == target || LevelWriteGuards.containsUuidMapIdentity(byUuidMap, target);
        boolean tickHit = activeMap.get(id) == target || LevelWriteGuards.containsIntMapIdentity(activeMap, target);
        boolean trackHit = (tracker != null && tracker.entity == target)
                || LevelWriteGuards.containsTrackedIdentity(entityMap, target);
        boolean sectionHit = section != null && section.getEntities().anyMatch(entity -> entity == target);
        if (!sectionHit) {
            for (long chunkKey : level.entityManager.sectionStorage.getAllChunksWithExistingSections().toLongArray()) {
                for (var sec : level.entityManager.sectionStorage.getExistingSectionsInChunk(chunkKey).toList()) {
                    if (sec.getEntities().anyMatch(entity -> entity == target)) {
                        sectionHit = true;
                        break;
                    }
                }
                if (sectionHit) break;
            }
        }
        return new State(idHit, uuidHit, tickHit, trackHit, sectionHit);
    }

    static void detachStaleSlots(ServerLevel level, Entity target, int id, UUID uuid) {
        CombatKernel.detachStaleSlots(level, target, id, uuid);
    }

    record State(boolean id, boolean uuid, boolean ticking, boolean tracking, boolean section) {
        boolean indexed() {
            return id || uuid;
        }

        boolean empty() {
            return !indexed() && !ticking && !tracking && !section;
        }
    }
}
