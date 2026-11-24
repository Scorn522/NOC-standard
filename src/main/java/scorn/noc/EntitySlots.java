package scorn.noc;

import java.util.UUID;
import net.minecraft.core.SectionPos;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.world.entity.Entity;

final class EntitySlots {
    private EntitySlots() {}

    static State read(ServerLevel level, Entity target, int id, UUID uuid) {
        var lookup = level.entityManager.visibleEntityStorage;
        var ticks = level.entityTickList;
        var tracker = LevelWriteGuards.raw(level.getChunkSource().chunkMap.entityMap).get(id);
        var pos = target.blockPosition();
        var section = pos == null ? null : level.entityManager.sectionStorage.getSection(SectionPos.asLong(pos));
        return new State(
                LevelWriteGuards.raw(lookup.byId).get(id) == target,
                LevelWriteGuards.raw(lookup.byUuid).get(uuid) == target,
                LevelWriteGuards.raw(ticks.active).get(id) == target,
                tracker != null && tracker.entity == target,
                section != null && section.getEntities().anyMatch(entity -> entity == target));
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
