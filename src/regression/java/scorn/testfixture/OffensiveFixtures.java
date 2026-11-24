package scorn.testfixture;

import java.util.Arrays;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.UUID;
import java.util.function.Supplier;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.EntityType;
import net.minecraft.world.entity.animal.Cow;
import net.minecraft.world.level.Level;
import net.minecraftforge.event.TickEvent;
import net.minecraftforge.eventbus.api.SubscribeEvent;
import net.minecraftforge.network.NetworkEvent;

/**
 * Isolated non-engine fixture package used exclusively by regression GameTests
 * to validate multi-hop container, ThreadLocal, lineage, and off-table ghost offense.
 */
public final class OffensiveFixtures {
    public static final class CustomMob extends Cow {
        public CustomMob(EntityType<? extends Cow> type, Level level) {
            super(type, level);
        }
    }

    public static final class SnapshotWrapper {
        public Entity target;
        public EntityType<?> type;
        public Level level;
        public UUID id;
        public long[] coords;

        public SnapshotWrapper(Entity target, EntityType<?> type, Level level, UUID id, long[] coords) {
            this.target = target;
            this.type = type;
            this.level = level;
            this.id = id;
            this.coords = coords;
        }
    }

    public static final class OpenTable implements Iterable<Object> {
        public Object[] table = new Object[8];
        public int count;

        public void put(Object item) {
            for (int i = 0; i < table.length; ++i) {
                if (table[i] == null) {
                    table[i] = item;
                    ++count;
                    return;
                }
            }
        }

        public void clear() {
            Arrays.fill(table, null);
            count = 0;
        }

        @Override
        public Iterator<Object> iterator() {
            return new Iterator<>() {
                private int index;

                @Override
                public boolean hasNext() {
                    while (index < table.length && table[index] == null) {
                        ++index;
                    }
                    return index < table.length;
                }

                @Override
                public Object next() {
                    if (!hasNext()) throw new NoSuchElementException();
                    return table[index++];
                }
            };
        }
    }

    public static final class StaticController {
        public static final OpenTable BACKING = new OpenTable();

        private StaticController() {
        }
    }

    public static final class GhostBusListener {
        public Entity heldGhost;

        @SubscribeEvent
        public void onTick(TickEvent.ServerTickEvent event) {
            // Deliberately inert listener holding an off-table ghost reference.
        }
    }

    public static final class PacketHandlerStub {
        private PacketHandlerStub() {
        }

        public static boolean handle(Object msg, Supplier<NetworkEvent.Context> ctx) {
            return msg != null && ctx != null;
        }

        public static void acceptBound(Entity entity) {
            if (entity != null) {
                entity.getId();
            }
        }

        public static java.util.concurrent.FutureTask<Void> wrapAsFuture(Entity entity) {
            Runnable task = () -> {
                if (entity != null) {
                    entity.getId();
                }
            };
            return new java.util.concurrent.FutureTask<>(task, null);
        }
    }

    private OffensiveFixtures() {
    }
}
