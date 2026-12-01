package scorn.noc;

import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.world.entity.Entity;

final class RetiredEntities {
    private final ReferenceQueue<Entity> collected = new ReferenceQueue<>();
    private final ConcurrentHashMap<Key, Boolean> entries = new ConcurrentHashMap<>();

    void add(Entity entity) {
        drain();
        entries.put(new Key(entity, collected), Boolean.TRUE);
    }

    boolean contains(Entity entity) {
        if (entries.isEmpty()) {
            return false;
        }
        drain();
        return entries.containsKey(new Key(entity, null));
    }

    boolean isEmpty() {
        drain();
        return entries.isEmpty();
    }

    void forEachLive(java.util.function.Consumer<Entity> action) {
        if (entries.isEmpty() || action == null) {
            return;
        }
        drain();
        for (Key key : entries.keySet()) {
            Entity entity = key.get();
            if (entity != null) {
                action.accept(entity);
            }
        }
    }

    private void drain() {
        Key expired;
        while ((expired = (Key) collected.poll()) != null) {
            entries.remove(expired);
        }
    }

    private static final class Key extends WeakReference<Entity> {
        private final int identityHash;

        Key(Entity entity, ReferenceQueue<Entity> queue) {
            super(entity, queue);
            identityHash = System.identityHashCode(entity);
        }

        @Override
        public int hashCode() {
            return identityHash;
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            Entity entity = get();
            return entity != null && other instanceof Key key && entity == key.get();
        }
    }
}
