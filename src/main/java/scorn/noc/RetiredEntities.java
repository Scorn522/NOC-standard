package scorn.noc;

import java.lang.ref.WeakReference;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.world.entity.Entity;

final class RetiredEntities {
    private final ConcurrentHashMap<Key, Boolean> entries = new ConcurrentHashMap<>();

    void add(Entity entity) {
        drain();
        entries.put(new Key(entity), Boolean.TRUE);
    }

    boolean contains(Entity entity) {
        if (entries.isEmpty()) {
            return false;
        }
        drain();
        return entries.containsKey(new Key(entity));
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
        entries.keySet().removeIf(k -> k.get() == null);
    }

    private static final class Key {
        private final WeakReference<Entity> ref;
        private final int identityHash;

        Key(Entity entity) {
            this.ref = new WeakReference<>(entity);
            this.identityHash = System.identityHashCode(entity);
        }

        Entity get() {
            return ref.get();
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
