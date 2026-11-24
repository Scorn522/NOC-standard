package scorn.noc;

import it.unimi.dsi.fastutil.ints.AbstractInt2ObjectMap;
import it.unimi.dsi.fastutil.ints.Int2ObjectFunction;
import it.unimi.dsi.fastutil.ints.Int2ObjectMap;
import it.unimi.dsi.fastutil.ints.IntSet;
import it.unimi.dsi.fastutil.objects.ObjectCollection;
import it.unimi.dsi.fastutil.objects.ObjectSet;
import java.util.AbstractMap;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;
import net.minecraft.util.ClassInstanceMultiMap;
import net.minecraft.core.SectionPos;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.IntFunction;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.level.entity.EntityAccess;

final class LevelWriteGuards {
    private LevelWriteGuards() {}

    static void install(ServerLevel level) {
        requireThread(level);
        var lookup = level.entityManager.visibleEntityStorage;
        var ticks = level.entityTickList;
        var chunkMap = level.getChunkSource().chunkMap;
        if (!(chunkMap.entityMap instanceof IntIndex<?>)) {
            chunkMap.entityMap = new IntIndex<>(level, chunkMap.entityMap, tracked -> tracked.entity);
        }
        var oldActive = ticks.active;
        var oldPassive = ticks.passive;
        lookup.byId = wrap(level, lookup.byId);
        if (!(lookup.byUuid instanceof UuidIndex<?>)) lookup.byUuid = new UuidIndex<>(level, lookup.byUuid);
        ticks.active = wrap(level, oldActive);
        ticks.passive = wrap(level, oldPassive);
        // Only install missing wrappers per tick; initial wrap purges once and RetirementQuarantine cleans up lazily.
        // Vanilla uses identity to decide when it must copy before modifying the active list.
        if (ticks.iterated == oldActive) ticks.iterated = ticks.active;
        else if (ticks.iterated == oldPassive) ticks.iterated = ticks.passive;
    }

    static void uninstall(ServerLevel level) {
        requireThread(level);
        var lookup = level.entityManager.visibleEntityStorage;
        var ticks = level.entityTickList;
        var chunkMap = level.getChunkSource().chunkMap;
        chunkMap.entityMap = raw(chunkMap.entityMap);
        level.entityManager.sectionStorage.getAllChunksWithExistingSections().forEach((long chunk) -> {
            level.entityManager.sectionStorage.getExistingSectionsInChunk(chunk).forEach(section -> {
                section.storage = raw(section.storage);
            });
        });
        lookup.byId = raw(lookup.byId);
        lookup.byUuid = raw(lookup.byUuid);
        ticks.active = raw(ticks.active);
        ticks.passive = raw(ticks.passive);
        if (ticks.iterated != null) ticks.iterated = raw(ticks.iterated);
    }

    private static <V extends EntityAccess> Int2ObjectMap<V> wrap(ServerLevel level, Int2ObjectMap<V> map) {
        return map instanceof IntIndex<?> ? map : new IntIndex<>(level, map, value -> value);
    }

    static <V> Int2ObjectMap<V> raw(Int2ObjectMap<V> map) {
        while (map instanceof IntIndex<V> owned) {
            map = owned.delegate;
        }
        return map;
    }

    static <V extends EntityAccess> Map<UUID, V> raw(Map<UUID, V> map) {
        while (map instanceof UuidIndex<V> owned) {
            map = owned.delegate;
        }
        return map;
    }

    static ClassInstanceMultiMap<Entity> raw(ClassInstanceMultiMap<Entity> storage) {
        while (storage instanceof SectionIndex owned) {
            storage = owned.delegate;
        }
        return storage;
    }

    static Object unwrapAny(Object candidate) {
        Object cur = candidate;
        for (int i = 0; i < 8 && cur != null; i++) {
            if (cur instanceof IntIndex<?> idx) {
                cur = idx.delegate;
            } else if (cur instanceof UuidIndex<?> idx) {
                cur = idx.delegate;
            } else if (cur instanceof SectionIndex idx) {
                cur = idx.delegate;
            } else {
                break;
            }
        }
        return cur;
    }

    private static void requireThread(ServerLevel level) {
        if (!level.getServer().isSameThread()) throw new IllegalStateException("Entity index write off server thread");
    }

    private static boolean rejects(ServerLevel level, EntityAccess value) {
        return value != null && !(value instanceof Player) && level.getServer().overworld() != null
                && ExecutedTargets.get(level).contains(value.getUUID());
    }

    private static final class IntIndex<V> extends AbstractInt2ObjectMap<V> {
        private final ServerLevel level;
        private final Int2ObjectMap<V> delegate;

        private final Function<V, EntityAccess> entity;

        IntIndex(ServerLevel level, Int2ObjectMap<V> delegate, Function<V, EntityAccess> entity) {
            this.level = level;
            this.delegate = delegate;
            this.entity = entity;
            purge();
        }

        private boolean rejectsValue(V value) {
            return value != null && rejects(level, entity.apply(value));
        }

        void purge() {
            delegate.int2ObjectEntrySet().removeIf(entry -> rejectsValue(entry.getValue()));
        }

        @Override public int size() { return delegate.size(); }
        @Override public V get(int key) {
            V value = delegate.get(key);
            if (value != null && rejectsValue(value)) {
                if (level.getServer().isSameThread()) delegate.remove(key);
                return null;
            }
            return value;
        }
        @Override public boolean containsKey(int key) { return delegate.containsKey(key); }
        @Override public boolean containsValue(Object value) { return delegate.containsValue(value); }
        @Override public V remove(int key) { requireThread(level); return delegate.remove(key); }
        @Override public void clear() { requireThread(level); delegate.clear(); }
        @Override public V defaultReturnValue() { return delegate.defaultReturnValue(); }
        @Override public void defaultReturnValue(V value) { requireThread(level); delegate.defaultReturnValue(value); }
        @Override public ObjectSet<Int2ObjectMap.Entry<V>> int2ObjectEntrySet() { return delegate.int2ObjectEntrySet(); }
        @Override public IntSet keySet() { return delegate.keySet(); }
        @Override public ObjectCollection<V> values() { return delegate.values(); }

        @Override public V put(int key, V value) {
            requireThread(level);
            return rejectsValue(value) ? delegate.get(key) : delegate.put(key, value);
        }

        @Override public void putAll(Map<? extends Integer, ? extends V> entries) {
            requireThread(level);
            entries.forEach((key, value) -> put(key.intValue(), value));
        }

        @Override public V computeIfAbsent(int key, IntFunction<? extends V> create) {
            requireThread(level);
            Objects.requireNonNull(create);
            if (delegate.containsKey(key)) return delegate.get(key);
            return insertComputed(key, create.apply(key));
        }

        @Override public V computeIfAbsent(int key, Int2ObjectFunction<? extends V> create) {
            requireThread(level);
            Objects.requireNonNull(create);
            if (delegate.containsKey(key)) return delegate.get(key);
            return create.containsKey(key) ? insertComputed(key, create.get(key)) : defaultReturnValue();
        }

        private V insertComputed(int key, V value) {
            if (rejectsValue(value)) return defaultReturnValue();
            delegate.put(key, value);
            return value;
        }

        @Override public V computeIfAbsent(Integer key, Function<? super Integer, ? extends V> create) {
            requireThread(level);
            Objects.requireNonNull(create);
            V current = get((Object) key);
            if (current != null) return current;
            V value = create.apply(key);
            if (value == null || rejectsValue(value)) return null;
            delegate.put(key.intValue(), value);
            return value;
        }
    }

    static void installSections(ServerLevel level) {
        requireThread(level);
        level.entityManager.sectionStorage.getAllChunksWithExistingSections().forEach((long chunk) -> {
            level.entityManager.sectionStorage.getExistingSectionsInChunk(chunk).forEach(section -> {
                if (!(section.storage instanceof SectionIndex)) section.storage = new SectionIndex(level, section.storage);
            });
        });
    }

    static void prepareSection(ServerLevel level, Entity entity) {
        requireThread(level);
        var section = level.entityManager.sectionStorage.getOrCreateSection(SectionPos.asLong(entity.blockPosition()));
        if (!(section.storage instanceof SectionIndex)) section.storage = new SectionIndex(level, section.storage);
    }

    private static final class SectionIndex extends ClassInstanceMultiMap<Entity> {
        private final ServerLevel level;
        private final ClassInstanceMultiMap<Entity> delegate;

        SectionIndex(ServerLevel level, ClassInstanceMultiMap<Entity> delegate) {
            super(Entity.class);
            this.level = level;
            this.delegate = delegate;
            // Native slot inspection and spatial queries must see the original storage.
            this.allInstances = delegate.allInstances;
            this.byClass = delegate.byClass;
        }

        @Override public boolean add(Entity value) {
            requireThread(level);
            return !rejects(level, value) && delegate.add(value);
        }
        @Override public boolean remove(Object value) { requireThread(level); return delegate.remove(value); }
        @Override public boolean contains(Object value) { return delegate.contains(value); }
        @Override public Iterator<Entity> iterator() { return delegate.iterator(); }
        @Override public List<Entity> getAllInstances() { return delegate.getAllInstances(); }
        @Override public <S> Collection<S> find(Class<S> type) { return delegate.find(type); }
        @Override public int size() { return delegate.size(); }
    }

    private static final class UuidIndex<V extends EntityAccess> extends AbstractMap<UUID, V> {
        private final ServerLevel level;
        private final Map<UUID, V> delegate;

        UuidIndex(ServerLevel level, Map<UUID, V> delegate) {
            this.level = level;
            this.delegate = delegate;
            purge();
        }

        void purge() {
            delegate.entrySet().removeIf(entry -> rejects(level, entry.getValue()));
        }

        @Override public Set<Map.Entry<UUID, V>> entrySet() {
            return new java.util.AbstractSet<>() {
                @Override public Iterator<Map.Entry<UUID, V>> iterator() {
                    Iterator<Map.Entry<UUID, V>> it = delegate.entrySet().iterator();
                    return new Iterator<>() {
                        @Override public boolean hasNext() { return it.hasNext(); }
                        @Override public Map.Entry<UUID, V> next() { return it.next(); }
                        @Override public void remove() { requireThread(level); it.remove(); }
                    };
                }
                @Override public int size() { return delegate.size(); }
                @Override public void clear() { requireThread(level); delegate.clear(); }
                @Override public boolean remove(Object o) { requireThread(level); return delegate.entrySet().remove(o); }
            };
        }
        @Override public int size() { return delegate.size(); }
        @Override public boolean containsKey(Object key) { return delegate.containsKey(key); }
        @Override public V get(Object key) {
            V value = delegate.get(key);
            if (value != null && rejects(level, value)) {
                if (level.getServer().isSameThread()) delegate.remove(key);
                return null;
            }
            return value;
        }
        @Override public V remove(Object key) { requireThread(level); return delegate.remove(key); }
        @Override public void clear() { requireThread(level); delegate.clear(); }

        @Override public V put(UUID key, V value) {
            requireThread(level);
            return rejects(level, value) ? delegate.get(key) : delegate.put(key, value);
        }

        @Override public V computeIfAbsent(UUID key, Function<? super UUID, ? extends V> create) {
            requireThread(level);
            Objects.requireNonNull(create);
            return delegate.computeIfAbsent(key, k -> {
                V value = create.apply(k);
                return rejects(level, value) ? null : value;
            });
        }
    }
}
