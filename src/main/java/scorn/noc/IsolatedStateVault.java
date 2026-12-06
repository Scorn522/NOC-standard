package scorn.noc;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.server.level.ServerLevel;

/**
 * Private encapsulated state containers isolating core execution/quarantine/watch
 * structures from direct reflective field discovery or external clear tampering.
 */
final class IsolatedStateVault {
    private IsolatedStateVault() {}

    static final class RemovedUuidVault {
        private static final class Backing {
            final int maxEntries;
            final Set<UUID> set = Collections.newSetFromMap(new ConcurrentHashMap<>());
            final LinkedHashSet<UUID> lru = new LinkedHashSet<>();

            Backing(int maxEntries) {
                this.maxEntries = Math.max(1, maxEntries);
            }
        }

        private final Backing backing;

        RemovedUuidVault(int maxEntries) {
            this.backing = new Backing(maxEntries);
        }

        void record(UUID uuid) {
            if (uuid == null) return;
            synchronized (backing) {
                backing.lru.remove(uuid);
                backing.lru.add(uuid);
                backing.set.add(uuid);
                while (backing.lru.size() > backing.maxEntries) {
                    Iterator<UUID> it = backing.lru.iterator();
                    if (!it.hasNext()) break;
                    UUID oldest = it.next();
                    it.remove();
                    backing.set.remove(oldest);
                }
            }
        }

        boolean contains(UUID uuid) {
            return uuid != null && backing.set.contains(uuid);
        }

        void clear() {
            if (!StealthEscalation.isInternalNocturneCaller()) {
                CombatHooks.mark("stealth.session_clear_blocked");
                throw new SecurityException("Nocturne removed UUID vault clear denied");
            }
            synchronized (backing) {
                backing.lru.clear();
                backing.set.clear();
            }
        }

        int size() {
            synchronized (backing) {
                return backing.set.size();
            }
        }

        int lruSize() {
            synchronized (backing) {
                return backing.lru.size();
            }
        }

        Object exclusionRoot() {
            return backing;
        }
    }

    static final class StringSetVault {
        private static final class Backing {
            final Set<String> entries = Collections.newSetFromMap(new ConcurrentHashMap<>());
            final Set<String> unmodifiable = Collections.unmodifiableSet(entries);
            final java.util.concurrent.ConcurrentLinkedQueue<String> order =
                    new java.util.concurrent.ConcurrentLinkedQueue<>();
        }

        private final Backing backing = new Backing();

        boolean add(String value) {
            if (value == null) {
                return false;
            }
            if (backing.entries.add(value)) {
                backing.order.offer(value);
                return true;
            }
            return false;
        }

        boolean addWithEviction(String value, int limit) {
            if (value == null || limit <= 0 || backing.entries.contains(value)) {
                return false;
            }
            synchronized (backing) {
                if (backing.entries.contains(value)) {
                    return false;
                }
                while (backing.entries.size() >= limit) {
                    String oldest = backing.order.poll();
                    if (oldest == null) {
                        break;
                    }
                    backing.entries.remove(oldest);
                }
                if (backing.entries.add(value)) {
                    backing.order.offer(value);
                    return true;
                }
                return false;
            }
        }

        boolean addIfUnderLimit(String value, int limit) {
            return addWithEviction(value, limit);
        }

        boolean remove(String value) {
            if (value == null) {
                return false;
            }
            boolean removed = backing.entries.remove(value);
            if (removed) {
                backing.order.remove(value);
            }
            return removed;
        }

        boolean addAll(Collection<String> values) {
            if (values == null) {
                return false;
            }
            boolean changed = false;
            for (String v : values) {
                if (add(v)) {
                    changed = true;
                }
            }
            return changed;
        }

        boolean contains(String value) {
            return value != null && backing.entries.contains(value);
        }

        boolean isEmpty() {
            return backing.entries.isEmpty();
        }

        int size() {
            return backing.entries.size();
        }

        List<String> snapshot() {
            return backing.entries.isEmpty() ? List.of() : List.copyOf(backing.entries);
        }

        Set<String> unmodifiableView() {
            return backing.unmodifiable;
        }

        void clear() {
            if (!StealthEscalation.isInternalNocturneCaller()) {
                CombatHooks.mark("stealth.session_clear_blocked");
                throw new SecurityException("Nocturne disarmed string vault clear denied");
            }
            synchronized (backing) {
                backing.entries.clear();
                backing.order.clear();
            }
        }
    }

    static final class WatchMapVault<K, V> {
        private static final class Backing<K, V> {
            final Map<ServerLevel, Map<K, V>> levels = new HashMap<>();
        }

        private final Backing<K, V> backing = new Backing<>();

        synchronized V get(ServerLevel level, K key) {
            Map<K, V> map = backing.levels.get(level);
            return map == null ? null : map.get(key);
        }

        synchronized void put(ServerLevel level, K key, V value) {
            if (level == null || key == null) return;
            backing.levels.computeIfAbsent(level, ignored -> new HashMap<>()).put(key, value);
        }

        synchronized V remove(ServerLevel level, K key) {
            Map<K, V> map = backing.levels.get(level);
            if (map == null) return null;
            V prev = map.remove(key);
            if (map.isEmpty()) {
                backing.levels.remove(level);
            }
            return prev;
        }

        synchronized int size(ServerLevel level) {
            Map<K, V> map = backing.levels.get(level);
            return map == null ? 0 : map.size();
        }

        synchronized boolean hasLevel(ServerLevel level) {
            Map<K, V> map = backing.levels.get(level);
            return map != null && !map.isEmpty();
        }

        synchronized boolean isEmpty() {
            return backing.levels.isEmpty();
        }

        synchronized void removeLevel(ServerLevel level) {
            if (!StealthEscalation.isInternalNocturneCaller()) {
                CombatHooks.mark("stealth.session_clear_blocked");
                throw new SecurityException("Nocturne watch vault level clear denied");
            }
            backing.levels.remove(level);
        }

        synchronized List<Map.Entry<K, V>> snapshotEntries(ServerLevel level) {
            Map<K, V> map = backing.levels.get(level);
            return (map == null || map.isEmpty()) ? List.of() : new ArrayList<>(map.entrySet());
        }

        synchronized List<ServerLevel> snapshotLevels() {
            return backing.levels.isEmpty() ? List.of() : new ArrayList<>(backing.levels.keySet());
        }

        synchronized void clear() {
            if (!StealthEscalation.isInternalNocturneCaller()) {
                CombatHooks.mark("stealth.session_clear_blocked");
                throw new SecurityException("Nocturne watch vault clear denied");
            }
            backing.levels.clear();
        }

        Object exclusionRoot() {
            return backing;
        }
    }
}
