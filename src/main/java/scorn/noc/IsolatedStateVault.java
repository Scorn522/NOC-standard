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

        private final HiddenStateCarrier<Backing> carrier;

        RemovedUuidVault(int maxEntries) {
            this(maxEntries, false);
        }

        RemovedUuidVault(int maxEntries, boolean strong) {
            Backing init = new Backing(maxEntries);
            this.carrier = strong ? HiddenStateCarrier.ofStrong(init) : HiddenStateCarrier.ofWeak(init);
        }

        private Backing backing() {
            return carrier.get();
        }

        boolean isHiddenBacked() {
            return carrier.isHiddenBacked();
        }

        void record(UUID uuid) {
            if (uuid == null) return;
            Backing b = backing();
            synchronized (b) {
                b.lru.remove(uuid);
                b.lru.add(uuid);
                b.set.add(uuid);
                while (b.lru.size() > b.maxEntries) {
                    Iterator<UUID> it = b.lru.iterator();
                    if (!it.hasNext()) break;
                    UUID oldest = it.next();
                    it.remove();
                    b.set.remove(oldest);
                }
            }
        }

        boolean contains(UUID uuid) {
            return uuid != null && backing().set.contains(uuid);
        }

        void clear() {
            if (!StealthEscalation.isInternalNocturneCaller()) {
                CombatHooks.mark("stealth.session_clear_blocked");
                throw new SecurityException("Nocturne removed UUID vault clear denied");
            }
            Backing b = backing();
            synchronized (b) {
                b.lru.clear();
                b.set.clear();
            }
        }

        int size() {
            Backing b = backing();
            synchronized (b) {
                return b.set.size();
            }
        }

        int lruSize() {
            Backing b = backing();
            synchronized (b) {
                return b.lru.size();
            }
        }

        Object exclusionRoot() {
            return backing();
        }
    }

    static final class StringSetVault {
        private static final class Backing {
            final Set<String> entries = Collections.newSetFromMap(new ConcurrentHashMap<>());
            final Set<String> pinned = Collections.newSetFromMap(new ConcurrentHashMap<>());
            final Set<String> unmodifiable = Collections.unmodifiableSet(entries);
            final java.util.concurrent.ConcurrentLinkedQueue<String> order =
                    new java.util.concurrent.ConcurrentLinkedQueue<>();
        }

        private final HiddenStateCarrier<Backing> carrier;

        StringSetVault() {
            this(false);
        }

        StringSetVault(boolean strong) {
            Backing init = new Backing();
            this.carrier = strong ? HiddenStateCarrier.ofStrong(init) : HiddenStateCarrier.ofWeak(init);
        }

        private Backing backing() {
            return carrier.get();
        }

        boolean isHiddenBacked() {
            return carrier.isHiddenBacked();
        }

        boolean add(String value) {
            if (value == null) {
                return false;
            }
            Backing b = backing();
            if (b.entries.add(value)) {
                b.order.offer(value);
                return true;
            }
            return false;
        }

        boolean addWithEviction(String value, int limit) {
            if (value == null || limit <= 0) {
                return false;
            }
            Backing b = backing();
            if (b.entries.contains(value)) {
                return false;
            }
            synchronized (b) {
                if (b.entries.contains(value)) {
                    return false;
                }
                while ((b.entries.size() - b.pinned.size()) >= limit) {
                    String oldest = b.order.poll();
                    if (oldest == null) {
                        break;
                    }
                    if (b.pinned.contains(oldest)) {
                        continue;
                    }
                    b.entries.remove(oldest);
                }
                if (b.entries.add(value)) {
                    b.order.offer(value);
                    return true;
                }
                return false;
            }
        }

        boolean pin(String value, int pinnedLimit) {
            if (value == null || pinnedLimit <= 0) {
                return false;
            }
            Backing b = backing();
            synchronized (b) {
                if (b.pinned.contains(value)) {
                    return false;
                }
                if (b.pinned.size() >= pinnedLimit) {
                    if (b.entries.contains(value)) {
                        return false;
                    }
                    return addWithEviction(value, Math.max(128, pinnedLimit));
                }
                b.pinned.add(value);
                if (b.entries.add(value)) {
                    return true;
                }
                b.order.remove(value);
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
            Backing b = backing();
            b.pinned.remove(value);
            boolean removed = b.entries.remove(value);
            if (removed) {
                b.order.remove(value);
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
            return value != null && backing().entries.contains(value);
        }

        boolean isEmpty() {
            return backing().entries.isEmpty();
        }

        int size() {
            return backing().entries.size();
        }

        List<String> snapshot() {
            Backing b = backing();
            return b.entries.isEmpty() ? List.of() : List.copyOf(b.entries);
        }

        Set<String> unmodifiableView() {
            return backing().unmodifiable;
        }

        void clear() {
            if (!StealthEscalation.isInternalNocturneCaller()) {
                CombatHooks.mark("stealth.session_clear_blocked");
                throw new SecurityException("Nocturne disarmed string vault clear denied");
            }
            Backing b = backing();
            synchronized (b) {
                b.entries.clear();
                b.pinned.clear();
                b.order.clear();
            }
        }
    }

    static final class WatchMapVault<K, V> {
        private static final class Backing<K, V> {
            final Map<ServerLevel, Map<K, V>> levels = new HashMap<>();
        }

        private final HiddenStateCarrier<Backing<K, V>> carrier;

        WatchMapVault() {
            this(false);
        }

        WatchMapVault(boolean strong) {
            Backing<K, V> init = new Backing<>();
            this.carrier = strong ? HiddenStateCarrier.ofStrong(init) : HiddenStateCarrier.ofWeak(init);
        }

        private Backing<K, V> backing() {
            return carrier.get();
        }

        boolean isHiddenBacked() {
            return carrier.isHiddenBacked();
        }

        synchronized V get(ServerLevel level, K key) {
            Map<K, V> map = backing().levels.get(level);
            return map == null ? null : map.get(key);
        }

        synchronized void put(ServerLevel level, K key, V value) {
            if (level == null || key == null) return;
            backing().levels.computeIfAbsent(level, ignored -> new HashMap<>()).put(key, value);
        }

        synchronized V remove(ServerLevel level, K key) {
            Backing<K, V> b = backing();
            Map<K, V> map = b.levels.get(level);
            if (map == null) return null;
            V prev = map.remove(key);
            if (map.isEmpty()) {
                b.levels.remove(level);
            }
            return prev;
        }

        synchronized int size(ServerLevel level) {
            Map<K, V> map = backing().levels.get(level);
            return map == null ? 0 : map.size();
        }

        synchronized boolean hasLevel(ServerLevel level) {
            Map<K, V> map = backing().levels.get(level);
            return map != null && !map.isEmpty();
        }

        synchronized boolean isEmpty() {
            return backing().levels.isEmpty();
        }

        synchronized void removeLevel(ServerLevel level) {
            if (!StealthEscalation.isInternalNocturneCaller()) {
                CombatHooks.mark("stealth.session_clear_blocked");
                throw new SecurityException("Nocturne watch vault level clear denied");
            }
            backing().levels.remove(level);
        }

        synchronized List<Map.Entry<K, V>> snapshotEntries(ServerLevel level) {
            Map<K, V> map = backing().levels.get(level);
            return (map == null || map.isEmpty()) ? List.of() : new ArrayList<>(map.entrySet());
        }

        synchronized List<ServerLevel> snapshotLevels() {
            Backing<K, V> b = backing();
            return b.levels.isEmpty() ? List.of() : new ArrayList<>(b.levels.keySet());
        }

        synchronized void clear() {
            if (!StealthEscalation.isInternalNocturneCaller()) {
                CombatHooks.mark("stealth.session_clear_blocked");
                throw new SecurityException("Nocturne watch vault clear denied");
            }
            backing().levels.clear();
        }

        Object exclusionRoot() {
            return backing();
        }
    }
}
