package scorn.noc;

import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Set;
import java.util.Spliterator;
import java.util.Spliterators;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.level.entity.EntityInLevelCallback;
import net.minecraft.world.phys.AABB;
import net.minecraft.world.phys.Vec3;

/**
 * Inert dead decoy entities and blackhole Collection/Map replacements for third-party static holders.
 * Satisfies non-null / non-empty checks in external respawn pollers while holding zero live world
 * references and silently swallowing re-insertion attempts.
 */
final class HoneypotDecoy {
    private static final int MAX_DECOY_CACHE = 128;
    private static final ConcurrentHashMap<Class<?>, Object> DECOY_CACHE = new ConcurrentHashMap<>();
    private static final Set<Object> ACTIVE_DECOYS =
            Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private static volatile Class<?> syntheticTestTargetClass;

    private HoneypotDecoy() {}

    static void setSyntheticTestTargetForTest(Class<?> cls) {
        syntheticTestTargetClass = cls;
    }

    interface BlackholeContainer {}

    static boolean isDecoy(Object obj) {
        return obj != null && ACTIVE_DECOYS.contains(obj);
    }

    static boolean isBlackholeContainer(Object obj) {
        return obj instanceof BlackholeContainer;
    }

    static Object getOrCreateDecoy(Object original, Class<?> requiredAssignableType, Class<?> targetEntityCls) {
        if (original == null || isDecoy(original)) {
            return original;
        }
        if (!isEligibleHostileTarget(original, targetEntityCls)) {
            return null;
        }
        Class<?> rawCls = original.getClass();
        Class<?> baseCls = rawCls.isHidden() ? rawCls.getSuperclass() : rawCls;
        if (baseCls == null || baseCls == Object.class || baseCls.isPrimitive() || baseCls.isArray()
                || baseCls.isInterface() || Modifier.isAbstract(baseCls.getModifiers())
                || Player.class.isAssignableFrom(baseCls)
                || StealthReflection.isTrustedVanillaClass(baseCls)
                || StealthReflection.isSystemOrEngineClass(baseCls)) {
            return null;
        }
        if (requiredAssignableType != null && !requiredAssignableType.isAssignableFrom(baseCls)) {
            return null;
        }
        Object decoy = DECOY_CACHE.get(baseCls);
        if (decoy == null) {
            decoy = createInertDecoy(baseCls);
            if (decoy == null) {
                return null;
            }
            if (DECOY_CACHE.size() >= MAX_DECOY_CACHE) {
                var it = DECOY_CACHE.keySet().iterator();
                if (it.hasNext()) {
                    Object removed = DECOY_CACHE.remove(it.next());
                    if (removed != null) {
                        ACTIVE_DECOYS.remove(removed);
                    }
                }
            }
            Object existing = DECOY_CACHE.putIfAbsent(baseCls, decoy);
            if (existing != null) {
                decoy = existing;
            } else {
                ACTIVE_DECOYS.add(decoy);
                CombatHooks.mark("stealth.honeypot_decoy_planted");
            }
        }
        if (requiredAssignableType != null && !requiredAssignableType.isInstance(decoy)) {
            return null;
        }
        return decoy;
    }

    private static boolean isEligibleHostileTarget(Object obj, Class<?> targetEntityCls) {
        if (obj == null || CombatHooks.isRealPlayer(obj)) {
            return false;
        }
        if (obj instanceof Entity && !StealthReflection.isTrustedVanillaClass(obj.getClass())) {
            return true;
        }
        Class<?> testCls = syntheticTestTargetClass;
        return testCls != null && testCls.isInstance(obj);
    }

    private static Object createInertDecoy(Class<?> baseCls) {
        Class<?> shell = KlassShadow.getOrBuildShell(baseCls);
        if (shell == null) {
            return null;
        }
        Object decoy;
        if (!Modifier.isFinal(baseCls.getModifiers())) {
            decoy = StealthReflection.allocateShellInstance(shell);
        } else {
            decoy = StealthReflection.allocateShellInstance(baseCls);
            if (decoy != null && !KlassShadow.shadowInstance(decoy)) {
                return null;
            }
        }
        if (decoy == null || !baseCls.isInstance(decoy)) {
            return null;
        }
        if (decoy instanceof Entity decoyEntity) {
            NativeBridge.forceEntityRemoved(decoyEntity, Entity.RemovalReason.DISCARDED, EntityInLevelCallback.NULL);
            StealthEscalation.writeField(decoyEntity, "f_19853_", "level", null);
            StealthEscalation.writeIntField(decoyEntity, "f_19848_", "id", -1);
            StealthEscalation.writeField(decoyEntity, "f_19820_", "uuid",
                    new UUID(0L, System.nanoTime() ^ System.identityHashCode(decoy)));
            StealthEscalation.writeField(decoyEntity, "f_19828_", "bb",
                    new AABB(0.0, -1.0E9, 0.0, 0.0, -1.0E9, 0.0));
            StealthEscalation.writeField(decoyEntity, "f_19825_", "position", new Vec3(0.0, -1.0E9, 0.0));
            CombatHooks.publishRetirement(decoyEntity);
        }
        return decoy;
    }

    static Object buildBlackholeReplacementIfHostile(Object container, Class<?> declaredFieldType,
                                                     Class<?> targetEntityCls) {
        if (container == null || isBlackholeContainer(container) || declaredFieldType == null) {
            return null;
        }
        Object firstHostile = null;
        Object associatedKey = null;
        if (container instanceof Collection<?> col) {
            try {
                int scanned = 0;
                for (Object item : col) {
                    if (++scanned > 4096) break;
                    if (item != null && !isDecoy(item) && isEligibleHostileTarget(item, targetEntityCls)) {
                        firstHostile = item;
                        break;
                    }
                }
            } catch (Throwable ignored) {
            }
            if (firstHostile == null) {
                return null;
            }
            Object decoy = getOrCreateDecoy(firstHostile, null, targetEntityCls);
            if (decoy == null) {
                return null;
            }
            Object replacement = null;
            if (declaredFieldType.isAssignableFrom(BlackholeList.class)
                    && (container instanceof List<?> || List.class.isAssignableFrom(declaredFieldType)
                            || ArrayList.class.isAssignableFrom(declaredFieldType))) {
                replacement = new BlackholeList(decoy);
            } else if (declaredFieldType.isAssignableFrom(BlackholeSet.class)
                    && (container instanceof Set<?> || Set.class.isAssignableFrom(declaredFieldType)
                            || HashSet.class.isAssignableFrom(declaredFieldType))) {
                replacement = new BlackholeSet(decoy);
            } else if (declaredFieldType.isAssignableFrom(BlackholeList.class)) {
                replacement = new BlackholeList(decoy);
            } else if (declaredFieldType.isAssignableFrom(BlackholeSet.class)) {
                replacement = new BlackholeSet(decoy);
            }
            if (replacement != null) {
                CombatHooks.mark("stealth.blackhole_container_installed");
            }
            return replacement;
        }
        if (container instanceof Map<?, ?> map) {
            boolean keyIsHostile = false;
            try {
                int scanned = 0;
                for (Map.Entry<?, ?> entry : map.entrySet()) {
                    if (++scanned > 4096) break;
                    Object k = entry.getKey();
                    Object v = entry.getValue();
                    if (v != null && !isDecoy(v) && isEligibleHostileTarget(v, targetEntityCls)) {
                        firstHostile = v;
                        associatedKey = k;
                        break;
                    }
                    if (k != null && !isDecoy(k) && isEligibleHostileTarget(k, targetEntityCls)) {
                        firstHostile = k;
                        associatedKey = null;
                        keyIsHostile = true;
                        break;
                    }
                }
            } catch (Throwable ignored) {
            }
            if (firstHostile == null) {
                return null;
            }
            Object decoy = getOrCreateDecoy(firstHostile, null, targetEntityCls);
            if (decoy == null) {
                return null;
            }
            Object decoyKey = keyIsHostile ? decoy : (associatedKey != null ? associatedKey : decoy);
            Object decoyVal = keyIsHostile ? decoy : decoy;
            Object replacement = null;
            if (ConcurrentHashMap.class.isAssignableFrom(declaredFieldType)
                    && declaredFieldType.isAssignableFrom(BlackholeConcurrentMap.class)) {
                replacement = new BlackholeConcurrentMap(decoyKey, decoyVal);
            } else if (declaredFieldType.isAssignableFrom(BlackholeMap.class)) {
                replacement = new BlackholeMap(decoyKey, decoyVal);
            } else if (declaredFieldType.isAssignableFrom(BlackholeConcurrentMap.class)) {
                replacement = new BlackholeConcurrentMap(decoyKey, decoyVal);
            }
            if (replacement != null) {
                CombatHooks.mark("stealth.blackhole_container_installed");
            }
            return replacement;
        }
        return null;
    }

    static final class BlackholeList extends ArrayList<Object> implements BlackholeContainer {
        private final Object decoy;

        BlackholeList(Object decoy) {
            super(0);
            this.decoy = decoy;
        }

        @Override public boolean isEmpty() { return decoy == null; }
        @Override public int size() { return decoy != null ? 1 : 0; }
        @Override public Object get(int index) {
            if (index == 0 && decoy != null) return decoy;
            throw new IndexOutOfBoundsException("Index: " + index + ", Size: " + size());
        }
        @Override public boolean contains(Object o) { return o != null && o == decoy; }
        @Override public int indexOf(Object o) { return (o != null && o == decoy) ? 0 : -1; }
        @Override public int lastIndexOf(Object o) { return indexOf(o); }
        @Override public boolean add(Object e) { return true; }
        @Override public void add(int index, Object element) {}
        @Override public boolean addAll(Collection<?> c) { return true; }
        @Override public boolean addAll(int index, Collection<?> c) { return true; }
        @Override public Object set(int index, Object element) { return decoy; }
        @Override public Object remove(int index) { return decoy; }
        @Override public boolean remove(Object o) { return false; }
        @Override public boolean removeAll(Collection<?> c) { return false; }
        @Override public boolean retainAll(Collection<?> c) { return false; }
        @Override public boolean removeIf(Predicate<? super Object> filter) { return false; }
        @Override public void replaceAll(UnaryOperator<Object> operator) {}
        @Override public void clear() {}
        @Override public Iterator<Object> iterator() { return Collections.emptyIterator(); }
        @Override public ListIterator<Object> listIterator() { return Collections.emptyListIterator(); }
        @Override public ListIterator<Object> listIterator(int index) { return Collections.emptyListIterator(); }
        @Override public List<Object> subList(int fromIndex, int toIndex) { return Collections.emptyList(); }
        @Override public Spliterator<Object> spliterator() { return Spliterators.emptySpliterator(); }
        @Override public void forEach(Consumer<? super Object> action) {}
        @Override public Object[] toArray() { return new Object[0]; }
        @SuppressWarnings("unchecked")
        @Override public <T> T[] toArray(T[] a) {
            if (a != null && a.length > 0) a[0] = null;
            return a;
        }
        @Override public boolean equals(Object o) { return o == this; }
        @Override public int hashCode() { return System.identityHashCode(this); }
    }

    static final class BlackholeSet extends HashSet<Object> implements BlackholeContainer {
        private final Object decoy;

        BlackholeSet(Object decoy) {
            super(0);
            this.decoy = decoy;
        }

        @Override public boolean isEmpty() { return decoy == null; }
        @Override public int size() { return decoy != null ? 1 : 0; }
        @Override public boolean contains(Object o) { return o != null && o == decoy; }
        @Override public boolean add(Object e) { return true; }
        @Override public boolean addAll(Collection<?> c) { return true; }
        @Override public boolean remove(Object o) { return false; }
        @Override public boolean removeAll(Collection<?> c) { return false; }
        @Override public boolean retainAll(Collection<?> c) { return false; }
        @Override public boolean removeIf(Predicate<? super Object> filter) { return false; }
        @Override public void clear() {}
        @Override public Iterator<Object> iterator() { return Collections.emptyIterator(); }
        @Override public Spliterator<Object> spliterator() { return Spliterators.emptySpliterator(); }
        @Override public void forEach(Consumer<? super Object> action) {}
        @Override public Object[] toArray() { return new Object[0]; }
        @SuppressWarnings("unchecked")
        @Override public <T> T[] toArray(T[] a) {
            if (a != null && a.length > 0) a[0] = null;
            return a;
        }
        @Override public boolean equals(Object o) { return o == this; }
        @Override public int hashCode() { return System.identityHashCode(this); }
    }

    static final class BlackholeMap extends HashMap<Object, Object> implements BlackholeContainer {
        private final Object decoyKey;
        private final Object decoyVal;

        BlackholeMap(Object decoyKey, Object decoyVal) {
            super(0);
            this.decoyKey = decoyKey;
            this.decoyVal = decoyVal;
        }

        @Override public boolean isEmpty() { return decoyVal == null; }
        @Override public int size() { return decoyVal != null ? 1 : 0; }
        @Override public boolean containsKey(Object key) { return decoyKey != null && key != null && key.equals(decoyKey); }
        @Override public boolean containsValue(Object value) { return decoyVal != null && value == decoyVal; }
        @Override public Object get(Object key) { return containsKey(key) ? decoyVal : null; }
        @Override public Object getOrDefault(Object key, Object defaultValue) {
            return containsKey(key) ? decoyVal : defaultValue;
        }
        @Override public Object put(Object key, Object value) { return null; }
        @Override public Object putIfAbsent(Object key, Object value) { return get(key); }
        @Override public void putAll(Map<?, ?> m) {}
        @Override public Object computeIfAbsent(Object key, Function<? super Object, ? extends Object> mappingFunction) {
            return get(key);
        }
        @Override public Object computeIfPresent(Object key, BiFunction<? super Object, ? super Object, ? extends Object> remappingFunction) {
            return null;
        }
        @Override public Object compute(Object key, BiFunction<? super Object, ? super Object, ? extends Object> remappingFunction) {
            return null;
        }
        @Override public Object merge(Object key, Object value, BiFunction<? super Object, ? super Object, ? extends Object> remappingFunction) {
            return null;
        }
        @Override public Object remove(Object key) { return null; }
        @Override public boolean remove(Object key, Object value) { return false; }
        @Override public void clear() {}
        @Override public Set<Map.Entry<Object, Object>> entrySet() { return Collections.emptySet(); }
        @Override public Set<Object> keySet() { return Collections.emptySet(); }
        @Override public Collection<Object> values() { return Collections.emptyList(); }
        @Override public void forEach(BiConsumer<? super Object, ? super Object> action) {}
        @Override public boolean equals(Object o) { return o == this; }
        @Override public int hashCode() { return System.identityHashCode(this); }
    }

    static final class BlackholeConcurrentMap extends ConcurrentHashMap<Object, Object>
            implements BlackholeContainer {
        private final Object decoyKey;
        private final Object decoyVal;

        BlackholeConcurrentMap(Object decoyKey, Object decoyVal) {
            super(1);
            this.decoyKey = decoyKey;
            this.decoyVal = decoyVal;
        }

        @Override public boolean isEmpty() { return decoyVal == null; }
        @Override public int size() { return decoyVal != null ? 1 : 0; }
        @Override public boolean containsKey(Object key) { return decoyKey != null && key != null && key.equals(decoyKey); }
        @Override public boolean containsValue(Object value) { return decoyVal != null && value == decoyVal; }
        @Override public Object get(Object key) { return containsKey(key) ? decoyVal : null; }
        @Override public Object getOrDefault(Object key, Object defaultValue) {
            return containsKey(key) ? decoyVal : defaultValue;
        }
        @Override public Object put(Object key, Object value) { return null; }
        @Override public Object putIfAbsent(Object key, Object value) { return get(key); }
        @Override public void putAll(Map<?, ?> m) {}
        @Override public Object computeIfAbsent(Object key, Function<? super Object, ? extends Object> mappingFunction) {
            return get(key);
        }
        @Override public Object computeIfPresent(Object key, BiFunction<? super Object, ? super Object, ? extends Object> remappingFunction) {
            return null;
        }
        @Override public Object compute(Object key, BiFunction<? super Object, ? super Object, ? extends Object> remappingFunction) {
            return null;
        }
        @Override public Object merge(Object key, Object value, BiFunction<? super Object, ? super Object, ? extends Object> remappingFunction) {
            return null;
        }
        @Override public Object remove(Object key) { return null; }
        @Override public boolean remove(Object key, Object value) { return false; }
        @Override public void clear() {}
        @Override public Set<Map.Entry<Object, Object>> entrySet() { return Collections.emptySet(); }
        @Override public Collection<Object> values() { return Collections.emptyList(); }
        @Override public void forEach(BiConsumer<? super Object, ? super Object> action) {}
        @Override public boolean equals(Object o) { return o == this; }
        @Override public int hashCode() { return System.identityHashCode(this); }
    }
}
