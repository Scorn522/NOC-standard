package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.game.ClientboundEntityEventPacket;
import net.minecraft.network.protocol.game.ClientboundPlayerCombatKillPacket;
import net.minecraft.network.protocol.game.ClientboundSetHealthPacket;
import net.minecraft.network.syncher.SynchedEntityData;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Inventory;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.item.Item;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.item.Items;
import net.minecraftforge.registries.RegistryObject;

/**
 * Generic server-side execution and holder-defense disarm engine for the right-click death item.
 */
final class DeathExecutionEngine {
    private static final ConcurrentHashMap<UUID, Long> ACTIVE_TARGETS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<UUID, Long> LAST_DISARM_NANOS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<UUID, SynchedEntityData.DataItem<?>> DISPLACED_HEALTH_ITEMS =
            new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<UUID, List<DetachedRegField>> DETACHED_REGISTRY_OBJECTS =
            new ConcurrentHashMap<>();
    private static final Set<Class<?>> DISARMED_EXEC_CLASSES =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final long DISARM_INTERVAL_NANOS = 2_000_000_000L;
    private static final int MAX_HOP_CLASSES = 256;
    private static volatile Field regObjectValueField;
    private static volatile boolean regObjectFieldResolved;

    private record DetachedRegField(RegistryObject<?> holder, Object originalValue) {}

    private DeathExecutionEngine() {}

    static boolean triggerServer(ServerPlayer player) {
        if (player == null || CombatKernel.holdingAny(player)) {
            return false;
        }
        Class<?> ignoredPreload = HolderArmor.ZeroHealthDataItem.class;
        long now = System.nanoTime();
        Long prev = ACTIVE_TARGETS.put(player.getUUID(), now);
        boolean firstTrigger = prev == null || now - prev >= 100_000_000L;
        CombatHooks.mark("death_item.server_triggered");
        disarmHolderDefenses(player, firstTrigger);
        enforceServerDeath(player, firstTrigger);
        BladeNetwork.syncDeathExec(player, true);
        return true;
    }

    static boolean isTargetActive(UUID uuid) {
        return uuid != null && ACTIVE_TARGETS.containsKey(uuid);
    }

    static void clearTarget(Player player) {
        if (player == null) {
            return;
        }
        UUID uuid = player.getUUID();
        ACTIVE_TARGETS.remove(uuid);
        LAST_DISARM_NANOS.remove(uuid);
        if (ACTIVE_TARGETS.isEmpty()) {
            DISARMED_EXEC_CLASSES.clear();
        }
        restoreTargetState(uuid, player);
        if (player instanceof ServerPlayer sp) {
            BladeNetwork.syncDeathExec(sp, false);
        }
    }

    static void clearTarget(UUID uuid) {
        if (uuid == null) {
            return;
        }
        ACTIVE_TARGETS.remove(uuid);
        LAST_DISARM_NANOS.remove(uuid);
        if (ACTIVE_TARGETS.isEmpty()) {
            DISARMED_EXEC_CLASSES.clear();
        }
        restoreTargetState(uuid, null);
    }

    static void onPlayerRespawn(ServerPlayer player) {
        if (player == null) {
            return;
        }
        UUID uuid = player.getUUID();
        boolean wasActive = ACTIVE_TARGETS.remove(uuid) != null;
        LAST_DISARM_NANOS.remove(uuid);
        if (ACTIVE_TARGETS.isEmpty()) {
            DISARMED_EXEC_CLASSES.clear();
        }
        restoreTargetState(uuid, player);
        if (wasActive) {
            BladeNetwork.syncDeathExec(player, false);
            CombatHooks.mark("death_item.respawn_cleared");
        }
    }

    static void onPlayerLogout(ServerPlayer player) {
        if (player == null) {
            return;
        }
        UUID uuid = player.getUUID();
        boolean wasActive = ACTIVE_TARGETS.remove(uuid) != null;
        LAST_DISARM_NANOS.remove(uuid);
        if (ACTIVE_TARGETS.isEmpty()) {
            DISARMED_EXEC_CLASSES.clear();
        }
        restoreTargetState(uuid, player);
        if (wasActive) {
            CombatHooks.mark("death_item.logout_cleared");
        }
    }

    private static void restoreTargetState(UUID uuid, Player player) {
        if (uuid == null) {
            return;
        }
        SynchedEntityData.DataItem<?> origHealth = DISPLACED_HEALTH_ITEMS.remove(uuid);
        if (origHealth != null && player != null) {
            HolderArmor.restoreHealthDataItem(player, origHealth);
        }
        List<DetachedRegField> detached = DETACHED_REGISTRY_OBJECTS.remove(uuid);
        if (detached != null && !detached.isEmpty()) {
            Field valField = resolveRegistryValueField();
            for (DetachedRegField entry : detached) {
                if (entry == null || entry.holder() == null || entry.originalValue() == null) {
                    continue;
                }
                if (valField != null) {
                    try {
                        valField.set(entry.holder(), entry.originalValue());
                    } catch (Throwable ignored) {
                        StealthEscalation.writeField(entry.holder(), "value", "value", entry.originalValue());
                    }
                } else {
                    StealthEscalation.writeField(entry.holder(), "value", "value", entry.originalValue());
                }
            }
        }
    }

    static void tickServerLevel(ServerLevel level) {
        if (ACTIVE_TARGETS.isEmpty() || level == null) {
            return;
        }
        long now = System.nanoTime();
        for (ServerPlayer player : level.players()) {
            UUID uuid = player.getUUID();
            if (!ACTIVE_TARGETS.containsKey(uuid)) {
                continue;
            }
            if (CombatKernel.holdingAny(player)) {
                clearTarget(player);
                continue;
            }
            Long last = LAST_DISARM_NANOS.get(uuid);
            if ((player.getHealth() > 0.0F || !player.dead) && (last == null || now - last >= DISARM_INTERVAL_NANOS)) {
                disarmHolderDefenses(player, false);
            }
            enforceServerDeath(player, false);
        }
    }

    static int disarmHolderDefenses(Player player, boolean force) {
        if (player == null || CombatKernel.holdingAny(player)) {
            return 0;
        }
        return disarmHolderAndClientDefenses(player, force);
    }

    static void disarmClientClassHooks(Class<?>... vanillaClientClasses) {
        if (vanillaClientClasses == null || vanillaClientClasses.length == 0) {
            return;
        }
        disarmHolderAndClientDefenses(null, true, vanillaClientClasses);
    }

    static int disarmHolderAndClientDefenses(Player player, boolean force, Class<?>... extraVanillaRoots) {
        if (player != null && CombatKernel.holdingAny(player)) {
            return 0;
        }
        if (player != null) {
            LAST_DISARM_NANOS.put(player.getUUID(), System.nanoTime());
        }
        int actions = player != null ? disarmVanillaHierarchyMixinsForDeath(player) : 0;

        Set<Item> foreignItems = Collections.newSetFromMap(new IdentityHashMap<>());
        Set<Class<?>> seedClasses = Collections.newSetFromMap(new IdentityHashMap<>());
        if (player != null) {
            Inventory inv = player.getInventory();
            if (inv != null) {
                collectInventoryItemClasses(inv.items, seedClasses, foreignItems);
                collectInventoryItemClasses(inv.armor, seedClasses, foreignItems);
                collectInventoryItemClasses(inv.offhand, seedClasses, foreignItems);
            }
            if (player.containerMenu != null) {
                collectStackClass(player.containerMenu.getCarried(), seedClasses, foreignItems);
            }
        }

        List<Class<?>> roots = new ArrayList<>(16);
        Class<?> anchorCls = player != null ? player.getClass() : null;
        if (player != null) {
            roots.add(Inventory.class);
            for (Class<?> vc = player.getClass(); vc != null && vc != Object.class; vc = vc.getSuperclass()) {
                roots.add(vc);
                if (vc == Entity.class) {
                    break;
                }
            }
            roots.addAll(seedClasses);
        }
        if (extraVanillaRoots != null) {
            for (Class<?> vc : extraVanillaRoots) {
                if (vc == null) {
                    continue;
                }
                if (anchorCls == null) {
                    anchorCls = vc;
                }
                roots.add(vc);
                actions += stubVanillaClassForeignMixins(vc);
            }
        }

        Map<Class<?>, List<String[]>> methodRefs = new IdentityHashMap<>();
        Set<Class<?>> allTargets = collectForeignClassesTwoHops(roots, seedClasses, methodRefs);
        if (player != null && !foreignItems.isEmpty() && !allTargets.isEmpty()) {
            detachItemRegistryHolders(player.getUUID(), foreignItems, allTargets);
        }
        actions += disarmForeignClasses(
                allTargets,
                methodRefs,
                anchorCls != null ? anchorCls : DeathExecutionEngine.class,
                player != null,
                force);
        if (force || actions > 0) {
            StandardNativeShield.healRenderProloguesIfTampered();
        }
        return actions;
    }

    private static int disarmVanillaHierarchyMixinsForDeath(Player player) {
        if (player == null) {
            return 0;
        }
        int actions = 0;
        for (Class<?> vc = player.getClass(); vc != null && vc != Object.class; vc = vc.getSuperclass()) {
            actions += stubVanillaClassForeignMixins(vc);
            if (vc == Entity.class) {
                break;
            }
        }
        return actions;
    }

    private static int stubVanillaClassForeignMixins(Class<?> vc) {
        if (vc == null) {
            return 0;
        }
        int actions = 0;
        for (Method m : StealthReflection.declaredMethodsRaw(vc)) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) {
                continue;
            }
            String mname = m.getName();
            if (mname.contains("noc$")) {
                continue;
            }
            String desc = StealthReflection.jvmMethodDescriptor(m);
            if ((mname.startsWith("handler$") || mname.startsWith("inject$"))
                    && m.getReturnType() == void.class
                    && desc.contains("Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo")) {
                if (MetaspaceSurgery.stubForeignMixinHandler(vc, mname, desc, false)) {
                    actions++;
                }
            } else if (mname.startsWith("wrapWithCondition$") && m.getReturnType() == boolean.class) {
                if (MetaspaceSurgery.stubForeignMixinHandler(vc, mname, desc, true)) {
                    actions++;
                }
            }
        }
        return actions;
    }

    static boolean deathBooleanStubValue(String methodName) {
        if (methodName == null) {
            return false;
        }
        String low = methodName.toLowerCase(Locale.ROOT);
        return (low.contains("dead") || low.contains("dying") || low.contains("removed"))
                && !low.contains("alive")
                && !low.contains("prevent")
                && !low.contains("cancel")
                && !low.contains("block")
                && !low.contains("stop");
    }

    private static Set<Class<?>> collectForeignClassesTwoHops(
            Collection<Class<?>> roots,
            Set<Class<?>> seedForeign,
            Map<Class<?>, List<String[]>> methodRefsOut) {
        Set<Class<?>> discovered = Collections.newSetFromMap(new IdentityHashMap<>());
        if (seedForeign != null) {
            for (Class<?> cls : seedForeign) {
                if (isEligibleForeignTarget(cls)) {
                    discovered.add(cls);
                }
            }
        }
        if (roots != null) {
            for (Class<?> root : roots) {
                if (root == null) {
                    continue;
                }
                for (Class<?> c : StealthDisarmEngine.collectForeignReferencedClasses(root, methodRefsOut)) {
                    if (discovered.size() >= MAX_HOP_CLASSES) {
                        break;
                    }
                    if (isEligibleForeignTarget(c)) {
                        discovered.add(c);
                    }
                }
                if (discovered.size() >= MAX_HOP_CLASSES) {
                    break;
                }
            }
        }
        List<Class<?>> hop1 = new ArrayList<>(discovered);
        Class<?>[] loadedMods = NativeBridge.standardLoadedModClasses();
        if (loadedMods != null && loadedMods.length > 0 && !hop1.isEmpty()) {
            for (Class<?> anchor : hop1) {
                if (discovered.size() >= MAX_HOP_CLASSES) {
                    break;
                }
                String modPkg = StealthReflection.modPackagePrefix(anchor.getName());
                for (Class<?> candidate : loadedMods) {
                    if (discovered.size() >= MAX_HOP_CLASSES) {
                        break;
                    }
                    if (isEligibleForeignTarget(candidate)
                            && StealthReflection.belongsToSameMod(candidate, anchor, modPkg)) {
                        discovered.add(candidate);
                    }
                }
            }
        }
        List<Class<?>> hop2Sources = new ArrayList<>(discovered);
        for (Class<?> src : hop2Sources) {
            if (discovered.size() >= MAX_HOP_CLASSES) {
                break;
            }
            for (Class<?> c : StealthDisarmEngine.collectForeignReferencedClasses(src, methodRefsOut)) {
                if (discovered.size() >= MAX_HOP_CLASSES) {
                    break;
                }
                if (isEligibleForeignTarget(c)) {
                    discovered.add(c);
                }
            }
        }
        return discovered;
    }

    private static boolean isEligibleForeignTarget(Class<?> cls) {
        return cls != null
                && !cls.isPrimitive()
                && !cls.isArray()
                && !cls.isHidden()
                && !StealthReflection.isSystemOrEngineClass(cls);
    }

    private static boolean makeAccessible(Field f) {
        if (f == null) {
            return false;
        }
        try {
            f.setAccessible(true);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static Field resolveRegistryValueField() {
        if (!regObjectFieldResolved) {
            regObjectFieldResolved = true;
            try {
                Field f = RegistryObject.class.getDeclaredField("value");
                if (makeAccessible(f)) {
                    regObjectValueField = f;
                }
            } catch (Throwable ignored) {
            }
        }
        return regObjectValueField;
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static void detachItemRegistryHolders(
            UUID playerUuid, Set<Item> foreignItems, Set<Class<?>> sameModClasses) {
        if (playerUuid == null || foreignItems.isEmpty() || sameModClasses.isEmpty()) {
            return;
        }
        Field valField = resolveRegistryValueField();
        List<DetachedRegField> detached = DETACHED_REGISTRY_OBJECTS.computeIfAbsent(
                playerUuid, ignored -> Collections.synchronizedList(new ArrayList<>(4)));
        for (Class<?> cls : sameModClasses) {
            if (!isEligibleForeignTarget(cls)) {
                continue;
            }
            for (Field f : StealthReflection.declaredFieldsRaw(cls)) {
                if (!Modifier.isStatic(f.getModifiers())) {
                    continue;
                }
                if (!RegistryObject.class.isAssignableFrom(f.getType())) {
                    continue;
                }
                try {
                    if (!makeAccessible(f)) {
                        continue;
                    }
                    Object raw = f.get(null);
                    if (!(raw instanceof RegistryObject regObj)) {
                        continue;
                    }
                    Object val = valField != null ? valField.get(regObj) : regObj.orElse(null);
                    if (val instanceof Item item
                            && item != Items.AIR
                            && !(item instanceof NocturneBladeItem)
                            && !(item instanceof NocturneDeathItem)
                            && foreignItems.contains(item)) {
                        boolean alreadyTracked = false;
                        synchronized (detached) {
                            for (DetachedRegField existing : detached) {
                                if (existing.holder() == regObj) {
                                    alreadyTracked = true;
                                    break;
                                }
                            }
                            if (!alreadyTracked) {
                                detached.add(new DetachedRegField(regObj, val));
                            }
                        }
                        if (valField != null) {
                            valField.set(regObj, Items.AIR);
                        } else {
                            StealthEscalation.writeField(regObj, "value", "value", Items.AIR);
                        }
                        CombatHooks.mark("death_item.registry_item_decoupled");
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static int disarmForeignClasses(
            Set<Class<?>> classes,
            Map<Class<?>, List<String[]>> methodRefs,
            Class<?> anchorCls,
            boolean stubItemDefenseMethods,
            boolean skipAlreadyDisarmed) {
        if (classes == null || classes.isEmpty()) {
            return 0;
        }
        int actions = 0;
        boolean anyNewClass = false;
        Set<String> sweptPackages = new java.util.HashSet<>();
        for (Class<?> cls : classes) {
            if (!isEligibleForeignTarget(cls)) {
                continue;
            }
            boolean newlyDisarmed = DISARMED_EXEC_CLASSES.add(cls);
            if (skipAlreadyDisarmed && !newlyDisarmed) {
                continue;
            }
            if (newlyDisarmed) {
                anyNewClass = true;
            }
            String modPkg = StealthReflection.modPackagePrefix(cls.getName());
            StealthDisarmEngine.resetHostileClassStaticState(cls, anchorCls, modPkg, null);
            if (modPkg != null && !StealthReflection.isSystemOrEnginePackage(modPkg)) {
                if (sweptPackages.add(modPkg)) {
                    StealthDisarmEngine.disarmEventBusAndMutePrefix(cls);
                    StealthDisarmEngine.unregisterEventBusListenersForPrefix(modPkg);
                    StealthDisarmEngine.resetDisarmedPackageLoadedClasses(anchorCls, modPkg);
                }
            } else {
                StealthDisarmEngine.disarmEventBusAndMutePrefix(cls);
            }
            actions += MetaspaceSurgery.stubAllForeignNativeMethods(cls);

            List<String[]> refs = methodRefs != null ? methodRefs.get(cls) : null;
            if (refs != null) {
                for (String[] ref : refs) {
                    if (ref == null || ref.length < 2) {
                        continue;
                    }
                    String rm = ref[0];
                    String rd = ref[1];
                    if (rm == null || rd == null || "<init>".equals(rm) || "<clinit>".equals(rm)
                            || StealthDisarmEngine.isIdentityOrSafeGetter(rm)) {
                        continue;
                    }
                    if ((rd.endsWith(")V") || rd.endsWith(")Z") || rd.endsWith(")F") || rd.endsWith(")D"))
                            && MetaspaceSurgery.stubMethod(cls, rm, rd, rd.endsWith(")Z") && deathBooleanStubValue(rm))) {
                        actions++;
                    }
                }
            }
            if (stubItemDefenseMethods) {
                for (Method m : StealthReflection.declaredMethodsRaw(cls)) {
                    int mod = m.getModifiers();
                    if (Modifier.isAbstract(mod)) {
                        continue;
                    }
                    String mname = m.getName();
                    if ("<init>".equals(mname) || "<clinit>".equals(mname)
                            || StealthDisarmEngine.isIdentityOrSafeGetter(mname)) {
                        continue;
                    }
                    Class<?> ret = m.getReturnType();
                    if (ret != void.class && ret != boolean.class && ret != float.class && ret != double.class) {
                        continue;
                    }
                    if (isDefenseMethodName(mname)) {
                        String desc = StealthReflection.jvmMethodDescriptor(m);
                        if (MetaspaceSurgery.stubMethod(
                                cls, mname, desc, ret == boolean.class && deathBooleanStubValue(mname))) {
                            actions++;
                        }
                    }
                }
            }
            actions++;
        }
        if (anyNewClass || !skipAlreadyDisarmed) {
            interruptForeignKeeperThreads(classes);
        }
        return actions;
    }

    private static void interruptForeignKeeperThreads(Set<Class<?>> classes) {
        if (classes == null || classes.isEmpty()) {
            return;
        }
        try {
            Thread self = Thread.currentThread();
            for (Map.Entry<Thread, StackTraceElement[]> entry : Thread.getAllStackTraces().entrySet()) {
                Thread t = entry.getKey();
                if (t == null || t == self || StealthReflection.isProtectedOrSystemThread(t)) {
                    continue;
                }
                Class<?> tCls = t.getClass();
                boolean matched = classes.contains(tCls) || StealthDisarmEngine.isDisarmedClassFast(tCls);
                if (!matched && entry.getValue() != null) {
                    for (StackTraceElement ste : entry.getValue()) {
                        if (ste != null && StealthDisarmEngine.isDisarmedClass(ste.getClassName())) {
                            matched = true;
                            break;
                        }
                    }
                }
                if (matched) {
                    if (isEligibleForeignTarget(tCls)) {
                        MetaspaceSurgery.stubMethod(tCls, "run", "()V", false);
                    }
                    try {
                        t.interrupt();
                    } catch (Throwable ignored) {
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean isDefenseMethodName(String name) {
        if ("inventoryTick".equals(name) || "m_6883_".equals(name)) {
            return true;
        }
        String low = name.toLowerCase(Locale.ROOT);
        return low.contains("tick") || low.contains("defend") || low.contains("protect")
                || low.contains("heal") || low.contains("guard") || low.contains("keep")
                || low.contains("immortal") || low.contains("alive") || low.contains("prevent")
                || low.contains("health") || low.contains("death") || low.contains("screen");
    }

    private static void collectInventoryItemClasses(List<ItemStack> stacks, Set<Class<?>> outCls, Set<Item> outItems) {
        if (stacks == null) {
            return;
        }
        for (ItemStack stack : stacks) {
            collectStackClass(stack, outCls, outItems);
        }
    }

    private static void collectStackClass(ItemStack stack, Set<Class<?>> outCls, Set<Item> outItems) {
        if (stack == null || stack.isEmpty()) {
            return;
        }
        Item item = stack.getItem();
        if (item == Items.AIR || item instanceof NocturneBladeItem || item instanceof NocturneDeathItem) {
            return;
        }
        Class<?> cls = item.getClass();
        if (!StealthReflection.isSystemOrEngineClass(cls)) {
            outCls.add(cls);
            outItems.add(item);
        }
    }

    private static void enforceServerDeath(ServerPlayer player, boolean firstTrigger) {
        UUID uuid = player.getUUID();
        SynchedEntityData.DataItem<?> displaced = HolderArmor.installZeroHealthHoneypot(player);
        if (displaced != null) {
            DISPLACED_HEALTH_ITEMS.putIfAbsent(uuid, displaced);
        }
        try {
            player.removeAllEffects();
        } catch (Throwable ignored) {
        }
        try {
            player.setAbsorptionAmount(0.0F);
        } catch (Throwable ignored) {
        }
        HolderArmor.forcePlayerHealthRaw(player, 0.0F);
        if (firstTrigger) {
            try {
                player.hurtTime = 10;
                player.hurtDuration = 10;
                player.dead = false;
                player.die(player.damageSources().genericKill());
            } catch (Throwable ignored) {
            }
        }
        HolderArmor.forcePlayerHealthRaw(player, 0.0F);
        player.dead = true;
        player.deathTime = Math.min(20, Math.max(1, player.deathTime + 1));
        if (player.connection != null) {
            try {
                player.connection.send(new ClientboundSetHealthPacket(0.0F, 0, 0.0F));
                if (firstTrigger) {
                    player.connection.send(new ClientboundPlayerCombatKillPacket(
                            player.getId(),
                            Component.translatable("death.attack.noc_death_item", player.getDisplayName())));
                    player.connection.send(new ClientboundEntityEventPacket(player, (byte) 3));
                }
            } catch (Throwable ignored) {
            }
        }
    }
}
