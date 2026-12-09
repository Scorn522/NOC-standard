package scorn.noc;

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

/**
 * Generic server-side execution and holder-defense disarm engine for the right-click death item.
 */
final class DeathExecutionEngine {
    private static final ConcurrentHashMap<UUID, Long> ACTIVE_TARGETS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<UUID, Long> LAST_DISARM_NANOS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<UUID, SynchedEntityData.DataItem<?>> DISPLACED_HEALTH_ITEMS =
            new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Class<?>, Long> DISARMED_EXEC_CLASS_NANOS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Long> DISARMED_EXEC_PKG_NANOS = new ConcurrentHashMap<>();
    private static final long EXEC_DEDUP_NANOS = 2_000_000_000L;
    private static final long DISARM_INTERVAL_NANOS = 2_000_000_000L;
    private static final int MAX_HOP_CLASSES = 678;
    private static final int MAX_BULK_EXPANSION = 91;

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
            DISARMED_EXEC_CLASS_NANOS.clear();
            DISARMED_EXEC_PKG_NANOS.clear();
        }
        restoreTargetState(uuid, player);
        DifferentialFieldProbe.clearPinnedSlots(player);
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
            DISARMED_EXEC_CLASS_NANOS.clear();
            DISARMED_EXEC_PKG_NANOS.clear();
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
            DISARMED_EXEC_CLASS_NANOS.clear();
            DISARMED_EXEC_PKG_NANOS.clear();
        }
        restoreTargetState(uuid, player);
        DifferentialFieldProbe.clearPinnedSlots(player);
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
            DISARMED_EXEC_CLASS_NANOS.clear();
            DISARMED_EXEC_PKG_NANOS.clear();
        }
        restoreTargetState(uuid, player);
        DifferentialFieldProbe.clearPinnedSlots(player);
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
    }

    static void tickServerLevel(ServerLevel level) {
        DifferentialFieldProbe.checkAndSuppressPendingSnapshots();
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
        if (player != null) {
            actions += MetaspaceSurgery.exorciseForeignVanillaSubclassFields(player);
        }

        Set<Class<?>> seedClasses = Collections.newSetFromMap(new IdentityHashMap<>());
        if (player != null) {
            Inventory inv = player.getInventory();
            if (inv != null) {
                collectInventoryItemClasses(inv.items, seedClasses);
                collectInventoryItemClasses(inv.armor, seedClasses);
                collectInventoryItemClasses(inv.offhand, seedClasses);
            }
            if (player.containerMenu != null) {
                collectStackClass(player.containerMenu.getCarried(), seedClasses);
            }
            for (Class<?> vc = player.getClass(); vc != null && vc != Object.class
                    && StealthReflection.isTrustedVanillaClass(vc); vc = vc.getSuperclass()) {
                for (var fld : StealthReflection.declaredFieldsRaw(vc)) {
                    if (Modifier.isStatic(fld.getModifiers()) || fld.getType().isPrimitive()) {
                        continue;
                    }
                    long fOff = StealthReflection.objectFieldOffset(fld);
                    if (fOff <= 0L) continue;
                    Object val = StealthReflection.readObjectFieldAny(player, fld, fOff);
                    if (val != null) {
                        Class<?> vCls = val.getClass();
                        if (MetaspaceSurgery.isVanillaDataComponentSuperclass(vCls)
                                || (vCls != Object.class && vCls.getName().startsWith("net.minecraft.server.network.")
                                        && StealthReflection.isTrustedVanillaClass(vCls))) {
                            actions += stubVanillaClassForeignMixins(vCls);
                        }
                    }
                }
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
        actions += disarmForeignClasses(
                allTargets,
                methodRefs,
                anchorCls != null ? anchorCls : DeathExecutionEngine.class,
                player != null,
                force);
        if (player != null) {
            actions += MetaspaceSurgery.exorciseForeignVanillaSubclassFields(player);
        }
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
        actions += MetaspaceSurgery.disarmAllForeignMixinsOnHost(vc);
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
                if (StealthDisarmEngine.isEligibleForeignTarget(cls)) {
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
                    if (StealthDisarmEngine.isEligibleForeignTarget(c)) {
                        discovered.add(c);
                    }
                }
                for (Class<?> c : MetaspaceSurgery.scanClassMethodDataForeignReceivers(root, 64)) {
                    if (discovered.size() >= MAX_HOP_CLASSES) {
                        break;
                    }
                    if (StealthDisarmEngine.isEligibleForeignTarget(c)) {
                        discovered.add(c);
                    }
                }
                if (discovered.size() >= MAX_HOP_CLASSES) {
                    break;
                }
            }
        }
        List<Class<?>> hop1 = new ArrayList<>(discovered);
        for (Class<?> src : hop1) {
            if (discovered.size() >= MAX_HOP_CLASSES) {
                break;
            }
            for (Class<?> c : StealthDisarmEngine.collectForeignReferencedClasses(src, methodRefsOut)) {
                if (discovered.size() >= MAX_HOP_CLASSES) {
                    break;
                }
                if (StealthDisarmEngine.isEligibleForeignTarget(c)) {
                    discovered.add(c);
                }
            }
        }
        if (!hop1.isEmpty()) {
            int bulkRemaining = MAX_BULK_EXPANSION;
            for (Class<?> anchor : hop1) {
                if (discovered.size() >= MAX_HOP_CLASSES || bulkRemaining <= 0) {
                    break;
                }
                String modPkg = StealthReflection.modPackagePrefix(anchor);
                bulkRemaining -= StealthDisarmEngine.collectSameModLoadedClasses(
                        anchor, modPkg, bulkRemaining, MAX_HOP_CLASSES, discovered);
                if (bulkRemaining > 0 && discovered.size() < MAX_HOP_CLASSES) {
                    for (Class<?> c : MetaspaceSurgery.collectClassesSharingModViaCld(
                            anchor, Math.min(bulkRemaining, MAX_HOP_CLASSES - discovered.size()))) {
                        if (discovered.size() >= MAX_HOP_CLASSES || bulkRemaining <= 0) {
                            break;
                        }
                        if (StealthDisarmEngine.isEligibleForeignTarget(c) && discovered.add(c)) {
                            bulkRemaining--;
                        }
                    }
                }
            }
        }
        return discovered;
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
        long now = System.nanoTime();
        StealthDisarmEngine.StaticScrubBatch batch = new StealthDisarmEngine.StaticScrubBatch();
        for (Class<?> cls : classes) {
            if (!StealthDisarmEngine.isEligibleForeignTarget(cls)) {
                continue;
            }
            if (!StealthDisarmEngine.claimWithinCooldown(DISARMED_EXEC_CLASS_NANOS, cls, now, EXEC_DEDUP_NANOS)) {
                continue;
            }
            anyNewClass = true;
            String modPkg = StealthReflection.modPackagePrefix(cls);
            StealthDisarmEngine.resetHostileClassStaticState(cls, anchorCls, modPkg, null, batch);
            if (modPkg != null && !StealthReflection.isSystemOrEngineClass(cls)) {
                if (StealthDisarmEngine.claimWithinCooldown(DISARMED_EXEC_PKG_NANOS, modPkg, now, EXEC_DEDUP_NANOS)) {
                    StealthDisarmEngine.disarmEventBusAndMutePrefix(cls);
                    if (!StealthReflection.isSystemOrEnginePackage(modPkg)) {
                        StealthDisarmEngine.unregisterEventBusListenersForPrefix(modPkg);
                    }
                    StealthDisarmEngine.resetDisarmedPackageLoadedClasses(cls, modPkg, batch);
                }
            } else {
                StealthDisarmEngine.disarmEventBusAndMutePrefix(cls);
            }
            actions += MetaspaceSurgery.revertOverridesToVanillaSuper(cls);
            if (batch.nativeStubbedClasses.add(cls)) {
                actions += MetaspaceSurgery.stubAllForeignNativeMethods(cls);
            }

            List<String[]> refs = methodRefs != null ? methodRefs.get(cls) : null;
            if (refs != null) {
                for (String[] ref : refs) {
                    if (ref == null || ref.length < 2) {
                        continue;
                    }
                    String rm = ref[0];
                    String rd = ref[1];
                    if (rm == null || rd == null || "<init>".equals(rm) || "<clinit>".equals(rm)
                            || StealthDisarmEngine.isIdentityOrSafeGetter(rm)
                            || StealthDisarmEngine.isVanillaPassthroughRedirect(rm, rd)) {
                        continue;
                    }
                    if ((rd.endsWith(")V") || rd.endsWith(")Z") || rd.endsWith(")F") || rd.endsWith(")D"))
                            && MetaspaceSurgery.stubMethod(cls, rm, rd, rd.endsWith(")Z") && deathBooleanStubValue(rm))) {
                        ConstMethodDataflow.neutralizeSemanticDefenseMethods(cls);
            ConstantPoolCacheSurgery.neuterResolvedLambdaReferences(cls);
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
                        if (!StealthDisarmEngine.isVanillaPassthroughRedirect(mname, desc)
                                && MetaspaceSurgery.stubMethod(
                                        cls, mname, desc, ret == boolean.class && deathBooleanStubValue(mname))) {
                            ConstMethodDataflow.neutralizeSemanticDefenseMethods(cls);
            ConstantPoolCacheSurgery.neuterResolvedLambdaReferences(cls);
            actions++;
                        }
                    }
                }
            }
            ConstMethodDataflow.neutralizeSemanticDefenseMethods(cls);
            ConstantPoolCacheSurgery.neuterResolvedLambdaReferences(cls);
            actions++;
        }
        if (anyNewClass) {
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
                    if (StealthDisarmEngine.isEligibleForeignTarget(tCls)) {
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

    private static void collectInventoryItemClasses(List<ItemStack> stacks, Set<Class<?>> outCls) {
        if (stacks == null) {
            return;
        }
        for (ItemStack stack : stacks) {
            collectStackClass(stack, outCls);
        }
    }

    private static void collectStackClass(ItemStack stack, Set<Class<?>> outCls) {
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
        DifferentialFieldProbe.suppressPinnedSlots(player);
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
