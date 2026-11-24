package scorn.noc;

import com.mojang.authlib.GameProfile;
import io.netty.channel.embedded.EmbeddedChannel;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import net.minecraft.core.BlockPos;
import net.minecraft.gametest.framework.GameTest;
import net.minecraft.gametest.framework.GameTestHelper;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.game.ClientboundDisconnectPacket;
import net.minecraft.network.syncher.EntityDataAccessor;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.players.PlayerList;
import net.minecraft.world.entity.EntityType;
import net.minecraft.world.entity.ExperienceOrb;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.entity.animal.Cow;
import net.minecraft.world.entity.item.ItemEntity;
import net.minecraft.world.SimpleContainer;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.item.Items;
import net.minecraft.world.level.Level;
import net.minecraft.world.level.block.Blocks;
import net.minecraft.world.phys.AABB;
import net.minecraft.world.phys.Vec3;
import net.minecraftforge.common.util.FakePlayerFactory;
import net.minecraftforge.gametest.GameTestHolder;
import net.minecraftforge.gametest.PrefixGameTestTemplate;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.event.TickEvent;
import net.minecraftforge.event.entity.living.LivingAttackEvent;
import net.minecraftforge.event.entity.living.LivingDeathEvent;
import net.minecraftforge.fml.util.ObfuscationReflectionHelper;
import scorn.testfixture.OffensiveFixtures;

@GameTestHolder(NocturneMod.ID)
@PrefixGameTestTemplate(false)
public final class BladeRegression {
    private BladeRegression() {}

    @GameTest(template = "regression", timeoutTicks = 155)
    public static void removalAndReentry(GameTestHelper test) {
        var level = test.getLevel();
        var target = test.spawn(EntityType.PIG, 2, 2, 2);
        var neighbor = test.spawn(EntityType.PIG, 3, 2, 2);
        target.setNoAi(true);
        neighbor.setNoAi(true);
        var area = new AABB(target.blockPosition()).inflate(1);
        var uuid = target.getUUID();
        int id = target.getId();
        test.assertTrue(level.getEntity(id) == target && level.getEntity(uuid) == target,
                "fixture must begin in both indices");
        test.assertTrue(Combat.execute(level, target), "single target execution refused");
        test.assertTrue(target.isRemoved(), "base removal flag absent");
        test.assertTrue(EntitySlots.read(level, target, id, uuid).empty(), "target still occupies an entity slot");
        test.assertTrue(level.getEntities(target, area, entity -> entity == target).isEmpty(), "spatial lookup hit");
        test.assertTrue(level.getEntity(neighbor.getUUID()) == neighbor, "same-type neighbor removed");
        test.assertTrue(!Combat.execute(level, target), "duplicate execution accepted");

        var sameUuid = Objects.requireNonNull(EntityType.PIG.create(level));
        sameUuid.moveTo(target.position());
        sameUuid.setUUID(uuid);
        test.assertTrue(!level.addFreshEntity(sameUuid), "same UUID re-entered the level");
        var fresh = test.spawn(EntityType.PIG, 4, 2, 2);
        fresh.setNoAi(true);
        test.assertTrue(level.getEntity(fresh.getUUID()) == fresh, "new same-type target rejected");

        var other = level.getServer().getLevel(Level.NETHER);
        test.assertTrue(other != null && !Combat.execute(other, neighbor), "foreign dimension execution accepted");
        var moved = Objects.requireNonNull(EntityType.PIG.create(other));
        moved.setUUID(uuid);
        test.assertTrue(!other.addFreshEntity(moved), "executed UUID returned in another dimension");

        test.runAfterDelay(130, () -> {
            test.assertTrue(level.getEntity(id) == null && level.getEntity(uuid) == null, "target returned after watch");
            test.assertTrue(!level.addFreshEntity(sameUuid), "same UUID re-entered after watch");
            test.assertTrue(level.getEntity(fresh.getUUID()) == fresh, "new entity did not survive");
            test.succeed();
        });
    }

    @GameTest(template = "regression")
    public static void refusedDiscardLeavesEntityAndAuditUnchanged(GameTestHelper test) {
        var level = test.getLevel();
        var target = new Cow(EntityType.COW, level) {
            @Override
            public void remove(RemovalReason reason) {
                if (reason == RemovalReason.DISCARDED) {
                    return;
                }
                super.remove(reason);
            }
        };
        target.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        test.assertTrue(level.addFreshEntity(target), "fixture did not spawn");
        var uuid = target.getUUID();
        test.assertTrue(!Combat.execute(level, target), "refused discard was reported as successful");
        test.assertTrue(!target.isRemoved() && level.getEntity(uuid) == target
                && level.getEntity(target.getId()) == target, "refused discard detached the target");
        test.assertTrue(!CombatHooks.isRetired(target) && !ExecutedTargets.get(level).contains(uuid),
                "refused discard changed retirement or persistence");

        var original = test.spawn(EntityType.PIG, 3, 2, 2);
        test.assertTrue(Combat.execute(level, original), "original was not executed");
        test.assertTrue(!RevivalLinks.retireReplacement(target, original),
                "failed removal of a published replacement was reported as a pre-spawn rejection");
        test.assertTrue(level.getEntity(uuid) == target && !CombatHooks.isRetired(target)
                && !ExecutedTargets.get(level).contains(uuid), "failed replacement removal changed audit state");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void rejectsCommittedIndexWrites(GameTestHelper test) {
        var level = test.getLevel();
        var target = test.spawn(EntityType.PIG, 2, 2, 2);
        var neighbor = test.spawn(EntityType.PIG, 3, 2, 2);
        int id = target.getId();
        var uuid = target.getUUID();
        test.assertTrue(Combat.execute(level, target) && ExecutedTargets.get(level).contains(uuid),
                "fixture retirement did not commit");
        var copy = Objects.requireNonNull(EntityType.PIG.create(level));
        copy.setUUID(uuid);
        var lookup = level.entityManager.visibleEntityStorage;
        lookup.byId.put(id, target);
        lookup.byUuid.put(uuid, copy);
        lookup.byId.putAll(Map.of(neighbor.getId(), copy));
        lookup.byUuid.putAll(Map.of(neighbor.getUUID(), target));
        test.assertTrue(lookup.byId.get(neighbor.getId()) == neighbor && lookup.byUuid.get(neighbor.getUUID()) == neighbor,
                "rejected overwrite displaced a live neighbor");
        test.assertTrue(lookup.byUuid.computeIfAbsent(uuid, key -> copy) == null && !lookup.byUuid.containsKey(uuid),
                "rejected UUID computation installed a value");
        java.util.function.IntFunction<net.minecraft.world.entity.Entity> factory = key -> copy;
        test.assertTrue(lookup.byId.computeIfAbsent(id, factory) == lookup.byId.defaultReturnValue()
                && !lookup.byId.containsKey(id), "rejected numeric computation installed a value");
        var ticks = level.entityTickList;
        var before = ticks.active;
        var spare = ticks.passive;
        before.put(id, target);
        test.assertTrue(!before.containsKey(id), "active table accepted retired identity");
        ticks.add(neighbor);
        ticks.forEach(entity -> {
            if (entity == neighbor) ticks.add(neighbor); // Vanilla copies and swaps on mutation during iteration.
        });
        test.assertTrue(ticks.active == spare && ticks.passive == before, "fixture did not swap the tick tables");
        ticks.active.put(id, copy);
        ticks.passive.putAll(Map.of(id, target));
        test.assertTrue(!ticks.active.containsKey(id) && !ticks.passive.containsKey(id)
                && ticks.active.get(neighbor.getId()) == neighbor, "refill survived swap or neighbor was lost");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void rayAndWeaponRegistration(GameTestHelper test) {
        double savedRange = NocConfig.range();
        double savedCone = NocConfig.coneReach();
        NocConfig.applyRuntimeOnly(NocConfig.DEFAULT_RANGE, NocConfig.DEFAULT_CONE_REACH);
        try {
            var actor = test.makeMockSurvivalPlayer();
            BlockPos start = test.absolutePos(new BlockPos(2, 2, 2));
            actor.moveTo(Vec3.atBottomCenterOf(start));
            var target = new Cow(EntityType.COW, test.getLevel()) {
                @Override
                public boolean isPickable() {
                    return false;
                }
            };
            target.moveTo(test.absoluteVec(new Vec3(2, 2, 5)));
            test.assertTrue(test.getLevel().addFreshEntity(target), "unpickable fixture did not spawn");
            var far = new Cow(EntityType.COW, test.getLevel());
            far.setNoAi(true);
            far.setNoGravity(true);
            far.moveTo(test.absoluteVec(new Vec3(2, 2, 16)));
            test.assertTrue(test.getLevel().addFreshEntity(far), "far fixture did not spawn");
            target.setNoAi(true);
            Vec3 forward = target.getBoundingBox().getCenter().subtract(actor.getEyePosition());
            actor.setYRot((float) Math.toDegrees(Math.atan2(-forward.x, forward.z)));
            actor.setXRot((float) Math.toDegrees(Math.atan2(-forward.y, forward.horizontalDistance())));
            actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND, NocturneMod.BLADE.get().getDefaultInstance());
            test.assertTrue(Aim.pick(actor) == target, "ray failed to select nearest target");
            test.setBlock(new BlockPos(2, 2, 4), Blocks.STONE);
            test.setBlock(new BlockPos(2, 3, 4), Blocks.STONE);
            test.assertTrue(Aim.pick(actor) == null, "ray passed a solid wall");
            test.setBlock(new BlockPos(2, 2, 4), Blocks.AIR);
            test.setBlock(new BlockPos(2, 3, 4), Blocks.AIR);
            test.assertTrue(Combat.execute(test.getLevel(), target) && Aim.pick(actor) == null,
                    "ray selected an entity beyond its range");
            far.discard();
        } finally {
            NocConfig.applyRuntimeOnly(savedRange, savedCone);
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void rangeConfigSweepPlayersAndDropClear(GameTestHelper test) {
        test.assertTrue(NocConfig.clampRange(5000.0) == 5000.0 && NocConfig.clampRange(0.2) == NocConfig.MIN_RANGE,
                "unified range clamping unexpected");
        test.assertTrue(NocConfig.clampConeReach(20.0) == 12.0 && NocConfig.clampConeReach(-1.0) == 0.0,
                "cone reach clamping unexpected");

        var level = test.getLevel();
        var server = level.getServer();
        var actor = new ServerPlayer(server, level, new GameProfile(UUID.randomUUID(), "NocActorFixture"));
        var otherPlayer = test.makeMockSurvivalPlayer();
        var fakePlayer = FakePlayerFactory.get(level, new GameProfile(UUID.randomUUID(), "NocFakeFixture"));
        var actorPos = test.absoluteVec(new Vec3(2, 2, 2));
        actor.setPos(actorPos.x, actorPos.y, actorPos.z);
        otherPlayer.moveTo(test.absoluteVec(new Vec3(4, 2, 2)));
        fakePlayer.moveTo(test.absoluteVec(new Vec3(5, 2, 2)));
        Map<UUID, ServerPlayer> playerIndex = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(playerIndex).put(actor.getUUID(), actor);
        level.addFreshEntity(otherPlayer);
        level.addFreshEntity(fakePlayer);

        var mob = test.spawn(EntityType.PIG, 3, 2, 2);
        var drop = new ItemEntity(level,
                test.absoluteVec(new Vec3(2.5, 2, 2.5)).x,
                test.absoluteVec(new Vec3(2.5, 2, 2.5)).y,
                test.absoluteVec(new Vec3(2.5, 2, 2.5)).z,
                new ItemStack(Items.DIAMOND));
        var orb = new ExperienceOrb(level,
                test.absoluteVec(new Vec3(3.5, 2, 2.5)).x,
                test.absoluteVec(new Vec3(3.5, 2, 2.5)).y,
                test.absoluteVec(new Vec3(3.5, 2, 2.5)).z,
                5);
        level.addFreshEntity(drop);
        level.addFreshEntity(orb);

        try {
            var sweep = Aim.sweepTargets(actor, 12.0);
            test.assertTrue(sweep.contains(mob) && sweep.contains(otherPlayer) && sweep.contains(fakePlayer)
                    && !sweep.contains(actor) && !sweep.contains(drop) && !sweep.contains(orb),
                    "sweep targets did not match all-creatures-including-players expectation");
            test.assertTrue(CombatKernel.executeAnyPlayer(level, actor, fakePlayer)
                    && level.getEntity(fakePlayer.getId()) == null
                    && !ExecutedTargets.get(level).contains(fakePlayer.getUUID()),
                    "fake player cleanup failed or polluted executed ledger");

            var drops = Aim.dropTargets(actor, 12.0);
            test.assertTrue(drops.contains(drop) && drops.contains(orb) && !drops.contains(mob),
                    "drop targets did not match drops and xp orbs");
            test.assertTrue(CombatKernel.clearDropEntity(level, drop)
                    && CombatKernel.clearDropEntity(level, orb)
                    && drop.isRemoved() && orb.isRemoved(),
                    "drop/xp clear failed");
        } finally {
            playerIndex.remove(actor.getUUID(), actor);
            otherPlayer.discard();
            fakePlayer.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void fallbackRetirementUsesObjectIdentity(GameTestHelper test) {
        var level = test.getLevel();
        var original = Objects.requireNonNull(EntityType.PIG.create(level));
        var other = Objects.requireNonNull(EntityType.PIG.create(level));
        other.setId(original.getId());
        other.setUUID(original.getUUID());
        RetiredEntities ledger = new RetiredEntities();
        ledger.add(original);
        test.assertTrue(ledger.contains(original) && !ledger.contains(other),
                "an unrelated object inherited the retirement mark");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void sameAndCrossSourceRevival(GameTestHelper test) {
        var level = test.getLevel();
        var pig = test.spawn(EntityType.PIG, 2, 1, 2);
        test.assertTrue(Combat.execute(level, pig), "execution refused");
        var copy = Objects.requireNonNull(EntityType.PIG.create(level));
        if (CoreIntegrity.asmActive() ||
                EntityExecutionState.class.isAssignableFrom(net.minecraft.world.entity.Entity.class)) {
            copy.restoreFrom(pig);
        } else {
            test.assertTrue(RevivalLinks.retireReplacement(copy, pig), "cooperative restore refused in userdev");
        }
        test.assertTrue(CombatHooks.isRetired(copy) && !level.addFreshEntity(copy), "restore path escaped");
        var other = Objects.requireNonNull(level.getServer().getLevel(Level.NETHER));
        var replacement = Objects.requireNonNull(EntityType.SHEEP.create(other));
        var freshUuid = replacement.getUUID();
        test.assertTrue(!freshUuid.equals(pig.getUUID()) && RevivalLinks.retireReplacement(replacement, pig)
                && !other.addFreshEntity(replacement), "verified cross dimension and cross type relation escaped");
        test.assertTrue(ExecutedTargets.get(other).contains(freshUuid), "replacement identity was not persisted");
        if (CoreIntegrity.asmActive()) test.assertTrue(CombatHooks.observed("entity.removal") && CombatHooks.observed("manager.add")
                && CombatHooks.observed("section.add") && CombatHooks.observed("tick.add")
                && CombatHooks.observed("lookup.add") && CombatHooks.observed("lookup.id")
                && CombatHooks.observed("lookup.uuid") && CombatHooks.observed("server.tick"),
                "required early hooks did not execute");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void coreIntegritySeparatesModes(GameTestHelper test) {
        var snapshot = CoreIntegrity.snapshot();
        test.assertTrue(snapshot.kernelReady() && snapshot.mixins().size() == 4
                && snapshot.report().contains("observed="), "incomplete integrity report");
        if (!net.minecraftforge.fml.loading.FMLEnvironment.production) {
            test.assertTrue(snapshot.mode().equals("userdev") && !snapshot.ready()
                    && snapshot.verifiedPorts() == 0 && snapshot.counters() == null
                    && snapshot.nativeStatus() == CoreIntegrity.Status.NOT_APPLICABLE
                    && snapshot.asm() == CoreIntegrity.Status.NOT_APPLICABLE, "unloaded dev bridge was misreported");
        }
        var decoded = CoreIntegrity.Counters.decode(0xabcd_1234_0011_ffffL);
        test.assertTrue(decoded.clientLoads() == 0xabcd && decoded.clientRewrites() == 0x1234
                && decoded.clientWeaves() == 17 && decoded.bridgeBaselineWrites() == 0xffff,
                "native counter fields decoded incorrectly");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void rejectsIncompleteNativePortBindings(GameTestHelper test) {
        var active = new java.lang.invoke.MethodHandle[NativeBridge.EXPECTED_PORTS];
        active[0] = java.lang.invoke.MethodHandles.empty(
                java.lang.invoke.MethodType.methodType(boolean.class, Object.class));
        active[5] = java.lang.invoke.MethodHandles.empty(
                java.lang.invoke.MethodType.methodType(boolean.class, ClassLoader.class, byte[].class));
        // A status handle with the wrong return type must not count as registered.
        active[2] = java.lang.invoke.MethodHandles.constant(int.class, 0);
        test.assertTrue(NativeBridge.verifiedPorts(null) == 0
                && NativeBridge.verifiedPorts(new java.lang.invoke.MethodHandle[NativeBridge.EXPECTED_PORTS - 1]) == 0
                && NativeBridge.verifiedPorts(active) == 2, "partial or ill-typed native ports counted as ready");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void inventoryItemsProtectsOnlySelectedHolder(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var player = new ServerPlayer(server, level, new GameProfile(UUID.randomUUID(), "NocItemsFixture"));
        var other = new ServerPlayer(server, level, player.getGameProfile());
        Map<UUID, ServerPlayer> index = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(index).put(player.getUUID(), player);
        var inventory = player.getInventory();
        var originalItems = inventory.items;
        try {
            var blade = NocturneMod.BLADE.get().getDefaultInstance();
            inventory.items.set(0, blade);
            inventory.items.set(2, new ItemStack(Items.STICK, 2));
            InventoryItemsGuard.install(player);
            var guarded = inventory.items;
            InventoryItemsGuard.install(player);
            test.assertTrue(guarded == inventory.items && inventory.compartments.get(0) == guarded,
                    "inventory guard installation lost aliasing or idempotence");
            guarded.set(0, ItemStack.EMPTY);
            guarded.clear();
            test.assertTrue(guarded.get(0) == blade && guarded.get(2).isEmpty() && guarded.size() == 36,
                    "clear disarmed holder or retained an ordinary item");
            guarded.subList(0, 1).set(0, ItemStack.EMPTY);
            guarded.replaceAll(stack -> ItemStack.EMPTY);
            var iterator = guarded.listIterator();
            iterator.next();
            iterator.set(ItemStack.EMPTY);
            test.assertTrue(guarded.get(0) == blade, "list view or iterator bypassed the selected slot policy");
            inventory.selected = 1;
            guarded.set(0, ItemStack.EMPTY);
            guarded.set(1, new ItemStack(Items.STICK));
            test.assertTrue(guarded.get(0) == blade && guarded.get(1).is(Items.STICK) && inventory.selected == 1,
                    "inventory-wide blade slot lost protection or ordinary selected-slot write failed");
            other.getInventory().items.set(0, blade.copy());
            InventoryItemsGuard.install(other);
            test.assertTrue(!(other.getInventory().items instanceof InventoryItemsGuard),
                    "unregistered same-profile object acquired storage protection");
            InventoryItemsGuard.uninstall(player);
            test.assertTrue(inventory.items == originalItems && inventory.compartments.get(0) == originalItems,
                    "uninstall failed to restore the shared storage");
        } finally {
            InventoryItemsGuard.uninstall(player);
            index.remove(player.getUUID(), player);
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void holdingAndSlotSwitch(GameTestHelper test) {
        var server = test.getLevel().getServer();
        var player = new ServerPlayer(server, test.getLevel(), new GameProfile(UUID.randomUUID(), "NocFixture"));
        var sameProfile = new ServerPlayer(server, test.getLevel(), player.getGameProfile());
        Map<UUID, ServerPlayer> playerIndex = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(playerIndex).put(player.getUUID(), player);
        try {
            var blade = NocturneMod.BLADE.get().getDefaultInstance();
            player.getInventory().setItem(0, blade);
            sameProfile.getInventory().setItem(0, blade.copy());
            var source = player.damageSources().generic();
            test.assertTrue(MinecraftForge.EVENT_BUS.post(new LivingAttackEvent(player, source, 10)),
                    "actual selected holder was not protected");
            test.assertTrue(!MinecraftForge.EVENT_BUS.post(new LivingAttackEvent(sameProfile, source, 10)),
                    "an unregistered object with the same profile received protection");
            boolean asm = CoreIntegrity.asmActive();
            if (asm) {
                player.setHealth(0);
                test.assertTrue(player.getHealth() == player.getMaxHealth(), "setHealth lowered the holder's health");
            } else {
                test.assertTrue(CombatHooks.guardHealth(player, 0), "holder health policy did not block a zero write");
            }
            EntityDataAccessor<Float> health = ObfuscationReflectionHelper.getPrivateValue(
                    LivingEntity.class, null, "f_20961_");
            player.getEntityData().set(Objects.requireNonNull(health), 0.0F);
            MinecraftForge.EVENT_BUS.post(new TickEvent.PlayerTickEvent(TickEvent.Phase.END, player));
            test.assertTrue(player.getHealth() >= 20.0F && player.getHealth() == player.getMaxHealth(),
                    "zero health write survived the tick boundary");
            var inventory = player.getInventory();
            if (asm) {
                inventory.setItem(0, ItemStack.EMPTY);
                inventory.clearContent();
                inventory.dropAll();
                test.assertTrue(inventory.removeItem(0, 1).isEmpty() && inventory.removeItemNoUpdate(0).isEmpty()
                        && inventory.removeFromSelected(true).isEmpty(), "held blade was removed");
                inventory.removeItem(blade);
                player.kill();
                player.die(source);
                test.assertTrue(!player.isDeadOrDying() && !player.isRemoved(), "holder death was not blocked");
            } else {
                test.assertTrue(CombatHooks.guardInventory(inventory, 0, ItemStack.EMPTY)
                        && HolderGuard.protectInventorySlot(inventory, 0)
                        && HolderGuard.protectInventoryStack(inventory, blade), "holder inventory policy refused blade");
                test.assertTrue(CombatHooks.guardHolderLife(player, true), "holder life policy refused holder");
            }
            inventory.setItem(2, new ItemStack(Items.STICK, 2));
            test.assertTrue(HolderGuard.clearInventory(inventory) && inventory.getItem(2).isEmpty()
                    && inventory.getSelected() == blade, "bulk clear failed to isolate the blade");
            var sourceInventory = sameProfile.getInventory();
            sourceInventory.selected = 3;
            sourceInventory.setItem(2, new ItemStack(Items.STICK, 2));
            test.assertTrue(HolderGuard.replaceInventory(inventory, sourceInventory)
                    && inventory.selected == 0 && inventory.getSelected() == blade, "bulk replace disarmed holder");
            var matcher = HolderGuard.filterInventoryRemoval(inventory, stack -> !stack.isEmpty(), -1);
            test.assertTrue(!matcher.test(blade) && matcher.test(inventory.getItem(2))
                    && HolderGuard.filterInventoryRemoval(inventory, stack -> true, 0).test(blade),
                    "matching removal or count-only query has incorrect scope");
            if (asm) test.assertTrue(inventory.clearOrCountMatchingItems(stack -> !stack.isEmpty(), -1,
                    new SimpleContainer(1)) == 2 && inventory.getSelected() == blade, "matching removal deleted blade");
            test.assertTrue(!HolderGuard.protectInventorySlot(sourceInventory, 0)
                    && !CombatHooks.guardHolderLife(sameProfile, false), "unregistered same-profile object protected");
            player.getEntityData().set(health, 0.0F);
            test.assertTrue(MinecraftForge.EVENT_BUS.post(new LivingDeathEvent(player, source))
                    && player.getHealth() >= 20.0F && player.getHealth() == player.getMaxHealth(),
                    "death event was not blocked and health restored");
            player.getInventory().selected = 1;
            inventory.setItem(1, new ItemStack(Items.DIRT));
            test.assertTrue(HolderGuard.protectInventorySlot(inventory, 0)
                    && CombatHooks.guardHolderLife(player, false)
                    && MinecraftForge.EVENT_BUS.post(new LivingAttackEvent(player, source, 10))
                    && inventory.selected == 1 && inventory.getItem(1).is(Items.DIRT),
                    "backpack/unselected blade protection failed or blocked other slot placement");
            // Simulate moving blade from slot 0 into non-hotbar backpack slot 15 and verify full protection without forcing selected slot.
            HolderArmor.releasePlayer(player);
            inventory.items.set(0, ItemStack.EMPTY);
            inventory.items.set(15, blade);
            HolderArmor.syncHolder(player);
            InventoryItemsGuard.install(player);
            test.assertTrue(CombatKernel.holding(player)
                    && HolderGuard.protectInventorySlot(inventory, 15)
                    && CombatHooks.guardInventory(inventory, 15, ItemStack.EMPTY)
                    && MinecraftForge.EVENT_BUS.post(new LivingAttackEvent(player, source, 10))
                    && inventory.selected == 1,
                    "non-hotbar backpack blade failed to protect or snapped selected slot");
            HolderArmor.releasePlayer(player);
            inventory.items.set(15, ItemStack.EMPTY);
            test.assertTrue(!HolderGuard.protectInventorySlot(inventory, 0)
                    && !HolderGuard.protectInventorySlot(inventory, 15)
                    && !CombatHooks.guardHolderLife(player, false)
                    && !MinecraftForge.EVENT_BUS.post(new LivingAttackEvent(player, source, 10)),
                    "protection remained after removing blade from inventory");
        } finally {
            HolderArmor.releasePlayer(player);
            playerIndex.remove(player.getUUID(), player);
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void factBasedRemovalIgnoresFalseRemovalQueries(GameTestHelper test) {
        var level = test.getLevel();
        var target = new Cow(EntityType.COW, level) {
            @Override
            public boolean isAlive() {
                return true;
            }

            @Override
            public RemovalReason getRemovalReason() {
                return null;
            }
        };
        target.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        test.assertTrue(level.addFreshEntity(target), "fixture did not spawn");
        var uuid = target.getUUID();
        int id = target.getId();
        test.assertTrue(Combat.execute(level, target), "false virtual removal queries blocked execution");
        test.assertTrue(EntitySlots.read(level, target, id, uuid).empty() && level.getEntity(uuid) == null,
                "target still occupies world indexes");
        test.assertTrue(ExecutedTargets.get(level).contains(uuid), "execution was not persisted");
        test.assertTrue(!Combat.execute(level, target), "duplicate execution accepted");
        var clone = Objects.requireNonNull(EntityType.COW.create(level));
        clone.setUUID(uuid);
        test.assertTrue(!level.addFreshEntity(clone), "same UUID re-entered after fact-based removal");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void holderConnectionGuardInterceptsDisconnectAndYields(GameTestHelper test) {
        AtomicBoolean active = new AtomicBoolean(true);
        EmbeddedChannel channel = new EmbeddedChannel(HolderConnectionGuard.createHandler(active::get));
        channel.config().setAutoRead(false);
        var packet = new ClientboundDisconnectPacket(Component.literal("forced kick"));
        test.assertTrue(channel.writeOutbound(packet) || channel.outboundMessages().isEmpty(),
                "outbound disconnect packet was not intercepted");
        test.assertTrue(channel.outboundMessages().isEmpty() && channel.config().isAutoRead(),
                "guarded channel leaked disconnect packet or stayed read-only");
        test.assertTrue(!channel.writeInbound(packet) && channel.inboundMessages().isEmpty(),
                "inbound clientbound disconnect packet was not blocked on server handler");
        channel.pipeline().fireExceptionCaught(new ClassCastException("simulated clientbound mismatch"));
        test.assertTrue(channel.isOpen(), "guarded channel closed on suppressed ClassCastException");
        channel.close();
        test.assertTrue(channel.isOpen(), "guarded channel closed while active");

        active.set(false);
        channel.writeOutbound(packet);
        test.assertTrue(channel.outboundMessages().size() == 1,
                "unguarded channel did not forward disconnect packet");
        channel.close().syncUninterruptibly();
        test.assertTrue(!channel.isOpen(), "unguarded channel failed to close");
        test.assertTrue(!CombatHooks.guardListenerDisconnect(null) && !CombatHooks.guardPlayerListRemove(null),
                "null connection guard unexpectedly blocked");
        test.succeed();
    }
    @GameTest(template = "regression")
    public static void committedQuarantineRequiresRepeatedRefill(GameTestHelper test) {
        var level = test.getLevel();
        var target = test.spawn(EntityType.COW, 2, 2, 2);
        var neighbor = test.spawn(EntityType.COW, 3, 2, 2);
        ExecutedTargets.get(level).record(target.getUUID());
        RetirementQuarantine.observe(level, target, true);
        RetirementQuarantine.observe(level, target, true);
        test.assertTrue(!RetirementQuarantine.isolated(target), "same-tick observations counted twice");
        test.runAfterDelay(1, () -> RetirementQuarantine.observe(level, target, true));
        test.runAfterDelay(2, () -> {
            RetirementQuarantine.observe(level, target, true);
            test.assertTrue(RetirementQuarantine.isolated(target), "repeated committed refill not isolated");
            test.assertTrue(!RetirementQuarantine.isolated(neighbor), "normal neighbor isolated");
            RetirementQuarantine.unload(level);
            test.assertTrue(!RetirementQuarantine.isolated(target), "unload leaked quarantine state");
            test.succeed();
        });
    }

    @GameTest(template = "regression")
    public static void eventRegistrationIsObservableAndIdempotent(GameTestHelper test) {
        MinecraftForge.EVENT_BUS.register(Combat.class);
        MinecraftForge.EVENT_BUS.register(HolderGuard.class);
        var pulse = new EventRegistrationAudit.Pulse();
        MinecraftForge.EVENT_BUS.post(pulse);
        test.assertTrue(pulse.observed() == 3, "combat/holder registration not observable");
        test.assertTrue(!CombatHooks.guardConnectionDisconnect(null), "missing connection was guarded");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void fallbackAimRespectsWallsAndViewCone(GameTestHelper test) {
        var level = test.getLevel();
        var viewer = FakePlayerFactory.get(level, new GameProfile(UUID.randomUUID(), "NocFallbackAim"));
        var eye = test.absoluteVec(new Vec3(1.5, 3.0, 2.5));
        viewer.moveTo(eye.x, eye.y - viewer.getEyeHeight(), eye.z, -90.0F, 0.0F);
        var visible = test.spawn(EntityType.PIG, 5, 2, 2);
        var occluded = test.spawn(EntityType.PIG, 7, 2, 2);
        var behind = test.spawn(EntityType.PIG, 0, 2, 2);
        visible.setNoAi(true);
        occluded.setNoAi(true);
        behind.setNoAi(true);
        test.setBlock(new BlockPos(6, 2, 2), Blocks.STONE.defaultBlockState());
        test.setBlock(new BlockPos(6, 3, 2), Blocks.STONE.defaultBlockState());
        test.assertTrue(Aim.verifyFallbackTarget(viewer, visible, 12.0), "clear fallback target rejected");
        test.assertTrue(!Aim.verifyFallbackTarget(viewer, occluded, 12.0), "wall-occluded fallback target accepted");
        test.assertTrue(!Aim.verifyFallbackTarget(viewer, behind, 12.0), "behind-viewer fallback target accepted");
        test.assertTrue(!Aim.verifyFallbackTarget(viewer, visible, 1.0), "out-of-range fallback target accepted");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void unauthorizedRangeUpdateRejected(GameTestHelper test) {
        var level = test.getLevel();
        var guest = FakePlayerFactory.get(level, new GameProfile(UUID.randomUUID(), "NocNonOpGuest"));
        double prevRange = NocConfig.range();
        double prevCone = NocConfig.coneReach();
        try {
            NocConfig.applyRuntimeOnly(12.0, 6.0);
            Combat.updateRangeRequest(guest, new BladeNetwork.RangeUpdate(99.0, 11.0));
            test.assertTrue(NocConfig.range() == 12.0 && NocConfig.coneReach() == 6.0,
                    "unauthorized player modified server range");
        } finally {
            NocConfig.applyRuntimeOnly(prevRange, prevCone);
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void offensiveMultiHopWrapperAndThreadLocalPurged(GameTestHelper test) {
        var level = test.getLevel();
        var customMob = new OffensiveFixtures.CustomMob(EntityType.COW, level);
        customMob.moveTo(test.absoluteVec(new Vec3(2.5, 2.0, 2.5)));
        level.addFreshEntity(customMob);
        long[] coords = new long[] {42L, 84L};
        var wrapper = new OffensiveFixtures.SnapshotWrapper(
                customMob, EntityType.COW, level, customMob.getUUID(), coords);
        OffensiveFixtures.StaticController.BACKING.clear();
        OffensiveFixtures.StaticController.BACKING.put(wrapper);
        ThreadLocal<OffensiveFixtures.SnapshotWrapper> tl = new ThreadLocal<>();
        tl.set(wrapper);
        try {
            StealthEscalation.disarmAttachedControllers(customMob, false);
            StealthEscalation.purgeThreadLocalsAndLambdas(customMob, customMob.getUUID(), "scorn.testfixture.");
            test.assertTrue(wrapper.target == null && wrapper.level == null && wrapper.id == null,
                    "multi-hop snapshot wrapper fields were not sterilized");
            test.assertTrue(OffensiveFixtures.StaticController.BACKING.table[0] == null,
                    "custom Iterable Object[] backing table slot was not cleared");
            test.assertTrue(coords[0] == 0L && coords[1] == 0L,
                    "embedded primitive ECS coordinate snapshot was not scrubbed");
            test.assertTrue(tl.get() == null,
                    "ThreadLocal wrapper reference was not purged");
        } finally {
            tl.remove();
            OffensiveFixtures.StaticController.BACKING.clear();
            customMob.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void quarantinedCustomLineageBlockedWithoutBlockingVanilla(GameTestHelper test) {
        var level = test.getLevel();
        var customA = new OffensiveFixtures.CustomMob(EntityType.COW, level);
        var customB = new OffensiveFixtures.CustomMob(EntityType.COW, level);
        var vanillaPig = test.spawn(EntityType.PIG, 2, 2, 2);
        StealthEscalation.recordQuarantinedLineage(customA);
        test.assertTrue(StealthEscalation.isQuarantinedCustomLineage(customB),
                "sibling custom subclass was not recognized as quarantined lineage");
        test.assertTrue(!StealthEscalation.isQuarantinedCustomLineage(vanillaPig),
                "vanilla entity was falsely marked as quarantined custom lineage");
        customA.discard();
        customB.discard();
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void offTableGhostEntityHarvestedAndExecuted(GameTestHelper test) {
        var level = test.getLevel();
        var ghost = new OffensiveFixtures.CustomMob(EntityType.COW, level);
        ghost.moveTo(test.absoluteVec(new Vec3(2.5, 2.0, 2.5)));
        var listener = new OffensiveFixtures.GhostBusListener();
        listener.heldGhost = ghost;
        MinecraftForge.EVENT_BUS.register(listener);
        try {
            var ghosts = StealthEscalation.collectGhostEntities(level);
            boolean found = false;
            for (var candidate : ghosts) {
                if (candidate == ghost) {
                    found = true;
                    break;
                }
            }
            test.assertTrue(found, "off-table ghost entity on event listener was not discovered");
            test.assertTrue(CombatKernel.executeGhost(level, ghost),
                    "off-table ghost entity was not executed by CombatKernel.executeGhost");
            test.assertTrue(ghost.isRemoved() || !ghost.isAlive(),
                    "executed off-table ghost remained alive");
        } finally {
            MinecraftForge.EVENT_BUS.unregister(listener);
            listener.heldGhost = null;
            ghost.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void futureTaskAndMethodHandleClosureCanceledAndCleared(GameTestHelper test) {
        var level = test.getLevel();
        var customMob = new OffensiveFixtures.CustomMob(EntityType.COW, level);
        level.addFreshEntity(customMob);
        var futureTask = OffensiveFixtures.PacketHandlerStub.wrapAsFuture(customMob);
        OffensiveFixtures.StaticController.BACKING.clear();
        OffensiveFixtures.StaticController.BACKING.put(futureTask);
        try {
            var mh = java.lang.invoke.MethodHandles.lookup()
                    .findStatic(OffensiveFixtures.PacketHandlerStub.class, "acceptBound",
                            java.lang.invoke.MethodType.methodType(void.class,
                                    net.minecraft.world.entity.Entity.class))
                    .bindTo(customMob);
            OffensiveFixtures.StaticController.BACKING.put(mh);
            StealthEscalation.disarmAttachedControllers(customMob, false);
            test.assertTrue(futureTask.isCancelled(), "FutureTask capturing custom entity was not canceled");
            test.assertTrue(OffensiveFixtures.StaticController.BACKING.table[0] == null,
                    "FutureTask closure slot was not cleared");
            test.assertTrue(OffensiveFixtures.StaticController.BACKING.table[1] == null,
                    "BoundMethodHandle closure slot was not cleared");
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        } finally {
            futureTask.cancel(true);
            OffensiveFixtures.StaticController.BACKING.clear();
            customMob.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void customNetworkHandlerPrefixMarkedDisarmed(GameTestHelper test) {
        var unused = new OffensiveFixtures.PacketHandlerStub[0];
        test.assertTrue(unused.length == 0, "array fixture init");
        StealthEscalation.disarmEventBusAndMutePrefix(OffensiveFixtures.PacketHandlerStub.class.getName());
        test.assertTrue(CombatHooks.observedHooks().contains("stealth.net_handler_disarmed"),
                "custom network handler method under disarmed prefix was not neutralized");
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void stolenMainHandRecoveryDoesNotRecurseOnInventoryGuard(GameTestHelper test) {
        var server = test.getLevel().getServer();
        var player = new ServerPlayer(server, test.getLevel(), new GameProfile(UUID.randomUUID(), "NocRecoverFixture"));
        Map<UUID, ServerPlayer> playerIndex = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(playerIndex).put(player.getUUID(), player);
        try {
            var inventory = player.getInventory();
            var blade = NocturneMod.BLADE.get().getDefaultInstance();
            inventory.setItem(0, blade);
            MinecraftForge.EVENT_BUS.post(new TickEvent.PlayerTickEvent(TickEvent.Phase.END, player));
            test.assertTrue(CombatKernel.holding(player), "holder baseline check failed");

            // Simulate external field/Unsafe slot theft bypassing Inventory.setItem.
            inventory.items.set(0, ItemStack.EMPTY);
            test.assertTrue(!CombatHooks.guardInventory(inventory, 0, blade.copy()),
                    "guardInventory rejected restoring the blade itself");
            test.assertTrue(CombatKernel.holding(player) && inventory.getItem(0).is(NocturneMod.BLADE.get()),
                    "stolen main-hand recovery failed or did not restore blade without recursion");
            inventory.setItem(0, blade.copy());
            test.assertTrue(inventory.getItem(0).is(NocturneMod.BLADE.get()),
                    "setItem with blade failed after recovery");
        } finally {
            HolderArmor.releasePlayer(player);
            playerIndex.remove(player.getUUID());
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void holderSectionRemovalIsBlockedAndNonHoldersAllowed(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var player = new ServerPlayer(server, level, new GameProfile(UUID.randomUUID(), "NocSectionFixture"));
        var cow = test.spawn(EntityType.COW, 2, 2, 2);
        Map<UUID, ServerPlayer> playerIndex = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(playerIndex).put(player.getUUID(), player);
        var section = new net.minecraft.world.level.entity.EntitySection<net.minecraft.world.level.entity.EntityAccess>(
                net.minecraft.world.level.entity.EntityAccess.class,
                net.minecraft.world.level.entity.Visibility.TICKING);
        try {
            player.getInventory().setItem(9, NocturneMod.BLADE.get().getDefaultInstance());
            section.add(player);
            section.add(cow);
            test.assertTrue(CombatHooks.guardSectionRemoval(player),
                    "guardSectionRemoval did not protect backpack holder");
            test.assertTrue(!CombatHooks.guardSectionRemoval(cow),
                    "guardSectionRemoval blocked ordinary entity");
            if (CoreIntegrity.asmActive()) {
                test.assertTrue(!section.remove(player) && section.getEntities().anyMatch(e -> e == player),
                        "EntitySection.remove removed active holder");
                test.assertTrue(section.remove(cow) && section.getEntities().noneMatch(e -> e == cow),
                        "EntitySection.remove blocked ordinary entity removal");
            }
        } finally {
            HolderArmor.releasePlayer(player);
            playerIndex.remove(player.getUUID());
            cow.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void transientSectionMoveRemainsAllowedForHolder(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var player = new ServerPlayer(server, level, new GameProfile(UUID.randomUUID(), "NocTransientMoveFixture"));
        Map<UUID, ServerPlayer> playerIndex = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(playerIndex).put(player.getUUID(), player);
        var prevCallback = player.levelCallback;
        try {
            player.getInventory().setItem(9, NocturneMod.BLADE.get().getDefaultInstance());
            player.setPosRaw(0.5, 64.0, 0.5);
            var transientMgr = new net.minecraft.world.level.entity.TransientEntitySectionManager<>(
                    net.minecraft.world.level.entity.EntityAccess.class,
                    new net.minecraft.world.level.entity.LevelCallback<>() {
                        @Override public void onCreated(net.minecraft.world.level.entity.EntityAccess e) {}
                        @Override public void onDestroyed(net.minecraft.world.level.entity.EntityAccess e) {}
                        @Override public void onTickingStart(net.minecraft.world.level.entity.EntityAccess e) {}
                        @Override public void onTickingEnd(net.minecraft.world.level.entity.EntityAccess e) {}
                        @Override public void onTrackingStart(net.minecraft.world.level.entity.EntityAccess e) {}
                        @Override public void onTrackingEnd(net.minecraft.world.level.entity.EntityAccess e) {}
                        @Override public void onSectionChange(net.minecraft.world.level.entity.EntityAccess e) {}
                    });
            transientMgr.addEntity(player);
            long oldKey = net.minecraft.core.SectionPos.asLong(player.blockPosition());
            player.setPosRaw(32.5, 64.0, 32.5);
            player.levelCallback.onMove();
            long newKey = net.minecraft.core.SectionPos.asLong(player.blockPosition());
            test.assertTrue(oldKey != newKey, "section key did not change");
            @SuppressWarnings("unchecked")
            var sections = (net.minecraft.world.level.entity.EntitySectionStorage<net.minecraft.world.level.entity.EntityAccess>)
                    ObfuscationReflectionHelper.getPrivateValue(
                            net.minecraft.world.level.entity.TransientEntitySectionManager.class, transientMgr, "f_157638_");
            var oldSec = sections.getSection(oldKey);
            var newSec = sections.getSection(newKey);
            test.assertTrue(oldSec == null || oldSec.getEntities().noneMatch(e -> e == player),
                    "old transient section still retains moved holder");
            test.assertTrue(newSec != null && newSec.getEntities().anyMatch(e -> e == player),
                    "new transient section does not contain moved holder");
        } finally {
            player.setLevelCallback(prevCallback);
            HolderArmor.releasePlayer(player);
            playerIndex.remove(player.getUUID());
        }
        test.succeed();
    }

}
