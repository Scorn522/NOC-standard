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
        var state = NativeBridge.integrityState();
        test.assertTrue(!state.portsBound() && state.verifiedPorts() == 0 && !state.ready(),
                "standard edition must report offline NoArg JNI ports without false readiness");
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
        MinecraftForge.EVENT_BUS.register(RevivalLinks.class);
        var pulse = new EventRegistrationAudit.Pulse();
        MinecraftForge.EVENT_BUS.post(pulse);
        test.assertTrue(pulse.observed() == 7, "combat/holder/revival registration not observable");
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

    @GameTest(template = "regression")
    public static void shieldedEncryptedHealthDelegatesAndBridgeZeroed(GameTestHelper test) {
        var level = test.getLevel();
        var target = new OffensiveFixtures.ShieldedHealthMob(EntityType.SHEEP, level);
        var neighbor = new OffensiveFixtures.ShieldedHealthMob(EntityType.SHEEP, level);
        target.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        neighbor.moveTo(test.absoluteVec(new Vec3(3, 2, 2)));
        test.assertTrue(level.addFreshEntity(target) && level.addFreshEntity(neighbor),
                "shielded health fixtures did not spawn");
        try {
            // External call to healthDispatch must be rejected by StackWalker caller check
            test.assertTrue(target.healthDispatch("alpha", Float.valueOf(0.0F)) == null,
                    "external caller unexpectedly bypassed StackWalker check");
            test.assertTrue("alpha".equals(CombatHooks.readFirstStaticToken(
                    OffensiveFixtures.ShieldedHealthMob.class,
                    OffensiveFixtures.ShieldedHealthMob.class.getName(), "TOKENS")),
                    "readFirstStaticToken failed to resolve inherited static token list");
            test.assertTrue(target.getHealth() == 10.0F && neighbor.getHealth() == 10.0F,
                    "unexpected initial shielded health");
            target.remove(net.minecraft.world.entity.Entity.RemovalReason.DISCARDED);
            test.assertTrue(!target.isRemoved(), "remove bypassed initial positive shielded health");

            if (CoreIntegrity.asmActive()) {
                test.assertTrue(Combat.execute(level, target), "execution failed on shielded health mob");
                test.assertTrue(target.getHealth() == 0.0F,
                        "executed shielded entity getHealth() remained non-zero: " + target.getHealth());
                test.assertTrue(!target.isAlive(),
                        "executed shielded entity internal-delegate isAlive() remained true");
                Object[] delegated = target.healthDispatch();
                test.assertTrue(delegated != null && delegated.length > 0 && ((Float) delegated[0]).floatValue() == 0.0F,
                        "internal 1-hop health delegate did not return 0.0F for retired target");
                test.assertTrue(OffensiveFixtures.ShieldedHealthMob.expectedZeroToken().equals(target.rawEncryptedState()),
                        "encrypted backing synched key was not rewritten to 0.0F via self-class bridge: "
                                + target.rawEncryptedState());
            } else {
                test.assertTrue(!Combat.execute(level, target),
                        "expected shielded remove() refusal in userdev without ASM active");
            }
            // Same-class unattacked sibling must remain untouched
            test.assertTrue(neighbor.getHealth() == 10.0F && neighbor.isAlive(),
                    "same-class sibling health was poisoned");
        } finally {
            StealthEscalation.purgeEntityFromStaticContainers(neighbor);
            if (!neighbor.isRemoved()) {
                Combat.execute(level, neighbor);
            }
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void stubbedSetHealthDataItemZeroedAndMapArrayPurged(GameTestHelper test) {
        var level = test.getLevel();
        var target = new OffensiveFixtures.LegacyStubHealthMob(EntityType.SHEEP, level);
        target.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        test.assertTrue(level.addFreshEntity(target), "legacy stub mob did not spawn");
        OffensiveFixtures.MapArrayStaticHolder.BUCKETS[0].put(
                42L, new OffensiveFixtures.SnapshotWrapper(
                        target, target.getType(), level, target.getUUID(), new long[]{1L, 2L}));
        try {
            EntityDataAccessor<Float> health = ObfuscationReflectionHelper.getPrivateValue(
                    LivingEntity.class, null, "f_20961_");
            Objects.requireNonNull(health);
            test.assertTrue(target.getEntityData().get(health) > 0.0F, "expected initial DataItem health > 0");
            test.assertTrue(Combat.execute(level, target), "execution failed on stubbed setHealth mob");
            test.assertTrue(target.getEntityData().get(health) == 0.0F,
                    "underlying DATA_HEALTH_ID DataItem value was not directly zeroed: "
                            + target.getEntityData().get(health));
            StealthEscalation.purgeEntityFromStaticContainers(target);
            test.assertTrue(OffensiveFixtures.MapArrayStaticHolder.BUCKETS[0].isEmpty(),
                    "static Map[] container still retained executed target wrapper");
            if (CoreIntegrity.asmActive()) {
                Class<?> hiddenCls = OffensiveFixtures.HiddenShellLoader.loadHiddenNoParam(
                        OffensiveFixtures.ShieldedHealthMob.class);
                test.assertTrue(hiddenCls != null && hiddenCls.isHidden(), "hidden shell did not load as hidden");
                boolean hasBridge = false;
                for (java.lang.reflect.Method m : hiddenCls.getDeclaredMethods()) {
                    if ("noc$syncHealthBridge".equals(m.getName())) {
                        hasBridge = true;
                        break;
                    }
                }
                test.assertTrue(hasBridge, "hidden shell loaded via Lookup.defineHiddenClass bypassed ASM bridge");
            }
        } catch (Throwable failure) {
            test.fail("unexpected exception in stubbedSetHealthDataItemZeroedAndMapArrayPurged: " + failure);
            return;
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void modeSwitchesSyncHealthOnlyAndEraseOnlyBehavior(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = FakePlayerFactory.getMinecraft(server.overworld());
        var leftTarget = new OffensiveFixtures.LegacyStubHealthMob(EntityType.SHEEP, level);
        var rightTarget = new OffensiveFixtures.LegacyStubHealthMob(EntityType.SHEEP, level);
        var eraseOnlyMob = test.spawn(EntityType.PIG, 3, 2, 3);
        var bothOffMob = test.spawn(EntityType.PIG, 4, 2, 3);
        leftTarget.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        rightTarget.moveTo(test.absoluteVec(new Vec3(2.5, 2, 2.5)));
        actor.moveTo(test.absoluteVec(new Vec3(1.5, 2, 1.5)));
        actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND,
                NocturneMod.BLADE.get().getDefaultInstance());
        test.assertTrue(level.addFreshEntity(leftTarget) && level.addFreshEntity(rightTarget),
                "mode test fixtures did not spawn");
        double prevRange = NocConfig.range();
        double prevCone = NocConfig.coneReach();
        boolean prevZero = NocConfig.zeroHealthEnabled();
        boolean prevErase = NocConfig.eraseEnabled();
        try {
            EntityDataAccessor<Float> healthKey = ObfuscationReflectionHelper.getPrivateValue(
                    LivingEntity.class, null, "f_20961_");
            Objects.requireNonNull(healthKey);

            // 1. Both OFF: neither left nor right click mutates health or erases target
            NocConfig.applyRuntimeOnly(12.0, 6.0, false, false);
            test.assertTrue(!Combat.dispatchActionForTest(level, actor, bothOffMob, false),
                    "left-click dispatch unexpectedly succeeded with both modes off");
            test.assertTrue(!Combat.dispatchActionForTest(level, actor, bothOffMob, true),
                    "right-click dispatch unexpectedly succeeded with both modes off");
            test.assertTrue(bothOffMob.isAlive() && !bothOffMob.isRemoved() && bothOffMob.getHealth() > 0.0F,
                    "both-off mode mutated entity");

            // 2. Zero-Health ON, Erase OFF: both left and right click zero health without discard/retire
            NocConfig.applyRuntimeOnly(12.0, 6.0, true, false);
            test.assertTrue(Combat.dispatchActionForTest(level, actor, leftTarget, false),
                    "left-click zeroHealthOnly failed");
            test.assertTrue(leftTarget.getEntityData().get(healthKey) == 0.0F,
                    "left-click zeroHealthOnly did not zero DataItem health");
            test.assertTrue(!leftTarget.isRemoved() && !CombatHooks.isRetired(leftTarget)
                    && level.getEntity(leftTarget.getUUID()) == leftTarget,
                    "zeroHealthOnly unexpectedly discarded/retired leftTarget");

            test.assertTrue(Combat.dispatchActionForTest(level, actor, rightTarget, true),
                    "right-click zeroHealthOnly failed");
            test.assertTrue(rightTarget.getEntityData().get(healthKey) == 0.0F,
                    "right-click zeroHealthOnly did not zero DataItem health");
            test.assertTrue(!rightTarget.isRemoved() && !CombatHooks.isRetired(rightTarget),
                    "zeroHealthOnly unexpectedly discarded/retired rightTarget");

            // 3. Zero-Health OFF, Erase ON: target is removed/retired without zeroing DATA_HEALTH_ID or guardRetiredHealth
            NocConfig.applyRuntimeOnly(12.0, 6.0, false, true);
            test.assertTrue(Combat.dispatchActionForTest(level, actor, eraseOnlyMob, false),
                    "erase-only dispatch failed");
            test.assertTrue(eraseOnlyMob.isRemoved() && CombatHooks.isRetired(eraseOnlyMob),
                    "erase-only did not retire target");
            test.assertTrue(eraseOnlyMob.getEntityData().get(healthKey) > 0.0F,
                    "erase-only unexpectedly zeroed DataItem health");
            test.assertTrue(!CombatHooks.guardRetiredHealth(eraseOnlyMob),
                    "guardRetiredHealth returned true while zeroHealthEnabled=false");
        } finally {
            NocConfig.applyRuntimeOnly(prevRange, prevCone, prevZero, prevErase);
            actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND, ItemStack.EMPTY);
            leftTarget.discard();
            rightTarget.discard();
            if (!bothOffMob.isRemoved()) bothOffMob.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void hiddenNumericHealthSyncAndZeroLock(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = FakePlayerFactory.getMinecraft(server.overworld());
        var boss = new OffensiveFixtures.HiddenNumericHealthBoss(EntityType.SHEEP, level);
        boss.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        actor.moveTo(test.absoluteVec(new Vec3(1.5, 2, 1.5)));
        actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND,
                NocturneMod.BLADE.get().getDefaultInstance());
        test.assertTrue(level.addFreshEntity(boss), "HiddenNumericHealthBoss failed to spawn");
        double prevRange = NocConfig.range();
        double prevCone = NocConfig.coneReach();
        boolean prevZero = NocConfig.zeroHealthEnabled();
        boolean prevErase = NocConfig.eraseEnabled();
        try {
            NocConfig.applyRuntimeOnly(12.0, 6.0, true, false);
            test.assertTrue(Math.abs(boss.getHealth() - 646.0F) < 1.0e-3F,
                    "HiddenNumericHealthBoss initial health mismatch: " + boss.getHealth());
            test.assertTrue(Combat.dispatchActionForTest(level, actor, boss, false),
                    "zeroHealthOnly dispatch failed for HiddenNumericHealthBoss");
            test.assertTrue(Double.parseDouble(boss.rawHiddenString()) == 0.0D,
                    "hidden string DataItem was not zeroed: " + boss.rawHiddenString());
            test.assertTrue(boss.rawHiddenInt() == 0,
                    "hidden int DataItem was not zeroed: " + boss.rawHiddenInt());
            test.assertTrue(Math.abs(boss.rawDecoyAnim() - 0.75F) < 1.0e-3F,
                    "decoy animation DataItem was falsely overwritten: " + boss.rawDecoyAnim());
            test.assertTrue(!boss.isRemoved() && !CombatHooks.isRetired(boss),
                    "zeroHealthOnly unexpectedly erased or retired HiddenNumericHealthBoss");

            if (CoreIntegrity.asmActive()) {
                test.assertTrue(boss.rawPrivateQz() == 0.0D,
                        "getHealth-discovered private field qz was not zeroed: " + boss.rawPrivateQz());
                test.assertTrue(boss.getHealth() == 0.0F,
                        "HiddenNumericHealthBoss getHealth remained non-zero: " + boss.getHealth());

                boss.tryRegenTick();
                CombatKernel.fallbackTick(level);
                test.assertTrue(boss.getHealth() == 0.0F,
                        "HiddenNumericHealthBoss regenerated past zeroHealthOnly lock: " + boss.getHealth());
                test.assertTrue(Double.parseDouble(boss.rawHiddenString()) == 0.0D
                        && boss.rawHiddenInt() == 0 && boss.rawPrivateQz() == 0.0D,
                        "ZeroedHealth lock failed to contain rebound across tick: str="
                                + boss.rawHiddenString() + " int=" + boss.rawHiddenInt() + " qz=" + boss.rawPrivateQz());
            }
        } finally {
            NocConfig.applyRuntimeOnly(prevRange, prevCone, prevZero, prevErase);
            actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND, ItemStack.EMPTY);
            boss.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void holderMovementAndEffectImmunity(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = new ServerPlayer(server, level, new GameProfile(UUID.randomUUID(), "NocMoveFixture"));
        Map<UUID, ServerPlayer> playerIndex = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(playerIndex).put(actor.getUUID(), actor);
        var mob = test.spawn(EntityType.SHEEP, new BlockPos(2, 2, 2));
        var actorPos = test.absoluteVec(new Vec3(1.5, 2, 1.5));
        actor.setPos(actorPos.x, actorPos.y, actorPos.z);
        actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND,
                NocturneMod.BLADE.get().getDefaultInstance());
        try {
            HolderArmor.syncHolder(actor);
            actor.connection = new net.minecraft.server.network.ServerGamePacketListenerImpl(
                    server,
                    new net.minecraft.network.Connection(net.minecraft.network.protocol.PacketFlow.SERVERBOUND),
                    actor);

            var moveAttr = actor.getAttribute(net.minecraft.world.entity.ai.attributes.Attributes.MOVEMENT_SPEED);
            test.assertTrue(moveAttr != null && moveAttr.getValue() >= 0.1D,
                    "holder MOVEMENT_SPEED dropped below baseline before attack");

            moveAttr.setBaseValue(0.0D);
            var slowMod = new net.minecraft.world.entity.ai.attributes.AttributeModifier(
                    "noc.test.freeze", -1.0D,
                    net.minecraft.world.entity.ai.attributes.AttributeModifier.Operation.MULTIPLY_TOTAL);
            moveAttr.addTransientModifier(slowMod);
            HolderArmor.healTickFast(actor);
            test.assertTrue(moveAttr.getValue() >= 0.1D && moveAttr.getModifier(slowMod.getId()) == null,
                    "holder MOVEMENT_SPEED was frozen or negative modifier persisted: value=" + moveAttr.getValue());

            actor.getAbilities().setWalkingSpeed(0.0F);
            actor.getCooldowns().addCooldown(NocturneMod.BLADE.get(), 100);
            HolderArmor.healTickFast(actor);
            test.assertTrue(actor.getAbilities().getWalkingSpeed() >= 0.1F,
                    "holder walkingSpeed was not restored: " + actor.getAbilities().getWalkingSpeed());
            test.assertTrue(!actor.getCooldowns().isOnCooldown(NocturneMod.BLADE.get()),
                    "holder blade cooldown was not cleared");

            actor.addEffect(new net.minecraft.world.effect.MobEffectInstance(
                    net.minecraft.world.effect.MobEffects.MOVEMENT_SLOWDOWN, 200, 4));
            HolderArmor.healTickFast(actor);
            test.assertTrue(!actor.hasEffect(net.minecraft.world.effect.MobEffects.MOVEMENT_SLOWDOWN),
                    "harmful slowness effect remained on blade holder");

            mob.addEffect(new net.minecraft.world.effect.MobEffectInstance(
                    net.minecraft.world.effect.MobEffects.MOVEMENT_SLOWDOWN, 200, 1));
            test.assertTrue(mob.hasEffect(net.minecraft.world.effect.MobEffects.MOVEMENT_SLOWDOWN),
                    "non-holder mob was falsely shielded from slowness");
        } finally {
            actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND, ItemStack.EMPTY);
            HolderArmor.releasePlayer(actor);
            playerIndex.remove(actor.getUUID(), actor);
            mob.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void holderInventorySwapAndSwingGuard(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = new ServerPlayer(server, level, new GameProfile(UUID.randomUUID(), "NocInvSwapFixture"));
        Map<UUID, ServerPlayer> playerIndex = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(playerIndex).put(actor.getUUID(), actor);
        var actorPos = test.absoluteVec(new Vec3(1.5, 2, 1.5));
        actor.setPos(actorPos.x, actorPos.y, actorPos.z);
        var inv = actor.getInventory();
        inv.selected = 0;
        inv.setItem(0, NocturneMod.BLADE.get().getDefaultInstance());
        inv.setItem(1, new ItemStack(Items.STICK, 3));
        inv.offhand.set(0, new ItemStack(Items.APPLE, 2));
        try {
            HolderArmor.syncHolder(actor);
            actor.connection = new net.minecraft.server.network.ServerGamePacketListenerImpl(
                    server,
                    new net.minecraft.network.Connection(net.minecraft.network.protocol.PacketFlow.SERVERBOUND),
                    actor);

            OffensiveFixtures.SpoofedIdentityAndInventoryBoss.forceSwing(actor);
            if (CoreIntegrity.asmActive()) {
                test.assertTrue(!actor.swinging && actor.swingTime == 0,
                        "foreign swing was not blocked on blade holder");
            }

            OffensiveFixtures.SpoofedIdentityAndInventoryBoss.tamperHolderInventory(actor);
            OffensiveFixtures.SpoofedIdentityAndInventoryBoss.clearListDirect(inv.items);
            if (CoreIntegrity.asmActive()) {
                test.assertTrue(inv.items.size() == 36
                                && inv.items.get(0).is(NocturneMod.BLADE.get())
                                && inv.items.get(1).is(Items.STICK)
                                && inv.offhand.get(0).is(Items.APPLE),
                        "foreign PUTFIELD/clear tampered holder inventory despite ASM guard");
            }

            // Simulate direct reflection/Unsafe swap bypassing PUTFIELD and verify runtime structure repair.
            ObfuscationReflectionHelper.setPrivateValue(net.minecraft.world.entity.player.Inventory.class, inv,
                    new net.minecraft.core.NonNullList<ItemStack>(java.util.List.of(), ItemStack.EMPTY) {}, "f_35974_");
            ObfuscationReflectionHelper.setPrivateValue(net.minecraft.world.entity.player.Inventory.class, inv,
                    new net.minecraft.core.NonNullList<ItemStack>(java.util.List.of(), ItemStack.EMPTY) {}, "f_35976_");
            HolderArmor.healTickFast(actor);
            test.assertTrue(inv.items.size() == 36 && inv.armor.size() == 4 && inv.offhand.size() == 1
                            && inv.compartments.size() == 3
                            && inv.items.get(0).is(NocturneMod.BLADE.get())
                            && inv.items.get(1).is(Items.STICK)
                            && inv.offhand.get(0).is(Items.APPLE),
                    "runtime repair failed to restore swapped inventory compartments/snapshot");
        } finally {
            inv.setItem(0, ItemStack.EMPTY);
            HolderArmor.releasePlayer(actor);
            playerIndex.remove(actor.getUUID(), actor);
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void spoofedRandomIdUuidEntityExecution(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = new ServerPlayer(server, level, new GameProfile(UUID.randomUUID(), "NocSpoofAimFixture"));
        Map<UUID, ServerPlayer> playerIndex = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(playerIndex).put(actor.getUUID(), actor);
        var actorPos = test.absoluteVec(new Vec3(1.5, 2, 1.5));
        actor.setPos(actorPos.x, actorPos.y, actorPos.z);
        actor.setYRot(-90.0F);
        actor.setXRot(0.0F);
        actor.getInventory().selected = 0;
        actor.getInventory().setItem(0, NocturneMod.BLADE.get().getDefaultInstance());

        var boss = new OffensiveFixtures.SpoofedIdentityAndInventoryBoss(EntityType.SHEEP, level);
        var bossPos = test.absoluteVec(new Vec3(3.5, 2, 1.5));
        boss.setPos(bossPos.x, bossPos.y, bossPos.z);
        test.assertTrue(level.addFreshEntity(boss), "SpoofedIdentityAndInventoryBoss failed to spawn");
        double prevRange = NocConfig.range();
        double prevCone = NocConfig.coneReach();
        boolean prevZero = NocConfig.zeroHealthEnabled();
        boolean prevErase = NocConfig.eraseEnabled();
        try {
            HolderArmor.syncHolder(actor);
            NocConfig.applyRuntimeOnly(12.0, 6.0, true, true);
            OffensiveFixtures.SpoofedIdentityAndInventoryBoss.hijackCommandDispatcher(server);

            var picked = Aim.pick(actor);
            test.assertTrue(picked == boss, "Aim.pick failed to locate spoofed identity/pos entity: picked=" + picked);
            var swept = Aim.sweepTargets(actor, 12.0);
            test.assertTrue(swept.contains(boss), "Aim.sweepTargets missed spoofed identity/pos entity");

            test.assertTrue(Combat.dispatchActionForTest(level, actor, boss, false),
                    "execution failed on spoofed identity/pos entity");
            test.assertTrue(CombatHooks.isRetired(boss)
                            && boss.removalReason == net.minecraft.world.entity.Entity.RemovalReason.DISCARDED,
                    "spoofed entity was not retired/discarded");
            test.assertTrue(java.math.BigDecimal.ZERO.equals(boss.getCustomHealthDecimal()),
                    "BigDecimal health field was not zeroed on execution");
            test.assertTrue(java.math.BigInteger.ZERO.equals(boss.getCustomShieldBigInt()),
                    "BigInteger shield field was not zeroed on execution");
            test.assertTrue(!OffensiveFixtures.SpoofedIdentityAndInventoryBoss.worldHijackFlag,
                    "static boolean hijack flag was not reset on execution");
            test.assertTrue(OffensiveFixtures.SpoofedIdentityAndInventoryBoss.cachedBoss == null,
                    "static entity cache was not cleared on execution");
            test.assertTrue(server.getCommands().getDispatcher().getClass() == com.mojang.brigadier.CommandDispatcher.class,
                    "hijacked CommandDispatcher subclass was not restored");
            test.assertTrue(CombatHooks.blockInsertion((net.minecraft.world.level.entity.EntityAccess) null),
                    "null EntityAccess insertion was not blocked");
            var slots = EntitySlots.read(level, boss,
                    StealthEscalation.rawEntityId(boss), StealthEscalation.rawEntityUuid(boss));
            test.assertTrue(slots.empty(), "spoofed entity left residual level slots: " + slots);

            var clone = new OffensiveFixtures.SpoofedIdentityAndInventoryBoss(EntityType.SHEEP, level);
            clone.setPos(bossPos.x, bossPos.y, bossPos.z);
            test.assertTrue(CombatHooks.blockInsertion(clone),
                    "short respawn-window block failed to stop immediate re-insertion");

            var packetBuf = new net.minecraft.network.FriendlyByteBuf(io.netty.buffer.Unpooled.buffer());
            var sent = new BladeNetwork.Removed(level.dimension().location(), 42, boss.getUUID(),
                    "SpoofedBoss", "minecraft:sheep", true);
            sent.encode(packetBuf);
            var decoded = BladeNetwork.Removed.decode(packetBuf);
            packetBuf.release();
            test.assertTrue("minecraft:sheep".equals(decoded.typeKey()) && decoded.anomalous()
                            && "SpoofedBoss".equals(decoded.label()) && decoded.id() == 42,
                    "BladeNetwork.Removed round-trip lost anomalous typeKey metadata");
        } finally {
            OffensiveFixtures.SpoofedIdentityAndInventoryBoss.worldHijackFlag = false;
            OffensiveFixtures.SpoofedIdentityAndInventoryBoss.cachedBoss = null;
            OffensiveFixtures.SpoofedIdentityAndInventoryBoss.restoreCommandDispatcher(server);
            NocConfig.applyRuntimeOnly(prevRange, prevCone, prevZero, prevErase);
            actor.getInventory().setItem(0, ItemStack.EMPTY);
            HolderArmor.releasePlayer(actor);
            playerIndex.remove(actor.getUUID(), actor);
            boss.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void stage2DefenseAndTopologyHooks(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = new ServerPlayer(server, level, new GameProfile(UUID.randomUUID(), "NocStage2Fixture"));
        Map<UUID, ServerPlayer> playerIndex = ObfuscationReflectionHelper.getPrivateValue(
                PlayerList.class, server.getPlayerList(), "f_11197_");
        Objects.requireNonNull(playerIndex).put(actor.getUUID(), actor);
        var actorPos = test.absoluteVec(new Vec3(1.5, 2, 1.5));
        actor.setPos(actorPos.x, actorPos.y, actorPos.z);
        var retired = new OffensiveFixtures.CustomMob(EntityType.COW, level);
        var retiredPos = test.absoluteVec(new Vec3(2.5, 2, 1.5));
        retired.setPos(retiredPos.x, retiredPos.y, retiredPos.z);
        var active = test.spawn(EntityType.PIG, 2, 2, 2);
        active.setNoAi(true);
        try {
            test.assertTrue(level.addFreshEntity(retired), "stage2 fixture failed to spawn");
            actor.getInventory().selected = 0;
            actor.getInventory().setItem(0, NocturneMod.BLADE.get().getDefaultInstance());
            HolderArmor.syncHolder(actor);

            // 1. Real MC @e EntitySelector + CombatHooks.filterEntityList hide retired entities
            test.assertTrue(Combat.dispatchActionForTest(level, actor, retired, false),
                    "retired fixture was not executed");
            var selector = new net.minecraft.commands.arguments.selector.EntitySelectorParser(
                    new com.mojang.brigadier.StringReader("@e")).parse();
            var foundBySelector = selector.findEntities(server.createCommandSourceStack().withLevel(level));
            test.assertTrue(!foundBySelector.contains(retired) && foundBySelector.contains(active),
                    "@e EntitySelector returned retired fixture or missed active pig");
            var filtered = CombatHooks.filterEntityList(java.util.List.of(retired, active));
            test.assertTrue(filtered.size() == 1 && filtered.get(0) == active,
                    "filterEntityList failed to drop retired entity: " + filtered);

            // 2. EventBus unregister/shutdown guard + shutdown flag auto-reset
            CombatHooks.safeEventBusUnregister(MinecraftForge.EVENT_BUS, HolderGuard.class);
            CombatHooks.safeEventBusShutdown(MinecraftForge.EVENT_BUS);
            var shutdownField = MinecraftForge.EVENT_BUS.getClass().getDeclaredField("shutdown");
            shutdownField.setAccessible(true);
            shutdownField.setBoolean(MinecraftForge.EVENT_BUS, true);
            EventRegistrationAudit.resetBusShutdownIfNeeded(MinecraftForge.EVENT_BUS);
            test.assertTrue(!shutdownField.getBoolean(MinecraftForge.EVENT_BUS),
                    "EventRegistrationAudit failed to clear forced shutdown flag");
            var pulse = new EventRegistrationAudit.Pulse();
            MinecraftForge.EVENT_BUS.post(pulse);
            test.assertTrue(pulse.observed() == 7,
                    "EventBus guard failed to protect core listeners: mask=" + pulse.observed());

            // 3. LevelWriteGuards.sanitizeDragonParts + MethodDefense super fallback on CustomMob
            LevelWriteGuards.sanitizeDragonParts(level, retired);
            var stubborn = new OffensiveFixtures.CustomMob(EntityType.COW, level);
            stubborn.setPos(retiredPos.x, retiredPos.y, retiredPos.z);
            level.addFreshEntity(stubborn);
            MethodDefense.escalateSuperFallback(stubborn);
            test.assertTrue(stubborn.isRemoved(), "MethodDefense.escalateSuperFallback failed to discard CustomMob");
        } catch (ReflectiveOperationException | com.mojang.brigadier.exceptions.CommandSyntaxException e) {
            throw new RuntimeException(e);
        } finally {
            actor.getInventory().setItem(0, ItemStack.EMPTY);
            HolderArmor.releasePlayer(actor);
            playerIndex.remove(actor.getUUID(), actor);
            retired.discard();
            active.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void zeroHealthKillsExternalProtectedMapBoss(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = FakePlayerFactory.getMinecraft(server.overworld());
        var target = new OffensiveFixtures.ExternalProtectedMapBoss(EntityType.SHEEP, level);
        var sibling = new OffensiveFixtures.ExternalProtectedMapBoss(EntityType.SHEEP, level);
        target.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        sibling.moveTo(test.absoluteVec(new Vec3(10, 2, 10)));
        actor.moveTo(test.absoluteVec(new Vec3(1.5, 2, 1.5)));
        actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND,
                NocturneMod.BLADE.get().getDefaultInstance());
        test.assertTrue(level.addFreshEntity(target) && level.addFreshEntity(sibling),
                "ExternalProtectedMapBoss failed to spawn");
        double prevRange = NocConfig.range();
        double prevCone = NocConfig.coneReach();
        boolean prevZero = NocConfig.zeroHealthEnabled();
        boolean prevErase = NocConfig.eraseEnabled();
        try {
            NocConfig.applyRuntimeOnly(12.0, 6.0, true, false);
            test.assertTrue(Combat.dispatchActionForTest(level, actor, target, false),
                    "zeroHealthOnly dispatch failed for ExternalProtectedMapBoss");
            for (int t = 0; t < 22; t++) {
                target.tick();
                CombatKernel.fallbackTick(level);
            }
            test.assertTrue(target.isRemoved() || level.getEntity(target.getUUID()) == null,
                    "ExternalProtectedMapBoss stayed in level after 22 zero-health ticks (hp="
                            + target.getHealth() + " deathTime=" + target.deathTime + ")");
            test.assertTrue(sibling.isAlive() && !sibling.isRemoved() && sibling.getHealth() >= 499.0F,
                    "Unhit ExternalProtectedMapBoss sibling was affected (hp=" + sibling.getHealth() + ")");
        } finally {
            NocConfig.applyRuntimeOnly(prevRange, prevCone, prevZero, prevErase);
            actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND, ItemStack.EMPTY);
            target.discard();
            sibling.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void zeroHealthHotRetransformsImmortalHelperBoss(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = FakePlayerFactory.getMinecraft(server.overworld());
        var target = new OffensiveFixtures.HotStaticHelperImmortalBoss(EntityType.SHEEP, level);
        var sibling = new OffensiveFixtures.HotStaticHelperImmortalBoss(EntityType.SHEEP, level);
        target.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        sibling.moveTo(test.absoluteVec(new Vec3(10, 2, 10)));
        actor.moveTo(test.absoluteVec(new Vec3(1.5, 2, 1.5)));
        actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND,
                NocturneMod.BLADE.get().getDefaultInstance());
        test.assertTrue(level.addFreshEntity(target) && level.addFreshEntity(sibling),
                "HotStaticHelperImmortalBoss failed to spawn");
        double prevRange = NocConfig.range();
        double prevCone = NocConfig.coneReach();
        boolean prevZero = NocConfig.zeroHealthEnabled();
        boolean prevErase = NocConfig.eraseEnabled();
        try {
            NocConfig.applyRuntimeOnly(12.0, 6.0, true, false);
            test.assertTrue(Combat.dispatchActionForTest(level, actor, target, false),
                    "zeroHealthOnly dispatch failed for HotStaticHelperImmortalBoss");
            for (int t = 0; t < 22; t++) {
                CombatKernel.fallbackTick(level);
            }
            if (NativeBridge.isReady() || NativeBridge.isStandardAgentReady()) {
                test.assertTrue(target.getHealth() == 0.0F && !target.isAlive() && target.isDeadOrDying(),
                        "HotStaticHelperImmortalBoss static health queries remained non-zero: hp="
                                + target.getHealth() + " alive=" + target.isAlive());
            }
            test.assertTrue(target.isRemoved() || level.getEntity(target.getUUID()) == null,
                    "HotStaticHelperImmortalBoss was not exited after blocked-death 20 ticks");
            test.assertTrue(sibling.isAlive() && !sibling.isRemoved() && sibling.getHealth() >= 800.0F,
                    "Unhit HotStaticHelperImmortalBoss sibling was harmed: hp=" + sibling.getHealth());
        } finally {
            NocConfig.applyRuntimeOnly(prevRange, prevCone, prevZero, prevErase);
            actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND, ItemStack.EMPTY);
            target.discard();
            sibling.discard();
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void zeroHealthDetachesProxyRespawnHost(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = FakePlayerFactory.getMinecraft(server.overworld());
        OffensiveFixtures.ProxyHostController.ACTIVE_HOSTS.clear();
        var shell = new OffensiveFixtures.ProxyRespawnShellEntity(EntityType.SHEEP, level);
        var controller = new OffensiveFixtures.ProxyHostController(shell);
        shell.host = controller;
        shell.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        actor.moveTo(test.absoluteVec(new Vec3(1.5, 2, 1.5)));
        actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND,
                NocturneMod.BLADE.get().getDefaultInstance());
        test.assertTrue(level.addFreshEntity(shell), "ProxyRespawnShellEntity failed to spawn");
        double prevRange = NocConfig.range();
        double prevCone = NocConfig.coneReach();
        boolean prevZero = NocConfig.zeroHealthEnabled();
        boolean prevErase = NocConfig.eraseEnabled();
        try {
            NocConfig.applyRuntimeOnly(12.0, 6.0, true, false);
            test.assertTrue(Combat.dispatchActionForTest(level, actor, shell, false),
                    "zeroHealthOnly dispatch failed for ProxyRespawnShellEntity");
            test.assertTrue(!OffensiveFixtures.ProxyHostController.ACTIVE_HOSTS.contains(controller),
                    "ProxyHostController was not detached from ProtectedTestArrayList");
            OffensiveFixtures.ProxyHostController.tickAll(level);
            CombatKernel.fallbackTick(level);
            test.assertTrue(controller.spawnsTriggered == 0 && !controller.exists(),
                    "Detached ProxyHostController still spawned replacement proxy");
            for (int t = 0; t < 22; t++) {
                CombatKernel.fallbackTick(level);
            }
            test.assertTrue(shell.isRemoved() || level.getEntity(shell.getUUID()) == null,
                    "ProxyRespawnShellEntity was not exited after 22 zero-health ticks");
        } finally {
            NocConfig.applyRuntimeOnly(prevRange, prevCone, prevZero, prevErase);
            actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND, ItemStack.EMPTY);
            shell.discard();
            if (controller.proxy != null) {
                controller.proxy.discard();
            }
        }
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void tooltipSanitizerStripsNullComponents(GameTestHelper test) {
        net.minecraft.network.chat.MutableComponent empty = CombatHooks.emptyComponent();
        test.assertTrue(empty != null, "CombatHooks.emptyComponent() returned null");
        net.minecraft.network.chat.MutableComponent parent = net.minecraft.network.chat.Component.literal("Title");
        parent.getSiblings().add(null);
        var elements = new java.util.ArrayList<com.mojang.datafixers.util.Either<net.minecraft.network.chat.FormattedText, net.minecraft.world.inventory.tooltip.TooltipComponent>>();
        elements.add(com.mojang.datafixers.util.Either.left(parent));
        elements.add(com.mojang.datafixers.util.Either.left(null));
        elements.add(null);
        CombatHooks.sanitizeTooltipElements(elements);
        test.assertTrue(elements.size() == 1, "sanitizeTooltipElements did not strip null entries: size=" + elements.size());
        test.assertTrue(parent.getSiblings().isEmpty(), "sanitizeTooltipElements did not strip null sibling");
        parent.visit((style, text) -> java.util.Optional.empty(), net.minecraft.network.chat.Style.EMPTY);
        test.succeed();
    }

    @GameTest(template = "regression")
    public static void pureZeroHealthModeDoesNotDetachOrForceExit(GameTestHelper test) {
        var level = test.getLevel();
        var server = level.getServer();
        var actor = FakePlayerFactory.getMinecraft(server.overworld());
        OffensiveFixtures.ProxyHostController.ACTIVE_HOSTS.clear();
        var shell = new OffensiveFixtures.ProxyRespawnShellEntity(EntityType.SHEEP, level);
        var controller = new OffensiveFixtures.ProxyHostController(shell);
        shell.host = controller;
        shell.moveTo(test.absoluteVec(new Vec3(2, 2, 2)));
        actor.moveTo(test.absoluteVec(new Vec3(1.5, 2, 1.5)));
        actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND,
                NocturneMod.BLADE.get().getDefaultInstance());
        test.assertTrue(level.addFreshEntity(shell), "ProxyRespawnShellEntity failed to spawn");
        double prevRange = NocConfig.range();
        double prevCone = NocConfig.coneReach();
        NocConfig.ZeroHealthMode prevMode = NocConfig.zeroHealthMode();
        boolean prevErase = NocConfig.eraseEnabled();
        try {
            NocConfig.applyRuntimeOnly(12.0, 6.0, NocConfig.ZeroHealthMode.PURE, false);
            test.assertTrue(Combat.dispatchActionForTest(level, actor, shell, false),
                    "PURE zeroHealthOnly dispatch failed for ProxyRespawnShellEntity");
            test.assertTrue(StealthEscalation.safeReadEntityHealth(shell) <= 0.0F
                            && CombatHooks.isZeroedHealth(shell),
                    "PURE zeroHealthOnly did not zero shell health");
            for (int t = 0; t < 22; t++) {
                CombatKernel.fallbackTick(level);
            }
            test.assertTrue(OffensiveFixtures.ProxyHostController.ACTIVE_HOSTS.contains(controller),
                    "PURE zero-health unexpectedly detached ProxyHostController");
            test.assertTrue(!shell.isRemoved() && level.getEntity(shell.getUUID()) == shell,
                    "PURE zero-health unexpectedly forced shell exit after 22 ticks");
        } finally {
            NocConfig.applyRuntimeOnly(prevRange, prevCone, prevMode, prevErase);
            OffensiveFixtures.ProxyHostController.ACTIVE_HOSTS.clear();
            actor.setItemInHand(net.minecraft.world.InteractionHand.MAIN_HAND, ItemStack.EMPTY);
            shell.discard();
            if (controller.proxy != null) {
                controller.proxy.discard();
            }
        }
        test.succeed();
    }

}
