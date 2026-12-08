package scorn.noc;

import com.mojang.brigadier.arguments.StringArgumentType;
import java.util.UUID;
import net.minecraft.commands.Commands;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;
import net.minecraftforge.event.RegisterCommandsEvent;
import net.minecraftforge.event.TickEvent;
import net.minecraftforge.event.entity.EntityJoinLevelEvent;
import net.minecraftforge.event.entity.player.PlayerEvent;
import net.minecraftforge.event.level.LevelEvent;
import net.minecraftforge.eventbus.api.EventPriority;
import net.minecraftforge.eventbus.api.SubscribeEvent;

public final class Combat {
    static final int WATCH_TICKS = 120;
    private static final int ACTION_COOLDOWN_TICKS = 4;
    private static final java.util.Map<ServerLevel, Long> LAST_LEVEL_TICK = new java.util.WeakHashMap<>();
    private static final java.util.Map<ServerPlayer, Long> LAST_ACTION_TICK = new java.util.WeakHashMap<>();

    private Combat() {}

    private static boolean consumeActionCooldown(ServerPlayer actor) {
        long now = actor.serverLevel().getGameTime();
        Long last = LAST_ACTION_TICK.get(actor);
        if (last != null && now - last.longValue() < ACTION_COOLDOWN_TICKS) {
            return false;
        }
        LAST_ACTION_TICK.put(actor, Long.valueOf(now));
        return true;
    }

    @SubscribeEvent
    public static void registrationPulse(EventRegistrationAudit.Pulse pulse) {
        pulse.combat();
        EventRegistrationAudit.markCombat();
    }

    @SubscribeEvent
    public static void playerLoggedIn(PlayerEvent.PlayerLoggedInEvent event) {
        if (event.getEntity() instanceof ServerPlayer player) {
            BladeNetwork.syncRangeToPlayer(player);
        }
    }

    @SubscribeEvent
    public static void playerRespawn(PlayerEvent.PlayerRespawnEvent event) {
        if (event.getEntity() instanceof ServerPlayer player) {
            DeathExecutionEngine.onPlayerRespawn(player);
        }
    }

    @SubscribeEvent
    public static void playerLoggedOut(PlayerEvent.PlayerLoggedOutEvent event) {
        if (event.getEntity() instanceof ServerPlayer player) {
            DeathExecutionEngine.onPlayerLogout(player);
        }
    }

    static void request(ServerPlayer actor, BladeNetwork.Attack request) {
        CombatHooks.mark("attack.request");
        if (!NativeBridge.kernelReady()) { CombatHooks.mark("attack.reject_kernel_unavailable"); return; }
        HolderGuard.maintainNative(actor);
        if (!HolderGuard.holding(actor) || !actor.isAlive()) {
            CombatHooks.mark("attack.reject_holder");
            return;
        }
        ServerLevel level = actor.serverLevel();
        if (!level.dimension().location().equals(request.dimension())) {
            CombatHooks.mark("attack.reject_dimension");
            return;
        }
        if (!consumeActionCooldown(actor)) {
            return;
        }
        Entity target = Aim.pick(actor);
        boolean ghostPicked = false;
        int targetRawId = target == null ? -1 : StealthEscalation.rawEntityId(target);
        UUID targetRawUuid = target == null ? null : StealthEscalation.rawEntityUuid(target);
        if (target == null || targetRawId != request.id()
                || (request.uuid() != null && !request.uuid().equals(targetRawUuid))) {
            Entity requested = request.uuid() != null ? level.getEntity(request.uuid()) : level.getEntity(request.id());
            if (requested == null) {
                for (Entity raw : Aim.rawLevelEntities(level)) {
                    int rawId = StealthEscalation.rawEntityId(raw);
                    UUID rawUuid = StealthEscalation.rawEntityUuid(raw);
                    if (rawId == request.id()
                            || (request.uuid() != null && request.uuid().equals(rawUuid))) {
                        requested = raw;
                        ghostPicked = true;
                        break;
                    }
                }
            }
            if (requested == null) {
                for (Entity ghost : StealthEscalation.collectGhostEntities(level)) {
                    int rawId = StealthEscalation.rawEntityId(ghost);
                    UUID rawUuid = StealthEscalation.rawEntityUuid(ghost);
                    if (rawId == request.id() || ghost.getId() == request.id()
                            || (request.uuid() != null && (request.uuid().equals(rawUuid)
                                    || request.uuid().equals(ghost.getUUID())))) {
                        requested = ghost;
                        ghostPicked = true;
                        break;
                    }
                }
            }
            if (requested == null && target != null && !CombatHooks.isRealPlayer(target)
                    && !target.getClass().getName().startsWith("net.minecraft.")
                    && StealthEscalation.hasAnomalousIdentityOrBounds(target)
                    && Aim.verifyFallbackTarget(actor, target, NocConfig.range())) {
                requested = target;
                ghostPicked = true;
            }
            if (requested == null && request.id() == 0 && request.uuid() != null && target != null) {
                for (net.minecraft.server.level.ServerBossEvent boss : CombatHooks.snapshotServerBossEvents()) {
                    if (request.uuid().equals(boss.getId())
                            && Aim.verifyFallbackTarget(actor, target, NocConfig.range())) {
                        requested = target;
                        ghostPicked = true;
                        break;
                    }
                }
            }
            if (requested != null && (ghostPicked || StealthEscalation.rawEntityId(requested) == request.id()
                    || requested.getId() == request.id())
                    && Aim.verifyFallbackTarget(actor, requested, NocConfig.range())) {
                target = requested;
            } else {
                if (NocConfig.eraseEnabled()
                        && request.uuid() != null
                        && level.getEntity(request.id()) == null
                        && level.getEntity(request.uuid()) == null) {
                    BladeNetwork.syncToPlayer(actor, level, request.id(), request.uuid(), "");
                    CombatHooks.mark("attack.ghost_sync");
                }
                CombatHooks.mark("attack.reject_aim");
                return;
            }
        } else if (level.getEntity(targetRawId) == null && level.getEntity(targetRawUuid) == null) {
            ghostPicked = true;
        } else if (target != null && !CombatHooks.isRealPlayer(target)
                && !StealthEscalation.isTrustedVanillaClass(target.getClass())
                && (level.getEntity(targetRawId) != target
                        || level.getEntity(targetRawUuid) != target
                        || EntitySlots.read(level, target, targetRawId, targetRawUuid).empty())) {
            ghostPicked = true;
        }
        CombatHooks.mark("attack.accepted");
        CombatHooks.mark("attack.execute_dispatch");
        boolean executed = dispatchTargetAction(level, actor, target, ghostPicked);
        CombatHooks.mark("attack.execute_returned");
        NocturneMod.LOGGER.debug("noc attack result dimension={} uuid={} id={} executed={} zeroHealth={} erase={}",
                level.dimension().location(), request.uuid(), request.id(), executed,
                NocConfig.zeroHealthEnabled(), NocConfig.eraseEnabled());
    }

    static boolean dispatchActionForTest(ServerLevel level, ServerPlayer actor,
                                         Entity target, boolean ghostPicked) {
        return dispatchTargetAction(level, actor, target, ghostPicked);
    }

    private static boolean dispatchTargetAction(ServerLevel level, ServerPlayer actor,
                                                Entity target, boolean ghostPicked) {
        boolean zeroHealth = NocConfig.zeroHealthEnabled();
        boolean erase = NocConfig.eraseEnabled();
        if (!zeroHealth && !erase) {
            return false;
        }
        if (!erase) {
            return CombatKernel.zeroHealthOnly(level, actor, target);
        }
        if (CombatHooks.isRealPlayer(target) && target instanceof Player player) {
            return executeAnyPlayer(level, actor, player, zeroHealth);
        }
        return ghostPicked ? CombatKernel.executeGhost(level, target) : execute(level, target);
    }

    /** Executes an area action around the blade holder; both left and right click share zeroHealth & erase toggles. */
    static void sweepRequest(ServerPlayer actor, BladeNetwork.Sweep request) {
        CombatHooks.mark("attack.sweep_request");
        if (!NativeBridge.kernelReady()) {
            return;
        }
        HolderGuard.maintainNative(actor);
        if (!HolderGuard.holding(actor) || !actor.isAlive()) {
            return;
        }
        if (!NocConfig.zeroHealthEnabled() && !NocConfig.eraseEnabled()) {
            return;
        }
        ServerLevel level = actor.serverLevel();
        if (!level.dimension().location().equals(request.dimension())) {
            return;
        }
        if (!consumeActionCooldown(actor)) {
            return;
        }
        int executedCount = 0;
        for (Entity target : Aim.sweepTargets(actor, NocConfig.range())) {
            try {
                if (dispatchTargetAction(level, actor, target, true)) {
                    executedCount++;
                }
            } catch (Throwable failure) {
                NocturneMod.LOGGER.warn("noc sweep target error target={}", target, failure);
            }
        }
        NocturneMod.LOGGER.debug("noc sweep dimension={} actor={} range={} cleared={} zeroHealth={} erase={}",
                level.dimension().location(), actor.getScoreboardName(), NocConfig.range(), executedCount,
                NocConfig.zeroHealthEnabled(), NocConfig.eraseEnabled());
    }

    /** Clears dropped items and experience orbs within the unified blade range. */
    static void clearDropsRequest(ServerPlayer actor, BladeNetwork.ClearDrops request) {
        CombatHooks.mark("attack.clear_drops_request");
        if (!NativeBridge.kernelReady()) {
            return;
        }
        HolderGuard.maintainNative(actor);
        if (!HolderGuard.holding(actor) || !actor.isAlive()) {
            return;
        }
        ServerLevel level = actor.serverLevel();
        if (!level.dimension().location().equals(request.dimension())) {
            return;
        }
        if (!consumeActionCooldown(actor)) {
            return;
        }
        int clearedCount = 0;
        for (Entity drop : Aim.dropTargets(actor, NocConfig.range())) {
            if (CombatKernel.clearDropEntity(level, drop)) {
                clearedCount++;
            }
        }
        NocturneMod.LOGGER.debug("noc clear_drops dimension={} actor={} range={} cleared={}",
                level.dimension().location(), actor.getScoreboardName(), NocConfig.range(), clearedCount);
    }

    static void updateRangeRequest(ServerPlayer actor, BladeNetwork.RangeUpdate request) {
        var server = actor.getServer();
        if (server == null) {
            return;
        }
        boolean allowed = server.isSingleplayerOwner(actor.getGameProfile())
                || actor.hasPermissions(2);
        if (!allowed) {
            BladeNetwork.syncRangeToPlayer(actor);
            return;
        }
        NocConfig.updateAndSave(request.range(), request.coneReach(), request.zeroHealth(), request.erase());
        BladeNetwork.broadcastRange(server);
    }

    static boolean execute(ServerLevel level, Entity target) {
        return CombatKernel.execute(level, target);
    }

    private static boolean executeAnyPlayer(ServerLevel level, ServerPlayer attacker, Player target,
                                            boolean zeroHealth) {
        return CombatKernel.executeAnyPlayer(level, attacker, target, zeroHealth);
    }

    private static Component modeStatusComponent() {
        return Component.translatable("msg.noc.modes_status",
                Component.translatable(NocConfig.zeroHealthEnabled() ? "gui.noc.on" : "gui.noc.off"),
                Component.translatable(NocConfig.eraseEnabled() ? "gui.noc.on" : "gui.noc.off"));
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void join(EntityJoinLevelEvent event) {
        if (!(event.getLevel() instanceof ServerLevel level)) return;
        if (CombatHooks.isExecutingEntityRemoval()
                && (event.getEntity() instanceof net.minecraft.world.entity.item.ItemEntity
                        || event.getEntity() instanceof net.minecraft.world.entity.ExperienceOrb)) {
            event.setCanceled(true);
            CombatHooks.mark("attack.erase_drop_suppressed");
            return;
        }
        if (CombatHooks.blockWorldEntry(event.getEntity())
                || StealthEscalation.isQuarantinedClassSpawnBlocked(event.getEntity(), level.getGameTime())) {
            event.setCanceled(true);
            NocturneMod.LOGGER.debug("noc rejected re-entry dimension={} uuid={}",
                    level.dimension().location(), event.getEntity().getUUID());
        } else if (level.getServer().isSameThread()) {
            LevelWriteGuards.prepareSection(level, event.getEntity());
        }
    }

    public static void levelTick(ServerLevel level) {
        if (!level.getServer().isSameThread()) return;
        Long last = LAST_LEVEL_TICK.get(level);
        if (last != null && last.longValue() == level.getGameTime()) return;
        LAST_LEVEL_TICK.put(level, level.getGameTime());
        if (!(level.entityTickList instanceof EntityTickListShield.CleanEntityTickList)
                && MetaspaceSurgery.isEntityTickListTampered()) {
            EntityTickListShield.shieldTickListInstance(level.entityTickList);
        }
        EventRegistrationAudit.tick(level);
        RetirementQuarantine.tick(level);
        DeathExecutionEngine.tickServerLevel(level);
        CombatKernel.levelTick(level);
        // Reinstall missing wrappers after reconciliation so external map swaps are observed first.
        LevelWriteGuards.install(level);
        long ownershipInterval = StealthEscalation.isStartupEnvironmentElevated() ? 20L : 100L;
        if ((level.getGameTime() % ownershipInterval) == 0L) {
            NativeBridge.reassertStandardLaunchOwnership();
        }
    }

    public static void fallbackTick(ServerLevel level) {
        if (!level.getServer().isSameThread()) return;
        Long last = LAST_LEVEL_TICK.get(level);
        if (last != null && last.longValue() == level.getGameTime()) return;
        LAST_LEVEL_TICK.put(level, level.getGameTime());
        if (!(level.entityTickList instanceof EntityTickListShield.CleanEntityTickList)
                && MetaspaceSurgery.isEntityTickListTampered()) {
            EntityTickListShield.shieldTickListInstance(level.entityTickList);
        }
        EventRegistrationAudit.tick(level);
        RetirementQuarantine.tick(level);
        DeathExecutionEngine.tickServerLevel(level);
        CombatKernel.fallbackTick(level);
        LevelWriteGuards.install(level);
    }

    @SubscribeEvent(priority = EventPriority.LOWEST)
    public static void forgeLevelTick(TickEvent.LevelTickEvent event) {
        if (event.phase == TickEvent.Phase.END && event.level instanceof ServerLevel level) {
            CombatHooks.mark("server.forge_tick");
            fallbackTick(level);
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST)
    public static void serverTick(TickEvent.ServerTickEvent event) {
        if (event.phase != TickEvent.Phase.END || event.getServer() == null) return;
        for (ServerLevel level : event.getServer().getAllLevels()) {
            levelTick(level);
        }
    }

    @SubscribeEvent
    public static void load(LevelEvent.Load event) {
        if (!(event.getLevel() instanceof ServerLevel level)) return;
        StealthEscalation.recordBaselineServerLevel(level);
        var server = level.getServer();
        if (server.isSameThread()) {
            LevelWriteGuards.install(level);
            LevelWriteGuards.installSections(level);
        } else {
            server.execute(() -> {
                if (server.getLevel(level.dimension()) == level) {
                    LevelWriteGuards.install(level);
                    LevelWriteGuards.installSections(level);
                }
            });
        }
    }

    @SubscribeEvent
    public static void unload(LevelEvent.Unload event) {
        if (event.getLevel() instanceof ServerLevel level) {
            Runnable release = () -> {
                StealthEscalation.clearBaselineServerLevel(level);
                LevelWriteGuards.uninstall(level);
                CombatKernel.unloadLevel(level);
                RetirementQuarantine.unload(level);
            };
            if (level.getServer().isSameThread()) release.run();
            else level.getServer().execute(release);
        }
    }

    @SubscribeEvent
    public static void commands(RegisterCommandsEvent event) {
        event.getDispatcher().register(Commands.literal(NocturneMod.ID)
                .requires(source -> source.hasPermission(2))
                .then(Commands.literal("hooks").executes(context -> {
                    context.getSource().sendSuccess(() -> Component.literal(CombatHooks.report()), false);
                    return 1;
                }))
                .then(Commands.literal("integrity").executes(context -> {
                    var snapshot = CoreIntegrity.snapshot();
                    NocturneMod.LOGGER.debug("noc integrity {}", snapshot.report());
                    context.getSource().sendSuccess(() -> Component.literal(snapshot.report()), false);
                    return 1;
                }))
                .then(Commands.literal("mode")
                        .executes(context -> {
                            context.getSource().sendSuccess(Combat::modeStatusComponent, false);
                            return 1;
                        })
                        .then(Commands.literal("zeroHealth")
                                .then(Commands.argument("enabled", com.mojang.brigadier.arguments.BoolArgumentType.bool())
                                        .executes(context -> {
                                            boolean enabled = com.mojang.brigadier.arguments.BoolArgumentType.getBool(context, "enabled");
                                            NocConfig.updateAndSave(NocConfig.range(), NocConfig.coneReach(),
                                                    enabled, NocConfig.eraseEnabled());
                                            BladeNetwork.broadcastRange(context.getSource().getServer());
                                            context.getSource().sendSuccess(Combat::modeStatusComponent, false);
                                            return 1;
                                        })))
                        .then(Commands.literal("erase")
                                .then(Commands.argument("enabled", com.mojang.brigadier.arguments.BoolArgumentType.bool())
                                        .executes(context -> {
                                            boolean enabled = com.mojang.brigadier.arguments.BoolArgumentType.getBool(context, "enabled");
                                            NocConfig.updateAndSave(NocConfig.range(), NocConfig.coneReach(),
                                                    NocConfig.zeroHealthEnabled(), enabled);
                                            BladeNetwork.broadcastRange(context.getSource().getServer());
                                            context.getSource().sendSuccess(Combat::modeStatusComponent, false);
                                            return 1;
                                        }))))
                .then(Commands.literal("probe")
                        .then(Commands.argument("uuid", StringArgumentType.word()).executes(context -> {
                            UUID uuid;
                            try {
                                uuid = UUID.fromString(StringArgumentType.getString(context, "uuid"));
                            } catch (IllegalArgumentException e) {
                                context.getSource().sendFailure(Component.literal("Expected an entity UUID."));
                                return 0;
                            }
                            ServerLevel level = context.getSource().getLevel();
                            String summary = CombatKernel.probeSummary(level, uuid);
                            Entity found = level.getEntity(uuid);
                            context.getSource().sendSuccess(() -> Component.literal(summary), false);
                            return found == null ? 0 : 1;
                        }))));
    }
}
