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
    public static void registrationPulse(EventRegistrationAudit.Pulse pulse) { pulse.combat(); }

    @SubscribeEvent
    public static void playerLoggedIn(PlayerEvent.PlayerLoggedInEvent event) {
        if (event.getEntity() instanceof ServerPlayer player) {
            BladeNetwork.syncRangeToPlayer(player);
        }
    }

    static void request(ServerPlayer actor, BladeNetwork.Attack request) {
        CombatHooks.mark("attack.request");
        if (!NativeBridge.kernelReady()) { CombatHooks.mark("attack.reject_kernel_unavailable"); return; }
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
        if (target == null || target.getId() != request.id() || !target.getUUID().equals(request.uuid())) {
            Entity requested = request.uuid() != null ? level.getEntity(request.uuid()) : level.getEntity(request.id());
            if (requested == null) {
                for (Entity ghost : StealthEscalation.collectGhostEntities(level)) {
                    if (ghost.getId() == request.id()
                            || (request.uuid() != null && request.uuid().equals(ghost.getUUID()))) {
                        requested = ghost;
                        ghostPicked = true;
                        break;
                    }
                }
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
            if (requested != null && (ghostPicked || requested.getId() == request.id())
                    && Aim.verifyFallbackTarget(actor, requested, NocConfig.range())) {
                target = requested;
            } else {
                if (request.uuid() != null
                        && level.getEntity(request.id()) == null
                        && level.getEntity(request.uuid()) == null) {
                    BladeNetwork.syncToPlayer(actor, level, request.id(), request.uuid(), "");
                    CombatHooks.mark("attack.ghost_sync");
                }
                CombatHooks.mark("attack.reject_aim");
                return;
            }
        } else if (level.getEntity(target.getId()) == null && level.getEntity(target.getUUID()) == null) {
            ghostPicked = true;
        }
        CombatHooks.mark("attack.accepted");
        if (target instanceof Player player) {
            executeAnyPlayer(level, actor, player);
        } else {
            CombatHooks.mark("attack.execute_dispatch");
            boolean executed = ghostPicked ? CombatKernel.executeGhost(level, target) : execute(level, target);
            CombatHooks.mark("attack.execute_returned");
            NocturneMod.LOGGER.debug("noc attack result dimension={} uuid={} id={} executed={}",
                    level.dimension().location(), request.uuid(), request.id(), executed);
        }
    }

    /** Executes an area purge around the blade holder, clearing all eligible entities including other players and fake players. */
    static void sweepRequest(ServerPlayer actor, BladeNetwork.Sweep request) {
        CombatHooks.mark("attack.sweep_request");
        if (!NativeBridge.kernelReady() || !HolderGuard.holding(actor) || !actor.isAlive()) {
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
            if (target instanceof Player player) {
                if (executeAnyPlayer(level, actor, player)) {
                    executedCount++;
                }
            } else if (execute(level, target) || CombatKernel.executeGhost(level, target)) {
                executedCount++;
            }
        }
        NocturneMod.LOGGER.debug("noc sweep dimension={} actor={} range={} cleared={}",
                level.dimension().location(), actor.getScoreboardName(), NocConfig.range(), executedCount);
    }

    /** Clears dropped items and experience orbs within the unified blade range. */
    static void clearDropsRequest(ServerPlayer actor, BladeNetwork.ClearDrops request) {
        CombatHooks.mark("attack.clear_drops_request");
        if (!NativeBridge.kernelReady() || !HolderGuard.holding(actor) || !actor.isAlive()) {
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
        NocConfig.updateAndSave(request.range(), request.coneReach());
        BladeNetwork.broadcastRange(server);
    }

    static boolean execute(ServerLevel level, Entity target) {
        return CombatKernel.execute(level, target);
    }

    private static boolean executeAnyPlayer(ServerLevel level, ServerPlayer attacker, Player target) {
        return CombatKernel.executeAnyPlayer(level, attacker, target);
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void join(EntityJoinLevelEvent event) {
        if (!(event.getLevel() instanceof ServerLevel level)) return;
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
        EventRegistrationAudit.tick(level);
        RetirementQuarantine.tick(level);
        CombatKernel.levelTick(level);
        // Reinstall missing wrappers after reconciliation so external map swaps are observed first.
        LevelWriteGuards.install(level);
    }

    public static void fallbackTick(ServerLevel level) {
        if (!level.getServer().isSameThread()) return;
        Long last = LAST_LEVEL_TICK.get(level);
        if (last != null && last.longValue() == level.getGameTime()) return;
        LAST_LEVEL_TICK.put(level, level.getGameTime());
        EventRegistrationAudit.tick(level);
        RetirementQuarantine.tick(level);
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
