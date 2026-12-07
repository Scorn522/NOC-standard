package scorn.noc;

import com.google.common.collect.Iterables;
import com.mojang.blaze3d.platform.InputConstants;
import com.mojang.blaze3d.vertex.VertexConsumer;
import java.util.Collections;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import net.minecraft.client.KeyMapping;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConfirmScreen;
import net.minecraft.client.gui.screens.DeathScreen;
import net.minecraft.client.gui.screens.DisconnectedScreen;
import net.minecraft.client.gui.screens.GenericDirtMessageScreen;
import net.minecraft.client.gui.screens.PauseScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.gui.screens.inventory.AbstractContainerScreen;
import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.core.particles.ParticleTypes;
import net.minecraft.network.chat.contents.TranslatableContents;
import net.minecraft.sounds.SoundEvents;
import net.minecraft.util.Mth;
import net.minecraft.world.BossEvent;
import net.minecraft.world.InteractionHand;
import net.minecraft.world.effect.MobEffects;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.phys.AABB;
import net.minecraft.world.phys.HitResult;
import net.minecraftforge.api.distmarker.Dist;
import net.minecraftforge.client.ConfigScreenHandler;
import net.minecraftforge.client.event.CustomizeGuiOverlayEvent;
import net.minecraftforge.client.event.InputEvent;
import net.minecraftforge.client.event.MovementInputUpdateEvent;
import net.minecraftforge.client.event.RegisterKeyMappingsEvent;
import net.minecraftforge.client.event.RenderGuiEvent;
import net.minecraftforge.client.event.RenderGuiOverlayEvent;
import net.minecraftforge.client.event.RenderLivingEvent;
import net.minecraftforge.client.event.RenderNameTagEvent;
import net.minecraftforge.client.event.RenderPlayerEvent;
import net.minecraftforge.client.event.ScreenEvent;
import net.minecraftforge.client.gui.overlay.VanillaGuiOverlay;
import net.minecraftforge.event.TickEvent;
import net.minecraftforge.event.entity.EntityJoinLevelEvent;
import net.minecraftforge.eventbus.api.Event;
import net.minecraftforge.eventbus.api.EventPriority;
import net.minecraftforge.eventbus.api.SubscribeEvent;
import net.minecraftforge.fml.ModLoadingContext;
import net.minecraftforge.fml.common.Mod;
import org.lwjgl.glfw.GLFW;

@Mod.EventBusSubscriber(modid = NocturneMod.ID, value = Dist.CLIENT)
public final class ClientCombat {
    private static final KeyMapping CONFIG_KEY = new KeyMapping("key.noc.config",
            InputConstants.Type.KEYSYM, GLFW.GLFW_KEY_K, "key.categories.noc");
    private static final KeyMapping TOGGLE_ZERO_HEALTH_KEY = new KeyMapping("key.noc.toggle_zero_health",
            InputConstants.Type.KEYSYM, GLFW.GLFW_KEY_UNKNOWN, "key.categories.noc");
    private static final KeyMapping TOGGLE_ERASE_KEY = new KeyMapping("key.noc.toggle_erase",
            InputConstants.Type.KEYSYM, GLFW.GLFW_KEY_UNKNOWN, "key.categories.noc");
    private static final int MAX_REMOVED_UUIDS = 4096;
    private static final IsolatedStateVault.RemovedUuidVault REMOVED_VAULT =
            new IsolatedStateVault.RemovedUuidVault(MAX_REMOVED_UUIDS, true);
    private static final ThreadLocal<Integer> GL_SUPPRESS_EVENT_DEPTH = ThreadLocal.withInitial(() -> 0);
    private static boolean glGateArmedSynced;

    private static void enterSuppressedDrawScope() {
        int next = GL_SUPPRESS_EVENT_DEPTH.get() + 1;
        GL_SUPPRESS_EVENT_DEPTH.set(next);
        NativeBridge.pushGlSuppressScope();
    }

    private static void exitSuppressedDrawScope() {
        int cur = GL_SUPPRESS_EVENT_DEPTH.get();
        if (cur > 0) {
            if (cur == 1) {
                GL_SUPPRESS_EVENT_DEPTH.remove();
            } else {
                GL_SUPPRESS_EVENT_DEPTH.set(cur - 1);
            }
            NativeBridge.popGlSuppressScope();
        }
    }

    private static void resetSuppressedDrawScope() {
        int cur = GL_SUPPRESS_EVENT_DEPTH.get();
        if (cur > 0) {
            GL_SUPPRESS_EVENT_DEPTH.remove();
            for (int i = 0; i < cur; i++) {
                NativeBridge.popGlSuppressScope();
            }
        }
    }

    static void recordRemovedUuid(UUID uuid) {
        REMOVED_VAULT.record(uuid);
    }

    static void clearRemovedUuids() {
        REMOVED_VAULT.clear();
    }

    static int removedSetSizeForTest() {
        return REMOVED_VAULT.size();
    }

    static int removedLruSizeForTest() {
        return REMOVED_VAULT.lruSize();
    }
    private static final java.util.Map<String, Long> SUPPRESSED_ANOMALOUS_TYPES = new ConcurrentHashMap<>();
    private static final long ANOMALOUS_RENDER_SUPPRESS_NANOS = 8_000_000_000L;
    private static ClientLevel currentLevel;
    private static boolean attackDown;
    private static boolean useDown;
    private static boolean interactionPressed;
    private static boolean sweepPressed;
    private static boolean clearDropsPressed;
    private static boolean deathItemPressed;
    private static boolean deathItemUseDown;
    private static volatile InteractionHand localBlockHand;
    private static volatile long localBlockStartNanos;
    private static boolean framePolling;
    private static int screenRescueTicks;
    private static int lastOverlayFlags = -1;
    private static long lastNativeMaintainNanos;
    private static long lastHousekeepingNanos;
    private static long lastClientOwnershipNanos;
    private static long lastFrameInputNanos;
    private static long lastVanillaBlockAttackTick = Long.MIN_VALUE;
    private static boolean allowUserHideGui;
    private static Screen lastLegitimateScreen;
    private static volatile int lastClientMixinHealEpoch = -1;

    private ClientCombat() {}

    static void registerConfigScreen() {
        ModLoadingContext.get().registerExtensionPoint(
                ConfigScreenHandler.ConfigScreenFactory.class,
                () -> new ConfigScreenHandler.ConfigScreenFactory((mc, parent) -> NocturneConfigScreenHost.create(parent)));
    }

    private static void ensureClientEventBusRegistered() {
        try {
            var listeners = StealthReflection.resolveEventBusListeners();
            if (listeners != null && !listeners.containsKey(ClientCombat.class)) {
                net.minecraftforge.common.MinecraftForge.EVENT_BUS.register(ClientCombat.class);
                CombatHooks.mark("events.client_registration_repaired");
            }
        } catch (Throwable ignored) {
        }
    }

    static void onRangeSync(BladeNetwork.RangeSync message) {
        NocConfig.applyRuntimeOnly(message.range(), message.coneReach(), message.zeroHealth(), message.erase());
    }

    private static void toggleCombatModes(Minecraft mc, boolean zeroHealth, boolean erase) {
        double range = NocConfig.range();
        double cone = NocConfig.coneReach();
        if (mc.getConnection() != null && !mc.isLocalServer()) {
            NocConfig.applyRuntimeOnly(range, cone, zeroHealth, erase);
            BladeNetwork.sendSettingsUpdate(range, cone, zeroHealth, erase);
        } else {
            NocConfig.updateAndSave(range, cone, zeroHealth, erase);
            if (mc.getConnection() != null) {
                BladeNetwork.sendSettingsUpdate(range, cone, zeroHealth, erase);
            }
        }
        if (mc.player != null) {
            mc.player.displayClientMessage(net.minecraft.network.chat.Component.translatable(
                    "msg.noc.modes_status",
                    net.minecraft.network.chat.Component.translatable(zeroHealth ? "gui.noc.on" : "gui.noc.off"),
                    net.minecraft.network.chat.Component.translatable(erase ? "gui.noc.on" : "gui.noc.off")),
                    true);
        }
    }

    @Mod.EventBusSubscriber(modid = NocturneMod.ID, bus = Mod.EventBusSubscriber.Bus.MOD, value = Dist.CLIENT)
    public static final class Keys {
        @SubscribeEvent
        public static void register(RegisterKeyMappingsEvent event) {
            event.register(CONFIG_KEY);
            event.register(TOGGLE_ZERO_HEALTH_KEY);
            event.register(TOGGLE_ERASE_KEY);
        }
    }

    @SubscribeEvent
    public static void onConfigScreenInit(ScreenEvent.Init.Post event) {
        NocturneConfigScreenHost.onInit(event);
    }

    @SubscribeEvent
    public static void onConfigScreenRenderPre(ScreenEvent.Render.Pre event) {
        NocturneConfigScreenHost.onRenderPre(event);
    }

    @SubscribeEvent
    public static void onConfigScreenKeyPre(ScreenEvent.KeyPressed.Pre event) {
        NocturneConfigScreenHost.onKeyPressed(event);
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST, receiveCanceled = true)
    public static void keyboard(InputEvent.Key event) {
        var mc = Minecraft.getInstance();
        if (event.getAction() == GLFW.GLFW_PRESS && mc != null && mc.screen == null
                && event.getKey() == GLFW.GLFW_KEY_F1 && mc.options != null) {
            allowUserHideGui = !mc.options.hideGui;
        }
        if (event.getAction() == GLFW.GLFW_PRESS && mc != null && mc.screen == null
                && (mc.mouseHandler.isMouseGrabbed() || mc.isWindowActive())) {
            if (activeDeathItemHand(mc) != null
                    && mc.options.keyUse.matches(event.getKey(), event.getScanCode())) {
                deathItemPressed = true;
            }
            if (holdingBladeInHand(mc)) {
                boolean attackKey = mc.options.keyAttack.matches(event.getKey(), event.getScanCode());
                boolean useKey = activeRightClickBladeHand(mc) != null
                        && mc.options.keyUse.matches(event.getKey(), event.getScanCode());
                if (attackKey || useKey) {
                    interactionPressed = true;
                    if (useKey) {
                        if (mc.player.isShiftKeyDown()) {
                            clearDropsPressed = true;
                        } else {
                            sweepPressed = true;
                        }
                    }
                    CombatHooks.mark("input.keyboard");
                }
            }
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST, receiveCanceled = true)
    public static void mouse(InputEvent.MouseButton.Pre event) {
        var mc = Minecraft.getInstance();
        if (event.getAction() == GLFW.GLFW_PRESS && mc != null && mc.screen == null
                && (mc.mouseHandler.isMouseGrabbed() || mc.isWindowActive())) {
            boolean matchesUse = mc.options.keyUse.matchesMouse(event.getButton())
                    || (mc.options.keyUse.isUnbound() && event.getButton() == GLFW.GLFW_MOUSE_BUTTON_RIGHT);
            if (activeDeathItemHand(mc) != null && matchesUse) {
                deathItemPressed = true;
            }
            if (holdingBladeInHand(mc)) {
                boolean attackBtn = mc.options.keyAttack.matchesMouse(event.getButton())
                        || (mc.options.keyAttack.isUnbound() && event.getButton() == GLFW.GLFW_MOUSE_BUTTON_LEFT);
                boolean useBtn = activeRightClickBladeHand(mc) != null && matchesUse;
                if (attackBtn || useBtn) {
                    interactionPressed = true;
                    if (useBtn) {
                        if (mc.player.isShiftKeyDown()) {
                            clearDropsPressed = true;
                        } else {
                            sweepPressed = true;
                        }
                    }
                    CombatHooks.mark("input.mouse");
                }
            }
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void onMovementInputUpdate(MovementInputUpdateEvent event) {
        var mc = Minecraft.getInstance();
        if (mc == null || event.getEntity() != mc.player) {
            return;
        }
        if (DeathExecutionClient.isActive()) {
            var deadInput = event.getInput();
            if (deadInput != null) {
                deadInput.up = false;
                deadInput.down = false;
                deadInput.left = false;
                deadInput.right = false;
                deadInput.jumping = false;
                deadInput.shiftKeyDown = false;
                deadInput.forwardImpulse = 0.0F;
                deadInput.leftImpulse = 0.0F;
            }
            return;
        }
        if (!holdingClient(mc)
                || mc.screen != null || !mc.isWindowActive() || mc.options == null) {
            return;
        }
        var input = event.getInput();
        if (input == null) {
            return;
        }
        boolean up = physicalDown(mc, mc.options.keyUp);
        boolean down = physicalDown(mc, mc.options.keyDown);
        boolean left = physicalDown(mc, mc.options.keyLeft);
        boolean right = physicalDown(mc, mc.options.keyRight);
        boolean jump = physicalDown(mc, mc.options.keyJump);
        boolean shift = physicalDown(mc, mc.options.keyShift);
        input.up = up;
        input.down = down;
        input.left = left;
        input.right = right;
        input.jumping = jump;
        input.shiftKeyDown = shift;
        float forward = up == down ? 0.0F : (up ? 1.0F : -1.0F);
        float strafe = left == right ? 0.0F : (left ? 1.0F : -1.0F);
        if (shift) {
            forward *= 0.3F;
            strafe *= 0.3F;
        }
        input.forwardImpulse = forward;
        input.leftImpulse = strafe;
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void clientTick(TickEvent.ClientTickEvent event) {
        ClientIsolation.ensureEntityRenderCameraNonNull(Minecraft.getInstance());
        if (event.phase == TickEvent.Phase.END) {
            resetSuppressedDrawScope();
            CombatHooks.mark("input.forge_tick");
            poll(true);
            DeathExecutionClient.onClientTick(Minecraft.getInstance());
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST)
    public static void renderTick(TickEvent.RenderTickEvent event) {
        var mc = Minecraft.getInstance();
        ClientIsolation.ensureEntityRenderCameraNonNull(mc);
        if (event.phase == TickEvent.Phase.END && mc != null && mc.level != null) {
            CombatHooks.mark("input.forge_render");
            poll(false);
            DeathExecutionClient.onRenderTick(mc);
        }
    }

    public static void pollFrame() {
        var mc = Minecraft.getInstance();
        ClientIsolation.ensureEntityRenderCameraNonNull(mc);
        if (mc == null || mc.level == null) {
            return;
        }
        if (!framePolling) {
            framePolling = true;
            CombatHooks.mark("input.client_frame");
        }
        poll(false);
    }

    public static void poll() {
        poll(true);
    }

    private static void poll(boolean processInput) {
        var mc = Minecraft.getInstance();
        ClientIsolation.ensureEntityRenderCameraNonNull(mc);
        if (mc == null || mc.level == null || mc.player == null) {
            updateLevel(null);
            attackDown = useDown = interactionPressed = sweepPressed = clearDropsPressed = false;
            deathItemPressed = deathItemUseDown = false;
            localBlockHand = null;
            localBlockStartNanos = 0L;
            screenRescueTicks = 0;
            lastNativeMaintainNanos = 0L;
            lastHousekeepingNanos = 0L;
            lastFrameInputNanos = 0L;
            lastVanillaBlockAttackTick = Long.MIN_VALUE;
            if (lastOverlayFlags != 0) {
                lastOverlayFlags = 0;
                NativeBridge.setOverlayState(0);
            }
            return;
        }
        if (processInput) {
            while (CONFIG_KEY.consumeClick()) {
                if (mc.screen == null) {
                    EventRegistrationAudit.verifyAndRepairForgeEventBus();
                    ensureClientEventBusRegistered();
                    mc.setScreen(NocturneConfigScreenHost.create(null));
                    attackDown = useDown = interactionPressed = sweepPressed = clearDropsPressed = false;
                    deathItemPressed = deathItemUseDown = false;
                    localBlockHand = null;
                    localBlockStartNanos = 0L;
                    return;
                }
            }
            while (TOGGLE_ZERO_HEALTH_KEY.consumeClick()) {
                if (mc.screen == null) {
                    toggleCombatModes(mc, !NocConfig.zeroHealthEnabled(), NocConfig.eraseEnabled());
                }
            }
            while (TOGGLE_ERASE_KEY.consumeClick()) {
                if (mc.screen == null) {
                    toggleCombatModes(mc, NocConfig.zeroHealthEnabled(), !NocConfig.eraseEnabled());
                }
            }
        }
        updateLevel(mc.level);
        long nowNanos = System.nanoTime();
        if (!processInput && (lastFrameInputNanos == 0L || nowNanos - lastFrameInputNanos >= 25_000_000L)) {
            processInput = true;
        }
        if (processInput) {
            lastFrameInputNanos = nowNanos;
        }
        boolean runHousekeeping = lastHousekeepingNanos == 0L || nowNanos - lastHousekeepingNanos >= 50_000_000L;
        if (runHousekeeping) {
            lastHousekeepingNanos = nowNanos;
            NocturneBladeClient.ensureRenderPropertiesRegistered();
            ClientIsolation.ensureClientLevelBaseline(mc);
            ClientIsolation.ensureClientPlayerBaseline(mc);
            ClientIsolation.ensureLevelRendererBaseline(mc);
            ClientIsolation.reapplyBlackholeRenderers(mc);
            ClientIsolation.ensureNettyGuard(mc.getConnection());
            ClientIsolation.pruneActiveBossOverlay(mc);
            LevelWriteGuards.verifyAndRepairClientLevel(mc.level);
            EventRegistrationAudit.verifyAndRepairForgeEventBus();
            ensureClientEventBusRegistered();
            if (!mc.hasSingleplayerServer()) {
                StealthEscalation.periodicDefenseAudit(mc.level.getGameTime());
                long ownInterval = (StealthEscalation.isStartupEnvironmentElevated()
                        || StealthEscalation.hasDisarmedPrefixes()) ? 2_000_000_000L : 5_000_000_000L;
                if (lastClientOwnershipNanos == 0L || nowNanos - lastClientOwnershipNanos >= ownInterval) {
                    lastClientOwnershipNanos = nowNanos;
                    NativeBridge.reassertStandardLaunchOwnership();
                }
            }
        }
        boolean holding = holdingClient(mc);
        boolean flash = false;
        if (holding) {
            ClientIsolation.ensureClientLevelLocked(mc);
            ClientIsolation.ensureClientPlayerLocked(mc);
            HolderArmor.healTickFast(mc.player);
            ClientIsolation.lockHolderVisuals(mc.player);
            if (mc.getOverlay() != null && shouldBlockSetOverlay(mc.getOverlay())) {
                mc.setOverlay(null);
            }
            if (runHousekeeping) {
                ClientIsolation.ensureClientEntityAnchored(mc.level, mc.player);
                ClientIsolation.ensureLevelRendererLocked(mc);
            }
            restoreHudAndEffect(mc);
            guardClientRunningAndCrashState(mc);
            NativeBridge.guardStandardRenderState(mc.getWindow() != null ? mc.getWindow().getWindow() : 0L);
            boolean emergency = mc.player.dead || !mc.player.getClass().getName().startsWith("net.minecraft.")
                    || !Float.isFinite(mc.player.getHealth())
                    || mc.player.getHealth() < 20.0F || mc.player.removalReason != null
                    || mc.player.deathTime > 0 || mc.player.hurtTime > 0
                    || mc.player.hurtDuration > 0 || mc.player.hurtMarked
                    || !Double.isFinite(mc.player.getX()) || !Double.isFinite(mc.player.getY())
                    || !Double.isFinite(mc.player.getZ());
            if (emergency || lastNativeMaintainNanos == 0L || nowNanos - lastNativeMaintainNanos >= 16_000_000L) {
                lastNativeMaintainNanos = nowNanos;
                HolderGuard.maintainNative(mc.player);
            }
            if (mc.screen == null) {
                lastLegitimateScreen = null;
            } else if (!isUnwantedHolderScreen(mc.screen)) {
                lastLegitimateScreen = mc.screen;
            }
            guardClientMotion(mc.player);
            clearUnwantedScreenNow(mc);
            enforceCursorLock(mc);
        } else if (HolderArmor.isTracked(mc.player)
                && (lastNativeMaintainNanos == 0L || nowNanos - lastNativeMaintainNanos >= 50_000_000L)) {
            lastNativeMaintainNanos = nowNanos;
            HolderGuard.maintainNative(mc.player);
        }
        if (processInput) {
            if (screenRescueTicks > 0) {
                screenRescueTicks--;
            }
            boolean attack = physicalDown(mc, mc.options.keyAttack);
            boolean useBladeActive = activeRightClickBladeHand(mc) != null;
            boolean use = useBladeActive && physicalDown(mc, mc.options.keyUse);
            boolean attackEdge = attack && !attackDown;
            boolean useEdge = use && !useDown;
            boolean shiftDown = mc.player.isShiftKeyDown();
            boolean wantDropClear = useBladeActive && (clearDropsPressed || (useEdge && shiftDown && !attackEdge));
            boolean wantSweep = useBladeActive && !wantDropClear && (sweepPressed || (useEdge && !shiftDown && !attackEdge));
            boolean requested = interactionPressed || attackEdge || useEdge;
            attackDown = attack;
            useDown = use;
            interactionPressed = false;
            sweepPressed = false;
            clearDropsPressed = false;
            if (requested && ready(mc)) {
                CombatHooks.mark("input.holder_press");
                boolean combatActive = NocConfig.zeroHealthEnabled() || NocConfig.eraseEnabled();
                if (wantDropClear) {
                    CombatHooks.mark("input.clear_drops_sent");
                    InteractionHand hand = activeRightClickBladeHand(mc);
                    if (hand != null) {
                        mc.player.swing(hand);
                    }
                    BladeNetwork.sendClearDrops(new BladeNetwork.ClearDrops(mc.level.dimension().location()));
                    flash = true;
                } else if (wantSweep) {
                    InteractionHand hand = activeRightClickBladeHand(mc);
                    if (combatActive) {
                        CombatHooks.mark("input.sweep_sent");
                        BladeNetwork.sendSweep(new BladeNetwork.Sweep(mc.level.dimension().location()));
                        purgeClientOrphanedAnomalousTargets(mc);
                        flash = true;
                    }
                    if (hand != null && useEdge && !mc.player.isUsingItem() && mc.gameMode != null) {
                        mc.gameMode.useItem(mc.player, hand);
                    }
                } else if (attackEdge || !use) {
                    InteractionHand swingHand = activeBladeHand(mc);
                    if (swingHand == null) {
                        swingHand = InteractionHand.MAIN_HAND;
                    }
                    Entity target = combatActive ? pickLeftClickTarget(mc) : null;
                    boolean blockTapHandledByVanilla = target == null && mc.level != null
                            && lastVanillaBlockAttackTick == mc.level.getGameTime()
                            && mc.hitResult != null && mc.hitResult.getType() == HitResult.Type.BLOCK;
                    if (!blockTapHandledByVanilla) {
                        float attackStrength = mc.player.getAttackStrengthScale(0.5F);
                        mc.player.swing(swingHand);
                        mc.player.resetAttackStrengthTicker();
                        if (!combatActive) {
                            playAirSwingFeedback(mc, attackStrength);
                        } else if (target != null) {
                            CombatHooks.mark("input.request_sent");
                            BladeNetwork.sendAttack(new BladeNetwork.Attack(mc.level.dimension().location(),
                                    StealthEscalation.rawEntityId(target), StealthEscalation.rawEntityUuid(target)));
                            playAttackFeedback(mc, target, attackStrength);
                            flash = true;
                        } else {
                            var bossUuids = NocConfig.eraseEnabled()
                                    ? ClientIsolation.snapshotActiveBossUuids(mc)
                                    : java.util.List.<UUID>of();
                            if (!bossUuids.isEmpty()) {
                                CombatHooks.mark("input.boss_ghost_request_sent");
                                BladeNetwork.sendAttack(new BladeNetwork.Attack(mc.level.dimension().location(),
                                        0, bossUuids.get(0)));
                                playSweepFeedback(mc);
                                flash = true;
                            } else {
                                playAirSwingFeedback(mc, attackStrength);
                                CombatHooks.mark("input.no_target");
                            }
                        }
                    }
                }
            }
            maintainBladeBlockState(mc, use, useEdge, shiftDown, wantDropClear);
            InteractionHand deathHand = activeDeathItemHand(mc);
            boolean deathUse = deathHand != null && physicalDown(mc, mc.options.keyUse);
            boolean deathUseEdge = deathUse && !deathItemUseDown;
            boolean wantDeathUse = deathHand != null && (deathItemPressed || deathUseEdge);
            deathItemUseDown = deathUse;
            deathItemPressed = false;
            if (wantDeathUse && mc.screen == null
                    && (mc.mouseHandler.isMouseGrabbed() || mc.isWindowActive())) {
                mc.player.swing(deathHand);
                BladeNetwork.sendDeathItemUse(deathHand == InteractionHand.MAIN_HAND);
                if (!holding) {
                    DeathExecutionClient.triggerLocal(mc.player);
                }
            }
        }
        int overlayFlags = (holding ? 1 : 0)
                | (screenRescueTicks > 0 ? 2 : 0)
                | (flash ? 4 : 0)
                | (shouldLockCursor() ? 8 : 0);
        if (overlayFlags != lastOverlayFlags || flash) {
            lastOverlayFlags = overlayFlags;
            NativeBridge.setOverlayState(overlayFlags);
        }
        if (NativeBridge.isReady()) {
            boolean wantGate = StealthEscalation.hasDisarmedPrefixes();
            if (wantGate != glGateArmedSynced || (wantGate && !NativeBridge.isGlRenderGateArmed())) {
                glGateArmedSynced = wantGate;
                NativeBridge.setGlRenderGateArmed(wantGate);
            }
            if (NativeBridge.allocWatchStats() < 0L) {
                Object[] caughtRespawns = NativeBridge.drainCaughtRespawns(mc.level);
                for (Object rawCaught : caughtRespawns) {
                    if (rawCaught instanceof Entity caught && !CombatHooks.isRealPlayer(caught)) {
                        int rawId = StealthEscalation.rawEntityId(caught);
                        UUID rawUuid = StealthEscalation.rawEntityUuid(caught);
                        UUID virtUuid = null;
                        try {
                            virtUuid = caught.getUUID();
                        } catch (Throwable ignored) {
                        }
                        UUID clearUuid = rawUuid != null ? rawUuid : virtUuid;
                        recordRemovedUuid(rawUuid);
                        recordRemovedUuid(virtUuid);
                        forceClearClientEntity(mc.level, caught, rawId, clearUuid);
                    }
                }
            }
        }
    }

    private static Entity pickLeftClickTarget(Minecraft mc) {
        if (mc == null || mc.level == null || mc.player == null) {
            return null;
        }
        Entity target = Aim.pick(mc.player, mc.level.entitiesForRendering());
        if (target == null) {
            target = Aim.pick(mc.player, StealthEscalation.collectGhostEntities(mc.level));
        }
        return target;
    }

    private static void playAttackFeedback(Minecraft mc, Entity target, float attackStrength) {
        if (mc == null || mc.level == null || mc.player == null || target == null) {
            return;
        }
        boolean fullCharge = attackStrength > 0.9F;
        boolean crit = fullCharge && mc.player.fallDistance > 0.0F && !mc.player.onGround()
                && !mc.player.onClimbable() && !mc.player.isInWater()
                && !mc.player.hasEffect(MobEffects.BLINDNESS) && !mc.player.isPassenger();
        AABB box = target.getBoundingBox();
        double tx = box.getSize() > 1.0E-4 ? box.getCenter().x : target.getX();
        double ty = box.getSize() > 1.0E-4 ? box.getCenter().y : (target.getY() + target.getBbHeight() * 0.5);
        double tz = box.getSize() > 1.0E-4 ? box.getCenter().z : target.getZ();

        if (fullCharge) {
            mc.level.playLocalSound(mc.player.getX(), mc.player.getY(), mc.player.getZ(),
                    SoundEvents.PLAYER_ATTACK_STRONG, mc.player.getSoundSource(), 1.0F, 1.0F, false);
            if (crit) {
                mc.level.playLocalSound(mc.player.getX(), mc.player.getY(), mc.player.getZ(),
                        SoundEvents.PLAYER_ATTACK_CRIT, mc.player.getSoundSource(), 1.0F, 1.0F, false);
            } else if (mc.player.onGround() && !mc.player.isSprinting()) {
                mc.level.playLocalSound(mc.player.getX(), mc.player.getY(), mc.player.getZ(),
                        SoundEvents.PLAYER_ATTACK_SWEEP, mc.player.getSoundSource(), 0.7F, 1.0F, false);
                double dx = -Mth.sin(mc.player.getYRot() * ((float) Math.PI / 180.0F));
                double dz = Mth.cos(mc.player.getYRot() * ((float) Math.PI / 180.0F));
                mc.level.addParticle(ParticleTypes.SWEEP_ATTACK,
                        mc.player.getX() + dx * 1.4, mc.player.getY(0.5), mc.player.getZ() + dz * 1.4,
                        dx, 0.0, dz);
            }
            for (int i = 0; i < (crit ? 10 : 6); i++) {
                double ox = (mc.level.random.nextDouble() - 0.5) * 0.6;
                double oy = (mc.level.random.nextDouble() - 0.5) * 0.6;
                double oz = (mc.level.random.nextDouble() - 0.5) * 0.6;
                mc.level.addParticle(crit ? ParticleTypes.CRIT : ParticleTypes.DAMAGE_INDICATOR,
                        tx + ox, ty + oy, tz + oz, ox * 0.4, 0.15 + oy * 0.3, oz * 0.4);
            }
        } else {
            mc.level.playLocalSound(mc.player.getX(), mc.player.getY(), mc.player.getZ(),
                    SoundEvents.PLAYER_ATTACK_WEAK, mc.player.getSoundSource(), 1.0F, 1.0F, false);
            for (int i = 0; i < 3; i++) {
                double ox = (mc.level.random.nextDouble() - 0.5) * 0.4;
                double oy = (mc.level.random.nextDouble() - 0.5) * 0.4;
                double oz = (mc.level.random.nextDouble() - 0.5) * 0.4;
                mc.level.addParticle(ParticleTypes.CRIT, tx + ox, ty + oy, tz + oz, ox * 0.2, 0.1, oz * 0.2);
            }
        }
    }

    private static void playAirSwingFeedback(Minecraft mc, float attackStrength) {
        if (mc == null || mc.level == null || mc.player == null) {
            return;
        }
        if (attackStrength > 0.9F) {
            mc.level.playLocalSound(mc.player.getX(), mc.player.getY(), mc.player.getZ(),
                    SoundEvents.PLAYER_ATTACK_SWEEP, mc.player.getSoundSource(), 0.85F, 1.0F, false);
            if (mc.player.onGround() && !mc.player.isSprinting()) {
                mc.player.sweepAttack();
            }
        } else {
            mc.level.playLocalSound(mc.player.getX(), mc.player.getY(), mc.player.getZ(),
                    SoundEvents.PLAYER_ATTACK_WEAK, mc.player.getSoundSource(), 0.7F, 1.0F, false);
        }
    }

    private static void playSweepFeedback(Minecraft mc) {
        if (mc == null || mc.level == null || mc.player == null) {
            return;
        }
        mc.level.playLocalSound(mc.player.getX(), mc.player.getY(), mc.player.getZ(),
                SoundEvents.PLAYER_ATTACK_SWEEP, mc.player.getSoundSource(), 1.0F, 1.0F, false);
        mc.player.sweepAttack();
    }

    private static void guardClientMotion(Player player) {
        var delta = player.getDeltaMovement();
        if (!Double.isFinite(delta.x) || !Double.isFinite(delta.y) || !Double.isFinite(delta.z)
                || delta.lengthSqr() > 64.0) {
            player.setDeltaMovement(net.minecraft.world.phys.Vec3.ZERO);
        }
    }

    private static void restoreHudAndEffect(Minecraft mc) {
        if (mc == null) {
            return;
        }
        if (!allowUserHideGui && mc.options != null && mc.options.hideGui) {
            mc.options.hideGui = false;
            CombatHooks.mark("holder.hide_gui_restored");
        }
        if ((StealthEscalation.hasDisarmedPrefixes() || screenRescueTicks > 0)
                && mc.gameRenderer != null && mc.gameRenderer.currentEffect() != null) {
            mc.gameRenderer.shutdownEffect();
            CombatHooks.mark("holder.post_effect_cleared");
        }
    }

    public static void guardRenderFrame() {
        var mc = Minecraft.getInstance();
        if (!holdingClient(mc)) {
            return;
        }
        ClientIsolation.ensureClientLevelLocked(mc);
        HolderArmor.healTickFast(mc.player);
        ClientIsolation.lockHolderVisuals(mc.player);
        ClientIsolation.ensureLevelRendererLocked(mc);
        guardClientRunningAndCrashState(mc);
        NativeBridge.guardStandardRenderState(mc.getWindow() != null ? mc.getWindow().getWindow() : 0L);
        restoreHudAndEffect(mc);
        clearUnwantedScreenNow(mc);
        enforceCursorLock(mc);
    }

    static boolean shouldLockCursor() {
        var mc = Minecraft.getInstance();
        return holdingClient(mc) && mc.screen == null && mc.isWindowActive();
    }

    private static final StackWalker KEY_RELEASE_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private static boolean hasForeignCallerFrame(boolean allowRuntimeLibs) {
        return KEY_RELEASE_WALKER.walk(frames -> frames.anyMatch(f -> {
            Class<?> cls = f.getDeclaringClass();
            if (cls != null && (StealthEscalation.isDisarmedClassFast(cls)
                    || StealthEscalation.isDisguisedFrameworkClass(cls))) {
                return true;
            }
            String cn = f.getClassName();
            if (cn.startsWith("scorn.noc.")
                    || cn.startsWith("java.")
                    || cn.startsWith("javax.")
                    || cn.startsWith("sun.")
                    || cn.startsWith("jdk.")
                    || cn.startsWith("net.minecraft.")
                    || cn.startsWith("com.mojang.")
                    || cn.startsWith("net.minecraftforge.")
                    || cn.startsWith("cpw.mods.")
                    || cn.startsWith("org.lwjgl.")) {
                return false;
            }
            if (allowRuntimeLibs && (cn.startsWith("io.netty.")
                    || cn.startsWith("com.google.")
                    || cn.startsWith("org.apache.")
                    || cn.startsWith("org.spongepowered.")
                    || cn.startsWith("com.sun."))) {
                return false;
            }
            return true;
        }));
    }

    static boolean shouldBlockForeignKeyRelease() {
        var mc = Minecraft.getInstance();
        if (!holdingClient(mc) || mc.screen != null || !mc.isWindowActive()) {
            return false;
        }
        if (hasForeignCallerFrame(false)) {
            CombatHooks.mark("holder.key_release_blocked");
            StealthEscalation.onHolderAttacked("client.key_release", 0.0D);
            return true;
        }
        return false;
    }

    static boolean isMainMinecraftWindow(long window) {
        if (window == 0L) return false;
        try {
            var mc = Minecraft.getInstance();
            return mc != null && mc.getWindow() != null && mc.getWindow().getWindow() == window;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void guardClientRunningAndCrashState(Minecraft mc) {
        if (mc == null) return;
        var spServer = mc.getSingleplayerServer();
        boolean serverStopping = HolderConnectionGuard.isStopping()
                || (spServer != null && !spServer.isRunning());
        long win = mc.getWindow() != null ? mc.getWindow().getWindow() : 0L;
        boolean windowClosing = false;
        if (win != 0L) {
            try {
                windowClosing = GLFW.glfwWindowShouldClose(win);
            } catch (Throwable ignored) {
            }
        }
        if (!mc.isRunning() && !serverStopping && !windowClosing && mc.screen == null) {
            StealthEscalation.writeBooleanField(mc, "f_91019_", "running", true);
            CombatHooks.mark("client.running_restored");
            StealthEscalation.onHolderAttacked("client.running_cleared", 0.0D);
        }
        Object pendingCrash = StealthEscalation.readField(mc, "f_91020_", "delayedCrash");
        if (pendingCrash != null && !serverStopping) {
            String clsName = pendingCrash.getClass().getName();
            if (!clsName.startsWith("net.minecraft.") || StealthEscalation.hasDisarmedPrefixes()) {
                StealthEscalation.writeField(mc, "f_91020_", "delayedCrash", null);
                CombatHooks.mark("client.delayed_crash_cleared");
                StealthEscalation.onHolderAttacked("client.delayed_crash", 0.0D);
            }
        }
    }

    static boolean shouldBlockExternalShutdown() {
        var mc = Minecraft.getInstance();
        if (!holdingClient(mc)) {
            return false;
        }
        if (hasForeignCallerFrame(true)) {
            CombatHooks.mark("client.external_shutdown_blocked");
            StealthEscalation.onHolderAttacked("client.external_shutdown", 0.0D);
            return true;
        }
        return false;
    }

    private static void clearUnwantedScreenNow(Minecraft mc) {
        if (isUnwantedHolderScreen(mc.screen)) {
            screenRescueTicks = 20;
            String unwantedName = mc.screen.getClass().getName();
            if (!unwantedName.startsWith("net.minecraft.") && !unwantedName.startsWith("scorn.noc.")) {
                StealthEscalation.disarmEventBusAndMutePrefix(unwantedName);
            }
            Screen restore = lastLegitimateScreen instanceof net.minecraft.client.gui.screens.ChatScreen
                    ? lastLegitimateScreen : null;
            mc.setScreen(restore);
            if (mc.screen != restore) {
                StealthEscalation.writeField(mc, "f_91080_", "screen", restore);
            }
            CombatHooks.mark("owner.client_screen_rescued");
        }
    }

    private static void enforceCursorLock(Minecraft mc) {
        if (mc.screen != null || !mc.isWindowActive()) {
            return;
        }
        long window = mc.getWindow().getWindow();
        if (!mc.mouseHandler.isMouseGrabbed()) {
            mc.mouseHandler.grabMouse();
        }
        if (window != 0L && GLFW.glfwGetInputMode(window, GLFW.GLFW_CURSOR) != GLFW.GLFW_CURSOR_DISABLED) {
            GLFW.glfwSetInputMode(window, GLFW.GLFW_CURSOR, GLFW.GLFW_CURSOR_DISABLED);
            CombatHooks.mark("holder.cursor_relocked");
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST, receiveCanceled = true)
    public static void onScreenOpening(ScreenEvent.Opening event) {
        var mc = Minecraft.getInstance();
        if (holdingClient(mc) && isUnwantedHolderScreen(event.getNewScreen())) {
            event.setCanceled(true);
            screenRescueTicks = 20;
            CombatHooks.mark("owner.client_screen_guard");
            StealthEscalation.onHolderAttacked("holder.screen_opening", 0.0);
            enforceCursorLock(mc);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST, receiveCanceled = true)
    public static void onScreenRenderPre(ScreenEvent.Render.Pre event) {
        var mc = Minecraft.getInstance();
        if (holdingClient(mc) && isUnwantedHolderScreen(event.getScreen())) {
            event.setCanceled(true);
            clearUnwantedScreenNow(mc);
            enforceCursorLock(mc);
        }
    }

    static boolean guardDeathScreenRender() {
        var mc = Minecraft.getInstance();
        if (!holdingClient(mc)) {
            return false;
        }
        clearUnwantedScreenNow(mc);
        enforceCursorLock(mc);
        return true;
    }

    public static boolean guardSetScreen(Screen screen) {
        var mc = Minecraft.getInstance();
        if (holdingClient(mc) && isUnwantedHolderScreen(screen)) {
            screenRescueTicks = 20;
            CombatHooks.mark("owner.client_screen_guard");
            StealthEscalation.onHolderAttacked("holder.client_screen", 0.0);
            CombatKernel.restoreViableHealth(mc.player);
            enforceCursorLock(mc);
            return true;
        }
        if (mc != null && screen != null && holdingClient(mc)) {
            // Legitimate UI screen opening: drop bit 3 synchronously before MouseHandler.releaseMouse runs.
            int cleared = (lastOverlayFlags & ~8) | 1;
            if (cleared != lastOverlayFlags) {
                lastOverlayFlags = cleared;
                NativeBridge.setOverlayState(cleared);
            }
        }
        return false;
    }

    public static void directSetScreen(Minecraft mc, Screen screen) {
        if (mc == null || guardSetScreen(screen)) {
            return;
        }
        mc.screen = screen;
    }

    static boolean shouldBlockSetOverlay(Object rawOverlay) {
        var mc = Minecraft.getInstance();
        if (rawOverlay == null || !holdingClient(mc)) {
            return false;
        }
        if (!rawOverlay.getClass().getName().startsWith("net.minecraft.")) {
            CombatHooks.mark("owner.client_overlay_blocked");
            StealthEscalation.onHolderAttacked("holder.client_overlay", 0.0);
            enforceCursorLock(mc);
            return true;
        }
        return false;
    }

    static void syncHolderVisualHealthBeforeHud() {
        var mc = Minecraft.getInstance();
        if (holdingClient(mc)) {
            HolderArmor.healTickFast(mc.player);
            ClientIsolation.lockHolderVisuals(mc.player);
        }
    }

    static boolean holdingClient(Minecraft mc) {
        return mc != null && mc.level != null && mc.player != null && mc.getConnection() != null
                && !mc.player.isSpectator()
                && (HolderArmor.hasBladeInInventory(mc.player)
                        || HolderArmor.recoverStolenMainHand(mc.player));
    }

    private static InteractionHand activeBladeHand(Minecraft mc) {
        if (!holdingClient(mc)) {
            return null;
        }
        if (mc.player.getMainHandItem().is(NocturneMod.BLADE.get())) {
            return InteractionHand.MAIN_HAND;
        }
        return mc.player.getOffhandItem().is(NocturneMod.BLADE.get()) ? InteractionHand.OFF_HAND : null;
    }

    private static InteractionHand activeRightClickBladeHand(Minecraft mc) {
        if (!holdingClient(mc)) {
            return null;
        }
        if (mc.player.getMainHandItem().is(NocturneMod.BLADE.get())) {
            return InteractionHand.MAIN_HAND;
        }
        if (mc.player.getOffhandItem().is(NocturneMod.BLADE.get()) && mc.player.getMainHandItem().isEmpty()) {
            return InteractionHand.OFF_HAND;
        }
        return null;
    }

    private static boolean holdingBladeInHand(Minecraft mc) {
        return activeBladeHand(mc) != null;
    }

    static boolean shouldBlockHealthPacket(float health) {
        var mc = Minecraft.getInstance();
        if (!holdingClient(mc) || (Float.isFinite(health) && health >= 20.0F)) {
            return false;
        }
        CombatHooks.mark("holder.health_packet_blocked");
        StealthEscalation.onHolderAttacked("packet.set_health", health);
        return true;
    }

    static boolean shouldBlockCombatKillPacket(int playerId) {
        var mc = Minecraft.getInstance();
        if (!holdingClient(mc) || mc.player.getId() != playerId) {
            return false;
        }
        CombatHooks.mark("holder.death_packet_blocked");
        StealthEscalation.onHolderAttacked("packet.combat_kill", playerId);
        return true;
    }

    static boolean shouldBlockEntityEventPacket(
            net.minecraft.network.protocol.game.ClientboundEntityEventPacket packet) {
        var mc = Minecraft.getInstance();
        if (packet == null || !holdingClient(mc) || mc.level == null) {
            return false;
        }
        if (packet.getEventId() == 3 && packet.getEntity(mc.level) == mc.player) {
            CombatHooks.mark("holder.entity_death_packet_blocked");
            StealthEscalation.onHolderAttacked("packet.entity_death_event", 3.0);
            return true;
        }
        return false;
    }

    static boolean shouldBlockSetSlotPacket(
            net.minecraft.network.protocol.game.ClientboundContainerSetSlotPacket packet) {
        var mc = Minecraft.getInstance();
        if (packet == null || !holdingClient(mc) || mc.screen != null
                || HolderArmor.isRecentClientDropIntent()) {
            return false;
        }
        int expectedMenuSlot = HolderArmor.toInventoryMenuSlot(HolderArmor.trackedBladeSlot(mc.player));
        if (packet.getContainerId() == 0 && expectedMenuSlot >= 0 && packet.getSlot() == expectedMenuSlot
                && (packet.getItem() == null || !packet.getItem().is(NocturneMod.BLADE.get()))) {
            CombatHooks.mark("holder.set_slot_packet_blocked");
            StealthEscalation.onHolderAttacked("packet.set_slot_tamper", packet.getSlot());
            return true;
        }
        return false;
    }

    static boolean shouldBlockSetContentPacket(
            net.minecraft.network.protocol.game.ClientboundContainerSetContentPacket packet) {
        var mc = Minecraft.getInstance();
        if (packet == null || !holdingClient(mc) || mc.screen != null || packet.getContainerId() != 0
                || HolderArmor.isRecentClientDropIntent()) {
            return false;
        }
        int expectedMenuSlot = HolderArmor.toInventoryMenuSlot(HolderArmor.trackedBladeSlot(mc.player));
        var items = packet.getItems();
        if (items != null && expectedMenuSlot >= 0 && expectedMenuSlot < items.size()
                && !items.get(expectedMenuSlot).is(NocturneMod.BLADE.get())) {
            CombatHooks.mark("holder.set_content_packet_blocked");
            StealthEscalation.onHolderAttacked("packet.set_content_tamper", expectedMenuSlot);
            return true;
        }
        return false;
    }

    private static boolean isUnwantedHolderScreen(Screen screen) {
        if (screen == null) {
            return false;
        }
        if (screen instanceof DeathScreen || screen instanceof DisconnectedScreen) {
            return true;
        }
        String clsName = screen.getClass().getName().toLowerCase(java.util.Locale.ROOT);
        if (!clsName.startsWith("net.minecraft.") && !clsName.startsWith("scorn.noc.")
                && (clsName.contains("death") || clsName.contains("gameover")
                        || clsName.contains("defeat") || clsName.contains("disconnect")
                        || clsName.contains("kick"))) {
            return true;
        }
        if (!clsName.startsWith("net.minecraft.") && !clsName.startsWith("scorn.noc.")
                && !(screen instanceof AbstractContainerScreen<?>)
                && !screen.isPauseScreen() && screen.children().isEmpty()) {
            return true;
        }
        var title = screen.getTitle();
        if (title != null && title.getContents() instanceof TranslatableContents contents && contents.getKey() != null) {
            String key = contents.getKey();
            if (key.startsWith("deathScreen.") || key.startsWith("disconnect.")
                    || key.startsWith("multiplayer.disconnected")) {
                return true;
            }
        }
        return false;
    }

    private static void maintainBladeBlockState(
            Minecraft mc, boolean use, boolean useEdge, boolean shiftDown, boolean wantDropClear) {
        if (mc == null || mc.player == null || mc.level == null) {
            return;
        }
        if (use && !shiftDown && !wantDropClear && mc.screen == null) {
            InteractionHand blockHand = activeRightClickBladeHand(mc);
            if (blockHand == null) {
                localBlockHand = null;
                localBlockStartNanos = 0L;
                return;
            }
            if (localBlockHand != blockHand || localBlockStartNanos == 0L) {
                localBlockHand = blockHand;
                localBlockStartNanos = System.nanoTime();
            }
            if (!mc.player.isUsingItem() || mc.player.getUseItemRemainingTicks() <= 0) {
                if (useEdge && mc.gameMode != null) {
                    mc.gameMode.useItem(mc.player, blockHand);
                }
                if (!mc.player.isUsingItem() || mc.player.getUseItemRemainingTicks() <= 0) {
                    mc.player.startUsingItem(blockHand);
                }
                if (!mc.player.isUsingItem() || mc.player.getUseItemRemainingTicks() <= 0) {
                    StealthEscalation.writeField(mc.player, "f_20935_", "useItem", mc.player.getItemInHand(blockHand));
                    StealthEscalation.writeIntField(mc.player, "f_20936_", "useItemRemaining", 72000);
                    StealthEscalation.writeBooleanField(mc.player, "f_108609_", "startedUsingItem", true);
                    StealthEscalation.writeField(mc.player, "f_108610_", "usingItemHand", blockHand);
                    CombatHooks.mark("client.blade_block_forced");
                }
            } else if (!useEdge && CombatHooks.isBladeStack(mc.player.getUseItem())
                    && mc.player.getUseItemRemainingTicks() > 71990) {
                StealthEscalation.writeIntField(
                        mc.player, "f_20936_", "useItemRemaining", mc.player.getUseItemRemainingTicks() - 1);
            }
        } else {
            localBlockHand = null;
            localBlockStartNanos = 0L;
            if (!use && mc.player.isUsingItem() && CombatHooks.isBladeStack(mc.player.getUseItem())) {
                mc.player.stopUsingItem();
                if (mc.player.isUsingItem()) {
                    StealthEscalation.writeBooleanField(mc.player, "f_108609_", "startedUsingItem", false);
                    StealthEscalation.writeIntField(mc.player, "f_20936_", "useItemRemaining", 0);
                }
            }
        }
    }

    static boolean isLocalBladeBlocking(net.minecraft.world.entity.LivingEntity entity, InteractionHand hand) {
        InteractionHand active = localBlockHand;
        if (active == null || entity == null || hand == null) {
            return false;
        }
        Minecraft mc = Minecraft.getInstance();
        if (mc == null || mc.player != entity || mc.screen != null) {
            return false;
        }
        if (active == hand) {
            return true;
        }
        return NocturneBladeClient.isDualWielding(entity)
                && CombatHooks.isBladeStack(entity.getItemInHand(active));
    }

    static float localBladeBlockTicks(net.minecraft.world.entity.LivingEntity entity) {
        long start = localBlockStartNanos;
        if (start == 0L || localBlockHand == null || entity == null) {
            return 0.0F;
        }
        Minecraft mc = Minecraft.getInstance();
        if (mc == null || mc.player != entity || mc.screen != null) {
            return 0.0F;
        }
        long elapsed = System.nanoTime() - start;
        return elapsed > 0L ? (elapsed / 50_000_000.0F) : 0.0F;
    }

    private static InteractionHand activeDeathItemHand(Minecraft mc) {
        if (mc == null || mc.player == null) {
            return null;
        }
        if (CombatHooks.isDeathItemStack(mc.player.getMainHandItem())) {
            return InteractionHand.MAIN_HAND;
        }
        if (CombatHooks.isDeathItemStack(mc.player.getOffhandItem())) {
            return InteractionHand.OFF_HAND;
        }
        return null;
    }

    private static boolean ready(Minecraft mc) {
        return holdingBladeInHand(mc) && mc.screen == null
                && (mc.mouseHandler.isMouseGrabbed() || mc.isWindowActive());
    }

    private static boolean physicalDown(Minecraft mc, KeyMapping mapping) {
        if (!mc.isWindowActive()) {
            return false;
        }
        long window = mc.getWindow().getWindow();
        if (mapping.isUnbound()) {
            if (mapping == mc.options.keyAttack) {
                return GLFW.glfwGetMouseButton(window, GLFW.GLFW_MOUSE_BUTTON_LEFT) == GLFW.GLFW_PRESS;
            }
            if (mapping == mc.options.keyUse) {
                return GLFW.glfwGetMouseButton(window, GLFW.GLFW_MOUSE_BUTTON_RIGHT) == GLFW.GLFW_PRESS;
            }
            return false;
        }
        var key = mapping.getKey();
        if (key.getType() == InputConstants.Type.MOUSE) {
            return GLFW.glfwGetMouseButton(window, key.getValue()) == GLFW.GLFW_PRESS;
        }
        return key.getType() == InputConstants.Type.KEYSYM && InputConstants.isKeyDown(window, key.getValue());
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST, receiveCanceled = true)
    public static void onInteractionTrigger(InputEvent.InteractionKeyMappingTriggered event) {
        if (event.isAttack() && shouldInterceptClientAttack()) {
            event.setSwingHand(false);
            event.setCanceled(true);
            CombatHooks.mark("client.vanilla_attack_canceled");
        } else if (event.isUseItem()) {
            var mc = Minecraft.getInstance();
            InteractionHand bladeHand = activeRightClickBladeHand(mc);
            if (bladeHand != null) {
                event.setSwingHand(false);
                if ((NocConfig.zeroHealthEnabled() || NocConfig.eraseEnabled())
                        && mc.hitResult != null
                        && mc.hitResult.getType() == HitResult.Type.ENTITY) {
                    event.setCanceled(true);
                    CombatHooks.mark("client.vanilla_use_canceled");
                    if (!mc.player.isShiftKeyDown() && mc.gameMode != null && !mc.player.isUsingItem()) {
                        mc.gameMode.useItem(mc.player, bladeHand);
                    }
                }
            } else if (activeDeathItemHand(mc) != null) {
                deathItemPressed = true;
            }
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void onRenderGuiOverlayPre(RenderGuiOverlayEvent.Pre event) {
        Minecraft mc = Minecraft.getInstance();
        if (event.isCanceled() && holdingClient(mc)) {
            event.setCanceled(false);
            CombatHooks.mark(event.getOverlay() == VanillaGuiOverlay.PLAYER_HEALTH.type()
                    ? "holder.health_bar_uncanceled"
                    : "holder.hud_uncanceled");
        } else if (holdingClient(mc) && StealthEscalation.hasDisarmedPrefixes()
                && event.getOverlay() != null && event.getOverlay().overlay() != null) {
            Class<?> overlayCls = event.getOverlay().overlay().getClass();
            if (!StealthReflection.isSystemOrEnginePackage(overlayCls.getName())
                    && StealthDisarmEngine.isDisarmedClassFast(overlayCls)) {
                event.setCanceled(true);
                CombatHooks.mark("holder.disarmed_overlay_blocked");
            }
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void onRenderGuiPre(RenderGuiEvent.Pre event) {
        if (event.isCanceled() && holdingClient(Minecraft.getInstance())) {
            event.setCanceled(false);
            CombatHooks.mark("holder.gui_uncanceled");
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public static void onBossBarProgress(CustomizeGuiOverlayEvent.BossEventProgress event) {
        BossEvent boss = event.getBossEvent();
        if (ClientIsolation.isSuppressedBossEvent(boss)) {
            event.setCanceled(true);
            event.setIncrement(0);
            ClientIsolation.pruneActiveBossOverlay(Minecraft.getInstance());
            if (NativeBridge.isReady()) {
                StealthEscalation.onHolderAttacked("client.boss_refill", 0.0);
            }
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public static void onRenderLivingPre(RenderLivingEvent.Pre<?, ?> event) {
        if (suppressRender(event.getEntity())) {
            event.setCanceled(true);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public static void onRenderNameTag(RenderNameTagEvent event) {
        if (suppressRender(event.getEntity())) {
            event.setResult(Event.Result.DENY);
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void onRenderLivingPreLowest(RenderLivingEvent.Pre<?, ?> event) {
        var mc = Minecraft.getInstance();
        if (event.isCanceled() && mc != null && mc.player != null
                && event.getEntity() == mc.player && holdingClient(mc)) {
            event.setCanceled(false);
            CombatHooks.mark("holder.render_living_uncanceled");
            return;
        }
        if (!event.isCanceled() && suppressRender(event.getEntity())) {
            event.setCanceled(true);
            if (!event.isCanceled()) {
                enterSuppressedDrawScope();
            }
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST, receiveCanceled = true)
    public static void onRenderLivingPost(RenderLivingEvent.Post<?, ?> event) {
        exitSuppressedDrawScope();
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void onRenderPlayerPreLowest(RenderPlayerEvent.Pre event) {
        var mc = Minecraft.getInstance();
        if (event.isCanceled() && mc != null && mc.player != null
                && event.getEntity() == mc.player && holdingClient(mc)) {
            event.setCanceled(false);
            CombatHooks.mark("holder.render_living_uncanceled");
        }
    }

    public static boolean shouldSuppressVanillaAttack() {
        return holdingBladeInHand(Minecraft.getInstance());
    }

    public static boolean shouldInterceptClientAttack() {
        var mc = Minecraft.getInstance();
        if (!holdingBladeInHand(mc) || mc.level == null) {
            return false;
        }
        if (pickLeftClickTarget(mc) == null
                && mc.hitResult != null
                && mc.hitResult.getType() == HitResult.Type.BLOCK) {
            lastVanillaBlockAttackTick = mc.level.getGameTime();
            return false;
        }
        return true;
    }

    public static boolean holdingClientNow() {
        return holdingClient(Minecraft.getInstance());
    }

    static boolean isIntentionalClientDisconnect() {
        var mc = Minecraft.getInstance();
        if (mc == null || !mc.isRunning() || HolderConnectionGuard.isStopping()) {
            return true;
        }
        var spServer = mc.getSingleplayerServer();
        if (spServer != null && !spServer.isRunning()) {
            return true;
        }
        if (!mc.isSameThread()) {
            return false;
        }
        if (mc.screen instanceof PauseScreen
                || mc.screen instanceof GenericDirtMessageScreen
                || mc.screen instanceof TitleScreen
                || mc.screen instanceof ConfirmScreen) {
            return true;
        }
        return KEY_RELEASE_WALKER.walk(frames -> {
            boolean matched = false;
            var it = frames.iterator();
            for (int depth = 0; depth < 12 && it.hasNext(); depth++) {
                var f = it.next();
                Class<?> cls = f.getDeclaringClass();
                if (cls != null && (StealthEscalation.isDisarmedClassFast(cls)
                        || StealthEscalation.isDisguisedFrameworkClass(cls))) {
                    return false;
                }
                if (!matched && cls != null) {
                    String method = f.getMethodName();
                    if (cls == PauseScreen.class
                            || (cls == Minecraft.class
                            && ("stop".equals(method) || "m_91391_".equals(method)
                            || "close".equals(method) || "m_91389_".equals(method)))) {
                        matched = true;
                    }
                }
            }
            return matched;
        });
    }

    static boolean shouldGuardClientConnection(net.minecraft.network.Connection connection) {
        var mc = Minecraft.getInstance();
        if (connection == null || mc == null || isIntentionalClientDisconnect()) {
            return false;
        }
        if (mc.getConnection() == null || mc.getConnection().getConnection() != connection) {
            return false;
        }
        var channel = connection.channel();
        if (channel == null || !channel.isActive() || channel.closeFuture().isDone()) {
            return false;
        }
        return holdingClient(mc);
    }

    static void onClientKeybindActivity() {
        var mc = Minecraft.getInstance();
        if (mc != null && mc.player != null && mc.player.getInventory() != null) {
            HolderArmor.syncAuthorizedClientSlot(mc.player, mc.player.getInventory().selected);
        }
    }

    static Entity resolveClientPlayerIfMatches(net.minecraft.world.level.Level level, int entityId) {
        var mc = Minecraft.getInstance();
        if (mc != null && mc.level == level && mc.player != null && mc.player.getId() == entityId) {
            return mc.player;
        }
        return null;
    }

    public static boolean isRemovedUuid(UUID uuid) {
        return REMOVED_VAULT.contains(uuid);
    }

    public static boolean shouldBlockBossPacket(Object packet) {
        return ClientIsolation.shouldBlockBossPacket(packet);
    }

    public static void pruneBossOverlayMap(Object eventsMap) {
        ClientIsolation.pruneBossOverlayMap(eventsMap);
    }

    public static VertexConsumer wrapBuffer(VertexConsumer original) {
        return ClientIsolation.filterBufferIfDisarmed(original);
    }

    public static Iterable<Entity> filterClientEntities(Iterable<Entity> entities) {
        if (entities == null || REMOVED_VAULT.size() == 0) {
            return entities;
        }
        return Iterables.filter(entities, entity -> !suppressRender(entity));
    }

    public static void onVanillaRemovePost(
            net.minecraft.network.protocol.game.ClientboundRemoveEntitiesPacket packet) {
        var mc = Minecraft.getInstance();
        var level = mc == null ? null : mc.level;
        if (level == null || packet == null) {
            return;
        }
        updateLevel(level);
        var ids = packet.getEntityIds();
        if (ids == null || ids.isEmpty()) {
            return;
        }
        for (int i = 0; i < ids.size(); i++) {
            int id = ids.getInt(i);
            Entity leftover = level.getEntity(id);
            if (leftover == null) {
                for (Entity candidate : Aim.rawLevelEntities(level)) {
                    if (candidate != null && !CombatHooks.isRealPlayer(candidate)
                            && (StealthEscalation.rawEntityId(candidate) == id || candidate.getId() == id)) {
                        leftover = candidate;
                        break;
                    }
                }
            }
            if (leftover == null || CombatHooks.isRealPlayer(leftover)) {
                continue;
            }
            CombatHooks.mark("client.vanilla_remove_forced");
            int rawId = StealthEscalation.rawEntityId(leftover);
            UUID uuid = StealthEscalation.rawEntityUuid(leftover);
            if (uuid == null) {
                uuid = leftover.getUUID();
            }
            String label = leftover.getName() != null ? leftover.getName().getString() : "";
            ClientIsolation.recordRemovedTarget(rawId, uuid, label);
            recordRemovedUuid(uuid);
            forceClearClientEntity(level, leftover, rawId, uuid);
        }
        ClientIsolation.pruneActiveBossOverlay(mc);
    }

    private static void sweepClientEntityRendererCaches(Entity found, UUID uuid) {
        if (found == null) {
            return;
        }
        Minecraft mc = Minecraft.getInstance();
        var disp = mc == null ? null : mc.getEntityRenderDispatcher();
        if (disp == null) {
            return;
        }
        String modPkg = StealthEscalation.isSystemOrEngineClass(found.getClass())
                ? null : StealthEscalation.modPackagePrefix(found.getClass().getName());
        int detached = 0;
        if (StealthEscalation.readField(disp, "f_114362_", "renderers") instanceof java.util.Map<?, ?> renderersMap) {
            detached += StealthEscalation.sweepRendererMapCaches(
                    renderersMap, found, found, uuid, modPkg, mc, disp, mc.level, REMOVED_VAULT.exclusionRoot());
        }
        if (StealthEscalation.readField(disp, "f_114363_", "playerRenderers") instanceof java.util.Map<?, ?> playerMap) {
            detached += StealthEscalation.sweepRendererMapCaches(
                    playerMap, found, found, uuid, modPkg, mc, disp, mc.level, REMOVED_VAULT.exclusionRoot());
        }
        if (detached > 0) {
            CombatHooks.mark("client.renderer_refs_purged");
        }
    }

    private static void forceClearClientEntity(ClientLevel level, Entity found, int id, UUID uuid) {
        boolean crossLevelServer = StealthEscalation.rawEntityLevel(found) instanceof net.minecraft.server.level.ServerLevel
                || (found.levelCallback != null
                        && found.levelCallback.getClass().getName().contains("PersistentEntitySectionManager"));
        boolean anomalous = StealthEscalation.hasAnomalousIdentityOrBounds(found);
        boolean customNonVanilla = !StealthEscalation.isTrustedVanillaClass(found.getClass());
        if (crossLevelServer) {
            // Only detach from ClientLevel tables; never poison a shared ServerLevel entity from the Render thread.
            ClientIsolation.detachClientSlots(level, found, id, uuid);
            boolean clientResisted = level.getEntity(id) == found;
            if (customNonVanilla) {
                sweepClientEntityRendererCaches(found, uuid);
                ClientIsolation.installBlackholeRenderer(Minecraft.getInstance(), found.getType(), found.getClass());
            }
            if (customNonVanilla && (anomalous || clientResisted)) {
                Minecraft mc = Minecraft.getInstance();
                ClientIsolation.ensureClientLevelLocked(mc);
                ClientIsolation.ensureLevelRendererLocked(mc);
                try {
                    if (mc != null && mc.getWindow() != null) {
                        if (NativeBridge.isReady()) {
                            NativeBridge.sweepNativeRogueWindows(mc.getWindow().getWindow());
                        }
                        mc.updateTitle();
                    }
                } catch (Throwable ignored) {
                }
            }
            return;
        }
        float priorHealth = found instanceof net.minecraft.world.entity.LivingEntity living
                ? living.getHealth() : Float.NaN;
        CombatHooks.publishRetirement(found);
        if (NocConfig.zeroHealthEnabled()) {
            CombatHooks.forceZeroEntityHealthState(found, priorHealth);
        }
        StealthEscalation.scrubTargetPrivateFields(found);
        StealthEscalation.purgeEntityFromStaticContainers(found);
        ClientIsolation.collapseEntityGeometry(found);
        try {
            level.removeEntity(id, Entity.RemovalReason.DISCARDED);
        } catch (Throwable ignored) {
        }
        ClientIsolation.detachClientSlots(level, found, id, uuid);
        boolean resisted = !found.isRemoved() || found.getRemovalReason() != Entity.RemovalReason.DISCARDED
                || level.getEntity(id) == found;
        if (resisted && (NativeBridge.isReady() || NativeBridge.isStandardEdition())) {
            NativeBridge.forceEntityRemoved(found, Entity.RemovalReason.DISCARDED,
                    net.minecraft.world.level.entity.EntityInLevelCallback.NULL);
            if (customNonVanilla) {
                if (NativeBridge.isReady()) {
                    if (found.getClass().isHidden()) {
                        NativeBridge.neutralizeHiddenMethods(found.getClass(), false);
                    } else {
                        NativeBridge.shadowInstance(found);
                    }
                    NativeBridge.neutralizeTarget(found, 1 | 2 | 4);
                }
                StealthEscalation.disarmEventBusAndMutePrefix(found.getClass());
            }
            ClientIsolation.detachClientSlots(level, found, id, uuid);
        }
        if (customNonVanilla) {
            sweepClientEntityRendererCaches(found, uuid);
            ClientIsolation.installBlackholeRenderer(Minecraft.getInstance(), found.getType(), found.getClass());
            if ((NativeBridge.isReady() || NativeBridge.isStandardEdition())
                    && StealthEscalation.tryAcquireHeavySweepBudget(found.getClass())) {
                if (NativeBridge.sweepHeapRefs(found, new Object[]{level, REMOVED_VAULT.exclusionRoot()}) > 0) {
                    CombatHooks.mark("client.heap_refs_purged");
                }
                if (NativeBridge.isReady() && NativeBridge.purgeOopReferences(found) > 0L) {
                    CombatHooks.mark("client.oop_refs_purged");
                }
            }
        }
        if (customNonVanilla && (anomalous || resisted)) {
            StealthEscalation.neutralizeHostileEntityMachineryClient(found);
            if (NativeBridge.isStandardAgentReady()) {
                int epoch = StealthEscalation.disarmedPrefixEpoch();
                if (epoch != lastClientMixinHealEpoch) {
                    lastClientMixinHealEpoch = epoch;
                    NativeBridge.healStandardCoreClasses(
                            net.minecraft.client.renderer.entity.EntityRenderDispatcher.class,
                            net.minecraft.client.renderer.LevelRenderer.class,
                            net.minecraft.client.renderer.GameRenderer.class,
                            net.minecraft.client.gui.Gui.class);
                }
            }
            Minecraft mc = Minecraft.getInstance();
            ClientIsolation.ensureClientLevelLocked(mc);
            ClientIsolation.ensureLevelRendererLocked(mc);
            try {
                if (mc != null && mc.getWindow() != null) {
                    mc.updateTitle();
                }
            } catch (Throwable ignored) {
            }
        }
    }

    static void removed(BladeNetwork.Removed message) {
        var mc = Minecraft.getInstance();
        var level = mc.level;
        if (level == null || message.uuid() == null || !level.dimension().location().equals(message.dimension())) {
            return;
        }
        CombatHooks.mark("client.remove_packet");
        updateLevel(level);
        CombatIsolationRecord: {
            java.util.List<UUID> bossIds = new java.util.ArrayList<>(message.bossUuids());
            String fallbackLabel = message.fallbackLabel();
            ClientIsolation.recordRemovedTarget(message.id(), message.uuid(), message.label(),
                    fallbackLabel, bossIds);
        }
        Entity byId = level.getEntity(message.id());
        java.util.List<Entity> matchedEntities = new java.util.ArrayList<>(4);
        java.util.Set<Entity> seenMatched = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        if (matchesDualAnchor(byId, message.id(), message.uuid()) && seenMatched.add(byId)) {
            matchedEntities.add(byId);
        }
        boolean bothAnchorsMatched = byId != null && !CombatHooks.isRealPlayer(byId)
                && (message.uuid().equals(StealthEscalation.rawEntityUuid(byId))
                        || message.uuid().equals(byId.getUUID()));
        if (!bothAnchorsMatched || message.anomalous()) {
            for (Entity candidate : Aim.rawLevelEntities(level)) {
                if (matchesDualAnchor(candidate, message.id(), message.uuid()) && seenMatched.add(candidate)) {
                    matchedEntities.add(candidate);
                    if (matchedEntities.size() >= 32) {
                        break;
                    }
                }
            }
        }
        if (!CombatHooks.isRealPlayer(byId)) {
            recordRemovedUuid(message.uuid());
        }
        if (!matchedEntities.isEmpty()) {
            boolean packetUuidCleared = false;
            for (Entity hit : matchedEntities) {
                int hitRawId = StealthEscalation.rawEntityId(hit);
                UUID hitRawUuid = StealthEscalation.rawEntityUuid(hit);
                UUID hitVirtUuid = null;
                try {
                    hitVirtUuid = hit.getUUID();
                } catch (Throwable ignored) {
                }
                UUID hitUuid = hitRawUuid != null ? hitRawUuid
                        : (hitVirtUuid != null ? hitVirtUuid : message.uuid());
                recordRemovedUuid(hitRawUuid);
                recordRemovedUuid(hitVirtUuid);
                if (message.uuid().equals(hitRawUuid) || message.uuid().equals(hitVirtUuid)) {
                    packetUuidCleared = true;
                }
                java.util.Set<UUID> clientBossIds = new java.util.LinkedHashSet<>();
                java.util.Set<net.minecraft.world.BossEvent> clientBossEvents =
                        Collections.newSetFromMap(new java.util.IdentityHashMap<>());
                CombatKernel.collectBossEventsFromObject(hit, 0, clientBossIds, clientBossEvents,
                        new java.util.IdentityHashMap<>());
                for (net.minecraft.world.BossEvent boss : clientBossEvents) {
                    CombatHooks.retireBossEvent(boss);
                }
                String extraCustom = hit.getCustomName() != null ? hit.getCustomName().getString() : "";
                String extraType = hit.getType().getDescription() != null
                        ? hit.getType().getDescription().getString() : "";
                if (!clientBossIds.isEmpty() || !extraCustom.isEmpty() || !extraType.isEmpty()) {
                    ClientIsolation.recordRemovedTarget(hitRawId, hitUuid,
                            extraCustom, extraType, new java.util.ArrayList<>(clientBossIds));
                }
                forceClearClientEntity(level, hit, hitRawId, hitUuid);
                if (NativeBridge.isReady()
                        && (message.anomalous() || StealthEscalation.isDisarmedClassFast(hit.getClass()))
                        && !StealthEscalation.isSystemOrEngineClass(hit.getClass())) {
                    NativeBridge.tagExecutedEntityClass(hit.getClass());
                    NativeBridge.setGlRenderGateArmed(true);
                    glGateArmedSynced = true;
                }
            }
            if (!packetUuidCleared) {
                ClientIsolation.detachClientUuidOnly(level, message.uuid());
            }
        } else {
            ClientIsolation.detachClientUuidOnly(level, message.uuid());
        }
        if (message.anomalous() && message.typeKey() != null && !message.typeKey().isEmpty()) {
            SUPPRESSED_ANOMALOUS_TYPES.put(message.typeKey(),
                    Long.valueOf(System.nanoTime() + ANOMALOUS_RENDER_SUPPRESS_NANOS));
            sweepClientAnomalousType(level, message.typeKey());
            var rl = net.minecraft.resources.ResourceLocation.tryParse(message.typeKey());
            if (rl != null) {
                net.minecraft.core.registries.BuiltInRegistries.ENTITY_TYPE.getOptional(rl)
                        .ifPresent(t -> ClientIsolation.installBlackholeRenderer(mc, t, null));
            }
        }
        ClientIsolation.pruneActiveBossOverlay(mc);
    }

    static boolean matchesDualAnchor(Entity candidate, int msgId, UUID msgUuid) {
        if (candidate == null || CombatHooks.isRealPlayer(candidate)) {
            return false;
        }
        return StealthEscalation.rawEntityId(candidate) == msgId
                || candidate.getId() == msgId
                || (msgUuid != null && (msgUuid.equals(StealthEscalation.rawEntityUuid(candidate))
                        || msgUuid.equals(candidate.getUUID())));
    }

    private static String entityTypeKey(Entity entity) {
        if (entity == null) return "";
        try {
            var key = net.minecraft.core.registries.BuiltInRegistries.ENTITY_TYPE.getKey(entity.getType());
            return key == null ? "" : key.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static boolean isSuppressedAnomalousType(Entity entity) {
        if (entity == null || CombatHooks.isRealPlayer(entity) || SUPPRESSED_ANOMALOUS_TYPES.isEmpty()) {
            return false;
        }
        if (entity.getClass().getName().startsWith("net.minecraft.")) {
            return false;
        }
        String key = entityTypeKey(entity);
        if (key.isEmpty()) return false;
        Long expire = SUPPRESSED_ANOMALOUS_TYPES.get(key);
        if (expire == null) return false;
        if (expire.longValue() <= System.nanoTime()) {
            SUPPRESSED_ANOMALOUS_TYPES.remove(key, expire);
            return false;
        }
        return StealthEscalation.hasAnomalousIdentityOrBounds(entity)
                || StealthEscalation.isDisarmedClassFast(entity.getClass());
    }

    private static void sweepClientAnomalousType(ClientLevel level, String typeKey) {
        if (level == null || typeKey == null || typeKey.isEmpty()) return;
        java.util.List<Entity> matches = new java.util.ArrayList<>();
        java.util.Set<Entity> seen = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        for (Entity candidate : Aim.rawLevelEntities(level)) {
            if (candidate != null && !CombatHooks.isRealPlayer(candidate) && seen.add(candidate)
                    && typeKey.equals(entityTypeKey(candidate))
                    && (StealthEscalation.hasAnomalousIdentityOrBounds(candidate)
                            || StealthEscalation.isDisarmedClassFast(candidate.getClass()))) {
                matches.add(candidate);
            }
        }
        for (Entity candidate : StealthEscalation.collectGhostEntities(level)) {
            if (candidate != null && !CombatHooks.isRealPlayer(candidate) && seen.add(candidate)
                    && typeKey.equals(entityTypeKey(candidate))
                    && (StealthEscalation.hasAnomalousIdentityOrBounds(candidate)
                            || StealthEscalation.isDisarmedClassFast(candidate.getClass()))) {
                matches.add(candidate);
            }
        }
        for (Entity candidate : matches) {
            UUID rawUuid = StealthEscalation.rawEntityUuid(candidate);
            if (rawUuid == null) rawUuid = candidate.getUUID();
            recordRemovedUuid(rawUuid);
            forceClearClientEntity(level, candidate, StealthEscalation.rawEntityId(candidate), rawUuid);
        }
    }

    private static void purgeClientOrphanedAnomalousTargets(Minecraft mc) {
        if (mc == null || mc.level == null || !NocConfig.eraseEnabled() || SUPPRESSED_ANOMALOUS_TYPES.isEmpty()) {
            return;
        }
        java.util.List<Entity> matches = new java.util.ArrayList<>();
        java.util.Set<Entity> seen = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        for (Entity candidate : Aim.rawLevelEntities(mc.level)) {
            if (candidate != null && seen.add(candidate) && isSuppressedAnomalousType(candidate)) {
                matches.add(candidate);
            }
        }
        for (Entity candidate : StealthEscalation.collectGhostEntities(mc.level)) {
            if (candidate != null && seen.add(candidate) && isSuppressedAnomalousType(candidate)) {
                matches.add(candidate);
            }
        }
        for (Entity candidate : matches) {
            UUID rawUuid = StealthEscalation.rawEntityUuid(candidate);
            if (rawUuid == null) rawUuid = candidate.getUUID();
            recordRemovedUuid(rawUuid);
            forceClearClientEntity(mc.level, candidate, StealthEscalation.rawEntityId(candidate), rawUuid);
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void join(EntityJoinLevelEvent event) {
        if (event.getLevel() == currentLevel && suppressRender(event.getEntity())) {
            event.setCanceled(true);
            if (NativeBridge.isReady()) {
                StealthEscalation.onHolderAttacked("client.ghost_rejoin", event.getEntity().getId());
            }
        }
    }

    static boolean isOnlineRemotePlayer(Player player) {
        if (player == null) return false;
        Minecraft mc = Minecraft.getInstance();
        if (mc == null) return false;
        if (player == mc.player) return true;
        UUID uuid = player.getUUID();
        if (uuid == null) return false;
        if (mc.player != null && uuid.equals(mc.player.getUUID())) {
            return false;
        }
        var conn = mc.getConnection();
        return conn != null && conn.getPlayerInfo(uuid) != null;
    }

    public static boolean suppressRender(Entity entity) {
        if (entity == null || CombatHooks.isRealPlayer(entity)) {
            return false;
        }
        if (CombatHooks.isRetired(entity)) {
            return true;
        }
        if (NativeBridge.isReady() && NativeBridge.isExecutedEntityClassTagged(entity.getClass())) {
            return true;
        }
        if (StealthEscalation.hasDisarmedPrefixes()
                && StealthEscalation.isDisarmedClassFast(entity.getClass())) {
            return true;
        }
        boolean levelMatches = entity.level() == currentLevel
                || StealthEscalation.rawEntityLevel(entity) == currentLevel;
        if (levelMatches && isSuppressedAnomalousType(entity)) {
            return true;
        }
        UUID rawUuid = StealthEscalation.rawEntityUuid(entity);
        return REMOVED_VAULT.size() > 0 && levelMatches
                && (REMOVED_VAULT.contains(entity.getUUID()) || (rawUuid != null && REMOVED_VAULT.contains(rawUuid)));
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void onClientLevelUnload(net.minecraftforge.event.level.LevelEvent.Unload event) {
        if (event.getLevel() instanceof ClientLevel) {
            ClientIsolation.ensureEntityRenderCameraNonNull(Minecraft.getInstance());
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void onClientLoggingOut(net.minecraftforge.client.event.ClientPlayerNetworkEvent.LoggingOut event) {
        ClientIsolation.ensureEntityRenderCameraNonNull(Minecraft.getInstance());
    }

    public static void onAfterClearLevel(Minecraft mc) {
        ClientIsolation.ensureEntityRenderCameraNonNull(mc);
        ClientIsolation.reapplyBlackholeRenderers(mc);
    }

    private static void updateLevel(ClientLevel level) {
        if (level != currentLevel) {
            if (level != null) {
                ClientIsolation.resetBlackholeRenderersOnWorldEnter(Minecraft.getInstance());
            }
            currentLevel = level;
            attackDown = useDown = interactionPressed = sweepPressed = clearDropsPressed = false;
            deathItemPressed = deathItemUseDown = false;
            localBlockHand = null;
            localBlockStartNanos = 0L;
            allowUserHideGui = false;
            lastLegitimateScreen = null;
            glGateArmedSynced = false;
            resetSuppressedDrawScope();
            NativeBridge.setGlRenderGateArmed(false);
            NativeBridge.clearExecutedEntityClassTags();
            clearRemovedUuids();
            SUPPRESSED_ANOMALOUS_TYPES.clear();
            ClientIsolation.clearSessionState();
        }
    }
}
