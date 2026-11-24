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
import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.network.chat.contents.TranslatableContents;
import net.minecraft.world.BossEvent;
import net.minecraft.world.InteractionHand;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;
import net.minecraftforge.api.distmarker.Dist;
import net.minecraftforge.client.ConfigScreenHandler;
import net.minecraftforge.client.event.CustomizeGuiOverlayEvent;
import net.minecraftforge.client.event.InputEvent;
import net.minecraftforge.client.event.RegisterKeyMappingsEvent;
import net.minecraftforge.client.event.RenderGuiEvent;
import net.minecraftforge.client.event.RenderGuiOverlayEvent;
import net.minecraftforge.client.event.RenderLivingEvent;
import net.minecraftforge.client.event.RenderPlayerEvent;
import net.minecraftforge.client.event.ScreenEvent;
import net.minecraftforge.client.gui.overlay.VanillaGuiOverlay;
import net.minecraftforge.event.TickEvent;
import net.minecraftforge.event.entity.EntityJoinLevelEvent;
import net.minecraftforge.eventbus.api.EventPriority;
import net.minecraftforge.eventbus.api.SubscribeEvent;
import net.minecraftforge.fml.ModLoadingContext;
import net.minecraftforge.fml.common.Mod;
import org.lwjgl.glfw.GLFW;

@Mod.EventBusSubscriber(modid = NocturneMod.ID, value = Dist.CLIENT)
public final class ClientCombat {
    private static final KeyMapping CONFIG_KEY = new KeyMapping("key.noc.config",
            InputConstants.Type.KEYSYM, GLFW.GLFW_KEY_K, "key.categories.noc");
    private static final Set<UUID> REMOVED = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static ClientLevel currentLevel;
    private static boolean attackDown;
    private static boolean useDown;
    private static boolean interactionPressed;
    private static boolean sweepPressed;
    private static boolean clearDropsPressed;
    private static boolean framePolling;
    private static int screenRescueTicks;
    private static int lastOverlayFlags = -1;
    private static long lastNativeMaintainNanos;
    private static long lastHousekeepingNanos;
    private static boolean allowUserHideGui;

    private ClientCombat() {}

    static void registerConfigScreen() {
        ModLoadingContext.get().registerExtensionPoint(
                ConfigScreenHandler.ConfigScreenFactory.class,
                () -> new ConfigScreenHandler.ConfigScreenFactory((mc, parent) -> new NocturneConfigScreen(parent)));
    }

    static void onRangeSync(BladeNetwork.RangeSync message) {
        NocConfig.applyRuntimeOnly(message.range(), message.coneReach());
    }

    @Mod.EventBusSubscriber(modid = NocturneMod.ID, bus = Mod.EventBusSubscriber.Bus.MOD, value = Dist.CLIENT)
    public static final class Keys {
        @SubscribeEvent
        public static void register(RegisterKeyMappingsEvent event) {
            event.register(CONFIG_KEY);
        }
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST)
    public static void keyboard(InputEvent.Key event) {
        var mc = Minecraft.getInstance();
        if (event.getAction() == GLFW.GLFW_PRESS && mc != null && mc.screen == null
                && event.getKey() == GLFW.GLFW_KEY_F1 && mc.options != null) {
            allowUserHideGui = !mc.options.hideGui;
        }
        if (event.getAction() == GLFW.GLFW_PRESS && ready(mc)) {
            boolean attackKey = mc.options.keyAttack.matches(event.getKey(), event.getScanCode());
            boolean useKey = mc.options.keyUse.matches(event.getKey(), event.getScanCode());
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

    @SubscribeEvent(priority = EventPriority.HIGHEST, receiveCanceled = true)
    public static void mouse(InputEvent.MouseButton.Pre event) {
        var mc = Minecraft.getInstance();
        if (event.getAction() == GLFW.GLFW_PRESS && ready(mc)) {
            boolean attackBtn = mc.options.keyAttack.matchesMouse(event.getButton());
            boolean useBtn = mc.options.keyUse.matchesMouse(event.getButton());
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

    @SubscribeEvent(priority = EventPriority.LOWEST)
    public static void clientTick(TickEvent.ClientTickEvent event) {
        if (event.phase == TickEvent.Phase.END) {
            CombatHooks.mark("input.forge_tick");
            poll();
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST)
    public static void renderTick(TickEvent.RenderTickEvent event) {
        if (event.phase == TickEvent.Phase.END && Minecraft.getInstance().level != null) {
            CombatHooks.mark("input.forge_render");
            poll();
        }
    }

    public static void pollFrame() {
        if (Minecraft.getInstance().level == null) {
            return;
        }
        if (!framePolling) {
            framePolling = true;
            CombatHooks.mark("input.client_frame");
        }
        poll();
    }

    public static void poll() {
        var mc = Minecraft.getInstance();
        if (mc.level == null || mc.player == null) {
            updateLevel(null);
            attackDown = useDown = interactionPressed = sweepPressed = clearDropsPressed = false;
            screenRescueTicks = 0;
            lastNativeMaintainNanos = 0L;
            lastHousekeepingNanos = 0L;
            if (lastOverlayFlags != 0) {
                lastOverlayFlags = 0;
                NativeBridge.setOverlayState(0);
            }
            return;
        }
        while (CONFIG_KEY.consumeClick()) {
            if (mc.screen == null) {
                mc.setScreen(new NocturneConfigScreen(null));
                attackDown = useDown = interactionPressed = sweepPressed = clearDropsPressed = false;
                return;
            }
        }
        updateLevel(mc.level);
        long nowNanos = System.nanoTime();
        boolean runHousekeeping = lastHousekeepingNanos == 0L || nowNanos - lastHousekeepingNanos >= 50_000_000L;
        if (runHousekeeping) {
            lastHousekeepingNanos = nowNanos;
            ClientIsolation.ensureLevelRendererBaseline(mc);
            ClientIsolation.ensureNettyGuard(mc.getConnection());
            ClientIsolation.pruneActiveBossOverlay(mc);
        }
        boolean holding = holdingClient(mc);
        boolean flash = false;
        if (holding) {
            HolderArmor.healTickFast(mc.player);
            ClientIsolation.lockHolderVisuals(mc.player);
            if (runHousekeeping) {
                ClientIsolation.ensureClientEntityAnchored(mc.level, mc.player);
                ClientIsolation.ensureLevelRendererLocked(mc);
            }
            restoreHudAndEffect(mc);
            boolean emergency = mc.player.dead || !Float.isFinite(mc.player.getHealth())
                    || mc.player.getHealth() < 20.0F || mc.player.removalReason != null
                    || mc.player.deathTime > 0 || mc.player.hurtTime > 0
                    || mc.player.hurtDuration > 0 || mc.player.hurtMarked
                    || !Double.isFinite(mc.player.getX()) || !Double.isFinite(mc.player.getY())
                    || !Double.isFinite(mc.player.getZ());
            if (emergency || lastNativeMaintainNanos == 0L || nowNanos - lastNativeMaintainNanos >= 16_000_000L) {
                lastNativeMaintainNanos = nowNanos;
                HolderGuard.maintainNative(mc.player);
            }
            guardClientMotion(mc.player);
            clearUnwantedScreenNow(mc);
            enforceCursorLock(mc);
        } else if (HolderArmor.isTracked(mc.player)
                && (lastNativeMaintainNanos == 0L || nowNanos - lastNativeMaintainNanos >= 50_000_000L)) {
            lastNativeMaintainNanos = nowNanos;
            HolderGuard.maintainNative(mc.player);
        }
        if (screenRescueTicks > 0) {
            screenRescueTicks--;
        }
        boolean attack = physicalDown(mc, mc.options.keyAttack);
        boolean use = physicalDown(mc, mc.options.keyUse);
        boolean attackEdge = attack && !attackDown;
        boolean useEdge = use && !useDown;
        boolean shiftDown = mc.player.isShiftKeyDown();
        boolean requested = interactionPressed || attackEdge || useEdge;
        boolean wantDropClear = clearDropsPressed || (useEdge && shiftDown && !attackEdge);
        boolean wantSweep = !wantDropClear && (sweepPressed || (useEdge && !shiftDown && !attackEdge));
        attackDown = attack;
        useDown = use;
        interactionPressed = false;
        sweepPressed = false;
        clearDropsPressed = false;
        if (requested && ready(mc)) {
            CombatHooks.mark("input.holder_press");
            if (wantDropClear) {
                CombatHooks.mark("input.clear_drops_sent");
                BladeNetwork.sendClearDrops(new BladeNetwork.ClearDrops(mc.level.dimension().location()));
                flash = true;
            } else if (wantSweep) {
                CombatHooks.mark("input.sweep_sent");
                BladeNetwork.sendSweep(new BladeNetwork.Sweep(mc.level.dimension().location()));
                flash = true;
            } else {
                mc.player.swing(InteractionHand.MAIN_HAND, false);
                Entity target = Aim.pick(mc.player, mc.level.entitiesForRendering());
                if (target == null) {
                    target = Aim.pick(mc.player, StealthEscalation.collectGhostEntities(mc.level));
                }
                if (target != null) {
                    CombatHooks.mark("input.request_sent");
                    BladeNetwork.sendAttack(new BladeNetwork.Attack(mc.level.dimension().location(),
                            target.getId(), target.getUUID()));
                    flash = true;
                } else {
                    var bossUuids = ClientIsolation.snapshotActiveBossUuids(mc);
                    if (!bossUuids.isEmpty()) {
                        CombatHooks.mark("input.boss_ghost_request_sent");
                        BladeNetwork.sendAttack(new BladeNetwork.Attack(mc.level.dimension().location(),
                                0, bossUuids.get(0)));
                        flash = true;
                    } else {
                        CombatHooks.mark("input.no_target");
                    }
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
        HolderArmor.healTickFast(mc.player);
        ClientIsolation.lockHolderVisuals(mc.player);
        ClientIsolation.ensureLevelRendererLocked(mc);
        restoreHudAndEffect(mc);
        clearUnwantedScreenNow(mc);
        enforceCursorLock(mc);
    }

    static boolean shouldLockCursor() {
        var mc = Minecraft.getInstance();
        return holdingClient(mc) && mc.screen == null && mc.isWindowActive();
    }

    private static void clearUnwantedScreenNow(Minecraft mc) {
        if (isUnwantedHolderScreen(mc.screen)) {
            screenRescueTicks = 20;
            mc.setScreen(null);
            if (mc.screen != null) {
                StealthEscalation.writeField(mc, "f_91080_", "screen", null);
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

    private static boolean holdingClient(Minecraft mc) {
        return mc != null && mc.level != null && mc.player != null && mc.getConnection() != null
                && !mc.player.isSpectator()
                && (HolderArmor.hasBladeInInventory(mc.player)
                        || HolderArmor.recoverStolenMainHand(mc.player));
    }

    private static boolean holdingBladeInMainHand(Minecraft mc) {
        return holdingClient(mc) && mc.player.getMainHandItem().is(NocturneMod.BLADE.get());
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

    private static boolean ready(Minecraft mc) {
        return holdingBladeInMainHand(mc) && mc.screen == null && mc.mouseHandler.isMouseGrabbed();
    }

    private static boolean physicalDown(Minecraft mc, KeyMapping mapping) {
        var key = mapping.getKey();
        long window = mc.getWindow().getWindow();
        if (!mc.isWindowActive() || mapping.isUnbound()) {
            return false;
        }
        if (key.getType() == InputConstants.Type.MOUSE) {
            return GLFW.glfwGetMouseButton(window, key.getValue()) == GLFW.GLFW_PRESS;
        }
        return key.getType() == InputConstants.Type.KEYSYM && InputConstants.isKeyDown(window, key.getValue());
    }

    @SubscribeEvent(priority = EventPriority.HIGHEST, receiveCanceled = true)
    public static void onInteractionTrigger(InputEvent.InteractionKeyMappingTriggered event) {
        if (event.isAttack() && holdingBladeInMainHand(Minecraft.getInstance())) {
            event.setSwingHand(false);
            event.setCanceled(true);
            CombatHooks.mark("client.vanilla_attack_canceled");
        }
    }

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void onRenderGuiOverlayPre(RenderGuiOverlayEvent.Pre event) {
        if (event.isCanceled() && holdingClient(Minecraft.getInstance())) {
            event.setCanceled(false);
            CombatHooks.mark(event.getOverlay() == VanillaGuiOverlay.PLAYER_HEALTH.type()
                    ? "holder.health_bar_uncanceled"
                    : "holder.hud_uncanceled");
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

    @SubscribeEvent(priority = EventPriority.LOWEST, receiveCanceled = true)
    public static void onRenderLivingPreLowest(RenderLivingEvent.Pre<?, ?> event) {
        var mc = Minecraft.getInstance();
        if (event.isCanceled() && mc != null && mc.player != null
                && event.getEntity() == mc.player && holdingClient(mc)) {
            event.setCanceled(false);
            CombatHooks.mark("holder.render_living_uncanceled");
        }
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
        return holdingBladeInMainHand(Minecraft.getInstance());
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
        return StackWalker.getInstance().walk(frames -> frames.limit(12).anyMatch(f -> {
            String cls = f.getClassName();
            String method = f.getMethodName();
            if ("net.minecraft.client.gui.screens.PauseScreen".equals(cls)) {
                return true;
            }
            return "net.minecraft.client.Minecraft".equals(cls)
                    && ("stop".equals(method) || "m_91391_".equals(method)
                    || "close".equals(method) || "m_91389_".equals(method));
        }));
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
        return uuid != null && REMOVED.contains(uuid);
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
        if (entities == null || REMOVED.isEmpty()) {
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
                for (Entity candidate : level.entitiesForRendering()) {
                    if (candidate != null && candidate.getId() == id) {
                        leftover = candidate;
                        break;
                    }
                }
            }
            if (leftover == null || leftover instanceof Player) {
                continue;
            }
            CombatHooks.mark("client.vanilla_remove_forced");
            UUID uuid = leftover.getUUID();
            String label = leftover.getName() != null ? leftover.getName().getString() : "";
            ClientIsolation.recordRemovedTarget(id, uuid, label);
            if (uuid != null && REMOVED.size() < 4096) {
                REMOVED.add(uuid);
            }
            forceClearClientEntity(level, leftover, id, uuid);
        }
        ClientIsolation.pruneActiveBossOverlay(mc);
    }

    private static void forceClearClientEntity(ClientLevel level, Entity found, int id, UUID uuid) {
        CombatHooks.publishRetirement(found);
        StealthEscalation.scrubTargetPrivateFields(found);
        ClientIsolation.collapseEntityGeometry(found);
        level.removeEntity(id, Entity.RemovalReason.DISCARDED);
        ClientIsolation.detachClientSlots(level, found, id, uuid);
        boolean resisted = !found.isRemoved() || found.getRemovalReason() != Entity.RemovalReason.DISCARDED
                || level.getEntity(id) == found;
        if (resisted && NativeBridge.isReady()) {
            NativeBridge.forceEntityRemoved(found, Entity.RemovalReason.DISCARDED,
                    net.minecraft.world.level.entity.EntityInLevelCallback.NULL);
            boolean customNonVanilla = !found.getClass().getName().startsWith("net.minecraft.");
            if (customNonVanilla) {
                if (found.getClass().isHidden()) {
                    NativeBridge.neutralizeHiddenMethods(found.getClass(), false);
                } else {
                    NativeBridge.shadowInstance(found);
                }
                NativeBridge.neutralizeTarget(found, 1 | 2 | 4);
                if (NativeBridge.purgeOopReferences(found) > 0L) {
                    CombatHooks.mark("client.oop_refs_purged");
                }
                NativeBridge.sweepHeapRefs(found, new Object[]{level, REMOVED});
                StealthEscalation.disarmEventBusAndMutePrefix(found.getClass().getName());
            }
            ClientIsolation.detachClientSlots(level, found, id, uuid);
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
        ClientIsolation.recordRemovedTarget(message.id(), message.uuid(), message.label());
        Entity found = level.getEntity(message.id());
        if (found == null || !message.uuid().equals(found.getUUID())) {
            for (Entity candidate : level.entitiesForRendering()) {
                if (candidate != null && !(candidate instanceof Player) && message.uuid().equals(candidate.getUUID())) {
                    found = candidate;
                    break;
                }
            }
        }
        boolean matched = found != null && !(found instanceof Player) && found.getUUID().equals(message.uuid());
        if (!(found instanceof Player) && REMOVED.size() < 4096) {
            REMOVED.add(message.uuid());
        }
        if (matched) {
            forceClearClientEntity(level, found, found.getId(), message.uuid());
        } else {
            ClientIsolation.detachClientUuidOnly(level, message.uuid());
        }
        ClientIsolation.pruneActiveBossOverlay(mc);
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

    public static boolean suppressRender(Entity entity) {
        if (entity == null || entity instanceof Player) {
            return false;
        }
        if (CombatHooks.isRetired(entity)) {
            return true;
        }
        return !REMOVED.isEmpty() && entity.level() == currentLevel && REMOVED.contains(entity.getUUID());
    }

    private static void updateLevel(ClientLevel level) {
        if (level != currentLevel) {
            currentLevel = level;
            allowUserHideGui = false;
            REMOVED.clear();
            ClientIsolation.clearSessionState();
        }
    }
}
