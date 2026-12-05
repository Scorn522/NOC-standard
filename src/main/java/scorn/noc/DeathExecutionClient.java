package scorn.noc;

import java.util.UUID;
import net.minecraft.client.KeyboardHandler;
import net.minecraft.client.Minecraft;
import net.minecraft.client.MouseHandler;
import net.minecraft.client.gui.Gui;
import net.minecraft.client.gui.screens.ConfirmScreen;
import net.minecraft.client.gui.screens.DeathScreen;
import net.minecraft.client.gui.screens.DisconnectedScreen;
import net.minecraft.client.gui.screens.GenericDirtMessageScreen;
import net.minecraft.client.gui.screens.ReceivingLevelScreen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.multiplayer.MultiPlayerGameMode;
import net.minecraft.client.renderer.entity.LivingEntityRenderer;
import net.minecraft.client.renderer.entity.player.PlayerRenderer;
import net.minecraft.network.chat.Component;
import net.minecraft.network.syncher.SynchedEntityData;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.player.Player;
import org.lwjgl.glfw.GLFW;

/**
 * Client-side enforcement for the right-click death item: maintains a genuine DeathScreen subclass,
 * honeypot zero-health DataItem, death tilt/entity disappearance, and Win32 cursor unlock.
 */
final class DeathExecutionClient {
    private static final long DISARM_INTERVAL_NANOS = 2_000_000_000L;
    private static volatile boolean active;
    private static volatile UUID targetUuid;
    private static volatile Player targetPlayerRef;
    private static volatile SynchedEntityData.DataItem<?> clientDisplacedHealthItem;
    private static volatile long lastDisarmNanos;
    private static volatile LockedDeathScreen activeDeathScreen;

    static final class LockedDeathScreen extends DeathScreen {
        LockedDeathScreen(Component causeOfDeath, boolean hardcore) {
            super(causeOfDeath, hardcore);
        }
    }

    private DeathExecutionClient() {}

    static void triggerLocal(Player player) {
        if (player == null) {
            return;
        }
        Minecraft mc = Minecraft.getInstance();
        if (mc == null || ClientCombat.holdingClient(mc)) {
            return;
        }
        active = true;
        targetUuid = player.getUUID();
        targetPlayerRef = mc.player;
        activeDeathScreen = null;
        lastDisarmNanos = 0L;
        CombatHooks.mark("death_item.client_triggered");
        disarmClient(mc, true);
        enforce(mc, true, false);
    }

    static void onServerSync(boolean enable, UUID uuid) {
        if (!enable) {
            clear();
            return;
        }
        Minecraft mc = Minecraft.getInstance();
        if (mc == null || ClientCombat.holdingClient(mc)) {
            clear();
            return;
        }
        boolean wasActive = active && targetPlayerRef == mc.player
                && (uuid == null || uuid.equals(targetUuid));
        active = true;
        targetUuid = uuid;
        targetPlayerRef = mc.player;
        if (!wasActive) {
            disarmClient(mc, true);
        }
        enforce(mc, !wasActive, false);
    }

    static void clear() {
        Player prevPlayer = targetPlayerRef;
        SynchedEntityData.DataItem<?> displaced = clientDisplacedHealthItem;
        clientDisplacedHealthItem = null;
        if (prevPlayer != null && displaced != null) {
            HolderArmor.restoreHealthDataItem(prevPlayer, displaced);
        }
        active = false;
        targetUuid = null;
        targetPlayerRef = null;
        activeDeathScreen = null;
        lastDisarmNanos = 0L;
    }

    static boolean isActive() {
        return active;
    }

    static void onClientTick(Minecraft mc) {
        tickInternal(mc, true);
    }

    static void onRenderTick(Minecraft mc) {
        tickInternal(mc, false);
    }

    private static void tickInternal(Minecraft mc, boolean advanceTick) {
        if (!active) {
            return;
        }
        if (mc == null || mc.level == null || mc.player == null || ClientCombat.holdingClient(mc)) {
            clear();
            return;
        }
        if (targetUuid != null && !targetUuid.equals(mc.player.getUUID())) {
            clear();
            return;
        }
        if (targetPlayerRef != null && targetPlayerRef != mc.player) {
            clear();
            return;
        }
        if (mc.screen instanceof TitleScreen
                || mc.screen instanceof DisconnectedScreen
                || mc.screen instanceof GenericDirtMessageScreen
                || mc.screen instanceof ReceivingLevelScreen) {
            clear();
            return;
        }
        enforce(mc, false, advanceTick);
    }

    private static void disarmClient(Minecraft mc, boolean firstTrigger) {
        lastDisarmNanos = System.nanoTime();
        DeathExecutionEngine.disarmHolderAndClientDefenses(
                mc.player,
                firstTrigger,
                Minecraft.class,
                DeathScreen.class,
                MouseHandler.class,
                KeyboardHandler.class,
                Gui.class,
                PlayerRenderer.class,
                LivingEntityRenderer.class,
                MultiPlayerGameMode.class);
        StandardNativeShield.healRenderProloguesIfTampered();
        StandardNativeShield.releaseNativeCursorLock();
        if (mc.getWindow() != null && mc.getWindow().getWindow() != 0L) {
            StandardNativeShield.sweepRogueProcessWindows(mc.getWindow().getWindow(), true);
        }
    }

    private static void enforce(Minecraft mc, boolean firstTrigger, boolean advanceTick) {
        if (!firstTrigger
                && (mc.player.getHealth() > 0.0F || !(mc.screen instanceof DeathScreen))
                && System.nanoTime() - lastDisarmNanos >= DISARM_INTERVAL_NANOS) {
            disarmClient(mc, false);
        }
        SynchedEntityData.DataItem<?> displaced = HolderArmor.installZeroHealthHoneypot(mc.player);
        if (displaced != null && clientDisplacedHealthItem == null) {
            clientDisplacedHealthItem = displaced;
        }
        HolderArmor.forcePlayerHealthRaw(mc.player, 0.0F);
        mc.player.dead = true;
        mc.player.setAbsorptionAmount(0.0F);
        if (firstTrigger && mc.player.deathTime <= 0) {
            mc.player.deathTime = 1;
            mc.player.hurtTime = 10;
            mc.player.hurtDuration = 10;
        }
        if (advanceTick) {
            if (mc.player.deathTime < 20) {
                mc.player.deathTime++;
            }
            if (mc.player.deathTime >= 20 && !mc.player.isRemoved()) {
                mc.player.remove(Entity.RemovalReason.KILLED);
            }
        }
        if (!(mc.screen instanceof DeathScreen) && !(mc.screen instanceof ConfirmScreen)) {
            if (activeDeathScreen == null) {
                activeDeathScreen = new LockedDeathScreen(
                        Component.translatable("death.attack.noc_death_item", mc.player.getDisplayName()),
                        mc.level.getLevelData().isHardcore());
            }
            mc.setScreen(activeDeathScreen);
            if (!(mc.screen instanceof DeathScreen) && mc.getWindow() != null) {
                mc.screen = activeDeathScreen;
                activeDeathScreen.init(mc, mc.getWindow().getGuiScaledWidth(), mc.getWindow().getGuiScaledHeight());
            }
        } else if (mc.screen instanceof LockedDeathScreen lds) {
            activeDeathScreen = lds;
        }
        boolean cursorLocked = false;
        if (mc.mouseHandler != null && mc.mouseHandler.isMouseGrabbed()) {
            mc.mouseHandler.releaseMouse();
            cursorLocked = true;
        }
        if (mc.getWindow() != null) {
            long win = mc.getWindow().getWindow();
            if (win != 0L && GLFW.glfwGetInputMode(win, GLFW.GLFW_CURSOR) != GLFW.GLFW_CURSOR_NORMAL) {
                GLFW.glfwSetInputMode(win, GLFW.GLFW_CURSOR, GLFW.GLFW_CURSOR_NORMAL);
                cursorLocked = true;
            }
        }
        if (firstTrigger || cursorLocked) {
            StandardNativeShield.releaseNativeCursorLock();
        }
    }
}
