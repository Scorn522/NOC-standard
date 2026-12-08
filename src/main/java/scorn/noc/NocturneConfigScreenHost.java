package scorn.noc;

import java.text.DecimalFormat;
import java.text.DecimalFormatSymbols;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.Font;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.CommonComponents;
import net.minecraft.network.chat.Component;
import net.minecraftforge.client.event.ScreenEvent;
import org.lwjgl.glfw.GLFW;

/**
 * Pure-static host driving {@link NocturneConfigScreen} through Forge screen events
 * and vanilla widgets so external subclass method-hollowing cannot blank out the GUI.
 */
final class NocturneConfigScreenHost {
    private static final DecimalFormat NUMBER_FORMAT =
            new DecimalFormat("0.##", DecimalFormatSymbols.getInstance(Locale.ROOT));
    private static final Map<Screen, Screen> PARENTS =
            Collections.synchronizedMap(new WeakHashMap<>());
    private static final Map<Screen, DraftState> STATES =
            Collections.synchronizedMap(new WeakHashMap<>());

    private NocturneConfigScreenHost() {}

    static NocturneConfigScreen create(Screen parent) {
        NocturneConfigScreen screen = new NocturneConfigScreen();
        registerParent(screen, parent);
        return screen;
    }

    static void registerParent(Screen screen, Screen parent) {
        if (screen != null && parent != null) {
            PARENTS.put(screen, parent);
        }
        if (screen != null) {
            STATES.computeIfAbsent(screen, s -> new DraftState());
        }
    }

    static void onInit(ScreenEvent.Init.Post event) {
        if (!(event.getScreen() instanceof NocturneConfigScreen screen)) {
            return;
        }
        DraftState state = STATES.computeIfAbsent(screen, s -> new DraftState());
        Minecraft mc = Minecraft.getInstance();
        Font font = mc.font;

        int centerX = screen.width / 2;
        int rowWidth = Math.min(320, screen.width - 40);
        int leftX = centerX - rowWidth / 2;
        int boxWidth = 72;
        int stepArea = rowWidth - boxWidth - 8;
        int stepW = Math.max(24, (stepArea - 12) / 4);
        int boxX = leftX + rowWidth - boxWidth;

        int rangeY = Math.max(44, screen.height / 2 - 78);
        int coneY = rangeY + 54;
        int modeY = coneY + 52;
        int buttonY = Math.min(screen.height - 32, modeY + 46);

        EditBox rangeBox = new EditBox(font, boxX, rangeY, boxWidth, 20,
                Component.translatable("gui.noc.range"));
        rangeBox.setMaxLength(16);
        rangeBox.setFilter(NocturneConfigScreenHost::isDecimalInput);
        rangeBox.setValue(formatNumber(state.draftRange));
        rangeBox.setResponder(text -> {
            if (state.syncing) return;
            Double parsed = parseFinite(text);
            if (parsed != null && parsed >= NocConfig.MIN_RANGE) {
                state.draftRange = parsed;
            }
        });
        state.rangeBox = rangeBox;

        event.addListener(stepButton(leftX, rangeY, stepW, "-10",
                () -> adjustRange(state, -10.0)));
        event.addListener(stepButton(leftX + (stepW + 4), rangeY, stepW, "-1",
                () -> adjustRange(state, -1.0)));
        event.addListener(stepButton(leftX + (stepW + 4) * 2, rangeY, stepW, "+1",
                () -> adjustRange(state, 1.0)));
        event.addListener(stepButton(leftX + (stepW + 4) * 3, rangeY, stepW, "+10",
                () -> adjustRange(state, 10.0)));
        event.addListener(rangeBox);

        EditBox coneBox = new EditBox(font, boxX, coneY, boxWidth, 20,
                Component.translatable("gui.noc.cone"));
        coneBox.setMaxLength(10);
        coneBox.setFilter(NocturneConfigScreenHost::isDecimalInput);
        coneBox.setValue(formatNumber(state.draftConeReach));
        coneBox.setResponder(text -> {
            if (state.syncing) return;
            Double parsed = parseFinite(text);
            if (parsed != null) {
                state.draftConeReach = NocConfig.clampConeReach(parsed);
            }
        });
        state.coneBox = coneBox;

        event.addListener(stepButton(leftX, coneY, stepW, "-1",
                () -> adjustCone(state, -1.0)));
        event.addListener(stepButton(leftX + (stepW + 4), coneY, stepW, "-0.5",
                () -> adjustCone(state, -0.5)));
        event.addListener(stepButton(leftX + (stepW + 4) * 2, coneY, stepW, "+0.5",
                () -> adjustCone(state, 0.5)));
        event.addListener(stepButton(leftX + (stepW + 4) * 3, coneY, stepW, "+1",
                () -> adjustCone(state, 1.0)));
        event.addListener(coneBox);

        int toggleW = (rowWidth - 8) / 2;
        Button zeroHealthButton = Button.builder(
                zeroHealthModeLabel(state.draftZeroHealth), btn -> {
                    state.draftZeroHealth = state.draftZeroHealth.next();
                    btn.setMessage(zeroHealthModeLabel(state.draftZeroHealth));
                }).bounds(leftX, modeY, toggleW, 20).build();
        state.zeroHealthButton = zeroHealthButton;
        event.addListener(zeroHealthButton);

        Button eraseButton = Button.builder(
                modeLabel("gui.noc.erase_toggle", state.draftErase), btn -> {
                    state.draftErase = !state.draftErase;
                    btn.setMessage(modeLabel("gui.noc.erase_toggle", state.draftErase));
                }).bounds(leftX + toggleW + 8, modeY, toggleW, 20).build();
        state.eraseButton = eraseButton;
        event.addListener(eraseButton);

        int btnW = (rowWidth - 12) / 3;
        event.addListener(Button.builder(Component.translatable("gui.noc.reset"),
                btn -> resetDefaults(state)).bounds(leftX, buttonY, btnW, 20).build());
        event.addListener(Button.builder(Component.translatable("gui.noc.save"),
                btn -> saveAndClose(screen, state)).bounds(leftX + btnW + 6, buttonY, btnW, 20).build());
        event.addListener(Button.builder(CommonComponents.GUI_CANCEL,
                btn -> close(screen)).bounds(leftX + (btnW + 6) * 2, buttonY, btnW, 20).build());
    }

    static void onRenderPre(ScreenEvent.Render.Pre event) {
        if (!(event.getScreen() instanceof NocturneConfigScreen screen)) {
            return;
        }
        GuiGraphics graphics = event.getGuiGraphics();
        Font font = Minecraft.getInstance().font;
        screen.renderBackground(graphics);

        int centerX = screen.width / 2;
        int rowWidth = Math.min(320, screen.width - 40);
        int leftX = centerX - rowWidth / 2;
        int rangeY = Math.max(44, screen.height / 2 - 78);
        int coneY = rangeY + 54;
        int modeY = coneY + 52;

        graphics.drawCenteredString(font, Component.translatable("gui.noc.title"),
                centerX, Math.max(14, rangeY - 30), 0xFFFFFF);
        graphics.drawString(font, Component.translatable("gui.noc.range"), leftX, rangeY - 14, 0xE0E0E0);
        graphics.drawString(font, Component.translatable("gui.noc.range_hint"), leftX, rangeY + 24, 0x9E9E9E);
        graphics.drawString(font, Component.translatable("gui.noc.cone"), leftX, coneY - 14, 0xE0E0E0);
        graphics.drawString(font, Component.translatable("gui.noc.cone_hint"), leftX, coneY + 24, 0x9E9E9E);
        graphics.drawString(font, Component.translatable("gui.noc.modes_hint"), leftX, modeY + 24, 0xB8E0B8);
        graphics.drawCenteredString(font, Component.translatable("gui.noc.controls_hint"),
                centerX, modeY + 35, 0xB8C7E0);
    }

    static void onKeyPressed(ScreenEvent.KeyPressed.Pre event) {
        if (event.getScreen() instanceof NocturneConfigScreen screen
                && event.getKeyCode() == GLFW.GLFW_KEY_ESCAPE) {
            close(screen);
            event.setCanceled(true);
        }
    }

    private static Button stepButton(int x, int y, int width, String label, Runnable action) {
        return Button.builder(Component.literal(label), btn -> action.run())
                .bounds(x, y, width, 20)
                .build();
    }

    private static void adjustRange(DraftState state, double delta) {
        state.draftRange = NocConfig.clampRange(state.draftRange + delta);
        if (state.rangeBox != null) {
            state.syncing = true;
            state.rangeBox.setValue(formatNumber(state.draftRange));
            state.syncing = false;
        }
    }

    private static void adjustCone(DraftState state, double delta) {
        state.draftConeReach = NocConfig.clampConeReach(state.draftConeReach + delta);
        if (state.coneBox != null) {
            state.syncing = true;
            state.coneBox.setValue(formatNumber(state.draftConeReach));
            state.syncing = false;
        }
    }

    private static void resetDefaults(DraftState state) {
        state.draftRange = NocConfig.DEFAULT_RANGE;
        state.draftConeReach = NocConfig.DEFAULT_CONE_REACH;
        state.draftZeroHealth = NocConfig.ZeroHealthMode.DEEP;
        state.draftErase = true;
        state.syncing = true;
        if (state.rangeBox != null) {
            state.rangeBox.setValue(formatNumber(state.draftRange));
        }
        if (state.coneBox != null) {
            state.coneBox.setValue(formatNumber(state.draftConeReach));
        }
        if (state.zeroHealthButton != null) {
            state.zeroHealthButton.setMessage(zeroHealthModeLabel(state.draftZeroHealth));
        }
        if (state.eraseButton != null) {
            state.eraseButton.setMessage(modeLabel("gui.noc.erase_toggle", true));
        }
        state.syncing = false;
    }

    private static void saveAndClose(NocturneConfigScreen screen, DraftState state) {
        Double boxRange = state.rangeBox != null ? parseFinite(state.rangeBox.getValue()) : null;
        double finalRange = NocConfig.clampRange(boxRange != null ? boxRange : state.draftRange);
        Double boxCone = state.coneBox != null ? parseFinite(state.coneBox.getValue()) : null;
        double finalCone = NocConfig.clampConeReach(boxCone != null ? boxCone : state.draftConeReach);

        Minecraft mc = Minecraft.getInstance();
        if (mc.getConnection() != null && !mc.isLocalServer()) {
            BladeNetwork.sendSettingsUpdate(finalRange, finalCone, state.draftZeroHealth, state.draftErase);
        } else {
            NocConfig.updateAndSave(finalRange, finalCone, state.draftZeroHealth, state.draftErase);
            if (mc.getConnection() != null) {
                BladeNetwork.sendSettingsUpdate(finalRange, finalCone, state.draftZeroHealth, state.draftErase);
            }
        }
        close(screen);
    }

    private static void close(Screen screen) {
        Screen parent = PARENTS.get(screen);
        Minecraft.getInstance().setScreen(parent);
    }

    private static Component zeroHealthModeLabel(NocConfig.ZeroHealthMode mode) {
        NocConfig.ZeroHealthMode safe = mode != null ? mode : NocConfig.ZeroHealthMode.OFF;
        return Component.translatable("gui.noc.zero_health_toggle", Component.translatable(safe.translationKey()));
    }

    private static Component modeLabel(String key, boolean enabled) {
        return Component.translatable(key, Component.translatable(enabled ? "gui.noc.on" : "gui.noc.off"));
    }

    private static boolean isDecimalInput(String text) {
        if (text == null || text.isEmpty()) {
            return true;
        }
        boolean seenDot = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= '0' && c <= '9') {
                continue;
            }
            if (c == '.' && !seenDot) {
                seenDot = true;
                continue;
            }
            return false;
        }
        return true;
    }

    private static Double parseFinite(String text) {
        if (text == null || text.isBlank() || ".".equals(text)) {
            return null;
        }
        try {
            double v = Double.parseDouble(text);
            return Double.isFinite(v) ? v : null;
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static String formatNumber(double value) {
        return NUMBER_FORMAT.format(value);
    }

    private static final class DraftState {
        double draftRange = NocConfig.range();
        double draftConeReach = NocConfig.coneReach();
        NocConfig.ZeroHealthMode draftZeroHealth = NocConfig.zeroHealthMode();
        boolean draftErase = NocConfig.eraseEnabled();
        EditBox rangeBox;
        EditBox coneBox;
        Button zeroHealthButton;
        Button eraseButton;
        boolean syncing;
    }
}
