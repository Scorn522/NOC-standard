package scorn.noc;

import java.text.DecimalFormat;
import java.text.DecimalFormatSymbols;
import java.util.Locale;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.AbstractSliderButton;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.CommonComponents;
import net.minecraft.network.chat.Component;

final class NocturneConfigScreen extends Screen {
    private static final DecimalFormat NUMBER_FORMAT =
            new DecimalFormat("0.##", DecimalFormatSymbols.getInstance(Locale.ROOT));

    private final Screen parent;
    private double draftRange;
    private double draftConeReach;
    private boolean draftZeroHealth;
    private boolean draftErase;

    private BoundedSlider rangeSlider;
    private EditBox rangeBox;
    private BoundedSlider coneSlider;
    private EditBox coneBox;
    private Button zeroHealthButton;
    private Button eraseButton;
    private boolean syncing;

    NocturneConfigScreen(Screen parent) {
        super(Component.translatable("gui.noc.title"));
        this.parent = parent;
        this.draftRange = NocConfig.range();
        this.draftConeReach = NocConfig.coneReach();
        this.draftZeroHealth = NocConfig.zeroHealthEnabled();
        this.draftErase = NocConfig.eraseEnabled();
    }

    @Override
    protected void init() {
        int centerX = this.width / 2;
        int rowWidth = Math.min(320, this.width - 40);
        int leftX = centerX - rowWidth / 2;
        int boxWidth = 72;
        int sliderWidth = rowWidth - boxWidth - 8;

        int rangeY = Math.max(44, this.height / 2 - 78);
        int coneY = rangeY + 54;
        int modeY = coneY + 52;
        int buttonY = Math.min(this.height - 32, modeY + 46);

        this.rangeSlider = new BoundedSlider(
                leftX, rangeY, sliderWidth, 20,
                NocConfig.MIN_RANGE, NocConfig.SLIDER_RANGE_MAX, 0.5, this.draftRange,
                val -> {
                    this.draftRange = val;
                    if (!this.syncing && this.rangeBox != null) {
                        this.syncing = true;
                        this.rangeBox.setValue(formatNumber(val));
                        this.syncing = false;
                    }
                },
                val -> Component.translatable("gui.noc.range_slider",
                        this.draftRange > NocConfig.SLIDER_RANGE_MAX
                                ? formatNumber(this.draftRange)
                                : formatNumber(val)));
        this.addRenderableWidget(this.rangeSlider);

        this.rangeBox = new EditBox(this.font, leftX + sliderWidth + 8, rangeY, boxWidth, 20,
                Component.translatable("gui.noc.range"));
        this.rangeBox.setMaxLength(16);
        this.rangeBox.setFilter(NocturneConfigScreen::isDecimalInput);
        this.rangeBox.setValue(formatNumber(this.draftRange));
        this.rangeBox.setResponder(text -> {
            if (this.syncing) return;
            Double parsed = parseFinite(text);
            if (parsed != null && parsed >= NocConfig.MIN_RANGE) {
                this.draftRange = parsed;
                this.syncing = true;
                this.rangeSlider.setActualValue(parsed);
                this.syncing = false;
            }
        });
        this.addRenderableWidget(this.rangeBox);

        this.coneSlider = new BoundedSlider(
                leftX, coneY, sliderWidth, 20,
                NocConfig.MIN_CONE_REACH, NocConfig.MAX_CONE_REACH, 0.5, this.draftConeReach,
                val -> {
                    this.draftConeReach = val;
                    if (!this.syncing && this.coneBox != null) {
                        this.syncing = true;
                        this.coneBox.setValue(formatNumber(val));
                        this.syncing = false;
                    }
                },
                val -> Component.translatable("gui.noc.cone_slider", formatNumber(val)));
        this.addRenderableWidget(this.coneSlider);

        this.coneBox = new EditBox(this.font, leftX + sliderWidth + 8, coneY, boxWidth, 20,
                Component.translatable("gui.noc.cone"));
        this.coneBox.setMaxLength(10);
        this.coneBox.setFilter(NocturneConfigScreen::isDecimalInput);
        this.coneBox.setValue(formatNumber(this.draftConeReach));
        this.coneBox.setResponder(text -> {
            if (this.syncing) return;
            Double parsed = parseFinite(text);
            if (parsed != null) {
                double clamped = NocConfig.clampConeReach(parsed);
                this.draftConeReach = clamped;
                this.syncing = true;
                this.coneSlider.setActualValue(clamped);
                this.syncing = false;
            }
        });
        this.addRenderableWidget(this.coneBox);

        int toggleW = (rowWidth - 8) / 2;
        this.zeroHealthButton = Button.builder(modeLabel("gui.noc.zero_health_toggle", this.draftZeroHealth), btn -> {
            this.draftZeroHealth = !this.draftZeroHealth;
            btn.setMessage(modeLabel("gui.noc.zero_health_toggle", this.draftZeroHealth));
        }).bounds(leftX, modeY, toggleW, 20).build();
        this.addRenderableWidget(this.zeroHealthButton);

        this.eraseButton = Button.builder(modeLabel("gui.noc.erase_toggle", this.draftErase), btn -> {
            this.draftErase = !this.draftErase;
            btn.setMessage(modeLabel("gui.noc.erase_toggle", this.draftErase));
        }).bounds(leftX + toggleW + 8, modeY, toggleW, 20).build();
        this.addRenderableWidget(this.eraseButton);

        int btnW = (rowWidth - 12) / 3;
        this.addRenderableWidget(Button.builder(Component.translatable("gui.noc.reset"), btn -> resetDefaults())
                .bounds(leftX, buttonY, btnW, 20).build());
        this.addRenderableWidget(Button.builder(Component.translatable("gui.noc.save"), btn -> saveAndClose())
                .bounds(leftX + btnW + 6, buttonY, btnW, 20).build());
        this.addRenderableWidget(Button.builder(CommonComponents.GUI_CANCEL, btn -> onClose())
                .bounds(leftX + (btnW + 6) * 2, buttonY, btnW, 20).build());
    }

    private static Component modeLabel(String key, boolean enabled) {
        return Component.translatable(key, Component.translatable(enabled ? "gui.noc.on" : "gui.noc.off"));
    }

    private void resetDefaults() {
        this.draftRange = NocConfig.DEFAULT_RANGE;
        this.draftConeReach = NocConfig.DEFAULT_CONE_REACH;
        this.draftZeroHealth = true;
        this.draftErase = true;
        this.syncing = true;
        this.rangeSlider.setActualValue(this.draftRange);
        this.rangeBox.setValue(formatNumber(this.draftRange));
        this.coneSlider.setActualValue(this.draftConeReach);
        this.coneBox.setValue(formatNumber(this.draftConeReach));
        if (this.zeroHealthButton != null) {
            this.zeroHealthButton.setMessage(modeLabel("gui.noc.zero_health_toggle", true));
        }
        if (this.eraseButton != null) {
            this.eraseButton.setMessage(modeLabel("gui.noc.erase_toggle", true));
        }
        this.syncing = false;
    }

    private void saveAndClose() {
        Double boxRange = parseFinite(this.rangeBox.getValue());
        double finalRange = NocConfig.clampRange(boxRange != null ? boxRange : this.draftRange);
        Double boxCone = parseFinite(this.coneBox.getValue());
        double finalCone = NocConfig.clampConeReach(boxCone != null ? boxCone : this.draftConeReach);

        var mc = Minecraft.getInstance();
        if (mc.getConnection() != null && !mc.isLocalServer()) {
            // Wait for server RangeSync acknowledgement before updating runtime session or disk config.
            BladeNetwork.sendSettingsUpdate(finalRange, finalCone, this.draftZeroHealth, this.draftErase);
        } else {
            NocConfig.updateAndSave(finalRange, finalCone, this.draftZeroHealth, this.draftErase);
            if (mc.getConnection() != null) {
                BladeNetwork.sendSettingsUpdate(finalRange, finalCone, this.draftZeroHealth, this.draftErase);
            }
        }
        onClose();
    }

    @Override
    public void onClose() {
        Minecraft.getInstance().setScreen(this.parent);
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        this.renderBackground(graphics);
        int centerX = this.width / 2;
        int rowWidth = Math.min(320, this.width - 40);
        int leftX = centerX - rowWidth / 2;
        int rangeY = Math.max(44, this.height / 2 - 78);
        int coneY = rangeY + 54;
        int modeY = coneY + 52;

        graphics.drawCenteredString(this.font, this.title, centerX, Math.max(14, rangeY - 30), 0xFFFFFF);
        graphics.drawString(this.font, Component.translatable("gui.noc.range"), leftX, rangeY - 14, 0xE0E0E0);
        graphics.drawString(this.font, Component.translatable("gui.noc.range_hint"), leftX, rangeY + 24, 0x9E9E9E);
        graphics.drawString(this.font, Component.translatable("gui.noc.cone"), leftX, coneY - 14, 0xE0E0E0);
        graphics.drawString(this.font, Component.translatable("gui.noc.cone_hint"), leftX, coneY + 24, 0x9E9E9E);
        graphics.drawString(this.font, Component.translatable("gui.noc.modes_hint"), leftX, modeY + 24, 0xB8E0B8);
        graphics.drawCenteredString(this.font, Component.translatable("gui.noc.controls_hint"), centerX, modeY + 35, 0xB8C7E0);

        super.render(graphics, mouseX, mouseY, partialTick);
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

    private static final class BoundedSlider extends AbstractSliderButton {
        private final double min;
        private final double max;
        private final double step;
        private final java.util.function.DoubleConsumer onChanged;
        private final java.util.function.DoubleFunction<Component> labelFactory;

        BoundedSlider(int x, int y, int width, int height,
                      double min, double max, double step, double initialValue,
                      java.util.function.DoubleConsumer onChanged,
                      java.util.function.DoubleFunction<Component> labelFactory) {
            super(x, y, width, height, CommonComponents.EMPTY, toRatio(initialValue, min, max));
            this.min = min;
            this.max = max;
            this.step = step;
            this.onChanged = onChanged;
            this.labelFactory = labelFactory;
            this.updateMessage();
        }

        void setActualValue(double value) {
            this.value = toRatio(value, this.min, this.max);
            this.updateMessage();
        }

        private double snappedValue() {
            double raw = this.min + this.value * (this.max - this.min);
            if (this.step > 0.0) {
                raw = Math.round(raw / this.step) * this.step;
            }
            return Math.max(this.min, Math.min(this.max, raw));
        }

        @Override
        protected void updateMessage() {
            this.setMessage(this.labelFactory.apply(snappedValue()));
        }

        @Override
        protected void applyValue() {
            this.onChanged.accept(snappedValue());
            this.updateMessage();
        }

        private static double toRatio(double value, double min, double max) {
            if (max <= min) {
                return 0.0;
            }
            double clamped = Math.max(min, Math.min(max, value));
            return (clamped - min) / (max - min);
        }
    }
}
