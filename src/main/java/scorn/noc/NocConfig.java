package scorn.noc;

import net.minecraftforge.common.ForgeConfigSpec;
import net.minecraftforge.fml.ModLoadingContext;
import net.minecraftforge.fml.config.ModConfig;
import net.minecraftforge.fml.event.config.ModConfigEvent;
import net.minecraftforge.eventbus.api.IEventBus;

final class NocConfig {
    static final double DEFAULT_RANGE = 12.0;
    static final double MIN_RANGE = 1.0;
    static final double DEFAULT_CONE_REACH = 6.0;
    static final double MIN_CONE_REACH = 0.0;
    static final double MAX_CONE_REACH = 12.0;
    static final double SLIDER_RANGE_MAX = 128.0;
    static final double MAX_QUERY_RANGE = 512.0;

    enum ZeroHealthMode {
        OFF(0, "gui.noc.zero_health_off"),
        PURE(1, "gui.noc.zero_health_pure"),
        DEEP(2, "gui.noc.zero_health_deep");

        private final int id;
        private final String translationKey;

        ZeroHealthMode(int id, String translationKey) {
            this.id = id;
            this.translationKey = translationKey;
        }

        int id() {
            return id;
        }

        String translationKey() {
            return translationKey;
        }

        boolean isEnabled() {
            return this != OFF;
        }

        boolean isDeep() {
            return this == DEEP;
        }

        ZeroHealthMode next() {
            return switch (this) {
                case OFF -> PURE;
                case PURE -> DEEP;
                case DEEP -> OFF;
            };
        }

        static ZeroHealthMode fromId(int id) {
            return switch (id) {
                case 1 -> PURE;
                case 2 -> DEEP;
                default -> OFF;
            };
        }
    }

    static final ForgeConfigSpec COMMON_SPEC;
    private static final ForgeConfigSpec.DoubleValue RANGE_VALUE;
    private static final ForgeConfigSpec.DoubleValue CONE_REACH_VALUE;
    private static final ForgeConfigSpec.EnumValue<ZeroHealthMode> ZERO_HEALTH_MODE_VALUE;
    private static final ForgeConfigSpec.BooleanValue ZERO_HEALTH_VALUE;
    private static final ForgeConfigSpec.BooleanValue ERASE_VALUE;

    private static volatile double cachedRange = DEFAULT_RANGE;
    private static volatile double cachedConeReach = DEFAULT_CONE_REACH;
    private static volatile ZeroHealthMode cachedZeroHealthMode = ZeroHealthMode.DEEP;
    private static volatile boolean cachedErase = true;

    static {
        var builder = new ForgeConfigSpec.Builder();
        builder.push("combat");
        RANGE_VALUE = builder
                .comment("Unified distance in blocks for left-click execution, right-click sweep, and Shift+right-click drop clear (minimum 1.0, no upper limit).")
                .defineInRange("range", DEFAULT_RANGE, MIN_RANGE, Double.MAX_VALUE);
        CONE_REACH_VALUE = builder
                .comment("Left-click near-range cone compensation radius in blocks (0.0 to 12.0).")
                .defineInRange("coneReach", DEFAULT_CONE_REACH, MIN_CONE_REACH, MAX_CONE_REACH);
        ZERO_HEALTH_MODE_VALUE = builder
                .comment("Zero-health attack mode for both left and right click: OFF (disabled), PURE (health writes/locks + external static health maps only), DEEP (PURE + hot weave, host detach, death exit, clone watch).")
                .defineEnum("zeroHealthMode", ZeroHealthMode.DEEP);
        ZERO_HEALTH_VALUE = builder
                .comment("Legacy zero-health toggle kept synchronized with zeroHealthMode for compatibility with existing config files.")
                .define("zeroHealthEnabled", true);
        ERASE_VALUE = builder
                .comment("Enable forced entity discard, index detachment, retirement quarantine, and client cleanup for both left and right click.")
                .define("eraseEnabled", true);
        builder.pop();
        COMMON_SPEC = builder.build();
    }

    private NocConfig() {}

    static void register(ModLoadingContext context, IEventBus modBus) {
        context.registerConfig(ModConfig.Type.COMMON, COMMON_SPEC);
        modBus.addListener((ModConfigEvent.Loading event) -> {
            if (event.getConfig().getSpec() == COMMON_SPEC) {
                refreshCache();
            }
        });
        modBus.addListener((ModConfigEvent.Reloading event) -> {
            if (event.getConfig().getSpec() == COMMON_SPEC) {
                refreshCache();
            }
        });
    }

    static double range() {
        return cachedRange;
    }

    static double coneReach() {
        return cachedConeReach;
    }

    static ZeroHealthMode zeroHealthMode() {
        return cachedZeroHealthMode;
    }

    static boolean zeroHealthEnabled() {
        return cachedZeroHealthMode.isEnabled();
    }

    static boolean deepZeroHealthEnabled() {
        return cachedZeroHealthMode.isDeep();
    }

    static boolean eraseEnabled() {
        return cachedErase;
    }

    static double clampRange(double value) {
        if (!Double.isFinite(value)) {
            return DEFAULT_RANGE;
        }
        return Math.max(MIN_RANGE, value);
    }

    static double clampQueryRange(double value) {
        return Math.min(MAX_QUERY_RANGE, clampRange(value));
    }

    static double effectiveQueryRange() {
        return Math.min(MAX_QUERY_RANGE, cachedRange);
    }

    static double clampConeReach(double value) {
        if (!Double.isFinite(value)) {
            return DEFAULT_CONE_REACH;
        }
        return Math.max(MIN_CONE_REACH, Math.min(MAX_CONE_REACH, value));
    }

    static void refreshCache() {
        if (COMMON_SPEC.isLoaded()) {
            cachedRange = clampRange(RANGE_VALUE.get());
            cachedConeReach = clampConeReach(CONE_REACH_VALUE.get());
            ZeroHealthMode mode = ZERO_HEALTH_MODE_VALUE.get();
            if (mode == null) {
                mode = ZeroHealthMode.DEEP;
            }
            if (!ZERO_HEALTH_VALUE.get() && mode != ZeroHealthMode.OFF) {
                mode = ZeroHealthMode.OFF;
            }
            cachedZeroHealthMode = mode;
            cachedErase = ERASE_VALUE.get();
        }
    }

    static void applyRuntimeOnly(double range, double coneReach) {
        applyRuntimeOnly(range, coneReach, cachedZeroHealthMode, cachedErase);
    }

    static void applyRuntimeOnly(double range, double coneReach, ZeroHealthMode zeroHealthMode, boolean eraseEnabled) {
        cachedRange = clampRange(range);
        cachedConeReach = clampConeReach(coneReach);
        cachedZeroHealthMode = zeroHealthMode != null ? zeroHealthMode : ZeroHealthMode.OFF;
        cachedErase = eraseEnabled;
    }

    static void applyRuntimeOnly(double range, double coneReach, boolean zeroHealthEnabled, boolean eraseEnabled) {
        applyRuntimeOnly(range, coneReach, zeroHealthEnabled ? ZeroHealthMode.DEEP : ZeroHealthMode.OFF, eraseEnabled);
    }

    static void updateAndSave(double range, double coneReach) {
        updateAndSave(range, coneReach, cachedZeroHealthMode, cachedErase);
    }

    static void updateAndSave(double range, double coneReach, ZeroHealthMode zeroHealthMode, boolean eraseEnabled) {
        double safeRange = clampRange(range);
        double safeCone = clampConeReach(coneReach);
        ZeroHealthMode safeMode = zeroHealthMode != null ? zeroHealthMode : ZeroHealthMode.OFF;
        cachedRange = safeRange;
        cachedConeReach = safeCone;
        cachedZeroHealthMode = safeMode;
        cachedErase = eraseEnabled;
        if (COMMON_SPEC.isLoaded()) {
            RANGE_VALUE.set(safeRange);
            CONE_REACH_VALUE.set(safeCone);
            ZERO_HEALTH_MODE_VALUE.set(safeMode);
            ZERO_HEALTH_VALUE.set(safeMode.isEnabled());
            ERASE_VALUE.set(eraseEnabled);
            COMMON_SPEC.save();
        }
    }

    static void updateAndSave(double range, double coneReach, boolean zeroHealthEnabled, boolean eraseEnabled) {
        updateAndSave(range, coneReach, zeroHealthEnabled ? ZeroHealthMode.DEEP : ZeroHealthMode.OFF, eraseEnabled);
    }
}
