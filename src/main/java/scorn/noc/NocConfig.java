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

    static final ForgeConfigSpec COMMON_SPEC;
    private static final ForgeConfigSpec.DoubleValue RANGE_VALUE;
    private static final ForgeConfigSpec.DoubleValue CONE_REACH_VALUE;
    private static final ForgeConfigSpec.BooleanValue ZERO_HEALTH_VALUE;
    private static final ForgeConfigSpec.BooleanValue ERASE_VALUE;

    private static volatile double cachedRange = DEFAULT_RANGE;
    private static volatile double cachedConeReach = DEFAULT_CONE_REACH;
    private static volatile boolean cachedZeroHealth = true;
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
        ZERO_HEALTH_VALUE = builder
                .comment("Enable direct target health zeroing (write-bridge, SynchedEntityData DataItem, and zero-health read guards) for both left and right click.")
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

    static boolean zeroHealthEnabled() {
        return cachedZeroHealth;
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
            cachedZeroHealth = ZERO_HEALTH_VALUE.get();
            cachedErase = ERASE_VALUE.get();
        }
    }

    static void applyRuntimeOnly(double range, double coneReach) {
        applyRuntimeOnly(range, coneReach, cachedZeroHealth, cachedErase);
    }

    static void applyRuntimeOnly(double range, double coneReach, boolean zeroHealthEnabled, boolean eraseEnabled) {
        cachedRange = clampRange(range);
        cachedConeReach = clampConeReach(coneReach);
        cachedZeroHealth = zeroHealthEnabled;
        cachedErase = eraseEnabled;
    }

    static void updateAndSave(double range, double coneReach) {
        updateAndSave(range, coneReach, cachedZeroHealth, cachedErase);
    }

    static void updateAndSave(double range, double coneReach, boolean zeroHealthEnabled, boolean eraseEnabled) {
        double safeRange = clampRange(range);
        double safeCone = clampConeReach(coneReach);
        cachedRange = safeRange;
        cachedConeReach = safeCone;
        cachedZeroHealth = zeroHealthEnabled;
        cachedErase = eraseEnabled;
        if (COMMON_SPEC.isLoaded()) {
            RANGE_VALUE.set(safeRange);
            CONE_REACH_VALUE.set(safeCone);
            ZERO_HEALTH_VALUE.set(zeroHealthEnabled);
            ERASE_VALUE.set(eraseEnabled);
            COMMON_SPEC.save();
        }
    }
}
