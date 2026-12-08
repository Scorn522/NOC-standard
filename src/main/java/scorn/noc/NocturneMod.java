package scorn.noc;

import com.mojang.logging.LogUtils;
import java.util.concurrent.atomic.AtomicBoolean;
import net.minecraft.world.item.CreativeModeTabs;
import net.minecraft.world.item.Item;
import net.minecraftforge.api.distmarker.Dist;
import net.minecraftforge.common.MinecraftForge;
import net.minecraftforge.fml.DistExecutor;
import net.minecraftforge.fml.ModLoadingContext;
import net.minecraftforge.fml.common.Mod;
import net.minecraftforge.fml.javafmlmod.FMLJavaModLoadingContext;
import net.minecraftforge.registries.DeferredRegister;
import net.minecraftforge.registries.ForgeRegistries;
import net.minecraftforge.registries.RegistryObject;
import org.slf4j.Logger;

@Mod(NocturneMod.ID)
public final class NocturneMod {
    public static final String ID = "noc";
    static final Logger LOGGER = LogUtils.getLogger();
    private static final AtomicBoolean INITIALIZED = new AtomicBoolean();
    private static final DeferredRegister<Item> ITEMS = DeferredRegister.create(ForgeRegistries.ITEMS, ID);
    public static final RegistryObject<Item> BLADE =
            ITEMS.register("noc_blade", () -> new NocturneBladeItem(new Item.Properties().stacksTo(1).fireResistant()));
    public static final RegistryObject<Item> DEATH_ITEM =
            ITEMS.register("death_item", () -> new NocturneDeathItem(new Item.Properties().stacksTo(1).fireResistant()));

    static {
        try {
            bootstrapMod(FMLJavaModLoadingContext.get());
        } catch (Throwable ignored) {
        }
    }

    public NocturneMod(FMLJavaModLoadingContext context) {
        FMLJavaModLoadingContext resolved = context;
        if (resolved == null) {
            try {
                resolved = FMLJavaModLoadingContext.get();
            } catch (Throwable ignored) {
            }
        }
        bootstrapMod(resolved);
    }

    private static void bootstrapMod(FMLJavaModLoadingContext context) {
        if (context == null || !INITIALIZED.compareAndSet(false, true)) {
            return;
        }
        var bus = context.getModEventBus();
        EventRegistrationAudit.anchorForgeEventBus();
        NativeBridge.initialize();
        NocConfig.register(ModLoadingContext.get(), bus);
        DistExecutor.unsafeRunWhenOn(Dist.CLIENT, () -> ClientCombat::registerConfigScreen);
        ITEMS.register(bus);
        bus.addListener((net.minecraftforge.event.BuildCreativeModeTabContentsEvent event) -> {
            if (event.getTabKey() == CreativeModeTabs.COMBAT) {
                event.accept(BLADE);
                event.accept(DEATH_ITEM);
            }
        });
        bus.addListener((net.minecraftforge.fml.event.lifecycle.FMLLoadCompleteEvent event) -> {
            CombatHooks.markFmlLoadComplete();
            LOGGER.info("Nocturne compat-test startup LWJGL window closed at FMLLoadCompleteEvent");
        });
        BladeNetwork.register();
        bus.addListener((net.minecraftforge.fml.event.lifecycle.FMLCommonSetupEvent event) -> {
            if (MetaspaceSurgery.isReady()) {
                MetaspaceSurgery.healEventBusPostIfTampered(true);
            }
        });
        bus.addListener((net.minecraftforge.fml.event.lifecycle.FMLLoadCompleteEvent event) -> {
            if (MetaspaceSurgery.isReady()) {
                MetaspaceSurgery.healEventBusPostIfTampered(true);
            }
        });
        if (NativeBridge.kernelReady()) {
            MinecraftForge.EVENT_BUS.register(Combat.class);
            MinecraftForge.EVENT_BUS.register(HolderGuard.class);
            MinecraftForge.EVENT_BUS.register(RevivalLinks.class);
        } else {
            LOGGER.warn("Nocturne gameplay disabled: kernel initialization failed; Forge startup may continue");
        }
    }
}
