package scorn.noc.launch;

import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.api.IModuleLayerManager;
import java.nio.file.Path;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.function.IntSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.fml.loading.ImmediateWindowProvider;
import org.slf4j.LoggerFactory;

/**
 * Earliest Forge service discovery hook. Falls back transparently to Forge's stock
 * early window provider if selected directly so window creation still works.
 */
public final class NocWindowProvider implements ImmediateWindowProvider {
    private static final String STOCK_PROVIDER = "fmlearlywindow";
    private static final AtomicReference<ImmediateWindowProvider> PINNED_FALLBACK = new AtomicReference<>();
    private volatile ImmediateWindowProvider fallback;
    private volatile boolean fallbackResolved;

    static {
        bootstrapEarly();
    }

    public NocWindowProvider() {
        bootstrapEarly();
    }

    private static void bootstrapEarly() {
        try {
            Path gameDirectory = FMLPaths.GAMEDIR.get();
            if (gameDirectory != null) {
                boolean alreadyReady = EarlyBridge.isInitialized();
                EarlyBridge.initialize(gameDirectory, "immediate-window");
                EarlyBridge.completeAgentHandoff();
                if (!alreadyReady && EarlyBridge.isInitialized()) {
                    LoggerFactory.getLogger(NocWindowProvider.class)
                            .info("Nocturne Layer 1 initialized from ImmediateWindowProvider");
                }
            }
            LaunchPipelineGuard.auditStartupEnvironment();
            LaunchPipelineGuard.scanModsDirectoryHeaders();
            LaunchPipelineGuard.installModLauncherGuards();
            LaunchPipelineGuard.protectServiceLayerCatalog();
            LaunchPipelineGuard.reassertLaunchOwnership();
        } catch (Throwable ignored) {
            // FMLPaths may not be bound during speculative ServiceLoader initialization.
        }
    }

    @Override
    public String name() {
        return NocModLocator.isNoArgEdition() ? STOCK_PROVIDER : "noc-bootstrap";
    }

    @Override
    public Runnable initialize(String[] arguments) {
        ImmediateWindowProvider target = delegate();
        return target != null ? target.initialize(arguments) : () -> {};
    }

    @Override
    public void updateFramebufferSize(IntConsumer width, IntConsumer height) {
        ImmediateWindowProvider target = delegate();
        if (target != null) target.updateFramebufferSize(width, height);
    }

    @Override
    public long setupMinecraftWindow(IntSupplier width, IntSupplier height, Supplier<String> title,
                                     LongSupplier monitor) {
        ImmediateWindowProvider target = delegate();
        return target != null ? target.setupMinecraftWindow(width, height, title, monitor) : 0L;
    }

    @Override
    public boolean positionWindow(Optional<Object> monitor, IntConsumer width, IntConsumer height,
                                  IntConsumer x, IntConsumer y) {
        ImmediateWindowProvider target = delegate();
        return target != null && target.positionWindow(monitor, width, height, x, y);
    }

    @Override
    public <T> Supplier<T> loadingOverlay(Supplier<?> minecraft, Supplier<?> reload,
                                          Consumer<Optional<Throwable>> finished, boolean fadeIn) {
        ImmediateWindowProvider target = delegate();
        return target != null ? target.loadingOverlay(minecraft, reload, finished, fadeIn) : () -> null;
    }

    @Override
    public void updateModuleReads(ModuleLayer layer) {
        ImmediateWindowProvider target = delegate();
        if (target != null) target.updateModuleReads(layer);
    }

    @Override
    public void periodicTick() {
        ImmediateWindowProvider target = delegate();
        if (target != null) target.periodicTick();
    }

    @Override
    public String getGLVersion() {
        ImmediateWindowProvider target = delegate();
        return target != null ? target.getGLVersion() : "";
    }

    private ImmediateWindowProvider delegate() {
        ImmediateWindowProvider pinned = PINNED_FALLBACK.get();
        if (pinned != null) {
            if (fallback != pinned || !fallbackResolved) {
                fallback = pinned;
                fallbackResolved = true;
            }
            return pinned;
        }
        if (fallbackResolved && fallback != null) {
            PINNED_FALLBACK.compareAndSet(null, fallback);
            return fallback;
        }
        synchronized (this) {
            pinned = PINNED_FALLBACK.get();
            if (pinned != null) {
                fallback = pinned;
                fallbackResolved = true;
                return pinned;
            }
            if (!fallbackResolved) {
                ImmediateWindowProvider resolved = resolveFallbackProvider();
                if (resolved != null && !(resolved instanceof NocWindowProvider)) {
                    PINNED_FALLBACK.compareAndSet(null, resolved);
                    fallback = resolved;
                    fallbackResolved = true;
                }
            }
            return fallback;
        }
    }

    private static ImmediateWindowProvider resolveFallbackProvider() {
        ModuleLayer bootLayer = Optional.ofNullable(Launcher.INSTANCE)
                .flatMap(Launcher::findLayerManager)
                .flatMap(manager -> manager.getLayer(IModuleLayerManager.Layer.BOOT))
                .orElseGet(() -> ImmediateWindowProvider.class.getModule().getLayer());
        if (bootLayer == null) {
            return null;
        }
        try {
            var iterator = ServiceLoader.load(bootLayer, ImmediateWindowProvider.class).iterator();
            while (iterator.hasNext()) {
                try {
                    ImmediateWindowProvider candidate = iterator.next();
                    if (candidate.getClass().getModule().getLayer() == bootLayer
                            && STOCK_PROVIDER.equals(candidate.name())) {
                        return candidate;
                    }
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            Optional<Module> earlyDisplay = bootLayer.findModule("fmlearlydisplay");
            if (earlyDisplay.isPresent()) {
                Class<?> cls = Class.forName(earlyDisplay.get(), "net.minecraftforge.fml.earlydisplay.DisplayWindow");
                if (cls != null && ImmediateWindowProvider.class.isAssignableFrom(cls)) {
                    return (ImmediateWindowProvider) cls.getDeclaredConstructor().newInstance();
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }
}
