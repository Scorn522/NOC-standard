package scorn.noc.launch;

import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.api.IModuleLayerManager;
import java.nio.file.Path;
import java.util.Optional;
import java.util.ServiceLoader;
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
    private volatile ImmediateWindowProvider fallback;
    private volatile boolean fallbackResolved;

    public NocWindowProvider() {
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
    }

    @Override
    public String name() {
        return "noc-bootstrap";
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
        if (fallbackResolved) {
            return fallback;
        }
        synchronized (this) {
            if (!fallbackResolved) {
                fallback = resolveFallbackProvider();
                fallbackResolved = true;
            }
            return fallback;
        }
    }

    private static ImmediateWindowProvider resolveFallbackProvider() {
        ModuleLayer serviceLayer = Optional.ofNullable(Launcher.INSTANCE)
                .flatMap(Launcher::findLayerManager)
                .flatMap(manager -> manager.getLayer(IModuleLayerManager.Layer.SERVICE))
                .orElse(NocWindowProvider.class.getModule().getLayer());
        if (serviceLayer == null) {
            return null;
        }
        ImmediateWindowProvider anyOther = null;
        var iterator = ServiceLoader.load(serviceLayer, ImmediateWindowProvider.class).iterator();
        while (iterator.hasNext()) {
            try {
                ImmediateWindowProvider candidate = iterator.next();
                if (candidate.getClass() == NocWindowProvider.class || "noc-bootstrap".equals(candidate.name())) {
                    continue;
                }
                if (STOCK_PROVIDER.equals(candidate.name())) {
                    return candidate;
                }
                if (anyOther == null) {
                    anyOther = candidate;
                }
            } catch (Throwable ignored) {
                // Skip broken third-party providers while looking for the stock window handler.
            }
        }
        return anyOther;
    }
}
