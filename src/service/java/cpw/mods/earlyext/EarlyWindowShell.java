package cpw.mods.earlyext;

import cpw.mods.modlauncher.Launcher;
import cpw.mods.modlauncher.api.IModuleLayerManager;
import cpw.mods.niofs.union.UnionFileSystem;
import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.function.IntSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.fml.loading.ImmediateWindowProvider;
import scorn.noc.launch.EarlyBridge;
import scorn.noc.launch.NocModLocator;

/**
 * Thin noarg ImmediateWindowProvider shell under cpw.mods.earlyext.
 * Runs early bootstrap during ServiceLoader discovery without claiming "fmlearlywindow"
 * or short-circuiting other providers, while delegating to Layer.BOOT's stock DisplayWindow
 * and recovering neutered classes if needed.
 */
public final class EarlyWindowShell implements ImmediateWindowProvider {
    private static final String STOCK_PROVIDER = "fmlearlywindow";
    private static final String PROVIDER_NAME = "noc_early_window";
    private static final String SHELL_PAYLOAD = "META-INF/noc/shell.dat";
    private static final int CANARY_SEED = 0x13572468;
    private static final int CANARY_EXPECTED = CANARY_SEED ^ 0x5A3C19E7;

    private static volatile boolean shellRecoveryAttempted;
    private static volatile Throwable lastRecoveryError;
    private volatile ImmediateWindowProvider fallback;
    private volatile boolean fallbackResolved;

    static {
        ensureBootstrapped("immediate-window");
    }

    public EarlyWindowShell() {
        ensureBootstrapped("immediate-window");
    }

    public static void ensureBootstrapped(String source) {
        try {
            Path gameDirectory = resolveGameDir();
            boolean intact = false;
            try {
                intact = EarlyBridge.canary(CANARY_SEED) == CANARY_EXPECTED
                        && NocModLocator.canary(CANARY_SEED) == CANARY_EXPECTED;
            } catch (Throwable ignored) {
                intact = false;
            }
            if (!intact && gameDirectory != null && !shellRecoveryAttempted) {
                synchronized (EarlyWindowShell.class) {
                    if (!shellRecoveryAttempted) {
                        shellRecoveryAttempted = true;
                        recoverViaHiddenShell(gameDirectory);
                    }
                }
            }
            EarlyBridge.bootstrapFromShell(gameDirectory, source);
        } catch (Throwable ignored) {
            // FMLPaths or Layer.SERVICE details may still be initializing during speculative loads.
        }
    }

    private static Path resolveGameDir() {
        try {
            return FMLPaths.GAMEDIR.get();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void recoverViaHiddenShell(Path gameDirectory) {
        try {
            byte[] encrypted = readShellPayload();
            byte[] plain = decryptShellPayload(encrypted);
            MethodHandles.Lookup hidden = MethodHandles.lookup().defineHiddenClass(plain, true);
            MethodHandle recover = hidden.findStatic(hidden.lookupClass(), "recover",
                    MethodType.methodType(boolean.class, Path.class));
            boolean ok = (boolean) recover.invokeExact(gameDirectory);
            if (!ok) {
                lastRecoveryError = new IllegalStateException("HiddenStage1Loader.recover returned false");
            }
        } catch (Throwable error) {
            lastRecoveryError = error;
        }
    }

    private static byte[] readShellPayload() throws IOException {
        try {
            CodeSource cs = EarlyWindowShell.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                Path location = Path.of(cs.getLocation().toURI());
                if (location.getFileSystem() instanceof UnionFileSystem union) {
                    location = union.getPrimaryPath();
                }
                try (ZipFile zip = new ZipFile(location.toFile())) {
                    ZipEntry entry = zip.getEntry(SHELL_PAYLOAD);
                    if (entry != null && !entry.isDirectory()) {
                        try (InputStream in = zip.getInputStream(entry)) {
                            return in.readAllBytes();
                        }
                    }
                }
            }
        } catch (URISyntaxException | RuntimeException | LinkageError ignored) {
        }
        try (InputStream stream = EarlyWindowShell.class.getResourceAsStream("/" + SHELL_PAYLOAD)) {
            if (stream != null) {
                return stream.readAllBytes();
            }
        }
        throw new IOException("Missing Nocturne early shell payload");
    }

    private static byte[] deriveBootstrapKey(int tag) throws Exception {
        ByteBuffer buf = ByteBuffer.allocate(36);
        buf.putLong(0x4E4F435455524E45L);
        buf.putLong(0xA7C391E4B208F5D1L);
        buf.putLong(0x9E3779B97F4A7C15L);
        buf.putLong(0xD1B54A32D192ED03L);
        buf.putInt(tag);
        return MessageDigest.getInstance("SHA-256").digest(buf.array());
    }

    private static byte[] decryptShellPayload(byte[] blob) throws Exception {
        if (blob == null || blob.length < 16
                || blob[0] != 'N' || blob[1] != 'O' || blob[2] != 'C' || blob[3] != '2') {
            throw new IOException("Corrupt Nocturne early shell payload header");
        }
        byte[] keyBytes = deriveBootstrapKey(0x4553484C);
        byte[] iv = new byte[12];
        System.arraycopy(blob, 4, iv, 0, iv.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, iv));
        return cipher.doFinal(blob, 16, blob.length - 16);
    }

    public static native int emergencyRestoreClasses(Class<?>[] classes, byte[][] baselines);

    @Override
    public String name() {
        return PROVIDER_NAME;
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
                fallback = resolveBootFallbackProvider();
                fallbackResolved = true;
            }
            return fallback;
        }
    }

    private static ImmediateWindowProvider resolveBootFallbackProvider() {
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
