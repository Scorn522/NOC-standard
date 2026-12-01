package scorn.noc.launch;

import cpw.mods.modlauncher.serviceapi.ITransformerDiscoveryService;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import net.minecraftforge.fml.loading.FMLPaths;

/**
 * Earliest ModLauncher SPI entrypoint for non-standard editions so native protection
 * and LaunchPlugin guards activate even before ImmediateWindowProvider.
 */
public final class NocTransformerDiscovery implements ITransformerDiscoveryService {
    @Override
    public void earlyInitialization(String launchTarget, String[] arguments) {
        if (NocModLocator.isStandardEdition()) {
            return;
        }
        Path gameDir = resolveGameDir(arguments);
        if (gameDir != null) {
            EarlyBridge.initialize(gameDir, "transformer-discovery");
            EarlyBridge.completeAgentHandoff();
        }
        LaunchPipelineGuard.installModLauncherGuards();
    }

    @Override
    public List<cpw.mods.modlauncher.api.NamedPath> candidates(Path gameDirectory) {
        return List.of();
    }

    @Override
    public List<cpw.mods.modlauncher.api.NamedPath> candidates(Path gameDirectory, String launchTarget) {
        return List.of();
    }

    private static Path resolveGameDir(String[] arguments) {
        if (arguments != null) {
            for (int i = 0; i < arguments.length; i++) {
                String raw = null;
                if ("--gameDir".equals(arguments[i]) && i + 1 < arguments.length) {
                    raw = arguments[i + 1];
                } else if (arguments[i] != null && arguments[i].startsWith("--gameDir=")) {
                    raw = arguments[i].substring("--gameDir=".length());
                }
                if (raw != null && !raw.isBlank()) {
                    try {
                        Path candidate = Path.of(raw).toAbsolutePath().normalize();
                        if (Files.isDirectory(candidate)) {
                            return candidate;
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
        try {
            Path fmlDir = FMLPaths.GAMEDIR.get();
            if (fmlDir != null) return fmlDir;
        } catch (Throwable ignored) {
        }
        try {
            Path cwd = Path.of("").toAbsolutePath().normalize();
            if (Files.isDirectory(cwd)) return cwd;
        } catch (Throwable ignored) {
        }
        return null;
    }
}
