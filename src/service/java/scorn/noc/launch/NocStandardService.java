package scorn.noc.launch;

import cpw.mods.modlauncher.api.IEnvironment;
import cpw.mods.modlauncher.api.ITransformationService;
import cpw.mods.modlauncher.api.ITransformer;
import java.util.List;
import java.util.Set;

/**
 * Pure-Java ModLauncher transformation service for the Standard edition.
 * Registers {@link NocStandardPlugin} during service initialization so {@link NocTransformer}
 * runs in {@code Phase.AFTER} across all Minecraft and mod entity classes without native agents.
 */
public final class NocStandardService implements ITransformationService {
    @Override
    public String name() {
        return "noc_standard";
    }

    @Override
    public void initialize(IEnvironment environment) {
        publishSanitizer();
        NocStandardPlugin.ensureRegistered();
    }

    @Override
    public void onLoad(IEnvironment env, Set<String> otherServices) {
        publishSanitizer();
        NocStandardPlugin.ensureRegistered();
    }

    private static void publishSanitizer() {
        NocTransformer.enableStandardGuards();
        System.getProperties().put("scorn.noc.standard.sanitizer",
                (java.util.function.Function<byte[], byte[]>) NocTransformer::sanitizeLoadedBytes);
    }

    @SuppressWarnings("rawtypes")
    @Override
    public List<ITransformer> transformers() {
        NocStandardPlugin.ensureRegistered();
        return List.of();
    }
}
