package scorn.noc.launch;

import cpw.mods.modlauncher.api.IEnvironment;
import cpw.mods.modlauncher.api.IModuleLayerManager;
import cpw.mods.modlauncher.api.ITransformationService;
import cpw.mods.modlauncher.api.ITransformer;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

/**
 * Pure-Java ModLauncher transformation service for the Standard edition.
 * Delegates all runtime activation and self-attach logic to {@link NocStandardBootstrap}.
 */
public final class NocStandardService extends NocBootstrapCarrier implements ITransformationService {
    public NocStandardService() {
        super();
        ensureActivated();
    }

    static void ensureBootstrapped() {
        NocStandardBootstrap.ensureBootstrapped();
    }

    @Override
    public String name() {
        return "noc_standard";
    }

    @Override
    public void initialize(IEnvironment environment) {
        ensureActivated();
    }

    @Override
    public void onLoad(IEnvironment env, Set<String> otherServices) {
        ensureActivated();
    }

    @Override
    public List<Resource> beginScanning(IEnvironment environment) {
        ensureActivated();
        return List.of();
    }

    @Override
    public List<Resource> completeScan(IModuleLayerManager moduleManager) {
        ensureActivated();
        return List.of();
    }

    @SuppressWarnings("rawtypes")
    @Override
    public List<ITransformer> transformers() {
        ensureActivated();
        return List.of();
    }

    private static void ensureActivated() {
        NocStandardBootstrap.ensureActivated();
    }

    static Path parseCodeSourceLocation(String rawLocation) {
        return NocStandardBootstrap.parseCodeSourceLocation(rawLocation);
    }
}
