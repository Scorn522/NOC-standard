package cpw.mods.earlyext;

import cpw.mods.modlauncher.api.IEnvironment;
import cpw.mods.modlauncher.api.IModuleLayerManager;
import cpw.mods.modlauncher.api.ITransformationService;
import cpw.mods.modlauncher.api.ITransformer;
import java.util.List;
import java.util.Set;

/**
 * Redundant noarg ITransformationService shell under cpw.mods.earlyext.
 * Ensures Layer.SERVICE bootstrap still activates even if ImmediateWindowProvider
 * discovery loses a ModuleLayer iteration race.
 */
public final class EarlyServiceShell implements ITransformationService {
    static {
        EarlyWindowShell.ensureBootstrapped("transformation-service");
    }

    public EarlyServiceShell() {
        EarlyWindowShell.ensureBootstrapped("transformation-service");
    }

    @Override
    public String name() {
        return "noc_early_service";
    }

    @Override
    public void initialize(IEnvironment environment) {
        EarlyWindowShell.ensureBootstrapped("transformation-service");
    }

    @Override
    public void onLoad(IEnvironment env, Set<String> otherServices) {
        EarlyWindowShell.ensureBootstrapped("transformation-service");
    }

    @Override
    public List<Resource> beginScanning(IEnvironment environment) {
        EarlyWindowShell.ensureBootstrapped("transformation-service");
        return List.of();
    }

    @Override
    public List<Resource> completeScan(IModuleLayerManager moduleManager) {
        EarlyWindowShell.ensureBootstrapped("transformation-service");
        return List.of();
    }

    @SuppressWarnings("rawtypes")
    @Override
    public List<ITransformer> transformers() {
        EarlyWindowShell.ensureBootstrapped("transformation-service");
        return List.of();
    }
}
