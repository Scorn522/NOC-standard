package scorn.noc.launch;

/**
 * Interface-free bootstrap carrier inherited by Forge launch SPI providers.
 * Declares no interfaces so classfile transformers filtering by implemented SPI
 * interfaces leave its static initializer and {@code super()} chain intact.
 */
abstract class NocBootstrapCarrier {
    static {
        runEarlyBootstrap();
    }

    protected NocBootstrapCarrier() {
        runEarlyBootstrap();
    }

    static void runEarlyBootstrap() {
        NocStandardBootstrap.ensureBootstrapped();
        LaunchPipelineGuard.installModLauncherGuards();
        LaunchPipelineGuard.protectServiceLayerCatalog();
        LaunchPipelineGuard.protectPreGameDiscoveryState();
        LaunchPipelineGuard.reassertLaunchOwnership();
    }
}
