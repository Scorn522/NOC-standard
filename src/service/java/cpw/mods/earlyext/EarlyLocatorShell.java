package cpw.mods.earlyext;

import java.nio.file.Path;
import java.util.Map;
import java.util.stream.Stream;
import net.minecraftforge.fml.loading.moddiscovery.AbstractJarFileModLocator;
import scorn.noc.launch.NocModLocator;

/**
 * Thin noarg IModLocator shell under cpw.mods.earlyext.
 * Ensures bootstrap recovery completes before constructing or invoking NocModLocator.
 */
public final class EarlyLocatorShell extends AbstractJarFileModLocator {
    private volatile NocModLocator delegateLocator;

    @Override
    public String name() {
        return "noc-game";
    }

    @Override
    public void initArguments(Map<String, ?> arguments) {
        delegate().initArguments(arguments);
    }

    @Override
    public Stream<Path> scanCandidates() {
        return delegate().scanCandidates();
    }

    private NocModLocator delegate() {
        EarlyWindowShell.ensureBootstrapped("mod-locator");
        NocModLocator existing = delegateLocator;
        if (existing != null) {
            return existing;
        }
        synchronized (this) {
            if (delegateLocator == null) {
                delegateLocator = new NocModLocator();
            }
            return delegateLocator;
        }
    }
}
