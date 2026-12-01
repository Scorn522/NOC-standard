package scorn.noc.launch;

import java.lang.instrument.Instrumentation;
import java.util.function.Consumer;

/**
 * Pure-Java instrumentation agent entrypoint for the Standard edition.
 * Loaded on the system class loader via {@code jdk.attach} self-attach and
 * delegates the {@link Instrumentation} instance back to the service layer.
 */
public final class NocStandardAgent {
    private static volatile Instrumentation instrumentation;

    private NocStandardAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        handoff(agentArgs, inst);
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        handoff(agentArgs, inst);
    }

    public static Instrumentation instrumentation() {
        return instrumentation;
    }

    @SuppressWarnings("unchecked")
    private static void handoff(String agentArgs, Instrumentation inst) {
        instrumentation = inst;
        if (agentArgs == null || agentArgs.isEmpty() || inst == null) {
            return;
        }
        Object callback = System.getProperties().remove(agentArgs);
        if (callback instanceof Consumer<?> consumer) {
            ((Consumer<Object>) consumer).accept(inst);
        }
    }
}
