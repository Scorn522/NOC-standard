package scorn.noc;

import java.util.List;
import java.util.Set;
import net.minecraftforge.api.distmarker.Dist;
import net.minecraftforge.fml.loading.FMLEnvironment;

final class CoreIntegrity {
    private static final int ASM_CHALLENGE = 0x1205;

    static final class SelfTestTarget {
        private static volatile int probeCounter;

        private SelfTestTarget() {}

        static boolean verify() {
            probeCounter = probeCounter + 1;
            boolean asmExpected = NativeBridge.isReady() || NativeBridge.isStandardAgentReady();
            boolean asmOk = asmExpected ? asmActive() : (asmMarker(ASM_CHALLENGE) == ASM_CHALLENGE || asmActive());
            boolean bridgeOk = !NativeBridge.isReady()
                    || (NativeBridge.verifyRetransformCanary() && NativeBridge.verifyJniTableGuard());
            return asmOk && bridgeOk && probeCounter > 0;
        }

        static String report() {
            return "asm=" + asmActive()
                    + ",jni=" + NativeBridge.verifyJniTableGuard()
                    + ",cflh=" + NativeBridge.verifyRetransformCanary()
                    + ",probes=" + probeCounter;
        }
    }

    private CoreIntegrity() {}

    static int asmMarker(int challenge) {
        return challenge;
    }

    static boolean asmActive() {
        return asmMarker(ASM_CHALLENGE) == (ASM_CHALLENGE ^ 0x4567);
    }

    enum Status { VERIFIED, NOT_OBSERVED, NOT_APPLICABLE, FAILED }

    static final class Observation {
        private final String name;
        private final Status status;
        private final String evidence;

        Observation(String name, Status status, String evidence) {
            this.name = name;
            this.status = status;
            this.evidence = evidence;
        }

        String name() { return name; }
        Status status() { return status; }
        String evidence() { return evidence; }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof Observation other
                    && java.util.Objects.equals(name, other.name)
                    && status == other.status
                    && java.util.Objects.equals(evidence, other.evidence));
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(name, status, evidence);
        }

        @Override
        public String toString() {
            return "Observation[name=" + name + ", status=" + status + ", evidence=" + evidence + "]";
        }
    }

    static final class Counters {
        private final int clientLoads;
        private final int clientRewrites;
        private final int clientWeaves;
        private final int bridgeBaselineWrites;

        Counters(int clientLoads, int clientRewrites, int clientWeaves, int bridgeBaselineWrites) {
            this.clientLoads = clientLoads;
            this.clientRewrites = clientRewrites;
            this.clientWeaves = clientWeaves;
            this.bridgeBaselineWrites = bridgeBaselineWrites;
        }

        int clientLoads() { return clientLoads; }
        int clientRewrites() { return clientRewrites; }
        int clientWeaves() { return clientWeaves; }
        int bridgeBaselineWrites() { return bridgeBaselineWrites; }

        static Counters decode(long raw) {
            return new Counters((int) (raw >>> 48), (int) (raw >>> 32) & 0xffff,
                    (int) (raw >>> 16) & 0xffff, (int) raw & 0xffff);
        }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof Counters other
                    && clientLoads == other.clientLoads && clientRewrites == other.clientRewrites
                    && clientWeaves == other.clientWeaves && bridgeBaselineWrites == other.bridgeBaselineWrites);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(clientLoads, clientRewrites, clientWeaves, bridgeBaselineWrites);
        }

        @Override
        public String toString() {
            return "Counters[clientLoads=" + clientLoads + ", clientRewrites=" + clientRewrites
                    + ", clientWeaves=" + clientWeaves + ", bridgeBaselineWrites=" + bridgeBaselineWrites + "]";
        }
    }

    static final class Snapshot {
        private final String mode;
        private final Status asm;
        private final boolean ready;
        private final boolean kernelReady;
        private final Status nativeStatus;
        private final int verifiedPorts;
        private final Counters counters;
        private final List<Observation> mixins;
        private final Set<String> hooks;
        private final String payloads;
        private final String events;

        Snapshot(String mode, Status asm, boolean ready, boolean kernelReady,
                 Status nativeStatus, int verifiedPorts, Counters counters,
                 List<Observation> mixins, Set<String> hooks, String payloads, String events) {
            this.mode = mode;
            this.asm = asm;
            this.ready = ready;
            this.kernelReady = kernelReady;
            this.nativeStatus = nativeStatus;
            this.verifiedPorts = verifiedPorts;
            this.counters = counters;
            this.mixins = mixins;
            this.hooks = hooks;
            this.payloads = payloads;
            this.events = events;
        }

        String mode() { return mode; }
        Status asm() { return asm; }
        boolean ready() { return ready; }
        boolean kernelReady() { return kernelReady; }
        Status nativeStatus() { return nativeStatus; }
        int verifiedPorts() { return verifiedPorts; }
        Counters counters() { return counters; }
        List<Observation> mixins() { return mixins; }
        Set<String> hooks() { return hooks; }
        String payloads() { return payloads; }
        String events() { return events; }

        String summary() {
            return "mode=" + mode + " ASM=" + asm + " JNI=" + nativeStatus + " ready=" + ready
                    + " kernelReady=" + kernelReady + " ports=" + verifiedPorts + "/" + NativeBridge.EXPECTED_PORTS
                    + " counters=" + (counters == null ? "unavailable" : counters)
                    + " payloads=[" + payloads + "] events=[" + events + "]";
        }

        String report() {
            return summary() + "\ntelemetry=" + StealthEscalation.telemetrySummary()
                    + "\nsubsystems=" + subsystemSummary()
                    + "\nmixins=" + mixins + "\nobserved=" + hooks;
        }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof Snapshot other
                    && ready == other.ready && kernelReady == other.kernelReady
                    && verifiedPorts == other.verifiedPorts
                    && java.util.Objects.equals(mode, other.mode) && asm == other.asm
                    && nativeStatus == other.nativeStatus && java.util.Objects.equals(counters, other.counters)
                    && java.util.Objects.equals(mixins, other.mixins) && java.util.Objects.equals(hooks, other.hooks)
                    && java.util.Objects.equals(payloads, other.payloads)
                    && java.util.Objects.equals(events, other.events));
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(mode, asm, ready, kernelReady, nativeStatus, verifiedPorts,
                    counters, mixins, hooks, payloads, events);
        }

        @Override
        public String toString() {
            return summary();
        }
    }

    static String subsystemSummary() {
        return "glGate=" + (NativeBridge.isGlRenderGateArmed() ? "armed" : "idle")
                + ":" + Long.toUnsignedString(NativeBridge.glRenderGateStats())
                + " allocWatch=" + Long.toUnsignedString(NativeBridge.allocWatchStats())
                + " jniGuard=" + (NativeBridge.verifyJniTableGuard() ? "ok" : (NativeBridge.isReady() ? "unarmed" : "offline"))
                + ":" + Long.toUnsignedString(NativeBridge.jniTableGuardStats())
                + " mirror=" + Long.toUnsignedString(NativeBridge.nativeMirrorCounts())
                + " fieldWatch=" + Long.toUnsignedString(NativeBridge.fieldWatchStats())
                + " guardedRegions=" + Long.toUnsignedString(NativeBridge.guardedRegionStats())
                + " glStages=0x" + Integer.toHexString(NativeBridge.glSwapStagesMask())
                + " patchLedger=" + MethodDefense.patchLedgerSummary()
                + " topologyRebuilds=" + AuthoritativeTopology.rebuildCount()
                + " cflhCanary=" + NativeBridge.verifyRetransformCanary()
                + " asmSelfTest=" + SelfTestTarget.verify();
    }

    static Snapshot snapshot() {
        var nativeState = NativeBridge.integrityState();
        var hooks = CombatHooks.observedHooks();
        boolean standard = NativeBridge.isStandardEdition();
        boolean expected = !standard && (nativeState.portsBound() || FMLEnvironment.production);
        boolean packaged = standard || expected;
        Status asm = asmActive() ? Status.VERIFIED : packaged ? Status.FAILED : Status.NOT_APPLICABLE;
        Status bridge = nativeState.ready() && nativeState.counters() != null ? Status.VERIFIED
                : expected ? Status.FAILED : Status.NOT_APPLICABLE;
        String mode = standard ? "standard"
                : (NativeBridge.isNoArgEdition() ? "noarg" : (expected ? "packaged" : "userdev"));
        return new Snapshot(mode, asm, nativeState.ready(),
                nativeState.kernelReady(), bridge, nativeState.verifiedPorts(), nativeState.counters(), List.of(
                        FMLEnvironment.dist == Dist.CLIENT
                                ? observed("ClientTickMixin", hooks, "client.mixin.tick")
                                : new Observation("ClientTickMixin", Status.NOT_APPLICABLE, "dedicated server"),
                        observed("ServerLevelMixin", hooks, "server.mixin.tick"),
                        observed("EntityStateMixin", hooks, "entity.mixin.removal"),
                        observed("LookupMixin", hooks, "lookup.mixin.id", "lookup.mixin.uuid",
                                "lookup.mixin.add", "lookup.mixin.remove")), hooks, NativeBridge.payloadIntegrity(), EventRegistrationAudit.report());
    }

    private static Observation observed(String name, Set<String> hooks, String... keys) {
        List<String> hits = java.util.Arrays.stream(keys).filter(hooks::contains).toList();
        return hits.isEmpty() ? new Observation(name, Status.NOT_OBSERVED, "no matching callback observed yet")
                : new Observation(name, Status.VERIFIED, String.join(",", hits));
    }
}
