package scorn.noc;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import static scorn.noc.StandardPureJavaTestSupport.*;

/**
 * Pure-Java verification suite entrypoint for standard/noarg ASM weaving,
 * Unsafe/VarHandle interception, EventBus disarming, and runtime retransform contracts.
 */
public final class StandardPureJavaTest {
    private StandardPureJavaTest() {}

    public static void main(String[] args) throws Throwable {
        StandardPureJavaTestWeaving.testForeignAndRuntimeWeaving();
        StandardPureJavaTestWeaving.testCoreMcWeaving();
        StandardPureJavaTestStealth.testLookupGuardsAndEventBusDisarm();
        StandardPureJavaTestWeaving.testExtendedRuntimeAndJdkGuards();
        testStandardBridgeContract();
        StandardPureJavaTestStealth.testThirdPartyStaticAndBusSweep();
        StandardPureJavaTestStealth.testServiceTraceConcealment();
        StandardPureJavaTestStealth.testStartupAuditAndStaticJarScanner();
        StandardPureJavaTestWeaving.testForgeFirstBaselineAndStubRestore();
        StandardPureJavaTestStealth.testLookupGetterAndScopedFieldGuards();
        StandardPureJavaTestStealth.testEntityGetterIntegrityGuard();
        StandardPureJavaTestStealth.testStartupRiskFeedbackAndClientManager();
        StandardPureJavaTestWeaving.testExpandedHierarchyAndPrimitiveReflectGuards();
        testNoArgKlassAndBridgeFacade();
        StandardPureJavaTestStealth.testBatchTwoHardeningFixes();
        StandardPureJavaTestHardening.testPureJavaDefenseUpgrades();
        StandardPureJavaTestHardening.testRedTeamHardeningFixes();
        StandardPureJavaTestHardening.testRound4OffenseDefenseUpgrades();
        StandardPureJavaTestHardening.testRound5SymmetryUpgrades();
        StandardPureJavaTestHardening.testNoArgAntiDeleteHiddenClassDataAndTimerPurge();
        StandardPureJavaTestHardening.testNoArgBatch1LifecycleAndWindowHooks();
        StandardPureJavaTestHardening.testNoArgBatch2HoneypotBatchAndConfigHost();
        StandardPureJavaTestHardening.testNoArgBatch3DeathItemAndCoreHardening();
        StandardPureJavaTestStealth.testMonotonicHealthSlopeProbe();
        StandardPureJavaTestStealth.testCallSiteSurgery();
        StandardPureJavaTestHardening.testRound28HiddenCarrierDefense();
        StandardPureJavaTestHardening.testRound29NoArgNativeKeyAndOverlayContract();
        System.out.println("verifyStandard: ALL PASSED");
    }
    private static void testStandardBridgeContract() throws Throwable {
        String key = "scorn.noc.standard.rtBridge";
        Object prev = System.getProperties().remove(key);
        try {
            check(!NativeBridge.isStandardAgentReady(), "isStandardAgentReady must be false without bridge");
            AtomicInteger calls = new AtomicInteger();
            AtomicBoolean sawOp2 = new AtomicBoolean();
            Function<Object[], Integer> bridge = bridgeArgs -> {
                calls.incrementAndGet();
                int op = (Integer) bridgeArgs[0];
                if (op == 1) return "strike".equals(bridgeArgs[2]) ? 1 : 0;
                if (op == 2) {
                    sawOp2.set(true);
                    return ((Class<?>[]) bridgeArgs[1]).length;
                }
                return 0;
            };
            System.getProperties().put(key, bridge);
            if (NativeBridge.isStandardEdition()) {
                check(NativeBridge.isStandardAgentReady(), "isStandardAgentReady should claim Function bridge");
                check(NativeBridge.neutralizeStandardMethod(StandardPureJavaTest.class, "strike", "()V"),
                        "neutralizeStandardMethod should return true");
                int healed = NativeBridge.healStandardCoreClasses(StandardPureJavaTest.class, CombatHooks.class);
                check(healed == 2 && sawOp2.get() && calls.get() == 2,
                        "unexpected healStandardCoreClasses result: " + healed);
                Class<?>[] loaded = NativeBridge.standardLoadedModClasses();
                check(loaded == null || loaded.length == 0, "unexpected op=3 default result");
            } else {
                check(!NativeBridge.isStandardAgentReady(), "isStandardAgentReady must stay false outside standard");
                check(!NativeBridge.neutralizeStandardMethod(StandardPureJavaTest.class, "strike", "()V"),
                        "neutralizeStandardMethod must return false outside standard");
                check(NativeBridge.healStandardCoreClasses(StandardPureJavaTest.class) == 0,
                        "healStandardCoreClasses must return 0 outside standard");
            }
        } finally {
            NativeBridge.swapStandardRuntimeOpsForTest(null, null);
            if (prev != null) System.getProperties().put(key, prev);
            else System.getProperties().remove(key);
        }
    }

    private static final class NoArgKlassDummyA {
        @SuppressWarnings("unused")
        int hp = 20;
    }

    private static final class NoArgKlassDummyB {
        @SuppressWarnings("unused")
        int hp = 0;
    }

    private static void testNoArgKlassAndBridgeFacade() {
        Object a = new NoArgKlassDummyA();
        Object b = new NoArgKlassDummyB();
        long klassA = StealthEscalation.readOopKlass(a);
        long klassB = StealthEscalation.readOopKlass(b);
        check(klassA != 0L && klassB != 0L && klassA != klassB,
                "compressed Klass* words must differ between NoArgKlassDummyA & NoArgKlassDummyB");
        check(StealthEscalation.writeOopKlass(a, klassB), "writeOopKlass must overwrite Klass*");
        check(a.getClass() == NoArgKlassDummyB.class, "object class must temporarily change to NoArgKlassDummyB");
        check(StealthEscalation.writeOopKlass(a, klassA), "writeOopKlass must restore Klass*");
        check(a.getClass() == NoArgKlassDummyA.class, "object class must restore to NoArgKlassDummyA");
        NativeBridge.pinStandardObjectKlass(a, "noarg_noop");
        check(NativeBridge.verifyStandardObjectKlass(a, "noarg_noop"), "NoArg facade verify must stay no-op");
        NativeBridge.guardStandardRenderState(0L);
        NativeBridge.auditStandardNativeSurface(false);
    }
}
