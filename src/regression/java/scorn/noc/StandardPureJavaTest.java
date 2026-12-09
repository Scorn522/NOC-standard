package scorn.noc;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Set;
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
        testStandardNativeShield();
        testBatchOneHardeningFixes();
        StandardPureJavaTestStealth.testBatchTwoHardeningFixes();
        StandardPureJavaTestHardening.testPureJavaDefenseUpgrades();
        testStandardChannel3Smoke();
        StandardPureJavaTestHardening.testRedTeamHardeningFixes();
        StandardPureJavaTestHardening.testRound4OffenseDefenseUpgrades();
        StandardPureJavaTestHardening.testRound5SymmetryUpgrades();
        StandardPureJavaTestHardening.testRound6SuperUpgrade();
        StandardPureJavaTestHardening.testRound7GuardHardening();
        StandardPureJavaTestHardening.testRound8ExecutionAndBlockingFixes();
        StandardPureJavaTestHardening.testRound9BlockingAndCrossLevelFixes();
        StandardPureJavaTestHardening.testRound10TailOrderAndDiscardReentry();
        StandardPureJavaTestHardening.testRound11ServerErasureAndStaticOffHeapPurge();
        StandardPureJavaTestMetaspace.testRound12MetaspaceSurgeryAndBlackholeTaint();
        StandardPureJavaTestMetaspace.testRound13HoneypotDecoyAndBlackholeContainers();
        StandardPureJavaTestMetaspace.testRound14DeepBfsClassValueCleanerAndCompanionStub();
        StandardPureJavaTestMetaspace.testRound15AtomicPatchAndNativeBufferExclusion();
        StandardPureJavaTestMetaspace.testRound16HolderLifecycleRecoveryAndStandardDisarm();
        StandardPureJavaTestRuntime.testRound17RenderPrologueHealAndOverlayHardening();
        StandardPureJavaTestRuntime.testRound18ForwarderThunkBaselinesAndOverlayKill();
        StandardPureJavaTestRuntime.testRound19DeathItemNativeRedirectAndHoneypot();
        StandardPureJavaTestRuntime.testRound20DeathItemTriggerBypassAndDeathPolarity();
        StandardPureJavaTestRuntime.testRound21LagFixIdentityRegistryAndEviction();
        StandardPureJavaTestRuntime.testRound24RedefineSelfMetaspaceAndHwbpGuard();
        StandardPureJavaTestRuntime.testRound25HiddenClassDataTimersAndTransformerPurge();
        StandardPureJavaTestMetaspace.testRound26Standard91PureJavaUpgrades();
        StandardPureJavaTestMetaspace.testRound27MetaspaceVtableCascadeDonorAndHidden();
        StandardPureJavaTestStealth.testMonotonicHealthSlopeProbe();
        StandardPureJavaTestStealth.testCallSiteSurgery();
        StandardPureJavaTestHardening.testRound28HiddenCarrierDefense();
        StandardPureJavaTestHardening.testRound29BootstrapManifestOnlyAgentAttach();
        StandardPureJavaTestRuntime.testEventBusPostMetaspaceDonorHeal();
        StandardPureJavaTestRuntime.testNoc3LaunchBoundEncryption();
        StandardPureJavaTestRuntime.testZeroHealthModesAndNetwork();
        StandardPureJavaTestMetaspace.testRound30EmcpGhostHotSwapAndAlignedPatching();
        StandardPureJavaTestMetaspace.testRound31HotSpotSubclassExorcismAndOopTransmutation();
        StandardPureJavaTestMetaspace.testRound32Wave1ExoticMixinPassthroughCldAndMdoRadar();
        StandardPureJavaTestMetaspace.testRound33Wave2ConstMethodDataflowAndDifferentialProbe();
        StandardPureJavaTestMetaspace.testRound34Wave3AWriteSiteVaporizationAndHardwareWatchpoint();
        StandardPureJavaTestMetaspace.testRound35Wave3BResolvedRefsSemanticRadarAndGeneralizedExorcism();
        StandardPureJavaTestMetaspace.testRound36Wave3CHwbpCodeCacheRipToMethodResolution();
        StandardPureJavaTestExotic.runAll();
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
                if (op == 6) {
                    return "secret".equals(bridgeArgs[3]) ? 1 : 0;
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
                check(NativeBridge.rewriteStandardCallerCallSites(
                                StandardPureJavaTest.class, "com/example/Mod", "secret", "()V") == 1,
                        "rewriteStandardCallerCallSites must delegate to op=6");
            } else {
                check(!NativeBridge.isStandardAgentReady(), "isStandardAgentReady must stay false outside standard");
                check(!NativeBridge.neutralizeStandardMethod(StandardPureJavaTest.class, "strike", "()V"),
                        "neutralizeStandardMethod must return false outside standard");
                check(NativeBridge.healStandardCoreClasses(StandardPureJavaTest.class) == 0,
                        "healStandardCoreClasses must return 0 outside standard");
                check(NativeBridge.rewriteStandardCallerCallSites(
                                StandardPureJavaTest.class, "com/example/Mod", "secret", "()V") == 0,
                        "rewriteStandardCallerCallSites must return 0 outside standard");
            }
        } finally {
            NativeBridge.swapStandardRuntimeOpsForTest(null, null);
            if (prev != null) System.getProperties().put(key, prev);
            else System.getProperties().remove(key);
        }
    }

    private static final class KlassDummyA {
        @SuppressWarnings("unused")
        int hp = 20;
    }

    private static final class KlassDummyB {
        @SuppressWarnings("unused")
        int hp = 0;
    }

    private static void testStandardNativeShield() throws Throwable {
        byte[] stub50 = StandardNativeShield.buildDirectSyscallStub(0x0050);
        check(stub50.length == 11, "syscall stub must be 11 bytes");
        check((stub50[0] & 0xFF) == 0x4C && (stub50[1] & 0xFF) == 0x8B && (stub50[2] & 0xFF) == 0xD1
                && (stub50[3] & 0xFF) == 0xB8 && (stub50[4] & 0xFF) == 0x50
                && (stub50[8] & 0xFF) == 0x0F && (stub50[9] & 0xFF) == 0x05 && (stub50[10] & 0xFF) == 0xC3,
                "unexpected direct syscall stub bytes");
        check(StandardNativeShield.parseSyscallSsnFromDiskStub(stub50) == 0x0050,
                "parseSyscallSsnFromDiskStub must roundtrip direct stub SSN");

        byte[] cleanNt = new byte[]{
                0x4C, (byte) 0x8B, (byte) 0xD1, (byte) 0xB8, 0x23, 0x00, 0x00, 0x00,
                (byte) 0xF6, 0x04, 0x25, 0x08, 0x03, (byte) 0xFE, 0x7F, 0x01,
                0x75, 0x03, 0x0F, 0x05, (byte) 0xC3, (byte) 0xCD, 0x2E, (byte) 0xC3
        };
        check(StandardNativeShield.parseSyscallSsnFromDiskStub(cleanNt) == 0x23,
                "modern Win10/11 ntdll stub must extract SSN 0x23");
        check(StandardNativeShield.isCleanPrologue(cleanNt, 0x1000L, 0x1000L, 0x5000L),
                "clean ntdll prologue must be accepted");

        byte[] hookedJumpOut = new byte[16];
        hookedJumpOut[0] = (byte) 0xE9;
        hookedJumpOut[1] = 0x00;
        hookedJumpOut[2] = 0x00;
        hookedJumpOut[3] = 0x20;
        hookedJumpOut[4] = 0x00; // +0x200000 outside [0x1000, 0x5000)
        check(!StandardNativeShield.isCleanPrologue(hookedJumpOut, 0x1000L, 0x1000L, 0x5000L),
                "foreign E9 trampoline outside module range must be flagged dirty");

        byte[] int3Hook = new byte[16];
        int3Hook[0] = (byte) 0xCC;
        check(!StandardNativeShield.isCleanPrologue(int3Hook, 0x1000L, 0x1000L, 0x5000L),
                "int3 hardware/VEH hook prologue must be flagged dirty");

        String sysRoot = System.getenv("SystemRoot");
        if (sysRoot == null || sysRoot.isBlank()) sysRoot = "C:\\Windows";
        java.nio.file.Path ntdllPath = java.nio.file.Path.of(sysRoot, "System32", "ntdll.dll");
        check(java.nio.file.Files.isRegularFile(ntdllPath), "Windows x64 System32/ntdll.dll must exist");
        byte[] ntdllBytes = java.nio.file.Files.readAllBytes(ntdllPath);
        StandardNativeShield.PeExportInfo ntdllInfo = StandardNativeShield.parsePeExports(ntdllBytes);
        check(ntdllInfo != null && ntdllInfo.imageSize() > 0x10000L, "ntdll PE export table must parse");
        Integer protectRva = ntdllInfo.exportRvas().get("NtProtectVirtualMemory");
        Integer queryRva = ntdllInfo.exportRvas().get("NtQueryVirtualMemory");
        check(protectRva != null && queryRva != null, "ntdll must export NtProtectVirtualMemory & NtQueryVirtualMemory");
        int protectSsn = StandardNativeShield.parseSyscallSsnFromDiskStub(ntdllInfo.readRvaBytes(protectRva, 28));
        int querySsn = StandardNativeShield.parseSyscallSsnFromDiskStub(ntdllInfo.readRvaBytes(queryRva, 28));
        check(protectSsn > 0 && querySsn > 0 && protectSsn != querySsn,
                "disk ntdll SSNs must decode cleanly: protect=" + protectSsn + " query=" + querySsn);

        // Initialize native shield & verify headless degradation / active syscall slab + Klass* snapback
        StandardNativeShield.initialize();
        StandardNativeShield.auditNativeSurface(false);
        StandardNativeShield.guardRenderState(0L);
        System.out.println("StandardNativeShield summary: " + StandardNativeShield.summary());

        Object holderDummy = new KlassDummyA();
        Object hijackDummy = new KlassDummyB();
        long klassA = StealthEscalation.readOopKlass(holderDummy);
        long klassB = StealthEscalation.readOopKlass(hijackDummy);
        check(klassA != 0L && klassB != 0L && klassA != klassB,
                "compressed Klass* words must differ between KlassDummyA & KlassDummyB");
        NativeBridge.pinStandardObjectKlass(holderDummy, "test_dummy");
        check(StealthEscalation.writeOopKlass(holderDummy, klassB), "test setup writeOopKlass must succeed");
        check(holderDummy.getClass() == KlassDummyB.class, "object Klass* should momentarily look like KlassDummyB");
        int beforeRestores = StandardNativeShield.klassesRestored();
        boolean verifiedOk = NativeBridge.verifyStandardObjectKlass(holderDummy, "test_dummy");
        check(!verifiedOk, "verifyStandardObjectKlass must report tamper and restore");
        check(holderDummy.getClass() == KlassDummyA.class, "object Klass* must snap back to KlassDummyA");
        check(StandardNativeShield.klassesRestored() == beforeRestores + 1, "klassRestores counter must increment");
    }

    private static void testBatchOneHardeningFixes() throws Throwable {
        // 1. Parse Forge union:/jar:file: CodeSource locations containing [, ], %, spaces, and UTF-8
        Class<?> svcCls = Class.forName("scorn.noc.launch.NocStandardService");
        Method parseLoc = svcCls.getDeclaredMethod("parseCodeSourceLocation", String.class);
        parseLoc.setAccessible(true);
        java.nio.file.Path unionPath = (java.nio.file.Path) parseLoc.invoke(
                null, "union:/D:/[1.20.1]整合包/100%测试/mods/noc-0.1.4-standard.jar%23152!/");
        check(unionPath != null && "noc-0.1.4-standard.jar".equals(unionPath.getFileName().toString()),
                "union location must resolve to jar file name, got: " + unionPath);
        check(unionPath.toString().contains("[1.20.1]整合包") && unionPath.toString().contains("100%测试"),
                "union location must preserve brackets, CJK, and literal %, got: " + unionPath);

        java.nio.file.Path jarUriPath = (java.nio.file.Path) parseLoc.invoke(
                null, "jar:file:/D:/%5B1.20.1%5D%20Pack/mods/noc%20test.jar!/foo/Bar.class");
        java.nio.file.Path expectedJarUriPath = java.nio.file.Path.of("D:\\[1.20.1] Pack\\mods\\noc test.jar")
                .toAbsolutePath().normalize();
        check(expectedJarUriPath.equals(jarUriPath),
                "encoded jar:file URI must decode cleanly, got: " + jarUriPath);

        // 2. NocStandardPlugin op == 4 (1-element args), NativeBridge fallback, and op == 2 CoreIntegrity heal
        Class<?> pluginCls = Class.forName("scorn.noc.launch.NocStandardPlugin");
        Method rtOp = pluginCls.getDeclaredMethod(
                "handleStandardRuntimeOp", java.lang.instrument.Instrumentation.class, Object[].class);
        rtOp.setAccessible(true);
        List<Class<?>> retransformed = new java.util.ArrayList<>();
        java.lang.instrument.Instrumentation proxyInst = (java.lang.instrument.Instrumentation)
                java.lang.reflect.Proxy.newProxyInstance(
                        pluginCls.getClassLoader(),
                        new Class<?>[]{java.lang.instrument.Instrumentation.class},
                        (proxy, method, mArgs) -> switch (method.getName()) {
                            case "isRetransformClassesSupported", "isModifiableClass", "removeTransformer" -> Boolean.TRUE;
                            case "retransformClasses" -> {
                                if (mArgs != null && mArgs.length == 1 && mArgs[0] instanceof Class<?>[] arr) {
                                    java.util.Collections.addAll(retransformed, arr);
                                }
                                yield null;
                            }
                            default -> null;
                        });
        String reassertKey = "scorn.noc.launch.reassertFn";
        Object prevReassert = System.getProperties().remove(reassertKey);
        var prevRtCarrier = NativeBridge.swapStandardRuntimeOpsForTest(null, null);
        try {
            System.getProperties().put(reassertKey, (java.util.function.IntSupplier) () -> 77);
            int op4Result = (Integer) rtOp.invoke(null, proxyInst, new Object[]{4});
            check(op4Result == 77, "op==4 with 1-element args must invoke reassertFn, got: " + op4Result);
            check(NativeBridge.reassertStandardLaunchOwnership() == 77,
                    "reassertStandardLaunchOwnership must fall back to reassertFn when runtime ops is null");
            rtOp.invoke(null, proxyInst, new Object[]{2, new Class<?>[]{CoreIntegrity.class}});
            check(retransformed.contains(CoreIntegrity.class),
                    "op==2 must allow CoreIntegrity.class for retransform healing");
        } finally {
            NativeBridge.swapStandardRuntimeOpsForTest(null, prevRtCarrier);
            if (prevReassert != null) System.getProperties().put(reassertKey, prevReassert);
            else System.getProperties().remove(reassertKey);
        }

        // 3. Tightened isCleanPrologue rejection of ret / xor eax,eax;ret / mov eax;ret / mov+push+ret / backward EB
        byte[][] dirtyPrologues = new byte[][]{
                prologue16(0xC3),
                prologue16(0x31, 0xC0, 0xC3),
                prologue16(0x48, 0x31, 0xC0, 0xC3),
                prologue16(0xB8, 0x00, 0x00, 0x00, 0x00, 0xC3),
                prologue16(0x48, 0xB8, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0xC3),
                prologue16(0xEB, 0xF9)
        };
        for (int i = 0; i < dirtyPrologues.length; i++) {
            check(!StandardNativeShield.isCleanPrologue(dirtyPrologues[i], 0x2000L, 0x1000L, 0x5000L),
                    "dirty prologue pattern #" + i + " must be rejected");
        }

        // 4. Core singleton pin preservation across > MAX_PINNED_OBJECTS transient allocations
        Object singletonDummy = new KlassDummyA();
        long klassA = StealthEscalation.readOopKlass(singletonDummy);
        long klassB = StealthEscalation.readOopKlass(new KlassDummyB());
        NativeBridge.pinStandardObjectKlass(singletonDummy, "minecraft");
        Object[] holdRefs = new Object[140];
        for (int i = 0; i < holdRefs.length; i++) {
            holdRefs[i] = new KlassDummyA();
            NativeBridge.pinStandardObjectKlass(holdRefs[i], "transient_obj");
        }
        check(StealthEscalation.writeOopKlass(singletonDummy, klassB),
                "test setup writeOopKlass on singleton must succeed");
        check(!NativeBridge.verifyStandardObjectKlass(singletonDummy, "minecraft"),
                "core singleton pin must survive 140 transient pins and still catch tamper");
        check(singletonDummy.getClass() == KlassDummyA.class && StealthEscalation.readOopKlass(singletonDummy) == klassA,
                "core singleton Klass* must snap back to KlassDummyA");

        // 5. directEnvSuspectMask -> StealthEscalation.isStartupEnvironmentElevated()
        var envMaskField = StandardNativeShield.class.getDeclaredField("directEnvSuspectMask");
        envMaskField.setAccessible(true);
        int prevEnvMask = envMaskField.getInt(null);
        try {
            envMaskField.setInt(null, 1);
            check(StealthEscalation.isStartupEnvironmentElevated(),
                    "directEnvSuspectMask != 0 must elevate startup environment alertness");
        } finally {
            envMaskField.setInt(null, prevEnvMask);
        }

        // 6. Interface-free NocBootstrapCarrier inheritance and EarlyNativeLoaderGuard PE/prologue checks
        Class<?> carrierCls = Class.forName("scorn.noc.launch.NocBootstrapCarrier");
        Class<?> winProvCls = Class.forName("scorn.noc.launch.NocStandardWindowProvider");
        check(carrierCls.getInterfaces().length == 0,
                "NocBootstrapCarrier must declare zero interfaces");
        check(winProvCls.getSuperclass() == carrierCls,
                "NocStandardWindowProvider must extend NocBootstrapCarrier");
        check(svcCls.getSuperclass() == carrierCls,
                "NocStandardService must extend NocBootstrapCarrier");

        if (StandardNativeShield.isWindows64()) {
            String sysRoot = System.getenv("SystemRoot");
            if (sysRoot == null || sysRoot.isBlank()) {
                sysRoot = "C:\\Windows";
            }
            java.nio.file.Path ntdllPath = java.nio.file.Path.of(sysRoot, "System32", "ntdll.dll");
            check(java.nio.file.Files.isRegularFile(ntdllPath), "System32/ntdll.dll must exist");
            Class<?> guardCls = Class.forName("scorn.noc.launch.EarlyNativeLoaderGuard");
            Method parsePe = guardCls.getDeclaredMethod("parsePeExports", byte[].class);
            parsePe.setAccessible(true);
            Method isExtJump = guardCls.getDeclaredMethod(
                    "isExternalJumpPrologue", byte[].class, long.class, long.class, long.class);
            isExtJump.setAccessible(true);
            byte[] ntdllRaw = java.nio.file.Files.readAllBytes(ntdllPath);
            Object peInfo = parsePe.invoke(null, (Object) ntdllRaw);
            check(peInfo != null, "EarlyNativeLoaderGuard.parsePeExports must parse ntdll.dll");
            Method exportRvasMethod = peInfo.getClass().getDeclaredMethod("exportRvas");
            exportRvasMethod.setAccessible(true);
            @SuppressWarnings("unchecked")
            java.util.Map<String, Integer> exportRvas =
                    (java.util.Map<String, Integer>) exportRvasMethod.invoke(peInfo);
            for (String requiredExport : new String[]{
                    "LdrLoadDll", "NtCreateFile", "NtCreateSection",
                    "NtMapViewOfSection", "NtOpenProcess", "NtTerminateProcess"}) {
                check(exportRvas.containsKey(requiredExport),
                        "ntdll export table must contain " + requiredExport);
            }
            Method readRvaBytes = peInfo.getClass().getDeclaredMethod("readRvaBytes", int.class, int.class);
            readRvaBytes.setAccessible(true);
            byte[] diskLdrLoadDll = (byte[]) readRvaBytes.invoke(peInfo, exportRvas.get("LdrLoadDll"), 16);
            check(diskLdrLoadDll != null && diskLdrLoadDll.length == 16,
                    "on-disk LdrLoadDll bytes must be readable");
            boolean diskFlagged = (Boolean) isExtJump.invoke(null, diskLdrLoadDll, 0x2000L, 0x1000L, 0x5000L);
            check(!diskFlagged, "clean on-disk LdrLoadDll bytes must not trigger isExternalJumpPrologue");

            byte[] synE9 = prologue16(0xE9, 0x00, 0x40, 0x00, 0x00);
            byte[] synFf25 = prologue16(
                    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
            check((Boolean) isExtJump.invoke(null, synE9, 0x2000L, 0x1000L, 0x5000L),
                    "out-of-module E9 jump must trigger isExternalJumpPrologue");
            check((Boolean) isExtJump.invoke(null, synFf25, 0x2000L, 0x1000L, 0x5000L),
                    "out-of-module FF 25 detour must trigger isExternalJumpPrologue");
        }
    }

    private static byte[] prologue16(int... prefix) {
        byte[] out = new byte[16];
        for (int i = 0; i < prefix.length && i < out.length; i++) {
            out[i] = (byte) prefix[i];
        }
        return out;
    }

    private static void testStandardChannel3Smoke() {
        // 5. Standard Channel 3 JNI symbol resolution smoke test
        if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()) {
            String javaHome = System.getProperty("java.home", "");
            String jvmPath = javaHome.isEmpty() ? null : java.nio.file.Path.of(javaHome, "bin", "server", "jvm.dll").toString();
            String instPath = javaHome.isEmpty() ? null : java.nio.file.Path.of(javaHome, "bin", "instrument.dll").toString();
            long fnGetVms = StandardNativeShield.resolveInProcessAttachProc("jvm.dll", jvmPath, "JNI_GetCreatedJavaVMs");
            long fnOnAttach = StandardNativeShield.resolveInProcessAttachProc("instrument.dll", instPath, "Agent_OnAttach");
            check(fnGetVms != 0L && fnOnAttach != 0L,
                    "Channel 3 symbols JNI_GetCreatedJavaVMs / Agent_OnAttach must resolve on Windows x64");
        }
    }
}
