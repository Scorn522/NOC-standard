package scorn.noc;

import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

import static scorn.noc.StandardPureJavaTestSupport.*;

final class StandardPureJavaTestHardening {
    private StandardPureJavaTestHardening() {}

    static void testPureJavaDefenseUpgrades() throws Throwable {
        // 1. JPMS module-name true whitelist vs disguised framework class
        Class<?> spoofedCls = defineBytes("net.minecraft.spoof.EvilBoss",
                buildEmptyPublicClass("net/minecraft/spoof/EvilBoss"));
        Class<?> asmHandlerCls = defineBytes("net.minecraftforge.eventbus.ASMEventHandler_99_Test",
                buildEmptyPublicClass("net/minecraftforge/eventbus/ASMEventHandler_99_Test"));
        check(StealthEscalation.isDisguisedFrameworkClass(spoofedCls, true),
                "unnamed module class in net.minecraft. must be flagged disguised");
        check(!StealthEscalation.isDisguisedFrameworkClass(asmHandlerCls, true),
                "ASMEventHandler dynamic class must be exempt");
        check(!StealthEscalation.isDisguisedFrameworkClass(String.class, true),
                "java.lang.String must not be flagged disguised");
        check(!StealthEscalation.isDisguisedFrameworkClass(StandardPureJavaTest.class, true),
                "non-framework class must not be flagged disguised");

        // 2. ServicesCatalog provider disguise filter
        Class<?> guardCls = Class.forName("scorn.noc.launch.LaunchPipelineGuard");
        Method filterMethod = guardCls.getDeclaredMethod("isDisguisedFrameworkProvider",
                String.class, Module.class, Module.class);
        filterMethod.setAccessible(true);
        Module unnamedMod = spoofedCls.getModule();
        Module ownMod = guardCls.getModule();
        check((boolean) filterMethod.invoke(null, "net.minecraftforge.fml.fake.EvilLocator", unnamedMod, ownMod),
                "unnamed framework ServiceProvider must be blocked");
        check(!(boolean) filterMethod.invoke(null, "com.example.good.MyLocator", unnamedMod, ownMod),
                "normal mod ServiceProvider must be allowed");
        check(!(boolean) filterMethod.invoke(null, "net.minecraftforge.eventbus.ASMEventHandler_1", unnamedMod, ownMod),
                "ASMEventHandler ServiceProvider must be exempt");

        // 3. Client renderer map cache reference sweep
        Class<?> rendererCls = defineBytes("com.example.hostile.CustomRenderer",
                buildCustomRendererTestClass("com/example/hostile/CustomRenderer"));
        Object rendererObj = rendererCls.getDeclaredConstructor().newInstance();
        Object targetObj = new Object();
        java.util.UUID targetUuid = java.util.UUID.randomUUID();
        java.util.List<Object> list = new java.util.ArrayList<>();
        list.add(targetObj);
        list.add(targetUuid);
        rendererCls.getField("directRef").set(rendererObj, targetObj);
        rendererCls.getField("cachedUuid").set(rendererObj, targetUuid);
        rendererCls.getField("refList").set(rendererObj, list);
        StealthEscalation.disarmEventBusAndMutePrefix("com.example.hostile.CustomTarget");
        java.util.Map<Object, Object> renderersMap = new java.util.HashMap<>();
        renderersMap.put("k", rendererObj);
        int detached = StealthEscalation.sweepRendererMapCaches(
                renderersMap, targetObj, null, targetUuid, "com.example.hostile.");
        check(detached > 0, "sweepRendererMapCaches must report detached refs");
        check(rendererCls.getField("directRef").get(rendererObj) == null,
                "custom renderer directRef must be nulled");
        check(rendererCls.getField("cachedUuid").get(rendererObj) == null,
                "custom renderer cachedUuid must be nulled");
        check(list.isEmpty(), "custom renderer refList entries must be cleared");

        // 4. Targeted Mixin handler neutralization
        Class<?> nodeCls = Class.forName("org.objectweb.asm.tree.ClassNode");
        Object classNode = nodeCls.getDeclaredConstructor().newInstance();
        new ClassReader(buildMixinHandlerTestNodeBytes()).accept((ClassVisitor) classNode, 0);
        boolean stripped = (boolean) invokeTransformer("stripDisarmedMixinHandlers",
                new Class<?>[]{nodeCls, Set.class},
                classNode, Set.of("com/example/hostile/"));
        check(stripped, "stripDisarmedMixinHandlers must modify hostile Mixin handlers");
        ClassWriter outWriter = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        nodeCls.getMethod("accept", ClassVisitor.class).invoke(classNode, outWriter);
        byte[] strippedBytes = outWriter.toByteArray();
        check(!collectCalls(strippedBytes, "handler$evil0$renderGhost", "()V")
                        .contains("com/example/hostile/GhostRenderer.draw()V"),
                "hostile void Mixin handler must be stripped");
        check(!collectCalls(strippedBytes, "wrapWithCondition$evil0$skipVanilla", "()Z")
                        .contains("com/example/hostile/GhostRenderer.shouldDraw()Z"),
                "hostile wrapWithCondition handler must be stripped");
        check(collectCalls(strippedBytes, "handler$good0$overlay", "()V")
                        .contains("com/example/benign/GoodHud.draw()V"),
                "benign Mixin handler must remain intact");
        check(collectCalls(strippedBytes, "redirect$evil0$getCamera", "()Ljava/lang/Object;")
                        .contains("com/example/hostile/GhostRenderer.cam()Ljava/lang/Object;"),
                "non-void @Redirect getter must never be stripped");
        check(collectCalls(strippedBytes, "handler$z0$noc$poll", "()V")
                        .contains("com/example/hostile/GhostRenderer.draw()V"),
                "noc$-named method must never be stripped");

        Class<?> mixinCarrier = defineBytes("net.minecraft.client.renderer.LevelRenderer$MixinTest",
                strippedBytes);
        Object carrier = mixinCarrier.getDeclaredConstructor().newInstance();
        Method condM = mixinCarrier.getMethod("wrapWithCondition$evil0$skipVanilla");
        check(Boolean.TRUE.equals(condM.invoke(carrier)),
                "stripped wrapWithCondition must return true");
    }

    static void testRedTeamHardeningFixes() throws Throwable {
        StealthEscalation.clearSessionState();
        Class<?> spoofedPlayer = defineBytesChildFirst("net.minecraft.server.level.ServerPlayer",
                buildSpoofedDimensionClassBytes());
        Method dimMethod = CombatKernel.class.getDeclaredMethod("inLegitimateDimensionChange");
        dimMethod.setAccessible(true);
        boolean spoofedAllowed = (boolean) spoofedPlayer.getMethod("changeDimension", Method.class)
                .invoke(null, dimMethod);
        check(!spoofedAllowed, "spoofed ServerPlayer.changeDimension must not bypass dimension check");

        byte[] wovenPropRunner = transformViaNoc("com/example/proptest/PropAndSessionAttacker",
                buildSysPropAndCallerClassBytes("com/example/proptest/PropAndSessionAttacker"));
        Class<?> propCls = defineBytes("com.example.proptest.PropAndSessionAttacker", wovenPropRunner);
        invokeStaticBlockCheck(propCls, "setNocProp");
        invokeStaticBlockCheck(propCls, "clearNocProp");
        invokeStaticBlockCheck(propCls, "replaceProps");
        try {
            propCls.getMethod("setBenignProp").invoke(null);
            check("ok".equals(System.getProperty("example.benign.prop")),
                    "benign non-noc system property write must remain allowed");
        } finally {
            System.clearProperty("example.benign.prop");
        }

        StealthEscalation.disarmEventBusAndMutePrefix("com.example.disarmedprefix.FakeMod");
        Object rawSet = System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        check(rawSet instanceof Set<?>, "disarmedInternalPrefixes must be published as Set");
        boolean rejectedMutation = false;
        try {
            @SuppressWarnings("unchecked")
            Set<String> s = (Set<String>) rawSet;
            s.add("com/example/injected/");
        } catch (UnsupportedOperationException expected) {
            rejectedMutation = true;
        }
        check(rejectedMutation, "disarmedInternalPrefixes property view must be unmodifiable");

        Class<?> directSessionCls = defineBytes("com.example.directcaller.DirectSessionCaller",
                buildSysPropAndCallerClassBytes("com/example/directcaller/DirectSessionCaller"));
        Method clearMethod = StealthEscalation.class.getDeclaredMethod("clearSessionState");
        clearMethod.setAccessible(true);
        expectSecurityBlock(() -> {
            try {
                directSessionCls.getMethod("invokeTarget", Method.class).invoke(null, clearMethod);
            } catch (java.lang.reflect.InvocationTargetException e) {
                Throwable cause = e.getCause();
                if (cause instanceof java.lang.reflect.InvocationTargetException inner && inner.getCause() != null) {
                    cause = inner.getCause();
                }
                if (cause instanceof RuntimeException re) throw re;
                throw new AssertionError(cause);
            } catch (Throwable t) {
                throw new AssertionError(t);
            }
        }, "foreign caller invoking StealthEscalation.clearSessionState must throw SecurityException");

        StealthEscalation.clearSessionState();
        check(StealthEscalation.tryAcquireHeavySweepBudget(StandardPureJavaTest.class),
                "first heavy sweep budget acquire should succeed");
        check(!StealthEscalation.tryAcquireHeavySweepBudget(StandardPureJavaTest.class),
                "immediate repeat heavy sweep for same class should be throttled");
        StealthEscalation.clearSessionState();
        check(!StealthEscalation.hasDisarmedCulprits(),
                "clearSessionState must leave hasDisarmedCulprits() == false");

        Class<?> spawnerCls = defineBytes("com.example.spawner.RogueSpawner",
                buildSysPropAndCallerClassBytes("com/example/spawner/RogueSpawner"));
        Method spawnerAudit = StealthEscalation.class.getDeclaredMethod("disarmForeignSpawnerOnStack");
        spawnerAudit.setAccessible(true);
        Object disarmedOk = spawnerCls.getMethod("invokeTarget", Method.class).invoke(null, spawnerAudit);
        check(Boolean.TRUE.equals(disarmedOk),
                "disarmForeignSpawnerOnStack must identify and disarm foreign caller frame");
        Method isDisarmedFn = StealthEscalation.class.getDeclaredMethod("isCallerDisarmed");
        isDisarmedFn.setAccessible(true);
        check(Boolean.TRUE.equals(spawnerCls.getMethod("invokeTarget", Method.class).invoke(null, isDisarmedFn)),
                "spawner caller should now evaluate isCallerDisarmed() == true");
        Method deepIsDisarmedFn = StandardPureJavaTestHardening.class.getDeclaredMethod(
                "invokeIsCallerDisarmedThroughDeepStack");
        deepIsDisarmedFn.setAccessible(true);
        check(Boolean.TRUE.equals(spawnerCls.getMethod("invokeTarget", Method.class).invoke(null, deepIsDisarmedFn)),
                "deep-stack (>=8 frames) spawner caller should still evaluate isCallerDisarmed() == true");
        check(StealthEscalation.isExactDisarmedCulpritClass(spawnerCls),
                "disarmed culprit class must match isExactDisarmedCulpritClass");
        Class<?> siblingPkgCls = defineBytes("com.example.spawner.BenignSibling",
                buildSysPropAndCallerClassBytes("com/example/spawner/BenignSibling"));
        check(!StealthEscalation.isExactDisarmedCulpritClass(siblingPkgCls),
                "non-culprit sibling in same package must not match isExactDisarmedCulpritClass");
        check(StealthEscalation.hasDisarmedCulprits(),
                "hasDisarmedCulprits must report true after culprit disarming");

        // 5. ExecutedTargets native-mirror backfill internal guard + dual-anchor helper & canary
        java.util.UUID mirrorUuid = java.util.UUID.randomUUID();
        ExecutedTargets.restoreCommittedFromMirror(List.of(mirrorUuid));
        check(ExecutedTargets.isCommitted(mirrorUuid),
                "internal restoreCommittedFromMirror must populate COMMITTED_CACHE");
        Method clearCommittedMethod = ExecutedTargets.class.getDeclaredMethod("clearCommitted");
        clearCommittedMethod.setAccessible(true);
        expectSecurityBlock(() -> {
            try {
                directSessionCls.getMethod("invokeTarget", Method.class).invoke(null, clearCommittedMethod);
            } catch (java.lang.reflect.InvocationTargetException e) {
                Throwable cause = e.getCause();
                if (cause instanceof java.lang.reflect.InvocationTargetException inner && inner.getCause() != null) {
                    cause = inner.getCause();
                }
                if (cause instanceof RuntimeException re) throw re;
                throw new AssertionError(cause);
            } catch (Throwable t) {
                throw new AssertionError(t);
            }
        }, "foreign caller invoking ExecutedTargets.clearCommitted must throw SecurityException");
        ExecutedTargets.clearCommitted();
        check(!ClientCombat.matchesDualAnchor(null, 1, mirrorUuid),
                "matchesDualAnchor(null, ...) must return false");
        check(NativeBridge.verifyRetransformCanary(),
                "verifyRetransformCanary in headless pure-Java mode must remain non-failing");

        // 6. Equal-count XOR digest detects A->B swap + full 512 cooldown table refreshes & evicts expired
        java.util.UUID uuidA = java.util.UUID.randomUUID();
        java.util.UUID uuidB = java.util.UUID.randomUUID();
        ExecutedTargets.restoreCommittedFromMirror(List.of(uuidA));
        long digestA = ExecutedTargets.committedXorDigest();
        ExecutedTargets.clearCommitted();
        ExecutedTargets.restoreCommittedFromMirror(List.of(uuidB));
        long digestB = ExecutedTargets.committedXorDigest();
        check(ExecutedTargets.committedCount() == 1 && digestA != digestB,
                "committedXorDigest must distinguish equal-count swapped UUID sets");
        ExecutedTargets.clearCommitted();

        ConcurrentHashMap<Class<?>, Long> fullTable = new ConcurrentHashMap<>();
        long expiredTs = System.nanoTime() - 10_000_000_000L;
        List<Class<?>> pooledClasses = new java.util.ArrayList<>(512);
        pooledClasses.add(StandardPureJavaTest.class);
        fullTable.put(StandardPureJavaTest.class, Long.valueOf(expiredTs));
        for (int i = 0; i < 511; i++) {
            Class<?> dummyCls = defineBytes("com.example.cooldowntest.Dummy" + i,
                    buildSysPropAndCallerClassBytes("com/example/cooldowntest/Dummy" + i));
            pooledClasses.add(dummyCls);
            fullTable.put(dummyCls, Long.valueOf(expiredTs));
        }
        check(fullTable.size() == 512, "precondition: cooldown table filled to 512");
        check(StealthEscalation.tryAcquireSubSweepWindow(fullTable, StandardPureJavaTest.class, 5_000_000_000L),
                "existing class in 512-entry table should still refresh when expired");
        check(!StealthEscalation.tryAcquireSubSweepWindow(fullTable, StandardPureJavaTest.class, 5_000_000_000L),
                "existing class in 512-entry table must enforce cooldown after refresh");
        Class<?> newcomerCls = defineBytes("com.example.cooldowntest.Newcomer",
                buildSysPropAndCallerClassBytes("com/example/cooldowntest/Newcomer"));
        check(StealthEscalation.tryAcquireSubSweepWindow(fullTable, newcomerCls, 5_000_000_000L),
                "expired entries should be evicted to admit newcomer class");
        check(!StealthEscalation.tryAcquireSubSweepWindow(fullTable, newcomerCls, 5_000_000_000L),
                "newly admitted class should now obey its per-class cooldown");
        StealthEscalation.clearSessionState();

        // 7. 512 active heavy sweep entries: newcomer succeeds once via global 100ms window, retry blocked
        ConcurrentHashMap<Class<?>, Long> heavyTable = StealthEscalation.heavySweepTableForTest();
        Long activeTs = Long.valueOf(System.nanoTime());
        for (Class<?> c : pooledClasses) {
            heavyTable.put(c, activeTs);
        }
        check(heavyTable.size() == 512, "precondition: heavy sweep table filled with 512 active entries");
        Class<?> newcomerCls2 = defineBytes("com.example.cooldowntest.Newcomer2",
                buildSysPropAndCallerClassBytes("com/example/cooldowntest/Newcomer2"));
        check(StealthEscalation.tryAcquireHeavySweepBudget(newcomerCls),
                "first heavy sweep for newcomer under 512 active entries should reuse acquired global window");
        check(!StealthEscalation.tryAcquireHeavySweepBudget(newcomerCls2),
                "immediate retry under 512 active entries must be blocked by global 100ms window");
        StealthEscalation.clearSessionState();

        // 8. 256 disarmed prefixes with placeholders: evict minimum non-native entries and restore missing native
        for (int i = 0; i < 254; i++) {
            StealthEscalation.mirrorDisarmedInternalPrefixForTest("com.example.shared" + i + ".");
        }
        StealthEscalation.mirrorDisarmedInternalPrefixForTest("com.example.placeholder0.");
        StealthEscalation.mirrorDisarmedInternalPrefixForTest("com.example.placeholder1.");
        @SuppressWarnings("unchecked")
        Set<String> preRestorePrefixes = (Set<String>) System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        check(preRestorePrefixes != null && preRestorePrefixes.size() == 256,
                "precondition: disarmedInternalPrefixes filled to 256");
        String[] authoritativePrefixes = new String[255];
        for (int i = 0; i < 254; i++) {
            authoritativePrefixes[i] = "com/example/shared" + i + "/";
        }
        authoritativePrefixes[254] = "com/example/nativemissing/";
        check(StealthEscalation.restoreDisarmedPrefixesFromMirror(authoritativePrefixes),
                "restoreDisarmedPrefixesFromMirror must report true when restoring missing native prefix");
        @SuppressWarnings("unchecked")
        Set<String> restoredPrefixes = (Set<String>) System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        check(restoredPrefixes != null && restoredPrefixes.contains("com/example/nativemissing/"),
                "missing native disarmed prefix must be restored even when table was at 256 cap");
        int remainingPlaceholders = (restoredPrefixes.contains("com/example/placeholder0/") ? 1 : 0)
                + (restoredPrefixes.contains("com/example/placeholder1/") ? 1 : 0);
        check(restoredPrefixes.size() == 256 && remainingPlaceholders == 1,
                "only the minimum 1 non-native placeholder should be evicted when restoring 1 missing prefix");
        StealthEscalation.clearSessionState();

        // 9. ClientCombat.REMOVED LRU eviction retains recently refreshed Boss UUID past 4096 and clears together
        ClientCombat.clearRemovedUuids();
        java.util.UUID bossUuid = java.util.UUID.randomUUID();
        java.util.UUID oldestVictimUuid = java.util.UUID.randomUUID();
        ClientCombat.recordRemovedUuid(bossUuid);
        ClientCombat.recordRemovedUuid(oldestVictimUuid);
        for (int i = 0; i < 4094; i++) {
            ClientCombat.recordRemovedUuid(java.util.UUID.randomUUID());
        }
        ClientCombat.recordRemovedUuid(bossUuid); // Refresh active Boss UUID to LRU tail
        for (int i = 0; i < 5; i++) {
            ClientCombat.recordRemovedUuid(java.util.UUID.randomUUID());
        }
        check(ClientCombat.isRemovedUuid(bossUuid),
                "recently refreshed Boss UUID must not be evicted past 4096 REMOVED cap");
        check(!ClientCombat.isRemovedUuid(oldestVictimUuid),
                "oldest unrefreshed UUID should be evicted past 4096 REMOVED cap");
        check(ClientCombat.removedSetSizeForTest() == 4096 && ClientCombat.removedLruSizeForTest() == 4096,
                "REMOVED set and LRU queue must stay lockstep at 4096");
        ClientCombat.clearRemovedUuids();
        check(ClientCombat.removedSetSizeForTest() == 0 && ClientCombat.removedLruSizeForTest() == 0,
                "clearRemovedUuids must zero both REMOVED set and LRU queue together");

        // 10. GL render gate and JVMTI class-tag/alloc-watch NativeBridge hooks safely handle non-ready state
        NativeBridge.setGlRenderGateArmed(true);
        NativeBridge.pushGlSuppressScope();
        NativeBridge.popGlSuppressScope();
        check(NativeBridge.glRenderGateStats() == 0L,
                "glRenderGateStats must return 0 when NativeBridge is not initialized");
        check(!NativeBridge.tagExecutedEntityClass(StandardPureJavaTest.class),
                "tagExecutedEntityClass must return false when NativeBridge is not initialized");
        check(!NativeBridge.isExecutedEntityClassTagged(StandardPureJavaTest.class),
                "isExecutedEntityClassTagged must return false when NativeBridge is not initialized");
        check(NativeBridge.allocWatchStats() == 0L,
                "allocWatchStats must return 0 when NativeBridge is not initialized");
        Object[] emptyRespawns = NativeBridge.drainCaughtRespawns(null);
        check(emptyRespawns != null && emptyRespawns.length == 0,
                "drainCaughtRespawns must return empty array when NativeBridge is not initialized");
        NativeBridge.clearExecutedEntityClassTags();
        NativeBridge.setGlRenderGateArmed(false);
        // 11. JNI table guard, GL armed state, SelfTestTarget & subsystemSummary non-ready contracts
        check(!NativeBridge.isGlRenderGateArmed(),
                "isGlRenderGateArmed must return false when NativeBridge is not initialized");
        check(!NativeBridge.verifyJniTableGuard(),
                "verifyJniTableGuard must return false when NativeBridge is not initialized");
        check(NativeBridge.jniTableGuardStats() == 0L,
                "jniTableGuardStats must return 0 when NativeBridge is not initialized");
        check(CoreIntegrity.SelfTestTarget.verify(),
                "SelfTestTarget.verify() must succeed in pure-Java non-ready mode");
        String selfTestReport = CoreIntegrity.SelfTestTarget.report();
        check(selfTestReport.contains("probes="),
                "SelfTestTarget.report() must include probes count");
        String subsystems = CoreIntegrity.subsystemSummary();
        check(subsystems.contains("glGate=") && subsystems.contains("allocWatch=")
                        && subsystems.contains("jniGuard=") && subsystems.contains("asmSelfTest=true"),
                "subsystemSummary must report glGate, allocWatch, jniGuard, and asmSelfTest=true");
        String integrityReport = CoreIntegrity.snapshot().report();
        check(integrityReport.contains("subsystems=") && integrityReport.contains("jniGuard="),
                "CoreIntegrity.snapshot().report() must embed subsystems telemetry");

        // 12. JVMTI FieldModification watch & guarded-region / GL swap stages non-ready contracts
        check(!NativeBridge.armFieldWatch(new Object(), null, null, 0, 0L),
                "armFieldWatch must return false when NativeBridge is not initialized");
        check(NativeBridge.disarmFieldWatchesForTarget(null) == 0,
                "disarmFieldWatchesForTarget must return 0 when NativeBridge is not initialized");
        check(NativeBridge.auditFieldWatches() == 0,
                "auditFieldWatches must return 0 when NativeBridge is not initialized");
        check(NativeBridge.fieldWatchStats() == 0L,
                "fieldWatchStats must return 0 when NativeBridge is not initialized");
        check(NativeBridge.guardedRegionStats() == 0L,
                "guardedRegionStats must return 0 when NativeBridge is not initialized");
        check(NativeBridge.glSwapStagesMask() == 0,
                "glSwapStagesMask must return 0 when NativeBridge is not initialized");
        NativeBridge.clearFieldWatches();
        check(subsystems.contains("fieldWatch=") && subsystems.contains("guardedRegions=")
                        && subsystems.contains("glStages=0x"),
                "subsystemSummary must report fieldWatch, guardedRegions, and glStages");

        // 13. B1: PatchLedger, validateSchema, restoreAgainstBaseline INVOKESPECIAL & IsolatedStateVault
        Class<?> replayCls = Class.forName("scorn.noc.launch.LaunchPipelineReplay");
        replayCls.getMethod("publishHelpers").invoke(null);
        Class<?> ledgerCls = Class.forName("scorn.noc.launch.PatchLedger");
        String baseInternal = TestBaseProbe.class.getName().replace('.', '/');
        String subInternal = "scorn/noc/DynamicProbeSub";
        byte[] baselineSub = buildProbeSubclassBytes(subInternal, baseInternal, 42, false, false);
        byte[] tamperedSub = buildProbeSubclassBytes(subInternal, baseInternal, 999, true, false);
        byte[] driftedSub = buildProbeSubclassBytes(subInternal, baseInternal, 42, false, true);
        check(MethodDefense.validateSchema(baselineSub, baselineSub, subInternal),
                "PatchLedger.validateSchema must accept matching schema");
        check(!MethodDefense.validateSchema(baselineSub, driftedSub, subInternal),
                "PatchLedger.validateSchema must reject added field drift");
        ledgerCls.getMethod("recordSchemaRejected", String.class, String.class)
                .invoke(null, subInternal, "test_drift");
        check(((Integer) ledgerCls.getMethod("schemaRejectedCount").invoke(null)).intValue() >= 1,
                "PatchLedger.schemaRejectedCount must increment on rejected schema");
        byte[] restoredSub = MethodDefense.restoreAgainstBaseline(
                StandardPureJavaTest.class.getClassLoader(), tamperedSub, baselineSub);
        check(MethodDefense.validateSchema(tamperedSub, restoredSub, subInternal),
                "MethodDefense.validateSchema must pass for restored bytecode");
        check(((Integer) ledgerCls.getMethod("restoredCount").invoke(null)).intValue() >= 1,
                "PatchLedger.restoredCount must increment after baseline restoration");
        check(MethodDefense.patchLedgerSummary().contains("restored="),
                "MethodDefense.patchLedgerSummary must report ledger counters");
        Class<?> restoredCls = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            Class<?> define() {
                return defineClass(subInternal.replace('/', '.'), restoredSub, 0, restoredSub.length);
            }
        }.define();
        TestBaseProbe restoredInst = (TestBaseProbe) restoredCls.getDeclaredConstructor().newInstance();
        check(restoredInst.value() == 42,
                "Restored method must execute baseline return 42 instead of tampered 999");
        check(restoredInst.hookTarget() == 11,
                "Added override method must be delegated via INVOKESPECIAL to parent return 11");
        IsolatedStateVault.RemovedUuidVault lruVault = new IsolatedStateVault.RemovedUuidVault(2);
        java.util.UUID u1 = java.util.UUID.randomUUID();
        java.util.UUID u2 = java.util.UUID.randomUUID();
        java.util.UUID u3 = java.util.UUID.randomUUID();
        lruVault.record(u1);
        lruVault.record(u2);
        lruVault.record(u3);
        check(!lruVault.contains(u1) && lruVault.contains(u2) && lruVault.contains(u3) && lruVault.size() == 2,
                "RemovedUuidVault must enforce bounded eviction");
        lruVault.clear();
        check(lruVault.size() == 0, "Internal caller must be allowed to clear RemovedUuidVault");

        // 14. B2: AuthoritativeTopology atomic full-table rebuild over hostile collections
        long rebuildBefore = AuthoritativeTopology.rebuildCount();
        TopologyTestHolder holder = new TopologyTestHolder();
        java.util.UUID targetUuid = java.util.UUID.randomUUID();
        net.minecraft.world.level.entity.EntityAccess fakeEntity =
                (net.minecraft.world.level.entity.EntityAccess) java.lang.reflect.Proxy.newProxyInstance(
                        StandardPureJavaTest.class.getClassLoader(),
                        new Class<?>[]{net.minecraft.world.level.entity.EntityAccess.class},
                        (proxy, m, a) -> switch (m.getName()) {
                            case "getId", "m_19879_" -> 77;
                            case "getUUID", "m_20148_" -> targetUuid;
                            case "equals" -> proxy == a[0];
                            case "hashCode" -> System.identityHashCode(proxy);
                            default -> null;
                        });
        Set<java.util.UUID> hostileUuids = new HostileUuidSet(targetUuid);
        holder.knownUuids = hostileUuids;
        check(AuthoritativeTopology.rebuildKnownUuids(holder, targetUuid, false),
                "AuthoritativeTopology.rebuildKnownUuids must replace hostile UUID set");
        check(holder.knownUuids.getClass() == HashSet.class && !holder.knownUuids.contains(targetUuid),
                "Rebuilt knownUuids must be genuine HashSet without target UUID");

        it.unimi.dsi.fastutil.ints.Int2ObjectMap<net.minecraft.world.level.entity.EntityAccess> hostileById =
                new HostileIntMap(77, fakeEntity);
        holder.byId = hostileById;
        check(AuthoritativeTopology.rebuildIntLookupIfNeeded(holder, "byId", "byId", null, 77, fakeEntity, false),
                "AuthoritativeTopology.rebuildIntLookupIfNeeded must replace hostile byId map");
        check(holder.byId.getClass() == it.unimi.dsi.fastutil.ints.Int2ObjectLinkedOpenHashMap.class
                        && holder.byId.get(77) == null,
                "Rebuilt byId must be genuine Int2ObjectLinkedOpenHashMap without target entity");

        java.util.Map<java.util.UUID, net.minecraft.world.level.entity.EntityAccess> hostileByUuid =
                new HostileUuidMap(targetUuid, fakeEntity);
        holder.byUuid = hostileByUuid;
        check(AuthoritativeTopology.rebuildUuidLookupIfNeeded(holder, "byUuid", "byUuid", null, targetUuid, fakeEntity, false),
                "AuthoritativeTopology.rebuildUuidLookupIfNeeded must replace hostile byUuid map");
        check(holder.byUuid.getClass() == java.util.HashMap.class && holder.byUuid.get(targetUuid) == null,
                "Rebuilt byUuid must be genuine HashMap without target entity");
        check(AuthoritativeTopology.rebuildCount() >= rebuildBefore + 3,
                "AuthoritativeTopology.rebuildCount must advance across all 3 rebuilds");

        String refreshedSubsystems = CoreIntegrity.subsystemSummary();
        check(refreshedSubsystems.contains("patchLedger=") && refreshedSubsystems.contains("topologyRebuilds="),
                "subsystemSummary must report patchLedger and topologyRebuilds telemetry");

        StealthEscalation.clearSessionState();
        check(!ClientCombat.suppressRender(null), "suppressRender(null) must safely return false");

        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/CombatKernel.class")) {
            check(in != null, "Missing CombatKernel.class resource");
            byte[] kernelBytes = in.readAllBytes();
            Set<String> restoreCalls = collectCalls(
                    kernelBytes, "restoreViableHealth", "(Lnet/minecraft/world/entity/player/Player;)V");
            check(!restoreCalls.contains("scorn/noc/HolderArmor.healTickFast(Lnet/minecraft/world/entity/player/Player;)V"),
                    "CombatKernel.restoreViableHealth must not call HolderArmor.healTickFast");
            check(restoreCalls.contains(
                            "scorn/noc/HolderArmor.healDirectFieldTamperNow(Lnet/minecraft/world/entity/player/Player;)V"),
                    "CombatKernel.restoreViableHealth must call HolderArmor.healDirectFieldTamperNow");
        }

        // Deep static final singleton reset + member-matched System property clearing
        byte[] innerBytes = buildStatefulInnerClassBytes("com/example/stateful/Holder$Inner");
        byte[] holderBytes = buildStatefulHolderClassBytes(
                "com/example/stateful/Holder", "com/example/stateful/Holder$Inner");
        var statefulLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            private final java.util.Map<String, byte[]> defs = java.util.Map.of(
                    "com.example.stateful.Holder$Inner", innerBytes,
                    "com.example.stateful.Holder", holderBytes);
            private final java.util.Map<String, Class<?>> loaded = new java.util.HashMap<>();

            @Override
            protected synchronized Class<?> findClass(String n) throws ClassNotFoundException {
                Class<?> c = loaded.get(n);
                if (c != null) return c;
                byte[] b = defs.get(n);
                if (b == null) throw new ClassNotFoundException(n);
                c = defineClass(n, b, 0, b.length);
                loaded.put(n, c);
                return c;
            }
        };
        Class<?> statefulHolderCls = Class.forName("com.example.stateful.Holder", true, statefulLoader);
        Object singletonBefore = statefulHolderCls.getField("INSTANCE").get(null);
        check(singletonBefore != null, "stateful INSTANCE must start non-null");
        System.setProperty("flagProp", "true");
        try {
            Set<String> capturedNames = new HashSet<>();
            StealthDisarmEngine.resetHostileClassStaticState(
                    statefulHolderCls, null, "com.example.stateful.", capturedNames);
            StealthDisarmEngine.clearDisarmedModSystemProperties("com.example.stateful.", capturedNames);
            Object singletonAfter = statefulHolderCls.getField("INSTANCE").get(null);
            check(singletonAfter == singletonBefore,
                    "static final singleton container reference must remain non-null after disarm reset");
            check(!singletonAfter.getClass().getField("active").getBoolean(singletonAfter),
                    "nested singleton boolean active flag must be reset to false");
            check(((Set<?>) singletonAfter.getClass().getField("tracked").get(singletonAfter)).isEmpty(),
                    "nested singleton Set tracked collection must be cleared");
            check(System.getProperty("flagProp") == null,
                    "member-matched System property flagProp must be cleared");
        } finally {
            System.clearProperty("flagProp");
        }
    }

    public static class TestBaseProbe {
        public TestBaseProbe() {}

        public int value() {
            return 7;
        }

        public int hookTarget() {
            return 11;
        }
    }

    private static final class TopologyTestHolder {
        Set<java.util.UUID> knownUuids;
        it.unimi.dsi.fastutil.ints.Int2ObjectMap<net.minecraft.world.level.entity.EntityAccess> byId;
        java.util.Map<java.util.UUID, net.minecraft.world.level.entity.EntityAccess> byUuid;
    }

    private static final class HostileUuidSet extends HashSet<java.util.UUID> {
        HostileUuidSet(java.util.UUID pinned) {
            super.add(pinned);
        }

        @Override
        public boolean remove(Object o) {
            return false;
        }
    }

    private static final class HostileIntMap
            extends it.unimi.dsi.fastutil.ints.Int2ObjectOpenHashMap<net.minecraft.world.level.entity.EntityAccess> {
        HostileIntMap(int id, net.minecraft.world.level.entity.EntityAccess e) {
            super.put(id, e);
        }

        @Override
        public net.minecraft.world.level.entity.EntityAccess remove(int k) {
            return null;
        }
    }

    private static final class HostileUuidMap
            extends java.util.HashMap<java.util.UUID, net.minecraft.world.level.entity.EntityAccess> {
        HostileUuidMap(java.util.UUID u, net.minecraft.world.level.entity.EntityAccess e) {
            super.put(u, e);
        }

        @Override
        public net.minecraft.world.level.entity.EntityAccess remove(Object key) {
            return null;
        }
    }

    static byte[] buildProbeSubclassBytes(String internalName, String superInternalName,
            int returnVal, boolean includeHookOverride, boolean includeExtraField) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, superInternalName, null);
        if (includeExtraField) {
            cw.visitField(Opcodes.ACC_PUBLIC, "evilField", "I", null, null).visitEnd();
        }
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, superInternalName, "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "value", "()I", null, null);
        mv.visitCode();
        mv.visitIntInsn(Opcodes.SIPUSH, returnVal);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();

        if (includeHookOverride) {
            MethodVisitor hv = cw.visitMethod(Opcodes.ACC_PUBLIC, "hookTarget", "()I", null, null);
            hv.visitCode();
            hv.visitIntInsn(Opcodes.SIPUSH, returnVal);
            hv.visitInsn(Opcodes.IRETURN);
            hv.visitMaxs(0, 0);
            hv.visitEnd();
        }
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testRound4OffenseDefenseUpgrades() throws Throwable {
        // 1. Verify NocTransformer.rewriteCallerCallSites strips static + virtual invokes with wide args cleanly.
        ClassWriter targetCw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        String targetInternal = "com/example/r4/TargetApi";
        targetCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, targetInternal, null, "java/lang/Object", null);
        targetCw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "CALLS", "I", null, 0).visitEnd();
        MethodVisitor tInit = targetCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        tInit.visitCode();
        tInit.visitVarInsn(Opcodes.ALOAD, 0);
        tInit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        tInit.visitInsn(Opcodes.RETURN);
        tInit.visitMaxs(0, 0);
        tInit.visitEnd();

        MethodVisitor mStaticInt = targetCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "secretInt", "(DJ)I", null, null);
        mStaticInt.visitCode();
        mStaticInt.visitFieldInsn(Opcodes.GETSTATIC, targetInternal, "CALLS", "I");
        mStaticInt.visitInsn(Opcodes.ICONST_1);
        mStaticInt.visitInsn(Opcodes.IADD);
        mStaticInt.visitFieldInsn(Opcodes.PUTSTATIC, targetInternal, "CALLS", "I");
        mStaticInt.visitIntInsn(Opcodes.BIPUSH, 42);
        mStaticInt.visitInsn(Opcodes.IRETURN);
        mStaticInt.visitMaxs(0, 0);
        mStaticInt.visitEnd();

        MethodVisitor mVirtLong = targetCw.visitMethod(Opcodes.ACC_PUBLIC, "virtLong", "(I)J", null, null);
        mVirtLong.visitCode();
        mVirtLong.visitFieldInsn(Opcodes.GETSTATIC, targetInternal, "CALLS", "I");
        mVirtLong.visitInsn(Opcodes.ICONST_1);
        mVirtLong.visitInsn(Opcodes.IADD);
        mVirtLong.visitFieldInsn(Opcodes.PUTSTATIC, targetInternal, "CALLS", "I");
        mVirtLong.visitLdcInsn(99L);
        mVirtLong.visitInsn(Opcodes.LRETURN);
        mVirtLong.visitMaxs(0, 0);
        mVirtLong.visitEnd();

        MethodVisitor mVirtStr = targetCw.visitMethod(Opcodes.ACC_PUBLIC, "virtStr", "()Ljava/lang/String;", null, null);
        mVirtStr.visitCode();
        mVirtStr.visitFieldInsn(Opcodes.GETSTATIC, targetInternal, "CALLS", "I");
        mVirtStr.visitInsn(Opcodes.ICONST_1);
        mVirtStr.visitInsn(Opcodes.IADD);
        mVirtStr.visitFieldInsn(Opcodes.PUTSTATIC, targetInternal, "CALLS", "I");
        mVirtStr.visitLdcInsn("ok");
        mVirtStr.visitInsn(Opcodes.ARETURN);
        mVirtStr.visitMaxs(0, 0);
        mVirtStr.visitEnd();

        MethodVisitor mVirtVoid = targetCw.visitMethod(Opcodes.ACC_PUBLIC, "virtVoid", "(F)V", null, null);
        mVirtVoid.visitCode();
        mVirtVoid.visitFieldInsn(Opcodes.GETSTATIC, targetInternal, "CALLS", "I");
        mVirtVoid.visitInsn(Opcodes.ICONST_1);
        mVirtVoid.visitInsn(Opcodes.IADD);
        mVirtVoid.visitFieldInsn(Opcodes.PUTSTATIC, targetInternal, "CALLS", "I");
        mVirtVoid.visitInsn(Opcodes.RETURN);
        mVirtVoid.visitMaxs(0, 0);
        mVirtVoid.visitEnd();
        targetCw.visitEnd();

        ClassWriter callerCw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        String callerInternal = "com/example/r4/CallerProbe";
        callerCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, callerInternal, null, "java/lang/Object", null);
        MethodVisitor cInit = callerCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        cInit.visitCode();
        cInit.visitVarInsn(Opcodes.ALOAD, 0);
        cInit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        cInit.visitInsn(Opcodes.RETURN);
        cInit.visitMaxs(0, 0);
        cInit.visitEnd();

        MethodVisitor runInt = callerCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "runInt", "()I", null, null);
        runInt.visitCode();
        runInt.visitInsn(Opcodes.DCONST_1);
        runInt.visitInsn(Opcodes.LCONST_1);
        runInt.visitMethodInsn(Opcodes.INVOKESTATIC, targetInternal, "secretInt", "(DJ)I", false);
        runInt.visitInsn(Opcodes.IRETURN);
        runInt.visitMaxs(0, 0);
        runInt.visitEnd();

        MethodVisitor runLong = callerCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "runLong", "()J", null, null);
        runLong.visitCode();
        runLong.visitTypeInsn(Opcodes.NEW, targetInternal);
        runLong.visitInsn(Opcodes.DUP);
        runLong.visitMethodInsn(Opcodes.INVOKESPECIAL, targetInternal, "<init>", "()V", false);
        runLong.visitIntInsn(Opcodes.BIPUSH, 7);
        runLong.visitMethodInsn(Opcodes.INVOKEVIRTUAL, targetInternal, "virtLong", "(I)J", false);
        runLong.visitInsn(Opcodes.LRETURN);
        runLong.visitMaxs(0, 0);
        runLong.visitEnd();

        MethodVisitor runStr = callerCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "runStr", "()Ljava/lang/String;", null, null);
        runStr.visitCode();
        runStr.visitTypeInsn(Opcodes.NEW, targetInternal);
        runStr.visitInsn(Opcodes.DUP);
        runStr.visitMethodInsn(Opcodes.INVOKESPECIAL, targetInternal, "<init>", "()V", false);
        runStr.visitMethodInsn(Opcodes.INVOKEVIRTUAL, targetInternal, "virtStr", "()Ljava/lang/String;", false);
        runStr.visitInsn(Opcodes.ARETURN);
        runStr.visitMaxs(0, 0);
        runStr.visitEnd();

        MethodVisitor runVoid = callerCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "runVoid", "()V", null, null);
        runVoid.visitCode();
        runVoid.visitTypeInsn(Opcodes.NEW, targetInternal);
        runVoid.visitInsn(Opcodes.DUP);
        runVoid.visitMethodInsn(Opcodes.INVOKESPECIAL, targetInternal, "<init>", "()V", false);
        runVoid.visitInsn(Opcodes.FCONST_1);
        runVoid.visitMethodInsn(Opcodes.INVOKEVIRTUAL, targetInternal, "virtVoid", "(F)V", false);
        runVoid.visitInsn(Opcodes.RETURN);
        runVoid.visitMaxs(0, 0);
        runVoid.visitEnd();
        callerCw.visitEnd();

        byte[] rewrittenCaller = (byte[]) invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                callerCw.toByteArray(), targetInternal, "secretInt", "(DJ)I");
        check(rewrittenCaller != null, "rewriteCallerCallSites must rewrite static int call");
        rewrittenCaller = (byte[]) invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                rewrittenCaller, targetInternal, "virtLong", "(I)J");
        check(rewrittenCaller != null, "rewriteCallerCallSites must rewrite virtual long call");
        rewrittenCaller = (byte[]) invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                rewrittenCaller, targetInternal, "virtStr", "()Ljava/lang/String;");
        check(rewrittenCaller != null, "rewriteCallerCallSites must rewrite virtual String call");
        rewrittenCaller = (byte[]) invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                rewrittenCaller, targetInternal, "virtVoid", "(F)V");
        check(rewrittenCaller != null, "rewriteCallerCallSites must rewrite virtual void call");

        final byte[] finalTargetBytes = targetCw.toByteArray();
        final byte[] finalCallerBytes = rewrittenCaller;
        ClassLoader memLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if ("com.example.r4.TargetApi".equals(name)) {
                    return defineClass(name, finalTargetBytes, 0, finalTargetBytes.length);
                }
                if ("com.example.r4.CallerProbe".equals(name)) {
                    return defineClass(name, finalCallerBytes, 0, finalCallerBytes.length);
                }
                return super.findClass(name);
            }
        };
        Class<?> targetCls = Class.forName("com.example.r4.TargetApi", true, memLoader);
        Class<?> callerCls = Class.forName("com.example.r4.CallerProbe", true, memLoader);
        check(((Integer) callerCls.getMethod("runInt").invoke(null)).intValue() == 0,
                "rewritten secretInt call must return 0");
        check(((Long) callerCls.getMethod("runLong").invoke(null)).longValue() == 0L,
                "rewritten virtLong call must return 0L");
        check(callerCls.getMethod("runStr").invoke(null) == null,
                "rewritten virtStr call must return null");
        callerCls.getMethod("runVoid").invoke(null);
        check(targetCls.getField("CALLS").getInt(null) == 0,
                "rewritten caller must never invoke TargetApi methods");

        // Protected vanilla/self owner refusal check
        ClassWriter protCw = new ClassWriter(0);
        protCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/Minecraft", null, "java/lang/Object", null);
        protCw.visitEnd();
        Object refused = invokeTransformer("rewriteCallerCallSites",
                new Class<?>[]{byte[].class, String.class, String.class, String.class},
                protCw.toByteArray(), targetInternal, "secretInt", "(DJ)I");
        check(refused == null, "rewriteCallerCallSites must refuse protected net/minecraft/* classes");

        // 2. Verify restoreStubbedCoreBodies restores callsite-redirected LevelRenderer and Gui bodies
        ClassWriter baseRenderCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        baseRenderCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/renderer/LevelRenderer", null, "java/lang/Object", null);
        MethodVisitor br = baseRenderCw.visitMethod(Opcodes.ACC_PUBLIC, "renderLevel", "(I)V", null, null);
        br.visitCode();
        for (int k = 0; k < 10; k++) {
            br.visitInsn(Opcodes.NOP);
        }
        br.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/CleanRenderMarker", "ran", "()V", false);
        br.visitInsn(Opcodes.RETURN);
        br.visitMaxs(0, 2);
        br.visitEnd();
        baseRenderCw.visitEnd();

        ClassWriter hackedRenderCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        hackedRenderCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/renderer/LevelRenderer", null, "java/lang/Object", null);
        MethodVisitor hr = hackedRenderCw.visitMethod(Opcodes.ACC_PUBLIC, "renderLevel", "(I)V", null, null);
        hr.visitCode();
        hr.visitVarInsn(Opcodes.ILOAD, 1);
        hr.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/hostile/RenderHijack", "instead", "(I)V", false);
        hr.visitInsn(Opcodes.RETURN);
        hr.visitMaxs(0, 2);
        hr.visitEnd();
        hackedRenderCw.visitEnd();

        byte[] restoredRender = (byte[]) invokeTransformer("transform",
                new Class<?>[]{String.class, byte[].class, boolean.class, byte[].class},
                "net/minecraft/client/renderer/LevelRenderer", hackedRenderCw.toByteArray(), Boolean.TRUE, baseRenderCw.toByteArray());
        Set<String> restoredRenderCalls = collectCalls(restoredRender, "renderLevel", "(I)V");
        check(restoredRenderCalls.contains("com/example/CleanRenderMarker.ran()V"),
                "callsite-redirected LevelRenderer.renderLevel must be restored from clean baseline: " + restoredRenderCalls);

        // Verify disarmedInternalPrefixes triggers restoreStubbedCoreBodies even on larger callsite rewrites
        @SuppressWarnings("unchecked")
        Set<String> prevDisarmed = (Set<String>) System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        try {
            System.getProperties().put("scorn.noc.disarmedInternalPrefixes", Set.of("com/example/evilmod/"));
            ClassWriter baseGuiCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            baseGuiCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/gui/Gui", null, "java/lang/Object", null);
            MethodVisitor bg = baseGuiCw.visitMethod(Opcodes.ACC_PUBLIC, "render", "(I)V", null, null);
            bg.visitCode();
            bg.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/CleanGuiMarker", "draw", "()V", false);
            bg.visitInsn(Opcodes.RETURN);
            bg.visitMaxs(0, 2);
            bg.visitEnd();
            baseGuiCw.visitEnd();

            ClassWriter hackedGuiCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            hackedGuiCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/client/gui/Gui", null, "java/lang/Object", null);
            MethodVisitor hg = hackedGuiCw.visitMethod(Opcodes.ACC_PUBLIC, "render", "(I)V", null, null);
            hg.visitCode();
            for (int k = 0; k < 12; k++) {
                hg.visitInsn(Opcodes.NOP);
            }
            hg.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/evilmod/GuiHook", "hijack", "()V", false);
            hg.visitInsn(Opcodes.RETURN);
            hg.visitMaxs(0, 2);
            hg.visitEnd();
            hackedGuiCw.visitEnd();

            byte[] restoredGui = (byte[]) invokeTransformer("transform",
                    new Class<?>[]{String.class, byte[].class, boolean.class, byte[].class},
                    "net/minecraft/client/gui/Gui", hackedGuiCw.toByteArray(), Boolean.TRUE, baseGuiCw.toByteArray());
            Set<String> restoredGuiCalls = collectCalls(restoredGui, "render", "(I)V");
            check(restoredGuiCalls.contains("com/example/CleanGuiMarker.draw()V"),
                    "Gui.render referencing disarmed prefix must be restored from clean baseline: " + restoredGuiCalls);
        } finally {
            if (prevDisarmed != null) {
                System.getProperties().put("scorn.noc.disarmedInternalPrefixes", prevDisarmed);
            } else {
                System.getProperties().remove("scorn.noc.disarmedInternalPrefixes");
            }
        }

        // 3. Verify StealthEscalation.jvmMethodDescriptor and StealthEscalation.shouldInterceptCall
        Method descProbe = StandardPureJavaTestSupport.class.getDeclaredMethod("collectCalls", byte[].class, String.class, String.class);
        check("([BLjava/lang/String;Ljava/lang/String;)Ljava/util/Set;".equals(StealthEscalation.jvmMethodDescriptor(descProbe)),
                "jvmMethodDescriptor must produce exact JVM descriptor");
        check(StealthEscalation.shouldInterceptCall("com.example.mod.Tick", "com.example.mod.Helper", "m_a",
                        "()Lcom/example/r4/TargetApi;", targetCls),
                "shouldInterceptCall must match obfuscated getter returning third-party targetCls");
        check(StealthEscalation.shouldInterceptCall("com.example.mod.Tick", "com.example.r4.Renderer", "renderCustom",
                        "()V", targetCls),
                "shouldInterceptCall must match same-package render helper call");
        check(StealthEscalation.shouldInterceptCall("com.example.mod.Tick", "net.minecraft.server.level.ServerLevel",
                        "addFreshEntity", "(Lnet/minecraft/world/entity/Entity;)Z", null),
                "third-party caller invoking ServerLevel.addFreshEntity must be interceptable");
        check(!StealthEscalation.shouldInterceptCall("net.minecraft.server.level.ServerLevel",
                        "net.minecraft.world.entity.LivingEntity", "getHealth", "()F", null),
                "vanilla caller invoking LivingEntity.getHealth must never be intercepted");
        check(!StealthEscalation.shouldInterceptCall("com.example.mod.Tick",
                        "scorn.noc.CombatHooks", "anything", "()V", null),
                "scorn.noc.* must never be intercepted");
    }

    static void testRound5SymmetryUpgrades() {
        long msb = 0x1122334455667788L;
        long lsb = 0x99AABBCCDDEEFF00L;
        long keepMsb = 0xCAFEBABECAFED00DL;
        long keepLsb = 0x123456789ABCDEF0L;

        // 1. Packed single long[] UUID clearing (normal and swapped order), leaving lone MSB/LSB untouched
        long[] packed = new long[16];
        packed[0] = keepMsb;
        packed[1] = keepLsb;
        packed[4] = msb;
        packed[5] = lsb;
        packed[8] = msb; // lone MSB without matching LSB must survive
        packed[10] = lsb;
        packed[11] = msb; // swapped (lsb, msb) order
        check(StealthEscalation.scrubPackedUuidLongArray(packed, msb, lsb),
                "scrubPackedUuidLongArray must clear adjacent (msb, lsb) and (lsb, msb) pairs");
        check(packed[0] == keepMsb && packed[1] == keepLsb, "unrelated UUID slots must remain intact");
        check(packed[4] == 0L && packed[5] == 0L && packed[10] == 0L && packed[11] == 0L,
                "matched packed UUID pairs must be zeroed");
        check(packed[8] == msb, "lone half-UUID slot must not be false-positived");
        check(!StealthEscalation.scrubPackedUuidLongArray(packed, msb, lsb),
                "second pass on cleared array must return false");

        // 2. Parallel split long[] arrays (like IsolatedStateVault / bit-packed buckets)
        long[] highArr = new long[]{keepMsb, msb, 0L, keepMsb};
        long[] lowArr = new long[]{keepLsb, lsb, keepLsb, 0L};
        check(StealthEscalation.scrubSplitUuidLongArrays(List.of(highArr, lowArr), msb, lsb),
                "scrubSplitUuidLongArrays must clear matched split index");
        check(highArr[1] == 0L && lowArr[1] == 0L, "matched split index must be zeroed");
        check(highArr[0] == keepMsb && lowArr[0] == keepLsb && highArr[3] == keepMsb,
                "unmatched split indices must remain intact");

        // 3. Zero-guard safety
        check(!StealthEscalation.scrubPackedUuidLongArray(packed, 0L, lsb),
                "zero MSB must safely abort packed scrub");
        check(!StealthEscalation.scrubSplitUuidLongArrays(List.of(highArr, lowArr), msb, 0L),
                "zero LSB must safely abort split scrub");
    }

    private static byte[] buildStatefulInnerClassBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC, "active", "Z", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC, "tracked", "Ljava/util/Set;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC, "flagProp", "I", null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitInsn(Opcodes.ICONST_1);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "active", "Z");
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitTypeInsn(Opcodes.NEW, "java/util/HashSet");
        init.visitInsn(Opcodes.DUP);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashSet", "<init>", "()V", false);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "tracked", "Ljava/util/Set;");
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitFieldInsn(Opcodes.GETFIELD, internalName, "tracked", "Ljava/util/Set;");
        init.visitLdcInsn("a");
        init.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/util/Set", "add", "(Ljava/lang/Object;)Z", true);
        init.visitInsn(Opcodes.POP);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildStatefulHolderClassBytes(String internalName, String innerInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        String innerDesc = "L" + innerInternal + ";";
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "INSTANCE", innerDesc, null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, innerInternal);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, innerInternal, "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "INSTANCE", innerDesc);
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    @SuppressWarnings("unused")
    public static boolean invokeIsCallerDisarmedThroughDeepStack() {
        return deepCallerStackRelay(5);
    }

    private static boolean deepCallerStackRelay(int depth) {
        if (depth > 0) {
            return deepCallerStackRelay(depth - 1);
        }
        return StealthEscalation.isCallerDisarmed();
    }

    static void testNoArgAntiDeleteHiddenClassDataAndTimerPurge() throws Throwable {
        // 1. JVM-layer anti-mod-deletion guards on File, Files, and ProcessImpl
        Class<?> nocTransCls = Class.forName("scorn.noc.launch.NocTransformer");
        Method guardJdk5 = nocTransCls.getDeclaredMethod(
                "guardJdkClass", String.class, byte[].class, boolean.class, boolean.class, String.class);
        guardJdk5.setAccessible(true);

        String[][] jdkSpecs = {
                {"java/io/File", "Blocked unauthorized mod archive mutation[file.delete]"},
                {"java/nio/file/Files", "Blocked unauthorized mod archive mutation[files.delete]"},
                {"java/lang/ProcessImpl", "powershell.exe"},
        };
        for (String[] spec : jdkSpecs) {
            String internalName = spec[0];
            String expectedLdc = spec[1];
            try (var in = ClassLoader.getSystemResourceAsStream(internalName + ".class")) {
                check(in != null, "Missing JDK class resource: " + internalName);
                byte[] raw = in.readAllBytes();
                byte[] guarded = (byte[]) guardJdk5.invoke(null, internalName, raw, true, true, null);
                check(guarded != null && guarded.length > raw.length,
                        "guardJdkClass must instrument " + internalName);
                byte[] guardedTwice = (byte[]) guardJdk5.invoke(null, internalName, guarded, true, true, null);
                check(guardedTwice == null, "guardJdkClass must be idempotent for " + internalName);
                boolean[] foundLdc = new boolean[1];
                new ClassReader(guarded).accept(new ClassVisitor(Opcodes.ASM9) {
                    @Override
                    public MethodVisitor visitMethod(
                            int access, String name, String desc, String sig, String[] ex) {
                        return new MethodVisitor(Opcodes.ASM9) {
                            @Override
                            public void visitLdcInsn(Object value) {
                                if (expectedLdc.equals(value)) {
                                    foundLdc[0] = true;
                                }
                            }
                        };
                    }
                }, 0);
                check(foundLdc[0], internalName + " guard must embed constant " + expectedLdc);
            }
        }

        // 2. ApplicationShutdownHooks purge
        ClassWriter hookCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        hookCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/noargtest/EvilShutdownHook",
                null, "java/lang/Thread", null);
        MethodVisitor hookCtor = hookCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        hookCtor.visitCode();
        hookCtor.visitVarInsn(Opcodes.ALOAD, 0);
        hookCtor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Thread", "<init>", "()V", false);
        hookCtor.visitInsn(Opcodes.RETURN);
        hookCtor.visitMaxs(0, 0);
        hookCtor.visitEnd();
        hookCw.visitEnd();
        Class<?> evilHookCls = defineBytes("com.example.noargtest.EvilShutdownHook", hookCw.toByteArray());
        Thread evilHook = (Thread) evilHookCls.getConstructor().newInstance();
        Runtime.getRuntime().addShutdownHook(evilHook);
        int purgedHooks = StealthDisarmEngine.purgeDisarmedShutdownHooks("com.example.noargtest");
        check(purgedHooks >= 1, "purgeDisarmedShutdownHooks must purge evil shutdown hook");
        check(CombatHooks.observed("stealth.shutdown_hook_purged"),
                "purgeDisarmedShutdownHooks must mark stealth.shutdown_hook_purged");
        check(!Runtime.getRuntime().removeShutdownHook(evilHook),
                "purged shutdown hook must no longer remain registered in ApplicationShutdownHooks");

        // 3. Class.classData hidden-class state purge
        ClassWriter carrierCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        carrierCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/noargtest/LookupCarrier",
                null, "java/lang/Object", null);
        MethodVisitor defMv = carrierCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "defineHidden", "([BLjava/lang/Object;)Ljava/lang/Class;", null, null);
        defMv.visitCode();
        defMv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false);
        defMv.visitVarInsn(Opcodes.ALOAD, 0);
        defMv.visitVarInsn(Opcodes.ALOAD, 1);
        defMv.visitInsn(Opcodes.ICONST_1);
        defMv.visitInsn(Opcodes.ICONST_0);
        defMv.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/invoke/MethodHandles$Lookup$ClassOption");
        defMv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                "defineHiddenClassWithClassData",
                "([BLjava/lang/Object;Z[Ljava/lang/invoke/MethodHandles$Lookup$ClassOption;)Ljava/lang/invoke/MethodHandles$Lookup;",
                false);
        defMv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                "lookupClass", "()Ljava/lang/Class;", false);
        defMv.visitInsn(Opcodes.ARETURN);
        defMv.visitMaxs(0, 0);
        defMv.visitEnd();
        carrierCw.visitEnd();
        Class<?> carrierCls = defineBytes("com.example.noargtest.LookupCarrier", carrierCw.toByteArray());

        ClassWriter hiddenCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        hiddenCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/noargtest/EvilHidden",
                null, "java/lang/Object", null);
        MethodVisitor getDataMv = hiddenCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "getData", "()Ljava/lang/Object;", null, null);
        getDataMv.visitCode();
        getDataMv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false);
        getDataMv.visitLdcInsn("_");
        getDataMv.visitLdcInsn(Type.getType("Ljava/lang/Object;"));
        getDataMv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "classData",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;", false);
        getDataMv.visitInsn(Opcodes.ARETURN);
        getDataMv.visitMaxs(0, 0);
        getDataMv.visitEnd();
        hiddenCw.visitEnd();

        ClassWriter holderCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        holderCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/noargtest/HiddenStateHolder",
                null, "java/lang/Object", null);
        holderCw.visitField(Opcodes.ACC_PUBLIC, "active", "Z", null, null).visitEnd();
        holderCw.visitField(Opcodes.ACC_PUBLIC, "payload", "Ljava/lang/Object;", null, null).visitEnd();
        MethodVisitor shCtor = holderCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        shCtor.visitCode();
        shCtor.visitVarInsn(Opcodes.ALOAD, 0);
        shCtor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        shCtor.visitVarInsn(Opcodes.ALOAD, 0);
        shCtor.visitInsn(Opcodes.ICONST_1);
        shCtor.visitFieldInsn(Opcodes.PUTFIELD, "com/example/noargtest/HiddenStateHolder", "active", "Z");
        shCtor.visitVarInsn(Opcodes.ALOAD, 0);
        shCtor.visitLdcInsn("hostile-secret");
        shCtor.visitFieldInsn(Opcodes.PUTFIELD, "com/example/noargtest/HiddenStateHolder", "payload", "Ljava/lang/Object;");
        shCtor.visitInsn(Opcodes.RETURN);
        shCtor.visitMaxs(0, 0);
        shCtor.visitEnd();
        holderCw.visitEnd();
        Class<?> holderCls = defineBytes("com.example.noargtest.HiddenStateHolder", holderCw.toByteArray());
        Object holder = holderCls.getConstructor().newInstance();

        var hiddenRef = new java.util.concurrent.atomic.AtomicReference<>("live");
        var hiddenBool = new AtomicBoolean(true);
        var hiddenList = new java.util.ArrayList<>(List.of("entry"));
        var hiddenMap = new java.util.HashMap<>(java.util.Map.of("k", "v"));
        Object[] classDataPayload = new Object[]{hiddenRef, hiddenBool, hiddenList, hiddenMap, holder};

        Class<?> hiddenCls = (Class<?>) carrierCls.getMethod("defineHidden", byte[].class, Object.class)
                .invoke(null, hiddenCw.toByteArray(), classDataPayload);
        check(hiddenCls.isHidden() && hiddenCls.getName().startsWith("com.example.noargtest."),
                "hidden class must live in com.example.noargtest: " + hiddenCls.getName());
        Method getDataMethod = hiddenCls.getMethod("getData");
        getDataMethod.setAccessible(true);
        check(getDataMethod.invoke(null) != null, "hidden classData must be readable before purge");

        check(StealthDisarmEngine.purgeHiddenClassData(hiddenCls, "com.example.noargtest"),
                "purgeHiddenClassData must purge hidden class data");
        check(CombatHooks.observed("stealth.class_data_purged"),
                "purgeHiddenClassData must mark stealth.class_data_purged");
        check(getDataMethod.invoke(null) == null, "hidden Class.classData must be nulled after purge");
        check(hiddenRef.get() == null && !hiddenBool.get() && hiddenList.isEmpty() && hiddenMap.isEmpty(),
                "hidden classData containers and atomics must be cleared");
        check(!holderCls.getField("active").getBoolean(holder) && holderCls.getField("payload").get(holder) == null,
                "hidden classData object fields must be scrubbed");

        // 4. java.util.Timer + CompletableFuture$Delayer purge
        Class<?> timerTaskCls = defineBytes("com.example.noargtest.EvilTimerTask",
                buildNoArgEmptyTaskBytes("com/example/noargtest/EvilTimerTask", "java/util/TimerTask", null));
        java.util.TimerTask evilTimerTask = (java.util.TimerTask) timerTaskCls.getConstructor().newInstance();

        Class<?> delayerTaskCls = defineBytes("com.example.noargtest.EvilDelayerTask",
                buildNoArgEmptyTaskBytes("com/example/noargtest/EvilDelayerTask", "java/lang/Object",
                        new String[]{"java/lang/Runnable"}));
        Runnable evilDelayerTask = (Runnable) delayerTaskCls.getConstructor().newInstance();

        java.util.Timer timer = new java.util.Timer("noarg-test-timer", true);
        try {
            timer.schedule(evilTimerTask, 5_000L);
            java.util.concurrent.CompletableFuture.delayedExecutor(5, java.util.concurrent.TimeUnit.SECONDS)
                    .execute(evilDelayerTask);
            int purgedTimers = StealthContainerSweep.purgeDisarmedTimersAndDelayers("com.example.noargtest");
            check(purgedTimers >= 2,
                    "purgeDisarmedTimersAndDelayers must purge both TimerTask and Delayer task, got=" + purgedTimers);
            check(CombatHooks.observed("stealth.timer_task_purged")
                    && CombatHooks.observed("stealth.delayer_task_purged"),
                    "Timer and Delayer purges must mark CombatHooks");
            check(!evilTimerTask.cancel(), "already-purged TimerTask must report cancel() == false");
        } finally {
            timer.cancel();
        }
    }

    private static byte[] buildNoArgEmptyTaskBytes(
            String internalName, String superName, String[] interfaces) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, superName, interfaces);
        MethodVisitor ctor = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(Opcodes.ALOAD, 0);
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, superName, "<init>", "()V", false);
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();

        MethodVisitor runMv = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null);
        runMv.visitCode();
        runMv.visitInsn(Opcodes.RETURN);
        runMv.visitMaxs(0, 0);
        runMv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testNoArgBatch1LifecycleAndWindowHooks() throws Throwable {
        // 1. ClassValue purge on core Entity class + arbitrary class
        ClassWriter cvCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cvCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/noargb1/EvilClassValue",
                null, "java/lang/ClassValue", null);
        MethodVisitor cvCtor = cvCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        cvCtor.visitCode();
        cvCtor.visitVarInsn(Opcodes.ALOAD, 0);
        cvCtor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/ClassValue", "<init>", "()V", false);
        cvCtor.visitInsn(Opcodes.RETURN);
        cvCtor.visitMaxs(0, 0);
        cvCtor.visitEnd();

        MethodVisitor computeMv = cvCw.visitMethod(Opcodes.ACC_PROTECTED, "computeValue",
                "(Ljava/lang/Class;)Ljava/lang/Object;", null, null);
        computeMv.visitCode();
        computeMv.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/atomic/AtomicInteger");
        computeMv.visitInsn(Opcodes.DUP);
        computeMv.visitIntInsn(Opcodes.BIPUSH, 42);
        computeMv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/atomic/AtomicInteger",
                "<init>", "(I)V", false);
        computeMv.visitInsn(Opcodes.ARETURN);
        computeMv.visitMaxs(0, 0);
        computeMv.visitEnd();
        cvCw.visitEnd();

        Class<?> evilCvCls = defineBytes("com.example.noargb1.EvilClassValue", cvCw.toByteArray());
        @SuppressWarnings("unchecked")
        ClassValue<Object> evilCv = (ClassValue<Object>) evilCvCls.getConstructor().newInstance();
        Object initialCvVal = evilCv.get(net.minecraft.world.entity.Entity.class);
        check(initialCvVal != null, "ClassValue must initialize before purge");

        int cvPurged = StealthDisarmEngine.purgeCoreClassValueMaps("com.example.noargb1", null);
        check(cvPurged >= 1, "purgeCoreClassValueMaps must remove com.example.noargb1 ClassValue entries: " + cvPurged);
        check(CombatHooks.observed("stealth.class_value_purged"),
                "purgeCoreClassValueMaps must mark stealth.class_value_purged");

        // 2. Cleaner phantomCleanableList unlink
        ClassWriter actCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        actCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/noargb1/EvilCleanerAction",
                null, "java/lang/Object", new String[]{"java/lang/Runnable"});
        actCw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "runs", "I", null, 0).visitEnd();
        MethodVisitor actCtor = actCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        actCtor.visitCode();
        actCtor.visitVarInsn(Opcodes.ALOAD, 0);
        actCtor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        actCtor.visitInsn(Opcodes.RETURN);
        actCtor.visitMaxs(0, 0);
        actCtor.visitEnd();
        MethodVisitor actRun = actCw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null);
        actRun.visitCode();
        actRun.visitFieldInsn(Opcodes.GETSTATIC, "com/example/noargb1/EvilCleanerAction", "runs", "I");
        actRun.visitInsn(Opcodes.ICONST_1);
        actRun.visitInsn(Opcodes.IADD);
        actRun.visitFieldInsn(Opcodes.PUTSTATIC, "com/example/noargb1/EvilCleanerAction", "runs", "I");
        actRun.visitInsn(Opcodes.RETURN);
        actRun.visitMaxs(0, 0);
        actRun.visitEnd();
        actCw.visitEnd();

        Class<?> actCls = defineBytes("com.example.noargb1.EvilCleanerAction", actCw.toByteArray());
        Runnable evilAction = (Runnable) actCls.getConstructor().newInstance();
        java.lang.ref.Cleaner testCleaner = java.lang.ref.Cleaner.create();
        Object cleanerAnchor = new Object();
        var cleanable = testCleaner.register(cleanerAnchor, evilAction);
        int unlinked = StealthDisarmEngine.purgePackageCleanersOn(testCleaner, "com.example.noargb1");
        check(unlinked >= 1, "purgePackageCleanersOn must unlink com.example.noargb1 cleanable: " + unlinked);
        check(CombatHooks.observed("stealth.cleaner_unlinked"),
                "purgePackageCleanersOn must mark stealth.cleaner_unlinked");
        cleanable.clean();
        check(actCls.getField("runs").getInt(null) == 0,
                "unlinked Cleaner action must be replaced with NOOP before clean()");
        java.lang.ref.Reference.reachabilityFence(cleanerAnchor);

        // 3. Offline native bridge guards must fail-safe cleanly when noc_bridge.dll is unbound
        if (!NativeBridge.isReady()) {
            check(NativeBridge.purgeNativeLifecycleState("com.example.noargb1", null, () -> {}, 7) == 0L,
                    "purgeNativeLifecycleState must return 0 when native bridge is unbound");
            check(NativeBridge.sweepNativeRogueWindows(0L) == 0L,
                    "sweepNativeRogueWindows must return 0 when native bridge is unbound");
            check(NativeBridge.auditNativeRenderPrologues() == 0,
                    "auditNativeRenderPrologues must return 0 when native bridge is unbound");
        }
    }

    static void testNoArgBatch2HoneypotBatchAndConfigHost() throws Throwable {
        // 1. HoneypotDecoy + BlackholeContainer replacement via StaticScrubBatch
        ClassWriter targetCw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        targetCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/noargb2/FakeTargetEntity",
                null, "java/lang/Object", null);
        MethodVisitor tCtor = targetCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        tCtor.visitCode();
        tCtor.visitVarInsn(Opcodes.ALOAD, 0);
        tCtor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        tCtor.visitInsn(Opcodes.RETURN);
        tCtor.visitMaxs(0, 0);
        tCtor.visitEnd();
        targetCw.visitEnd();

        ClassWriter holderCw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        holderCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/noargb2/HostileTracker",
                null, "java/lang/Object", null);
        holderCw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "directRef",
                "Lcom/example/noargb2/FakeTargetEntity;", null, null).visitEnd();
        holderCw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "refList",
                "Ljava/util/List;", null, null).visitEnd();
        holderCw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "refMap",
                "Ljava/util/Map;", null, null).visitEnd();
        holderCw.visitEnd();

        java.util.Map<String, byte[]> defs = new java.util.HashMap<>();
        defs.put("com.example.noargb2.FakeTargetEntity", targetCw.toByteArray());
        defs.put("com.example.noargb2.HostileTracker", holderCw.toByteArray());
        ClassLoader loader = new ClassLoader(StandardPureJavaTestHardening.class.getClassLoader()) {
            private final java.util.Map<String, Class<?>> loaded = new java.util.HashMap<>();
            @Override
            protected Class<?> findClass(String n) throws ClassNotFoundException {
                Class<?> c = loaded.get(n);
                if (c != null) return c;
                byte[] b = defs.get(n);
                if (b == null) throw new ClassNotFoundException(n);
                c = defineClass(n, b, 0, b.length);
                loaded.put(n, c);
                return c;
            }
        };
        Class<?> targetCls = Class.forName("com.example.noargb2.FakeTargetEntity", true, loader);
        Class<?> trackerCls = Class.forName("com.example.noargb2.HostileTracker", true, loader);
        Object originalTarget = targetCls.getConstructor().newInstance();
        trackerCls.getField("directRef").set(null, originalTarget);
        java.util.List<Object> list = new java.util.ArrayList<>();
        list.add(originalTarget);
        trackerCls.getField("refList").set(null, list);
        java.util.Map<String, Object> map = new java.util.HashMap<>();
        map.put("boss", originalTarget);
        trackerCls.getField("refMap").set(null, map);

        HoneypotDecoy.setSyntheticTestTargetForTest(targetCls);
        try {
            StealthDisarmEngine.StaticScrubBatch batch = new StealthDisarmEngine.StaticScrubBatch();
            StealthDisarmEngine.resetHostileClassStaticState(
                    trackerCls, targetCls, "com.example.noargb2.", null, batch);
            check(batch.resetClasses.contains(trackerCls),
                    "StaticScrubBatch must record reset trackerCls for deduplication");
            Object afterDirect = trackerCls.getField("directRef").get(null);
            check(afterDirect != originalTarget && HoneypotDecoy.isDecoy(afterDirect),
                    "directRef must be replaced with registered HoneypotDecoy");
            Object afterList = trackerCls.getField("refList").get(null);
            check(HoneypotDecoy.isBlackholeContainer(afterList),
                    "refList holding hostile target must be replaced with BlackholeContainer");
            @SuppressWarnings("unchecked")
            java.util.List<Object> bhList = (java.util.List<Object>) afterList;
            check(!bhList.contains(originalTarget),
                    "blackhole List must not retain original hostile target");
            bhList.add(originalTarget);
            check(!bhList.contains(originalTarget),
                    "blackhole List must swallow subsequent insertions");
            Object afterMap = trackerCls.getField("refMap").get(null);
            check(HoneypotDecoy.isBlackholeContainer(afterMap),
                    "refMap holding hostile target must be replaced with BlackholeContainer");
        } finally {
            HoneypotDecoy.setSyntheticTestTargetForTest(null);
        }

        // 2. Per-package cooldown helper and offline NativeBridge.plantHoneypotField safety
        java.util.concurrent.ConcurrentHashMap<String, Long> cooldownMap = new java.util.concurrent.ConcurrentHashMap<>();
        long t0 = 10_000_000_000L;
        check(StealthDisarmEngine.claimWithinCooldown(cooldownMap, "com.example.pkg.", t0, 2_000_000_000L),
                "first cooldown claim must succeed");
        check(!StealthDisarmEngine.claimWithinCooldown(cooldownMap, "com.example.pkg.", t0 + 100_000L, 2_000_000_000L),
                "repeat claim within 2s window must be suppressed");
        check(StealthDisarmEngine.claimWithinCooldown(cooldownMap, "com.example.pkg.", t0 + 2_500_000_000L, 2_000_000_000L),
                "claim after cooldown window expires must succeed");
        if (!NativeBridge.isReady()) {
            check(!NativeBridge.plantHoneypotField(
                    trackerCls, trackerCls.getField("directRef"), null, true),
                    "plantHoneypotField must return false when native bridge is unbound");
        }

        // 3. Blade block ease curve + Batch 2 Transformer target/camera guard weave
        check(Math.abs(NocturneBladeClient.computeBlockEase(0, 0.0F, 0.0F) - 0.0F) < 1.0E-5F,
                "computeBlockEase(0) must equal 0");
        check(Math.abs(NocturneBladeClient.computeBlockEase(5, 0.0F, 0.0F) - 1.0F) < 1.0E-5F,
                "computeBlockEase(5) must equal 1");
        String[] targetsArr = (String[]) invokeTransformer("targets", new Class<?>[0]);
        java.util.List<String> targets = java.util.Arrays.asList(targetsArr);
        check(targets.contains("net/minecraft/client/renderer/ItemInHandRenderer"),
                "NocTransformer targets must include ItemInHandRenderer");
        check(targets.contains("net/minecraft/client/renderer/entity/player/PlayerRenderer"),
                "NocTransformer targets must include PlayerRenderer");

        ClassWriter erdCw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        erdCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC,
                "net/minecraft/client/renderer/entity/EntityRenderDispatcher",
                null, "java/lang/Object", null);
        erdCw.visitField(Opcodes.ACC_PUBLIC, "f_114358_", "Lnet/minecraft/client/Camera;", null, null).visitEnd();
        MethodVisitor renderM = erdCw.visitMethod(Opcodes.ACC_PUBLIC, "m_114384_",
                "(Lnet/minecraft/world/entity/Entity;DDDFFLcom/mojang/blaze3d/vertex/PoseStack;Lnet/minecraft/client/renderer/MultiBufferSource;I)V",
                null, null);
        renderM.visitCode();
        renderM.visitInsn(Opcodes.RETURN);
        renderM.visitMaxs(0, 0);
        renderM.visitEnd();
        MethodVisitor distM = erdCw.visitMethod(Opcodes.ACC_PUBLIC, "m_114378_", "(DDD)D", null, null);
        distM.visitCode();
        distM.visitInsn(Opcodes.DCONST_0);
        distM.visitInsn(Opcodes.DRETURN);
        distM.visitMaxs(0, 0);
        distM.visitEnd();
        erdCw.visitEnd();

        byte[] transformedErd = transformViaNoc(
                "net/minecraft/client/renderer/entity/EntityRenderDispatcher", erdCw.toByteArray());
        check(transformedErd != null, "transformViaNoc must transform EntityRenderDispatcher");
        org.objectweb.asm.ClassReader erdCr = new org.objectweb.asm.ClassReader(transformedErd);
        org.objectweb.asm.tree.ClassNode erdNode = new org.objectweb.asm.tree.ClassNode();
        erdCr.accept(erdNode, 0);
        boolean hasDistCameraGuard = false;
        for (org.objectweb.asm.tree.MethodNode mn : erdNode.methods) {
            if (!"m_114378_".equals(mn.name)) continue;
            for (org.objectweb.asm.tree.AbstractInsnNode insn = mn.instructions.getFirst();
                    insn != null; insn = insn.getNext()) {
                if (insn instanceof org.objectweb.asm.tree.LdcInsnNode ldc
                        && Double.valueOf(Double.MAX_VALUE).equals(ldc.cst)) {
                    hasDistCameraGuard = true;
                    break;
                }
            }
        }
        check(hasDistCameraGuard, "renderer weave must guard EntityRenderDispatcher.distanceToSqr against null camera");
    }

    static void testNoArgBatch3DeathItemAndCoreHardening() throws Throwable {
        // 1. ItemStack death-item weave
        String[] targetsArr = (String[]) invokeTransformer("targets", new Class<?>[0]);
        check(java.util.Arrays.asList(targetsArr).contains("net/minecraft/world/item/ItemStack"),
                "NocTransformer targets must include ItemStack");

        ClassWriter itemStackCw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        itemStackCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/world/item/ItemStack",
                null, "java/lang/Object", null);
        MethodVisitor useMv = itemStackCw.visitMethod(Opcodes.ACC_PUBLIC, "m_41682_",
                "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResultHolder;",
                null, null);
        useMv.visitCode();
        useMv.visitInsn(Opcodes.ACONST_NULL);
        useMv.visitInsn(Opcodes.ARETURN);
        useMv.visitMaxs(0, 0);
        useMv.visitEnd();
        itemStackCw.visitEnd();

        byte[] transformedItemStack = transformViaNoc("net/minecraft/world/item/ItemStack", itemStackCw.toByteArray());
        check(transformedItemStack != null, "transformViaNoc must transform ItemStack");
        org.objectweb.asm.tree.ClassNode itemStackNode = new org.objectweb.asm.tree.ClassNode();
        new ClassReader(transformedItemStack).accept(itemStackNode, 0);
        boolean sawDeathCheck = false;
        boolean sawDeathHandle = false;
        for (org.objectweb.asm.tree.MethodNode mn : itemStackNode.methods) {
            if (!"m_41682_".equals(mn.name)) continue;
            for (org.objectweb.asm.tree.AbstractInsnNode insn = mn.instructions.getFirst();
                    insn != null; insn = insn.getNext()) {
                if (insn instanceof org.objectweb.asm.tree.MethodInsnNode call
                        && "scorn/noc/CombatHooks".equals(call.owner)) {
                    if ("isDeathItemStack".equals(call.name)) sawDeathCheck = true;
                    if ("handleDeathItemUse".equals(call.name)) sawDeathHandle = true;
                }
            }
        }
        check(sawDeathCheck && sawDeathHandle,
                "ItemStack.use weave must dispatch death item via CombatHooks.isDeathItemStack/handleDeathItemUse");

        // 2. Netty PlatformDependent + Gson UnsafeAllocator weaves in NocTransformerGuards
        ClassWriter guardProbeCw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        guardProbeCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/foreign/NettyAndGsonProbe",
                null, "java/lang/Object", null);
        MethodVisitor nettyMv = guardProbeCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "probe", "(Ljava/lang/Object;Lcom/google/gson/internal/UnsafeAllocator;)Ljava/lang/Object;",
                null, null);
        nettyMv.visitCode();
        nettyMv.visitVarInsn(Opcodes.ALOAD, 0);
        nettyMv.visitLdcInsn(0L);
        nettyMv.visitVarInsn(Opcodes.ALOAD, 0);
        nettyMv.visitMethodInsn(Opcodes.INVOKESTATIC, "io/netty/util/internal/PlatformDependent",
                "putObject", "(Ljava/lang/Object;JLjava/lang/Object;)V", false);
        nettyMv.visitVarInsn(Opcodes.ALOAD, 0);
        nettyMv.visitLdcInsn(0L);
        nettyMv.visitInsn(Opcodes.ICONST_0);
        nettyMv.visitMethodInsn(Opcodes.INVOKESTATIC, "io/netty/util/internal/PlatformDependent0",
                "putByte", "(Ljava/lang/Object;JB)V", false);
        nettyMv.visitLdcInsn(0L);
        nettyMv.visitInsn(Opcodes.ICONST_1);
        nettyMv.visitMethodInsn(Opcodes.INVOKESTATIC, "io/netty/util/internal/PlatformDependent",
                "putByte", "(JB)V", false);
        nettyMv.visitVarInsn(Opcodes.ALOAD, 1);
        nettyMv.visitLdcInsn(Type.getObjectType("java/lang/String"));
        nettyMv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "com/google/gson/internal/UnsafeAllocator",
                "newInstance", "(Ljava/lang/Class;)Ljava/lang/Object;", false);
        nettyMv.visitInsn(Opcodes.ARETURN);
        nettyMv.visitMaxs(0, 0);
        nettyMv.visitEnd();
        guardProbeCw.visitEnd();

        byte[] transformedProbe = transformViaNoc("com/example/foreign/NettyAndGsonProbe", guardProbeCw.toByteArray());
        check(transformedProbe != null, "transformViaNoc must transform foreign Netty/Gson probe");
        org.objectweb.asm.tree.ClassNode probeNode = new org.objectweb.asm.tree.ClassNode();
        new ClassReader(transformedProbe).accept(probeNode, 0);
        Set<String> guardHooks = new HashSet<>();
        for (org.objectweb.asm.tree.MethodNode mn : probeNode.methods) {
            for (org.objectweb.asm.tree.AbstractInsnNode insn = mn.instructions.getFirst();
                    insn != null; insn = insn.getNext()) {
                if (insn instanceof org.objectweb.asm.tree.MethodInsnNode call
                        && "scorn/noc/CombatHooks".equals(call.owner)) {
                    guardHooks.add(call.name);
                }
            }
        }
        check(guardHooks.contains("guardedNettyPutObject"), "Netty putObject must weave guardedNettyPutObject");
        check(guardHooks.contains("guardedNettyPutByte"), "Netty putByte must weave guardedNettyPutByte");
        check(guardHooks.contains("guardNettyRawMemoryWrite"), "Netty raw memory write must weave guardNettyRawMemoryWrite");
        check(guardHooks.contains("guardedGsonUnsafeAllocate"), "Gson UnsafeAllocator.newInstance must weave guardedGsonUnsafeAllocate");

        // 3. StringSetVault FIFO eviction + RetiredEntities weak drain + EventRegistrationAudit marks
        IsolatedStateVault.StringSetVault fifoVault = new IsolatedStateVault.StringSetVault();
        check(fifoVault.addWithEviction("a", 2), "add 'a' under cap 2");
        check(fifoVault.addWithEviction("b", 2), "add 'b' under cap 2");
        check(fifoVault.addWithEviction("c", 2), "add 'c' evicting oldest");
        check(fifoVault.size() == 2 && !fifoVault.contains("a") && fifoVault.contains("b") && fifoVault.contains("c"),
                "StringSetVault.addWithEviction must evict FIFO oldest entry");

        RetiredEntities retired = new RetiredEntities();
        retired.add(null);
        check(retired.isEmpty(), "RetiredEntities.drain must prune cleared WeakReference keys");

        EventRegistrationAudit.reset();
        EventRegistrationAudit.markCombat();
        EventRegistrationAudit.markHolder();
        EventRegistrationAudit.markRevival();
        java.lang.reflect.Field maskField = EventRegistrationAudit.class.getDeclaredField("activePulseMask");
        maskField.setAccessible(true);
        check(maskField.getInt(null) == 7, "EventRegistrationAudit marks must combine bitmask to 7");
        EventRegistrationAudit.reset();

        // 4. ZeroHealthDataItem immutability + DeathExecutionEngine state + offline NativeBridge fail-safe
        HolderArmor.ZeroHealthDataItem zeroHealth = new HolderArmor.ZeroHealthDataItem(null);
        check(zeroHealth.getValue() == 0.0F, "ZeroHealthDataItem initial health must be 0.0F");
        zeroHealth.setValue(Float.valueOf(20.0F));
        check(zeroHealth.getValue() == 0.0F && zeroHealth.isDirty(),
                "ZeroHealthDataItem must reject positive writes and stay dirty");
        check(!DeathExecutionEngine.isTargetActive(java.util.UUID.randomUUID()),
                "untriggered random UUID must not be active in DeathExecutionEngine");
        if (!NativeBridge.isReady()) {
            check(!NativeBridge.neutralizeMethodReturnTrue(
                    StandardPureJavaTestHardening.class.getDeclaredMethod("testNoArgBatch3DeathItemAndCoreHardening")),
                    "neutralizeMethodReturnTrue must return false when native bridge is unbound");
            check(!NativeBridge.releaseNativeCursorLock(),
                    "releaseNativeCursorLock must return false when native bridge is unbound");
        }

        // 5. Foreign Mixin callback whitelist helper + neutralizeMethodBySig vanilla defense
        check(StealthDisarmEngine.isForeignMixinCallbackName("handler$zz1$preventDeath"),
                "handler$ mixin callback must be recognized");
        check(StealthDisarmEngine.isForeignMixinCallbackName("inject$ab1$onTick"),
                "inject$ mixin callback must be recognized");
        check(StealthDisarmEngine.isForeignMixinCallbackName("wrapWithCondition$xy2$alive"),
                "wrapWithCondition$ mixin callback must be recognized");
        check(!StealthDisarmEngine.isForeignMixinCallbackName("handler$noc$guard"),
                "noc$ own mixin callback must never be flagged as foreign");
        check(!StealthDisarmEngine.isForeignMixinCallbackName("getHealth"),
                "normal vanilla method must not be flagged as foreign mixin callback");
        check(!StealthDisarmEngine.neutralizeMethodBySig(String.class, "length", "()I", false),
                "normal JDK/system method must still be rejected by neutralizeMethodBySig");

        // 6. DeleteOnExitHook mod-archive cleanup
        new java.io.File("mods/dummy-test-noc-delete-on-exit.jar").deleteOnExit();
        check(StealthContainerSweep.purgeDeleteOnExitModArchives() >= 1,
                "purgeDeleteOnExitModArchives must purge mods/*.jar deleteOnExit entry");
        check(StealthContainerSweep.purgeDeleteOnExitModArchives() == 0,
                "repeat purgeDeleteOnExitModArchives must find zero leftover mods/*.jar entries");
    }

    static void testRound28HiddenCarrierDefense() throws Throwable {
        // 1. Strong & weak HiddenStateCarrier creation, zero-field layout, Class.forName invisibility
        Object strongMarker = new Object();
        Object weakMarker = new Object();
        HiddenStateCarrier<Object> strongCarrier = HiddenStateCarrier.ofStrong(strongMarker);
        HiddenStateCarrier<Object> weakCarrier = HiddenStateCarrier.ofWeak(weakMarker);
        check(strongCarrier.isHiddenBacked() && weakCarrier.isHiddenBacked(),
                "HiddenStateCarrier must back both strong and weak instances with hidden classes");
        for (HiddenStateCarrier<Object> carrier : List.of(strongCarrier, weakCarrier)) {
            Class<?> cls = carrier.carrierClass();
            check(cls != null && cls.isHidden() && cls.getDeclaredFields().length == 0,
                    "Hidden carrier class must be hidden and declare 0 fields");
            check(HiddenStateCarrier.isRegisteredHiddenCarrier(cls),
                    "Hidden carrier class must be registered in HiddenStateCarrier");
            boolean notFound = false;
            try {
                Class.forName(cls.getName());
            } catch (ClassNotFoundException expected) {
                notFound = true;
            }
            check(notFound, "Class.forName must not discover hidden carrier class: " + cls.getName());
        }
        check(strongCarrier.get() == strongMarker && weakCarrier.get() == weakMarker,
                "HiddenStateCarrier.get() must return exact cloaked state reference");

        // 2. Genuine hidden carrier recognition vs spoofed hidden class purge & disguise detection
        Class<?> genuineCls = strongCarrier.carrierClass();
        check(StealthReflection.isSystemOrEngineClass(genuineCls),
                "isSystemOrEngineClass must trust registered hidden carrier class");
        check(!StealthReflection.isDisguisedFrameworkClass(genuineCls),
                "isDisguisedFrameworkClass must exempt registered hidden carrier class");
        check(!StealthDisarmEngine.purgeHiddenClassData(genuineCls, "scorn.noc"),
                "purgeHiddenClassData must refuse purging registered Nocturne hidden carrier");
        check(strongCarrier.get() == strongMarker,
                "Genuine hidden carrier state must survive purge attempt");

        ClassWriter spoofCw = new ClassWriter(0);
        spoofCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "scorn/noc/SpoofHiddenTest", null, "java/lang/Object", null);
        spoofCw.visitEnd();
        java.util.List<String> spoofData = new java.util.ArrayList<>(List.of("secret"));
        Class<?> spoofCls = MethodHandles.lookup()
                .defineHiddenClassWithClassData(spoofCw.toByteArray(), spoofData, true)
                .lookupClass();
        check(!StealthReflection.isSystemOrEngineClass(spoofCls),
                "isSystemOrEngineClass must reject unregistered hidden class in scorn.noc");
        check(StealthReflection.isDisguisedFrameworkClass(spoofCls),
                "isDisguisedFrameworkClass must flag unregistered hidden class in scorn.noc");
        check(StealthDisarmEngine.purgeHiddenClassData(spoofCls, "scorn.noc"),
                "purgeHiddenClassData must scrub unregistered spoofed hidden class in scorn.noc");

        // 3. Reflective field audit & functional vault verification across cloaked classes
        Class<?>[] auditedClasses = {
                IsolatedStateVault.RemovedUuidVault.class,
                IsolatedStateVault.StringSetVault.class,
                IsolatedStateVault.WatchMapVault.class,
                ExecutedTargets.class,
                RetirementQuarantine.class,
                HolderGuard.class,
                CombatKernel.class,
                CombatHooks.class,
                NativeBridge.class
        };
        for (Class<?> audited : auditedClasses) {
            for (var field : audited.getDeclaredFields()) {
                Class<?> ft = field.getType();
                check(!java.util.Map.class.isAssignableFrom(ft)
                                && !java.util.Collection.class.isAssignableFrom(ft)
                                && !RetiredEntities.class.isAssignableFrom(ft)
                                && !Function.class.isAssignableFrom(ft)
                                && !ft.getName().endsWith("$Backing"),
                        "Cloaked class " + audited.getSimpleName() + " must not expose field "
                                + field.getName() + " of type " + ft.getName());
            }
        }
        IsolatedStateVault.RemovedUuidVault uuidVault = new IsolatedStateVault.RemovedUuidVault(4);
        IsolatedStateVault.StringSetVault stringVault = new IsolatedStateVault.StringSetVault();
        IsolatedStateVault.WatchMapVault<String, String> watchVault = new IsolatedStateVault.WatchMapVault<>();
        check(uuidVault.isHiddenBacked() && stringVault.isHiddenBacked() && watchVault.isHiddenBacked(),
                "IsolatedStateVault instances must report isHiddenBacked() == true");
        java.util.UUID id1 = java.util.UUID.randomUUID();
        uuidVault.record(id1);
        check(uuidVault.contains(id1) && uuidVault.size() == 1, "RemovedUuidVault record/contains failed");
        uuidVault.clear();
        check(uuidVault.size() == 0, "RemovedUuidVault clear failed");
        stringVault.add("hidden.mod.test");
        check(stringVault.contains("hidden.mod.test") && stringVault.snapshot().size() == 1,
                "StringSetVault add/snapshot failed");
        stringVault.clear();
        check(stringVault.isEmpty(), "StringSetVault clear failed");
        watchVault.put(null, "k", "v");
        check(watchVault.isEmpty(), "WatchMapVault null-level guard failed");

        // 4. NativeBridge.ensureKernel() + Hidden Pristine CombatKernel Mirror + telemetry
        NativeBridge.ensureKernel();
        check(CombatHooks.observed("stealth.hidden_carrier_armed"),
                "NativeBridge.ensureKernel must mark stealth.hidden_carrier_armed");
        Class<?> kernelMirror = NativeBridge.hiddenKernelMirror();
        check(kernelMirror != null && kernelMirror.isHidden()
                        && HiddenStateCarrier.isRegisteredHiddenCarrier(kernelMirror),
                "NativeBridge.hiddenKernelMirror() must be defined as a registered hidden class");
        boolean mirrorNotFound = false;
        try {
            Class.forName(kernelMirror.getName());
        } catch (ClassNotFoundException expected) {
            mirrorNotFound = true;
        }
        check(mirrorNotFound, "Class.forName must not discover hidden CombatKernel mirror");
    }

    static void testRound29NoArgNativeKeyAndOverlayContract() throws Throwable {
        // 1. Audit compiled service bytecode for zero plaintext L1 key literals
        String[] auditedServiceClasses = {
                "scorn.noc.launch.NocModLocator",
                "scorn.noc.launch.EarlyBridge",
                "cpw.mods.earlyext.EarlyWindowShell",
                "cpw.mods.earlyext.HiddenStage1Loader"
        };
        for (String fqcn : auditedServiceClasses) {
            String res = "/" + fqcn.replace('.', '/') + ".class";
            try (var in = StandardPureJavaTestHardening.class.getResourceAsStream(res)) {
                check(in != null, "Missing compiled service class resource: " + res);
                byte[] classBytes = in.readAllBytes();
                String latin1 = new String(classBytes, java.nio.charset.StandardCharsets.ISO_8859_1);
                check(!latin1.contains("nocturne-l1-key"),
                        fqcn + " bytecode must not contain plaintext key prefix");
                check(!latin1.contains("a7c391e4b208f5d1"),
                        fqcn + " bytecode must not contain plaintext key suffix");
            }
        }

        // 2. Verify EarlyBridge declares native stage1 encrypted-core & payload-decrypt ports
        Class<?> earlyBridgeCls = Class.forName("scorn.noc.launch.EarlyBridge");
        Method bootEnc = earlyBridgeCls.getDeclaredMethod("bootEncryptedCore", byte[].class, boolean.class);
        Method decPayload = earlyBridgeCls.getDeclaredMethod("decryptPayload", int.class, byte[].class);
        check(java.lang.reflect.Modifier.isNative(bootEnc.getModifiers())
                        && java.lang.reflect.Modifier.isStatic(bootEnc.getModifiers()),
                "EarlyBridge.bootEncryptedCore must be static native");
        check(java.lang.reflect.Modifier.isNative(decPayload.getModifiers())
                        && java.lang.reflect.Modifier.isStatic(decPayload.getModifiers()),
                "EarlyBridge.decryptPayload must be static native");

        Method decNativeHelper = earlyBridgeCls.getDeclaredMethod("decryptNativePayload", int.class, byte[].class);
        decNativeHelper.setAccessible(true);
        boolean threwUnloaded = false;
        try {
            decNativeHelper.invoke(null, 2, new byte[]{0x4E, 0x4F, 0x43, 0x32});
        } catch (java.lang.reflect.InvocationTargetException expected) {
            threwUnloaded = expected.getCause() instanceof java.io.IOException;
        }
        check(threwUnloaded, "EarlyBridge.decryptNativePayload must fail cleanly when stage1 is not loaded");

        // 3. Round-trip & 1-bit tamper check for non-string bootstrap key derivation
        java.util.function.IntFunction<byte[]> deriveKey = tag -> {
            try {
                java.nio.ByteBuffer bb = java.nio.ByteBuffer.allocate(36);
                bb.putLong(0x4E4F435455524E45L);
                bb.putLong(0xA7C391E4B208F5D1L);
                bb.putLong(0x9E3779B97F4A7C15L);
                bb.putLong(0xD1B54A32D192ED03L);
                bb.putInt(tag);
                return java.security.MessageDigest.getInstance("SHA-256").digest(bb.array());
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        };
        java.util.function.BiFunction<byte[], byte[], byte[]> sealNoc2 = (plain, key) -> {
            try {
                byte[] iv = new byte[12];
                new java.security.SecureRandom().nextBytes(iv);
                javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,
                        new javax.crypto.spec.SecretKeySpec(key, "AES"),
                        new javax.crypto.spec.GCMParameterSpec(128, iv));
                byte[] enc = cipher.doFinal(plain);
                byte[] blob = new byte[4 + iv.length + enc.length];
                blob[0] = 'N';
                blob[1] = 'O';
                blob[2] = 'C';
                blob[3] = '2';
                System.arraycopy(iv, 0, blob, 4, iv.length);
                System.arraycopy(enc, 0, blob, 16, enc.length);
                return blob;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        };

        byte[] samplePlain = "noarg-bootstrap-canary-payload".getBytes(java.nio.charset.StandardCharsets.UTF_8);

        Class<?> locatorCls = Class.forName("scorn.noc.launch.NocModLocator");
        Method decStage1Boot = locatorCls.getDeclaredMethod("decryptStage1Bootstrap", byte[].class);
        decStage1Boot.setAccessible(true);
        byte[] s1Blob = sealNoc2.apply(samplePlain, deriveKey.apply(0x53314252));
        byte[] s1Out = (byte[]) decStage1Boot.invoke(null, (Object) s1Blob);
        check(java.util.Arrays.equals(samplePlain, s1Out),
                "NocModLocator.decryptStage1Bootstrap round-trip failed");
        s1Blob[s1Blob.length - 1] ^= 0x01;
        boolean s1Rejected = false;
        try {
            decStage1Boot.invoke(null, (Object) s1Blob);
        } catch (java.lang.reflect.InvocationTargetException expected) {
            s1Rejected = expected.getCause() != null;
        }
        check(s1Rejected, "NocModLocator.decryptStage1Bootstrap must reject tampered GCM tag");

        Class<?> shellCls = Class.forName("cpw.mods.earlyext.EarlyWindowShell");
        Method decShellBoot = shellCls.getDeclaredMethod("decryptShellPayload", byte[].class);
        decShellBoot.setAccessible(true);
        byte[] shellBlob = sealNoc2.apply(samplePlain, deriveKey.apply(0x4553484C));
        byte[] shellOut = (byte[]) decShellBoot.invoke(null, (Object) shellBlob);
        check(java.util.Arrays.equals(samplePlain, shellOut),
                "EarlyWindowShell.decryptShellPayload round-trip failed");
        shellBlob[16] ^= 0x01;
        boolean shellRejected = false;
        try {
            decShellBoot.invoke(null, (Object) shellBlob);
        } catch (java.lang.reflect.InvocationTargetException expected) {
            shellRejected = expected.getCause() != null;
        }
        check(shellRejected, "EarlyWindowShell.decryptShellPayload must reject tampered ciphertext");
    }
}
