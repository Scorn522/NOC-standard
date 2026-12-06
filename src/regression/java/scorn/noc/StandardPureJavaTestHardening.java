package scorn.noc;

import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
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

        // 10-12. Standard non-ready NativeBridge + SelfTestTarget & subsystemSummary contracts
        check(!NativeBridge.isReady(),
                "NativeBridge.isReady() must remain false on Standard edition");
        check(CoreIntegrity.SelfTestTarget.verify(),
                "SelfTestTarget.verify() must succeed in Standard pure-Java mode");
        String selfTestReport = CoreIntegrity.SelfTestTarget.report();
        check(selfTestReport.contains("probes="),
                "SelfTestTarget.report() must include probes count");
        String subsystems = CoreIntegrity.subsystemSummary();
        check(subsystems.contains("patchLedger=") && subsystems.contains("topologyRebuilds=")
                        && subsystems.contains("cflhCanary=") && subsystems.contains("asmSelfTest=true"),
                "subsystemSummary must report patchLedger, topologyRebuilds, cflhCanary, and asmSelfTest=true");
        String integrityReport = CoreIntegrity.snapshot().report();
        check(integrityReport.contains("subsystems="),
                "CoreIntegrity.snapshot().report() must embed subsystems telemetry");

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

        if (NativeBridge.isStandardEdition()) {
            var unsafeField = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe");
            unsafeField.setAccessible(true);
            Object unsafe = unsafeField.get(null);
            long allocPtr = (long) unsafe.getClass().getMethod("allocateMemory", long.class).invoke(unsafe, 8L);
            try {
                unsafe.getClass().getMethod("putByte", long.class, byte.class).invoke(unsafe, allocPtr, (byte) 1);
                check(StandardNativeShield.clearOffHeapFlagByteIfPrivateRw(allocPtr),
                        "clearOffHeapFlagByteIfPrivateRw must reset byte 1 -> 0 on private RW allocation");
                byte clearedByte = (byte) unsafe.getClass().getMethod("getByte", long.class).invoke(unsafe, allocPtr);
                check(clearedByte == 0, "off-heap flag byte must now be 0");
                check(!StandardNativeShield.clearOffHeapFlagByteIfPrivateRw(allocPtr),
                        "second call on cleared off-heap byte must return false");
                check(!StandardNativeShield.clearOffHeapFlagByteIfPrivateRw(0L),
                        "null off-heap pointer must safely return false");
            } finally {
                unsafe.getClass().getMethod("freeMemory", long.class).invoke(unsafe, allocPtr);
            }
            int textMismatches = StandardNativeShield.auditJvmAndInstrumentTextMismatches();
            check(textMismatches == 0,
                    "clean Corretto 17 jvm.dll and instrument.dll .text+.reloc audit must have 0 mismatches, got "
                            + textMismatches);
            check(StandardNativeShield.summary().contains("textHeals="),
                    "StandardNativeShield.summary must report textHeals");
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

    static void testRound6SuperUpgrade() throws Throwable {
        // 1. KlassShadow cache containers must be plain LinkedHashMap (no anonymous subclasses)
        var shellCacheField = KlassShadow.class.getDeclaredField("SHELL_CACHE");
        shellCacheField.setAccessible(true);
        var stubCacheField = KlassShadow.class.getDeclaredField("EXACT_STUB_CACHE");
        stubCacheField.setAccessible(true);
        check(shellCacheField.get(null).getClass() == java.util.LinkedHashMap.class,
                "KlassShadow.SHELL_CACHE must be exact java.util.LinkedHashMap");
        check(stubCacheField.get(null).getClass() == java.util.LinkedHashMap.class,
                "KlassShadow.EXACT_STUB_CACHE must be exact java.util.LinkedHashMap");

        // 2. NocturneConfigScreenHost must extend Object cleanly
        check(NocturneConfigScreenHost.class.getSuperclass() == Object.class,
                "NocturneConfigScreenHost must extend java.lang.Object");

        // 3. Pure-Java KlassShadow & ConstantPool unlock on standard
        if (NativeBridge.isStandardEdition() && !NativeBridge.isReady()) {
            check(KlassShadow.implLookup() != null,
                    "KlassShadow.implLookup must resolve via pureJavaImplLookup on standard");
            check(StealthReflection.ensureConstantPoolAccess(),
                    "StealthReflection.ensureConstantPoolAccess must succeed on standard");

            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
            String internal = "com/example/shadowtest/ResistantDummy";
            cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internal, null, "java/lang/Object", null);
            cw.visitField(Opcodes.ACC_PUBLIC, "ticks", "I", null, null).visitEnd();
            MethodVisitor ctor = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
            ctor.visitCode();
            ctor.visitVarInsn(Opcodes.ALOAD, 0);
            ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
            ctor.visitInsn(Opcodes.RETURN);
            ctor.visitMaxs(0, 0);
            ctor.visitEnd();

            MethodVisitor tickMv = cw.visitMethod(Opcodes.ACC_PUBLIC, "tick", "()V", null, null);
            tickMv.visitCode();
            tickMv.visitVarInsn(Opcodes.ALOAD, 0);
            tickMv.visitInsn(Opcodes.DUP);
            tickMv.visitFieldInsn(Opcodes.GETFIELD, internal, "ticks", "I");
            tickMv.visitInsn(Opcodes.ICONST_1);
            tickMv.visitInsn(Opcodes.IADD);
            tickMv.visitFieldInsn(Opcodes.PUTFIELD, internal, "ticks", "I");
            tickMv.visitInsn(Opcodes.RETURN);
            tickMv.visitMaxs(0, 0);
            tickMv.visitEnd();

            MethodVisitor aliveMv = cw.visitMethod(Opcodes.ACC_PUBLIC, "isAlive", "()Z", null, null);
            aliveMv.visitCode();
            aliveMv.visitInsn(Opcodes.ICONST_1);
            aliveMv.visitInsn(Opcodes.IRETURN);
            aliveMv.visitMaxs(0, 0);
            aliveMv.visitEnd();

            MethodVisitor removedMv = cw.visitMethod(Opcodes.ACC_PUBLIC, "isRemoved", "()Z", null, null);
            removedMv.visitCode();
            removedMv.visitInsn(Opcodes.ICONST_0);
            removedMv.visitInsn(Opcodes.IRETURN);
            removedMv.visitMaxs(0, 0);
            removedMv.visitEnd();

            MethodVisitor healthMv = cw.visitMethod(Opcodes.ACC_PUBLIC, "getHealth", "()F", null, null);
            healthMv.visitCode();
            healthMv.visitLdcInsn(999.0F);
            healthMv.visitInsn(Opcodes.FRETURN);
            healthMv.visitMaxs(0, 0);
            healthMv.visitEnd();

            MethodVisitor idMv = cw.visitMethod(Opcodes.ACC_PUBLIC, "getId", "()I", null, null);
            idMv.visitCode();
            idMv.visitIntInsn(Opcodes.BIPUSH, 42);
            idMv.visitInsn(Opcodes.IRETURN);
            idMv.visitMaxs(0, 0);
            idMv.visitEnd();
            cw.visitEnd();

            Class<?> dummyCls = defineBytes("com.example.shadowtest.ResistantDummy", cw.toByteArray());
            Object inst = dummyCls.getDeclaredConstructor().newInstance();
            check(Boolean.TRUE.equals(dummyCls.getMethod("isAlive").invoke(inst)),
                    "precondition: ResistantDummy.isAlive == true");
            check(KlassShadow.shadowInstance(inst),
                    "pure-Java KlassShadow.shadowInstance must succeed on standard");
            check(inst.getClass().isHidden() && inst.getClass().getName().contains("NocShadowShell"),
                    "shadowed instance class must become NocShadowShell, got: " + inst.getClass().getName());
            dummyCls.getMethod("tick").invoke(inst);
            check(dummyCls.getField("ticks").getInt(inst) == 0,
                    "shadowed tick() must be stubbed to no-op");
            check(Boolean.FALSE.equals(dummyCls.getMethod("isAlive").invoke(inst)),
                    "shadowed isAlive() must return false");
            check(Boolean.TRUE.equals(dummyCls.getMethod("isRemoved").invoke(inst)),
                    "shadowed isRemoved() must return true");
            check(Float.compare((Float) dummyCls.getMethod("getHealth").invoke(inst), 0.0F) == 0,
                    "shadowed getHealth() must return 0.0F");
            check(Integer.valueOf(42).equals(dummyCls.getMethod("getId").invoke(inst)),
                    "preserved getId() must still return 42");
        }

        // 4. StandardNativeShield disk path resolution, snap-heal, overlay guard, & clean PE audit
        if (StandardNativeShield.isWindows64()) {
            StandardNativeShield.initialize();
            if (StandardNativeShield.isLwjglWinReady()) {
                long k32 = org.lwjgl.system.windows.WinBase.GetModuleHandle("kernel32.dll");
                java.nio.file.Path k32Path = StandardNativeShield.resolveLoadedModuleDiskPath(k32);
                check(k32Path != null && java.nio.file.Files.isRegularFile(k32Path)
                                && "kernel32.dll".equalsIgnoreCase(k32Path.getFileName().toString()),
                        "resolveLoadedModuleDiskPath must resolve kernel32.dll path, got: " + k32Path);
            }
            check(StandardNativeShield.snapHealCachedJvmSpans() >= 0,
                    "snapHealCachedJvmSpans must return non-negative count");
            check(StandardNativeShield.sweepRogueProcessWindows(0L, true) == 0,
                    "sweepRogueProcessWindows(0L, true) must safely return 0");
            check(StandardNativeShield.auditJvmAndInstrumentTextMismatches() == 0,
                    "clean unmodified JVM must report 0 text/rdata mismatches");
        }

        // 5. NocStandardPlugin op == 7 must abort early on repeated UnmodifiableClassException
        Class<?> pluginCls = Class.forName("scorn.noc.launch.NocStandardPlugin");
        Method rtOp = pluginCls.getDeclaredMethod(
                "handleStandardRuntimeOp", java.lang.instrument.Instrumentation.class, Object[].class);
        rtOp.setAccessible(true);
        Class<?>[] fakeLoaded = new Class<?>[]{
                CoreIntegrity.class,
                net.minecraft.world.entity.Entity.class,
                net.minecraft.world.entity.LivingEntity.class,
                net.minecraft.world.entity.player.Player.class,
                net.minecraft.server.level.ServerPlayer.class,
                net.minecraft.server.level.ServerLevel.class,
                net.minecraft.world.level.Level.class,
                net.minecraft.world.entity.player.Inventory.class,
                net.minecraft.network.syncher.SynchedEntityData.class,
                net.minecraft.server.MinecraftServer.class
        };
        AtomicInteger retransformCalls = new AtomicInteger();
        java.lang.instrument.Instrumentation uceInst = (java.lang.instrument.Instrumentation)
                java.lang.reflect.Proxy.newProxyInstance(
                        pluginCls.getClassLoader(),
                        new Class<?>[]{java.lang.instrument.Instrumentation.class},
                        (proxy, method, mArgs) -> {
                            switch (method.getName()) {
                                case "isRetransformClassesSupported":
                                case "isModifiableClass":
                                case "removeTransformer":
                                    return Boolean.TRUE;
                                case "getAllLoadedClasses":
                                    return fakeLoaded;
                                case "retransformClasses":
                                    retransformCalls.incrementAndGet();
                                    throw new java.lang.instrument.UnmodifiableClassException("blocked");
                                default:
                                    return null;
                            }
                        });
        int op7Res = (Integer) rtOp.invoke(null, uceInst, new Object[]{7});
        check(op7Res == 0 && retransformCalls.get() <= 3,
                "op==7 must abort early on UnmodifiableClassException, calls=" + retransformCalls.get());
    }

    static void testRound7GuardHardening() throws Throwable {
        // 1. Netty PlatformDependent weave & runtime block on object header
        String nettyInt = "com/example/nettybypass/NettyEscape";
        ClassWriter nettyCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        nettyCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, nettyInt, null, "java/lang/Object", null);
        MethodVisitor nPutObj = nettyCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "putObj", "(Ljava/lang/Object;JLjava/lang/Object;)V", null, null);
        nPutObj.visitCode();
        nPutObj.visitVarInsn(Opcodes.ALOAD, 0);
        nPutObj.visitVarInsn(Opcodes.LLOAD, 1);
        nPutObj.visitVarInsn(Opcodes.ALOAD, 3);
        nPutObj.visitMethodInsn(Opcodes.INVOKESTATIC, "io/netty/util/internal/PlatformDependent",
                "putObject", "(Ljava/lang/Object;JLjava/lang/Object;)V", false);
        nPutObj.visitInsn(Opcodes.RETURN);
        nPutObj.visitMaxs(0, 0);
        nPutObj.visitEnd();

        MethodVisitor nPutByte = nettyCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "putByteObj", "(Ljava/lang/Object;JB)V", null, null);
        nPutByte.visitCode();
        nPutByte.visitVarInsn(Opcodes.ALOAD, 0);
        nPutByte.visitVarInsn(Opcodes.LLOAD, 1);
        nPutByte.visitVarInsn(Opcodes.ILOAD, 3);
        nPutByte.visitMethodInsn(Opcodes.INVOKESTATIC, "io/netty/util/internal/PlatformDependent",
                "putByte", "(Ljava/lang/Object;JB)V", false);
        nPutByte.visitInsn(Opcodes.RETURN);
        nPutByte.visitMaxs(0, 0);
        nPutByte.visitEnd();

        MethodVisitor nPutRaw = nettyCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "putRawInt", "(JI)V", null, null);
        nPutRaw.visitCode();
        nPutRaw.visitVarInsn(Opcodes.LLOAD, 0);
        nPutRaw.visitVarInsn(Opcodes.ILOAD, 2);
        nPutRaw.visitMethodInsn(Opcodes.INVOKESTATIC, "io/netty/util/internal/PlatformDependent",
                "putInt", "(JI)V", false);
        nPutRaw.visitInsn(Opcodes.RETURN);
        nPutRaw.visitMaxs(0, 0);
        nPutRaw.visitEnd();
        nettyCw.visitEnd();

        byte[] wovenNetty = transformViaNoc(nettyInt, nettyCw.toByteArray());
        check(collectCalls(wovenNetty, "putObj", "(Ljava/lang/Object;JLjava/lang/Object;)V")
                        .contains("scorn/noc/CombatHooks.guardedNettyPutObject(Ljava/lang/Object;JLjava/lang/Object;)V"),
                "PlatformDependent.putObject must be rewritten to guardedNettyPutObject");
        check(collectCalls(wovenNetty, "putByteObj", "(Ljava/lang/Object;JB)V")
                        .contains("scorn/noc/CombatHooks.guardedNettyPutByte(Ljava/lang/Object;JB)V"),
                "PlatformDependent.putByte must be rewritten to guardedNettyPutByte");
        check(collectCalls(wovenNetty, "putRawInt", "(JI)V")
                        .contains("scorn/noc/CombatHooks.guardNettyRawMemoryWrite()V"),
                "PlatformDependent.putInt must be prefixed with guardNettyRawMemoryWrite");

        Class<?> nettyCls = defineBytes("com.example.nettybypass.NettyEscape", wovenNetty);
        Object dummyObj = new java.util.ArrayList<>();
        nettyCls.getMethod("putByteObj", Object.class, long.class, byte.class)
                .invoke(null, dummyObj, 8L, (byte) 0x7F);
        check(dummyObj.getClass() == java.util.ArrayList.class,
                "Netty putByte at offset 8 must not corrupt object Klass*");

        // 2. Gson UnsafeAllocator & ReflectionHelper weave + runtime block
        String gsonInt = "com/example/gsonbypass/GsonEscape";
        ClassWriter gsonCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        gsonCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, gsonInt, null, "java/lang/Object", null);
        MethodVisitor gAlloc = gsonCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "alloc", "(Lcom/google/gson/internal/UnsafeAllocator;Ljava/lang/Class;)Ljava/lang/Object;",
                null, new String[]{"java/lang/Exception"});
        gAlloc.visitCode();
        gAlloc.visitVarInsn(Opcodes.ALOAD, 0);
        gAlloc.visitVarInsn(Opcodes.ALOAD, 1);
        gAlloc.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "com/google/gson/internal/UnsafeAllocator",
                "newInstance", "(Ljava/lang/Class;)Ljava/lang/Object;", false);
        gAlloc.visitInsn(Opcodes.ARETURN);
        gAlloc.visitMaxs(0, 0);
        gAlloc.visitEnd();

        MethodVisitor gAcc = gsonCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "open", "(Ljava/lang/reflect/AccessibleObject;)V", null, null);
        gAcc.visitCode();
        gAcc.visitVarInsn(Opcodes.ALOAD, 0);
        gAcc.visitMethodInsn(Opcodes.INVOKESTATIC, "com/google/gson/internal/reflect/ReflectionHelper",
                "makeAccessible", "(Ljava/lang/reflect/AccessibleObject;)V", false);
        gAcc.visitInsn(Opcodes.RETURN);
        gAcc.visitMaxs(0, 0);
        gAcc.visitEnd();
        gsonCw.visitEnd();

        byte[] wovenGson = transformViaNoc(gsonInt, gsonCw.toByteArray());
        check(collectCalls(wovenGson, "alloc", "(Lcom/google/gson/internal/UnsafeAllocator;Ljava/lang/Class;)Ljava/lang/Object;")
                        .contains("scorn/noc/CombatHooks.guardedGsonUnsafeAllocate(Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/Object;"),
                "Gson UnsafeAllocator.newInstance must be rewritten to guardedGsonUnsafeAllocate");
        check(collectCalls(wovenGson, "open", "(Ljava/lang/reflect/AccessibleObject;)V")
                        .contains("scorn/noc/CombatHooks.guardProtectedAccessibleObject(Ljava/lang/reflect/AccessibleObject;)V"),
                "Gson ReflectionHelper.makeAccessible must be prefixed with guardProtectedAccessibleObject");

        boolean allocBlocked = false;
        try {
            CombatHooks.guardedGsonUnsafeAllocate(com.google.gson.internal.UnsafeAllocator.INSTANCE, CombatHooks.class);
        } catch (InstantiationException expected) {
            allocBlocked = true;
        }
        check(allocBlocked, "guardedGsonUnsafeAllocate targeting CombatHooks must throw InstantiationException");

        java.lang.reflect.Field hooksField = CombatHooks.class.getDeclaredField("OBSERVED");
        expectSecurityBlock(() -> CombatHooks.guardProtectedAccessibleObject(hooksField),
                "guardProtectedAccessibleObject targeting CombatHooks field must throw SecurityException");

        // 3. JNA & LWJGL User32 weave checks
        String nativeInt = "com/example/jnabypass/NativeEscape";
        ClassWriter nativeCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        nativeCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, nativeInt, null, "java/lang/Object", null);
        MethodVisitor jnaLoad = nativeCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "loadJna", "(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;", null, null);
        jnaLoad.visitCode();
        jnaLoad.visitVarInsn(Opcodes.ALOAD, 0);
        jnaLoad.visitVarInsn(Opcodes.ALOAD, 1);
        jnaLoad.visitMethodInsn(Opcodes.INVOKESTATIC, "com/sun/jna/Native",
                "load", "(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;", false);
        jnaLoad.visitInsn(Opcodes.ARETURN);
        jnaLoad.visitMaxs(0, 0);
        jnaLoad.visitEnd();

        MethodVisitor jnaPtr = nativeCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "writePtr", "(Lcom/sun/jna/Pointer;JI)V", null, null);
        jnaPtr.visitCode();
        jnaPtr.visitVarInsn(Opcodes.ALOAD, 0);
        jnaPtr.visitVarInsn(Opcodes.LLOAD, 1);
        jnaPtr.visitVarInsn(Opcodes.ILOAD, 3);
        jnaPtr.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "com/sun/jna/Pointer",
                "setInt", "(JI)V", false);
        jnaPtr.visitInsn(Opcodes.RETURN);
        jnaPtr.visitMaxs(0, 0);
        jnaPtr.visitEnd();

        MethodVisitor u32Hide = nativeCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "hideWin", "(JI)Z", null, null);
        u32Hide.visitCode();
        u32Hide.visitVarInsn(Opcodes.LLOAD, 0);
        u32Hide.visitVarInsn(Opcodes.ILOAD, 2);
        u32Hide.visitMethodInsn(Opcodes.INVOKESTATIC, "org/lwjgl/system/windows/User32",
                "ShowWindow", "(JI)Z", false);
        u32Hide.visitInsn(Opcodes.IRETURN);
        u32Hide.visitMaxs(0, 0);
        u32Hide.visitEnd();
        nativeCw.visitEnd();

        byte[] wovenNative = transformViaNoc(nativeInt, nativeCw.toByteArray());
        check(collectCalls(wovenNative, "loadJna", "(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;")
                        .contains("scorn/noc/CombatHooks.guardNativeLibraryLoad(Ljava/lang/String;)V"),
                "Native.load(String, Class) must be prefixed with guardNativeLibraryLoad");
        check(collectCalls(wovenNative, "writePtr", "(Lcom/sun/jna/Pointer;JI)V")
                        .contains("scorn/noc/CombatHooks.guardLwjglMemoryWrite()V"),
                "JNA Pointer.setInt must be prefixed with guardLwjglMemoryWrite");
        check(collectCalls(wovenNative, "hideWin", "(JI)Z")
                        .contains("scorn/noc/CombatHooks.guardLwjglNativeEscape(Ljava/lang/String;)V"),
                "User32.ShowWindow must be prefixed with guardLwjglNativeEscape");

        // 4. Expanded core singleton Klass* pin labels must survive 140 transient pins
        if (StandardNativeShield.isWindows64() && StandardNativeShield.isLwjglWinReady()) {
            Method isCoreLabel = StandardNativeShield.class.getDeclaredMethod("isCoreSingletonLabel", String.class);
            isCoreLabel.setAccessible(true);
            for (String lbl : new String[]{
                    "mouse_handler", "keyboard_handler", "window",
                    "minecraft_server", "server_level", "server_entity_tick_list", "server_chunk_map"}) {
                check(Boolean.TRUE.equals(isCoreLabel.invoke(null, lbl)),
                        "isCoreSingletonLabel must include " + lbl);
            }
        }
    }

    static void testRound8ExecutionAndBlockingFixes() throws Throwable {
        // 1. EntitySlots.State.toString() human-readable formatting
        EntitySlots.State st = new EntitySlots.State(true, false, true, false, true);
        String stStr = st.toString();
        check(stStr.contains("id=true") && stStr.contains("uuid=false")
                        && stStr.contains("ticking=true") && stStr.contains("tracking=false")
                        && stStr.contains("section=true"),
                "EntitySlots.State.toString() must format slot booleans: " + stStr);

        // 2. ItemStack ASM weaves (ALL_SUPER-immune sword blocking) & idempotency
        String isBladeHook = "scorn/noc/CombatHooks.isBladeStack(Lnet/minecraft/world/item/ItemStack;)Z";
        StandardPureJavaTestWeaving.assertWoven(
                "net/minecraft/world/item/ItemStack", "getUseAnimation", "()Lnet/minecraft/world/item/UseAnim;", isBladeHook);
        StandardPureJavaTestWeaving.assertWoven(
                "net/minecraft/world/item/ItemStack", "getUseAnimation", "()Lnet/minecraft/world/item/UseAnim;",
                "scorn/noc/CombatHooks.bladeUseAnim()Lnet/minecraft/world/item/UseAnim;");
        StandardPureJavaTestWeaving.assertWoven(
                "net/minecraft/world/item/ItemStack", "getUseDuration", "()I",
                "scorn/noc/CombatHooks.bladeUseDuration()I");
        StandardPureJavaTestWeaving.assertWoven(
                "net/minecraft/world/item/ItemStack", "use",
                "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResultHolder;",
                "scorn/noc/CombatHooks.handleBladeUse(Lnet/minecraft/world/item/ItemStack;Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResultHolder;");

        try (var in = StandardPureJavaTest.class.getResourceAsStream("/net/minecraft/world/item/ItemStack.class")) {
            check(in != null, "Missing ItemStack.class");
            byte[] rawItemStack = in.readAllBytes();
            byte[] once = transformViaNoc("net/minecraft/world/item/ItemStack", rawItemStack);
            byte[] twice = transformViaNoc("net/minecraft/world/item/ItemStack", once);
            check(twice != null && countHookOccurrences(twice, "getUseAnimation", "isBladeStack") == 1,
                    "ItemStack getUseAnimation weave must be idempotent");
            check(countHookOccurrences(twice, "getUseDuration", "isBladeStack") == 1,
                    "ItemStack getUseDuration weave must be idempotent");
            check(countHookOccurrences(twice, "use", "isBladeStack") == 1,
                    "ItemStack use weave must be idempotent");
        }

        // 3. EntityRenderDispatcher null-camera guard & suppressRender weave
        String renderDesc = "(Lnet/minecraft/world/entity/Entity;DDDFFLcom/mojang/blaze3d/vertex/PoseStack;Lnet/minecraft/client/renderer/MultiBufferSource;I)V";
        StandardPureJavaTestWeaving.assertWoven(
                "net/minecraft/client/renderer/entity/EntityRenderDispatcher", "render", renderDesc,
                "scorn/noc/ClientCombat.suppressRender(Lnet/minecraft/world/entity/Entity;)Z");
        try (var in = StandardPureJavaTest.class.getResourceAsStream(
                "/net/minecraft/client/renderer/entity/EntityRenderDispatcher.class")) {
            check(in != null, "Missing EntityRenderDispatcher.class");
            byte[] rawDisp = in.readAllBytes();
            byte[] once = transformViaNoc("net/minecraft/client/renderer/entity/EntityRenderDispatcher", rawDisp);
            byte[] twice = transformViaNoc("net/minecraft/client/renderer/entity/EntityRenderDispatcher", once);
            check(countCameraNullChecks(once, "render", renderDesc) == 1,
                    "EntityRenderDispatcher.render must have 1 camera null check");
            check(countCameraNullChecks(twice, "render", renderDesc) == 1,
                    "EntityRenderDispatcher.render camera null check must be idempotent");
            String distEntityDesc = "(Lnet/minecraft/world/entity/Entity;)D";
            String distCoordsDesc = "(DDD)D";
            check(countCameraNullChecks(once, "distanceToSqr", distEntityDesc) == 1,
                    "EntityRenderDispatcher.distanceToSqr(Entity) must have 1 camera null check");
            check(countCameraNullChecks(twice, "distanceToSqr", distEntityDesc) == 1,
                    "EntityRenderDispatcher.distanceToSqr(Entity) camera null check must be idempotent");
            check(countCameraNullChecks(once, "distanceToSqr", distCoordsDesc) == 1,
                    "EntityRenderDispatcher.distanceToSqr(DDD) must have 1 camera null check");
            check(countCameraNullChecks(twice, "distanceToSqr", distCoordsDesc) == 1,
                    "EntityRenderDispatcher.distanceToSqr(DDD) camera null check must be idempotent");
            byte[] rawSrgDisp = buildSrgEntityRenderDispatcherBytes(renderDesc, distEntityDesc, distCoordsDesc);
            byte[] srgOnce = transformViaNoc("net/minecraft/client/renderer/entity/EntityRenderDispatcher", rawSrgDisp);
            byte[] srgTwice = transformViaNoc("net/minecraft/client/renderer/entity/EntityRenderDispatcher", srgOnce);
            check(countCameraNullChecks(srgOnce, "m_114471_", distEntityDesc) == 1
                            && countCameraNullChecks(srgTwice, "m_114471_", distEntityDesc) == 1,
                    "SRG EntityRenderDispatcher.m_114471_ must have 1 idempotent camera null check");
            check(countCameraNullChecks(srgOnce, "m_114378_", distCoordsDesc) == 1
                            && countCameraNullChecks(srgTwice, "m_114378_", distCoordsDesc) == 1,
                    "SRG EntityRenderDispatcher.m_114378_ must have 1 idempotent camera null check");
        }

        // 4. KlassShadow NocSiblingShell on a final subclass with primitive & reference fields
        if (NativeBridge.isStandardEdition() && KlassShadow.implLookup() != null) {
            byte[] baseBytes = buildNonFinalVictimBaseBytes("com/example/shadowtest/VictimBase");
            byte[] finalBytes = buildFinalVictimBytes(
                    "com/example/shadowtest/FinalVictim", "com/example/shadowtest/VictimBase");
            ClassLoader pairLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
                private final java.util.Map<String, byte[]> defs = java.util.Map.of(
                        "com.example.shadowtest.VictimBase", baseBytes,
                        "com.example.shadowtest.FinalVictim", finalBytes);

                @Override
                protected Class<?> findClass(String name) throws ClassNotFoundException {
                    byte[] b = defs.get(name);
                    if (b == null) {
                        throw new ClassNotFoundException(name);
                    }
                    return defineClass(name, b, 0, b.length);
                }
            };
            Class<?> baseCls = pairLoader.loadClass("com.example.shadowtest.VictimBase");
            Class<?> finalCls = pairLoader.loadClass("com.example.shadowtest.FinalVictim");
            Object victim = finalCls.getDeclaredConstructor().newInstance();
            check("hostile".equals(baseCls.getMethod("strikeBack").invoke(victim)),
                    "precondition: FinalVictim.strikeBack returns hostile");
            check(KlassShadow.shadowInstance(victim),
                    "KlassShadow.shadowInstance must succeed on final class with NocSiblingShell");
            check(victim.getClass().isHidden() && victim.getClass().getName().contains("NocSiblingShell"),
                    "shadowed final class must become NocSiblingShell hidden class: " + victim.getClass().getName());
            check("".equals(baseCls.getMethod("strikeBack").invoke(victim)),
                    "NocSiblingShell must stub overridden virtual String method to empty string");
            check("tag-value".equals(StealthReflection.readField(victim, "tag", "tag")),
                    "original reference field value must remain readable after NocSiblingShell swap");
            check(Integer.valueOf(77).equals(StealthReflection.readField(victim, "ticksAlive", "ticksAlive")),
                    "original int field value must remain readable after NocSiblingShell swap");
        }
    }

    private static int countHookOccurrences(byte[] classBytes, String methodName, String targetMethodName) {
        ClassReader cr = new ClassReader(classBytes);
        AtomicInteger hits = new AtomicInteger();
        cr.accept(new org.objectweb.asm.ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor, String sig, String[] ex) {
                if (!methodName.equals(name)) return null;
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitMethodInsn(int opcode, String owner, String mName, String desc, boolean itf) {
                        if ("scorn/noc/CombatHooks".equals(owner) && targetMethodName.equals(mName)) {
                            hits.incrementAndGet();
                        }
                    }
                };
            }
        }, 0);
        return hits.get();
    }

    private static int countCameraNullChecks(byte[] classBytes, String methodName, String methodDesc) {
        ClassReader cr = new ClassReader(classBytes);
        AtomicInteger hits = new AtomicInteger();
        cr.accept(new org.objectweb.asm.ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor, String sig, String[] ex) {
                if (!methodName.equals(name) || !methodDesc.equals(descriptor)) return null;
                return new MethodVisitor(Opcodes.ASM9) {
                    boolean sawCameraGet;

                    @Override
                    public void visitFieldInsn(int opcode, String owner, String fName, String fDesc) {
                        sawCameraGet = opcode == Opcodes.GETFIELD
                                && "Lnet/minecraft/client/Camera;".equals(fDesc);
                    }

                    @Override
                    public void visitJumpInsn(int opcode, org.objectweb.asm.Label label) {
                        if (sawCameraGet && opcode == Opcodes.IFNONNULL) {
                            hits.incrementAndGet();
                        }
                        sawCameraGet = false;
                    }
                };
            }
        }, 0);
        return hits.get();
    }

    private static byte[] buildSrgEntityRenderDispatcherBytes(
            String renderDesc, String distEntityDesc, String distCoordsDesc) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC,
                "net/minecraft/client/renderer/entity/EntityRenderDispatcher", null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC, "f_114358_", "Lnet/minecraft/client/Camera;", null, null).visitEnd();
        MethodVisitor render = cw.visitMethod(Opcodes.ACC_PUBLIC, "m_114384_", renderDesc, null, null);
        render.visitCode();
        render.visitInsn(Opcodes.RETURN);
        render.visitMaxs(0, 0);
        render.visitEnd();
        MethodVisitor d1 = cw.visitMethod(Opcodes.ACC_PUBLIC, "m_114471_", distEntityDesc, null, null);
        d1.visitCode();
        d1.visitInsn(Opcodes.DCONST_0);
        d1.visitInsn(Opcodes.DRETURN);
        d1.visitMaxs(0, 0);
        d1.visitEnd();
        MethodVisitor d2 = cw.visitMethod(Opcodes.ACC_PUBLIC, "m_114378_", distCoordsDesc, null, null);
        d2.visitCode();
        d2.visitInsn(Opcodes.DCONST_0);
        d2.visitInsn(Opcodes.DRETURN);
        d2.visitMaxs(0, 0);
        d2.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testRound9BlockingAndCrossLevelFixes() throws Throwable {
        // 1. ItemInHandRenderer.renderArmWithItem static sword-block hand transform dispatch + idempotency
        String renderArmDesc = "(Lnet/minecraft/client/player/AbstractClientPlayer;FFLnet/minecraft/world/InteractionHand;FLnet/minecraft/world/item/ItemStack;FLcom/mojang/blaze3d/vertex/PoseStack;Lnet/minecraft/client/renderer/MultiBufferSource;I)V";
        String dispatchHandHook = "scorn/noc/NocturneBladeClient.dispatchForgeHandTransform(Lnet/minecraftforge/client/extensions/common/IClientItemExtensions;Lcom/mojang/blaze3d/vertex/PoseStack;Lnet/minecraft/client/player/LocalPlayer;Lnet/minecraft/world/entity/HumanoidArm;Lnet/minecraft/world/item/ItemStack;FFF)Z";
        StandardPureJavaTestWeaving.assertWoven(
                "net/minecraft/client/renderer/ItemInHandRenderer", "renderArmWithItem", renderArmDesc,
                dispatchHandHook);
        try (var in = StandardPureJavaTest.class.getResourceAsStream(
                "/net/minecraft/client/renderer/ItemInHandRenderer.class")) {
            check(in != null, "Missing ItemInHandRenderer.class");
            byte[] raw = in.readAllBytes();
            byte[] once = transformViaNoc("net/minecraft/client/renderer/ItemInHandRenderer", raw);
            byte[] twice = transformViaNoc("net/minecraft/client/renderer/ItemInHandRenderer", once);
            check(countStaticCalls(once, "renderArmWithItem", "scorn/noc/NocturneBladeClient", "dispatchForgeHandTransform") == 1,
                    "ItemInHandRenderer.renderArmWithItem must redirect applyForgeHandTransform once");
            check(countStaticCalls(twice, "renderArmWithItem", "scorn/noc/NocturneBladeClient", "dispatchForgeHandTransform") == 1,
                    "ItemInHandRenderer.renderArmWithItem redirect must be idempotent");
        }

        // 2. PlayerRenderer.getArmPose static arm pose dispatch + idempotency
        String getArmPoseDesc = "(Lnet/minecraft/client/player/AbstractClientPlayer;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/client/model/HumanoidModel$ArmPose;";
        String dispatchPoseHook = "scorn/noc/NocturneBladeClient.dispatchArmPose(Lnet/minecraftforge/client/extensions/common/IClientItemExtensions;Lnet/minecraft/world/entity/LivingEntity;Lnet/minecraft/world/InteractionHand;Lnet/minecraft/world/item/ItemStack;)Lnet/minecraft/client/model/HumanoidModel$ArmPose;";
        StandardPureJavaTestWeaving.assertWoven(
                "net/minecraft/client/renderer/entity/player/PlayerRenderer", "getArmPose", getArmPoseDesc,
                dispatchPoseHook);
        try (var in = StandardPureJavaTest.class.getResourceAsStream(
                "/net/minecraft/client/renderer/entity/player/PlayerRenderer.class")) {
            check(in != null, "Missing PlayerRenderer.class");
            byte[] raw = in.readAllBytes();
            byte[] once = transformViaNoc("net/minecraft/client/renderer/entity/player/PlayerRenderer", raw);
            byte[] twice = transformViaNoc("net/minecraft/client/renderer/entity/player/PlayerRenderer", once);
            check(countStaticCalls(once, "getArmPose", "scorn/noc/NocturneBladeClient", "dispatchArmPose") == 1,
                    "PlayerRenderer.getArmPose must redirect IClientItemExtensions.getArmPose once");
            check(countStaticCalls(twice, "getArmPose", "scorn/noc/NocturneBladeClient", "dispatchArmPose") == 1,
                    "PlayerRenderer.getArmPose redirect must be idempotent");
        }

        // 3. NocturneBladeClient static dispatchers are public static for MC renderer callers
        check(java.lang.reflect.Modifier.isPublic(NocturneBladeClient.class.getModifiers()),
                "NocturneBladeClient must be public for ItemInHandRenderer/PlayerRenderer static dispatch");
        boolean foundHandDispatch = false;
        boolean foundPoseDispatch = false;
        for (Method m : NocturneBladeClient.class.getDeclaredMethods()) {
            int mod = m.getModifiers();
            if ("dispatchForgeHandTransform".equals(m.getName())
                    && java.lang.reflect.Modifier.isPublic(mod) && java.lang.reflect.Modifier.isStatic(mod)) {
                foundHandDispatch = true;
            }
            if ("dispatchArmPose".equals(m.getName())
                    && java.lang.reflect.Modifier.isPublic(mod) && java.lang.reflect.Modifier.isStatic(mod)) {
                foundPoseDispatch = true;
            }
        }
        check(foundHandDispatch && foundPoseDispatch,
                "NocturneBladeClient must expose public static dispatchForgeHandTransform & dispatchArmPose");
    }

    static void testRound10TailOrderAndDiscardReentry() throws Throwable {
        // 1. Idempotent double load-time transform (rewriting=false) across core MC classes
        String[] coreClasses = {
                "net/minecraft/client/Minecraft",
                "net/minecraft/world/entity/Entity",
                "net/minecraft/client/multiplayer/ClientLevel",
                "net/minecraft/client/renderer/entity/EntityRenderDispatcher",
                "net/minecraft/world/item/ItemStack",
                "net/minecraft/client/renderer/ItemInHandRenderer",
                "net/minecraft/client/renderer/entity/player/PlayerRenderer"
        };
        for (String clsName : coreClasses) {
            try (var in = StandardPureJavaTest.class.getResourceAsStream("/" + clsName + ".class")) {
                check(in != null, "Missing core resource: " + clsName);
                byte[] raw = in.readAllBytes();
                byte[] once = transformViaNoc(clsName, raw);
                byte[] twice = transformViaNoc(clsName, once);
                check(once != null && twice != null, "Double load-time transform failed for " + clsName);
                if ("net/minecraft/world/entity/Entity".equals(clsName)) {
                    org.objectweb.asm.tree.ClassNode cn = new org.objectweb.asm.tree.ClassNode();
                    new ClassReader(twice).accept(cn, 0);
                    int stateIfaces = 0;
                    for (String itf : cn.interfaces) {
                        if ("scorn/noc/EntityExecutionState".equals(itf)) {
                            stateIfaces++;
                        }
                    }
                    int retiredFields = 0;
                    for (org.objectweb.asm.tree.FieldNode fn : cn.fields) {
                        if ("noc$retired".equals(fn.name)) {
                            retiredFields++;
                        }
                    }
                    check(stateIfaces == 1 && retiredFields == 1,
                            "Entity double load transform must not duplicate EntityExecutionState/noc$retired: "
                                    + stateIfaces + "/" + retiredFields);
                } else if ("net/minecraft/client/Minecraft".equals(clsName)) {
                    check(countStaticCalls(twice, "tick", "scorn/noc/ClientCombat", "poll") == 1,
                            "Minecraft.tick ClientCombat.poll must not duplicate after double load transform");
                }
            }
        }

        // 2. NocStandardPlugin copy-on-write tail-order helper (no original map mutation)
        Class<?> pluginCls = Class.forName("scorn.noc.launch.NocStandardPlugin");
        Class<?> lpsItf = Class.forName("cpw.mods.modlauncher.serviceapi.ILaunchPluginService");
        Object selfPlugin = java.lang.reflect.Proxy.newProxyInstance(
                lpsItf.getClassLoader(), new Class<?>[]{lpsItf}, (p, m, a) -> null);
        Object otherA = java.lang.reflect.Proxy.newProxyInstance(
                lpsItf.getClassLoader(), new Class<?>[]{lpsItf}, (p, m, a) -> null);
        Object otherB = java.lang.reflect.Proxy.newProxyInstance(
                lpsItf.getClassLoader(), new Class<?>[]{lpsItf}, (p, m, a) -> null);
        java.util.Map<String, Object> displaced = new java.util.LinkedHashMap<>();
        displaced.put("other_a", otherA);
        displaced.put("noc-standard", selfPlugin);
        displaced.put("other_b", otherB);
        Method isAtTail = pluginCls.getDeclaredMethod("isAtTail", java.util.Map.class, lpsItf);
        isAtTail.setAccessible(true);
        check(Boolean.FALSE.equals(isAtTail.invoke(null, displaced, selfPlugin)),
                "isAtTail must return false when another plugin follows noc-standard");
        Method reorderTail = pluginCls.getDeclaredMethod("reorderTail", java.util.Map.class, lpsItf);
        reorderTail.setAccessible(true);
        @SuppressWarnings("unchecked")
        java.util.LinkedHashMap<String, Object> reordered =
                (java.util.LinkedHashMap<String, Object>) reorderTail.invoke(null, displaced, selfPlugin);
        check(reordered != displaced && reordered.size() == 3,
                "reorderTail must create a new LinkedHashMap preserving all plugins");
        check(Boolean.TRUE.equals(isAtTail.invoke(null, reordered, selfPlugin)),
                "isAtTail must return true after reorderTail moves noc-standard to tail");
        check(List.copyOf(displaced.keySet()).equals(List.of("other_a", "noc-standard", "other_b")),
                "reorderTail must never mutate the original map during LaunchPluginHandler iteration");

        // 3. CombatHooks.guardRemoval re-entrancy cap & CombatKernel.discard() guard verification
        java.lang.reflect.Field removalCallsField = CombatHooks.class.getDeclaredField("EXECUTION_REMOVAL_CALLS");
        removalCallsField.setAccessible(true);
        @SuppressWarnings("unchecked")
        ThreadLocal<int[]> removalCallsTl = (ThreadLocal<int[]>) removalCallsField.get(null);
        removalCallsTl.get()[0] = 5;
        net.minecraft.world.entity.Entity prev = CombatHooks.beginExecution(null);
        check(removalCallsTl.get()[0] == 0,
                "beginExecution must reset per-execution removal re-entrancy counter");
        check(!CombatHooks.guardRemoval(null, net.minecraft.world.entity.Entity.RemovalReason.DISCARDED),
                "guardRemoval(null, DISCARDED) must return false outside target match");
        removalCallsTl.get()[0] = 3;
        CombatHooks.endExecution(prev);
        check(removalCallsTl.get()[0] == 0,
                "endExecution(null) must reset per-execution removal re-entrancy counter");
        try (var hooksIn = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/CombatHooks.class")) {
            check(hooksIn != null, "Missing CombatHooks.class");
            byte[] hooksBytes = hooksIn.readAllBytes();
            Set<String> ldcStrings = new HashSet<>();
            new ClassReader(hooksBytes).accept(new org.objectweb.asm.ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
                    if (!"guardRemoval".equals(name)) return null;
                    return new MethodVisitor(Opcodes.ASM9) {
                        @Override
                        public void visitLdcInsn(Object value) {
                            if (value instanceof String s) ldcStrings.add(s);
                        }
                    };
                }
            }, 0);
            check(ldcStrings.contains("attack.discard_reentry_blocked"),
                    "CombatHooks.guardRemoval must enforce attack.discard_reentry_blocked cap");
        }
    }

    static void testRound11ServerErasureAndStaticOffHeapPurge() throws Throwable {
        // 1. StealthReflection.collectLoadedModClasses enumerates sibling package classes via ClassLoader.classes
        String pkg = "com.example.r11.";
        String targetInternal = "com/example/r11/TargetHost";
        String siblingInternal = "com/example/r11/SiblingHelper";
        String innerInternal = "com/example/r11/InnerVault";
        String holderInternal = "com/example/r11/StaticVaultHolder";
        java.util.Map<String, byte[]> r11Defs = new java.util.HashMap<>();
        r11Defs.put(pkg + "TargetHost", buildEmptyPublicClass(targetInternal));
        r11Defs.put(pkg + "SiblingHelper", buildEmptyPublicClass(siblingInternal));
        r11Defs.put(pkg + "InnerVault", buildRound11InnerBytes(innerInternal));
        r11Defs.put(pkg + "StaticVaultHolder", buildRound11HolderBytes(holderInternal, innerInternal));
        ClassLoader sharedR11Loader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = r11Defs.get(name);
                if (b != null) {
                    return defineClass(name, b, 0, b.length);
                }
                throw new ClassNotFoundException(name);
            }
        };

        Class<?> targetCls = Class.forName(pkg + "TargetHost", true, sharedR11Loader);
        Class<?> siblingCls = Class.forName(pkg + "SiblingHelper", true, sharedR11Loader);
        Set<Class<?>> discovered = StealthReflection.collectLoadedModClasses(targetCls, pkg, List.of(), 128);
        check(discovered.contains(targetCls) && discovered.contains(siblingCls),
                "collectLoadedModClasses must discover loaded sibling classes without JVMTI: " + discovered);

        // 2. Unaligned off-heap flag reset + static final collections/AtomicReference/Object[] + nested container purge
        var unsafeField = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe");
        unsafeField.setAccessible(true);
        sun.misc.Unsafe unsafe = (sun.misc.Unsafe) unsafeField.get(null);
        long allocPtr = unsafe.allocateMemory(16L);
        try {
            for (int i = 0; i < 16; i++) {
                unsafe.putByte(allocPtr + i, (byte) 0);
            }
            if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()
                    && StandardNativeShield.isLwjglWinReady()) {
                unsafe.putByte(allocPtr + 1L, (byte) 1);
                unsafe.putByte(allocPtr + 2L, (byte) 0);
                unsafe.putByte(allocPtr + 3L, (byte) 2);
                check(StandardNativeShield.clearOffHeapFlagByteIfPrivateRw(allocPtr + 1L),
                        "clearOffHeapFlagByteIfPrivateRw must clear unaligned +1 byte == 1");
                check(unsafe.getByte(allocPtr + 1L) == 0,
                        "unaligned +1 off-heap byte must become 0");
                check(!StandardNativeShield.clearOffHeapFlagByteIfPrivateRw(allocPtr + 2L)
                                && unsafe.getByte(allocPtr + 2L) == 0,
                        "clearOffHeapFlagByteIfPrivateRw must leave byte == 0 untouched");
                check(!StandardNativeShield.clearOffHeapFlagByteIfPrivateRw(allocPtr + 3L)
                                && unsafe.getByte(allocPtr + 3L) == 2,
                        "clearOffHeapFlagByteIfPrivateRw must leave non-1 byte == 2 untouched");
            }

            Class<?> holderCls = Class.forName(pkg + "StaticVaultHolder", true, sharedR11Loader);

            Object targetInstance = targetCls.getDeclaredConstructor().newInstance();
            @SuppressWarnings("unchecked")
            java.util.List<Object> staticList = (java.util.List<Object>) holderCls.getField("FINAL_LIST").get(null);
            @SuppressWarnings("unchecked")
            java.util.Map<Object, Object> staticMap =
                    (java.util.Map<Object, Object>) holderCls.getField("FINAL_MAP").get(null);
            @SuppressWarnings("unchecked")
            java.util.concurrent.atomic.AtomicReference<Object> staticAtom =
                    (java.util.concurrent.atomic.AtomicReference<Object>) holderCls.getField("FINAL_ATOM").get(null);
            Object[] staticArr = (Object[]) holderCls.getField("FINAL_ARR").get(null);
            Object innerObj = holderCls.getField("INSTANCE").get(null);

            staticList.add(targetInstance);
            staticMap.put("k", targetInstance);
            staticAtom.set(targetInstance);
            staticArr[0] = targetInstance;

            innerObj.getClass().getField("active").setBoolean(innerObj, true);
            @SuppressWarnings("unchecked")
            java.util.Set<Object> innerSet = (java.util.Set<Object>) innerObj.getClass().getField("tracked").get(innerObj);
            innerSet.add(targetInstance);
            @SuppressWarnings("unchecked")
            java.util.concurrent.atomic.AtomicReference<Object> innerAtom =
                    (java.util.concurrent.atomic.AtomicReference<Object>) innerObj.getClass().getField("atom").get(innerObj);
            innerAtom.set(targetInstance);
            Object[] innerArr = (Object[]) innerObj.getClass().getField("arr").get(innerObj);
            innerArr[0] = targetInstance;

            if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()
                    && StandardNativeShield.isLwjglWinReady()) {
                unsafe.putByte(allocPtr + 5L, (byte) 1);
                unsafe.putByte(allocPtr + 7L, (byte) 1);
                holderCls.getField("staticOffHeapPtr").setLong(null, allocPtr + 5L);
                innerObj.getClass().getField("offHeapPtr").setLong(innerObj, allocPtr + 7L);
            }

            StealthDisarmEngine.resetHostileClassStaticState(holderCls, targetCls, pkg, null);

            check(staticList.isEmpty(), "static final List must be cleared");
            check(staticMap.isEmpty(), "static final Map must be cleared");
            check(staticAtom.get() == null, "static final AtomicReference pointing to target must be nulled");
            check(staticArr[0] == null, "static final Object[] slot pointing to target must be nulled");
            check(!innerObj.getClass().getField("active").getBoolean(innerObj),
                    "nested container boolean flag must be reset");
            check(innerSet.isEmpty(), "nested container Set must be cleared");
            check(innerAtom.get() == null, "nested container AtomicReference must be nulled");
            check(innerArr[0] == null, "nested container Object[] slot must be nulled");
            if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()
                    && StandardNativeShield.isLwjglWinReady()) {
                check(unsafe.getByte(allocPtr + 5L) == 0,
                        "static long unaligned off-heap flag byte (+5) must be cleared");
                check(unsafe.getByte(allocPtr + 7L) == 0,
                        "nested container long unaligned off-heap flag byte (+7) must be cleared");
            }
        } finally {
            unsafe.freeMemory(allocPtr);
        }

        // 3. Verify sub-sweep cooldown behavior & CombatKernel usage of cooldown-bypassing purgeEntityFromStaticContainersNow
        java.util.concurrent.ConcurrentHashMap<Class<?>, Long> subTable = new java.util.concurrent.ConcurrentHashMap<>();
        check(StealthDisarmEngine.tryAcquireSubSweepWindow(subTable, targetCls,
                        StealthDisarmEngine.PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS),
                "first sub-sweep window acquire must succeed");
        check(!StealthDisarmEngine.tryAcquireSubSweepWindow(subTable, targetCls,
                        StealthDisarmEngine.PER_CLASS_SUB_SWEEP_COOLDOWN_NANOS),
                "second immediate sub-sweep window acquire must be throttled by cooldown");
        try (var ckIn = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/CombatKernel.class")) {
            check(ckIn != null, "Missing CombatKernel.class");
            check(countStaticCalls(ckIn.readAllBytes(), "executeInternal",
                            "scorn/noc/StealthEscalation", "purgeEntityFromStaticContainersNow") >= 2,
                    "CombatKernel.executeInternal must invoke purgeEntityFromStaticContainersNow in both pass 1 & 2");
        }
    }

    private static byte[] buildRound11InnerBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC, "active", "Z", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC, "offHeapPtr", "J", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC, "tracked", "Ljava/util/Set;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC, "atom", "Ljava/util/concurrent/atomic/AtomicReference;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC, "arr", "[Ljava/lang/Object;", null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitTypeInsn(Opcodes.NEW, "java/util/HashSet");
        init.visitInsn(Opcodes.DUP);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashSet", "<init>", "()V", false);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "tracked", "Ljava/util/Set;");
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/atomic/AtomicReference");
        init.visitInsn(Opcodes.DUP);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/atomic/AtomicReference", "<init>", "()V", false);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "atom", "Ljava/util/concurrent/atomic/AtomicReference;");
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitInsn(Opcodes.ICONST_2);
        init.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "arr", "[Ljava/lang/Object;");
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound11HolderBytes(String internalName, String innerInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        String innerDesc = "L" + innerInternal + ";";
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "INSTANCE", innerDesc, null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "FINAL_LIST", "Ljava/util/List;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "FINAL_MAP", "Ljava/util/Map;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "FINAL_ATOM", "Ljava/util/concurrent/atomic/AtomicReference;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "FINAL_ARR", "[Ljava/lang/Object;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "staticOffHeapPtr", "J", null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, innerInternal);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, innerInternal, "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "INSTANCE", innerDesc);
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/ArrayList");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/ArrayList", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "FINAL_LIST", "Ljava/util/List;");
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashMap");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashMap", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "FINAL_MAP", "Ljava/util/Map;");
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/atomic/AtomicReference");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/atomic/AtomicReference", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "FINAL_ATOM", "Ljava/util/concurrent/atomic/AtomicReference;");
        clinit.visitInsn(Opcodes.ICONST_2);
        clinit.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "FINAL_ARR", "[Ljava/lang/Object;");
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static int countStaticCalls(byte[] classBytes, String methodName, String owner, String targetMethodName) {
        ClassReader cr = new ClassReader(classBytes);
        AtomicInteger hits = new AtomicInteger();
        cr.accept(new org.objectweb.asm.ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor, String sig, String[] ex) {
                if (!methodName.equals(name)) return null;
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitMethodInsn(int opcode, String mOwner, String mName, String desc, boolean itf) {
                        if (opcode == Opcodes.INVOKESTATIC && owner.equals(mOwner) && targetMethodName.equals(mName)) {
                            hits.incrementAndGet();
                        }
                    }
                };
            }
        }, 0);
        return hits.get();
    }

    private static byte[] buildNonFinalVictimBaseBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor sb = cw.visitMethod(Opcodes.ACC_PUBLIC, "strikeBack", "()Ljava/lang/String;", null, null);
        sb.visitCode();
        sb.visitLdcInsn("base");
        sb.visitInsn(Opcodes.ARETURN);
        sb.visitMaxs(0, 0);
        sb.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildFinalVictimBytes(String internalName, String superInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL, internalName, null, superInternal, null);
        cw.visitField(Opcodes.ACC_PRIVATE, "ticksAlive", "I", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE, "activeFlag", "Z", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE, "serial", "J", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE, "tag", "Ljava/lang/String;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE, "payload", "Ljava/lang/Object;", null, null).visitEnd();

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, superInternal, "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitIntInsn(Opcodes.BIPUSH, 77);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "ticksAlive", "I");
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitLdcInsn("tag-value");
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "tag", "Ljava/lang/String;");
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor sb = cw.visitMethod(Opcodes.ACC_PUBLIC, "strikeBack", "()Ljava/lang/String;", null, null);
        sb.visitCode();
        sb.visitLdcInsn("hostile");
        sb.visitInsn(Opcodes.ARETURN);
        sb.visitMaxs(0, 0);
        sb.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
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

    static void testRound12MetaspaceSurgeryAndBlackholeTaint() throws Throwable {
        // 1. MetaspaceSurgery must initialize and self-calibrate cleanly on Corretto 17 Windows x64.
        check(MetaspaceSurgery.isReady(),
                "MetaspaceSurgery must self-calibrate and be ready, status=" + MetaspaceSurgery.status());

        // 2. Protected system/engine classes, constructors, and identity methods must be refused.
        check(!MetaspaceSurgery.stubMethod(String.class, "isEmpty", "()Z", false),
                "MetaspaceSurgery must refuse java.lang classes");
        check(!MetaspaceSurgery.stubMethod(MetaspaceSurgery.class, "isReady", "()Z", false),
                "MetaspaceSurgery must refuse scorn.noc classes");

        // 3. Generate a third-party class (com.example.round12.SurgeryDummy) and warm + patch cold & C2-hot methods.
        String internal = "com/example/round12/SurgeryDummy";
        byte[] bytes = buildSurgeryDummyClassBytes(internal);
        ClassLoader loader = new ClassLoader(StandardPureJavaTestHardening.class.getClassLoader()) {
            Class<?> define() {
                return defineClass(internal.replace('/', '.'), bytes, 0, bytes.length);
            }
        };
        Class<?> dummyCls = loader.getClass().getDeclaredMethod("define").invoke(loader) instanceof Class<?> c ? c : null;
        check(dummyCls != null, "failed to define synthetic SurgeryDummy class");
        check(!MetaspaceSurgery.stubMethod(dummyCls, "<init>", "()V", false),
                "MetaspaceSurgery must refuse <init>");
        check(!MetaspaceSurgery.stubMethod(dummyCls, "getId", "()I", false),
                "MetaspaceSurgery must refuse protected identity getters");

        Object instance = dummyCls.getDeclaredConstructor().newInstance();
        Method mVoid = dummyCls.getDeclaredMethod("renderEffect", int[].class);
        Method mBool = dummyCls.getDeclaredMethod("isAliveCustom");
        Method mRemoved = dummyCls.getDeclaredMethod("isRemovedCustom");
        Method mInt = dummyCls.getDeclaredMethod("computeHot", int.class);
        Method mStaticHot = dummyCls.getDeclaredMethod("computeStaticHot", int.class);
        Method mObj = dummyCls.getDeclaredMethod("fetchTag");

        // Warm computeHot > 30,000 iterations to trigger C1/C2 JIT compilation & CHA inlining before MetaspaceSurgery.
        int warm = 0;
        for (int i = 0; i < 30000; i++) {
            warm += (int) mInt.invoke(instance, i & 15);
        }
        check(warm > 0 && (int) mInt.invoke(instance, 5) == 15,
                "warmed computeHot must return x + 10 before patching");
        int staticWarm = 0;
        for (int i = 0; i < 20000; i++) {
            staticWarm += (int) mStaticHot.invoke(null, (i & 7) + 1);
        }
        check(staticWarm > 0 && (int) mStaticHot.invoke(null, 5) == 15,
                "warmed computeStaticHot(5) must return 15 before patching, got " + mStaticHot.invoke(null, 5));
        int[] flag = new int[]{0};
        mVoid.invoke(null, new Object[]{flag});
        check(flag[0] == 99 && (boolean) mBool.invoke(instance) && !(boolean) mRemoved.invoke(null)
                        && "alive".equals(mObj.invoke(null)),
                "unpatched dummy methods must execute original logic");

        check(MetaspaceSurgery.stubMethod(dummyCls, "renderEffect", "([I)V", false),
                "stubMethod must patch static void method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "isAliveCustom", "()Z", false),
                "stubMethod must patch instance boolean->false method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "isRemovedCustom", "()Z", true),
                "stubMethod must patch static boolean->true method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "computeHot", "(I)I", false),
                "stubMethod must deopt + patch C2-compiled instance int method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "computeStaticHot", "(I)I", false),
                "stubMethod must deopt + patch C2-compiled static int method");
        check(MetaspaceSurgery.stubMethod(dummyCls, "fetchTag", "()Ljava/lang/Object;", false),
                "stubMethod must patch static Object method");

        flag[0] = 0;
        mVoid.invoke(null, new Object[]{flag});
        check(flag[0] == 0, "patched void method must not mutate flag, got " + flag[0]);
        check(!(boolean) mBool.invoke(instance), "patched boolean method must return false");
        check((boolean) mRemoved.invoke(null), "patched boolean(true) method must return true");
        int hotAfter = (int) mInt.invoke(instance, 5);
        check(hotAfter == 0, "patched C2-hot int method must return 0, got " + hotAfter);
        int staticHotAfter = (int) mStaticHot.invoke(null, 5);
        check(staticHotAfter == 0, "patched C2-hot static int method must return 0, got " + staticHotAfter);
        check(mObj.invoke(null) == null, "patched Object method must return null");

        // 3b. bci=1 invokestatic ConstMethod guard & pure-VEP patch on JIT-compiled bci=1 invokestatic
        Method mColdBci1 = dummyCls.getDeclaredMethod("coldInvokeAtBci1", Object.class);
        Method mHotBci1 = dummyCls.getDeclaredMethod("hotInvokeAtBci1", Object.class);
        check((boolean) mColdBci1.invoke(null, "x"), "coldInvokeAtBci1 must return true pre-stub");
        check(!MetaspaceSurgery.stubMethod(dummyCls, "coldInvokeAtBci1", "(Ljava/lang/Object;)Z", false),
                "coldInvokeAtBci1 with bci=1 invokestatic must refuse ConstMethod overwrite when not JIT-compiled");
        check((boolean) mColdBci1.invoke(null, "x"), "coldInvokeAtBci1 must still safely return true");
        int hotBci1Warm = 0;
        for (int i = 0; i < 25000; i++) {
            if ((boolean) mHotBci1.invoke(null, "x")) {
                hotBci1Warm++;
            }
        }
        check(hotBci1Warm == 25000, "hotInvokeAtBci1 warmup failed");
        check(MetaspaceSurgery.stubMethod(dummyCls, "hotInvokeAtBci1", "(Ljava/lang/Object;)Z", false),
                "JIT-compiled hotInvokeAtBci1 must succeed via pure VEP patch without corrupting bci=1 invokestatic");
        check(!(boolean) mHotBci1.invoke(null, "x"), "VEP-patched hotInvokeAtBci1 must return false");

        // 4. Verify KlassShadow moves discard/remove/setRemoved out of preserved set and into stub set.
        var preservedField = KlassShadow.class.getDeclaredField("PRESERVED_METHODS");
        preservedField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Set<String> preserved = (Set<String>) preservedField.get(null);
        var stubbedField = KlassShadow.class.getDeclaredField("STUB_ENTITY_METHODS");
        stubbedField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Set<String> stubbed = (Set<String>) stubbedField.get(null);
        check(!preserved.contains("discard") && !preserved.contains("remove") && !preserved.contains("setRemoved"),
                "KlassShadow must no longer preserve discard/remove/setRemoved");
        check(stubbed.contains("discard") && stubbed.contains("m_146870_")
                        && stubbed.contains("remove") && stubbed.contains("m_142687_")
                        && stubbed.contains("setRemoved") && stubbed.contains("m_142467_"),
                "KlassShadow must stub discard/remove/setRemoved and their SRG names");
    }

    private static byte[] buildSurgeryDummyClassBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor mvId = cw.visitMethod(Opcodes.ACC_PUBLIC, "getId", "()I", null, null);
        mvId.visitCode();
        mvId.visitIntInsn(Opcodes.BIPUSH, 7);
        mvId.visitInsn(Opcodes.IRETURN);
        mvId.visitMaxs(0, 0);
        mvId.visitEnd();

        MethodVisitor mvVoid = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "renderEffect", "([I)V", null, null);
        mvVoid.visitCode();
        mvVoid.visitVarInsn(Opcodes.ALOAD, 0);
        mvVoid.visitInsn(Opcodes.ICONST_0);
        mvVoid.visitIntInsn(Opcodes.BIPUSH, 99);
        mvVoid.visitInsn(Opcodes.IASTORE);
        mvVoid.visitInsn(Opcodes.RETURN);
        mvVoid.visitMaxs(0, 0);
        mvVoid.visitEnd();

        MethodVisitor mvBool = cw.visitMethod(Opcodes.ACC_PUBLIC, "isAliveCustom", "()Z", null, null);
        mvBool.visitCode();
        mvBool.visitInsn(Opcodes.ICONST_1);
        mvBool.visitInsn(Opcodes.IRETURN);
        mvBool.visitMaxs(0, 0);
        mvBool.visitEnd();

        MethodVisitor mvRem = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "isRemovedCustom", "()Z", null, null);
        mvRem.visitCode();
        mvRem.visitInsn(Opcodes.ICONST_0);
        mvRem.visitInsn(Opcodes.IRETURN);
        mvRem.visitMaxs(0, 0);
        mvRem.visitEnd();

        MethodVisitor mvHot = cw.visitMethod(Opcodes.ACC_PUBLIC, "computeHot", "(I)I", null, null);
        mvHot.visitCode();
        org.objectweb.asm.Label hotNormal = new org.objectweb.asm.Label();
        mvHot.visitVarInsn(Opcodes.ILOAD, 1);
        mvHot.visitIntInsn(Opcodes.SIPUSH, -9999);
        mvHot.visitJumpInsn(Opcodes.IF_ICMPNE, hotNormal);
        // Exceed HotSpot C2 FreqInlineSize (325) so computeHot compiles standalone rather than inlining into GeneratedMethodAccessor.
        mvHot.visitInsn(Opcodes.ICONST_0);
        mvHot.visitVarInsn(Opcodes.ISTORE, 2);
        for (int pad = 0; pad < 115; pad++) {
            mvHot.visitIincInsn(2, 1);
        }
        mvHot.visitVarInsn(Opcodes.ILOAD, 2);
        mvHot.visitInsn(Opcodes.IRETURN);
        mvHot.visitLabel(hotNormal);
        mvHot.visitVarInsn(Opcodes.ILOAD, 1);
        mvHot.visitIntInsn(Opcodes.BIPUSH, 10);
        mvHot.visitInsn(Opcodes.IADD);
        mvHot.visitInsn(Opcodes.IRETURN);
        mvHot.visitMaxs(0, 0);
        mvHot.visitEnd();

        MethodVisitor mvStaticHot = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "computeStaticHot", "(I)I", null, null);
        mvStaticHot.visitCode();
        org.objectweb.asm.Label loopHead = new org.objectweb.asm.Label();
        org.objectweb.asm.Label loopEnd = new org.objectweb.asm.Label();
        org.objectweb.asm.Label normalBody = new org.objectweb.asm.Label();
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 0);
        mvStaticHot.visitIntInsn(Opcodes.SIPUSH, -9999);
        mvStaticHot.visitJumpInsn(Opcodes.IF_ICMPNE, normalBody);
        // Unreachable padding (> 330 bytes) so C2 compiles computeStaticHot standalone instead of inlining it
        // into GeneratedMethodAccessor (FreqInlineSize = 325).
        mvStaticHot.visitInsn(Opcodes.ICONST_0);
        mvStaticHot.visitVarInsn(Opcodes.ISTORE, 3);
        for (int pad = 0; pad < 130; pad++) {
            mvStaticHot.visitIincInsn(3, 1);
        }
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 3);
        mvStaticHot.visitInsn(Opcodes.IRETURN);
        mvStaticHot.visitLabel(normalBody);
        mvStaticHot.visitInsn(Opcodes.ICONST_0);
        mvStaticHot.visitVarInsn(Opcodes.ISTORE, 1); // sum
        mvStaticHot.visitInsn(Opcodes.ICONST_1);
        mvStaticHot.visitVarInsn(Opcodes.ISTORE, 2); // i
        mvStaticHot.visitLabel(loopHead);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 2);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 0);
        mvStaticHot.visitJumpInsn(Opcodes.IF_ICMPGT, loopEnd);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 1);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 2);
        mvStaticHot.visitInsn(Opcodes.IADD);
        mvStaticHot.visitVarInsn(Opcodes.ISTORE, 1);
        mvStaticHot.visitIincInsn(2, 1);
        mvStaticHot.visitJumpInsn(Opcodes.GOTO, loopHead);
        mvStaticHot.visitLabel(loopEnd);
        mvStaticHot.visitVarInsn(Opcodes.ILOAD, 1);
        mvStaticHot.visitInsn(Opcodes.IRETURN);
        mvStaticHot.visitMaxs(0, 0);
        mvStaticHot.visitEnd();

        MethodVisitor mvObj = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "fetchTag", "()Ljava/lang/Object;", null, null);
        mvObj.visitCode();
        mvObj.visitLdcInsn("alive");
        mvObj.visitInsn(Opcodes.ARETURN);
        mvObj.visitMaxs(0, 0);
        mvObj.visitEnd();

        MethodVisitor mvInvTgt = cw.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
                "invokeTarget", "(Ljava/lang/Object;)Z", null, null);
        mvInvTgt.visitCode();
        mvInvTgt.visitInsn(Opcodes.ICONST_1);
        mvInvTgt.visitInsn(Opcodes.IRETURN);
        mvInvTgt.visitMaxs(0, 0);
        mvInvTgt.visitEnd();

        MethodVisitor mvColdBci1 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "coldInvokeAtBci1", "(Ljava/lang/Object;)Z", null, null);
        mvColdBci1.visitCode();
        mvColdBci1.visitVarInsn(Opcodes.ALOAD, 0);
        mvColdBci1.visitMethodInsn(Opcodes.INVOKESTATIC, internalName, "invokeTarget", "(Ljava/lang/Object;)Z", false);
        mvColdBci1.visitInsn(Opcodes.IRETURN);
        mvColdBci1.visitMaxs(0, 0);
        mvColdBci1.visitEnd();

        MethodVisitor mvHotBci1 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "hotInvokeAtBci1", "(Ljava/lang/Object;)Z", null, null);
        mvHotBci1.visitCode();
        mvHotBci1.visitVarInsn(Opcodes.ALOAD, 0);
        mvHotBci1.visitMethodInsn(Opcodes.INVOKESTATIC, internalName, "invokeTarget", "(Ljava/lang/Object;)Z", false);
        mvHotBci1.visitVarInsn(Opcodes.ISTORE, 1);
        org.objectweb.asm.Label hotBci1Ret = new org.objectweb.asm.Label();
        mvHotBci1.visitVarInsn(Opcodes.ALOAD, 0);
        mvHotBci1.visitJumpInsn(Opcodes.IFNONNULL, hotBci1Ret);
        mvHotBci1.visitInsn(Opcodes.ICONST_0);
        mvHotBci1.visitVarInsn(Opcodes.ISTORE, 2);
        for (int pad = 0; pad < 115; pad++) {
            mvHotBci1.visitIincInsn(2, 1);
        }
        mvHotBci1.visitLabel(hotBci1Ret);
        mvHotBci1.visitVarInsn(Opcodes.ILOAD, 1);
        mvHotBci1.visitInsn(Opcodes.IRETURN);
        mvHotBci1.visitMaxs(0, 0);
        mvHotBci1.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    static void testRound13HoneypotDecoyAndBlackholeContainers() throws Throwable {
        // 1. Direct Blackhole container invariants: non-empty facade, empty iteration, swallows writes.
        Object marker = new Object();
        var bhList = new HoneypotDecoy.BlackholeList(marker);
        check(!bhList.isEmpty() && bhList.size() == 1 && bhList.get(0) == marker
                        && !bhList.iterator().hasNext() && bhList.toArray().length == 0,
                "BlackholeList must report size=1/get(0)=decoy while iterator/toArray are empty");
        bhList.add(new Object());
        check(bhList.size() == 1 && !bhList.iterator().hasNext(), "BlackholeList must swallow additions");

        var bhSet = new HoneypotDecoy.BlackholeSet(marker);
        check(!bhSet.isEmpty() && bhSet.size() == 1 && bhSet.contains(marker) && !bhSet.iterator().hasNext(),
                "BlackholeSet invariants failed");
        bhSet.add(new Object());
        check(bhSet.size() == 1 && !bhSet.iterator().hasNext(), "BlackholeSet must swallow additions");

        var bhMap = new HoneypotDecoy.BlackholeMap("k1", marker);
        check(!bhMap.isEmpty() && bhMap.size() == 1 && bhMap.get("k1") == marker
                        && bhMap.entrySet().isEmpty() && bhMap.values().isEmpty(),
                "BlackholeMap invariants failed");
        bhMap.put("k2", new Object());
        check(bhMap.size() == 1 && !bhMap.containsKey("k2") && bhMap.entrySet().isEmpty(),
                "BlackholeMap must swallow puts");

        var bhCMap = new HoneypotDecoy.BlackholeConcurrentMap("k1", marker);
        check(!bhCMap.isEmpty() && bhCMap.size() == 1 && bhCMap.get("k1") == marker
                        && bhCMap.entrySet().isEmpty() && !bhCMap.keySet().iterator().hasNext(),
                "BlackholeConcurrentMap invariants failed");
        bhCMap.put("k2", new Object());
        check(bhCMap.size() == 1 && !bhCMap.containsKey("k2"), "BlackholeConcurrentMap must swallow puts");

        // 2. End-to-end static holder replacement via StealthDisarmEngine.resetHostileClassStaticState.
        String targetInternal = "com/example/round13/DummyTarget";
        String keeperInternal = "com/example/round13/RespawnKeeper";
        byte[] targetBytes = buildRound13TargetBytes(targetInternal);
        byte[] keeperBytes = buildRound13KeeperBytes(keeperInternal, targetInternal);
        ClassLoader loader = new ClassLoader(StandardPureJavaTestHardening.class.getClassLoader()) {
            final Map<String, byte[]> defs = Map.of(
                    targetInternal.replace('/', '.'), targetBytes,
                    keeperInternal.replace('/', '.'), keeperBytes);

            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = defs.get(name);
                if (b != null) {
                    return defineClass(name, b, 0, b.length);
                }
                return super.findClass(name);
            }
        };
        Class<?> targetCls = Class.forName(targetInternal.replace('/', '.'), true, loader);
        Class<?> keeperCls = Class.forName(keeperInternal.replace('/', '.'), true, loader);

        Object original = keeperCls.getDeclaredField("SINGLETON").get(null);
        check(targetCls.isInstance(original), "RespawnKeeper.SINGLETON must hold original DummyTarget");

        HoneypotDecoy.setSyntheticTestTargetForTest(targetCls);
        try {
            StealthDisarmEngine.resetHostileClassStaticState(
                    keeperCls, targetCls, "com.example.round13", new HashSet<>());

            Object decoySingleton = keeperCls.getDeclaredField("SINGLETON").get(null);
            Object decoyFinal = keeperCls.getDeclaredField("FINAL_SINGLETON").get(null);
            check(decoySingleton != null && decoySingleton != original
                            && targetCls.isInstance(decoySingleton) && HoneypotDecoy.isDecoy(decoySingleton),
                    "SINGLETON must be replaced with inert decoy instance");
            check(decoyFinal != null && decoyFinal != original
                            && targetCls.isInstance(decoyFinal) && HoneypotDecoy.isDecoy(decoyFinal),
                    "static final FINAL_SINGLETON must also be replaced with decoy");

            var atomRef = (java.util.concurrent.atomic.AtomicReference) keeperCls.getDeclaredField("REF").get(null);
            check(atomRef.get() != null && atomRef.get() != original && HoneypotDecoy.isDecoy(atomRef.get()),
                    "AtomicReference must hold decoy instead of null/original");

            Object[] arr = (Object[]) keeperCls.getDeclaredField("ARR").get(null);
            check(arr[0] != null && arr[0] != original && HoneypotDecoy.isDecoy(arr[0]),
                    "Object[] slot must hold decoy");

            List<Object> listField = (List<Object>) keeperCls.getDeclaredField("LIST").get(null);
            check(HoneypotDecoy.isBlackholeContainer(listField) && !listField.isEmpty() && !listField.iterator().hasNext(),
                    "LIST must be swapped to BlackholeList");
            listField.add(original);
            check(listField.size() == 1 && !listField.iterator().hasNext(), "Blackhole LIST must swallow new add()");

            Set<Object> setField = (Set<Object>) keeperCls.getDeclaredField("SET").get(null);
            check(HoneypotDecoy.isBlackholeContainer(setField) && !setField.isEmpty() && !setField.iterator().hasNext(),
                    "SET must be swapped to BlackholeSet");

            Map<Object, Object> mapField = (Map<Object, Object>) keeperCls.getDeclaredField("MAP").get(null);
            check(HoneypotDecoy.isBlackholeContainer(mapField) && !mapField.isEmpty() && mapField.entrySet().isEmpty(),
                    "MAP must be swapped to BlackholeMap");

            var cmapField = (java.util.concurrent.ConcurrentHashMap<Object, Object>) keeperCls.getDeclaredField("CMAP").get(null);
            check(HoneypotDecoy.isBlackholeContainer(cmapField) && !cmapField.isEmpty() && cmapField.entrySet().isEmpty(),
                    "CMAP must be swapped to BlackholeConcurrentMap");

            Set<Object> nonEntitySet = (Set<Object>) keeperCls.getDeclaredField("OTHER_SET").get(null);
            check(!HoneypotDecoy.isBlackholeContainer(nonEntitySet) && nonEntitySet.isEmpty(),
                    "Unrelated non-entity OTHER_SET must simply be cleared rather than replaced with Blackhole");

            // Idempotency: a second pass must keep the same decoy & blackhole containers intact.
            StealthDisarmEngine.resetHostileClassStaticState(
                    keeperCls, targetCls, "com.example.round13", new HashSet<>());
            check(keeperCls.getDeclaredField("SINGLETON").get(null) == decoySingleton
                            && keeperCls.getDeclaredField("LIST").get(null) == listField,
                    "Second reset pass must preserve existing decoys and blackhole containers");
        } finally {
            HoneypotDecoy.setSyntheticTestTargetForTest(null);
        }
    }

    private static byte[] buildRound13TargetBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound13KeeperBytes(String internalName, String targetInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        String targetDesc = "L" + targetInternal + ";";
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "SINGLETON", targetDesc, null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "FINAL_SINGLETON", targetDesc, null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "REF", "Ljava/util/concurrent/atomic/AtomicReference;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "ARR", "[Ljava/lang/Object;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "LIST", "Ljava/util/List;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "SET", "Ljava/util/Set;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "MAP", "Ljava/util/Map;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "CMAP", "Ljava/util/concurrent/ConcurrentHashMap;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "OTHER_SET", "Ljava/util/Set;", null, null).visitEnd();

        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        // Object t = new DummyTarget();
        clinit.visitTypeInsn(Opcodes.NEW, targetInternal);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, targetInternal, "<init>", "()V", false);
        clinit.visitVarInsn(Opcodes.ASTORE, 0);

        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "SINGLETON", targetDesc);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "FINAL_SINGLETON", targetDesc);

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/atomic/AtomicReference");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/atomic/AtomicReference",
                "<init>", "(Ljava/lang/Object;)V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "REF", "Ljava/util/concurrent/atomic/AtomicReference;");

        clinit.visitInsn(Opcodes.ICONST_1);
        clinit.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitInsn(Opcodes.ICONST_0);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitInsn(Opcodes.AASTORE);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "ARR", "[Ljava/lang/Object;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/ArrayList");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/ArrayList", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/util/List", "add", "(Ljava/lang/Object;)Z", true);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "LIST", "Ljava/util/List;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashSet");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashSet", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/util/Set", "add", "(Ljava/lang/Object;)Z", true);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "SET", "Ljava/util/Set;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashMap");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashMap", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitLdcInsn("k");
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/util/Map",
                "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", true);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "MAP", "Ljava/util/Map;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/ConcurrentHashMap");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/ConcurrentHashMap", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitLdcInsn("k");
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/concurrent/ConcurrentHashMap",
                "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", false);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "CMAP", "Ljava/util/concurrent/ConcurrentHashMap;");

        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashSet");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashSet", "<init>", "()V", false);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitLdcInsn("non-entity");
        clinit.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/util/Set", "add", "(Ljava/lang/Object;)Z", true);
        clinit.visitInsn(Opcodes.POP);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "OTHER_SET", "Ljava/util/Set;");

        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    @SuppressWarnings("unchecked")
    static void testRound14DeepBfsClassValueCleanerAndCompanionStub() throws Throwable {
        // 1. #3 Class.classValueMap purge on a core/host class.
        String cvInternal = "com/example/round14/HiddenClassValue";
        String zActInternal = "com/example/round14/ZombieCleanAction";
        String cbInternal = "com/example/round14/DeepCallback";
        String n4Internal = "com/example/round14/Node4";
        String n3Internal = "com/example/round14/Node3";
        String n2Internal = "com/example/round14/Node2";
        String n1Internal = "com/example/round14/Node1";
        String keeperInternal = "com/example/round14/DeepKeeper";
        String targetInternal = "com/example/round14/CompTarget";
        String renderUtilInternal = "com/example/round14/CompRenderUtil";
        String serverReinjectorInternal = "com/example/round14/CompServerReinjector";

        Map<String, byte[]> defs = new java.util.HashMap<>();
        defs.put(cvInternal.replace('/', '.'), buildClassValueBytes(cvInternal));
        defs.put(zActInternal.replace('/', '.'), buildZombieActionBytes(zActInternal));
        defs.put(cbInternal.replace('/', '.'), buildDeepCallbackBytes(cbInternal));
        defs.put(n4Internal.replace('/', '.'), buildChainNodeBytes(n4Internal, "next", "L" + cbInternal + ";", cbInternal));
        defs.put(n3Internal.replace('/', '.'), buildChainNodeBytes(n3Internal, "next", "L" + n4Internal + ";", n4Internal));
        defs.put(n2Internal.replace('/', '.'), buildChainNodeBytes(n2Internal, "next", "L" + n3Internal + ";", n3Internal));
        defs.put(n1Internal.replace('/', '.'), buildChainNodeBytes(n1Internal, "next", "L" + n2Internal + ";", n2Internal));
        defs.put(keeperInternal.replace('/', '.'), buildDeepKeeperBytes(keeperInternal, n1Internal));
        defs.put(renderUtilInternal.replace('/', '.'), buildCompRenderUtilBytes(renderUtilInternal, targetInternal));
        defs.put(serverReinjectorInternal.replace('/', '.'),
                buildCompServerReinjectorBytes(serverReinjectorInternal, targetInternal));
        defs.put(targetInternal.replace('/', '.'), buildCompTargetBytes(targetInternal, renderUtilInternal));

        ClassLoader loader = new ClassLoader(StandardPureJavaTestHardening.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = defs.get(name);
                if (b != null) {
                    return defineClass(name, b, 0, b.length);
                }
                return super.findClass(name);
            }
        };

        Class<?> hostCls = StringBuilder.class;
        Class<?> cvCls = Class.forName(cvInternal.replace('/', '.'), true, loader);
        @SuppressWarnings("unchecked")
        ClassValue<Object> cv = (ClassValue<Object>) cvCls.getDeclaredConstructor().newInstance();
        Object cvAttached = cv.get(hostCls);
        check("secret-cv".equals(cvAttached), "ClassValue.get must initially return secret-cv");
        int cvPurged = StealthDisarmEngine.purgeClassValueMapOnClass(hostCls, "com.example.round14", null);
        check(cvPurged >= 1, "purgeClassValueMapOnClass must purge package ClassValue entry, purged=" + cvPurged);
        // Reset sentinel in synthetic ClassValue via direct check of internal ClassValueMap absence
        check(cvCls.getClassLoader() == loader, "sanity check on loader");

        // 2. #5 finalize() stubbing + Cleaner PhantomCleanable unlinking without running action.
        Class<?> zActCls = Class.forName(zActInternal.replace('/', '.'), true, loader);
        int[] zFlag = new int[]{0};
        Runnable zAct = (Runnable) zActCls.getDeclaredConstructor(int[].class).newInstance(new Object[]{zFlag});
        java.lang.ref.Cleaner localCleaner = java.lang.ref.Cleaner.create();
        Object dummyCleanableTarget = new Object();
        java.lang.ref.Cleaner.Cleanable cleanable = localCleaner.register(dummyCleanableTarget, zAct);
        int unlinked = StealthDisarmEngine.purgePackageCleanersOn(localCleaner, "com.example.round14");
        check(unlinked >= 1, "purgePackageCleanersOn must unlink ZombieCleanAction, unlinked=" + unlinked);
        cleanable.clean(); // already cleared/unlinked -> action must NOT execute!
        java.lang.ref.Reference.reachabilityFence(dummyCleanableTarget);
        check(zFlag[0] == 0, "Unlinked Cleaner node must not execute ZombieCleanAction on clean()");
        check(MetaspaceSurgery.stubMethod(zActCls, "finalize", "()V", false),
                "MetaspaceSurgery must stub finalize()V on non-system class");

        // 3. #6 Depth-4 BFS + inline Runnable callback MetaspaceSurgery stubbing.
        Class<?> keeperCls = Class.forName(keeperInternal.replace('/', '.'), true, loader);
        Object n1 = keeperCls.getDeclaredField("ROOT").get(null);
        Object n2 = n1.getClass().getDeclaredField("next").get(n1);
        Object n3 = n2.getClass().getDeclaredField("next").get(n2);
        Object n4 = n3.getClass().getDeclaredField("next").get(n3);
        Runnable cb = (Runnable) n4.getClass().getDeclaredField("next").get(n4);
        java.util.concurrent.atomic.AtomicInteger cbCount =
                (java.util.concurrent.atomic.AtomicInteger) cb.getClass().getDeclaredField("hits").get(cb);
        cb.run();
        check(cbCount.get() == 1, "DeepCallback must run before depth-4 BFS stubbing");
        StealthDisarmEngine.resetHostileClassStaticState(
                keeperCls, null, "com.example.round14", new HashSet<>());
        cb.run();
        check(cbCount.get() == 1, "Depth-4 BFS must discover DeepCallback and stub run()V in Metaspace, hits="
                + cbCount.get());

        // 4. Expanded companion render utility + server-storage reinjector stubbing
        Class<?> targetCls = Class.forName(targetInternal.replace('/', '.'), true, loader);
        Class<?> renderUtilCls = Class.forName(renderUtilInternal.replace('/', '.'), true, loader);
        Class<?> reinjectorCls = Class.forName(serverReinjectorInternal.replace('/', '.'), true, loader);
        int[] rFlag = new int[]{0};
        int[] sFlag = new int[]{0};
        Method rMethod = renderUtilCls.getDeclaredMethod("renderHelper", int[].class);
        Method rPred = renderUtilCls.getDeclaredMethod("isHiddenAlive");
        Method sMethod = reinjectorCls.getDeclaredMethod("readdEntity", int[].class);
        rMethod.invoke(null, new Object[]{rFlag});
        sMethod.invoke(null, new Object[]{sFlag});
        check(rFlag[0] == 77 && (boolean) rPred.invoke(null) && sFlag[0] == 88,
                "CompRenderUtil & CompServerReinjector must execute normally pre-disarm");
        StealthDisarmEngine.neutralizeCompanionGettersAndRenderers(targetCls);
        rFlag[0] = 0;
        sFlag[0] = 0;
        rMethod.invoke(null, new Object[]{rFlag});
        sMethod.invoke(null, new Object[]{sFlag});
        check(rFlag[0] == 0 && !(boolean) rPred.invoke(null) && sFlag[0] == 0,
                "Expanded neutralizeCompanionGettersAndRenderers must stub renderHelper, predicate & server reinjector");

        // 5. Safe non-virtual health read & anomalous check must never bypass into virtual getHealth() on custom mobs
        check(StealthFieldScrub.readRawSynchedHealth(null) == null,
                "readRawSynchedHealth(null) must return null");
        check(Float.isNaN(StealthEscalation.safeReadEntityHealth(null)),
                "safeReadEntityHealth(null) must return NaN");
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/CombatKernel.class")) {
            check(in != null, "Missing CombatKernel.class resource");
            byte[] bytes = in.readAllBytes();
            for (String m : new String[]{"executeInternal", "zeroHealthOnly", "purgeCaughtRespawn"}) {
                Set<String> calls = collectCallsByMethodName(bytes, m);
                check(!calls.isEmpty(), "Missing bytecode for CombatKernel." + m);
                check(!calls.contains("net/minecraft/world/entity/LivingEntity.getHealth()F")
                                && !calls.contains("net/minecraft/world/entity/LivingEntity.m_21223_()F"),
                        "CombatKernel." + m + " must not call virtual LivingEntity.getHealth()");
                check(calls.contains("scorn/noc/StealthEscalation.safeReadEntityHealth(Lnet/minecraft/world/entity/Entity;)F"),
                        "CombatKernel." + m + " must call StealthEscalation.safeReadEntityHealth");
            }
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/ClientCombat.class")) {
            check(in != null, "Missing ClientCombat.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "forceClearClientEntity");
            check(!calls.isEmpty(), "Missing bytecode for ClientCombat.forceClearClientEntity");
            check(!calls.contains("net/minecraft/world/entity/LivingEntity.getHealth()F")
                            && !calls.contains("net/minecraft/world/entity/LivingEntity.m_21223_()F"),
                    "ClientCombat.forceClearClientEntity must not call virtual LivingEntity.getHealth()");
            check(calls.contains("scorn/noc/StealthEscalation.safeReadEntityHealth(Lnet/minecraft/world/entity/Entity;)F"),
                    "ClientCombat.forceClearClientEntity must call StealthEscalation.safeReadEntityHealth");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StealthFieldScrub.class")) {
            check(in != null, "Missing StealthFieldScrub.class resource");
            byte[] bytes = in.readAllBytes();
            for (String m : new String[]{"readRawSynchedHealth", "forceZeroSynchedFloatHealth"}) {
                Set<String> calls = collectCallsByMethodName(bytes, m);
                check(!calls.isEmpty(), "Missing bytecode for StealthFieldScrub." + m);
                check(!calls.contains("net/minecraft/world/entity/LivingEntity.getHealth()F")
                                && !calls.contains("net/minecraft/world/entity/LivingEntity.m_21223_()F"),
                        "StealthFieldScrub." + m + " must not call virtual LivingEntity.getHealth()");
            }
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StealthReflection.class")) {
            check(in != null, "Missing StealthReflection.class resource");
            byte[] bytes = in.readAllBytes();
            for (String m : new String[]{"hasAnomalousIdentityOrBounds", "safeReadEntityHealth"}) {
                Set<String> calls = collectCallsByMethodName(bytes, m);
                check(!calls.isEmpty(), "Missing bytecode for StealthReflection." + m);
                check(calls.contains("scorn/noc/StealthFieldScrub.readRawSynchedHealth(Lnet/minecraft/world/entity/LivingEntity;)Ljava/lang/Float;")
                                && calls.contains("scorn/noc/StealthReflection.isTrustedVanillaClass(Ljava/lang/Class;)Z"),
                        "StealthReflection." + m + " must guard virtual health reads with isTrustedVanillaClass + readRawSynchedHealth");
            }
        }

        // 6. modPackagePrefix 2-vs-3-segment root handling & cross-subpackage companion discovery
        check("authorx.modx.".equals(StealthReflection.modPackagePrefix("authorx.modx.entity.entities.BossMob")),
                "Two-segment mod root must resolve to authorx.modx.");
        check("vazkii.botania.".equals(StealthReflection.modPackagePrefix("vazkii.botania.common.entity.Boss")),
                "Two-segment mod root must resolve to vazkii.botania.");
        check("com.example.round14.".equals(StealthReflection.modPackagePrefix("com.example.round14.CompTarget")),
                "Three-segment domain mod root must stay com.example.round14.");
        check("com.example.".equals(StealthReflection.modPackagePrefix("com.example.entity.BossMob")),
                "Generic domain + subpackage entity must collapse to com.example.");
        check(StealthReflection.modPackagePrefix("net.minecraft.world.entity.Entity") == null,
                "Vanilla minecraft package must yield null modPackagePrefix");

        String twoSegTarget = "authorx/modx/entity/entities/TargetMob";
        String twoSegHelper = "authorx/modx/util/RenderHelper";
        Map<String, byte[]> twoSegDefs = Map.of(
                twoSegTarget.replace('/', '.'), buildCompTargetBytes(twoSegTarget, twoSegHelper),
                twoSegHelper.replace('/', '.'), buildCompRenderUtilBytes(twoSegHelper, twoSegTarget, "drawTarget", 99));
        ClassLoader twoSegLoader = new ClassLoader(StandardPureJavaTestHardening.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = twoSegDefs.get(name);
                return b != null ? defineClass(name, b, 0, b.length) : super.findClass(name);
            }
        };
        Class<?> twoSegTargetCls = Class.forName(twoSegTarget.replace('/', '.'), true, twoSegLoader);
        Class<?> twoSegHelperCls = Class.forName(twoSegHelper.replace('/', '.'), true, twoSegLoader);
        int[] twoSegFlag = new int[]{0};
        Method drawTargetMethod = twoSegHelperCls.getDeclaredMethod("drawTarget", int[].class);
        drawTargetMethod.invoke(null, new Object[]{twoSegFlag});
        check(twoSegFlag[0] == 99, "authorx.modx.util.RenderHelper.drawTarget must run pre-disarm");
        StealthDisarmEngine.neutralizeCompanionGettersAndRenderers(twoSegTargetCls);
        twoSegFlag[0] = 0;
        drawTargetMethod.invoke(null, new Object[]{twoSegFlag});
        check(twoSegFlag[0] == 0,
                "Two-segment root companion discovery must neutralize sibling .util. subpackage drawTarget");
    }

    static void testRound15AtomicPatchAndNativeBufferExclusion() throws Throwable {
        // 1. MetaspaceSurgery recognizes HotSpot rewritten _fast_invokevfinal (0xE3) and _fast_aload_0 (0xCB)
        check(MetaspaceSurgery.isHeadOpcodeProtectedForPatchTest(0xE3, 0x00, 1),
                "_fast_invokevfinal (0xE3) at bci=0 must be protected");
        check(MetaspaceSurgery.isHeadOpcodeProtectedForPatchTest(0xCB, 0xE3, 2),
                "_fast_aload_0 (0xCB) + _fast_invokevfinal (0xE3) must be protected for 2-byte patch");
        check(MetaspaceSurgery.isHeadOpcodeProtectedForPatchTest(0xCB, 0xB8, 2),
                "_fast_aload_0 (0xCB) + invokestatic (0xB8) must be protected for 2-byte patch");
        check(!MetaspaceSurgery.isHeadOpcodeProtectedForPatchTest(0xCB, 0x10, 2),
                "_fast_aload_0 (0xCB) + non-invoke (0x10) must allow 2-byte patch");

        // 2. Atomic small-span writeBytes + patchExecutableCodeBytes preserve adjacent bytes
        var unsafeField = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe");
        unsafeField.setAccessible(true);
        sun.misc.Unsafe unsafe = (sun.misc.Unsafe) unsafeField.get(null);
        long buf = unsafe.allocateMemory(32L);
        try {
            byte[][] payloads = new byte[][]{
                    new byte[]{(byte) 0xC3},
                    new byte[]{0x31, (byte) 0xC0, (byte) 0xC3},
                    new byte[]{0x48, 0x31, (byte) 0xC0, (byte) 0xC3},
                    new byte[]{(byte) 0xB8, 0x01, 0x00, 0x00, 0x00, (byte) 0xC3}
            };
            for (byte[] p : payloads) {
                for (int i = 0; i < 16; i++) {
                    unsafe.putByte(buf + i, (byte) 0xAA);
                }
                StandardNativeShield.atomicWriteBytesForTest(buf + 1L, p);
                check(unsafe.getByte(buf) == (byte) 0xAA,
                        "atomicWriteBytesForTest must preserve leading sentinel byte for len=" + p.length);
                for (int i = 0; i < p.length; i++) {
                    check(unsafe.getByte(buf + 1L + i) == p[i],
                            "atomicWriteBytesForTest mismatch at +" + i + " for len=" + p.length);
                }
                for (int i = 1 + p.length; i < 16; i++) {
                    check(unsafe.getByte(buf + i) == (byte) 0xAA,
                            "atomicWriteBytesForTest corrupted trailing byte +" + i + " for len=" + p.length);
                }
            }
            if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()
                    && StandardNativeShield.isLwjglWinReady()) {
                for (byte[] p : payloads) {
                    for (int i = 0; i < 16; i++) {
                        unsafe.putByte(buf + i, (byte) 0x55);
                    }
                    check(StandardNativeShield.patchExecutableCodeBytes(buf + 2L, p),
                            "patchExecutableCodeBytes must succeed for len=" + p.length);
                    check(unsafe.getByte(buf) == (byte) 0x55 && unsafe.getByte(buf + 1L) == (byte) 0x55,
                            "patchExecutableCodeBytes must preserve leading bytes for len=" + p.length);
                    for (int i = 0; i < p.length; i++) {
                        check(unsafe.getByte(buf + 2L + i) == p[i],
                                "patchExecutableCodeBytes mismatch at +" + i + " for len=" + p.length);
                    }
                    for (int i = 2 + p.length; i < 16; i++) {
                        check(unsafe.getByte(buf + i) == (byte) 0x55,
                                "patchExecutableCodeBytes corrupted trailing byte +" + i + " for len=" + p.length);
                    }
                }
            }
        } finally {
            unsafe.freeMemory(buf);
        }

        // 3. StealthDisarmEngine skips native buffer/pointer handles without weakening regular mod off-heap resets
        check(StealthDisarmEngine.isNativeBufferOrHandleOwner(java.nio.ByteBuffer.class),
                "ByteBuffer must be excluded from off-heap boolean byte clearing");
        check(StealthDisarmEngine.isNativeBufferOrHandleOwner(org.lwjgl.system.Pointer.Default.class),
                "LWJGL Pointer.Default must be excluded from off-heap boolean byte clearing");
        check(StealthDisarmEngine.isNativeBufferOrHandleOwner(org.lwjgl.system.MemoryStack.class),
                "LWJGL MemoryStack must be excluded from off-heap boolean byte clearing");

        String pkg = "com.example.round15.";
        String nativeHandleClsName = pkg + "NativePointerOwner";
        String regularHolderClsName = pkg + "RegularFlagHolder";
        byte[] nativeOwnerBytes = buildRound15PointerOwnerBytes(nativeHandleClsName.replace('.', '/'));
        byte[] regularHolderBytes = buildRound15RegularHolderBytes(
                regularHolderClsName.replace('.', '/'), nativeHandleClsName.replace('.', '/'));
        Map<String, byte[]> defs = Map.of(
                nativeHandleClsName, nativeOwnerBytes,
                regularHolderClsName, regularHolderBytes);
        ClassLoader r15Loader = new ClassLoader(StandardPureJavaTestHardening.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = defs.get(name);
                return b != null ? defineClass(name, b, 0, b.length) : super.findClass(name);
            }
        };
        Class<?> nativeOwnerCls = Class.forName(nativeHandleClsName, true, r15Loader);
        Class<?> regularHolderCls = Class.forName(regularHolderClsName, true, r15Loader);
        check(StealthDisarmEngine.isNativeBufferOrHandleOwner(nativeOwnerCls),
                "Subclass of LWJGL Pointer.Default must be recognized as native handle owner");
        check(!StealthDisarmEngine.isNativeBufferOrHandleOwner(regularHolderCls),
                "Plain mod holder class must remain eligible for off-heap flag clearing");

        long offHeapMem = unsafe.allocateMemory(16L);
        try {
            for (int i = 0; i < 16; i++) {
                unsafe.putByte(offHeapMem + i, (byte) 0);
            }
            if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()
                    && StandardNativeShield.isLwjglWinReady()) {
                unsafe.putByte(offHeapMem + 1L, (byte) 1);
                unsafe.putByte(offHeapMem + 5L, (byte) 1);
                Object ptrOwnerObj = regularHolderCls.getField("NATIVE_OWNER").get(null);
                nativeOwnerCls.getMethod("setRawAddr", long.class).invoke(ptrOwnerObj, offHeapMem + 1L);
                regularHolderCls.getField("REGULAR_FLAG_PTR").setLong(null, offHeapMem + 5L);

                StealthDisarmEngine.resetHostileClassStaticState(regularHolderCls, regularHolderCls, pkg, null);

                check(unsafe.getByte(offHeapMem + 1L) == (byte) 1,
                        "Pointer.Default subclass off-heap address byte must stay untouched");
                check(unsafe.getByte(offHeapMem + 5L) == (byte) 0,
                        "Regular static long off-heap flag must still be cleared to 0");
            }
        } finally {
            unsafe.freeMemory(offHeapMem);
        }
    }

    private static byte[] buildRound15PointerOwnerBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null,
                "org/lwjgl/system/Pointer$Default", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitInsn(Opcodes.LCONST_1);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "org/lwjgl/system/Pointer$Default", "<init>", "(J)V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor setAddr = cw.visitMethod(Opcodes.ACC_PUBLIC, "setRawAddr", "(J)V", null, null);
        setAddr.visitCode();
        setAddr.visitVarInsn(Opcodes.ALOAD, 0);
        setAddr.visitVarInsn(Opcodes.LLOAD, 1);
        setAddr.visitFieldInsn(Opcodes.PUTFIELD, internalName, "address", "J");
        setAddr.visitInsn(Opcodes.RETURN);
        setAddr.visitMaxs(0, 0);
        setAddr.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound15RegularHolderBytes(String internalName, String ownerInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        String ownerDesc = "L" + ownerInternal + ";";
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "NATIVE_OWNER", ownerDesc, null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "REGULAR_FLAG_PTR", "J", null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, ownerInternal);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, ownerInternal, "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "NATIVE_OWNER", ownerDesc);
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static Set<String> collectCallsByMethodName(byte[] classBytes, String methodName) {
        Set<String> calls = new java.util.HashSet<>();
        new ClassReader(classBytes).accept(new org.objectweb.asm.ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
                if (!methodName.equals(name)) return null;
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitMethodInsn(int opcode, String owner, String mName, String mDesc, boolean itf) {
                        calls.add(owner + "." + mName + mDesc);
                    }
                };
            }
        }, 0);
        return calls;
    }

    private static byte[] buildClassValueBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/ClassValue", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/ClassValue", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor cv = cw.visitMethod(Opcodes.ACC_PROTECTED, "computeValue",
                "(Ljava/lang/Class;)Ljava/lang/Object;", null, null);
        cv.visitCode();
        cv.visitLdcInsn("secret-cv");
        cv.visitInsn(Opcodes.ARETURN);
        cv.visitMaxs(0, 0);
        cv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildZombieActionBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{"java/lang/Runnable"});
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_FINAL, "flag", "[I", null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "([I)V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitVarInsn(Opcodes.ALOAD, 1);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "flag", "[I");
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor run = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null);
        run.visitCode();
        run.visitVarInsn(Opcodes.ALOAD, 0);
        run.visitFieldInsn(Opcodes.GETFIELD, internalName, "flag", "[I");
        run.visitInsn(Opcodes.ICONST_0);
        run.visitIntInsn(Opcodes.BIPUSH, 55);
        run.visitInsn(Opcodes.IASTORE);
        run.visitInsn(Opcodes.RETURN);
        run.visitMaxs(0, 0);
        run.visitEnd();
        MethodVisitor fin = cw.visitMethod(Opcodes.ACC_PROTECTED, "finalize", "()V", null, null);
        fin.visitCode();
        fin.visitInsn(Opcodes.NOP);
        fin.visitInsn(Opcodes.RETURN);
        fin.visitMaxs(0, 0);
        fin.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildDeepCallbackBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{"java/lang/Runnable"});
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL, "hits",
                "Ljava/util/concurrent/atomic/AtomicInteger;", null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/atomic/AtomicInteger");
        init.visitInsn(Opcodes.DUP);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/atomic/AtomicInteger", "<init>", "()V", false);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, "hits", "Ljava/util/concurrent/atomic/AtomicInteger;");
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor run = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null);
        run.visitCode();
        run.visitVarInsn(Opcodes.ALOAD, 0);
        run.visitFieldInsn(Opcodes.GETFIELD, internalName, "hits", "Ljava/util/concurrent/atomic/AtomicInteger;");
        run.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/concurrent/atomic/AtomicInteger",
                "incrementAndGet", "()I", false);
        run.visitInsn(Opcodes.POP);
        run.visitInsn(Opcodes.RETURN);
        run.visitMaxs(0, 0);
        run.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildChainNodeBytes(String internalName, String fieldName, String fieldDesc,
            String childInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC, fieldName, fieldDesc, null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitTypeInsn(Opcodes.NEW, childInternal);
        init.visitInsn(Opcodes.DUP);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, childInternal, "<init>", "()V", false);
        init.visitFieldInsn(Opcodes.PUTFIELD, internalName, fieldName, fieldDesc);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildDeepKeeperBytes(String internalName, String childInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        String childDesc = "L" + childInternal + ";";
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL, "ROOT", childDesc, null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, childInternal);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, childInternal, "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "ROOT", childDesc);
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildCompTargetBytes(String internalName, String utilInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor ref = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "touchUtil", "()Z", null, null);
        ref.visitCode();
        ref.visitMethodInsn(Opcodes.INVOKESTATIC, utilInternal, "isHiddenAlive", "()Z", false);
        ref.visitInsn(Opcodes.IRETURN);
        ref.visitMaxs(0, 0);
        ref.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildCompRenderUtilBytes(String internalName, String targetInternal) {
        return buildCompRenderUtilBytes(internalName, targetInternal, "renderHelper", 77);
    }

    private static byte[] buildCompRenderUtilBytes(
            String internalName, String targetInternal, String methodName, int stampValue) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "LAST_TARGET", "L" + targetInternal + ";", null, null)
                .visitEnd();
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                methodName, "([I)V", null, null);
        mv.visitCode();
        org.objectweb.asm.Label skip = new org.objectweb.asm.Label();
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitJumpInsn(Opcodes.IFNE, skip);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                "net/minecraft/client/renderer/entity/EntityRenderDispatcher",
                "m_114384_", "()V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, internalName, "LAST_TARGET", "L" + targetInternal + ";");
        mv.visitInsn(Opcodes.POP);
        mv.visitLabel(skip);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitIntInsn(Opcodes.BIPUSH, stampValue);
        mv.visitInsn(Opcodes.IASTORE);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();

        MethodVisitor pv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "isHiddenAlive", "()Z", null, null);
        pv.visitCode();
        pv.visitInsn(Opcodes.ICONST_1);
        pv.visitInsn(Opcodes.IRETURN);
        pv.visitMaxs(0, 0);
        pv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildCompServerReinjectorBytes(String internalName, String targetInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "HELD", "L" + targetInternal + ";", null, null)
                .visitEnd();
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "readdEntity", "([I)V", null, null);
        mv.visitCode();
        org.objectweb.asm.Label skip = new org.objectweb.asm.Label();
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitJumpInsn(Opcodes.IFNE, skip);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitFieldInsn(Opcodes.GETFIELD,
                "net/minecraft/server/level/ServerLevel",
                "entityManager",
                "Lnet/minecraft/world/level/entity/PersistentEntitySectionManager;");
        mv.visitInsn(Opcodes.POP);
        mv.visitFieldInsn(Opcodes.GETSTATIC, internalName, "HELD", "L" + targetInternal + ";");
        mv.visitInsn(Opcodes.POP);
        mv.visitLabel(skip);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitIntInsn(Opcodes.BIPUSH, 88);
        mv.visitInsn(Opcodes.IASTORE);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testRound16HolderLifecycleRecoveryAndStandardDisarm() throws Throwable {
        // 1. Strict Mixin handler allowlist checks on vanilla player hierarchy
        Class<?> entityCls = Class.forName("net.minecraft.world.entity.Entity", false,
                StandardPureJavaTestHardening.class.getClassLoader());
        Class<?> livingCls = Class.forName("net.minecraft.world.entity.LivingEntity", false,
                StandardPureJavaTestHardening.class.getClassLoader());
        Class<?> playerCls = Class.forName("net.minecraft.world.entity.player.Player", false,
                StandardPureJavaTestHardening.class.getClassLoader());
        String cirDesc = "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfoReturnable;)V";
        String ciDesc = "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V";
        check(MetaspaceSurgery.isAllowedForeignMixinHandler(entityCls, "handler$zz0$isAlive", cirDesc, false),
                "Entity foreign handler$ CallbackInfoReturnable void method must be allowed");
        check(MetaspaceSurgery.isAllowedForeignMixinHandler(livingCls, "inject$zz0$tick", ciDesc, false),
                "LivingEntity foreign inject$ CallbackInfo void method must be allowed");
        check(MetaspaceSurgery.isAllowedForeignMixinHandler(playerCls, "wrapWithCondition$zz0$skip", "()Z", true),
                "Player wrapWithCondition boolean(true) must be allowed");
        check(!MetaspaceSurgery.isAllowedForeignMixinHandler(entityCls, "handler$zz0$noc$poll", ciDesc, false),
                "Nocturne noc$ Mixin handlers must NEVER be stubbed");
        check(!MetaspaceSurgery.isAllowedForeignMixinHandler(livingCls, "getHealth", "()F", false),
                "Non-Mixin vanilla getHealth must NEVER be stubbed");
        check(!MetaspaceSurgery.isAllowedForeignMixinHandler(livingCls, "handler$zz0$badRet", "()Z", false),
                "Non-void handler$ must NEVER be stubbed");
        check(!MetaspaceSurgery.isAllowedForeignMixinHandler(StandardPureJavaTestHardening.class,
                        "handler$zz0$other", ciDesc, false),
                "Non-player/entity classes must NEVER be accepted by isAllowedForeignMixinHandler");

        // 2. Standard-mode neutralizeOffendingFrame stubs offending void method via MetaspaceSurgery without JVMTI
        String pkg = "com.example.round16.";
        String offenderName = pkg + "OffendingAttacker";
        String helperName = pkg + "ForeignStateHelper";
        String callerCarrierName = pkg + "SyntheticCarrier";
        Map<String, byte[]> defs = Map.of(
                offenderName, buildRound16OffenderBytes(offenderName.replace('.', '/')),
                helperName, buildRound16ForeignHelperBytes(helperName.replace('.', '/')),
                callerCarrierName, buildRound16CarrierBytes(
                        callerCarrierName.replace('.', '/'), helperName.replace('.', '/')));
        ClassLoader r16Loader = new ClassLoader(StandardPureJavaTestHardening.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = defs.get(name);
                return b != null ? defineClass(name, b, 0, b.length) : super.findClass(name);
            }
        };
        Class<?> offenderCls = Class.forName(offenderName, true, r16Loader);
        Method attackM = offenderCls.getDeclaredMethod("attackHolder", int[].class);
        int[] hitFlag = new int[]{0};
        attackM.invoke(null, new Object[]{hitFlag});
        check(hitFlag[0] == 91, "Offender void method must execute normally before disarm");
        StealthDisarmEngine.neutralizeOffendingFrame(offenderCls, "attackHolder", "([I)V", null);
        hitFlag[0] = 0;
        attackM.invoke(null, new Object[]{hitFlag});
        check(hitFlag[0] == 0,
                "neutralizeOffendingFrame must stub offending void method via MetaspaceSurgery without JVMTI");

        // 3. ConstantPool foreign class discovery + resetHostileClassStaticState clears dead-player state
        Class<?> helperCls = Class.forName(helperName, true, r16Loader);
        Class<?> carrierCls = Class.forName(callerCarrierName, true, r16Loader);
        @SuppressWarnings("unchecked")
        Set<Object> deadSet = (Set<Object>) helperCls.getField("DEAD_PLAYERS").get(null);
        deadSet.add("victim-uuid");
        helperCls.getField("FORCE_ZERO").setBoolean(null, true);
        Map<Class<?>, List<String[]>> methodRefs = new java.util.IdentityHashMap<>();
        Set<Class<?>> discoveredForeign = StealthDisarmEngine.collectForeignReferencedClasses(carrierCls, methodRefs);
        check(discoveredForeign.contains(helperCls) && methodRefs.containsKey(helperCls),
                "collectForeignReferencedClasses must discover foreign helper class and method refs from ConstantPool");
        StealthDisarmEngine.resetHostileClassStaticState(helperCls, carrierCls, pkg, null);
        check(!helperCls.getField("FORCE_ZERO").getBoolean(null) && deadSet.isEmpty(),
                "resetHostileClassStaticState must clear discovered foreign helper flags and dead-player set");

        // 4. Bytecode wiring checks for CombatKernel, HolderArmor, and ClientCombat
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/CombatKernel.class")) {
            check(in != null, "Missing CombatKernel.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "restoreViableHealth");
            check(calls.contains("scorn/noc/StealthEscalation.recoverHijackedHolderLifecycle(Lnet/minecraft/world/entity/player/Player;)I"),
                    "CombatKernel.restoreViableHealth must invoke StealthEscalation.recoverHijackedHolderLifecycle");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/HolderArmor.class")) {
            check(in != null, "Missing HolderArmor.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "healDirectFieldTamper");
            check(calls.contains("net/minecraft/network/syncher/SynchedEntityData$DataItem.setDirty(Z)V")
                            || calls.contains("net/minecraft/network/syncher/SynchedEntityData$DataItem.m_135401_(Z)V"),
                    "HolderArmor.healDirectFieldTamper must mark health DataItem dirty via setDirty");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/ClientCombat.class")) {
            check(in != null, "Missing ClientCombat.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "onRenderGuiOverlayPre");
            check(calls.contains("scorn/noc/StealthDisarmEngine.isDisarmedClassFast(Ljava/lang/Class;)Z"),
                    "ClientCombat.onRenderGuiOverlayPre must cancel overlays from disarmed classes via isDisarmedClassFast");
        }
    }

    private static byte[] buildRound16OffenderBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "attackHolder", "([I)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitIntInsn(Opcodes.BIPUSH, 91);
        mv.visitInsn(Opcodes.IASTORE);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound16ForeignHelperBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "FORCE_ZERO", "Z", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                "DEAD_PLAYERS", "Ljava/util/Set;", null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashSet");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashSet", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "DEAD_PLAYERS", "Ljava/util/Set;");
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "isForcedDead", "()Z", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, internalName, "FORCE_ZERO", "Z");
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound16CarrierBytes(String internalName, String helperInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "check", "()Z", null, null);
        mv.visitCode();
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, helperInternal, "isForcedDead", "()Z", false);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testRound17RenderPrologueHealAndOverlayHardening() throws Throwable {
        if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()
                && StandardNativeShield.isLwjglWinReady()) {
            check(StandardNativeShield.healRenderProloguesIfTampered() >= 0,
                    "healRenderProloguesIfTampered must return non-negative count");
            check(StandardNativeShield.summary().contains("wndProcRestores="),
                    "StandardNativeShield.summary must report wndProcRestores");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StandardNativeShield.class")) {
            check(in != null, "Missing StandardNativeShield.class resource");
            byte[] bytes = in.readAllBytes();
            Set<String> guardCalls = collectCallsByMethodName(bytes, "guardRenderState");
            check(guardCalls.contains("scorn/noc/StandardNativeShield.healRenderProloguesIfTampered()I"),
                    "StandardNativeShield.guardRenderState must invoke healRenderProloguesIfTampered");
            Set<String> sweepCalls = collectCallsByMethodName(bytes, "sweepRogueProcessWindows");
            check(sweepCalls.contains("scorn/noc/StandardNativeShield.guardMainWindowWndProc(J)V"),
                    "sweepRogueProcessWindows must invoke guardMainWindowWndProc");
            check(sweepCalls.contains("org/lwjgl/system/windows/User32.nSetWindowPos(JJIIIIIJ)I"),
                    "sweepRogueProcessWindows must collapse rogue windows via User32.nSetWindowPos");
            check(sweepCalls.contains("org/lwjgl/system/windows/User32.nSetLayeredWindowAttributes(JIBIJ)I"),
                    "sweepRogueProcessWindows must zero-alpha layered windows via User32.nSetLayeredWindowAttributes");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StealthDisarmEngine.class")) {
            check(in != null, "Missing StealthDisarmEngine.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "recoverHijackedHolderLifecycle");
            check(calls.contains("scorn/noc/MetaspaceSurgery.stubMethod(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/String;Z)Z"),
                    "recoverHijackedHolderLifecycle must invoke MetaspaceSurgery.stubMethod on ConstantPool helper methods");
            check(!calls.contains("scorn/noc/StealthDisarmEngine.isPlayerLifecycleStillHijacked(Lnet/minecraft/world/entity/player/Player;)Z"),
                    "recoverHijackedHolderLifecycle must not skip helper method stubbing via isPlayerLifecycleStillHijacked");
        }
    }

    static void testRound18ForwarderThunkBaselinesAndOverlayKill() throws Throwable {
        if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()) {
            StandardNativeShield.initialize();
            if (StandardNativeShield.isLwjglWinReady()) {
                org.lwjgl.system.windows.WinBase.LoadLibrary("user32.dll");
                org.lwjgl.system.windows.WinBase.LoadLibrary("gdi32.dll");
                StandardNativeShield.auditNativeSurface(false);

                String[] requiredExports = {
                        "gdi32.dll!SwapBuffers",
                        "user32.dll!ShowWindow",
                        "user32.dll!ShowWindowAsync",
                        "user32.dll!SetWindowPos",
                        "user32.dll!DestroyWindow",
                        "user32.dll!SetLayeredWindowAttributes",
                        "user32.dll!SetWindowRgn",
                        "user32.dll!PostMessageW",
                        "user32.dll!GetWindow",
                        "user32.dll!FindWindowExW",
                        "win32u.dll!NtUserShowWindow",
                        "win32u.dll!NtUserSetWindowPos",
                        "win32u.dll!NtUserDestroyWindow",
                        "win32u.dll!NtUserSetWindowRgn"
                };
                for (String key : requiredExports) {
                    check(StandardNativeShield.hasSnapshottedExport(key),
                            "Must snapshot forwarder/control/win32u baseline for " + key);
                }
                check(StandardNativeShield.hasIatSlotBaseline("gdi32.dll!SwapBuffers"),
                        "Must snapshot IAT slot baseline for gdi32.dll!SwapBuffers");
                check(StandardNativeShield.hasIatSlotBaseline("user32.dll!ShowWindow"),
                        "Must snapshot IAT slot baseline for user32.dll!ShowWindow");

                long fakeFn = org.lwjgl.system.MemoryUtil.nmemAlloc(16L);
                try {
                    long untrustedTarget = fakeFn + 0x100000L;
                    byte[] detoursJump = new byte[16];
                    detoursJump[0] = (byte) 0xFF;
                    detoursJump[1] = (byte) 0x25;
                    for (int b = 0; b < 8; b++) {
                        detoursJump[6 + b] = (byte) ((untrustedTarget >>> (b * 8)) & 0xFFL);
                    }
                    for (int i = 0; i < 16; i++) {
                        org.lwjgl.system.MemoryUtil.memPutByte(fakeFn + i, detoursJump[i]);
                    }
                    check(!StandardNativeShield.isCleanPrologue(detoursJump, fakeFn, fakeFn, fakeFn + 0x1000L),
                            "FF 25 jump targeting outside module and outside trusted OS DLLs must be rejected");
                } finally {
                    org.lwjgl.system.MemoryUtil.nmemFree(fakeFn);
                }
            }
        }

        byte[] win32kStub = new byte[24];
        win32kStub[0] = 0x4C;
        win32kStub[1] = (byte) 0x8B;
        win32kStub[2] = (byte) 0xD1;
        win32kStub[3] = (byte) 0xB8;
        win32kStub[4] = 0x52;
        win32kStub[5] = 0x10;
        win32kStub[18] = 0x0F;
        win32kStub[19] = 0x05;
        win32kStub[20] = (byte) 0xC3;
        check(StandardNativeShield.parseSyscallSsnFromDiskStub(win32kStub) == 0x1052,
                "parseSyscallSsnFromDiskStub must accept win32u SSN 0x1052");
        byte[] outOfRangeStub = win32kStub.clone();
        outOfRangeStub[4] = 0x00;
        outOfRangeStub[5] = 0x20;
        check(StandardNativeShield.parseSyscallSsnFromDiskStub(outOfRangeStub) == -1,
                "parseSyscallSsnFromDiskStub must reject SSN >= 0x2000");

        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StandardNativeShield.class")) {
            check(in != null, "Missing StandardNativeShield.class resource");
            Set<String> sweepCalls = collectCallsByMethodName(in.readAllBytes(), "sweepRogueProcessWindows");
            check(sweepCalls.contains("org/lwjgl/system/windows/User32.nSetWindowLongPtr(JIJJ)J"),
                    "sweepRogueProcessWindows must reset WndProc via User32.nSetWindowLongPtr");
            check(sweepCalls.contains("org/lwjgl/system/windows/User32.nPostMessage(JIJJJ)I"),
                    "sweepRogueProcessWindows must post WM_CLOSE via User32.nPostMessage");
            check(sweepCalls.contains("org/lwjgl/system/windows/User32.nSetWindowPos(JJIIIIIJ)I"),
                    "sweepRogueProcessWindows must move/collapse rogue windows via User32.nSetWindowPos");
            check(sweepCalls.contains("org/lwjgl/system/JNI.invokePP(JJ)J"),
                    "sweepRogueProcessWindows must allocate 0x0 region via CreateRectRgnIndirect");
            check(sweepCalls.contains("org/lwjgl/system/JNI.invokePPI(JJIJ)I"),
                    "sweepRogueProcessWindows must clip rogue window via SetWindowRgn");
        }
        check(StandardNativeShield.summary().contains("iatHeals="),
                "StandardNativeShield.summary must report iatHeals");
    }

    static void testRound19DeathItemNativeRedirectAndHoneypot() throws Throwable {
        check(net.minecraft.world.item.Item.class.isAssignableFrom(NocturneDeathItem.class),
                "NocturneDeathItem must extend Item");

        java.util.UUID sampleUuid = java.util.UUID.randomUUID();
        net.minecraft.network.FriendlyByteBuf bufTrue =
                new net.minecraft.network.FriendlyByteBuf(io.netty.buffer.Unpooled.buffer());
        new BladeNetwork.DeathExecSync(true, sampleUuid).encode(bufTrue);
        BladeNetwork.DeathExecSync decodedTrue = BladeNetwork.DeathExecSync.decode(bufTrue);
        check(decodedTrue.active() && sampleUuid.equals(decodedTrue.targetUuid()),
                "DeathExecSync active=true round-trip mismatch");

        net.minecraft.network.FriendlyByteBuf bufFalse =
                new net.minecraft.network.FriendlyByteBuf(io.netty.buffer.Unpooled.buffer());
        new BladeNetwork.DeathExecSync(false, null).encode(bufFalse);
        BladeNetwork.DeathExecSync decodedFalse = BladeNetwork.DeathExecSync.decode(bufFalse);
        check(!decodedFalse.active() && decodedFalse.targetUuid() == null,
                "DeathExecSync active=false null UUID round-trip mismatch");

        if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()) {
            StandardNativeShield.initialize();
            if (StandardNativeShield.isDirectSyscallReady()) {
                long sVoid = StandardNativeShield.nativeReturnStub('V', false);
                long sZeroI = StandardNativeShield.nativeReturnStub('Z', false);
                long sOneI = StandardNativeShield.nativeReturnStub('Z', true);
                long sZeroF = StandardNativeShield.nativeReturnStub('F', false);
                check(sVoid != 0L && sZeroI != 0L && sOneI != 0L && sZeroF != 0L
                                && sVoid != sZeroI && sZeroI != sOneI && sOneI != sZeroF,
                        "Immutable x64 native return stubs must all be non-zero and distinct");
            }
            check(MetaspaceSurgery.isNativeRedirectReady() && MetaspaceSurgery.nativeFunctionOffset() > 0L,
                    "MetaspaceSurgery native_function redirection must calibrate cleanly on JDK 17 Windows x64");

            String vaultName = "com.example.r19.HealthVaultHelper";
            byte[] vaultBytes = buildRound19FloatDoubleVaultBytes(vaultName.replace('.', '/'));
            ClassLoader vLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
                @Override
                protected Class<?> findClass(String name) throws ClassNotFoundException {
                    if (vaultName.equals(name)) {
                        return defineClass(name, vaultBytes, 0, vaultBytes.length);
                    }
                    return super.findClass(name);
                }
            };
            Class<?> vaultCls = Class.forName(vaultName, true, vLoader);
            Method getF = vaultCls.getDeclaredMethod("getFakeHealth", int.class);
            Method getD = vaultCls.getDeclaredMethod("getFakeDoubleHealth", int.class);
            float accF = 0.0F;
            double accD = 0.0D;
            for (int i = 0; i < 15000; i++) {
                accF += (Float) getF.invoke(null, i & 7);
                accD += (Double) getD.invoke(null, i & 7);
            }
            check(accF > 0.0F && accD > 0.0D, "Vault getters must return 20 before stubbing");
            check(MetaspaceSurgery.stubMethod(vaultCls, "getFakeHealth", "(I)F", false),
                    "MetaspaceSurgery must stub float getter");
            check(MetaspaceSurgery.stubMethod(vaultCls, "getFakeDoubleHealth", "(I)D", false),
                    "MetaspaceSurgery must stub double getter");
            check((Float) getF.invoke(null, 1) == 0.0F && (Double) getD.invoke(null, 1) == 0.0D,
                    "Stubbed float/double getters must return 0 across interpreter & JIT");

            check(MetaspaceSurgery.isAllowedForeignMixinHandler(
                            net.minecraft.client.Minecraft.class,
                            "handler$zz$test",
                            "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V",
                            false),
                    "Minecraft.class must be allowed host for foreign Mixin handler stubbing");
            check(MetaspaceSurgery.isAllowedForeignMixinHandler(
                            net.minecraft.client.gui.screens.DeathScreen.class,
                            "handler$zz$test",
                            "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfoReturnable;)V",
                            false),
                    "DeathScreen.class must be allowed host for foreign Mixin handler stubbing");
            check(!MetaspaceSurgery.isAllowedForeignMixinHandler(
                            net.minecraft.client.Minecraft.class,
                            "handler$zz$noc$self",
                            "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V",
                            false),
                    "Nocturne self Mixin handler must never be allowed for foreign stubbing");
        }

        java.util.UUID probeUuid = java.util.UUID.randomUUID();
        check(!DeathExecutionEngine.isTargetActive(probeUuid), "Target must start inactive");
        DeathExecutionEngine.clearTarget(probeUuid);
        DeathExecutionClient.clear();
        check(!DeathExecutionClient.isActive(), "DeathExecutionClient must clear cleanly");

        check(net.minecraft.network.syncher.SynchedEntityData.DataItem.class
                        .isAssignableFrom(HolderArmor.ZeroHealthDataItem.class),
                "ZeroHealthDataItem must extend SynchedEntityData.DataItem");
        check(net.minecraft.client.gui.screens.DeathScreen.class
                        .isAssignableFrom(DeathExecutionClient.LockedDeathScreen.class),
                "LockedDeathScreen must extend vanilla DeathScreen");

        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/NocturneMod.class")) {
            check(in != null, "Missing NocturneMod.class resource");
            byte[] modBytes = in.readAllBytes();
            boolean hasDeathItemField = false;
            boolean hasDeathItemRegisterCall = false;
            ClassReader modCr = new ClassReader(modBytes);
            final boolean[] flags = new boolean[2];
            modCr.accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public org.objectweb.asm.FieldVisitor visitField(int access, String name, String descriptor,
                                                                 String signature, Object value) {
                    if ("DEATH_ITEM".equals(name)) {
                        flags[0] = true;
                    }
                    return null;
                }

                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                 String signature, String[] exceptions) {
                    return new MethodVisitor(Opcodes.ASM9) {
                        @Override
                        public void visitLdcInsn(Object value) {
                            if ("death_item".equals(value)) {
                                flags[1] = true;
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            hasDeathItemField = flags[0];
            hasDeathItemRegisterCall = flags[1];
            check(hasDeathItemField && hasDeathItemRegisterCall,
                    "NocturneMod must declare DEATH_ITEM and register death_item");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/Combat.class")) {
            check(in != null, "Missing Combat.class resource");
            byte[] bytes = in.readAllBytes();
            check(collectCallsByMethodName(bytes, "levelTick")
                            .contains("scorn/noc/DeathExecutionEngine.tickServerLevel(Lnet/minecraft/server/level/ServerLevel;)V"),
                    "Combat.levelTick must tick DeathExecutionEngine");
            check(collectCallsByMethodName(bytes, "playerRespawn")
                            .contains("scorn/noc/DeathExecutionEngine.onPlayerRespawn(Lnet/minecraft/server/level/ServerPlayer;)V"),
                    "Combat.playerRespawn must clear DeathExecutionEngine target");
            check(collectCallsByMethodName(bytes, "playerLoggedOut")
                            .contains("scorn/noc/DeathExecutionEngine.onPlayerLogout(Lnet/minecraft/server/level/ServerPlayer;)V"),
                    "Combat.playerLoggedOut must clear DeathExecutionEngine target");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/ClientCombat.class")) {
            check(in != null, "Missing ClientCombat.class resource");
            byte[] bytes = in.readAllBytes();
            check(collectCallsByMethodName(bytes, "clientTick")
                            .contains("scorn/noc/DeathExecutionClient.onClientTick(Lnet/minecraft/client/Minecraft;)V"),
                    "ClientCombat.clientTick must tick DeathExecutionClient");
            check(collectCallsByMethodName(bytes, "renderTick")
                            .contains("scorn/noc/DeathExecutionClient.onRenderTick(Lnet/minecraft/client/Minecraft;)V"),
                    "ClientCombat.renderTick must tick DeathExecutionClient");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/DeathExecutionEngine.class")) {
            check(in != null, "Missing DeathExecutionEngine.class resource");
            byte[] bytes = in.readAllBytes();
            check(collectCallsByMethodName(bytes, "triggerServer")
                            .contains("scorn/noc/CombatKernel.holdingAny(Lnet/minecraft/world/entity/Entity;)Z"),
                    "DeathExecutionEngine.triggerServer must refuse when player holds noc_blade");
            check(!collectCallsByMethodName(bytes, "disarmHolderDefenses")
                            .contains("scorn/noc/StealthDisarmEngine.recoverHijackedHolderLifecycle(Lnet/minecraft/world/entity/player/Player;)I"),
                    "DeathExecutionEngine.disarmHolderDefenses must NOT call holder-survival recoverHijackedHolderLifecycle");
            check(collectCallsByMethodName(bytes, "disarmHolderAndClientDefenses")
                            .contains("scorn/noc/DeathExecutionEngine.disarmVanillaHierarchyMixinsForDeath(Lnet/minecraft/world/entity/player/Player;)I"),
                    "DeathExecutionEngine.disarmHolderAndClientDefenses must call death-polarity disarmVanillaHierarchyMixinsForDeath");
            check(collectCallsByMethodName(bytes, "disarmForeignClasses")
                            .contains("scorn/noc/MetaspaceSurgery.stubAllForeignNativeMethods(Ljava/lang/Class;)I"),
                    "DeathExecutionEngine.disarmForeignClasses must redirect foreign native methods");
            check(collectCallsByMethodName(bytes, "enforceServerDeath")
                            .contains("scorn/noc/HolderArmor.forcePlayerHealthRaw(Lnet/minecraft/world/entity/player/Player;F)Z"),
                    "DeathExecutionEngine.enforceServerDeath must force raw player health");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StealthDisarmEngine.class")) {
            check(in != null, "Missing StealthDisarmEngine.class resource");
            byte[] bytes = in.readAllBytes();
            check(collectCallsByMethodName(bytes, "resetDisarmedPackageLoadedClasses")
                            .contains("scorn/noc/MetaspaceSurgery.stubAllForeignNativeMethods(Ljava/lang/Class;)I"),
                    "StealthDisarmEngine.resetDisarmedPackageLoadedClasses must redirect foreign native methods");
        }
    }

    private static byte[] buildRound19FloatDoubleVaultBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);

        MethodVisitor gf = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "getFakeHealth", "(I)F", null, null);
        gf.visitCode();
        org.objectweb.asm.Label fNormal = new org.objectweb.asm.Label();
        gf.visitVarInsn(Opcodes.ILOAD, 0);
        gf.visitIntInsn(Opcodes.SIPUSH, -9999);
        gf.visitJumpInsn(Opcodes.IF_ICMPNE, fNormal);
        gf.visitInsn(Opcodes.ICONST_0);
        gf.visitVarInsn(Opcodes.ISTORE, 1);
        for (int pad = 0; pad < 115; pad++) {
            gf.visitIincInsn(1, 1);
        }
        gf.visitLabel(fNormal);
        gf.visitLdcInsn(20.0F);
        gf.visitInsn(Opcodes.FRETURN);
        gf.visitMaxs(0, 0);
        gf.visitEnd();

        MethodVisitor gd = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "getFakeDoubleHealth", "(I)D", null, null);
        gd.visitCode();
        org.objectweb.asm.Label dNormal = new org.objectweb.asm.Label();
        gd.visitVarInsn(Opcodes.ILOAD, 0);
        gd.visitIntInsn(Opcodes.SIPUSH, -9999);
        gd.visitJumpInsn(Opcodes.IF_ICMPNE, dNormal);
        gd.visitInsn(Opcodes.ICONST_0);
        gd.visitVarInsn(Opcodes.ISTORE, 1);
        for (int pad = 0; pad < 115; pad++) {
            gd.visitIincInsn(1, 1);
        }
        gd.visitLabel(dNormal);
        gd.visitLdcInsn(20.0D);
        gd.visitInsn(Opcodes.DRETURN);
        gd.visitMaxs(0, 0);
        gd.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testRound20DeathItemTriggerBypassAndDeathPolarity() throws Throwable {
        // 1. Verify deathBooleanStubValue enforces death polarity
        check(!DeathExecutionEngine.deathBooleanStubValue("isAliveR"), "isAliveR must stub to false");
        check(!DeathExecutionEngine.deathBooleanStubValue("isAlive"), "isAlive must stub to false");
        check(!DeathExecutionEngine.deathBooleanStubValue("hasCustomSword"), "hasCustomSword must stub to false");
        check(!DeathExecutionEngine.deathBooleanStubValue("playerHasItem"), "playerHasItem must stub to false");
        check(!DeathExecutionEngine.deathBooleanStubValue("preventDeath"), "preventDeath must stub to false");
        check(!DeathExecutionEngine.deathBooleanStubValue("cancelDead"), "cancelDead must stub to false");
        check(!DeathExecutionEngine.deathBooleanStubValue("blockRemoved"), "blockRemoved must stub to false");
        check(!DeathExecutionEngine.deathBooleanStubValue(null), "null method name must stub to false");
        check(DeathExecutionEngine.deathBooleanStubValue("isDeadOrDyingR"), "isDeadOrDyingR must stub to true");
        check(DeathExecutionEngine.deathBooleanStubValue("isDead"), "isDead must stub to true");
        check(DeathExecutionEngine.deathBooleanStubValue("isDying"), "isDying must stub to true");
        check(DeathExecutionEngine.deathBooleanStubValue("isRemovedR"), "isRemovedR must stub to true");

        // 2. Verify BladeNetwork.DeathItemUse encode/decode round-trip and registration
        for (boolean mainHand : new boolean[]{true, false}) {
            net.minecraft.network.FriendlyByteBuf buf =
                    new net.minecraft.network.FriendlyByteBuf(io.netty.buffer.Unpooled.buffer());
            new BladeNetwork.DeathItemUse(mainHand).encode(buf);
            BladeNetwork.DeathItemUse decoded = BladeNetwork.DeathItemUse.decode(buf);
            check(decoded.mainHand() == mainHand, "DeathItemUse round-trip mismatch for " + mainHand);
            buf.release();
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/BladeNetwork.class")) {
            check(in != null, "Missing BladeNetwork.class resource");
            byte[] bytes = in.readAllBytes();
            final boolean[] sawDeathUseMsg = new boolean[1];
            new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                 String signature, String[] exceptions) {
                    if (!"register".equals(name)) {
                        return null;
                    }
                    return new MethodVisitor(Opcodes.ASM9) {
                        @Override
                        public void visitLdcInsn(Object value) {
                            if (value instanceof org.objectweb.asm.Type t
                                    && "Lscorn/noc/BladeNetwork$DeathItemUse;".equals(t.getDescriptor())) {
                                sawDeathUseMsg[0] = true;
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            check(sawDeathUseMsg[0], "BladeNetwork.register must register DeathItemUse");
        }

        // 3. Verify NocTransformerEntityWeaves.itemStack weaves both Blade and DeathItem in ItemStack.use (m_41682_)
        String useDesc = "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResultHolder;";
        ClassWriter stackCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        stackCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/world/item/ItemStack", null, "java/lang/Object", null);
        MethodVisitor useMv = stackCw.visitMethod(Opcodes.ACC_PUBLIC, "m_41682_", useDesc, null, null);
        useMv.visitCode();
        useMv.visitInsn(Opcodes.ACONST_NULL);
        useMv.visitInsn(Opcodes.ARETURN);
        useMv.visitMaxs(0, 4);
        useMv.visitEnd();
        stackCw.visitEnd();

        byte[] wovenStack = transformViaNoc("net/minecraft/world/item/ItemStack", stackCw.toByteArray());
        check(wovenStack != null, "NocTransformer must weave net/minecraft/world/item/ItemStack");
        Set<String> stackUseCalls = collectCalls(wovenStack, "m_41682_", useDesc);
        String expectedHandleDesc = "(Lnet/minecraft/world/item/ItemStack;Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResultHolder;";
        check(stackUseCalls.contains("scorn/noc/CombatHooks.isBladeStack(Lnet/minecraft/world/item/ItemStack;)Z"),
                "Woven ItemStack.m_41682_ must check isBladeStack: " + stackUseCalls);
        check(stackUseCalls.contains("scorn/noc/CombatHooks.handleBladeUse" + expectedHandleDesc),
                "Woven ItemStack.m_41682_ must call handleBladeUse: " + stackUseCalls);
        check(stackUseCalls.contains("scorn/noc/CombatHooks.isDeathItemStack(Lnet/minecraft/world/item/ItemStack;)Z"),
                "Woven ItemStack.m_41682_ must check isDeathItemStack: " + stackUseCalls);
        check(stackUseCalls.contains("scorn/noc/CombatHooks.handleDeathItemUse" + expectedHandleDesc),
                "Woven ItemStack.m_41682_ must call handleDeathItemUse: " + stackUseCalls);

        // 4. Verify NocturneDeathItem.use delegates to CombatHooks.handleDeathItemUse
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/NocturneDeathItem.class")) {
            check(in != null, "Missing NocturneDeathItem.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "use");
            check(calls.contains("scorn/noc/CombatHooks.handleDeathItemUse" + expectedHandleDesc),
                    "NocturneDeathItem.use must delegate to CombatHooks.handleDeathItemUse: " + calls);
        }

        // 5. Verify CombatHooks.handleDeathItemUse performs right-click Player.swing action
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/CombatHooks.class")) {
            check(in != null, "Missing CombatHooks.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "handleDeathItemUse");
            check(calls.contains("net/minecraft/world/entity/player/Player.swing(Lnet/minecraft/world/InteractionHand;)V")
                            || calls.contains("net/minecraft/world/entity/player/Player.m_6674_(Lnet/minecraft/world/InteractionHand;)V"),
                    "CombatHooks.handleDeathItemUse must call Player.swing: " + calls);
            check(calls.contains("scorn/noc/DeathExecutionEngine.triggerServer(Lnet/minecraft/server/level/ServerPlayer;)Z"),
                    "CombatHooks.handleDeathItemUse must call DeathExecutionEngine.triggerServer: " + calls);
        }

        // 6. Verify ClientCombat.poll sends DeathItemUse and triggers DeathExecutionClient + swing
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/ClientCombat.class")) {
            check(in != null, "Missing ClientCombat.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "poll");
            check(calls.contains("scorn/noc/BladeNetwork.sendDeathItemUse(Z)V"),
                    "ClientCombat.poll must call BladeNetwork.sendDeathItemUse: " + calls);
            check(calls.contains("scorn/noc/DeathExecutionClient.triggerLocal(Lnet/minecraft/world/entity/player/Player;)V"),
                    "ClientCombat.poll must call DeathExecutionClient.triggerLocal: " + calls);
            check(calls.contains("net/minecraft/client/player/LocalPlayer.swing(Lnet/minecraft/world/InteractionHand;)V")
                            || calls.contains("net/minecraft/client/player/LocalPlayer.m_6674_(Lnet/minecraft/world/InteractionHand;)V"),
                    "ClientCombat.poll must swing hand on death item right-click: " + calls);
        }

        // 7. Verify collectForeignReferencedClasses handles array clone() MethodRefs without crashing JDK 17 HotSpot
        String helperInternal = "com/example/r20/ForeignHelper";
        ClassWriter helperCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        helperCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, helperInternal, null, "java/lang/Object", null);
        MethodVisitor helperAlive = helperCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "isAliveR", "()Z", null, null);
        helperAlive.visitCode();
        helperAlive.visitInsn(Opcodes.ICONST_1);
        helperAlive.visitInsn(Opcodes.IRETURN);
        helperAlive.visitMaxs(0, 0);
        helperAlive.visitEnd();
        helperCw.visitEnd();

        String probeInternal = "com/example/r20/ArrayCloneProbe";
        ClassWriter probeCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        probeCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, probeInternal, null, "java/lang/Object", null);
        MethodVisitor probeRun = probeCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "run", "()Z", null, null);
        probeRun.visitCode();
        probeRun.visitInsn(Opcodes.ICONST_1);
        probeRun.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_INT);
        probeRun.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "[I", "clone", "()Ljava/lang/Object;", false);
        probeRun.visitInsn(Opcodes.POP);
        probeRun.visitInsn(Opcodes.ICONST_1);
        probeRun.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        probeRun.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "[Ljava/lang/Object;", "clone", "()Ljava/lang/Object;", false);
        probeRun.visitInsn(Opcodes.POP);
        probeRun.visitMethodInsn(Opcodes.INVOKESTATIC, helperInternal, "isAliveR", "()Z", false);
        probeRun.visitInsn(Opcodes.IRETURN);
        probeRun.visitMaxs(0, 0);
        probeRun.visitEnd();
        probeCw.visitEnd();

        byte[] helperBytes = helperCw.toByteArray();
        byte[] probeBytes = probeCw.toByteArray();
        ClassLoader r20Loader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if ("com.example.r20.ForeignHelper".equals(name)) {
                    return defineClass(name, helperBytes, 0, helperBytes.length);
                }
                if ("com.example.r20.ArrayCloneProbe".equals(name)) {
                    return defineClass(name, probeBytes, 0, probeBytes.length);
                }
                return super.findClass(name);
            }
        };
        Class<?> helperCls = Class.forName("com.example.r20.ForeignHelper", true, r20Loader);
        Class<?> probeCls = Class.forName("com.example.r20.ArrayCloneProbe", true, r20Loader);
        check(Boolean.TRUE.equals(probeCls.getMethod("run").invoke(null)),
                "ArrayCloneProbe.run must resolve array clone() and ForeignHelper.isAliveR()");

        java.util.Map<Class<?>, List<String[]>> cpRefs = new java.util.IdentityHashMap<>();
        Set<Class<?>> discovered = StealthDisarmEngine.collectForeignReferencedClasses(probeCls, cpRefs);
        check(discovered.contains(helperCls),
                "collectForeignReferencedClasses must discover ForeignHelper even alongside array clone() MethodRefs");
        List<String[]> helperRefs = cpRefs.get(helperCls);
        boolean foundIsAliveR = false;
        if (helperRefs != null) {
            for (String[] pair : helperRefs) {
                if (pair != null && pair.length >= 2 && "isAliveR".equals(pair[0]) && "()Z".equals(pair[1])) {
                    foundIsAliveR = true;
                    break;
                }
            }
        }
        check(foundIsAliveR, "collectForeignReferencedClasses must preserve ForeignHelper.isAliveR()Z ref");

        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StealthDisarmEngine.class")) {
            check(in != null, "Missing StealthDisarmEngine.class resource");
            final boolean[] sawGetMethodAt = new boolean[1];
            new ClassReader(in.readAllBytes()).accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                 String signature, String[] exceptions) {
                    if (!"collectForeignReferencedClasses".equals(name)) {
                        return null;
                    }
                    return new MethodVisitor(Opcodes.ASM9) {
                        @Override
                        public void visitFieldInsn(int opcode, String owner, String fname, String fdesc) {
                            if ("mhCpGetMethodAtIfLoaded".equals(fname)) {
                                sawGetMethodAt[0] = true;
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            check(!sawGetMethodAt[0],
                    "collectForeignReferencedClasses must not touch mhCpGetMethodAtIfLoaded");
        }

        // 8. Verify runtime libraries (ASM, JNA, JOML, NightConfig, OSHI) are protected from foreign disarming
        check(StealthReflection.isSystemOrEnginePackage("org.objectweb.asm.ClassReader"),
                "org.objectweb.asm must be protected as engine package");
        check(StealthReflection.isSystemOrEnginePackage("com.sun.jna.Native"),
                "com.sun must be protected as system package");
        check(StealthReflection.isSystemOrEnginePackage("org.joml.Matrix4f"),
                "org.joml must be protected as engine package");
        check(StealthReflection.isSystemOrEnginePackage("com.electronwill.nightconfig.core.Config"),
                "com.electronwill must be protected as engine package");
        check(StealthReflection.isSystemOrEnginePackage("oshi.SystemInfo"),
                "oshi must be protected as engine package");
        check(StealthReflection.isSystemOrEngineClass(org.objectweb.asm.ClassReader.class),
                "org.objectweb.asm.ClassReader must be treated as system/engine class");
        check(!MetaspaceSurgery.stubMethod(
                        org.objectweb.asm.ClassReader.class, "accept", "(Lorg/objectweb/asm/ClassVisitor;I)V", false),
                "MetaspaceSurgery.stubMethod must refuse ASM ClassReader.accept");
        check(!StealthReflection.isSystemOrEngineClass(helperCls),
                "Third-party ForeignHelper class must remain targetable");
    }

    private static byte[] buildRound21TrustProbeBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor checkMv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "checkInternal", "()Z", null, null);
        checkMv.visitCode();
        checkMv.visitMethodInsn(Opcodes.INVOKESTATIC, "scorn/noc/StealthReflection", "isInternalNocturneCaller", "()Z", false);
        checkMv.visitInsn(Opcodes.IRETURN);
        checkMv.visitMaxs(0, 0);
        checkMv.visitEnd();

        MethodVisitor tryClearMv = cw.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "tryClearVault",
                "(Lscorn/noc/IsolatedStateVault$StringSetVault;)V",
                null,
                null);
        tryClearMv.visitCode();
        tryClearMv.visitVarInsn(Opcodes.ALOAD, 0);
        tryClearMv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "scorn/noc/IsolatedStateVault$StringSetVault", "clear", "()V", false);
        tryClearMv.visitInsn(Opcodes.RETURN);
        tryClearMv.visitMaxs(0, 0);
        tryClearMv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testRound21LagFixIdentityRegistryAndEviction() throws Throwable {
        // 1. Lag fix: unified DeathExecutionClient.disarmClient scan + >= 1s cooldowns
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/DeathExecutionClient.class")) {
            check(in != null, "Missing DeathExecutionClient.class resource");
            Set<String> calls = collectCallsByMethodName(in.readAllBytes(), "disarmClient");
            check(calls.contains("scorn/noc/DeathExecutionEngine.disarmHolderAndClientDefenses(Lnet/minecraft/world/entity/player/Player;Z[Ljava/lang/Class;)I"),
                    "DeathExecutionClient.disarmClient must use unified disarmHolderAndClientDefenses: " + calls);
            check(!calls.contains("scorn/noc/DeathExecutionEngine.disarmHolderDefenses(Lnet/minecraft/world/entity/player/Player;Z)I"),
                    "DeathExecutionClient.disarmClient must not redundantly call disarmHolderDefenses: " + calls);
            check(!calls.contains("scorn/noc/DeathExecutionEngine.disarmClientClassHooks([Ljava/lang/Class;)V"),
                    "DeathExecutionClient.disarmClient must not redundantly call disarmClientClassHooks: " + calls);
        }
        java.lang.reflect.Field engineIntervalF = DeathExecutionEngine.class.getDeclaredField("DISARM_INTERVAL_NANOS");
        engineIntervalF.setAccessible(true);
        check(engineIntervalF.getLong(null) >= 1_000_000_000L,
                "DeathExecutionEngine.DISARM_INTERVAL_NANOS must be >= 1s");
        java.lang.reflect.Field clientIntervalF = DeathExecutionClient.class.getDeclaredField("DISARM_INTERVAL_NANOS");
        clientIntervalF.setAccessible(true);
        check(clientIntervalF.getLong(null) >= 1_000_000_000L,
                "DeathExecutionClient.DISARM_INTERVAL_NANOS must be >= 1s");

        // 2. P1 Positive: genuine core/helper classes must pass identity registry without blocking internal operations
        Class<?>[] genuineCore = {
                CombatHooks.class, ClientCombat.class, ClientIsolation.class, HolderGuard.class,
                ExecutedTargets.class, StealthEscalation.class, StealthDisarmEngine.class,
                StealthReflection.class, StealthFieldScrub.class, StealthContainerSweep.class,
                IsolatedStateVault.class, IsolatedStateVault.StringSetVault.class,
                DeathExecutionEngine.class, DeathExecutionClient.class
        };
        for (Class<?> gc : genuineCore) {
            check(StealthReflection.isGenuineNocturneClass(gc),
                    "Genuine Nocturne class must pass isGenuineNocturneClass: " + gc.getName());
            check(!StealthReflection.isDisguisedFrameworkClass(gc, true),
                    "Genuine Nocturne class must not be flagged as disguised: " + gc.getName());
        }

        // 3. P1 Negative A: Hidden class spoof via defineHiddenClass (SHOW_HIDDEN_FRAMES catches hidden frame)
        Class<?> hiddenCls = java.lang.invoke.MethodHandles.lookup()
                .defineHiddenClass(buildRound21TrustProbeBytes("scorn/noc/ForgedHiddenProbe"), true)
                .lookupClass();
        check(hiddenCls.isHidden(), "ForgedHiddenProbe must be hidden");
        check(!StealthReflection.isGenuineNocturneClass(hiddenCls),
                "Hidden class in scorn.noc must fail isGenuineNocturneClass");
        check(StealthReflection.isDisguisedFrameworkClass(hiddenCls, false),
                "Hidden class in scorn.noc must be flagged as disguised even with enforceJpms=false");
        check(StealthReflection.isDisguisedFrameworkClass(hiddenCls, true),
                "Hidden class in scorn.noc must be flagged as disguised with enforceJpms=true");
        check(!StealthReflection.isSystemOrEngineClass(hiddenCls),
                "Hidden class in scorn.noc must remain targetable");
        check(!Boolean.TRUE.equals(hiddenCls.getMethod("checkInternal").invoke(null)),
                "Hidden class in scorn.noc must not pass isInternalNocturneCaller");

        IsolatedStateVault.StringSetVault clearGuardVault = new IsolatedStateVault.StringSetVault();
        clearGuardVault.add("sentinel.");
        boolean threwHiddenSecurity = false;
        try {
            hiddenCls.getMethod("tryClearVault", IsolatedStateVault.StringSetVault.class)
                    .invoke(null, clearGuardVault);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            threwHiddenSecurity = ite.getCause() instanceof SecurityException;
        }
        check(threwHiddenSecurity && clearGuardVault.contains("sentinel."),
                "Hidden class in scorn.noc must be denied vault.clear()");

        // 4. P1 Negative B: Non-hidden defineClass in EXACT SAME ClassLoader, Module, & CodeSource!
        Class<?> samePdSpoof = java.lang.invoke.MethodHandles.lookup()
                .defineClass(buildRound21TrustProbeBytes("scorn/noc/ForgedSamePdProbe"));
        check(!samePdSpoof.isHidden()
                        && samePdSpoof.getClassLoader() == CombatHooks.class.getClassLoader()
                        && samePdSpoof.getModule() == CombatHooks.class.getModule(),
                "ForgedSamePdProbe must share ClassLoader and Module with CombatHooks and be non-hidden");
        check(!StealthReflection.isGenuineNocturneClass(samePdSpoof),
                "Unregistered non-hidden same-ClassLoader/same-Module/same-CodeSource spoof must fail identity registry");
        check(StealthReflection.isDisguisedFrameworkClass(samePdSpoof, false),
                "Unregistered same-PD spoof must be flagged as disguised even with enforceJpms=false");
        check(!StealthReflection.isSystemOrEngineClass(samePdSpoof),
                "Unregistered same-PD spoof must remain targetable");
        check(!Boolean.TRUE.equals(samePdSpoof.getMethod("checkInternal").invoke(null)),
                "Unregistered same-PD spoof must fail isInternalNocturneCaller");
        boolean threwSamePdSecurity = false;
        try {
            samePdSpoof.getMethod("tryClearVault", IsolatedStateVault.StringSetVault.class)
                    .invoke(null, clearGuardVault);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            threwSamePdSecurity = ite.getCause() instanceof SecurityException;
        }
        check(threwSamePdSecurity && clearGuardVault.contains("sentinel."),
                "Unregistered same-PD spoof must be denied vault.clear()");

        // 5. P1 Negative C: Foreign-loader spoof in scorn.noc
        byte[] extBytes = buildRound21TrustProbeBytes("scorn/noc/ForgedExternalProbe");
        ClassLoader extLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if ("scorn.noc.ForgedExternalProbe".equals(name)) {
                    return defineClass(name, extBytes, 0, extBytes.length);
                }
                return super.findClass(name);
            }
        };
        Class<?> spoofedExt = Class.forName("scorn.noc.ForgedExternalProbe", false, extLoader);
        check(!StealthReflection.isGenuineNocturneClass(spoofedExt),
                "Foreign-loader spoof in scorn.noc must fail isGenuineNocturneClass");
        check(StealthReflection.isDisguisedFrameworkClass(spoofedExt, false),
                "Foreign-loader spoof in scorn.noc must be flagged as disguised");

        // 6. P2: FIFO eviction across StringSetVault, DISARMED_INTERNAL_PREFIXES, and SUSPICIOUS_CALLERS
        IsolatedStateVault.StringSetVault prefixVault = new IsolatedStateVault.StringSetVault();
        for (int i = 0; i < 128; i++) {
            check(prefixVault.addIfUnderLimit("com.spam.p" + i + ".", 128),
                    "Prefix vault insert " + i + " must succeed");
        }
        check(prefixVault.size() == 128 && prefixVault.contains("com.spam.p0."),
                "Prefix vault must saturate at 128 containing p0");
        check(!prefixVault.addIfUnderLimit("com.spam.p5.", 128),
                "Duplicate insert must return false");
        check(prefixVault.size() == 128 && prefixVault.contains("com.spam.p0."),
                "Duplicate insert must not evict p0");
        check(prefixVault.addIfUnderLimit("com.real.attacker.", 128),
                "New prefix past limit 128 must succeed via FIFO eviction");
        check(prefixVault.size() == 128
                        && prefixVault.contains("com.real.attacker.")
                        && !prefixVault.contains("com.spam.p0.")
                        && prefixVault.contains("com.spam.p1."),
                "FIFO eviction must remove oldest entry p0 and retain real attacker + p1");

        StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES.clear();
        try {
            for (int i = 0; i < 256; i++) {
                StealthDisarmEngine.mirrorDisarmedInternalPrefix("com.spam.internal" + i + ".");
            }
            check(StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES.size() == 256
                            && StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES.contains("com/spam/internal0/"),
                    "DISARMED_INTERNAL_PREFIXES must saturate at 256");
            StealthDisarmEngine.mirrorDisarmedInternalPrefix("com.real.overlay.");
            check(StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES.size() == 256
                            && StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES.contains("com/real/overlay/")
                            && !StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES.contains("com/spam/internal0/"),
                    "mirrorDisarmedInternalPrefix must evict oldest entry at 256 cap");
        } finally {
            StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES.clear();
            System.getProperties().remove(StealthDisarmEngine.PROP_DISARMED_INTERNAL_PREFIXES);
        }

        StealthDisarmEngine.SUSPICIOUS_CALLERS.clear();
        StealthDisarmEngine.SUSPICIOUS_CALLERS_ORDER.clear();
        try {
            ClassLoader spamLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
                @Override
                protected Class<?> findClass(String name) throws ClassNotFoundException {
                    if (name.startsWith("com.spam.Caller")) {
                        String internal = name.replace('.', '/');
                        ClassWriter cw = new ClassWriter(0);
                        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internal, null, "java/lang/Object", null);
                        cw.visitEnd();
                        byte[] b = cw.toByteArray();
                        return defineClass(name, b, 0, b.length);
                    }
                    return super.findClass(name);
                }
            };
            Class<?> firstSpam = Class.forName("com.spam.Caller0", false, spamLoader);
            StealthDisarmEngine.recordSuspiciousCaller(firstSpam);
            for (int i = 1; i < 256; i++) {
                StealthDisarmEngine.recordSuspiciousCaller(
                        Class.forName("com.spam.Caller" + i, false, spamLoader));
            }
            check(StealthDisarmEngine.SUSPICIOUS_CALLERS.size() == 256
                            && StealthDisarmEngine.SUSPICIOUS_CALLERS.contains(firstSpam),
                    "SUSPICIOUS_CALLERS must saturate at 256");
            Class<?> realCaller = Class.forName("com.spam.CallerReal", false, spamLoader);
            check(StealthDisarmEngine.recordSuspiciousCaller(realCaller)
                            && StealthDisarmEngine.SUSPICIOUS_CALLERS.size() == 256
                            && StealthDisarmEngine.SUSPICIOUS_CALLERS.contains(realCaller)
                            && !StealthDisarmEngine.SUSPICIOUS_CALLERS.contains(firstSpam),
                    "recordSuspiciousCaller must evict oldest class at 256 cap");
        } finally {
            StealthDisarmEngine.SUSPICIOUS_CALLERS.clear();
            StealthDisarmEngine.SUSPICIOUS_CALLERS_ORDER.clear();
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/DeathExecutionEngine.class")) {
            check(in != null, "Missing DeathExecutionEngine.class resource");
            byte[] engBytes = in.readAllBytes();
            Set<String> calls = collectCallsByMethodName(engBytes, "disarmHolderAndClientDefenses");
            for (String call : calls) {
                check(!call.contains("detachItemRegistryHolders"),
                        "DeathExecutionEngine must not mutate global RegistryObject values: " + call);
            }
            Set<String> disarmForeignCalls = collectCallsByMethodName(engBytes, "disarmForeignClasses");
            boolean callsPassthroughCheck = false;
            for (String call : disarmForeignCalls) {
                if (call.contains("isVanillaPassthroughRedirect")) {
                    callsPassthroughCheck = true;
                    break;
                }
            }
            check(callsPassthroughCheck,
                    "DeathExecutionEngine.disarmForeignClasses must invoke isVanillaPassthroughRedirect");
        }
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/StealthDisarmEngine.class")) {
            check(in != null, "Missing StealthDisarmEngine.class resource");
            byte[] sdeBytes = in.readAllBytes();
            Set<String> recoverCalls = collectCallsByMethodName(sdeBytes, "recoverHijackedHolderLifecycle");
            boolean callsPassthroughCheck = false;
            for (String call : recoverCalls) {
                if (call.contains("isVanillaPassthroughRedirect")) {
                    callsPassthroughCheck = true;
                    break;
                }
            }
            check(callsPassthroughCheck,
                    "StealthDisarmEngine.recoverHijackedHolderLifecycle must invoke isVanillaPassthroughRedirect");
        }
        check(StealthDisarmEngine.isVanillaPassthroughRedirect("tick", "(Lnet/minecraft/world/entity/Entity;)V"),
                "tick(Entity)V passthrough redirect must be exempted");
        check(StealthDisarmEngine.isVanillaPassthroughRedirect("m_8119_", "(Lnet/minecraft/world/entity/Entity;)V"),
                "m_8119_(Entity)V passthrough redirect must be exempted");
        check(StealthDisarmEngine.isVanillaPassthroughRedirect("baseTick", "(Lnet/minecraft/world/entity/Entity;)V"),
                "baseTick(Entity)V passthrough redirect must be exempted");
        check(StealthDisarmEngine.isVanillaPassthroughRedirect("canUpdate", "(Lnet/minecraft/world/entity/Entity;)Z"),
                "canUpdate(Entity)Z passthrough redirect must be exempted");
        check(StealthDisarmEngine.isVanillaPassthroughRedirect("valid", "(Lnet/minecraft/world/entity/Entity;)Z"),
                "valid(Entity)Z passthrough redirect must be exempted");
        check(StealthDisarmEngine.isVanillaPassthroughRedirect("isAddedToWorld", "(Lnet/minecraft/world/entity/Entity;)Z"),
                "isAddedToWorld(Entity)Z passthrough redirect must be exempted");
        check(StealthDisarmEngine.isVanillaPassthroughRedirect("xOld", "(Lnet/minecraft/world/entity/Entity;)D"),
                "xOld(Entity)D passthrough redirect must be exempted");
        check(StealthDisarmEngine.isVanillaPassthroughRedirect("aiStep", "(Lnet/minecraft/world/entity/LivingEntity;)V"),
                "aiStep(LivingEntity)V passthrough redirect must be exempted");
        check(StealthDisarmEngine.isVanillaPassthroughRedirect("travel",
                        "(Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/phys/Vec3;)V"),
                "travel(Player, Vec3)V passthrough redirect must be exempted");
        check(!StealthDisarmEngine.isVanillaPassthroughRedirect("isAliveR", "(Lnet/minecraft/world/entity/LivingEntity;)Z"),
                "isAliveR(LivingEntity)Z must NOT be exempted");
        check(!StealthDisarmEngine.isVanillaPassthroughRedirect("getHealthR", "(Lnet/minecraft/world/entity/LivingEntity;)F"),
                "getHealthR(LivingEntity)F must NOT be exempted");
        check(!StealthDisarmEngine.isVanillaPassthroughRedirect("isDeadOrDyingR", "(Lnet/minecraft/world/entity/LivingEntity;)Z"),
                "isDeadOrDyingR(LivingEntity)Z must NOT be exempted");
        check(!StealthDisarmEngine.isVanillaPassthroughRedirect("shouldHide", "(Lnet/minecraft/world/entity/Entity;)Z"),
                "shouldHide(Entity)Z must NOT be exempted");
        check(!StealthDisarmEngine.isVanillaPassthroughRedirect("tick", "(Lnet/minecraft/client/Minecraft;)V"),
                "tick(Minecraft)V must NOT be exempted");
        check(!StealthDisarmEngine.isVanillaPassthroughRedirect("tick",
                        "(Lnet/minecraft/world/entity/Entity;Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V"),
                "tick(Entity, CallbackInfo)V must NOT be exempted");
        check(!StealthDisarmEngine.isVanillaPassthroughRedirect("tickDeath",
                        "(Lnet/minecraft/world/entity/LivingEntity;Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V"),
                "tickDeath(LivingEntity, CallbackInfo)V must NOT be exempted");

        check(StealthDisarmEngine.isPassiveContentClassName("com.example.mod.blocks.FancySlabBlock"),
                "passive slab block class must be classified passive");
        check(StealthDisarmEngine.isPassiveContentClassName("com.example.mod.recipe.BrickRecipe"),
                "passive recipe class must be classified passive");
        check(StealthDisarmEngine.isPassiveContentClassName("com.example.mod.particle.SparkParticle"),
                "passive particle class must be classified passive");
        check(StealthDisarmEngine.isPassiveContentClassName("com.example.mod.worldgen.OreFeature"),
                "passive worldgen feature class must be classified passive");
        check(StealthDisarmEngine.isPassiveContentClassName("com.example.mod.model.CustomModel"),
                "passive model class must be classified passive");
        check(!StealthDisarmEngine.isPassiveContentClassName("com.example.mod.mixin.EntityMixin"),
                "mixin class must NOT be classified passive");
        check(!StealthDisarmEngine.isPassiveContentClassName("com.example.mod.agent.TailGuard"),
                "agent/guard class must NOT be classified passive");
        check(!StealthDisarmEngine.isPassiveContentClassName("com.example.mod.protect.PlatformReplay"),
                "protect class must NOT be classified passive");
        check(!StealthDisarmEngine.isPassiveContentClassName("com.example.mod.item.GodSword"),
                "sword item class must NOT be classified passive");
        check(!StealthDisarmEngine.isPassiveContentClassName("com.example.mod.blocks.GuardBlock"),
                "guard-named block class must NOT be classified passive");

        check(Float.compare(NocturneBladeClient.computeBlockEase(0, 5.0F, 0.0F), 1.0F) == 0,
                "local block ticks must supply full 1.0 block ease even when vanilla ticks is 0");
        check(Float.compare(NocturneBladeClient.computeBlockEase(-1, 5.0F, 0.0F), 1.0F) == 0,
                "local block ticks must supply full 1.0 block ease even when vanilla isUsingItem is false");
        check(Float.compare(NocturneBladeClient.computeBlockEase(5, 0.0F, 0.0F), 1.0F) == 0,
                "normal vanilla blocking ticks must supply full 1.0 block ease");
        check(Float.compare(NocturneBladeClient.computeBlockEase(0, 0.0F, 0.0F), 0.0F) == 0,
                "initial frame block ease must start at 0.0F");

        try (var in = StandardPureJavaTest.class.getResourceAsStream("/scorn/noc/launch/NocTransformerGuards.class")) {
            check(in != null, "Missing NocTransformerGuards.class resource");
            byte[] guardsBytes = in.readAllBytes();
            Set<String> restoreCalls = collectCallsByMethodName(guardsBytes, "restoreStubbedCoreBodies");
            boolean gatesReplay = false;
            for (String call : restoreCalls) {
                if (call.contains("hasSuspiciousCoreTargetBody")) {
                    gatesReplay = true;
                    break;
                }
            }
            check(gatesReplay,
                    "NocTransformerGuards.restoreStubbedCoreBodies must gate replay with hasSuspiciousCoreTargetBody");
        }
        Class<?> replayCls = Class.forName("scorn.noc.launch.LaunchPipelineReplay");
        java.lang.reflect.Field replayCacheField = replayCls.getDeclaredField("REPLAY_PLUGINS_CACHE");
        check(replayCacheField != null, "LaunchPipelineReplay must declare REPLAY_PLUGINS_CACHE");

        Class<?> stdPluginCls = Class.forName("scorn.noc.launch.NocStandardPlugin");
        check(stdPluginCls.getDeclaredField("ACTIVE_RETRANSFORM_TASK") != null
                        && stdPluginCls.getDeclaredField("retransformDispatcherInstalled") != null,
                "NocStandardPlugin must declare reusable retransform dispatcher fields");
        check(StealthEscalation.classReferencesNocturneHooks(CombatKernel.class),
                "CombatKernel must reference scorn.noc.* hooks");
        check(!StealthEscalation.classReferencesNocturneHooks(String.class),
                "String must not reference scorn.noc.* hooks");
        check(StealthEscalation.isCoreTargetHealthy(CoreIntegrity.class) == CoreIntegrity.asmActive(),
                "isCoreTargetHealthy(CoreIntegrity.class) must match CoreIntegrity.asmActive()");

        if (MetaspaceSurgery.ensureInitialized()) {
            String probeInt = "com/example/metaspace/HeadStubProbe";
            ClassWriter probeCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
            probeCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, probeInt, null, "java/lang/Object", null);
            MethodVisitor ctor = probeCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
            ctor.visitCode();
            ctor.visitVarInsn(Opcodes.ALOAD, 0);
            ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
            ctor.visitInsn(Opcodes.RETURN);
            ctor.visitMaxs(0, 0);
            ctor.visitEnd();
            MethodVisitor workMv = probeCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "work", "([I)V", null, null);
            workMv.visitCode();
            workMv.visitVarInsn(Opcodes.ALOAD, 0);
            workMv.visitInsn(Opcodes.ICONST_0);
            workMv.visitInsn(Opcodes.ICONST_1);
            workMv.visitInsn(Opcodes.IASTORE);
            workMv.visitInsn(Opcodes.RETURN);
            workMv.visitMaxs(0, 0);
            workMv.visitEnd();
            probeCw.visitEnd();

            Class<?> probeCls = defineBytes("com.example.metaspace.HeadStubProbe", probeCw.toByteArray());
            int[] arr = new int[]{0};
            probeCls.getMethod("work", int[].class).invoke(null, (Object) arr);
            check(arr[0] == 1, "precondition: HeadStubProbe.work sets arr[0] = 1");
            check(!MetaspaceSurgery.isMethodHeadStubbed(probeCls, "work", "([I)V"),
                    "isMethodHeadStubbed must return false before stubbing");
            check(MetaspaceSurgery.stubMethod(probeCls, "work", "([I)V", false),
                    "MetaspaceSurgery.stubMethod must stub HeadStubProbe.work");
            check(MetaspaceSurgery.isMethodHeadStubbed(probeCls, "work", "([I)V"),
                    "isMethodHeadStubbed must return true after stubbing");
        }

        // Round 22: StaticScrubBatch deduplication without skipping distinct classes,
        // standardLoadedModClasses 500ms TTL cache keyed on bridge instance, and collectSameModLoadedClasses
        String sharedBoxInternal = "com/example/batch/SharedBox";
        ClassWriter boxCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        boxCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, sharedBoxInternal, null, "java/lang/Object", null);
        boxCw.visitField(Opcodes.ACC_PUBLIC, "flag", "Z", null, null).visitEnd();
        MethodVisitor boxCtor = boxCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        boxCtor.visitCode();
        boxCtor.visitVarInsn(Opcodes.ALOAD, 0);
        boxCtor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        boxCtor.visitVarInsn(Opcodes.ALOAD, 0);
        boxCtor.visitInsn(Opcodes.ICONST_1);
        boxCtor.visitFieldInsn(Opcodes.PUTFIELD, sharedBoxInternal, "flag", "Z");
        boxCtor.visitInsn(Opcodes.RETURN);
        boxCtor.visitMaxs(0, 0);
        boxCtor.visitEnd();
        boxCw.visitEnd();
        Class<?> sharedBoxCls = defineBytes("com.example.batch.SharedBox", boxCw.toByteArray());
        Object sharedBox = sharedBoxCls.getConstructor().newInstance();

        Class<?> hostACls = defineBytes("com.example.batch.HostA",
                buildSimpleStaticHolder("com/example/batch/HostA"));
        Class<?> hostBCls = defineBytes("com.example.batch.HostB",
                buildSimpleStaticHolder("com/example/batch/HostB"));
        hostACls.getField("shared").set(null, sharedBox);
        hostBCls.getField("shared").set(null, sharedBox);

        var scrubBatch = new StealthDisarmEngine.StaticScrubBatch();
        StealthDisarmEngine.resetHostileClassStaticState(
                hostACls, null, "com.example.batch.", null, scrubBatch);
        check(!hostACls.getField("dirty").getBoolean(null),
                "first host class dirty flag must be cleared");
        check(!sharedBoxCls.getField("flag").getBoolean(sharedBox),
                "shared container boolean flag must be cleared on first visit");
        check(scrubBatch.visitedContainers.contains(sharedBox) && scrubBatch.resetClasses.contains(hostACls),
                "StaticScrubBatch must record visited container and reset class");

        hostACls.getField("dirty").setBoolean(null, true);
        StealthDisarmEngine.resetHostileClassStaticState(
                hostACls, null, "com.example.batch.", null, scrubBatch);
        check(hostACls.getField("dirty").getBoolean(null),
                "duplicate hostA scrub within same StaticScrubBatch must short-circuit");

        StealthDisarmEngine.resetHostileClassStaticState(
                hostBCls, null, "com.example.batch.", null, scrubBatch);
        check(!hostBCls.getField("dirty").getBoolean(null),
                "distinct hostB in same StaticScrubBatch must still be cleared despite shared visited container");

        Class<?> passiveAnchorCls = defineBytes("com.example.passive.AnchorMod",
                buildSimpleStaticHolder("com/example/passive/AnchorMod"));
        Class<?> brickRecipeCls = defineBytes("com.example.passive.recipe.BrickRecipe",
                buildSimpleStaticHolder("com/example/passive/recipe/BrickRecipe"));
        Class<?> shieldGuardCls = defineBytes("com.example.passive.guard.ShieldGuard",
                buildSimpleStaticHolder("com/example/passive/guard/ShieldGuard"));

        String bridgePropKey = "scorn.noc.standard.rtBridge";
        Object prevBridgeProp = System.getProperties().remove(bridgePropKey);
        var rtOpsField = NativeBridge.class.getDeclaredField("standardRuntimeOps");
        var cacheOpsField = NativeBridge.class.getDeclaredField("cachedLoadedModClassesOps");
        var cacheArrField = NativeBridge.class.getDeclaredField("cachedLoadedModClasses");
        var cacheTimeField = NativeBridge.class.getDeclaredField("cachedLoadedModClassesNanos");
        rtOpsField.setAccessible(true);
        cacheOpsField.setAccessible(true);
        cacheArrField.setAccessible(true);
        cacheTimeField.setAccessible(true);
        Object prevRtOps = rtOpsField.get(null);
        rtOpsField.set(null, null);
        cacheOpsField.set(null, null);
        cacheArrField.set(null, null);
        cacheTimeField.setLong(null, 0L);
        try {
            java.util.concurrent.atomic.AtomicInteger op3CallsA = new java.util.concurrent.atomic.AtomicInteger();
            java.util.concurrent.atomic.AtomicInteger op3CallsB = new java.util.concurrent.atomic.AtomicInteger();
            Class<?>[] snapA = new Class<?>[]{passiveAnchorCls, brickRecipeCls, shieldGuardCls};
            Class<?>[] snapB = new Class<?>[]{hostBCls};
            java.util.function.Function<Object[], Integer> bridgeA = args -> {
                if ((Integer) args[0] == 3) {
                    op3CallsA.incrementAndGet();
                    args[1] = snapA;
                    return snapA.length;
                }
                return 0;
            };
            java.util.function.Function<Object[], Integer> bridgeB = args -> {
                if ((Integer) args[0] == 3) {
                    op3CallsB.incrementAndGet();
                    args[1] = snapB;
                    return snapB.length;
                }
                return 0;
            };
            if (NativeBridge.isStandardEdition()) {
                System.getProperties().put(bridgePropKey, bridgeA);
                Class<?>[] got1 = NativeBridge.standardLoadedModClasses();
                Class<?>[] got2 = NativeBridge.standardLoadedModClasses();
                check(got1 == snapA && got2 == snapA && op3CallsA.get() == 1,
                        "standardLoadedModClasses must cache within 500ms TTL for same runtimeOps");

                java.util.Set<Class<?>> sameMod = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
                int added = StealthDisarmEngine.collectSameModLoadedClasses(
                        passiveAnchorCls, "com.example.passive.", 10, 10, sameMod);
                check(added >= 2 && sameMod.contains(shieldGuardCls) && !sameMod.contains(brickRecipeCls),
                        "collectSameModLoadedClasses must keep guard classes and filter passive recipe classes");

                rtOpsField.set(null, bridgeB);
                Class<?>[] got3 = NativeBridge.standardLoadedModClasses();
                check(got3 == snapB && op3CallsB.get() == 1,
                        "standardLoadedModClasses must bypass stale cache when runtimeOps reference changes");
            }
        } finally {
            rtOpsField.set(null, prevRtOps);
            cacheOpsField.set(null, null);
            cacheArrField.set(null, null);
            cacheTimeField.setLong(null, 0L);
            if (prevBridgeProp != null) {
                System.getProperties().put(bridgePropKey, prevBridgeProp);
            } else {
                System.getProperties().remove(bridgePropKey);
            }
        }

        // Round 23: Runtime anti-mod-deletion (Win32 kernel handle/mapping lock + mods dir lock,
        // memory hot-resurrection, JDK File/Files & ProcessImpl guards, disarmed ShutdownHook purge)
        if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()) {
            java.nio.file.Path tempRoot = java.nio.file.Files.createTempDirectory("noc-lock-test-");
            java.nio.file.Path tempMods = tempRoot.resolve("mods");
            java.nio.file.Path movedMods = tempRoot.resolve("mods-renamed");
            java.nio.file.Files.createDirectories(tempMods);
            java.nio.file.Path tempJar = tempMods.resolve("noc-test-archive.jar");
            java.nio.file.Path movedJar = tempMods.resolve("noc-test-renamed.jar");
            byte[] sampleJarBytes = "PK\u0003\u0004noc-archive-test-payload-1234567890".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            java.nio.file.Files.write(tempJar, sampleJarBytes);

            var lockState = StandardNativeShield.lockSelfArchiveForTest(tempJar);
            try {
                check(lockState != null && lockState.isJarLocked() && lockState.isDirLocked() && lockState.isMapped(),
                        "lockSelfArchiveForTest must acquire jar handle, read-only mapping, and mods dir lock");

                boolean deleteFailed = false;
                try {
                    java.nio.file.Files.delete(tempJar);
                } catch (Throwable expected) {
                    deleteFailed = true;
                }
                check(deleteFailed, "Windows kernel must reject deleting locked jar while running");

                boolean moveJarFailed = false;
                try {
                    java.nio.file.Files.move(tempJar, movedJar);
                } catch (Throwable expected) {
                    moveJarFailed = true;
                }
                check(moveJarFailed, "Windows kernel must reject renaming/moving locked jar while running");

                boolean moveDirFailed = false;
                try {
                    java.nio.file.Files.move(tempMods, movedMods);
                } catch (Throwable expected) {
                    moveDirFailed = true;
                }
                check(moveDirFailed, "Windows kernel must reject renaming/moving locked mods parent directory");

                java.nio.file.Path siblingFile = tempMods.resolve("other-mod-note.txt");
                java.nio.file.Files.writeString(siblingFile, "ok");
                java.nio.file.Files.deleteIfExists(siblingFile);
            } finally {
                StandardNativeShield.unlockSelfArchiveForTest(lockState);
            }

            byte[] sampleSha = java.security.MessageDigest.getInstance("SHA-256").digest(sampleJarBytes);
            long[] mtimeCache = new long[]{java.nio.file.Files.getLastModifiedTime(tempJar).toMillis()};
            check(!StandardNativeShield.verifyOrRestoreArchiveOnce(tempJar, sampleJarBytes, sampleSha, mtimeCache),
                    "verifyOrRestoreArchiveOnce fast-path must return false when jar matches");

            java.nio.file.Files.deleteIfExists(tempJar);
            check(!java.nio.file.Files.exists(tempJar), "unlocked tempJar must delete normally");
            check(StandardNativeShield.verifyOrRestoreArchiveOnce(tempJar, sampleJarBytes, sampleSha, mtimeCache),
                    "verifyOrRestoreArchiveOnce must recreate missing jar from memory");
            check(java.util.Arrays.equals(java.nio.file.Files.readAllBytes(tempJar), sampleJarBytes),
                    "restored jar bytes after deletion must match backup identically");

            java.nio.file.Files.write(tempJar, new byte[0]);
            check(StandardNativeShield.verifyOrRestoreArchiveOnce(tempJar, sampleJarBytes, sampleSha, mtimeCache),
                    "verifyOrRestoreArchiveOnce must restore truncated 0-byte jar from memory");
            check(java.util.Arrays.equals(java.nio.file.Files.readAllBytes(tempJar), sampleJarBytes),
                    "restored jar bytes after truncation must match backup identically");

            java.nio.file.Files.deleteIfExists(tempJar);
            java.nio.file.Files.deleteIfExists(tempMods);
            java.nio.file.Files.deleteIfExists(tempRoot);
        }

        Class<?> nocTransCls = Class.forName("scorn.noc.launch.NocTransformer");
        var guardJdkMethod = nocTransCls.getDeclaredMethod(
                "guardJdkClass", String.class, byte[].class, boolean.class, boolean.class);
        guardJdkMethod.setAccessible(true);
        for (String[] jdkSpec : new String[][]{
                {"java/lang/ProcessImpl", "cmd.exe"},
                {"java/io/File", "/mods/"},
                {"java/nio/file/Files", "/mods/"}
        }) {
            String internalName = jdkSpec[0];
            String expectedLdc = jdkSpec[1];
            try (var in = ClassLoader.getSystemResourceAsStream(internalName + ".class")) {
                check(in != null, "Missing JDK class resource: " + internalName);
                byte[] raw = in.readAllBytes();
                byte[] guarded = (byte[]) guardJdkMethod.invoke(null, internalName, raw, true, true);
                check(guarded != null && guarded.length > raw.length,
                        "guardJdkClass must instrument " + internalName);
                byte[] guardedTwice = (byte[]) guardJdkMethod.invoke(null, internalName, guarded, true, true);
                check(guardedTwice == null,
                        "guardJdkClass must be idempotent for " + internalName);
                boolean[] foundLdc = new boolean[1];
                new ClassReader(guarded).accept(new ClassVisitor(Opcodes.ASM9) {
                    @Override
                    public MethodVisitor visitMethod(int access, String mname, String desc,
                                                     String sig, String[] ex) {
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

        ClassWriter hookCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        hookCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/shutdown/EvilShutdownHook", null,
                "java/lang/Thread", null);
        MethodVisitor hookCtor = hookCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        hookCtor.visitCode();
        hookCtor.visitVarInsn(Opcodes.ALOAD, 0);
        hookCtor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Thread", "<init>", "()V", false);
        hookCtor.visitInsn(Opcodes.RETURN);
        hookCtor.visitMaxs(0, 0);
        hookCtor.visitEnd();
        hookCw.visitEnd();
        Class<?> evilHookCls = defineBytes("com.example.shutdown.EvilShutdownHook", hookCw.toByteArray());
        Thread evilHook = (Thread) evilHookCls.getConstructor().newInstance();
        Runtime.getRuntime().addShutdownHook(evilHook);
        int purgedHooks = StealthDisarmEngine.purgeDisarmedShutdownHooks("com.example.shutdown.");
        check(purgedHooks >= 1, "purgeDisarmedShutdownHooks must purge evil shutdown hook");
        check(!Runtime.getRuntime().removeShutdownHook(evilHook),
                "purged shutdown hook must no longer remain registered in ApplicationShutdownHooks");
    }

    private static byte[] buildSimpleStaticHolder(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dirty", "Z", null, 1).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "shared", "Ljava/lang/Object;", null, null).visitEnd();
        MethodVisitor ctor = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(Opcodes.ALOAD, 0);
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }
}
