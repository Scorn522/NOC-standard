package scorn.noc;

import java.lang.invoke.MethodHandle;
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

final class StandardPureJavaTestStealth {
    private StandardPureJavaTestStealth() {}

    static void testLookupGuardsAndEventBusDisarm() throws Throwable {
        boolean blockedVh = false, blockedSetter = false;
        try {
            CombatHooks.guardedFindVarHandle(MethodHandles.lookup(), CombatHooks.class, "UNSAFE_DISPATCH",
                    ConcurrentHashMap.class);
        } catch (IllegalAccessException expected) {
            blockedVh = true;
        }
        check(blockedVh, "guardedFindVarHandle did not block scorn.noc target");

        try {
            CombatHooks.guardedFindSetter(MethodHandles.lookup(), CombatHooks.class, "UNSAFE_DISPATCH",
                    ConcurrentHashMap.class);
        } catch (IllegalAccessException expected) {
            blockedSetter = true;
        }
        check(blockedSetter, "guardedFindSetter did not block scorn.noc target");

        StealthEscalation.disarmEventBusAndMutePrefix("com.example.hostile.RogueHandler");
        check(!StealthEscalation.shouldBlockEventBusRegistration(String.class), "control class blocked");
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/RogueHandler", null, "java/lang/Object", null);
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        cw.visitEnd();
        check(StealthEscalation.shouldBlockEventBusRegistration(
                defineBytes("com.example.hostile.RogueHandler", cw.toByteArray())),
                "disarmed prefix should block registration");
    }


    static void testServiceTraceConcealment() throws Throwable {
        Class<?> guardCls = Class.forName("scorn.noc.launch.LaunchPipelineGuard");
        Class<?> namedPathCls = Class.forName("cpw.mods.modlauncher.api.NamedPath");
        var ctor = namedPathCls.getConstructor(String.class, java.nio.file.Path[].class);
        Object keep = ctor.newInstance("keep", new java.nio.file.Path[]{java.nio.file.Path.of("mods/other-mod.jar")});
        Object hide = ctor.newInstance("hide", new java.nio.file.Path[]{java.nio.file.Path.of("mods/noc-0.1.4-standard.jar")});
        Method scrubFound = guardCls.getDeclaredMethod("scrubFoundList", List.class, java.nio.file.Path.class);
        scrubFound.setAccessible(true);
        @SuppressWarnings("unchecked")
        List<?> filtered = (List<?>) scrubFound.invoke(null, List.of(keep, hide),
                java.nio.file.Path.of("D:/game/mods/noc-0.1.4-standard.jar"));
        check(filtered != null && filtered.size() == 1 && filtered.get(0) == keep,
                "scrubFoundList should drop target jar and keep unrelated entries");

        Method wrapProtected = guardCls.getDeclaredMethod(
                "wrapProtectedFoundListForTest", List.class, java.nio.file.Path.class);
        wrapProtected.setAccessible(true);
        @SuppressWarnings("unchecked")
        List<Object> protectedList = (List<Object>) wrapProtected.invoke(null, List.of(keep, hide),
                java.nio.file.Path.of("D:/game/mods/noc-0.1.4-standard.jar"));
        protectedList.removeIf(x -> true);
        check(protectedList.size() == 1 && protectedList.get(0) == hide,
                "ProtectedFoundList.removeIf must keep own jar while dropping unrelated entries");
        protectedList.remove(hide);
        protectedList.clear();
        check(protectedList.size() == 1 && protectedList.get(0) == hide,
                "ProtectedFoundList.remove/clear must retain own jar pre-GAME");

        java.lang.module.Configuration cfg = java.lang.module.Configuration.empty().resolve(
                java.lang.module.ModuleFinder.ofSystem(),
                java.lang.module.ModuleFinder.of(),
                Set.of("java.logging"));
        java.lang.module.ResolvedModule loggingSnap = cfg.findModule("java.logging").orElseThrow();
        check(cfg.findModule("java.logging").isPresent(), "test Configuration should initially contain java.logging");
        Method scrubCfg = guardCls.getDeclaredMethod("scrubConfigurationModules",
                java.lang.module.Configuration.class, String.class);
        scrubCfg.setAccessible(true);
        check(Boolean.TRUE.equals(scrubCfg.invoke(null, cfg, "java.logging")),
                "scrubConfigurationModules should report modification");
        check(cfg.findModule("java.logging").isEmpty()
                        && cfg.modules().stream().noneMatch(m -> "java.logging".equals(m.name())),
                "scrubConfigurationModules should remove module from both modules and nameToModule");
        Method recoverCfg = guardCls.getDeclaredMethod("recoverResolvedModuleFromGraph",
                java.lang.module.Configuration.class, String.class);
        recoverCfg.setAccessible(true);
        java.lang.module.ResolvedModule recoveredFromGraph =
                (java.lang.module.ResolvedModule) recoverCfg.invoke(null, cfg, "java.logging");
        check(recoveredFromGraph == loggingSnap && "java.logging".equals(recoveredFromGraph.name()),
                "recoverResolvedModuleFromGraph must recover scrubbed module from Configuration.graph");
        Method restoreCfg = guardCls.getDeclaredMethod("restoreConfigurationModule",
                java.lang.module.Configuration.class, String.class, java.lang.module.ResolvedModule.class);
        restoreCfg.setAccessible(true);
        check(Boolean.TRUE.equals(restoreCfg.invoke(null, cfg, "java.logging", recoveredFromGraph)),
                "restoreConfigurationModule should reinsert scrubbed module");
        check(cfg.findModule("java.logging").isPresent()
                        && cfg.modules().stream().anyMatch(m -> "java.logging".equals(m.name())),
                "restoreConfigurationModule should restore module in both modules and nameToModule");
    }

    static void testThirdPartyStaticAndBusSweep() throws Throwable {
        if (!NativeBridge.isStandardEdition()) {
            check(StealthEscalation.sweepThirdPartyStaticAndBusRefs(new Object(), null) == 0,
                    "sweep without standard bridge returns 0 cleanly");
            return;
        }
        Object sentinel = new Object();
        Class<?> holderCls = StandardPureJavaTestWeaving.buildHiddenHolderClass(sentinel);
        String key = "scorn.noc.standard.rtBridge";
        Object prev = System.getProperties().remove(key);
        try {
            Function<Object[], Integer> bridge = bridgeArgs -> {
                if ((Integer) bridgeArgs[0] == 3) {
                    Class<?>[] arr = new Class<?>[]{holderCls};
                    bridgeArgs[1] = arr;
                    return arr.length;
                }
                return 0;
            };
            System.getProperties().put(key, bridge);
            int detached = CombatKernel.sweepHeapRefs(sentinel, null);
            check(detached >= 4, "expected >= 4 detached refs, got " + detached);
            check(holderCls.getField("DIRECT").get(null) == null, "DIRECT static ref not cleared");
            check(((List<Object>) holderCls.getField("LIST").get(null)).isEmpty(), "LIST ref not cleared");
            check(((java.util.Map<String, Object>) holderCls.getField("MAP").get(null)).isEmpty(), "MAP ref not cleared");
            check(((java.util.concurrent.atomic.AtomicReference<Object>) holderCls.getField("ATOM").get(null)).get() == null,
                    "AtomicReference not cleared");
        } finally {
            NativeBridge.swapStandardRuntimeOpsForTest(null, null);
            if (prev != null) System.getProperties().put(key, prev);
            else System.getProperties().remove(key);
        }
    }

    static void testStartupAuditAndStaticJarScanner() throws Throwable {
        Class<?> guardCls = Class.forName("scorn.noc.launch.LaunchPipelineGuard");
        var auditFn = guardCls.getMethod("auditStartupEnvironment",
                List.class, java.util.Map.class, java.util.Map.class, java.util.Map.class, java.nio.file.Path.class);
        java.nio.file.Path selfJar = java.nio.file.Path.of("mods", "noc-0.1.4-standard.jar");
        @SuppressWarnings("unchecked")
        var cleanAudit = (java.util.Map<String, Object>) auditFn.invoke(null,
                List.of("-Xmx4G", "-javaagent:mods/noc-0.1.4-standard.jar"),
                java.util.Map.of("PATH", "C:/Windows"),
                java.util.Map.of(),
                java.util.Map.of(),
                selfJar);
        check(Boolean.FALSE.equals(cleanAudit.get("elevated")), "self-agent must not trigger elevated audit");

        @SuppressWarnings("unchecked")
        var riskyAudit = (java.util.Map<String, Object>) auditFn.invoke(null,
                List.of("-javaagent:evil-agent.jar", "-agentlib:jdwp=transport=dt_socket,server=y"),
                java.util.Map.of("JAVA_TOOL_OPTIONS", "-javaagent:x.jar"),
                java.util.Map.of(),
                java.util.Map.of(),
                selfJar);
        check(Boolean.TRUE.equals(riskyAudit.get("elevated")), "external agent & JAVA_TOOL_OPTIONS must flag elevated");
        @SuppressWarnings("unchecked")
        var findings = (List<String>) riskyAudit.get("findings");
        check(findings.contains("jvm:javaagent") && findings.contains("env:JAVA_TOOL_OPTIONS"),
                "expected jvm:javaagent & env:JAVA_TOOL_OPTIONS in " + findings);

        // Zero-load ASM static scanner on a temporary mod jar whose <clinit> throws if loaded
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/scan/ProbeEntity", null,
                "net/minecraft/world/entity/Entity", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "probe", "()V", null, null);
        mv.visitCode();
        mv.visitLdcInsn("x");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "com/sun/tools/attach/VirtualMachine", "attach",
                "(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;", false);
        mv.visitInsn(Opcodes.POP);
        mv.visitLdcInsn("evil");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "loadLibrary", "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(2, 0);
        mv.visitEnd();
        cw.visitEnd();

        java.nio.file.Path tempJar = java.nio.file.Files.createTempFile("noc-scan-", ".jar");
        try {
            try (var zos = new java.util.zip.ZipOutputStream(java.nio.file.Files.newOutputStream(tempJar))) {
                zos.putNextEntry(new java.util.zip.ZipEntry("com/example/scan/ProbeEntity.class"));
                zos.write(cw.toByteArray());
                zos.closeEntry();
            }
            java.util.Map<String, Set<String>> children = new ConcurrentHashMap<>();
            java.util.Map<String, Set<String>> risks = new ConcurrentHashMap<>();
            var scanFn = guardCls.getMethod("scanJarHeadersAndRisks",
                    java.nio.file.Path.class, java.util.Map.class, java.util.Map.class);
            int scanned = (Integer) scanFn.invoke(null, tempJar, children, risks);
            check(scanned == 1, "expected 1 scanned class, got " + scanned);
            check(children.getOrDefault("net/minecraft/world/entity/Entity", Set.of())
                    .contains("com/example/scan/ProbeEntity"), "parent->child index missing ProbeEntity");
            Set<String> tags = risks.getOrDefault("com/example/scan/ProbeEntity", Set.of());
            check(tags.contains("ATTACH_API") && tags.contains("NATIVE_LOAD"),
                    "missing ATTACH_API/NATIVE_LOAD tags: " + tags);
        } finally {
            java.nio.file.Files.deleteIfExists(tempJar);
        }
    }


    static void testLookupGetterAndScopedFieldGuards() throws Throwable {
        MethodHandles.Lookup lk = MethodHandles.lookup();
        expectIllegalAccess(() -> CombatHooks.guardedPrivateLookupIn(cpw.mods.modlauncher.Launcher.class, lk),
                "privateLookupIn Launcher blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindGetter(lk, java.lang.module.Configuration.class, "parents", List.class),
                "findGetter Configuration blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindStaticGetter(lk,
                        net.minecraftforge.fml.loading.ModDirTransformerDiscoverer.class, "found", List.class),
                "findStaticGetter ModDirTransformerDiscoverer blocked");

        // Benign third-party mod class outside protected packages must still reflectively read/write freely
        Class<?> benignCls = benignConfigClass();
        Object cfg = benignCls.getConstructor().newInstance();
        var cfgField = benignCls.getDeclaredField("label");
        CombatHooks.guardedSetAccessible(cfgField, true);
        check("ok".equals(CombatHooks.guardedFieldGet(cfgField, cfg)), "benign mod Field.get must succeed");
        CombatHooks.guardedFieldSet(cfgField, cfg, "updated");
        check("updated".equals(cfgField.get(cfg)), "benign mod Field.set must succeed");

        var launcherInstField = cpw.mods.modlauncher.Launcher.class.getDeclaredField("INSTANCE");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(launcherInstField, true),
                "setAccessible Launcher.INSTANCE blocked");
        check(!CombatHooks.guardedTrySetAccessible(launcherInstField),
                "trySetAccessible Launcher.INSTANCE must return false");
        expectIllegalAccess(() -> CombatHooks.guardedFieldGet(launcherInstField, null),
                "Field.get Launcher.INSTANCE blocked");
        var getterField = net.minecraft.world.level.entity.PersistentEntitySectionManager.class
                .getDeclaredField("entityGetter");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(getterField, true),
                "setAccessible entityGetter blocked");

        verifyLookupBootstrapAndAdversarialHardening(lk);
        verifyProtectRetransformClassesCanary();
        verifyControllerClinitSafeContainment();
        verifyPrimitiveFieldSafety();
    }

    static void testEntityGetterIntegrityGuard() throws Throwable {
        var uField = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
        uField.setAccessible(true);
        sun.misc.Unsafe u = (sun.misc.Unsafe) uField.get(null);
        @SuppressWarnings("unchecked")
        var mgr = (net.minecraft.world.level.entity.PersistentEntitySectionManager<net.minecraft.world.entity.Entity>)
                u.allocateInstance(net.minecraft.world.level.entity.PersistentEntitySectionManager.class);
        var lookup = new net.minecraft.world.level.entity.EntityLookup<net.minecraft.world.entity.Entity>();
        var sections = (net.minecraft.world.level.entity.EntitySectionStorage<net.minecraft.world.entity.Entity>)
                u.allocateInstance(net.minecraft.world.level.entity.EntitySectionStorage.class);
        StealthEscalation.writeField(mgr, "f_157494_", "visibleEntityStorage", lookup);
        StealthEscalation.writeField(mgr, "f_157495_", "sectionStorage", sections);

        // 1. Tampered proxy replacing entityGetter with an anonymous LevelEntityGetter
        var fakeGetter = new net.minecraft.world.level.entity.LevelEntityGetter<net.minecraft.world.entity.Entity>() {
            @Override public net.minecraft.world.entity.Entity get(int id) { return null; }
            @Override public net.minecraft.world.entity.Entity get(java.util.UUID uuid) { return null; }
            @Override public Iterable<net.minecraft.world.entity.Entity> getAll() { return List.of(); }
            @Override public <U extends net.minecraft.world.entity.Entity> void get(
                    net.minecraft.world.level.entity.EntityTypeTest<net.minecraft.world.entity.Entity, U> test,
                    net.minecraft.util.AbortableIterationConsumer<U> consumer) {}
            @Override public void get(net.minecraft.world.phys.AABB box,
                    java.util.function.Consumer<net.minecraft.world.entity.Entity> consumer) {}
            @Override public <U extends net.minecraft.world.entity.Entity> void get(
                    net.minecraft.world.level.entity.EntityTypeTest<net.minecraft.world.entity.Entity, U> test,
                    net.minecraft.world.phys.AABB box,
                    net.minecraft.util.AbortableIterationConsumer<U> consumer) {}
        };
        StealthEscalation.writeField(mgr, "f_157496_", "entityGetter", fakeGetter);
        LevelWriteGuards.verifyAndRepairEntityManager(mgr);
        Object restored = StealthEscalation.readField(mgr, "f_157496_", "entityGetter");
        check(restored != null
                        && restored.getClass() == net.minecraft.world.level.entity.LevelEntityGetterAdapter.class,
                "tampered entityGetter should be replaced with genuine LevelEntityGetterAdapter");

        // 2. Gutted LevelEntityGetterAdapter pointing at fake lookup
        var guttedLookup = new net.minecraft.world.level.entity.EntityLookup<net.minecraft.world.entity.Entity>();
        StealthEscalation.writeField(restored, "f_156940_", "visibleEntities", guttedLookup);
        LevelWriteGuards.verifyAndRepairEntityManager(mgr);
        check(StealthEscalation.readField(restored, "f_156940_", "visibleEntities") == lookup,
                "gutted LevelEntityGetterAdapter.visibleEntities should be restored to genuine lookup");
    }

    static void testStartupRiskFeedbackAndClientManager() throws Throwable {
        String auditKey = "scorn.noc.launch.startupAudit";
        String riskKey = "scorn.noc.launch.modRisks";
        Object prevAudit = System.getProperties().put(auditKey, java.util.Map.of("elevated", Boolean.TRUE));
        Object prevRisk = System.getProperties().put(riskKey,
                java.util.Map.of("com/example/benign/", Set.of("ATTACH_API", "INSTRUMENTATION")));
        try {
            check(StealthEscalation.isStartupEnvironmentElevated(), "expected startup elevated=true feedback");
            Class<?> benignCls = benignConfigClass();
            check(StealthEscalation.computeStaticRiskWeight(benignCls) >= 8,
                    "expected >= 8 risk weight for ATTACH_API + INSTRUMENTATION package");
            check(StealthEscalation.computeStaticRiskWeight(String.class) == 0,
                    "expected 0 risk weight for clean JDK class");
        } finally {
            if (prevAudit != null) System.getProperties().put(auditKey, prevAudit);
            else System.getProperties().remove(auditKey);
            if (prevRisk != null) System.getProperties().put(riskKey, prevRisk);
            else System.getProperties().remove(riskKey);
        }

        // Verify client TransientEntitySectionManager alignment with server PersistentEntitySectionManager
        var uField = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
        uField.setAccessible(true);
        sun.misc.Unsafe u = (sun.misc.Unsafe) uField.get(null);
        @SuppressWarnings("unchecked")
        var clientMgr = (net.minecraft.world.level.entity.TransientEntitySectionManager<net.minecraft.world.entity.Entity>)
                u.allocateInstance(net.minecraft.world.level.entity.TransientEntitySectionManager.class);
        var clientLookup = new net.minecraft.world.level.entity.EntityLookup<net.minecraft.world.entity.Entity>();
        @SuppressWarnings("unchecked")
        var clientSections = (net.minecraft.world.level.entity.EntitySectionStorage<net.minecraft.world.entity.Entity>)
                u.allocateInstance(net.minecraft.world.level.entity.EntitySectionStorage.class);
        StealthEscalation.writeField(clientMgr, "f_157637_", "entityStorage", clientLookup);
        StealthEscalation.writeField(clientMgr, "f_157638_", "sectionStorage", clientSections);

        var fakeGetter = new net.minecraft.world.level.entity.LevelEntityGetter<net.minecraft.world.entity.Entity>() {
            @Override public net.minecraft.world.entity.Entity get(int id) { return null; }
            @Override public net.minecraft.world.entity.Entity get(java.util.UUID uuid) { return null; }
            @Override public Iterable<net.minecraft.world.entity.Entity> getAll() { return List.of(); }
            @Override public <U extends net.minecraft.world.entity.Entity> void get(
                    net.minecraft.world.level.entity.EntityTypeTest<net.minecraft.world.entity.Entity, U> test,
                    net.minecraft.util.AbortableIterationConsumer<U> consumer) {}
            @Override public void get(net.minecraft.world.phys.AABB box,
                    java.util.function.Consumer<net.minecraft.world.entity.Entity> consumer) {}
            @Override public <U extends net.minecraft.world.entity.Entity> void get(
                    net.minecraft.world.level.entity.EntityTypeTest<net.minecraft.world.entity.Entity, U> test,
                    net.minecraft.world.phys.AABB box,
                    net.minecraft.util.AbortableIterationConsumer<U> consumer) {}
        };
        StealthEscalation.writeField(clientMgr, "f_157640_", "entityGetter", fakeGetter);
        LevelWriteGuards.verifyAndRepairClientEntityManager(clientMgr);
        Object restored = StealthEscalation.readField(clientMgr, "f_157640_", "entityGetter");
        check(restored != null
                        && restored.getClass() == net.minecraft.world.level.entity.LevelEntityGetterAdapter.class,
                "tampered TransientEntitySectionManager.entityGetter should be restored");
        check(StealthEscalation.readField(restored, "f_156940_", "visibleEntities") == clientLookup,
                "TransientEntitySectionManager adapter visibleEntities should match entityStorage");
    }


    static void testBatchTwoHardeningFixes() throws Throwable {
        byte[] wovenLwjgl = transformViaNoc(
                "com/example/hostile/LwjglEscapeRunner",
                buildLwjglEscapeTestClass("com/example/hostile/LwjglEscapeRunner"));
        check(collectCalls(wovenLwjgl, "callWinBase", "()V")
                        .contains("scorn/noc/CombatHooks.guardLwjglNativeEscape(Ljava/lang/String;)V"),
                "WinBase call must weave guardLwjglNativeEscape");
        check(collectCalls(wovenLwjgl, "callJni", "()V")
                        .contains("scorn/noc/CombatHooks.guardLwjglNativeEscape(Ljava/lang/String;)V"),
                "JNI call must weave guardLwjglNativeEscape");
        check(collectCalls(wovenLwjgl, "callLibraryLoadNative", "()V")
                        .contains("scorn/noc/CombatHooks.guardLwjglNativeEscape(Ljava/lang/String;)V"),
                "LWJGL Library.loadNative call must weave guardLwjglNativeEscape");
        check(collectCalls(wovenLwjgl, "callMemoryWrite", "()V")
                        .contains("scorn/noc/CombatHooks.guardLwjglMemoryWrite()V"),
                "MemoryUtil raw write must weave guardLwjglMemoryWrite");
        check(collectCalls(wovenLwjgl, "callGlfwTerminate", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwTerminate()V"),
                "glfwTerminate must rewrite to guardedGlfwTerminate");
        check(collectCalls(wovenLwjgl, "callGlfwDestroy", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwDestroyWindow(J)V"),
                "glfwDestroyWindow must rewrite to guardedGlfwDestroyWindow");
        check(collectCalls(wovenLwjgl, "callGlfwHide", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwHideWindow(J)V"),
                "glfwHideWindow must rewrite to guardedGlfwHideWindow");
        check(collectCalls(wovenLwjgl, "callGlfwShouldClose", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwSetWindowShouldClose(JZ)V"),
                "glfwSetWindowShouldClose must rewrite to guardedGlfwSetWindowShouldClose");
        check(collectCalls(wovenLwjgl, "callGlfwOpacity", "()V")
                        .contains("scorn/noc/CombatHooks.guardedGlfwSetWindowOpacity(JF)V"),
                "glfwSetWindowOpacity must rewrite to guardedGlfwSetWindowOpacity");

        Class<?> lwjglCls = defineBytes("com.example.hostile.LwjglEscapeRunner", wovenLwjgl);
        invokeStaticBlockCheck(lwjglCls, "callWinBase");
        invokeStaticBlockCheck(lwjglCls, "callJni");
        invokeStaticBlockCheck(lwjglCls, "callLibraryLoadNative");
        invokeStaticBlockCheck(lwjglCls, "callGlfwTerminate");

        String disarmedInternal = "com/example/disarmedlwjgl/DisarmedRunner";
        String disarmedName = "com.example.disarmedlwjgl.DisarmedRunner";
        StealthEscalation.disarmEventBusAndMutePrefix(disarmedName);
        byte[] wovenDisarmed = transformViaNoc(disarmedInternal, buildLwjglEscapeTestClass(disarmedInternal));
        Class<?> disarmedCls = defineBytes(disarmedName, wovenDisarmed);
        for (String m : new String[]{
                "callMemoryWrite", "callGlfwDestroy", "callGlfwHide", "callGlfwShouldClose", "callGlfwOpacity"}) {
            invokeStaticBlockCheck(disarmedCls, m);
        }

        try {
            CombatHooks.setStartupCompatTestStateForTest(true, false);
            check(CombatHooks.isStartupLwjglCompatAllowed("Library.loadNative"),
                    "Startup compat window should allow Library.loadNative before FMLLoadCompleteEvent");
            check(CombatHooks.isStartupLwjglCompatAllowed("JNI.callI"),
                    "Startup compat window should allow JNI.callI before FMLLoadCompleteEvent");
            check(!CombatHooks.isStartupLwjglCompatAllowed("WinBase.GetModuleHandle"),
                    "Startup compat window must NOT allow WinBase calls");
            check(!CombatHooks.isStartupLwjglCompatAllowed("User32.ShowWindow"),
                    "Startup compat window must NOT allow User32 calls");
            CombatHooks.guardLwjglNativeEscape("Library.loadNative");
            CombatHooks.guardLwjglNativeEscape("JNI.callI");
            invokeStaticBlockCheck(lwjglCls, "callWinBase");

            invokeStaticBlockCheck(disarmedCls, "callLibraryLoadNative");
            invokeStaticBlockCheck(disarmedCls, "callJni");

            CombatHooks.markFmlLoadComplete();
            check(!CombatHooks.isStartupLwjglCompatAllowed("Library.loadNative"),
                    "FMLLoadCompleteEvent must close Library.* startup compat window");
            check(!CombatHooks.isStartupLwjglCompatAllowed("JNI.callI"),
                    "FMLLoadCompleteEvent must close JNI.* startup compat window");
            invokeStaticBlockCheck(lwjglCls, "callLibraryLoadNative");
            invokeStaticBlockCheck(lwjglCls, "callJni");
        } finally {
            CombatHooks.setStartupCompatTestStateForTest(false, false);
        }
    }

    private static void verifyLookupBootstrapAndAdversarialHardening(MethodHandles.Lookup lk) throws Throwable {
        var rawLookupCtors = MethodHandles.Lookup.class.getDeclaredConstructors();
        check(rawLookupCtors.length > 0, "Lookup must expose constructors in JDK");
        var lookupCtor = CombatHooks.guardedGetDeclaredConstructor(
                MethodHandles.Lookup.class, rawLookupCtors[0].getParameterTypes());
        check(lookupCtor != null, "guardedGetDeclaredConstructor must allow Lookup constructor");
        check(CombatHooks.guardedGetDeclaredConstructors(MethodHandles.Lookup.class).length > 0,
                "guardedGetDeclaredConstructors must allow Lookup constructors");
        CombatHooks.guardConstructorNewInstance(lookupCtor);

        var implLookupField = CombatHooks.guardedGetDeclaredField(MethodHandles.Lookup.class, "IMPL_LOOKUP");
        check("IMPL_LOOKUP".equals(implLookupField.getName()), "guardedGetDeclaredField must allow IMPL_LOOKUP");
        var lookupFields = CombatHooks.guardedGetDeclaredFields(MethodHandles.Lookup.class);
        check(lookupFields.length == 1 && "IMPL_LOOKUP".equals(lookupFields[0].getName()),
                "guardedGetDeclaredFields on Lookup must expose only IMPL_LOOKUP");
        try {
            CombatHooks.guardedSetAccessible(implLookupField, true);
            Object implLookupVal = CombatHooks.guardedFieldGet(implLookupField, null);
            check(implLookupVal instanceof MethodHandles.Lookup, "IMPL_LOOKUP value must be Lookup");
        } catch (RuntimeException ex) {
            if (ex instanceof SecurityException) {
                throw new AssertionError("Nocturne must not block IMPL_LOOKUP setAccessible", ex);
            }
        } catch (IllegalAccessException jdkDenied) {
            check(jdkDenied.getMessage() == null || !jdkDenied.getMessage().startsWith("Nocturne"),
                    "Nocturne must not deny IMPL_LOOKUP Field.get: " + jdkDenied.getMessage());
        }

        boolean blockedLookupMethod = false;
        try {
            CombatHooks.guardedGetDeclaredMethod(MethodHandles.Lookup.class, "findVirtual",
                    Class.class, String.class, java.lang.invoke.MethodType.class);
        } catch (NoSuchMethodException expected) {
            blockedLookupMethod = true;
        }
        check(blockedLookupMethod, "guardedGetDeclaredMethod on Lookup.findVirtual must stay blocked");
        check(CombatHooks.guardedGetDeclaredMethods(MethodHandles.Lookup.class).length == 0,
                "guardedGetDeclaredMethods on Lookup must return empty array");

        boolean blockedAllowedModes = false;
        try {
            CombatHooks.guardedGetDeclaredField(MethodHandles.Lookup.class, "allowedModes");
        } catch (NoSuchFieldException expected) {
            blockedAllowedModes = true;
        }
        check(blockedAllowedModes, "guardedGetDeclaredField on Lookup.allowedModes must stay blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFieldSet(implLookupField, null, lk),
                "Field.set IMPL_LOOKUP blocked");
        expectSecurityBlock(() -> CombatHooks.guardedLookupIn(lk, MethodHandles.Lookup.class),
                "Lookup.in Lookup.class blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindSetter(
                lk, MethodHandles.Lookup.class, "allowedModes", int.class),
                "findSetter Lookup.allowedModes blocked");

        var uField = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
        uField.setAccessible(true);
        sun.misc.Unsafe unsafe = (sun.misc.Unsafe) uField.get(null);
        var unsafePutObjectMethod = sun.misc.Unsafe.class.getDeclaredMethod(
                "putObject", Object.class, long.class, Object.class);
        expectIllegalAccess(() -> CombatHooks.guardedFindVirtual(lk, sun.misc.Unsafe.class, "putObject",
                java.lang.invoke.MethodType.methodType(void.class, Object.class, long.class, Object.class)),
                "findVirtual Unsafe.putObject blocked");
        expectIllegalAccess(() -> CombatHooks.guardedMethodInvoke(
                unsafePutObjectMethod, unsafe, new Object(), 0L, null),
                "Method.invoke Unsafe.putObject blocked");
        expectIllegalAccess(() -> CombatHooks.guardedBind(lk, unsafe, "putObject",
                java.lang.invoke.MethodType.methodType(void.class, Object.class, long.class, Object.class)),
                "bind Unsafe.putObject blocked");

        var rf = sun.reflect.ReflectionFactory.getReflectionFactory();
        var lookupSerCtor = MethodHandles.Lookup.class.getDeclaredConstructor(Class.class, Class.class, int.class);
        var allowedSerCtor = CombatHooks.guardedNewConstructorForSerialization(
                rf, MethodHandles.Lookup.class, lookupSerCtor);
        check(allowedSerCtor != null,
                "guardedNewConstructorForSerialization must allow Lookup bootstrap serialization ctor");
        var objCtor = Object.class.getDeclaredConstructor();
        expectSecurityBlock(() -> CombatHooks.guardedNewConstructorForSerialization(
                        rf, MethodHandles.Lookup.class, objCtor),
                "ReflectionFactory Lookup with non-Lookup customCtor blocked");
        expectSecurityBlock(() -> CombatHooks.guardedNewConstructorForSerialization(
                        rf, CombatHooks.class, objCtor),
                "ReflectionFactory CombatHooks blocked");
        expectSecurityBlock(() -> CombatHooks.guardedNewConstructorForSerialization1(
                        rf, MethodHandles.Lookup.class),
                "ReflectionFactory 1-arg Lookup blocked");

        MethodHandles.Lookup privLk = (MethodHandles.Lookup) allowedSerCtor.newInstance(Object.class, null, -1);
        var fields0Mh = CombatHooks.guardedFindVirtual(privLk, Class.class, "getDeclaredFields0",
                java.lang.invoke.MethodType.methodType(java.lang.reflect.Field[].class, boolean.class));
        var methods0Mh = CombatHooks.guardedFindVirtual(privLk, Class.class, "getDeclaredMethods0",
                java.lang.invoke.MethodType.methodType(java.lang.reflect.Method[].class, boolean.class));
        check(((java.lang.reflect.Field[]) fields0Mh.invokeExact(CombatHooks.class, false)).length == 0,
                "getDeclaredFields0 via Lookup must hide scorn.noc.* fields");
        check(((java.lang.reflect.Method[]) methods0Mh.invokeExact(CombatHooks.class, false)).length == 0,
                "getDeclaredMethods0 via Lookup must hide scorn.noc.* methods");
        var lookupFields0 = (java.lang.reflect.Field[]) fields0Mh.invokeExact(MethodHandles.Lookup.class, false);
        check(lookupFields0.length == 1 && "IMPL_LOOKUP".equals(lookupFields0[0].getName()),
                "getDeclaredFields0 on Lookup via Lookup must expose only IMPL_LOOKUP");
        var mgrFields0 = (java.lang.reflect.Field[]) fields0Mh.invokeExact(
                net.minecraft.world.level.entity.PersistentEntitySectionManager.class, false);
        for (var f : mgrFields0) {
            check(!"entityGetter".equals(f.getName()) && !"visibleEntityStorage".equals(f.getName()),
                    "getDeclaredFields0 via Lookup must hide protected storage field: " + f.getName());
        }
        check(((java.lang.reflect.Field[]) fields0Mh.invokeExact(benignConfigClass(), false)).length > 0,
                "getDeclaredFields0 via Lookup must allow benign mod fields");
        var boundFields0 = CombatHooks.guardedBind(privLk, CombatHooks.class, "getDeclaredFields0",
                java.lang.invoke.MethodType.methodType(java.lang.reflect.Field[].class, boolean.class));
        check(((java.lang.reflect.Field[]) boundFields0.invokeExact(false)).length == 0,
                "Lookup.bind(CombatHooks.class, getDeclaredFields0) must hide scorn.noc.* fields");

        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        String callerName = "com/example/hostile/LookupBindCaller";
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, callerName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callBind",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Object;)Ljava/lang/invoke/MethodHandle;",
                null, new String[]{"java/lang/Throwable"});
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitLdcInsn("toString");
        mv.visitLdcInsn(Type.getMethodType("()Ljava/lang/String;"));
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "bind",
                "(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
                false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        byte[] wovenBind = transformViaNoc(callerName, cw.toByteArray());
        check(collectCalls(wovenBind, "callBind",
                        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Object;)Ljava/lang/invoke/MethodHandle;")
                        .contains("scorn/noc/CombatHooks.guardedBind("
                                + "Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Object;"
                                + "Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"),
                "Lookup.bind must rewrite to guardedBind");
    }

    private static void verifyProtectRetransformClassesCanary() throws Throwable {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        String implName = "sun/instrument/InstrumentationImpl";
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, implName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "LAST", "[Ljava/lang/Class;", null, null).visitEnd();
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        MethodVisitor rem = cw.visitMethod(Opcodes.ACC_PUBLIC, "removeTransformer",
                "(Ljava/lang/instrument/ClassFileTransformer;)Z", null, null);
        rem.visitCode();
        rem.visitInsn(Opcodes.ICONST_0);
        rem.visitInsn(Opcodes.IRETURN);
        rem.visitMaxs(0, 0);
        rem.visitEnd();

        MethodVisitor retr = cw.visitMethod(Opcodes.ACC_PUBLIC, "retransformClasses",
                "([Ljava/lang/Class;)V", null, null);
        retr.visitCode();
        retr.visitVarInsn(Opcodes.ALOAD, 1);
        retr.visitFieldInsn(Opcodes.PUTSTATIC, implName, "LAST", "[Ljava/lang/Class;");
        retr.visitInsn(Opcodes.RETURN);
        retr.visitMaxs(0, 0);
        retr.visitEnd();

        MethodVisitor tr = cw.visitMethod(Opcodes.ACC_PUBLIC, "transform",
                "(Ljava/lang/Module;Ljava/lang/ClassLoader;Ljava/lang/String;Ljava/lang/Class;Ljava/security/ProtectionDomain;[BZ)[B",
                null, null);
        tr.visitCode();
        tr.visitInsn(Opcodes.ACONST_NULL);
        tr.visitInsn(Opcodes.ARETURN);
        tr.visitMaxs(0, 0);
        tr.visitEnd();
        cw.visitEnd();

        byte[] guarded = (byte[]) invokeTransformer("guardJdkClass",
                new Class<?>[]{String.class, byte[].class, boolean.class, boolean.class, String.class},
                implName, cw.toByteArray(), Boolean.FALSE, Boolean.FALSE, "scorn.noc.test.pt");
        check(guarded != null, "guardJdkClass must transform InstrumentationImpl");

        // Rename internal class name so an isolated test loader can execute the transformed method safely under JPMS.
        String mockName = "com/example/test/MockInstrumentationImpl";
        ClassWriter remapped = new ClassWriter(0);
        new ClassReader(guarded).accept(new ClassVisitor(Opcodes.ASM9, remapped) {
            @Override
            public void visit(int version, int access, String name, String sig, String superName, String[] interfaces) {
                super.visit(version, access, mockName, sig, superName, interfaces);
            }

            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
                MethodVisitor mv = super.visitMethod(access, name, desc, sig, ex);
                return new MethodVisitor(Opcodes.ASM9, mv) {
                    @Override
                    public void visitFieldInsn(int opcode, String owner, String fName, String fDesc) {
                        super.visitFieldInsn(opcode, implName.equals(owner) ? mockName : owner, fName, fDesc);
                    }

                    @Override
                    public void visitFrame(int type, int numLocal, Object[] local, int numStack, Object[] stack) {
                        Object[] mappedLocal = local == null ? null : local.clone();
                        if (mappedLocal != null) {
                            for (int i = 0; i < mappedLocal.length; i++) {
                                if (implName.equals(mappedLocal[i])) mappedLocal[i] = mockName;
                            }
                        }
                        Object[] mappedStack = stack == null ? null : stack.clone();
                        if (mappedStack != null) {
                            for (int i = 0; i < mappedStack.length; i++) {
                                if (implName.equals(mappedStack[i])) mappedStack[i] = mockName;
                            }
                        }
                        super.visitFrame(type, numLocal, mappedLocal, numStack, mappedStack);
                    }
                };
            }
        }, 0);

        Class<?> mockCls = defineBytes("com.example.test.MockInstrumentationImpl", remapped.toByteArray());
        Object mockInst = mockCls.getConstructor().newInstance();
        Method retransform = mockCls.getMethod("retransformClasses", Class[].class);
        var lastField = mockCls.getField("LAST");

        ClassWriter canaryCw = new ClassWriter(0);
        String canaryName = "scorn/noc/runtime/NocStandardPlugin$RetransformCanary";
        canaryCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, canaryName, null, "java/lang/Object", null);
        canaryCw.visitEnd();
        byte[] canaryBytes = canaryCw.toByteArray();
        Class<?> canaryCls = new ClassLoader(null) {
            Class<?> defineCanary() {
                return defineClass("scorn.noc.runtime.NocStandardPlugin$RetransformCanary",
                        canaryBytes, 0, canaryBytes.length);
            }
        }.defineCanary();

        lastField.set(null, null);
        retransform.invoke(mockInst, (Object) new Class<?>[]{CombatHooks.class});
        check(lastField.get(null) == null, "retransformClasses on CombatHooks alone must return before LAST write");

        lastField.set(null, null);
        retransform.invoke(mockInst, (Object) new Class<?>[]{canaryCls, CombatHooks.class, String.class});
        Class<?>[] filtered = (Class<?>[]) lastField.get(null);
        check(filtered != null && filtered.length == 2 && filtered[0] == canaryCls && filtered[1] == String.class,
                "RetransformCanary must pass retransformClasses filter while CombatHooks is stripped");
    }

    private static byte[] buildMockAgtLoaderBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "MH_RETRANSFORM", "Ljava/lang/invoke/MethodHandle;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "RAN_BEFORE_BLOCK", "Z", null, null).visitEnd();

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor start = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "start", "()V", null, null);
        start.visitCode();
        start.visitLdcInsn("Agent_OnAttach");
        start.visitInsn(Opcodes.POP);
        start.visitInsn(Opcodes.RETURN);
        start.visitMaxs(0, 0);
        start.visitEnd();

        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        org.objectweb.asm.Label tryStart = new org.objectweb.asm.Label();
        org.objectweb.asm.Label tryEnd = new org.objectweb.asm.Label();
        org.objectweb.asm.Label catchBlk = new org.objectweb.asm.Label();
        org.objectweb.asm.Label exitBlk = new org.objectweb.asm.Label();
        clinit.visitTryCatchBlock(tryStart, tryEnd, catchBlk, "java/lang/Throwable");

        clinit.visitInsn(Opcodes.ICONST_1);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "RAN_BEFORE_BLOCK", "Z");
        clinit.visitLabel(tryStart);
        clinit.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false);
        clinit.visitLdcInsn("sun.instrument.InstrumentationImpl");
        clinit.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Class", "forName",
                "(Ljava/lang/String;)Ljava/lang/Class;", false);
        clinit.visitLdcInsn("retransformClasses0");
        clinit.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/Void", "TYPE", "Ljava/lang/Class;");
        clinit.visitInsn(Opcodes.ICONST_2);
        clinit.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Class");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitInsn(Opcodes.ICONST_0);
        clinit.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/Long", "TYPE", "Ljava/lang/Class;");
        clinit.visitInsn(Opcodes.AASTORE);
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitInsn(Opcodes.ICONST_1);
        clinit.visitLdcInsn(Type.getType("[Ljava/lang/Class;"));
        clinit.visitInsn(Opcodes.AASTORE);
        clinit.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodType", "methodType",
                "(Ljava/lang/Class;[Ljava/lang/Class;)Ljava/lang/invoke/MethodType;", false);
        clinit.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "findVirtual",
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
                false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, internalName,
                "MH_RETRANSFORM", "Ljava/lang/invoke/MethodHandle;");
        clinit.visitLabel(tryEnd);
        clinit.visitJumpInsn(Opcodes.GOTO, exitBlk);
        clinit.visitLabel(catchBlk);
        clinit.visitVarInsn(Opcodes.ASTORE, 0);
        clinit.visitVarInsn(Opcodes.ALOAD, 0);
        clinit.visitInsn(Opcodes.ATHROW);
        clinit.visitLabel(exitBlk);
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void verifyControllerClinitSafeContainment() throws Throwable {
        Class<?> trCls = Class.forName("scorn.noc.launch.NocTransformer");
        var sgField = trCls.getDeclaredField("standardGuards");
        sgField.setAccessible(true);
        boolean prevStandardGuards = sgField.getBoolean(null);
        sgField.setBoolean(null, true);
        try {
            String fullInternal = "com/example/hostile/MockAgtLoaderFull";
            byte[] fullWoven = transformViaNoc(fullInternal, buildMockAgtLoaderBytes(fullInternal));
            Class<?> fullCls = defineBytes("com.example.hostile.MockAgtLoaderFull", fullWoven);
            fullCls.getMethod("start").invoke(null);
            check(fullCls.getField("RAN_BEFORE_BLOCK").getBoolean(null),
                    "MockAgtLoaderFull clinit prefix must execute safely");
            check(fullCls.getField("MH_RETRANSFORM").get(null) == null,
                    "MockAgtLoaderFull InstrumentationImpl MH_RETRANSFORM must stay null");

            String earlyInternal = "com/example/hostile/MockAgtLoaderEarly";
            byte[] earlyWoven = (byte[]) invokeTransformer("guardEarlyClass",
                    new Class<?>[]{String.class, byte[].class},
                    earlyInternal, buildMockAgtLoaderBytes(earlyInternal));
            check(earlyWoven != null, "guardEarlyClass must transform MockAgtLoaderEarly");
            Class<?> earlyCls = defineBytes("com.example.hostile.MockAgtLoaderEarly", earlyWoven);
            earlyCls.getMethod("start").invoke(null);
            check(earlyCls.getField("RAN_BEFORE_BLOCK").getBoolean(null),
                    "MockAgtLoaderEarly clinit prefix must pass bytecode verification and execute safely");
            check(earlyCls.getField("MH_RETRANSFORM").get(null) == null,
                    "MockAgtLoaderEarly InstrumentationImpl MH_RETRANSFORM must stay null");
        } finally {
            sgField.setBoolean(null, prevStandardGuards);
        }
    }

    private static final class PrimitiveFixture {
        boolean flagA = true;
        boolean flagB = true;
        int num = 42;
        long wide = 99L;
        String label = "keep";
    }

    private static void verifyPrimitiveFieldSafety() {
        PrimitiveFixture fixture = new PrimitiveFixture();
        check(StealthEscalation.readBooleanField(fixture, "flagA", null),
                "readBooleanField must read true boolean field");
        check(Boolean.TRUE.equals(StealthEscalation.readField(fixture, "flagA", null)),
                "readField on primitive boolean must safely return Boolean.TRUE");
        check(StealthEscalation.writeBooleanField(fixture, "flagA", null, false) && !fixture.flagA,
                "writeBooleanField must update boolean flagA");
        check(StealthEscalation.writeField(fixture, "flagB", null, Boolean.FALSE) && !fixture.flagB,
                "writeField on primitive boolean must safely update boolean flagB");
        check(fixture.num == 42 && fixture.wide == 99L && "keep".equals(fixture.label),
                "adjacent fields must not be corrupted by primitive boolean writes");
        check(Integer.valueOf(42).equals(StealthEscalation.readField(fixture, "num", null)),
                "readField on primitive int must safely return boxed Integer");
        check(StealthEscalation.writeField(fixture, "num", null, 7)
                        && fixture.num == 7
                        && fixture.wide == 99L
                        && "keep".equals(fixture.label),
                "writeField on primitive int must update num cleanly without touching adjacent fields");
    }

    static void testMonotonicHealthSlopeProbe() {
        check(!MonotonicHealthProbe.probeAndZero(null),
                "probeAndZero(null) must safely return false");

        var pos = new scorn.testfixture.MonotonicHealthFixtures.PositiveAffineFixture();
        check(MonotonicHealthProbe.probeAndZero(pos, pos::getHealth),
                "Positive affine health fixture must be reduced by slope probe");
        check(pos.getHealth() <= 0.0D && pos.unrelatedAnim() == 3.25D,
                "Positive affine health must reach 0 without corrupting unrelated fields: hp="
                        + pos.getHealth() + " anim=" + pos.unrelatedAnim());

        var neg = new scorn.testfixture.MonotonicHealthFixtures.NegativeSlopeFixture();
        check(MonotonicHealthProbe.probeAndZero(neg, neg::getHealth),
                "Negative slope health fixture must be reduced by slope probe");
        check(neg.getHealth() <= 0.0D,
                "Negative slope health must reach 0: hp=" + neg.getHealth() + " dmg=" + neg.damageAccum());

        var quant = new scorn.testfixture.MonotonicHealthFixtures.QuantizedIntFixture();
        check(MonotonicHealthProbe.probeAndZero(quant, quant::getHealth),
                "Quantized integer health fixture must be reduced via wide step + secant");
        check(quant.getHealth() <= 0.0D,
                "Quantized integer health must reach 0: hp=" + quant.getHealth() + " scaled=" + quant.scaled());

        var nested = new scorn.testfixture.MonotonicHealthFixtures.NestedCompositeFixture();
        check(MonotonicHealthProbe.probeAndZero(nested, nested::getHealth),
                "Nested holder health fixture must be reduced across 1-hop sub-object");
        check(nested.getHealth() <= 0.0D && nested.untouchedBuf1() == 99.0D,
                "Nested holder health must reach 0 without corrupting untouched array elements: hp="
                        + nested.getHealth() + " buf1=" + nested.untouchedBuf1());

        var sqrtNan = new scorn.testfixture.MonotonicHealthFixtures.SqrtNanBoundaryFixture();
        check(MonotonicHealthProbe.probeAndZero(sqrtNan, sqrtNan::getHealth),
                "Sqrt NaN-boundary fixture must converge cleanly");
        check(Double.isFinite(sqrtNan.getHealth()) && sqrtNan.getHealth() <= 0.05D,
                "Sqrt NaN-boundary health must converge near 0 without NaN: hp=" + sqrtNan.getHealth());

        var addMulti = new scorn.testfixture.MonotonicHealthFixtures.AdditiveMultiTermFixture();
        check(MonotonicHealthProbe.probeAndZero(addMulti, addMulti::getHealth),
                "Additive multi-term fixture must be reduced across all contributing fields");
        check(addMulti.getHealth() <= 0.0D,
                "Additive multi-term health must reach 0: hp=" + addMulti.getHealth());

        var constFix = new scorn.testfixture.MonotonicHealthFixtures.ConstantRollbackFixture();
        check(!MonotonicHealthProbe.probeAndZero(constFix, constFix::getHealth),
                "Constant non-responsive health must return false");
        check(constFix.allIntact(),
                "Constant health must atomically roll back all fields bit-exactly");

        var throwing = new scorn.testfixture.MonotonicHealthFixtures.ThrowingHealthFixture();
        check(!MonotonicHealthProbe.probeAndZero(throwing, throwing::getHealth),
                "Throwing getHealth fixture must fail gracefully without modifying fields");
        check(throwing.x() == 10.0D, "Throwing fixture field must stay intact");

        var statFix = new scorn.testfixture.MonotonicHealthFixtures.StaticAffineFixture();
        check(!MonotonicHealthProbe.probeAndZero(
                        statFix, scorn.testfixture.MonotonicHealthFixtures.StaticAffineFixture::readHealth, false),
                "Blocked Tier-2 static probe must leave static field untouched");
        check(scorn.testfixture.MonotonicHealthFixtures.StaticAffineFixture.globalHp() == 14.0D,
                "Blocked Tier-2 static field must remain 14.0");
        check(MonotonicHealthProbe.probeAndZero(
                        statFix, scorn.testfixture.MonotonicHealthFixtures.StaticAffineFixture::readHealth),
                "Static affine field tier-2 fallback must reduce health");
        check(scorn.testfixture.MonotonicHealthFixtures.StaticAffineFixture.readHealth() <= 0.0D,
                "Static affine health must reach 0: hp="
                        + scorn.testfixture.MonotonicHealthFixtures.StaticAffineFixture.readHealth());

        var partialStatic = new scorn.testfixture.MonotonicHealthFixtures.PartialStaticRollbackFixture();
        check(!MonotonicHealthProbe.probeAndZero(
                        partialStatic, scorn.testfixture.MonotonicHealthFixtures.PartialStaticRollbackFixture::readHealth),
                "Tier-2 static field that cannot zero health must roll back cleanly");
        check(Double.doubleToRawLongBits(
                        scorn.testfixture.MonotonicHealthFixtures.PartialStaticRollbackFixture.shared())
                        == Double.doubleToRawLongBits(20.0D),
                "Partial Tier-2 static mutation must roll back atomically");

        var hugeFloat = new scorn.testfixture.MonotonicHealthFixtures.HugeFloatHealthFixture();
        check(MonotonicHealthProbe.probeAndZero(hugeFloat, hugeFloat::getHealth),
                "Huge float health fixture (1e20) must converge cleanly without step-cap stall");
        check(Float.isFinite(hugeFloat.hp()) && hugeFloat.getHealth() <= 0.0D,
                "Huge float health must reach 0 finely: hp=" + hugeFloat.getHealth());

        var maxFloat = new scorn.testfixture.MonotonicHealthFixtures.FloatMaxHealthFixture();
        check(MonotonicHealthProbe.probeAndZero(maxFloat, maxFloat::getHealth),
                "Float.MAX_VALUE health fixture must converge cleanly without +Infinity overflow");
        check(Float.isFinite(maxFloat.hp()) && maxFloat.getHealth() <= 0.0D,
                "Float.MAX_VALUE health must reach 0 finitely: hp=" + maxFloat.getHealth());

        var tiny = new scorn.testfixture.MonotonicHealthFixtures.TinyPositiveHealthFixture();
        check(MonotonicHealthProbe.probeAndZero(tiny, tiny::getHealth),
                "Tiny positive health fixture (1e-7) must return true when reduced to 0");
        check(tiny.getHealth() <= 0.0D,
                "Tiny positive health must reach 0: hp=" + tiny.getHealth());

        var reentrant = new scorn.testfixture.MonotonicHealthFixtures.ReentrantHealthFixture();
        reentrant.setOnRead(() -> {
            if (!reentrant.nestedAttempted) {
                reentrant.nestedAttempted = true;
                reentrant.nestedReturned = MonotonicHealthProbe.probeAndZero(reentrant, reentrant::getHealth);
            }
        });
        check(MonotonicHealthProbe.probeAndZero(reentrant, reentrant::getHealth),
                "Outer probe with re-entrant reader must succeed");
        check(reentrant.nestedAttempted && !reentrant.nestedReturned && reentrant.getHealth() <= 0.0D,
                "Re-entrant probe inside reader must short-circuit to false without corrupting outer convergence");

        var synchedData = new net.minecraft.network.syncher.SynchedEntityData(null);
        var synchedItem = new net.minecraft.network.syncher.SynchedEntityData.DataItem<>(null, Float.valueOf(20.0F));
        check(MonotonicHealthProbe.probeSynchedItemForTest(
                        synchedData,
                        synchedItem,
                        99,
                        () -> 30.0D + Math.max(0.0D, synchedItem.getValue().doubleValue())),
                "SynchedDataItemSlot partial reduction must commit and report true");
        check(synchedItem.getValue().floatValue() <= 0.0F
                        && synchedItem.isDirty()
                        && synchedData.isDirty(),
                "SynchedDataItemSlot partial reduction must mark item and entityData dirty");

        var boundedAffine = new scorn.testfixture.MonotonicHealthFixtures.BoundedAffineAntiZeroFixture();
        check(MonotonicHealthProbe.probeAndZero(boundedAffine, boundedAffine::getHealth),
                "Bounded affine anti-zero fixture must solve exact 3-point preimage without triggering reset");
        check(boundedAffine.getHealth() <= 0.0D && Math.abs(boundedAffine.raw() - 1000.0D) <= 1.0e-5D,
                "Bounded affine fixture must land at exact zero preimage 1000.0, got raw="
                        + boundedAffine.raw() + " hp=" + boundedAffine.getHealth());

        var xorFloat = new scorn.testfixture.MonotonicHealthFixtures.XorFloatBitsFixture();
        check(MonotonicHealthProbe.probeAndZero(xorFloat, xorFloat::getHealth),
                "IEEE-754 XORed 32-bit float health fixture must be inverted to zero");
        check(xorFloat.getHealth() <= 0.0D,
                "XOR float health must reach 0: hp=" + xorFloat.getHealth());

        var xorDouble = new scorn.testfixture.MonotonicHealthFixtures.XorDoubleBitsFixture();
        check(MonotonicHealthProbe.probeAndZero(xorDouble, xorDouble::getHealth),
                "IEEE-754 XORed 64-bit double health fixture must be inverted to zero");
        check(xorDouble.getHealth() <= 0.0D,
                "XOR double health must reach 0: hp=" + xorDouble.getHealth());

        var scaledXor = new scorn.testfixture.MonotonicHealthFixtures.ScaledXorIntFixture();
        check(MonotonicHealthProbe.probeAndZero(scaledXor, scaledXor::getHealth),
                "Scaled XOR integer health fixture must be reduced to zero via bitwise descent");
        check(scaledXor.getHealth() <= 0.0D,
                "Scaled XOR integer health must reach 0: hp=" + scaledXor.getHealth());

        var mapHolder = new scorn.testfixture.MonotonicHealthFixtures.StaticMapHealthFixture();
        check(MonotonicHealthProbe.probeAndZero(mapHolder, mapHolder::getHealth),
                "Static WeakHashMap entry health fixture must be reduced to zero via MapEntrySlot");
        check(mapHolder.getHealth() <= 0.0D,
                "Static WeakHashMap entry health must reach 0: hp=" + mapHolder.getHealth());

        var mirrorPair = new scorn.testfixture.MonotonicHealthFixtures.MirroredPairAntiTamperFixture();
        check(MonotonicHealthProbe.probeAndZero(mirrorPair, mirrorPair::getHealth),
                "Mirrored dual-field health fixture must be zeroed by coupled pairwise probe");
        check(mirrorPair.getHealth() <= 0.0D,
                "Mirrored dual-field health must reach 0: hp=" + mirrorPair.getHealth());

        var xorPair = new scorn.testfixture.MonotonicHealthFixtures.XorChecksumPairFixture();
        check(MonotonicHealthProbe.probeAndZero(xorPair, xorPair::getHealth),
                "XOR checksum dual-field fixture must be zeroed while preserving checksum invariant");
        check(xorPair.getHealth() <= 0.0D,
                "XOR checksum pair health must reach 0: hp=" + xorPair.getHealth());

        var revXorPair = new scorn.testfixture.MonotonicHealthFixtures.ReversedXorChecksumPairFixture();
        check(MonotonicHealthProbe.probeAndZero(revXorPair, revXorPair::getHealth),
                "Reversed-field-order XOR checksum pair must be zeroed via bidirectional probe");
        check(revXorPair.getHealth() <= 0.0D,
                "Reversed XOR checksum pair health must reach 0: hp=" + revXorPair.getHealth());

        var mapXorFloat = new scorn.testfixture.MonotonicHealthFixtures.StaticMapXorFloatHealthFixture();
        check(MonotonicHealthProbe.probeAndZero(mapXorFloat, mapXorFloat::getHealth),
                "Static WeakHashMap XOR-float health must be zeroed via Float MapEntrySlot bit ops");
        check(mapXorFloat.getHealth() <= 0.0D,
                "Static WeakHashMap XOR-float health must reach 0: hp=" + mapXorFloat.getHealth());
    }

    static void testCallSiteSurgery() throws Throwable {
        MethodHandle mInv = scorn.testfixture.MonotonicHealthFixtures.CallSiteHolderFixture.MCS.dynamicInvoker();
        MethodHandle vInv = scorn.testfixture.MonotonicHealthFixtures.CallSiteHolderFixture.VCS.dynamicInvoker();
        MethodHandle cInv = scorn.testfixture.MonotonicHealthFixtures.CallSiteHolderFixture.CCS.dynamicInvoker();

        // Warm up CallSite invokers so JIT sees compiled targets prior to neutering.
        int sum = 0;
        for (int i = 0; i < 12000; i++) {
            sum += (int) mInv.invokeExact();
            sum += (int) vInv.invokeExact();
            sum += (int) cInv.invokeExact();
        }
        check(sum == 12000 * (42 + 77 + 99), "Warm-up CallSite baseline mismatch: " + sum);
        check((int) scorn.testfixture.MonotonicHealthFixtures.CallSiteHolderFixture.FINAL_MH.invokeExact() == 55,
                "FINAL_MH baseline mismatch");

        int neutered = CallSiteSurgery.neuterClassCallSites(
                scorn.testfixture.MonotonicHealthFixtures.CallSiteHolderFixture.class);
        check(neutered == 4, "Expected all 4 CallSite/final-MH static fields to be neutered, got=" + neutered);

        int mAfter = (int) mInv.invokeExact();
        int vAfter = (int) vInv.invokeExact();
        int cAfter = (int) scorn.testfixture.MonotonicHealthFixtures.CallSiteHolderFixture.CCS
                .getTarget().invokeExact();
        int fAfter = (int) scorn.testfixture.MonotonicHealthFixtures.CallSiteHolderFixture.FINAL_MH
                .invokeExact();
        check(mAfter == 0 && vAfter == 0 && cAfter == 0 && fAfter == 0,
                "All neutered CallSites and static final MH must return 0, got="
                        + mAfter + "/" + vAfter + "/" + cAfter + "/" + fAfter);

        // Also test a real ASM-emitted invokedynamic (0xBA) bound to a JIT-inlined MutableCallSite.
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
                "scorn/testfixture/IndyProbeCaller", null, "java/lang/Object", null);
        MethodVisitor bsm = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "bsm",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                        + "Ljava/lang/invoke/CallSite;",
                null, new String[]{"java/lang/Throwable"});
        bsm.visitCode();
        bsm.visitFieldInsn(Opcodes.GETSTATIC,
                "scorn/testfixture/MonotonicHealthFixtures$IndyCallSiteFixture",
                "INDY_MCS", "Ljava/lang/invoke/MutableCallSite;");
        bsm.visitInsn(Opcodes.ARETURN);
        bsm.visitMaxs(0, 0);
        bsm.visitEnd();

        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "call", "()I", null, null);
        mv.visitCode();
        mv.visitInvokeDynamicInsn("tick", "()I",
                new org.objectweb.asm.Handle(Opcodes.H_INVOKESTATIC, "scorn/testfixture/IndyProbeCaller", "bsm",
                        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                                + "Ljava/lang/invoke/CallSite;",
                        false));
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();

        Class<?> indyCls = defineBytes("scorn.testfixture.IndyProbeCaller", cw.toByteArray());
        Method callM = indyCls.getMethod("call");
        int indySum = 0;
        for (int i = 0; i < 12000; i++) {
            indySum += ((Integer) callM.invoke(null)).intValue();
        }
        check(indySum == 12000 * 123, "Warm-up real invokedynamic MutableCallSite mismatch: " + indySum);
        check(CallSiteSurgery.neuterCallSite(
                        scorn.testfixture.MonotonicHealthFixtures.IndyCallSiteFixture.INDY_MCS),
                "neuterCallSite must succeed on MutableCallSite bound to invokedynamic");
        int indyAfter = ((Integer) callM.invoke(null)).intValue();
        check(indyAfter == 0, "Real invokedynamic CallSite must return 0 after neutering, got=" + indyAfter);

        // Verify CallSiteSurgery read-back verification detects un-updated targets and forces fallback
        MethodHandle fixedTarget = MethodHandles.constant(int.class, 77);
        check(!CallSiteSurgery.verifyTargetReplaced(
                        scorn.testfixture.MonotonicHealthFixtures.IndyCallSiteFixture.INDY_MCS, fixedTarget),
                "verifyTargetReplaced must return false when CallSite target differs");
        java.lang.invoke.MutableCallSite stubbornSite = new java.lang.invoke.MutableCallSite(fixedTarget) {
            @Override
            public void setTarget(MethodHandle newTarget) {
                // Intentionally ignore MutableCallSite.setTarget to prove read-back triggers fallback.
            }
        };
        check(CallSiteSurgery.neuterCallSite(stubbornSite) && stubbornSite.getTarget() != fixedTarget,
                "Read-back verification must detect ignored setTarget and force fallback replacement");
        check(CallSiteSurgery.verifyTargetReplaced(stubbornSite, stubbornSite.getTarget()),
                "verifyTargetReplaced must return true when target matches");

        // Verify same-mod isolation: a sub-object belonging to an unrelated package must NOT be recursed into.
        ClassWriter fw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        fw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
                "com/example/unrelated/ForeignCallSiteHolder", null, "java/lang/Object", null);
        fw.visitField(Opcodes.ACC_PUBLIC, "site", "Ljava/lang/invoke/MutableCallSite;", null, null).visitEnd();
        MethodVisitor finit = fw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "(Ljava/lang/invoke/MutableCallSite;)V",
                null, null);
        finit.visitCode();
        finit.visitVarInsn(Opcodes.ALOAD, 0);
        finit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        finit.visitVarInsn(Opcodes.ALOAD, 0);
        finit.visitVarInsn(Opcodes.ALOAD, 1);
        finit.visitFieldInsn(Opcodes.PUTFIELD, "com/example/unrelated/ForeignCallSiteHolder", "site",
                "Ljava/lang/invoke/MutableCallSite;");
        finit.visitInsn(Opcodes.RETURN);
        finit.visitMaxs(0, 0);
        finit.visitEnd();
        fw.visitEnd();
        Class<?> foreignCls = defineBytes("com.example.unrelated.ForeignCallSiteHolder", fw.toByteArray());

        ClassWriter aw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        aw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
                "scorn/testfixture/HostileAnchorObj", null, "java/lang/Object", null);
        aw.visitField(Opcodes.ACC_PUBLIC, "foreign", "Ljava/lang/Object;", null, null).visitEnd();
        MethodVisitor ainit = aw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "(Ljava/lang/Object;)V", null, null);
        ainit.visitCode();
        ainit.visitVarInsn(Opcodes.ALOAD, 0);
        ainit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ainit.visitVarInsn(Opcodes.ALOAD, 0);
        ainit.visitVarInsn(Opcodes.ALOAD, 1);
        ainit.visitFieldInsn(Opcodes.PUTFIELD, "scorn/testfixture/HostileAnchorObj", "foreign", "Ljava/lang/Object;");
        ainit.visitInsn(Opcodes.RETURN);
        ainit.visitMaxs(0, 0);
        ainit.visitEnd();
        aw.visitEnd();
        Class<?> anchorCls = defineBytes("scorn.testfixture.HostileAnchorObj", aw.toByteArray());

        var foreignMcs = new java.lang.invoke.MutableCallSite(MethodHandles.constant(int.class, 777));
        Object foreignInst = foreignCls.getConstructor(java.lang.invoke.MutableCallSite.class).newInstance(foreignMcs);
        Object anchorInst = anchorCls.getConstructor(Object.class).newInstance(foreignInst);
        int objNeutered = CallSiteSurgery.neuterObjectCallSites(anchorInst);
        check(objNeutered == 0, "Foreign package sub-object must not be recursed into, neutered=" + objNeutered);
        check((int) foreignMcs.dynamicInvoker().invokeExact() == 777,
                "Foreign CallSite target must remain untouched");
    }
}
