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

        java.lang.module.Configuration cfg = java.lang.module.Configuration.empty().resolve(
                java.lang.module.ModuleFinder.ofSystem(),
                java.lang.module.ModuleFinder.of(),
                Set.of("java.logging"));
        check(cfg.findModule("java.logging").isPresent(), "test Configuration should initially contain java.logging");
        Method scrubCfg = guardCls.getDeclaredMethod("scrubConfigurationModules",
                java.lang.module.Configuration.class, String.class);
        scrubCfg.setAccessible(true);
        check(Boolean.TRUE.equals(scrubCfg.invoke(null, cfg, "java.logging")),
                "scrubConfigurationModules should report modification");
        check(cfg.findModule("java.logging").isEmpty()
                        && cfg.modules().stream().noneMatch(m -> "java.logging".equals(m.name())),
                "scrubConfigurationModules should remove module from both modules and nameToModule");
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
            var field = NativeBridge.class.getDeclaredField("standardRuntimeOps");
            field.setAccessible(true);
            field.set(null, null);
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
    }
}
