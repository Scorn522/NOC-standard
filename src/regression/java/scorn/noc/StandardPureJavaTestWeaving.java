package scorn.noc;

import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.util.HashMap;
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
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.MethodNode;

import static scorn.noc.StandardPureJavaTestSupport.*;

final class StandardPureJavaTestWeaving {
    private StandardPureJavaTestWeaving() {}

    static void testForeignAndRuntimeWeaving() throws Throwable {
        byte[] raw = buildForeignAttackerClass();
        Set<String> calls = collectCalls(transformViaNoc("com/example/hostile/Attacker", raw), null, null);
        for (WovenSpec spec : FOREIGN_SPECS) {
            check(calls.contains(spec.expectedHook()), "Missing woven call: " + spec.expectedHook());
        }

        byte[] singleMethod = (byte[]) invokeTransformer("neutralizeLoadedClass",
                new Class<?>[]{byte[].class, String.class, String.class}, raw, "strike", "()V");
        check(singleMethod != null, "single-method neutralization returned null");
        Class<?> cls1 = defineBytes("com.example.hostile.Attacker", singleMethod);
        Object inst1 = cls1.getDeclaredConstructor().newInstance();
        cls1.getMethod("strike").invoke(inst1);
        check(cls1.getField("HIT_COUNT").getInt(null) == 0, "neutralized strike() still ran");
        check(!(boolean) cls1.getMethod("isRemoved").invoke(inst1), "untargeted isRemoved() altered");

        byte[] classWide = (byte[]) invokeTransformer("neutralizeLoadedClass",
                new Class<?>[]{byte[].class, String.class, String.class}, raw, null, null);
        check(classWide != null, "class-wide neutralization returned null");
        Class<?> cls2 = defineBytes("com.example.hostile.Attacker", classWide);
        Object inst2 = cls2.getDeclaredConstructor().newInstance();
        cls2.getMethod("strike").invoke(inst2);
        check(cls2.getField("HIT_COUNT").getInt(null) == 0, "class-wide strike() still ran");
        check((boolean) cls2.getMethod("isRemoved").invoke(inst2), "stubDeadQueryTrue should force true");
        check("attacker-alive".equals(inst2.toString()), "toString() should be preserved");

        testBootstrapAndCrossLayerTransformGuards();
    }

    private static byte[] buildFilesWriteCallerBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "open",
                "(Ljava/nio/file/Path;)Ljava/io/OutputStream;", null, new String[]{"java/io/IOException"});
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitTypeInsn(Opcodes.ANEWARRAY, "java/nio/file/OpenOption");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/nio/file/Files", "newOutputStream",
                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/OutputStream;", false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void testBootstrapAndCrossLayerTransformGuards() throws Throwable {
        Class<?> pluginCls = Class.forName("scorn.noc.launch.NocStandardPlugin");
        Class<?> foreignGuardsCls = Class.forName("scorn.noc.launch.NocTransformerForeignGuards");
        Method shouldInspect = pluginCls.getDeclaredMethod("shouldInspect", String.class);
        shouldInspect.setAccessible(true);
        Method isTrustedUnsafeCaller = foreignGuardsCls.getDeclaredMethod("isTrustedUnsafeCaller", String.class);
        isTrustedUnsafeCaller.setAccessible(true);
        Method canResolveCombatHooks = pluginCls.getDeclaredMethod(
                "canResolveCombatHooks", ClassLoader.class, Module.class, Class.class);
        canResolveCombatHooks.setAccessible(true);

        check(!(boolean) shouldInspect.invoke(null, "com/electronwill/nightconfig/core/io/ConfigWriter"),
                "shouldInspect must exclude nightconfig bootstrap package");
        check((boolean) isTrustedUnsafeCaller.invoke(null, "com/electronwill/nightconfig/core/io/ConfigWriter"),
                "isTrustedUnsafeCaller must trust nightconfig bootstrap package");

        byte[] configWriterRaw = buildFilesWriteCallerBytes("com/electronwill/nightconfig/core/io/ConfigWriter");
        check(transformViaNoc("com/electronwill/nightconfig/core/io/ConfigWriter", configWriterRaw) == null,
                "NocTransformer.transform must leave nightconfig untouched");

        ClassLoader isolatedParentLoader = new ClassLoader(null) {};
        ClassLoader gameLoader = StandardPureJavaTest.class.getClassLoader();
        check(!(boolean) canResolveCombatHooks.invoke(null, isolatedParentLoader, null, null),
                "canResolveCombatHooks must be false for isolated bootstrap/parent loader");
        check((boolean) canResolveCombatHooks.invoke(null, gameLoader, null, null),
                "canResolveCombatHooks must be true for game/test loader");

        Class<?> cftCls = Class.forName("scorn.noc.launch.NocStandardPlugin$NocStandardClassFileTransformer");
        var ctor = cftCls.getDeclaredConstructor(Map.class, String.class);
        ctor.setAccessible(true);
        var transformer = (java.lang.instrument.ClassFileTransformer) ctor.newInstance(
                java.util.Collections.emptyMap(), "test.post");

        String foreignHelperName = "com/example/bootstraplib/ConfigHelper";
        byte[] foreignHelperRaw = buildFilesWriteCallerBytes(foreignHelperName);
        byte[] blockedRewrite = transformer.transform(
                null, isolatedParentLoader, foreignHelperName, Object.class, null, foreignHelperRaw);
        check(blockedRewrite == null,
                "NocStandardClassFileTransformer must not inject CombatHooks into non-game ClassLoader on redefine");

        Method handlePostRetransform = pluginCls.getDeclaredMethod(
                "handlePostRetransform", Object[].class, Map.class);
        handlePostRetransform.setAccessible(true);
        Object[] postParamsBlocked = new Object[]{
                foreignHelperName, foreignHelperRaw, foreignHelperRaw, null, isolatedParentLoader, null
        };
        check(handlePostRetransform.invoke(null, postParamsBlocked, java.util.Collections.emptyMap()) == null,
                "handlePostRetransform must skip classes whose loader cannot resolve CombatHooks");

        byte[] allowedRewrite = transformer.transform(
                null, gameLoader, foreignHelperName, Object.class, null, foreignHelperRaw);
        check(allowedRewrite != null && collectCalls(
                        allowedRewrite, "open", "(Ljava/nio/file/Path;)Ljava/io/OutputStream;")
                        .contains("scorn/noc/CombatHooks.guardedFilesNewOutputStream(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/OutputStream;"),
                "NocStandardClassFileTransformer must still weave CombatHooks when loader can resolve it");

        // Pillar 4: Parasitic ClassFileLoadHook neutralization on disarmed package prefixes
        String parasiticName = "com/example/parasitic/ReviveDaemon";
        byte[] parasiticRaw = buildParasiticHostileClassBytes(parasiticName);
        Object prevPrefixes = System.getProperties().get("scorn.noc.disarmedInternalPrefixes");
        try {
            Set<String> testPrefixes = new HashSet<>();
            testPrefixes.add("com/example/parasitic/");
            System.getProperties().put("scorn.noc.disarmedInternalPrefixes", testPrefixes);

            byte[] parasiticRedefine = transformer.transform(
                    null, gameLoader, parasiticName, Object.class, null, parasiticRaw);
            check(parasiticRedefine != null,
                    "NocStandardClassFileTransformer must neutrally rewrite disarmed class on parasitic redefine");
            byte[] disarmedLazyLoad = transformer.transform(
                    null, gameLoader, parasiticName, null, null, parasiticRaw);
            check(disarmedLazyLoad != null,
                    "NocStandardClassFileTransformer must neutrally rewrite disarmed class on lazy load");
            Object[] parasiticPost = new Object[]{
                    parasiticName, parasiticRaw, parasiticRaw, null, gameLoader, null
            };
            byte[] postNeutralized = (byte[]) handlePostRetransform.invoke(
                    null, parasiticPost, java.util.Collections.emptyMap());
            check(postNeutralized != null,
                    "handlePostRetransform must also neutrally rewrite disarmed class");

            Class<?> neutralizedCls = defineBytes(parasiticName.replace('/', '.'), parasiticRedefine);
            Object inst = neutralizedCls.getDeclaredConstructor().newInstance();
            neutralizedCls.getMethod("strike").invoke(inst);
            check(neutralizedCls.getField("HIT_COUNT").getInt(null) == 0,
                    "parasitic neutralized strike() must be a no-op");
            check((boolean) neutralizedCls.getMethod("isRemoved").invoke(inst),
                    "parasitic neutralized isRemoved() must return true");
        } finally {
            if (prevPrefixes != null) {
                System.getProperties().put("scorn.noc.disarmedInternalPrefixes", prevPrefixes);
            } else {
                System.getProperties().remove("scorn.noc.disarmedInternalPrefixes");
            }
        }
    }

    private static byte[] buildParasiticHostileClassBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "HIT_COUNT", "I", null, 0).visitEnd();

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor strike = cw.visitMethod(Opcodes.ACC_PUBLIC, "strike", "()V", null, null);
        strike.visitCode();
        strike.visitFieldInsn(Opcodes.GETSTATIC, internalName, "HIT_COUNT", "I");
        strike.visitInsn(Opcodes.ICONST_1);
        strike.visitInsn(Opcodes.IADD);
        strike.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "HIT_COUNT", "I");
        strike.visitInsn(Opcodes.RETURN);
        strike.visitMaxs(0, 0);
        strike.visitEnd();

        MethodVisitor isRemoved = cw.visitMethod(Opcodes.ACC_PUBLIC, "isRemoved", "()Z", null, null);
        isRemoved.visitCode();
        isRemoved.visitInsn(Opcodes.ICONST_0);
        isRemoved.visitInsn(Opcodes.IRETURN);
        isRemoved.visitMaxs(0, 0);
        isRemoved.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    static void assertWoven(String internalName, String method, String desc, String expectedHook) throws Throwable {
        byte[] raw;
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/" + internalName + ".class")) {
            check(in != null, "Missing class resource: " + internalName);
            raw = in.readAllBytes();
        }
        check(collectCalls(transformViaNoc(internalName, raw), method, desc).contains(expectedHook),
                internalName + "." + method + " missing " + expectedHook);
    }

    private static Map<String, byte[]> verifyWovenClassesPassJvmVerifier(String... internalNames) throws Throwable {
        Map<String, byte[]> preWoven = new HashMap<>();
        for (String internalName : internalNames) {
            byte[] raw;
            try (var in = StandardPureJavaTest.class.getResourceAsStream("/" + internalName + ".class")) {
                check(in != null, "Missing class resource: " + internalName);
                raw = in.readAllBytes();
            }
            byte[] woven = transformViaNoc(internalName, raw);
            check(woven != null, "transformViaNoc returned null for " + internalName);
            preWoven.put(internalName.replace('/', '.'), woven);
        }
        ClassLoader verifyLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                Class<?> existing = findLoadedClass(name);
                if (existing != null) {
                    if (resolve) resolveClass(existing);
                    return existing;
                }
                byte[] wovenBytes = preWoven.get(name);
                if (wovenBytes != null) {
                    Class<?> defined = defineClass(name, wovenBytes, 0, wovenBytes.length);
                    if (resolve) resolveClass(defined);
                    return defined;
                }
                if (name.startsWith("net.minecraft.")
                        || name.startsWith("net.minecraftforge.")
                        || name.startsWith("com.mojang.")) {
                    try (var in = StandardPureJavaTest.class.getResourceAsStream(
                            "/" + name.replace('.', '/') + ".class")) {
                        if (in != null) {
                            byte[] raw = in.readAllBytes();
                            Class<?> defined = defineClass(name, raw, 0, raw.length);
                            if (resolve) resolveClass(defined);
                            return defined;
                        }
                    } catch (java.io.IOException e) {
                        throw new ClassNotFoundException(name, e);
                    }
                }
                return super.loadClass(name, resolve);
            }
        };
        for (String internalName : internalNames) {
            String binaryName = internalName.replace('/', '.');
            try {
                Class.forName(binaryName, true, verifyLoader);
            } catch (VerifyError ve) {
                throw new AssertionError(
                        "Woven class failed JVM verification: " + internalName + ": " + ve.getMessage(), ve);
            } catch (Throwable ignored) {
                // Static initializers (<clinit>) may fail without full MC Bootstrap;
                // HotSpot runs ClassVerifier::verify_class strictly BEFORE <clinit>,
                // so any VerifyError is always caught above.
            }
        }
        return preWoven;
    }

    static void testCoreMcWeaving() throws Throwable {
        assertWoven("net/minecraft/client/KeyMapping", "releaseAll", "()V",
                "scorn/noc/CombatHooks.guardKeyReleaseAll()Z");
        String posHook = "scorn/noc/CombatHooks.guardFinitePosition(Lnet/minecraft/world/entity/Entity;DDD)Z";
        assertWoven("net/minecraft/world/entity/Entity", "absMoveTo", "(DDDFF)V", posHook);
        assertWoven("net/minecraft/world/entity/Entity", "moveTo", "(DDDFF)V", posHook);
        assertWoven("net/minecraft/world/entity/LivingEntity", "heal", "(F)V",
                "scorn/noc/CombatHooks.guardHeal(Lnet/minecraft/world/entity/Entity;F)Z");
        String shutdownHook = "scorn/noc/CombatHooks.guardClientExternalShutdown()Z";
        assertWoven("net/minecraft/client/Minecraft", "stop", "()V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "delayCrash", "(Lnet/minecraft/CrashReport;)V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "delayCrashRaw", "(Lnet/minecraft/CrashReport;)V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "crash", "(Lnet/minecraft/CrashReport;)V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "destroy", "()V", shutdownHook);
        assertWoven("net/minecraft/client/Minecraft", "close", "()V", shutdownHook);
        String worldEntryHook = "scorn/noc/CombatHooks.blockWorldEntry(Lnet/minecraft/world/level/entity/EntityAccess;)Z";
        assertWoven("net/minecraft/world/level/entity/PersistentEntitySectionManager",
                "addEntity", "(Lnet/minecraft/world/level/entity/EntityAccess;Z)Z", worldEntryHook);
        assertWoven("net/minecraft/world/level/entity/PersistentEntitySectionManager",
                "addEntityWithoutEvent", "(Lnet/minecraft/world/level/entity/EntityAccess;Z)Z", worldEntryHook);
        assertWoven("net/minecraft/world/level/entity/PersistentEntitySectionManager",
                "startTracking", "(Lnet/minecraft/world/level/entity/EntityAccess;)V", worldEntryHook);
        assertWoven("net/minecraft/world/level/entity/PersistentEntitySectionManager",
                "startTicking", "(Lnet/minecraft/world/level/entity/EntityAccess;)V", worldEntryHook);

        String nbtLoadHook = "scorn/noc/CombatHooks.guardEntityNbtLoad(Lnet/minecraft/world/entity/Entity;Lnet/minecraft/nbt/CompoundTag;)Z";
        String nbtLoadDesc = "(Lnet/minecraft/nbt/CompoundTag;)V";
        assertWoven("net/minecraft/world/entity/Entity", "load", nbtLoadDesc, nbtLoadHook);
        assertWoven("net/minecraft/world/entity/Entity", "setUUID", "(Ljava/util/UUID;)V",
                "scorn/noc/CombatHooks.guardEntityUuidWrite(Lnet/minecraft/world/entity/Entity;Ljava/util/UUID;)Z");
        assertWoven("net/minecraft/world/entity/LivingEntity", "readAdditionalSaveData", nbtLoadDesc, nbtLoadHook);
        assertWoven("net/minecraft/world/entity/player/Player", "readAdditionalSaveData", nbtLoadDesc, nbtLoadHook);
        assertWoven("net/minecraft/server/level/ServerPlayer", "readAdditionalSaveData", nbtLoadDesc, nbtLoadHook);
        assertWoven("net/minecraft/server/level/ServerPlayer", "loadGameTypes", nbtLoadDesc, nbtLoadHook);
        assertWoven("net/minecraft/world/entity/player/Inventory", "load", "(Lnet/minecraft/nbt/ListTag;)V",
                "scorn/noc/HolderGuard.guardInventoryLoad(Lnet/minecraft/world/entity/player/Inventory;)Z");
        String attrInst = "Lnet/minecraft/world/entity/ai/attributes/AttributeInstance;";
        String attrLoadHook = "scorn/noc/CombatHooks.guardHolderAttributeLoad(" + attrInst + ")Z";
        assertWoven("net/minecraft/world/entity/ai/attributes/AttributeInstance", "load", nbtLoadDesc, attrLoadHook);
        assertWoven("net/minecraft/world/entity/ai/attributes/AttributeInstance", "replaceFrom", "(" + attrInst + ")V",
                attrLoadHook);
        assertWoven("net/minecraft/world/entity/ai/attributes/AttributeInstance", "addModifier",
                "(Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)V",
                "scorn/noc/CombatHooks.guardHolderAttributeModifier(" + attrInst
                        + "Lnet/minecraft/world/entity/ai/attributes/AttributeModifier;)Z");
        assertWoven("net/minecraft/network/syncher/SynchedEntityData", "assignValue",
                "(Lnet/minecraft/network/syncher/SynchedEntityData$DataItem;Lnet/minecraft/network/syncher/SynchedEntityData$DataValue;)V",
                "scorn/noc/CombatHooks.guardSynchedAssignValue(Lnet/minecraft/network/syncher/SynchedEntityData;"
                        + "Lnet/minecraft/network/syncher/SynchedEntityData$DataItem;"
                        + "Lnet/minecraft/network/syncher/SynchedEntityData$DataValue;)Z");

        // Verify custom non-vanilla LivingEntity subclass gets load + readAdditionalSaveData woven
        ClassWriter bossCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        bossCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/CustomNbtBoss", null,
                "net/minecraft/world/entity/LivingEntity", null);
        for (String mName : new String[]{"load", "readAdditionalSaveData"}) {
            MethodVisitor mv = bossCw.visitMethod(Opcodes.ACC_PUBLIC, mName, nbtLoadDesc, null, null);
            mv.visitCode();
            mv.visitInsn(Opcodes.RETURN);
            mv.visitMaxs(0, 0);
            mv.visitEnd();
        }
        bossCw.visitEnd();
        byte[] wovenBoss = transformViaNoc("com/example/hostile/CustomNbtBoss", bossCw.toByteArray());
        check(collectCalls(wovenBoss, "load", nbtLoadDesc).contains(nbtLoadHook),
                "CustomNbtBoss.load missing guardEntityNbtLoad");
        check(collectCalls(wovenBoss, "readAdditionalSaveData", nbtLoadDesc).contains(nbtLoadHook),
                "CustomNbtBoss.readAdditionalSaveData missing guardEntityNbtLoad");

        // Verify filterSynchedAssignValues + guardSynchedAssignValue strip/block locked health ids
        var fakeData = new net.minecraft.network.syncher.SynchedEntityData(null);
        var lockedVal = new net.minecraft.network.syncher.SynchedEntityData.DataValue<>(13, null, Float.valueOf(20.0F));
        var otherVal = new net.minecraft.network.syncher.SynchedEntityData.DataValue<>(14, null, Float.valueOf(5.0F));
        var hasLockedField = CombatHooks.class.getDeclaredField("hasLockedHealthState");
        hasLockedField.setAccessible(true);
        boolean prevHasLocked = hasLockedField.getBoolean(null);
        try {
            CombatHooks.recordZeroedHealthAccessor(fakeData, 13);
            List<net.minecraft.network.syncher.SynchedEntityData.DataValue<?>> filtered =
                    CombatHooks.filterSynchedAssignValues(fakeData, List.of(lockedVal, otherVal));
            check(filtered.size() == 1 && filtered.get(0) == otherVal,
                    "filterSynchedAssignValues should drop locked positive float and keep unlocked entry");
            check(CombatHooks.guardSynchedAssignValue(fakeData, null, lockedVal),
                    "guardSynchedAssignValue should block locked health id");
            check(!CombatHooks.guardSynchedAssignValue(fakeData, null, otherVal),
                    "guardSynchedAssignValue should allow unlocked accessor id");
        } finally {
            CombatHooks.removeLockedHealthAccessorForTest(fakeData);
            hasLockedField.setBoolean(null, prevHasLocked);
        }

        // Verify LevelEntityGetterAdapter.get(AABB, Consumer) & hot-path storage guards + wrapJavaConsumer + isRealPlayer basics
        String getterClsInternal = "net/minecraft/world/level/entity/LevelEntityGetterAdapter";
        assertWoven(getterClsInternal, "<init>",
                "(Lnet/minecraft/world/level/entity/EntityLookup;Lnet/minecraft/world/level/entity/EntitySectionStorage;)V",
                "scorn/noc/CombatHooks.anchorLevelEntityGetter(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V");
        assertWoven(getterClsInternal, "get", "(Lnet/minecraft/world/phys/AABB;Ljava/util/function/Consumer;)V",
                "scorn/noc/CombatHooks.wrapJavaConsumer(Ljava/util/function/Consumer;)Ljava/util/function/Consumer;");
        assertWoven(getterClsInternal, "get", "(Lnet/minecraft/world/phys/AABB;Ljava/util/function/Consumer;)V",
                "scorn/noc/CombatHooks.repairLevelEntityGetterSection(Ljava/lang/Object;)Z");
        assertWoven(getterClsInternal, "get",
                "(Lnet/minecraft/world/level/entity/EntityTypeTest;Lnet/minecraft/world/phys/AABB;Lnet/minecraft/util/AbortableIterationConsumer;)V",
                "scorn/noc/CombatHooks.repairLevelEntityGetterSection(Ljava/lang/Object;)Z");
        assertWoven(getterClsInternal, "get", "(I)Lnet/minecraft/world/level/entity/EntityAccess;",
                "scorn/noc/CombatHooks.repairLevelEntityGetterLookup(Ljava/lang/Object;)Z");
        check(!CombatHooks.isRealPlayer(null), "null must not be treated as real player");
        check(!CombatHooks.isRealPlayer("not-a-player"), "non-Player object must not be treated as real player");
        check(CombatHooks.wrapJavaConsumer(null) == null, "wrapJavaConsumer(null) must return null");

        List<Object> consumerSeen = new java.util.ArrayList<>();
        java.util.function.Consumer<Object> wrappedConsumer = CombatHooks.wrapJavaConsumer(consumerSeen::add);
        wrappedConsumer.accept("ok-element");
        check(consumerSeen.size() == 1 && "ok-element".equals(consumerSeen.get(0)),
                "wrapJavaConsumer must forward non-hidden elements");

        // Verify LevelWriteGuards + woven LevelEntityGetterAdapter recover or safely skip corrupted LinkedHashMap fields
        var uFieldTest = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
        uFieldTest.setAccessible(true);
        sun.misc.Unsafe uTest = (sun.misc.Unsafe) uFieldTest.get(null);
        Object mockMgr = uTest.allocateInstance(net.minecraft.world.level.entity.PersistentEntitySectionManager.class);
        var realLookup = new net.minecraft.world.level.entity.EntityLookup<>();
        var realSections = new net.minecraft.world.level.entity.EntitySectionStorage<>(
                net.minecraft.world.level.entity.EntityAccess.class,
                pos -> net.minecraft.world.level.entity.Visibility.TRACKED);
        @SuppressWarnings("unchecked")
        var realGetter = new net.minecraft.world.level.entity.LevelEntityGetterAdapter<>(
                (net.minecraft.world.level.entity.EntityLookup) realLookup,
                (net.minecraft.world.level.entity.EntitySectionStorage) realSections);
        check(StealthEscalation.writeField(mockMgr, "f_157494_", "visibleEntityStorage", realLookup),
                "seed mockMgr.visibleEntityStorage");
        check(StealthEscalation.writeField(mockMgr, "f_157495_", "sectionStorage", realSections),
                "seed mockMgr.sectionStorage");
        check(StealthEscalation.writeField(mockMgr, "f_157496_", "entityGetter", realGetter),
                "seed mockMgr.entityGetter");
        LevelWriteGuards.verifyAndRepairEntityManager(mockMgr);
        StealthEscalation.writeField(mockMgr, "f_157495_", "sectionStorage", new java.util.LinkedHashMap<>());
        StealthEscalation.writeField(realGetter, "f_156941_", "sectionStorage", new java.util.LinkedHashMap<>());
        LevelWriteGuards.verifyAndRepairEntityManager(mockMgr);
        check(StealthEscalation.readField(mockMgr, "f_157495_", "sectionStorage") == realSections,
                "verifyAndRepairEntityManager must restore corrupted mgr.sectionStorage");
        check(StealthEscalation.readField(realGetter, "f_156941_", "sectionStorage") == realSections,
                "verifyAndRepairEntityManager must restore corrupted entityGetter.sectionStorage");
        check(CombatHooks.observed("level.storage_type_repaired"),
                "missing mark level.storage_type_repaired after restoring sectionStorage type");

        // Define woven LevelEntityGetterAdapter in a child ClassLoader to verify strict JVM verification & hot-path defense
        byte[] rawAdapterBytes;
        try (var in = StandardPureJavaTest.class.getResourceAsStream("/" + getterClsInternal + ".class")) {
            check(in != null, "Missing class resource: " + getterClsInternal);
            rawAdapterBytes = in.readAllBytes();
        }
        byte[] wovenAdapterBytes = transformViaNoc(getterClsInternal, rawAdapterBytes);
        ClassLoader isolatedLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if ("net.minecraft.world.level.entity.LevelEntityGetterAdapter".equals(name)) {
                    Class<?> existing = findLoadedClass(name);
                    if (existing != null) return existing;
                    Class<?> defined = defineClass(name, wovenAdapterBytes, 0, wovenAdapterBytes.length);
                    if (resolve) resolveClass(defined);
                    return defined;
                }
                return super.loadClass(name, resolve);
            }
        };
        Class<?> wovenAdapterCls = isolatedLoader.loadClass("net.minecraft.world.level.entity.LevelEntityGetterAdapter");
        @SuppressWarnings("unchecked")
        var wovenAnchoredGetter = (net.minecraft.world.level.entity.LevelEntityGetter<net.minecraft.world.level.entity.EntityAccess>)
                wovenAdapterCls.getConstructors()[0].newInstance(realLookup, realSections);
        StealthEscalation.writeField(wovenAnchoredGetter, "f_156941_", "sectionStorage", new java.util.LinkedHashMap<>());
        wovenAnchoredGetter.get(new net.minecraft.world.phys.AABB(0, 0, 0, 1, 1, 1), e -> {});
        check(StealthEscalation.readField(wovenAnchoredGetter, "f_156941_", "sectionStorage") == realSections,
                "woven get(AABB, Consumer) must repair corrupted sectionStorage on the fly");
        check(CombatHooks.observed("level.getter_storage_repaired"),
                "missing mark level.getter_storage_repaired after hot-path repair");

        @SuppressWarnings("unchecked")
        var wovenUnanchoredGetter = (net.minecraft.world.level.entity.LevelEntityGetter<net.minecraft.world.level.entity.EntityAccess>)
                uTest.allocateInstance(wovenAdapterCls);
        StealthEscalation.writeField(wovenUnanchoredGetter, "f_156940_", "visibleEntities", new java.util.LinkedHashMap<>());
        StealthEscalation.writeField(wovenUnanchoredGetter, "f_156941_", "sectionStorage", new java.util.LinkedHashMap<>());
        wovenUnanchoredGetter.get(new net.minecraft.world.phys.AABB(0, 0, 0, 1, 1, 1), e -> {});
        check(wovenUnanchoredGetter.get(1) == null,
                "woven get(int) with corrupted unanchored lookup must safely return null");
        check(!wovenUnanchoredGetter.getAll().iterator().hasNext(),
                "woven getAll() with corrupted unanchored lookup must safely return empty iterable");
        check(CombatHooks.observed("level.getter_storage_corrupted_skipped"),
                "missing mark level.getter_storage_corrupted_skipped for unanchored corrupted getter");

        // Verify woven ItemStack + core entity hierarchy pass strict HotSpot StackMapTable verification
        Map<String, byte[]> verifiedWoven = verifyWovenClassesPassJvmVerifier(
                "net/minecraft/world/item/ItemStack",
                "net/minecraft/world/entity/Entity",
                "net/minecraft/world/entity/LivingEntity",
                "net/minecraft/world/entity/player/Player",
                "net/minecraft/server/level/ServerPlayer");
        byte[] wovenItemStackBytes = verifiedWoven.get("net.minecraft.world.item.ItemStack");
        ClassNode itemStackNode = new ClassNode();
        new ClassReader(wovenItemStackBytes).accept(itemStackNode, 0);
        String useDesc = "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResultHolder;";
        MethodNode itemStackUse = null;
        for (MethodNode mn : itemStackNode.methods) {
            if (("use".equals(mn.name) || "m_41682_".equals(mn.name)) && useDesc.equals(mn.desc)) {
                itemStackUse = mn;
                break;
            }
        }
        check(itemStackUse != null, "ItemStack.use/m_41682_ method not found in woven bytecode");
        int itemStackUseFrames = 0;
        for (AbstractInsnNode insn = itemStackUse.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof FrameNode) {
                itemStackUseFrames++;
            }
        }
        check(itemStackUseFrames >= 3,
                "ItemStack.use must emit FrameNodes for checkDeath, checkDisarmed, and orig branch targets, found="
                        + itemStackUseFrames);
        check(collectCalls(wovenItemStackBytes, "getUseDuration", "()I")
                        .contains("scorn/noc/CombatHooks.shouldBlockDisarmedItemStack(Lnet/minecraft/world/item/ItemStack;)Z"),
                "ItemStack.getUseDuration missing shouldBlockDisarmedItemStack");
        check(collectCalls(wovenItemStackBytes, "use", useDesc)
                        .contains("scorn/noc/CombatHooks.shouldBlockDisarmedItemStack(Lnet/minecraft/world/item/ItemStack;)Z"),
                "ItemStack.use missing shouldBlockDisarmedItemStack");
        check(collectCalls(wovenItemStackBytes, "use", useDesc)
                        .contains("scorn/noc/CombatHooks.passDisarmedItemUse(Lnet/minecraft/world/item/ItemStack;)Lnet/minecraft/world/InteractionResultHolder;"),
                "ItemStack.use missing passDisarmedItemUse");
        check(collectCalls(wovenItemStackBytes, "releaseUsing",
                        "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/LivingEntity;I)V")
                        .contains("scorn/noc/CombatHooks.shouldBlockDisarmedItemStack(Lnet/minecraft/world/item/ItemStack;)Z"),
                "ItemStack.releaseUsing missing shouldBlockDisarmedItemStack");
        check(collectCalls(wovenItemStackBytes, "finishUsingItem",
                        "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/LivingEntity;)Lnet/minecraft/world/item/ItemStack;")
                        .contains("scorn/noc/CombatHooks.shouldBlockDisarmedItemStack(Lnet/minecraft/world/item/ItemStack;)Z"),
                "ItemStack.finishUsingItem missing shouldBlockDisarmedItemStack");
        check(collectCalls(wovenItemStackBytes, "useOn",
                        "(Lnet/minecraft/world/item/context/UseOnContext;)Lnet/minecraft/world/InteractionResult;")
                        .contains("scorn/noc/CombatHooks.passDisarmedResult()Lnet/minecraft/world/InteractionResult;"),
                "ItemStack.useOn missing passDisarmedResult");
        check(collectCalls(wovenItemStackBytes, "interactLivingEntity",
                        "(Lnet/minecraft/world/entity/player/Player;Lnet/minecraft/world/entity/LivingEntity;Lnet/minecraft/world/InteractionHand;)Lnet/minecraft/world/InteractionResult;")
                        .contains("scorn/noc/CombatHooks.passDisarmedResult()Lnet/minecraft/world/InteractionResult;"),
                "ItemStack.interactLivingEntity missing passDisarmedResult");
        check(collectCalls(wovenItemStackBytes, "hurtEnemy",
                        "(Lnet/minecraft/world/entity/LivingEntity;Lnet/minecraft/world/entity/player/Player;)V")
                        .contains("scorn/noc/CombatHooks.shouldBlockDisarmedItemStack(Lnet/minecraft/world/item/ItemStack;)Z"),
                "ItemStack.hurtEnemy missing shouldBlockDisarmedItemStack");
        check(collectCalls(wovenItemStackBytes, "inventoryTick",
                        "(Lnet/minecraft/world/level/Level;Lnet/minecraft/world/entity/Entity;IZ)V")
                        .contains("scorn/noc/CombatHooks.shouldBlockDisarmedItemStackFast(Lnet/minecraft/world/item/ItemStack;)Z"),
                "ItemStack.inventoryTick missing shouldBlockDisarmedItemStackFast");

        // Verify CombatHooks disarmed/null-item ItemStack guards
        check(CombatHooks.shouldBlockDisarmedItemStack(null),
                "shouldBlockDisarmedItemStack(null) must block");
        check(CombatHooks.passDisarmedResult() == net.minecraft.world.InteractionResult.PASS,
                "passDisarmedResult must return PASS");
        var brokenStack = allocateItemStackWithItem(uTest, null);
        check(CombatHooks.shouldBlockDisarmedItemStack(brokenStack),
                "shouldBlockDisarmedItemStack must block ItemStack with null/uninitialized item");
        check(CombatHooks.observed("stealth.null_item_stack_blocked"),
                "missing mark stealth.null_item_stack_blocked");
        check(CombatHooks.passDisarmedItemUse(brokenStack).getObject() == brokenStack,
                "passDisarmedItemUse must wrap provided stack");

        byte[] disarmedItemBytes = buildEmptySubclass("com/example/disarmeditemtest/DisarmedTestItem",
                "net/minecraft/world/item/Item");
        byte[] benignItemBytes = buildEmptySubclass("com/example/benignitemtest/BenignTestItem",
                "net/minecraft/world/item/Item");
        Class<?> disarmedItemCls = defineBytes("com.example.disarmeditemtest.DisarmedTestItem", disarmedItemBytes);
        Class<?> benignItemCls = defineBytes("com.example.benignitemtest.BenignTestItem", benignItemBytes);
        var disarmedItem = (net.minecraft.world.item.Item) uTest.allocateInstance(disarmedItemCls);
        var benignItem = (net.minecraft.world.item.Item) uTest.allocateInstance(benignItemCls);
        var disarmedStack = allocateItemStackWithItem(uTest, disarmedItem);
        var benignStack = allocateItemStackWithItem(uTest, benignItem);
        StealthDisarmEngine.disarmEventBusAndMutePrefix(disarmedItemCls);
        check(CombatHooks.shouldBlockDisarmedItemStack(disarmedStack),
                "shouldBlockDisarmedItemStack must block item from disarmed mod prefix");
        check(CombatHooks.shouldBlockDisarmedItemStackFast(disarmedStack),
                "shouldBlockDisarmedItemStackFast must block item from disarmed mod prefix");
        check(CombatHooks.observed("stealth.disarmed_item_blocked"),
                "missing mark stealth.disarmed_item_blocked");
        check(!CombatHooks.shouldBlockDisarmedItemStack(benignStack),
                "shouldBlockDisarmedItemStack must allow non-disarmed item");

        // Verify ForgeHooksClient.gatherTooltipComponentsFromElements weave + null-Component safety
        assertWoven("net/minecraftforge/client/ForgeHooksClient",
                "gatherTooltipComponentsFromElements",
                "(Lnet/minecraft/world/item/ItemStack;Ljava/util/List;IIILnet/minecraft/client/gui/Font;)Ljava/util/List;",
                "scorn/noc/CombatHooks.sanitizeTooltipElements(Ljava/util/List;)V");
        check(CombatHooks.emptyComponent() != null, "CombatHooks.emptyComponent() must be non-null");
        var tooltipParent = net.minecraft.network.chat.Component.literal("Title");
        tooltipParent.getSiblings().add(null);
        var tooltipList = new java.util.ArrayList<com.mojang.datafixers.util.Either<net.minecraft.network.chat.FormattedText, net.minecraft.world.inventory.tooltip.TooltipComponent>>();
        tooltipList.add(com.mojang.datafixers.util.Either.left(tooltipParent));
        tooltipList.add(com.mojang.datafixers.util.Either.left(null));
        tooltipList.add(null);
        CombatHooks.sanitizeTooltipElements(tooltipList);
        check(tooltipList.size() == 1 && tooltipParent.getSiblings().isEmpty(),
                "sanitizeTooltipElements must strip null tooltip elements and null siblings");
        tooltipParent.visit((st, s) -> java.util.Optional.empty(), net.minecraft.network.chat.Style.EMPTY);

        // Verify neutralizeLoadedClass stubs Component-returning methods with CombatHooks.emptyComponent()
        ClassWriter compCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        compCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/CompSupplier", null, "java/lang/Object", null);
        MethodVisitor cmv = compCw.visitMethod(Opcodes.ACC_PUBLIC, "getLabel",
                "()Lnet/minecraft/network/chat/Component;", null, null);
        cmv.visitCode();
        cmv.visitInsn(Opcodes.ACONST_NULL);
        cmv.visitInsn(Opcodes.ARETURN);
        cmv.visitMaxs(0, 0);
        cmv.visitEnd();
        compCw.visitEnd();
        byte[] compNeutralized = (byte[]) invokeTransformer("neutralizeLoadedClass",
                new Class<?>[]{byte[].class}, compCw.toByteArray());
        check(compNeutralized != null
                && collectCalls(compNeutralized, "getLabel", "()Lnet/minecraft/network/chat/Component;")
                        .contains("scorn/noc/CombatHooks.emptyComponent()Lnet/minecraft/network/chat/MutableComponent;"),
                "neutralizeLoadedClass must return CombatHooks.emptyComponent() for Component methods");

        // Verify zero-health call-graph bytecode analysis & hot-retransform weaving + schema validation
        ClassWriter helperCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        helperCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/StaticHpHelper", null, "java/lang/Object", null);
        MethodVisitor hmv = helperCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "readHp",
                "(Ljava/lang/Object;)F", null, null);
        hmv.visitCode();
        hmv.visitLdcInsn(999.0F);
        hmv.visitInsn(Opcodes.FRETURN);
        hmv.visitMaxs(0, 0);
        hmv.visitEnd();
        helperCw.visitEnd();
        byte[] helperRaw = helperCw.toByteArray();

        ClassWriter bossZeroCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        bossZeroCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/HotZeroBoss", null,
                "net/minecraft/world/entity/LivingEntity", null);
        MethodVisitor ghmv = bossZeroCw.visitMethod(Opcodes.ACC_PUBLIC, "getHealth", "()F", null, null);
        ghmv.visitCode();
        ghmv.visitVarInsn(Opcodes.ALOAD, 0);
        ghmv.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/hostile/StaticHpHelper", "readHp",
                "(Ljava/lang/Object;)F", false);
        ghmv.visitInsn(Opcodes.FRETURN);
        ghmv.visitMaxs(0, 0);
        ghmv.visitEnd();
        MethodVisitor tdmv = bossZeroCw.visitMethod(Opcodes.ACC_PROTECTED, "tickDeath", "()V", null, null);
        tdmv.visitCode();
        tdmv.visitInsn(Opcodes.RETURN);
        tdmv.visitMaxs(0, 0);
        tdmv.visitEnd();
        MethodVisitor rmmv = bossZeroCw.visitMethod(Opcodes.ACC_PUBLIC, "remove",
                "(Lnet/minecraft/world/entity/Entity$RemovalReason;)V", null, null);
        rmmv.visitCode();
        rmmv.visitInsn(Opcodes.RETURN);
        rmmv.visitMaxs(0, 0);
        rmmv.visitEnd();
        bossZeroCw.visitEnd();
        byte[] bossRaw = bossZeroCw.toByteArray();

        Set<String> analyzedRefs = new HashSet<>();
        Set<String> analyzedHelpers = new HashSet<>();
        int[] analyzedMask = new int[1];
        int mask = MethodDefense.analyzeZeroHealthBytecode(bossRaw, analyzedRefs, analyzedHelpers, analyzedMask);
        check((mask & (1 | 8 | 16)) == (1 | 8 | 16), "analyzeZeroHealthBytecode mask mismatch: " + mask);
        check(analyzedHelpers.contains("com/example/hostile/StaticHpHelper|readHp|(Ljava/lang/Object;)F|ZERO_F|0"),
                "analyzeZeroHealthBytecode missed static helper spec: " + analyzedHelpers);

        byte[] hotHelper = MethodDefense.hotWeaveZeroHealthBytes(helperRaw, analyzedHelpers);
        check(hotHelper != null && MethodDefense.validateSchema(helperRaw, hotHelper, "com/example/hostile/StaticHpHelper")
                && collectCalls(hotHelper, "readHp", "(Ljava/lang/Object;)F")
                        .contains("scorn/noc/CombatHooks.guardRetiredHealth(Lnet/minecraft/world/entity/Entity;)Z"),
                "hotWeaveZeroHealthBytes failed for StaticHpHelper");
        byte[] hotBoss = MethodDefense.hotWeaveZeroHealthBytes(bossRaw, null);
        check(hotBoss != null && MethodDefense.validateSchema(bossRaw, hotBoss, "com/example/hostile/HotZeroBoss")
                && collectCalls(hotBoss, "tickDeath", "()V")
                        .contains("scorn/noc/CombatHooks.interceptZeroHealthTickDeath(Lnet/minecraft/world/entity/Entity;)Z")
                && collectCalls(hotBoss, "remove", "(Lnet/minecraft/world/entity/Entity$RemovalReason;)V")
                        .contains("scorn/noc/CombatHooks.shouldBypassCustomRemove(Lnet/minecraft/world/entity/Entity;Lnet/minecraft/world/entity/Entity$RemovalReason;)Z"),
                "hotWeaveZeroHealthBytes failed for HotZeroBoss");
        Class<?> helperDefined = defineBytes("com.example.hostile.StaticHpHelper", hotHelper);
        check((float) helperDefined.getMethod("readHp", Object.class).invoke(null, "not-entity") == 999.0F,
                "hot-woven StaticHpHelper must preserve normal return for non-Entity args");

        // Verify foreign @MixinMerged handler + wrapWithCondition short-circuit when source package is disarmed
        ClassWriter mixinTargetCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        mixinTargetCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/world/entity/Entity",
                null, "java/lang/Object", null);
        mixinTargetCw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "CANCELLED", "Z", null, null).visitEnd();
        MethodVisitor mh = mixinTargetCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "handler$zba000$freeze$cancelMove", "(Ljava/lang/Object;)V", null, null);
        var mhAnn = mh.visitAnnotation("Lorg/spongepowered/asm/mixin/transformer/meta/MixinMerged;", false);
        mhAnn.visit("mixin", "com.example.mixinfreeze.EntityFreezeMixin");
        mhAnn.visitEnd();
        mh.visitCode();
        mh.visitInsn(Opcodes.ICONST_1);
        mh.visitFieldInsn(Opcodes.PUTSTATIC, "net/minecraft/world/entity/Entity", "CANCELLED", "Z");
        mh.visitInsn(Opcodes.RETURN);
        mh.visitMaxs(0, 0);
        mh.visitEnd();

        MethodVisitor mw = mixinTargetCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "wrapWithCondition$zba000$freeze$allowMove", "()Z", null, null);
        var mwAnn = mw.visitAnnotation("Lorg/spongepowered/asm/mixin/transformer/meta/MixinMerged;", false);
        mwAnn.visit("mixin", "com.example.mixinfreeze.EntityFreezeMixin");
        mwAnn.visitEnd();
        mw.visitCode();
        mw.visitInsn(Opcodes.ICONST_0);
        mw.visitInsn(Opcodes.IRETURN);
        mw.visitMaxs(0, 0);
        mw.visitEnd();

        MethodVisitor mi = mixinTargetCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "customFreezeInject", "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V", null, null);
        var miAnn = mi.visitAnnotation("Lorg/spongepowered/asm/mixin/transformer/meta/MixinMerged;", false);
        miAnn.visit("mixin", "com.example.mixinfreeze.EntityFreezeMixin");
        miAnn.visitEnd();
        mi.visitCode();
        mi.visitInsn(Opcodes.RETURN);
        mi.visitMaxs(0, 0);
        mi.visitEnd();
        mixinTargetCw.visitEnd();

        byte[] rawMixinTarget = mixinTargetCw.toByteArray();
        ClassReader mCr = new ClassReader(rawMixinTarget);
        org.objectweb.asm.tree.ClassNode mCn = new org.objectweb.asm.tree.ClassNode();
        mCr.accept(mCn, 0);
        Class<?> guardsCls = Class.forName("scorn.noc.launch.NocTransformerGuards");
        Method guardMixinMethod = guardsCls.getDeclaredMethod("guardForeignMergedMixins", org.objectweb.asm.tree.ClassNode.class);
        guardMixinMethod.setAccessible(true);
        boolean mixinGuarded = (boolean) guardMixinMethod.invoke(null, mCn);
        check(mixinGuarded, "guardForeignMergedMixins must modify synthetic foreign @MixinMerged methods");
        boolean mixinGuardedTwice = (boolean) guardMixinMethod.invoke(null, mCn);
        check(!mixinGuardedTwice, "guardForeignMergedMixins must be idempotent");
        ClassWriter mCw = new ClassWriter(mCr, ClassWriter.COMPUTE_MAXS);
        mCn.accept(mCw);
        byte[] guardedMixinBytes = mCw.toByteArray();
        check(collectCalls(guardedMixinBytes, "customFreezeInject",
                        "(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V")
                        .contains("scorn/noc/CombatHooks.isMixinSourceDisarmed(Ljava/lang/String;)Z"),
                "guardForeignMergedMixins must guard @MixinMerged CallbackInfo handlers regardless of method prefix");

        ClassLoader isolatedMixinLoader = new ClassLoader(StandardPureJavaTest.class.getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if ("net.minecraft.world.entity.Entity".equals(name)) {
                    Class<?> existing = findLoadedClass(name);
                    if (existing != null) return existing;
                    Class<?> defined = defineClass(name, guardedMixinBytes, 0, guardedMixinBytes.length);
                    if (resolve) resolveClass(defined);
                    return defined;
                }
                return super.loadClass(name, resolve);
            }
        };
        Class<?> mixinEntityCls = isolatedMixinLoader.loadClass("net.minecraft.world.entity.Entity");
        Method cancelMoveFn = mixinEntityCls.getMethod("handler$zba000$freeze$cancelMove", Object.class);
        Method allowMoveFn = mixinEntityCls.getMethod("wrapWithCondition$zba000$freeze$allowMove");
        var cancelledField = mixinEntityCls.getField("CANCELLED");

        cancelledField.setBoolean(null, false);
        cancelMoveFn.invoke(null, (Object) null);
        check(cancelledField.getBoolean(null), "Foreign mixin handler must run normally before disarm");
        check(!((boolean) allowMoveFn.invoke(null)), "Foreign wrapWithCondition must preserve original false before disarm");

        StealthEscalation.disarmEventBusAndMutePrefix("com.example.mixinfreeze.OtherClass");
        cancelledField.setBoolean(null, false);
        cancelMoveFn.invoke(null, (Object) null);
        check(!cancelledField.getBoolean(null),
                "Disarmed foreign mixin handler must short-circuit before running body");
        check(CombatHooks.observed("stealth.disarmed_mixin_skipped"),
                "Missing mark stealth.disarmed_mixin_skipped after skipping disarmed mixin handler");
        check((boolean) allowMoveFn.invoke(null),
                "Disarmed foreign wrapWithCondition must return true so vanilla execution continues");
    }


    static byte[] buildMinimalAttachClass(String internalName, String methodName, String methodDesc,
            boolean isStatic) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        int access = Opcodes.ACC_PUBLIC | (isStatic ? Opcodes.ACC_STATIC : 0);
        MethodVisitor mv = cw.visitMethod(access, methodName, methodDesc, null, null);
        mv.visitCode();
        mv.visitInsn(Type.getReturnType(methodDesc).getSort() == Type.VOID ? Opcodes.RETURN : Opcodes.ACONST_NULL);
        if (Type.getReturnType(methodDesc).getSort() != Type.VOID) {
            mv.visitInsn(Opcodes.ARETURN);
        }
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testExtendedRuntimeAndJdkGuards() throws Throwable {
        // 1) Attach & NativeLibraries JDK guard instrumentation + MagicAccessor / allowedModes early neutralization
        String[][] jdkCases = {
                {"com/sun/tools/attach/VirtualMachine", "attach",
                        "(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;", "true"},
                {"sun/tools/attach/AttachProviderImpl", "attachVirtualMachine",
                        "(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;", "false"},
                {"sun/tools/attach/HotSpotVirtualMachine", "loadAgent",
                        "(Ljava/lang/String;Ljava/lang/String;)V", "false"},
                {"jdk/internal/loader/NativeLibraries", "unload",
                        "(Ljdk/internal/loader/NativeLibrary;)V", "false"},
                {"java/lang/Thread", "stop", "()V", "false"},
                {"java/lang/Shutdown", "exit", "(I)V", "true"},
                {"java/lang/Shutdown", "halt", "(I)V", "true"}
        };
        for (String[] c : jdkCases) {
            byte[] src = buildMinimalAttachClass(c[0], c[1], c[2], Boolean.parseBoolean(c[3]));
            byte[] guarded = (byte[]) invokeTransformer("guardJdkClass",
                    new Class<?>[]{String.class, byte[].class, boolean.class, boolean.class, String.class},
                    c[0], src, Boolean.TRUE, Boolean.TRUE, "noc.test.prop");
            check(guarded != null, "guardJdkClass did not patch " + c[0] + "." + c[1]);
            Set<String> calls = collectCalls(guarded, c[1], c[2]);
            check(calls.contains("java/lang/SecurityException.<init>(Ljava/lang/String;)V"),
                    "Missing SecurityException throw in " + c[0] + "." + c[1]);
        }

        // MagicAccessorImpl subclass neutralization works even when standardGuards == false
        var sgField = Class.forName("scorn.noc.launch.NocTransformer").getDeclaredField("standardGuards");
        sgField.setAccessible(true);
        boolean prevStandardGuards = sgField.getBoolean(null);
        sgField.setBoolean(null, false);
        try {
            ClassWriter magicCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
            magicCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/MagicBypass", null,
                    "sun/reflect/MagicAccessorImpl", null);
            MethodVisitor mInit = magicCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
            mInit.visitCode();
            mInit.visitVarInsn(Opcodes.ALOAD, 0);
            mInit.visitMethodInsn(Opcodes.INVOKESPECIAL, "sun/reflect/MagicAccessorImpl", "<init>", "()V", false);
            mInit.visitInsn(Opcodes.RETURN);
            mInit.visitMaxs(0, 0);
            mInit.visitEnd();
            MethodVisitor mMv = magicCw.visitMethod(Opcodes.ACC_PUBLIC, "poke", "()Z", null, null);
            mMv.visitCode();
            mMv.visitInsn(Opcodes.ICONST_1);
            mMv.visitInsn(Opcodes.IRETURN);
            mMv.visitMaxs(0, 0);
            mMv.visitEnd();
            magicCw.visitEnd();
            byte[] neutralizedMagic = transformViaNoc("com/example/hostile/MagicBypass", magicCw.toByteArray());
            check(neutralizedMagic != null, "MagicAccessorImpl subclass should be rewritten when standardGuards=false");
            check(collectCalls(neutralizedMagic, "poke", "()Z").isEmpty(),
                    "MagicAccessorImpl subclass method should be stripped/stubbed");
        } finally {
            sgField.setBoolean(null, prevStandardGuards);
        }

        // 2) Unsafe low-offset object header (klassptr) & scoped Member/Lookup meta write protection
        var unsafeField = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe");
        unsafeField.setAccessible(true);
        Object unsafe = unsafeField.get(null);
        int[] holderBox = new int[]{42};
        long arrBase = ((Number) unsafe.getClass().getMethod("arrayBaseOffset", Class.class)
                .invoke(unsafe, int[].class)).longValue();
        record HeaderSample(int value) {}
        HeaderSample sample = new HeaderSample(77);
        CombatHooks.unsafe_putInt(unsafe, sample, 8L, 0x12345678);
        CombatHooks.unsafe_putInt(unsafe, MethodHandles.lookup(), 12L, -1);
        CombatHooks.unsafe_putInt(unsafe, holderBox, arrBase, 99);
        check(sample.value() == 77 && holderBox[0] == 99,
                "Header sample must stay intact and normal array write must still work");

        Method blockUnsafeMethod = CombatHooks.class.getDeclaredMethod("blockUnsafeWrite", Object.class, long.class);
        blockUnsafeMethod.setAccessible(true);
        ClassWriter plainCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        plainCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/thirdparty/PlainBean", null, "java/lang/Object", null);
        plainCw.visitField(Opcodes.ACC_PRIVATE, "secret", "I", null, 0).visitEnd();
        plainCw.visitEnd();
        Class<?> plainBeanCls = defineBytes("com.example.thirdparty.PlainBean", plainCw.toByteArray());
        java.lang.reflect.Field benignField = plainBeanCls.getDeclaredField("secret");
        java.lang.reflect.Field protectedField = CombatHooks.class.getDeclaredField("STATE");
        check(Boolean.FALSE.equals(blockUnsafeMethod.invoke(null, benignField, 12L)),
                "Benign non-protected Member must not be blocked at offset >= 12");
        check(Boolean.TRUE.equals(blockUnsafeMethod.invoke(null, protectedField, 12L)),
                "Protected CombatHooks Member must be blocked");

        // 3) findSpecial / findStaticVarHandle / NativeLibrary / JNA / Javassist / File target checks
        boolean specialBlocked = false;
        try {
            CombatHooks.guardedFindSpecial(MethodHandles.lookup(), Thread.class, "stop",
                    java.lang.invoke.MethodType.methodType(void.class), StandardPureJavaTest.class);
        } catch (IllegalAccessException expected) {
            specialBlocked = true;
        }
        check(specialBlocked, "guardedFindSpecial should deny Thread target");

        for (Class<?> protectedStaticCls : new Class<?>[]{
                Class.forName("jdk.internal.loader.NativeLibraries"),
                java.lang.module.Configuration.class}) {
            boolean blockedStaticVh = false;
            try {
                CombatHooks.guardedFindStaticVarHandle(MethodHandles.lookup(), protectedStaticCls,
                        "modules", Set.class);
            } catch (IllegalAccessException expected) {
                blockedStaticVh = true;
            }
            check(blockedStaticVh, "guardedFindStaticVarHandle did not block " + protectedStaticCls.getName());
        }

        CombatHooks.guardNativeLibraryLoad("kernel32");
        CombatHooks.guardNativeLibraryLoad("music_instrument.dll");
        CombatHooks.guardJnaSymbolLookup("GetCurrentProcessId");
        CombatHooks.guardJavassistTarget("com.example.NormalModHelper");
        CombatHooks.guardProtectedFileTarget("config/my-mod.toml");
        expectSecurityBlock(() -> CombatHooks.guardNativeLibraryLoad("instrument.dll"), "instrument.dll load");
        expectSecurityBlock(() -> CombatHooks.guardNativeLibraryLoad("C:/jdk/bin/instrument.dll"), "bin/instrument.dll load");
        expectSecurityBlock(() -> CombatHooks.guardNativeLibraryLoad("C:/Temp/evil.sys"), ".sys load");
        expectSecurityBlock(() -> CombatHooks.guardNativeLibraryLoad("jvm"), "jvm native load");
        expectSecurityBlock(() -> CombatHooks.guardJnaSymbolLookup("JNI_GetCreatedJavaVMs"), "JNI_GetCreatedJavaVMs");
        expectSecurityBlock(() -> CombatHooks.guardJnaSymbolLookup("Agent_OnAttach"), "Agent_OnAttach");
        expectSecurityBlock(() -> CombatHooks.guardJavassistTarget("net.minecraft.world.entity.LivingEntity"),
                "Javassist MC target");
        expectSecurityBlock(() -> CombatHooks.guardProtectedFileTarget("D:/MC/mods/other-mod.jar"), "mods jar write");
        expectSecurityBlock(() -> CombatHooks.guardProtectedFileTarget("D:/MC/config/../mods/other.jar"),
                "normalized mods jar traversal write");
        expectSecurityBlock(() -> CombatHooks.guardedFileRenameTo(
                new java.io.File("D:/MC/mods/a.jar"), new java.io.File("D:/MC/mods/a.jar.disabled")),
                "mods jar renameTo disabled");
        expectSecurityBlock(() -> CombatHooks.guardRandomAccessFile("D:/MC/mods/noc-0.1.4.jar", "rw"),
                "RandomAccessFile rw mods jar");
        CombatHooks.guardRandomAccessFile("D:/MC/mods/noc-0.1.4.jar", "r");
        expectSecurityBlock(() -> CombatHooks.guardProtectedFileTarget("C:/Windows/Temp/k.sys"), "sys file write");
        expectSecurityBlock(() -> {
            try {
                CombatHooks.guardedNewFileSystem(
                        java.net.URI.create("jar:file:/D:/MC/mods/other.jar!/"),
                        java.util.Map.of("create", "true"));
            } catch (java.io.IOException e) {
                throw new RuntimeException(e);
            }
        }, "zipfs newFileSystem create on mods jar");
    }

    static Class<?> buildHiddenHolderClass(Object target) throws Throwable {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        String name = "com/example/thirdparty/SecretHolder";
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "DIRECT", "Ljava/lang/Object;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL, "LIST", "Ljava/util/List;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL, "MAP", "Ljava/util/Map;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL, "ATOM",
                "Ljava/util/concurrent/atomic/AtomicReference;", null, null).visitEnd();
        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/ArrayList");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/ArrayList", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, name, "LIST", "Ljava/util/List;");
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/HashMap");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/HashMap", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, name, "MAP", "Ljava/util/Map;");
        clinit.visitTypeInsn(Opcodes.NEW, "java/util/concurrent/atomic/AtomicReference");
        clinit.visitInsn(Opcodes.DUP);
        clinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/util/concurrent/atomic/AtomicReference", "<init>", "()V", false);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, name, "ATOM", "Ljava/util/concurrent/atomic/AtomicReference;");
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        cw.visitEnd();
        Class<?> cls = defineBytes("com.example.thirdparty.SecretHolder", cw.toByteArray());
        cls.getField("DIRECT").set(null, target);
        @SuppressWarnings("unchecked")
        List<Object> list = (List<Object>) cls.getField("LIST").get(null);
        list.add(target);
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> map = (java.util.Map<String, Object>) cls.getField("MAP").get(null);
        map.put("backup", target);
        @SuppressWarnings("unchecked")
        java.util.concurrent.atomic.AtomicReference<Object> atom =
                (java.util.concurrent.atomic.AtomicReference<Object>) cls.getField("ATOM").get(null);
        atom.set(target);
        return cls;
    }

    @SuppressWarnings("unchecked")

    static void testForgeFirstBaselineAndStubRestore() throws Throwable {
        Class<?> replayCls = Class.forName("scorn.noc.launch.LaunchPipelineReplay");
        var selectFn = replayCls.getDeclaredMethod("selectCompatibleBaselineEntry",
                List.class, String.class, int.class);
        selectFn.setAccessible(true);

        byte[] futureMajor = new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0x03, (byte) 0xE7, 0, 1};
        byte[] forgeBytes = new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0x00, 61, 1, 2, 3, 4};
        byte[] vanillaBytes = new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0x00, 61, 9, 9, 9, 9};

        java.nio.file.Path futJar = java.nio.file.Files.createTempFile("noc-fut-", ".jar");
        java.nio.file.Path forgeJar = java.nio.file.Files.createTempFile("forge-1.20.1-47.4.0-client", ".jar");
        java.nio.file.Path vanJar = java.nio.file.Files.createTempFile("client-1.20.1-srg", ".jar");
        try {
            writeSingleEntryJar(futJar, "net/minecraft/client/Minecraft.class", futureMajor);
            writeSingleEntryJar(forgeJar, "net/minecraft/client/Minecraft.class", forgeBytes);
            writeSingleEntryJar(vanJar, "net/minecraft/client/Minecraft.class", vanillaBytes);
            writeSingleEntryJar(vanJar, "net/minecraft/world/entity/VanillaOnly.class", vanillaBytes);

            byte[] chosenMc = (byte[]) selectFn.invoke(null,
                    List.of(futJar, forgeJar, vanJar), "net/minecraft/client/Minecraft.class", 65);
            check(java.util.Arrays.equals(forgeBytes, chosenMc), "expected Forge-patched jar over future & vanilla jars");

            byte[] fallbackOnly = (byte[]) selectFn.invoke(null,
                    List.of(futJar, forgeJar, vanJar), "net/minecraft/world/entity/VanillaOnly", 65);
            check(java.util.Arrays.equals(vanillaBytes, fallbackOnly), "expected vanilla fallback when absent in Forge jar");
        } finally {
            java.nio.file.Files.deleteIfExists(futJar);
            java.nio.file.Files.deleteIfExists(forgeJar);
            java.nio.file.Files.deleteIfExists(vanJar);
        }

        // Verify restoreStubbedCoreBodies restores a stubbed ServerLevel.tick body from baseline
        ClassWriter baseCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        baseCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/server/level/ServerLevel", null, "java/lang/Object", null);
        MethodVisitor bm = baseCw.visitMethod(Opcodes.ACC_PUBLIC, "tick", "(Ljava/util/function/BooleanSupplier;)V", null, null);
        bm.visitCode();
        bm.visitVarInsn(Opcodes.ALOAD, 0);
        bm.visitMethodInsn(Opcodes.INVOKESTATIC, "com/example/CleanBaselineMarker", "ran", "(Ljava/lang/Object;)V", false);
        bm.visitInsn(Opcodes.RETURN);
        bm.visitMaxs(1, 2);
        bm.visitEnd();
        baseCw.visitEnd();

        ClassWriter stubCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        stubCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "net/minecraft/server/level/ServerLevel", null, "java/lang/Object", null);
        MethodVisitor sm = stubCw.visitMethod(Opcodes.ACC_PUBLIC, "tick", "(Ljava/util/function/BooleanSupplier;)V", null, null);
        sm.visitCode();
        sm.visitInsn(Opcodes.RETURN);
        sm.visitMaxs(0, 2);
        sm.visitEnd();
        stubCw.visitEnd();

        var restoreMethod = Class.forName("scorn.noc.launch.NocTransformer").getDeclaredMethod(
                "transform", String.class, byte[].class, boolean.class, byte[].class);
        restoreMethod.setAccessible(true);
        byte[] restored = (byte[]) restoreMethod.invoke(null,
                "net/minecraft/server/level/ServerLevel", stubCw.toByteArray(), Boolean.TRUE, baseCw.toByteArray());
        Set<String> calls = collectCalls(restored, "tick", "(Ljava/util/function/BooleanSupplier;)V");
        check(calls.stream().anyMatch(c -> c.startsWith("com/example/CleanBaselineMarker.ran")),
                "stubbed ServerLevel.tick was not restored from clean baseline: " + calls);
    }

    static void testExpandedHierarchyAndPrimitiveReflectGuards() throws Throwable {
        // 1. Multi-hop zero-load scanned hierarchies for DeathScreen, LevelEntityGetter, EntitySectionStorage, BossEvent
        String childrenKey = "scorn.noc.launch.modChildren";
        Object prevChildren = System.getProperties().get(childrenKey);
        java.util.Map<String, Set<String>> mockChildren = new java.util.HashMap<>();
        mockChildren.put("net/minecraft/client/gui/screens/DeathScreen", Set.of("com/example/mid/DeathMid"));
        mockChildren.put("com/example/mid/DeathMid", Set.of("com/example/leaf/EvilDeathScreen"));
        mockChildren.put("net/minecraft/world/level/entity/LevelEntityGetter", Set.of("com/example/leaf/ModEntityGetter"));
        mockChildren.put("net/minecraft/world/level/entity/EntitySectionStorage", Set.of("com/example/leaf/ModSectionStorage"));
        mockChildren.put("net/minecraft/server/level/ServerBossEvent", Set.of("com/example/leaf/ModBossEvent"));
        System.getProperties().put(childrenKey, mockChildren);
        try {
            byte[] deathBytes = transformViaNoc("com/example/leaf/EvilDeathScreen",
                    buildSimpleMethodClass("com/example/leaf/EvilDeathScreen", "com/example/mid/DeathMid",
                            "render", "(Lnet/minecraft/client/gui/GuiGraphics;IIF)V"));
            check(collectCalls(deathBytes, "render", "(Lnet/minecraft/client/gui/GuiGraphics;IIF)V")
                    .stream().anyMatch(s -> s.contains("guardDeathScreenRender")),
                    "multi-hop scanned DeathScreen subclass not guarded");

            byte[] getterBytes = transformViaNoc("com/example/leaf/ModEntityGetter",
                    buildSimpleMethodClass("com/example/leaf/ModEntityGetter", "java/lang/Object",
                            "getAll", "()Ljava/lang/Iterable;"));
            check(collectCalls(getterBytes, "getAll", "()Ljava/lang/Iterable;")
                    .stream().anyMatch(s -> s.contains("filterAll")),
                    "scanned LevelEntityGetter subclass not guarded");

            byte[] storageBytes = transformViaNoc("com/example/leaf/ModSectionStorage",
                    buildSimpleMethodClass("com/example/leaf/ModSectionStorage", "java/lang/Object",
                            "getEntities", "(Lnet/minecraft/world/phys/AABB;Lnet/minecraft/util/AbortableIterationConsumer;)V"));
            check(collectCalls(storageBytes, "getEntities",
                    "(Lnet/minecraft/world/phys/AABB;Lnet/minecraft/util/AbortableIterationConsumer;)V")
                    .stream().anyMatch(s -> s.contains("wrapConsumer")),
                    "scanned EntitySectionStorage subclass not guarded");

            ClassWriter bossCw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            bossCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/leaf/ModBossEvent", null, "com/example/mid/UnknownMidBoss", null);
            MethodVisitor bm = bossCw.visitMethod(Opcodes.ACC_PUBLIC, "getProgress", "()F", null, null);
            bm.visitCode();
            bm.visitLdcInsn(1.0F);
            bm.visitInsn(Opcodes.FRETURN);
            bm.visitMaxs(1, 1);
            bm.visitEnd();
            bossCw.visitEnd();
            byte[] bossBytes = transformViaNoc("com/example/leaf/ModBossEvent", bossCw.toByteArray());
            check(collectCalls(bossBytes, "getProgress", "()F")
                    .stream().anyMatch(s -> s.contains("isBossEventRetired")),
                    "scanned BossEvent subclass not guarded");
        } finally {
            if (prevChildren != null) System.getProperties().put(childrenKey, prevChildren);
            else System.getProperties().remove(childrenKey);
        }

        // 2. Field primitives + findVirtual / findStatic / unreflect / Method.invoke + client Minecraft/Screen storage
        MethodHandles.Lookup lk = MethodHandles.lookup();
        expectIllegalAccess(() -> CombatHooks.guardedFindVirtual(lk,
                        CombatHooks.class, "guardedFieldSet",
                        java.lang.invoke.MethodType.methodType(void.class, java.lang.reflect.Field.class, Object.class, Object.class)),
                "findVirtual CombatHooks blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindVirtual(lk,
                        Runtime.class, "exit", java.lang.invoke.MethodType.methodType(void.class, int.class)),
                "findVirtual Runtime.exit blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindStatic(lk,
                        System.class, "exit", java.lang.invoke.MethodType.methodType(void.class, int.class)),
                "findStatic System.exit blocked");
        expectIllegalAccess(() -> CombatHooks.guardedFindStatic(lk,
                        cpw.mods.modlauncher.Launcher.class, "main",
                        java.lang.invoke.MethodType.methodType(void.class, String[].class)),
                "findStatic Launcher.main blocked");
        var internalM = cpw.mods.modlauncher.Launcher.class.getDeclaredMethod("environment");
        expectIllegalAccess(() -> CombatHooks.guardedUnreflect(lk, internalM),
                "unreflect Launcher.environment blocked");
        var setHealthM = net.minecraft.world.entity.LivingEntity.class.getDeclaredMethod("setHealth", float.class);
        var wrappedSetHealth = CombatHooks.guardedUnreflect(lk, setHealthM);
        check(wrappedSetHealth != null && wrappedSetHealth != lk.unreflect(setHealthM),
                "early unreflect on LivingEntity.setHealth must return guarded MethodHandle wrapper");
        var getCfgM = benignConfigClass().getMethod("toString");
        Object benignObj = benignConfigClass().getConstructor().newInstance();
        check(CombatHooks.guardedMethodInvoke(getCfgM, benignObj) != null, "benign Method.invoke must succeed");
        var findPlugM = cpw.mods.modlauncher.Launcher.class.getDeclaredMethod("findLaunchPlugin", String.class);
        expectIllegalAccess(() -> CombatHooks.guardedMethodInvoke(findPlugM, null, "x"),
                "Method.invoke Launcher blocked");

        // Client Minecraft / Screen storage field checks
        var mcScreenField = net.minecraft.client.Minecraft.class.getDeclaredField("screen");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(mcScreenField, true),
                "setAccessible Minecraft.screen blocked");
        var transientGetterField = net.minecraft.world.level.entity.TransientEntitySectionManager.class
                .getDeclaredField("entityGetter");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(transientGetterField, true),
                "setAccessible TransientEntitySectionManager.entityGetter blocked");

        // Benign primitive float/boolean field access succeeds while internal/storage primitive writes are blocked
        ClassWriter pcw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        pcw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/benign/PrimConfig", null, "java/lang/Object", null);
        pcw.visitField(Opcodes.ACC_PUBLIC, "ratio", "F", null, null).visitEnd();
        pcw.visitField(Opcodes.ACC_PUBLIC, "enabled", "Z", null, null).visitEnd();
        MethodVisitor pinit = pcw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        pinit.visitCode();
        pinit.visitVarInsn(Opcodes.ALOAD, 0);
        pinit.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        pinit.visitInsn(Opcodes.RETURN);
        pinit.visitMaxs(1, 1);
        pinit.visitEnd();
        pcw.visitEnd();
        Class<?> primCls = defineBytes("com.example.benign.PrimConfig", pcw.toByteArray());
        Object primObj = primCls.getConstructor().newInstance();
        var fRatio = primCls.getDeclaredField("ratio");
        var fEnabled = primCls.getDeclaredField("enabled");
        CombatHooks.guardedFieldSetFloat(fRatio, primObj, 2.5F);
        CombatHooks.guardedFieldSetBoolean(fEnabled, primObj, true);
        check(CombatHooks.guardedFieldGetFloat(fRatio, primObj) == 2.5F, "benign float Field access failed");
        check(CombatHooks.guardedFieldGetBoolean(fEnabled, primObj), "benign boolean Field access failed");

        var screenWField = net.minecraft.client.gui.screens.Screen.class.getDeclaredField("minecraft");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessible(screenWField, true),
                "setAccessible Screen.minecraft blocked");

        // 3. ReflectionFactory, Constructor.newInstance, findConstructor, and Class metadata filtering
        var launcherCls = cpw.mods.modlauncher.Launcher.class;
        check(CombatHooks.guardedGetDeclaredFields(launcherCls).length == 0,
                "Launcher declared fields should be hidden");
        check(CombatHooks.guardedGetDeclaredMethods(CombatHooks.class).length == 0,
                "CombatHooks declared methods should be hidden");
        check(CombatHooks.guardedGetDeclaredConstructors(CombatHooks.class).length == 0,
                "CombatHooks declared constructors should be hidden");
        boolean missingFieldThrown = false;
        try {
            CombatHooks.guardedGetDeclaredField(
                    net.minecraft.world.level.entity.PersistentEntitySectionManager.class, "entityGetter");
        } catch (NoSuchFieldException expected) {
            missingFieldThrown = true;
        }
        check(missingFieldThrown, "PersistentEntitySectionManager.entityGetter should be hidden from metadata query");
        check(CombatHooks.guardedGetDeclaredField(benignConfigClass(), "label") != null,
                "benign class getDeclaredField should succeed");

        expectIllegalAccess(() -> CombatHooks.guardedFindConstructor(lk,
                        cpw.mods.modlauncher.Launcher.class, java.lang.invoke.MethodType.methodType(void.class)),
                "findConstructor Launcher blocked");
        var launcherCtor = launcherCls.getDeclaredConstructor();
        expectSecurityBlock(() -> CombatHooks.guardConstructorNewInstance(launcherCtor),
                "Constructor.newInstance Launcher blocked");
        CombatHooks.guardConstructorNewInstance(benignConfigClass().getConstructor());

        sun.reflect.ReflectionFactory rf = sun.reflect.ReflectionFactory.getReflectionFactory();
        var objCtor = Object.class.getDeclaredConstructor();
        expectSecurityBlock(() -> CombatHooks.guardedNewConstructorForSerialization(
                        rf, net.minecraft.world.entity.LivingEntity.class, objCtor),
                "ReflectionFactory LivingEntity serialization ctor blocked");
        check(CombatHooks.guardedNewConstructorForSerialization(rf, primCls, objCtor) != null,
                "ReflectionFactory on benign class should still succeed");

        // 4. Static batch AccessibleObject.setAccessible, Lookup.in, and Unsafe.allocateInstance
        var launcherInstField = cpw.mods.modlauncher.Launcher.class.getDeclaredField("INSTANCE");
        expectSecurityBlock(() -> CombatHooks.guardedSetAccessibleBatch(
                        new java.lang.reflect.AccessibleObject[]{fRatio, launcherInstField}, true),
                "batch setAccessible containing Launcher.INSTANCE blocked");
        CombatHooks.guardedSetAccessibleBatch(new java.lang.reflect.AccessibleObject[]{fRatio, fEnabled}, true);

        expectSecurityBlock(() -> CombatHooks.guardedLookupIn(lk, cpw.mods.modlauncher.Launcher.class),
                "Lookup.in Launcher blocked");
        check(CombatHooks.guardedLookupIn(lk, primCls) != null, "Lookup.in benign class should succeed");

        var uField = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
        uField.setAccessible(true);
        sun.misc.Unsafe u = (sun.misc.Unsafe) uField.get(null);
        boolean instEx = false;
        try {
            CombatHooks.unsafe_allocateInstance(u, CombatHooks.class);
        } catch (InstantiationException expected) {
            instEx = true;
        }
        check(instEx, "Unsafe.allocateInstance CombatHooks must throw InstantiationException");
        check(CombatHooks.unsafe_allocateInstance(u, primCls) != null,
                "Unsafe.allocateInstance on benign class should succeed");

        // 5. Foreign mod System.exit / Runtime.exit / Runtime.halt bytecode callsite interception
        ClassWriter exitCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        exitCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/hostile/ExitRunner", null, "java/lang/Object", null);
        for (String[] spec : new String[][]{
                {"callSystemExit", "java/lang/System", "exit", "1"},
                {"callRuntimeExit", "java/lang/Runtime", "exit", "0"},
                {"callRuntimeHalt", "java/lang/Runtime", "halt", "0"}
        }) {
            MethodVisitor emv = exitCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, spec[0], "()V", null, null);
            emv.visitCode();
            if ("0".equals(spec[3])) {
                emv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;", false);
                emv.visitInsn(Opcodes.ICONST_0);
                emv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, spec[1], spec[2], "(I)V", false);
            } else {
                emv.visitInsn(Opcodes.ICONST_0);
                emv.visitMethodInsn(Opcodes.INVOKESTATIC, spec[1], spec[2], "(I)V", false);
            }
            emv.visitInsn(Opcodes.RETURN);
            emv.visitMaxs(0, 0);
            emv.visitEnd();
        }
        exitCw.visitEnd();
        byte[] wovenExitBytes = transformViaNoc("com/example/hostile/ExitRunner", exitCw.toByteArray());
        Class<?> exitCls = defineBytes("com.example.hostile.ExitRunner", wovenExitBytes);
        for (String methodName : new String[]{"callSystemExit", "callRuntimeExit", "callRuntimeHalt"}) {
            var targetMethod = exitCls.getMethod(methodName);
            expectSecurityBlock(() -> {
                try {
                    targetMethod.invoke(null);
                } catch (java.lang.reflect.InvocationTargetException e) {
                    if (e.getCause() instanceof RuntimeException re) {
                        throw re;
                    }
                    throw new AssertionError(e.getCause());
                } catch (ReflectiveOperationException e) {
                    throw new AssertionError(e);
                }
            }, "foreign mod " + methodName + " must throw SecurityException instead of terminating VM");
        }
    }

    private static byte[] buildEmptySubclass(String internalName, String superInternalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, superInternalName, null);
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static net.minecraft.world.item.ItemStack allocateItemStackWithItem(
            sun.misc.Unsafe u, net.minecraft.world.item.Item item) throws Throwable {
        net.minecraft.SharedConstants.tryDetectVersion();
        for (String bsField : new String[]{"isBootstrapped", "f_135867_"}) {
            try {
                java.lang.reflect.Field f = net.minecraft.server.Bootstrap.class.getDeclaredField(bsField);
                u.putBooleanVolatile(u.staticFieldBase(f), u.staticFieldOffset(f), true);
                break;
            } catch (NoSuchFieldException ignored) {
            }
        }
        var stack = (net.minecraft.world.item.ItemStack) u.allocateInstance(net.minecraft.world.item.ItemStack.class);
        for (String countName : new String[]{"count", "f_41587_"}) {
            try {
                java.lang.reflect.Field f = net.minecraft.world.item.ItemStack.class.getDeclaredField(countName);
                u.putInt(stack, u.objectFieldOffset(f), 1);
                break;
            } catch (NoSuchFieldException ignored) {
            }
        }
        if (item != null) {
            StealthEscalation.writeField(stack, "f_41589_", "item", item);
            try {
                var ref = u.allocateInstance(net.minecraft.core.Holder.Reference.class);
                StealthEscalation.writeField(ref, "f_205752_", "value", item);
                StealthEscalation.writeField(stack, "delegate", "delegate", ref);
            } catch (Throwable ignored) {
            }
        }
        return stack;
    }

}
