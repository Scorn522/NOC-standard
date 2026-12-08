package scorn.noc;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import static scorn.noc.StandardPureJavaTestSupport.*;

/**
 * Pure-Java hardening regression rounds 17-23: Render prologue & overlay defense, forwarder baselines,
 * DeathItem polarity & native redirects, identity registry & eviction, StaticScrubBatch/TTL cache,
 * and runtime anti-mod-deletion guards.
 */
final class StandardPureJavaTestRuntime {
    private StandardPureJavaTestRuntime() {}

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

                org.lwjgl.system.windows.WinBase.LoadLibrary("opengl32.dll");
                StandardNativeShield.auditNativeSurface(false);
                check(StandardNativeShield.hasSnapshottedExport("opengl32.dll!wglGetProcAddress"),
                        "Must snapshot opengl32.dll!wglGetProcAddress export baseline");
                check(StandardNativeShield.hasImportModuleSnapshotted("opengl32.dll"),
                        "Must scan opengl32.dll PE import table");
                check(StandardNativeShield.hasAnyIatSlotBaselineWithPrefix("opengl32.dll->IAT:"),
                        "Must snapshot critical render IAT slots inside opengl32.dll");
                if (org.lwjgl.system.windows.WinBase.GetModuleHandle("glfw.dll") != 0L) {
                    check(StandardNativeShield.hasSnapshottedExport("glfw.dll!glfwSwapBuffers"),
                            "Must snapshot glfw.dll!glfwSwapBuffers when glfw.dll is loaded");
                    check(StandardNativeShield.hasImportModuleSnapshotted("glfw.dll"),
                            "Must scan glfw.dll PE import table when glfw.dll is loaded");
                }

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

        MethodVisitor tryLockMv = cw.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "tryRemoveLockedHealth", "()V", null, null);
        tryLockMv.visitCode();
        tryLockMv.visitInsn(Opcodes.ACONST_NULL);
        tryLockMv.visitMethodInsn(Opcodes.INVOKESTATIC, "scorn/noc/CombatHooks",
                "removeLockedHealthAccessorForTest", "(Lnet/minecraft/network/syncher/SynchedEntityData;)V", false);
        tryLockMv.visitInsn(Opcodes.RETURN);
        tryLockMv.visitMaxs(0, 0);
        tryLockMv.visitEnd();

        MethodVisitor trySwapMv = cw.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "trySwapRuntimeOps", "()V", null, null);
        trySwapMv.visitCode();
        trySwapMv.visitInsn(Opcodes.ACONST_NULL);
        trySwapMv.visitInsn(Opcodes.ACONST_NULL);
        trySwapMv.visitMethodInsn(Opcodes.INVOKESTATIC, "scorn/noc/NativeBridge",
                "swapStandardRuntimeOpsForTest",
                "(Ljava/util/function/Function;Lscorn/noc/HiddenStateCarrier;)Lscorn/noc/HiddenStateCarrier;", false);
        trySwapMv.visitInsn(Opcodes.POP);
        trySwapMv.visitInsn(Opcodes.RETURN);
        trySwapMv.visitMaxs(0, 0);
        trySwapMv.visitEnd();

        MethodVisitor tryRegMv = cw.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "tryRegisterRuntimeClass", "(Ljava/lang/Class;)V", null, null);
        tryRegMv.visitCode();
        tryRegMv.visitVarInsn(Opcodes.ALOAD, 0);
        tryRegMv.visitMethodInsn(Opcodes.INVOKESTATIC, "scorn/noc/StealthReflection",
                "registerRuntimeNocturneClass", "(Ljava/lang/Class;)V", false);
        tryRegMv.visitInsn(Opcodes.RETURN);
        tryRegMv.visitMaxs(0, 0);
        tryRegMv.visitEnd();

        MethodVisitor tryDefMv = cw.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "tryDefineHiddenClass", "()Ljava/lang/Class;", null, null);
        tryDefMv.visitCode();
        tryDefMv.visitIntInsn(Opcodes.BIPUSH, 32);
        tryDefMv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE);
        tryDefMv.visitMethodInsn(Opcodes.INVOKESTATIC, "scorn/noc/HiddenStateCarrier",
                "defineStrongHiddenClass", "([B)Ljava/lang/Class;", false);
        tryDefMv.visitInsn(Opcodes.ARETURN);
        tryDefMv.visitMaxs(0, 0);
        tryDefMv.visitEnd();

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

        for (String blockedMethod : new String[]{"tryRemoveLockedHealth", "trySwapRuntimeOps", "tryDefineHiddenClass"}) {
            boolean blocked = false;
            try {
                samePdSpoof.getMethod(blockedMethod).invoke(null);
            } catch (java.lang.reflect.InvocationTargetException ite) {
                blocked = ite.getCause() instanceof SecurityException;
            }
            check(blocked, "Unregistered same-PD spoof must be denied " + blockedMethod + "()");
        }
        boolean regBlocked = false;
        try {
            samePdSpoof.getMethod("tryRegisterRuntimeClass", Class.class).invoke(null, samePdSpoof);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            regBlocked = ite.getCause() instanceof SecurityException;
        }
        check(regBlocked && !StealthReflection.isGenuineNocturneClass(samePdSpoof),
                "Unregistered same-PD spoof must be denied registerRuntimeNocturneClass()");
        boolean hasRegisterExternal = false;
        for (Method hm : HiddenStateCarrier.class.getDeclaredMethods()) {
            if ("registerExternalHiddenClass".equals(hm.getName())) {
                hasRegisterExternal = true;
            }
        }
        check(!hasRegisterExternal, "HiddenStateCarrier.registerExternalHiddenClass must be removed");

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

        IsolatedStateVault.StringSetVault twoTierVault = new IsolatedStateVault.StringSetVault();
        check(twoTierVault.pin("com.confirmed.boss.", 256), "pin confirmed boss prefix must return true");
        for (int i = 0; i < 200; i++) {
            twoTierVault.addIfUnderLimit("com.flood.p" + i + ".", 128);
        }
        check(twoTierVault.contains("com.confirmed.boss.")
                        && twoTierVault.size() == 129
                        && twoTierVault.contains("com.flood.p199.")
                        && !twoTierVault.contains("com.flood.p0."),
                "Pinned prefix must survive 200-prefix FIFO flood while evictable pool stays capped at 128");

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
        var cacheOpsField = NativeBridge.class.getDeclaredField("cachedLoadedModClassesOps");
        var cacheArrField = NativeBridge.class.getDeclaredField("cachedLoadedModClasses");
        var cacheTimeField = NativeBridge.class.getDeclaredField("cachedLoadedModClassesNanos");
        cacheOpsField.setAccessible(true);
        cacheArrField.setAccessible(true);
        cacheTimeField.setAccessible(true);
        var prevRtCarrier = NativeBridge.swapStandardRuntimeOpsForTest(null, null);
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

                NativeBridge.swapStandardRuntimeOpsForTest(bridgeB, null);
                Class<?>[] got3 = NativeBridge.standardLoadedModClasses();
                check(got3 == snapB && op3CallsB.get() == 1,
                        "standardLoadedModClasses must bypass stale cache when runtimeOps reference changes");
            }
        } finally {
            NativeBridge.swapStandardRuntimeOpsForTest(null, prevRtCarrier);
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

    static void testRound24RedefineSelfMetaspaceAndHwbpGuard() throws Throwable {
        // 1. InstrumentationImpl.redefineClasses must strip scorn.noc.* and protected JDK ClassDefinitions
        Class<?> nocTransCls = Class.forName("scorn.noc.launch.NocTransformer");
        var guardJdk5 = nocTransCls.getDeclaredMethod(
                "guardJdkClass", String.class, byte[].class, boolean.class, boolean.class, String.class);
        guardJdk5.setAccessible(true);
        try (var in = ClassLoader.getSystemResourceAsStream("sun/instrument/InstrumentationImpl.class")) {
            check(in != null, "Missing sun/instrument/InstrumentationImpl.class resource");
            byte[] raw = in.readAllBytes();
            byte[] guarded = (byte[]) guardJdk5.invoke(
                    null, "sun/instrument/InstrumentationImpl", raw, true, true, "noc.test.post");
            check(guarded != null && guarded.length > raw.length,
                    "guardJdkClass must instrument sun/instrument/InstrumentationImpl");
            byte[] guardedTwice = (byte[]) guardJdk5.invoke(
                    null, "sun/instrument/InstrumentationImpl", guarded, true, true, "noc.test.post");
            check(guardedTwice == null, "InstrumentationImpl guard must be idempotent");
            Set<String> redefCalls = collectCallsByMethodName(guarded, "redefineClasses");
            check(redefCalls.contains("java/lang/instrument/ClassDefinition.getDefinitionClass()Ljava/lang/Class;"),
                    "redefineClasses must inspect ClassDefinition.getDefinitionClass(): " + redefCalls);
            boolean[] sawLdc = new boolean[2];
            new ClassReader(guarded).accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
                    if (!"redefineClasses".equals(name)) {
                        return null;
                    }
                    return new MethodVisitor(Opcodes.ASM9) {
                        @Override
                        public void visitLdcInsn(Object value) {
                            if ("scorn.noc.".equals(value)) sawLdc[0] = true;
                            if ("java.io.File".equals(value)) sawLdc[1] = true;
                        }
                    };
                }
            }, 0);
            check(sawLdc[0] && sawLdc[1],
                    "redefineClasses must embed scorn.noc. and java.io.File protection constants");
        }

        // 2. MetaspaceSurgery self ConstMethod + JIT VEP integrity snapshot and healing
        if (MetaspaceSurgery.ensureInitialized()) {
            String internal = "com/example/round24/ProtectedProbe";
            Class<?> probeCls = defineBytes("com.example.round24.ProtectedProbe",
                    buildRound24ProtectedProbeBytes(internal));
            Method computeM = probeCls.getDeclaredMethod("compute", int.class);
            var computeMh = java.lang.invoke.MethodHandles.publicLookup().unreflect(computeM);
            int warmAcc = 0;
            for (int i = 0; i < 20000; i++) {
                warmAcc += (int) computeM.invoke(null, i & 7);
            }
            check(warmAcc > 0 && (int) computeM.invoke(null, 5) == 47,
                    "warmed ProtectedProbe.compute(5) must return 47 before attack");

            check(MetaspaceSurgery.snapshotProtectedMethod(probeCls, "compute", "(I)I"),
                    "snapshotProtectedMethod must snapshot ProtectedProbe.compute");
            try {
                check(MetaspaceSurgery.auditAndHealProtectedMethods(false) == 0,
                        "clean ProtectedProbe.compute must report 0 anomalies");
                check(MetaspaceSurgery.stubMethod(probeCls, "compute", "(I)I", false),
                        "simulated hostile stubMethod on ProtectedProbe.compute must succeed");
                check((int) computeM.invoke(null, 5) == 0,
                        "compromised ProtectedProbe.compute(5) must temporarily return 0");
                check(MetaspaceSurgery.auditAndHealProtectedMethods(false) >= 1,
                        "auditAndHealProtectedMethods(false) must detect ConstMethod/VEP tampering");
                check(MetaspaceSurgery.auditAndHealProtectedMethods(true) >= 1,
                        "auditAndHealProtectedMethods(true) must heal ConstMethod/VEP tampering");
                int healedVal = (int) computeMh.invokeExact(5);
                check(healedVal == 47,
                        "healed ProtectedProbe.compute(5) must restore 47, got " + healedVal);
                check(MetaspaceSurgery.auditAndHealProtectedMethods(false) == 0,
                        "healed ProtectedProbe.compute must report 0 anomalies on re-audit");

                // Verify SelfMethodBaseline restores hijacked Method._constMethod* pointer
                Method ptrDonor = KlassShadow.buildFreshIsolatedDonorMethod(
                        probeCls, "compute", new Class<?>[]{int.class}, int.class, true, false);
                check(ptrDonor != null, "buildFreshIsolatedDonorMethod for ProtectedProbe.compute must succeed");
                check(MetaspaceSurgery.swapMethodConstMethodForTest(probeCls, "compute", "(I)I", ptrDonor),
                        "swapMethodConstMethodForTest must simulate _constMethod* pointer hijack");
                check((int) computeMh.invokeExact(5) == 0,
                        "ConstMethod*-swapped ProtectedProbe.compute(5) must temporarily return 0");
                check(MetaspaceSurgery.auditAndHealProtectedMethods(false) >= 1,
                        "auditAndHealProtectedMethods(false) must detect _constMethod* pointer hijack");
                check(MetaspaceSurgery.auditAndHealProtectedMethods(true) >= 1,
                        "auditAndHealProtectedMethods(true) must heal _constMethod* pointer hijack");
                check(CombatHooks.observed("standard.self_constmethod_ptr_healed"),
                        "missing mark standard.self_constmethod_ptr_healed");
                int restoredVal = (int) computeMh.invokeExact(5);
                check(restoredVal == 47,
                        "ConstMethod*-healed ProtectedProbe.compute(5) must restore 47, got " + restoredVal);
                check(MetaspaceSurgery.auditAndHealProtectedMethods(false) == 0,
                        "re-audited ProtectedProbe.compute must report 0 anomalies");
            } finally {
                MetaspaceSurgery.removeProtectedMethodForTest(probeCls, "compute", "(I)I");
            }
        }

        // 3. Win64 DR0-DR3/DR7 hardware breakpoint detection and clearing
        if (NativeBridge.isStandardEdition() && StandardNativeShield.isWindows64()) {
            StandardNativeShield.initialize();
            if (StandardNativeShield.isLwjglWinReady()) {
                check(StandardNativeShield.clearCurrentThreadHardwareBreakpoints(true) == 0,
                        "clean thread must report 0 hardware breakpoints cleared");
                long dummyBuf = org.lwjgl.system.MemoryUtil.nmemAlloc(16L);
                try {
                    check(StandardNativeShield.setCurrentThreadHardwareBreakpointForTest(dummyBuf),
                            "setCurrentThreadHardwareBreakpointForTest must install DR0/DR7 on current thread");
                    check(StandardNativeShield.clearCurrentThreadHardwareBreakpoints(true) == 1,
                            "clearCurrentThreadHardwareBreakpoints must detect and clear active DR0/DR7");
                    check(StandardNativeShield.clearCurrentThreadHardwareBreakpoints(true) == 0,
                            "second clearCurrentThreadHardwareBreakpoints call must see clean DR0-DR3/DR7");
                } finally {
                    StandardNativeShield.clearCurrentThreadHardwareBreakpoints(true);
                    org.lwjgl.system.MemoryUtil.nmemFree(dummyBuf);
                }
            }
        }
        String sum = StandardNativeShield.summary();
        check(sum.contains("selfHeals=") && sum.contains("hwbpClears="),
                "StandardNativeShield.summary must report selfHeals and hwbpClears: " + sum);
    }

    private static byte[] buildRound24ProtectedProbeBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "compute", "(I)I", null, null);
        mv.visitCode();
        org.objectweb.asm.Label normalBody = new org.objectweb.asm.Label();
        mv.visitVarInsn(Opcodes.ILOAD, 0);
        mv.visitIntInsn(Opcodes.SIPUSH, -9999);
        mv.visitJumpInsn(Opcodes.IF_ICMPNE, normalBody);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitVarInsn(Opcodes.ISTORE, 1);
        for (int pad = 0; pad < 130; pad++) {
            mv.visitIincInsn(1, 1);
        }
        mv.visitVarInsn(Opcodes.ILOAD, 1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(normalBody);
        mv.visitVarInsn(Opcodes.ILOAD, 0);
        mv.visitIntInsn(Opcodes.BIPUSH, 42);
        mv.visitInsn(Opcodes.IADD);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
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

    static void testRound25HiddenClassDataTimersAndTransformerPurge() throws Throwable {
        // 1. Class.classData hidden-class state purge
        ClassWriter carrierCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        carrierCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/round25/LookupCarrier",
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
        Class<?> carrierCls = defineBytes("com.example.round25.LookupCarrier", carrierCw.toByteArray());

        ClassWriter hiddenCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        hiddenCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/round25/EvilHidden",
                null, "java/lang/Object", null);
        MethodVisitor getDataMv = hiddenCw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "getData", "()Ljava/lang/Object;", null, null);
        getDataMv.visitCode();
        getDataMv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false);
        getDataMv.visitLdcInsn("_");
        getDataMv.visitLdcInsn(org.objectweb.asm.Type.getType("Ljava/lang/Object;"));
        getDataMv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "classData",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;", false);
        getDataMv.visitInsn(Opcodes.ARETURN);
        getDataMv.visitMaxs(0, 0);
        getDataMv.visitEnd();
        hiddenCw.visitEnd();

        ClassWriter stateHolderCw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        stateHolderCw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/example/round25/HiddenStateHolder",
                null, "java/lang/Object", null);
        stateHolderCw.visitField(Opcodes.ACC_PUBLIC, "active", "Z", null, null).visitEnd();
        stateHolderCw.visitField(Opcodes.ACC_PUBLIC, "payload", "Ljava/lang/Object;", null, null).visitEnd();
        MethodVisitor shCtor = stateHolderCw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        shCtor.visitCode();
        shCtor.visitVarInsn(Opcodes.ALOAD, 0);
        shCtor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        shCtor.visitVarInsn(Opcodes.ALOAD, 0);
        shCtor.visitInsn(Opcodes.ICONST_1);
        shCtor.visitFieldInsn(Opcodes.PUTFIELD, "com/example/round25/HiddenStateHolder", "active", "Z");
        shCtor.visitVarInsn(Opcodes.ALOAD, 0);
        shCtor.visitLdcInsn("hostile-secret");
        shCtor.visitFieldInsn(Opcodes.PUTFIELD, "com/example/round25/HiddenStateHolder", "payload", "Ljava/lang/Object;");
        shCtor.visitInsn(Opcodes.RETURN);
        shCtor.visitMaxs(0, 0);
        shCtor.visitEnd();
        stateHolderCw.visitEnd();
        Class<?> holderCls = defineBytes("com.example.round25.HiddenStateHolder", stateHolderCw.toByteArray());
        Object holder = holderCls.getConstructor().newInstance();

        Class<?> hiddenRunnableCls = defineBytes("com.example.round25.EvilHiddenRunnable",
                buildRound25CountingTaskBytes("com/example/round25/EvilHiddenRunnable", "java/lang/Object",
                        new String[]{"java/lang/Runnable"}));
        Runnable hiddenRunnable = (Runnable) hiddenRunnableCls.getConstructor().newInstance();

        var hiddenRef = new java.util.concurrent.atomic.AtomicReference<>("live");
        var hiddenBool = new java.util.concurrent.atomic.AtomicBoolean(true);
        var hiddenList = new java.util.ArrayList<>(List.of("entry"));
        var hiddenMap = new java.util.HashMap<>(java.util.Map.of("k", "v"));
        Object[] classDataPayload = new Object[]{hiddenRef, hiddenBool, hiddenList, hiddenMap, holder, hiddenRunnable};

        Class<?> hiddenCls = (Class<?>) carrierCls.getMethod("defineHidden", byte[].class, Object.class)
                .invoke(null, hiddenCw.toByteArray(), classDataPayload);
        check(hiddenCls.isHidden() && hiddenCls.getName().startsWith("com.example.round25."),
                "hidden class must live in com.example.round25: " + hiddenCls.getName());
        Method getDataMethod = hiddenCls.getMethod("getData");
        getDataMethod.setAccessible(true);
        check(getDataMethod.invoke(null) != null, "hidden classData must be readable before purge");

        check(StealthDisarmEngine.purgeHiddenClassData(hiddenCls, "com.example.round25"),
                "purgeHiddenClassData must purge hidden class data");
        check(CombatHooks.observed("stealth.class_data_purged"),
                "purgeHiddenClassData must mark stealth.class_data_purged");
        check(getDataMethod.invoke(null) == null, "hidden Class.classData must be nulled after purge");
        check(hiddenRef.get() == null && !hiddenBool.get() && hiddenList.isEmpty() && hiddenMap.isEmpty(),
                "hidden classData containers and atomics must be cleared");
        check(!holderCls.getField("active").getBoolean(holder) && holderCls.getField("payload").get(holder) == null,
                "hidden classData object fields must be scrubbed");
        if (MetaspaceSurgery.isReady()) {
            hiddenRunnable.run();
            check(hiddenRunnableCls.getField("hits").getInt(null) == 0,
                    "Runnable inside hidden classData must be Metaspace-stubbed");
        }

        // 2. java.util.Timer + CompletableFuture$Delayer purge
        Class<?> timerTaskCls = defineBytes("com.example.round25.EvilTimerTask",
                buildRound25CountingTaskBytes("com/example/round25/EvilTimerTask", "java/util/TimerTask", null));
        java.util.TimerTask evilTimerTask = (java.util.TimerTask) timerTaskCls.getConstructor().newInstance();

        Class<?> delayerTaskCls = defineBytes("com.example.round25.EvilDelayerTask",
                buildRound25CountingTaskBytes("com/example/round25/EvilDelayerTask", "java/lang/Object",
                        new String[]{"java/lang/Runnable"}));
        Runnable evilDelayerTask = (Runnable) delayerTaskCls.getConstructor().newInstance();

        java.util.Timer timer = new java.util.Timer("round25-test-timer", true);
        try {
            timer.schedule(evilTimerTask, 5_000L);
            java.util.concurrent.CompletableFuture.delayedExecutor(5, java.util.concurrent.TimeUnit.SECONDS)
                    .execute(evilDelayerTask);
            int purgedTimers = StealthContainerSweep.purgeDisarmedTimersAndDelayers("com.example.round25");
            check(purgedTimers >= 2,
                    "purgeDisarmedTimersAndDelayers must purge both TimerTask and Delayer task, got=" + purgedTimers);
            check(CombatHooks.observed("stealth.timer_task_purged")
                    && CombatHooks.observed("stealth.delayer_task_purged"),
                    "Timer and Delayer purges must mark CombatHooks");
            check(!evilTimerTask.cancel(), "already-purged TimerTask must report cancel() == false");
            if (MetaspaceSurgery.isReady()) {
                evilTimerTask.run();
                evilDelayerTask.run();
                check(timerTaskCls.getField("hits").getInt(null) == 0
                        && delayerTaskCls.getField("hits").getInt(null) == 0,
                        "purged TimerTask and DelayerTask run() must be Metaspace-stubbed");
            }
        } finally {
            timer.cancel();
        }

        // 3. Hostile ClassFileTransformer chain audit & removal
        Class<?> evilTransCls = defineBytes("com/example/round25/EvilTransformer".replace('/', '.'),
                buildRound25TransformerBytes("com/example/round25/EvilTransformer"));
        Class<?> evilRetransCls = defineBytes("com/example/round25/EvilRetransformTransformer".replace('/', '.'),
                buildRound25TransformerBytes("com/example/round25/EvilRetransformTransformer"));
        var evilTrans = (java.lang.instrument.ClassFileTransformer) evilTransCls.getConstructor().newInstance();
        var evilRetrans = (java.lang.instrument.ClassFileTransformer) evilRetransCls.getConstructor().newInstance();
        java.lang.instrument.ClassFileTransformer trustedTrans = new java.lang.instrument.ClassFileTransformer() {};

        check(evilTrans.transform(null, null, "x", null, null, new byte[0]) != null,
                "EvilTransformer.transform must initially return non-null payload");

        var mockInst = new Round25MockInstrumentation(
                new Round25MockTransformerManager(new Object[]{
                        new Round25MockTransformerInfo(trustedTrans),
                        new Round25MockTransformerInfo(evilTrans)
                }),
                new Round25MockTransformerManager(new Object[]{
                        new Round25MockTransformerInfo(evilRetrans)
                }));
        Class<?> pluginCls = Class.forName("scorn.noc.launch.NocStandardPlugin");
        Method handleOp = pluginCls.getDeclaredMethod(
                "handleStandardRuntimeOp", java.lang.instrument.Instrumentation.class, Object[].class);
        handleOp.setAccessible(true);

        String rtKey = "scorn.noc.standard.rtBridge";
        Object prevRt = System.getProperties().remove(rtKey);
        var prevCachedOps = NativeBridge.swapStandardRuntimeOpsForTest(null, null);
        try {
            java.util.function.Function<Object[], Integer> bridge = bridgeArgs -> {
                try {
                    return (Integer) handleOp.invoke(null, mockInst, bridgeArgs);
                } catch (Throwable t) {
                    throw new RuntimeException(t);
                }
            };
            System.getProperties().put(rtKey, bridge);
            int removedCount = StealthDisarmEngine.purgeDisarmedHostileTransformers("com.example.round25");
            if (NativeBridge.isStandardEdition()) {
                check(removedCount == 2,
                        "purgeDisarmedHostileTransformers must remove both hostile transformers, got=" + removedCount);
                check(mockInst.removed.contains(evilTrans) && mockInst.removed.contains(evilRetrans),
                        "Instrumentation.removeTransformer must receive both hostile transformers");
                check(!mockInst.removed.contains(trustedTrans),
                        "trusted scorn.noc ClassFileTransformer must never be removed");
                check(CombatHooks.observed("stealth.hostile_transformer_purged"),
                        "purgeDisarmedHostileTransformers must mark stealth.hostile_transformer_purged");
                if (MetaspaceSurgery.isReady()) {
                    check(evilTrans.transform(null, null, "x", null, null, new byte[0]) == null
                            && evilRetrans.transform(null, null, "x", null, null, new byte[0]) == null,
                            "removed hostile ClassFileTransformer.transform must be Metaspace-stubbed");
                }
            }
        } finally {
            NativeBridge.swapStandardRuntimeOpsForTest(null, prevCachedOps);
            if (prevRt != null) {
                System.getProperties().put(rtKey, prevRt);
            } else {
                System.getProperties().remove(rtKey);
            }
        }
    }

    private static byte[] buildRound25CountingTaskBytes(
            String internalName, String superName, String[] interfaces) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, superName, interfaces);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "hits", "I", null, 0).visitEnd();
        MethodVisitor ctor = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(Opcodes.ALOAD, 0);
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, superName, "<init>", "()V", false);
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();

        MethodVisitor runMv = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null);
        runMv.visitCode();
        runMv.visitFieldInsn(Opcodes.GETSTATIC, internalName, "hits", "I");
        runMv.visitInsn(Opcodes.ICONST_1);
        runMv.visitInsn(Opcodes.IADD);
        runMv.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "hits", "I");
        runMv.visitInsn(Opcodes.RETURN);
        runMv.visitMaxs(0, 0);
        runMv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRound25TransformerBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{"java/lang/instrument/ClassFileTransformer"});
        MethodVisitor ctor = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(Opcodes.ALOAD, 0);
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();

        String desc = "(Ljava/lang/Module;Ljava/lang/ClassLoader;Ljava/lang/String;"
                + "Ljava/lang/Class;Ljava/security/ProtectionDomain;[B)[B";
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "transform", desc, null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static final class Round25MockTransformerInfo {
        @SuppressWarnings("unused")
        final java.lang.instrument.ClassFileTransformer mTransformer;

        Round25MockTransformerInfo(java.lang.instrument.ClassFileTransformer t) {
            this.mTransformer = t;
        }
    }

    private static final class Round25MockTransformerManager {
        @SuppressWarnings("unused")
        Object[] mTransformerList;

        Round25MockTransformerManager(Object[] list) {
            this.mTransformerList = list;
        }
    }

    private static final class Round25MockInstrumentation implements java.lang.instrument.Instrumentation {
        @SuppressWarnings("unused")
        final Round25MockTransformerManager mTransformerManager;
        @SuppressWarnings("unused")
        final Round25MockTransformerManager mRetransfomableTransformerManager;
        final Set<java.lang.instrument.ClassFileTransformer> removed =
                java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());

        Round25MockInstrumentation(
                Round25MockTransformerManager normalMgr, Round25MockTransformerManager retransMgr) {
            this.mTransformerManager = normalMgr;
            this.mRetransfomableTransformerManager = retransMgr;
        }

        @Override public void addTransformer(java.lang.instrument.ClassFileTransformer transformer, boolean canRetransform) {}
        @Override public void addTransformer(java.lang.instrument.ClassFileTransformer transformer) {}
        @Override public boolean removeTransformer(java.lang.instrument.ClassFileTransformer transformer) {
            return transformer != null && removed.add(transformer);
        }
        @Override public boolean isRetransformClassesSupported() { return false; }
        @Override public void retransformClasses(Class<?>... classes) {}
        @Override public boolean isRedefineClassesSupported() { return false; }
        @Override public void redefineClasses(java.lang.instrument.ClassDefinition... definitions) {}
        @Override public boolean isModifiableClass(Class<?> theClass) { return false; }
        @Override public Class<?>[] getAllLoadedClasses() { return new Class<?>[0]; }
        @Override public Class<?>[] getInitiatedClasses(ClassLoader loader) { return new Class<?>[0]; }
        @Override public long getObjectSize(Object objectToSize) { return 0L; }
        @Override public void appendToBootstrapClassLoaderSearch(java.util.jar.JarFile jarfile) {}
        @Override public void appendToSystemClassLoaderSearch(java.util.jar.JarFile jarfile) {}
        @Override public boolean isNativeMethodPrefixSupported() { return false; }
        @Override public void setNativeMethodPrefix(java.lang.instrument.ClassFileTransformer transformer, String prefix) {}
        @Override public void redefineModule(Module module, Set<Module> extraReads,
                java.util.Map<String, Set<Module>> extraExports,
                java.util.Map<String, Set<Module>> extraOpens,
                Set<Class<?>> extraUses,
                java.util.Map<Class<?>, List<Class<?>>> extraProvides) {}
        @Override public boolean isModifiableModule(Module module) { return false; }
    }

    static void testNoc3LaunchBoundEncryption() throws Throwable {
        Class<?> locatorCls = Class.forName("scorn.noc.launch.NocModLocator");
        Method computeDigestM = locatorCls.getDeclaredMethod("computeLaunchDigest");
        Method decryptM = locatorCls.getDeclaredMethod("decrypt", String.class, byte[].class);
        Method decryptWithDigestM = locatorCls.getDeclaredMethod(
                "decryptWithLaunchDigest", String.class, byte[].class, byte[].class);
        computeDigestM.setAccessible(true);
        decryptM.setAccessible(true);
        decryptWithDigestM.setAccessible(true);

        byte[] launchDigest = (byte[]) computeDigestM.invoke(null);
        boolean digestNonZero = launchDigest != null && launchDigest.length == 32;
        if (digestNonZero) {
            int nonZeroCount = 0;
            for (byte b : launchDigest) {
                if (b != 0) nonZeroCount++;
            }
            digestNonZero = nonZeroCount > 0;
        }
        check(digestNonZero, "NocModLocator.computeLaunchDigest must return 32 non-zero bytes");

        byte[] plainPayload = "NOC3-launch-bound-payload-check".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] sampleSalt = new byte[16];
        byte[] sampleIv = new byte[12];
        new java.security.SecureRandom().nextBytes(sampleSalt);
        new java.security.SecureRandom().nextBytes(sampleIv);
        var kdfMd = java.security.MessageDigest.getInstance("SHA-256");
        kdfMd.update("nocturne-l3-key:game-jar:".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        kdfMd.update(sampleSalt);
        kdfMd.update((byte) ':');
        kdfMd.update(launchDigest);
        byte[] derivedKey = kdfMd.digest();
        byte[] aadPrefix = "NOC3|game-jar|".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] aad = new byte[aadPrefix.length + sampleSalt.length + launchDigest.length];
        System.arraycopy(aadPrefix, 0, aad, 0, aadPrefix.length);
        System.arraycopy(sampleSalt, 0, aad, aadPrefix.length, sampleSalt.length);
        System.arraycopy(launchDigest, 0, aad, aadPrefix.length + sampleSalt.length, launchDigest.length);
        var gcmCipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        gcmCipher.init(javax.crypto.Cipher.ENCRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(derivedKey, "AES"),
                new javax.crypto.spec.GCMParameterSpec(128, sampleIv));
        gcmCipher.updateAAD(aad);
        byte[] encTail = gcmCipher.doFinal(plainPayload);
        byte[] noc3Blob = new byte[4 + sampleSalt.length + sampleIv.length + encTail.length];
        noc3Blob[0] = 'N';
        noc3Blob[1] = 'O';
        noc3Blob[2] = 'C';
        noc3Blob[3] = '3';
        System.arraycopy(sampleSalt, 0, noc3Blob, 4, sampleSalt.length);
        System.arraycopy(sampleIv, 0, noc3Blob, 20, sampleIv.length);
        System.arraycopy(encTail, 0, noc3Blob, 32, encTail.length);

        byte[] roundTrip = (byte[]) decryptM.invoke(null, "game-jar", noc3Blob);
        check(java.util.Arrays.equals(plainPayload, roundTrip),
                "NOC3 decrypt round-trip must recover exact plaintext");

        byte[] tamperedDigest = launchDigest.clone();
        tamperedDigest[0] ^= 0x01;
        boolean rejectedDigest = false;
        try {
            decryptWithDigestM.invoke(null, "game-jar", noc3Blob, tamperedDigest);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            rejectedDigest = ite.getCause() instanceof java.io.IOException;
        }
        check(rejectedDigest, "NOC3 decryptWithLaunchDigest must reject tampered launch digest");

        boolean rejectedDomain = false;
        try {
            decryptM.invoke(null, "service-rt", noc3Blob);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            rejectedDomain = ite.getCause() instanceof java.io.IOException;
        }
        check(rejectedDomain, "NOC3 decrypt must reject wrong domain");

        byte[] badSaltBlob = noc3Blob.clone();
        badSaltBlob[4] ^= 0x01;
        boolean rejectedSalt = false;
        try {
            decryptM.invoke(null, "game-jar", badSaltBlob);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            rejectedSalt = ite.getCause() instanceof java.io.IOException;
        }
        check(rejectedSalt, "NOC3 decrypt must reject mutated salt");

        byte[] badCtBlob = noc3Blob.clone();
        badCtBlob[badCtBlob.length - 1] ^= 0x01;
        boolean rejectedCt = false;
        try {
            decryptM.invoke(null, "game-jar", badCtBlob);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            rejectedCt = ite.getCause() instanceof java.io.IOException;
        }
        check(rejectedCt, "NOC3 decrypt must reject mutated ciphertext");

        // 8. PatchLedger class-level access check & NocMemoryFs in-memory JAR mounting
        Class<?> ledgerCls = Class.forName("scorn.noc.launch.PatchLedger");
        Method validateSchemaM = ledgerCls.getDeclaredMethod(
                "validateSchema", byte[].class, byte[].class, String.class);
        validateSchemaM.setAccessible(true);
        byte[] schemaPublic = buildSchemaTestClass("com/example/ledger/SchemaDummy", Opcodes.ACC_PUBLIC);
        byte[] schemaFinal = buildSchemaTestClass(
                "com/example/ledger/SchemaDummy", Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL);
        check(Boolean.TRUE.equals(validateSchemaM.invoke(null, schemaPublic, schemaPublic.clone(),
                        "com/example/ledger/SchemaDummy")),
                "PatchLedger.validateSchema must accept identical class access flags");
        check(Boolean.FALSE.equals(validateSchemaM.invoke(null, schemaPublic, schemaFinal,
                        "com/example/ledger/SchemaDummy")),
                "PatchLedger.validateSchema must reject altered class access flags");

        Class<?> memFsCls = Class.forName("scorn.noc.launch.NocMemoryFs");
        Method mountJarM = memFsCls.getDeclaredMethod("mountJar", String.class, byte[].class);
        mountJarM.setAccessible(true);
        java.nio.file.Path memPath = (java.nio.file.Path) mountJarM.invoke(null, "noc-game-test.jar", plainPayload);
        check(memPath != null && memPath.getFileSystem() != java.nio.file.FileSystems.getDefault(),
                "NocMemoryFs.mountJar must return an in-memory FileSystem Path");
        check(java.util.Arrays.equals(plainPayload, java.nio.file.Files.readAllBytes(memPath)),
                "NocMemoryFs mounted Path must return exact payload bytes");
    }

    public static final class DummyBusEvent extends net.minecraftforge.eventbus.api.Event {
        private final boolean cancelable;

        public DummyBusEvent() {
            this(false);
        }

        public DummyBusEvent(boolean cancelable) {
            this.cancelable = cancelable;
        }

        @Override
        public boolean isCancelable() {
            return cancelable;
        }
    }

    public static final class DummyModBusEvent extends net.minecraftforge.eventbus.api.Event
            implements net.minecraftforge.fml.event.IModBusEvent {
    }

    static void testEventBusPostMetaspaceDonorHeal() throws Throwable {
        if (!NativeBridge.isStandardEdition() || !StandardNativeShield.isWindows64()) {
            return;
        }
        StandardNativeShield.initialize();
        if (!MetaspaceSurgery.isReady()) {
            return;
        }
        check(MetaspaceSurgery.armEventBusPostGuard() && MetaspaceSurgery.hasEventBusPostBaselines(),
                "EventBus.post baselines must initialize cleanly");

        net.minecraftforge.eventbus.api.IEventBus bus =
                net.minecraftforge.eventbus.api.BusBuilder.builder().build();
        java.util.concurrent.atomic.AtomicInteger hits = new java.util.concurrent.atomic.AtomicInteger();
        bus.addListener(net.minecraftforge.eventbus.api.EventPriority.NORMAL, false, DummyBusEvent.class, e -> {
            hits.incrementAndGet();
            if (e.isCancelable()) {
                e.setCanceled(true);
            }
        });

        check(!bus.post(new DummyBusEvent(false)), "Non-cancelable baseline post must return false");
        check(bus.post(new DummyBusEvent(true)), "Cancelable baseline post must return true when canceled");
        check(hits.get() == 2, "Baseline EventBus listener count mismatch: " + hits.get());

        Object origRef = bus;
        check(EventRegistrationAudit.shieldEventBusInstance(bus),
                "shieldEventBusInstance must retype EventBus instance to CleanEventBus");
        check(!EventRegistrationAudit.hadCleanBusProbeFailureForTest(),
                "CleanEventBus post self-probe must pass without failures");
        check(bus == origRef, "shieldEventBusInstance must preserve exact EventBus object identity");
        check(bus instanceof EventRegistrationAudit.CleanEventBus,
                "Shielded bus must be an instance of CleanEventBus");
        check(bus instanceof net.minecraftforge.eventbus.EventBus,
                "Shielded bus must still remain an instance of EventBus");
        check(!EventRegistrationAudit.shieldEventBusInstance(bus),
                "shieldEventBusInstance must be idempotent when already shielded");

        net.minecraftforge.eventbus.EventBus concreteBus = (net.minecraftforge.eventbus.EventBus) bus;
        net.minecraftforge.eventbus.api.IEventBusInvokeDispatcher directDispatcher =
                net.minecraftforge.eventbus.api.IEventListener::invoke;

        hits.set(0);
        for (int i = 0; i < 20000; i++) {
            check(!bus.post(new DummyBusEvent(false)),
                    "Shielded CleanEventBus 1-arg post must return false at iter=" + i);
            check(concreteBus.post(new DummyBusEvent(true), directDispatcher),
                    "Shielded CleanEventBus 2-arg post must return true at iter=" + i);
        }
        check(hits.get() == 40000,
                "Expected 40000 listener calls after 20000 C1/C2 iterations, got " + hits.get());
        check(MetaspaceSurgery.healEventBusPostIfTampered(true) == 0,
                "healEventBusPostIfTampered must remain 0 when unpatched");

        bus.shutdown();
        check(!bus.post(new DummyBusEvent(true)),
                "Shielded CleanEventBus.post must respect shutdown=true and return false");

        net.minecraftforge.eventbus.api.IEventBus modBus =
                net.minecraftforge.eventbus.api.BusBuilder.builder()
                        .markerType(net.minecraftforge.fml.event.IModBusEvent.class)
                        .checkTypesOnDispatch()
                        .build();
        java.util.concurrent.atomic.AtomicInteger modHits = new java.util.concurrent.atomic.AtomicInteger();
        modBus.addListener(net.minecraftforge.eventbus.api.EventPriority.NORMAL, false, DummyModBusEvent.class,
                e -> modHits.incrementAndGet());
        check(EventRegistrationAudit.shieldEventBusInstance(modBus),
                "shieldEventBusInstance must retype mod-style IModBusEvent bus to CleanEventBus");
        check(modBus instanceof EventRegistrationAudit.CleanEventBus,
                "Shielded modBus must be an instance of CleanEventBus");
        check(!EventRegistrationAudit.hadCleanBusProbeFailureForTest(),
                "CleanEventBus probe must pass even when checkTypesOnDispatch=true and baseType=IModBusEvent");
        check(!modBus.post(new DummyModBusEvent()),
                "Shielded modBus non-cancelable DummyModBusEvent post must return false");
        check(modHits.get() == 1, "Expected 1 modBus listener hit, got " + modHits.get());
        boolean rejectedIncompatible = false;
        try {
            modBus.post(new DummyBusEvent(false));
        } catch (IllegalArgumentException expected) {
            rejectedIncompatible = true;
        }
        check(rejectedIncompatible,
                "Shielded modBus with checkTypesOnDispatch=true must reject non-IModBusEvent");

        check(scorn.testfixture.OffensiveFixtures.OverloadedStubProbe.overloadedProbe(5) == 12
                && scorn.testfixture.OffensiveFixtures.OverloadedStubProbe.overloadedProbe(3, 3),
                "OverloadedStubProbe baseline behavior mismatch");
        check(MetaspaceSurgery.stubMethod(
                scorn.testfixture.OffensiveFixtures.OverloadedStubProbe.class, "overloadedProbe", null, false),
                "stubMethod with null descriptor must succeed");
        check(scorn.testfixture.OffensiveFixtures.OverloadedStubProbe.overloadedProbe(5) == 0,
                "First overload must be stubbed to return 0");
        check(!scorn.testfixture.OffensiveFixtures.OverloadedStubProbe.overloadedProbe(3, 3),
                "Second overload must also be stubbed to return false");

        check(MetaspaceSurgery.armEntityTickListGuard() && MetaspaceSurgery.hasEntityTickListBaseline(),
                "EntityTickList.forEach baseline must initialize cleanly");
        check(!MetaspaceSurgery.isEntityTickListTampered(),
                "isEntityTickListTampered must remain false when unpatched");

        net.minecraft.world.level.entity.EntityTickList tickList =
                new net.minecraft.world.level.entity.EntityTickList();
        check(StandardNativeShield.verifyObjectKlass(tickList, "server_entity_tick_list"),
                "Initial EntityTickList klass pinning must succeed");
        check(EntityTickListShield.shieldTickListInstance(tickList),
                "shieldTickListInstance must retype EntityTickList to CleanEntityTickList");
        check(tickList instanceof EntityTickListShield.CleanEntityTickList,
                "Shielded tickList must be an instance of CleanEntityTickList");
        check(!EntityTickListShield.hadCleanTickListProbeFailureForTest(),
                "CleanEntityTickList forEach probe must pass without failures");
        check(!EntityTickListShield.shieldTickListInstance(tickList),
                "shieldTickListInstance must be idempotent when already shielded");
        check(StandardNativeShield.verifyObjectKlass(tickList, "server_entity_tick_list")
                && tickList instanceof EntityTickListShield.CleanEntityTickList,
                "verifyObjectKlass must preserve CleanEntityTickList klass after updatePinnedObjectKlass");

        check(!tickList.contains(null), "Shielded CleanEntityTickList.contains(null) must return false");
        tickList.add(null);
        tickList.remove(null);
        java.util.concurrent.atomic.AtomicInteger tickIterCount = new java.util.concurrent.atomic.AtomicInteger();
        for (int i = 0; i < 10000; i++) {
            tickList.forEach(e -> tickIterCount.incrementAndGet());
        }
        check(tickIterCount.get() == 0,
                "Empty CleanEntityTickList.forEach across 10000 JIT iterations must invoke 0 times");

        // Pillar 2: CleanEventBus real-time disarmed listener dropper (custom IEventListener, ASMEventHandler, Consumer)
        net.minecraftforge.eventbus.api.IEventBus dropBus =
                net.minecraftforge.eventbus.api.BusBuilder.builder().build();
        StandardNativeShield.pinObjectKlass(dropBus, "EventBus");
        check(EventRegistrationAudit.shieldEventBusInstance(dropBus),
                "shieldEventBusInstance must retype dropBus to CleanEventBus");
        check(StandardNativeShield.verifyObjectKlass(dropBus, "EventBus")
                        && dropBus instanceof EventRegistrationAudit.CleanEventBus,
                "verifyObjectKlass must preserve CleanEventBus klass after pin+update");

        String customName = "com/example/busdrop/CustomBusListener";
        String subName = "com/example/busdrop/HostileSub";
        String staticSubName = "com/example/busdrop/HostileStaticSub";
        String consumerName = "com/example/busdrop/HostileConsumer";
        String keepName = "com/example/buskeep/BenignConsumer";
        java.util.Map<String, byte[]> busClasses = java.util.Map.of(
                customName.replace('/', '.'), buildBusCounterClass(
                        customName, "net/minecraftforge/eventbus/api/IEventListener",
                        "invoke", "(Lnet/minecraftforge/eventbus/api/Event;)V", false),
                subName.replace('/', '.'), buildBusCounterClass(
                        subName, null,
                        "onDummy", "(L" + DummyBusEvent.class.getName().replace('.', '/') + ";)V", true),
                staticSubName.replace('/', '.'), buildBusCounterClass(
                        staticSubName, null,
                        "onDummyStatic", "(L" + DummyBusEvent.class.getName().replace('.', '/') + ";)V", true, true),
                consumerName.replace('/', '.'), buildBusCounterClass(
                        consumerName, "java/util/function/Consumer",
                        "accept", "(Ljava/lang/Object;)V", false),
                keepName.replace('/', '.'), buildBusCounterClass(
                        keepName, "java/util/function/Consumer",
                        "accept", "(Ljava/lang/Object;)V", false));
        ClassLoader dropLoader = new ClassLoader(StandardPureJavaTestRuntime.class.getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                byte[] b = busClasses.get(name);
                return b != null ? defineClass(name, b, 0, b.length) : super.findClass(name);
            }
        };
        Class<?> customCls = Class.forName(customName.replace('/', '.'), true, dropLoader);
        Class<?> subCls = Class.forName(subName.replace('/', '.'), true, dropLoader);
        Class<?> staticSubCls = Class.forName(staticSubName.replace('/', '.'), true, dropLoader);
        Class<?> consumerCls = Class.forName(consumerName.replace('/', '.'), true, dropLoader);
        Class<?> keepCls = Class.forName(keepName.replace('/', '.'), true, dropLoader);

        var customListener = (net.minecraftforge.eventbus.api.IEventListener)
                customCls.getConstructor().newInstance();
        Object hostileSub = subCls.getConstructor().newInstance();
        @SuppressWarnings("unchecked")
        var hostileConsumer = (java.util.function.Consumer<DummyBusEvent>)
                consumerCls.getConstructor().newInstance();
        @SuppressWarnings("unchecked")
        var benignConsumer = (java.util.function.Consumer<DummyBusEvent>)
                keepCls.getConstructor().newInstance();

        java.lang.reflect.Field busIdField = net.minecraftforge.eventbus.EventBus.class.getDeclaredField("busID");
        StandardHotSpotProber.forceAccessible(busIdField);
        int dropBusId = busIdField.getInt(dropBus);
        new DummyBusEvent(false).getListenerList().register(
                dropBusId, net.minecraftforge.eventbus.api.EventPriority.NORMAL, customListener);
        ClassLoader prevTccl = Thread.currentThread().getContextClassLoader();
        Thread.currentThread().setContextClassLoader(dropLoader);
        try {
            dropBus.register(hostileSub);
            dropBus.register(staticSubCls);
            dropBus.addListener(net.minecraftforge.eventbus.api.EventPriority.NORMAL, false,
                    DummyBusEvent.class, hostileConsumer);
            dropBus.addListener(net.minecraftforge.eventbus.api.EventPriority.NORMAL, false,
                    DummyBusEvent.class, benignConsumer);

            dropBus.post(new DummyBusEvent(false));
        } finally {
            Thread.currentThread().setContextClassLoader(prevTccl);
        }
        check(customCls.getField("HITS").getInt(null) == 1
                        && subCls.getField("HITS").getInt(null) == 1
                        && staticSubCls.getField("HITS").getInt(null) == 1
                        && consumerCls.getField("HITS").getInt(null) == 1
                        && keepCls.getField("HITS").getInt(null) == 1,
                "All 5 listeners must fire once before disarm");

        StealthDisarmEngine.disarmEventBusAndMutePrefix(subCls);
        dropBus.post(new DummyBusEvent(false));
        check(customCls.getField("HITS").getInt(null) == 1,
                "Disarmed custom IEventListener must be dropped by CleanEventBus");
        check(subCls.getField("HITS").getInt(null) == 1,
                "Disarmed ASMEventHandler @SubscribeEvent listener must be dropped by CleanEventBus");
        check(staticSubCls.getField("HITS").getInt(null) == 1,
                "Disarmed static ASMEventHandler @SubscribeEvent listener must be dropped by CleanEventBus");
        check(consumerCls.getField("HITS").getInt(null) == 1,
                "Disarmed EventBus$$Lambda Consumer listener must be dropped by CleanEventBus");
        check(keepCls.getField("HITS").getInt(null) == 2,
                "Benign listener on non-disarmed package must continue firing");
        check(CombatHooks.observed("events.disarmed_listener_dropped"),
                "missing mark events.disarmed_listener_dropped");
    }

    private static byte[] buildBusCounterClass(
            String internalName, String itfInternal, String methodName, String methodDesc, boolean subscribeAnn) {
        return buildBusCounterClass(internalName, itfInternal, methodName, methodDesc, subscribeAnn, false);
    }

    private static byte[] buildBusCounterClass(
            String internalName, String itfInternal, String methodName, String methodDesc,
            boolean subscribeAnn, boolean isStatic) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        String[] itfs = itfInternal == null ? null : new String[]{itfInternal};
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", itfs);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "HITS", "I", null, 0).visitEnd();

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        int access = Opcodes.ACC_PUBLIC | (isStatic ? Opcodes.ACC_STATIC : 0);
        MethodVisitor mv = cw.visitMethod(access, methodName, methodDesc, null, null);
        if (subscribeAnn) {
            mv.visitAnnotation("Lnet/minecraftforge/eventbus/api/SubscribeEvent;", true).visitEnd();
        }
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, internalName, "HITS", "I");
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IADD);
        mv.visitFieldInsn(Opcodes.PUTSTATIC, internalName, "HITS", "I");
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildSchemaTestClass(String internalName, int access) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V17, access, internalName, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "ping", "()V", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void testZeroHealthModesAndNetwork() throws Throwable {
        double prevRange = NocConfig.range();
        double prevCone = NocConfig.coneReach();
        NocConfig.ZeroHealthMode prevMode = NocConfig.zeroHealthMode();
        boolean prevErase = NocConfig.eraseEnabled();
        try {
            // 1. Cycle, id mapping, and flags on NocConfig.ZeroHealthMode
            NocConfig.ZeroHealthMode m = NocConfig.ZeroHealthMode.OFF;
            check(!m.isEnabled() && !m.isDeep() && m.id() == 0, "OFF mode invariant mismatch");
            m = m.next();
            check(m == NocConfig.ZeroHealthMode.PURE && m.isEnabled() && !m.isDeep() && m.id() == 1,
                    "OFF.next() must yield PURE");
            m = m.next();
            check(m == NocConfig.ZeroHealthMode.DEEP && m.isEnabled() && m.isDeep() && m.id() == 2,
                    "PURE.next() must yield DEEP");
            m = m.next();
            check(m == NocConfig.ZeroHealthMode.OFF, "DEEP.next() must wrap back to OFF");

            check(NocConfig.ZeroHealthMode.fromId(0) == NocConfig.ZeroHealthMode.OFF
                            && NocConfig.ZeroHealthMode.fromId(1) == NocConfig.ZeroHealthMode.PURE
                            && NocConfig.ZeroHealthMode.fromId(2) == NocConfig.ZeroHealthMode.DEEP
                            && NocConfig.ZeroHealthMode.fromId(99) == NocConfig.ZeroHealthMode.OFF,
                    "ZeroHealthMode.fromId mapping mismatch");

            NocConfig.applyRuntimeOnly(16.0, 4.0, NocConfig.ZeroHealthMode.PURE, false);
            check(NocConfig.zeroHealthMode() == NocConfig.ZeroHealthMode.PURE
                            && NocConfig.zeroHealthEnabled() && !NocConfig.deepZeroHealthEnabled()
                            && !NocConfig.eraseEnabled(),
                    "applyRuntimeOnly(PURE) mismatch");
            NocConfig.applyRuntimeOnly(16.0, 4.0, true, true);
            check(NocConfig.zeroHealthMode() == NocConfig.ZeroHealthMode.DEEP
                            && NocConfig.zeroHealthEnabled() && NocConfig.deepZeroHealthEnabled(),
                    "legacy boolean applyRuntimeOnly(true) must map to DEEP");
            NocConfig.applyRuntimeOnly(16.0, 4.0, false, true);
            check(NocConfig.zeroHealthMode() == NocConfig.ZeroHealthMode.OFF
                            && !NocConfig.zeroHealthEnabled() && !NocConfig.deepZeroHealthEnabled(),
                    "legacy boolean applyRuntimeOnly(false) must map to OFF");

            // 2. RangeUpdate and RangeSync encode/decode round-trip across all 3 modes x erase
            for (NocConfig.ZeroHealthMode mode : NocConfig.ZeroHealthMode.values()) {
                for (boolean erase : new boolean[]{false, true}) {
                    net.minecraft.network.FriendlyByteBuf uBuf =
                            new net.minecraft.network.FriendlyByteBuf(io.netty.buffer.Unpooled.buffer());
                    new BladeNetwork.RangeUpdate(24.5, 5.5, mode, erase).encode(uBuf);
                    BladeNetwork.RangeUpdate uDecoded = BladeNetwork.RangeUpdate.decode(uBuf);
                    check(uDecoded.range() == 24.5 && uDecoded.coneReach() == 5.5
                                    && uDecoded.zeroHealthMode() == mode
                                    && uDecoded.zeroHealth() == mode.isEnabled()
                                    && uDecoded.erase() == erase,
                            "RangeUpdate round-trip mismatch for mode=" + mode + " erase=" + erase);

                    net.minecraft.network.FriendlyByteBuf sBuf =
                            new net.minecraft.network.FriendlyByteBuf(io.netty.buffer.Unpooled.buffer());
                    new BladeNetwork.RangeSync(24.5, 5.5, mode, erase).encode(sBuf);
                    BladeNetwork.RangeSync sDecoded = BladeNetwork.RangeSync.decode(sBuf);
                    check(sDecoded.range() == 24.5 && sDecoded.coneReach() == 5.5
                                    && sDecoded.zeroHealthMode() == mode
                                    && sDecoded.zeroHealth() == mode.isEnabled()
                                    && sDecoded.erase() == erase,
                            "RangeSync round-trip mismatch for mode=" + mode + " erase=" + erase);
                }
            }

            // 3. PURE mode vs DEEP mode hook gating on tickDeath / custom remove / health guard
            byte[] dummyLivingBytes = buildDummyLivingBytes("com/example/puremode/DummyLiving");
            Class<?> dummyLivingCls = defineBytes("com.example.puremode.DummyLiving", dummyLivingBytes);
            java.lang.reflect.Field unsafeF = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
            unsafeF.setAccessible(true);
            sun.misc.Unsafe unsafe = (sun.misc.Unsafe) unsafeF.get(null);
            net.minecraft.world.entity.LivingEntity living =
                    (net.minecraft.world.entity.LivingEntity) unsafe.allocateInstance(dummyLivingCls);
            living.setUUID(java.util.UUID.randomUUID());
            CombatHooks.markZeroedHealth(living);
            check(CombatHooks.isZeroedHealth(living), "markZeroedHealth failed on DummyLiving");

            NocConfig.applyRuntimeOnly(12.0, 6.0, NocConfig.ZeroHealthMode.OFF, false);
            check(!CombatHooks.guardRetiredHealth(living)
                            && !CombatHooks.interceptZeroHealthTickDeath(living)
                            && !CombatHooks.shouldBypassCustomRemove(
                                    living, net.minecraft.world.entity.Entity.RemovalReason.KILLED),
                    "All health/death/remove zero-health hooks must be false under OFF");

            NocConfig.applyRuntimeOnly(12.0, 6.0, NocConfig.ZeroHealthMode.PURE, false);
            check(CombatHooks.guardRetiredHealth(living),
                    "guardRetiredHealth must remain active under PURE");
            check(!CombatHooks.interceptZeroHealthTickDeath(living)
                            && !CombatHooks.shouldBypassCustomRemove(
                                    living, net.minecraft.world.entity.Entity.RemovalReason.KILLED)
                            && living.deathTime == 0,
                    "PURE must not intercept tickDeath or bypass custom remove");

            NocConfig.applyRuntimeOnly(12.0, 6.0, NocConfig.ZeroHealthMode.DEEP, false);
            check(CombatHooks.guardRetiredHealth(living)
                            && CombatHooks.interceptZeroHealthTickDeath(living)
                            && living.deathTime == 1
                            && CombatHooks.shouldBypassCustomRemove(
                                    living, net.minecraft.world.entity.Entity.RemovalReason.KILLED),
                    "DEEP must enable guardRetiredHealth, interceptZeroHealthTickDeath, and shouldBypassCustomRemove");
        } finally {
            NocConfig.applyRuntimeOnly(prevRange, prevCone, prevMode, prevErase);
        }
    }

    private static byte[] buildDummyLivingBytes(String internalName) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null,
                "net/minecraft/world/entity/LivingEntity", null);
        cw.visitEnd();
        return cw.toByteArray();
    }
}
