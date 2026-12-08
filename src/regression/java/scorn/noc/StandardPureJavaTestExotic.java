package scorn.noc;

import static scorn.noc.StandardPureJavaTestSupport.check;

import java.lang.instrument.ClassDefinition;
import java.lang.instrument.Instrumentation;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.invoke.MutableCallSite;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import net.minecraftforge.eventbus.ListenerList;
import net.minecraftforge.eventbus.api.Event;
import net.minecraftforge.eventbus.api.EventPriority;
import net.minecraftforge.eventbus.api.IEventListener;
import org.lwjgl.system.JNI;
import org.lwjgl.system.MemoryStack;
import org.lwjgl.system.MemoryUtil;
import org.lwjgl.system.windows.WinBase;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Pure-Java verification suite covering the 10 modular HotSpot/Windows exotic defense &amp;
 * offense mechanisms (flags, JVMTI env disarm, cpCache redirection, JIT banishment,
 * singleton Klass swap, PAGE_GUARD stripping, thread cryo-throttling, ASM fault/clock
 * upgrades, and CallSite mole-probe traps).
 */
final class StandardPureJavaTestExotic {
    private StandardPureJavaTestExotic() {}

    static void runAll() throws Throwable {
        testHotSpotFlagDisableExtendedNpe();
        testConstantPoolCacheAndJitBanish();
        testJvmtiEnvShieldCalibration();
        testParasiticAsmUpgrades();
        testCleanListenerListShield();
        testPageGuardStrip();
        testCryoThreadThrottle();
        testCallSiteMoleProbeEscalation();
        testSyscallSlabIndirectAndSelfHeal();
        testJnaPointerFunctionGuardWeaving();
        testSelfMethodBaselineSurvivesJvmtiRetransform();
        testRetransformSilentFailureFallsBackToRedefineAndChannel4();
    }

    private static final class MemClassLoader extends ClassLoader {
        MemClassLoader() {
            super(StandardPureJavaTestExotic.class.getClassLoader());
        }

        Class<?> define(String binaryName, byte[] bytes) {
            return defineClass(binaryName, bytes, 0, bytes.length);
        }
    }

    static final class DummyExoticEvent extends Event {
        private static final ListenerList LISTENER_LIST = new ListenerList();

        @Override
        public ListenerList getListenerList() {
            return LISTENER_LIST;
        }
    }

    private static void testHotSpotFlagDisableExtendedNpe() {
        check(HotSpotFlagShield.isFlagsReady(),
                "HotSpotFlagShield must resolve JVMFlag table on Windows x64 JDK 17");
        check(HotSpotFlagShield.disableExtendedNpeMessages(),
                "HotSpotFlagShield must disable ShowCodeDetailsInExceptionMessages at runtime: "
                        + HotSpotFlagShield.status());
        Boolean flag = HotSpotFlagShield.readBoolFlag("ShowCodeDetailsInExceptionMessages");
        check(Boolean.FALSE.equals(flag),
                "ShowCodeDetailsInExceptionMessages JVMFlag must read back as false");

        NullPointerException npe = new NullPointerException();
        check(HotSpotFlagShield.defuseNullPointerException(npe),
                "defuseNullPointerException must mark NPE extendedMessageState=2");
        check(npe.getMessage() == null,
                "defused NullPointerException must stay safe with null getMessage()");
    }

    private static void testConstantPoolCacheAndJitBanish() throws Throwable {
        check(ConstantPoolCacheSurgery.isCpCacheReady(),
                "ConstantPoolCacheSurgery must calibrate ConstantPoolCache layout on JDK 17");
        MemClassLoader cl = new MemClassLoader();
        Class<?> calleeCls = cl.define("exotic.probe.TestCallee", buildPingCalleeBytes());
        Class<?> callerCls = cl.define("exotic.probe.TestCaller",
                buildPingCallerBytes("exotic/probe/TestCallee"));

        Method callPing = callerCls.getDeclaredMethod("callPing");
        int before = (int) callPing.invoke(null);
        check(before == 7, "unpatched caller must observe callee return value 7");

        check(ConstantPoolCacheSurgery.banishMethodFromJit(calleeCls, "ping", "()I"),
                "banishMethodFromJit must mark non-system method non-compilable");

        int redirected = ConstantPoolCacheSurgery.redirectCallerCpCache(
                callerCls, calleeCls, "ping", "()I", false);
        check(redirected > 0, "redirectCallerCpCache must rewrite caller ConstantPoolCache entry");

        int after = (int) callPing.invoke(null);
        check(after == 0, "redirected caller must invoke fresh isolated false-donor returning 0");
    }

    private static void testJvmtiEnvShieldCalibration() {
        check(JvmtiEnvShield.isReady(), "JvmtiEnvShield must calibrate JvmtiEnvBase layout on JDK 17");
        long probeEnv = JvmtiEnvShield.createProbeEnvWithRedefineForTest();
        check(probeEnv != 0L, "must allocate probe JVMTI env with redefine capability");
        try {
            check(JvmtiEnvShield.hasRedefineCapability(probeEnv),
                    "probe JVMTI env must initially report can_redefine_classes");
            int disarmed = JvmtiEnvShield.suppressForeignRedefineEnvs();
            check(disarmed >= 1, "suppressForeignRedefineEnvs must disarm non-owned probe env");
            check(!JvmtiEnvShield.hasRedefineCapability(probeEnv),
                    "probe JVMTI env redefine bits must be cleared after suppress");
        } finally {
            JvmtiEnvShield.disposeProbeEnvForTest(probeEnv);
        }
    }

    private static void testParasiticAsmUpgrades() throws Throwable {
        byte[] raw = buildClockAndCatchProbeBytes();
        Class<?> upgradeCls = Class.forName("scorn.noc.launch.ParasiticTransformUpgrades");
        Method applyMethod = upgradeCls.getDeclaredMethod("apply", byte[].class);
        byte[] upgraded = (byte[]) applyMethod.invoke(null, (Object) raw);
        check(upgraded != null, "ParasiticTransformUpgrades.apply must transform try/catch and clocks");
        Class<?> ledgerCls = Class.forName("scorn.noc.launch.PatchLedger");
        Method validateMethod = ledgerCls.getDeclaredMethod(
                "validateSchema", byte[].class, byte[].class, String.class);
        boolean schemaOk = (boolean) validateMethod.invoke(
                null, raw, upgraded, "exotic/probe/ClockAndCatchProbe");
        check(schemaOk, "ParasiticTransformUpgrades must preserve class/field/method schema");

        MemClassLoader cl = new MemClassLoader();
        Class<?> transformedCls = cl.define("exotic.probe.ClockAndCatchProbe", upgraded);
        Method clock = transformedCls.getDeclaredMethod("clock");
        long t = (long) clock.invoke(null);
        check(t == 0L, "zeroed nanoTime/currentTimeMillis must return 0L");

        Method caught = transformedCls.getDeclaredMethod("caught");
        boolean threwUncaught = false;
        try {
            caught.invoke(null);
        } catch (InvocationTargetException e) {
            threwUncaught = e.getCause() instanceof IllegalStateException;
        }
        check(threwUncaught, "stripped try/catch handler must let IllegalStateException escape uncaught");
    }

    private static void testCleanListenerListShield() throws Throwable {
        DummyExoticEvent event = new DummyExoticEvent();
        ListenerList list = event.getListenerList();
        check(list.getClass() == ListenerList.class, "fresh event must start with raw ListenerList");

        AtomicInteger benignCount = new AtomicInteger();
        IEventListener benign = ev -> benignCount.incrementAndGet();

        MemClassLoader cl = new MemClassLoader();
        Class<?> rogueListenerCls = cl.define(
                "exotic.probe.disarm.RogueListener",
                buildSimpleListenerBytes("exotic/probe/disarm/RogueListener"));
        IEventListener rogue = (IEventListener) rogueListenerCls.getDeclaredConstructor().newInstance();

        list.register(0, EventPriority.NORMAL, benign);
        list.register(0, EventPriority.NORMAL, rogue);
        try {
            check(SingletonKlassShields.shieldListenerList(list),
                    "shieldListenerList must swap ListenerList oop _klass onto CleanListenerList");
            check(list instanceof SingletonKlassShields.CleanListenerList,
                    "ListenerList instance must now pass instanceof CleanListenerList");

            IEventListener[] rawOut = list.getListeners(0);
            check(containsListener(rawOut, benign) && containsListener(rawOut, rogue),
                    "before disarming, CleanListenerList must preserve both registered listeners, got="
                            + java.util.Arrays.toString(rawOut));

            StealthDisarmEngine.disarmEventBusAndMutePrefix("exotic.probe.disarm.");
            IEventListener[] filtered = list.getListeners(0);
            check(containsListener(filtered, benign) && !containsListener(filtered, rogue),
                    "after prefix disarm, CleanListenerList must filter out disarmed listener cleanly, got="
                            + java.util.Arrays.toString(filtered));
        } finally {
            list.unregister(0, benign);
            list.unregister(0, rogue);
        }
    }

    private static boolean containsListener(IEventListener[] arr, IEventListener target) {
        if (arr == null) {
            return false;
        }
        for (IEventListener l : arr) {
            if (l == target) {
                return true;
            }
        }
        return false;
    }

    private static void testPageGuardStrip() {
        long k32 = WinBase.GetModuleHandle("kernel32.dll");
        check(k32 != 0L, "kernel32.dll handle must be resolvable");
        long fnVirtualAlloc = WinBase.GetProcAddress(k32, "VirtualAlloc");
        long fnVirtualProtect = WinBase.GetProcAddress(k32, "VirtualProtect");
        long fnVirtualFree = WinBase.GetProcAddress(k32, "VirtualFree");
        check(fnVirtualAlloc != 0L && fnVirtualProtect != 0L && fnVirtualFree != 0L,
                "VirtualAlloc/VirtualProtect/VirtualFree exports must resolve");

        long page = JNI.invokePPP(0L, 4096L, 0x3000 /* MEM_COMMIT|MEM_RESERVE */,
                0x04 /* PAGE_READWRITE */, fnVirtualAlloc);
        check(page != 0L, "VirtualAlloc must allocate isolated 4KB test page");
        try {
            try (MemoryStack stack = MemoryStack.stackPush()) {
                var oldProt = stack.mallocInt(1);
                int ok = JNI.invokePPPI(page, 4096L, 0x104 /* PAGE_READWRITE | PAGE_GUARD */,
                        MemoryUtil.memAddress(oldProt), fnVirtualProtect);
                check(ok != 0, "VirtualProtect must arm PAGE_GUARD on isolated page");
            }
            check(PageGuardAndThreadShield.stripPageGuardIfPresent(page, 4096L),
                    "stripPageGuardIfPresent must detect and strip PAGE_GUARD");
            check(!PageGuardAndThreadShield.stripPageGuardIfPresent(page, 4096L),
                    "second stripPageGuardIfPresent must see clean page");
        } finally {
            JNI.invokePPI(page, 0L, 0x8000 /* MEM_RELEASE */, fnVirtualFree);
        }
    }

    private static void testCryoThreadThrottle() throws InterruptedException {
        CountDownLatch started = new CountDownLatch(1);
        AtomicBoolean stop = new AtomicBoolean(false);
        Thread worker = new Thread(() -> {
            started.countDown();
            while (!stop.get()) {
                Thread.onSpinWait();
            }
        }, "ExoticCryoTestWorker");
        worker.setDaemon(true);
        worker.setPriority(Thread.NORM_PRIORITY);
        worker.start();
        try {
            check(started.await(2, TimeUnit.SECONDS), "cryo test worker must start");
            check(PageGuardAndThreadShield.throttleRogueJavaThread(worker),
                    "throttleRogueJavaThread must throttle live non-system worker thread");
            check(worker.getPriority() == Thread.MIN_PRIORITY,
                    "throttled worker thread priority must be lowered to MIN_PRIORITY");
        } finally {
            stop.set(true);
            worker.join(2000L);
        }
    }

    private static void testCallSiteMoleProbeEscalation() throws Throwable {
        MethodHandle origin = MethodHandles.constant(int.class, 99);
        MutableCallSite site = new MutableCallSite(origin);
        check(CallSiteSurgery.neuterCallSiteWithProbe(site),
                "neuterCallSiteWithProbe must install mole-probe folding handle");

        MemClassLoader cl = new MemClassLoader();
        Class<?> moleCallerCls = cl.define("exotic.probe.MoleCaller", buildMoleCallerBytes());
        Method trigger = moleCallerCls.getDeclaredMethod("trigger", MethodHandle.class);

        int hitsBefore = CallSiteSurgery.moleHitCount();
        int escBefore = CallSiteSurgery.moleEscalationCount();
        int result = (int) trigger.invoke(null, site.dynamicInvoker());
        check(result == 0, "mole-probed CallSite must still neutralize return value to 0");
        check(CallSiteSurgery.moleHitCount() == hitsBefore + 1,
                "invoking mole-probed CallSite must increment MOLE_HITS");
        check(CallSiteSurgery.moleEscalationCount() > escBefore,
                "mole probe StackWalker must escalate non-system caller");
        check("exotic.probe.MoleCaller".equals(CallSiteSurgery.lastMoleCaller()),
                "mole probe must record exact external caller class name");
    }

    private static byte[] buildPingCalleeBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "exotic/probe/TestCallee", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "ping", "()I", null, null);
        mv.visitCode();
        mv.visitIntInsn(Opcodes.BIPUSH, 7);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(1, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildPingCallerBytes(String calleeInternal) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "exotic/probe/TestCaller", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "callPing", "()I", null, null);
        mv.visitCode();
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, calleeInternal, "ping", "()I", false);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(1, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildClockAndCatchProbeBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "exotic/probe/ClockAndCatchProbe", null, "java/lang/Object", null);

        MethodVisitor mvClock = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "clock", "()J", null, null);
        mvClock.visitCode();
        mvClock.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "nanoTime", "()J", false);
        mvClock.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "currentTimeMillis", "()J", false);
        mvClock.visitInsn(Opcodes.LOR);
        mvClock.visitInsn(Opcodes.LRETURN);
        mvClock.visitMaxs(4, 0);
        mvClock.visitEnd();

        MethodVisitor mvCaught = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "caught", "()I", null, null);
        mvCaught.visitCode();
        Label lTryStart = new Label();
        Label lTryEnd = new Label();
        Label lCatch = new Label();
        mvCaught.visitTryCatchBlock(lTryStart, lTryEnd, lCatch, "java/lang/IllegalStateException");
        mvCaught.visitLabel(lTryStart);
        mvCaught.visitTypeInsn(Opcodes.NEW, "java/lang/IllegalStateException");
        mvCaught.visitInsn(Opcodes.DUP);
        mvCaught.visitLdcInsn("trap");
        mvCaught.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/IllegalStateException", "<init>", "(Ljava/lang/String;)V", false);
        mvCaught.visitInsn(Opcodes.ATHROW);
        mvCaught.visitLabel(lTryEnd);
        mvCaught.visitLabel(lCatch);
        mvCaught.visitInsn(Opcodes.POP);
        mvCaught.visitIntInsn(Opcodes.BIPUSH, 42);
        mvCaught.visitInsn(Opcodes.IRETURN);
        mvCaught.visitMaxs(3, 1);
        mvCaught.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildSimpleListenerBytes(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object",
                new String[]{"net/minecraftforge/eventbus/api/IEventListener"});
        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(1, 1);
        init.visitEnd();

        MethodVisitor invoke = cw.visitMethod(Opcodes.ACC_PUBLIC, "invoke",
                "(Lnet/minecraftforge/eventbus/api/Event;)V", null, null);
        invoke.visitCode();
        invoke.visitInsn(Opcodes.RETURN);
        invoke.visitMaxs(0, 2);
        invoke.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildMoleCallerBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "exotic/probe/MoleCaller", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "trigger", "(Ljava/lang/invoke/MethodHandle;)I", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandle", "invokeExact", "()I", false);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static final class DummyJnaPointer {
        @SuppressWarnings("unused")
        long peer;

        DummyJnaPointer(long peer) {
            this.peer = peer;
        }
    }

    private static void testSyscallSlabIndirectAndSelfHeal() {
        check(StandardNativeShield.isIndirectStubActive(),
                "StandardNativeShield must locate verified ntdll transition and arm indirect stubs");
        check(StandardNativeShield.tamperSyscallSlabForTest(),
                "tamperSyscallSlabForTest must simulate external modification of slab header");
        check(StandardNativeShield.verifyOrHealSyscallSlab(),
                "verifyOrHealSyscallSlab must detect tampered slab and rebuild it atomically");
        check(CombatHooks.observed("standard.syscall_slab_healed"),
                "verifyOrHealSyscallSlab must mark standard.syscall_slab_healed");
        check(StandardNativeShield.isIndirectStubActive(),
                "healed syscall slab must remain in indirect transition mode");

        long k32 = WinBase.GetModuleHandle("kernel32.dll");
        long fnGetTickCount64 = WinBase.GetProcAddress(k32, "GetTickCount64");
        check(fnGetTickCount64 != 0L && StandardNativeShield.isReadableRange(fnGetTickCount64, 4L, false),
                "rebuilt syscall slab must continue answering memory queries");
    }

    private static void testJnaPointerFunctionGuardWeaving() throws Throwable {
        byte[] raw = buildJnaPointerCallerBytes();
        Class<?> transformerCls = Class.forName("scorn.noc.launch.NocTransformer");
        Method sanitizeMethod = transformerCls.getDeclaredMethod("sanitizeLoadedBytes", byte[].class);
        sanitizeMethod.setAccessible(true);
        byte[] transformed = (byte[]) sanitizeMethod.invoke(null, (Object) raw);
        check(transformed != null, "NocTransformer.sanitizeLoadedBytes must instrument JNA pointer callers");

        ClassNode node = new ClassNode();
        new ClassReader(transformed).accept(node, 0);
        int guardCalls = 0;
        for (MethodNode m : node.methods) {
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof MethodInsnNode call
                        && call.getOpcode() == Opcodes.INVOKESTATIC
                        && "scorn/noc/CombatHooks".equals(call.owner)
                        && "guardJnaPointerFunction".equals(call.name)
                        && "(Ljava/lang/Object;)V".equals(call.desc)) {
                    guardCalls++;
                }
            }
        }
        check(guardCalls == 2,
                "both Function.getFunction(Pointer) overloads must weave guardJnaPointerFunction, got=" + guardCalls);

        long k32 = WinBase.GetModuleHandle("kernel32.dll");
        long fnVirtualAlloc = WinBase.GetProcAddress(k32, "VirtualAlloc");
        long fnVirtualProtect = WinBase.GetProcAddress(k32, "VirtualProtect");
        long fnVirtualFree = WinBase.GetProcAddress(k32, "VirtualFree");
        long fnGetTickCount64 = WinBase.GetProcAddress(k32, "GetTickCount64");
        check(fnVirtualAlloc != 0L && fnVirtualProtect != 0L && fnVirtualFree != 0L && fnGetTickCount64 != 0L,
                "kernel32 exports must resolve for JNA pointer guard test");

        // Benign MEM_IMAGE address and zero pointer must remain permitted.
        CombatHooks.guardJnaPointerFunction(new DummyJnaPointer(0L));
        CombatHooks.guardJnaPointerFunction(new DummyJnaPointer(fnGetTickCount64));

        long execPage = JNI.invokePPP(0L, 4096L, 0x3000 /* MEM_COMMIT|MEM_RESERVE */,
                0x04 /* PAGE_READWRITE */, fnVirtualAlloc);
        check(execPage != 0L, "VirtualAlloc must allocate private page for JNA pointer guard test");
        try {
            try (MemoryStack stack = MemoryStack.stackPush()) {
                var oldProt = stack.mallocInt(1);
                int ok = JNI.invokePPPI(execPage, 4096L, 0x20 /* PAGE_EXECUTE_READ */,
                        MemoryUtil.memAddress(oldProt), fnVirtualProtect);
                check(ok != 0, "VirtualProtect must mark private test page PAGE_EXECUTE_READ");
            }
            boolean blocked = false;
            try {
                CombatHooks.guardJnaPointerFunction(new DummyJnaPointer(execPage));
            } catch (SecurityException expected) {
                blocked = true;
            }
            check(blocked, "guardJnaPointerFunction must reject MEM_PRIVATE executable pointer");
            check(CombatHooks.observed("stealth.jna_private_exec_blocked"),
                    "guardJnaPointerFunction must mark stealth.jna_private_exec_blocked");
        } finally {
            JNI.invokePPI(execPage, 0L, 0x8000 /* MEM_RELEASE */, fnVirtualFree);
        }
    }

    private static byte[] buildJnaPointerCallerBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "exotic/probe/JnaPtrCaller", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "lookup", "(Lcom/sun/jna/Pointer;I)Ljava/lang/Object;", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "com/sun/jna/Function", "getFunction",
                "(Lcom/sun/jna/Pointer;)Lcom/sun/jna/Function;", false);
        mv.visitInsn(Opcodes.POP);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitVarInsn(Opcodes.ILOAD, 1);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "com/sun/jna/Function", "getFunction",
                "(Lcom/sun/jna/Pointer;I)Lcom/sun/jna/Function;", false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(2, 2);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildRedefineInstanceofProbeBytes(boolean withLeadingNop) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "exotic/redefprobe/RedefineInstanceofProbe", null,
                "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "checkProbe", "(Ljava/lang/Object;)Z", null, null);
        mv.visitCode();
        if (withLeadingNop) {
            mv.visitInsn(Opcodes.NOP);
        }
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitTypeInsn(Opcodes.INSTANCEOF, "java/lang/String");
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void testSelfMethodBaselineSurvivesJvmtiRetransform() throws Throwable {
        byte[] v1 = buildRedefineInstanceofProbeBytes(false);
        byte[] v2 = buildRedefineInstanceofProbeBytes(true);
        MemClassLoader cl = new MemClassLoader();
        Class<?> probeCls = cl.define("exotic.redefprobe.RedefineInstanceofProbe", v1);
        Method checkProbe = probeCls.getDeclaredMethod("checkProbe", Object.class);
        check((boolean) checkProbe.invoke(null, "ok")
                        && !(boolean) checkProbe.invoke(null, Integer.valueOf(1)),
                "RedefineInstanceofProbe initial behavior must match");
        check(MetaspaceSurgery.snapshotProtectedMethod(
                        probeCls, "checkProbe", "(Ljava/lang/Object;)Z"),
                "snapshotProtectedMethod must baseline RedefineInstanceofProbe.checkProbe");

        Instrumentation inst = StandardNativeShield.synthesizeInProcessInstrumentation();
        check(inst != null && inst.isRedefineClassesSupported(),
                "Channel 4 Instrumentation must support redefineClasses for JVMTI test");

        try {
            inst.redefineClasses(new ClassDefinition(probeCls, v2));
            inst.redefineClasses(new ClassDefinition(probeCls, v1));

            MetaspaceSurgery.auditAndHealProtectedMethods(true);
            check(CombatHooks.observed("standard.self_redefine_baseline_refreshed"),
                    "auditAndHealProtectedMethods must refresh baseline across JVMTI redefine");

            MetaspaceSurgery.auditAndHealProtectedMethods(true);
            for (int i = 0; i < 32; i++) {
                check((boolean) checkProbe.invoke(null, "still-safe"),
                        "post-redefine instanceof String must succeed cleanly");
                check(!(boolean) checkProbe.invoke(null, Integer.valueOf(i)),
                        "post-redefine instanceof non-String must return false cleanly");
            }
        } finally {
            MetaspaceSurgery.removeProtectedMethodForTest(
                    probeCls, "checkProbe", "(Ljava/lang/Object;)Z");
        }
    }

    private static byte[] buildSilentFallbackTargetBytes() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "exotic/redefprobe/SilentFallbackTarget", null,
                "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "work", "()V", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.NOP);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "exotic/redefprobe/TargetCallee", "ping", "()V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void testRetransformSilentFailureFallsBackToRedefineAndChannel4() throws Throwable {
        byte[] raw = buildSilentFallbackTargetBytes();
        String resourceName = "exotic/redefprobe/SilentFallbackTarget.class";
        ClassLoader backingCl = new ClassLoader(StandardPureJavaTestExotic.class.getClassLoader()) {
            @Override
            public java.io.InputStream getResourceAsStream(String name) {
                if (resourceName.equals(name)) {
                    return new java.io.ByteArrayInputStream(raw);
                }
                return super.getResourceAsStream(name);
            }

            Class<?> defineTarget() {
                return defineClass("exotic.redefprobe.SilentFallbackTarget", raw, 0, raw.length);
            }
        };
        Method defineTargetM = backingCl.getClass().getDeclaredMethod("defineTarget");
        defineTargetM.setAccessible(true);
        Class<?> targetCls = (Class<?>) defineTargetM.invoke(backingCl);

        AtomicInteger redefineCalls = new AtomicInteger();
        java.util.List<byte[]> redefinedBytes = new java.util.ArrayList<>();
        Instrumentation silentRetransformProxy = (Instrumentation) java.lang.reflect.Proxy.newProxyInstance(
                Instrumentation.class.getClassLoader(),
                new Class<?>[]{Instrumentation.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "isRetransformClassesSupported", "isRedefineClassesSupported",
                                "isModifiableClass", "removeTransformer" -> {
                            return Boolean.TRUE;
                        }
                        case "addTransformer", "retransformClasses" -> {
                            return null;
                        }
                        case "redefineClasses" -> {
                            redefineCalls.incrementAndGet();
                            ClassDefinition[] defs = (ClassDefinition[]) args[0];
                            for (ClassDefinition def : defs) {
                                redefinedBytes.add(def.getDefinitionClassFile());
                            }
                            return null;
                        }
                        default -> {
                            return null;
                        }
                    }
                });

        Class<?> pluginCls = Class.forName("scorn.noc.launch.NocStandardPlugin", false,
                StandardPureJavaTestExotic.class.getClassLoader());
        Method handleOp = pluginCls.getDeclaredMethod("handleStandardRuntimeOp",
                Instrumentation.class, Object[].class);
        check(StandardHotSpotProber.forceAccessible(handleOp),
                "must open NocStandardPlugin.handleStandardRuntimeOp for fallback test");

        int op1 = (int) handleOp.invoke(null, silentRetransformProxy,
                new Object[]{1, targetCls, "work", "()V"});
        check(op1 == 1 && redefineCalls.get() == 1 && redefinedBytes.size() == 1,
                "silent retransform op=1 failure must fall back to redefineClasses");

        int op6 = (int) handleOp.invoke(null, silentRetransformProxy,
                new Object[]{6, targetCls, "exotic/redefprobe/TargetCallee", "ping", "()V"});
        check(op6 == 1 && redefineCalls.get() == 2 && redefinedBytes.size() == 2,
                "silent retransform op=6 failure must fall back to redefineClasses");

        var prevCarrier = NativeBridge.swapStandardRuntimeOpsForTest(args -> {
            int op = (Integer) args[0];
            if (op == 5) {
                return 0;
            }
            if (op == 2 && args.length >= 3 && args[2] instanceof Instrumentation ch4
                    && ch4.isRedefineClassesSupported()) {
                return 1;
            }
            return 0;
        }, null);
        try {
            check(!NativeBridge.verifyRetransformCanary(),
                    "verifyRetransformCanary must return false when mock op=5 stays 0");
            check(CombatHooks.observed("stealth.retransform_canary_failed"),
                    "failed canary mock must mark stealth.retransform_canary_failed");
            int ch4Healed = NativeBridge.healStandardCoreClassesViaChannel4(targetCls);
            check(ch4Healed == 1,
                    "healStandardCoreClassesViaChannel4 must pass Channel 4 Instrumentation in op=2 args[2]");
        } finally {
            NativeBridge.swapStandardRuntimeOpsForTest(null, prevCarrier);
        }
    }
}
