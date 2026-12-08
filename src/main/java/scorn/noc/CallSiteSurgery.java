package scorn.noc;

import java.lang.invoke.CallSite;
import java.lang.invoke.ConstantCallSite;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.invoke.MutableCallSite;
import java.lang.invoke.VolatileCallSite;
import java.lang.StackWalker;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Targeted {@code invokedynamic} / {@link CallSite} / {@link MethodHandle} neutering helper.
 *
 * <p>Replaces CallSite targets and stored MethodHandle callbacks belonging to hostile classes
 * or controller instances with signature-matched {@link MethodHandles#empty(MethodType)} stubs
 * (or folding mole-probe traps that capture and escalate live callers via {@link StackWalker})
 * and triggers HotSpot CallSite dependency nmethod invalidation via
 * {@code MethodHandleNatives.setCallSiteTargetNormal}.
 */
final class CallSiteSurgery {
    private static volatile boolean nativesLookupDone;
    private static volatile MethodHandle mhSetCallSiteTargetNormal;
    private static volatile MethodHandle mhSetCallSiteTargetVolatile;
    private static volatile long callSiteTargetOffset = -1L;
    private static volatile MethodHandle mhMoleProbeVoid;
    private static final AtomicInteger MOLE_HITS = new AtomicInteger();
    private static final AtomicInteger MOLE_ESCALATIONS = new AtomicInteger();
    private static volatile String lastMoleCaller;
    private static final Set<Class<?>> ESCALATED_MOLE_CLASSES =
            Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<>());

    private CallSiteSurgery() {}

    private static void ensureCallSiteNatives() {
        if (nativesLookupDone) {
            return;
        }
        synchronized (CallSiteSurgery.class) {
            if (nativesLookupDone) {
                return;
            }
            StealthReflection.ensureUnsafe();
            MethodHandles.Lookup trusted = StealthReflection.cachedImplLookup;
            if (trusted != null) {
                try {
                    Class<?> mhnCls = Class.forName("java.lang.invoke.MethodHandleNatives");
                    MethodType sig = MethodType.methodType(void.class, CallSite.class, MethodHandle.class);
                    try {
                        mhSetCallSiteTargetNormal = trusted.findStatic(mhnCls, "setCallSiteTargetNormal", sig);
                    } catch (Throwable ignored) {
                    }
                    try {
                        mhSetCallSiteTargetVolatile = trusted.findStatic(mhnCls, "setCallSiteTargetVolatile", sig);
                    } catch (Throwable ignored) {
                    }
                } catch (Throwable ignored) {
                }
            }
            try {
                Field tf = CallSite.class.getDeclaredField("target");
                callSiteTargetOffset = StealthReflection.objectFieldOffset(tf);
            } catch (Throwable ignored) {
            }
            nativesLookupDone = true;
        }
    }

    static boolean neuterCallSite(CallSite site) {
        if (site == null) {
            return false;
        }
        ensureCallSiteNatives();
        MethodType type;
        try {
            type = site.type();
        } catch (Throwable ignored) {
            return false;
        }
        if (type == null) {
            return false;
        }
        MethodHandle empty;
        try {
            empty = MethodHandles.empty(type);
        } catch (Throwable ignored) {
            return false;
        }
        return installTarget(site, empty);
    }

    static boolean neuterCallSiteWithProbe(CallSite site) {
        if (site == null) {
            return false;
        }
        ensureCallSiteNatives();
        MethodType type;
        try {
            type = site.type();
        } catch (Throwable ignored) {
            return false;
        }
        if (type == null) {
            return false;
        }
        MethodHandle target = buildMoleProbeTarget(type);
        if (target == null) {
            return neuterCallSite(site);
        }
        if (installTarget(site, target)) {
            CombatHooks.mark("stealth.callsite_mole_armed");
            return true;
        }
        return false;
    }

    private static MethodHandle buildMoleProbeTarget(MethodType type) {
        try {
            MethodHandle empty = MethodHandles.empty(type);
            MethodHandle probe = mhMoleProbeVoid;
            if (probe == null) {
                probe = MethodHandles.lookup().findStatic(
                        CallSiteSurgery.class,
                        "onMoleProbeTriggered",
                        MethodType.methodType(void.class));
                mhMoleProbeVoid = probe;
            }
            return MethodHandles.foldArguments(empty, probe);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void onMoleProbeTriggered() {
        int hits = MOLE_HITS.incrementAndGet();
        CombatHooks.mark("stealth.callsite_mole_triggered");
        if (hits > 32 && (hits & 63) != 0) {
            return;
        }
        try {
            StackWalker.StackFrame targetFrame = StackWalker
                    .getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE)
                    .walk(stream -> stream.limit(12)
                            .filter(frame -> isExternalMoleFrame(frame.getDeclaringClass()))
                            .findFirst()
                            .orElse(null));
            if (targetFrame == null) {
                return;
            }
            Class<?> cls = targetFrame.getDeclaringClass();
            lastMoleCaller = cls.getName();
            MOLE_ESCALATIONS.incrementAndGet();
            CombatHooks.mark("stealth.callsite_mole_escalated");
            if (ESCALATED_MOLE_CLASSES.size() < 256 && ESCALATED_MOLE_CLASSES.add(cls)) {
                StealthDisarmEngine.disarmEventBusAndMutePrefix(cls);
                if (MetaspaceSurgery.isReady()) {
                    String methodName = targetFrame.getMethodName();
                    String methodDesc = targetFrame.getMethodType() != null
                            ? targetFrame.getMethodType().toMethodDescriptorString()
                            : null;
                    if (methodName != null && !methodName.isEmpty()
                            && !"<init>".equals(methodName)
                            && !"<clinit>".equals(methodName)) {
                        ConstantPoolCacheSurgery.banishMethodFromJit(cls, methodName, methodDesc);
                        MetaspaceSurgery.stubMethod(cls, methodName, methodDesc, false);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean isExternalMoleFrame(Class<?> cls) {
        if (cls == null || cls == CallSiteSurgery.class) {
            return false;
        }
        String name = cls.getName();
        return !name.startsWith("scorn.noc.")
                && !StealthReflection.isSystemOrEnginePackage(name)
                && !StealthReflection.isGenuineNocturneClass(cls);
    }

    static int moleHitCount() {
        return MOLE_HITS.get();
    }

    static int moleEscalationCount() {
        return MOLE_ESCALATIONS.get();
    }

    static String lastMoleCaller() {
        return lastMoleCaller;
    }

    private static boolean installTarget(CallSite site, MethodHandle target) {
        if (site == null || target == null) {
            return false;
        }
        if (site instanceof MutableCallSite mcs) {
            try {
                mcs.setTarget(target);
                MutableCallSite.syncAll(new MutableCallSite[]{mcs});
                if (confirmNeutered(site, target)) {
                    return true;
                }
            } catch (Throwable ignored) {
            }
        }
        if (site instanceof VolatileCallSite vcs) {
            try {
                vcs.setTarget(target);
                if (confirmNeutered(site, target)) {
                    return true;
                }
            } catch (Throwable ignored) {
            }
        }
        if (site instanceof ConstantCallSite || mhSetCallSiteTargetNormal != null) {
            // Note: HotSpot does not register CallSiteContext dependencies for ConstantCallSite,
            // so already-JIT-inlined indy callers rely on retransform/Metaspace surgery alongside this write.
            MethodHandle setter = (site instanceof VolatileCallSite && mhSetCallSiteTargetVolatile != null)
                    ? mhSetCallSiteTargetVolatile
                    : mhSetCallSiteTargetNormal;
            if (setter != null) {
                try {
                    setter.invokeExact(site, target);
                    if (confirmNeutered(site, target)) {
                        return true;
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        if (callSiteTargetOffset > 0L && StealthReflection.mhPutObject != null && StealthReflection.unsafeInstance != null) {
            try {
                StealthReflection.mhPutObject.invoke(
                        StealthReflection.unsafeInstance, site, callSiteTargetOffset, target);
                if (confirmNeutered(site, target)) {
                    return true;
                }
            } catch (Throwable ignored) {
            }
        }
        return false;
    }

    private static boolean confirmNeutered(CallSite site, MethodHandle expected) {
        if (verifyTargetReplaced(site, expected)) {
            CombatHooks.mark("stealth.callsite_neutered");
            return true;
        }
        return false;
    }

    static boolean verifyTargetReplaced(CallSite site, MethodHandle expected) {
        if (site == null || expected == null) {
            return false;
        }
        try {
            return site.getTarget() == expected;
        } catch (Throwable ignored) {
        }
        if (callSiteTargetOffset > 0L && StealthReflection.mhGetObject != null
                && StealthReflection.unsafeInstance != null) {
            try {
                return StealthReflection.mhGetObject.invoke(
                        StealthReflection.unsafeInstance, site, callSiteTargetOffset) == expected;
            } catch (Throwable ignored) {
            }
        }
        return false;
    }

    static int neuterClassCallSites(Class<?> hostileCls) {
        if (hostileCls == null || StealthReflection.isSystemOrEnginePackage(hostileCls.getName())
                || !StealthReflection.ensureUnsafe()
                || StealthReflection.mhStaticFieldBase == null
                || StealthReflection.mhStaticFieldOffset == null
                || StealthReflection.mhGetObject == null) {
            return 0;
        }
        int count = 0;
        String anchorPrefix = StealthReflection.modPackagePrefix(hostileCls.getName());
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Class<?> cur = hostileCls; cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEnginePackage(cur.getName()); cur = cur.getSuperclass()) {
            for (Field f : StealthReflection.declaredFieldsRaw(cur)) {
                if (!Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                    continue;
                }
                try {
                    Object base = StealthReflection.mhStaticFieldBase.invoke(StealthReflection.unsafeInstance, f);
                    long off = (long) StealthReflection.mhStaticFieldOffset.invoke(
                            StealthReflection.unsafeInstance, f);
                    if (base == null || off <= 0L) {
                        continue;
                    }
                    Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, base, off);
                    if (val instanceof CallSite cs) {
                        if (neuterCallSiteWithProbe(cs)) {
                            count++;
                        }
                    } else if (val instanceof MethodHandle mh && StealthReflection.mhPutObject != null) {
                        MethodHandle empty = MethodHandles.empty(mh.type());
                        StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, base, off, empty);
                        CombatHooks.mark("stealth.callsite_neutered");
                        count++;
                    } else if (val != null && visited.add(val)
                            && StealthReflection.belongsToSameMod(val.getClass(), hostileCls, anchorPrefix)) {
                        count += scanObjectCallSites(val, hostileCls, anchorPrefix, visited, 1);
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        return count;
    }

    static int neuterObjectCallSites(Object obj) {
        if (obj == null || !StealthReflection.ensureUnsafe() || StealthReflection.mhGetObject == null) {
            return 0;
        }
        Class<?> anchorCls = obj.getClass();
        String clsName = anchorCls.getName();
        if (StealthReflection.isSystemOrEnginePackage(clsName)) {
            return 0;
        }
        String anchorPrefix = StealthReflection.modPackagePrefix(clsName);
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        visited.add(obj);
        return scanObjectCallSites(obj, anchorCls, anchorPrefix, visited, 0);
    }

    private static int scanObjectCallSites(
            Object owner, Class<?> anchorCls, String anchorPrefix, Set<Object> visited, int depth) {
        if (owner == null || depth > 1 || StealthReflection.mhGetObject == null) {
            return 0;
        }
        int count = 0;
        for (Class<?> cur = owner.getClass(); cur != null && cur != Object.class
                && !StealthReflection.isSystemOrEnginePackage(cur.getName()); cur = cur.getSuperclass()) {
            for (Field f : StealthReflection.declaredFieldsRaw(cur)) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) {
                    continue;
                }
                long off = StealthReflection.objectFieldOffset(f);
                if (off <= 0L) {
                    continue;
                }
                try {
                    Object val = StealthReflection.mhGetObject.invoke(StealthReflection.unsafeInstance, owner, off);
                    if (val instanceof CallSite cs) {
                        if (neuterCallSiteWithProbe(cs)) {
                            count++;
                        }
                    } else if (val instanceof MethodHandle mh && StealthReflection.mhPutObject != null) {
                        MethodHandle empty = MethodHandles.empty(mh.type());
                        StealthReflection.mhPutObject.invoke(StealthReflection.unsafeInstance, owner, off, empty);
                        CombatHooks.mark("stealth.callsite_neutered");
                        count++;
                    } else if (depth == 0 && val != null && !val.getClass().isArray() && visited.add(val)
                            && StealthReflection.belongsToSameMod(val.getClass(), anchorCls, anchorPrefix)) {
                        count += scanObjectCallSites(val, anchorCls, anchorPrefix, visited, 1);
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        return count;
    }
}
