package scorn.noc.launch;

final class NativeEndpoint {
    private NativeEndpoint() {}

    static native boolean retire(Object object);
    static native boolean isRetired(Object object);
    static native long status();
    static native boolean forceEntityRemoved(Object entity, Object discardedReason, Object nullCallback);
    static native int detachSlotsNative(Object byIdMap, Object byUuidMap, Object tickActiveMap,
            Object chunkEntityMap, Object sectionAllList, Object sectionByClassMap,
            Object targetEntity, int entityId, Object entityUuid);
    static native boolean installKernel(ClassLoader loader, byte[] bytes);
    static native int sweepHeapRefs(Object target, Object excludedRoots);
    static native int neutralizeTarget(Object target, Class<?> stubTemplateCls, int modeFlags);
    static native long repairHolderNative(Object player, Object expectedEntityData,
            long expectedKlassesPacked, float minHealth);
    static native int setOverlayState(int flags);
    static native Object bridgeInspect(int op, Object a, Object b, Object c, long d, long e);
    static native long bridgeOperate(int op, Object a, Object b, Object c, long d, long e);

    // The exact bytecode is also checked through JVMTI, independently of this return value.
    static int bodyProbe(int challenge) {
        return challenge ^ 0x2173;
    }
}
