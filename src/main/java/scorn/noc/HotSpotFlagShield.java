package scorn.noc;

import java.lang.reflect.Field;
import sun.misc.Unsafe;

/**
 * Runtime HotSpot {@code JVMFlag} surgical editor and {@link NullPointerException} extended-message defuser.
 *
 * <p>Disables {@code -XX:+ShowCodeDetailsInExceptionMessages} at runtime via {@code gHotSpotVMStructs}
 * without altering JVM startup arguments, and clears {@code NullPointerException.extendedMessageState}
 * before error formatters call {@code getMessage()} so corrupted {@code ConstMethod}/{@code ConstantPool}
 * frames cannot crash {@code jvm.dll!BytecodeUtils::get_NPE_message_at}.
 */
final class HotSpotFlagShield {
    private static final Unsafe UNSAFE = StandardNativeShield.sharedUnsafe();
    private static final Object INIT_LOCK = new Object();

    private static volatile boolean initialized;
    private static volatile boolean flagsReady;
    private static volatile boolean npeDetailsDisabled;

    private static long flagsArrayAddr = 0L;
    private static int numFlags = 0;
    private static long sizeofJvmFlag = -1L;
    private static long offFlagName = -1L;
    private static long offFlagAddr = -1L;

    private static volatile boolean npeOffsetResolved;
    private static volatile long offNpeExtendedMessageState = -1L;

    private HotSpotFlagShield() {}

    static boolean isFlagsReady() {
        ensureInitialized();
        return flagsReady;
    }

    static String status() {
        ensureInitialized();
        long addr = findFlagValueAddr("ShowCodeDetailsInExceptionMessages");
        String first = "";
        int reachable = 0;
        if (flagsReady) {
            int limit = Math.min(numFlags, 4096);
            for (int i = 0; i < limit; i++) {
                long entry = flagsArrayAddr + (long) i * sizeofJvmFlag;
                if (!StandardNativeShield.isMemoryAccessible(entry + offFlagName, 8L, false)) {
                    break;
                }
                reachable++;
                if (i == 0) {
                    first = String.valueOf(MetaspaceSurgery.readCString(UNSAFE.getLong(entry + offFlagName)));
                }
            }
        }
        return "ready=" + flagsReady
                + ",arr=0x" + Long.toHexString(flagsArrayAddr)
                + ",num=" + numFlags
                + ",reach=" + reachable
                + ",first=" + first
                + ",sizeof=" + sizeofJvmFlag
                + ",offName=" + offFlagName
                + ",offAddr=" + offFlagAddr
                + ",showAddr=0x" + Long.toHexString(addr)
                + ",cur=" + readBoolFlag("ShowCodeDetailsInExceptionMessages")
                + ",npeDisabled=" + npeDetailsDisabled;
    }

    private static void ensureInitialized() {
        if (initialized) {
            return;
        }
        synchronized (INIT_LOCK) {
            if (initialized) {
                return;
            }
            try {
                flagsReady = probeJvmFlagsLayout();
            } catch (Throwable ignored) {
                flagsReady = false;
            } finally {
                initialized = true;
            }
        }
    }

    private static boolean probeJvmFlagsLayout() {
        if (UNSAFE == null || !StandardNativeShield.isWindows64() || !MetaspaceSurgery.ensureInitialized()) {
            return false;
        }
        long pStructs = MetaspaceSurgery.readExportGlobalPtr("gHotSpotVMStructs");
        long pTypes = MetaspaceSurgery.readExportGlobalPtr("gHotSpotVMTypes");
        if (pStructs == 0L || pTypes == 0L) {
            return false;
        }
        int sTypeNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryTypeNameOffset");
        int sFieldNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryFieldNameOffset");
        int sIsStaticOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryIsStaticOffset");
        int sOffsetOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryOffsetOffset");
        int sAddrOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryAddressOffset");
        int sStride = MetaspaceSurgery.readExportSmallInt("gHotSpotVMStructEntryArrayStride");
        int tTypeNameOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMTypeEntryTypeNameOffset");
        int tSizeOff = MetaspaceSurgery.readExportSmallInt("gHotSpotVMTypeEntrySizeOffset");
        int tStride = MetaspaceSurgery.readExportSmallInt("gHotSpotVMTypeEntryArrayStride");
        if (sTypeNameOff < 0 || sFieldNameOff < 0 || sIsStaticOff < 0 || sOffsetOff < 0
                || sAddrOff < 0 || sStride <= 0 || tTypeNameOff < 0 || tSizeOff < 0 || tStride <= 0) {
            return false;
        }

        long flagsPtrGlobal = 0L;
        long numFlagsAddr = 0L;
        for (int i = 0; i < 16384; i++) {
            long entry = pStructs + (long) i * sStride;
            if (!StandardNativeShield.isMemoryAccessible(entry, sStride, false)) {
                break;
            }
            long fieldNamePtr = UNSAFE.getLong(entry + sFieldNameOff);
            if (fieldNamePtr == 0L) {
                break;
            }
            long typeNamePtr = UNSAFE.getLong(entry + sTypeNameOff);
            String typeName = MetaspaceSurgery.readCString(typeNamePtr);
            String fieldName = MetaspaceSurgery.readCString(fieldNamePtr);
            if (!"JVMFlag".equals(typeName) || fieldName == null) {
                continue;
            }
            boolean isStatic = UNSAFE.getInt(entry + sIsStaticOff) != 0;
            long val = isStatic ? UNSAFE.getLong(entry + sAddrOff) : UNSAFE.getLong(entry + sOffsetOff);
            if (isStatic) {
                if ("flags".equals(fieldName)) {
                    flagsPtrGlobal = val;
                } else if ("numFlags".equals(fieldName)) {
                    numFlagsAddr = val;
                }
            } else {
                if ("_name".equals(fieldName)) {
                    offFlagName = val;
                } else if ("_addr".equals(fieldName)) {
                    offFlagAddr = val;
                }
            }
        }
        for (int i = 0; i < 8192; i++) {
            long entry = pTypes + (long) i * tStride;
            if (!StandardNativeShield.isMemoryAccessible(entry, tStride, false)) {
                break;
            }
            long typeNamePtr = UNSAFE.getLong(entry + tTypeNameOff);
            if (typeNamePtr == 0L) {
                break;
            }
            if ("JVMFlag".equals(MetaspaceSurgery.readCString(typeNamePtr))) {
                sizeofJvmFlag = UNSAFE.getLong(entry + tSizeOff);
                break;
            }
        }
        if (flagsPtrGlobal == 0L || numFlagsAddr == 0L || sizeofJvmFlag <= 0L
                || offFlagName < 0L || offFlagAddr < 0L) {
            return false;
        }
        if (!StandardNativeShield.isMemoryAccessible(flagsPtrGlobal, 8L, false)
                || !StandardNativeShield.isMemoryAccessible(numFlagsAddr, 4L, false)) {
            return false;
        }
        long arr = UNSAFE.getLong(flagsPtrGlobal);
        int count = UNSAFE.getInt(numFlagsAddr);
        if (arr == 0L || count <= 0 || count > 8192
                || !StandardNativeShield.isMemoryAccessible(arr, sizeofJvmFlag, false)) {
            return false;
        }
        flagsArrayAddr = arr;
        numFlags = count;
        return true;
    }

    static long findFlagValueAddr(String flagName) {
        if (flagName == null || flagName.isEmpty() || !isFlagsReady()) {
            return 0L;
        }
        int limit = Math.min(numFlags, 4096);
        for (int i = 0; i < limit; i++) {
            long entry = flagsArrayAddr + (long) i * sizeofJvmFlag;
            if (!StandardNativeShield.isMemoryAccessible(entry + offFlagName, 8L, false)
                    || !StandardNativeShield.isMemoryAccessible(entry + offFlagAddr, 8L, false)) {
                break;
            }
            long namePtr = UNSAFE.getLong(entry + offFlagName);
            if (namePtr == 0L) {
                continue;
            }
            String name = MetaspaceSurgery.readCString(namePtr);
            if (flagName.equals(name)) {
                long addr = UNSAFE.getLong(entry + offFlagAddr);
                return addr != 0L && StandardNativeShield.isMemoryAccessible(addr, 1L, false) ? addr : 0L;
            }
        }
        return 0L;
    }

    static Boolean readBoolFlag(String flagName) {
        long addr = findFlagValueAddr(flagName);
        if (addr == 0L || UNSAFE == null || !StandardNativeShield.isMemoryAccessible(addr, 1L, false)) {
            return null;
        }
        return Boolean.valueOf(UNSAFE.getByte(addr) != 0);
    }

    static boolean writeBoolFlag(String flagName, boolean value) {
        long addr = findFlagValueAddr(flagName);
        if (addr == 0L || UNSAFE == null || !StandardNativeShield.isMemoryAccessible(addr, 1L, true)) {
            return false;
        }
        UNSAFE.putByte(addr, value ? (byte) 1 : (byte) 0);
        return true;
    }

    static boolean disableExtendedNpeMessages() {
        if (npeDetailsDisabled) {
            return true;
        }
        Boolean cur = readBoolFlag("ShowCodeDetailsInExceptionMessages");
        if (cur == null) {
            return false;
        }
        if (!cur.booleanValue()) {
            npeDetailsDisabled = true;
            return true;
        }
        if (writeBoolFlag("ShowCodeDetailsInExceptionMessages", false)) {
            npeDetailsDisabled = true;
            CombatHooks.mark("standard.vmflag_npe_details_disabled");
            return true;
        }
        return false;
    }

    static boolean defuseNullPointerException(Throwable t) {
        if (t == null || UNSAFE == null) {
            return false;
        }
        long off = resolveNpeStateOffset();
        if (off <= 0L) {
            return false;
        }
        boolean any = false;
        Throwable cur = t;
        for (int depth = 0; cur != null && depth < 6; depth++) {
            if (cur instanceof NullPointerException npe) {
                try {
                    int state = UNSAFE.getInt(npe, off);
                    if (state != 2) {
                        UNSAFE.putInt(npe, off, 2);
                        CombatHooks.mark("standard.npe_defused");
                    }
                    any = true;
                } catch (Throwable ignored) {
                }
            }
            cur = cur.getCause();
        }
        return any;
    }

    private static long resolveNpeStateOffset() {
        if (npeOffsetResolved) {
            return offNpeExtendedMessageState;
        }
        synchronized (INIT_LOCK) {
            if (npeOffsetResolved) {
                return offNpeExtendedMessageState;
            }
            try {
                if (StealthReflection.ensureUnsafe() && StealthReflection.mhObjectFieldOffset != null) {
                    Field f = NullPointerException.class.getDeclaredField("extendedMessageState");
                    offNpeExtendedMessageState = (long) StealthReflection.mhObjectFieldOffset.invoke(
                            StealthReflection.unsafeInstance, f);
                }
            } catch (Throwable ignored) {
                offNpeExtendedMessageState = -1L;
            } finally {
                npeOffsetResolved = true;
            }
            return offNpeExtendedMessageState;
        }
    }
}
