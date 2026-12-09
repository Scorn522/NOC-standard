package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import sun.misc.Unsafe;

/**
 * Technique 1 (Wave 3A): Surgical 3-byte {@code putfield}/{@code putstatic} write-site
 * vaporization inside live HotSpot {@code ConstMethod} bytecode.
 *
 * <p>Instead of stubbing an entire enemy method (which can break rendering or trip head-byte
 * integrity checks), locates the exact 3-byte {@code putfield}, {@code _fast_*putfield}, and
 * {@code putstatic} instructions targeting a discovered hostile field, permanently banishes and
 * deoptimizes the enclosing method from C1/C2/OSR, and overwrites each 3-byte store instruction
 * with stack-neutral {@code pop; pop; nop} / {@code pop2; pop; nop} / {@code pop; nop; nop} /
 * {@code pop2; nop; nop} bytes.
 */
final class WriteSiteVaporizer {
    private static final Unsafe UNSAFE = StandardNativeShield.sharedUnsafe();
    private static final int MAX_WRITER_CLASSES = 514;
    private static final int MAX_VAPORIZED_CACHE = 1919;

    private static final ConcurrentHashMap<String, Boolean> VAPORIZED_FIELD_KEYS =
            new ConcurrentHashMap<>();

    private record WriteSite(int pc, boolean isStatic, boolean isTwoSlot) {}

    private WriteSiteVaporizer() {}

    static int vaporizeWritesToField(Field field, Collection<Class<?>> extraWriterClasses) {
        if (field == null) {
            return 0;
        }
        return vaporizeWritesToField(
                field.getDeclaringClass(),
                field.getName(),
                StealthReflection.jvmTypeDescriptor(field.getType()),
                extraWriterClasses,
                false);
    }

    static int vaporizeWritesToField(
            Class<?> fieldOwnerCls,
            String fieldName,
            String fieldDesc,
            Collection<Class<?>> extraWriterClasses) {
        return vaporizeWritesToField(fieldOwnerCls, fieldName, fieldDesc, extraWriterClasses, false);
    }

    static int vaporizeWritesToField(
            Class<?> fieldOwnerCls,
            String fieldName,
            String fieldDesc,
            Collection<Class<?>> extraWriterClasses,
            boolean forceRescan) {
        if (UNSAFE == null || fieldOwnerCls == null || fieldName == null || fieldName.isEmpty()
                || fieldOwnerCls.isInterface() || fieldOwnerCls.isArray() || fieldOwnerCls.isPrimitive()
                || StealthReflection.isTrustedVanillaClass(fieldOwnerCls)
                || StealthReflection.isSystemOrEngineClass(fieldOwnerCls)
                || !MetaspaceSurgery.ensureInitialized()
                || !StealthReflection.ensureConstantPoolAccess()) {
            return 0;
        }
        String cacheKey = fieldOwnerCls.getName() + "#" + fieldName + ":" + (fieldDesc != null ? fieldDesc : "");
        if (!forceRescan && VAPORIZED_FIELD_KEYS.containsKey(cacheKey)) {
            return 0;
        }
        if (VAPORIZED_FIELD_KEYS.size() < MAX_VAPORIZED_CACHE) {
            VAPORIZED_FIELD_KEYS.putIfAbsent(cacheKey, Boolean.TRUE);
        }

        Set<Class<?>> writerClasses = collectCandidateWriters(fieldOwnerCls, extraWriterClasses);
        int vaporizedSites = 0;
        for (Class<?> writerCls : writerClasses) {
            if (writerCls == null || writerCls.isInterface() || writerCls.isArray() || writerCls.isPrimitive()
                    || StealthReflection.isTrustedVanillaClass(writerCls)
                    || StealthReflection.isSystemOrEngineClass(writerCls)) {
                continue;
            }
            vaporizedSites += vaporizeInClass(writerCls, fieldOwnerCls, fieldName, fieldDesc);
        }
        if (vaporizedSites > 0) {
            CombatHooks.mark("standard.write_site_vaporized");
        }
        return vaporizedSites;
    }

    private static Set<Class<?>> collectCandidateWriters(
            Class<?> fieldOwnerCls, Collection<Class<?>> extraWriterClasses) {
        Set<Class<?>> out = Collections.newSetFromMap(new IdentityHashMap<>());
        out.add(fieldOwnerCls);
        for (Class<?> cur = fieldOwnerCls.getSuperclass(); cur != null && cur != Object.class
                && !StealthReflection.isTrustedVanillaClass(cur)
                && !StealthReflection.isSystemOrEngineClass(cur); cur = cur.getSuperclass()) {
            if (out.size() >= MAX_WRITER_CLASSES) {
                return out;
            }
            out.add(cur);
        }
        for (Class<?> c : MetaspaceSurgery.collectClassesSharingModViaCld(fieldOwnerCls, 64)) {
            if (out.size() >= MAX_WRITER_CLASSES) {
                return out;
            }
            out.add(c);
        }
        if (extraWriterClasses != null) {
            for (Class<?> c : extraWriterClasses) {
                if (out.size() >= MAX_WRITER_CLASSES) {
                    break;
                }
                if (c != null) {
                    out.add(c);
                }
            }
        }
        return out;
    }

    private static int vaporizeInClass(
            Class<?> writerCls, Class<?> targetOwnerCls, String targetFieldName, String targetFieldDesc) {
        Object javaCp;
        int cpSize;
        try {
            javaCp = StealthReflection.mhGetConstantPool.invoke(StealthReflection.javaLangAccess, writerCls);
            if (javaCp == null) {
                return 0;
            }
            cpSize = (int) StealthReflection.mhCpGetSize.invoke(javaCp);
        } catch (Throwable ignored) {
            return 0;
        }
        boolean usesCpCache = ConstantPoolCacheSurgery.hasCpCache(writerCls);
        int vaporized = 0;

        for (Method m : StealthReflection.declaredMethodsRaw(writerCls)) {
            int mod = m.getModifiers();
            if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) {
                continue;
            }
            String mName = m.getName();
            if (MetaspaceSurgery.isSafeSkipMethodName(mName)) {
                continue;
            }
            String mDesc = StealthReflection.jvmMethodDescriptor(m);
            long mp = MetaspaceSurgery.methodAddress(writerCls, mName, mDesc);
            if (mp == 0L) {
                continue;
            }
            byte[] code = MetaspaceSurgery.readMethodLiveBytecode(mp);
            long codeAddr = MetaspaceSurgery.methodCodeAddress(mp);
            if (code == null || code.length == 0 || codeAddr == 0L) {
                continue;
            }
            List<WriteSite> matches = findMatchingWriteSites(
                    writerCls, javaCp, cpSize, usesCpCache, code, targetOwnerCls, targetFieldName, targetFieldDesc);
            if (matches.isEmpty()) {
                continue;
            }
            if (!StandardNativeShield.isMemoryAccessible(codeAddr, code.length, true)) {
                continue;
            }
            ConstantPoolCacheSurgery.banishMethodPtrFromJit(mp, writerCls, mDesc, true);
            for (WriteSite site : matches) {
                writeStackNeutralNops(codeAddr + site.pc(), site.isStatic(), site.isTwoSlot());
                vaporized++;
            }
            UNSAFE.storeFence();
            ConstantPoolCacheSurgery.banishMethodPtrFromJit(mp, writerCls, mDesc, true);
        }
        return vaporized;
    }

    private static List<WriteSite> findMatchingWriteSites(
            Class<?> writerCls,
            Object javaCp,
            int cpSize,
            boolean usesCpCache,
            byte[] code,
            Class<?> targetOwnerCls,
            String targetFieldName,
            String targetFieldDesc) {
        List<WriteSite> matches = null;
        int pc = 0;
        boolean wide = false;
        while (pc < code.length) {
            int op = code[pc] & 0xFF;
            if (wide) {
                wide = false;
                int len = (op == 0x84 /* iinc */) ? 5 : 3;
                if (pc + len > code.length) break;
                pc += len;
                continue;
            }
            if (op == 0xC4 /* wide */) {
                wide = true;
                pc += 1;
                continue;
            }
            if (op == 0xAA /* tableswitch */) {
                int pad = (4 - ((pc + 1) & 3)) & 3;
                int base = pc + 1 + pad;
                if (base + 12 > code.length) break;
                int low = readIntBE(code, base + 4);
                int high = readIntBE(code, base + 8);
                long count = (long) high - (long) low + 1L;
                if (count < 0 || count > 4096) break;
                int totalLen = (base - pc) + 12 + (int) count * 4;
                if (pc + totalLen > code.length) break;
                pc += totalLen;
                continue;
            }
            if (op == 0xAB /* lookupswitch */ || op == 0xE4 /* _fast_linearswitch */ || op == 0xE5 /* _fast_binaryswitch */) {
                int pad = (4 - ((pc + 1) & 3)) & 3;
                int base = pc + 1 + pad;
                if (base + 8 > code.length) break;
                int npairs = readIntBE(code, base + 4);
                if (npairs < 0 || npairs > 4096) break;
                int totalLen = (base - pc) + 8 + npairs * 8;
                if (pc + totalLen > code.length) break;
                pc += totalLen;
                continue;
            }
            int len = rewrittenOpcodeLength(op);
            if (len <= 0 || pc + len > code.length) {
                break;
            }
            if (isFieldWriteOpcode(op)) {
                boolean isHotspotFast = op >= 0xCB && op <= 0xED;
                boolean littleEndian = usesCpCache || isHotspotFast;
                int rawIdx = littleEndian
                        ? ((code[pc + 1] & 0xFF) | ((code[pc + 2] & 0xFF) << 8))
                        : (((code[pc + 1] & 0xFF) << 8) | (code[pc + 2] & 0xFF));
                int cpIdx = usesCpCache
                        ? ConstantPoolCacheSurgery.resolveCpIndexFromCacheIndex(writerCls, rawIdx)
                        : rawIdx;
                if (cpIdx > 0 && cpIdx < cpSize) {
                    String[] ref = readMemberRef(javaCp, cpIdx);
                    if (ref != null && ref.length >= 3
                            && targetFieldName.equals(ref[1])
                            && (targetFieldDesc == null || targetFieldDesc.equals(ref[2]))
                            && matchesTargetOwner(writerCls, ref[0], targetOwnerCls)) {
                        if (matches == null) {
                            matches = new ArrayList<>(2);
                        }
                        boolean isStatic = op == 0xB3;
                        boolean isTwoSlot = "J".equals(ref[2]) || "D".equals(ref[2]);
                        matches.add(new WriteSite(pc, isStatic, isTwoSlot));
                    }
                }
            }
            pc += len;
        }
        return matches != null ? matches : List.of();
    }

    private static void writeStackNeutralNops(long insnAddr, boolean isStatic, boolean isTwoSlot) {
        if (isStatic) {
            UNSAFE.putByte(insnAddr, (byte) (isTwoSlot ? 0x58 /* pop2 */ : 0x57 /* pop */));
            UNSAFE.putByte(insnAddr + 1L, (byte) 0x00 /* nop */);
            UNSAFE.putByte(insnAddr + 2L, (byte) 0x00 /* nop */);
        } else {
            UNSAFE.putByte(insnAddr, (byte) (isTwoSlot ? 0x58 /* pop2 */ : 0x57 /* pop */));
            UNSAFE.putByte(insnAddr + 1L, (byte) 0x57 /* pop */);
            UNSAFE.putByte(insnAddr + 2L, (byte) 0x00 /* nop */);
        }
    }

    private static boolean matchesTargetOwner(Class<?> writerCls, String refOwnerInternal, Class<?> targetOwnerCls) {
        if (refOwnerInternal == null || targetOwnerCls == null) {
            return false;
        }
        String normRef = stripInternalHiddenSuffix(refOwnerInternal);
        String targetInternal = stripInternalHiddenSuffix(
                StealthReflection.stripHiddenSuffix(targetOwnerCls.getName()).replace('.', '/'));
        if (normRef.equals(targetInternal)
                || refOwnerInternal.equals(targetOwnerCls.getName().replace('.', '/'))) {
            return true;
        }
        Class<?> resolved = resolveOwnerClass(writerCls, refOwnerInternal);
        return resolved != null
                && (resolved == targetOwnerCls
                || resolved.isAssignableFrom(targetOwnerCls)
                || targetOwnerCls.isAssignableFrom(resolved));
    }

    private static Class<?> resolveOwnerClass(Class<?> contextCls, String ownerInternal) {
        String norm = stripInternalHiddenSuffix(ownerInternal);
        for (Class<?> cur = contextCls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            String curInternal = StealthReflection.stripHiddenSuffix(cur.getName()).replace('.', '/');
            if (ownerInternal.equals(curInternal) || norm.equals(curInternal)) {
                return cur;
            }
        }
        String dotName = ownerInternal.replace('/', '.');
        ClassLoader cl = contextCls.getClassLoader();
        if (cl != null) {
            try {
                return Class.forName(dotName, false, cl);
            } catch (Throwable ignored) {
            }
        }
        try {
            return Class.forName(dotName, false, WriteSiteVaporizer.class.getClassLoader());
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String stripInternalHiddenSuffix(String internalName) {
        int plus = internalName.lastIndexOf('+');
        if (plus > 0 && internalName.regionMatches(plus + 1, "0x", 0, 2)) {
            return internalName.substring(0, plus);
        }
        int slashHex = internalName.indexOf("/0x");
        if (slashHex > 0) {
            return internalName.substring(0, slashHex);
        }
        return internalName;
    }

    private static String[] readMemberRef(Object javaCp, int cpIdx) {
        try {
            Object raw = StealthReflection.mhCpGetMemberRefInfoAt.invoke(javaCp, cpIdx);
            return raw instanceof String[] arr ? arr : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean isFieldWriteOpcode(int op) {
        return op == 0xB3 /* putstatic */
                || op == 0xB5 /* putfield */
                || (op >= 0xD3 && op <= 0xDB) /* _fast_aputfield .. _fast_sputfield */
                || op == 0xEB /* _nofast_putfield */;
    }

    private static int readIntBE(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    private static int rewrittenOpcodeLength(int op) {
        if (op == 0xDC || op == 0xE8 || op == 0xEC) {
            return 1;
        }
        if ((op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3A)
                || op == 0x10 || op == 0x12 || op == 0xA9 || op == 0xBC
                || op == 0xE0 || op == 0xE2 || op == 0xE6 || op == 0xED) {
            return 2;
        }
        if (op == 0x11 || op == 0x13 || op == 0x14 || op == 0x84
                || (op >= 0x99 && op <= 0xA8)
                || (op >= 0xB2 && op <= 0xB8)
                || op == 0xBB || op == 0xBD || op == 0xC0 || op == 0xC1
                || op == 0xC6 || op == 0xC7
                || (op >= 0xCB && op <= 0xDB)
                || op == 0xE3 || op == 0xE7 || op == 0xE9 || op == 0xEA || op == 0xEB) {
            return 3;
        }
        if (op == 0xC5 || (op >= 0xDD && op <= 0xDF) || op == 0xE1) {
            return 4;
        }
        if (op == 0xB9 || op == 0xBA || op == 0xC8 || op == 0xC9) {
            return 5;
        }
        return (op <= 0xFF) ? 1 : -1;
    }
}
