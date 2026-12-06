package scorn.noc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.lwjgl.system.windows.WinBase;
import sun.misc.Unsafe;

/**
 * Full PE .text/.rdata code integrity auditor and healer for jvm.dll and instrument.dll.
 * Tracks patched spans for fast snap-healing on hot paths.
 */
final class StandardPeTextHealer {
    private static final List<CachedPatchSpan> CACHED_JVM_SPANS = new CopyOnWriteArrayList<>();
    private static final Set<Long> CACHED_JVM_SPAN_ADDRS = ConcurrentHashMap.newKeySet();
    private static final AtomicInteger TEXT_SPANS_HEALED = new AtomicInteger();

    private static final class CachedPatchSpan {
        final long addr;
        final byte[] expected;

        CachedPatchSpan(long addr, byte[] expected) {
            this.addr = addr;
            this.expected = expected;
        }
    }

    private StandardPeTextHealer() {}

    static int cachedJvmSpanCount() {
        return CACHED_JVM_SPANS.size();
    }

    static int textSpansHealed() {
        return TEXT_SPANS_HEALED.get();
    }

    private static void recordCachedJvmSpan(long addr, byte[] expected) {
        if (addr == 0L || expected == null || expected.length == 0 || expected.length > 64) {
            return;
        }
        if (CACHED_JVM_SPANS.size() >= 256 || !CACHED_JVM_SPAN_ADDRS.add(Long.valueOf(addr))) {
            return;
        }
        CACHED_JVM_SPANS.add(new CachedPatchSpan(addr, expected.clone()));
    }

    static int snapHealCachedJvmSpans() {
        Unsafe unsafe = StandardNativeShield.UNSAFE;
        if (!StandardNativeShield.isLwjglWinReady() || unsafe == null || CACHED_JVM_SPANS.isEmpty()) {
            return 0;
        }
        int healed = 0;
        for (CachedPatchSpan span : CACHED_JVM_SPANS) {
            if (!StandardNativeShield.isReadableRange(span.addr, span.expected.length, false)) {
                continue;
            }
            boolean differs = false;
            for (int i = 0; i < span.expected.length; i++) {
                if (unsafe.getByte(span.addr + i) != span.expected[i]) {
                    differs = true;
                    break;
                }
            }
            if (differs && StandardNativeShield.writeProtectedBytes(span.addr, span.expected, true)) {
                healed++;
                TEXT_SPANS_HEALED.incrementAndGet();
                CombatHooks.mark("standard.jvm_snap_healed");
            }
        }
        return healed;
    }

    static int auditJvmAndInstrumentTextMismatches() {
        return healJvmAndInstrumentTextSections(false);
    }

    static int healJvmAndInstrumentTextSections(boolean allowHeal) {
        StandardNativeShield.initialize();
        if (!StandardNativeShield.isLwjglWinReady() || StandardNativeShield.UNSAFE == null) {
            return 0;
        }
        String javaHome = System.getProperty("java.home", "");
        if (javaHome.isEmpty()) {
            return 0;
        }
        int total = 0;
        total += auditOrHealModuleText("jvm.dll", Path.of(javaHome, "bin", "server", "jvm.dll"), allowHeal);
        total += auditOrHealModuleText("instrument.dll", Path.of(javaHome, "bin", "instrument.dll"), allowHeal);
        return total;
    }

    private static int auditOrHealModuleText(String modName, Path diskPath, boolean allowHeal) {
        Unsafe unsafe = StandardNativeShield.UNSAFE;
        if (!StandardNativeShield.isLwjglWinReady() || unsafe == null || diskPath == null || !Files.isRegularFile(diskPath)) {
            return 0;
        }
        long modBase = WinBase.GetModuleHandle(modName);
        if (modBase == 0L || !StandardNativeShield.isReadableRange(modBase, 0x200L, false)) {
            return 0;
        }
        if ((unsafe.getShort(modBase) & 0xFFFF) != 0x5A4D) {
            return 0;
        }
        int liveLfanew = unsafe.getInt(modBase + 0x3CL);
        if (liveLfanew <= 0 || liveLfanew > 0x400 || !StandardNativeShield.isReadableRange(modBase + liveLfanew, 0x110L, false)) {
            return 0;
        }
        if (unsafe.getInt(modBase + liveLfanew) != 0x00004550
                || (unsafe.getShort(modBase + liveLfanew + 24L) & 0xFFFF) != 0x020B) {
            return 0;
        }
        int liveTimestamp = unsafe.getInt(modBase + liveLfanew + 8L);
        int liveImageSize = unsafe.getInt(modBase + liveLfanew + 24L + 56L);

        byte[] disk;
        try {
            disk = Files.readAllBytes(diskPath);
        } catch (Throwable ignored) {
            return 0;
        }
        if (disk.length < 0x200) {
            return 0;
        }
        ByteBuffer diskBuf = ByteBuffer.wrap(disk).order(ByteOrder.LITTLE_ENDIAN);
        if ((diskBuf.getShort(0) & 0xFFFF) != 0x5A4D) {
            return 0;
        }
        int peOff = diskBuf.getInt(0x3C);
        if (peOff <= 0 || peOff + 0x110 > disk.length) {
            return 0;
        }
        if (diskBuf.getInt(peOff) != 0x00004550 || (diskBuf.getShort(peOff + 4) & 0xFFFF) != 0x8664
                || (diskBuf.getShort(peOff + 24) & 0xFFFF) != 0x020B) {
            return 0;
        }
        int diskTimestamp = diskBuf.getInt(peOff + 8);
        int diskImageSize = diskBuf.getInt(peOff + 24 + 56);
        if (liveTimestamp != diskTimestamp || liveImageSize != diskImageSize) {
            return 0;
        }

        int numSections = diskBuf.getShort(peOff + 6) & 0xFFFF;
        int optSize = diskBuf.getShort(peOff + 20) & 0xFFFF;
        int secTable = peOff + 24 + optSize;
        if (numSections <= 0 || secTable + numSections * 40 > disk.length) {
            return 0;
        }
        int textRva = 0;
        int textLen = 0;
        int textRawPtr = 0;
        int rdataRva = 0;
        int rdataLen = 0;
        int rdataRawPtr = 0;
        for (int i = 0; i < numSections; i++) {
            int o = secTable + i * 40;
            String secName = StandardNativeShield.readAsciiZ(disk, o, 8);
            int virtualSize = diskBuf.getInt(o + 8);
            int virtualAddr = diskBuf.getInt(o + 12);
            int rawSize = diskBuf.getInt(o + 16);
            int rawPtr = diskBuf.getInt(o + 20);
            int ch = diskBuf.getInt(o + 36);
            if (".text".equals(secName) && (ch & 0x20000000) != 0 && (ch & 0x80000000) == 0) {
                textRva = virtualAddr;
                textRawPtr = rawPtr;
                textLen = Math.min(virtualSize, rawSize);
            } else if (".rdata".equals(secName) && (ch & 0x40000000) != 0 && (ch & 0x80000000) == 0) {
                rdataRva = virtualAddr;
                rdataRawPtr = rawPtr;
                rdataLen = Math.min(virtualSize, rawSize);
            }
        }
        if (textRva <= 0 || textLen <= 0 || textRawPtr < 0
                || (long) textRawPtr + textLen > disk.length
                || textLen > 64 * 1024 * 1024) {
            return 0;
        }

        byte[] expected = Arrays.copyOfRange(disk, textRawPtr, textRawPtr + textLen);
        long preferredBase = diskBuf.getLong(peOff + 24 + 24);
        long delta = modBase - preferredBase;
        int numRvaAndSizes = diskBuf.getInt(peOff + 24 + 108);
        int relocOff = -1;
        int relocEnd = 0;
        if (delta != 0L && numRvaAndSizes > 5 && peOff + 24 + 160 <= disk.length) {
            int relocRva = diskBuf.getInt(peOff + 24 + 152);
            int relocSize = diskBuf.getInt(peOff + 24 + 156);
            if (relocRva > 0 && relocSize >= 8) {
                relocOff = StandardNativeShield.rvaToFileOffset(disk, relocRva);
                if (relocOff >= 0) {
                    relocEnd = Math.min(disk.length, relocOff + relocSize);
                    applyPeRelocationsToText(disk, diskBuf, relocOff, relocEnd, delta, expected, textRva, textLen);
                }
            }
        }
        int iatRva = 0;
        int iatSize = 0;
        if (numRvaAndSizes > 12 && peOff + 24 + 216 <= disk.length) {
            iatRva = diskBuf.getInt(peOff + 24 + 208);
            iatSize = diskBuf.getInt(peOff + 24 + 212);
        }

        List<long[]> spans = new ArrayList<>();
        int totalDiffBytes = 0;
        boolean aborted = false;
        long spanStart = -1L;
        long spanEnd = -1L;

        for (int pageOff = 0; pageOff < textLen; pageOff += 4096) {
            int chunk = Math.min(4096, textLen - pageOff);
            long pageAddr = modBase + Integer.toUnsignedLong(textRva) + pageOff;
            if (!StandardNativeShield.isReadableRange(pageAddr, chunk, false)) {
                continue;
            }
            int i = 0;
            while (i + 8 <= chunk) {
                long liveWord = unsafe.getLong(pageAddr + i);
                long expWord = StandardNativeShield.leLong(expected, pageOff + i);
                if (liveWord != expWord) {
                    for (int b = 0; b < 8; b++) {
                        int off = pageOff + i + b;
                        byte liveByte = unsafe.getByte(pageAddr + i + b);
                        if (liveByte != expected[off]) {
                            totalDiffBytes++;
                            long uOff = Integer.toUnsignedLong(off);
                            if (spanStart < 0L) {
                                spanStart = uOff;
                                spanEnd = uOff + 1L;
                            } else if (uOff - spanEnd <= 8L) {
                                spanEnd = uOff + 1L;
                            } else {
                                spans.add(new long[]{spanStart, spanEnd});
                                spanStart = uOff;
                                spanEnd = uOff + 1L;
                                if (spans.size() > 64) {
                                    aborted = true;
                                    break;
                                }
                            }
                            if (totalDiffBytes > 4096) {
                                aborted = true;
                                break;
                            }
                        }
                    }
                    if (aborted) break;
                }
                i += 8;
            }
            if (aborted) break;
            while (i < chunk) {
                int off = pageOff + i;
                byte liveByte = unsafe.getByte(pageAddr + i);
                if (liveByte != expected[off]) {
                    totalDiffBytes++;
                    long uOff = Integer.toUnsignedLong(off);
                    if (spanStart < 0L) {
                        spanStart = uOff;
                        spanEnd = uOff + 1L;
                    } else if (uOff - spanEnd <= 8L) {
                        spanEnd = uOff + 1L;
                    } else {
                        spans.add(new long[]{spanStart, spanEnd});
                        spanStart = uOff;
                        spanEnd = uOff + 1L;
                        if (spans.size() > 64) {
                            aborted = true;
                            break;
                        }
                    }
                    if (totalDiffBytes > 4096) {
                        aborted = true;
                        break;
                    }
                }
                i++;
            }
            if (aborted) break;
        }
        if (spanStart >= 0L) {
            spans.add(new long[]{spanStart, spanEnd});
        }
        if (aborted || spans.size() > 64 || totalDiffBytes > 4096) {
            return allowHeal ? 0 : Math.max(1, spans.size());
        }
        int rdataHeals = auditOrHealModuleRdataCodePtrs(
                modBase, disk, diskBuf, delta, relocOff, relocEnd,
                textRva, textLen, rdataRva, rdataRawPtr, rdataLen, iatRva, iatSize, allowHeal);
        if (!allowHeal) {
            return spans.size() + rdataHeals;
        }
        int healed = 0;
        for (long[] span : spans) {
            int start = (int) span[0];
            int end = (int) span[1];
            int len = end - start;
            if (len <= 0 || len > 64) {
                continue;
            }
            byte[] patch = Arrays.copyOfRange(expected, start, end);
            long targetAddr = modBase + Integer.toUnsignedLong(textRva) + start;
            recordCachedJvmSpan(targetAddr, patch);
            if (StandardNativeShield.writeProtectedBytes(targetAddr, patch, true)) {
                healed++;
                TEXT_SPANS_HEALED.incrementAndGet();
                CombatHooks.mark("standard.jvm_text_healed");
            }
        }
        return healed + rdataHeals;
    }

    private static int auditOrHealModuleRdataCodePtrs(
            long modBase, byte[] disk, ByteBuffer diskBuf, long delta, int relocOff, int relocEnd,
            int textRva, int textLen, int rdataRva, int rdataRawPtr, int rdataLen,
            int iatRva, int iatSize, boolean allowHeal) {
        Unsafe unsafe = StandardNativeShield.UNSAFE;
        if (unsafe == null || rdataRva <= 0 || rdataLen <= 0 || rdataRawPtr < 0
                || (long) rdataRawPtr + rdataLen > disk.length || rdataLen > 32 * 1024 * 1024) {
            return 0;
        }
        byte[] expectedRdata = Arrays.copyOfRange(disk, rdataRawPtr, rdataRawPtr + rdataLen);
        if (delta != 0L && relocOff >= 0 && relocEnd > relocOff) {
            applyPeRelocationsToText(disk, diskBuf, relocOff, relocEnd, delta, expectedRdata, rdataRva, rdataLen);
        }
        long textStart = modBase + Integer.toUnsignedLong(textRva);
        long textEnd = textStart + Integer.toUnsignedLong(textLen);
        long rdataBaseRva = Integer.toUnsignedLong(rdataRva);
        long iatStartRva = Integer.toUnsignedLong(iatRva);
        long iatEndRva = iatStartRva + Integer.toUnsignedLong(iatSize);
        List<long[]> mismatches = new ArrayList<>();
        long lastPage = -1L;
        boolean lastPageOk = false;
        for (int off = 0; off + 8 <= rdataLen; off += 8) {
            long slotRva = rdataBaseRva + off;
            if (iatSize > 0 && slotRva + 8L > iatStartRva && slotRva < iatEndRva) {
                continue;
            }
            long expectedPtr = StandardNativeShield.leLong(expectedRdata, off);
            if (Long.compareUnsigned(expectedPtr, textStart) >= 0
                    && Long.compareUnsigned(expectedPtr, textEnd) < 0) {
                long liveAddr = modBase + slotRva;
                long page = liveAddr & ~0xFFFL;
                if (page != lastPage) {
                    lastPage = page;
                    lastPageOk = StandardNativeShield.isReadableRange(page, 4096L, false);
                }
                boolean slotReadable = lastPageOk && ((liveAddr + 8L) <= (page + 4096L)
                        || StandardNativeShield.isReadableRange(liveAddr, 8L, false));
                if (slotReadable && unsafe.getLong(liveAddr) != expectedPtr) {
                    mismatches.add(new long[]{liveAddr, expectedPtr});
                    if (mismatches.size() > 64) {
                        return allowHeal ? 0 : mismatches.size();
                    }
                }
            }
        }
        if (!allowHeal) {
            return mismatches.size();
        }
        int healed = 0;
        for (long[] m : mismatches) {
            long val = m[1];
            byte[] patch = new byte[8];
            for (int b = 0; b < 8; b++) {
                patch[b] = (byte) ((val >>> (b * 8)) & 0xFFL);
            }
            recordCachedJvmSpan(m[0], patch);
            if (StandardNativeShield.writeProtectedBytes(m[0], patch)) {
                healed++;
                TEXT_SPANS_HEALED.incrementAndGet();
                CombatHooks.mark("standard.jvm_rdata_healed");
            }
        }
        return healed;
    }

    private static void applyPeRelocationsToText(
            byte[] disk, ByteBuffer diskBuf, int relocOff, int relocEnd,
            long delta, byte[] expected, int textRva, int textLen) {
        int off = relocOff;
        while (off + 8 <= relocEnd && off + 8 <= disk.length) {
            int pageRva = diskBuf.getInt(off);
            int blockSize = diskBuf.getInt(off + 4);
            if (blockSize < 8 || off + blockSize > relocEnd || off + blockSize > disk.length) {
                break;
            }
            int entryCount = (blockSize - 8) / 2;
            for (int i = 0; i < entryCount; i++) {
                int entry = diskBuf.getShort(off + 8 + i * 2) & 0xFFFF;
                int type = entry >>> 12;
                if (type == 0) {
                    continue;
                }
                long rva = Integer.toUnsignedLong(pageRva) + (entry & 0x0FFF);
                long relOff = rva - Integer.toUnsignedLong(textRva);
                if (relOff < 0L) {
                    continue;
                }
                if (type == 10 && relOff + 8L <= textLen) {
                    int idx = (int) relOff;
                    long patched = StandardNativeShield.leLong(expected, idx) + delta;
                    for (int b = 0; b < 8; b++) {
                        expected[idx + b] = (byte) ((patched >>> (b * 8)) & 0xFFL);
                    }
                } else if (type == 3 && relOff + 4L <= textLen) {
                    int idx = (int) relOff;
                    int patched = StandardNativeShield.leInt(expected, idx) + (int) delta;
                    for (int b = 0; b < 4; b++) {
                        expected[idx + b] = (byte) ((patched >>> (b * 8)) & 0xFF);
                    }
                }
            }
            off += blockSize;
        }
    }
}
