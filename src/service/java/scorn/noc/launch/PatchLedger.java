package scorn.noc.launch;

import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Class-transformation audit ledger and schema validator guarding against structural
 * drift across Stage-2 ASM transforms and JVMTI retransformations.
 */
public final class PatchLedger {
    private static final int MAX_ENTRIES = 512;

    static final class Entry {
        private final String internalName;
        private final String lastReason;
        private final long beforeHash;
        private final long afterHash;
        private final int revisions;

        Entry(String internalName, String lastReason, long beforeHash, long afterHash, int revisions) {
            this.internalName = internalName;
            this.lastReason = lastReason;
            this.beforeHash = beforeHash;
            this.afterHash = afterHash;
            this.revisions = revisions;
        }

        String internalName() { return internalName; }
        String lastReason() { return lastReason; }
        long beforeHash() { return beforeHash; }
        long afterHash() { return afterHash; }
        int revisions() { return revisions; }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof Entry other
                    && java.util.Objects.equals(internalName, other.internalName)
                    && java.util.Objects.equals(lastReason, other.lastReason)
                    && beforeHash == other.beforeHash && afterHash == other.afterHash
                    && revisions == other.revisions);
        }

        @Override
        public int hashCode() {
            return Objects.hash(internalName, lastReason, beforeHash, afterHash, revisions);
        }
    }

    private static final ConcurrentHashMap<String, Entry> ENTRIES = new ConcurrentHashMap<>();
    private static final AtomicInteger APPLIED_COUNT = new AtomicInteger();
    private static final AtomicInteger RESTORED_COUNT = new AtomicInteger();
    private static final AtomicInteger SCHEMA_REJECTED_COUNT = new AtomicInteger();

    private PatchLedger() {}

    public static boolean validateSchema(byte[] original, byte[] transformed, String expectedInternalName) {
        if (original == null || transformed == null || original.length < 16 || transformed.length < 16) {
            return false;
        }
        try {
            ClassNode before = structuralNode(original);
            ClassNode after = structuralNode(transformed);
            if (before.name == null || after.name == null) {
                return false;
            }
            if (!before.name.equals(after.name)) {
                return false;
            }
            if (before.access != after.access) {
                return false;
            }
            if (expectedInternalName != null && !before.name.equals(expectedInternalName.replace('.', '/'))) {
                return false;
            }
            if (!Objects.equals(before.superName, after.superName)) {
                return false;
            }
            if (!Objects.equals(before.interfaces, after.interfaces)) {
                return false;
            }
            if (!fieldKeys(before).equals(fieldKeys(after))) {
                return false;
            }
            return methodKeys(before).equals(methodKeys(after));
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static void recordApplied(String internalName, String reason, byte[] before, byte[] after) {
        APPLIED_COUNT.incrementAndGet();
        recordEntry(internalName, reason, before, after);
    }

    public static void recordRestored(String internalName, String reason, byte[] before, byte[] after) {
        RESTORED_COUNT.incrementAndGet();
        recordEntry(internalName, reason, before, after);
    }

    public static void recordSchemaRejected(String internalName, String reason) {
        SCHEMA_REJECTED_COUNT.incrementAndGet();
        if (internalName != null) {
            recordEntry(internalName, "rejected:" + (reason == null ? "schema" : reason), null, null);
        }
    }

    public static int appliedCount() {
        return APPLIED_COUNT.get();
    }

    public static int restoredCount() {
        return RESTORED_COUNT.get();
    }

    public static int schemaRejectedCount() {
        return SCHEMA_REJECTED_COUNT.get();
    }

    public static int trackedClasses() {
        return ENTRIES.size();
    }

    public static String summary() {
        return "applied=" + APPLIED_COUNT.get()
                + ",restored=" + RESTORED_COUNT.get()
                + ",rejected=" + SCHEMA_REJECTED_COUNT.get()
                + ",classes=" + ENTRIES.size();
    }

    private static void recordEntry(String internalName, String reason, byte[] before, byte[] after) {
        if (internalName == null || internalName.isEmpty()) {
            return;
        }
        String key = internalName.replace('.', '/');
        if (!ENTRIES.containsKey(key) && ENTRIES.size() >= MAX_ENTRIES) {
            return;
        }
        long bHash = fnv1a64(before);
        long aHash = fnv1a64(after);
        String r = reason == null ? "unknown" : reason;
        ENTRIES.compute(key, (k, prev) -> new Entry(k, r, bHash, aHash, prev == null ? 1 : prev.revisions() + 1));
    }

    private static ClassNode structuralNode(byte[] bytes) {
        ClassNode node = new ClassNode(Opcodes.ASM9);
        new ClassReader(bytes).accept(node,
                ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return node;
    }

    private static Set<String> fieldKeys(ClassNode node) {
        Set<String> keys = new HashSet<>();
        if (node.fields != null) {
            for (FieldNode field : node.fields) {
                keys.add(field.name + ":" + field.desc);
            }
        }
        return keys;
    }

    private static Set<String> methodKeys(ClassNode node) {
        Set<String> keys = new HashSet<>();
        if (node.methods != null) {
            for (MethodNode method : node.methods) {
                keys.add(method.name + method.desc);
            }
        }
        return keys;
    }

    private static long fnv1a64(byte[] bytes) {
        if (bytes == null) {
            return 0L;
        }
        long h = 0xcbf29ce484222325L;
        for (byte b : bytes) {
            h ^= (b & 0xffL);
            h *= 0x100000001b3L;
        }
        return h;
    }
}
