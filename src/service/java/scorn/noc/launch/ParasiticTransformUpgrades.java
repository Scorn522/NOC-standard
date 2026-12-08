package scorn.noc.launch;

import java.util.concurrent.atomic.AtomicInteger;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Pure-ASM bytecode downgrades for classes inside already-disarmed prefixes:
 * <ol>
 *   <li>Strip non-constructor exception handler tables so defensive {@code try/catch}
 *       fail-safes fail open on null/fault injection.</li>
 *   <li>Neutralize wall-clock / monotonic timer reads ({@code System.nanoTime()} and
 *       {@code System.currentTimeMillis()}) by folding them to {@code 0L} to stall
 *       timeout/cooldown/heartbeat state machines without altering class schema.</li>
 * </ol>
 */
public final class ParasiticTransformUpgrades {
    private static final AtomicInteger TRY_CATCH_STRIPS = new AtomicInteger();
    private static final AtomicInteger CLOCK_ZEROINGS = new AtomicInteger();

    private ParasiticTransformUpgrades() {}

    public static byte[] stripTryCatchBlocks(byte[] classBytes) {
        return transform(classBytes, true, false);
    }

    public static byte[] zeroClockReads(byte[] classBytes) {
        return transform(classBytes, false, true);
    }

    public static byte[] apply(byte[] classBytes) {
        return transform(classBytes, true, true);
    }

    private static byte[] transform(byte[] classBytes, boolean stripTryCatch, boolean zeroClocks) {
        if (classBytes == null || classBytes.length < 16) {
            return null;
        }
        try {
            ClassReader reader = new ClassReader(classBytes);
            ClassNode node = new ClassNode();
            reader.accept(node, 0);
            boolean modified = false;
            if (node.methods != null) {
                for (MethodNode method : node.methods) {
                    if (method == null || (method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
                        continue;
                    }
                    if (stripTryCatch
                            && !"<init>".equals(method.name)
                            && method.tryCatchBlocks != null
                            && !method.tryCatchBlocks.isEmpty()) {
                        method.tryCatchBlocks.clear();
                        TRY_CATCH_STRIPS.incrementAndGet();
                        modified = true;
                    }
                    if (zeroClocks && method.instructions != null && method.instructions.size() > 0) {
                        for (AbstractInsnNode insn : method.instructions.toArray()) {
                            if (insn instanceof MethodInsnNode call
                                    && call.getOpcode() == Opcodes.INVOKESTATIC
                                    && "java/lang/System".equals(call.owner)
                                    && ("nanoTime".equals(call.name) || "currentTimeMillis".equals(call.name))
                                    && "()J".equals(call.desc)) {
                                method.instructions.set(call, new InsnNode(Opcodes.LCONST_0));
                                CLOCK_ZEROINGS.incrementAndGet();
                                modified = true;
                            }
                        }
                    }
                }
            }
            if (!modified) {
                return null;
            }
            ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
            node.accept(writer);
            return writer.toByteArray();
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static int tryCatchStripCount() {
        return TRY_CATCH_STRIPS.get();
    }

    public static int clockZeroingCount() {
        return CLOCK_ZEROINGS.get();
    }
}
