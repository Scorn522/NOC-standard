package scorn.noc.buildtools;

import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;

/** Build tool only: a tiny immutable classData accessor, containing no native business logic. */
public final class GeneratePortState implements Opcodes {
    public static void main(String[] args) throws Exception {
        ClassWriter out = new ClassWriter(0);
        out.visit(V17, ACC_FINAL | ACC_SUPER, "scorn/noc/PortState", null, "java/lang/Object", null);
        var method = out.visitMethod(ACC_PUBLIC | ACC_STATIC, "port", "(I)Ljava/lang/invoke/MethodHandle;", null, null);
        method.visitCode();
        method.visitLdcInsn(new ConstantDynamic("_", "Ljava/util/List;", new Handle(H_INVOKESTATIC,
                "java/lang/invoke/MethodHandles", "classData",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;", false)));
        method.visitVarInsn(ILOAD, 0);
        method.visitMethodInsn(INVOKEINTERFACE, "java/util/List", "get", "(I)Ljava/lang/Object;", true);
        method.visitTypeInsn(CHECKCAST, "java/lang/invoke/MethodHandle");
        method.visitInsn(ARETURN);
        method.visitMaxs(2, 1);
        method.visitEnd();
        out.visitEnd();
        Path target = Path.of(args[0]);
        Files.createDirectories(target.getParent());
        Files.write(target, out.toByteArray());
    }
}
