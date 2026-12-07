package scorn.noc.buildtools;

import java.nio.file.Files;
import java.nio.file.Path;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ModuleVisitor;
import org.objectweb.asm.Opcodes;

/** Build tool only: emits the explicit open module-info.class for noarg and standard Layer 1 JARs. */
public final class GenerateModuleInfo implements Opcodes {
    private GenerateModuleInfo() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            throw new IllegalArgumentException("Usage: GenerateModuleInfo <output-path> [version] [edition]");
        }
        Path target = Path.of(args[0]);
        String version = args.length > 1 && args[1] != null && !args[1].isBlank() ? args[1].trim() : "0.1.4";
        String edition = args.length > 2 && args[2] != null && !args[2].isBlank()
                ? args[2].trim().toLowerCase(java.util.Locale.ROOT)
                : "noarg";
        boolean standard = "standard".equals(edition);

        ClassWriter cw = new ClassWriter(0);
        cw.visit(V17, ACC_MODULE, "module-info", null, null, null);
        ModuleVisitor mv = cw.visitModule("fml.a9euhmv", ACC_OPEN, version);
        mv.visitRequire("java.base", ACC_MANDATED, null);
        mv.visitRequire("jdk.unsupported", 0, null);
        mv.visitRequire("cpw.mods.modlauncher", 0, null);
        mv.visitRequire("cpw.mods.securejarhandler", 0, null);
        mv.visitRequire("fmlloader", 0, null);
        mv.visitRequire("net.minecraftforge.forgespi", 0, null);
        mv.visitRequire("org.objectweb.asm", 0, null);
        mv.visitRequire("org.objectweb.asm.tree", 0, null);
        mv.visitRequire("org.slf4j", 0, null);
        if (standard) {
            mv.visitRequire("java.instrument", 0, null);
            mv.visitRequire("jdk.attach", ACC_STATIC_PHASE, null);
            mv.visitExport("scorn/noc/launch", 0);
            mv.visitUse("net/minecraftforge/fml/loading/ImmediateWindowProvider");
            mv.visitProvide("net/minecraftforge/fml/loading/ImmediateWindowProvider",
                    "scorn/noc/launch/NocStandardWindowProvider");
            mv.visitProvide("cpw/mods/modlauncher/api/ITransformationService",
                    "scorn/noc/launch/NocStandardService");
            mv.visitProvide("net/minecraftforge/forgespi/locating/IModLocator",
                    "scorn/noc/launch/NocModLocator");
            mv.visitPackage("scorn/noc/launch");
        } else {
            mv.visitExport("scorn/noc/launch", 0);
            mv.visitExport("cpw/mods/earlyext", 0);
            mv.visitUse("net/minecraftforge/fml/loading/ImmediateWindowProvider");
            mv.visitProvide("net/minecraftforge/fml/loading/ImmediateWindowProvider",
                    "cpw/mods/earlyext/EarlyWindowShell");
            mv.visitProvide("cpw/mods/modlauncher/api/ITransformationService",
                    "cpw/mods/earlyext/EarlyServiceShell");
            mv.visitProvide("net/minecraftforge/forgespi/locating/IModLocator",
                    "cpw/mods/earlyext/EarlyLocatorShell");
            mv.visitPackage("scorn/noc/launch");
            mv.visitPackage("cpw/mods/earlyext");
        }
        mv.visitEnd();
        cw.visitEnd();

        Files.createDirectories(target.getParent());
        Files.write(target, cw.toByteArray());
    }
}
