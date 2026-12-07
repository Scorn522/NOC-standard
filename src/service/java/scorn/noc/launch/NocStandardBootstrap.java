package scorn.noc.launch;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import sun.misc.Unsafe;

/**
 * Pure-static bootstrap carrier for the Standard edition runtime plugin and self-attach path.
 * Declares no interfaces and only static methods so external service/override instrumentation
 * cannot hollow out activation or self-attach through interface or instance-method visitors.
 */
public final class NocStandardBootstrap {
    private static final Logger LOGGER = LoggerFactory.getLogger(NocStandardBootstrap.class);
    private static final String SERVICE_PAYLOAD = "/META-INF/noc/service.dat";
    private static final String RUNTIME_PLUGIN_CLASS = "scorn.noc.runtime.NocStandardPlugin";
    private static final String FALLBACK_PLUGIN_CLASS = "scorn.noc.launch.NocStandardPlugin";
    private static final byte[] VAULT_SLOT_BYTES = buildVaultSlotBytes("scorn/noc/launch/BootstrapVaultSlot");
    private static volatile MethodHandle stateReader;
    private static volatile boolean attachAttempted;

    private NocStandardBootstrap() {}

    public static void ensureBootstrapped() {
        ensureActivated();
    }

    private static Object[] readHiddenState() {
        MethodHandle reader = stateReader;
        if (reader == null) {
            return null;
        }
        try {
            return (Object[]) reader.invokeExact();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void storeHiddenState(BooleanSupplier activator, ClassLoader loader) {
        Object[] state = new Object[]{activator, loader};
        try {
            MethodHandles.Lookup defined = MethodHandles.lookup().defineHiddenClassWithClassData(
                    VAULT_SLOT_BYTES, state, true, MethodHandles.Lookup.ClassOption.STRONG);
            stateReader = defined.findStatic(defined.lookupClass(), "read", MethodType.methodType(Object[].class));
        } catch (Throwable ignored) {
            try {
                stateReader = MethodHandles.constant(Object[].class, state);
            } catch (Throwable ignoredAgain) {
            }
        }
    }

    static synchronized void ensureActivated() {
        try {
            Object[] state = readHiddenState();
            BooleanSupplier activator = state != null ? (BooleanSupplier) state[0] : null;
            ClassLoader runtimeLoader = state != null ? (ClassLoader) state[1] : null;
            if (activator == null) {
                byte[] encrypted = readOptionalServicePayload();
                if (encrypted != null) {
                    byte[] zipBytes = NocModLocator.decrypt("service-rt", encrypted);
                    runtimeLoader = new InMemoryServiceRtLoader(
                            zipBytes, NocStandardBootstrap.class.getClassLoader());
                    Class<?> cls = Class.forName(RUNTIME_PLUGIN_CLASS, true, runtimeLoader);
                    activator = (BooleanSupplier) cls.getConstructor().newInstance();
                } else {
                    Class<?> cls = Class.forName(FALLBACK_PLUGIN_CLASS);
                    activator = (BooleanSupplier) cls.getConstructor().newInstance();
                }
                storeHiddenState(activator, runtimeLoader);
            }
            activator.getAsBoolean();
            LaunchPipelineGuard.auditStartupEnvironment();
            LaunchPipelineGuard.scanModsDirectoryHeaders();
            LaunchPipelineGuard.installModLauncherGuards();
            LaunchPipelineGuard.protectServiceLayerCatalog();
            LaunchPipelineGuard.reassertLaunchOwnership();
            if (runtimeLoader != null) {
                NocModLocator.gamePayloadPath();
            }
            ensureSelfAttached();
        } catch (Throwable failure) {
            System.setProperty("scorn.noc.standard.pluginReady", "false");
            LOGGER.error("Failed to activate Nocturne Standard runtime plugin", failure);
        }
    }

    private static boolean isCmdlineDisableAttach() {
        try {
            for (String arg : java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments()) {
                if ("-Dnoc.standard.noAttach=true".equalsIgnoreCase(arg)
                        || "-Dnoc.standard.noAttach".equalsIgnoreCase(arg)) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    private static void ensureSelfAttached() {
        if (attachAttempted || isCmdlineDisableAttach()) {
            return;
        }
        attachAttempted = true;
        Path selfJar = resolveSelfJarPath();
        if (selfJar != null) {
            System.getProperties().put("scorn.noc.standard.lockJarPath", selfJar.toString());
        }
        byte[] gameBytes;
        try {
            gameBytes = NocModLocator.gamePayloadBytes();
        } catch (IOException failure) {
            LOGGER.warn("Nocturne Standard unable to load game payload for self-attach", failure);
            gameBytes = null;
        }
        if (selfJar != null) {
            String pid = Long.toString(ProcessHandle.current().pid());
            Object attachedInst = tryAttachChannel1(selfJar, pid);
            if (attachedInst == null) {
                attachedInst = tryAttachChannel2(selfJar, pid);
            }
            Object[] activeState = readHiddenState();
            Object currentActivator = activeState != null ? activeState[0] : null;
            if (attachedInst != null) {
                if (currentActivator instanceof Function<?, ?> fn) {
                    ((Function<Object, Object>) fn).apply(new Object[]{attachedInst, gameBytes});
                }
                return;
            }
            // Channel 3 fallback handoff: consumed in-process via LWJGL WinBase + JNI once LWJGL loads.
            System.getProperties().put("scorn.noc.standard.selfJarPath", selfJar.toString());
        }
        final byte[] capturedGameBytes = gameBytes;
        Consumer<Object> lateBridge = inst -> {
            Object[] activeState = readHiddenState();
            Object currentActivator = activeState != null ? activeState[0] : null;
            if (inst != null && currentActivator instanceof Function<?, ?> fn) {
                ((Function<Object, Object>) fn).apply(new Object[]{inst, capturedGameBytes});
            }
        };
        System.getProperties().put("scorn.noc.standard.lateAttachFn", lateBridge);
        LOGGER.warn("Nocturne Standard early self-attach deferred to in-process Channel 3/4 fallback");
    }

    private static Object tryAttachChannel1(Path selfJar, String pid) {
        String token = "scorn.noc.std.attach." + UUID.randomUUID();
        Object[] holder = new Object[1];
        Consumer<Object> bridge = inst -> holder[0] = inst;
        System.getProperties().put(token, bridge);
        try {
            enableSelfAttach();
            Class<?> vmClass = Class.forName("com.sun.tools.attach.VirtualMachine");
            Object vm = vmClass.getMethod("attach", String.class).invoke(null, pid);
            try {
                vmClass.getMethod("loadAgent", String.class, String.class)
                        .invoke(vm, selfJar.toString(), token);
            } finally {
                try {
                    vmClass.getMethod("detach").invoke(vm);
                } catch (Throwable ignored) {
                }
            }
            return holder[0];
        } catch (Throwable failure) {
            LOGGER.debug("Nocturne Standard Channel 1 self-attach failed", failure);
            return null;
        } finally {
            System.getProperties().remove(token);
        }
    }

    private static Object tryAttachChannel2(Path selfJar, String pid) {
        String token = "scorn.noc.std.attach2." + UUID.randomUUID();
        Object[] holder = new Object[1];
        Consumer<Object> bridge = inst -> holder[0] = inst;
        System.getProperties().put(token, bridge);
        try {
            enableSelfAttach();
            Class<?> vmClass = Class.forName("com.sun.tools.attach.VirtualMachine");
            Class<?> provCls = Class.forName("sun.tools.attach.AttachProviderImpl");
            MethodHandles.Lookup trusted = resolveImplLookup();
            Object prov = trusted != null
                    ? trusted.findConstructor(provCls, MethodType.methodType(void.class)).invoke()
                    : provCls.getDeclaredConstructor().newInstance();
            Object vm = trusted != null
                    ? trusted.findVirtual(provCls, "attachVirtualMachine",
                            MethodType.methodType(vmClass, String.class)).invoke(prov, pid)
                    : provCls.getMethod("attachVirtualMachine", String.class).invoke(prov, pid);
            try {
                vmClass.getMethod("loadAgent", String.class, String.class)
                        .invoke(vm, selfJar.toString(), token);
            } finally {
                try {
                    vmClass.getMethod("detach").invoke(vm);
                } catch (Throwable ignored) {
                }
            }
            return holder[0];
        } catch (Throwable failure) {
            LOGGER.debug("Nocturne Standard Channel 2 self-attach failed", failure);
            return null;
        } finally {
            System.getProperties().remove(token);
        }
    }

    private static Unsafe resolveUnsafe() {
        try {
            Field unsafeField = Unsafe.class.getDeclaredField("theUnsafe");
            unsafeField.setAccessible(true);
            return (Unsafe) unsafeField.get(null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static MethodHandles.Lookup resolveImplLookup() {
        try {
            Unsafe unsafe = resolveUnsafe();
            if (unsafe == null) {
                return null;
            }
            Field implField = MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");
            Object base = unsafe.staticFieldBase(implField);
            long off = unsafe.staticFieldOffset(implField);
            Object lk = unsafe.getObject(base, off);
            return lk instanceof MethodHandles.Lookup trusted ? trusted : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void enableSelfAttach() throws ReflectiveOperationException {
        Unsafe unsafe = resolveUnsafe();
        if (unsafe == null) {
            throw new IllegalStateException("Unsafe unavailable");
        }
        Class<?> hvmClass = Class.forName("sun.tools.attach.HotSpotVirtualMachine");
        Field allowField = hvmClass.getDeclaredField("ALLOW_ATTACH_SELF");
        unsafe.putBoolean(unsafe.staticFieldBase(allowField), unsafe.staticFieldOffset(allowField), true);
    }

    private static Path resolveSelfJarPath() {
        String explicit = System.getProperty("noc.standard.attachJar");
        if (explicit != null && !explicit.isBlank()) {
            Path p = Path.of(explicit.trim());
            return Files.isRegularFile(p) ? p.toAbsolutePath().normalize() : null;
        }
        try {
            CodeSource cs = NocStandardBootstrap.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) {
                return null;
            }
            Path candidate = parseCodeSourceLocation(cs.getLocation().toString());
            if (candidate != null
                    && Files.isRegularFile(candidate)
                    && candidate.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".jar")) {
                return candidate;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    static Path parseCodeSourceLocation(String rawLocation) {
        if (rawLocation == null || rawLocation.isBlank()) {
            return null;
        }
        String raw = rawLocation.trim();
        while (true) {
            if (raw.startsWith("union:")) {
                raw = raw.substring("union:".length());
            } else if (raw.startsWith("jar:")) {
                raw = raw.substring("jar:".length());
            } else {
                break;
            }
        }
        int bang = raw.indexOf("!/");
        if (bang >= 0) {
            raw = raw.substring(0, bang);
        }
        if (raw.startsWith("file:")) {
            raw = raw.substring("file:".length());
        }
        while (raw.startsWith("///")) {
            raw = raw.substring(1);
        }
        if (raw.length() >= 4 && raw.startsWith("//")
                && Character.isLetter(raw.charAt(2)) && raw.charAt(3) == ':') {
            raw = raw.substring(1);
        }
        String decoded = decodePercentUtf8(raw);
        int hash = decoded.lastIndexOf('#');
        int slash = Math.max(decoded.lastIndexOf('/'), decoded.lastIndexOf('\\'));
        if (hash > slash && decoded.substring(0, hash).toLowerCase(Locale.ROOT).endsWith(".jar")) {
            decoded = decoded.substring(0, hash);
        }
        if (decoded.length() >= 3 && decoded.charAt(0) == '/'
                && Character.isLetter(decoded.charAt(1)) && decoded.charAt(2) == ':') {
            decoded = decoded.substring(1);
        }
        return Path.of(decoded).toAbsolutePath().normalize();
    }

    private static String decodePercentUtf8(String value) {
        if (value.indexOf('%') < 0) {
            return value;
        }
        StringBuilder out = new StringBuilder(value.length());
        ByteArrayOutputStream utf8Buf = new ByteArrayOutputStream(16);
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char ch = value.charAt(i);
            if (ch == '%' && i + 2 < len) {
                int hi = Character.digit(value.charAt(i + 1), 16);
                int lo = Character.digit(value.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    utf8Buf.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            if (utf8Buf.size() > 0) {
                out.append(utf8Buf.toString(StandardCharsets.UTF_8));
                utf8Buf.reset();
            }
            out.append(ch);
        }
        if (utf8Buf.size() > 0) {
            out.append(utf8Buf.toString(StandardCharsets.UTF_8));
        }
        return out.toString();
    }

    private static byte[] readOptionalServicePayload() {
        try {
            return NocModLocator.resource(NocStandardBootstrap.class, SERVICE_PAYLOAD);
        } catch (IOException ignored) {
            return null;
        }
    }

    static ClassLoader createInMemoryLoaderForTest(byte[] zipBytes) throws IOException {
        return new InMemoryServiceRtLoader(zipBytes, NocStandardBootstrap.class.getClassLoader());
    }

    private static final class InMemoryServiceRtLoader extends ClassLoader {
        private final Map<String, byte[]> entries;

        private InMemoryServiceRtLoader(byte[] zipBytes, ClassLoader parent) throws IOException {
            super("noc-std-rt", parent);
            Map<String, byte[]> map = new HashMap<>();
            try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
                ZipEntry entry;
                while ((entry = zip.getNextEntry()) != null) {
                    if (!entry.isDirectory()) {
                        map.put(entry.getName(), zip.readAllBytes());
                    }
                }
            }
            this.entries = Collections.unmodifiableMap(map);
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            String path = name.replace('.', '/') + ".class";
            byte[] bytes = entries.get(path);
            if (bytes == null) {
                throw new ClassNotFoundException(name);
            }
            return defineClass(name, bytes, 0, bytes.length);
        }

        @Override
        public InputStream getResourceAsStream(String name) {
            byte[] bytes = entries.get(name);
            if (bytes != null) {
                return new ByteArrayInputStream(bytes);
            }
            return super.getResourceAsStream(name);
        }
    }

    private static byte[] buildVaultSlotBytes(String internalName) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
            DataOutputStream out = new DataOutputStream(baos);
            out.writeInt(0xCAFEBABE);
            out.writeShort(0);
            out.writeShort(61);
            out.writeShort(20);
            writeUtf8(out, internalName);
            out.writeByte(7);
            out.writeShort(1);
            writeUtf8(out, "java/lang/Object");
            out.writeByte(7);
            out.writeShort(3);
            writeUtf8(out, "read");
            writeUtf8(out, "()[Ljava/lang/Object;");
            writeUtf8(out, "Code");
            writeUtf8(out, "BootstrapMethods");
            writeUtf8(out, "java/lang/invoke/MethodHandles");
            out.writeByte(7);
            out.writeShort(9);
            writeUtf8(out, "classData");
            writeUtf8(out, "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;");
            out.writeByte(12);
            out.writeShort(11);
            out.writeShort(12);
            out.writeByte(10);
            out.writeShort(10);
            out.writeShort(13);
            out.writeByte(15);
            out.writeByte(6);
            out.writeShort(14);
            writeUtf8(out, "_");
            writeUtf8(out, "[Ljava/lang/Object;");
            out.writeByte(12);
            out.writeShort(16);
            out.writeShort(17);
            out.writeByte(17);
            out.writeShort(0);
            out.writeShort(18);
            out.writeShort(0x0030);
            out.writeShort(2);
            out.writeShort(4);
            out.writeShort(0);
            out.writeShort(0);
            out.writeShort(1);
            out.writeShort(0x0009);
            out.writeShort(5);
            out.writeShort(6);
            out.writeShort(1);
            out.writeShort(7);
            out.writeInt(15);
            out.writeShort(1);
            out.writeShort(0);
            out.writeInt(3);
            out.writeByte(0x12);
            out.writeByte(19);
            out.writeByte(0xB0);
            out.writeShort(0);
            out.writeShort(0);
            out.writeShort(1);
            out.writeShort(8);
            out.writeInt(6);
            out.writeShort(1);
            out.writeShort(15);
            out.writeShort(0);
            out.flush();
            return baos.toByteArray();
        } catch (IOException unexpected) {
            throw new AssertionError(unexpected);
        }
    }

    private static void writeUtf8(DataOutputStream out, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.writeByte(1);
        out.writeShort(bytes.length);
        out.write(bytes);
    }
}
