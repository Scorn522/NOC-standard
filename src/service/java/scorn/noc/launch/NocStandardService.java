package scorn.noc.launch;

import cpw.mods.modlauncher.api.IEnvironment;
import cpw.mods.modlauncher.api.IModuleLayerManager;
import cpw.mods.modlauncher.api.ITransformationService;
import cpw.mods.modlauncher.api.ITransformer;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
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
 * Pure-Java ModLauncher transformation service for the Standard edition.
 * Decrypts and loads the isolated Standard runtime plugin from {@code META-INF/noc/service.dat}
 * via an in-memory {@link URLClassLoader} and performs pure-Java {@code jdk.attach} self-attach
 * when running from the packaged Standard jar.
 */
public final class NocStandardService implements ITransformationService {
    private static final Logger LOGGER = LoggerFactory.getLogger(NocStandardService.class);
    private static final String SERVICE_PAYLOAD = "/META-INF/noc/service.dat";
    private static final String RUNTIME_PLUGIN_CLASS = "scorn.noc.runtime.NocStandardPlugin";
    private static final String FALLBACK_PLUGIN_CLASS = "scorn.noc.launch.NocStandardPlugin";
    private static volatile BooleanSupplier activator;
    private static volatile URLClassLoader runtimeLoader;
    private static volatile boolean attachAttempted;

    public NocStandardService() {
        ensureActivated();
    }

    static void ensureBootstrapped() {
        ensureActivated();
    }

    @Override
    public String name() {
        return "noc_standard";
    }

    @Override
    public void initialize(IEnvironment environment) {
        ensureActivated();
    }

    @Override
    public void onLoad(IEnvironment env, Set<String> otherServices) {
        ensureActivated();
    }

    @Override
    public List<Resource> beginScanning(IEnvironment environment) {
        ensureActivated();
        return List.of();
    }

    @Override
    public List<Resource> completeScan(IModuleLayerManager moduleManager) {
        ensureActivated();
        return List.of();
    }

    @SuppressWarnings("rawtypes")
    @Override
    public List<ITransformer> transformers() {
        ensureActivated();
        return List.of();
    }

    private static synchronized void ensureActivated() {
        try {
            if (activator == null) {
                byte[] encrypted = readOptionalServicePayload();
                if (encrypted != null) {
                    byte[] zipBytes = NocModLocator.decrypt("service-rt", encrypted);
                    Map<String, byte[]> entries = unpackEntries(zipBytes);
                    URL root = new URL("nocmem", "", -1, "/noc-rt/", new MemStreamHandler(entries));
                    runtimeLoader = new URLClassLoader(
                            "noc-std-rt",
                            new URL[]{root},
                            NocStandardService.class.getClassLoader());
                    Class<?> cls = Class.forName(RUNTIME_PLUGIN_CLASS, true, runtimeLoader);
                    activator = (BooleanSupplier) cls.getConstructor().newInstance();
                } else {
                    Class<?> cls = Class.forName(FALLBACK_PLUGIN_CLASS);
                    activator = (BooleanSupplier) cls.getConstructor().newInstance();
                }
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
        Path selfJar = resolveSelfJarPath();
        if (selfJar == null) {
            attachAttempted = true;
            return;
        }
        attachAttempted = true;
        byte[] gameBytes;
        try {
            gameBytes = NocModLocator.gamePayloadBytes();
        } catch (IOException failure) {
            LOGGER.warn("Nocturne Standard unable to load game payload for self-attach", failure);
            return;
        }
        String pid = Long.toString(ProcessHandle.current().pid());
        Object attachedInst = tryAttachChannel1(selfJar, pid);
        if (attachedInst == null) {
            attachedInst = tryAttachChannel2(selfJar, pid);
        }
        if (attachedInst != null) {
            if (activator instanceof Function<?, ?> fn) {
                ((Function<Object, Object>) fn).apply(new Object[]{attachedInst, gameBytes});
            }
            return;
        }
        // Channel 3 fallback handoff: consumed in-process via LWJGL WinBase + JNI once LWJGL loads.
        System.getProperties().put("scorn.noc.standard.selfJarPath", selfJar.toString());
        Consumer<Object> lateBridge = inst -> {
            if (inst != null && activator instanceof Function<?, ?> fn) {
                ((Function<Object, Object>) fn).apply(new Object[]{inst, gameBytes});
            }
        };
        System.getProperties().put("scorn.noc.standard.lateAttachFn", lateBridge);
        LOGGER.warn("Nocturne Standard early self-attach deferred to in-process Channel 3 fallback");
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

    private static MethodHandles.Lookup resolveImplLookup() {
        try {
            Field unsafeField = Unsafe.class.getDeclaredField("theUnsafe");
            unsafeField.setAccessible(true);
            Unsafe unsafe = (Unsafe) unsafeField.get(null);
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
        Field unsafeField = Unsafe.class.getDeclaredField("theUnsafe");
        unsafeField.setAccessible(true);
        Unsafe unsafe = (Unsafe) unsafeField.get(null);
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
            CodeSource cs = NocStandardService.class.getProtectionDomain().getCodeSource();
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
            return NocModLocator.resource(NocStandardService.class, SERVICE_PAYLOAD);
        } catch (IOException ignored) {
            return null;
        }
    }

    private static Map<String, byte[]> unpackEntries(byte[] zipBytes) throws IOException {
        Map<String, byte[]> entries = new HashMap<>();
        try (var zip = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName();
                while (name.startsWith("/")) {
                    name = name.substring(1);
                }
                entries.put(name, zip.readAllBytes());
            }
        }
        return entries;
    }

    private static final class MemStreamHandler extends URLStreamHandler {
        private final Map<String, byte[]> entries;

        private MemStreamHandler(Map<String, byte[]> entries) {
            this.entries = entries;
        }

        @Override
        protected URLConnection openConnection(URL url) throws IOException {
            String path = url.getPath();
            if (path == null) {
                throw new FileNotFoundException(String.valueOf(url));
            }
            if (path.startsWith("/noc-rt/")) {
                path = path.substring("/noc-rt/".length());
            } else if (path.startsWith("/")) {
                path = path.substring(1);
            }
            byte[] data = entries.get(path);
            if (data == null) {
                throw new FileNotFoundException(path);
            }
            return new MemUrlConnection(url, data);
        }
    }

    private static final class MemUrlConnection extends URLConnection {
        private final byte[] data;

        private MemUrlConnection(URL url, byte[] data) {
            super(url);
            this.data = data;
        }

        @Override
        public void connect() {
            connected = true;
        }

        @Override
        public int getContentLength() {
            return data.length;
        }

        @Override
        public long getContentLengthLong() {
            return data.length;
        }

        @Override
        public InputStream getInputStream() {
            return new ByteArrayInputStream(data);
        }
    }
}
