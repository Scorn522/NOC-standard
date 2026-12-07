package scorn.noc.launch;

import cpw.mods.niofs.union.UnionFileSystem;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.fml.loading.moddiscovery.AbstractJarFileModLocator;

public final class NocModLocator extends AbstractJarFileModLocator {
    private static final String PAYLOAD = "/META-INF/noc/payload.dat";
    private static final String NATIVE_PAYLOAD = "/META-INF/noc/native.dat";
    private static final String STAGE1_PAYLOAD = "/META-INF/noc/stage1.dat";
    static final int DOMAIN_NATIVE_BRIDGE = 1;
    static final int DOMAIN_GAME_JAR = 2;
    private static final int TAG_STAGE1_BOOTSTRAP = 0x53314252;
    private static byte[] cachedGameBytes;
    private static Path cachedGamePath;
    private static volatile Boolean standardEdition;
    private static volatile Boolean noArgEdition;

    static boolean isStandardEdition() {
        return false;
    }

    static boolean isNoArgEdition() {
        return true;
    }

    public static int canary(int seed) {
        return seed ^ 0x5A3C19E7;
    }

    @Override
    public String name() {
        return "noc-game";
    }

    @Override
    public void initArguments(Map<String, ?> arguments) {
        if (!isStandardEdition()) {
            initializeWhenGameDirectoryIsAvailable();
            EarlyBridge.completeAgentHandoff();
            LaunchPipelineGuard.installModLauncherGuards();
        }
    }

    private static void initializeWhenGameDirectoryIsAvailable() {
        Path directory = FMLPaths.GAMEDIR.get();
        if (directory != null) EarlyBridge.initialize(directory);
    }

    @Override
    public Stream<Path> scanCandidates() {
        if (!isStandardEdition()) {
            initializeWhenGameDirectoryIsAvailable();
            EarlyBridge.completeAgentHandoff();
            LaunchPipelineGuard.installModLauncherGuards();
        }
        try {
            return Stream.of(gamePayloadPath());
        } catch (IOException error) {
            throw new UncheckedIOException("Unable to locate the embedded Nocturne game mod", error);
        }
    }

    static synchronized byte[] gamePayloadBytes() throws IOException {
        if (cachedGameBytes == null) {
            if (!EarlyBridge.isStage1Loaded() && !EarlyBridge.isAgentBoot()) {
                Path gameDir = FMLPaths.GAMEDIR.get();
                if (gameDir == null) {
                    gameDir = Path.of(".");
                }
                try {
                    loadVerifiedStage1(gameDir, System.mapLibraryName("noc_stage1"));
                } catch (NoSuchAlgorithmException error) {
                    throw new IOException("SHA-256 unavailable while loading Nocturne stage1", error);
                }
            }
            cachedGameBytes = EarlyBridge.decryptNativePayload(
                    DOMAIN_GAME_JAR, resource(NocModLocator.class, PAYLOAD));
        }
        return cachedGameBytes;
    }

    static synchronized Path gamePayloadPath() throws IOException {
        if (cachedGamePath == null) {
            byte[] bytes = gamePayloadBytes();
            try {
                Path mem = NocMemoryFs.mountJar("noc-game.jar", bytes);
                if (mem != null) {
                    cachedGamePath = mem;
                    return cachedGamePath;
                }
            } catch (Throwable ignored) {
                // Fall back to verified on-disk extraction if NocMemoryFs was altered pre-bootstrap.
            }
            Path gameDir = FMLPaths.GAMEDIR.get();
            if (gameDir == null) {
                gameDir = Path.of(".");
            }
            try {
                String tag = HexFormat.of().formatHex(digest(bytes)).substring(0, 16);
                Path extracted = extract(gameDir.resolve("noc-native"), "noc-game-" + tag + ".jar", bytes);
                EarlyBridge.protectArchivePath(extracted);
                cachedGamePath = extracted;
            } catch (NoSuchAlgorithmException error) {
                throw new IOException("SHA-256 unavailable while staging fallback game JAR", error);
            }
        }
        return cachedGamePath;
    }

    static volatile boolean nativeDigestVerified;
    static volatile boolean stage1DigestVerified = true;

    private static java.util.Properties loadIntegrityProperties() throws IOException {
        var expected = new java.util.Properties();
        expected.load(new ByteArrayInputStream(resource(NocModLocator.class, "/META-INF/noc/integrity.properties")));
        return expected;
    }

    static Path stage1Library(Path gameDirectory, String filename) throws IOException, NoSuchAlgorithmException {
        byte[] library = decryptStage1Bootstrap(resource(NocModLocator.class, STAGE1_PAYLOAD));
        var expected = loadIntegrityProperties();
        stage1DigestVerified = HexFormat.of().formatHex(digest(library)).equals(expected.getProperty("stage1"));
        if (!stage1DigestVerified) throw new IOException("Nocturne stage1 payload digest mismatch");
        return extract(gameDirectory.resolve("noc-native"), filename, library);
    }

    static Path verifyAgentStage1(String agentPath) throws IOException, NoSuchAlgorithmException {
        byte[] library = decryptStage1Bootstrap(resource(NocModLocator.class, STAGE1_PAYLOAD));
        byte[] expectedDigest = digest(library);
        var expected = loadIntegrityProperties();
        stage1DigestVerified = HexFormat.of().formatHex(expectedDigest).equals(expected.getProperty("stage1"));
        if (!stage1DigestVerified) throw new IOException("Nocturne stage1 payload digest mismatch");
        Path destination = Path.of(agentPath);
        if (!Files.isRegularFile(destination)) {
            throw new IOException("Missing Nocturne -agentpath stage1 binary on disk: " + destination);
        }
        try (FileChannel ignored = FileChannel.open(destination, StandardOpenOption.READ)) {
            if (!MessageDigest.isEqual(expectedDigest, digest(Files.readAllBytes(destination)))) {
                throw new IOException("Nocturne -agentpath stage1 digest mismatch on disk");
            }
        }
        return destination;
    }

    static Path ensureVerifiedStage1LoadedForCli(Path gameDirectory, String filename)
            throws IOException, NoSuchAlgorithmException {
        return loadVerifiedStage1(gameDirectory, filename);
    }

    static Path loadVerifiedStage1(Path gameDirectory, String filename) throws IOException, NoSuchAlgorithmException {
        byte[] library = decryptStage1Bootstrap(resource(NocModLocator.class, STAGE1_PAYLOAD));
        byte[] expectedDigest = digest(library);
        var expected = loadIntegrityProperties();
        stage1DigestVerified = HexFormat.of().formatHex(expectedDigest).equals(expected.getProperty("stage1"));
        if (!stage1DigestVerified) throw new IOException("Nocturne stage1 payload digest mismatch");
        Path destination = extract(gameDirectory.resolve("noc-native"), filename, library);
        if (EarlyBridge.isStage1Loaded()) {
            return destination;
        }
        try (FileChannel ignored = FileChannel.open(destination, StandardOpenOption.READ)) {
            if (!MessageDigest.isEqual(expectedDigest, digest(Files.readAllBytes(destination)))) {
                throw new IOException("Nocturne stage1 digest changed on disk before load");
            }
            System.load(destination.toString());
            EarlyBridge.markStage1Loaded();
            LaunchPipelineGuard.scrubLoadedLibraryRecord("noc_stage1");
        }
        return destination;
    }

    static byte[] encryptedNativePayloadBytes() throws IOException {
        return resource(NocModLocator.class, NATIVE_PAYLOAD);
    }

    static void markNativeDigestVerified(boolean verified) {
        nativeDigestVerified = verified;
    }

    static byte[] nativeLibraryBytes() throws IOException, NoSuchAlgorithmException {
        byte[] library = EarlyBridge.decryptNativePayload(DOMAIN_NATIVE_BRIDGE, encryptedNativePayloadBytes());
        var expected = loadIntegrityProperties();
        nativeDigestVerified = HexFormat.of().formatHex(digest(library)).equals(expected.getProperty("native"));
        if (!nativeDigestVerified) throw new IOException("Nocturne native payload digest mismatch");
        return library;
    }

    static Path nativeLibrary(Path gameDirectory, String filename) throws IOException, NoSuchAlgorithmException {
        byte[] library = nativeLibraryBytes();
        return extract(gameDirectory.resolve("noc-native"), filename, library);
    }

    static byte[] bridgeBytes(byte[] gameJarBytes) throws IOException {
        try (var zip = new ZipInputStream(new ByteArrayInputStream(gameJarBytes))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                if ("scorn/noc/NativeBridge.class".equals(entry.getName()) && !entry.isDirectory()) {
                    return zip.readAllBytes();
                }
            }
        }
        throw new IOException("Missing scorn/noc/NativeBridge.class in decrypted Nocturne payload");
    }

    private static byte[] deriveBootstrapKey(int tag) throws NoSuchAlgorithmException {
        ByteBuffer buf = ByteBuffer.allocate(36);
        buf.putLong(0x4E4F435455524E45L);
        buf.putLong(0xA7C391E4B208F5D1L);
        buf.putLong(0x9E3779B97F4A7C15L);
        buf.putLong(0xD1B54A32D192ED03L);
        buf.putInt(tag);
        return MessageDigest.getInstance("SHA-256").digest(buf.array());
    }

    static byte[] decryptStage1Bootstrap(byte[] blob) throws IOException {
        if (blob == null || blob.length < 16 || blob[0] != 'N' || blob[1] != 'O' || blob[2] != 'C' || blob[3] != '2') {
            throw new IOException("Corrupt Nocturne encrypted payload header for stage1 bootstrap");
        }
        try {
            byte[] keyBytes = deriveBootstrapKey(TAG_STAGE1_BOOTSTRAP);
            byte[] iv = new byte[12];
            System.arraycopy(blob, 4, iv, 0, iv.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, iv));
            return cipher.doFinal(blob, 16, blob.length - 16);
        } catch (GeneralSecurityException error) {
            throw new IOException("Failed to decrypt Nocturne stage1 bootstrap payload", error);
        }
    }

    static byte[] resource(Class<?> anchor, String name) throws IOException {
        Throwable lookupFailure = null;
        InputStream resource = null;
        try {
            resource = anchor.getResourceAsStream(name);
        } catch (RuntimeException | LinkageError error) {
            lookupFailure = error;
        }
        if (resource != null) {
            try (var input = resource) {
                return input.readAllBytes();
            }
        }

        String entry = name.startsWith("/") ? name.substring(1) : anchor.getPackageName().replace('.', '/') + "/" + name;
        try {
            return archiveEntry(codeSourceArchive(anchor), entry);
        } catch (IOException error) {
            if (lookupFailure != null) error.addSuppressed(lookupFailure);
            throw error;
        }
    }

    static Path resolveSelfArchivePath(Class<?> anchor) {
        if (anchor == null) return null;
        try {
            return codeSourceArchive(anchor);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Path codeSourceArchive(Class<?> anchor) throws IOException {
        var source = anchor.getProtectionDomain().getCodeSource();
        if (source == null || source.getLocation() == null) {
            throw new IOException("No CodeSource for Nocturne service " + anchor.getName());
        }
        try {
            Path location = Path.of(source.getLocation().toURI());
            if (location.getFileSystem() instanceof UnionFileSystem union) {
                // Resolve Forge's union URL through the filesystem instead of parsing its key.
                return union.getPrimaryPath();
            }
            return location;
        } catch (URISyntaxException | RuntimeException | LinkageError error) {
            throw new IOException("Unable to resolve the physical Nocturne archive at " + source.getLocation(), error);
        }
    }

    private static byte[] archiveEntry(Path archive, String name) throws IOException {
        try (var jar = new ZipFile(archive.toFile())) {
            var entry = jar.getEntry(name);
            if (entry == null || entry.isDirectory()) {
                throw new IOException("Missing Nocturne resource " + name + " in " + archive);
            }
            try (var input = jar.getInputStream(entry)) {
                return input.readAllBytes();
            }
        }
    }

    private static byte[] digest(byte[] content) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(content);
    }

    static Path extract(Path root, String filename, byte[] image)
            throws IOException, NoSuchAlgorithmException {
        byte[] expected = digest(image);
        Path directory = root.toAbsolutePath().resolve(HexFormat.of().formatHex(expected));
        Files.createDirectories(directory);
        Path destination = directory.resolve(filename);
        if (Files.isRegularFile(destination) && MessageDigest.isEqual(expected, digest(Files.readAllBytes(destination)))) {
            return destination;
        }
        Path staged = Files.createTempFile(directory, "bridge-", ".tmp");
        try {
            Files.write(staged, image);
            try {
                Files.move(staged, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException unsupported) {
                Files.move(staged, destination, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(staged);
        }
        return destination;
    }
}
