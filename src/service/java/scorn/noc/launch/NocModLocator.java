package scorn.noc.launch;

import cpw.mods.niofs.union.UnionFileSystem;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URISyntaxException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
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
    private static byte[] cachedGameBytes;
    private static Path cachedGamePath;

    static {
        NocStandardBootstrap.ensureBootstrapped();
    }

    static boolean isStandardEdition() {
        return true;
    }

    static boolean isNoArgEdition() {
        return false;
    }

    @Override
    public String name() {
        return "noc-game";
    }

    @Override
    public void initArguments(Map<String, ?> arguments) {}

    @Override
    public Stream<Path> scanCandidates() {
        try {
            return Stream.of(gamePayloadPath());
        } catch (IOException error) {
            throw new UncheckedIOException("Unable to locate the embedded Nocturne game mod", error);
        }
    }

    static synchronized byte[] gamePayloadBytes() throws IOException {
        if (cachedGameBytes == null) {
            cachedGameBytes = decrypt("game-jar", resource(NocModLocator.class, PAYLOAD));
        }
        return cachedGameBytes;
    }

    static synchronized Path gamePayloadPath() throws IOException {
        if (cachedGamePath == null) {
            cachedGamePath = NocMemoryFs.mountJar("noc-game.jar", gamePayloadBytes());
        }
        return cachedGamePath;
    }

    static final boolean nativeDigestVerified = false;
    static final boolean stage1DigestVerified = false;

    static byte[] decrypt(String domain, byte[] blob) throws IOException {
        if (blob.length < 16 || blob[0] != 'N' || blob[1] != 'O' || blob[2] != 'C' || blob[3] != '2') {
            throw new IOException("Corrupt Nocturne encrypted payload header for " + domain);
        }
        try {
            byte[] keyBytes = MessageDigest.getInstance("SHA-256")
                    .digest(("nocturne-l1-key:" + domain + ":a7c391e4b208f5d1").getBytes(StandardCharsets.UTF_8));
            byte[] iv = new byte[12];
            System.arraycopy(blob, 4, iv, 0, iv.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, iv));
            return cipher.doFinal(blob, 16, blob.length - 16);
        } catch (GeneralSecurityException error) {
            throw new IOException("Failed to decrypt Nocturne payload for " + domain, error);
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
