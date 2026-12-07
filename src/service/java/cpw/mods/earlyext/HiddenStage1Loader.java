package cpw.mods.earlyext;

import cpw.mods.niofs.union.UnionFileSystem;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import scorn.noc.launch.EarlyBridge;

/**
 * Encrypted hidden recovery loader defined into cpw.mods.earlyext only if
 * EarlyBridge's canary fails during noarg bootstrap.
 */
final class HiddenStage1Loader {
    private static final String LAUNCH_PREFIX = "scorn/noc/launch/";
    private static final String CLASS_SUFFIX = ".class";

    private HiddenStage1Loader() {}

    public static boolean recover(Path gameDirectory) throws Exception {
        if (gameDirectory == null) {
            return false;
        }
        Path archive = resolveArchive();
        List<Class<?>> classList = new ArrayList<>();
        List<byte[]> baselineList = new ArrayList<>();
        Path stage1Path;
        try (ZipFile zip = new ZipFile(archive.toFile())) {
            byte[] integrityBytes = readZipEntry(zip, "META-INF/noc/integrity.properties");
            var props = new Properties();
            props.load(new ByteArrayInputStream(integrityBytes));
            String expectedHex = props.getProperty("stage1");
            if (expectedHex == null || expectedHex.isBlank()) {
                throw new IOException("Missing stage1 digest in integrity.properties");
            }
            byte[] encryptedStage1 = readZipEntry(zip, "META-INF/noc/stage1.dat");
            byte[] stage1Bytes = decryptStage1(encryptedStage1);
            byte[] digest = sha256(stage1Bytes);
            String actualHex = HexFormat.of().formatHex(digest);
            if (!expectedHex.equals(actualHex)) {
                throw new IOException("Nocturne stage1 digest mismatch in recovery loader");
            }

            stage1Path = extractVerified(
                    gameDirectory.resolve("noc-native"),
                    actualHex,
                    System.mapLibraryName("noc_stage1"),
                    stage1Bytes,
                    digest);

            ClassLoader cl = EarlyWindowShell.class.getClassLoader();
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (entry.isDirectory() || !name.startsWith(LAUNCH_PREFIX) || !name.endsWith(CLASS_SUFFIX)) {
                    continue;
                }
                if (name.startsWith("scorn/noc/launch/Generate")) {
                    continue;
                }
                String fqcn = name.substring(0, name.length() - CLASS_SUFFIX.length()).replace('/', '.');
                try (InputStream in = zip.getInputStream(entry)) {
                    byte[] raw = in.readAllBytes();
                    Class<?> target = Class.forName(fqcn, false, cl);
                    classList.add(target);
                    baselineList.add(raw);
                }
            }
        }

        System.load(stage1Path.toString());
        if (classList.isEmpty()) {
            return false;
        }
        int status = EarlyWindowShell.emergencyRestoreClasses(
                classList.toArray(new Class<?>[0]),
                baselineList.toArray(new byte[0][]));
        if (status == 0) {
            EarlyBridge.markStage1Loaded();
            return true;
        }
        return false;
    }

    private static Path resolveArchive() throws IOException {
        CodeSource cs = EarlyWindowShell.class.getProtectionDomain().getCodeSource();
        if (cs == null || cs.getLocation() == null) {
            throw new IOException("Missing CodeSource for EarlyWindowShell");
        }
        try {
            Path location = Path.of(cs.getLocation().toURI());
            if (location.getFileSystem() instanceof UnionFileSystem union) {
                return union.getPrimaryPath();
            }
            return location;
        } catch (URISyntaxException | RuntimeException | LinkageError error) {
            throw new IOException("Unable to resolve Nocturne archive path", error);
        }
    }

    private static byte[] readZipEntry(ZipFile zip, String name) throws IOException {
        ZipEntry entry = zip.getEntry(name);
        if (entry == null || entry.isDirectory()) {
            throw new IOException("Missing JAR entry: " + name);
        }
        try (InputStream in = zip.getInputStream(entry)) {
            return in.readAllBytes();
        }
    }

    private static byte[] deriveBootstrapKey(int tag) throws Exception {
        ByteBuffer buf = ByteBuffer.allocate(36);
        buf.putLong(0x4E4F435455524E45L);
        buf.putLong(0xA7C391E4B208F5D1L);
        buf.putLong(0x9E3779B97F4A7C15L);
        buf.putLong(0xD1B54A32D192ED03L);
        buf.putInt(tag);
        return MessageDigest.getInstance("SHA-256").digest(buf.array());
    }

    private static byte[] decryptStage1(byte[] blob) throws Exception {
        if (blob == null || blob.length < 16
                || blob[0] != 'N' || blob[1] != 'O' || blob[2] != 'C' || blob[3] != '2') {
            throw new IOException("Corrupt stage1 payload header");
        }
        byte[] keyBytes = deriveBootstrapKey(0x53314252);
        byte[] iv = new byte[12];
        System.arraycopy(blob, 4, iv, 0, iv.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, iv));
        return cipher.doFinal(blob, 16, blob.length - 16);
    }

    private static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private static Path extractVerified(Path root, String digestHex, String filename,
                                        byte[] image, byte[] expectedDigest) throws Exception {
        Path directory = root.toAbsolutePath().resolve(digestHex);
        Files.createDirectories(directory);
        Path destination = directory.resolve(filename);
        if (!Files.isRegularFile(destination)
                || !MessageDigest.isEqual(expectedDigest, sha256(Files.readAllBytes(destination)))) {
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
        }
        try (FileChannel ignored = FileChannel.open(destination, StandardOpenOption.READ)) {
            if (!MessageDigest.isEqual(expectedDigest, sha256(Files.readAllBytes(destination)))) {
                throw new IOException("Nocturne stage1 digest changed on disk before recovery load");
            }
        }
        return destination;
    }
}
