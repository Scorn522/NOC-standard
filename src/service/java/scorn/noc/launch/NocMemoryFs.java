package scorn.noc.launch;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.NonWritableChannelException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.AccessMode;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryStream;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.ReadOnlyFileSystemException;
import java.nio.file.StandardOpenOption;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.nio.file.spi.FileSystemProvider;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import sun.misc.Unsafe;

/**
 * Minimal read-only in-memory NIO FileSystem backing the decrypted game JAR without disk extraction.
 */
final class NocMemoryFs extends FileSystem {
    private static volatile FileTime epochTime = FileTime.fromMillis(0L);
    private static volatile Provider sharedProviderInstance = new Provider();
    private static volatile Map<String, NocMemoryFs> mountedMounts = new ConcurrentHashMap<>();
    private static volatile NocMemoryFs defaultMount;
    private static volatile boolean providerRegistered;

    static {
        ensureProviderRegistered();
    }

    private static FileTime epoch() {
        FileTime t = epochTime;
        if (t == null) {
            t = FileTime.fromMillis(0L);
            epochTime = t;
        }
        return t;
    }

    private static Provider sharedProvider() {
        Provider p = sharedProviderInstance;
        if (p == null) {
            synchronized (NocMemoryFs.class) {
                p = sharedProviderInstance;
                if (p == null) {
                    p = new Provider();
                    sharedProviderInstance = p;
                }
            }
        }
        return p;
    }

    private static Map<String, NocMemoryFs> mounted() {
        Map<String, NocMemoryFs> m = mountedMounts;
        if (m == null) {
            synchronized (NocMemoryFs.class) {
                m = mountedMounts;
                if (m == null) {
                    m = new ConcurrentHashMap<>();
                    mountedMounts = m;
                }
            }
        }
        return m;
    }

    private final String entryName;
    private final byte[] content;
    private final MemPath root;
    private final MemPath entryPath;

    private NocMemoryFs(String entryName, byte[] content) {
        this.entryName = entryName;
        this.content = content;
        this.root = new MemPath(this, "/");
        this.entryPath = new MemPath(this, "/" + entryName);
    }

    static Path mountJar(String filename, byte[] content) {
        ensureProviderRegistered();
        preloadNested();
        NocMemoryFs fs = new NocMemoryFs(filename, content);
        mounted().put(fs.entryPath.normalized, fs);
        defaultMount = fs;
        return fs.entryPath;
    }

    static void preloadNested() {
        Class<?>[] nested = {
            Provider.class, MemPath.class, MemAttrs.class,
            MemChannel.class, MemDirStream.class, MemAttrView.class
        };
        if (nested.length == 0) {
            throw new IllegalStateException();
        }
    }

    static void ensureProviderRegistered() {
        if (providerRegistered) {
            return;
        }
        try {
            List<FileSystemProvider> current = FileSystemProvider.installedProviders();
            for (FileSystemProvider existing : current) {
                if ("nocmem".equalsIgnoreCase(existing.getScheme())) {
                    providerRegistered = true;
                    return;
                }
            }
            Field unsafeField = Unsafe.class.getDeclaredField("theUnsafe");
            unsafeField.setAccessible(true);
            Unsafe unsafe = (Unsafe) unsafeField.get(null);
            Field lockField = FileSystemProvider.class.getDeclaredField("lock");
            Object lock = unsafe.getObject(unsafe.staticFieldBase(lockField), unsafe.staticFieldOffset(lockField));
            Field providersField = FileSystemProvider.class.getDeclaredField("installedProviders");
            Object base = unsafe.staticFieldBase(providersField);
            long offset = unsafe.staticFieldOffset(providersField);
            synchronized (lock != null ? lock : NocMemoryFs.class) {
                @SuppressWarnings("unchecked")
                List<FileSystemProvider> latest = (List<FileSystemProvider>) unsafe.getObjectVolatile(base, offset);
                if (latest == null) {
                    latest = FileSystemProvider.installedProviders();
                }
                for (FileSystemProvider existing : latest) {
                    if ("nocmem".equalsIgnoreCase(existing.getScheme())) {
                        providerRegistered = true;
                        return;
                    }
                }
                List<FileSystemProvider> updated = new ArrayList<>(latest.size() + 1);
                updated.addAll(latest);
                updated.add(sharedProvider());
                unsafe.putObjectVolatile(base, offset, Collections.unmodifiableList(updated));
                providerRegistered = true;
            }
        } catch (Throwable ignored) {
        }
    }

    private static NocMemoryFs resolveMount(URI uri) {
        if (uri != null) {
            String path = uri.getPath();
            if (path != null && !path.isEmpty()) {
                Map<String, NocMemoryFs> map = mounted();
                NocMemoryFs exact = map.get(path);
                if (exact != null) {
                    return exact;
                }
                for (Map.Entry<String, NocMemoryFs> entry : map.entrySet()) {
                    String prefix = entry.getKey();
                    if (path.equals(prefix) || path.startsWith(prefix + "/")) {
                        return entry.getValue();
                    }
                }
            }
        }
        return defaultMount;
    }

    private boolean isRootPath(MemPath path) {
        return "/".equals(path.normalized);
    }

    private boolean isEntryPath(MemPath path) {
        return entryPath.normalized.equals(path.normalized);
    }

    @Override
    public FileSystemProvider provider() {
        return sharedProvider();
    }

    @Override
    public void close() {}

    @Override
    public boolean isOpen() {
        return true;
    }

    @Override
    public boolean isReadOnly() {
        return true;
    }

    @Override
    public String getSeparator() {
        return "/";
    }

    @Override
    public Iterable<Path> getRootDirectories() {
        return List.of(root);
    }

    @Override
    public Iterable<FileStore> getFileStores() {
        return List.of();
    }

    @Override
    public Set<String> supportedFileAttributeViews() {
        return Set.of("basic");
    }

    @Override
    public Path getPath(String first, String... more) {
        if (more.length == 0) {
            return new MemPath(this, first);
        }
        var builder = new StringBuilder(first);
        for (String segment : more) {
            if (!segment.isEmpty()) {
                if (builder.length() > 0 && builder.charAt(builder.length() - 1) != '/') {
                    builder.append('/');
                }
                builder.append(segment);
            }
        }
        return new MemPath(this, builder.toString());
    }

    @Override
    public PathMatcher getPathMatcher(String syntaxAndPattern) {
        throw new UnsupportedOperationException();
    }

    @Override
    public UserPrincipalLookupService getUserPrincipalLookupService() {
        throw new UnsupportedOperationException();
    }

    @Override
    public WatchService newWatchService() {
        throw new UnsupportedOperationException();
    }

    static final class Provider extends FileSystemProvider {
        private MemPath check(Path path) {
            if (!(path instanceof MemPath mem)) {
                throw new IllegalArgumentException("Foreign path: " + path);
            }
            return mem;
        }

        private NocMemoryFs requireMount(URI uri) {
            NocMemoryFs fs = resolveMount(uri);
            if (fs == null) {
                throw new java.nio.file.FileSystemNotFoundException("No nocmem mount for URI: " + uri);
            }
            return fs;
        }

        @Override
        public String getScheme() {
            return "nocmem";
        }

        @Override
        public FileSystem newFileSystem(URI uri, Map<String, ?> env) {
            return requireMount(uri);
        }

        @Override
        public FileSystem getFileSystem(URI uri) {
            return requireMount(uri);
        }

        @Override
        public Path getPath(URI uri) {
            NocMemoryFs fs = requireMount(uri);
            String path = uri.getPath();
            return fs.getPath(path == null || path.isEmpty() ? "/" : path);
        }

        @Override
        public InputStream newInputStream(Path path, OpenOption... options) throws IOException {
            MemPath mem = check(path);
            for (OpenOption option : options) {
                if (option != StandardOpenOption.READ) {
                    throw new UnsupportedOperationException("Unsupported open option: " + option);
                }
            }
            if (!mem.fs.isEntryPath(mem)) {
                throw new NoSuchFileException(mem.toString());
            }
            return new ByteArrayInputStream(mem.fs.content);
        }

        @Override
        public SeekableByteChannel newByteChannel(Path path, Set<? extends OpenOption> options,
                FileAttribute<?>... attrs) throws IOException {
            MemPath mem = check(path);
            for (OpenOption option : options) {
                if (option != StandardOpenOption.READ) {
                    throw new ReadOnlyFileSystemException();
                }
            }
            if (!mem.fs.isEntryPath(mem)) {
                throw new NoSuchFileException(mem.toString());
            }
            return new MemChannel(mem.fs.content);
        }

        @Override
        public DirectoryStream<Path> newDirectoryStream(Path dir, DirectoryStream.Filter<? super Path> filter)
                throws IOException {
            MemPath mem = check(dir);
            if (!mem.fs.isRootPath(mem)) {
                throw new NoSuchFileException(mem.toString());
            }
            List<Path> list = filter == null || filter.accept(mem.fs.entryPath)
                    ? List.of(mem.fs.entryPath) : List.of();
            return new MemDirStream(list);
        }

        @Override
        public void createDirectory(Path dir, FileAttribute<?>... attrs) {
            throw new ReadOnlyFileSystemException();
        }

        @Override
        public void delete(Path path) {
            throw new ReadOnlyFileSystemException();
        }

        @Override
        public void copy(Path source, Path target, CopyOption... options) {
            throw new ReadOnlyFileSystemException();
        }

        @Override
        public void move(Path source, Path target, CopyOption... options) {
            throw new ReadOnlyFileSystemException();
        }

        @Override
        public boolean isSameFile(Path path, Path path2) {
            return path instanceof MemPath left && path2 instanceof MemPath right
                    && left.fs == right.fs && left.normalized.equals(right.normalized);
        }

        @Override
        public boolean isHidden(Path path) {
            return false;
        }

        @Override
        public FileStore getFileStore(Path path) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void checkAccess(Path path, AccessMode... modes) throws IOException {
            MemPath mem = check(path);
            if (!mem.fs.isRootPath(mem) && !mem.fs.isEntryPath(mem)) {
                throw new NoSuchFileException(mem.toString());
            }
            for (AccessMode mode : modes) {
                if (mode == AccessMode.WRITE) {
                    throw new AccessDeniedException(mem.toString());
                }
            }
        }

        @Override
        public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
            if (type != BasicFileAttributeView.class) {
                return null;
            }
            MemPath mem = check(path);
            return type.cast(new MemAttrView(this, mem, options));
        }

        @Override
        public <A extends BasicFileAttributes> A readAttributes(Path path, Class<A> type, LinkOption... options)
                throws IOException {
            if (type != BasicFileAttributes.class) {
                throw new UnsupportedOperationException("Unsupported attribute type: " + type);
            }
            MemPath mem = check(path);
            if (mem.fs.isEntryPath(mem)) {
                return type.cast(new MemAttrs(false, mem.fs.content.length));
            }
            if (mem.fs.isRootPath(mem)) {
                return type.cast(new MemAttrs(true, 0L));
            }
            throw new NoSuchFileException(mem.toString());
        }

        @Override
        public Map<String, Object> readAttributes(Path path, String attributes, LinkOption... options)
                throws IOException {
            BasicFileAttributes attrs = readAttributes(path, BasicFileAttributes.class, options);
            Map<String, Object> map = new HashMap<>();
            map.put("isRegularFile", attrs.isRegularFile());
            map.put("isDirectory", attrs.isDirectory());
            map.put("isSymbolicLink", false);
            map.put("isOther", false);
            map.put("size", attrs.size());
            map.put("lastModifiedTime", epoch());
            map.put("lastAccessTime", epoch());
            map.put("creationTime", epoch());
            return map;
        }

        @Override
        public void setAttribute(Path path, String attribute, Object value, LinkOption... options) {
            throw new ReadOnlyFileSystemException();
        }
    }

    static final class MemPath implements Path {
        private final NocMemoryFs fs;
        private final String raw;
        private final String normalized;
        private final List<String> names;

        MemPath(NocMemoryFs fs, String raw) {
            this.fs = fs;
            this.raw = raw.isEmpty() ? "" : raw;
            String clean = raw.replace('\\', '/');
            boolean abs = clean.startsWith("/");
            List<String> parts = new ArrayList<>();
            for (String seg : clean.split("/")) {
                if (seg.isEmpty() || ".".equals(seg)) continue;
                if ("..".equals(seg)) {
                    if (!parts.isEmpty() && !"..".equals(parts.get(parts.size() - 1))) {
                        parts.remove(parts.size() - 1);
                    } else if (!abs) {
                        parts.add(seg);
                    }
                } else {
                    parts.add(seg);
                }
            }
            this.names = Collections.unmodifiableList(parts);
            this.normalized = (abs ? "/" : "") + String.join("/", parts);
        }

        @Override
        public FileSystem getFileSystem() {
            return fs;
        }

        @Override
        public boolean isAbsolute() {
            return raw.startsWith("/");
        }

        @Override
        public Path getRoot() {
            return isAbsolute() ? fs.root : null;
        }

        @Override
        public Path getFileName() {
            return names.isEmpty() ? null : new MemPath(fs, names.get(names.size() - 1));
        }

        @Override
        public Path getParent() {
            if (names.isEmpty()) return null;
            if (names.size() == 1) return isAbsolute() ? fs.root : null;
            String prefix = isAbsolute() ? "/" : "";
            return new MemPath(fs, prefix + String.join("/", names.subList(0, names.size() - 1)));
        }

        @Override
        public int getNameCount() {
            return names.size();
        }

        @Override
        public Path getName(int index) {
            return new MemPath(fs, names.get(index));
        }

        @Override
        public Path subpath(int beginIndex, int endIndex) {
            return new MemPath(fs, String.join("/", names.subList(beginIndex, endIndex)));
        }

        @Override
        public boolean startsWith(Path other) {
            return other instanceof MemPath mem && mem.fs == fs && toString().startsWith(mem.toString());
        }

        @Override
        public boolean endsWith(Path other) {
            return other instanceof MemPath mem && mem.fs == fs && toString().endsWith(mem.toString());
        }

        @Override
        public Path normalize() {
            return new MemPath(fs, normalized.isEmpty() ? "." : normalized);
        }

        @Override
        public Path resolve(Path other) {
            MemPath mem = (MemPath) other;
            if (mem.isAbsolute()) return mem;
            if (mem.raw.isEmpty()) return this;
            if ("/".equals(normalized)) return new MemPath(fs, "/" + mem.raw);
            return new MemPath(fs, normalized + "/" + mem.raw);
        }

        @Override
        public Path relativize(Path other) {
            MemPath mem = (MemPath) other;
            if (equals(mem)) return new MemPath(fs, "");
            if (isRootPathCheck() && mem.isAbsolute()) {
                return new MemPath(fs, mem.normalized.substring(1));
            }
            throw new IllegalArgumentException("Cannot relativize " + other + " against " + this);
        }

        private boolean isRootPathCheck() {
            return "/".equals(normalized);
        }

        @Override
        public URI toUri() {
            String absPath = toAbsolutePath().normalized;
            return URI.create("nocmem://" + absPath);
        }

        @Override
        public MemPath toAbsolutePath() {
            return isAbsolute() ? this : new MemPath(fs, "/" + String.join("/", names));
        }

        @Override
        public Path toRealPath(LinkOption... options) {
            return toAbsolutePath().normalize();
        }

        @Override
        public File toFile() {
            throw new UnsupportedOperationException("In-memory path has no OS File");
        }

        @Override
        public WatchKey register(WatchService watcher, WatchEvent.Kind<?>[] events, WatchEvent.Modifier... modifiers) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Iterator<Path> iterator() {
            return names.stream().<Path>map(seg -> new MemPath(fs, seg)).iterator();
        }

        @Override
        public int compareTo(Path other) {
            return normalized.compareTo(((MemPath) other).normalized);
        }

        @Override
        public boolean equals(Object obj) {
            return obj instanceof MemPath other && fs == other.fs && normalized.equals(other.normalized);
        }

        @Override
        public int hashCode() {
            return Objects.hash(fs, normalized);
        }

        @Override
        public String toString() {
            return normalized.isEmpty() ? raw : normalized;
        }
    }

    static final class MemAttrs implements BasicFileAttributes {
        private final boolean directory;
        private final long size;

        MemAttrs(boolean directory, long size) {
            this.directory = directory;
            this.size = size;
        }

        @Override
        public FileTime lastModifiedTime() {
            return epoch();
        }

        @Override
        public FileTime lastAccessTime() {
            return epoch();
        }

        @Override
        public FileTime creationTime() {
            return epoch();
        }

        @Override
        public boolean isRegularFile() {
            return !directory;
        }

        @Override
        public boolean isDirectory() {
            return directory;
        }

        @Override
        public boolean isSymbolicLink() {
            return false;
        }

        @Override
        public boolean isOther() {
            return false;
        }

        @Override
        public long size() {
            return size;
        }

        @Override
        public Object fileKey() {
            return null;
        }
    }

    static final class MemChannel implements SeekableByteChannel {
        private final byte[] content;
        private long pos;
        private boolean open = true;

        MemChannel(byte[] content) {
            this.content = content;
        }

        @Override
        public synchronized int read(ByteBuffer dst) throws IOException {
            if (!open) throw new IOException("Channel closed");
            if (pos >= content.length) return -1;
            int remaining = (int) Math.min(dst.remaining(), content.length - pos);
            dst.put(content, (int) pos, remaining);
            pos += remaining;
            return remaining;
        }

        @Override
        public int write(ByteBuffer src) {
            throw new NonWritableChannelException();
        }

        @Override
        public synchronized long position() throws IOException {
            if (!open) throw new IOException("Channel closed");
            return pos;
        }

        @Override
        public synchronized SeekableByteChannel position(long newPosition) throws IOException {
            if (!open) throw new IOException("Channel closed");
            if (newPosition < 0) throw new IllegalArgumentException("Negative position");
            this.pos = newPosition;
            return this;
        }

        @Override
        public long size() {
            return content.length;
        }

        @Override
        public SeekableByteChannel truncate(long size) {
            throw new NonWritableChannelException();
        }

        @Override
        public synchronized boolean isOpen() {
            return open;
        }

        @Override
        public synchronized void close() {
            open = false;
        }
    }

    static final class MemDirStream implements DirectoryStream<Path> {
        private final List<Path> entries;

        MemDirStream(List<Path> entries) {
            this.entries = entries;
        }

        @Override
        public Iterator<Path> iterator() {
            return entries.iterator();
        }

        @Override
        public void close() {}
    }

    static final class MemAttrView implements BasicFileAttributeView {
        private final Provider provider;
        private final MemPath path;
        private final LinkOption[] options;

        MemAttrView(Provider provider, MemPath path, LinkOption[] options) {
            this.provider = provider;
            this.path = path;
            this.options = options;
        }

        @Override
        public String name() {
            return "basic";
        }

        @Override
        public BasicFileAttributes readAttributes() throws IOException {
            return provider.readAttributes(path, BasicFileAttributes.class, options);
        }

        @Override
        public void setTimes(FileTime mtime, FileTime atime, FileTime ctime) {
            throw new ReadOnlyFileSystemException();
        }
    }
}
