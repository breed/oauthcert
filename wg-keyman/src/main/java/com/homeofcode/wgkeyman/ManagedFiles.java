package com.homeofcode.wgkeyman;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * File handling for the files the web server and the admin CLI share (the peers file and the users
 * file). The two are separate processes, and often separate users: the service account and root.
 *
 * <ul>
 *   <li>{@link #withLock} serialises read-modify-write cycles across processes.</li>
 *   <li>{@link #writeAtomically} replaces a file in one step, so a reader (which takes no lock)
 *       sees either the old content or the new content, never a partial write.</li>
 * </ul>
 */
public final class ManagedFiles {

    private ManagedFiles() {}

    /**
     * Mode {@code 0600}, for files only their owner may read: the peers file and its archive (which
     * name every user and their address), and generated client configs (which receive a private key).
     * Set explicitly rather than left to the umask of whoever happens to start the process.
     */
    public static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");

    /** A block of code to run under a lock; may throw a checked exception of the caller's choosing. */
    @FunctionalInterface
    public interface Action<T, E extends Exception> {
        T run() throws E;
    }

    // A FileLock is held by the whole JVM, not by a thread: a second attempt from the same JVM does
    // not block, it throws. So threads of this process queue up here first.
    private static final ConcurrentHashMap<Path, ReentrantLock> JVM_LOCKS = new ConcurrentHashMap<>();

    private static final Set<String> WARNED = ConcurrentHashMap.newKeySet();

    /**
     * Run {@code action} while holding an exclusive lock on {@code <file>.lock}, waiting for any
     * other thread or process that holds it. Re-entrant within a thread.
     *
     * <p>The lock lives in a separate file because {@code file} itself is replaced on every write.
     * If the lock file cannot be created or locked (the directory is not writable by this user, or
     * the filesystem has no locking), a warning is logged once and the action runs with protection
     * against other threads only.
     */
    public static <T, E extends Exception> T withLock(Path file, Action<T, E> action) throws E {
        Path lockFile = Path.of(file.toAbsolutePath().normalize() + ".lock");
        ReentrantLock jvmLock = JVM_LOCKS.computeIfAbsent(lockFile, p -> new ReentrantLock());
        jvmLock.lock();
        try {
            if (jvmLock.getHoldCount() > 1) {
                return action.run(); // the file lock is already held further up this thread's stack
            }
            FileChannel channel = null;
            FileLock lock = null;
            try {
                boolean isNew = !Files.exists(lockFile);
                channel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                if (isNew) {
                    adoptDirectoryOwner(lockFile);
                }
                lock = channel.lock();
            } catch (IOException | OverlappingFileLockException e) {
                warnOnce("Warning: could not lock " + lockFile + " (" + e + "); changes to " + file
                        + " are not protected against other wg-keyman processes. Keep the file in a"
                        + " directory the service user and the admin CLI can both write to.");
            }
            try {
                return action.run();
            } finally {
                closeQuietly(lock);
                closeQuietly(channel);
            }
        } finally {
            jvmLock.unlock();
        }
    }

    /**
     * Replace {@code target} with {@code content} in a single step: the content is written to a
     * temporary file next to it, flushed to disk, and renamed over the target.
     *
     * <p>The new file keeps the owner, group and mode of the file it replaces. A file that did not
     * exist before is created readable and writable by its owner only and, where permitted (i.e.
     * when running as root), is given the owner and group of its directory, so that an admin
     * command run as root does not leave behind a file the service user cannot use.
     *
     * <p>A symbolic link is followed, so the link survives and its target is replaced. If the
     * directory does not allow creating files, the target is overwritten in place instead and a
     * warning is logged once.
     */
    public static void writeAtomically(Path target, String content) throws IOException {
        writeAtomically(target, content, null);
    }

    /**
     * As {@link #writeAtomically(Path, String)}, but the file ends up with {@code mode} (for example
     * {@link #OWNER_ONLY}) instead of the mode of the file it replaces.
     */
    public static void writeAtomically(Path target, String content, Set<PosixFilePermission> mode)
            throws IOException {
        boolean existed = Files.exists(target);
        Path file = existed ? target.toRealPath() : target.toAbsolutePath().normalize();
        Path dir = file.getParent();

        Path tmp;
        try {
            tmp = Files.createTempFile(dir, "." + file.getFileName() + ".", ".tmp");
        } catch (AccessDeniedException e) {
            warnOnce("Warning: cannot create files in " + dir + "; writing " + file + " in place, which is"
                    + " not atomic. Keep the file in a directory its writers can create files in.");
            if (mode != null && existed) {
                restrict(file, mode); // before the content goes in
            }
            Files.writeString(file, content);
            return;
        }
        try {
            Files.writeString(tmp, content);
            try (FileChannel channel = FileChannel.open(tmp, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            if (existed) {
                copyOwnerAndMode(file, tmp);
            } else {
                adoptDirectoryOwner(tmp);
            }
            if (mode != null) {
                restrict(tmp, mode);
            }
            Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException | RuntimeException e) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
                // the original failure is the one worth reporting
            }
            throw e;
        }
    }

    /**
     * Append to a file that only its owner may read, creating it with mode {@code 0600} if needed
     * and tightening it if it already exists with a wider mode.
     */
    public static void appendOwnerOnly(Path file, byte[] bytes) throws IOException {
        createOwnerOnly(file);
        Files.write(file, bytes, StandardOpenOption.APPEND);
    }

    /** Write {@code content} to a file that only its owner may read, replacing what is there. */
    public static void writeOwnerOnly(Path file, String content) throws IOException {
        createOwnerOnly(file);
        Files.writeString(file, content, StandardOpenOption.TRUNCATE_EXISTING);
    }

    /** Make sure {@code file} exists and is {@code 0600} before anything is written to it. */
    private static void createOwnerOnly(Path file) throws IOException {
        if (Files.exists(file)) {
            restrict(file, OWNER_ONLY);
            return;
        }
        if (Files.getFileAttributeView(file.toAbsolutePath().getParent(), PosixFileAttributeView.class) != null) {
            // Created with the mode already in place, not created wide open and narrowed afterwards.
            Files.createFile(file, PosixFilePermissions.asFileAttribute(OWNER_ONLY));
        } else {
            Files.createFile(file);
        }
        adoptDirectoryOwner(file);
    }

    /** Set a file's mode, if the filesystem has modes and this user may change them. */
    private static void restrict(Path file, Set<PosixFilePermission> mode) {
        PosixFileAttributeView view = Files.getFileAttributeView(file, PosixFileAttributeView.class);
        if (view == null) {
            return;
        }
        try {
            if (!view.readAttributes().permissions().equals(mode)) {
                view.setPermissions(mode);
            }
        } catch (IOException e) {
            warnOnce("Warning: could not set the permissions of " + file + " to "
                    + PosixFilePermissions.toString(mode) + ": " + e.getMessage());
        }
    }

    /** Give {@code to} the owner, group and mode of {@code from}, as far as this user is allowed to. */
    private static void copyOwnerAndMode(Path from, Path to) throws IOException {
        PosixFileAttributeView source = Files.getFileAttributeView(from, PosixFileAttributeView.class);
        PosixFileAttributeView dest = Files.getFileAttributeView(to, PosixFileAttributeView.class);
        if (source == null || dest == null) {
            return; // not a POSIX filesystem
        }
        PosixFileAttributes wanted = source.readAttributes();
        setOwnerAndGroup(dest, wanted);
        dest.setPermissions(wanted.permissions());
    }

    /**
     * Give a newly created file the owner and group of the directory it is in, as far as this user
     * is allowed to. In practice this does something only for root, which is the point: a file
     * root creates in the service's directory should belong to the service.
     */
    static void adoptDirectoryOwner(Path file) {
        try {
            Path dir = file.toAbsolutePath().getParent();
            PosixFileAttributeView source = Files.getFileAttributeView(dir, PosixFileAttributeView.class);
            PosixFileAttributeView dest = Files.getFileAttributeView(file, PosixFileAttributeView.class);
            if (source == null || dest == null) {
                return;
            }
            setOwnerAndGroup(dest, source.readAttributes());
        } catch (IOException ignored) {
            // best effort
        }
    }

    private static void setOwnerAndGroup(PosixFileAttributeView dest, PosixFileAttributes wanted) throws IOException {
        PosixFileAttributes current = dest.readAttributes();
        if (!wanted.owner().equals(current.owner())) {
            try {
                dest.setOwner(wanted.owner());
            } catch (IOException ignored) {
                // only root may give a file away
            }
        }
        if (!wanted.group().equals(current.group())) {
            try {
                dest.setGroup(wanted.group());
            } catch (IOException ignored) {
                // not a member of that group
            }
        }
    }

    private static void warnOnce(String message) {
        if (WARNED.add(message)) {
            System.err.println(message);
        }
    }

    private static void closeQuietly(AutoCloseable closeable) {
        if (closeable != null) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // releasing a lock or closing its channel has nothing useful to report
            }
        }
    }
}
