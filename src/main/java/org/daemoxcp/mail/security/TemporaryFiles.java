package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;
import java.util.regex.Pattern;

/**
 * Every temporary file and folder of the panel is made here (25/12/2026).
 *
 * <p>The panel removes its own at the end, but a panel stopped in the middle (a kill, a power cut) leaves them, and
 * FreeBSD never empties /var/tmp: a file with MySQL's root password, a private key that never became a certificate, a
 * copy of pkg's database of hundreds of megabytes would stay for good. So who makes a new one first removes the
 * old ones of the same name: real files or folders (never a link), of the process's own user, on the same file system
 * as the folder they are in (never into something mounted there), and older than any use of them could be. An unfinished
 * one is no reason to stop: if it cannot be removed the log says so and the new one is made all the same.
 *
 * <p>The age is the newest of the last change of the content and of the last change of the file itself (ctime): a copy
 * made with the dates of its original (COPY_ATTRIBUTES, cp -p) is young for as long as it is.
 */
public final class TemporaryFiles {

    private TemporaryFiles() {}

    private static final Logger LOGGER = Logger.getLogger(TemporaryFiles.class.getName());
    /** Older than this nobody is using it: the panel's own are written and gone within seconds, minutes at most. */
    static final Duration AGE = Duration.ofMinutes(10);
    /** How deep a leftover folder may go: deeper, what is below stays, and so does the folder. */
    static final int DEPTH = 8;
    private static final int TYPE = 0170000, FOLDER = 0040000, FILE = 0100000;

    /** The system's folder for temporary files, for the ones that need no folder of their own. */
    public static Path system() {
        return Path.of(System.getProperty("java.io.tmpdir"));
    }

    /** Files.createTempFile in dir, after the unfinished ones of the same name are gone. */
    public static Path file(Path dir, String before, String after, FileAttribute<?>... attributes) throws IOException {
        removeLeft(dir, before, after, FILE, AGE, Instant.now());
        return Files.createTempFile(dir, before, after, attributes);
    }

    /** Files.createTempDirectory in dir, after the unfinished ones of the same name are gone. */
    public static Path folder(Path dir, String before, FileAttribute<?>... attributes) throws IOException {
        return folder(dir, before, AGE, attributes);
    }

    /** As {@link #folder(Path, String, FileAttribute...)}, for one that may be in use for longer than {@link #AGE}. */
    public static Path folder(Path dir, String before, Duration age, FileAttribute<?>... attributes) throws IOException {
        removeLeft(dir, before, "", FOLDER, age, Instant.now());
        return Files.createTempDirectory(dir, before, attributes);
    }

    /** The unfinished ones in dir with this name (Java's own number in the middle), of this type and age: how many went. */
    static int removeLeft(Path dir, String before, String after, int type, Duration age, Instant now) {
        Pattern names = Pattern.compile(Pattern.quote(before) + "[0-9]{1,20}" + Pattern.quote(after));
        int removed = 0;
        try (DirectoryStream<Path> open = Files.newDirectoryStream(dir)) {
            if (!(open instanceof SecureDirectoryStream<Path> d)) throw new IOException("no SecureDirectoryStream");
            Object device = Files.getAttribute(dir, "unix:dev");
            List<Path> old = new ArrayList<>();
            for (Path entry : d) {
                Path name = entry.getFileName();
                if (names.matcher(name.toString()).matches() && unused(dir.resolve(name), type, device, age, now)) old.add(name);
            }
            for (Path name : old) {
                try {
                    if (type == FILE) d.deleteFile(name);
                    else if (!removeTree(d, dir.resolve(name), device, 0)) continue;
                    removed++;
                } catch (IOException e) {
                    LOGGER.warning("[TemporaryFiles] " + dir.resolve(name) + " not removed: " + e.getClass().getSimpleName());
                }
            }
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[TemporaryFiles] cannot look for unfinished ones in " + dir + ": " + e.getClass().getSimpleName());
        }
        if (removed > 0) LOGGER.info("[TemporaryFiles] " + removed + " unfinished removed: " + dir.resolve(before + "*" + after));
        return removed;
    }

    /** Of the type asked, of this process's user, on that device and not changed for so long. Gone meanwhile: no. */
    private static boolean unused(Path p, int type, Object device, Duration age, Instant now) {
        try {
            Map<String, Object> a = Files.readAttributes(p, "unix:mode,uid,dev,ctime,lastModifiedTime", LinkOption.NOFOLLOW_LINKS);
            return ((Integer) a.get("mode") & TYPE) == type && (Integer) a.get("uid") == RootOnlyPath.SELF && device.equals(a.get("dev"))
                    && ((FileTime) a.get("ctime")).toInstant().plus(age).isBefore(now)
                    && ((FileTime) a.get("lastModifiedTime")).toInstant().plus(age).isBefore(now);
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * The folder and what is in it, each one opened from the one above without following a link; true if it is gone.
     * Something mounted inside, or deeper than {@link #DEPTH}, stays as it is, with the folders that lead to it.
     */
    private static boolean removeTree(SecureDirectoryStream<Path> parent, Path folder, Object device, int depth) throws IOException {
        if (depth >= DEPTH) return false;
        Path name = folder.getFileName();
        boolean whole = true;
        try (SecureDirectoryStream<Path> d = parent.newDirectoryStream(name, LinkOption.NOFOLLOW_LINKS)) {
            List<Path> entries = new ArrayList<>();
            for (Path e : d) entries.add(e.getFileName());
            for (Path e : entries) {
                Map<String, Object> a = Files.readAttributes(folder.resolve(e), "unix:mode,dev", LinkOption.NOFOLLOW_LINKS);
                if (((Integer) a.get("mode") & TYPE) != FOLDER) d.deleteFile(e);
                else if (!device.equals(a.get("dev")) || !removeTree(d, folder.resolve(e), device, depth + 1)) whole = false;
            }
        }
        if (whole) parent.deleteDirectory(name);
        return whole;
    }
}
