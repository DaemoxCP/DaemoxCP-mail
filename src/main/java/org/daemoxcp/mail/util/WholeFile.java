package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;

/**
 * A configuration file written whole, or left as it was: the new text goes in a file beside it, reaches the disk and takes
 * its place in one move, with the owner, the group and the permissions of the one that was there. Until 23/12/2026 most
 * of them were written in place, which empties the file first: with the disk full, or the power gone, main.cf,
 * nginx.conf or jail.local stayed empty (DaemoxCP Web already did it this way, AtomicReplace).
 *
 * <p>The new file's name begins with a dot and ends with .new: no service that reads a whole folder takes it.
 */
public final class WholeFile {

    private static final SecureRandom RANDOM = new SecureRandom();

    private WholeFile() {}

    public static void write(Path file, String text) throws IOException {
        write(file, text.getBytes(StandardCharsets.UTF_8));
    }

    /** Its owner's only, from the first moment: a file that is not there yet too. */
    public static void writePrivate(Path file, String text) throws IOException {
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS))
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        write(file, text);
    }

    /** Each line with its end, as Files.write does. */
    public static void write(Path file, Iterable<String> lines) throws IOException {
        StringBuilder text = new StringBuilder();
        for (String l : lines) text.append(l).append(System.lineSeparator());
        write(file, text.toString());
    }

    /**
     * A link is followed, as writing in place did: what it leads to is replaced, the link stays. A file that is not there
     * yet is made with the process's own permissions. In a folder where this process may not make a file, but may write
     * the one that is there, it is written in place: there is no other way.
     */
    public static void write(Path file, byte[] content) throws IOException {
        Path target = Files.isSymbolicLink(file) && Files.exists(file) ? file.toRealPath() : file.toAbsolutePath();
        PosixFileAttributes now = null;
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            now = Files.readAttributes(target, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!now.isRegularFile()) throw new IOException(target + " is not a file");
        }
        Path next = target.resolveSibling("." + target.getFileName() + "." + Long.toUnsignedString(RANDOM.nextLong()) + ".new");
        try {
            if (now == null) Files.createFile(next);
            else Files.createFile(next, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (AccessDeniedException e) {
            if (now == null) throw e;
            Files.write(target, content);
            return;
        }
        try {
            Files.write(next, content);
            try (FileChannel c = FileChannel.open(next, StandardOpenOption.WRITE)) {
                c.force(true);
            }
            if (now != null) {
                PosixFileAttributeView view = Files.getFileAttributeView(next, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
                PosixFileAttributes made = view.readAttributes();
                if (!made.owner().equals(now.owner())) view.setOwner(now.owner());
                if (!made.group().equals(now.group())) view.setGroup(now.group());
                view.setPermissions(now.permissions());
            }
            Files.move(next, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            next = null;
        } finally {
            if (next != null) Files.deleteIfExists(next);
        }
    }
}
