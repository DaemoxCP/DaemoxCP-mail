package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * A file root puts in a folder another user owns: /var/unbound is unbound's, the DKIM keys' folder was rspamd's on the
 * installations made by the first installer.
 *
 * <p>Whoever owns the folder can put anything in place of a name in it, between two steps of root's too: a symbolic
 * link to another file, or a hard link to it (on FreeBSD anyone can make one to a file on the same file system,
 * security.bsd.hardlink_check_uid is 0). Root that writes, or changes owner or mode, by the name does it to that other
 * file: /etc/master.passwd given to unbound, or overwritten. So root never opens, chowns or chmods a name there. The
 * content waits in a file of root's only, and install(1) -S makes the new file next to the target (mkstemp), sets owner,
 * group, mode and flags on the file it opened, and renames it onto the name: a link or a hard link in its place is
 * replaced, never gone through. Measured on the VM on 2026-12-14: a link and a hard link to a root file were replaced,
 * the root file untouched; an immutable target (schg) is replaced too.
 */
public final class ServiceFolderFile {

    private ServiceFolderFile() {}

    /** Where the content waits: root's folder of the panel, never a folder others can write in. */
    static Path staging = Path.of("/var/db/" + org.daemoxcp.mail.system.Product.SLUG);

    private static final Pattern NAME = Pattern.compile("[a-z_][a-z0-9_-]{0,31}");
    private static final Pattern MODE = Pattern.compile("[0-7]{3,4}");
    private static final Pattern FLAGS = Pattern.compile("[a-z]+(,[a-z]+)*");

    /**
     * target with this content, owner, group, mode (octal, "644") and flags (chflags names, null for none), put in place
     * by install -S. The target's folder must exist.
     *
     * @throws IOException with install's words; the target stays as it was
     */
    public static void put(Path target, byte[] content, String owner, String group, String mode, String flags) throws IOException {
        Path t = target.toAbsolutePath().normalize();
        if (!t.equals(target) || t.getFileName() == null) throw new IOException("not a plain absolute path: " + target);
        if (!NAME.matcher(owner).matches() || !NAME.matcher(group).matches())
            throw new IOException("not a user or group name: " + owner + ":" + group);
        if (!MODE.matcher(mode).matches()) throw new IOException("not a mode: " + mode);
        if (flags != null && !FLAGS.matcher(flags).matches()) throw new IOException("not file flags: " + flags);
        ready(staging);
        Path tmp = Files.createTempFile(staging, "service-file-", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.write(tmp, content);
            List<String> cmd = new ArrayList<>(List.of("/usr/bin/install", "-S", "-m", mode, "-o", owner, "-g", group));
            if (flags != null) cmd.addAll(List.of("-f", flags));
            cmd.addAll(List.of(tmp.toString(), t.toString()));
            Shell.Result r = Shell.run(Duration.ofSeconds(30), cmd.toArray(String[]::new));
            if (!r.success()) throw new IOException("install " + t + ": " + r.outputTrim());
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /**
     * The panel's folder, made if it is not there yet, 755 as on every server whatever the umask: on a new server the
     * terminal menu puts the webmail's certificate in place before anything else has written in it (24/12/2026, seen
     * installing from zero: "The certificate could not be written").
     */
    private static void ready(Path folder) throws IOException {
        if (Files.isDirectory(folder)) return;
        Files.createDirectories(folder);
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwxr-xr-x"));
    }

    /** Like {@link #put(Path, byte[], String, String, String, String)} with UTF-8 text. */
    public static void put(Path target, String text, String owner, String group, String mode, String flags) throws IOException {
        put(target, text.getBytes(StandardCharsets.UTF_8), owner, group, mode, flags);
    }

    /**
     * The text of a file there, up to max bytes: only a regular file with a single name, opened without following a
     * link. A link, or a file with more names (a hard link to someone else's file), is an IOException: root does not
     * read for the folder's owner what it could not read.
     */
    public static String read(Path file, int max) throws IOException {
        BasicFileAttributes a = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!a.isRegularFile()) throw new IOException(file + " is not a regular file");
        if (!SafeOwnership.safeToChange(file)) throw new IOException(file + " has more than one name");
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            byte[] b = in.readNBytes(max + 1);
            if (b.length > max) throw new IOException(file + " is larger than " + max + " bytes");
            return new String(b, StandardCharsets.UTF_8);
        }
    }

    /** True if the name is there at all, a link included (Files.exists follows the link: false for a dangling one). */
    public static boolean present(Path file) {
        return Files.exists(file, LinkOption.NOFOLLOW_LINKS);
    }
}
