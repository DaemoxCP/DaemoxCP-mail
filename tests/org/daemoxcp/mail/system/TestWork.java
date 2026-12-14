package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Set;

/**
 * The folders of a test that runs as root. Root never works in a folder whose name someone else can make first: in
 * /var/tmp anyone can, and a folder made beforehand (or a link in its place) let its maker read what root wrote there,
 * change what root ran from there, or send root's writes to any file of the machine. A test's folder is made by
 * Files.createTempDirectory (a name nobody knows, made at once, 0700); a folder that must keep its name, because a
 * second run reads it after a reboot or a child process finds it by name, is made with newOwnDir and used again only
 * through ownDir.
 */
public final class TestWork {

    private TestWork() {
    }

    static final Set<PosixFilePermission> OWN = PosixFilePermissions.fromString("rwx------");

    /**
     * A new folder at a fixed name, root's own and 0700: whatever is at that name is removed (a link goes, never what
     * it points to), then the folder is made by mkdir, which fails if someone made the name again meanwhile.
     */
    public static Path newOwnDir(Path dir) throws IOException {
        Shell.Result r = Shell.run(Duration.ofSeconds(60), "rm", "-rf", "--", dir.toString());
        if (!r.success() || Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) throw new IOException("could not remove " + dir + ": " + r.outputTrim());
        Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(OWN));
        return ownDir(dir);
    }

    /** A folder made earlier by newOwnDir, used again only if it is still a folder (not a link), root's, 0700. */
    public static Path ownDir(Path dir) throws IOException {
        PosixFileAttributes a = Files.readAttributes(dir, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!a.isDirectory() || !"root".equals(a.owner().getName()) || !a.permissions().equals(OWN))
            throw new IOException("refused: " + dir + " is not root's own folder with mode 0700 ("
                    + (a.isSymbolicLink() ? "a link" : a.isDirectory() ? "a folder" : "a file") + " of " + a.owner().getName()
                    + ", " + PosixFilePermissions.toString(a.permissions()) + ")");
        return dir;
    }

    /** A file only root can have written and changed: root's, not writable by the group or the others, not a link. */
    public static boolean rootsOwnFile(Path file) {
        try {
            PosixFileAttributes a = Files.readAttributes(file, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return a.isRegularFile() && "root".equals(a.owner().getName())
                    && !a.permissions().contains(PosixFilePermission.GROUP_WRITE) && !a.permissions().contains(PosixFilePermission.OTHERS_WRITE);
        } catch (IOException e) {
            return false;
        }
    }
}
