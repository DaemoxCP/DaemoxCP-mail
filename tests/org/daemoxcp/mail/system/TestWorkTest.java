package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * TestWork, the folders of the tests that run as root, as root on the VM (elsewhere it says so and exits with 2):
 *  1. newOwnDir makes a folder of root's with mode 0700; a link someone left at that name goes, and what it points to
 *     stays as it was;
 *  2. ownDir takes again only that folder: one opened to others (0755), one of another user, a link to a folder of
 *     root's, a file, are refused;
 *  3. rootsOwnFile, for a file root runs: only a regular file of root's that neither the group nor the others can
 *     write; not a link, not a missing file.
 * Everything in a folder of the test's own, removed at the end.
 */
public class TestWorkTest {

    private static int failures = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failures++;
    }

    static void sh(String command) {
        Shell.run("sh", "-c", command);
    }

    static boolean refused(Path dir) {
        try {
            TestWork.ownDir(dir);
            return false;
        } catch (IOException e) {
            return e.getMessage() != null && e.getMessage().startsWith("refused: ");
        }
    }

    public static void main(String[] args) throws Exception {
        if (!"0".equals(Shell.run("id", "-u").outputTrim()) || !"FreeBSD".equals(Shell.run("uname", "-s").outputTrim())) {
            System.out.println("NOT TRIED: it needs root on FreeBSD (it changes owners)");
            System.exit(2);
        }
        Path base = Files.createTempDirectory("test-work.");
        try {
            System.out.println("== 1. newOwnDir ==");
            Path dir = base.resolve("fixed");
            TestWork.newOwnDir(dir);
            PosixFileAttributes a = Files.readAttributes(dir, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            check("a folder of root's, 0700 (" + a.owner().getName() + " " + PosixFilePermissions.toString(a.permissions()) + ")",
                    a.isDirectory() && "root".equals(a.owner().getName()) && PosixFilePermissions.toString(a.permissions()).equals("rwx------"));
            Path target = Files.createDirectory(base.resolve("target"));
            Files.writeString(target.resolve("kept"), "kept");
            Shell.run("rm", "-rf", dir.toString());
            Files.createSymbolicLink(dir, target);
            TestWork.newOwnDir(dir);
            check("a link left at the name goes: the name is a folder again, not the link",
                    Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(dir));
            check("  and what the link pointed to stays as it was",
                    Files.isDirectory(target) && Files.exists(target.resolve("kept")) && Files.readString(target.resolve("kept")).equals("kept"));

            System.out.println("\n== 2. ownDir ==");
            check("the folder newOwnDir made is taken", !refused(dir));
            sh("chmod 755 " + dir);
            check("opened to the others (0755): refused", refused(dir));
            sh("chmod 700 " + dir + " && chown nobody " + dir);
            check("of another user (nobody, 0700): refused", refused(dir));
            sh("chown root " + dir + " && rm -rf " + dir);
            sh("chmod 700 " + target);
            Files.createSymbolicLink(dir, target);
            check("a link to a folder of root's with 0700: refused", refused(dir));
            Files.delete(dir);
            Files.writeString(dir, "x");
            sh("chmod 700 " + dir);
            check("a file: refused", refused(dir));
            check("nothing at the name: an error, not taken", missingIsError(base.resolve("absent")));

            System.out.println("\n== 3. rootsOwnFile ==");
            Path f = base.resolve("probe.sh");
            Files.writeString(f, "echo probe\n");
            sh("chmod 644 " + f);
            check("a file of root's, 0644: taken", TestWork.rootsOwnFile(f));
            sh("chmod 664 " + f);
            check("writable by the group (0664): refused", !TestWork.rootsOwnFile(f));
            sh("chmod 646 " + f);
            check("writable by the others (0646): refused", !TestWork.rootsOwnFile(f));
            sh("chmod 644 " + f + " && chown nobody " + f);
            check("of another user (nobody, 0644): refused", !TestWork.rootsOwnFile(f));
            sh("chown root " + f);
            Path link = base.resolve("link.sh");
            Files.createSymbolicLink(link, f);
            check("a link to a file of root's: refused", !TestWork.rootsOwnFile(link));
            check("a file that is not there: refused", !TestWork.rootsOwnFile(base.resolve("absent.sh")));
        } finally {
            Shell.run("rm", "-rf", base.toString());
        }
        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }

    static boolean missingIsError(Path dir) {
        try {
            TestWork.ownDir(dir);
            return false;
        } catch (IOException e) {
            return true;
        }
    }
}
