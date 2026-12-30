package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * The panel's folder of what it remembers ({@link StateFolder}): others go through it, whatever umask the shell had that
 * made it. The same test in both panels.
 *
 * Run it from the project's folder: java -cp "tests:target/&lt;the panel's jar&gt;" org.daemoxcp.mail.system.StateFolderTest
 */
public class StateFolderTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String rights(Path p) throws Exception { return PosixFilePermissions.toString(Files.getPosixFilePermissions(p)); }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("state-folder"), state = Files.createDirectory(dir.resolve("state"));
        for (String[] c : new String[][] { { "rwxr-x---", "rwxr-xr-x", "made by a shell with umask 027: others go through it" }, { "rwx------", "rwxr-xr-x", "with umask 077" },
                { "rwxr-xr-x", "rwxr-xr-x", "as it should be: left alone" }, { "rwx--x--x", "rwx--x--x", "others go through it without reading it: left alone" } }) {
            Files.setPosixFilePermissions(state, PosixFilePermissions.fromString(c[0]));
            StateFolder.open(state);
            check(c[2] + " (" + rights(state) + ")", rights(state).equals(c[1]));
        }
        StateFolder.open(dir.resolve("none"));
        check("not there yet: not made", Files.notExists(dir.resolve("none")));
        Path other = Files.createDirectory(dir.resolve("other"), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        StateFolder.open(Files.createSymbolicLink(dir.resolve("link"), other));
        check("a link: what it leads to is left alone", rights(other).equals("rwx------"));
        String main = Files.readString(Path.of("src/main/java", StateFolder.class.getPackageName().replace(".system", "").replace('.', '/'), "Main.java"));
        check("looked at every time the panel or its menu starts", main.contains("StateFolder.open()"));
        for (Path p : new Path[] { dir.resolve("link"), other, state, dir }) Files.delete(p);
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
