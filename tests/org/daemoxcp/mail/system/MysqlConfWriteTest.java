package org.daemoxcp.mail.system;

import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.stream.Stream;

/**
 * The line the MySQL 8.4 move adds to my.cnf (Mysql84Move.addMysqldDirective, run as root by the move's job). Until
 * 16/12/2026 the new my.cnf was written first at the fixed /tmp/my.cnf.daemoxcp-mail-84, then moved by mv: anyone on
 * the server could make that name first, as a link to another file, and root wrote my.cnf's text over that file. Now
 * the copy is made next to my.cnf under a name nobody can guess, and moved over it in one step.
 *
 * <p>The test makes the old name a link to a file of its own, then adds a line: the file must stay as it was, the line
 * must be under [mysqld], my.cnf must keep rw-r--r--, and no temporary copy may be left next to it. my.cnf is put back
 * byte for byte at the end, whatever happens; MySQL is not restarted, so the line never reaches it.
 *
 * <p>On the VM, as root:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MysqlConfWriteTest
 */
public class MysqlConfWriteTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static List<String> leftovers(Path dir) throws Exception {
        try (Stream<Path> s = Files.list(dir)) {
            return s.map(p -> p.getFileName().toString()).filter(n -> n.startsWith(".my.cnf.")).toList();
        }
    }

    public static void main(String[] a) throws Exception {
        Path myCnf = Path.of("/usr/local/etc/mysql/my.cnf");
        if (!Files.isRegularFile(myCnf) || !Files.readString(myCnf).contains("[mysqld]")) {
            System.out.println("NOT RUN HERE: no my.cnf with a [mysqld] section");
            System.exit(2);
        }
        Method add = Mysql84Move.class.getDeclaredMethod("addMysqldDirective", String.class);
        add.setAccessible(true);
        byte[] saved = Files.readAllBytes(myCnf);
        String rights = PosixFilePermissions.toString(Files.getPosixFilePermissions(myCnf));
        java.nio.file.attribute.PosixFileAttributes owners = Files.readAttributes(myCnf,
                java.nio.file.attribute.PosixFileAttributes.class);
        Path oldName = Path.of("/tmp/my.cnf.daemoxcp-mail-84");
        Path victim = Files.createTempFile(Path.of("/var/tmp"), "mysql-conf-victim.", ".txt");
        String line = "daemoxcp_test_directive_" + ProcessHandle.current().pid() + "=ON";
        boolean linked = false;
        try {
            Files.writeString(victim, "the victim's own text\n");
            if (!Files.exists(oldName, LinkOption.NOFOLLOW_LINKS)) {
                Files.createSymbolicLink(oldName, victim);
                linked = true;
            }
            check("the old fixed name is a link to another file (the trap)", linked);
            Object done = add.invoke(null, line);
            String after = Files.readString(myCnf);
            check("the line is added", Boolean.TRUE.equals(done) && after.contains("\n" + line + "\n"));
            int section = after.indexOf("[mysqld]");
            check("  under [mysqld]", section >= 0 && after.indexOf(line) > section);
            check("  the rest of my.cnf as it was", after.replace("# added by the panel: in 8.4 mysql_native_password"
                    + " is not active by default\n" + line + "\n", "").equals(new String(saved)));
            check("  my.cnf keeps " + rights, rights.equals(PosixFilePermissions.toString(
                    Files.getPosixFilePermissions(myCnf))));
            check("the file behind the old name untouched", "the victim's own text\n".equals(Files.readString(victim)));
            check("no temporary copy left next to my.cnf " + leftovers(myCnf.getParent()),
                    leftovers(myCnf.getParent()).isEmpty());
            check("the same line again: already there, nothing written",
                    Boolean.TRUE.equals(add.invoke(null, line)) && Files.readString(myCnf).equals(after));
        } finally {
            // With the old code my.cnf became the trap's link itself: a file again, with its owners and rights.
            if (Files.isSymbolicLink(myCnf)) Files.delete(myCnf);
            Files.write(myCnf, saved);
            Files.setPosixFilePermissions(myCnf, PosixFilePermissions.fromString(rights));
            Files.setOwner(myCnf, owners.owner());
            Files.getFileAttributeView(myCnf, java.nio.file.attribute.PosixFileAttributeView.class)
                    .setGroup(owners.group());
            if (linked) Files.deleteIfExists(oldName);
            Files.deleteIfExists(victim);
        }
        check("my.cnf put back byte for byte, a file", java.util.Arrays.equals(saved, Files.readAllBytes(myCnf))
                && !Files.isSymbolicLink(myCnf));
        check("  the link and the file of the test removed", !Files.exists(oldName, LinkOption.NOFOLLOW_LINKS)
                || !linked);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
