package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * The mail readable by its own user only (VmailPermissions), in a folder of the test. As root, on a server with the user vmail.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.VmailPermissionsTest
 */
public class VmailPermissionsTest {

    static int failed = 0;
    static final List<String> said = new ArrayList<>();

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String mode(Path p) throws Exception { return PosixFilePermissions.toString(Files.getPosixFilePermissions(p)); }

    static void set(Path p, String mode) throws Exception { Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(mode)); }

    static String start() {
        said.clear();
        VmailPermissions.ensureAtBoot();
        return String.join("\n", said);
    }

    public static void main(String[] a) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !Shell.run(Duration.ofSeconds(5), "id", "-u", "vmail").success()) {
            System.out.println("NOT RUN HERE: it needs root and the user vmail");
            System.exit(2);
        }
        Logger log = Logger.getLogger(VmailPermissions.class.getName());
        log.setUseParentHandlers(false);
        log.addHandler(new Handler() {
            @Override public void publish(LogRecord r) { said.add(r.getMessage()); }
            @Override public void flush() {}
            @Override public void close() {}
        });
        Path top = Files.createTempDirectory(Path.of("/var/tmp"), "vmail-permissions-");
        try {
            set(top, "rwxr-xr-x");
            VmailPermissions.root = Files.createDirectory(top.resolve("vmail"));
            Path box = Files.createDirectories(VmailPermissions.root.resolve("example.net/user"));
            Path mail = Files.writeString(box.resolve("mail"), "one\n"), empty = Files.createFile(box.resolve("dovecot-uidvalidity.6b3458df"));
            Path roots = Files.writeString(VmailPermissions.root.resolve("example.net/of-root"), "two\n");
            set(box.getParent(), "rwx------");
            set(box, "rwxr-xr-x");
            set(mail, "rw-r--r--");
            set(empty, "r--r--r--");
            Shell.run(Duration.ofSeconds(5), "chown", "-R", "vmail:vmail", VmailPermissions.root.toString());
            Shell.run(Duration.ofSeconds(5), "chown", "root:wheel", roots.toString());
            set(roots, "rw-r--r--");

            String first = start();
            check("the folder and the file are the mail user's alone", mode(box).equals("rwx------") && mode(mail).equals("rw-------"));
            check("  said, with how many", first.contains("DONE: 2 entries") && first.contains("(1 folders)"));
            check("  a file that is not vmail's stays as it is", mode(roots).equals("rw-r--r--"));
            check("Dovecot's own empty file stays as Dovecot made it", mode(empty).equals("r--r--r--"));
            check("a second start has nothing to do, and says nothing", start().isEmpty());
            set(mail, "rw-rw----");
            check("a file opened later is closed again", start().contains("DONE: 1 entries") && mode(mail).equals("rw-------"));
        } finally {
            Shell.run(Duration.ofSeconds(10), "rm", "-rf", top.toString());
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
