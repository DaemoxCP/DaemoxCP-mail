package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** The old downloads of packages, removed once a day: what is asked of pkg, and only in the packages' turn. Touches nothing. */
public class PackageDownloadsTest {
    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK       " : "  FAILED   ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== The packages' old downloads ==");
        Path d = Files.createTempDirectory("downloads");
        PackageQueue.turnLock = d.resolve("package-turn.lock");
        PackageQueue.list = d.resolve("locks");
        List<String> asked = new ArrayList<>();
        PackageDownloads.pkg = words -> {
            asked.add(String.join(" ", words) + (PackageQueue.holder() == null ? " WITHOUT THE TURN" : ""));
            return Shell.run(java.time.Duration.ofSeconds(5), "/bin/echo", "The cleanup will free 248 MiB");
        };
        check("done", PackageDownloads.tidy(List.of("php_a", "php_b")));
        check("the server's, then each jail's, never all of them (-a), in the packages' turn: " + asked, asked.equals(List.of("/usr/local/sbin/pkg clean -y",
                "/usr/local/sbin/pkg -j php_a clean -y", "/usr/local/sbin/pkg -j php_b clean -y")));
        check("the turn is free again", PackageQueue.holder() == null);
        asked.clear();
        check("a job at work: nothing is asked", PackageQueue.take("other", "a job") == null && !PackageDownloads.tidy(List.of()) && asked.isEmpty());
        PackageQueue.release("other");
        PackageDownloads.pkg = words -> { throw new IllegalStateException("no pkg"); };
        try { PackageDownloads.tidy(List.of()); } catch (IllegalStateException expected) { }
        check("an error in between leaves the turn free", PackageQueue.holder() == null);
        check("how much was freed, from pkg's words", "248 MiB".equals(PackageDownloads.freed("...\nThe cleanup will free 248 MiB\n"))
                && PackageDownloads.freed("Nothing to do.\n") == null && PackageDownloads.freed(null) == null);
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
