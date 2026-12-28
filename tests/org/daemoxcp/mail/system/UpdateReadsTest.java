package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Two small reads of the Updates pages, with their values as "$1", "$2" (SHELL-VALUES.md), which no test asked:
 *
 *  1. How many hours old a file is (UpdateManager.hoursSince, stat -f %m): a file touched now, one
 *     dated three days ago, one dated ahead of the clock, one whose name has a space and a quote, and one that does not exist.
 *  2. pkg's own comparison of two versions (VulnerabilityFixes.pkgComparison, pkg version -t): older, newer and the
 *     same, the port's revision after "_", the epoch after ","; a version that is not one is refused before pkg.
 *
 * On the VM (it runs stat and pkg):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.UpdateReadsTest
 */
public class UpdateReadsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. The age of a file ==");
        Path dir = Files.createTempDirectory("update-reads-");
        try {
            Path now = Files.createFile(dir.resolve("now"));
            Path old = Files.createFile(dir.resolve("it's old"));
            Files.setLastModifiedTime(old, FileTime.from(Instant.now().minus(3, ChronoUnit.DAYS).minusSeconds(60)));
            check("touched now: 0 hours", UpdateManager.hoursSince(now.toString()) == 0);
            Path ahead = Files.createFile(dir.resolve("ahead"));
            Files.setLastModifiedTime(ahead, FileTime.from(Instant.now().plus(5, ChronoUnit.HOURS)));
            check("dated ahead of the clock: 0, never a negative age (which is \"not there\")", UpdateManager.hoursSince(ahead.toString()) == 0);
            check("three days ago, a name with a space and a quote: 72 hours",
                    UpdateManager.hoursSince(old.toString()) == 72);
            check("a file that does not exist: -1", UpdateManager.hoursSince(dir.resolve("none").toString()) == -1);
        } finally {
            try (var s = Files.list(dir)) { for (Path p : s.toList()) Files.deleteIfExists(p); }
            Files.deleteIfExists(dir);
        }

        System.out.println("\n== 2. pkg's comparison of two versions ==");
        VulnerabilityFixes.VersionComparator c = VulnerabilityFixes.pkgComparison();
        check("1.0 < 1.1", c.compare("1.0", "1.1") == -1);
        check("1.1 > 1.0", c.compare("1.1", "1.0") == 1);
        check("8.4.27 = 8.4.27", c.compare("8.4.27", "8.4.27") == 0);
        check("2.0_1 > 2.0 (the port's revision)", c.compare("2.0_1", "2.0") == 1);
        check("1.0,1 > 2.0 (the epoch)", c.compare("1.0,1", "2.0") == 1);
        boolean refused = false;
        try {
            c.compare("1.0; true", "1.1");
        } catch (IllegalArgumentException e) {
            refused = true;
        }
        check("a version that is not one: refused before pkg", refused);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
