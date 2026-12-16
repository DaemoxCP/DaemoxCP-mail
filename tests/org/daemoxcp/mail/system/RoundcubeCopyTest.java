package org.daemoxcp.mail.system;

import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import org.json.JSONObject;

/**
 * The copy of the webmail's database the Roundcube update makes before it starts (RoundcubeUpdate.testCopy and
 * rcDump). Since 16/12/2026 mysqldump gets the copy's file, its errors' file, the options of the mode and the
 * connection as arguments of their own (SHELL-VALUES.md); before, they were pasted into the script's text.
 *
 *  1. The test copy, without the data: it passes in the full mode and leaves no file behind.
 *  2. The real copy, into a folder whose name has a space and a quote: the file ends with mysqldump's "Dump
 *     completed", holds the webmail's tables, and the errors' file is gone.
 *  3. A copy that cannot be written (its folder does not exist) fails and says why.
 *
 * On the VM, as root, with Roundcube's database (exit 2 elsewhere):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RoundcubeCopyTest
 */
public class RoundcubeCopyTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] a) throws Exception {
        if (!RoundcubeUpdate.dsnRoundcube().optBoolean("ok")
                || !UpdateManager.ok("which mysqldump >/dev/null 2>&1", 20)) {
            System.out.println("NOT RUN HERE: needs Roundcube's database and mysqldump");
            System.exit(2);
        }
        Method testCopy = RoundcubeUpdate.class.getDeclaredMethod("testCopy");
        testCopy.setAccessible(true);
        Method rcDump = RoundcubeUpdate.class.getDeclaredMethod("rcDump", String.class);
        rcDump.setAccessible(true);

        System.out.println("== 1. The test copy, without the data ==");
        JSONObject t = (JSONObject) testCopy.invoke(null);
        check("it passes: " + t, t.optBoolean("ok"));
        check("  in the full mode", "server.um.dumpMode.full".equals(t.optString("mode")));
        check("  and leaves no file behind", !Files.exists(Path.of("/var/db/daemoxcp-mail/test-dump.sql"))
                && !Files.exists(Path.of("/var/db/daemoxcp-mail/test-dump.sql.err")));

        System.out.println("\n== 2. The real copy, into a folder with a space and a quote ==");
        Path dir = Files.createTempDirectory(Path.of("/var/tmp"), "roundcube copy 'q'.");
        try {
            Path dest = dir.resolve("roundcube copy.sql");
            JSONObject d = (JSONObject) rcDump.invoke(null, dest.toString());
            check("it succeeds: " + d, d.optBoolean("ok") && "server.um.dumpMode.full".equals(d.optString("mode")));
            String text = Files.isRegularFile(dest) ? Files.readString(dest) : "";
            check("  the file ends with mysqldump's \"Dump completed\"",
                    text.lines().reduce((x, y) -> y).orElse("").contains("Dump completed"));
            check("  and holds the webmail's tables (users, identities)",
                    text.contains("CREATE TABLE `users`") && text.contains("CREATE TABLE `identities`"));
            check("  the errors' file is gone", !Files.exists(dir.resolve("roundcube copy.sql.err")));
            check("  nothing else was made in the folder", Files.list(dir).count() == 1);

            System.out.println("\n== 3. A copy that cannot be written ==");
            JSONObject f = (JSONObject) rcDump.invoke(null, dir.resolve("missing folder/copy.sql").toString());
            check("it fails and says why: " + f.optString("error"), !f.optBoolean("ok")
                    && !f.optString("error").isBlank());
        } finally {
            try (var s = Files.walk(dir)) {
                s.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
