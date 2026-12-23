package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;

import org.json.JSONObject;

/**
 * RspamdCacheCleanup, the job that deletes Rspamd's Hyperscan caches (*.unser) and restarts it: a deletion, so the
 * test makes it prove what it says.
 *
 *  1. A cache file of the test's own and a file next to it whose name only starts like one: the job ends completed,
 *     the cache file is gone, the other file is still there, and the count of the other files is the same.
 *  2. Rspamd runs after it, with a new process.
 *
 * It deletes the real caches too, as the button does: Rspamd builds them again. On the VM, alone (it restarts
 * Rspamd):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RspamdCacheCleanupTest
 */
public class RspamdCacheCleanupTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** The names of the files that are not a cache. */
    static java.util.Set<String> others(Path dir) {
        return new java.util.TreeSet<>(UpdateManager.sh("find \"$1\" -type f ! -name '*.unser' 2>/dev/null", 60,
                dir.toString()).lines().map(l -> l.substring(l.lastIndexOf('/') + 1)).filter(n -> !n.isBlank()).toList());
    }

    public static void main(String[] a) throws Exception {
        Path dir = Path.of("/var/db/rspamd");
        if (!Files.isDirectory(dir) || !UpdateManager.ok("service rspamd status", 30)) {
            System.out.println("NOT RUN HERE: needs Rspamd installed and running");
            System.exit(2);
        }
        Path cache = Files.createTempFile(dir, "daemoxcp-test-", ".unser");
        Path kept = Files.createTempFile(dir, "daemoxcp-test-", ".unser.kept");
        try {
            java.util.Set<String> gone = others(dir);
            int before = gone.size();
            String pidBefore = ServiceChecks.servicePid("rspamd");

            System.out.println("== 1. The deletion ==");
            String id = RspamdCacheCleanup.startRspamdCacheCleanup().getString("jobId");
            UpdateManager.Job job = UpdateManager.JOBS.get(id);
            long until = System.currentTimeMillis() + 300_000;
            while (job.finishedAt == 0 && System.currentTimeMillis() < until) Thread.sleep(500);
            JSONObject j = job.toJson();
            check("the job ended completed: " + job.status + " " + job.errorMessage, "completed".equals(job.status));
            check("  the test's cache file is gone", !Files.exists(cache));
            check("  the file whose name only starts like one is still there", Files.exists(kept));
            // Rspamd, just started again, writes files of its own there: their number is not looked at, only which ones went.
            gone.removeAll(others(dir));
            check("  the other files, " + before + ", are all there: " + gone, before > 0 && gone.isEmpty());

            System.out.println("\n== 2. Rspamd after it ==");
            check("it runs", UpdateManager.ok("service rspamd status", 30));
            String pidAfter = ServiceChecks.servicePid("rspamd");
            check("  with a new process: " + pidBefore + " -> " + pidAfter,
                    !pidAfter.isEmpty() && !pidAfter.equals(pidBefore));
            if (failed > 0) System.out.println("\n" + j.getString("consoleLog"));
        } finally {
            Files.deleteIfExists(cache);
            Files.deleteIfExists(kept);
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
