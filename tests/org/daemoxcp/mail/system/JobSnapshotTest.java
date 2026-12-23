package org.daemoxcp.mail.system;

import org.json.JSONObject;
import org.daemoxcp.mail.i18n.I18n;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * A job that takes the package turn records how packages and services were at its start, even when nothing has used
 * UpdateManager yet in its process (CLASS-SPLIT.md stage 1).
 *
 * Until 13/12/2026 UpdateManager gave PackageQueue the snapshot from its static initializer, which ran when the class
 * was first used: every job was one of its members, so the snapshot was always there before a job took the turn. Since
 * the split, five jobs (FreeBSD's patches, the search for updates, Python's leftovers, Java's update, a package's
 * removal) take the turn first thing from a class of their own: the first of them after a start would have recorded
 * nothing, and InterruptedJobRecovery would have had nothing to complete it from. The snapshot is PackageQueue's from
 * the start now.
 *
 * Run in a JVM of its own, on the test VM (it asks the real system for its packages and services): nothing in it names
 * UpdateManager before the turn is taken. The turn's files are in a folder of the test's own.
 *
 * Usage:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.JobSnapshotTest
 */
public class JobSnapshotTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("job-snapshot");
        PackageQueue.list = dir.resolve("locks");
        PackageQueue.turnLock = dir.resolve("package-turn.lock");
        I18n.setCurrent("en");

        System.out.println("== A job takes the turn before anything uses UpdateManager");
        check("the turn is taken", PackageQueue.take("job-snapshot", "a test job") == null);
        JSONObject rec = PackageQueue.runningRecord();
        JSONObject inventory = rec.optJSONObject("inventory"), services = rec.optJSONObject("services");
        check("its trace has the installed packages (" + (inventory == null ? "none" : inventory.length()) + ")",
                inventory != null && inventory.length() > 0 && inventory.has("pkg"));
        check("and the services as they were (" + (services == null ? "none" : services.keySet()) + ")",
                services != null && services.length() > 0);
        check("and what redis held, to tell a loss from a Redis that was empty (" + rec.opt("held") + ")", rec.optJSONObject("held") != null
                && rec.getJSONObject("held").has("redis") == services.optBoolean("redis"));
        PackageQueue.release("job-snapshot");
        check("released: the trace is gone", !Files.exists(PackageQueue.running()));

        try (var files = Files.walk(dir)) {
            for (Path f : files.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(f);
        }
        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
