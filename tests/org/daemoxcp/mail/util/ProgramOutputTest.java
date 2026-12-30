package org.daemoxcp.mail.util;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

/**
 * What a program wrote is always in the answer (Shell.run): of one that leaves a service behind, which keeps the output
 * open, of one stopped because its time was up, of one that writes a lot. Until 30/12/2026 the first gave "done" with
 * nothing said, and a page took it for a value somebody had changed by hand. The same test in both panels.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.ProgramOutputTest
 */
public class ProgramOutputTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        long from = System.nanoTime();
        Shell.Result r = Shell.run(Duration.ofSeconds(30), "/bin/sh", "-c", "echo started; sleep 20 &");
        long seconds = (System.nanoTime() - from) / 1_000_000_000L;
        check("it leaves a program behind that keeps the output open: what it wrote is there, without waiting for the other (" + seconds + " s) " + r,
                r.success() && r.output().equals("started\n") && seconds < 15);
        r = Shell.run(Duration.ofSeconds(2), "/bin/sh", "-c", "echo first; sleep 20; echo second");
        check("stopped because its time was up: what it had written is there " + r, r.timedOut() && !r.success() && r.output().equals("first\n"));
        r = Shell.run(Duration.ofSeconds(60), "/bin/sh", "-c", "i=0; while [ $i -lt 30000 ]; do echo \"line $i\"; i=$((i + 1)); done");
        check("a lot of lines: all of them (" + r.output().length() + " letters)", r.success() && r.output().startsWith("line 0\n") && r.output().endsWith("line 29999\n") && r.output().lines().count() == 30000);
        r = Shell.run(Duration.ofSeconds(20), "/bin/sh", "-c", "printf 'caff\\303\\250'; echo no >&2; exit 3");
        check("its letters, its errors and its exit code " + r, r.exitCode() == 3 && r.output().equals("caff\u00e8no\n"));
        Path f = Files.createTempFile("quiet", ".txt");
        r = Shell.run(Duration.ofSeconds(20), "/bin/cat", f.toString());
        Files.delete(f);
        check("nothing written: nothing in the answer", r.success() && r.output().isEmpty());
        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
