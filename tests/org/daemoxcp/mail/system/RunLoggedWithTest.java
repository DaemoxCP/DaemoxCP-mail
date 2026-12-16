package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * UpdateManager.runLoggedWith, the way of the long jobs with values (SHELL-VALUES.md): the script is fixed text, the
 * values reach it as "$1", "$2", "$@".
 *
 *  1. Values that would be shell code in a line come back as they were, in the job's lines and in the capture, and
 *     none is run.
 *  2. The environment reaches the script, and no value is needed for it.
 *  3. runLogged with a script and nothing else runs it: the words it builds are a list the panel can still change
 *     (Shell.applyPath writes the program's full path in the first; a fixed list made every job stop at once).
 *  4. The timeout still stops the command, and the job says so.
 *  5. A pkg that changes packages is still never stopped: mustNotBeKilled reads the script, and "$@" does not hide
 *     the subcommand.
 *
 * On the VM (it runs sh):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RunLoggedWithTest
 */
public class RunLoggedWithTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. Values are never shell code ==");
        Path touched = Path.of("/var/tmp", "run-logged-with-" + ProcessHandle.current().pid());
        Files.deleteIfExists(touched);
        String[] values = {"a; touch " + touched, "$(touch " + touched + ")", "it's \"quoted\"", "two words", "", "-n"};
        UpdateManager.Job job = new UpdateManager.Job("run-logged-with-test", "test");
        StringBuilder capture = new StringBuilder();
        int code = UpdateManager.runLoggedWith(job, "for v in \"$@\"; do printf '[%s]\\n' \"$v\"; done", 30, capture,
                null, values);
        StringBuilder expected = new StringBuilder();
        for (String v : values) expected.append('[').append(v).append("]\n");
        check("exit 0", code == 0);
        check("the capture holds every value as it was", capture.toString().equals(expected.toString()));
        String log = job.toJson().optString("consoleLog", "");
        check("  and the job's lines too", log.contains("[it's \"quoted\"]") && log.contains("[two words]"));
        check("  and none was run: nothing touched", !Files.exists(touched));

        System.out.println("\n== 2. The environment ==");
        StringBuilder env = new StringBuilder();
        code = UpdateManager.runLoggedWith(job, "printf '%s|%s' \"$DB_PASS\" \"$#\"", 30, env,
                Map.of("DB_PASS", "x'y z"));
        check("the variable reaches the script, and there are no values: " + env.toString().trim(),
                code == 0 && env.toString().trim().equals("x'y z|0"));

        System.out.println("\n== 3. runLogged, the script alone ==");
        StringBuilder plain = new StringBuilder();
        code = UpdateManager.runLogged(job, "printf '%s' \"$#\"", 30, plain, Map.of());
        check("runs, with no values: " + plain.toString().trim(), code == 0 && plain.toString().trim().equals("0"));

        System.out.println("\n== 4. The timeout ==");
        UpdateManager.Job slow = new UpdateManager.Job("run-logged-with-slow", "test");
        long t = System.currentTimeMillis();
        code = UpdateManager.runLoggedWith(slow, "sleep \"$1\"", 2, null, null, "30");
        long ms = System.currentTimeMillis() - t;
        check("sleep 30 with a 2-second timeout: stopped in " + ms + " ms, code " + code,
                code == UpdateManager.TIMED_OUT && ms < 20_000);

        System.out.println("\n== 5. A pkg that changes packages is never stopped ==");
        check("pkg install -y -U \"$@\": not stopped", UpdateManager.mustNotBeKilled("pkg install -y -U \"$@\" 2>&1"));
        check("pkg delete -f -y \"$@\": not stopped", UpdateManager.mustNotBeKilled("pkg delete -f -y \"$@\" 2>&1"));
        check("pkg upgrade -F -y -U \"$@\" (only a download): may be stopped",
                !UpdateManager.mustNotBeKilled("pkg upgrade -F -y -U \"$@\" 2>&1"));
        check("freebsd-update -f \"$1\" install: not stopped",
                UpdateManager.mustNotBeKilled("freebsd-update -f \"$1\" install 2>&1"));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
