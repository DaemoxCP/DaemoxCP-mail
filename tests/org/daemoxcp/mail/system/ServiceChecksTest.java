package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

/**
 * The checks of a service around its restart (ServiceChecks): the test of its configuration before, its data after.
 * Until 16/12/2026 their scripts were a table read by name; now each is written whole in configTest and dataCount,
 * as fixed text (SHELL-VALUES.md).
 *
 *  1. Every service of the mail server with a configuration test passes it here, and reports what it says.
 *  2. A service without a test, or no name, gets none.
 *  3. Redis says how many keys it found again, from its socket; a service without such a test says nothing.
 *  4. The service's state is asked with its name as an argument: "postfix; true" is one name, of no service.
 *
 * On the VM, as root, with the mail server installed (exit 2 elsewhere):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ServiceChecksTest
 */
public class ServiceChecksTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] a) {
        if (!UpdateManager.ok("service postfix status >/dev/null 2>&1", 20)) {
            System.out.println("NOT RUN HERE: needs the mail server running");
            System.exit(2);
        }
        System.out.println("== 1. The configuration tests ==");
        for (String s : new String[]{"nginx", "postfix", "dovecot", "rspamd", "mysql-server"}) {
            Shell.Result r = ServiceChecks.configTest(s);
            check(s + ": " + (r == null ? "no test" : "exit " + r.exitCode() + ", "
                    + r.outputTrim().lines().findFirst().orElse("")), r != null && r.success());
        }
        System.out.println("\n== 2. No test ==");
        check("redis has none", ServiceChecks.configTest("redis") == null);
        check("  no name, none", ServiceChecks.configTest(null) == null && ServiceChecks.configTest("") == null);

        System.out.println("\n== 3. The data after the restart ==");
        String keys = ServiceChecks.dataCount("redis");
        check("redis says how many keys it holds: " + keys, keys.matches("[0-9]+") && ServiceChecks.held("redis") >= 0
                && "server.um.testConfigOf.1".equals(ServiceChecks.dataLabel("redis")));
        check("  postfix has no such test", ServiceChecks.dataLabel("postfix") == null
                && ServiceChecks.dataCount("postfix").isEmpty());

        check("  the count noted at the start of a job: redis's alone", ServiceChecks.heldNow(java.util.List.of("nginx", "redis", "postfix")).keySet()
                .equals(java.util.Set.of("redis")));
        check("  still reading its data back, or no answer: not a number", ServiceChecks.heldIn("LOADING Redis is loading the dataset in memory") == -1
                && ServiceChecks.heldIn("") == -1 && ServiceChecks.heldIn("1204\n") == 1204);
        check("empty before and after: nothing was lost (found on 23/12/2026, it stopped \"Update everything\")", !ServiceChecks.lostData(0, 0));
        check("  it had some and has none: lost; it has some: found again", ServiceChecks.lostData(5, 0) && !ServiceChecks.lostData(5, 3) && !ServiceChecks.lostData(0, 2));
        check("  not known before and empty now, or not readable now: said", ServiceChecks.lostData(-1, 0) && ServiceChecks.lostData(0, -1) && ServiceChecks.lostData(5, -1));

        System.out.println("\n== 4. The state ==");
        check("postfix came up, and has a pid: " + ServiceChecks.servicePid("postfix"), ServiceChecks.cameUp("postfix")
                && ServiceChecks.servicePid("postfix").matches("[0-9]+"));
        // Before, "postfix; true" became two commands, and the second one said yes. Now it is one name, which no
        // service has: thirty seconds of asking, then no.
        check("  \"postfix; true\" never comes up", !ServiceChecks.cameUp("postfix; true"));
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
