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
        check("redis found its keys again: " + keys, keys.matches("[1-9][0-9]*")
                && "server.um.testConfigOf.1".equals(ServiceChecks.dataLabel("redis")));
        check("  postfix has no such test", ServiceChecks.dataLabel("postfix") == null
                && ServiceChecks.dataCount("postfix").isEmpty());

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
