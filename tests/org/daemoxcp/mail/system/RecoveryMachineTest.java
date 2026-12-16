package org.daemoxcp.mail.system;

import java.util.List;
import java.util.Map;

/**
 * The real system behind the recovery of an interrupted job (LockRecovery.RecoveryMachine): what it asks pkg, rc.d
 * and the processes. Since 16/12/2026 every name reaches the shell as an argument of its own (SHELL-VALUES.md).
 *
 *  1. When packages were installed: a real one has its time, a name that is no package has none.
 *  2. When a process started: this process, a moment ago; a pid that is not a number, unknown.
 *  3. The services: postfix runs and passes its configuration test; a name that is no service does not run.
 *  4. Redis found its data again after its last start.
 *  5. pkg check -s on the packages given: a healthy one has no failures, and every name is checked on its own.
 *  6. A real reinstallation of a small package nobody depends on: same version after it, and its lock as before.
 *
 * On the VM, as root, with the mail server installed (exit 2 elsewhere):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RecoveryMachineTest
 */
public class RecoveryMachineTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] a) {
        if (!UpdateManager.ok("service postfix status >/dev/null 2>&1", 20)
                || !UpdateManager.ok("pkg info -e curl", 20)) {
            System.out.println("NOT RUN HERE: needs the mail server running, and curl installed");
            System.exit(2);
        }
        LockRecovery.RecoveryMachine m = new LockRecovery.RecoveryMachine();

        System.out.println("== 1. When packages were installed ==");
        Map<String, Long> t = m.installTimes(List.of("curl", "postfix", "daemoxcp-not-a-package"));
        check("curl and postfix have their time: " + t, t.getOrDefault("curl", 0L) > 1_000_000_000L
                && t.getOrDefault("postfix", 0L) > 1_000_000_000L);
        check("  a name that is no package has none", !t.containsKey("daemoxcp-not-a-package"));

        System.out.println("\n== 2. When a process started ==");
        long self = m.processStart(String.valueOf(ProcessHandle.current().pid()));
        check("this process, a moment ago: " + (m.now() - self) + " s", self > 0 && m.now() - self < 600);
        check("  a pid that is not a number: unknown", m.processStart("1; true") == -1);

        System.out.println("\n== 3. The services ==");
        check("postfix runs", m.running("postfix"));
        check("  and passes its configuration test",
                m.configTest("postfix") != null && m.configTest("postfix").success());
        check("  a name that is no service does not run", !m.running("daemoxcp-no-service"));

        System.out.println("\n== 4. Redis's data ==");
        check("redis found its data again", "".equals(m.dataCheck("redis")));

        System.out.println("\n== 5. pkg check -s ==");
        check("curl and postfix: no failures", m.checksumFailures(List.of("curl", "postfix")).isEmpty());
        check("  a name that is not valid is not asked", m.checksumFailures(List.of("curl; true")).isEmpty());

        System.out.println("\n== 6. A real reinstallation ==");
        String pkg = "";
        for (String c : List.of("pkgconf", "indexinfo", "gettext-runtime"))
            if (UpdateManager.ok("pkg info -e \"$1\"", 15, c)) { pkg = c; break; }
        if (pkg.isEmpty()) {
            System.out.println("  NOT RUN HERE: none of the small packages is installed");
        } else {
            String before = UpdateManager.sh("pkg query %v \"$1\"", 20, pkg);
            boolean lockedBefore = UpdateManager.lockedNames().contains(pkg);
            String r = m.reinstall(List.of(pkg));
            check(pkg + " reinstalled: " + (r == null ? "yes" : r), r == null);
            check("  the same version after it: " + before,
                    before.equals(UpdateManager.sh("pkg query %v \"$1\"", 20, pkg)));
            check("  its lock as before (" + lockedBefore + ")",
                    lockedBefore == UpdateManager.lockedNames().contains(pkg));
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
