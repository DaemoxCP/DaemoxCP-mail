package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A service's configuration checked before it restarts and the service checked after: running, with a new process,
 * within a time.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
final class ServiceChecks {

    private ServiceChecks() {}

    private static final java.time.Duration CONFIG_TEST_TIME = java.time.Duration.ofSeconds(60);

    /**
     * Asks a service whether its configuration is valid, BEFORE restarting it: the test run, with its output; null
     * when the service has none.
     *
     * Restarting blindly after an update is the way to discover a syntax error with the
     * service already stopped. On Dovecot this check already existed; it was not there for the
     * others, and it is a disparity without reason: nginx between 1.28 and 1.30 can change
     * directives, and Postfix changes its defaults between versions.
     *
     * Each script is written here whole, as fixed text: until 16/12/2026 it was a table read by name, which the check
     * of SHELL-VALUES.md cannot tell from a value.
     */
    static Shell.Result configTest(String service) {
        return switch (service == null ? "" : service) {
            case "nginx" -> Shell.runShell(CONFIG_TEST_TIME, "nginx -t 2>&1");
            case "postfix" -> Shell.runShell(CONFIG_TEST_TIME, "postfix check 2>&1");
            case "dovecot" -> Shell.runShell(CONFIG_TEST_TIME, "doveconf -n >/dev/null 2>&1");
            case "rspamd" -> Shell.runShell(CONFIG_TEST_TIME, "rspamadm configtest 2>&1");
            case "mysql-server" -> Shell.runShell(CONFIG_TEST_TIME, "su -m mysql -c "
                    + "'$(which mysqld 2>/dev/null || echo /usr/local/libexec/mysqld) --validate-config' 2>&1");
            default -> null;
        };
    }

    /**
     * Tests to run AFTER the restart, to see whether the service has found its data again.
     *
     * "The process has restarted" does not say whether it has gone back to doing its job. Redis
     * restarted with the dump not read back starts empty: rspamd keeps working, but without
     * Bayesian training, without greylisting and without limits -- and nobody notices until
     * spam starts getting through again. It was written in my warning and nothing checked
     * it: a warning that does not verify is just a sentence.
     *
     * The label of what is counted, as a key of the language files; null when the service has no such test.
     */
    static String dataLabel(String service) {
        return "redis".equals(service) ? "server.um.testConfigOf.1" : null;
    }

    /**
     * What the service counts after its restart (see dataLabel), or "" when it has no such test. From the socket,
     * where there is one (RedisSocket, finding 235): with the port closed "redis-cli DBSIZE" prints nothing, and every
     * redis update would say it restarted empty.
     */
    static String dataCount(String service) {
        if (!"redis".equals(service)) return "";
        return UpdateManager.sh("if [ -S \"$1\" ]; then redis-cli -s \"$1\" DBSIZE; else redis-cli DBSIZE; fi"
                + " 2>/dev/null", 30, RedisSocket.SOCKET).trim();
    }

    /** How long a service may take to stop and start: a big MySQL writes its memory out first, and cut there it stays stopped. */
    static final int RESTART_SECONDS = 600;

    /**
     * Is it running, given the time it needs to start? MySQL updates its own data at its first start with a new version,
     * and until it has finished "service mysql-server status" says it is not running (24 seconds on the VM on 23/12/2026,
     * from 8.4.11 to 8.4.13): a single look took it for stopped, and "Update everything" ended there.
     *
     * @param secondsWhenDown how long to wait for one with no sign of starting: some after a restart, 0 to only look
     */
    static boolean cameUp(String service, int secondsWhenDown) {
        return waitUp(() -> UpdateManager.ok("service \"$1\" status", 20, service), () -> starting(service), secondsWhenDown, RESTART_SECONDS, 2000);
    }

    /** True as soon as it is up; false when it is down after secondsWhenDown, or still starting after secondsStarting. */
    static boolean waitUp(java.util.function.BooleanSupplier up, java.util.function.BooleanSupplier starting,
                          int secondsWhenDown, int secondsStarting, long pauseMs) {
        long from = System.currentTimeMillis();
        while (true) {
            if (up.getAsBoolean()) return true;
            long waited = System.currentTimeMillis() - from;
            if (waited >= secondsStarting * 1000L || (waited >= secondsWhenDown * 1000L && !starting.getAsBoolean())) return false;
            try {
                Thread.sleep(pauseMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    /** MySQL's own programs at work while its service does not say it is running: it is starting. False for the others. */
    static boolean starting(String service) {
        return "mysql-server".equals(service) && Shell.run(java.time.Duration.ofSeconds(20), "pgrep", "-j", "none", "-f",
                "^(/bin/sh )?/usr/local/(bin/mysqld_safe|libexec/mysqld)( |$)").success();
    }

    /** Has the service restarted? It is asked several times, not once. */
    static boolean cameUp(String service) { return cameUp(service, 30); }

    /** The pid of a service, or an empty string. Comparing it before and after proves that it really restarted. */
    static String servicePid(String service) {
        if (!UpdateManager.isValidName(service)) return "";
        String o = UpdateManager.sh("service \"$1\" status 2>/dev/null", 15, service);
        Matcher m = Pattern.compile("pid[s]?[: ]+([0-9]+)").matcher(o.toLowerCase());
        return m.find() ? m.group(1) : "";
    }
}
