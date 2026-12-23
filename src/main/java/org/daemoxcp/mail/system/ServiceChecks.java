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

    /** How many it holds now, or -1: no such test, no answer, still reading its data back ("LOADING..."). */
    static long held(String service) {
        return heldIn(dataCount(service));
    }

    /** The number in what the service answered, or -1. Pure. */
    static long heldIn(String answer) {
        return answer != null && answer.trim().matches("[0-9]{1,18}") ? Long.parseLong(answer.trim()) : -1;
    }

    /** The same after a restart: a big Redis answers "LOADING..." until it has read its data back, and is waited for. */
    static long heldAfterStart(String service) {
        long[] n = {-1};
        waitUp(() -> (n[0] = held(service)) >= 0, () -> dataCount(service).contains("LOADING"), 30, RESTART_SECONDS, 1000);
        return n[0];
    }

    /**
     * Has it started without the data it had? A Redis empty before too (a new server, or one started again before any
     * mail came) has lost nothing: until 23/12/2026 only the count after the restart was looked at, and "Update
     * everything" stopped there, the rest not done. Not known before (-1), or not readable after: said, as a loss.
     */
    static boolean lostData(long before, long after) {
        return after < 0 || (after == 0 && before != 0);
    }

    /** What the services with such a test hold now, for the snapshot at the start of a job: {"redis": 1234}. */
    static org.json.JSONObject heldNow(java.util.Collection<String> services) {
        org.json.JSONObject out = new org.json.JSONObject();
        for (String s : services) {
            long n = dataLabel(s) == null ? -1 : held(s);
            if (n >= 0) out.put(s, n);
        }
        return out;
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
        return waitUp(() -> isActive(service), () -> starting(service), secondsWhenDown, RESTART_SECONDS, 2000);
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

    /** MySQL's own programs, as pgrep -f reads their command lines. */
    private static final String MYSQL_PROGRAMS = "^(/bin/sh )?/usr/local/(bin/mysqld_safe|libexec/mysqld)( |$)";

    /** The processes of a service at work, whatever its status says; only MySQL's are known. */
    private static String processes(String service) {
        if (!"mysql-server".equals(service)) return "";
        Shell.Result r = Shell.run(java.time.Duration.ofSeconds(20), "pgrep", "-j", "none", "-d", ",", "-f", MYSQL_PROGRAMS);
        return r.success() ? r.outputTrim() : "";
    }

    /** Its program is at work and its service does not say so: a second start would only disturb it. */
    static boolean atWork(String service) {
        return !processes(service).isEmpty();
    }

    /**
     * MySQL's own programs at work since less than {@link #RESTART_SECONDS} while its service does not say it is running:
     * it is starting. One at work for longer has another reason (a pid file that is no longer its own), and nobody waits
     * for it. False for the other services.
     */
    static boolean starting(String service) {
        String pids = processes(service);
        if (!pids.matches("[0-9]{1,7}(,[0-9]{1,7})*")) return false;
        return young(Shell.run(java.time.Duration.ofSeconds(20), "ps", "-o", "etimes=", "-p", pids).output(), RESTART_SECONDS);
    }

    /** Among the ages ps wrote, in seconds, is one under the limit? Pure. */
    static boolean young(String ages, int limit) {
        return ages != null && ages.lines().map(String::trim).anyMatch(l -> l.matches("[0-9]{1,9}") && Integer.parseInt(l) < limit);
    }

    /** One look, without waiting: it runs, or it is starting. For a page, and for what is noted before a job. */
    static boolean runsOrStarts(String service) {
        return isActive(service) || starting(service);
    }

    private static boolean isActive(String service) {
        return UpdateManager.ok("service \"$1\" status", 20, service);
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
