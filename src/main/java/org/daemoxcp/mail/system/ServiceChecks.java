package org.daemoxcp.mail.system;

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


    /**
     * Command that asks a service whether its configuration is valid, BEFORE restarting it.
     *
     * Restarting blindly after an update is the way to discover a syntax error with the
     * service already stopped. On Dovecot this check already existed; it was not there for the
     * others, and it is a disparity without reason: nginx between 1.28 and 1.30 can change
     * directives, and Postfix changes its defaults between versions.
     */
    private static final String[][] CONFIG_TEST = {
        {"nginx",        "nginx -t"},
        {"postfix",      "postfix check"},
        {"dovecot",      "doveconf -n >/dev/null"},
        {"rspamd",       "rspamadm configtest"},
        {"mysql-server", "su -m mysql -c '$(which mysqld 2>/dev/null || echo /usr/local/libexec/mysqld) --validate-config'"},
    };

    /**
     * Tests to run AFTER the restart, to see whether the service has found its data again.
     *
     * "The process has restarted" does not say whether it has gone back to doing its job. Redis
     * restarted with the dump not read back starts empty: rspamd keeps working, but without
     * Bayesian training, without greylisting and without limits -- and nobody notices until
     * spam starts getting through again. It was written in my warning and nothing checked
     * it: a warning that does not verify is just a sentence.
     */
    private static final String[][] TEST_AFTER = {
        // From the socket, where there is one (RedisSocket, finding 235): with the port closed
        // "redis-cli DBSIZE" prints nothing, and every redis update would say it restarted empty.
        {"redis", "if [ -S " + RedisSocket.SOCKET + " ]; then redis-cli -s " + RedisSocket.SOCKET + " DBSIZE; else redis-cli DBSIZE;"
                + " fi 2>/dev/null", "server.um.testConfigOf.1"},
    };

    static String testConfigOf(String service) {
        for (String[] r : CONFIG_TEST) if (r[0].equals(service)) return r[1];
        return null;
    }

    static String[] testAfterOf(String service) {
        for (String[] r : TEST_AFTER) if (r[0].equals(service)) return r;
        return null;
    }

    /**
     * Has the service restarted? It is asked several times, not once: MySQL 8.4 upgrades its data at startup, and
     * going from 8.4.11 to 8.4.13 on the VM "service mysql-server status" said it was not running right after the
     * restart, and it was running a few seconds later. A single look took it for down, and "Update all" stopped
     * with the service still starting (finding 207). Up to five minutes for MySQL, thirty seconds for the others.
     */
    static boolean cameUp(String service) {
        return waitUntil("mysql-server".equals(service) ? 300 : 30, 2000, () -> UpdateManager.ok("service " + service + " status", 20));
    }

    /**
     * True as soon as check answers yes, false if it does not within seconds seconds; pauseMs between one attempt
     * and the next.
     */
    static boolean waitUntil(int seconds, long pauseMs, java.util.function.BooleanSupplier check) {
        long until = System.currentTimeMillis() + seconds * 1000L;
        while (true) {
            if (check.getAsBoolean()) return true;
            if (System.currentTimeMillis() >= until) return false;
            try {
                Thread.sleep(pauseMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    /** The pid of a service, or an empty string. Comparing it before and after proves that it really restarted. */
    static String servicePid(String service) {
        if (!UpdateManager.isValidName(service)) return "";
        String o = UpdateManager.sh("service " + service + " status 2>/dev/null", 15);
        Matcher m = Pattern.compile("pid[s]?[: ]+([0-9]+)").matcher(o.toLowerCase());
        return m.find() ? m.group(1) : "";
    }
}
