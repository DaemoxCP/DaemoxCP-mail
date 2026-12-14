package org.daemoxcp.mail.system;

import java.time.Duration;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import org.daemoxcp.mail.util.Shell;

/**
 * Is a service running? The one answer for every page that shows it (the dashboard, ClamAV, the resolver, fail2ban):
 * {@code service NAME status} exits with 0, within {@link #TIMEOUT}. Measured on the VM: the eight services the
 * dashboard shows and fail2ban exit 0 when they run; rc.subr says "NAME is not running." with exit 1 when they do not.
 *
 * <p>Until 14/12/2026 four copies, each its own way: the dashboard and fail2ban's page took any output with the word
 * "running", so a stopped service was shown as running ("is not running." has it); the dashboard, ClamAV's page, the
 * resolver's and fail2ban's health read the output to its end before their 5 seconds began, so a status that hung
 * held the request as long as it hung; the dashboard wrote a line in the log for every service at every refresh.
 *
 * <p>Not for the restarts of the updates ({@link ServiceChecks#cameUp}): they wait for a service that is starting,
 * with longer times.
 */
public final class ServiceState {

    private static final Logger LOGGER = Logger.getLogger(ServiceState.class.getName());

    /** How long a status may take: an rc script that hangs does not hold the page that asks. */
    public static final Duration TIMEOUT = Duration.ofSeconds(5);

    /** An rc.d script's name, as the panel's code writes them: postfix, clamav_clamd, mysql-server, php_fpm. */
    private static final Pattern NAME = Pattern.compile("[a-z][a-z0-9_-]{0,39}");

    /** The program asked, service(8); the tests put a fake one. */
    static String program = "service";

    private ServiceState() {}

    /** True if {@code service name status} exits with 0 within TIMEOUT; a name of another shape is not asked. */
    public static boolean running(String name) {
        if (name == null || !NAME.matcher(name).matches()) return false;
        Shell.Result r = Shell.run(TIMEOUT, program, name, "status");
        if (r.timedOut()) LOGGER.warning("[STATUS] " + name + ": no answer within " + TIMEOUT.toSeconds() + " seconds");
        return r.success();
    }
}
