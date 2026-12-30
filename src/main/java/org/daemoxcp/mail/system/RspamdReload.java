package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.time.Duration;

/**
 * Rspamd asked to read its configuration again: its service checks the files first, then tells the program.
 *
 * <p>A stopped one, or one that is not installed, reads them when it starts: nothing failed. And the service tells the program as the user
 * of rc.conf's rspamd_user: with another one written there by hand since Rspamd started, that user may not, and an update of the panel went
 * back for it (30/12/2026, found by the trial of the update). Root tells it then, once the files have passed.
 */
public final class RspamdReload {

    static final String PID = "/var/run/rspamd/rspamd.pid";

    /** How the commands are run. */
    @FunctionalInterface
    interface Runner { Shell.Result run(Duration limit, String... command); }

    private RspamdReload() {}

    /** A success when Rspamd has been told, or will read the files at its start; otherwise the service's answer. */
    public static Shell.Result run() { return run(Shell::run); }

    static Shell.Result run(Runner on) {
        Shell.Result r = on.run(Duration.ofSeconds(120), "service", "rspamd", "onereload");
        if (r.success() || r.timedOut()) return r;
        if (!on.run(Duration.ofSeconds(5), "/bin/pgrep", "-F", PID).success()) return new Shell.Result(0, r.output(), false, r.command());
        return r.output().contains("syntax OK") ? on.run(Duration.ofSeconds(5), "/bin/pkill", "-HUP", "-F", PID) : r;
    }
}
