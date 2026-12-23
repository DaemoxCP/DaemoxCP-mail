package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.time.Duration;
import java.time.Instant;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Is the server still starting its services? rc starts them one after the other, and the panel is not the last: one
 * that takes its time (clamd reads its signatures for over a minute) keeps the others waiting. A service that is not
 * running yet has not fallen. Measured on 23/12/2026 after a power cut: the recovery of the interrupted job ran in the
 * middle of the start, started a second time what rc was about to start, and wrote that Postfix was not running.
 */
final class ServerStart {

    private ServerStart() {}

    /** After this long the start is not waited for any more: a service that never ends its own would stop the recovery for ever. */
    static final Duration LONGEST = Duration.ofMinutes(15);

    private static final Pattern BOOT = Pattern.compile("\\{\\s*sec\\s*=\\s*([0-9]{1,12})\\s*,");

    /** Whether rc is still at work. A variable only for the tests. */
    static BooleanSupplier going = () -> going(out("/bin/ps", "-axww", "-o", "ppid=", "-o", "stat=", "-o", "command="),
            sinceBoot(out("/sbin/sysctl", "-n", "kern.boottime"), Instant.now()));

    /**
     * rc is the /etc/rc that init started, the leader of its session ("s" in the state): what a script of its leaves
     * working in the background keeps the same command, and goes to init too, but leads nothing. Pure.
     */
    static boolean going(String processes, Duration up) {
        if (up == null || up.compareTo(LONGEST) > 0) return false;
        return processes.lines().map(String::trim).anyMatch(l -> l.matches("1\\s+[A-Za-z]\\S*s\\S*\\s+\\S.*\\s/etc/rc autoboot"));
    }

    /** How long the server has been up, from kern.boottime ("{ sec = 1794062163, usec = 48178 } Sat Nov  7 ..."); null if it is not that line. Pure. */
    static Duration sinceBoot(String boottime, Instant now) {
        Matcher m = BOOT.matcher(boottime);
        return m.find() ? Duration.between(Instant.ofEpochSecond(Long.parseLong(m.group(1))), now) : null;
    }

    private static String out(String... command) {
        Shell.Result r = Shell.run(Duration.ofSeconds(15), command);
        return r.success() ? r.output() : "";
    }
}
