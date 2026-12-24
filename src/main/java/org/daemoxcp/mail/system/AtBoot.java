package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Whether a service starts with the server: its variable of rc.conf, as "service &lt;name&gt; rcvar" says it (the
 * defaults included). A service started by hand and never enabled answers until the next restart, then it is off: until
 * 23/12/2026 the check of the installation called it "running" and nothing else.
 */
final class AtBoot {

    private AtBoot() {}

    /** What to write after sysrc for the service to start with the server; null when it does already, or is not known. */
    static String missing(String service) {
        Shell.Result r = Shell.run(Duration.ofSeconds(20), "/usr/sbin/service", service, "rcvar");
        return r.success() ? missingIn(r.output()) : null;
    }

    private static final Pattern VAR = Pattern.compile("(?m)^\\$?([a-z0-9_]+_enable)=\"?([^\"\\s]*)\"?\\s*$");

    /** The same from rcvar's own words: YES, TRUE, ON and 1 are a yes for rc, in any case. Pure. */
    static String missingIn(String rcvar) {
        Matcher m = VAR.matcher(rcvar == null ? "" : rcvar);
        if (!m.find()) return null;
        return m.group(2).matches("(?i)yes|true|on|1") ? null : m.group(1) + "=YES";
    }

    /** What goes before "service x start" for a service that is not enabled: without it rc starts nothing. Pure. */
    static String first(String missing) {
        return missing == null || missing.isEmpty() ? "" : "sysrc " + missing + " && ";
    }
}
