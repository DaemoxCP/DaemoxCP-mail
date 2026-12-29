package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Why fail2ban does not start: a mistake in its configuration, written by hand for the most part, with the file and the line
 * as fail2ban-client says them. Its page shows it, so that nobody has to look for it. The same class in both panels.
 */
public final class Fail2banRefusal {

    /** The program; tests put one of theirs. */
    static String client = "/usr/local/bin/fail2ban-client";

    private static final Pattern SAID = Pattern.compile("ERROR\\s+(?:Failed during configuration: )?(.*?)\\s*(?:ERROR: test configuration failed\\s*)?$", Pattern.DOTALL);

    private Fail2banRefusal() {}

    /** What fail2ban says of the configuration as it is now; "" when it accepts it, or cannot be asked. */
    public static String now() {
        Shell.Result r = Shell.run(Duration.ofSeconds(30), client, "-t");
        return r.exitCode() == 0 ? "" : said(r.output());
    }

    /** Its complaint in one line, from what it prints; "" when there is none. */
    static String said(String output) {
        Matcher m = SAID.matcher(output == null ? "" : output);
        if (!m.find()) return "";
        String line = m.group(1).replaceAll("\\s+", " ").strip();
        return line.length() > 400 ? line.substring(0, 400) + "..." : line;
    }
}
