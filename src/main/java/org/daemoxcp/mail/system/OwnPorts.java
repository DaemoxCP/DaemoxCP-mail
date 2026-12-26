package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.function.IntFunction;
import java.util.stream.Collectors;

/**
 * The ports this server's own programs answer on: the panel and the webmail cannot have one of them. Asked when a port
 * is chosen, in menu options 2 and 3: until 26/12/2026 any number from 1 to 65535 was taken, and a panel put on MySQL's
 * port, or on the webmail's, did not start.
 */
public final class OwnPorts {

    private OwnPorts() {}

    /** Below it only root may listen, and the panel's part that answers the browsers is not root (PanelSeparation). */
    static final int LOWEST = 1024;

    /** Kept for them whether they run now or not: the mail server is installed after the ports are chosen. */
    private static final Map<Integer, String> PROGRAMS = Map.ofEntries(
            Map.entry(22, "SSH"), Map.entry(25, "Postfix"), Map.entry(465, "Postfix"), Map.entry(587, "Postfix"),
            Map.entry(53, "Unbound"), Map.entry(80, "Let's Encrypt"),
            Map.entry(110, "Dovecot"), Map.entry(995, "Dovecot"), Map.entry(143, "Dovecot"), Map.entry(993, "Dovecot"), Map.entry(4190, "Dovecot"),
            Map.entry(3306, "MySQL"), Map.entry(33060, "MySQL"), Map.entry(6379, "Redis"),
            Map.entry(11332, "Rspamd"), Map.entry(11333, "Rspamd"), Map.entry(11334, "Rspamd"));

    /** A port as it is written in the configuration or typed: -1 if it is not one. */
    public static int number(String s) {
        if (s == null || !s.strip().matches("[0-9]{1,5}")) return -1;
        int p = Integer.parseInt(s.strip());
        return p >= 1 && p <= 65535 ? p : -1;
    }

    /**
     * What is wrong with a port, or null. The one it has already is not asked again: it is there and works.
     *
     * @param whose    "panel" or "webmail"
     * @param port     the port typed, already a number from 1 to 65535
     * @param saved    the one it has now, or -1
     * @param other    the other one's port (the webmail's for the panel), or -1
     * @param listener the program that listens on a port now, or null ({@link #listening})
     */
    public static String problem(String whose, int port, int saved, int other, IntFunction<String> listener) {
        if (port == saved) return null;
        boolean panel = whose.equals("panel");
        if (panel && port < LOWEST) return I18n.tr("console.cfg.portRange");
        String program = PROGRAMS.get(port);
        if (program == null && port == other) program = I18n.tr(panel ? "console.port.webmail" : "console.port.panel");
        if (program == null) program = listener.apply(port);
        // Itself, still running on the port it had before the last change.
        if ((panel ? "java" : "nginx").equals(program)) return null;
        return program == null ? null : I18n.tr("console.port.taken", Map.of("port", String.valueOf(port), "program", program,
                "free", free(whose, other)));
    }

    /** The program that listens on a port now, whoever runs it, or null. */
    public static String listening(int port) {
        for (String l : Shell.run(Duration.ofSeconds(15), "sockstat", "-46l", "-P", "tcp", "-p", String.valueOf(port)).outputTrim().split("\n")) {
            String[] f = l.trim().split("\\s+");
            if (f.length >= 6 && !"USER".equals(f[0]) && f[5].endsWith(":" + port)) return f[1];
        }
        return null;
    }

    /** The ports to propose: Cloudflare's HTTPS ones nobody has here. 443 is good for the webmail only (LOWEST). */
    static String free(String whose, int other) {
        List<Integer> ports = OutsideCheck.HTTPS_PORTS.stream()
                .filter(p -> p != other && !PROGRAMS.containsKey(p) && (p >= LOWEST || whose.equals("webmail"))).toList();
        return ports.stream().map(String::valueOf).collect(Collectors.joining(", "));
    }
}
