package org.daemoxcp.mail.system;

import org.daemoxcp.mail.Main;

import java.nio.file.Path;
import java.util.Map;
import java.util.logging.Logger;
import java.util.regex.Pattern;

/**
 * What nginx passes to the panel: Thunderbird's configuration and, where the webmail's block serves it, the MTA-STS
 * policy. The panel is asked on its own port, the one chosen in the terminal menu.
 *
 * <p>Until 26/12/2026 the port in those lines was always 2096, and with the panel on another one mail programs did not
 * find their settings. The files of servers installed before, or written before the port was changed, are put right at
 * the panel's start.
 */
public final class PanelProxy {

    private static final Logger LOGGER = Logger.getLogger(PanelProxy.class.getName());
    static final int FIRST_PORT = 2096;

    private PanelProxy() {}

    private static final Pattern LINE = Pattern.compile("(proxy_pass\\s+https://127\\.0\\.0\\.1:)([0-9]{1,5})(/(?:autoconfig/|mta-sts/))");

    /** The panel's port, from its configuration; the one it is installed with when there is none to read. */
    static int port() {
        try (java.sql.ResultSet r = Main.dbManager == null ? null : Main.dbManager.get_data_config()) {
            String p = r != null && r.next() ? r.getString("panel_port") : null;
            if (p != null && p.strip().matches("[1-9][0-9]{0,4}")) return Integer.parseInt(p.strip());
        } catch (java.sql.SQLException e) {
            LOGGER.warning("[PanelProxy] the panel's port could not be read: " + e.getMessage());
        }
        return FIRST_PORT;
    }

    /** What nginx asks the panel, for a proxy_pass line. */
    static String url(String path) { return "https://127.0.0.1:" + port() + path; }

    /** The same text with the panel asked on this port. Pure. */
    static String on(String conf, int port) {
        return LINE.matcher(conf).replaceAll("$1" + port + "$3");
    }

    /** The files nginx reads, from nginx -T, that ask the panel on another port, each as it should be. */
    static Map<Path, String> wrong(String dump, int port) throws java.io.IOException {
        return NginxFiles.wrong(dump, (file, now) -> on(now, port));
    }

    /** The lines of nginx's files that ask the panel, as they are or with its port of now; null when there are none. */
    static String lines(boolean wanted) throws java.io.IOException {
        StringBuilder out = new StringBuilder();
        for (Map.Entry<Path, String> f : NginxFiles.now().entrySet())
            for (String l : (wanted ? on(f.getValue(), port()) : f.getValue()).split("\n"))
                if (LINE.matcher(l).find()) out.append(f.getKey()).append(": ").append(l.strip()).append('\n');
        return out.isEmpty() ? null : out.toString();
    }

    /** At the panel's start: the port it answers on now, nginx -t, reload; otherwise the files as they were. */
    public static void ensureAtBoot() {
        if (Main.dbManager == null) return;
        int port = port();
        NginxFiles.putRight("PanelProxy", (file, now) -> on(now, port), "nginx asks the panel for the mail programs' settings on port " + port);
    }
}
