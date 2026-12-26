package org.daemoxcp.mail.system;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.WholeFile;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What nginx passes to the panel: Thunderbird's configuration and, where the webmail's block serves it, the MTA-STS
 * policy. The panel is asked on its own port, the one chosen in menu option 2.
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

    /** The files nginx reads, from nginx -T, that ask the panel on another port, each as it should be. Pure but for the reading. */
    static Map<Path, String> wrong(String dump, int port) throws java.io.IOException {
        Map<Path, String> out = new LinkedHashMap<>();
        Matcher m = Pattern.compile("(?m)^# configuration file (\\S+):").matcher(dump);
        while (m.find()) {
            Path file = Path.of(m.group(1));
            if (!Files.isRegularFile(file)) continue;
            String now = Files.readString(file), right = on(now, port);
            if (!right.equals(now)) out.put(file, right);
        }
        return out;
    }

    /** At the panel's start: the port it answers on now, nginx -t, reload; otherwise the files as they were. */
    public static void ensureAtBoot() {
        try {
            if (Main.dbManager == null || Shell.resolve("nginx") == null) return;
            Shell.Result dump = Shell.run(Duration.ofSeconds(20), "nginx", "-T");
            int port = port();
            Map<Path, String> wrong = dump.success() ? wrong(dump.output(), port) : Map.of();
            if (wrong.isEmpty()) return;
            Map<Path, String> before = new LinkedHashMap<>();
            for (Path f : wrong.keySet()) before.put(f, Files.readString(f));
            for (Map.Entry<Path, String> e : wrong.entrySet()) {
                ConfigBackups.copy(e.getKey(), java.nio.file.StandardCopyOption.COPY_ATTRIBUTES);
                WholeFile.write(e.getKey(), e.getValue());
            }
            Shell.Result test = Shell.run(Duration.ofSeconds(30), "nginx", "-t");
            boolean running = Shell.run(Duration.ofSeconds(15), "service", "nginx", "status").success();
            Shell.Result reload = test.success() && running ? NginxReload.run(Duration.ofSeconds(30), "reload") : null;
            boolean good = test.success() && (reload == null || reload.success());
            if (good) {
                LOGGER.info("[PanelProxy] DONE: nginx asks the panel for the mail programs' settings on port " + port + " (" + wrong.keySet() + ")");
                return;
            }
            for (Map.Entry<Path, String> e : before.entrySet()) WholeFile.write(e.getKey(), e.getValue());
            if (running) NginxReload.run(Duration.ofSeconds(30), "reload");
            LOGGER.warning("[PanelProxy] ROLLED_BACK: nginx did not take port " + port + ": " + (reload == null ? test : reload).outputTrim());
        } catch (Exception e) {
            LOGGER.warning("[PanelProxy] failed: " + e.getMessage());
        }
    }
}
