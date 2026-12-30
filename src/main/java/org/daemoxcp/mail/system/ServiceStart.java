package org.daemoxcp.mail.system;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.ResultSet;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * The panel turned on and off from the terminal menu, always as FreeBSD's service (28/12/2026). Until then the menu
 * started it in the terminal it was opened from, where it lived as long as the connection, and the automatic start was to
 * be found in the panel afterwards.
 */
public final class ServiceStart {

    static Path pidFile = Path.of(PanelRcScript.PIDFILE);
    static Path script = Path.of(PanelRcScript.PATH);
    static Path log = Path.of(PanelRcScript.LOG);
    /** How long the start of a panel may take: a big one, on a slow disk, with its services to look at. */
    static Duration patience = Duration.ofMinutes(4);
    static Function<String[], Shell.Result> run = c -> Shell.run(Duration.ofMinutes(2), c);

    private ServiceStart() {}

    /** Is the service on? By its process, without a command: the menu asks at every page. */
    public static boolean on() {
        try {
            String pid = Files.readString(pidFile).strip();
            return pid.matches("[0-9]{1,7}") && ProcessHandle.of(Long.parseLong(pid)).map(ProcessHandle::isAlive).orElse(false);
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * Has the panel of now said that its start is complete (StartedMark)? The page alone is not enough: after a restart the
     * web part of before answers for some seconds more.
     */
    static boolean started() {
        try {
            return on() && Files.readString(pidFile).strip().equals(Files.readString(StartedMark.file()).strip());
        } catch (IOException e) {
            return false;
        }
    }

    public static boolean atBoot() {
        return Files.exists(script) && org.daemoxcp.mail.util.RcValue.on(run.apply(new String[]{"/usr/sbin/sysrc", "-n", PanelRcScript.NAME + "_enable"}).outputTrim());
    }

    static java.util.function.IntSupplier port = ServiceStart::configured;

    /** The panel's port, as it is configured. */
    public static int configured() {
        try (ResultSet r = Main.dbManager.get_data_config()) {
            return r.next() ? OwnPorts.number(r.getString("panel_port")) : -1;
        } catch (java.sql.SQLException e) {
            return -1;
        }
    }

    /** The panel on and answering, at every start of the server too; null, or why not. {@code again}: stopped first. */
    public static String on(boolean again) {
        // A script that is there is left as it is: it may have been changed by hand.
        if (!Files.exists(script)) {
            org.json.JSONObject r = PanelBootStart.panelRcScript(true);
            if (!r.optBoolean("success")) return r.optString("error");
        }
        if (!atBoot() && !run.apply(new String[]{"/usr/sbin/sysrc", PanelRcScript.NAME + "_enable=YES"}).success())
            return I18n.tr("console.start.notAtBoot", Map.of("service", PanelRcScript.NAME));
        if (on() && !again) return null;
        int port = ServiceStart.port.getAsInt();
        if (!on()) {
            String other = PanelSeparation.listener(port);
            if (other != null) return I18n.tr("console.start.portTaken", Map.of("port", port, "who", other));
        }
        long from = size();
        Shell.Result r = run.apply(new String[]{"/usr/sbin/service", PanelRcScript.NAME, on() ? "restart" : "start"});
        if (!r.success()) return I18n.tr("console.start.refused", Map.of("why", r.outputTrim()));
        long end = System.nanoTime() + patience.toNanos();
        int gone = 0;
        while (System.nanoTime() < end) {
            if (started() && PanelSeparation.answers(port)) return null;
            // Its process gone, and not just about to write its number: it said why in its log.
            gone = on() ? 0 : gone + 1;
            if (gone >= 3) return I18n.tr("console.start.stopped", Map.of("log", log, "last", lastLines(from)));
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return String.valueOf(e);
            }
        }
        return I18n.tr("console.start.slow", Map.of("port", port, "log", log));
    }

    public static String off() {
        Shell.Result r = run.apply(new String[]{"/usr/sbin/service", PanelRcScript.NAME, "stop"});
        for (int i = 0; i < 100 && on(); i++) {
            try {
                Thread.sleep(200);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        return on() ? I18n.tr("console.start.notOff", Map.of("why", r.outputTrim())) : null;
    }

    /** The panel as who opens it finds it, by its name; null without a name. */
    public static OutsideCheck.Result outside() {
        try (ResultSet r = Main.dbManager.get_data_config()) {
            if (!r.next()) return null;
            String host = r.getString("panel_host");
            return org.daemoxcp.mail.security.PemTls.dnsName(host) ? OutsideCheck.check(host, port.getAsInt()) : null;
        } catch (java.sql.SQLException e) {
            return null;
        }
    }

    private static long size() {
        try {
            return Files.size(log);
        } catch (IOException e) {
            return 0;
        }
    }

    /** The last three lines this start wrote in the panel's log. */
    static String lastLines(long from) {
        try (java.io.RandomAccessFile f = new java.io.RandomAccessFile(log.toFile(), "r")) {
            long at = Math.max(from <= f.length() ? from : 0, f.length() - 4096);
            f.seek(at);
            byte[] b = new byte[(int) (f.length() - at)];
            f.readFully(b);
            List<String> lines = new String(b, StandardCharsets.UTF_8).lines().filter(l -> !l.isBlank()).toList();
            return String.join("\n", lines.subList(Math.max(0, lines.size() - 3), lines.size()));
        } catch (IOException e) {
            return "";
        }
    }
}
