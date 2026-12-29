package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The services the weekly report looks at, what protects the server among them: pf, fail2ban, the clock, the server's own
 * DNS. The same in both panels.
 *
 * <p>29/12/2026: DaemoxCP Web's report never looked at those four, and said "2 of 2" with the firewall off; DaemoxCP Mail's
 * called the server's own DNS stopped, to be started again at once, where the provider's had been chosen.
 */
final class ReportServices {

    private ReportServices() {}

    /** Stopped and not set to start with the server: NEWS all the same, SAID as turned off, or SILENT (another does its work). */
    enum Off { NEWS, SAID, SILENT }

    /** what: the text's key, what it is for. names: its script's, the first there is. */
    record Service(String what, Off off, String... names) {}

    /** What the four are, for both panels. */
    static final List<Service> GUARDS = List.of(
            new Service("mail.report.service.pf", Off.SAID, "pf"),
            new Service("mail.report.service.fail2ban", Off.SAID, "fail2ban"),
            new Service("mail.report.service.resolver", Off.SILENT, "unbound", "local_unbound"),
            new Service("mail.report.service.clock", Off.SAID, "ntpd"));

    /** What a service answers; tests put another here. */
    interface Ask {
        boolean installed(String name);
        boolean runs(String name);
        /** What to write in rc.conf for it to start with the server; null when it does. */
        String missing(String name);
    }

    static Ask server = new Ask() {
        @Override public boolean installed(String name) {
            return Files.exists(Path.of("/usr/local/etc/rc.d", name)) || Files.exists(Path.of("/etc/rc.d", name));
        }
        // "status" refuses a service that is not set to start, also when it runs; pf's says yes also when it is turned off.
        @Override public boolean runs(String name) {
            return name.equals("pf") ? org.daemoxcp.mail.security.PfConfFile.enabled()
                    : Shell.run(Duration.ofSeconds(20), "/usr/sbin/service", name, "onestatus").success();
        }
        @Override public String missing(String name) { return AtBoot.missing(name); }
    };

    /** One object each: name, what, active, off (turned off on purpose), missing (it runs, and would not after a restart). */
    static JSONArray look(List<Service> services) {
        JSONArray out = new JSONArray();
        for (Service s : services) for (String name : s.names()) {
            if (!server.installed(name)) continue;
            boolean runs = server.runs(name);
            String missing = server.missing(name);
            boolean off = !runs && missing != null && s.off() != Off.NEWS;
            if (off && s.off() == Off.SILENT) {
                if (s.names().length > 1 && !name.equals(s.names()[s.names().length - 1])) continue;
                break;
            }
            JSONObject o = new JSONObject().put("name", name).put("what", I18n.tr(s.what())).put("active", runs).put("off", off);
            if (runs && missing != null) o.put("missing", missing);
            out.put(o);
            break;
        }
        return out;
    }

    static List<String> stopped(JSONArray services) {
        List<String> out = new ArrayList<>();
        for (Object o : services) if (o instanceof JSONObject s && !s.optBoolean("active") && !s.optBoolean("off")) out.add(s.optString("name"));
        return out;
    }

    /**
     * The thing to do about what is stopped, or null. home: the services the panel's Home has a button for, and homeName that
     * place's name; the others are started on the server.
     */
    static JSONObject down(JSONArray services, Set<String> home, String homeName) {
        List<String> stopped = stopped(services), where = new ArrayList<>(), commands = new ArrayList<>();
        if (stopped.isEmpty()) return null;
        if (stopped.stream().anyMatch(home::contains)) where.add(homeName);
        for (String s : stopped) if (!home.contains(s)) commands.add("service " + s + " start");
        if (!commands.isEmpty()) where.add(I18n.tr("mail.report.where.onServer", Map.of("command", String.join("; ", commands))));
        return new JSONObject().put("urgency", 0).put("title", I18n.tr("mail.report.title.servicesDown", Map.of("list", String.join(", ", stopped))))
                .put("what", I18n.tr("mail.report.todo.servicesDown", Map.of("list", String.join(", ", named(services, false))))).put("where", String.join("; ", where));
    }

    /** The thing to do about what runs and would not after a restart, or null. */
    static JSONObject notAtStart(JSONArray services) {
        List<String> names = new ArrayList<>(), commands = new ArrayList<>();
        for (Object o : services) if (o instanceof JSONObject s && s.has("missing")) {
            names.add(s.getString("name"));
            commands.add(s.getString("missing"));
        }
        if (names.isEmpty()) return null;
        return new JSONObject().put("urgency", 1).put("title", I18n.tr("mail.report.title.notAtStart", Map.of("list", String.join(", ", names))))
                .put("what", I18n.tr("mail.report.todo.notAtStart")).put("where", I18n.tr("mail.report.where.onServer", Map.of("command", "sysrc " + String.join(" ", commands))));
    }

    /** "nginx (web server)", for the lists. */
    static List<String> named(JSONArray services, boolean off) {
        List<String> out = new ArrayList<>();
        for (Object o : services) if (o instanceof JSONObject s && !s.optBoolean("active") && s.optBoolean("off") == off)
            out.add(s.optString("name") + (s.optString("what").isEmpty() ? "" : " (" + s.optString("what") + ")"));
        return out;
    }

    static List<String> running(JSONArray services) {
        List<String> out = new ArrayList<>();
        for (Object o : services) if (o instanceof JSONObject s && s.optBoolean("active")) out.add(s.optString("name"));
        return out;
    }
}
