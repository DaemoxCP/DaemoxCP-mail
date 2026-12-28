package org.daemoxcp.mail.system;

import org.daemoxcp.mail.gui.ZoneList;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * The first step of the terminal menu: the server's time zone, its clock, and only for who asks for it Cloudflare's DNS.
 * Until 28/12/2026 the three went together: who chose a time zone found /etc/resolv.conf written again with 1.1.1.1.
 */
public final class TimeSetup {

    static Path resolvConf = Path.of("/etc/resolv.conf");
    static final String SCRIPT = "./install_scripts/setup_timezone_and_dns.sh";

    private TimeSetup() {}

    /** The step was gone through, or FreeBSD's installer did the same: a time zone chosen and the clock kept by ntpd. */
    public static boolean done() {
        return MenuChoices.get(MenuChoices.TIME).equals("done")
                || Files.isRegularFile(SystemTimeZone.CURRENT) && AtBoot.missing("ntpd") == null;
    }

    /** The DNS servers this server asks now, as /etc/resolv.conf has them; "" when there are none. */
    public static String dnsNow() {
        try {
            return dnsIn(Files.readAllLines(resolvConf));
        } catch (IOException e) {
            return "";
        }
    }

    static String dnsIn(List<String> lines) {
        return String.join(", ", lines.stream().map(String::strip).filter(l -> l.matches("nameserver\\s+\\S+")).map(l -> l.split("\\s+")[1]).toList());
    }

    /** The time as the server says it, in the zone just chosen: this process keeps the one it started with. */
    public static String clockNow() {
        return Shell.run(Duration.ofSeconds(10), "/bin/date", "+%Y-%m-%d %H:%M %Z").outputTrim();
    }

    /** What the Server page shows: the clock as the server says it, its zone, every zone there is. */
    public static JSONObject status() {
        String zone = SystemTimeZone.current();
        return new JSONObject().put("success", true).put("zone", zone).put("now", clockNow()).put("areas", ZoneList.groups(SystemTimeZone.all()));
    }

    /** The zone alone, from the Server page: not the clock, not the DNS. */
    public static JSONObject change(String zone) {
        String why = SystemTimeZone.problem(zone);
        if (why == null) why = set(zone, false, false);
        return why == null ? status().put("changed", true) : new JSONObject().put("success", false).put("error", why);
    }

    /** Null when it is done, otherwise the last lines of the script. */
    public static String set(String zone, boolean clock, boolean cloudflareDns) {
        Shell.Result r = Shell.run(Duration.ofMinutes(3), "/bin/sh", SCRIPT, zone, clock ? "clock" : "no-clock", cloudflareDns ? "cloudflare-dns" : "no-dns");
        if (r.success()) return null;
        String[] lines = r.outputTrim().split("\n");
        return I18n.tr("console.time.not", Map.of("why", lines[lines.length - 1]));
    }
}
