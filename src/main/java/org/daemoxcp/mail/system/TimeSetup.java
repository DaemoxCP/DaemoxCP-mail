package org.daemoxcp.mail.system;

import org.daemoxcp.mail.gui.ZoneList;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

import java.nio.file.Files;
import java.time.Duration;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/**
 * The server's time zone and clock, seen and changed: from the terminal menu and from the browser. The same class in DaemoxCP
 * Mail and in DaemoxCP Web. Until 29/12/2026 a script did it, together with the DNS ({@link DnsSetup} now).
 */
public final class TimeSetup {

    private static final Logger LOGGER = Logger.getLogger(TimeSetup.class.getName());

    private TimeSetup() {}

    /** The step was gone through, or FreeBSD's installer did the same: a time zone chosen and the clock kept by ntpd. */
    public static boolean done() {
        return MenuChoices.get(MenuChoices.TIME).equals("done") || Files.exists(SystemTimeZone.LOCALTIME) && clockKept();
    }

    /** ntpd starts with the server and is on. */
    public static boolean clockKept() {
        return AtBoot.missing("ntpd") == null && Shell.run(Duration.ofSeconds(20), "/usr/sbin/service", "ntpd", "onestatus").success();
    }

    /** The time as the server says it, in the zone just chosen: this process may still have the one it started with. */
    public static String clockNow() {
        return Shell.run(Duration.ofSeconds(10), "/bin/date", "+%Y-%m-%d %H:%M %Z").outputTrim();
    }

    /** What the browser shows: the clock as the server says it, its zone, every zone there is. */
    public static JSONObject status() {
        return new JSONObject().put("success", true).put("zone", SystemTimeZone.current()).put("now", clockNow()).put("clock", clockKept())
                .put("areas", ZoneList.groups(SystemTimeZone.all()));
    }

    /** The zone from the browser. */
    public static JSONObject change(String zone) {
        String why = SystemTimeZone.problem(zone);
        if (why == null) why = setZone(zone);
        return why == null ? status().put("changed", true) : new JSONObject().put("success", false).put("error", why);
    }

    /**
     * With FreeBSD's own tool, never cp: /etc/localtime is a link into /usr/share/zoneinfo, and cp writes THROUGH the link,
     * over the old zone's file (from UTC to Europe/Rome, UTC itself became Rome's time: measured on 20/11/2026). -s does not
     * ask about the machine's own clock. Null when the server has the zone.
     */
    public static String setZone(String zone) {
        Shell.Result r = Shell.run(Duration.ofSeconds(30), "/usr/sbin/tzsetup", "-s", zone);
        if (!r.success() || !SystemTimeZone.current().equals(zone)) return not(r);
        LOGGER.info("[Time] DONE: the server's time zone is " + zone);
        TimeZone.setDefault(TimeZone.getTimeZone(zone));
        Followers.zone();
        return null;
    }

    /** ntpd turned on from the browser. */
    public static JSONObject clock() {
        String why = keepClock();
        return why == null ? status() : new JSONObject().put("success", false).put("error", why);
    }

    /** The clock kept right by FreeBSD's ntpd, from now and at every start. Null when it is. */
    public static String keepClock() {
        Shell.Result r = Shell.run(Duration.ofSeconds(20), "/usr/sbin/sysrc", "ntpd_enable=YES", "ntpd_sync_on_start=YES");
        if (r.success()) r = Shell.run(Duration.ofMinutes(2), "/usr/sbin/service", "ntpd", "restart");
        return r.success() && clockKept() ? null : not(r);
    }

    private static String not(Shell.Result r) {
        String[] lines = r.outputTrim().split("\n");
        return I18n.tr("console.time.not", Map.of("why", lines[lines.length - 1]));
    }

    /**
     * In each of the panel's processes: a program keeps the time zone it started with, and a change made in the terminal menu
     * or by hand would leave the reports' hour and the pages' times in the one of before.
     */
    public static void follow() {
        var s = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "time-zone");
            t.setDaemon(true);
            return t;
        });
        s.scheduleWithFixedDelay(() -> {
            try {
                String zone = SystemTimeZone.current();
                if (zone.equals(TimeZone.getDefault().getID()) || SystemTimeZone.problem(zone) != null) return;
                TimeZone.setDefault(TimeZone.getTimeZone(zone));
                LOGGER.info("[Time] the server's time zone is " + zone + " now: this process follows it");
            } catch (Throwable t) {
                LOGGER.warning("[Time] the time zone was not looked at: " + t);
            }
        }, 60, 60, TimeUnit.SECONDS);
    }
}
