package org.daemoxcp.mail.system;

import org.daemoxcp.mail.gui.ZoneList;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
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

    /** The time as the server says it, in the zone just chosen (this process may still have the one it started with), written as the reader writes one. */
    public static String clockNow() {
        return written(Shell.run(Duration.ofSeconds(10), "/bin/date", "+%Y-%m-%dT%H:%M %Z").outputTrim());
    }

    /** What date said, "2026-12-30T00:06 CET", in the reader's own shape; as it came, when it is something else. */
    static String written(String said) {
        String[] p = said.split(" ", 2);
        try {
            return p.length < 2 ? said : I18n.dateTime(java.time.LocalDateTime.parse(p[0]).atZone(java.time.ZoneOffset.UTC), false) + " " + p[1];
        } catch (java.time.format.DateTimeParseException e) { return said; }
    }

    /** What the browser shows: the clock as the server says it, its zone, every zone there is. */
    public static JSONObject status() {
        return new JSONObject().put("success", true).put("zone", SystemTimeZone.current()).put("now", clockNow()).put("clock", clockKept())
                .put("areas", ZoneList.groups(SystemTimeZone.all()));
    }

    /** How a change of zone ended: {@code not}, why the server does not have it, or null; {@code off}, what did not start again in it. */
    public record Change(String not, List<String> off) {
        /** What to do about those; "" when all of them did. */
        public String warning() { return off.isEmpty() ? "" : I18n.tr("console.time.off", Map.of("services", String.join(", ", off))); }
    }

    /** The zone from the browser. */
    public static JSONObject change(String zone) {
        String why = SystemTimeZone.problem(zone);
        Change c = why != null ? new Change(why, List.of()) : setZone(zone);
        return c.not() == null ? status().put("changed", true).put("off", c.warning()) : new JSONObject().put("success", false).put("error", c.not());
    }

    /**
     * With FreeBSD's own tool, never cp: /etc/localtime is a link into /usr/share/zoneinfo, and cp writes THROUGH the link,
     * over the old zone's file (from UTC to Europe/Rome, UTC itself became Rome's time: measured on 20/11/2026). -s does not
     * ask about the machine's own clock.
     */
    public static Change setZone(String zone) {
        String[] not = {I18n.tr("console.time.notWritten")};
        List<String> off = readers(false, () -> {
            Shell.Result r = Shell.run(Duration.ofSeconds(30), "/usr/sbin/tzsetup", "-s", zone);
            if (!r.success() || !SystemTimeZone.current().equals(zone)) {
                not[0] = not(r);
                return false;
            }
            not[0] = null;
            LOGGER.info("[Time] DONE: the server's time zone is " + zone);
            TimeZone.setDefault(TimeZone.getTimeZone(zone));
            Followers.follow();
            return true;
        });
        return new Change(not[0], off);
    }

    // ===================== What reads the clock for its work =====================

    /** A service that keeps the time zone it started with; {@code before}: the words that take the command into a jail. */
    record Reader(String name, String service, String action, String... before) {
        private Shell.Result run(Duration limit, String what) {
            List<String> c = new ArrayList<>(List.of(before));
            c.addAll(List.of("/usr/sbin/service", service, what));
            return DnsSetup.runner.run(limit, c.toArray(String[]::new));
        }
        boolean on() { return run(Duration.ofSeconds(20), "onestatus").success(); }
        boolean again() {
            if (!run(Duration.ofMinutes(2), action).success()) return false;
            // The first moments after a start can still say "not running".
            for (int i = 0; i < 5; i++) {
                if (on()) return true;
                DnsSetup.rest();
            }
            return false;
        }
    }

    private static final ReentrantLock READERS = new ReentrantLock();

    private static void owe(List<Reader> which) throws IOException {
        Followers.put(owed(), String.join("\n", which.stream().map(Reader::name).toList()) + "\n");
    }

    /** The names of those still to be started again: with it on the disk, a change cut halfway has left one of them off. */
    private static Path owed() { return DnsSetup.state.resolve("time-zone-owed"); }

    /** Those that are on start again, one after the other; the names of the ones that did not. */
    static List<String> readersAgain() { return readers(false, () -> true); }

    /** Was a change of zone cut halfway, or is one at work? */
    public static boolean owes() { return Files.exists(owed()); }

    /** A change of zone cut halfway (the menu's window closed, a kill): the ones left are started again. */
    public static void finishCut() { if (owes()) readers(true, () -> true); }

    /**
     * What reads the clock, started again once {@code change} is made. Their names are on the disk before it is: cut right after
     * the change, nothing would have told that they still have the time zone of before.
     *
     * @param left only the ones a change cut halfway still owes
     */
    static List<String> readers(boolean left, java.util.function.BooleanSupplier change) {
        if (!left) READERS.lock();
        else if (!READERS.tryLock()) return List.of();
        try {
            Files.createDirectories(DnsSetup.state);
        } catch (IOException e) {
            LOGGER.warning("[Time] " + DnsSetup.state + " not made: " + e.getMessage());
        }
        try (FileChannel c = FileChannel.open(DnsSetup.state.resolve("time.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE); FileLock l = left ? c.tryLock() : c.lock()) {
            // The terminal menu, or the panel, is at it at this moment.
            if (l == null) return List.of();
            // One a cut has left off is among them all the same.
            List<String> were = owes() ? Files.readAllLines(owed()) : List.of();
            List<Reader> which = new ArrayList<>(Followers.readers().stream().filter(r -> were.contains(r.name()) || !left && r.on()).toList());
            List<String> not = new ArrayList<>();
            owe(which);
            if (!change.getAsBoolean()) {
                if (were.isEmpty()) Files.deleteIfExists(owed());
                return List.of();
            }
            while (!which.isEmpty()) {
                owe(which);
                Reader r = which.removeFirst();
                if (r.again()) continue;
                not.add(r.name());
                LOGGER.warning("[Time] " + r.name() + " did not start again for the new time zone: it may be off");
            }
            Files.deleteIfExists(owed());
            if (left) LOGGER.info("[Time] a change of time zone had been cut halfway: " + String.join(", ", were) + " started again");
            return not;
        } catch (IOException e) {
            LOGGER.warning("[Time] what reads the clock was not started again: " + e.getMessage());
            return List.of(I18n.tr("console.time.off.all"));
        } finally {
            READERS.unlock();
        }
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
