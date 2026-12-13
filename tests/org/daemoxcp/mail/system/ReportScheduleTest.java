package org.daemoxcp.mail.system;

import java.time.ZoneId;
import java.time.ZonedDateTime;

/**
 * When the periodic report decides to go (PeriodicReport.isTheMoment, 26/11/2026, the same rule as DaemoxCP Web).
 *
 * Every day, every Monday or on the 1st of the month at the chosen hour, in the server's time zone; once per period;
 * once again as soon as the panel is back if it was off. Before, the check was "N hours since the last one, and not
 * before the hour": weekly went out every six days (a day earlier each week), monthly every 29, daily every 20 hours
 * with an early hour. A failure waits six hours (the defect of September: on a failed send only the outcome was written,
 * and the scheduler retried at every tick, ninety-six a day towards somebody else's server); a refusal for good (a
 * bounce, a 5xx) waits for the next period; a send interrupted by a stop of the panel counts as a failure. The values of
 * earlier versions (local time without a zone, the Italian {@code "fallito: "}) are still read.
 */
public class ReportScheduleTest {

    private static final ZoneId ROME = ZoneId.of("Europe/Rome");
    private static int failed = 0;

    private static ZonedDateTime at(String local) {
        return java.time.LocalDateTime.parse(local).atZone(ROME);
    }

    private static String utc(String local) {
        return at(local).toInstant().toString();
    }

    private static boolean due(String freq, int hour, String last, String tried, String outcome, String now) {
        return PeriodicReport.isTheMoment(freq, String.valueOf(hour), last, tried, outcome, at(now));
    }

    public static void main(String[] args) {
        String ok = "delivered to mx.example.net";
        // 2026-11-23 is a Monday.
        String monday = utc("2026-11-23T08:02");
        check("weekly, sent Monday 08:02: not on Sunday at 08:17 (six days later, as before)", !due("weekly", 8, monday, monday, ok, "2026-11-29T08:17"));
        check("  not on Monday at 07:59", !due("weekly", 8, monday, monday, ok, "2026-11-30T07:59"));
        check("  yes on Monday at 08:00", due("weekly", 8, monday, monday, ok, "2026-11-30T08:00"));
        check("  and not again the same Monday at 16:30", !due("weekly", 8, monday, monday, ok, "2026-11-23T16:30"));
        check("the panel was off on Monday: on Wednesday it goes out, once", due("weekly", 8, utc("2026-11-16T08:01"), "", ok, "2026-11-25T10:00"));
        String wednesday = utc("2026-11-25T10:00");
        check("  then not on Thursday, and again on the next Monday at 08:00",
                !due("weekly", 8, wednesday, wednesday, ok, "2026-11-26T10:00") && due("weekly", 8, wednesday, wednesday, ok, "2026-11-30T08:00"));
        String two = utc("2026-11-26T02:05");
        check("daily at 02:00, sent at 02:05: not at 22:05 the same day (20 hours later, as before)", !due("daily", 2, two, two, ok, "2026-11-26T22:05"));
        check("  yes the next day at 02:00", due("daily", 2, two, two, ok, "2026-11-27T02:00"));
        String first = utc("2026-11-01T08:01");
        check("monthly, sent on the 1st: not on the 30th (29 days later, as before)", !due("monthly", 8, first, first, ok, "2026-11-30T09:00"));
        check("  yes on the 1st of the next month at 08:00", due("monthly", 8, first, first, ok, "2026-12-01T08:00"));
        check("never sent: at the hour of the current period", due("weekly", 8, "", "", "", "2026-11-26T10:00"));

        String tried = utc("2026-11-23T09:00");
        check("a failure at 09:00: not at 11:00", !due("weekly", 8, "", tried, PeriodicReport.FAILED_PREFIX + "auth", "2026-11-23T11:00"));
        check("  yes at 15:00, six hours later", due("weekly", 8, "", tried, PeriodicReport.FAILED_PREFIX + "auth", "2026-11-23T15:00"));
        // The old prefix from legacy-names.json, the only place old names are written (LegacyNamesTest)
        java.util.List<String> oldPrefixes = LegacyNames.oldNamesOf("reportFailedPrefix", PeriodicReport.FAILED_PREFIX);
        check("  the Italian prefix of earlier versions counts too (" + oldPrefixes.size() + ")", !oldPrefixes.isEmpty()
                && oldPrefixes.stream().allMatch(old -> !due("weekly", 8, "", tried, old + "auth", "2026-11-23T11:00")));
        check("a refusal for good (a bounce) on Monday: not on Tuesday, though more than six hours passed",
                !due("weekly", 8, "", tried, PeriodicReport.REFUSED_PREFIX + "550 no such user", "2026-11-24T09:00"));
        check("  yes on the next Monday", due("weekly", 8, "", tried, PeriodicReport.REFUSED_PREFIX + "550 no such user", "2026-11-30T08:00"));
        check("a send interrupted by a stop of the panel: not at once after the restart", !due("weekly", 8, "", tried, PeriodicReport.SENDING, "2026-11-23T09:05"));
        check("  but six hours later, as a failure", due("weekly", 8, "", tried, PeriodicReport.SENDING, "2026-11-23T15:01"));
        check("the value of an earlier version (local time, no zone): read as the server's time",
                !due("weekly", 8, "2026-11-23T08:02:00", "2026-11-23T08:02:00", ok, "2026-11-29T08:17")
                        && due("weekly", 8, "2026-11-23T08:02:00", "2026-11-23T08:02:00", ok, "2026-11-30T08:01"));
        check("an unreadable value: it is not a reason never to send", due("weekly", 8, "yesterday", "garbage", PeriodicReport.FAILED_PREFIX + "x", "2026-11-30T08:01"));
        check("a try in the future (the clock went back): it does not block", due("weekly", 8, "", utc("2026-11-30T11:00"),
                PeriodicReport.FAILED_PREFIX + "auth", "2026-11-30T08:01"));
        boolean dst;
        try {
            // 2027-03-28: in Rome 02:00 does not exist (the clocks go from 02:00 to 03:00).
            dst = due("daily", 2, utc("2027-03-27T02:00"), "", ok, "2027-03-28T03:10") && !due("daily", 2, utc("2027-03-27T02:00"), "", ok, "2027-03-28T01:30");
        } catch (RuntimeException e) {
            dst = false;
        }
        check("daily at 02:00 on the night summer time starts (02:00 does not exist): at 03:00, no error", dst);
        check("a last send in the future (the clock went back): nothing goes out", !due("daily", 8, utc("2026-12-01T08:00"), "", ok, "2026-11-30T09:00"));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        if (failed > 0) System.exit(1);
    }

    private static void check(String name, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + name);
        if (!ok) failed++;
    }
}
