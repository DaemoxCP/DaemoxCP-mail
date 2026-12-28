package org.daemoxcp.mail.system;

import org.json.JSONArray;
import org.json.JSONObject;

import org.daemoxcp.mail.i18n.I18n;

import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Map;

/**
 * The words of the periodic report (26/11/2026): the forms of a number ("in 1 days" and "1 packages cannot find" before),
 * the end of support as a date of the report's language (31/12/2026 in the English report before), a long to-do title
 * that goes on under itself (at column 0 before), and the addresses accepted as recipient and sender.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ReportTextsTest
 */
public class ReportTextsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** Spaces and line breaks as one space: the report wraps its long lines. */
    static String flat(String s) {
        return s.replaceAll("\\s+", " ");
    }

    /** A date as the Italian report writes it: it.json's pattern with Italian month names. */
    static String itDate(LocalDate d) {
        return DateTimeFormatter.ofPattern(I18n.t("it", "mail.common.datePattern"), Locale.ITALIAN).format(d);
    }

    static String text(String lang, JSONArray toDo, int days, int libraries) {
        JSONObject d = PanelMailTest.data(toDo).put("daysToEndOfSupport", days);
        JSONArray broken = new JSONArray();
        for (int i = 0; i < libraries; i++) broken.put("lib" + i + ".so");
        d.put("missingLibraries", broken).put("vulnDbHours", 1).put("vulnDbAsked", false).put("vulnDbUpdatedNow", false);
        d.getJSONObject("certificate").put("days", days);
        return ReportMail.message(new ReportMail.Context(lang, "mail.example.org", "admin@example.org", true, "weekly",
                ZonedDateTime.of(2026, 11, 26, 8, 0, 0, 0, ZoneId.of("Europe/Rome"))), d).text();
    }

    public static void main(String[] args) {
        System.out.println("== The forms of a number ==");
        String en1 = text("en", new JSONArray(), 1, 1), en2 = text("en", new JSONArray(), 2, 2), it1 = text("it", new JSONArray(), 1, 1);
        check("English, 1: \"(in 1 day)\", \"from 1 hour ago\", \"in 1 day, on\", \"1 package cannot find a library it requires\"",
                en1.contains("(in 1 day)") && en1.contains("from 1 hour ago") && en1.contains("in 1 day, on")
                        && en1.contains("1 package cannot find a library it requires"));
        check("  and never \"1 days\" nor \"1 packages\"", !en1.contains("1 days") && !en1.contains("1 packages"));
        check("English, 2: \"(in 2 days)\", \"2 packages cannot find a library they require\"",
                en2.contains("(in 2 days)") && en2.contains("2 packages cannot find a library they require"));
        // The Italian texts come from it.json by key, never written here.
        String certOn = PanelMailTest.data(new JSONArray()).getJSONObject("certificate").getString("expiresOn");
        String it1Flat = flat(it1);
        check("Italian, 1: the singular forms of it.json (in days, days ago, expiry, missing libraries)",
                it1Flat.contains(I18n.t("it", "mail.report.fact.inDays.one", Map.of("n", 1)))
                        && it1Flat.contains(I18n.t("it", "mail.report.fact.hoursAgo.one", Map.of("n", 1)))
                        && it1Flat.contains(I18n.t("it", "mail.report.fact.certExpiresIn.one", Map.of("n", 1, "date", certOn)))
                        && it1Flat.contains(I18n.t("it", "mail.report.librariesMissing.one", Map.of("n", 1))));
        check("  and never the plural forms with 1",
                !it1Flat.contains(I18n.t("it", "mail.report.fact.inDays.other", Map.of("n", 1)))
                        && !it1Flat.contains(I18n.t("it", "mail.report.fact.certExpiresIn.other", Map.of("n", 1, "date", certOn)))
                        && !it1Flat.contains(I18n.t("it", "mail.report.librariesMissing.other", Map.of("n", 1))));
        String en0 = text("en", new JSONArray(), 0, 0);
        check("a certificate with less than a day left: \"within a day\", not \"in 0 days\"", en0.contains("within a day, on") && !en0.contains("in 0 days"));

        System.out.println("\n== The end of support ==");
        check("in the English report as an English date (31 December 2026), not 31/12/2026", en1.contains("31 December 2026") && !en1.contains("31/12/2026"));
        check("  and in the Italian one as an Italian date", it1.contains(itDate(LocalDate.of(2026, 12, 31))));

        System.out.println("\n== A long to-do title ==");
        JSONArray one = new JSONArray().put(PanelMailTest.item(1, "Find out why the vulnerability database was not downloaded and what the list below means for the server",
                "x", "Updates"));
        String t = text("en", one, 10, 0);
        String[] lines = t.split("\n");
        int i = 0;
        while (i < lines.length && !lines[i].startsWith("1. [")) i++;
        check("it goes on under itself (indented), not at column 0", i + 1 < lines.length && lines[i + 1].startsWith("   ")
                && !lines[i + 1].startsWith("    "));

        System.out.println("\n== The addresses ==");
        check("valid: plain, with a dot and a plus, a sub-domain", org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail("admin@example.org")
                && org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail("first.last+report@mail.example.co.uk"));
        check("not valid: a dot at either end, two dots, over 254, over 64 before the @", !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(".a@example.org")
                && !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail("a.@example.org") && !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail("a..b@example.org")
                && !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail("a@example..org")
                && !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail("a@" + "b".repeat(250) + ".org")
                && !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail("x".repeat(65) + "@example.org"));

        System.out.println("\n== When the sender's mailbox was made ==");
        java.time.Instant made = java.time.Instant.parse("2026-12-12T18:15:43Z");
        java.time.ZonedDateTime here = made.atZone(java.time.ZoneId.systemDefault());
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        String madeEn = PeriodicReport.createdText(java.sql.Timestamp.from(made));
        org.daemoxcp.mail.i18n.I18n.setCurrent("it");
        String madeIt = PeriodicReport.createdText(java.sql.Timestamp.from(made));
        org.daemoxcp.mail.i18n.I18n.clearCurrent();
        check("as the report writes its dates, in the server's time zone (" + madeEn + "), not the raw 2026-12-12 ...:43.0",
                madeEn.equals(PanelMail.longDateTime("en", here)) && madeEn.contains("12 December 2026") && !madeEn.contains(".0")
                        && !madeEn.contains("2026-12-12"));
        check("  in Italian, an Italian date (" + madeIt + ")", madeIt.equals(PanelMail.longDateTime("it", here)) && madeIt.contains(itDate(here.toLocalDate())));
        check("  nothing when it is not known", PeriodicReport.createdText(null).isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
