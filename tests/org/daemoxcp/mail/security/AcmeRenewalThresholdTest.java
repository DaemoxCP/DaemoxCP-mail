package org.daemoxcp.mail.security;

import java.time.LocalDateTime;

/**
 * When a certificate is renewed (AcmeRenewal.thresholdFor, 27/12/2026): the days an administrator chose, never more than
 * two thirds of the certificate's life. Let's Encrypt's certificates last 90 days until February 2027, then 64, then
 * 45: with a choice of 60 days a new one of 45 would be "about to expire" the day it is issued, and renewed at every
 * check. And which certificate is the administrator's own (isOwn), never replaced by itself. It calls nothing on the
 * machine.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeRenewalThresholdTest
 */
public class AcmeRenewalThresholdTest {

    static int failures = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failures++;
    }

    /** The threshold of a certificate of so many days, as Let's Encrypt writes them: a second less than whole days. */
    static int of(int chosen, int days) {
        LocalDateTime from = LocalDateTime.of(2027, 3, 1, 8, 0);
        return AcmeRenewal.thresholdFor(chosen, from, from.plusDays(days).minusSeconds(1));
    }

    public static void main(String[] args) {
        check("the panel's 30 days with 90, 64 and 45: as chosen", of(30, 90) == 30 && of(30, 64) == 30 && of(30, 45) == 30);
        check("60 days with a certificate of 90: as chosen", of(60, 90) == 60);
        check("60 days with 64 and 45: 42 and 30", of(60, 64) == 42 && of(60, 45) == 30);
        check("89 days with 90: 60", of(89, 90) == 60);
        check("a certificate of six days: four", of(30, 6) == 4);
        LocalDateTime now = LocalDateTime.of(2027, 3, 1, 8, 0);
        check("one of a few hours: one day, never none", AcmeRenewal.thresholdFor(30, now, now.plusHours(6)) == 1);
        check("a certificate of one's own of a year or more: as chosen", of(30, 365) == 30 && of(60, 3650) == 60);
        for (int days : new int[]{6, 45, 64, 90, 365})
            for (int chosen : new int[]{1, 14, 30, 60, 89})
                if (of(chosen, days) >= days - 1) check("just issued, " + days + " days, choice " + chosen + ": not renewed again at once", false);
        check("just issued, whatever the choice: never renewed again at once", true);
        check("dates not known: as chosen", AcmeRenewal.thresholdFor(30, null, null) == 30);
        AcmeManager.CertificateInfo c = new AcmeManager.CertificateInfo();
        check("pasted, of another authority: the administrator's own", AcmeRenewal.isOwn("manual", c));
        check("ordered by the panel, or its origin not known: not", !AcmeRenewal.isOwn("letsencrypt", c) && !AcmeRenewal.isOwn("", c));
        c.letsEncrypt = true;
        check("pasted, but of Let's Encrypt: renewed like the others", !AcmeRenewal.isOwn("manual", c));
        for (String lang : new String[]{"en", "it"}) {
            org.daemoxcp.mail.i18n.I18n.setCurrent(lang);
            c.commonName = "mail.example.net";
            c.expired = false;
            c.daysUntilExpiry = 12;
            AcmeManager.CertificateResult good = AcmeRenewal.own(c);
            c.expired = true;
            c.daysUntilExpiry = 0;
            AcmeManager.CertificateResult bad = AcmeRenewal.own(c);
            check(lang + ": one's own certificate says its days, and once expired that it has: " + bad.message, good.success && good.message.contains("12") && !bad.success
                    && bad.message.contains("mail.example.net") && !bad.message.equals("server.acme.ownCertExpired") && !bad.message.equals(good.message));
        }
        // The check runs by itself, in no reader's language: until 29/12/2026 the page showed its sentence in Italian to everybody.
        String kept = "OK|" + new org.json.JSONObject(java.util.Map.of("en", "12 days left", "it", "text of the other language"));
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        check("the outcome kept is read in the reader's language", AcmeRenewal.read(kept).equals("OK|12 days left"));
        org.daemoxcp.mail.i18n.I18n.setCurrent("it");
        check("  and in another's", AcmeRenewal.read(kept).equals("OK|text of the other language"));
        check("  one written by a version up to 1.0.9, or nothing, as it is", AcmeRenewal.read("FAIL|a sentence {n}").equals("FAIL|a sentence {n}")
                && AcmeRenewal.read("FAIL|{ not json").equals("FAIL|{ not json") && AcmeRenewal.read("").isEmpty());
        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
