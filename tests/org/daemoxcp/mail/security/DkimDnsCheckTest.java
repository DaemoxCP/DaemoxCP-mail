package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * The check that a DKIM key is in DNS (DkimManager.keyInDns), used by the rotation card to say whether the previous
 * key's record is still there. Until 15/12/2026 (verifyDkimDns) any record with v=DKIM1, k=rsa and p= was taken for
 * good, also one holding another key; dig ran with no time limit; and its texts were English only. The DKIM API also
 * had two actions no page sends: "verify" (that check, with the selector "mail" when none was given) and "delete"
 * (it removed the key file before the database row, and left the pending and previous keys behind).
 *
 * Now: true only for a record that holds the key (in one string or split over several), false for none or another
 * key, null when dig failed or ran out of time, or there is no key to look for; dig runs with +time, +tries and a time
 * limit; the two actions and DkimManager.deleteDkim are gone. Last, a real dig on this machine for a name that cannot
 * exist answers false, in time.
 *
 * Usage (on the VM, with the test MySQL for the card's part):
 *   java -Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=... -Dmysql.database=daemoxcp_mail_test \
 *        -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.DkimDnsCheckTest
 */
public class DkimDnsCheckTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestkey";

    public static void main(String[] args) throws Exception {
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        DkimManager dkim = new DkimManager(null);
        List<String[]> asked = new ArrayList<>();
        String[] answer = {""};
        int[] exit = {0};
        boolean[] timedOut = {false};
        dkim.dig = cmd -> {
            asked.add(cmd);
            return new Shell.Result(exit[0], answer[0], timedOut[0], List.of(cmd));
        };

        System.out.println("== The answers ==");
        answer[0] = "\"v=DKIM1; k=rsa; p=" + KEY + "\"\n";
        check("the record with the key: true", Boolean.TRUE.equals(dkim.keyInDns("example.test", "r20261215", KEY)));
        String[] cmd = asked.get(asked.size() - 1);
        check("  asked: TXT r20261215._domainkey.example.test, with +time and +tries",
                String.join(" ", cmd).equals("dig +short +time=5 +tries=2 TXT r20261215._domainkey.example.test"));
        answer[0] = "\"v=DKIM1; k=rsa; \" \"p=" + KEY.substring(0, 20) + "\" \"" + KEY.substring(20) + "\"\n";
        check("the key split over several strings: true", Boolean.TRUE.equals(dkim.keyInDns("example.test", "s", KEY)));
        answer[0] = "\"v=DKIM1; p=" + KEY + "\"\n";
        check("without k=rsa (it is optional): true", Boolean.TRUE.equals(dkim.keyInDns("example.test", "s", KEY)));
        answer[0] = "\"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAanotherkey\"\n";
        check("a record with another key: false", Boolean.FALSE.equals(dkim.keyInDns("example.test", "s", KEY)));
        answer[0] = "\"v=DKIM1; k=rsa; p=" + KEY + "extra\"\n";
        check("a key that only starts like it: false", Boolean.FALSE.equals(dkim.keyInDns("example.test", "s", KEY)));
        answer[0] = "\"v=spf1 -all\"\n\"v=DKIM1; k=rsa; p=" + KEY + "\"\n";
        check("two records on the name, one with the key: true", Boolean.TRUE.equals(dkim.keyInDns("example.test", "s", KEY)));
        answer[0] = "";
        check("no record: false", Boolean.FALSE.equals(dkim.keyInDns("example.test", "s", KEY)));
        answer[0] = ";; connection timed out; no servers could be reached\n";
        exit[0] = 9;
        check("dig could not reach a server: null (not known)", dkim.keyInDns("example.test", "s", KEY) == null);
        exit[0] = -1;
        timedOut[0] = true;
        answer[0] = "";
        check("dig ran out of time: null", dkim.keyInDns("example.test", "s", KEY) == null);
        exit[0] = 0;
        timedOut[0] = false;
        int before = asked.size();
        check("no key to look for: null, and dig not run", dkim.keyInDns("example.test", "s", null) == null
                && dkim.keyInDns("example.test", "s", " ") == null && asked.size() == before);

        System.out.println("\n== What is gone ==");
        boolean deleteGone;
        try { DkimManager.class.getMethod("deleteDkim", int.class); deleteGone = false; } catch (NoSuchMethodException e) { deleteGone = true; }
        check("DkimManager.deleteDkim is gone", deleteGone);
        Path handlers = Path.of("src/main/java/org/daemoxcp/mail/webserver/DnsHandlers.java");
        if (Files.exists(handlers)) {
            String all = Files.readString(handlers);
            int from = all.indexOf("void handleApiDkim("), to = all.indexOf("void handleApiDns(");
            String src = from >= 0 && to > from ? all.substring(from, to) : "";
            check("the DKIM API (handleApiDkim) has no \"verify\" and no \"delete\" action", !src.isEmpty()
                    && src.contains("\"rotate_start\".equals(action)")
                    && !src.contains("\"verify\".equals(action)") && !src.contains("\"delete\".equals(action)"));
        } else {
            System.out.println("  (the sources are not here: the handler check is skipped)");
        }
        check("the time limit of dig is set and short", DkimManager.DIG_TIMEOUT.getSeconds() > 10 && DkimManager.DIG_TIMEOUT.getSeconds() <= 30);

        System.out.println("\n== The rotation card's key ==");
        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("  (skipped: needs the test MySQL, -Dmysql.port=...)");
        } else {
            Path dir = Files.createTempDirectory("dkim-dns-check");
            System.setProperty("daemoxcp.mail.secrets.dir", dir.resolve("secrets").toString());
            System.setProperty("daemoxcp.mail.vault.key", dir.resolve("master.key").toString());
            org.daemoxcp.mail.database.MailDatabase db = new org.daemoxcp.mail.database.MailDatabase();
            db.setCredentials(System.getProperty("mysql.user", "daemoxcp_mail"), System.getProperty("mysql.password", ""));
            db.setConnection("127.0.0.1", Integer.parseInt(port), System.getProperty("mysql.database", "daemoxcp_mail_test"));
            check("connected to the test MySQL", db.connect());
            db.schema.createSchema();
            int id = db.domainStore.addDomain("dkim-dns-check.example", "DkimDnsCheckTest");
            try {
                db.dkimStore.setDkim(id, "cur", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "CURKEY");
                try (java.sql.PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                        "UPDATE domains SET dkim_previous_selector = 'old', dkim_previous_public_key = ? WHERE id = ?")) {
                    ps.setString(1, KEY);
                    ps.setInt(2, id);
                    ps.executeUpdate();
                }
                DkimManager withDb = new DkimManager(db);
                DkimManager.RotationInfo info = withDb.rotation.getRotationInfo(id);
                check("the rotation's information carries the previous key, for the check",
                        info != null && "old".equals(info.previousSelector) && KEY.equals(info.previousPublicKey));
            } finally {
                db.domainStore.deleteDomain(id);
                try (var s = Files.walk(dir)) {
                    s.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
                }
            }
        }

        System.out.println("\n== A real dig on this machine ==");
        DkimManager real = new DkimManager(null);
        long t0 = System.nanoTime();
        Boolean none = real.keyInDns("daemoxcp-dkim-test.invalid", "nothere", KEY);
        long ms = (System.nanoTime() - t0) / 1_000_000;
        check("a name that cannot exist (.invalid): " + none + " in " + ms + " ms", Boolean.FALSE.equals(none)
                && ms <= DkimManager.DIG_TIMEOUT.toMillis() + 2000);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
