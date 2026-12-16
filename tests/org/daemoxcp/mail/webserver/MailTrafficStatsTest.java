package org.daemoxcp.mail.webserver;

import java.util.Set;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.integration.RspamdManager;
import org.json.JSONObject;

/**
 * The counts the panel's pages show, never a 0 in place of a count it did not read:
 * <ul>
 * <li>/api/stats (MailTrafficHandlers.statsJson), the logs page's: the spam Rspamd found and the active mailboxes;
 *     null where Rspamd's controller or the database was silent; and nothing else. Until 16/12/2026 a silent one gave
 *     0, and the answer carried counts nobody made (IMAP logins, failed sign-ins, viruses: always 0);</li>
 * <li>MailDatabase's counts (domains, mailboxes, aliases, for the home page): null when MySQL refuses the
 *     connection, and null on an SQL error with the connection there (the test MySQL's domains table moved aside
 *     for a moment, and put back). Until 16/12/2026 an SQL error gave 0 and no connection at all a
 *     NullPointerException.</li>
 * </ul>
 * The pages showing "-" for null: counts-browser-test.js. The second part asks MySQL with credentials it refuses
 * (127.0.0.1:3306, the VM's), the third the test MySQL (-Dmysql.port=..., as the suite gives it), so on the VM with
 * the others:
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.MailTrafficStatsTest
 */
public class MailTrafficStatsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** A count whose query fails with the connection there: the test database's domains table moved aside. */
    static void sqlError(int port, String user, String password, String database) throws Exception {
        System.out.println("\n== 3. MailDatabase's counts on an SQL error, the connection there (the test MySQL)");
        MailDatabase db = new MailDatabase();
        db.setCredentials(user, password);
        db.setConnection("127.0.0.1", port, database);
        check("connected to the test MySQL", db.connect() && db.getConnection() != null);
        String url = "jdbc:mysql://127.0.0.1:" + port + "/" + database
                + "?useSSL=true&requireSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC";
        String aside = "domains_aside_" + ProcessHandle.current().pid();
        try (java.sql.Connection c = java.sql.DriverManager.getConnection(url, user, password);
             java.sql.Statement st = c.createStatement()) {
            boolean had;
            try (java.sql.ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM information_schema.tables"
                    + " WHERE table_schema = DATABASE() AND table_name = 'domains'")) {
                had = rs.next() && rs.getInt(1) == 1;
            }
            if (had) st.execute("RENAME TABLE domains TO " + aside);
            try {
                Integer domains = null;
                String thrown = "";
                try {
                    domains = db.getDomainCount();
                } catch (RuntimeException e) {
                    thrown = e.getClass().getSimpleName();
                }
                check("no domains table: null, not 0, no exception (" + domains
                        + (thrown.isEmpty() ? "" : ", " + thrown) + ")", thrown.isEmpty() && domains == null);
            } finally {
                if (had) st.execute("RENAME TABLE " + aside + " TO domains");
            }
            if (had) {
                Integer back = db.getDomainCount();
                check("  the table put back: counted again (" + back + ")", back != null);
            }
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. /api/stats' answer");
        RspamdManager.RspamdStats rspamd = new RspamdManager.RspamdStats();
        rspamd.spamCount = 41;
        rspamd.scanned = 1000;
        JSONObject read = MailTrafficHandlers.statsJson(rspamd, 7);
        System.out.println("  " + read);
        check("both read: spam found 41, active mailboxes 7",
                read.getBoolean("success") && read.getLong("spam_found") == 41 && read.getInt("active_mailboxes") == 7);
        check("  nothing else in it (no IMAP logins, failed sign-ins or viruses nobody counts)",
                read.keySet().equals(Set.of("success", "spam_found", "active_mailboxes")));
        JSONObject zero = MailTrafficHandlers.statsJson(new RspamdManager.RspamdStats(), 0);
        check("a real 0 stays 0", zero.getLong("spam_found") == 0 && zero.getInt("active_mailboxes") == 0);
        JSONObject silent = MailTrafficHandlers.statsJson(null, null);
        System.out.println("  " + silent);
        check("Rspamd and the database silent: both null, not 0, and still there",
                silent.isNull("spam_found") && silent.has("spam_found")
                        && silent.isNull("active_mailboxes") && silent.has("active_mailboxes"));
        check("  written as JSON's null", silent.toString().contains("\"spam_found\":null")
                && silent.toString().contains("\"active_mailboxes\":null"));
        JSONObject half = MailTrafficHandlers.statsJson(rspamd, null);
        check("one read, one not: 41 and null", half.getLong("spam_found") == 41 && half.isNull("active_mailboxes"));

        System.out.println("\n== 2. MailDatabase's counts with credentials MySQL refuses");
        MailDatabase refused = new MailDatabase();
        refused.setCredentials("daemoxcp_no_such_user", "not-a-password-" + ProcessHandle.current().pid());
        Integer domains = null, mailboxes = null, aliases = null;
        String thrown = "";
        try {
            domains = refused.getDomainCount();
            mailboxes = refused.getMailboxCount();
            aliases = refused.getAliasCount();
        } catch (RuntimeException e) {
            thrown = e.getClass().getSimpleName();
        }
        check("no exception (" + (thrown.isEmpty() ? "none" : thrown) + ")", thrown.isEmpty());
        check("domains, mailboxes, aliases: null, not 0 (" + domains + ", " + mailboxes + ", " + aliases + ")",
                thrown.isEmpty() && domains == null && mailboxes == null && aliases == null);

        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("\n== 3. skipped: no test MySQL given (-Dmysql.port=...)");
        } else {
            sqlError(Integer.parseInt(port), System.getProperty("mysql.user", "daemoxcp_mail"),
                    System.getProperty("mysql.password", ""),
                    System.getProperty("mysql.database", "daemoxcp_mail_test"));
        }

        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
