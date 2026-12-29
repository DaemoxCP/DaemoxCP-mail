package org.daemoxcp.mail.webserver;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.LocalDate;
import java.time.ZoneOffset;

/**
 * The counts of the Statistics page in the database (TrafficStore, MailTrafficHandlers.statisticsJson), with the test MySQL
 * (-Dmysql.port=..., as the suite gives it): one row a day for each mailbox, each domain and the whole server, however many
 * times they are counted; the many rows a day of before 29/12/2026 still summed right; a deleted domain in a row of its own,
 * with its name in the reader's language, and the server's totals the same as before the deletion, also in a table with the
 * two foreign keys an older panel made.
 *
 *   java -Dmysql.port=33062 -Dmysql.password=... -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.StatisticsRowsTest
 */
public class StatisticsRowsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static int number(Statement st, String sql) throws Exception {
        try (ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    static int domain(Statement st, String name) throws Exception {
        st.execute("INSERT INTO domains (domain) VALUES ('" + name + "')");
        return number(st, "SELECT id FROM domains WHERE domain = '" + name + "'");
    }

    /** A message a mailbox sent, as MailLogStats writes it: the mailbox, the domain, the whole server. */
    static void sent(MailDatabase db, LocalDate day, int mailbox, int domain, int n) {
        db.trafficStore.incrementEmailStatOn(day, mailbox, domain, "sent", n, 100);
        db.trafficStore.incrementEmailStatOn(day, null, domain, "sent", n, 100);
        db.trafficStore.incrementEmailStatOn(day, null, null, "sent", n, 100);
    }

    static JSONObject page(MailDatabase db) { return MailTrafficHandlers.statisticsJson(db.trafficStore.getEmailStatistics(30)); }

    static long sentBy(JSONObject page, String domain) {
        JSONArray all = page.getJSONArray("domains");
        for (int i = 0; i < all.length(); i++) if (all.getJSONObject(i).getString("domain").equals(domain)) return all.getJSONObject(i).getLong("sent");
        return -1;
    }

    public static void main(String[] args) throws Exception {
        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("NOT RUN HERE: no test MySQL given (-Dmysql.port=...)");
            System.exit(2);
        }
        String user = System.getProperty("mysql.user", "daemoxcp_mail"), password = System.getProperty("mysql.password", "");
        String database = System.getProperty("mysql.database", "daemoxcp_mail_test");
        I18n.setProcessLanguage("en");
        MailDatabase db = new MailDatabase();
        db.setCredentials(user, password);
        db.setConnection("127.0.0.1", Integer.parseInt(port), database);
        check("connected to the test MySQL", db.connect() && db.getConnection() != null);
        db.schema.createSchema();
        LocalDate day = LocalDate.now(ZoneOffset.UTC);
        String url = "jdbc:mysql://127.0.0.1:" + port + "/" + database + "?useSSL=true&requireSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC";
        String mine = "stat" + ProcessHandle.current().pid();
        try (Connection c = DriverManager.getConnection(url, user, password); Statement st = c.createStatement()) {
            st.execute("DELETE FROM email_statistics");
            int one = domain(st, mine + "a.test"), two = domain(st, mine + "b.test");

            System.out.println("\n== One row a day ==");
            for (int i = 0; i < 5; i++) sent(db, day, 900001, one, 2);
            sent(db, day, 900002, two, 3);
            sent(db, day.minusDays(1), 900001, one, 4);
            db.trafficStore.incrementEmailStatOn(day, null, one, "received", 7, 10);
            check("the whole server's, today: one row", number(st, "SELECT COUNT(*) FROM email_statistics WHERE mailbox_id IS NULL AND domain_id IS NULL AND stat_date = '" + day + "'") == 1);
            check("  a domain's: one row, sent and received together", number(st, "SELECT COUNT(*) FROM email_statistics WHERE mailbox_id IS NULL AND domain_id = " + one + " AND stat_date = '" + day + "'") == 1
                    && number(st, "SELECT sent_count * 100 + received_count FROM email_statistics WHERE mailbox_id IS NULL AND domain_id = " + one + " AND stat_date = '" + day + "'") == 1007);
            check("  a mailbox's: one row", number(st, "SELECT COUNT(*) FROM email_statistics WHERE mailbox_id = 900001 AND stat_date = '" + day + "'") == 1);
            JSONObject p = page(db);
            check("the page: 17 sent in all, 14 and 3 by domain, two days", p.getJSONObject("totals").getLong("sent") == 17
                    && sentBy(p, mine + "a.test") == 14 && sentBy(p, mine + "b.test") == 3 && p.getJSONArray("daily").length() == 2);

            System.out.println("\n== The many rows of the days before ==");
            for (int i = 0; i < 3; i++) st.execute("INSERT INTO email_statistics (stat_date, mailbox_id, domain_id, sent_count) VALUES ('" + day + "', NULL, NULL, 1)");
            db.trafficStore.incrementEmailStatOn(day, null, null, "sent", 5, 1);
            check("one more count goes in one of them only: 17 + 3 + 5", page(db).getJSONObject("totals").getLong("sent") == 25);

            System.out.println("\n== A deleted domain ==");
            st.execute("DELETE FROM domains WHERE id = " + two);
            p = page(db);
            check("its counts under \"Deleted domains\", nothing under another name", sentBy(p, I18n.tr("st.deletedDomains")) == 3 && p.getJSONArray("domains").length() == 2);
            check("  in the reader's language", !I18n.inLanguage("it", () -> page(db).getJSONArray("domains").getJSONObject(1).getString("domain")).equals(I18n.tr("st.deletedDomains")));
            check("  the server's total is the one of before", p.getJSONObject("totals").getLong("sent") == 25);

            System.out.println("\n== A table with the foreign keys of an older panel ==");
            st.execute("DELETE FROM email_statistics");
            st.execute("ALTER TABLE email_statistics ADD CONSTRAINT email_statistics_ibfk_1 FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE SET NULL,"
                    + " ADD CONSTRAINT email_statistics_ibfk_2 FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE SET NULL");
            db.schema.ensureStatisticsWithoutKeys();
            check("the start of the panel takes them away", number(st, "SELECT COUNT(*) FROM information_schema.table_constraints WHERE table_schema = DATABASE()"
                    + " AND table_name = 'email_statistics' AND constraint_type = 'FOREIGN KEY'") == 0);
            sent(db, day, 900001, one, 6);
            st.execute("DELETE FROM domains WHERE id = " + one);
            p = page(db);
            check("  a domain deleted after that: the total stays 6", p.getJSONObject("totals").getLong("sent") == 6 && sentBy(p, I18n.tr("st.deletedDomains")) == 6);
            db.schema.ensureStatisticsWithoutKeys();
            check("  a second start changes nothing", page(db).getJSONObject("totals").getLong("sent") == 6);
            st.execute("DELETE FROM email_statistics");
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
