package org.daemoxcp.mail.webserver;

import org.daemoxcp.mail.TestSql;

import com.sun.net.httpserver.HttpsServer;
import org.json.JSONObject;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.MailDatabase;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.lang.reflect.Field;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.concurrent.Executors;

/**
 * /api/ratelimits on the REAL server (SSLMailServer), over HTTPS, with a session like the login
 * one and the test MySQL.
 *
 * Checked: without a session 401; every POST without the CSRF token 403; zero and a daily limit
 * below the hourly one refused with the reason; saving the global limits again UPDATES the one
 * global row (with target_id NULL, MySQL's UNIQUE index let every save add a row) and removes the
 * NULL rows left from before, with the recipients per message from the form; a mailbox's three
 * choices (20/12/2026): its own limit (created, then updated in place), no limit at all (refused
 * without the confirmation, the risk said by the server and nothing saved; then saved with the
 * count above which the administrator is told), the global one (its row removed); a limit switched
 * off before the three choices read as "off"; the no_limit column added to a table of before;
 * deleted with the action names the page sends; everything in the audit log.
 *
 * Usage (with the test MySQL of README.md):
 *   java -Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=... -Dmysql.database=daemoxcp_mail_test \
 *        -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.RateLimitsApiTest
 */
public class RateLimitsApiTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static HttpClient http;
    static String base;
    static final String UA = "RateLimitsApiTest/1.0";

    static HttpResponse<String> send(String method, String path, String body, String cookies) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path)).header("User-Agent", UA);
        if (cookies != null) b.header("Cookie", cookies);
        if (body != null) b.header("Content-Type", "application/json");
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        try (HttpClient own = HttpClient.newBuilder().sslContext(http.sslContext()).build()) {
            return own.send(b.build(), HttpResponse.BodyHandlers.ofString());
        }
    }

    static JSONObject post(String body, String cookies) throws Exception {
        return new JSONObject(send("POST", "/api/ratelimits", body, cookies).body());
    }

    static int count(Connection c, String sql) throws Exception {
        try (Statement st = c.createStatement(); ResultSet r = st.executeQuery(sql)) {
            r.next();
            return r.getInt(1);
        }
    }

    static boolean waitForLine(Path log, String text) throws Exception {
        for (int i = 0; i < 40; i++) {
            if (Files.exists(log) && Files.readString(log).contains(text)) return true;
            Thread.sleep(50);
        }
        return false;
    }

    public static void main(String[] args) throws Exception {
        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("No MySQL given (-Dmysql.port=...): this test needs the test MySQL, skipped.");
            return;
        }
        System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "true");
        Path dir = Files.createTempDirectory("ratelimits-api");
        Path audit = dir.resolve("audit.log");

        MailDatabase db = new MailDatabase();
        db.setCredentials(System.getProperty("mysql.user", "daemoxcp_mail"), System.getProperty("mysql.password", ""));
        db.setConnection("127.0.0.1", Integer.parseInt(port), System.getProperty("mysql.database", "daemoxcp_mail_test"));
        check("connected to MySQL", db.connect());
        // The schema BEFORE the entry, and the entry read back: see TestSessions.auditLogTo.
        // Written before the tables existed, it was not saved and the panel wrote to the real
        // log.
        TestSessions.auditLogTo(db, audit);
        Connection c = TestSql.mysql();
        try (Statement st = c.createStatement()) {
            st.executeUpdate("DELETE FROM rate_limits");
        }
        MailDatabase.Domain dom = db.domainStore.getDomainByName("ratelimits.example");
        int domainId = dom != null ? dom.id : db.domainStore.addDomain("ratelimits.example", "test");
        MailDatabase.Mailbox box = db.mailboxStore.getMailboxByEmail("box@ratelimits.example");
        int mailboxId = box != null ? box.id : db.mailboxStore.addMailbox(domainId, "box@ratelimits.example", "A-long-test-password-42", "Box", 100);
        // A global row as the old code left it: target_id NULL
        try (Statement st = c.createStatement()) {
            st.executeUpdate("INSERT INTO rate_limits (target_type, target_id, max_per_hour, max_per_day) VALUES ('global', NULL, 10, 100)");
            st.executeUpdate("INSERT INTO rate_limits (target_type, target_id, max_per_hour, max_per_day) VALUES ('global', NULL, 11, 110)");
        }

        Main.mailDatabase = db;
        Main.mysqlAvailable = true;
        Main.setupRequired = false;
        String[] login = TestSessions.open(db, "ratelimits-test", UA);
        String session = login[0];
        String csrf = login[1];
        String en = "__Host-DaemoxCPMail=" + session + "; __Host-lang=en";
        String tok = ",\"csrf_token\":\"" + csrf + "\"}";

        Process cert = new ProcessBuilder("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-keyout", dir.resolve("k.pem").toString(), "-out", dir.resolve("c.pem").toString())
                .redirectErrorStream(true).start();
        cert.getInputStream().readAllBytes();
        check("test certificate", cert.waitFor() == 0);
        SSLMailServer srv = new SSLMailServer(0, Files.readString(dir.resolve("c.pem")), Files.readString(dir.resolve("k.pem")));
        Field f = SSLMailServer.class.getDeclaredField("server");
        f.setAccessible(true);
        HttpsServer https = (HttpsServer) f.get(srv);
        https.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        https.start();
        base = "https://127.0.0.1:" + https.getAddress().getPort();

        SSLContext trustAll = SSLContext.getInstance("TLS");
        trustAll.init(null, new TrustManager[]{new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] x, String a) { }
            public void checkServerTrusted(X509Certificate[] x, String a) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, new SecureRandom());
        http = HttpClient.newBuilder().sslContext(trustAll).build();

        try {
            System.out.println("\n== Session and CSRF ==");
            check("without a session: 401", send("GET", "/api/ratelimits", null, null).statusCode() == 401);
            for (String body : new String[]{"{\"action\":\"save_global\",\"hourly\":5,\"daily\":50}",
                    "{\"action\":\"save_mailbox\",\"mailbox_id\":" + mailboxId + ",\"hourly\":5,\"daily\":50}",
                    "{\"action\":\"delete\",\"id\":1,\"csrf_token\":\"wrong\"}"}) {
                check("403 for " + body, send("POST", "/api/ratelimits", body, en).statusCode() == 403);
            }
            check("nothing saved", count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='global' AND target_id IS NOT NULL") == 0);

            System.out.println("\n== Global limits ==");
            JSONObject zero = post("{\"action\":\"save_global\",\"hourly\":0,\"daily\":50" + tok, en);
            check("zero refused: " + zero.optString("error"), !zero.optBoolean("success") && zero.optString("error").startsWith("The hourly limit must be from 1 to 1,000,000 and the daily one from 1 to 10,000,000."));
            JSONObject low = post("{\"action\":\"save_global\",\"hourly\":100,\"daily\":50" + tok, en);
            check("daily below hourly refused: " + low.optString("error"), !low.optBoolean("success") && low.optString("error").contains("(50)"));
            JSONObject g1 = post("{\"action\":\"save_global\",\"hourly\":20,\"daily\":200" + tok, en);
            check("saved without recipients (the recipients kept): " + g1.optString("message"), g1.optBoolean("success")
                    && g1.optString("message").startsWith("Global limits saved: 20 per hour, 200 per day, "));
            for (int bad : new int[]{0, 10_001}) {
                JSONObject r = post("{\"action\":\"save_global\",\"hourly\":30,\"daily\":300,\"recipients\":" + bad + tok, en);
                check(bad + " recipients refused: " + r.optString("error"), !r.optBoolean("success")
                        && r.optString("error").equals("The recipients per message must be from 1 to 10,000."));
            }
            JSONObject g2 = post("{\"action\":\"save_global\",\"hourly\":30,\"daily\":300,\"recipients\":25" + tok, en);
            check("saved again with 25 recipients: " + g2.optString("message"), g2.optBoolean("success")
                    && g2.optString("message").equals("Global limits saved: 30 per hour, 300 per day, 25 recipients per message."));
            check("ONE global row, target_id 0, with the new values; the NULL rows gone",
                    count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='global'") == 1
                    && count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='global' AND target_id=0 AND max_per_hour=30"
                            + " AND max_per_day=300 AND max_recipients=25 AND no_limit=0") == 1);
            JSONObject read = new JSONObject(send("GET", "/api/ratelimits", null, en).body());
            check("read back: 30, 300 and 25", read.getJSONObject("global").getInt("hourly") == 30
                    && read.getJSONObject("global").getInt("daily") == 300 && read.getJSONObject("global").getInt("max_recipients") == 25);
            check("in the audit log: RATELIMIT_GLOBAL", waitForLine(audit, "RATELIMIT_GLOBAL"));

            System.out.println("\n== A mailbox: a limit of its own ==");
            String mb = "{\"action\":\"save_mailbox\",\"mailbox_id\":" + mailboxId;
            JSONObject none = post("{\"action\":\"save_mailbox\",\"mailbox_id\":0,\"mode\":\"own\",\"hourly\":5,\"daily\":50" + tok, en);
            check("no mailbox: " + none.optString("error"), !none.optBoolean("success") && none.optString("error").equals("Choose a mailbox."));
            JSONObject ghost = post("{\"action\":\"save_mailbox\",\"mailbox_id\":999999,\"mode\":\"none\",\"tell_above\":5" + tok, en);
            check("a mailbox that does not exist: the same", !ghost.optBoolean("success") && ghost.optString("error").equals("Choose a mailbox."));
            JSONObject noRcpt = post(mb + ",\"mode\":\"own\",\"hourly\":5,\"daily\":50,\"recipients\":0" + tok, en);
            check("0 recipients refused: " + noRcpt.optString("error"), !noRcpt.optBoolean("success")
                    && noRcpt.optString("error").equals("The recipients per message must be from 1 to 10,000."));
            JSONObject lowDay = post(mb + ",\"mode\":\"own\",\"hourly\":50,\"daily\":5,\"recipients\":3" + tok, en);
            check("daily below hourly refused", !lowDay.optBoolean("success") && lowDay.optString("error").contains("(5)"));
            check("nothing saved for it", count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='mailbox'") == 0);
            JSONObject m1 = post(mb + ",\"mode\":\"own\",\"hourly\":5,\"daily\":50,\"recipients\":3" + tok, en);
            check("created: " + m1.optString("message"), m1.optBoolean("success") && m1.optString("message").equals("Mailbox limit saved."));
            JSONObject m2 = post(mb + ",\"mode\":\"own\",\"hourly\":7,\"daily\":70,\"recipients\":4" + tok, en);
            check("saved again: updated in place, one row, on and with a limit", m2.optBoolean("success")
                    && count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='mailbox' AND target_id=" + mailboxId) == 1
                    && count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='mailbox' AND max_per_hour=7 AND max_per_day=70"
                            + " AND max_recipients=4 AND enabled=1 AND no_limit=0") == 1);
            JSONObject row = new JSONObject(send("GET", "/api/ratelimits", null, en).body()).getJSONArray("limits").getJSONObject(0);
            check("the list: its address, mode own, its numbers", row.getString("email").equals("box@ratelimits.example")
                    && row.getString("mode").equals("own") && row.getInt("hourly_limit") == 7 && row.getInt("max_recipients") == 4
                    && row.getInt("tell_above") == 0 && row.getInt("target_id") == mailboxId);
            check("in the audit log: its own limit", waitForLine(audit, "Mailbox " + mailboxId + ": its own limit, 7 per hour, 70 per day, 4 recipients"));

            System.out.println("\n== A mailbox: no limit at all ==");
            JSONObject badCount = post(mb + ",\"mode\":\"none\",\"tell_above\":-1,\"confirmed\":true" + tok, en);
            check("a count below 0 refused: " + badCount.optString("error"), !badCount.optBoolean("success")
                    && badCount.optString("error").startsWith("The count for the notice must be from 0"));
            JSONObject ask = post(mb + ",\"mode\":\"none\",\"tell_above\":200" + tok, en);
            check("without the confirmation: not saved, the risk said with the address (" + ask.optString("confirm").substring(0,
                    Math.min(70, ask.optString("confirm").length())) + "...)", !ask.optBoolean("success")
                    && ask.optString("confirm").startsWith("box@ratelimits.example will have NO sending limit")
                    && ask.optString("confirm").contains("blacklists") && ask.optString("error").isEmpty());
            check("and nothing changed: still its own limit", count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='mailbox'"
                    + " AND max_per_hour=7 AND no_limit=0") == 1);
            String it = "__Host-DaemoxCPMail=" + session + "; __Host-lang=it";
            JSONObject askIt = post(mb + ",\"mode\":\"none\",\"tell_above\":200" + tok, it);
            check("in Italian: the Italian text", askIt.optString("confirm").equals(org.daemoxcp.mail.i18n.I18n.t("it",
                    "server.rl.noLimitRisk", java.util.Map.of("mailbox", "box@ratelimits.example"))));
            JSONObject free = post(mb + ",\"mode\":\"none\",\"tell_above\":200,\"confirmed\":true" + tok, en);
            check("confirmed: saved (" + free.optString("message") + ")", free.optBoolean("success")
                    && free.optString("message").equals("Saved: this mailbox has no sending limit. While the periodic report is on, its recipient is told by email when it sends more than 200 messages in an hour."));
            check("the row: on, no limit, the count in max_per_hour, nothing else", count(c, "SELECT COUNT(*) FROM rate_limits WHERE"
                    + " target_type='mailbox' AND target_id=" + mailboxId + " AND enabled=1 AND no_limit=1 AND max_per_hour=200"
                    + " AND max_per_day=0 AND max_recipients=0") == 1);
            row = new JSONObject(send("GET", "/api/ratelimits", null, en).body()).getJSONArray("limits").getJSONObject(0);
            check("the list: mode none, told above 200", row.getString("mode").equals("none") && row.getInt("tell_above") == 200);
            check("in the audit log: NO sending limit", waitForLine(audit, "Mailbox " + mailboxId + ": NO sending limit, told above 200 per hour"));
            JSONObject silent = post(mb + ",\"mode\":\"none\",\"tell_above\":0,\"confirmed\":true" + tok, en);
            check("count 0: saved, and the message says nobody is told", silent.optBoolean("success")
                    && silent.optString("message").equals("Saved: this mailbox has no sending limit, and nobody is told how much it sends."));
            JSONObject back = post(mb + ",\"mode\":\"own\",\"hourly\":9,\"daily\":90" + tok, en);
            check("back to its own without recipients: 50, not the 0 of no limit", back.optBoolean("success")
                    && count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='mailbox' AND max_per_hour=9 AND max_recipients=50 AND no_limit=0") == 1);

            System.out.println("\n== A limit switched off before the three choices ==");
            try (Statement st = c.createStatement()) {
                st.executeUpdate("UPDATE rate_limits SET enabled=0 WHERE target_type='mailbox'");
            }
            row = new JSONObject(send("GET", "/api/ratelimits", null, en).body()).getJSONArray("limits").getJSONObject(0);
            check("read as off (the global one applies), not as no limit", row.getString("mode").equals("off") && !row.getBoolean("enabled"));

            System.out.println("\n== A mailbox: the global limit ==");
            JSONObject global = post(mb + ",\"mode\":\"global\"" + tok, en);
            check("its row removed: " + global.optString("message"), global.optBoolean("success")
                    && global.optString("message").equals("The global limit applies to this mailbox.")
                    && count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='mailbox'") == 0);
            check("in the audit log: the global limit applies", waitForLine(audit, "Mailbox " + mailboxId + ": the global limit applies"));
            JSONObject globalAgain = post(mb + ",\"mode\":\"global\"" + tok, en);
            check("again, with no row: the same answer", globalAgain.optBoolean("success"));
            JSONObject odd = post(mb + ",\"mode\":\"unlimited\",\"confirmed\":true" + tok, en);
            check("an unknown choice: refused, nothing saved", !odd.optBoolean("success") && odd.optString("error").equals("Unknown action.")
                    && count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='mailbox'") == 0);

            System.out.println("\n== Deleted ==");
            post(mb + ",\"mode\":\"own\",\"hourly\":5,\"daily\":50" + tok, en);
            row = new JSONObject(send("GET", "/api/ratelimits", null, en).body()).getJSONArray("limits").getJSONObject(0);
            JSONObject del = post("{\"action\":\"delete\",\"id\":" + row.getInt("id") + tok, en);
            check("deleted", del.optBoolean("success") && count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='mailbox'") == 0);
            JSONObject again = post("{\"action\":\"delete\",\"id\":" + row.getInt("id") + tok, en);
            check("deleted again: an error that says why", !again.optBoolean("success") && again.optString("error").startsWith("Could not delete the limit"));
            check("in the audit log: RATELIMIT_DELETE", waitForLine(audit, "RATELIMIT_DELETE"));

            System.out.println("\n== The no_limit column on a table of before ==");
            try (Statement st = c.createStatement()) {
                st.executeUpdate("ALTER TABLE rate_limits DROP COLUMN no_limit");
            }
            check("without the column", count(c, "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()"
                    + " AND TABLE_NAME = 'rate_limits' AND COLUMN_NAME = 'no_limit'") == 0);
            db.schema.ensureColumnUpgrades();
            check("the start adds it, after enabled, false for every row", count(c, "SELECT COUNT(*) FROM information_schema.COLUMNS"
                    + " WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'rate_limits' AND COLUMN_NAME = 'no_limit'"
                    + " AND IS_NULLABLE = 'NO' AND COLUMN_DEFAULT = '0'") == 1
                    && count(c, "SELECT COUNT(*) FROM rate_limits WHERE no_limit <> 0") == 0);
            db.schema.ensureColumnUpgrades();
            check("a second start: nothing to do, the global row still there",
                    count(c, "SELECT COUNT(*) FROM rate_limits WHERE target_type='global' AND max_recipients=25") == 1);
            JSONObject unknown = post("{\"action\":\"create\",\"mailbox_id\":" + mailboxId + tok, en);
            check("an old action name: refused", !unknown.optBoolean("success") && unknown.optString("error").equals("Unknown action."));
        } finally {
            https.stop(0);
            try (PreparedStatement p = c.prepareStatement("DELETE FROM rate_limits")) {
                p.executeUpdate();
            }
            db.close();
            Files.deleteIfExists(audit);
            Files.deleteIfExists(dir.resolve("k.pem"));
            Files.deleteIfExists(dir.resolve("c.pem"));
            Files.deleteIfExists(dir);
        }

        System.out.println("\n" + (failed == 0 ? "ALL GREEN" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
