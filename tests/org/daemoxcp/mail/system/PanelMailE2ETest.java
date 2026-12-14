package org.daemoxcp.mail.system;

import org.json.JSONObject;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.LoginCodes;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The panel's emails delivered for real: from Postfix's sendmail to the mailbox.
 *
 * It sends to a test mailbox on the server the report (in Italian, "on request") and the three
 * code emails (in English), with the same functions the panel uses: sendNow and the Mailer of
 * LoginCodes. Then it looks for them in the Maildir by Message-ID and checks the message AS IT
 * ARRIVED, after Postfix, the milter and Dovecot:
 *  - the displayed sender, the decoded subject, the envelope headers;
 *  - the DKIM signature, if the sender's domain has one;
 *  - the two parts, text and HTML, decoded.
 * It leaves a copy of every message in -Dpanelmail.copies=<folder>, to open it in a mail
 * program; without it, in a folder made for the run, which it names (until 14/12/2026 the fixed
 * /var/tmp/panel-emails/copies, where a link made first sent root's writes to any file).
 *
 * The report goes out only from a chosen sender: the test saves the test mailbox as the sender in a database of its
 * own (panel_mail_e2e) on the suite's test MySQL, never the panel's, and drops it at the end.
 * It touches the system (it sends real mail), so it only runs with -De2e.vm=yes:
 *   java -De2e.vm=yes -Dpanelmail.to=alice@rehearsal.test -Dmysql.port=33062 -Dmysql.user=... -Dmysql.password=... \
 *        -Dpanelmail.maildir=/var/vmail/rehearsal.test/alice \
 *        -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelMailE2ETest
 * The report gathers the real data (pkg, services, space): it takes a couple of minutes.
 */
public class PanelMailE2ETest {

    private static int failed = 0, passed = 0;

    public static void main(String[] args) throws Exception {
        if (!"yes".equals(System.getProperty("e2e.vm"))) {
            System.out.println("Without -De2e.vm=yes this test does nothing: it sends real mail.");
            return;
        }
        String to = System.getProperty("panelmail.to");
        if (to == null || System.getProperty("panelmail.maildir") == null) {
            // In the suite, which passes neither: said and skipped, as the other tests that need something (exit 2)
            System.out.println("This test needs -Dpanelmail.to=<a mailbox of this server> and -Dpanelmail.maildir=<its Maildir>.");
            System.exit(2);
        }
        Path maildir = Path.of(System.getProperty("panelmail.maildir"));
        String chosen = System.getProperty("panelmail.copies");
        Path copies = chosen != null ? Files.createDirectories(Path.of(chosen)) : Files.createTempDirectory("panel-emails.");
        System.out.println("The copies of the messages: " + copies);
        // The report goes out only from a chosen sender (report_from), read from the panel's database: a database of
        // its own on the suite's test MySQL, never the panel's, with the test mailbox as the sender (a real mailbox, as
        // the panel asks). Without the test MySQL, said and skipped.
        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("This test needs the test MySQL too (-Dmysql.port, -Dmysql.user, -Dmysql.password, and its root):"
                    + " the report's sender is read from a database, and it must not be the panel's.");
            System.exit(2);
        }
        String base = "jdbc:mysql://127.0.0.1:" + port + "/";
        String opts = "?useSSL=true&requireSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC";
        String user = System.getProperty("mysql.user", "daemoxcp_mail");
        rootSql(base + opts, "DROP DATABASE IF EXISTS panel_mail_e2e",
                "CREATE DATABASE panel_mail_e2e CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci",
                "GRANT ALL ON panel_mail_e2e.* TO '" + user + "'@'127.0.0.1'");
        MailDatabase db = new MailDatabase();
        db.setCredentials(user, System.getProperty("mysql.password", ""));
        db.setConnection("127.0.0.1", Integer.parseInt(port), "panel_mail_e2e");
        check("the test database", db.connect());
        org.daemoxcp.mail.Main.mailDatabase = db;
        db.schema.createSchema();
        db.schema.ensureColumnUpgrades();
        db.setSetting("report_from", to);
        String server = PanelMail.serverName();
        System.out.println("server " + server + ", recipient " + to);

        // --- the report, in Italian, from the panel's button ---
        I18n.setCurrent("it");
        JSONObject r;
        try { r = PeriodicReport.sendNow(to, false); }
        finally { I18n.clearCurrent(); }
        System.out.println("report: " + r.optString("note", r.optString("error")));
        check("report: delivered", r.optBoolean("success") && !r.optBoolean("warning"));
        check("report: from the chosen sender (" + r.optString("sender") + ")", to.equals(r.optString("sender")));
        String reportId = messageId(r.optString("output"));
        Path report = waitFor(maildir, reportId);
        check("report: arrived in the mailbox", report != null);
        if (report != null) {
            String raw = Files.readString(report, StandardCharsets.ISO_8859_1);
            Files.writeString(copies.resolve("report-it.eml"), raw, StandardCharsets.ISO_8859_1);
            arrived("report", raw, server, "it", r.optString("subject"));
        }

        // --- the three codes, in English, with the panel's Mailer ---
        for (CodeMail.Kind kind : CodeMail.Kind.values()) {
            PanelMail.Message m = CodeMail.message(kind, "en", server, "482913", 10, "192.168.1.1", ZonedDateTime.now());
            long before = System.currentTimeMillis();
            boolean sent;
            try { LoginCodes.mailer.send(to, m); sent = true; }
            catch (Exception e) { sent = false; System.out.println("  " + e.getMessage()); }
            check(kind + ": accepted by Postfix", sent);
            Path got = waitForSubject(maildir, m.subject(), before);
            check(kind + ": arrived in the mailbox", got != null);
            if (got == null) continue;
            String raw = Files.readString(got, StandardCharsets.ISO_8859_1);
            Files.writeString(copies.resolve("code-" + kind.name().toLowerCase() + "-en.eml"), raw, StandardCharsets.ISO_8859_1);
            arrived(kind.toString(), raw, server, "en", m.subject());
            check(kind + ": the code in the text that arrived", PanelMailTest.qpDecode(part(raw, "text/plain")).contains("482913"));
        }

        org.daemoxcp.mail.Main.mailDatabase = null;
        rootSql(base + opts, "DROP DATABASE IF EXISTS panel_mail_e2e");

        System.out.println("\n" + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    /** Statements as the test MySQL's root (empty password unless -Dmysql.root.password). */
    static void rootSql(String url, String... statements) throws Exception {
        try (Connection c = DriverManager.getConnection(url, "root", System.getProperty("mysql.root.password", ""));
             Statement st = c.createStatement()) {
            for (String sql : statements) st.execute(sql);
        }
    }

    /** The message as it arrived: envelope, signature, parts. */
    static void arrived(String name, String raw, String server, String lang, String subject) {
        String head = raw.substring(0, Math.max(0, raw.indexOf("\r\n\r\n") >= 0 ? raw.indexOf("\r\n\r\n") : raw.indexOf("\n\n")))
                .replace("\r\n", "\n");
        String unfolded = head.replace("\n ", " ").replace("\n\t", "\t");
        String from = header(unfolded, "From");
        System.out.println("  " + name + " From: " + from);
        System.out.println("  " + name + " Subject: " + decode(header(unfolded, "Subject")));
        String expectedName = PanelMail.senderName(lang, server);
        check(name + ": the displayed sender is \"" + expectedName + "\"",
                from != null && (from.startsWith("\"" + expectedName + "\"") || decode(from).startsWith(expectedName)));
        check(name + ": the subject that arrived is the one composed", subject.equals(decode(header(unfolded, "Subject"))));
        check(name + ": Date, Message-ID, Content-Language, Auto-Submitted",
                header(unfolded, "Date") != null && header(unfolded, "Message-ID") != null
                && lang.equals(header(unfolded, "Content-Language")) && "auto-generated".equals(header(unfolded, "Auto-Submitted")));
        String dkim = header(unfolded, "DKIM-Signature");
        System.out.println("  " + name + " DKIM-Signature: " + (dkim == null ? "(none)" : dkim.replaceAll("b=[^;]*", "b=...").substring(0, Math.min(90, dkim.length()))));
        String text = PanelMailTest.qpDecode(part(raw, "text/plain"));
        String html = PanelMailTest.qpDecode(part(raw, "text/html"));
        check(name + ": the text part is there and names the server", text.contains(server));
        check(name + ": the HTML part is there, with the language", html.contains("<html lang=\"" + lang + "\">") && html.contains(PanelMail.esc(server)));
    }

    static String header(String unfolded, String name) {
        for (String l : unfolded.split("\n"))
            if (l.regionMatches(true, 0, name + ":", 0, name.length() + 1)) return l.substring(name.length() + 1).trim();
        return null;
    }

    /** The RFC 2047 (B) encoded words of a header, joined; the rest as it is. */
    static String decode(String h) {
        if (h == null) return null;
        Matcher m = Pattern.compile("=\\?UTF-8\\?B\\?([A-Za-z0-9+/=]*)\\?=(\\s+(?==\\?))?").matcher(h);
        StringBuilder out = new StringBuilder();
        while (m.find())
            m.appendReplacement(out, Matcher.quoteReplacement(new String(java.util.Base64.getDecoder().decode(m.group(1)), StandardCharsets.UTF_8)));
        m.appendTail(out);
        return out.toString();
    }

    /** The body (still in quoted-printable) of the part with that type. */
    static String part(String raw, String type) {
        String r = raw.replace("\r\n", "\n");
        int i = r.indexOf("Content-Type: " + type);
        if (i < 0) return "";
        int start = r.indexOf("\n\n", i) + 2;
        int end = r.indexOf("\n--", start);
        return r.substring(start, end < 0 ? r.length() : end).replace("\n", "\r\n");
    }

    static String messageId(String output) {
        Matcher m = Pattern.compile("Message-ID: <([^>]+)>").matcher(output);
        return m.find() ? m.group(1) : "";
    }

    static Path waitFor(Path maildir, String messageId) throws Exception {
        for (int i = 0; i < 30 && !messageId.isEmpty(); i++) {
            for (Path p : files(maildir))
                if (Files.readString(p, StandardCharsets.ISO_8859_1).contains("<" + messageId + ">")) return p;
            Thread.sleep(1000);
        }
        return null;
    }

    static Path waitForSubject(Path maildir, String subject, long after) throws Exception {
        for (int i = 0; i < 30; i++) {
            for (Path p : files(maildir)) {
                if (Files.getLastModifiedTime(p).toMillis() < after - 2000) continue;
                String raw = Files.readString(p, StandardCharsets.ISO_8859_1);
                String head = raw.substring(0, Math.max(0, raw.indexOf("\n\n") >= 0 ? raw.indexOf("\n\n") : raw.indexOf("\r\n\r\n"))).replace("\r\n", "\n");
                if (subject.equals(decode(header(head.replace("\n ", " "), "Subject")))) return p;
            }
            Thread.sleep(1000);
        }
        return null;
    }

    static List<Path> files(Path maildir) throws Exception {
        List<Path> l = new ArrayList<>();
        for (String sub : List.of("new", "cur"))
            if (Files.isDirectory(maildir.resolve(sub)))
                try (Stream<Path> s = Files.list(maildir.resolve(sub))) { s.forEach(l::add); }
        return l;
    }

    private static void check(String name, boolean ok) {
        System.out.println((ok ? "  ok   " : "  FAIL ") + name);
        if (ok) passed++; else failed++;
    }
}
