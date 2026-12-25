package org.daemoxcp.mail.database;

import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.stream.Stream;

/**
 * MySQL's sessions of the panel in UTC, and the dates earlier versions wrote an hour early put right once.
 *
 * <p>Until 12/12/2026 the URLs said only serverTimezone=UTC: the session stayed in MySQL's global zone (SYSTEM, the
 * server's), so a date MySQL wrote itself (DEFAULT CURRENT_TIMESTAMP) reached the pages an hour late (a mailbox
 * "created on 18:18" made at 17:18), and a date the panel wrote went into MySQL an hour early.
 *
 * <p>Pure: CatalogGuard.utcSession puts connectionTimeZone=UTC and forceConnectionTimeZoneToSession=true in every MySQL
 * URL, drops any other time zone option, leaves the other options and SQLite's URLs as they are. In the sources (from
 * the project folder): the panel calls DriverManager in one place, the guard's, with the UTC session, so no opener
 * (the web part's openRoutines included) can forget it.
 *
 * <p>With real MySQL (-De2e.vm=yes, its global zone not UTC; database e2e_utc_session, removed at the end): the suite's
 * test MySQL when -Dmysql.port is given (its root, -Dmysql.root.password, empty by default), otherwise the server's,
 * as root with the password of root's secrets file:
 * <ol>
 *   <li>a connection of before (the old URL, opened without the guard) writes dates as the panel did: a mailbox's
 *       password copy in winter and one in summer, the three DKIM rotation dates, a rotation event; MySQL writes a
 *       mailbox's created_at itself;</li>
 *   <li>through the guard's connections (with user and password, with properties) the session is +00:00, and with the
 *       guard's URL also after autoReconnect opens it again, and created_at reads as
 *       the moment it was written, while the connection of before reads it an hour late;</li>
 *   <li>the dates of before read an hour early (two in summer) until UtcSession moves them; a session not in UTC is
 *       refused, touching nothing;</li>
 *   <li>a date written by this version after the start is left as it is, the mark is saved, a second run moves
 *       nothing.</li>
 * </ol>
 * Usage: java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.database.UtcSessionTest
 */
public class UtcSessionTest {

    static final String DB = "e2e_utc_session";
    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== The URL of every MySQL connection");
        String old = "jdbc:mysql://127.0.0.1:3306/daemoxcp_mail?useSSL=true&requireSSL=false&serverTimezone=UTC&autoReconnect=true";
        String u = CatalogGuard.utcSession(old);
        check("UTC for the driver and for the session (" + u + ")",
                u.endsWith("?useSSL=true&requireSSL=false&autoReconnect=true&connectionTimeZone=UTC&forceConnectionTimeZoneToSession=true"));
        check("any other time zone option dropped", CatalogGuard.utcSession(
                "jdbc:mysql://h:1/d?connectionTimeZone=LOCAL&forceConnectionTimeZoneToSession=false&ServerTimezone=Europe/Rome&a=1")
                .equals("jdbc:mysql://h:1/d?a=1&connectionTimeZone=UTC&forceConnectionTimeZoneToSession=true"));
        check("a URL without options gets them", CatalogGuard.utcSession("jdbc:mysql://localhost/")
                .equals("jdbc:mysql://localhost/?connectionTimeZone=UTC&forceConnectionTimeZoneToSession=true"));
        check("an option only named like one stays (serverTimezoneX)", CatalogGuard.utcSession("jdbc:mysql://h/d?serverTimezoneX=1")
                .contains("serverTimezoneX=1&"));
        check("SQLite's URL as it is", "jdbc:sqlite:database/daemoxcp-mail.db".equals(CatalogGuard.utcSession("jdbc:sqlite:database/daemoxcp-mail.db")));
        check("the same URL twice gives the same", CatalogGuard.utcSession(u).equals(u));

        System.out.println("\n== In the sources: one way to the driver");
        // Every opener of the guard and the web part's openRoutines go through CatalogGuard.driver, which puts the
        // session in UTC: a DriverManager call anywhere else would open a session of its own, in MySQL's zone
        Path sources = Path.of("src/main/java");
        if (!Files.isDirectory(sources)) {
            System.out.println("  (skipped: no src/main/java in " + Path.of("").toAbsolutePath() + ")");
        } else {
            List<String> calls = new ArrayList<>();
            try (Stream<Path> walk = Files.walk(sources)) {
                for (Path f : walk.filter(x -> x.toString().endsWith(".java")).toList()) {
                    List<String> lines = Files.readAllLines(f);
                    for (int i = 0; i < lines.size(); i++) {
                        String code = lines.get(i).replaceAll("//.*", "");
                        if (code.trim().startsWith("*") || code.trim().startsWith("/*")) continue;
                        if (code.contains("DriverManager.getConnection(")) calls.add(f.getFileName() + ":" + (i + 1) + " " + code.trim());
                    }
                }
            }
            check("the panel calls the driver in one place, the guard's, with the UTC session (" + calls + ")", calls.size() == 1
                    && calls.get(0).startsWith("CatalogGuard.java:") && calls.get(0).contains("DriverManager.getConnection(utcSession(url), properties)"));
        }

        System.out.println("\n== MySQL's global zone: UTC all year, or not");
        check("UTC in winter and in summer: nothing to move", UtcSession.isUtc("2000-01-01 00:00:00", "2000-07-01 00:00:00"));
        check("UTC only in winter (Europe/London): its summer dates moved", !UtcSession.isUtc("2000-01-01 00:00:00", "2000-07-01 01:00:00"));
        check("Europe/Rome: moved", !UtcSession.isUtc("2000-01-01 01:00:00", "2000-07-01 02:00:00"));
        check("a zone CONVERT_TZ does not know (NULL): not taken for UTC", !UtcSession.isUtc(null, null));

        if (!"yes".equals(System.getProperty("e2e.vm"))) {
            System.out.println("\nSKIPPED the part with MySQL: it needs -De2e.vm=yes (FreeBSD VM, root, MySQL on).");
            finish();
            return;
        }
        // The suite's test MySQL when it is given (-Dmysql.port, its root with -Dmysql.root.password, empty by default);
        // otherwise the server's own, as root, with the password of root's secrets file (only read)
        String port = System.getProperty("mysql.port");
        String password;
        if (port != null) {
            password = System.getProperty("mysql.root.password", "");
        } else {
            Properties secrets = new Properties();
            try (FileInputStream in = new FileInputStream("/usr/local/etc/daemoxcp-mail/root-secrets.properties")) {
                secrets.load(in);
            }
            password = secrets.getProperty("mysql_root_password", "");
        }
        String server = "jdbc:mysql://127.0.0.1:" + (port != null ? port : "3306") + "/";
        String options = "?useSSL=true&requireSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&autoReconnect=true";
        try (Connection root = DriverManager.getConnection(server + options, "root", password); Statement st = root.createStatement()) {
            // On a server whose clock is UTC there is no hour of difference to see: said, never taken for a fault
            try (ResultSet zone = st.executeQuery("SELECT CONVERT_TZ('2000-07-01 00:00:00', '+00:00', @@global.time_zone)")) {
                if (zone.next() && "2000-07-01 00:00:00".equals(String.valueOf(zone.getString(1)).replaceAll("\\.0+$", ""))) {
                    System.out.println("\nNOT TRIED with MySQL: its clock is UTC. Start the test MySQL with TZ=Europe/Rome.");
                    System.exit(failed == 0 ? 2 : 1);
                }
            }
            st.execute("DROP DATABASE IF EXISTS " + DB);
            st.execute("CREATE DATABASE " + DB);
        }
        try {
            vm(server + DB + options, password);
        } finally {
            try (Connection root = DriverManager.getConnection(server + options, "root", password); Statement st = root.createStatement()) {
                st.execute("DROP DATABASE IF EXISTS " + DB);
            }
        }
        finish();
    }

    static void finish() {
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static Instant at(Connection c, String sql) throws SQLException {
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            Timestamp t = rs.getTimestamp(1);
            return t == null ? null : t.toInstant();
        }
    }

    /** The session's zone of a guarded connection, by the catalog's own query (its fourth column). */
    static String sessionZone(Connection guarded) throws SQLException {
        try (PreparedStatement ps = guarded.prepareStatement(SqlCatalog.UTC_SESSION_GLOBAL_ZONE); ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getString(4) : null;
        }
    }

    static String text(Connection c, String sql) throws SQLException {
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            return rs.next() ? rs.getString(1) : null;
        }
    }

    static void vm(String oldUrl, String password) throws Exception {
        Instant winter = Instant.now().minus(Duration.ofDays(2)).truncatedTo(ChronoUnit.SECONDS);
        Instant summer = Instant.parse("2026-07-12T15:00:00Z");
        Instant made;
        try (Connection before = DriverManager.getConnection(oldUrl, "root", password); Statement st = before.createStatement()) {
            System.out.println("\n== 1. Dates written by a connection of before (session " + text(before, "SELECT @@session.time_zone") + ")");
            check("MySQL's global zone is not UTC on this machine (" + text(before, "SELECT @@global.time_zone") + ")",
                    !"+00:00".equals(text(before, "SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())").replace("00:00:00", "+00:00")));
            st.execute("CREATE TABLE panel_settings (setting_key VARCHAR(100) PRIMARY KEY, setting_value TEXT)");
            st.execute("CREATE TABLE mailboxes (id INT AUTO_INCREMENT PRIMARY KEY, email VARCHAR(100) NOT NULL,"
                    + " created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP, password_encrypted_at TIMESTAMP NULL)");
            st.execute("CREATE TABLE domains (id INT AUTO_INCREMENT PRIMARY KEY, dkim_rotation_started_at TIMESTAMP NULL,"
                    + " dkim_rotation_activated_at TIMESTAMP NULL, dkim_last_rotation_at TIMESTAMP NULL)");
            st.execute("CREATE TABLE dkim_rotation_history (id INT AUTO_INCREMENT PRIMARY KEY, occurred_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)");
            try (PreparedStatement ps = before.prepareStatement("INSERT INTO mailboxes (email, password_encrypted_at) VALUES (?, ?)")) {
                ps.setString(1, "winter@test");
                ps.setTimestamp(2, Timestamp.from(winter));
                ps.executeUpdate();
                ps.setString(1, "summer@test");
                ps.setTimestamp(2, Timestamp.from(summer));
                ps.executeUpdate();
            }
            made = Instant.now();
            try (PreparedStatement ps = before.prepareStatement("INSERT INTO domains (dkim_rotation_started_at, dkim_rotation_activated_at, dkim_last_rotation_at) VALUES (?, ?, ?)")) {
                for (int i = 1; i <= 3; i++) ps.setTimestamp(i, Timestamp.from(winter));
                ps.executeUpdate();
            }
            try (PreparedStatement ps = before.prepareStatement("INSERT INTO dkim_rotation_history (occurred_at) VALUES (?)")) {
                ps.setTimestamp(1, Timestamp.from(winter));
                ps.executeUpdate();
            }
            check("read by the same connection, a date it wrote looks right (why nobody saw it)",
                    winter.equals(at(before, "SELECT password_encrypted_at FROM mailboxes WHERE email = 'winter@test'")));
            Instant created = at(before, "SELECT created_at FROM mailboxes WHERE email = 'winter@test'");
            check("but a date MySQL wrote itself reads an hour late (" + created + ", made " + made.truncatedTo(ChronoUnit.SECONDS) + ")",
                    Math.abs(Duration.between(made, created).minusHours(1).getSeconds()) < 5);
        }

        System.out.println("\n== 2. Through the guard: the session in UTC");
        String fixed = CatalogGuard.utcSession(oldUrl);
        Properties credentials = new Properties();
        credentials.put("user", "root");
        credentials.put("password", password);
        try (Connection now = DriverManager.getConnection(fixed, "root", password); Connection guarded = CatalogGuard.open(oldUrl, "root", password);
             Connection guardedToo = CatalogGuard.open(oldUrl, credentials)) {
            // Through the guard only the catalog's text: its zone query, whose last column is the session's
            check("the guard's connections, with user and password or with properties: session +00:00 ("
                    + sessionZone(guarded) + ", " + sessionZone(guardedToo) + ")",
                    "+00:00".equals(sessionZone(guarded)) && "+00:00".equals(sessionZone(guardedToo)));
            check("the guard's URL: session +00:00", "+00:00".equals(text(now, "SELECT @@session.time_zone")));
            long id = Long.parseLong(text(now, "SELECT CONNECTION_ID()"));
            try (Connection k = DriverManager.getConnection(fixed, "root", password); Statement st = k.createStatement()) {
                st.execute("KILL " + id);
            }
            try {
                text(now, "SELECT 1");
            } catch (SQLException expected) {
                // the first statement after the kill fails; autoReconnect opens a new connection for the next
            }
            check("after autoReconnect opened it again, still +00:00", "+00:00".equals(text(now, "SELECT @@session.time_zone"))
                    && id != Long.parseLong(text(now, "SELECT CONNECTION_ID()")));
            Instant created = at(now, "SELECT created_at FROM mailboxes WHERE email = 'winter@test'");
            check("created_at reads as the moment it was made (" + created + ")", Math.abs(Duration.between(made, created).getSeconds()) < 5);
            Instant w = at(now, "SELECT password_encrypted_at FROM mailboxes WHERE email = 'winter@test'");
            Instant s = at(now, "SELECT password_encrypted_at FROM mailboxes WHERE email = 'summer@test'");
            check("the winter date of before reads an hour early (" + w + ")", Duration.between(w, winter).toMinutes() == 60);
            check("the summer one two hours early (" + s + ")", Duration.between(s, summer).toMinutes() == 120);

            System.out.println("\n== 3. UtcSession");
            try (Connection before = DriverManager.getConnection(oldUrl, "root", password)) {
                boolean refused;
                try {
                    UtcSession.migrate(before, Instant.now());
                    refused = false;
                } catch (SQLException e) {
                    refused = e.getMessage().contains("not in UTC");
                }
                check("a session not in UTC is refused", refused);
                check("and nothing moved, no mark", w.equals(at(now, "SELECT password_encrypted_at FROM mailboxes WHERE email = 'winter@test'"))
                        && text(now, "SELECT setting_value FROM panel_settings WHERE setting_key = 'mysql_session_utc'") == null);
            }
            Instant start = Instant.now();
            Thread.sleep(1500);
            Instant mine = Instant.now().truncatedTo(ChronoUnit.SECONDS);
            try (PreparedStatement ps = now.prepareStatement("INSERT INTO mailboxes (email, password_encrypted_at) VALUES (?, ?)")) {
                ps.setString(1, "this-version@test");
                ps.setTimestamp(2, Timestamp.from(mine));
                ps.executeUpdate();
            }
            UtcSession.Result r = UtcSession.migrate(guarded, start);
            check("six dates moved, through the guard's catalog (" + r + ")", r.moved() == 6 && !r.already());
            check("the winter date is right", winter.equals(at(now, "SELECT password_encrypted_at FROM mailboxes WHERE email = 'winter@test'")));
            check("the summer date is right", summer.equals(at(now, "SELECT password_encrypted_at FROM mailboxes WHERE email = 'summer@test'")));
            check("the three DKIM rotation dates are right", winter.equals(at(now, "SELECT dkim_rotation_started_at FROM domains"))
                    && winter.equals(at(now, "SELECT dkim_rotation_activated_at FROM domains")) && winter.equals(at(now, "SELECT dkim_last_rotation_at FROM domains")));
            check("the rotation event is right", winter.equals(at(now, "SELECT occurred_at FROM dkim_rotation_history")));
            check("the date this version wrote after the start is left as it is",
                    mine.equals(at(now, "SELECT password_encrypted_at FROM mailboxes WHERE email = 'this-version@test'")));
            check("created_at, which MySQL wrote, left as it is",
                    Math.abs(Duration.between(made, at(now, "SELECT created_at FROM mailboxes WHERE email = 'winter@test'")).getSeconds()) < 5);
            check("the mark is saved", "1".equals(text(now, "SELECT setting_value FROM panel_settings WHERE setting_key = 'mysql_session_utc'")));
            UtcSession.Result again = UtcSession.migrate(guarded, Instant.now());
            check("a second run moves nothing (" + again + ")", again.already() && again.moved() == 0
                    && winter.equals(at(now, "SELECT password_encrypted_at FROM mailboxes WHERE email = 'winter@test'")));
            check("the guard's connection is back in autocommit", guarded.getAutoCommit());
        }
    }
}
