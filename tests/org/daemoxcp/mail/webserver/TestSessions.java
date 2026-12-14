package org.daemoxcp.mail.webserver;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.security.AuthStore;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * A session like the login one, for the tests that drive the real server: an administrator in the
 * test MySQL and a session in panel_sessions. The panel keys go to a temporary folder unless
 * -Ddaemoxcp.mail.secrets.dir says where.
 */
final class TestSessions {

    private TestSessions() {}

    /**
     * The login tables ready (schema and migration) for the database the test already connected, and the panel's
     * security log in a folder of the test's own (see {@link #ownAuditLog}).
     */
    static void prepare(MailDatabase db) throws Exception {
        if (System.getProperty("daemoxcp.mail.secrets.dir") == null)
            System.setProperty("daemoxcp.mail.secrets.dir", Files.createTempDirectory("daemoxcp-mail-secrets").toString());
        Main.mailDatabase = db;
        db.schema.createSchema();
        AuthStore.migrate();
        ownAuditLog(db);
    }

    /** The security log this run chose, by {@link #ownAuditLog} or {@link #auditLogTo}; null before. */
    private static Path auditLog;

    /**
     * The panel writes its security log where the database's {@code audit_log_file_path} says, and without it to the
     * server's {@code /var/log/daemoxcp-mail-auth.log}, the one fail2ban reads (and bans on its CSRF_FAILURE lines).
     * The tests share one database, so the entry outlived the test that wrote it: measured on 14/12/2026,
     * {@code LanguageRoutesTest} wrote its CSRF_FAILURE lines into {@code CsrfFilterTest}'s folder, already removed
     * by the suite, making it again; a test with no entry before it would have written the real log.
     *
     * <p>So the first time a run prepares the database the log goes to a folder of its own, made new under
     * {@code java.io.tmpdir}, and the entry is taken out of the database when the run ends, if it is still this run's.
     * A test that wants the log somewhere else says so with {@link #auditLogTo}, which a later {@link #prepare} keeps.
     *
     * <p>An entry whose folder is still there belongs to a process of the same test that is still running
     * ({@code SessionRunTest} starts the jar again in a second process on the same database): that one is kept, and
     * left to the process that chose it. Choosing again would take it from under the first process, and when the
     * second ended it would take the entry out: measured, the first then wrote LOGIN_FAILURE, a line fail2ban
     * bans on, into the server's real log. The folder of a test that ended is gone: the suite removes it.
     */
    private static synchronized void ownAuditLog(MailDatabase db) throws Exception {
        if (auditLog != null) return;
        String running = db.getSetting("audit_log_file_path", null);
        if (running != null && !running.isEmpty()) {
            Path folder = Path.of(running).toAbsolutePath().getParent();
            if (folder != null && Files.isDirectory(folder, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                auditLog = Path.of(running);
                return;
            }
        }
        chooseAuditLog(db, Files.createTempDirectory("audit-log").resolve("audit.log"));
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            synchronized (TestSessions.class) {
                if (auditLog.toString().equals(db.getSetting("audit_log_file_path", null)))
                    db.deleteSetting("audit_log_file_path");
            }
        }, "audit-log-entry-out"));
    }

    private static void chooseAuditLog(MailDatabase db, Path log) {
        db.setSetting("audit_log_file_path", log.toString());
        String read = db.getSetting("audit_log_file_path", null);
        if (!log.toString().equals(read))
            throw new IllegalStateException("the panel would not write the log to "
                    + log + " but to " + read + ": the audit_log_file_path entry was not"
                    + " saved (schema not created yet?), and the test would measure the wrong"
                    + " file");
        auditLog = log;
    }

    /**
     * Where the panel must write its audit log for this test, checking that it stuck.
     *
     * <p>It is needed because {@code db.setSetting} does not fail loudly: on a database where
     * {@code panel_settings} does not exist yet it prints "Failed to set setting" and returns, and
     * the panel keeps writing to the REAL log, {@code /var/log/daemoxcp-mail-auth.log}. The test then
     * counts zero lines in its own file and says "an audit log entry is missing", which is the
     * wrong thing: the log was there, just somewhere else.
     *
     * <p>It happened to every test that called {@code setSetting} BEFORE {@link #prepare} or
     * {@link #open}, that is before the schema existed. Measured: on a freshly created database the
     * FIRST run was red and the second green, because the first left the table created. Five tests
     * out of eleven behaved like that.
     *
     * <p>So here the schema is there for sure, and if the entry does not read back it shouts at
     * once instead of measuring something else.
     */
    static void auditLogTo(MailDatabase db, Path log) throws Exception {
        prepare(db);
        synchronized (TestSessions.class) {
            chooseAuditLog(db, log);
        }
    }

    /** The id of the administrator with that name, created (superadmin) if it is not there. */
    static long admin(String name) {
        AuthStore.Created c = AuthStore.createAdmin(name, null, "superadmin");
        return c.id() > 0 ? c.id() : AuthStore.adminByUsername(name).orElseThrow().id();
    }

    /**
     * The session of that token confirmed now (passkey or email code), as the root part writes it after checking one:
     * the dangerous operations ask it.
     */
    static void confirm(String token, String userAgent) {
        Main.sessions.markReauthenticated(Main.sessions.check(token, userAgent).orElseThrow().id());
    }

    /** {session token, CSRF token} of a new session for that administrator. */
    static String[] open(MailDatabase db, String adminName, String userAgent) throws Exception {
        prepare(db);
        String token = Main.sessions.create(admin(adminName), userAgent, "127.0.0.1");
        return new String[]{token, WebSessions.csrfToken(token)};
    }
}
