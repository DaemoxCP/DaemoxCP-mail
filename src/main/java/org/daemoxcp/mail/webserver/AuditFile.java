package org.daemoxcp.mail.webserver;

import org.daemoxcp.mail.Main;

/**
 * The audit trail: each action written to the database and, in UTC, as one line of the panel's auth log, the file
 * Fail2ban and log shippers read.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4l). Made with it, which it holds in server; it holds
 * this in audit.
 */
public final class AuditFile {

    private final SSLMailServer server;

    AuditFile(SSLMailServer server) {
        this.server = server;
    }


    private static volatile String CACHED_AUDIT_LOG_PATH = null;

    // ============== AUDIT LOGGING ==============

    /**
     * Log an audit event to database AND to a parallel text file
     * for external tooling (Fail2ban, log shippers, etc.).
     *
     * File path (default): /var/log/daemoxcp-mail-auth.log
     * Configurable via the setting "audit_log_file_path" in the DB.
     * If the file is not writable, the error does not block the app.
     *
     * Line format (parsable by Fail2ban with a simple regex), in UTC:
     *   2026-10-17T21:20:28Z [ACTION] ip=1.2.3.4 user=admin details="..."
     */
    void logAudit(String action, String ipAddress, String details) {
        String username = getSessionUsername();
        // 1) DB
        try {
            if (Main.mailDatabase != null) {
                Main.mailDatabase.logAuditEvent(action, ipAddress, details, username);
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("Failed to log audit event to DB: " + e.getMessage());
        }
        // 2) Parallel text file for Fail2ban / log shippers
        try {
            writeAuditToFile(action, ipAddress, username, details);
        } catch (Exception e) {
            // Do not propagate -- logging must never break the app
        }
    }

    private static String getAuditLogPath() {
        if (CACHED_AUDIT_LOG_PATH != null) return CACHED_AUDIT_LOG_PATH;
        String path = "/var/log/daemoxcp-mail-auth.log";
        try {
            // With the separated panel the root does not take the path from the database (audit_log_file_path,
            // which the tests use): the database is written by the web part too, and the root would write
            // wherever the web part tells it to.
            if (Main.mailDatabase != null && !org.daemoxcp.mail.system.PanelSeparation.rootPart()) {
                String fromDb = Main.mailDatabase.getSetting("audit_log_file_path", null);
                if (fromDb != null && !fromDb.isEmpty()) path = fromDb;
            }
        } catch (Exception ignored) {}
        CACHED_AUDIT_LOG_PATH = path;
        return path;
    }

    /**
     * A line of the authentication log, the one fail2ban reads.
     *
     * <p>The moment is in UTC with the Z, to the second. Before, it was
     * {@code LocalDateTime.now()} with {@code ISO_LOCAL_DATE_TIME}: the server's <em>local</em> time,
     * with nothing saying which time zone it was, against r13 -- and with the nanosecond
     * decimals attached, because that format prints them when they are there. Those decimals
     * were holding up fail2ban's filter by chance: they acted as the first field after
     * fail2ban had removed the date, and the few lines that fell on a whole second were not
     * recognised.
     *
     * <p>This form is half of a contract: the other half is
     * {@code Fail2banAutoSetup.filterContent()}. Changing only one of them breaks nothing
     * visibly -- simply nobody gets blocked any more.
     */
    public static String auditLine(String action, String ip, String username, String details) {
        // Sanitize newlines / quotes to avoid CRLF injection in the logs
        String safeAction = action == null ? "-" : action.replaceAll("[\\r\\n\\t]", " ");
        String safeIp = ip == null ? "-" : ip.replaceAll("[\\r\\n\\t\\s]", "");
        String safeUser = username == null || username.isEmpty() ? "-" : username.replaceAll("[\\r\\n\\t\"]", "_");
        String safeDetails = details == null ? "" : details.replaceAll("[\\r\\n\\t\"]", " ");
        String ts = java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString();
        return ts + " [" + safeAction + "] ip=" + safeIp + " user=" + safeUser
                + " details=\"" + safeDetails + "\"\n";
    }

    private static void writeAuditToFile(String action, String ip, String username, String details) {
        String path = getAuditLogPath();
        String line = auditLine(action, ip, username, details);

        java.nio.file.Path p = java.nio.file.Paths.get(path);
        try {
            // Create the directory if it does not exist (best effort)
            java.nio.file.Path parent = p.getParent();
            if (parent != null && !java.nio.file.Files.exists(parent)) {
                java.nio.file.Files.createDirectories(parent);
            }
            java.nio.file.Files.writeString(
                p,
                line,
                java.nio.charset.StandardCharsets.UTF_8,
                java.nio.file.StandardOpenOption.CREATE,
                java.nio.file.StandardOpenOption.APPEND
            );
        } catch (java.io.IOException e) {
            // Missing permissions, full disk, etc. -- silent, do not block
        }
    }

    private String getSessionUsername() {
        // This is a simplified version - ideally pass exchange as parameter
        return "system";
    }
}
