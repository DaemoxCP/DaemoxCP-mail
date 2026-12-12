package org.daemoxcp.mail.database;

import java.lang.management.ManagementFactory;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.logging.Logger;

/**
 * The dates the panel itself wrote into MySQL before its sessions went to UTC ({@link CatalogGuard#utcSession},
 * 12/12/2026), put right once.
 *
 * <p>Until then the driver sent a date as UTC while the session was in MySQL's global zone (SYSTEM: the server's,
 * Europe/Rome): MySQL read 16:18 UTC as 16:18 in Rome and kept 15:18 UTC, an hour earlier than it was (two in
 * summer). Read back the same way they looked right, so nobody saw it; with the session in UTC they would show an
 * hour early. The dates MySQL wrote itself (DEFAULT CURRENT_TIMESTAMP, NOW()) were right in MySQL and wrong only in
 * the pages, and need nothing.
 *
 * <p>The columns the panel writes with a date of its own: the date of a mailbox's password copy and the dates of the
 * DKIM key rotation. Each is moved forward by MySQL's global zone on its own date (CONVERT_TZ knows the zone's
 * summer time), only if it is earlier than the start of this process: whatever this version writes is already right,
 * also a password copy the start writes before this runs. In one transaction with the mark in panel_settings, so it
 * happens once; a server with MySQL in UTC has nothing to move and gets only the mark.
 */
public final class UtcSession {

    private static final Logger LOGGER = Logger.getLogger(UtcSession.class.getName());

    /** In panel_settings: "1" once the dates of earlier versions are right (or there was nothing to move). */
    static final String DONE_KEY = "mysql_session_utc";

    /** One statement per column, each moving the dates before the given moment. */
    static final List<String> MOVES = List.of(
            SqlCatalog.UTC_SESSION_MOVE_PASSWORD_ENCRYPTED_AT,
            SqlCatalog.UTC_SESSION_MOVE_DKIM_ROTATION_STARTED_AT,
            SqlCatalog.UTC_SESSION_MOVE_DKIM_ROTATION_ACTIVATED_AT,
            SqlCatalog.UTC_SESSION_MOVE_DKIM_LAST_ROTATION_AT,
            SqlCatalog.UTC_SESSION_MOVE_DKIM_HISTORY_OCCURRED_AT);

    private UtcSession() {}

    /** What {@link #migrate} did: the dates moved, MySQL's global zone, and whether it had been done already. */
    record Result(int moved, String zone, boolean already) {}

    /**
     * At the root part's start, after the columns of later versions (MailDatabase.ensureColumnUpgrades). A line only
     * when dates moved; it never stops the start: if it fails, everything stays as it was and it is tried again at
     * the next start.
     */
    public static void atBoot(MailDatabase db) {
        if (db == null) return;
        Instant started = Instant.ofEpochMilli(ManagementFactory.getRuntimeMXBean().getStartTime());
        try {
            Result r = migrate(db.getConnection(), started);
            if (r.moved() > 0)
                LOGGER.info("[UtcSession] DONE: " + r.moved() + " dates the panel wrote before 12/12/2026 moved forward by MySQL's time zone ("
                        + r.zone() + "): MySQL's sessions of the panel are in UTC now, and those dates were written an hour early");
        } catch (Exception e) {
            LOGGER.warning("[UtcSession] the dates of earlier versions were not moved: " + e.getClass().getSimpleName()
                    + " (they stay as they are, it is tried again at the next start)");
        }
    }

    /**
     * True if MySQL's global zone is UTC all year: midnight UTC of 1 January and of 1 July read the same in it. A zone at
     * +00:00 only in winter (Europe/London, Europe/Lisbon) is not: its summer dates were written an hour early. Pure.
     */
    static boolean isUtc(String winter, String summer) {
        return winter != null && summer != null && winter.startsWith("2000-01-01 00:00:00") && summer.startsWith("2000-07-01 00:00:00");
    }

    /**
     * Moves the dates of earlier versions written before {@code before}, once. The connection must be in UTC
     * (CatalogGuard): otherwise nothing is touched.
     */
    static Result migrate(Connection c, Instant before) throws SQLException {
        try (PreparedStatement get = c.prepareStatement(SqlCatalog.MAIL_GET_SETTING)) {
            get.setString(1, DONE_KEY);
            try (ResultSet rs = get.executeQuery()) {
                if (rs.next() && "1".equals(rs.getString(1))) return new Result(0, "", true);
            }
        }
        String zone;
        boolean utcZone;
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery(SqlCatalog.UTC_SESSION_GLOBAL_ZONE)) {
            rs.next();
            zone = rs.getString(1);
            String winter = rs.getString(2), summer = rs.getString(3), session = rs.getString(4);
            if (!"+00:00".equals(session))
                throw new SQLException("the session is not in UTC (" + session + "): nothing moved");
            if (winter == null || summer == null)
                throw new SQLException("CONVERT_TZ does not know MySQL's global time zone (" + zone + "): nothing moved");
            utcZone = isUtc(winter, summer);
        }
        boolean autoCommit = c.getAutoCommit();
        c.setAutoCommit(false);
        try {
            int moved = 0;
            if (!utcZone) {
                Timestamp cutoff = Timestamp.from(before);
                for (String sql : MOVES)
                    try (PreparedStatement ps = c.prepareStatement(sql)) {
                        ps.setTimestamp(1, cutoff);
                        moved += ps.executeUpdate();
                    }
            }
            try (PreparedStatement set = c.prepareStatement(SqlCatalog.MAIL_SET_SETTING)) {
                set.setString(1, DONE_KEY);
                set.setString(2, "1");
                set.executeUpdate();
            }
            c.commit();
            return new Result(moved, zone, false);
        } catch (SQLException | RuntimeException e) {
            c.rollback();
            throw e;
        } finally {
            c.setAutoCommit(autoCommit);
        }
    }
}
