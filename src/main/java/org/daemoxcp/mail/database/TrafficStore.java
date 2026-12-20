package org.daemoxcp.mail.database;

import java.sql.*;
import java.util.logging.Level;
import java.util.ArrayList;
import java.util.List;

/**
 * What the mail traffic leaves in the database: the sending limits, the daily counts and Rspamd's training.
 *
 * <p>Split out of {@link MailDatabase} (CLASS-SPLIT.md, stage 4d). Made with it, which it holds in db; it holds this
 * in trafficStore.
 */
public final class TrafficStore {

    private final MailDatabase db;

    TrafficStore(MailDatabase db) {
        this.db = db;
    }

    public List<MailDatabase.RateLimit> getRateLimits() {
        List<MailDatabase.RateLimit> limits = new ArrayList<>();
        try (Statement stmt = db.getConnection().createStatement();
             ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_GET_RATE_LIMITS)) {
            while (rs.next()) {
                MailDatabase.RateLimit rl = new MailDatabase.RateLimit();
                rl.id = rs.getInt("id");
                rl.targetType = rs.getString("target_type");
                rl.targetId = rs.getObject("target_id") != null ? rs.getInt("target_id") : null;
                rl.targetName = rs.getString("target_name");
                rl.maxPerHour = rs.getInt("max_per_hour");
                rl.maxPerDay = rs.getInt("max_per_day");
                rl.maxRecipients = rs.getInt("max_recipients");
                rl.enabled = rs.getBoolean("enabled");
                rl.noLimit = rs.getBoolean("no_limit");
                limits.add(rl);
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "getRateLimits: the query failed", e);
        }
        return limits;
    }

    /**
     * Saves a sending limit, updating the row that already exists for the same target.
     *
     * The global limit has target_id 0 and not NULL: in MySQL's UNIQUE index (target_type, target_id)
     * two NULLs are not equal, and every save of the global limits added a row
     * instead of updating the one that was there. The global rows with NULL left from before are removed
     * in the same transaction.
     */
    public boolean saveRateLimit(String targetType, Integer targetId, int maxPerHour, int maxPerDay, int maxRecipients, boolean enabled) {
        return saveRateLimit(targetType, targetId, maxPerHour, maxPerDay, maxRecipients, enabled, false);
    }

    /**
     * The same, for a mailbox without any limit too (noLimit: maxPerHour is then the hourly count above which the
     * administrator is told, maxPerDay is not used).
     */
    public boolean saveRateLimit(String targetType, Integer targetId, int maxPerHour, int maxPerDay, int maxRecipients, boolean enabled,
                                 boolean noLimit) {
        boolean global = "global".equals(targetType);
        if (!global && targetId == null) return false;
        try (Connection c = db.ownConnection()) {
            c.setAutoCommit(false);
            try {
                try (PreparedStatement stmt = c.prepareStatement(SqlCatalog.MAIL_SAVE_RATE_LIMIT)) {
                    stmt.setString(1, targetType);
                    stmt.setInt(2, global ? 0 : targetId);
                    stmt.setInt(3, maxPerHour);
                    stmt.setInt(4, maxPerDay);
                    stmt.setInt(5, maxRecipients);
                    stmt.setBoolean(6, enabled);
                    stmt.setBoolean(7, noLimit && !global);
                    stmt.executeUpdate();
                }
                if (global) {
                    try (PreparedStatement stmt = c.prepareStatement(SqlCatalog.MAIL_SAVE_RATE_LIMIT_2)) {
                        stmt.executeUpdate();
                    }
                }
                c.commit();
                return true;
            } catch (SQLException e) {
                c.rollback();
                throw e;
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(java.util.logging.Level.WARNING, "Saving a rate limit failed", e);
            return false;
        }
    }

    public boolean deleteRateLimit(int limitId) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_RATE_LIMIT)) {
            stmt.setInt(1, limitId);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "deleteRateLimit: the query failed", e);
            return false;
        }
    }

    public List<MailDatabase.EmailStat> getEmailStatistics(int days) {
        List<MailDatabase.EmailStat> stats = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_EMAIL_STATISTICS)) {
            stmt.setInt(1, days);
            ResultSet rs = stmt.executeQuery();
            while (rs.next()) {
                MailDatabase.EmailStat stat = new MailDatabase.EmailStat();
                stat.statDate = rs.getDate("stat_date");
                stat.mailboxId = rs.getObject("mailbox_id") != null ? rs.getInt("mailbox_id") : null;
                stat.domainId = rs.getObject("domain_id") != null ? rs.getInt("domain_id") : null;
                stat.name = rs.getString("name");
                stat.sentCount = rs.getInt("sent_count");
                stat.receivedCount = rs.getInt("received_count");
                stat.spamCount = rs.getInt("spam_count");
                stat.virusCount = rs.getInt("virus_count");
                stat.bouncedCount = rs.getInt("bounced_count");
                stat.bytesSent = rs.getLong("bytes_sent");
                stat.bytesReceived = rs.getLong("bytes_received");
                stats.add(stat);
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "getEmailStatistics: the query failed", e);
        }
        return stats;
    }

    /**
     * Adds count messages and bytes to a day's statistic (sent, received, bounced, spam or virus) of a mailbox or a
     * domain, on the given day (UTC): that of the message read from Postfix's log (MailLogStats), not the one on which
     * it is counted. True if MySQL wrote it.
     */
    public boolean incrementEmailStatOn(java.time.LocalDate day, Integer mailboxId, Integer domainId, String statType, int count, long bytes) {
        String sql = switch (statType) {
            case "sent" -> SqlCatalog.MAIL_ADD_STAT_SENT_ON;
            case "received" -> SqlCatalog.MAIL_ADD_STAT_RECEIVED_ON;
            case "spam" -> SqlCatalog.MAIL_ADD_STAT_SPAM_ON;
            case "virus" -> SqlCatalog.MAIL_ADD_STAT_VIRUS_ON;
            case "bounced" -> SqlCatalog.MAIL_ADD_STAT_BOUNCED_ON;
            default -> null;
        };
        if (sql == null || day == null) return false;
        try (PreparedStatement stmt = db.getConnection().prepareStatement(sql)) {
            stmt.setDate(1, java.sql.Date.valueOf(day));
            if (mailboxId != null) stmt.setInt(2, mailboxId); else stmt.setNull(2, java.sql.Types.INTEGER);
            if (domainId != null) stmt.setInt(3, domainId); else stmt.setNull(3, java.sql.Types.INTEGER);
            stmt.setInt(4, count);
            stmt.setLong(5, bytes);
            stmt.setInt(6, count);
            stmt.setLong(7, bytes);
            stmt.executeUpdate();
            return true;
        } catch (SQLException e) {
            MailDatabase.LOGGER.warning("Failed to count a mail statistic: " + e.getMessage());
            return false;
        }
    }

    /** The counts before the given day: how many rows it removed. */
    public int deleteEmailStatsBefore(java.time.LocalDate day) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_STATS_BEFORE)) {
            stmt.setDate(1, java.sql.Date.valueOf(day));
            return stmt.executeUpdate();
        } catch (SQLException e) {
            MailDatabase.LOGGER.warning("Failed to remove old mail statistics: " + e.getMessage());
            return 0;
        }
    }

    // ========== RSPAMD TRAINING ==========

    /**
     * The messages Rspamd learned in one round from the users' own moves (SpamLearner), one row each, with no
     * administrator: the statistics page counts them.
     */
    public boolean logLearnedFromMoves(String trainedAs, int count) {
        if (count <= 0) return true;
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_LOG_RSPAMD_LEARNED)) {
            for (int i = 0; i < count; i++) {
                stmt.setString(1, "users-move");
                stmt.setString(2, trainedAs);
                stmt.addBatch();
            }
            stmt.executeBatch();
            return true;
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "logLearnedFromMoves: the query failed", e);
            return false;
        }
    }

    public int getTrainingCount(String trainedAs, int days) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_TRAINING_COUNT)) {
            stmt.setString(1, trainedAs);
            stmt.setInt(2, days);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                return rs.getInt(1);
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "getTrainingCount: the query failed", e);
        }
        return 0;
    }
}
