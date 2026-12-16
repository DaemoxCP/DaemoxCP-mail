package org.daemoxcp.mail.database;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;

/**
 * A mailbox's rules: its automatic reply, its Sieve filters and its forwarding, read, written and removed. The
 * Sieve script the mail server runs is made from them (SieveGenerator).
 *
 * <p>Split out of {@link MailDatabase} (CLASS-SPLIT.md, stage 4p). Made with it, which it holds in db; it holds this
 * in mailRuleStore. The three reads are the {@link MailRules} SieveGenerator is given.
 */
public final class MailRuleStore implements MailRules {

    private final MailDatabase db;

    MailRuleStore(MailDatabase db) {
        this.db = db;
    }

    @Override
    public MailDatabase.AutoResponder getAutoResponder(int mailboxId) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_AUTO_RESPONDER)) {
            stmt.setInt(1, mailboxId);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                MailDatabase.AutoResponder ar = new MailDatabase.AutoResponder();
                ar.id = rs.getInt("id");
                ar.mailboxId = rs.getInt("mailbox_id");
                ar.email = rs.getString("email");
                ar.enabled = rs.getBoolean("enabled");
                ar.subject = rs.getString("subject");
                ar.body = rs.getString("body");
                ar.startDate = rs.getDate("start_date");
                ar.endDate = rs.getDate("end_date");
                ar.intervalHours = rs.getInt("interval_hours");
                return ar;
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "getAutoResponder: the query failed", e);
        }
        return null;
    }

    public boolean saveAutoResponder(int mailboxId, boolean enabled, String subject, String body,
                                     java.sql.Date startDate, java.sql.Date endDate, int intervalHours) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_SAVE_AUTO_RESPONDER)) {
            stmt.setInt(1, mailboxId);
            stmt.setBoolean(2, enabled);
            stmt.setString(3, subject);
            stmt.setString(4, body);
            stmt.setDate(5, startDate);
            stmt.setDate(6, endDate);
            stmt.setInt(7, intervalHours);
            // For UPDATE
            stmt.setBoolean(8, enabled);
            stmt.setString(9, subject);
            stmt.setString(10, body);
            stmt.setDate(11, startDate);
            stmt.setDate(12, endDate);
            stmt.setInt(13, intervalHours);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "saveAutoResponder: the query failed", e);
            return false;
        }
    }

    @Override
    public List<MailDatabase.SieveFilter> getSieveFilters(int mailboxId) {
        List<MailDatabase.SieveFilter> filters = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_SIEVE_FILTERS)) {
            stmt.setInt(1, mailboxId);
            ResultSet rs = stmt.executeQuery();
            while (rs.next()) {
                MailDatabase.SieveFilter f = new MailDatabase.SieveFilter();
                f.id = rs.getInt("id");
                f.mailboxId = rs.getInt("mailbox_id");
                f.email = rs.getString("email");
                f.name = rs.getString("name");
                f.priority = rs.getInt("priority");
                f.enabled = rs.getBoolean("enabled");
                f.conditions = rs.getString("conditions");
                f.actions = rs.getString("actions");
                filters.add(f);
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "getSieveFilters: the query failed", e);
        }
        return filters;
    }

    /** A single filter, with its mailbox; null if there is none (or the database does not answer). */
    public MailDatabase.SieveFilter getSieveFilter(int filterId) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_SIEVE_FILTER)) {
            stmt.setInt(1, filterId);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                MailDatabase.SieveFilter f = new MailDatabase.SieveFilter();
                f.id = rs.getInt("id");
                f.mailboxId = rs.getInt("mailbox_id");
                f.email = rs.getString("email");
                f.name = rs.getString("name");
                f.priority = rs.getInt("priority");
                f.enabled = rs.getBoolean("enabled");
                f.conditions = rs.getString("conditions");
                f.actions = rs.getString("actions");
                return f;
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "getSieveFilter: the query failed", e);
        }
        return null;
    }

    public boolean createSieveFilter(int mailboxId, String name, int priority, boolean enabled, String conditions, String actions) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_CREATE_SIEVE_FILTER)) {
            stmt.setInt(1, mailboxId);
            stmt.setString(2, name);
            stmt.setInt(3, priority);
            stmt.setBoolean(4, enabled);
            stmt.setString(5, conditions);
            stmt.setString(6, actions);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "createSieveFilter: the query failed", e);
            return false;
        }
    }

    public boolean updateSieveFilter(int filterId, String name, int priority, boolean enabled, String conditions, String actions) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_SIEVE_FILTER)) {
            stmt.setString(1, name);
            stmt.setInt(2, priority);
            stmt.setBoolean(3, enabled);
            stmt.setString(4, conditions);
            stmt.setString(5, actions);
            stmt.setInt(6, filterId);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "updateSieveFilter: the query failed", e);
            return false;
        }
    }

    public boolean deleteSieveFilter(int filterId) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_SIEVE_FILTER)) {
            stmt.setInt(1, filterId);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "deleteSieveFilter: the query failed", e);
            return false;
        }
    }

    @Override
    public List<MailDatabase.ForwardingRule> getForwardingRules(int mailboxId) {
        List<MailDatabase.ForwardingRule> rules = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_FORWARDING_RULES)) {
            stmt.setInt(1, mailboxId);
            ResultSet rs = stmt.executeQuery();
            while (rs.next()) {
                MailDatabase.ForwardingRule r = new MailDatabase.ForwardingRule();
                r.id = rs.getInt("id");
                r.mailboxId = rs.getInt("mailbox_id");
                r.email = rs.getString("email");
                r.destination = rs.getString("destination");
                r.keepCopy = rs.getBoolean("keep_copy");
                r.enabled = rs.getBoolean("enabled");
                rules.add(r);
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "getForwardingRules: the query failed", e);
        }
        return rules;
    }

    /** A single forward, with its mailbox; null if there is none (or the database does not answer). */
    public MailDatabase.ForwardingRule getForwardingRule(int ruleId) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_FORWARDING_RULE)) {
            stmt.setInt(1, ruleId);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                MailDatabase.ForwardingRule r = new MailDatabase.ForwardingRule();
                r.id = rs.getInt("id");
                r.mailboxId = rs.getInt("mailbox_id");
                r.email = rs.getString("email");
                r.destination = rs.getString("destination");
                r.keepCopy = rs.getBoolean("keep_copy");
                r.enabled = rs.getBoolean("enabled");
                return r;
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "getForwardingRule: the query failed", e);
        }
        return null;
    }

    public boolean createForwardingRule(int mailboxId, String destination, boolean keepCopy) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_CREATE_FORWARDING_RULE)) {
            stmt.setInt(1, mailboxId);
            stmt.setString(2, destination);
            stmt.setBoolean(3, keepCopy);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "createForwardingRule: the query failed", e);
            return false;
        }
    }

    public boolean updateForwardingRule(int ruleId, String destination, boolean keepCopy, boolean enabled) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_FORWARDING_RULE)) {
            stmt.setString(1, destination);
            stmt.setBoolean(2, keepCopy);
            stmt.setBoolean(3, enabled);
            stmt.setInt(4, ruleId);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "updateForwardingRule: the query failed", e);
            return false;
        }
    }

    public boolean deleteForwardingRule(int ruleId) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_FORWARDING_RULE)) {
            stmt.setInt(1, ruleId);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "deleteForwardingRule: the query failed", e);
            return false;
        }
    }
}
