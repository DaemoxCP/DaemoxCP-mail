package org.daemoxcp.mail.database;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

/**
 * The domains' DKIM keys: the active one, the pending one of a rotation with its DNS record, the rotation's
 * schedule and state, and its history.
 *
 * <p>Split out of {@link MailDatabase} (CLASS-SPLIT.md, stage 4d). Made with it, which it holds in db; it holds this
 * in dkimStore.
 */
public final class DkimStore {

    private final MailDatabase db;

    DkimStore(MailDatabase db) {
        this.db = db;
    }

    /**
     * Records an event of the DKIM rotation workflow.
     * @param triggeredBy "user" if started by clicking a button, "scheduler" if by the automatic timer,
     *                    null for events not explicitly started (checks, propagation, etc.)
     */
    public void logDkimRotationEvent(int domainId, String domain, String eventType,
                                      String selector, String mode, String triggeredBy,
                                      Integer cloudflareAccountId, String cloudflareAccountLabel,
                                      boolean success, String message) {
        logDkimRotationEvent(domainId, domain, eventType, selector, null, mode, triggeredBy,
                             cloudflareAccountId, cloudflareAccountLabel, success, message);
    }

    public void logDkimRotationEvent(int domainId, String domain, String eventType,
                                      String selector, String previousSelector,
                                      String mode, String triggeredBy,
                                      Integer cloudflareAccountId, String cloudflareAccountLabel,
                                      boolean success, String message) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_LOG_DKIM_ROTATION_EVENT)) {
            stmt.setInt(1, domainId);
            stmt.setString(2, domain == null ? "" : domain);
            stmt.setString(3, eventType);
            if (selector == null) stmt.setNull(4, Types.VARCHAR); else stmt.setString(4, selector);
            if (previousSelector == null) stmt.setNull(5, Types.VARCHAR); else stmt.setString(5, previousSelector);
            if (mode == null) stmt.setNull(6, Types.VARCHAR); else stmt.setString(6, mode);
            if (triggeredBy == null) stmt.setNull(7, Types.VARCHAR); else stmt.setString(7, triggeredBy);
            if (cloudflareAccountId == null) stmt.setNull(8, Types.INTEGER); else stmt.setInt(8, cloudflareAccountId);
            if (cloudflareAccountLabel == null) stmt.setNull(9, Types.VARCHAR); else stmt.setString(9, cloudflareAccountLabel);
            stmt.setBoolean(10, success);
            if (message == null) stmt.setNull(11, Types.LONGVARCHAR); else stmt.setString(11, message);
            stmt.setTimestamp(12, java.sql.Timestamp.from(java.time.Instant.now()));
            stmt.executeUpdate();
        } catch (SQLException e) {
            MailDatabase.LOGGER.warning("Failed to log DKIM rotation event: " + e.getMessage());
        }
    }

    /**
     * Finds the most recent deactivation timestamp of a selector for a domain.
     * A selector is considered "deactivated" at the moment of a key_activated event where
     * it appears as previous_selector (that is, when a new key replaced it).
     *
     * Returns null if the selector was never recorded as deactivated (probably
     * it had never been the active selector in the panel).
     */
    public Timestamp findSelectorDeactivationTime(int domainId, String selector) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_FIND_SELECTOR_DEACTIVATION_TIME)) {
            stmt.setInt(1, domainId);
            stmt.setString(2, selector);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) return rs.getTimestamp("occurred_at");
            }
        }
        return null;
    }

    /**
     * Every selector the domain's history names (made, activated, replaced, cancelled), lowercase: a new key never
     * takes one of them, whose record may still be in DNS with another key.
     */
    public java.util.Set<String> selectorsUsed(int domainId) throws SQLException {
        java.util.Set<String> out = new java.util.HashSet<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_DKIM_SELECTORS_USED)) {
            stmt.setInt(1, domainId);
            stmt.setInt(2, domainId);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) out.add(rs.getString(1).toLowerCase(java.util.Locale.ROOT));
            }
        }
        return out;
    }

    /**
     * History of DKIM rotation events for a domain, most recent first.
     */
    public List<MailDatabase.DkimRotationEvent> getDkimRotationHistory(int domainId, int limit) throws SQLException {
        List<MailDatabase.DkimRotationEvent> result = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_DKIM_ROTATION_HISTORY)) {
            stmt.setInt(1, domainId);
            stmt.setInt(2, Math.max(1, Math.min(500, limit)));
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    MailDatabase.DkimRotationEvent e = new MailDatabase.DkimRotationEvent();
                    e.id = rs.getInt("id");
                    e.domainId = rs.getInt("domain_id");
                    e.domain = rs.getString("domain");
                    e.eventType = rs.getString("event_type");
                    e.selector = rs.getString("selector");
                    try { e.previousSelector = rs.getString("previous_selector"); } catch (SQLException ignore) {}
                    e.mode = rs.getString("mode");
                    try { e.triggeredBy = rs.getString("triggered_by"); } catch (SQLException ignore) {}
                    int cfId = rs.getInt("cloudflare_account_id");
                    e.cloudflareAccountId = rs.wasNull() ? 0 : cfId;
                    e.cloudflareAccountLabel = rs.getString("cloudflare_account_label");
                    e.success = rs.getBoolean("success");
                    e.message = rs.getString("message");
                    e.occurredAt = rs.getTimestamp("occurred_at");
                    result.add(e);
                }
            }
        }
        return result;
    }

    public void setDkim(int domainId, String selector, String privateKey, String publicKey) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_SET_DKIM)) {
            stmt.setString(1, selector);
            stmt.setString(2, privateKey);
            stmt.setString(3, publicKey);
            stmt.setInt(4, domainId);
            stmt.executeUpdate();
        }
    }

    // ========== DKIM ROTATION ==========

    /**
     * Saves a "pending" DKIM key (new selector + keys) and sets the rotation state.
     * The initial state is usually "pending_dns" (the user must add the TXT in DNS).
     *
     * Only on a domain with no rotation in progress, checked inside the UPDATE (r16): false if one is already there,
     * and nothing is written. Until 15/12/2026 the check was a read before (DkimRotation.startRotation): the schedule
     * and a click at the same moment both passed it, and the second key took the first one's place.
     */
    public boolean setDkimPending(int domainId, String pendingSelector, String pendingPrivateKey,
                                String pendingPublicKey, String state, String rotationMode) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_SET_DKIM_PENDING)) {
            stmt.setString(1, pendingSelector);
            stmt.setString(2, pendingPrivateKey);
            stmt.setString(3, pendingPublicKey);
            stmt.setString(4, state);
            if (rotationMode == null) stmt.setNull(5, Types.VARCHAR); else stmt.setString(5, rotationMode);
            stmt.setTimestamp(6, java.sql.Timestamp.from(java.time.Instant.now()));
            stmt.setInt(7, domainId);
            return stmt.executeUpdate() == 1;
        }
    }

    /**
     * Updates only the rotation state (e.g. from "pending_dns" to "propagated").
     */
    public void setDkimRotationState(int domainId, String state) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_SET_DKIM_ROTATION_STATE)) {
            stmt.setString(1, state);
            stmt.setInt(2, domainId);
            stmt.executeUpdate();
        }
    }

    /**
     * Promotes the "pending" key to "active":
     *  - current (dkim_*) -> previous (dkim_previous_*)
     *  - pending (dkim_pending_*) -> current (dkim_*)
     *  - pending fields cleared
     *  - state -> "active_grace"
     *  - dkim_rotation_activated_at = NOW
     */
    public void promotePendingToActive(int domainId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_PROMOTE_PENDING_TO_ACTIVE)) {
            stmt.setTimestamp(1, java.sql.Timestamp.from(java.time.Instant.now()));
            stmt.setInt(2, domainId);
            stmt.executeUpdate();
        }
    }

    /**
     * Saves the Cloudflare metadata of the pending TXT record (zone + record id),
     * so we can delete it via API if the rotation is cancelled or completed.
     */
    public void setDkimPendingCloudflareIds(int domainId, String zoneId, String recordId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_SET_DKIM_PENDING_CLOUDFLARE_IDS)) {
            stmt.setString(1, zoneId);
            stmt.setString(2, recordId);
            stmt.setInt(3, domainId);
            stmt.executeUpdate();
        }
    }

    /**
     * Cancels a rotation in progress (deletes the pending key without promoting it).
     */
    public void clearDkimPending(int domainId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_CLEAR_DKIM_PENDING)) {
            stmt.setInt(1, domainId);
            stmt.executeUpdate();
        }
    }

    /**
     * Completes the rotation: removes the previous key and resets the rotation state.
     * After this call the user can remove the old _domainkey TXT record from DNS.
     */
    public void clearDkimPrevious(int domainId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_CLEAR_DKIM_PREVIOUS)) {
            stmt.setInt(1, domainId);
            stmt.executeUpdate();
        }
    }

    /**
     * Sets the scheduled rotation interval (in days). 0 = disabled.
     */
    public void setDkimRotationInterval(int domainId, int days) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_SET_DKIM_ROTATION_INTERVAL)) {
            stmt.setInt(1, Math.max(0, days));
            stmt.setInt(2, domainId);
            stmt.executeUpdate();
        }
    }

    /**
     * Updates the timestamp of the last rotation (called on key activation).
     * Uses Java Instant.now() (UTC, JVM clock) instead of MySQL CURRENT_TIMESTAMP to avoid
     * timezone ambiguity between MySQL session, JDBC and JVM.
     */
    public void markDkimRotationActivated(int domainId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_MARK_DKIM_ROTATION_ACTIVATED)) {
            stmt.setTimestamp(1, java.sql.Timestamp.from(java.time.Instant.now()));
            stmt.setInt(2, domainId);
            stmt.executeUpdate();
        }
    }

    /**
     * Clears the timestamp of the last rotation (NULL).
     * The UI will show it as "Never done".
     */
    public void clearDkimLastRotation(int domainId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_CLEAR_DKIM_LAST_ROTATION)) {
            stmt.setInt(1, domainId);
            stmt.executeUpdate();
        }
    }

    /**
     * Domains with scheduled rotation enabled (interval > 0).
     */
    public List<MailDatabase.Domain> getDomainsWithRotationSchedule() throws SQLException {
        List<MailDatabase.Domain> result = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_DOMAINS_WITH_ROTATION_SCHEDULE);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) result.add(db.mapDomain(rs));
        }
        return result;
    }

    /**
     * Returns all the domains with a DKIM rotation in progress
     * (state not null), for the background tasks.
     */
    public List<MailDatabase.Domain> getDomainsInRotation() throws SQLException {
        List<MailDatabase.Domain> result = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_DOMAINS_IN_ROTATION);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                result.add(db.mapDomain(rs));
            }
        }
        return result;
    }
}
