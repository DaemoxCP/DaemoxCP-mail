package org.daemoxcp.mail.database;

import java.sql.*;
import java.util.logging.Level;

/**
 * The panel's tables: made at install, and the columns and tables a database of before lacks, added at every start.
 *
 * <p>Split out of {@link MailDatabase} (CLASS-SPLIT.md, stage 4d). Made with it, which it holds in db; it holds this
 * in schema.
 */
public final class MailSchema {

    private final MailDatabase db;

    MailSchema(MailDatabase db) {
        this.db = db;
    }

    /**
     * Create all tables for the mail panel
     */
    public void createSchema() throws SQLException {
        // ========== PANEL TABLES ==========

        // Admin users table
        // theme: 'auto' = follow browser, 'light' = always light, 'dark' = always dark

        // Settings table

        // Installed components

        // ========== MAIL TABLES ==========

        // Domains table

        // Cloudflare accounts table (one account = one token + informational label)

        // DKIM rotation history (audit log: every workflow event is recorded)

        // Mailboxes table (virtual users)
        // quota_mb: 0 = unlimited, >0 = limit in MB
        // receive_enabled: false = no-reply account (can only send, not receive)

        // Aliases table

        // Auto-login tokens for Roundcube SSO

        // Auto-responder (vacation messages)

        // Sieve filters

        // Forwarding rules

        // Rate limits

        // Email statistics

        // Rspamd training log


        // Passkeys (WebAuthn) for passwordless login

        try (Statement stmt = db.getConnection().createStatement()) {
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_2);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_3);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_4);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_5);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_6);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_7);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_8);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_9);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_10);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_11);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_12);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_13);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_14);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_15);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_16);
            stmt.execute(SqlCatalog.MAIL_CREATE_SCHEMA_17);
            createAuthTables(stmt);
        }
    }

    /**
     * The tables of passwordless access: the sessions and the one-time codes, one table per
     * flow (login via email, login from the console, email change, confirmation of
     * a sensitive operation). The codes hold only the HMAC fingerprint, never the code; of the session
     * there is only the SHA-256 fingerprint of the token. Dates in UTC, DATETIME columns.
     */
    private static void createAuthTables(Statement st) throws SQLException {
        st.execute(SqlCatalog.MAIL_CREATE_PANEL_SESSIONS);
        st.execute(SqlCatalog.MAIL_CREATE_LOGIN_CODE_EMAIL);
        st.execute(SqlCatalog.MAIL_CREATE_LOGIN_CODE_CONSOLE);
        st.execute(SqlCatalog.MAIL_CREATE_STEPUP_CODE);
        st.execute(SqlCatalog.MAIL_CREATE_EMAIL_CHANGE_CODE);
    }

    /**
     * From an installation with passwords to one without. It can be repeated: every step first checks
     * whether it is needed. On a connection of its own with the UTC time zone, because going from TIMESTAMP to DATETIME
     * converts with the session's time zone, and the dates must stay in UTC.
     *
     *  - away with password_hash, totp_secret, totp_enabled, backup_codes: no hash in the database;
     *  - encrypted email, blind index, user handle of the passkeys;
     *  - the passkeys know which user handle and which name (rpId) they belong to;
     *  - the access dates in DATETIME.
     */
    public void ensurePasswordlessSchema() throws SQLException {
        try (Connection c = db.ownConnection(); Statement st = c.createStatement()) {
            st.execute(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA);
            createAuthTables(st);
            // An ALTER takes no parameters: one fixed statement per column.
            String[][] old = {
                {"password_hash", SqlCatalog.MAIL_DROP_ADMIN_PASSWORD_HASH},
                {"totp_secret", SqlCatalog.MAIL_DROP_ADMIN_TOTP_SECRET},
                {"totp_enabled", SqlCatalog.MAIL_DROP_ADMIN_TOTP_ENABLED},
                {"backup_codes", SqlCatalog.MAIL_DROP_ADMIN_BACKUP_CODES}};
            for (String[] col : old) {
                if (columnType(c, "panel_admin", col[0]) != null) {
                    st.executeUpdate(col[1]);
                    MailDatabase.LOGGER.info("Removed panel_admin." + col[0]);
                }
            }
            if (columnType(c, "panel_admin", "email_enc") == null)
                st.executeUpdate(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA_2);
            if (columnType(c, "panel_admin", "email_index") == null)
                st.executeUpdate(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA_3);
            if (columnType(c, "panel_admin", "user_handle") == null)
                st.executeUpdate(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA_4);
            if ("timestamp".equals(columnType(c, "panel_admin", "created_at")))
                st.executeUpdate(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA_5);
            if ("timestamp".equals(columnType(c, "panel_admin", "last_login")))
                st.executeUpdate(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA_6);
            if (columnType(c, "admin_passkeys", "user_handle") == null)
                st.executeUpdate(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA_7);
            if (columnType(c, "admin_passkeys", "rp_id") == null)
                st.executeUpdate(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA_8);
            if ("timestamp".equals(columnType(c, "admin_passkeys", "created_at")))
                st.executeUpdate(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA_9);
            if ("timestamp".equals(columnType(c, "admin_passkeys", "last_used")))
                st.executeUpdate(SqlCatalog.MAIL_ENSURE_PASSWORDLESS_SCHEMA_10);
        }
    }

    /** The type of a column (lowercase, "datetime", "varchar"...) or null if the column does not exist. */
    private static String columnType(Connection c, String table, String column) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(SqlCatalog.MAIL_COLUMN_TYPE)) {
            ps.setString(1, table);
            ps.setString(2, column);
            try (ResultSet r = ps.executeQuery()) {
                return r.next() ? r.getString(1).toLowerCase(java.util.Locale.ROOT) : null;
            }
        }
    }

    /**
     * The columns and tables added by later versions, for earlier installations. The root calls them
     * at startup (SSLMailServer) and before preparing the web part's MySQL user (WebDbAccess), whose per-column
     * permissions want them already there. They do nothing if they are already there.
     */
    public void ensureColumnUpgrades() {
        ensureMailboxReceiveEnabledColumn();
        // The automatic emptying of Junk and Trash of every mailbox, off until it is asked for
        ensureMailboxCleanupColumns();
        // Mailbox password encryption for recovery from the panel
        ensureMailboxPasswordVaultColumns();
        ensureThemeColumn();
        // The language chosen by the administrator (for earlier installations)
        ensureLanguageColumn();
        ensureDkimRotationColumns();
        // Migrates the legacy Cloudflare token if present
        ensureCloudflareAccountsSchema();
        ensureDkimRotationHistoryTable();
        ensureStatisticsWithoutKeys();
        // The messages Rspamd learns from the users' moves are counted with no administrator
        ensureTrainingFromMoves();
        // A mailbox without any sending limit, the administrator's choice (20/12/2026)
        ensureRateLimitNoLimitColumn();
    }

    /**
     * rate_limits.no_limit, for earlier installations: a mailbox without any sending limit, chosen on the page with its
     * risk said. FALSE for every row already there: what applies to each mailbox does not change.
     */
    public void ensureRateLimitNoLimitColumn() {
        try (Connection c = db.ownConnection(); Statement st = c.createStatement()) {
            if (columnType(c, "rate_limits", "no_limit") == null) {
                st.executeUpdate(SqlCatalog.MAIL_ADD_RATE_LIMIT_NO_LIMIT);
                MailDatabase.LOGGER.info("Added the no_limit column to rate_limits: a mailbox may be left without a sending limit");
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "Cannot add the no_limit column to rate_limits", e);
        }
    }

    /**
     * rspamd_training.trained_by NULL: a message learned from a user's own move to or from Junk (SpamLearner) has no
     * administrator. Until 15/12/2026 the column was NOT NULL and only the API's manual training wrote it, which always
     * failed, so the statistics page's "Marked as spam" and "Marked as ham" stayed at 0.
     */
    public void ensureTrainingFromMoves() {
        try (Statement stmt = db.getConnection().createStatement(); ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_TRAINING_BY_NULLABLE)) {
            if (rs.next() && "NO".equalsIgnoreCase(rs.getString(1))) {
                try (Statement alter = db.getConnection().createStatement()) {
                    alter.executeUpdate(SqlCatalog.MAIL_ALLOW_TRAINING_FROM_MOVES);
                }
                MailDatabase.LOGGER.info("rspamd_training.trained_by may now be empty: the users' own moves are counted");
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "Cannot let rspamd_training.trained_by be empty", e);
        }
    }

    /**
     * The counts of a deleted mailbox or domain stay with their own number. In a table made by the panel, and not by the
     * installation, two foreign keys emptied it (ON DELETE SET NULL), and a row without a mailbox and a domain is the
     * whole server's: a deletion counted the same messages twice in the Statistics page.
     */
    public void ensureStatisticsWithoutKeys() {
        try (Statement stmt = db.getConnection().createStatement()) {
            java.util.Set<String> keys = new java.util.HashSet<>();
            try (ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_STATISTICS_KEYS)) {
                while (rs.next()) keys.add(rs.getString(1));
            }
            if (keys.contains("email_statistics_ibfk_1")) stmt.executeUpdate(SqlCatalog.MAIL_DROP_STATISTICS_KEY_1);
            if (keys.contains("email_statistics_ibfk_2")) stmt.executeUpdate(SqlCatalog.MAIL_DROP_STATISTICS_KEY_2);
            if (!keys.isEmpty()) MailDatabase.LOGGER.info("email_statistics: the counts of a deleted mailbox or domain stay its own (foreign keys removed)");
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "Cannot remove the foreign keys of email_statistics", e);
        }
    }

    /** The language column in panel_admin, for earlier installations (NULL: never chosen). */
    public void ensureLanguageColumn() {
        try (Statement stmt = db.getConnection().createStatement(); ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_ENSURE_LANGUAGE_COLUMN)) {
            if (rs.next() && rs.getInt(1) == 0) {
                try (Statement alter = db.getConnection().createStatement()) {
                    alter.executeUpdate(SqlCatalog.MAIL_ENSURE_LANGUAGE_COLUMN_2);
                }
                MailDatabase.LOGGER.info("Added language column to panel_admin");
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "Cannot add the language column", e);
        }
    }

    /**
     * Ensure DKIM rotation columns exist in domains table (for database migration).
     * Idempotently adds the fields dkim_pending_*, dkim_previous_*,
     * dkim_rotation_state, dkim_rotation_started_at, dkim_rotation_activated_at.
     */
    public void ensureDkimRotationColumns() {
        // Column name and its fixed statement: an ALTER takes no parameters.
        String[][] cols = {
            {"dkim_pending_selector", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_PENDING_SELECTOR},
            {"dkim_pending_private_key", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_PENDING_PRIVATE_KEY},
            {"dkim_pending_public_key", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_PENDING_PUBLIC_KEY},
            {"dkim_rotation_state", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_ROTATION_STATE},
            {"dkim_rotation_started_at", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_ROTATION_STARTED_AT},
            {"dkim_rotation_activated_at", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_ROTATION_ACTIVATED_AT},
            {"dkim_previous_selector", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_PREVIOUS_SELECTOR},
            {"dkim_previous_private_key", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_PREVIOUS_PRIVATE_KEY},
            {"dkim_previous_public_key", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_PREVIOUS_PUBLIC_KEY},
            // Cloudflare automation: zone + IDs of the TXT records, to delete them
            {"dkim_dns_zone_id", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_DNS_ZONE_ID},
            {"dkim_pending_dns_record_id", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_PENDING_DNS_RECORD_ID},
            {"dkim_previous_dns_record_id", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_PREVIOUS_DNS_RECORD_ID},
            // Scheduled rotation
            {"dkim_rotation_interval_days", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_ROTATION_INTERVAL_DAYS},
            {"dkim_last_rotation_at", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_LAST_ROTATION_AT},
            // Rotation mode (inherited by all the events of the chain)
            {"dkim_rotation_mode", SqlCatalog.MAIL_ADD_DOMAINS_DKIM_ROTATION_MODE}
        };
        try (Statement stmt = db.getConnection().createStatement()) {
            for (String[] col : cols) {
                if (columnType(db.getConnection(), "domains", col[0]) == null) {
                    stmt.executeUpdate(col[1]);
                    MailDatabase.LOGGER.info("Added " + col[0] + " column to domains table");
                }
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.warning("Error ensuring DKIM rotation columns: " + e.getMessage());
        }
    }

    /**
     * Ensure cloudflare_accounts table + domains.cloudflare_account_id column exist.
     * Also migrates the legacy token (panel_settings.cloudflare_api_token) by creating an
     * account `Main account` and linking it to all existing domains.
     */
    public void ensureCloudflareAccountsSchema() {
        try (Statement stmt = db.getConnection().createStatement()) {
            // 1) the cloudflare_accounts table
            stmt.execute(SqlCatalog.MAIL_ENSURE_CLOUDFLARE_ACCOUNTS_SCHEMA);

            // 2) column domains.cloudflare_account_id
            ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_ENSURE_CLOUDFLARE_ACCOUNTS_SCHEMA_2);
            if (rs.next() && rs.getInt(1) == 0) {
                stmt.executeUpdate(SqlCatalog.MAIL_ENSURE_CLOUDFLARE_ACCOUNTS_SCHEMA_3);
                MailDatabase.LOGGER.info("Added cloudflare_account_id column to domains table");
            }

            // 3) legacy token migration
            String legacyToken = db.getSetting("cloudflare_api_token", "");
            String legacyEnabled = db.getSetting("cloudflare_enabled", "0");
            if (!legacyToken.isEmpty() && "1".equals(legacyEnabled)) {
                // Check that there are no accounts yet: if the table is empty, import
                ResultSet cnt = stmt.executeQuery(SqlCatalog.MAIL_ENSURE_CLOUDFLARE_ACCOUNTS_SCHEMA_4);
                if (cnt.next() && cnt.getInt(1) == 0) {
                    try (PreparedStatement ins = db.getConnection().prepareStatement(SqlCatalog.MAIL_ENSURE_CLOUDFLARE_ACCOUNTS_SCHEMA_5,
                        Statement.RETURN_GENERATED_KEYS)) {
                        ins.setString(1, "Main account");
                        ins.setString(2, org.daemoxcp.mail.security.CloudflareTokens.seal(legacyToken));
                        ins.executeUpdate();
                        ResultSet gk = ins.getGeneratedKeys();
                        if (gk.next()) {
                            int newId = gk.getInt(1);
                            // Link all existing domains to this account (preserves the behaviour)
                            try (PreparedStatement upd = db.getConnection().prepareStatement(SqlCatalog.MAIL_ENSURE_CLOUDFLARE_ACCOUNTS_SCHEMA_6)) {
                                upd.setInt(1, newId);
                                int affected = upd.executeUpdate();
                                MailDatabase.LOGGER.info("Migrated legacy Cloudflare token to account '" + newId
                                    + "', assigned to " + affected + " domain(s)");
                            }
                        }
                    }
                    // Delete the legacy setting so it is no longer reused
                    db.deleteSetting("cloudflare_api_token");
                    db.deleteSetting("cloudflare_enabled");
                }
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.warning("Error ensuring cloudflare accounts schema: " + e.getMessage());
        }
    }

    /**
     * Ensure dkim_rotation_history table exists (idempotent).
     */
    public void ensureDkimRotationHistoryTable() {
        try (Statement stmt = db.getConnection().createStatement()) {
            stmt.execute(SqlCatalog.MAIL_ENSURE_DKIM_ROTATION_HISTORY_TABLE);
            // Migration: add triggered_by if the table already exists without that field
            ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_ENSURE_DKIM_ROTATION_HISTORY_TABLE_2);
            if (rs.next() && rs.getInt(1) == 0) {
                stmt.executeUpdate(SqlCatalog.MAIL_ENSURE_DKIM_ROTATION_HISTORY_TABLE_3);
                MailDatabase.LOGGER.info("Added triggered_by column to dkim_rotation_history table");
            }
            // Migration: add previous_selector if the table already exists without that field
            ResultSet rs2 = stmt.executeQuery(SqlCatalog.MAIL_ENSURE_DKIM_ROTATION_HISTORY_TABLE_4);
            if (rs2.next() && rs2.getInt(1) == 0) {
                stmt.executeUpdate(SqlCatalog.MAIL_ENSURE_DKIM_ROTATION_HISTORY_TABLE_5);
                stmt.executeUpdate(SqlCatalog.MAIL_ENSURE_DKIM_ROTATION_HISTORY_TABLE_6);
                MailDatabase.LOGGER.info("Added previous_selector column + index to dkim_rotation_history table");
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.warning("Error ensuring dkim_rotation_history table: " + e.getMessage());
        }
    }

    /**
     * Ensure theme column exists (for database migration)
     */
    public void ensureThemeColumn() {
        try (Statement stmt = db.getConnection().createStatement()) {
            ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_ENSURE_THEME_COLUMN);
            if (rs.next() && rs.getInt(1) == 0) {
                stmt.executeUpdate(SqlCatalog.MAIL_ENSURE_THEME_COLUMN_2);
                MailDatabase.LOGGER.info("Added theme column to panel_admin table");
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.warning("Error ensuring theme column: " + e.getMessage());
        }
    }

    /** The two columns of the automatic emptying, on earlier installations (0 = never). */
    public void ensureMailboxCleanupColumns() {
        String[][] cols = {
            {"junk_expunge_days", SqlCatalog.MAIL_ADD_MAILBOXES_JUNK_EXPUNGE_DAYS},
            {"trash_expunge_days", SqlCatalog.MAIL_ADD_MAILBOXES_TRASH_EXPUNGE_DAYS}
        };
        try (Statement stmt = db.getConnection().createStatement()) {
            for (String[] col : cols) {
                if (columnType(db.getConnection(), "mailboxes", col[0]) == null) {
                    stmt.executeUpdate(col[1]);
                    MailDatabase.LOGGER.info("Added the " + col[0] + " column to mailboxes (automatic emptying, off until asked)");
                }
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(Level.WARNING, "Cannot add the automatic emptying columns to mailboxes", e);
        }
    }

    /**
     * Ensure mailbox password vault columns exist (idempotent).
     * Adds password_encrypted (TEXT) + password_encrypted_at (TIMESTAMP).
     * New passwords created/updated from the UI will be encrypted and stored here.
     */
    public void ensureMailboxPasswordVaultColumns() {
        String[][] cols = {
            {"password_encrypted",     SqlCatalog.MAIL_ADD_MAILBOXES_PASSWORD_ENCRYPTED},
            {"password_encrypted_at",  SqlCatalog.MAIL_ADD_MAILBOXES_PASSWORD_ENCRYPTED_AT}
        };
        try (Statement stmt = db.getConnection().createStatement()) {
            for (String[] col : cols) {
                if (columnType(db.getConnection(), "mailboxes", col[0]) == null) {
                    stmt.executeUpdate(col[1]);
                    MailDatabase.LOGGER.info("Added " + col[0] + " column to mailboxes table");
                }
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.warning("Error ensuring mailbox password vault columns: " + e.getMessage());
        }
    }

    /**
     * Ensure receive_enabled column exists (for database migration)
     */
    public void ensureMailboxReceiveEnabledColumn() {
        try (Statement stmt = db.getConnection().createStatement()) {
            // Check if column exists
            ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_ENSURE_MAILBOX_RECEIVE_ENABLED_COLUMN);
            if (rs.next() && rs.getInt(1) == 0) {
                // Column doesn't exist, add it
                stmt.executeUpdate(SqlCatalog.MAIL_ENSURE_MAILBOX_RECEIVE_ENABLED_COLUMN_2);
                MailDatabase.LOGGER.info("Added receive_enabled column to mailboxes table");
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.warning("Error ensuring receive_enabled column: " + e.getMessage());
        }
    }
}
