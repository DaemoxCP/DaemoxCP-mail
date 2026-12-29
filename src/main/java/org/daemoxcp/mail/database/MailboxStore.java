package org.daemoxcp.mail.database;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import org.mindrot.jbcrypt.BCrypt;

/**
 * The mailboxes: added, changed and removed, their password's hash and its copy in the vault, the automatic
 * emptying of their folders, and read.
 *
 * <p>Split out of {@link MailDatabase} (CLASS-SPLIT.md, stage 4d). Made with it, which it holds in db; it holds this
 * in mailboxStore.
 */
public final class MailboxStore {

    private final MailDatabase db;

    MailboxStore(MailDatabase db) {
        this.db = db;
    }

    // ========== MAILBOX MANAGEMENT ==========

    public int addMailbox(int domainId, String email, String password, String name, int quotaMb) throws SQLException {
        return addMailbox(domainId, email, password, name, quotaMb, true);
    }

    public int addMailbox(int domainId, String email, String password, String name, int quotaMb, boolean receiveEnabled) throws SQLException {
        return db.insertMailbox(db.getConnection(), domainId, email, password, name, quotaMb, receiveEnabled);
    }

    public boolean deleteMailbox(int mailboxId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_MAILBOX)) {
            stmt.setInt(1, mailboxId);
            return stmt.executeUpdate() > 0;
            // Postfix uses MySQL directly - no file sync needed
        }
    }

    public boolean updateMailboxPassword(int mailboxId, String newPassword) throws SQLException {
        // Bcrypt hash (compatible with Dovecot)
        String hashedPassword = BCrypt.hashpw(newPassword, BCrypt.gensalt(12));
        // Hash and copy change together: an old copy next to a new hash would show the wrong password
        String encryptedPassword = MailDatabase.vaultCopy(newPassword);

        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_MAILBOX_PASSWORD)) {
            stmt.setString(1, hashedPassword);
            stmt.setString(2, encryptedPassword);
            stmt.setTimestamp(3, MailDatabase.copyMadeAt(encryptedPassword));
            stmt.setInt(4, mailboxId);
            return stmt.executeUpdate() > 0;
        }
    }

    /**
     * The value of the password column is clear text: no bcrypt hash and no Dovecot {NAME}
     * scheme in front. It happened when the webmail wrote into the table by itself with
     * the default algorithm of Roundcube's password plugin ('clear').
     */
    static boolean isPlaintextPassword(String stored) {
        return stored != null && !stored.isEmpty() && MailDatabase.bcryptPart(stored) == null && !stored.startsWith("{");
    }

    /**
     * Is the given password the mailbox's password now? Compares with the bcrypt hash of the password
     * column (or, for a row left in clear text, compares in constant time). An unknown
     * scheme answers false: better to say "I don't know" than to show a wrong password.
     */
    public boolean mailboxPasswordMatches(int mailboxId, String plain) throws SQLException {
        if (plain == null) return false;
        String stored = null;
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_MAILBOX_PASSWORD_MATCHES)) {
            stmt.setInt(1, mailboxId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) stored = rs.getString(1);
            }
        }
        return passwordMatchesStored(stored, plain);
    }

    static boolean passwordMatchesStored(String stored, String plain) {
        if (stored == null || plain == null) return false;
        String bcrypt = MailDatabase.bcryptPart(stored);
        if (bcrypt != null) {
            try {
                return BCrypt.checkpw(plain, bcrypt);
            } catch (IllegalArgumentException e) {
                return false;
            }
        }
        if (isPlaintextPassword(stored)) {
            return java.security.MessageDigest.isEqual(stored.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    plain.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        return false;
    }

    /** The copies found to be of the password in use, by mailbox: the hash and the copy they were compared in. */
    private final java.util.Map<Integer, String> currentCopies = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * The vault's copy is there and is the password in use. bcrypt is slow on purpose, so each pair of hash and copy is
     * compared once: a new password changes both.
     */
    public boolean vaultCopyCurrent(int mailboxId) throws SQLException {
        String copy = getMailboxPasswordEncrypted(mailboxId), stored = null;
        if (copy == null || copy.isEmpty()) return false;
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_MAILBOX_PASSWORD_MATCHES)) {
            stmt.setInt(1, mailboxId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) stored = rs.getString(1);
            }
        }
        String pair = stored + "\n" + copy;
        if (pair.equals(currentCopies.get(mailboxId))) return true;
        try {
            if (!passwordMatchesStored(stored, org.daemoxcp.mail.security.PasswordVault.getInstance().decrypt(copy))) return false;
        } catch (RuntimeException e) {
            return false; // not readable (another key, a damaged copy): it is written again
        }
        currentCopies.put(mailboxId, pair);
        return true;
    }

    /**
     * The vault has a copy of a correct password but the mailbox does not (mailboxes from before the
     * vault): adds it, only if the password matches the current hash. It serves those who log in
     * from the webmail, which is the only moment the real password passes through the server.
     * Returns true if it wrote the copy.
     */
    public boolean fillMissingVaultCopy(int mailboxId, String plain) throws SQLException {
        String copy = MailDatabase.vaultCopy(plain);
        if (copy == null) return false; // no copies are kept on this server
        if (!mailboxPasswordMatches(mailboxId, plain)) return false;
        String current = getMailboxPasswordEncrypted(mailboxId);
        if (current != null && !current.isEmpty()) {
            try {
                if (plain.equals(org.daemoxcp.mail.security.PasswordVault.getInstance().decrypt(current))) return false;
            } catch (RuntimeException e) {
                // unreadable copy (key changed or blob damaged): it is rewritten
            }
        }
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_FILL_MISSING_VAULT_COPY)) {
            stmt.setString(1, copy);
            stmt.setTimestamp(2, MailDatabase.copyMadeAt(copy));
            stmt.setInt(3, mailboxId);
            return stmt.executeUpdate() > 0;
        }
    }

    /**
     * The rows with the password in clear text (see isPlaintextPassword): the bcrypt hash in place of the
     * text, and the copy in the vault where one is kept. Dovecot reads BLF-CRYPT: with clear text those mailboxes
     * could no longer log in. Returns how many rows it fixed; never the passwords in the log.
     */
    public int repairPlaintextMailboxPasswords() throws SQLException {
        java.util.List<Object[]> rows = new java.util.ArrayList<>();
        try (Statement stmt = db.getConnection().createStatement();
             ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_REPAIR_PLAINTEXT_MAILBOX_PASSWORDS)) {
            while (rs.next()) {
                String stored = rs.getString(2);
                if (isPlaintextPassword(stored)) rows.add(new Object[]{rs.getInt(1), stored});
            }
        }
        int repaired = 0;
        for (Object[] row : rows) {
            String plain = (String) row[1], copy = MailDatabase.vaultCopy(plain);
            try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_REPAIR_PLAINTEXT_MAILBOX_PASSWORDS_2)) {
                stmt.setString(1, BCrypt.hashpw(plain, BCrypt.gensalt(12)));
                stmt.setString(2, copy);
                stmt.setTimestamp(3, MailDatabase.copyMadeAt(copy));
                stmt.setInt(4, (Integer) row[0]);
                stmt.setString(5, plain);
                repaired += stmt.executeUpdate();
            }
        }
        return repaired;
    }

    /**
     * Retrieves the encrypted password of a mailbox (for the "reveal password" feature).
     * Returns null if there is none (a mailbox from before the vault, or a server where no copies are kept).
     */
    public String getMailboxPasswordEncrypted(int mailboxId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_MAILBOX_PASSWORD_ENCRYPTED)) {
            stmt.setInt(1, mailboxId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) return rs.getString("password_encrypted");
            }
        }
        return null;
    }

    /**
     * Returns true if the mailbox has a stored encrypted password.
     * Used by the UI to decide whether to show the "reveal" icon.
     */
    public boolean mailboxHasEncryptedPassword(int mailboxId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_MAILBOX_HAS_ENCRYPTED_PASSWORD)) {
            stmt.setInt(1, mailboxId);
            try (ResultSet rs = stmt.executeQuery()) {
                return rs.next();
            }
        }
    }

    /**
     * Variant with the encrypted blob: returns (id, encrypted_blob) for every mailbox with a vault.
     */
    public java.util.List<Object[]> listMailboxesWithEncryptedPasswordAndBlob() throws SQLException {
        java.util.List<Object[]> rows = new java.util.ArrayList<>();
        try (Statement stmt = db.getConnection().createStatement();
             ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_LIST_MAILBOXES_WITH_ENCRYPTED_PASSWORD_AND_BLOB)) {
            while (rs.next()) {
                rows.add(new Object[]{rs.getInt(1), rs.getString(2)});
            }
        }
        return rows;
    }

    /** Every copy deleted, for the choice of keeping none (PasswordCopies): how many mailboxes had one. */
    public int deletePasswordCopies() throws SQLException {
        currentCopies.clear();
        try (Statement stmt = db.getConnection().createStatement()) {
            return stmt.executeUpdate(SqlCatalog.MAIL_DELETE_PASSWORD_COPIES);
        }
    }

    /**
     * Updates ONLY the encrypted blob of a mailbox (used during the master key rotation,
     * where we do not regenerate bcrypt -- the password logically stays the same).
     */
    public void setMailboxEncryptedPasswordOnly(int mailboxId, String newEncryptedBlob) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_FILL_MISSING_VAULT_COPY)) {
            stmt.setString(1, newEncryptedBlob);
            stmt.setTimestamp(2, java.sql.Timestamp.from(java.time.Instant.now()));
            stmt.setInt(3, mailboxId);
            stmt.executeUpdate();
        }
    }

    /**
     * Full mailbox update - updates all editable fields
     * @param mailboxId The mailbox ID
     * @param name Display name
     * @param quotaMb Quota in MB (0 = unlimited)
     * @param active Account active status
     * @param receiveEnabled Can receive emails (false = no-reply)
     */
    public boolean updateMailbox(int mailboxId, String name, int quotaMb, boolean active, boolean receiveEnabled,
                                 int junkExpungeDays, int trashExpungeDays) throws SQLException {
        if (!MailDatabase.cleanupDaysAllowed(junkExpungeDays) || !MailDatabase.cleanupDaysAllowed(trashExpungeDays))
            throw new IllegalArgumentException("cleanup days not allowed");
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_MAILBOX)) {
            stmt.setString(1, name);
            stmt.setInt(2, quotaMb);
            stmt.setBoolean(3, active);
            stmt.setBoolean(4, receiveEnabled);
            stmt.setInt(5, junkExpungeDays);
            stmt.setInt(6, trashExpungeDays);
            stmt.setInt(7, mailboxId);
            return stmt.executeUpdate() > 0;
        }
    }

    /**
     * The webmail for its own mailbox (Roundcube's internal route, root only): the days for Junk and Trash.
     * False if the mailbox does not exist or is not active.
     */
    public boolean setMailboxCleanup(String email, int junkExpungeDays, int trashExpungeDays) throws SQLException {
        if (!MailDatabase.cleanupDaysAllowed(junkExpungeDays) || !MailDatabase.cleanupDaysAllowed(trashExpungeDays))
            throw new IllegalArgumentException("cleanup days not allowed");
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_MAILBOX_CLEANUP)) {
            stmt.setInt(1, junkExpungeDays);
            stmt.setInt(2, trashExpungeDays);
            stmt.setString(3, email.toLowerCase(java.util.Locale.ROOT));
            return stmt.executeUpdate() > 0;
        }
    }

    public MailDatabase.Mailbox getMailbox(int mailboxId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_MAILBOX)) {
            stmt.setInt(1, mailboxId);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                return mapMailbox(rs);
            }
        }
        return null;
    }

    public MailDatabase.Mailbox getMailboxByEmail(String email) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_MAILBOX_BY_EMAIL)) {
            stmt.setString(1, email.toLowerCase());
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                return mapMailbox(rs);
            }
        }
        return null;
    }

    public MailDatabase.Mailbox getMailboxById(int id) {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_MAILBOX)) {
            stmt.setInt(1, id);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                return mapMailbox(rs);
            }
        } catch (SQLException e) {
            MailDatabase.LOGGER.log(java.util.logging.Level.WARNING, "getMailboxById: the query failed", e);
        }
        return null;
    }

    public List<MailDatabase.Mailbox> getMailboxes(int domainId) throws SQLException {
        List<MailDatabase.Mailbox> mailboxes = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_MAILBOXES)) {
            stmt.setInt(1, domainId);
            ResultSet rs = stmt.executeQuery();
            while (rs.next()) {
                mailboxes.add(mapMailbox(rs));
            }
        }
        return mailboxes;
    }

    public List<MailDatabase.Mailbox> getAllMailboxes() throws SQLException {
        List<MailDatabase.Mailbox> mailboxes = new ArrayList<>();
        try (Statement stmt = db.getConnection().createStatement();
             ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_GET_ALL_MAILBOXES)) {
            while (rs.next()) {
                mailboxes.add(mapMailbox(rs));
            }
        }
        return mailboxes;
    }

    private MailDatabase.Mailbox mapMailbox(ResultSet rs) throws SQLException {
        MailDatabase.Mailbox m = new MailDatabase.Mailbox();
        m.id = rs.getInt("id");
        m.domainId = rs.getInt("domain_id");
        m.domainName = rs.getString("domain_name");
        m.email = rs.getString("email");
        m.name = rs.getString("name");
        m.quotaMb = rs.getInt("quota_mb");
        m.active = rs.getBoolean("active");
        m.createdAt = rs.getTimestamp("created_at");
        m.lastLogin = rs.getTimestamp("last_login");
        // receive_enabled field (default true if column doesn't exist yet)
        try {
            m.receiveEnabled = rs.getBoolean("receive_enabled");
        } catch (SQLException ignored) {
            m.receiveEnabled = true; // Default for old databases
        }
        // The automatic emptying: 0 = never, even when the columns are not there yet
        m.junkExpungeDays = MailDatabase.hasColumn(rs, "junk_expunge_days") ? rs.getInt("junk_expunge_days") : 0;
        m.trashExpungeDays = MailDatabase.hasColumn(rs, "trash_expunge_days") ? rs.getInt("trash_expunge_days") : 0;
        // Additional UI counts (may not be present in all queries)
        try {
            m.forwardingCount = rs.getInt("forwarding_count");
            m.filtersCount = rs.getInt("filters_count");
            m.autoresponderEnabled = rs.getBoolean("autoresponder_enabled");
        } catch (SQLException ignored) {
            // Fields not present in simpler queries
        }
        return m;
    }
}
