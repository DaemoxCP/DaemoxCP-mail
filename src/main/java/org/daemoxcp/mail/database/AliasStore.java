package org.daemoxcp.mail.database;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

/**
 * The aliases, and an address turned from alias into mailbox and back.
 *
 * <p>Split out of {@link MailDatabase} (CLASS-SPLIT.md, stage 4d). Made with it, which it holds in db; it holds this
 * in aliasStore.
 */
public final class AliasStore {

    private final MailDatabase db;

    AliasStore(MailDatabase db) {
        this.db = db;
    }

    // ========== ALIAS <-> MAILBOX ==========

    /**
     * An address that today is only an alias becomes a mailbox, in a transaction: for Postfix,
     * which reads the tables at every message, it goes from "alias" to "mailbox" without an instant in
     * between in which the address does not exist or counts both ways.
     *
     * @param keepForwards false: the rows with this source go away and the mail stays in the
     *                     mailbox; true: they stay, and an active "address -> itself" alias makes
     *                     a copy arrive in the mailbox too
     * @return the id of the new mailbox
     */
    public int transformAliasToMailbox(int domainId, String email, String password, String name, int quotaMb,
                                       boolean keepForwards) throws SQLException {
        try (Connection c = db.ownConnection()) {
            c.setAutoCommit(false);
            try {
                int id = db.insertMailbox(c, domainId, email, password, name, quotaMb, true);
                if (id <= 0) throw new SQLException("the mailbox was not created");
                if (keepForwards) {
                    try (PreparedStatement p = c.prepareStatement(SqlCatalog.MAIL_TRANSFORM_ALIAS_TO_MAILBOX)) {
                        p.setInt(1, domainId);
                        p.setString(2, email.toLowerCase());
                        p.setString(3, email.toLowerCase());
                        p.executeUpdate();
                    }
                } else {
                    try (PreparedStatement p = c.prepareStatement(SqlCatalog.MAIL_TRANSFORM_ALIAS_TO_MAILBOX_2)) {
                        p.setString(1, email.toLowerCase());
                        p.executeUpdate();
                    }
                }
                c.commit();
                return id;
            } catch (SQLException e) {
                c.rollback();
                throw e;
            }
        }
    }

    /**
     * A mailbox becomes an alias to the given destinations, in a transaction. Gone are the
     * mailbox (and with it, through the foreign keys, auto-reply, filters, forwards, webmail
     * tokens), its sending limit and the "itself -> itself" alias: without a mailbox it would lead
     * to an address that does not exist. The other aliases with this source stay. The mail already
     * arrived is not in the database: it stays on disk.
     */
    public void transformMailboxToAlias(int mailboxId, int domainId, String email, List<String> destinations) throws SQLException {
        String address = email.toLowerCase();
        try (Connection c = db.ownConnection()) {
            c.setAutoCommit(false);
            try {
                try (PreparedStatement p = c.prepareStatement(SqlCatalog.MAIL_TRANSFORM_ALIAS_TO_MAILBOX)) {
                    for (String d : destinations) {
                        p.setInt(1, domainId);
                        p.setString(2, address);
                        p.setString(3, d.toLowerCase());
                        p.executeUpdate();
                    }
                }
                try (PreparedStatement p = c.prepareStatement(SqlCatalog.MAIL_TRANSFORM_MAILBOX_TO_ALIAS)) {
                    p.setString(1, address);
                    p.setString(2, address);
                    p.executeUpdate();
                }
                try (PreparedStatement p = c.prepareStatement(SqlCatalog.MAIL_TRANSFORM_MAILBOX_TO_ALIAS_2)) {
                    p.setInt(1, mailboxId);
                    p.executeUpdate();
                }
                try (PreparedStatement p = c.prepareStatement(SqlCatalog.MAIL_TRANSFORM_MAILBOX_TO_ALIAS_3)) {
                    p.setInt(1, mailboxId);
                    p.setString(2, address);
                    if (p.executeUpdate() != 1) throw new SQLException("the mailbox no longer exists");
                }
                c.commit();
            } catch (SQLException e) {
                c.rollback();
                throw e;
            }
        }
    }

    /** The aliases with this source, active or not. */
    public List<MailDatabase.Alias> getAliasesBySource(String source) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_ALIASES_BY_SOURCE)) {
            stmt.setString(1, source.toLowerCase());
            return aliasWithDomain(stmt);
        }
    }

    /** The aliases that lead to this address, from any domain. */
    public List<MailDatabase.Alias> getAliasesByDestination(String destination) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_ALIASES_BY_DESTINATION)) {
            stmt.setString(1, destination.toLowerCase());
            return aliasWithDomain(stmt);
        }
    }

    private List<MailDatabase.Alias> aliasWithDomain(PreparedStatement stmt) throws SQLException {
        List<MailDatabase.Alias> aliases = new ArrayList<>();
        try (ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                MailDatabase.Alias a = mapAlias(rs);
                a.domainName = rs.getString("domain_name");
                aliases.add(a);
            }
        }
        return aliases;
    }

    // ========== ALIAS MANAGEMENT ==========

    public int addAlias(int domainId, String source, String destination) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_ADD_ALIAS, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setInt(1, domainId);
            stmt.setString(2, source.toLowerCase());
            stmt.setString(3, destination.toLowerCase());
            stmt.executeUpdate();
            ResultSet rs = stmt.getGeneratedKeys();
            if (rs.next()) {
                int newId = rs.getInt(1);
                // Postfix uses MySQL directly - no file sync needed
                return newId;
            }
        }
        return -1;
    }

    public boolean deleteAlias(int aliasId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_ALIAS)) {
            stmt.setInt(1, aliasId);
            return stmt.executeUpdate() > 0;
            // Postfix uses MySQL directly - no file sync needed
        }
    }

    /**
     * Changes the destination of an alias with a single UPDATE: no moment in which the source
     * is left without an alias, as would happen by deleting and recreating. A source ->
     * destination pair that already exists triggers the UNIQUE constraint (SQLIntegrityConstraintViolationException).
     */
    public boolean updateAliasDestination(int aliasId, String destination) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_ALIAS_DESTINATION)) {
            stmt.setString(1, destination.toLowerCase());
            stmt.setInt(2, aliasId);
            return stmt.executeUpdate() > 0;
        }
    }

    /** An alias by id, or null if there is none. */
    public MailDatabase.Alias getAliasById(int aliasId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_ALIAS_BY_ID)) {
            stmt.setInt(1, aliasId);
            try (ResultSet rs = stmt.executeQuery()) {
                return rs.next() ? mapAlias(rs) : null;
            }
        }
    }

    public boolean updateAliasStatus(int aliasId, boolean active) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_ALIAS_STATUS)) {
            stmt.setBoolean(1, active);
            stmt.setInt(2, aliasId);
            return stmt.executeUpdate() > 0;
            // Postfix uses MySQL directly - no file sync needed
        }
    }

    public List<MailDatabase.Alias> getAliases(int domainId) throws SQLException {
        List<MailDatabase.Alias> aliases = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_ALIASES)) {
            stmt.setInt(1, domainId);
            ResultSet rs = stmt.executeQuery();
            while (rs.next()) {
                aliases.add(mapAlias(rs));
            }
        }
        return aliases;
    }

    public List<MailDatabase.Alias> getAllAliases() throws SQLException {
        List<MailDatabase.Alias> aliases = new ArrayList<>();
        try (Statement stmt = db.getConnection().createStatement();
             ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_GET_ALL_ALIASES)) {
            while (rs.next()) {
                MailDatabase.Alias a = mapAlias(rs);
                a.domainName = rs.getString("domain_name");
                aliases.add(a);
            }
        }
        return aliases;
    }

    private MailDatabase.Alias mapAlias(ResultSet rs) throws SQLException {
        MailDatabase.Alias a = new MailDatabase.Alias();
        a.id = rs.getInt("id");
        a.domainId = rs.getInt("domain_id");
        a.source = rs.getString("source");
        a.destination = rs.getString("destination");
        a.active = rs.getBoolean("active");
        a.createdAt = rs.getTimestamp("created_at");
        return a;
    }
}
