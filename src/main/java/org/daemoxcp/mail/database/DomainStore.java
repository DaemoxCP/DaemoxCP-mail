package org.daemoxcp.mail.database;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

/**
 * The mail domains: added, described, removed and read.
 *
 * <p>Split out of {@link MailDatabase} (CLASS-SPLIT.md, stage 4d). Made with it, which it holds in db; it holds this
 * in domainStore.
 */
public final class DomainStore {

    private final MailDatabase db;

    DomainStore(MailDatabase db) {
        this.db = db;
    }

    // ========== DOMAIN MANAGEMENT ==========

    public int addDomain(String domain, String description) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_ADD_DOMAIN, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setString(1, domain.toLowerCase());
            stmt.setString(2, description);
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

    public boolean deleteDomain(int domainId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_DOMAIN)) {
            stmt.setInt(1, domainId);
            return stmt.executeUpdate() > 0;
            // Postfix uses MySQL directly - no file sync needed
        }
    }

    public boolean updateDomainDescription(int domainId, String description) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_DOMAIN_DESCRIPTION)) {
            stmt.setString(1, description);
            stmt.setInt(2, domainId);
            return stmt.executeUpdate() > 0;
        }
    }

    public MailDatabase.Domain getDomain(int domainId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_DOMAIN)) {
            stmt.setInt(1, domainId);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                return db.mapDomain(rs);
            }
        }
        return null;
    }

    public MailDatabase.Domain getDomainByName(String domainName) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_DOMAIN_BY_NAME)) {
            stmt.setString(1, domainName.toLowerCase());
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                return db.mapDomain(rs);
            }
        }
        return null;
    }

    /** The names of the hosted domains, lowercase as they are in the database (autoconfig, MTA-STS: DomainCache). */
    public List<String> getDomainNames() throws SQLException {
        List<String> names = new ArrayList<>();
        try (Statement stmt = db.getConnection().createStatement();
             ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_GET_DOMAIN_NAMES)) {
            while (rs.next()) names.add(rs.getString(1));
        }
        return names;
    }

    public List<MailDatabase.Domain> getDomains() throws SQLException {
        List<MailDatabase.Domain> domains = new ArrayList<>();
        try (Statement stmt = db.getConnection().createStatement();
             ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_GET_DOMAINS)) {
            while (rs.next()) {
                MailDatabase.Domain d = db.mapDomain(rs);
                d.mailboxCount = rs.getInt("mailbox_count");
                d.aliasCount = rs.getInt("alias_count");
                domains.add(d);
            }
        }
        return domains;
    }
}
