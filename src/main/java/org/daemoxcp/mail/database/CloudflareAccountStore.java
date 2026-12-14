package org.daemoxcp.mail.database;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

/**
 * The Cloudflare accounts, their tokens sealed in the database, and the account of each domain.
 *
 * <p>Split out of {@link MailDatabase} (CLASS-SPLIT.md, stage 4d). Made with it, which it holds in db; it holds this
 * in cloudflareStore.
 */
public final class CloudflareAccountStore {

    private final MailDatabase db;

    CloudflareAccountStore(MailDatabase db) {
        this.db = db;
    }

    // ========== CLOUDFLARE ACCOUNTS MANAGEMENT ==========

    public int addCloudflareAccount(String label, String email, String apiToken) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_ADD_CLOUDFLARE_ACCOUNT, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setString(1, label);
            if (email == null || email.isEmpty()) stmt.setNull(2, Types.VARCHAR); else stmt.setString(2, email);
            // Encrypted: a Cloudflare token writes the DNS of all zones (CloudflareTokens)
            stmt.setString(3, org.daemoxcp.mail.security.CloudflareTokens.seal(apiToken));
            stmt.executeUpdate();
            try (ResultSet rs = stmt.getGeneratedKeys()) {
                if (rs.next()) return rs.getInt(1);
            }
        }
        return -1;
    }

    public boolean updateCloudflareAccount(int id, String label, String email) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_CLOUDFLARE_ACCOUNT)) {
            stmt.setString(1, label);
            if (email == null || email.isEmpty()) stmt.setNull(2, Types.VARCHAR); else stmt.setString(2, email);
            stmt.setInt(3, id);
            return stmt.executeUpdate() > 0;
        }
    }

    public boolean updateCloudflareAccountToken(int id, String newToken) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_CLOUDFLARE_ACCOUNT_TOKEN)) {
            stmt.setString(1, org.daemoxcp.mail.security.CloudflareTokens.seal(newToken));
            stmt.setInt(2, id);
            return stmt.executeUpdate() > 0;
        }
    }

    public boolean deleteCloudflareAccount(int id) throws SQLException {
        // First unlink the domains, then delete the account
        try (PreparedStatement upd = db.getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_CLOUDFLARE_ACCOUNT)) {
            upd.setInt(1, id);
            upd.executeUpdate();
        }
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_CLOUDFLARE_ACCOUNT_2)) {
            stmt.setInt(1, id);
            return stmt.executeUpdate() > 0;
        }
    }

    public MailDatabase.CloudflareAccount getCloudflareAccount(int id) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_CLOUDFLARE_ACCOUNT)) {
            stmt.setInt(1, id);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) return mapCloudflareAccount(rs);
            }
        }
        return null;
    }

    public List<MailDatabase.CloudflareAccount> listCloudflareAccounts() throws SQLException {
        List<MailDatabase.CloudflareAccount> result = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_LIST_CLOUDFLARE_ACCOUNTS);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) result.add(mapCloudflareAccount(rs));
        }
        return result;
    }

    /** Returns the CF account assigned to a domain, or null. */
    public MailDatabase.CloudflareAccount getCloudflareAccountForDomain(int domainId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_GET_CLOUDFLARE_ACCOUNT_FOR_DOMAIN)) {
            stmt.setInt(1, domainId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) return mapCloudflareAccount(rs);
            }
        }
        return null;
    }

    /** The tokens as they are in the database (id, value), for their migration: CloudflareTokens.ensureAtBoot. */
    public List<String[]> cloudflareStoredTokens() throws SQLException {
        List<String[]> out = new ArrayList<>();
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_LIST_CLOUDFLARE_STORED_TOKENS);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) out.add(new String[] {String.valueOf(rs.getInt("id")), rs.getString("api_token")});
        }
        return out;
    }

    /** The encrypted token in place of the clear-text one, only if the row still has that one: true if it wrote it. */
    public boolean replaceCloudflareStoredToken(int id, String before, String sealed) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_REPLACE_CLOUDFLARE_STORED_TOKEN)) {
            stmt.setString(1, sealed);
            stmt.setInt(2, id);
            stmt.setString(3, before);
            return stmt.executeUpdate() == 1;
        }
    }

    /** Assigns (or unassigns, by passing 0/-1) an account to a domain. */
    public boolean assignCloudflareAccountToDomain(int domainId, int accountId) throws SQLException {
        try (PreparedStatement stmt = db.getConnection().prepareStatement(SqlCatalog.MAIL_ASSIGN_CLOUDFLARE_ACCOUNT_TO_DOMAIN)) {
            if (accountId <= 0) stmt.setNull(1, Types.INTEGER);
            else                stmt.setInt(1, accountId);
            stmt.setInt(2, domainId);
            return stmt.executeUpdate() > 0;
        }
    }

    private MailDatabase.CloudflareAccount mapCloudflareAccount(ResultSet rs) throws SQLException {
        MailDatabase.CloudflareAccount a = new MailDatabase.CloudflareAccount();
        a.id = rs.getInt("id");
        a.label = rs.getString("label");
        a.email = rs.getString("email");
        a.apiToken = org.daemoxcp.mail.security.CloudflareTokens.open(a.id, rs.getString("api_token"));
        a.verifiedAt = rs.getTimestamp("verified_at");
        a.createdAt = rs.getTimestamp("created_at");
        return a;
    }
}
