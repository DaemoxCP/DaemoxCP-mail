package org.daemoxcp.mail.database;

import org.mindrot.jbcrypt.BCrypt;

import java.sql.*;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.ArrayList;
import java.util.List;

/**
 * Unified MySQL database for Mail Panel
 * Handles both panel state (admin, settings, components) and mail data (domains, mailboxes, aliases)
 *
 * Database: daemoxcp_mail
 *
 * Tables:
 * - panel_admin: Admin user authentication
 * - panel_settings: Key-value settings
 * - installed_components: Installed mail stack components
 * - domains: Mail domains
 * - mailboxes: Virtual mailboxes
 * - aliases: Email aliases
 * - roundcube_tokens: the webmail's sign-in tokens of before, unused since 14/12/2026 (the install scripts still
 *   create it)
 */
public class MailDatabase {
    static final Logger LOGGER = Logger.getLogger(MailDatabase.class.getName());
    // The groups split out of this class (CLASS-SPLIT.md, stage 4d), each made with it
    public final DomainStore domainStore = new DomainStore(this);
    public final DkimStore dkimStore = new DkimStore(this);
    public final MailboxStore mailboxStore = new MailboxStore(this);
    public final AliasStore aliasStore = new AliasStore(this);
    public final CloudflareAccountStore cloudflareStore = new CloudflareAccountStore(this);
    public final TrafficStore trafficStore = new TrafficStore(this);
    public final MailSchema schema = new MailSchema(this);



    private Connection connection;
    private String host = "127.0.0.1";
    private int port = 3306;
    private String database = org.daemoxcp.mail.system.Product.ID;
    private String username = org.daemoxcp.mail.system.Product.ID;
    private String password;

    // Flag to track if database is available
    private boolean connected = false;

    public MailDatabase() {
        // Default constructor - password will be set later or read from config
    }

    public MailDatabase(String password) {
        this.password = password;
    }

    public void setCredentials(String username, String password) {
        this.username = username;
        this.password = password;
    }

    /**
     * Where to read the password again at every connection: the panel's, in the secrets file.
     *
     * <p>Without it, the panel reconnected with the password it had in memory since startup. A
     * full reinstallation from the menu changes the password of the panel's MySQL user (and
     * writes it in the secrets file when MySQL knows it, PendingDbPassword) and restarts MySQL: the
     * --web service running meanwhile lost the connection and retried forever with the
     * old one, "Access denied", until someone restarted it (finding 156).
     */
    public void setPasswordSource(java.util.function.Supplier<String> source) {
        this.passwordSource = source;
    }

    private java.util.function.Supplier<String> passwordSource;

    /**
     * The web part with its own MySQL user (WebDbAccess.WEB_USER): every statement becomes the call of its
     * procedure (CatalogGuard.openRoutines). The user can only call them: no creation of the database
     * when the connection starts, which the driver would do with createDatabaseIfNotExist.
     */
    private boolean routines;

    public void useRoutines(String user, java.util.function.Supplier<String> password) {
        this.routines = true;
        this.username = user;
        this.passwordSource = password;
        this.password = password.get();
    }

    /** True if the connection is the web part's procedure connection. */
    public boolean usesRoutines() {
        return routines;
    }

    /** The password for the next connection: the source's if it gives one, otherwise the last one. */
    private String currentPassword() {
        if (passwordSource != null) {
            try {
                String p = passwordSource.get();
                if (p != null && !p.isEmpty()) {
                    if (password != null && !password.isEmpty() && !p.equals(password))
                        LOGGER.info("The panel's MySQL password changed in the secrets file: connecting with the new one.");
                    password = p;
                }
            } catch (RuntimeException e) {
                LOGGER.warning("Cannot read the panel's MySQL password again, using the previous one: " + e.getMessage());
            }
        }
        return password;
    }

    public void setConnection(String host, int port, String database) {
        this.host = host;
        this.port = port;
        this.database = database;
    }

    public void setHost(String host) {
        this.host = host;
    }

    public void setPort(int port) {
        this.port = port;
    }

    public void setDatabase(String database) {
        this.database = database;
    }

    public boolean isConnected() {
        return connected;
    }

    /**
     * Try to connect to MySQL. Returns false if MySQL is not available.
     */
    public boolean connect() {
        boolean again = connection != null;
        try {
            connection = open();
            connected = true;
            if (again) LOGGER.info("Connected to MySQL again.");
            return true;
        } catch (SQLException e) {
            System.err.println(unavailableMessage(java.nio.file.Files.isExecutable(java.nio.file.Path.of(MYSQLD)), e.getMessage()));
            connected = false;
            return false;
        }
    }

    static final String MYSQLD = "/usr/local/libexec/mysqld";

    /**
     * What to say when MySQL does not answer. On a new server the installation starts before MySQL is there,
     * and "MySQL not available: Could not create connection... Giving up" looked like a fault to whoever
     * installed from the README (2026-11-20): if MySQL is not installed, it says so. A pure function, so it can
     * be tested.
     */
    public static String unavailableMessage(boolean installed, String detail) {
        return installed ? "MySQL not available: " + detail
                         : "MySQL is not installed yet: nothing to read from it (normal on a new server, before the installation)";
    }

    private String databaseUrl() {
        return String.format(
            "jdbc:mysql://%s:%d/%s?useSSL=true&requireSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&createDatabaseIfNotExist=true&autoReconnect=true",
            host, port, database
        );
    }

    /**
     * The panel's database for those who do not create it: the web part's user, and MySQL's root, which puts
     * procedures and permissions in it (WebDbAccess). The statements with no database written (GRANT ... ON *,
     * CREATE PROCEDURE) apply here.
     */
    public String existingDatabaseUrl() {
        return String.format(
            "jdbc:mysql://%s:%d/%s?useSSL=true&requireSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&autoReconnect=true",
            host, port, database
        );
    }

    private Connection open() throws SQLException {
        return routines ? CatalogGuard.openRoutines(existingDatabaseUrl(), username, currentPassword())
                : CatalogGuard.open(databaseUrl(), username, currentPassword());
    }

    /**
     * A connection all for whoever asks for it, who closes it. It is needed for transactions: the
     * shared connection is also used by the background jobs (report, DKIM, MTA-STS), and with
     * autocommit off their commands would end up inside someone else's transaction.
     */
    Connection ownConnection() throws SQLException {
        return open();
    }

    /**
     * Try to connect with root credentials to create database and user
     */
    public boolean connectAsRoot(String rootPassword) {
        try {
            String url = String.format(
                "jdbc:mysql://%s:%d/?useSSL=true&requireSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC",
                host, port
            );
            connection = CatalogGuard.open(url, "root", rootPassword);
            connected = true;
            return true;
        } catch (SQLException e) {
            System.err.println("Cannot connect as root: " + e.getMessage());
            connected = false;
            return false;
        }
    }

    /**
     * Create the daemoxcp_mail database and user (run as root)
     */
    public void createDatabaseAndUser(String panelPassword) throws SQLException {
        try (Statement stmt = getConnection().createStatement()) {
            // Create database
            stmt.execute(SqlCatalog.MAIL_CREATE_PANEL_DATABASE);

            // Create user: the password is a parameter, not a piece of the text
            createUser(SqlCatalog.MAIL_CREATE_PANEL_USER, panelPassword);
            stmt.execute(SqlCatalog.MAIL_GRANT_PANEL_USER);

            // Dovecot's database is this one: the second one, mailserver, with its user, no longer exists (2026-11-17:
            // MysqlRename moved its tables here on the servers installed before).

            stmt.execute(SqlCatalog.MAIL_FLUSH_PRIVILEGES);
        }

        // Store the password for later use
        this.password = panelPassword;
    }

    /**
     * CREATE USER with the password as a parameter. MySQL does not accept a placeholder in IDENTIFIED BY
     * when it prepares the statement itself; Connector/J however, unless asked otherwise, prepares on the
     * client side and puts the value in quotes with its own escaping, quotes and backslashes
     * included. Before, the password went into the text with only the quotes doubled.
     */
    private void createUser(String statement, String password) throws SQLException {
        try (PreparedStatement ps = getConnection().prepareStatement(statement)) {
            ps.setString(1, password);
            ps.execute();
        }
    }

    /**
     * All the tables the panel creates (createSchema and the migrations), plus those of old
     * versions (virtual_*): the reset deletes them, and no other table of the database. First the tables that
     * point to others with a foreign key, then those pointed to.
     */
    public static final List<String> PANEL_TABLES = List.of(
        "admin_passkeys", "rspamd_training", "panel_sessions",                // -> panel_admin
        "login_code_email", "login_code_console", "stepup_code", "email_change_code",
        "roundcube_tokens", "auto_responders", "sieve_filters", "forwarding_rules",
        "email_statistics",                                                   // -> mailboxes, domains
        "aliases", "mailboxes",                                               // -> domains
        "dkim_rotation_history", "domains", "cloudflare_accounts",
        "audit_log", "rate_limits", "panel_settings", "panel_role_permissions", "installed_components", "panel_admin",
        "virtual_aliases", "virtual_users", "virtual_domains"
    );

    /**
     * Empties the panel's database for the reset: deletes all its tables and returns only if
     * none is left. Returns those that were there.
     *
     * A single DROP with all the tables: MySQL removes together those linked by foreign keys without
     * turning off the checks, and on InnoDB the command is atomic, it deletes either all of them or none. The
     * old reset deleted them one at a time: those another one pointed to (mailboxes, domains,
     * panel_admin) remained, with their data, and admin_passkeys, cloudflare_accounts and
     * dkim_rotation_history were missing. On a connection all its own, because a DROP closes the transaction
     * of the connection it runs on.
     */
    public List<String> dropAllTables() throws SQLException {
        if (!connected) throw new SQLException("Not connected to MySQL: the reset did not start.");
        try (Connection c = ownConnection()) {
            List<String> before = panelTables(c);
            try (Statement st = c.createStatement()) {
                // A DROP takes no parameters: the list is fixed in the catalog, equal to PANEL_TABLES.
                st.executeUpdate(SqlCatalog.MAIL_DROP_PANEL_TABLES);
            } catch (SQLException e) {
                String present;
                try {
                    List<String> t = panelTables(c);
                    present = t.isEmpty() ? "none" : String.join(", ", t);
                } catch (SQLException lost) {
                    present = "unknown, MySQL does not answer";
                }
                throw new SQLException("Reset failed: " + e.getMessage()
                        + " Panel tables still present: " + present + ".", e);
            }
            List<String> remain = panelTables(c);
            if (!remain.isEmpty()) {
                throw new SQLException("Reset not complete: these tables remain: " + String.join(", ", remain) + ".");
            }
            return before;
        }
    }

    /** The panel's tables that are now in the connection's database. */
    private static List<String> panelTables(Connection c) throws SQLException {
        List<String> found = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement(SqlCatalog.MAIL_PANEL_TABLES);
             ResultSet r = ps.executeQuery()) {
            while (r.next()) {
                String name = r.getString(1);
                if (PANEL_TABLES.contains(name)) found.add(name);
            }
        }
        return found;
    }

    // ========== ADMIN ==========

    /**
     * Check if any admin exists
     */
    public boolean hasAdminUser() {
        try (Statement stmt = getConnection().createStatement();
             ResultSet rs = stmt.executeQuery(SqlCatalog.MAIL_HAS_ADMIN_USER)) {
            return rs.next();
        } catch (SQLException e) {
            return false;
        }
    }

    // ========== THEME MANAGEMENT ==========

    /**
     * Get admin theme preference
     * @return 'auto', 'light', or 'dark'
     */
    public String getAdminTheme(String username) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_GET_ADMIN_THEME)) {
            stmt.setString(1, username);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                String theme = rs.getString("theme");
                return (theme != null && !theme.isEmpty()) ? theme : "auto";
            }
        } catch (SQLException e) {
            LOGGER.warning("Error getting theme: " + e.getMessage());
        }
        return "auto";
    }

    /**
     * Set admin theme preference
     */
    public boolean setAdminTheme(String username, String theme) {
        // Validate theme value
        if (!theme.equals("auto") && !theme.equals("light") && !theme.equals("dark")) {
            theme = "auto";
        }
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_SET_ADMIN_THEME)) {
            stmt.setString(1, theme);
            stmt.setString(2, username);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.warning("Error setting theme: " + e.getMessage());
            return false;
        }
    }

    /**
     * The language chosen by the administrator (one of the panel's languages), or null if they never chose one: then
     * the browser's applies. It follows them on every browser, like the theme.
     */
    public String getAdminLanguage(String username) {
        if (username == null) return null;
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_GET_ADMIN_LANGUAGE)) {
            stmt.setString(1, username);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    String lang = rs.getString("language");
                    return lang != null && org.daemoxcp.mail.i18n.I18n.LANGUAGES.contains(lang) ? lang : null;
                }
            }
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "Cannot read the admin language", e);
        }
        return null;
    }

    /**
     * The console language (on-screen menu and commands): that of the first active administrator who has chosen one,
     * or null if nobody has. The console has no session: it speaks the language of whoever installed the panel.
     */
    public String getPanelLanguage() {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_GET_PANEL_LANGUAGE);
             ResultSet rs = stmt.executeQuery()) {
            if (rs.next()) {
                String lang = rs.getString("language");
                return lang != null && org.daemoxcp.mail.i18n.I18n.LANGUAGES.contains(lang) ? lang : null;
            }
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "Cannot read the panel language", e);
        }
        return null;
    }

    /** Saves the administrator's language: only one of the panel's languages (I18n.LANGUAGES). */
    public boolean setAdminLanguage(String username, String lang) {
        if (username == null || lang == null || !org.daemoxcp.mail.i18n.I18n.LANGUAGES.contains(lang)) return false;
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_SET_ADMIN_LANGUAGE)) {
            stmt.setString(1, lang);
            stmt.setString(2, username);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "Cannot save the admin language", e);
            return false;
        }
    }

    public static class DkimRotationEvent {
        public int id;
        public int domainId;
        public String domain;
        public String eventType;
        public String selector;
        public String previousSelector;  // set for key_activated (old selector that was replaced)
        public String mode;
        public String triggeredBy;   // "user" / "scheduler" / null
        public int cloudflareAccountId;
        public String cloudflareAccountLabel;
        public boolean success;
        public String message;
        public Timestamp occurredAt;
    }

    // ========== SETTINGS MANAGEMENT ==========

    public String getSetting(String key, String defaultValue) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_GET_SETTING)) {
            stmt.setString(1, key);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                return rs.getString("setting_value");
            }
        } catch (SQLException e) {
            // ignore
        }
        return defaultValue;
    }

    public void setSetting(String key, String value) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_SET_SETTING)) {
            stmt.setString(1, key);
            stmt.setString(2, value);
            stmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.warning("Failed to set setting: " + e.getMessage());
        }
    }

    public void deleteSetting(String key) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_SETTING)) {
            stmt.setString(1, key);
            stmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.warning("Failed to delete setting: " + e.getMessage());
        }
    }

    public static class CloudflareAccount {
        public int id;
        public String label;
        public String email;
        public String apiToken;
        public Timestamp verifiedAt;
        public Timestamp createdAt;
    }

    // ========== COMPONENT MANAGEMENT ==========

    public boolean isComponentInstalled(String componentName) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_IS_COMPONENT_INSTALLED)) {
            stmt.setString(1, componentName);
            ResultSet rs = stmt.executeQuery();
            return rs.next();
        } catch (SQLException e) {
            return false;
        }
    }

    public void markComponentInstalled(String componentName, String version) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_MARK_COMPONENT_INSTALLED)) {
            stmt.setString(1, componentName);
            stmt.setString(2, version);
            stmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.warning("Failed to mark component installed: " + e.getMessage());
        }
    }

    public void markComponentUninstalled(String componentName) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_MARK_COMPONENT_UNINSTALLED)) {
            stmt.setString(1, componentName);
            stmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.warning("Failed to mark component uninstalled: " + e.getMessage());
        }
    }

    Domain mapDomain(ResultSet rs) throws SQLException {
        Domain d = new Domain();
        d.id = rs.getInt("id");
        d.domain = rs.getString("domain");
        d.description = rs.getString("description");
        d.active = rs.getBoolean("active");
        d.createdAt = rs.getTimestamp("created_at");
        d.dkimSelector = rs.getString("dkim_selector");
        d.dkimPublicKey = rs.getString("dkim_public_key");
        // The private keys are there only for the root: the web part's procedures leave them in the database and
        // only say whether the key exists (has_dkim).
        boolean privateKeys = hasColumn(rs, "dkim_private_key");
        d.dkimPrivateKey = privateKeys ? rs.getString("dkim_private_key") : null;
        d.hasDkim = privateKeys ? d.dkimPrivateKey != null && !d.dkimPrivateKey.isEmpty() : rs.getBoolean("has_dkim");
        // Pending rotation
        d.dkimPendingSelector = rs.getString("dkim_pending_selector");
        d.dkimPendingPrivateKey = privateKeys ? rs.getString("dkim_pending_private_key") : null;
        d.dkimPendingPublicKey = rs.getString("dkim_pending_public_key");
        d.dkimRotationState = rs.getString("dkim_rotation_state");
        d.dkimRotationStartedAt = rs.getTimestamp("dkim_rotation_started_at");
        d.dkimRotationActivatedAt = rs.getTimestamp("dkim_rotation_activated_at");
        // Previous key (grace period)
        d.dkimPreviousSelector = rs.getString("dkim_previous_selector");
        d.dkimPreviousPrivateKey = privateKeys ? rs.getString("dkim_previous_private_key") : null;
        d.dkimPreviousPublicKey = rs.getString("dkim_previous_public_key");
        // Cloudflare automation (may not exist on a legacy DB if ensureDkimRotationColumns has not run yet)
        try { d.dkimDnsZoneId            = rs.getString("dkim_dns_zone_id"); } catch (SQLException ignore) {}
        try { d.dkimPendingDnsRecordId   = rs.getString("dkim_pending_dns_record_id"); } catch (SQLException ignore) {}
        try { d.dkimPreviousDnsRecordId  = rs.getString("dkim_previous_dns_record_id"); } catch (SQLException ignore) {}
        try {
            int cfId = rs.getInt("cloudflare_account_id");
            d.cloudflareAccountId = rs.wasNull() ? 0 : cfId;
        } catch (SQLException ignore) {}
        try { d.dkimRotationIntervalDays = rs.getInt("dkim_rotation_interval_days"); } catch (SQLException ignore) {}
        try { d.dkimLastRotationAt       = rs.getTimestamp("dkim_last_rotation_at"); } catch (SQLException ignore) {}
        try { d.dkimRotationMode         = rs.getString("dkim_rotation_mode"); } catch (SQLException ignore) {}
        return d;
    }

    /** The INSERT of a mailbox on the given connection: on its own, or inside a transaction. */
    int insertMailbox(Connection c, int domainId, String email, String password, String name, int quotaMb, boolean receiveEnabled) throws SQLException {
        // Hash password with bcrypt (compatible with Dovecot)
        String hashedPassword = BCrypt.hashpw(password, BCrypt.gensalt(12));
        // The encrypted copy the panel shows when needed: without it, the mailbox is not created
        String encryptedPassword = vaultCopy(password);

        try (PreparedStatement stmt = c.prepareStatement(SqlCatalog.MAIL_INSERT_MAILBOX, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setInt(1, domainId);
            stmt.setString(2, email.toLowerCase());
            stmt.setString(3, hashedPassword);
            stmt.setString(4, encryptedPassword);
            stmt.setTimestamp(5, java.sql.Timestamp.from(java.time.Instant.now()));
            stmt.setString(6, name);
            stmt.setInt(7, quotaMb);
            stmt.setBoolean(8, receiveEnabled);
            stmt.executeUpdate();
            ResultSet rs = stmt.getGeneratedKeys();
            if (rs.next()) {
                int newId = rs.getInt(1);
                return newId;
            }
        }
        return -1;
    }

    /**
     * The encrypted copy (vault) of a mailbox password. Mailbox passwords must
     * always be viewable again from the panel: if the vault does not encrypt, the password is not saved at all,
     * instead of saving the hash alone and finding out later that the copy is missing.
     */
    static String vaultCopy(String password) throws SQLException {
        try {
            return org.daemoxcp.mail.security.PasswordVault.getInstance().encrypt(password);
        } catch (RuntimeException e) {
            throw new SQLException("Mailbox password not saved: the password vault could not encrypt it", e);
        }
    }

    /**
     * A bcrypt hash as written by the panel ($2a$) and by doveadm pw ($2y$, $2b$, also with {BLF-CRYPT} in front).
     * Public because DovecotMasterUser needs it too, for the master user's hash in master-users.
     */
    public static String bcryptPart(String stored) {
        if (stored == null) return null;
        String s = stored;
        if (s.startsWith("{BLF-CRYPT}")) s = s.substring("{BLF-CRYPT}".length());
        else if (s.startsWith("{BLF}")) s = s.substring("{BLF}".length());
        if (s.length() == 60 && (s.startsWith("$2a$") || s.startsWith("$2b$") || s.startsWith("$2y$"))) {
            return "$2a$" + s.substring(4);     // jBCrypt 0.4 knows only $2a$: for passwords up to 72 bytes they are the same algorithm
        }
        return null;
    }

    /**
     * The days that can be chosen for the automatic emptying of Junk and Trash: 0 = never (the default,
     * it is turned on only on request). The same list for the panel and for the webmail (plugin daemoxcp_mail_cleanup).
     */
    public static final java.util.List<Integer> CLEANUP_DAYS = java.util.List.of(0, 7, 14, 30, 60, 90);

    public static boolean cleanupDaysAllowed(int days) {
        return CLEANUP_DAYS.contains(days);
    }

    /** Does the result have this column? */
    static boolean hasColumn(ResultSet rs, String name) throws SQLException {
        java.sql.ResultSetMetaData md = rs.getMetaData();
        for (int i = 1; i <= md.getColumnCount(); i++) {
            if (name.equalsIgnoreCase(md.getColumnLabel(i))) return true;
        }
        return false;
    }

    // ========== STATISTICS ==========

    /** The active domains, or null when the database did not answer ({@link #getCount}). */
    public Integer getDomainCount() {
        return getCount(SqlCatalog.MAIL_COUNT_ACTIVE_DOMAINS);
    }

    /** The active mailboxes, or null when the database did not answer ({@link #getCount}). */
    public Integer getMailboxCount() {
        return getCount(SqlCatalog.MAIL_COUNT_ACTIVE_MAILBOXES);
    }

    /** The active aliases, or null when the database did not answer ({@link #getCount}). */
    public Integer getAliasCount() {
        return getCount(SqlCatalog.MAIL_COUNT_ACTIVE_ALIASES);
    }

    /**
     * A count, or null when the database did not answer: the pages show "-", never a 0 in its place. Until 16/12/2026
     * an error gave 0, and the home page said "0 mailboxes" while MySQL was down; with no connection at all
     * (getConnection() null, MySQL refusing it) it was a NullPointerException.
     */
    private Integer getCount(String sql) {
        Connection c = getConnection();
        if (c == null) return null;
        try (Statement stmt = c.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            if (rs.next()) return rs.getInt(1);
        } catch (SQLException e) {
            LOGGER.warning("a count was not read: " + e.getClass().getSimpleName()
                    + " (SQL state " + e.getSQLState() + ")");
        }
        return null;
    }

    /** The version of the MySQL server the panel is connected to now (SELECT VERSION()), or null. */
    public String serverVersion() {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_SERVER_VERSION);
             ResultSet rs = stmt.executeQuery()) {
            return rs.next() ? rs.getString(1) : null;
        } catch (Exception e) {
            return null;
        }
    }

    // ========== UTILITY ==========

    public void close() {
        try {
            if (connection != null && !connection.isClosed()) {
                connection.close();
            }
        } catch (SQLException e) {
            // ignore
        }
        connected = false;
    }

    public Connection getConnection() {
        // Check if connection is still valid, reconnect if needed
        try {
            if (connection == null || connection.isClosed() || !connection.isValid(5)) {
                LOGGER.warning("Connection lost, attempting to reconnect...");
                connect();
            }
        } catch (SQLException e) {
            LOGGER.warning("Error checking connection validity: " + e.getMessage());
            connect();
        }
        return connection;
    }

    // ========== MODEL CLASSES ==========

    public static class Domain {
        public int id;
        public String domain;
        public String description;
        public boolean active;
        public Timestamp createdAt;
        public int mailboxCount;
        public int aliasCount;
        public String dkimSelector;
        public String dkimPrivateKey;
        public String dkimPublicKey;
        public boolean hasDkim;
        // DKIM rotation - pending key (waiting for DNS propagation)
        public String dkimPendingSelector;
        public String dkimPendingPrivateKey;
        public String dkimPendingPublicKey;
        // Rotation state: null (none), "pending_dns", "propagated", "active_grace"
        public String dkimRotationState;
        public Timestamp dkimRotationStartedAt;
        public Timestamp dkimRotationActivatedAt;
        // Old key kept during the grace period
        public String dkimPreviousSelector;
        public String dkimPreviousPrivateKey;
        public String dkimPreviousPublicKey;
        // Cloudflare automation
        public String dkimDnsZoneId;
        public String dkimPendingDnsRecordId;
        public String dkimPreviousDnsRecordId;
        // Assigned Cloudflare account (0 = none / manual)
        public int cloudflareAccountId;
        // Scheduled rotation (0 = disabled)
        public int dkimRotationIntervalDays;
        public Timestamp dkimLastRotationAt;
        // Current rotation mode (inherited from events of the chain)
        public String dkimRotationMode;
    }

    public static class Mailbox {
        public int id;
        public int domainId;
        public String domainName;
        public String email;
        public String name;
        public int quotaMb;  // 0 = unlimited
        public boolean active;
        public boolean receiveEnabled;  // false = no-reply (send only)
        public int junkExpungeDays;     // after how many days Dovecot empties Junk; 0 = never
        public int trashExpungeDays;    // after how many days Dovecot empties Trash; 0 = never
        public Timestamp createdAt;
        public Timestamp lastLogin;
        // Additional counts for UI display
        public boolean autoresponderEnabled;
        public int forwardingCount;
        public int filtersCount;
    }

    public static class Alias {
        public int id;
        public int domainId;
        public String domainName;
        public String source;
        public String destination;
        public boolean active;
        public Timestamp createdAt;
    }

    // ========== AUTO-RESPONDER ==========

    public static class AutoResponder {
        public int id;
        public int mailboxId;
        public String email;
        public boolean enabled;
        public String subject;
        public String body;
        public java.sql.Date startDate;
        public java.sql.Date endDate;
        public int intervalHours;
    }

    public AutoResponder getAutoResponder(int mailboxId) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_GET_AUTO_RESPONDER)) {
            stmt.setInt(1, mailboxId);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                AutoResponder ar = new AutoResponder();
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
            LOGGER.log(Level.WARNING, "getAutoResponder: the query failed", e);
        }
        return null;
    }

    public boolean saveAutoResponder(int mailboxId, boolean enabled, String subject, String body,
                                     java.sql.Date startDate, java.sql.Date endDate, int intervalHours) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_SAVE_AUTO_RESPONDER)) {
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
            LOGGER.log(Level.WARNING, "saveAutoResponder: the query failed", e);
            return false;
        }
    }

    // ========== SIEVE FILTERS ==========

    public static class SieveFilter {
        public int id;
        public int mailboxId;
        public String email;
        public String name;
        public int priority;
        public boolean enabled;
        public String conditions; // JSON
        public String actions; // JSON
    }

    public List<SieveFilter> getSieveFilters(int mailboxId) {
        List<SieveFilter> filters = new ArrayList<>();
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_GET_SIEVE_FILTERS)) {
            stmt.setInt(1, mailboxId);
            ResultSet rs = stmt.executeQuery();
            while (rs.next()) {
                SieveFilter f = new SieveFilter();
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
            LOGGER.log(Level.WARNING, "getSieveFilters: the query failed", e);
        }
        return filters;
    }

    /** A single filter, with its mailbox; null if there is none (or the database does not answer). */
    public SieveFilter getSieveFilter(int filterId) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_GET_SIEVE_FILTER)) {
            stmt.setInt(1, filterId);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                SieveFilter f = new SieveFilter();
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
            LOGGER.log(Level.WARNING, "getSieveFilter: the query failed", e);
        }
        return null;
    }

    public boolean createSieveFilter(int mailboxId, String name, int priority, boolean enabled, String conditions, String actions) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_CREATE_SIEVE_FILTER)) {
            stmt.setInt(1, mailboxId);
            stmt.setString(2, name);
            stmt.setInt(3, priority);
            stmt.setBoolean(4, enabled);
            stmt.setString(5, conditions);
            stmt.setString(6, actions);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "createSieveFilter: the query failed", e);
            return false;
        }
    }

    public boolean updateSieveFilter(int filterId, String name, int priority, boolean enabled, String conditions, String actions) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_SIEVE_FILTER)) {
            stmt.setString(1, name);
            stmt.setInt(2, priority);
            stmt.setBoolean(3, enabled);
            stmt.setString(4, conditions);
            stmt.setString(5, actions);
            stmt.setInt(6, filterId);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "updateSieveFilter: the query failed", e);
            return false;
        }
    }

    public boolean deleteSieveFilter(int filterId) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_SIEVE_FILTER)) {
            stmt.setInt(1, filterId);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "deleteSieveFilter: the query failed", e);
            return false;
        }
    }

    // ========== FORWARDING RULES ==========

    public static class ForwardingRule {
        public int id;
        public int mailboxId;
        public String email;
        public String destination;
        public boolean keepCopy;
        public boolean enabled;
    }

    public List<ForwardingRule> getForwardingRules(int mailboxId) {
        List<ForwardingRule> rules = new ArrayList<>();
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_GET_FORWARDING_RULES)) {
            stmt.setInt(1, mailboxId);
            ResultSet rs = stmt.executeQuery();
            while (rs.next()) {
                ForwardingRule r = new ForwardingRule();
                r.id = rs.getInt("id");
                r.mailboxId = rs.getInt("mailbox_id");
                r.email = rs.getString("email");
                r.destination = rs.getString("destination");
                r.keepCopy = rs.getBoolean("keep_copy");
                r.enabled = rs.getBoolean("enabled");
                rules.add(r);
            }
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "getForwardingRules: the query failed", e);
        }
        return rules;
    }

    /** A single forward, with its mailbox; null if there is none (or the database does not answer). */
    public ForwardingRule getForwardingRule(int ruleId) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_GET_FORWARDING_RULE)) {
            stmt.setInt(1, ruleId);
            ResultSet rs = stmt.executeQuery();
            if (rs.next()) {
                ForwardingRule r = new ForwardingRule();
                r.id = rs.getInt("id");
                r.mailboxId = rs.getInt("mailbox_id");
                r.email = rs.getString("email");
                r.destination = rs.getString("destination");
                r.keepCopy = rs.getBoolean("keep_copy");
                r.enabled = rs.getBoolean("enabled");
                return r;
            }
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "getForwardingRule: the query failed", e);
        }
        return null;
    }

    public boolean createForwardingRule(int mailboxId, String destination, boolean keepCopy) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_CREATE_FORWARDING_RULE)) {
            stmt.setInt(1, mailboxId);
            stmt.setString(2, destination);
            stmt.setBoolean(3, keepCopy);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "createForwardingRule: the query failed", e);
            return false;
        }
    }

    public boolean updateForwardingRule(int ruleId, String destination, boolean keepCopy, boolean enabled) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_UPDATE_FORWARDING_RULE)) {
            stmt.setString(1, destination);
            stmt.setBoolean(2, keepCopy);
            stmt.setBoolean(3, enabled);
            stmt.setInt(4, ruleId);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "updateForwardingRule: the query failed", e);
            return false;
        }
    }

    public boolean deleteForwardingRule(int ruleId) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_DELETE_FORWARDING_RULE)) {
            stmt.setInt(1, ruleId);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "deleteForwardingRule: the query failed", e);
            return false;
        }
    }

    // ========== RATE LIMITS ==========

    public static class RateLimit {
        public int id;
        public String targetType;
        public Integer targetId;
        public String targetName;
        public int maxPerHour;
        public int maxPerDay;
        public int maxRecipients;
        public boolean enabled;
    }

    // ========== EMAIL STATISTICS ==========

    public static class EmailStat {
        public java.sql.Date statDate;
        public Integer mailboxId;
        public Integer domainId;
        public String name;
        public int sentCount;
        public int receivedCount;
        public int spamCount;
        public int virusCount;
        public int bouncedCount;
        public long bytesSent;
        public long bytesReceived;
    }

    // ========== AUDIT LOGGING ==========

    /**
     * Log an audit event for security tracking
     * @param action The action type (LOGIN_SUCCESS, LOGIN_FAILURE, DOMAIN_CREATED, etc.)
     * @param ipAddress Client IP address
     * @param details Additional details about the action
     * @param username The username performing the action (null for anonymous)
     */
    public void logAuditEvent(String action, String ipAddress, String details, String username) {
        try (PreparedStatement stmt = getConnection().prepareStatement(SqlCatalog.MAIL_LOG_AUDIT_EVENT)) {
            stmt.setString(1, action);
            stmt.setString(2, username);
            stmt.setString(3, ipAddress);
            stmt.setString(4, details);
            stmt.executeUpdate();
        } catch (SQLException e) {
            // Don't propagate - audit logging should not break the application
            LOGGER.warning("Failed to log audit event: " + e.getMessage());
        }
    }

}
