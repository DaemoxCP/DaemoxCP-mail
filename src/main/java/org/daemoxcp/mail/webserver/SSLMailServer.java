package org.daemoxcp.mail.webserver;

import org.daemoxcp.mail.util.ErrorText;
import org.daemoxcp.mail.database.SqlCatalog;

import com.sun.net.httpserver.*;
import org.json.JSONArray;
import org.json.JSONObject;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.content.Layout;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.integration.RoundcubeSsoManager;
import org.daemoxcp.mail.integration.RspamdManager;
import org.daemoxcp.mail.integration.SieveGenerator;
import org.daemoxcp.mail.monitoring.LogManager;
import org.daemoxcp.mail.monitoring.MailQueueManager;
import org.daemoxcp.mail.scripts.*;
import org.daemoxcp.mail.security.AcmeManager;
import org.daemoxcp.mail.security.DkimManager;
import org.daemoxcp.mail.security.DkimRotationScheduler;
import org.daemoxcp.mail.security.DnsRecordsGenerator;
import org.daemoxcp.mail.security.Fail2banManager;
import org.daemoxcp.mail.security.AuthStore;
import org.daemoxcp.mail.system.UpdateManager;
import org.daemoxcp.mail.system.BootEnvironments;
import org.daemoxcp.mail.system.BranchChange;
import org.daemoxcp.mail.system.CompatibilityChecks;
import org.daemoxcp.mail.system.ConfigJobs;
import org.daemoxcp.mail.system.Dovecot24Move;
import org.daemoxcp.mail.system.EverythingUpdate;
import org.daemoxcp.mail.system.ForeignClientCleanup;
import org.daemoxcp.mail.system.FreebsdPatches;
import org.daemoxcp.mail.system.FreebsdRelease;
import org.daemoxcp.mail.system.GuidedUpdate;
import org.daemoxcp.mail.system.JavaUpdate;
import org.daemoxcp.mail.system.Mysql84Move;
import org.daemoxcp.mail.system.PackageLocks;
import org.daemoxcp.mail.system.PackageMaintenance;
import org.daemoxcp.mail.system.PackageOverview;
import org.daemoxcp.mail.system.PackageRemoval;
import org.daemoxcp.mail.system.PanelBootStart;
import org.daemoxcp.mail.system.PanelUsage;
import org.daemoxcp.mail.system.PythonTransition;
import org.daemoxcp.mail.system.Relinking;
import org.daemoxcp.mail.system.RoundcubeDiagnostics;
import org.daemoxcp.mail.system.RoundcubeUpdate;
import org.daemoxcp.mail.system.RspamdCacheCleanup;
import org.daemoxcp.mail.system.ServerReboot;
import org.daemoxcp.mail.system.SystemChecks;
import org.daemoxcp.mail.system.VersionJump;

import javax.net.ssl.*;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * HTTPS Server for DaemoxCP Mail
 * With login system, sessions, and CSRF protection
 *
 * Uses MySQL only (no SQLite)
 */
public class SSLMailServer {

    /**
     * How this server runs:
     * <ul>
     *   <li>LEGACY: today's mode, a single root process that serves everything;</li>
     *   <li>ROOT_PART: the root part of the separated panel. No port: it only serves the APIs that the web part
     *       passes to it on the socket (serveForwarded), and does repairs and background jobs as today;</li>
     *   <li>WEB_PART: the web part, with the daemoxcp_mail user. The panel's port, the filters, the login, the
     *       pages and the public routes; the APIs of logged-in users it passes to the root part
     *       (forwardToRoot). No repairs and no background jobs.</li>
     * </ul>
     */
    public enum Mode { LEGACY, ROOT_PART, WEB_PART }

    /**
     * The APIs that the web part serves by itself, with the daemoxcp_mail user: they do not need root
     * (MySQL, SQLite read-only, the vault key read-only, the network). Domains
     * and mailboxes ask the root part for one thing only, the closed operation "mail-folders" (rootOperations),
     * without parameters. All the other APIs go to the root part, /api/account included: administrators,
     * passkeys, codes and sessions are written only by the root part (0.8.2, A).
     */
    static final java.util.Set<String> WEB_LOCAL_API = java.util.Set.of("/api/theme", "/api/domains",
            "/api/mailboxes", "/api/mailconfig", "/api/statistics", "/api/apple-profile",
            "/api/blacklist_check", "/api/session");
    // /apple-profile (the download) has been gone since 2026-11-23: the profile is signed with the key of the
    // mail certificate, which only root can read (AppleProfile.sign). The status and the preview
    // (/api/apple-profile) stay here.

    /**
     * The operations that the web part asks the root part for by name, without parameters, instead of passing
     * it a request: the name, who can ask for it (one of the permissions), what it does. The root part rereads
     * the session and the role from the database, as for forwarded requests.
     */
    private record RootOperation(java.util.Set<String> anyOf,
                                 java.util.function.BiConsumer<WebSessions.Current, RootChannel.Request> work) {}

    private Map<String, RootOperation> rootOperations() {
        return Map.of(
                // The mail folders of the mailboxes (from the names in MySQL, rechecked by SafeNames) and the reload
                // of Postfix and Dovecot, after adding or removing a domain or a mailbox.
                "mail-folders", new RootOperation(java.util.Set.of(DOMAINS, MAILBOXES), (s, r) -> regenerateMailConfigs()),
                // Logout: the session of whoever asks for it, and no other. Sessions are removed only by the root
                // part (A).
                "logout", new RootOperation(java.util.Set.of(ACCOUNT), (s, r) -> {
                    Main.sessions.revokeById(s.id(), s.admin().id());
                    logAudit("LOGOUT", r.clientIp(), "user=" + s.admin().username());
                }));
    }
    // The groups split out of this class (CLASS-SPLIT.md, stage 2), each made with it
    final MailboxHandlers mailboxHandlers = new MailboxHandlers(this);
    final MailRuleHandlers mailRuleHandlers = new MailRuleHandlers(this);
    final WebmailHandlers webmailHandlers = new WebmailHandlers(this);
    final DnsHandlers dnsHandlers = new DnsHandlers(this);
    final CertificateHandlers certificateHandlers = new CertificateHandlers(this);
    final Fail2banHandlers fail2banHandlers = new Fail2banHandlers(this);
    final Fail2banHealthHandlers fail2banHealthHandlers = new Fail2banHealthHandlers(this);
    final UnboundHandlers unboundHandlers = new UnboundHandlers(this);
    final ClamavHandlers clamavHandlers = new ClamavHandlers(this);
    final FilterHandlers filterHandlers = new FilterHandlers(this);
    final UpdateHandlers updateHandlers = new UpdateHandlers(this);
    final SystemHandlers systemHandlers = new SystemHandlers(this);
    final SettingsHandlers settingsHandlers = new SettingsHandlers(this);
    final AdminHandlers adminHandlers = new AdminHandlers(this);


    /** The HTTPS server; null in the root part, which has no ports (becomeLegacy creates it if needed). */
    private HttpsServer server;
    private SSLContext tlsContext;
    /** The routes in the order they are declared: becomeLegacy registers them on the server it creates. */
    private final java.util.List<Object[]> declared = new java.util.ArrayList<>();
    final int port;
    private volatile Mode mode = Mode.LEGACY;
    static final Logger LOGGER = Logger.getLogger(SSLMailServer.class.getName());

    // Managers for advanced features
    DkimManager dkimManager;
    private DkimRotationScheduler dkimRotationScheduler;
    org.daemoxcp.mail.security.CloudflareManager cloudflareManager;
    RspamdManager rspamdManager;
    private SieveGenerator sieveGenerator;
    DnsRecordsGenerator dnsGenerator;
    AcmeManager acmeManager;
    private org.daemoxcp.mail.system.PeriodicReport periodicReport;
    LogManager logManager;
    MailQueueManager queueManager;
    RoundcubeSsoManager ssoManager;
    Fail2banManager fail2banManager;
    org.daemoxcp.mail.security.PfFirewallManager firewallManager;
    /** Passwordless login: /api/login and /api/account. */
    private final AuthHandlers auth = new AuthHandlers(this);
    final WebmailPasswordHandler webmail = new WebmailPasswordHandler(this);

    // SSL certificate content (for constructor with PEM)
    private String sslCertContent;
    private String sslKeyContent;

    public SSLMailServer(int port) throws Exception {
        this.port = port;
        this.server = HttpsServer.create(new InetSocketAddress(port), 0);

        // Setup SSL
        SSLContext sslContext = createSSLContext();
        server.setHttpsConfigurator(new HttpsConfigurator(sslContext) {
            public void configure(HttpsParameters params) {
                try {
                    SSLContext context = getSSLContext();
                    SSLParameters sslParams = context.getDefaultSSLParameters();
                    params.setSSLParameters(sslParams);
                } catch (Exception e) {
                    LOGGER.log(Level.SEVERE, "Error configuring SSL", e);
                }
            }
        });

        // Setup routes
        setupRoutes();
    }

    /**
     * Constructor with SSL certificate and key content from SQLite config
     */
    public SSLMailServer(int port, String certContent, String keyContent) throws Exception {
        this(port, certContent, keyContent, Mode.LEGACY);
    }

    /**
     * With the mode. In ROOT_PART no HTTPS server is created: the routes are there (routes, handlers) but
     * there is not even a socket. HttpsServer.create() without an address still opens an unbound TCP socket,
     * which sockstat shows (measured on the VM on 2026-11-07). If the web part does not start,
     * becomeLegacy() creates the server on the port and the panel serves everything from root as before.
     */
    public SSLMailServer(int port, String certContent, String keyContent, Mode mode) throws Exception {
        this.port = port;
        this.mode = mode;
        this.sslCertContent = certContent;
        this.sslKeyContent = keyContent;

        // Setup SSL from provided content
        this.tlsContext = createSSLContextFromPEM(certContent, keyContent);
        if (mode != Mode.ROOT_PART) this.server = newHttpsServer();

        // Setup routes
        setupRoutes();
    }

    /** The HTTPS server on the port, with the panel's TLS context. */
    private HttpsServer newHttpsServer() throws IOException {
        HttpsServer s = HttpsServer.create(new InetSocketAddress(port), 0);
        s.setHttpsConfigurator(new HttpsConfigurator(tlsContext) {
            public void configure(HttpsParameters params) {
                try {
                    SSLContext context = getSSLContext();
                    SSLParameters sslParams = context.getDefaultSSLParameters();
                    params.setSSLParameters(sslParams);
                } catch (Exception e) {
                    LOGGER.log(Level.SEVERE, "Error configuring SSL", e);
                }
            }
        });
        return s;
    }

    // The permissions, by name: the same strings as AuthStore.
    private static final String HOME = "home.view";
    private static final String ACCOUNT = "account.self";
    private static final String MAIL_VIEW = "mail.view";
    private static final String MAILBOXES = "mailboxes.manage";
    private static final String DOMAINS = "domains.manage";
    private static final String QUEUE_VIEW = "queue.view";
    private static final String QUEUE_MANAGE = "queue.manage";
    private static final String DNS_VIEW = "dns.view";
    private static final String DNS_MANAGE = "dns.manage";
    private static final String SECURITY_VIEW = "security.view";
    private static final String SECURITY_MANAGE = "security.manage";
    static final String SYSTEM_VIEW = "system.view";
    private static final String SYSTEM_MANAGE = "system.manage";
    private static final String SETTINGS = "settings.manage";
    private static final String ADMINS = "admins.manage";
    private static final String VAULT = "vault.manage";
    private static final String SSH_KEYS = "ssh.manage";

    /**
     * The header of the 403 for a dangerous operation without a recent confirmation: the pages' fetch wrapper
     * opens the common confirmation window (panel-confirm.js) and repeats the request.
     */
    static final String CONFIRMATION_HEADER = "X-Panel-Confirmation";

    /**
     * The header of the 401 for a session that does not exist (any more): the open page goes to the login
     * (finding 184).
     */
    static final String SESSION_ENDED_HEADER = "X-Panel-Session";
    /**
     * The database does not answer, so the session could not be read: 503 with this header, never 401.
     * On the production server, on 2026-11-09, MySQL restarted inside "Update all": for 9 seconds every request
     * got "unauthorized", the tab lost the job in progress and filled up with errors, and a page opened at that
     * moment led to the login with a good session (finding 209). The request is stopped before doing anything:
     * the pages repeat it by themselves when the database comes back (the fetch wrapper in the head).
     */
    static final String DATABASE_HEADER = "X-Panel-Database";

    /** /api/updates: the actions that read (previews, states, diagnoses). All the others change the system. */
    static final Map<String, String> UPDATES_ACTIONS = Access.actions(SYSTEM_VIEW,
        "packages_status", "packages_overview", "updates_status", "compatibility", "dovecot_config_dump", "maintenance_preview", "plan",
        "mysql84_preflight", "dovecot24_preflight", "broken_libs", "mysql_client_diag", "defaults_check", "branch_status", "branch_preview",
        "system_report", "os_status", "reboot_preview", "reboot_state", "rc_state", "system_summary", "cf_intervals", "cf_check",
        "rc_remove_preview", "rc_preview", "os_upgrade_targets", "os_upgrade_preflight", "os_upgrade_instructions",
        "os_upgrade_verify", "jump_state", "be_list", "ssl_usage", "removal_candidates", "panel_uses", "deep_scan",
        "panel_env", "dovecot24_preview", "rspamd_timeout", "web_diagnosis", "web443_status", "web443_config",
        "panel_release", "panel_release_check",
        "mtasts_plan", "watch", "watch_changes", "openssl_expiry", "port465_status",
        "python_preflight", "python_leftovers", "java_preflight", "java_status", "roundcube_preflight",
        "roundcube_diag", "roundcube_nginx_preview", "package_preflight", "job_status", "interruption_status",
        "journal_list", "journal_read", "package_turn", "provider_firewall", "smtp_out");

    /** The declared routes, with their access: the tests check that they are all there. */
    private final Map<String, Access> routes = new java.util.LinkedHashMap<>();
    /** The handler of each route: the root part calls it for the requests that the web part passes to it. */
    private final Map<String, HttpHandler> handlers = new java.util.HashMap<>();

    /** Every registered route and who can use it. */
    public Map<String, Access> routes() {
        return java.util.Collections.unmodifiableMap(routes);
    }

    private void setupRoutes() {
        // ---------- Public ----------
        // A route that is PUBLIC by necessity: it is Thunderbird that asks for it, before the user has
        // even entered a password. It returns only server names and port numbers, already public
        // in the DNS records, and only for the domains that this panel really hosts.
        context("/autoconfig", Access.PUBLIC, certificateHandlers::handlePublicAutoconfig);
        // The MTA-STS policy is read by sending servers all over the world, without credentials: it
        // contains only the name of our own MX, which is already in the DNS records.
        context("/mta-sts", Access.PUBLIC, certificateHandlers::handlePublicMtaSts);
        // Font Awesome and Bootstrap from the jar: the login page needs them too.
        context("/fa", Access.PUBLIC, this::handleStatic);
        context("/vendor", Access.PUBLIC, this::handleStatic);
        // The scripts' dictionary and the language switch: the login and installation pages
        // already have the IT/EN choice. /api/language checks the page token by itself.
        context("/i18n/", Access.PUBLIC, this::handleI18nScript);
        // The pages' scripts and stylesheets as files (PageAssets): those of the protected pages
        // only to logged-in users, the handler checks it.
        context("/assets/", Access.PUBLIC, this::handleAsset);
        context("/api/language", Access.PUBLIC, this::handleApiLanguage);
        context("/", Access.PUBLIC, this::handleRoot);
        context("/index", Access.PUBLIC, this::handleIndex);
        context("/api/login", Access.PUBLIC, auth::handleLogin);
        context("/setup", Access.PUBLIC, this::handleSetup);
        // Closes only the session of the caller.
        context("/api/logout", Access.PUBLIC, this::handleLogout);
        // Only for the webmail on the same server (loopback + key): password change and copy into the vault
        context(org.daemoxcp.mail.integration.WebmailPasswordConfig.PATH, Access.PUBLIC, webmail::handlePasswordChange);
        context(org.daemoxcp.mail.integration.WebmailPasswordConfig.VAULT_PATH, Access.PUBLIC, webmail::handleVaultCopy);
        context(org.daemoxcp.mail.integration.WebmailPasswordConfig.CLEANUP_PATH, Access.PUBLIC, webmail::handleCleanup);

        // ---------- Home e account ----------
        context("/home", Access.page(HOME), this::handleProtectedPage);
        context("/api/status", Access.api(HOME), systemHandlers::handleApiStatus);
        context("/api/stats", Access.api(HOME), systemHandlers::handleApiStats);
        context("/api/versions", Access.api(HOME), systemHandlers::handleApiVersions);
        context("/account", Access.page(ACCOUNT), this::handleProtectedPage);
        context("/api/account", Access.api(ACCOUNT), auth::handleAccount);
        context("/api/theme", Access.api(ACCOUNT), adminHandlers::handleApiTheme);
        // "Stay signed in" in the warning before the session ends for inactivity (panel-session.js).
        context("/api/session", Access.api(ACCOUNT), this::handleSessionStay);

        // ---------- Posta ----------
        context("/domains", Access.page(MAIL_VIEW), this::handleProtectedPage);
        context("/api/domains", Access.api(MAIL_VIEW, DOMAINS), mailboxHandlers::handleApiDomains);
        context("/mailboxes", Access.page(MAIL_VIEW), this::handleProtectedPage);
        context("/api/mailboxes", Access.api(MAIL_VIEW, MAILBOXES), mailboxHandlers::handleApiMailboxes);
        // "Show password": the copy in the vault is read only by the root part, which alone has the
        // private key (0.8, point 3).
        context("/api/mailbox-password", Access.api(MAILBOXES).confirmingAlways(), mailboxHandlers::handleApiMailboxPassword);
        context("/api/mailconfig", Access.api(MAIL_VIEW), mailboxHandlers::handleApiMailConfig);
        context("/aliases", Access.page(MAIL_VIEW), this::handleProtectedPage);
        context("/api/aliases", Access.api(MAIL_VIEW, DOMAINS), mailboxHandlers::handleApiAliases);
        // How much of its limit each mailbox uses (DovecotQuota, doveadm quota get): read-only, from the root part.
        context("/api/mailbox-quota", Access.api(MAIL_VIEW), mailboxHandlers::handleApiMailboxQuota);
        // Entering a mailbox's webmail means reading its mail.
        context("/api/webmail/open", Access.api(MAILBOXES), webmailHandlers::handleApiWebmailOpen);
        context("/api/autoresponder", Access.api(MAIL_VIEW, MAILBOXES), mailRuleHandlers::handleApiAutoResponder);
        context("/api/sieve", Access.api(MAIL_VIEW, MAILBOXES), mailRuleHandlers::handleApiSieve);
        context("/api/forwarding", Access.api(MAIL_VIEW, MAILBOXES), mailRuleHandlers::handleApiForwarding);
        context("/queue", Access.page(QUEUE_VIEW), this::handleProtectedPage);
        // The content of a queued message is someone's mail: ?action=message requires queue.manage.
        context("/api/queue", Access.api(QUEUE_VIEW, QUEUE_MANAGE, Access.actions(QUEUE_MANAGE, "message")), systemHandlers::handleApiQueue);
        context("/ratelimits", Access.page(MAIL_VIEW), this::handleProtectedPage);
        context("/api/ratelimits", Access.api(MAIL_VIEW, DOMAINS), mailRuleHandlers::handleApiRateLimits);
        context("/statistics", Access.page(MAIL_VIEW), this::handleProtectedPage);
        context("/api/statistics", Access.api(MAIL_VIEW), systemHandlers::handleApiStatistics);
        context("/api/apple-profile", Access.api(MAIL_VIEW, DNS_MANAGE, Access.actions(MAIL_VIEW, "status", "preview")), certificateHandlers::handleApiAppleProfile);
        context("/apple-profile", Access.api(MAIL_VIEW), certificateHandlers::handleDownloadAppleProfile);

        // ---------- DNS and certificates ----------
        context("/dns", Access.page(DNS_VIEW), this::handleProtectedPage);
        context("/api/dns", Access.api(DNS_VIEW, DNS_MANAGE), dnsHandlers::handleApiDns);
        // The actions that only read (checked method by method: no writes): they pass even during a scheduled
        // restart. rotate_check and verify_active_dns write the state or the log of the rotation: they change things.
        context("/api/dkim", Access.api(DNS_VIEW, DNS_MANAGE).reading("domains_summary", "orphans_scan", "rotate_status", "schedule_get"),
                dnsHandlers::handleApiDkim);
        context("/ssl", Access.page(DNS_VIEW), this::handleProtectedPage);
        // install_acme installs a package and registers an account: the system's, not the DNS's.
        context("/api/ssl", Access.api(DNS_VIEW, DNS_MANAGE, Access.actions(DNS_VIEW, "get_auto_renewal_settings", "check_self_signed",
                SYSTEM_MANAGE, "install_acme")), certificateHandlers::handleApiSsl);
        context("/cloudflare", Access.page(DNS_VIEW), this::handleProtectedPage);
        context("/api/cloudflare", Access.api(DNS_VIEW, DNS_MANAGE), dnsHandlers::handleApiCloudflare);
        context("/api/autodns", Access.api(DNS_VIEW, DNS_MANAGE, Access.actions(
                DNS_VIEW, "status", "mtasts_status", "job_status",
                MAIL_VIEW, "mailboxes",
                MAILBOXES, "mailbox_create",
                DOMAINS, "alias_create")), dnsHandlers::handleApiAutoDns);
        context("/api/autoconfig", Access.api(DNS_VIEW, DNS_MANAGE, Access.actions(DNS_VIEW, "status", "preview")), certificateHandlers::handleApiAutoconfig);

        // ---------- Security ----------
        context("/security", Access.page(SECURITY_VIEW), this::handleProtectedPage);
        context("/firewall", Access.page(SECURITY_VIEW), this::handleProtectedPage);
        context("/api/fail2ban", Access.api(SECURITY_VIEW, SECURITY_MANAGE, Access.actions(SECURITY_VIEW, "verify_filter", "pf_comparison"))
                .reading("banned", "get_jail_config", "ip_info", "jail", "live_state", "live_state_all", "permaban_list", "status"), fail2banHandlers::handleApiFail2ban);
        context("/api/fail2ban_health", Access.api(SECURITY_VIEW, SECURITY_MANAGE), fail2banHealthHandlers::handleApiFail2banHealth);
        context("/api/clamav_health", Access.api(SECURITY_VIEW, SECURITY_MANAGE, Access.actions(SECURITY_VIEW, "test_eicar")), clamavHandlers::handleApiClamavHealth);
        context("/api/unbound_health", Access.api(SECURITY_VIEW, SECURITY_MANAGE, Access.actions(SECURITY_VIEW, "test_query")), unboundHandlers::handleApiUnboundHealth);
        context("/api/blacklist_check", Access.api(SECURITY_VIEW), filterHandlers::handleApiBlacklistCheck);
        context("/api/firewall", Access.api(SECURITY_VIEW, SECURITY_MANAGE), filterHandlers::handleApiFirewall);
        context("/api/rspamd", Access.api(SECURITY_VIEW, SECURITY_MANAGE).reading("stats", "scan"), filterHandlers::handleApiRspamd);

        // ---------- Sistema ----------
        context("/updates", Access.page(SYSTEM_VIEW), this::handleProtectedPage);
        context("/diagnostics", Access.page(SYSTEM_VIEW), this::handleProtectedPage);
        context("/api/updates", Access.api(SYSTEM_VIEW, SYSTEM_MANAGE, UPDATES_ACTIONS).reading("service_users"), updateHandlers::handleApiUpdates);
        context("/logs", Access.page(SYSTEM_VIEW), this::handleProtectedPage);
        context("/api/logs", Access.api(SYSTEM_VIEW, SYSTEM_MANAGE).reading("search"), systemHandlers::handleApiLogs);
        context("/paths", Access.page(SYSTEM_VIEW), this::handleProtectedPage);
        context("/api/system_paths", Access.api(SYSTEM_VIEW), systemHandlers::handleApiSystemPaths);
        // The panel card at the top of the dashboard (finding 183): since it runs for whoever sees the
        // dashboard, the technical details (version, build, jar fingerprint, process) require system.view.
        context("/api/panel_info", Access.api(HOME, HOME, Access.actions(SYSTEM_VIEW, "details")), systemHandlers::handleApiPanelInfo);
        context("/api/service", Access.api(SYSTEM_MANAGE), systemHandlers::handleApiService);
        context("/api/timezone-diag", Access.api(SYSTEM_VIEW, SYSTEM_MANAGE), systemHandlers::handleApiTimezoneDiag);
        context("/api/postfix-aliases-health", Access.api(SYSTEM_VIEW, SYSTEM_MANAGE), mailboxHandlers::handleApiPostfixAliases);
        context("/admins", Access.page(ADMINS), this::handleProtectedPage);
        // The vault key: exporting or changing it requires vault.manage (and a recent confirmation).
        context("/api/admins", Access.api(ADMINS, ADMINS, Access.actions(VAULT, "vault_backup_key", "vault_rotate_key")), adminHandlers::handleApiAdmins);
        context("/settings", Access.page(SETTINGS), this::handleProtectedPage);
        context("/api/report", Access.api(SETTINGS).reading("identity", "preview", "status", "send_status"), adminHandlers::handleApiReport);
        context("/api/hostname", Access.api(SETTINGS).reading("check_dns"), settingsHandlers::handleApiHostname);
        context("/api/roundcube-domain", Access.api(SETTINGS).reading("check_dns"), webmailHandlers::handleApiRoundcubeDomain);
        // Root's SSH keys: viewing them, adding some, removing some (with a recent confirmation). Never sshd_config.
        context("/api/ssh-keys", Access.api(SSH_KEYS), settingsHandlers::handleApiSshKeys);
        // POP3 on or off: Dovecot, the pf ports and those of the country rules (Pop3, PfPolicy).
        context("/api/pop3", Access.api(SETTINGS), settingsHandlers::handleApiPop3);
        // IPv4, IPv6 or both: Postfix, Dovecot, nginx and pf (IpFamily). SSH never follows the choice.
        context("/api/ip-family", Access.api(SETTINGS), settingsHandlers::handleApiIpFamily);
        // The server's addresses and the guide between IPv4 and IPv6, in both directions (ServerAddresses).
        context("/api/server-addresses", Access.api(SETTINGS), settingsHandlers::handleApiServerAddresses);
    }

    /**
     * A route, with the request's language fixed for the whole time the handler
     * serves it: the server's messages (I18n.tr) come out in the requester's language. Here the language
     * cookie is enough (or, without it, the browser's language): every page aligns it with the choice saved
     * in the account (renderPage), and the scripts' calls come from a page.
     */
    private void context(String path, Access access, HttpHandler handler) {
        java.util.Objects.requireNonNull(access, "every route declares its access");
        if (routes.put(path, access) != null) throw new IllegalStateException("Route declared twice: " + path);
        handlers.put(path, handler);
        declared.add(new Object[]{path, access, handler});
        if (server != null) createContext(path, access, handler);
    }

    /**
     * The routes that serve the files of a folder, and those that read the rest of the path themselves (each
     * answers 404 to a name it does not have). Every other route answers only at its own path (onlyItsPath).
     */
    static final java.util.Set<String> PREFIX_ROUTES = java.util.Set.of("/fa", "/vendor", "/i18n/", "/assets/",
            "/autoconfig", "/mta-sts");

    /**
     * The route on the HTTPS server, with the filters: Host, language, the route's own path, permission, CSRF.
     */
    private HttpContext createContext(String path, Access access, HttpHandler handler) {
        // In the web part the APIs of logged-in users go to the root part, after all the filters below; and
        // so does the login, which the root part decides (A).
        HttpHandler served = handler;
        if (mode == Mode.WEB_PART && access.kind() == Access.Kind.API && !WEB_LOCAL_API.contains(path))
            served = exchange -> forwardToRoot(exchange, path);
        else if (mode == Mode.WEB_PART && path.equals("/api/login"))
            served = this::forwardSignIn;
        else if (mode == Mode.WEB_PART && WEBMAIL_ROUTES.contains(path))
            served = exchange -> forwardWebmail(exchange, path);
        HttpContext context = server.createContext(path, served);
        // First of all, a HEAD becomes a GET without a body for all those that follow (HeadExchange): every
        // handler writes the response as always, and nobody needs to know about HEADs.
        context.getFilters().add(new Filter() {
            @Override
            public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                chain.doFilter("HEAD".equals(exchange.getRequestMethod()) ? new HeadExchange(exchange) : exchange);
            }

            @Override
            public String description() {
                return "HEAD answered like GET, without the body";
            }
        });
        if (!HOST_CHECK_EXEMPT.contains(path)) {
            context.getFilters().add(new Filter() {
                @Override
                public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                    if (hostAllowed(exchange)) chain.doFilter(exchange);
                    else sendMisdirected(exchange);
                }

                @Override
                public String description() {
                    return "the Host this panel answers to";
                }
            });
        }
        context.getFilters().add(new Filter() {
            @Override
            public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                I18n.setCurrent(I18n.languageOf(exchange, null));
                try {
                    chain.doFilter(exchange);
                } finally {
                    I18n.clearCurrent();
                    forgetCurrentSession();
                }
            }

            @Override
            public String description() {
                return "request language";
            }
        });
        if (!PREFIX_ROUTES.contains(path)) {
            // HttpServer gives a route every path that begins with it: until 14/12/2026 "/api/mailboxesx" and
            // "/api/mailboxes/x" answered as "/api/mailboxes", "/index/x" as "/index", and "/" took any path
            // the panel does not have, an API's too, and sent it to the home page.
            context.getFilters().add(new Filter() {
                @Override
                public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                    if (exchange.getRequestURI().getPath().equals(path)) chain.doFilter(exchange);
                    else sendNotFound(exchange);
                }

                @Override
                public String description() {
                    return "only the route's own path";
                }
            });
        }
        if (access.kind() != Access.Kind.PUBLIC) {
            context.getFilters().add(new Filter() {
                @Override
                public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                    if (accessAllowed(exchange, access)) chain.doFilter(exchange);
                }

                @Override
                public String description() {
                    return "named permission of the route";
                }
            });
        }
        if (!CSRF_EXEMPT.contains(path)) {
            context.getFilters().add(new Filter() {
                @Override
                public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                    if (csrfAllowed(exchange)) chain.doFilter(exchange);
                    else sendCsrfError(exchange);
                }

                @Override
                public String description() {
                    return "CSRF token on every state-changing request";
                }
            });
        }
        if (access.kind() == Access.Kind.API) {
            // Before the recent confirmation: with a scheduled restart we do not ask for the passkey only to
            // refuse afterwards.
            context.getFilters().add(new Filter() {
                @Override
                public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                    if (!restartLocked(exchange, access, path)) chain.doFilter(exchange);
                }

                @Override
                public String description() {
                    return "no change while a restart of the server is scheduled";
                }
            });
            context.getFilters().add(new Filter() {
                @Override
                public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                    if (!confirmationMissing(exchange, access)) chain.doFilter(exchange);
                }

                @Override
                public String description() {
                    return "a recent confirmation (passkey or email code) for dangerous operations";
                }
            });
        }
        return context;
    }

    /**
     * The route's permission for this request. True if the request can go on; false if
     * the response has already been sent: without a session a page redirects to the login and an API says
     * 401; without the permission a page shows "access denied" (403) in the panel frame and
     * an API answers 403 with forbidden: true. For action-based APIs the action comes from ?action= or
     * from the JSON body, which is put back in its place for the handler.
     */
    /** Where accessAllowed leaves the action of the request it has read (from the body, for a POST). */
    private static final String ACTION_ATTRIBUTE = "daemoxcp.mail.action";

    /**
     * A dangerous operation without a recent confirmation (Access.needsConfirmation): true, and the response
     * has already been sent (sendConfirmationNeeded). The confirmation date is written only by the root part,
     * which verifies passkeys and codes (A); the root part rereads it from the database for every request that
     * reaches it and checks it too, so a web part that skipped this check would gain nothing. It comes after
     * the permission, and in the web part also after the CSRF: a request from another site does not get this
     * far.
     */
    private boolean confirmationMissing(HttpExchange exchange, Access access) throws IOException {
        Object action = exchange.getAttribute(ACTION_ATTRIBUTE);
        if (!access.needsConfirmation(exchange.getRequestMethod(), action instanceof String a ? a : null)) return false;
        Optional<WebSessions.Current> session = currentSession(exchange);
        if (session.isPresent() && session.get().reauthenticatedWithin(AuthHandlers.REAUTH_SECONDS)) return false;
        sendConfirmationNeeded(exchange);
        return true;
    }

    /** The header of the response that refuses a change during a scheduled restart: the pages reread the banner. */
    static final String RESTART_HEADER = "X-Panel-Restart";

    /**
     * A server restart is scheduled and this request would change something (Access.changes): true, and the
     * response has already been sent (409). Reads, cancelling the restart and restarting now remain allowed
     * (RestartLock.exempt). Whoever knows decides: the root part and the single-piece panel look at the
     * shutdown process; the web part, which cannot see the root's processes, asks the root part, for every
     * change (before the recent confirmation, which otherwise would ask for the passkey for a request that the
     * root part will refuse); the root part checks again for those it is passed. If it cannot be known, the
     * request is refused: a change postponed by a minute costs less than one left half-done.
     */
    private boolean restartLocked(HttpExchange exchange, Access access, String route) throws IOException {
        if (access.kind() != Access.Kind.API) return false;
        Object a = exchange.getAttribute(ACTION_ATTRIBUTE);
        String action = a instanceof String x ? x : null;
        if (!access.changes(exchange.getRequestMethod(), action)
                || org.daemoxcp.mail.system.RestartLock.exempt(route, action)) return false;
        org.daemoxcp.mail.system.RestartLock.State st = mode == Mode.WEB_PART ? askRootRestartState()
                : org.daemoxcp.mail.system.RestartLock.current();
        if (st.known() && !st.scheduled()) return false;
        logAudit("RESTART_LOCK_REFUSED", getClientIp(exchange), "route=" + route + (action == null ? "" : " action=" + action)
                + (st.known() ? "" : " (restart state unknown)"));
        JSONObject body = new JSONObject().put("success", false).put("restart_scheduled", st.scheduled())
                .put("error", I18n.tr(st.known() ? "server.restartLock.refused" : "server.restartLock.unknown"));
        if (st.at() > 0) body.put("restart_at", st.at());
        byte[] json = body.toString().getBytes(StandardCharsets.UTF_8);
        addSecurityHeaders(exchange);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.getResponseHeaders().set(RESTART_HEADER, "scheduled");
        exchange.sendResponseHeaders(409, json.length);
        try (OutputStream os = exchange.getResponseBody()) { os.write(json); }
        return true;
    }

    /**
     * The web part asks the root part whether a restart is scheduled, on behalf of whoever made the current
     * request.
     */
    @SuppressWarnings("unchecked")
    private org.daemoxcp.mail.system.RestartLock.State askRootRestartState() {
        Object[] cached = CURRENT_SESSION.get();
        Optional<WebSessions.Current> s = cached == null ? Optional.empty() : (Optional<WebSessions.Current>) cached[1];
        if (s.isEmpty()) return org.daemoxcp.mail.system.RestartLock.State.UNKNOWN;
        HttpExchange ex = (HttpExchange) cached[0];
        String route = "/op/restart-state";
        RootChannel.Request req = new RootChannel.Request(route, "POST", route, null, Map.of(), getClientIp(ex), I18n.current(),
                s.get().admin().id(), s.get().id(), null);
        try (RootChannel.Exchange answer = RootChannel.send(org.daemoxcp.mail.system.PanelSeparation.socket(), req)) {
            JSONObject j = new JSONObject(new String(answer.body().readAllBytes(), StandardCharsets.UTF_8));
            if (answer.head().status() != 200 || !j.optBoolean("success")) return org.daemoxcp.mail.system.RestartLock.State.UNKNOWN;
            return new org.daemoxcp.mail.system.RestartLock.State(j.optBoolean("scheduled"), j.optLong("at"), true);
        } catch (Exception e) {
            LOGGER.warning("Web part: the root part did not say whether a restart is scheduled: " + e.getMessage());
            return org.daemoxcp.mail.system.RestartLock.State.UNKNOWN;
        }
    }

    /**
     * 403 with needs_reauth: a recent confirmation is needed (passkey or code by email), then the request is
     * repeated.
     */
    private void sendConfirmationNeeded(HttpExchange exchange) throws IOException {
        byte[] json = new JSONObject().put("success", false).put("needs_reauth", true)
                .put("error", I18n.tr("server.reauth.needed")).toString().getBytes(StandardCharsets.UTF_8);
        addSecurityHeaders(exchange);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.getResponseHeaders().set(CONFIRMATION_HEADER, "needed");
        exchange.sendResponseHeaders(403, json.length);
        try (OutputStream os = exchange.getResponseBody()) { os.write(json); }
    }

    private boolean accessAllowed(HttpExchange exchange, Access access) throws IOException {
        Optional<WebSessions.Current> session = currentSession(exchange);
        boolean pageGet = access.kind() == Access.Kind.PAGE && "GET".equals(exchange.getRequestMethod());
        if (session.isEmpty() && Main.mysqlAvailable && !Main.setupRequired && WebSessions.lastCheckFailed()) {
            databaseUnavailable(exchange, pageGet);
            return false;
        }
        if (session.isEmpty()) {
            // A session cookie that is not valid (the jar has restarted, or the session has expired): it is
            // removed, and the login page says why you are there again (finding 184).
            // With the database down nobody knows: the cookie stays, and when the database comes back the
            // session is still valid. Down also means a read that has just failed (MySQL restarting, or shutting
            // down before the panel during a server restart: finding 185).
            boolean known = Main.mysqlAvailable && !Main.setupRequired && !WebSessions.lastCheckFailed();
            boolean ended = known && WebSessions.wellFormed(cookieValue(exchange, WebSessions.COOKIE));
            if (ended) exchange.getResponseHeaders().add("Set-Cookie", WebSessions.clearCookieHeader());
            if (pageGet) {
                redirect(exchange, ended ? "/index?session=ended" : "/index");
            } else {
                // The signal for the open pages (the fetch wrapper in the head): this 401 is the
                // session that no longer exists, not a wrong confirmation code (that is 401 too).
                if (known) exchange.getResponseHeaders().set(SESSION_ENDED_HEADER, "ended");
                sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            }
            return false;
        }
        String method = exchange.getRequestMethod();
        String action = null;
        if (access.byAction()) {
            if ("GET".equals(method) || "HEAD".equals(method)) {
                action = extractParamFromQuery(exchange.getRequestURI().getQuery(), "action");
            } else {
                String body = readRequestBodyWithLimit(exchange);
                if (body == null) {
                    sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                    return false;
                }
                exchange.setStreams(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)), null);
                try {
                    if (body.trim().startsWith("{")) action = new JSONObject(body).optString("action", null);
                } catch (org.json.JSONException e) {
                    // It is not JSON: no action, the method's permission applies. The handler will answer 400.
                }
            }
        }
        String permission = access.permissionFor(method, action);
        AuthStore.Admin admin = session.get().admin();
        if (AuthStore.may(admin, permission)) {
            // The action read here is also used by the recent confirmation (confirmationMissing), which comes
            // after the CSRF.
            if (action != null) exchange.setAttribute(ACTION_ATTRIBUTE, action);
            return true;
        }
        LOGGER.info("Permission " + permission + " denied to " + admin.username() + " (" + admin.role() + ") on "
                + method + " " + exchange.getRequestURI().getPath());
        logAudit("PERMISSION_DENIED", getClientIp(exchange), "user=" + admin.username() + " permission=" + permission
                + " path=" + exchange.getRequestURI().getPath());
        if (pageGet) {
            addSecurityHeaders(exchange);
            // Built here as before, with the scripts in files (PageAssets): they are the ones that
            // generateAllContent has already written at startup (it also writes forbidden.html).
            byte[] html = renderPage(exchange, withTheme(exchange, org.daemoxcp.mail.content.PageAssets.externalize(
                    org.daemoxcp.mail.content.PanelContent.getForbiddenHtml(), false)), getCsrfToken(exchange)).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
            exchange.sendResponseHeaders(403, html.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(html); }
        } else {
            byte[] json = new JSONObject().put("success", false).put("forbidden", true)
                    .put("error", I18n.tr("server.access.forbidden")).toString().getBytes(StandardCharsets.UTF_8);
            addSecurityHeaders(exchange);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(403, json.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(json); }
        }
        return false;
    }

    /**
     * The routes used BEFORE logging in: there is no session yet to bind the token to.
     * They check the token by themselves: the page's token, bound to the browser by the cookie
     * __Host-DaemoxCPMailPre (/api/language also the session's one).
     */
    private static final java.util.Set<String> CSRF_EXEMPT = java.util.Set.of(
        "/api/login", "/api/language",
        // Called by the webmail, not by a browser: no cookie, it authenticates with its key
        org.daemoxcp.mail.integration.WebmailPasswordConfig.PATH, org.daemoxcp.mail.integration.WebmailPasswordConfig.VAULT_PATH, org.daemoxcp.mail.integration.WebmailPasswordConfig.CLEANUP_PATH);

    /**
     * The routes that receive a Host other than the panel's by their very nature.
     *
     * <p>The first two are public by necessity and their Host is <em>a mail domain</em>,
     * not the panel's name: Thunderbird asks for autoconfiguration at
     * {@code autoconfig.esempio.it} and a sending server asks for the MTA-STS policy at
     * {@code mta-sts.esempio.it}. They are not left unchecked: the two handlers compare
     * that name by themselves with the list of domains that this panel really hosts, and answer
     * 404 if it is not one of them.
     *
     * <p>The other two are called by the webmail on the same machine, at
     * {@code https://127.0.0.1:&lt;porta&gt;}: with a name configured in "Modify Data", a Host
     * {@code 127.0.0.1} would be refused and the webmail's password change would stop
     * working. They are not left exposed: WebmailPasswordHandler requires the connection
     * to really come from the loopback, with no proxy headers in front, and with the
     * webmail's key.
     */
    private static final java.util.Set<String> HOST_CHECK_EXEMPT = java.util.Set.of(
        "/autoconfig", "/mta-sts",
        org.daemoxcp.mail.integration.WebmailPasswordConfig.PATH, org.daemoxcp.mail.integration.WebmailPasswordConfig.VAULT_PATH, org.daemoxcp.mail.integration.WebmailPasswordConfig.CLEANUP_PATH);

    /**
     * The two webmail routes: with the separated panel they are served by the root part, which alone writes
     * the mailboxes' passwords (forwardWebmail, serveWebmail).
     */
    static final java.util.Set<String> WEBMAIL_ROUTES = java.util.Set.of(
        org.daemoxcp.mail.integration.WebmailPasswordConfig.PATH, org.daemoxcp.mail.integration.WebmailPasswordConfig.VAULT_PATH, org.daemoxcp.mail.integration.WebmailPasswordConfig.CLEANUP_PATH);

    /**
     * Does the request's Host reach this panel? See {@link HostCheck} for why the comparison
     * is exact, why the port is left out of it and why DNS is never queried.
     *
     * <p>Also from Cloudflare: Cloudflare passes the Host as it is, so whoever opens the panel with
     * its name gets through. Before, any Host was accepted if the request came from Cloudflare (or
     * from a private network with Cloudflare's headers): any Cloudflare zone pointed at this server
     * was enough to reach the panel under another name.
     */
    private boolean hostAllowed(HttpExchange exchange) {
        String host = exchange.getRequestHeaders().getFirst("Host");
        String configured = "";
        try (java.sql.ResultSet r = Main.dbManager.get_data_config()) {
            if (r.next()) configured = r.getString("panel_host");
        } catch (Exception e) {
            // It is not known which name the panel answers to: only the loopback is let through,
            // so the machine stays manageable and no outside name gets in.
            LOGGER.warning("Cannot read the configured panel host: " + e.getMessage());
            String name = HostCheck.hostName(host);
            return name.equals("localhost") || "127.0.0.1".equals(HostCheck.literalIp(name))
                    || "0:0:0:0:0:0:0:1".equals(HostCheck.literalIp(name));
        }
        if (HostCheck.allowed(host, configured)) return true;
        LOGGER.warning(HostCheck.why(host, configured));
        return false;
    }

    /** 421: this server is not the one for the requested name. No details to the requester. */
    private void sendMisdirected(HttpExchange exchange) throws IOException {
        byte[] body = "Misdirected request\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=UTF-8");
        exchange.sendResponseHeaders(421, body.length);
        try (java.io.OutputStream os = exchange.getResponseBody()) { os.write(body); }
        exchange.close();
    }

    /**
     * The CSRF token for every request that changes something, in a single place instead of handler by
     * handler: twenty-five authenticated routes accepted POSTs without asking for it. The pages
     * send it in the X-CSRF-Token header (the script in getHead adds it to every fetch); a
     * JSON body with csrf_token works as well, and the body read to look at it is put back in its
     * place for the handler. Without a valid session the request is let through: the handler answers,
     * with its 401.
     */
    private boolean csrfAllowed(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        if ("GET".equals(method) || "HEAD".equals(method) || "OPTIONS".equals(method)) return true;
        Optional<WebSessions.Current> session = currentSession(exchange);
        if (session.isEmpty()) return true;
        String expected = WebSessions.csrfToken(session.get().token());
        if (expected == null) return false;
        String header = exchange.getRequestHeaders().getFirst("X-CSRF-Token");
        if (header != null) return SecurityUtils.validateCsrfToken(expected, header);
        String body = readRequestBodyWithLimit(exchange);
        if (body == null) return false;
        exchange.setStreams(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)), null);
        try {
            JSONObject json = body.isBlank() ? new JSONObject() : new JSONObject(body);
            return SecurityUtils.validateCsrfToken(expected, json.optString("csrf_token", ""));
        } catch (org.json.JSONException e) {
            return false;
        }
    }

    private void initializeManagers() {
        if (Main.mailDatabase != null && Main.mysqlAvailable) {
            this.dkimManager = new DkimManager(Main.mailDatabase);
            this.cloudflareManager = new org.daemoxcp.mail.security.CloudflareManager(Main.mailDatabase);
            this.dkimManager.setCloudflareManager(this.cloudflareManager);
            this.dnsGenerator = new DnsRecordsGenerator(Main.mailDatabase);
            this.acmeManager = new AcmeManager(Main.mailDatabase);
            this.logManager = new LogManager();
            this.queueManager = new MailQueueManager();
            this.ssoManager = new RoundcubeSsoManager();
            this.ssoManager.setPanelPort(port);
            this.fail2banManager = new Fail2banManager();
            this.firewallManager = new org.daemoxcp.mail.security.PfFirewallManager();
            this.rspamdManager = new RspamdManager();
            this.sieveGenerator = new SieveGenerator();

            // The columns of later versions (the login tables are set up by Main before startup)
            ensureSchemaUpgrades();

            // The Cloudflare tokens written in clear text by earlier versions: encrypted, one row at a time, only
            // if nobody changed it in the meantime (CloudflareTokens). After the columns, which create the table.
            org.daemoxcp.mail.security.CloudflareTokens.ensureAtBoot(Main.mailDatabase);

            // Auto-setup Fail2ban: log file + filter + jail + log rotation + reload
            // Idempotent, fail-safe: skips everything if Fail2ban is not installed.
            org.daemoxcp.mail.security.Fail2banAutoSetup.run();

            // pf lets in only what is needed (SSH as before, mail, web, webmail, panel): on the
            // panel's pf.conf, after Fail2banAutoSetup, which adds the anchor and the permaban table to it.
            org.daemoxcp.mail.security.PfPolicy.ensureAtBoot();

            // The public surface on 443 with today's name (daemoxcp-mail-public) on servers
            // installed earlier: nginx, its log, fail2ban's filter and jail, all together or
            // nothing. After Fail2banAutoSetup, which reloads fail2ban on its own.
            org.daemoxcp.mail.system.PublicSurfaceRename.ensureAtBoot();

            // The MTA-STS policy readable by nginx on servers where it was created with the service's
            // permissions (0700 and 0600): nginx answered 403, and MTA-STS did not activate (finding 250).
            // Only permissions, never through links.
            org.daemoxcp.mail.system.PublicPolicyAccess.ensureAtBoot();

            // The signatures of the panel's files in English on servers installed earlier: comment lines
            // only, so no reload. After the rename, which brings the files to today's names.
            org.daemoxcp.mail.system.PanelMarker.ensureAtBoot();

            // The comments that a rename done on the text had damaged in php.ini, nginx.conf,
            // in the permaban list and in the installation scripts: here too, comments only.
            org.daemoxcp.mail.system.CommentRepair.ensureAtBoot();

            // The backup copies of configuration files beyond the last ten per file: earlier versions did not
            // delete any (on the production server hundreds of pf.conf and of the firewall anchor). After
            // PfPolicy and Fail2banAutoSetup, which can make one (ConfigBackups).
            org.daemoxcp.mail.system.ConfigBackups.ensureAtBoot();

            // MySQL root with its own password on servers installed before the installer
            // set it: without it, anyone with a user on the machine got in as root. Before
            // everything that later talks to MySQL as root (RoundcubeDbUser, the updater).
            org.daemoxcp.mail.database.MysqlRoot.ensureAtBoot();

            // The Dovecot process that looks up passwords no longer runs as root: it looks them up in MySQL,
            // it does not need root. It is verified with a real lookup, and if that fails it is put back as it
            // was.
            org.daemoxcp.mail.system.DovecotAuthWorker.ensureAtBoot();

            // The Dovecot sockets open to everyone (0666) that the panel does not use: indexer, imap-urlauth,
            // auth-token. Only in 2.4; a restart is needed, verified, and if Dovecot does not come back up the
            // file is removed (DovecotSockets).
            org.daemoxcp.mail.system.DovecotSockets.ensureAtBoot();

            // ManageSieve (4190) only on 127.0.0.1, where the webmail uses it: before, it listened on all
            // interfaces and only pf stopped it. Restart verified, and if something does not add up the file is
            // removed (ManageSieveLocal).
            org.daemoxcp.mail.system.ManageSieveLocal.ensureAtBoot();

            // nginx does not reveal its version and the webmail sends HSTS, nosniff and Referrer-Policy: on servers
            // installed earlier only the missing lines are added, with nginx -t, reload and a real request;
            // otherwise it goes back as it was.
            org.daemoxcp.mail.system.NginxMain.ensureAtBoot();

            // VRFY off: it told anyone on port 25 which mailboxes exist (r6). postconf -e, postfix check, reload
            // and a real VRFY that must get 502; otherwise it goes back as it was (PostfixVrfy).
            org.daemoxcp.mail.system.PostfixVrfy.ensureAtBoot();

            // AUTH only on the submission ports (587, 465), not on 25: only if master.cf turns it on for both,
            // with the real test with STARTTLS; otherwise it goes back as it was (PostfixSubmissionAuth).
            org.daemoxcp.mail.system.PostfixSubmissionAuth.ensureAtBoot();
            // DANE for outgoing mail, with the local resolver that validates DNSSEC (PostfixDane).
            org.daemoxcp.mail.system.PostfixDane.ensureAtBoot();

            // POP3 as the administrator chose it, off if no choice was made: nobody used it, and its ports
            // were only targets (Pop3 verifies and rolls back).
            org.daemoxcp.mail.system.Pop3.ensureAtBoot();

            // /var/mail with the sticky bit: whoever has the mail group (postfix, clamav, dma) can no longer
            // rename the folder of the panel's Sieve rules to put another one in its place. Before
            // SieveForcedKeep: root writes the rules only if nobody else can change the path (RootOnlyPath).
            // And Dovecot's mailbox processes without the mail group, which was needed only for mbox INBOXes
            // (finding 221; both verify and roll back). Even before that, the rules folder owned by root
            // again, where the earlier installation had given it to vmail: otherwise RootOnlyPath does not
            // write there and MailSpoolSticky reports it (finding 225; it touches nothing if it finds links
            // or files of others, and if something does not add up it puts things back as they were).
            org.daemoxcp.mail.system.SieveRulesOwner.ensureAtBoot();
            org.daemoxcp.mail.system.MailSpoolSticky.ensureAtBoot();
            org.daemoxcp.mail.system.DovecotPrivilegedGroup.ensureAtBoot();

            // Dovecot's home for each mailbox in its home/ folder, not in the mail root: Dovecot's files
            // (the memory of auto-replies and forwards) showed up among the webmail's folders (DovecotHome
            // moves them into the home as vmail, verifies with doveadm user, and if it fails goes back as it
            // was).
            org.daemoxcp.mail.system.DovecotHome.ensureAtBoot();

            // The empty Maildir/ folders that the mailbox script created and Dovecot did not use (the mail is in
            // the root of the mailbox): removed with rmdir as vmail, which removes nothing that is not empty
            // (UnusedMaildir).
            org.daemoxcp.mail.system.UnusedMaildir.ensureAtBoot();

            // Postfix delivers to Dovecot through the socket in its own queue (0600, its own) and no longer
            // through port 24 or the 0666 socket, from which any process on the machine could deliver into any
            // mailbox (finding 234). In three stages, the mail is never left without a route; if something goes
            // wrong it goes back as it was.
            org.daemoxcp.mail.system.LmtpSocket.ensureAtBoot();
            // The user's Sieve scripts (ManageSieve, the webmail's "Filters") in their mail folder, and the
            // panel's rules before them: before, nothing was saved, the folder belonged to root (SieveStorage
            // verifies and rolls back).
            org.daemoxcp.mail.system.SieveStorage.ensureAtBoot();
            // The panel's Sieve rules already written without the forced keep at the end: with that, "Move" also
            // left the message in the INBOX and "Forward" without a copy kept one (SieveForcedKeep recompiles,
            // and if sievec does not accept it goes back as it was).
            org.daemoxcp.mail.system.SieveForcedKeep.ensureAtBoot();
            // The panel's rules rewritten from the database the way it writes them now, where they differ:
            // "Move" and "Copy" create the folder that does not exist (finding 229). Only the panel's files;
            // on the second boot it writes nothing.
            org.daemoxcp.mail.system.SieveRulesRefresh.ensureAtBoot(this.sieveGenerator);
            // The compiled form of the panel's rules that the auto-reply reset removed: without it, Dovecot
            // recompiles them at every delivery and writes an error in the maillog (VacationTracking recompiles
            // only the rules in that state).
            org.daemoxcp.mail.system.VacationTracking.ensureAtBoot();
            // The compiled form of the panel's rules made by another Pigeonhole (2.3 before the move to 2.4):
            // Dovecot recompiled them at every delivery with two errors in the maillog. It is replaced only where
            // it differs from what the installed sievec produces (finding 241); on the second boot it writes
            // nothing.
            org.daemoxcp.mail.system.SieveBinaries.ensureAtBoot();
            // The special folders (Drafts, Sent, Trash, Junk) marked for mail clients, and the spam that Rspamd
            // flags filed into Junk before any rule: no auto-reply nor forward on spam (SpecialFolders verifies
            // with IMAP, and if it fails goes back as it was).
            org.daemoxcp.mail.system.SpecialFolders.ensureAtBoot();
            // Rspamd learns from users: moved into Junk is spam, moved out of Junk is good mail (SpamLearning,
            // Dovecot 2.4: IMAPSieve deposits the message, the root part hands it to Rspamd with SpamLearner,
            // after RspamdController).
            org.daemoxcp.mail.system.SpamLearning.ensureAtBoot();

            // MySQL only from this machine and without the X protocol (33060 on all addresses),
            // syslogd without port 514, the mail in /var/vmail readable only by vmail, inside too.
            // Each one is verified, and if it fails goes back as it was; on the second boot they do nothing.
            org.daemoxcp.mail.system.MysqlListen.ensureAtBoot();
            // Postfix and Dovecot in MySQL with their own users, which read only the columns they use, and no
            // longer with the panel's one: after MysqlRoot (it needs MySQL's root) and MysqlListen (MySQL as it
            // really is).
            org.daemoxcp.mail.system.MailDbUsers.ensureAtBoot();
            // Every mailbox points to itself after the aliases (MailboxAddressMap): a catch-all takes only the
            // addresses that are neither aliases nor mailboxes. After MailDbUsers: the map copies the connection
            // of the aliases map.
            org.daemoxcp.mail.system.MailboxAddressMap.ensureAtBoot();
            // Whoever authenticates sends only from their own addresses (the mailbox, the aliases pointing to
            // it): before, a mailbox could send as another one, DKIM-signed, or as anyone (SenderLoginMap). Same
            // connection.
            org.daemoxcp.mail.system.SenderLoginMap.ensureAtBoot();

            // Mailbox quotas enforced by Dovecot 2.4, and checked by Postfix before accepting (DovecotQuota).
            // After MailDbUsers: Dovecot's MySQL user must already be able to read quota_mb.
            org.daemoxcp.mail.system.DovecotQuota.ensureAtBoot();

            // The mailboxes' sending limits: the panel acts as a policy service for Postfix (SendingLimits),
            // then Postfix asks it before every message that a mailbox sends.
            if (org.daemoxcp.mail.system.SendingLimits.start()) org.daemoxcp.mail.system.SendingLimits.ensurePostfix();

            // The counts of sent and received mail, from Postfix's log, every minute (MailLogStats): the
            // Statistics page reads them from email_statistics.
            org.daemoxcp.mail.system.MailLogStats.start();
            // The report's sender of earlier versions, saved when it is a real mailbox (PeriodicReport).
            org.daemoxcp.mail.system.ReportSender.ensureSenderAtBoot();
            org.daemoxcp.mail.system.SyslogNetwork.ensureAtBoot();
            org.daemoxcp.mail.system.VmailPermissions.ensureAtBoot();
            // rspamd entirely with its own user, the main process included: its ports are above 1023 and
            // its files are already its own (RspamdUser, with a real scan before and after).
            org.daemoxcp.mail.system.RspamdUser.ensureAtBoot();
            // The services behind rspamd only for it: redis on the Unix socket of the redis group (RedisSocket,
            // finding 235), clamd on the socket of the clamav group (ClamdSocket, 237), the controller only with
            // the password (RspamdController, 236).
            org.daemoxcp.mail.system.RedisSocket.ensureAtBoot();
            org.daemoxcp.mail.system.ClamdSocket.ensureAtBoot();
            org.daemoxcp.mail.system.RspamdController.ensureAtBoot();
            // Whoever authenticates writes in From only an address of their own: the envelope is checked by
            // Postfix (SenderLoginMap), the From by an Rspamd rule, which knows from the milter who authenticated
            // (HeaderFromCheck).
            org.daemoxcp.mail.system.HeaderFromCheck.ensureAtBoot();
            // Rspamd signs only the domains with their own DKIM key: no more "cannot load dkim key" for the
            // others (DkimFallback).
            org.daemoxcp.mail.system.DkimFallback.ensureAtBoot();
            // The messages that users move into Junk or out of it, to Rspamd with the controller's password
            // (SpamLearning).
            org.daemoxcp.mail.system.SpamLearner.start();

            // Auto-setup Postfix aliases: creates /etc/aliases (or /etc/mail/aliases) if missing
            // + compiles the .db. Fixes the common error "open database /etc/aliases.db: No such file".
            // Idempotent: if everything is OK it does nothing.
            try {
                new org.daemoxcp.mail.security.PostfixAliasesManager().ensureAtBoot();
            } catch (Throwable t) {
                LOGGER.warning("PostfixAliases ensureAtBoot failed: " + t.getMessage());
            }

            // Postfix as the local MTA on servers installed before the installer did it:
            // after the aliases, because without aliases.db the system mail would stay in the queue.
            // Idempotent, and it activates nothing if the system mail would bounce.
            org.daemoxcp.mail.system.LocalMtaRepair.ensureAtBoot();
            // The Cloudflare record comments written in Italian before 2026-10-30 switch to English
            // (finding 211): only the comment, in a thread of its own.
            org.daemoxcp.mail.security.CloudflareCommentsEnglish.ensureAtBoot(cloudflareManager, Main.mailDatabase);
            // inet_protocols written explicitly with the value in use: without it, the script of every postfix
            // update writes ipv4 and on restart IPv6 disappears (findings 42, 207). It changes nothing in what
            // Postfix does.
            org.daemoxcp.mail.system.PostfixInetProtocols.ensureAtBoot();
            // The address family chosen in Settings (IpFamily): Postfix, Dovecot, nginx. Without a choice it does
            // nothing.
            org.daemoxcp.mail.system.IpFamily.ensureAtBoot();
            // The jar name without a version (0.9.0): on earlier servers, the daemoxcp-mail.jar link.
            org.daemoxcp.mail.system.JarName.ensureAtBoot();

            // Roundcube with its own user and its own php-fpm pool, no longer with nginx's user: on
            // servers installed earlier. Before the SSO plugin, which gives its configuration to the group
            // the webmail runs with.
            // php.ini if missing (the production server ran on the values compiled in) and
            // security.limit_extensions in Roundcube's pool (PhpHardening, finding 238); before RoundcubeUser,
            // which goes over the owners again.
            org.daemoxcp.mail.system.PhpHardening.ensureAtBoot();
            org.daemoxcp.mail.system.RoundcubeUser.ensureAtBoot();
            // php-fpm's master as roundcube, not root (after RoundcubeUser: the pool must be its own already).
            org.daemoxcp.mail.system.PhpFpmMaster.ensureAtBoot();

            // The Dovecot master user with which "Open webmail" logs in: the installation scripts
            // left it without a hash (or in a file that Dovecot could not read). Before the SSO plugin
            // and whatever later tries a real login with it.
            org.daemoxcp.mail.system.DovecotMasterUser.ensureAtBoot();

            // Start auto-renewal for certificates (before that, in the same thread, acme.sh moves from root
            // to the acme user: AcmeUser.ensureAtBoot)
            acmeManager.startAutoRenewal();

            // Start DKIM rotation scheduler (polls DNS propagation hourly)
            this.dkimRotationScheduler = new DkimRotationScheduler(Main.mailDatabase, dkimManager);
            this.dkimRotationScheduler.start();

            // The periodic report: it can read the certificate only if it is given to it.
            org.daemoxcp.mail.system.PeriodicReport.link(this.acmeManager);
            this.periodicReport = new org.daemoxcp.mail.system.PeriodicReport();
            this.periodicReport.start();

            // A new version of the panel among the GitHub releases, once a day (ReleaseCheck): the dashboard, the
            // Updates page and the periodic report say so. Nothing is downloaded and nothing is installed.
            org.daemoxcp.mail.system.ReleaseCheck.start();

            // Cloudflare's addresses kept up to date, once a day (CloudflareRanges): the trust in CF-Connecting-IP
            // and pf's table of the panel's port follow the official lists, when they pass the checks.
            org.daemoxcp.mail.security.CloudflareRanges.start();

            // Auto-install/update Roundcube SSO plugin if Roundcube is installed
            // (and the webmail password change that goes through the panel)
            autoInstallSsoPlugin();

            // The webmail logs into MySQL with its own user (roundcube, only Roundcube's database) and
            // no longer with the panel's: on servers installed earlier. After the SSO plugin,
            // because the check does a real login like the "Open webmail" button.
            org.daemoxcp.mail.system.RoundcubeDbUser.ensureAtBoot(ssoManager);
            // AES-256-CBC for the IMAP password in the Roundcube session, not DES-EDE3-CBC (RoundcubeCipher,
            // finding 239).
            org.daemoxcp.mail.system.RoundcubeCipher.ensureAtBoot(ssoManager);

            // The password of the panel's MySQL user changed once: on servers installed earlier it sat for years
            // in the webmail's config.inc.php (finding 232). After RoundcubeDbUser and MailDbUsers: nobody else
            // uses it any more. With MySQL's dual password nothing stops; if something does not add up, MySQL
            // goes back as it was.
            org.daemoxcp.mail.system.PanelDbPassword.ensureAtBoot();

            // After: the webmail no longer writes passwords in clear text, the remaining ones get fixed
            repairPlaintextMailboxPasswords();

            // Which user each service runs as, and the warnings in the log: the renewal thread
            // reports it, after the acme.sh migration (AcmeManager.startAutoRenewal).
        }
    }

    /**
     * The mailboxes whose password the webmail had written in clear text (the sql driver of Roundcube's
     * password plugin, algorithm 'clear'): bcrypt hash and copy into the vault. On an already running
     * server it happens at the first boot of the new version; after that it finds nothing more.
     */
    private void repairPlaintextMailboxPasswords() {
        try {
            int n = Main.mailDatabase.mailboxStore.repairPlaintextMailboxPasswords();
            if (n > 0) {
                LOGGER.warning("Mailbox passwords stored in clear text by the webmail: " + n + " rewritten as bcrypt hash with the encrypted copy");
                logAudit("MAILBOX_PASSWORDS_REPAIRED", "127.0.0.1", "count=" + n);
            }
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Repairing clear-text mailbox passwords failed", e);
        }
    }

    /** The columns added by later versions, for earlier installations. */
    private void ensureSchemaUpgrades() {
        try {
            Main.mailDatabase.schema.ensureColumnUpgrades();
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Schema upgrade failed", e);
        }
        // The dates earlier versions wrote an hour early, when MySQL's session was not in UTC: once, after the columns
        // and before anything below writes one
        org.daemoxcp.mail.database.UtcSession.atBoot(Main.mailDatabase);
        // The asymmetric-key vault: the key pair, then the earlier copies re-encrypted with the public key.
        try {
            org.daemoxcp.mail.security.PasswordVault.ensureKeyPair();
            org.daemoxcp.mail.security.PasswordVault.Reencrypted r = org.daemoxcp.mail.security.PasswordVault.reencryptOldCopies(Main.mailDatabase);
            if (r.failed() > 0)
                LOGGER.warning("[PasswordVault] " + r.failed() + " password copies of before not readable: they stay as they are (master.key, root only)");
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "[PasswordVault] the copies of before were not encrypted again", e);
        }
    }

    /**
     * Automatically install or update the Roundcube SSO plugin at startup.
     * This ensures the plugin is always up-to-date with the panel version.
     */
    private void autoInstallSsoPlugin() {
        if (ssoManager == null) return;

        // Only the log reads what comes back, and the log is English: at startup the process language is Italian, and
        // until 15/12/2026 a failure reached the log in Italian
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        try {
            RoundcubeSsoManager.SsoStatus status = ssoManager.getStatus();

            // If Roundcube is installed, ensure SSO plugin is installed and up-to-date
            if (status.roundcubeInstalled) {
                LOGGER.info("Roundcube detected, checking SSO plugin...");

                // Always reinstall to ensure plugin is up-to-date
                RoundcubeSsoManager.InstallResult result = ssoManager.installPlugin();

                if (result.success) {
                    LOGGER.info("Roundcube SSO plugin installed/updated successfully");
                } else {
                    LOGGER.warning("Failed to install SSO plugin: " + result.error);
                }
            }
        } catch (Exception e) {
            LOGGER.warning("Error during SSO plugin auto-install: " + e.getMessage());
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }
    }

    public void start() {
        // Virtual threads (Java 21+): each request runs on a very lightweight
        // virtual thread instead of a platform thread from a fixed pool of 10.
        // Advantages:
        //  - no practical limit on the number of concurrent requests
        //  - when a request blocks on I/O (e.g. fail2ban-client, shell command,
        //    DB query), the carrier thread goes on to serve another -> no starvation
        //  - memory: ~200 bytes/virtual thread vs ~1MB/platform thread
        if (mode == Mode.ROOT_PART) {
            // No port: the APIs arrive from the socket (serveForwarded). Sessions are created and removed by
            // the root part (A), with this boot's key, which the web part asks it for: those of the previous
            // boot are already invalid, and here they are removed from the database too. Then the repairs and
            // the background jobs, as today.
            if (Main.mysqlAvailable && !Main.setupRequired && Main.sessions != null) {
                int closed = Main.sessions.beginRun();
                if (closed > 0) LOGGER.info("Closed " + closed + " panel session(s) of the previous start: every administrator signs in again");
            }
            initializeManagers();
            LOGGER.info(org.daemoxcp.mail.system.Product.NAME + " root part ready: no network port, the web part forwards the API on "
                    + org.daemoxcp.mail.system.PanelSeparation.socket());
            return;
        }
        server.setExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());
        // Sessions belong to this boot of the jar (finding 184): those from before are already
        // invalid (WebSessions has a new key), and here they are removed from the database too. The port
        // is already taken (the constructor): a second process that cannot serve touches nothing. Not the
        // web part: the key belongs to the root part, which has already removed them, and the web part does
        // not write sessions (A).
        if (mode != Mode.WEB_PART && Main.mysqlAvailable && !Main.setupRequired && Main.sessions != null) {
            int closed = Main.sessions.beginRun();
            if (closed > 0) LOGGER.info("Closed " + closed + " panel session(s) of the previous start: every administrator signs in again");
        }
        server.start();
        if (mode == Mode.WEB_PART) {
            // The web part's handlers that use it (the blacklist check): MySQL and network, no root.
            if (Main.mailDatabase != null && Main.mysqlAvailable) this.dnsGenerator = new DnsRecordsGenerator(Main.mailDatabase);
            LOGGER.info(org.daemoxcp.mail.system.Product.NAME + " web part started on port " + port + " as " + System.getProperty("user.name")
                    + ": the signed-in API go to the root part");
            return;
        }
        initializeManagers();
        LOGGER.info(org.daemoxcp.mail.system.Product.NAME + " server started on port " + port + " (virtual threads enabled)");
    }

    public Mode mode() { return mode; }

    /**
     * The web part did not start: this server takes the port and serves everything from root, as before.
     * The routes already have the real handlers (forwarding exists only in WEB_PART).
     */
    public void becomeLegacy() throws IOException {
        if (mode != Mode.ROOT_PART) return;
        mode = Mode.LEGACY;
        server = newHttpsServer();
        for (Object[] d : declared) createContext((String) d[0], (Access) d[1], (HttpHandler) d[2]);
    }

    public void stop() {
        LOGGER.info("Stopping " + org.daemoxcp.mail.system.Product.NAME + " server...");

        // Stop ACME auto-renewal scheduler first
        if (acmeManager != null) {
            try {
                acmeManager.stopAutoRenewal();
            } catch (Exception e) {
                // Ignore
            }
        }

        // Stop HTTP server immediately
        try {
            if (server != null) server.stop(0);
        } catch (Exception e) {
            // Ignore
        }

        LOGGER.info(org.daemoxcp.mail.system.Product.NAME + " server stopped");

        // Force exit after a short delay if still hanging
        new Thread(() -> {
            try {
                Thread.sleep(2000);
                System.out.println("Forcing exit...");
                System.exit(0);
            } catch (InterruptedException e) {
                // Ignore
            }
        }).start();
    }

    // ============== SSL SETUP ==============

    private SSLContext createSSLContext() throws Exception {
        String jarDir = getJarDirectory();
        Path keystorePath = Paths.get(jarDir, org.daemoxcp.mail.system.Product.SLUG + ".jks");
        String keystorePassword = org.daemoxcp.mail.system.Product.SLUG;

        if (!Files.exists(keystorePath)) {
            LOGGER.info("Generating self-signed SSL certificate...");
            generateSelfSignedCertificate(keystorePath.toString(), keystorePassword);
        }

        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (FileInputStream fis = new FileInputStream(keystorePath.toFile())) {
            keyStore.load(fis, keystorePassword.toCharArray());
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
        kmf.init(keyStore, keystorePassword.toCharArray());

        TrustManagerFactory tmf = TrustManagerFactory.getInstance("SunX509");
        tmf.init(keyStore);

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());

        return sslContext;
    }

    /**
     * Create SSL context from PEM certificate and key content
     * The certificate (with its chain) and the private key both come as PEM text.
     */
    private SSLContext createSSLContextFromPEM(String certContent, String keyContent) throws Exception {
        System.out.println("\n========== SSL CONTEXT CREATION DEBUG ==========");

        // Normalize certificate content (fix newlines)
        certContent = normalizePEM(certContent);
        keyContent = normalizePEM(keyContent);

        System.out.println("Certificate content length: " + certContent.length());
        System.out.println("Key content length: " + keyContent.length());
        System.out.println("Certificate starts with: " + certContent.substring(0, Math.min(50, certContent.length())));

        java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");

        // Load all certificates from the cert content (may contain chain)
        List<java.security.cert.X509Certificate> certChain = new ArrayList<>();
        try (java.io.InputStream certStream = new java.io.ByteArrayInputStream(certContent.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            java.util.Collection<? extends java.security.cert.Certificate> certs = cf.generateCertificates(certStream);
            for (java.security.cert.Certificate c : certs) {
                java.security.cert.X509Certificate x509 = (java.security.cert.X509Certificate) c;
                certChain.add(x509);
                System.out.println("Loaded certificate: " + x509.getSubjectX500Principal().getName());
            }
        } catch (Exception e) {
            System.err.println("ERROR loading certificate: " + e.getMessage());
            e.printStackTrace();
            throw e;
        }

        if (certChain.isEmpty()) {
            throw new IllegalArgumentException("No valid certificates found in certificate content");
        }
        System.out.println("Loaded " + certChain.size() + " certificate(s)");

        // Load private key
        System.out.println("Loading private key...");
        java.security.PrivateKey privateKey = loadPrivateKeyFromString(keyContent);
        System.out.println("Private key loaded successfully. Algorithm: " + privateKey.getAlgorithm());

        // Build certificate chain array
        java.security.cert.Certificate[] chainArray = certChain.toArray(new java.security.cert.Certificate[0]);

        // Create key store with full certificate chain
        KeyStore keystore = KeyStore.getInstance(KeyStore.getDefaultType());
        keystore.load(null, null);

        // Set the private key with the FULL certificate chain
        keystore.setKeyEntry("server-key", privateKey, new char[0], chainArray);

        // Also add certificates to trust store
        for (int i = 0; i < certChain.size(); i++) {
            keystore.setCertificateEntry("cert-" + i, certChain.get(i));
        }

        // Create key manager factory
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keystore, new char[0]);

        // Create trust manager factory
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(keystore);

        // Create SSL context - try TLS 1.3 first, fallback to TLS
        SSLContext sslContext;
        try {
            sslContext = SSLContext.getInstance("TLSv1.3");
            System.out.println("Using TLSv1.3");
        } catch (Exception e) {
            sslContext = SSLContext.getInstance("TLS");
            System.out.println("Fallback to TLS (TLSv1.3 not available)");
        }
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());

        System.out.println("SSL Context created successfully with " + certChain.size() + " certificate(s)");
        System.out.println("================================================\n");

        LOGGER.info("SSL context created from PEM content");
        return sslContext;
    }

    /**
     * Normalizes PEM content by fixing newlines and removing extra whitespace.
     */
    private String normalizePEM(String pem) {
        return org.daemoxcp.mail.security.PemTls.normalize(pem);
    }

    /**
     * Load private key from PEM string
     */
    private java.security.PrivateKey loadPrivateKeyFromString(String keyContent) throws Exception {
        // The same read as the check of menu option 2 (PemTls, finding 243).
        return org.daemoxcp.mail.security.PemTls.privateKey(keyContent);
    }

    private void generateSelfSignedCertificate(String keystorePath, String password) {
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder(
                "keytool", "-genkeypair",
                "-alias", org.daemoxcp.mail.system.Product.SLUG,
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-validity", "3650",
                "-keystore", keystorePath,
                "-storepass", password,
                "-keypass", password,
                "-dname", "CN=DaemoxCP Mail, OU=Mail, O=FreeBSD, L=Unknown, ST=Unknown, C=US"
            );
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.inheritIO();
            Process p = pb.start();
            p.waitFor();
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Failed to generate certificate", e);
        }
    }

    // ============== AUTH HELPERS ==============

    /** The session of the current request, looked up only once: {exchange, result}. */
    private static final ThreadLocal<Object[]> CURRENT_SESSION = new ThreadLocal<>();

    /**
     * The valid session of this request (cookie __Host-DaemoxCPMail, in the database). It is looked
     * up once: the CSRF filter, the handler and the page all ask for it. Each route's filter
     * forgets it at the end of the request.
     */
    @SuppressWarnings("unchecked")
    Optional<WebSessions.Current> currentSession(HttpExchange exchange) {
        Object[] cached = CURRENT_SESSION.get();
        if (cached != null && cached[0] == exchange) return (Optional<WebSessions.Current>) cached[1];
        Optional<WebSessions.Current> session = Optional.empty();
        if (Main.mysqlAvailable && !Main.setupRequired && Main.sessions != null) {
            session = Main.sessions.check(cookieValue(exchange, WebSessions.COOKIE),
                    exchange.getRequestHeaders().getFirst("User-Agent"),
                    !"1".equals(exchange.getRequestHeaders().getFirst(WebSessions.BACKGROUND_HEADER)));
        }
        CURRENT_SESSION.set(new Object[]{exchange, session});
        return session;
    }

    /** After a login or a logout the request's session changes: the one looked up is forgotten. */
    static void forgetCurrentSession() {
        CURRENT_SESSION.remove();
        org.daemoxcp.mail.database.CatalogGuard.forgetSession();
    }

    // ============== THE SEPARATED PANEL: FORWARDING ==============

    /**
     * The root part: a request that the web part passed to it on the socket (RootChannel). Only an API of
     * a logged-in user is accepted, and not one of those that stay in the web part. The logged-in user is
     * reread from the database: the session must still exist and belong to that administrator, and role,
     * permissions and recent confirmation are those in the database, not those the web part claims. Then
     * the same permission check as for every request (accessAllowed) and the same handler as today.
     */
    public void serveForwarded(RootChannel.Request r, ForwardedExchange exchange) throws IOException {
        if (r.route().startsWith("/op/")) {
            serveOperation(r, exchange);
            return;
        }
        if (r.route().equals("/api/login")) {
            serveSignIn(r, exchange);
            return;
        }
        if (WEBMAIL_ROUTES.contains(r.route())) {
            serveWebmail(r, exchange);
            return;
        }
        Access access = routes.get(r.route());
        HttpHandler handler = handlers.get(r.route());
        I18n.setCurrent(I18n.LANGUAGES.contains(r.lang()) ? r.lang() : I18n.FALLBACK_LANGUAGE);
        try {
            if (mode != Mode.ROOT_PART || access == null || handler == null || access.kind() != Access.Kind.API
                    || WEB_LOCAL_API.contains(r.route()) || !r.route().equals(r.path())) {
                LOGGER.warning("Root part: forwarded request refused (route " + r.route() + ", path " + r.path() + ")");
                logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " path=" + r.path());
                sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                return;
            }
            // The closed list (RootGate): the route's method, the shape of each value, the strict one for
            // parameters that end up in commands and configurations. The reason goes in the log, never the value.
            String refused = RootGate.check(r);
            if (refused != null) {
                LOGGER.warning("Root part: forwarded request refused: " + refused);
                logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " " + refused);
                sendJsonError(exchange, 400, I18n.tr("server.rootPart.refused"));
                return;
            }
            Optional<WebSessions.Current> session = Main.sessions.forwarded(r.sessionId(), r.adminId());
            if (session.isEmpty() && WebSessions.lastCheckFailed()) {
                databaseUnavailable(exchange, false);
                return;
            }
            if (session.isEmpty()) {
                if (!WebSessions.lastCheckFailed()) exchange.getResponseHeaders().set(SESSION_ENDED_HEADER, "ended");
                sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
                return;
            }
            // As on the port (HeadExchange): the handler serves a HEAD like a GET, and the body is discarded.
            // The web part already passes them as GET; a HEAD arrives here only if someone writes it on the
            // socket.
            HttpExchange ex = "HEAD".equals(r.method()) ? new HeadExchange(exchange) : exchange;
            CURRENT_SESSION.set(new Object[]{ex, session});
            if (!accessAllowed(ex, access)) return;
            if (restartLocked(ex, access, r.route())) return;
            if (confirmationMissing(ex, access)) return;
            handler.handle(ex);
        } finally {
            I18n.clearCurrent();
            forgetCurrentSession();
        }
    }

    /**
     * The root part: the login (POST /api/login), which the web part passes to it without an administrator
     * (A). The web part has already checked Host and the CSRF token of the login page, which is bound to its
     * cookie __Host-DaemoxCPMailPre: that cookie does not arrive here. The rest is decided by the root part:
     * passkeys and codes with the challenges in its memory, the session in the database, the cookie in the
     * response, which the web part lets through only from here.
     */
    private void serveSignIn(RootChannel.Request r, ForwardedExchange exchange) throws IOException {
        I18n.setCurrent(I18n.LANGUAGES.contains(r.lang()) ? r.lang() : I18n.FALLBACK_LANGUAGE);
        try {
            if (mode != Mode.ROOT_PART || !r.route().equals(r.path()) || r.query() != null || r.adminId() != 0 || r.sessionId() != 0) {
                LOGGER.warning("Root part: sign-in request refused (" + r.method() + " " + r.path() + ")");
                logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " path=" + r.path());
                sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                return;
            }
            String refused = RootGate.check(r);
            if (refused != null) {
                LOGGER.warning("Root part: sign-in request refused: " + refused);
                logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " " + refused);
                sendJsonError(exchange, 400, I18n.tr("server.rootPart.refused"));
                return;
            }
            auth.handleLogin(exchange, false);
        } finally {
            I18n.clearCurrent();
            forgetCurrentSession();
        }
    }

    /**
     * The root part: one of the two webmail routes (password change, copy into the vault), which the web
     * part passes to it without an administrator after checking that the caller is the webmail on the same
     * machine. The root part does not see that check and does not need it: it changes or copies a password
     * only if the current one matches the hash (bcrypt), with its own attempt limit per mailbox. Whoever had
     * taken over the web part gets no more than someone who already knows the mailbox's password.
     */
    private void serveWebmail(RootChannel.Request r, ForwardedExchange exchange) throws IOException {
        I18n.setCurrent(I18n.LANGUAGES.contains(r.lang()) ? r.lang() : I18n.FALLBACK_LANGUAGE);
        try {
            if (mode != Mode.ROOT_PART || !r.route().equals(r.path()) || r.query() != null || r.adminId() != 0
                    || r.sessionId() != 0 || !"POST".equals(r.method())) {
                LOGGER.warning("Root part: webmail request refused (" + r.method() + " " + r.path() + ")");
                logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " path=" + r.path());
                sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                return;
            }
            String refused = RootGate.check(r);
            if (refused != null) {
                LOGGER.warning("Root part: webmail request refused: " + refused);
                logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " " + refused);
                sendJsonError(exchange, 400, I18n.tr("server.rootPart.refused"));
                return;
            }
            if (r.route().equals(org.daemoxcp.mail.integration.WebmailPasswordConfig.PATH)) webmail.handlePasswordChange(exchange, false);
            else if (r.route().equals(org.daemoxcp.mail.integration.WebmailPasswordConfig.CLEANUP_PATH)) webmail.handleCleanup(exchange, false);
            else webmail.handleVaultCopy(exchange, false);
        } finally {
            I18n.clearCurrent();
            forgetCurrentSession();
        }
    }

    /**
     * The root part: a closed operation (rootOperations) requested by the web part. POST only, no body,
     * the path equal to the name; the session must still exist, and the role from the database must have
     * one of the operation's permissions. Without a session there is only session-key: the session key of
     * this boot, which the web part asks for at startup (only the web part's user gets into the socket,
     * SO_PEERCRED).
     */
    private void serveOperation(RootChannel.Request r, ForwardedExchange exchange) throws IOException {
        I18n.setCurrent(I18n.LANGUAGES.contains(r.lang()) ? r.lang() : I18n.FALLBACK_LANGUAGE);
        try {
            if (r.route().equals("/op/session-key")) {
                if (mode != Mode.ROOT_PART || !"POST".equals(r.method()) || !r.route().equals(r.path())
                        || r.body().length > 0 || r.query() != null || r.adminId() != 0 || r.sessionId() != 0) {
                    sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                    return;
                }
                byte[] key = WebSessions.runKeyForWebPart();
                sendJsonResponse(exchange, new JSONObject().put("success", true).put("key", Base64.getEncoder().encodeToString(key)));
                java.util.Arrays.fill(key, (byte) 0);
                return;
            }
            if (r.route().equals("/op/restart-state")) {
                // The web part cannot see the root's processes (see_other_uids=0): it asks here, for its routes.
                // A valid session is enough: it is the same fact that the banner shows to whoever can see the
                // system.
                if (mode != Mode.ROOT_PART || !"POST".equals(r.method()) || !r.route().equals(r.path())
                        || r.body().length > 0 || r.query() != null) {
                    sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                    return;
                }
                if (Main.sessions.forwarded(r.sessionId(), r.adminId()).isEmpty()) {
                    sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
                    return;
                }
                org.daemoxcp.mail.system.RestartLock.State st = org.daemoxcp.mail.system.RestartLock.current();
                sendJsonResponse(exchange, new JSONObject().put("success", st.known())
                        .put("scheduled", st.scheduled()).put("at", st.at()));
                return;
            }
            RootOperation op = rootOperations().get(r.route().substring("/op/".length()));
            if (mode != Mode.ROOT_PART || op == null || !"POST".equals(r.method()) || !r.route().equals(r.path())
                    || r.body().length > 0 || r.query() != null) {
                LOGGER.warning("Root part: operation refused (" + r.method() + " " + r.route() + ")");
                logAudit("FORWARD_REFUSED", r.clientIp(), "operation=" + r.route());
                sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                return;
            }
            Optional<WebSessions.Current> session = Main.sessions.forwarded(r.sessionId(), r.adminId());
            if (session.isEmpty()) {
                sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
                return;
            }
            if (op.anyOf().stream().noneMatch(p -> AuthStore.may(session.get().admin(), p))) {
                logAudit("PERMISSION_DENIED", r.clientIp(), "user=" + session.get().admin().username() + " operation=" + r.route());
                sendJsonError(exchange, 403, I18n.tr("server.access.forbidden"));
                return;
            }
            op.work().accept(session.get(), r);
            sendJsonResponse(exchange, new JSONObject().put("success", true));
        } finally {
            I18n.clearCurrent();
        }
    }

    /**
     * The web part asks the root part for a closed operation, on behalf of whoever made the current request
     * (the thread's session). If the root part does not answer, the log says so: the change in MySQL is
     * there anyway, and Dovecot creates the folders at the first login.
     */
    @SuppressWarnings("unchecked")
    private void askRoot(String operation) {
        Object[] cached = CURRENT_SESSION.get();
        Optional<WebSessions.Current> s = cached == null ? Optional.empty() : (Optional<WebSessions.Current>) cached[1];
        if (s.isEmpty()) {
            LOGGER.warning("Web part: root operation " + operation + " asked outside a signed-in request: not sent");
            return;
        }
        HttpExchange ex = (HttpExchange) cached[0];
        String route = "/op/" + operation;
        RootChannel.Request req = new RootChannel.Request(route, "POST", route, null, Map.of(), getClientIp(ex), I18n.current(),
                s.get().admin().id(), s.get().id(), null);
        try (RootChannel.Exchange answer = RootChannel.send(org.daemoxcp.mail.system.PanelSeparation.socket(), req)) {
            String body = new String(answer.body().readAllBytes(), StandardCharsets.UTF_8);
            if (answer.head().status() != 200)
                LOGGER.warning("Web part: the root part refused " + operation + " (" + answer.head().status() + " " + body + ")");
        } catch (IOException e) {
            LOGGER.warning("Web part: the root part did not do " + operation + ": " + e.getMessage());
        }
    }

    /**
     * The web part: an API of a logged-in user, which has already passed Host, language, permission and
     * CSRF, goes to the root part with who asked for it (administrator and session id), the IP and the
     * language. Never the cookies nor the token: see RootChannel. The response comes back as it is,
     * without Set-Cookie.
     */
    private void forwardToRoot(HttpExchange exchange, String route) throws IOException {
        try {
            Optional<WebSessions.Current> session = currentSession(exchange);
            if (session.isEmpty()) {
                sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
                return;
            }
            byte[] body = RootChannel.readBody(exchange.getRequestBody());
            if (body == null) {
                sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            relay(exchange, route, session.get().admin().id(), session.get().id(), body, false);
        } catch (IOException e) {
            if (exchange.getResponseCode() == -1) {
                try { sendJsonError(exchange, 502, I18n.tr("server.rootPart.unavailable")); } catch (IOException ignored) { }
            }
            LOGGER.log(Level.FINE, "Web part: forwarding " + route + " failed", e);
        } finally {
            exchange.close();
        }
    }

    /**
     * The web part: one of the two webmail routes. Here only what the root part cannot see, i.e. that the
     * caller is the webmail on the same machine (loopback without a proxy, with its key), and a POST;
     * otherwise 404 or 405 as today, without bothering the root part. Then the request goes to the root
     * part without an administrator.
     */
    private void forwardWebmail(HttpExchange exchange, String route) throws IOException {
        try {
            if (WebmailPasswordHandler.callerRefused(exchange)) return;
            byte[] body = RootChannel.readBody(exchange.getRequestBody());
            if (body == null || body.length > WebmailPasswordHandler.maxBody()) {
                sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            relay(exchange, route, 0, 0, body, false);
        } catch (IOException e) {
            if (exchange.getResponseCode() == -1) {
                try { sendJsonError(exchange, 502, I18n.tr("server.rootPart.unavailable")); } catch (IOException ignored) { }
            }
            LOGGER.log(Level.FINE, "Web part: forwarding " + route + " failed", e);
        } finally {
            exchange.close();
        }
    }

    /** How large a login request can be (like AuthHandlers). */
    private static final int SIGN_IN_MAX_BODY = 32 * 1024;

    /**
     * The web part: the login (POST /api/login) is decided by the root part (A). Here only what the root
     * part cannot see: the CSRF token of the login page, bound to this browser's __Host-DaemoxCPMailPre
     * cookie. Then the request goes to the root part without an administrator, and from its response only
     * one cookie passes, the one of the session that the root part created.
     */
    private void forwardSignIn(HttpExchange exchange) throws IOException {
        try {
            addSecurityHeaders(exchange);
            if (!"POST".equals(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set("Allow", "POST");
                sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
            byte[] body = RootChannel.readBody(exchange.getRequestBody());
            if (body == null || body.length > SIGN_IN_MAX_BODY) {
                sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                return;
            }
            JSONObject req;
            try {
                req = new JSONObject(new String(body, StandardCharsets.UTF_8));
            } catch (org.json.JSONException e) {
                sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                return;
            }
            if (!WebSessions.validPreLoginCsrf(cookieValue(exchange, WebSessions.PRE_COOKIE), req.optString("csrf_token", ""))) {
                logAudit("CSRF_FAILURE", getClientIp(exchange), "login page token");
                sendJsonError(exchange, 403, I18n.tr("server.csrfInvalid"));
                return;
            }
            relay(exchange, "/api/login", 0, 0, body, true);
            forgetCurrentSession();
        } catch (IOException e) {
            if (exchange.getResponseCode() == -1) {
                try { sendJsonError(exchange, 502, I18n.tr("server.rootPart.unavailable")); } catch (IOException ignored) { }
            }
            LOGGER.log(Level.FINE, "Web part: forwarding the sign-in failed", e);
        } finally {
            exchange.close();
        }
    }

    /**
     * The request to the root part and its response to the browser. No Set-Cookie passes from the root
     * part, except, if sessionCookie, the session's one (the login).
     */
    private void relay(HttpExchange exchange, String route, long adminId, long sessionId, byte[] body,
                       boolean sessionCookie) throws IOException {
        Map<String, String> headers = new java.util.LinkedHashMap<>();
        for (String h : RootChannel.HEADERS) {
            String v = exchange.getRequestHeaders().getFirst(h);
            if (v == null) continue;
            if (v.length() > 512) v = v.substring(0, 512);
            // A value outside printable ASCII would be refused by the root part: it is not sent, and that is it.
            if (v.matches("[\\x20-\\x7E]*")) headers.put(h, v);
        }
        java.net.URI uri = exchange.getRequestURI();
        RootChannel.Request request = new RootChannel.Request(route, exchange.getRequestMethod(), uri.getRawPath(),
                uri.getRawQuery(), headers, getClientIp(exchange), I18n.current(), adminId, sessionId, body);
        RootChannel.Exchange answer;
        try {
            answer = RootChannel.send(org.daemoxcp.mail.system.PanelSeparation.socket(), request);
        } catch (IOException e) {
            LOGGER.warning("Web part: the root part does not answer on " + org.daemoxcp.mail.system.PanelSeparation.socket()
                    + ": " + e.getMessage());
            sendJsonError(exchange, 503, I18n.tr("server.rootPart.unavailable"));
            return;
        }
        try (answer) {
            // The root part's headers replace those with the same name that the web part may have already set
            // (the root part sets the security headers too): no duplicates.
            Headers out = exchange.getResponseHeaders();
            Set<String> fromRoot = new HashSet<>();
            for (String[] kv : answer.head().headers()) {
                String k = kv[0].toLowerCase(java.util.Locale.ROOT);
                if (ForwardedExchange.HOP_BY_HOP.contains(k)) continue;
                if (k.equals("set-cookie") && !(sessionCookie && kv[1].startsWith(WebSessions.COOKIE + "="))) {
                    LOGGER.warning("Web part: a Set-Cookie from the root part on " + route + " was dropped");
                    continue;
                }
                if (fromRoot.add(k)) out.set(kv[0], kv[1]);
                else out.add(kv[0], kv[1]);
            }
            long length = answer.head().length();
            exchange.sendResponseHeaders(answer.head().status(), length);
            if (length == -1) return;
            try (OutputStream os = exchange.getResponseBody()) {
                if (length > 0) {
                    long copied = answer.body().transferTo(os);
                    if (copied != length) LOGGER.warning("Web part: " + route + " answered " + copied + " bytes of " + length);
                } else {
                    answer.body().transferTo(os);
                }
            }
        }
    }

    /**
     * The web part, at startup: the session key of this boot of the root part (A). It tries for a while,
     * because the root part opens the socket before starting the web part but may still be busy. Null if it
     * does not answer: then the web part does not start (daemon restarts it).
     */
    public static byte[] sessionKeyFromRoot(long waitMs) {
        long until = System.currentTimeMillis() + waitMs;
        String last = "";
        while (true) {
            RootChannel.Request req = new RootChannel.Request("/op/session-key", "POST", "/op/session-key", null, Map.of(),
                    "127.0.0.1", "en", 0, 0, null);
            try (RootChannel.Exchange answer = RootChannel.send(org.daemoxcp.mail.system.PanelSeparation.socket(), req)) {
                String body = new String(answer.body().readAllBytes(), StandardCharsets.UTF_8);
                if (answer.head().status() == 200) {
                    byte[] key = Base64.getDecoder().decode(new JSONObject(body).getString("key"));
                    if (key.length == 32) return key;
                }
                last = "status " + answer.head().status();
            } catch (Exception e) {
                last = e.getMessage();
            }
            if (System.currentTimeMillis() > until) {
                LOGGER.warning("Web part: no session key from the root part (" + last + ")");
                return null;
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
    }

    boolean isAuthenticated(HttpExchange exchange) {
        return currentSession(exchange).isPresent();
    }

    /** The value of a request cookie, or null. */
    static String cookieValue(HttpExchange exchange, String name) {
        List<String> headers = exchange.getRequestHeaders().get("Cookie");
        if (headers == null) return null;
        for (String header : headers) {
            for (String part : header.split(";")) {
                String p = part.trim();
                if (p.startsWith(name + "=")) return p.substring(name.length() + 1);
            }
        }
        return null;
    }

    private String getCsrfToken(HttpExchange exchange) {
        return currentSession(exchange).map(s -> WebSessions.csrfToken(s.token())).orElse(null);
    }

    /**
     * The CSRF token of the pages before login (login, installation): the HMAC of the cookie
     * __Host-DaemoxCPMailPre, which is created here if missing. Nothing on the server: before, every
     * visit to the login page opened a session in memory.
     */
    private String preLoginToken(HttpExchange exchange) {
        String current = cookieValue(exchange, WebSessions.PRE_COOKIE);
        String value = WebSessions.preLoginCookieValue(current);
        if (!value.equals(current)) exchange.getResponseHeaders().add("Set-Cookie", WebSessions.preCookieHeader(value));
        return WebSessions.preLoginCsrf(value);
    }

    // ============== PAGE HANDLERS ==============

    /**
     * What to show when MySQL does not answer: the panel cannot read domains, mailboxes and
     * administrators. It says what is happening and how to fix it, in the requester's language.
     */
    private void pageUnavailable(HttpExchange exchange) throws IOException {
        String lang = I18n.current();
        String html = "<!doctype html><html lang=\"" + lang + "\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + I18n.escapeHtml(I18n.tr("server.unavailable.title")) + "</title>"
                + org.daemoxcp.mail.content.PanelContent.UNAVAILABLE_STYLE
                + "</head><body><main class=\"c\">"
                + "<h1>" + I18n.escapeHtml(I18n.tr("server.unavailable.title")) + "</h1>"
                + "<p>" + I18n.escapeHtml(I18n.tr("server.unavailable.mysql")) + "</p>"
                + "<p>" + I18n.escapeHtml(I18n.tr("server.unavailable.mysqlFix")) + "</p>"
                + "</main></body></html>";
        byte[] data = html.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        addSecurityHeaders(exchange);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        exchange.getResponseHeaders().set("Content-Language", lang);
        exchange.sendResponseHeaders(503, data.length);
        try (java.io.OutputStream os = exchange.getResponseBody()) { os.write(data); }
        exchange.close();
    }

    /**
     * Where the front door leads: MySQL down -> the page that says so; no administrator
     * -> /setup, which explains how to create one from the console. True if the response has already
     * been sent.
     */
    private boolean notReady(HttpExchange exchange) throws IOException {
        Main.refreshSetupState();
        if (!Main.mysqlAvailable) {
            pageUnavailable(exchange);
            return true;
        }
        if (Main.setupRequired) {
            redirect(exchange, "/setup");
            return true;
        }
        return false;
    }

    private void handleRoot(HttpExchange exchange) throws IOException {
        try {
            if (notReady(exchange)) return;
            redirect(exchange, isAuthenticated(exchange) ? "/home" : "/index");
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Error in handleRoot", e);
            redirect(exchange, "/index");
        }
    }

    private void handleIndex(HttpExchange exchange) throws IOException {
        try {
            if (notReady(exchange)) return;
            if (isAuthenticated(exchange)) {
                redirect(exchange, "/home");
                return;
            }
            sendHtml(exchange, renderPage(exchange, readHtmlFile("index.html"), preLoginToken(exchange)));
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Error in handleIndex", e);
            sendJsonError(exchange, 500, I18n.tr("server.requestFailed"));
        }
    }

    /**
     * /setup: the panel has no administrator yet. It is not created from here (whoever arrived
     * first would become administrator): the page shows the command to run on the server,
     * --create-admin. With an administrator already present it goes to the login.
     */
    private void handleSetup(HttpExchange exchange) throws IOException {
        Main.refreshSetupState();
        if (!Main.mysqlAvailable) {
            pageUnavailable(exchange);
            return;
        }
        if (!Main.setupRequired) {
            redirect(exchange, "/index");
            return;
        }
        // The page token is only needed for the language switch.
        sendHtml(exchange, renderPage(exchange, readHtmlFile("setup.html"), preLoginToken(exchange)));
    }

    private void handleProtectedPage(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            if (!isAuthenticated(exchange)) {
                redirect(exchange, "/index");
                return;
            }
            // The page is one of the routes declared as pages, never a name taken from the request: the server hands
            // "/home/../../x" to the route "/home" (the longest prefix), and before the path's own text became the file
            // name, ".." included, so any .html file the panel could read was shown to a signed-in administrator.
            Access route = routes.get(path);
            if (!path.equals("/") && (route == null || route.kind() != Access.Kind.PAGE)) {
                sendHtml(exchange, 404, pageNotFound());
                return;
            }
            String pageName = path.equals("/") ? "home" : path.substring(1);
            String csrfToken = getCsrfToken(exchange);

            String html = readHtmlFile(pageName + ".html");
            // The theme chosen by the admin, inside the page: the <head> applies it before the first
            // paint, instead of finding it out later with /api/theme (that was the white flash).
            html = withTheme(exchange, html);
            // Replace system info placeholders
            html = html.replace("{{JAVA_VERSION}}", "Java " + System.getProperty("java.version") + " (OpenJDK)");
            html = html.replace("{{PLATFORM}}", System.getProperty("os.name") + " " + System.getProperty("os.version"));
            html = html.replace("{{DATABASE}}", Main.mysqlAvailable ? "MySQL" : I18n.tr("server.notConnected"));
            // The mail server's name (configured at installation) and the webmail's domain,
            // escaped: they end up in the page's text and inside script strings.
            String notConfigured = I18n.tr("server.notConfigured");
            String mailHostname = Main.dbManager != null ? Main.dbManager.getMailHostname() : null;
            html = html.replace("{{MAIL_HOSTNAME}}", I18n.escapeHtml(mailHostname != null && !mailHostname.isEmpty() ? mailHostname : notConfigured));
            String rcDomain = Main.dbManager != null ? Main.dbManager.getRoundcubeDomain() : "";
            html = html.replace("{{ROUNDCUBE_DOMAIN}}", I18n.escapeHtml(rcDomain != null && !rcDomain.isEmpty() ? rcDomain : notConfigured));
            sendHtml(exchange, renderPage(exchange, html, csrfToken));
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Error in handleProtectedPage", e);
            sendJsonError(exchange, 500, I18n.tr("server.internalError"));
        }
    }

    /**
     * The theme chosen by the admin, inside the page: the <head> applies it before the first paint,
     * instead of finding it out later with /api/theme (that was the white flash).
     */
    private String withTheme(HttpExchange exchange, String html) {
        String theme = savedTheme(exchange);
        return html.replace("{{THEME}}", theme).replace("{{COLOR_SCHEME}}", "auto".equals(theme) ? "light dark" : theme);
    }

    // ============== LANGUAGE ==============

    /**
     * The step common to every HTML page, on every request: the CSRF token, the frame (sidebar
     * and top bar) and the texts in the requester's language. The language: the one saved
     * in the account, then this browser's cookie, then the browser's own; for a browser that
     * asks for neither Italian nor English, English.
     */
    private String renderPage(HttpExchange exchange, String html, String csrfToken) {
        String saved = savedLanguage(exchange);
        String lang = I18n.languageOf(exchange, saved);
        // The choice saved in the account also applies to the scripts' calls, which read the
        // cookie: if the cookie says otherwise (a new browser), it is aligned.
        if (saved != null && !saved.equals(I18n.fromCookie(exchange.getRequestHeaders().get("Cookie")))) {
            exchange.getResponseHeaders().add("Set-Cookie", I18n.cookieHeader(saved));
        }
        exchange.getResponseHeaders().set("Content-Language", lang);
        String page = html.replace("{{CSRF_TOKEN}}", I18n.escapeHtml(csrfToken == null ? "" : csrfToken));
        page = Layout.expand(page, lang, viewer(exchange));
        return I18n.render(page, lang);
    }

    /**
     * Who is looking at the page: name, role and permissions of the session's administrator; before login,
     * nobody.
     */
    private Layout.Viewer viewer(HttpExchange exchange) {
        return currentSession(exchange).map(s -> new Layout.Viewer(s.admin().username(), s.admin().role(),
                AuthStore.permissionsOf(s.admin().role()))).orElse(Layout.Viewer.NOBODY);
    }

    /** The language saved by this session's administrator, or null (before login, or never chosen). */
    private String savedLanguage(HttpExchange exchange) {
        try {
            if (Main.mailDatabase == null || !isAuthenticated(exchange)) return null;
            return Main.mailDatabase.getAdminLanguage(getSessionUsername(exchange));
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "admin language", e);
            return null;
        }
    }

    /**
     * GET /i18n/(language).js: the scripts' dictionary, with t() and tn(). Public (it holds only the
     * interface texts, and the login page needs it too) and cacheable:
     * the address changes with the texts (?v=fingerprint).
     */
    /**
     * GET /assets/...: a script or stylesheet of a page (PageAssets). The name is the
     * fingerprint of the content, so the file never changes and is cached for a year.
     * Those of the protected pages only to logged-in users: to the others 404, as if they did not exist.
     */
    private void handleAsset(HttpExchange exchange) throws IOException {
        try (exchange) {
            Path f = "GET".equals(exchange.getRequestMethod())
                    ? org.daemoxcp.mail.content.PageAssets.resolve(Paths.get(getJarDirectory(), "admin"),
                            exchange.getRequestURI().getPath(), isAuthenticated(exchange))
                    : null;
            if (f == null) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            byte[] body = Files.readAllBytes(f);
            boolean open = exchange.getRequestURI().getPath().startsWith("/" + org.daemoxcp.mail.content.PageAssets.DIR + "/"
                    + org.daemoxcp.mail.content.PageAssets.OPEN + "/");
            addSecurityHeaders(exchange);
            exchange.getResponseHeaders().set("Content-Type", org.daemoxcp.mail.content.PageAssets.contentType(f));
            exchange.getResponseHeaders().set("Cache-Control", (open ? "public" : "private") + ", max-age=31536000, immutable");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }

    private void handleI18nScript(HttpExchange exchange) throws IOException {
        try (exchange) {
            String path = exchange.getRequestURI().getPath();
            String lang = path.startsWith("/i18n/") && path.endsWith(".js") ? path.substring(6, path.length() - 3) : "";
            if (!"GET".equals(exchange.getRequestMethod()) || !I18n.LANGUAGES.contains(lang)) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            byte[] body = I18n.script(lang).getBytes(StandardCharsets.UTF_8);
            addSecurityHeaders(exchange);
            exchange.getResponseHeaders().set("Content-Type", "application/javascript; charset=UTF-8");
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=31536000, immutable");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }

    /**
     * POST /api/language: changes the language. For a logged-in user it is saved in the account (it
     * follows them on every browser) and in the cookie; on the login and installation pages only in the
     * cookie. Always with the CSRF token: the session's one, or before login the page's one.
     */
    private void handleApiLanguage(HttpExchange exchange) throws IOException {
        try {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
            String body = readRequestBodyWithLimit(exchange);
            if (body == null) {
                sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            JSONObject request;
            try {
                request = new JSONObject(body);
            } catch (Exception e) {
                sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                return;
            }
            String lang = request.optString("language", "");
            if (!I18n.LANGUAGES.contains(lang)) {
                sendJsonError(exchange, 400, I18n.tr("server.unknownLanguage"));
                return;
            }
            if (isAuthenticated(exchange)) {
                if (!validateCsrfForRequest(exchange, request)) {
                    sendCsrfError(exchange);
                    return;
                }
                Main.mailDatabase.setAdminLanguage(getSessionUsername(exchange), lang);
            } else if (!WebSessions.validPreLoginCsrf(cookieValue(exchange, WebSessions.PRE_COOKIE), request.optString("csrf_token", ""))) {
                sendCsrfError(exchange);
                return;
            }
            exchange.getResponseHeaders().add("Set-Cookie", I18n.cookieHeader(lang));
            sendJsonResponse(exchange, new JSONObject().put("success", true).put("language", lang));
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Error in handleApiLanguage", e);
            sendJsonError(exchange, 500, I18n.tr("server.internalError"));
        }
    }

    /** POST /api/logout: closes the session, in the database too, and removes the cookie. */
    /**
     * "Stay signed in" (panel-session.js): a request of the administrator's and nothing else. The filters have
     * already found the session and moved its last activity (currentSession), as for every request that is not a
     * page's own refresh; here there is nothing left to do but say so.
     */
    private void handleSessionStay(HttpExchange exchange) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        sendJsonResponse(exchange, new JSONObject().put("success", true));
    }

    private void handleLogout(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        currentSession(exchange).ifPresent(s -> {
            // With the separated panel the session is removed by the root part, which alone writes sessions (A);
            // the cookie is removed below anyway, even if the root part does not answer.
            if (mode == Mode.WEB_PART) {
                askRoot("logout");
                return;
            }
            Main.sessions.revoke(s.token());
            logAudit("LOGOUT", getClientIp(exchange), "user=" + s.admin().username());
        });
        forgetCurrentSession();
        exchange.getResponseHeaders().add("Set-Cookie", WebSessions.clearCookieHeader());
        // r14: on logout the browser also forgets the cache and data of the panel's pages. Not
        // "cookies": it would apply to the whole domain, the webmail on neighbouring names included.
        exchange.getResponseHeaders().add("Clear-Site-Data", "\"cache\", \"storage\"");
        // Cookies with the earlier names (before __Host-, then the panel's old name), if a browser still has
        // them: the names are in the data file, section "sessionCookies"
        for (String[] old : org.daemoxcp.mail.system.LegacyNames.pairs("sessionCookies"))
            exchange.getResponseHeaders().add("Set-Cookie", old[0] + "=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
        sendJsonResponse(exchange, new JSONObject().put("success", true));
    }

    /**
     * The decision of {@link MailboxHandlers#afterAliases(String, int)} without a database: exercised by
     * tests/.../AliasMessagesTest.
     */
    static String afterAliases(String address, boolean mailbox, List<MailDatabase.Alias> ofDomain) {
        int at = address.indexOf('@');
        String catchAll = at >= 0 ? address.substring(at) : null;
        List<String> elsewhere = new ArrayList<>();
        boolean copy = false, copyOff = false, collection = false;
        for (MailDatabase.Alias a : ofDomain) {
            if (a.active && a.source.equals(catchAll)) collection = true;
            if (!a.source.equals(address)) continue;
            if (a.destination.equals(address)) {
                if (a.active) copy = true; else copyOff = true;
            } else if (a.active) {
                elsewhere.add(a.destination);
            }
        }
        if (mailbox) {
            if (copy || elsewhere.isEmpty()) return null;
            return I18n.tr(copyOff ? "server.alias.mailboxCopyOff" : "server.alias.mailboxNoCopy",
                    Map.of("address", address, "targets", String.join(", ", elsewhere)));
        }
        if (copy || !elsewhere.isEmpty() || collection) return null;
        return I18n.tr("server.alias.nowRejected", Map.of("address", address));
    }

    /** The source of a catch-all: @ and a valid domain name, 254 characters in total. */
    static boolean validCatchAllSource(String source) {
        return source != null && source.length() <= 254 && source.startsWith("@") && SecurityUtils.isValidDomain(source.substring(1));
    }

    /** The second rule of {@link MailboxHandlers#catchAllRefused}, without a database: exercised by CatchAllTest. */
    static String catchAllLoop(String source, String destination, boolean destinationIsMailbox) {
        String domain = source.substring(1);
        int at = destination.lastIndexOf('@');
        if (at >= 0 && destination.substring(at + 1).equals(domain) && !destinationIsMailbox)
            return I18n.tr("server.alias.catchAllLoop", Map.of("domain", domain, "destination", destination));
        return null;
    }

    /**
     * Runs a package installation on the package turn (see
     * PackageQueue): one at a time. If another job is changing the packages, or the list
     * of one that never closed is still there, it does not start and the response says why.
     */

    static JSONObject onPackageTurn(String description, java.util.function.Supplier<JSONObject> work) {
        String id = "install-" + System.nanoTime();
        String refusal = org.daemoxcp.mail.system.PackageQueue.take(id, description);
        if (refusal != null) return new JSONObject().put("success", false).put("error", refusal).put("message", refusal);
        try { return work.get(); }
        finally { org.daemoxcp.mail.system.PackageQueue.release(id); }
    }

    // ============== HELPER METHODS ==============

    /** A query parameter (raw), decoded; null if absent. */
    static String queryParameter(String rawQuery, String name) {
        if (rawQuery == null) return null;
        for (String pair : rawQuery.split("&")) {
            int same = pair.indexOf('=');
            if (same > 0 && pair.substring(0, same).equals(name)) {
                try {
                    return java.net.URLDecoder.decode(pair.substring(same + 1), StandardCharsets.UTF_8);
                } catch (IllegalArgumentException e) {
                    return null;
                }
            }
        }
        return null;
    }

    int extractIdFromQuery(String query) {
        if (query == null) return -1;
        for (String param : query.split("&")) {
            if (param.startsWith("id=")) {
                try {
                    return Integer.parseInt(param.substring(3));
                } catch (NumberFormatException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    void regenerateMailConfigs() {
        // In the web part no script: it asks the root part, which builds it from the rechecked MySQL names.
        if (mode == Mode.WEB_PART) {
            askRoot("mail-folders");
            return;
        }
        try {
            if (Main.mailDatabase != null && Main.mysqlAvailable) {
                String script = new ConfigRegeneratorScript(Main.mailDatabase).getScriptContent();
                // The script's warnings in the log: before, the output was thrown away, and nobody saw a file
                // with several names left as it was (SafeOwnership, finding 252) or a mailbox with the wrong
                // name.
                for (String line : executeScript(script, "config_regen").split("\n"))
                    if (line.startsWith("WARNING") || line.startsWith("[WARNING]") || line.startsWith("[ERROR]"))
                        LOGGER.warning("[ConfigRegenerator] " + line);
            }
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Failed to regenerate mail configs", e);
        }
    }

    boolean executeServiceCommand(String service, String action) {
        try {
            System.out.println("[EXEC] Running: service " + service + " " + action);
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("service", service, action);
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();

            // Read output
            StringBuilder output = new StringBuilder();
            try (java.io.BufferedReader reader = new java.io.BufferedReader(
                    new java.io.InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    output.append(line).append("\n");
                }
            }

            // Timeout of 30 seconds for service commands
            boolean finished = p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS);
            if (!finished) {
                System.out.println("[EXEC] Timeout! Killing process");
                p.destroyForcibly();
                return false;
            }

            int exitCode = p.exitValue();
            System.out.println("[EXEC] Exit code: " + exitCode);
            if (output.length() > 0) {
                System.out.println("[EXEC] Output: " + output.toString().trim());
            }
            return exitCode == 0;
        } catch (Exception e) {
            System.err.println("[EXEC] Exception: " + e.getMessage());
            return false;
        }
    }

    private String executeScript(String scriptContent, String scriptName) throws Exception {
        return executeScript(scriptContent, scriptName, Map.of());
    }

    private String executeScript(String scriptContent, String scriptName, Map<String, String> env) throws Exception {
        String jarDir = getJarDirectory();
        Path scriptPath = Paths.get(jarDir, "install_scripts", "install_" + scriptName + ".sh");
        Files.createDirectories(scriptPath.getParent());
        Files.writeString(scriptPath, scriptContent);
        scriptPath.toFile().setExecutable(true);

        // TODO: migrate to Shell.run when touched
        ProcessBuilder pb = new ProcessBuilder("/bin/sh", scriptPath.toString());
        org.daemoxcp.mail.util.Shell.applyPath(pb);
        pb.environment().putAll(env);
        pb.redirectErrorStream(true);
        Process process = pb.start();

        StringBuilder output = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
        }

        int exitCode = process.waitFor();
        if (exitCode != 0) {
            throw new RuntimeException("Script failed with exit code " + exitCode + "\n" + output);
        }

        return output.toString();
    }

    private String readHtmlFile(String filename) {
        try {
            String jarDir = getJarDirectory();
            Path filePath = Paths.get(jarDir, "admin", filename);
            if (Files.exists(filePath)) {
                return Files.readString(filePath);
            }
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Could not read HTML file: " + filename, e);
        }
        return pageNotFound();
    }

    /** A path the panel does not have: 404, JSON under /api/, a page elsewhere. */
    private void sendNotFound(HttpExchange exchange) throws IOException {
        if (exchange.getRequestURI().getPath().startsWith("/api/")) sendJsonError(exchange, 404, I18n.tr("server.routeNotFound"));
        else sendHtml(exchange, 404, pageNotFound());
    }

    /**
     * The page of a path the panel does not have: in the request's language, with a title and the way back. Until
     * 14/12/2026 a bare heading, without a language, a title or a link.
     */
    private static String pageNotFound() {
        String title = I18n.escapeHtml(I18n.tr("server.pageNotFound"));
        return "<!doctype html><html lang=\"" + I18n.current() + "\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + title + "</title>" + org.daemoxcp.mail.content.PanelContent.UNAVAILABLE_STYLE
                + "</head><body><main class=\"c\"><h1>" + title + "</h1>"
                + "<p><a href=\"/\">" + I18n.escapeHtml(I18n.tr("server.backToPanel")) + "</a></p>"
                + "</main></body></html>";
    }

    private void handleStatic(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        String resource = null;
        if (path.startsWith("/fa/")) {
            String rel = path.substring(4);                        // css/... or webfonts/...
            if (rel.matches("(css|webfonts)/[A-Za-z0-9._-]{1,64}")) resource = "/fa/" + rel;
        } else if (path.startsWith("/vendor/")) {
            String rel = path.substring(8);                        // one level only, no folders
            if (rel.matches("[A-Za-z0-9._-]{1,64}")) resource = "/vendor/" + rel;
        }
        if (resource == null) {
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
            return;
        }
        String type = resource.endsWith(".css") ? "text/css; charset=UTF-8"
                    : resource.endsWith(".js") ? "application/javascript; charset=UTF-8"
                    : resource.endsWith(".woff2") ? "font/woff2"
                    : resource.endsWith(".woff") ? "font/woff"
                    : resource.endsWith(".ttf") ? "font/ttf"
                    // The pages' icon (vendor/favicon.svg): a file of our own, without scripts.
                    : resource.endsWith(".svg") ? "image/svg+xml"
                    : "application/octet-stream";
        byte[] data;
        try (java.io.InputStream in = getClass().getResourceAsStream(resource)) {
            if (in == null) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            data = in.readAllBytes();
        }
        exchange.getResponseHeaders().add("Content-Type", type);
        exchange.getResponseHeaders().add("X-Content-Type-Options", "nosniff");
        // The content changes only when the jar changes: it can be cached for a long time.
        exchange.getResponseHeaders().add("Cache-Control", "public, max-age=604800");
        exchange.sendResponseHeaders(200, data.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(data);
        }
    }

    private void sendHtml(HttpExchange exchange, String html) throws IOException {
        sendHtml(exchange, 200, html);
    }

    private void sendHtml(HttpExchange exchange, int status, String html) throws IOException {
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        addSecurityHeaders(exchange);
        exchange.getResponseHeaders().add("Content-Type", "text/html; charset=UTF-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    void sendJsonResponse(HttpExchange exchange, JSONObject json) throws IOException {
        byte[] bytes = json.toString().getBytes(StandardCharsets.UTF_8);
        addSecurityHeaders(exchange);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    void sendJsonError(HttpExchange exchange, int code, String message) throws IOException {
        JSONObject error = new JSONObject().put("error", message);
        byte[] bytes = error.toString().getBytes(StandardCharsets.UTF_8);
        addSecurityHeaders(exchange);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    /**
     * The response when the session could not be read because the database does not answer
     * (DATABASE_HEADER): to the pages' requests a 503 that tells them to repeat; to a page opened at that
     * moment a page that says so and reloads by itself, instead of the login.
     */
    private void databaseUnavailable(HttpExchange exchange, boolean page) throws IOException {
        exchange.getResponseHeaders().set(DATABASE_HEADER, "unavailable");
        exchange.getResponseHeaders().set("Retry-After", "3");
        if (!page) {
            sendJsonError(exchange, 503, I18n.tr("server.databaseWait"));
            return;
        }
        String title = I18n.escapeHtml(I18n.tr("server.databaseWaitTitle"));
        byte[] html = ("<!doctype html>\n<html lang=\"" + I18n.escapeHtml(I18n.current()) + "\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                + "<meta http-equiv=\"refresh\" content=\"5\"><title>" + title + "</title></head>"
                + "<body><main><h1>" + title + "</h1><p role=\"status\">" + I18n.escapeHtml(I18n.tr("server.databaseWaitText"))
                + "</p></main></body></html>\n").getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.sendResponseHeaders(503, html.length);
        try (OutputStream os = exchange.getResponseBody()) { os.write(html); }
    }

    private void redirect(HttpExchange exchange, String location) throws IOException {
        exchange.getResponseHeaders().add("Location", location);
        exchange.sendResponseHeaders(302, -1);
    }

    void addSecurityHeaders(HttpExchange exchange) {
        Headers headers = exchange.getResponseHeaders();
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("X-Frame-Options", "DENY");
        // "0": the browsers' XSS auditor is gone (Chrome 78, Edge, Safari), and where it was left "1; mode=block"
        // could be used to tell what a page holds by blocking a part of it (OWASP Secure Headers). The defence is
        // the Content-Security-Policy, without 'unsafe-inline'.
        headers.set("X-XSS-Protection", "0");
        headers.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
        headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
        // HSTS: one year of HTTPS-only for this name, subdomains included.
        //
        // The "preload" token was there and was removed on 2026-09-02. It did nothing: the preload
        // list is compiled into the browser, and serving the token is only a REQUIREMENT for
        // applying -- the application must be submitted at hstspreload.org. Verified that day:
        // neither domain-b.test nor mail.domain-b.test is on the list ("status": "unknown").
        // So it was a public declaration never submitted: the same shape as the MTA-STS TXT
        // record published without a policy that answers.
        //
        // And removing it protects against the worst case: that some day someone applies for the
        // domain seeing the token already there. From that moment the rule lives inside the
        // browsers' binary, and removing it takes months -- while here it is enough for the
        // panel's certificate to break once to be locked out exactly when you need to get in to
        // fix it (HSTS removes the "proceed anyway" on certificate warnings).
        //
        // What remains, and why: max-age is renewed at every visit and includeSubDomains applies
        // to the subdomains of THIS name. They are kept because the certificate renews itself and
        // the panel watches its expiry. Note: the rule is per NAME, not per port
        // (RFC 6797 section 8.1), so served from 2096 it applies to that name everywhere.
        headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        // Content Security Policy without 'unsafe-inline' (SecurityHeaders, finding 178).
        headers.set("Content-Security-Policy", SecurityHeaders.CONTENT_SECURITY_POLICY);
        // Permissions Policy - Disable unnecessary features
        headers.set("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    }

    /** Converts an ISO LocalDateTime to a readable format, in the request's language; "Never" if empty */
    static String humanizeDateTime(String iso) {
        if (iso == null || iso.isEmpty()) return I18n.tr("server.never");
        try {
            java.time.LocalDateTime dt = java.time.LocalDateTime.parse(iso);
            java.time.Duration diff = java.time.Duration.between(dt, java.time.LocalDateTime.now());
            String formatted = dt.format(java.time.format.DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm"));
            long minutes = diff.toMinutes();
            if (minutes < 1)        return formatted + " " + I18n.tr("server.ago.now");
            else if (minutes < 60)  return formatted + " " + I18n.tr("server.ago.min", java.util.Map.of("n", String.valueOf(minutes)));
            else if (minutes < 1440) return formatted + " " + I18n.tr("server.ago.hours", java.util.Map.of("n", String.valueOf((minutes/60))));
            else                    return formatted + " " + I18n.tr("server.ago.days", java.util.Map.of("n", String.valueOf((minutes/1440))));
        } catch (Exception e) {
            return iso;
        }
    }

    private String getJarDirectory() {
        try {
            String jarPath = SSLMailServer.class.getProtectionDomain().getCodeSource().getLocation().toURI().getPath();
            return new File(jarPath).getParent();
        } catch (Exception e) {
            return System.getProperty("user.dir");
        }
    }

    boolean isSysrcYes(String key) {
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/sysrc", "-n", key);
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).trim();
            p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
            return out.equalsIgnoreCase("YES");
        } catch (Exception e) { return false; }
    }

    /** Is the service running (ServiceState: its status exits with 0 within 5 seconds)? */
    boolean isServiceRunning(String name) {
        return org.daemoxcp.mail.system.ServiceState.running(name);
    }

    JSONObject sysrcSet(String key, String value) {
        JSONObject r = new JSONObject();
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/sysrc", key + "=" + value);
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            p.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            r.put("success", p.exitValue() == 0);
            r.put("message", p.exitValue() == 0 ? "OK: " + key + "=" + value : "sysrc exit=" + p.exitValue());
            r.put("output", out);
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("sysrcSet", e))));
        }
        return r;
    }

    JSONObject serviceCommand(String svc, String cmd, int timeoutSeconds) {
        JSONObject r = new JSONObject();
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/service", svc, cmd);
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            p.waitFor(timeoutSeconds, java.util.concurrent.TimeUnit.SECONDS);
            boolean ok = p.exitValue() == 0;
            r.put("success", ok);
            r.put("message", ok ? I18n.tr("server.service.cmdOk", java.util.Map.of("svc", String.valueOf(svc), "cmd", String.valueOf(cmd))) : "service " + svc + " " + cmd + " exit=" + p.exitValue());
            r.put("output", out);
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("serviceCommand", e))));
        }
        return r;
    }

    JSONObject makeCheck(String id, String label, boolean ok, String statusText,
                                 String impactIfMissing, String fixAction, String fixDescription) {
        JSONObject c = new JSONObject();
        c.put("id", id);
        c.put("label", label);
        c.put("ok", ok);
        c.put("status", statusText);
        if (impactIfMissing != null) c.put("impact", impactIfMissing);
        if (fixAction != null) {
            c.put("fix_action", fixAction);
            c.put("fix_description", fixDescription != null ? fixDescription : "");
        }
        return c;
    }

    JSONObject buildStep(String id, String label, JSONObject result) {
        return new JSONObject()
            .put("id", id)
            .put("label", label)
            .put("success", result.optBoolean("success", false))
            .put("status", "executed")
            .put("message", result.optString("message", ""))
            .put("output", result.optString("output", ""));
    }
    JSONObject buildSkipStep(String id, String reason) {
        return new JSONObject()
            .put("id", id)
            .put("label", reason)
            .put("success", true)
            .put("status", "skipped")
            .put("message", I18n.tr("server.f2bfix.nothingToDo"));
    }
    JSONObject buildErrorStep(String id, String msg) {
        return new JSONObject()
            .put("id", id)
            .put("label", I18n.tr("server.f2bfix.unexpectedError"))
            .put("success", false)
            .put("status", "error")
            .put("message", msg);
    }

    /**
     * Rewrites the mailbox's Sieve rules from the database: automatic reply, forwards and filters, all
     * together. False if they were not written: the mailbox does not exist, or SieveGenerator refuses (the
     * address, or a folder on the path from / to the mailbox's one that others can change, RootOnlyPath of
     * finding 221), with the reason in the panel log. Then Dovecot carries on with the previous rules.
     */
    boolean regenerateSieveScript(int mailboxId) {
        if (sieveGenerator == null) {
            LOGGER.warning("Sieve rules of mailbox " + mailboxId + " not written: no Sieve generator (MySQL was not there at start)");
            return false;
        }
        MailDatabase.Mailbox mailbox = Main.mailDatabase.mailboxStore.getMailboxById(mailboxId);
        if (mailbox == null) {
            LOGGER.warning("Sieve rules of mailbox " + mailboxId + " not written: no such mailbox");
            return false;
        }
        return sieveGenerator.saveSieveScript(mailbox.email, sieveGenerator.generateSieveScript(mailboxId, Main.mailDatabase));
    }

    // ============== THEME API ==============

    /** The theme preference of this session's admin, to write into the page: auto, light or dark, never anything else. */
    private String savedTheme(HttpExchange exchange) {
        try {
            String theme = Main.mailDatabase != null ? Main.mailDatabase.getAdminTheme(getSessionUsername(exchange)) : null;
            return "light".equals(theme) || "dark".equals(theme) ? theme : "auto";
        } catch (Exception e) {
            return "auto";
        }
    }

    /**
     * The answer of dig +short for a page: its lines, an empty list for none, null when the DNS could not be asked
     * (Shell.digShort, Shell.digAnswers). Until 15/12/2026 dig's own lines (";; communications error to ...: timed out",
     * ";; no servers could be reached") came back as the answer: the webmail page read a DNS that did not answer as a
     * name that resolves through a proxy.
     */
    static java.util.List<String> dig(String... query) {
        return org.daemoxcp.mail.util.Shell.digAnswers(org.daemoxcp.mail.util.Shell.digShort(query));
    }

    /** dig's answer as a page shows it: the values, "Not found", or that the DNS did not answer. */
    static String shown(java.util.List<String> answers) {
        if (answers == null) return I18n.tr("server.dns.notAsked");
        return answers.isEmpty() ? I18n.tr("server.dns.notFound") : String.join(" ", answers);
    }

    /** One of the answers is the name (case and the final dot aside): an MX's target, a PTR. Not a piece of it. */
    static boolean answersName(java.util.List<String> answers, String name) {
        if (answers == null) return false;
        for (String a : answers) {
            String[] f = a.trim().split("\\s+");
            if (org.daemoxcp.mail.security.DnsRules.sameName(f[f.length - 1], name)) return true;
        }
        return false;
    }

    // ============== HELPER FOR QUERY PARAMS ==============

    /**
     * Extract and URL-decode a parameter from query string
     * Prevents URL encoding attacks by properly decoding values
     */
    String extractParamFromQuery(String query, String param) {
        if (query == null) return null;
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2 && kv[0].equals(param)) {
                try {
                    // URL decode the value to handle encoded characters
                    return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                } catch (Exception e) {
                    LOGGER.warning("Failed to decode URL parameter: " + param);
                    return null;
                }
            }
        }
        return null;
    }

    // ============== REQUEST SIZE LIMITING ==============

    private static final int MAX_REQUEST_SIZE = 10 * 1024 * 1024; // 10 MB max

    /**
     * Read request body with size limit to prevent DoS
     * @return body string or null if too large
     */
    String readRequestBodyWithLimit(HttpExchange exchange) throws IOException {
        String contentLengthHeader = exchange.getRequestHeaders().getFirst("Content-Length");
        if (contentLengthHeader != null) {
            try {
                long contentLength = Long.parseLong(contentLengthHeader);
                if (contentLength > MAX_REQUEST_SIZE) {
                    return null; // Too large
                }
            } catch (NumberFormatException ignored) {}
        }

        // Read with limit
        InputStream is = exchange.getRequestBody();
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] data = new byte[8192];
        int totalRead = 0;
        int bytesRead;
        while ((bytesRead = is.read(data)) != -1) {
            totalRead += bytesRead;
            if (totalRead > MAX_REQUEST_SIZE) {
                return null; // Exceeded limit during read
            }
            buffer.write(data, 0, bytesRead);
        }
        return buffer.toString(StandardCharsets.UTF_8);
    }

    // ============== CSRF VALIDATION ==============

    /**
     * Validate CSRF token for state-changing requests
     * @return true if valid, false if invalid
     */
    boolean validateCsrfForRequest(HttpExchange exchange, JSONObject request) {
        Optional<WebSessions.Current> session = currentSession(exchange);
        if (session.isEmpty()) return false;
        // A request forwarded by the web part: the token was checked by its CSRF filter, and here it is
        // not there (the root receives neither the session token nor the CSRF one).
        if (HeadExchange.unwrap(exchange) instanceof ForwardedExchange) return true;
        // The header that every page's script adds (getHead), or else the body field
        String header = exchange.getRequestHeaders().getFirst("X-CSRF-Token");
        String providedToken = header != null ? header : request.optString("csrf_token", "");
        return WebSessions.validCsrf(session.get().token(), providedToken);
    }

    /**
     * Send CSRF error response
     */
    void sendCsrfError(HttpExchange exchange) throws IOException {
        sendJsonError(exchange, 403, I18n.tr("server.csrfInvalid"));
        logAudit("CSRF_FAILURE", getClientIp(exchange), "Invalid CSRF token attempt");
    }

    // ============== AUDIT LOGGING ==============

    /**
     * Log an audit event to database AND to a parallel text file
     * for external tooling (Fail2ban, log shippers, etc.).
     *
     * File path (default): /var/log/daemoxcp-mail-auth.log
     * Configurable via the setting "audit_log_file_path" in the DB.
     * If the file is not writable, the error does not block the app.
     *
     * Line format (parsable by Fail2ban with a simple regex), in UTC:
     *   2026-10-17T21:20:28Z [ACTION] ip=1.2.3.4 user=admin details="..."
     */
    void logAudit(String action, String ipAddress, String details) {
        String username = getSessionUsername();
        // 1) DB
        try {
            if (Main.mailDatabase != null) {
                Main.mailDatabase.logAuditEvent(action, ipAddress, details, username);
            }
        } catch (Exception e) {
            LOGGER.warning("Failed to log audit event to DB: " + e.getMessage());
        }
        // 2) Parallel text file for Fail2ban / log shippers
        try {
            writeAuditToFile(action, ipAddress, username, details);
        } catch (Exception e) {
            // Do not propagate -- logging must never break the app
        }
    }

    private static volatile String CACHED_AUDIT_LOG_PATH = null;

    private static String getAuditLogPath() {
        if (CACHED_AUDIT_LOG_PATH != null) return CACHED_AUDIT_LOG_PATH;
        String path = "/var/log/daemoxcp-mail-auth.log";
        try {
            // With the separated panel the root does not take the path from the database (audit_log_file_path,
            // which the tests use): the database is written by the web part too, and the root would write
            // wherever the web part tells it to.
            if (Main.mailDatabase != null && !org.daemoxcp.mail.system.PanelSeparation.rootPart()) {
                String fromDb = Main.mailDatabase.getSetting("audit_log_file_path", null);
                if (fromDb != null && !fromDb.isEmpty()) path = fromDb;
            }
        } catch (Exception ignored) {}
        CACHED_AUDIT_LOG_PATH = path;
        return path;
    }

    /**
     * A line of the authentication log, the one fail2ban reads.
     *
     * <p>The moment is in UTC with the Z, to the second. Before, it was
     * {@code LocalDateTime.now()} with {@code ISO_LOCAL_DATE_TIME}: the server's <em>local</em> time,
     * with nothing saying which time zone it was, against r13 -- and with the nanosecond
     * decimals attached, because that format prints them when they are there. Those decimals
     * were holding up fail2ban's filter by chance: they acted as the first field after
     * fail2ban had removed the date, and the few lines that fell on a whole second were not
     * recognised.
     *
     * <p>This form is half of a contract: the other half is
     * {@code Fail2banAutoSetup.filterContent()}. Changing only one of them breaks nothing
     * visibly -- simply nobody gets blocked any more.
     */
    public static String auditLine(String action, String ip, String username, String details) {
        // Sanitize newlines / quotes to avoid CRLF injection in the logs
        String safeAction = action == null ? "-" : action.replaceAll("[\\r\\n\\t]", " ");
        String safeIp = ip == null ? "-" : ip.replaceAll("[\\r\\n\\t\\s]", "");
        String safeUser = username == null || username.isEmpty() ? "-" : username.replaceAll("[\\r\\n\\t\"]", "_");
        String safeDetails = details == null ? "" : details.replaceAll("[\\r\\n\\t\"]", " ");
        String ts = java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString();
        return ts + " [" + safeAction + "] ip=" + safeIp + " user=" + safeUser
                + " details=\"" + safeDetails + "\"\n";
    }

    private static void writeAuditToFile(String action, String ip, String username, String details) {
        String path = getAuditLogPath();
        String line = auditLine(action, ip, username, details);

        java.nio.file.Path p = java.nio.file.Paths.get(path);
        try {
            // Create the directory if it does not exist (best effort)
            java.nio.file.Path parent = p.getParent();
            if (parent != null && !java.nio.file.Files.exists(parent)) {
                java.nio.file.Files.createDirectories(parent);
            }
            java.nio.file.Files.writeString(
                p,
                line,
                java.nio.charset.StandardCharsets.UTF_8,
                java.nio.file.StandardOpenOption.CREATE,
                java.nio.file.StandardOpenOption.APPEND
            );
        } catch (java.io.IOException e) {
            // Missing permissions, full disk, etc. -- silent, do not block
        }
    }

    String getClientIp(HttpExchange exchange) {
        // The TCP address cannot be made up; CF-Connecting-IP can, and it counts only if the connection
        // really comes from Cloudflare (r18, TrustedProxy.clientAddress). X-Forwarded-For and X-Real-IP never.
        return org.daemoxcp.mail.security.TrustedProxy.clientAddress(
                exchange.getRemoteAddress().getAddress().getHostAddress(),
                exchange.getRequestHeaders().getFirst("CF-Connecting-IP"));
    }

    private String getSessionUsername() {
        // This is a simplified version - ideally pass exchange as parameter
        return "system";
    }

    String getSessionUsername(HttpExchange exchange) {
        return currentSession(exchange).map(s -> s.admin().username()).orElse("anonymous");
    }
}
