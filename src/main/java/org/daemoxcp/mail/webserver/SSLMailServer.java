package org.daemoxcp.mail.webserver;


import com.sun.net.httpserver.*;
import org.json.JSONObject;
import org.daemoxcp.mail.Main;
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

import javax.net.ssl.*;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The panel's HTTPS server: its routes, each with its access and the filters it passes in their order, the start and
 * the stop, and the helpers its handlers share (answers, cookies, the request's body, the session of the request).
 *
 * <p>Made with it and held by it: the handlers of each area (CLASS-SPLIT.md, stage 2), the boot sequence (stage 4i),
 * and, since stage 4l, the panel's TLS ({@link PanelTls}, in {@code tls}), the forwarding between the two parts
 * ({@link PartsRelay}, in {@code partsRelay}), the pages and their files ({@link PageServing}, in {@code pages}) and
 * the audit trail ({@link AuditFile}, in {@code audit}); since stage 4r, the filters themselves ({@link RequestFilters},
 * in {@code filters}), the services as the handlers drive them ({@link ServiceControl}, in {@code services}) and the
 * session's own routes ({@link SessionHandlers}, in {@code sessionHandlers}). Without an instance, since 4r too: the
 * rules of an alias ({@link AliasRules}), the DNS answers ({@link DnsAnswers}) and the query's parameters
 * ({@link QueryParameters}).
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
    // The groups split out of this class (CLASS-SPLIT.md, stage 4r), each made with it
    final RequestFilters filters = new RequestFilters(this);
    final ServiceControl services = new ServiceControl(this);
    final SessionHandlers sessionHandlers = new SessionHandlers(this);

    // The groups split out of this class (CLASS-SPLIT.md, stage 4l), each made with it
    final PanelTls tls = new PanelTls(this);
    public final PartsRelay partsRelay = new PartsRelay(this);
    final PageServing pages = new PageServing(this);
    public final AuditFile audit = new AuditFile(this);

    // The groups split out of this class (CLASS-SPLIT.md, stage 4i), each made with it
    final BootSequence bootSequence = new BootSequence(this);

    // The groups split out of this class (CLASS-SPLIT.md, stage 2), each made with it
    final MailboxHandlers mailboxHandlers = new MailboxHandlers(this);
    final AliasHandlers aliasHandlers = new AliasHandlers(this);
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
    final MailTrafficHandlers mailTrafficHandlers = new MailTrafficHandlers(this);
    final SettingsHandlers settingsHandlers = new SettingsHandlers(this);
    final AdminHandlers adminHandlers = new AdminHandlers(this);

    /** The HTTPS server; null in the root part, which has no ports (becomeLegacy creates it if needed). */
    private HttpsServer server;
    private SSLContext tlsContext;
    /** The routes in the order they are declared: becomeLegacy registers them on the server it creates. */
    private final java.util.List<Object[]> declared = new java.util.ArrayList<>();
    final int port;
    volatile Mode mode = Mode.LEGACY;
    static final Logger LOGGER = Logger.getLogger(SSLMailServer.class.getName());

    // Managers for advanced features
    DkimManager dkimManager;
    DkimRotationScheduler dkimRotationScheduler;
    org.daemoxcp.mail.security.CloudflareManager cloudflareManager;
    RspamdManager rspamdManager;
    SieveGenerator sieveGenerator;
    DnsRecordsGenerator dnsGenerator;
    AcmeManager acmeManager;
    org.daemoxcp.mail.system.PeriodicReport periodicReport;
    LogManager logManager;
    MailQueueManager queueManager;
    RoundcubeSsoManager ssoManager;
    Fail2banManager fail2banManager;
    org.daemoxcp.mail.security.PfFirewallManager firewallManager;
    /** Passwordless login: /api/login and /api/account. */
    final AuthHandlers auth = new AuthHandlers(this);
    final WebmailPasswordHandler webmail = new WebmailPasswordHandler(this);

    // SSL certificate content (for constructor with PEM)
    private String sslCertContent;
    private String sslKeyContent;

    public SSLMailServer(int port) throws Exception {
        this.port = port;
        this.server = HttpsServer.create(new InetSocketAddress(port), 0);

        // Setup SSL
        SSLContext sslContext = tls.createSSLContext();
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
        this.tlsContext = tls.createSSLContextFromPEM(certContent, keyContent);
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
    static final String ACCOUNT = "account.self";
    private static final String MAIL_VIEW = "mail.view";
    static final String MAILBOXES = "mailboxes.manage";
    static final String DOMAINS = "domains.manage";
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
        "panel_release", "panel_release_check", "panel_update_status",
        "mtasts_plan", "watch", "watch_changes", "openssl_expiry", "port465_status",
        "python_preflight", "python_leftovers", "java_preflight", "java_status", "roundcube_preflight",
        "roundcube_diag", "roundcube_nginx_preview", "package_preflight", "job_status", "interruption_status",
        "journal_list", "journal_read", "package_turn", "provider_firewall", "smtp_out", "install_check");

    /** The declared routes, with their access: the tests check that they are all there. */
    final Map<String, Access> routes = new java.util.LinkedHashMap<>();
    /** The handler of each route: the root part calls it for the requests that the web part passes to it. */
    final Map<String, HttpHandler> handlers = new java.util.HashMap<>();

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
        context("/fa", Access.PUBLIC, pages::handleStatic);
        context("/vendor", Access.PUBLIC, pages::handleStatic);
        // The scripts' dictionary and the language switch: the login and installation pages
        // already have the language menu. /api/language checks the page token by itself.
        context("/i18n/", Access.PUBLIC, pages::handleI18nScript);
        // The pages' scripts and stylesheets as files (PageAssets): those of the protected pages
        // only to logged-in users, the handler checks it.
        context("/assets/", Access.PUBLIC, pages::handleAsset);
        context("/api/language", Access.PUBLIC, sessionHandlers::handleApiLanguage);
        context("/", Access.PUBLIC, pages::handleRoot);
        context("/index", Access.PUBLIC, pages::handleIndex);
        context("/api/login", Access.PUBLIC, auth::handleLogin);
        context("/setup", Access.PUBLIC, pages::handleSetup);
        // Closes only the session of the caller.
        context("/api/logout", Access.PUBLIC, sessionHandlers::handleLogout);
        // Only for the webmail on the same server (loopback + key): password change and copy into the vault
        context(org.daemoxcp.mail.integration.WebmailPasswordConfig.PATH, Access.PUBLIC, webmail::handlePasswordChange);
        context(org.daemoxcp.mail.integration.WebmailPasswordConfig.VAULT_PATH, Access.PUBLIC, webmail::handleVaultCopy);
        context(org.daemoxcp.mail.integration.WebmailPasswordConfig.CLEANUP_PATH, Access.PUBLIC, webmail::handleCleanup);

        // ---------- Home e account ----------
        context("/home", Access.page(HOME), pages::handleProtectedPage);
        context("/api/status", Access.api(HOME), systemHandlers::handleApiStatus);
        context("/api/stats", Access.api(HOME), mailTrafficHandlers::handleApiStats);
        context("/api/versions", Access.api(HOME), systemHandlers::handleApiVersions);
        context("/account", Access.page(ACCOUNT), pages::handleProtectedPage);
        context("/api/account", Access.api(ACCOUNT), auth::handleAccount);
        context("/api/theme", Access.api(ACCOUNT), adminHandlers::handleApiTheme);
        // "Stay signed in" in the warning before the session ends for inactivity (panel-session.js).
        context("/api/session", Access.api(ACCOUNT), sessionHandlers::handleSessionStay);

        // ---------- Posta ----------
        context("/domains", Access.page(MAIL_VIEW), pages::handleProtectedPage);
        context("/api/domains", Access.api(MAIL_VIEW, DOMAINS), mailboxHandlers::handleApiDomains);
        context("/mailboxes", Access.page(MAIL_VIEW), pages::handleProtectedPage);
        context("/api/mailboxes", Access.api(MAIL_VIEW, MAILBOXES), mailboxHandlers::handleApiMailboxes);
        // "Show password": the copy in the vault is read only by the root part, which alone has the
        // private key (0.8, point 3).
        context("/api/mailbox-password", Access.api(MAILBOXES).confirmingAlways(), mailboxHandlers::handleApiMailboxPassword);
        context("/api/mailconfig", Access.api(MAIL_VIEW), mailboxHandlers::handleApiMailConfig);
        context("/aliases", Access.page(MAIL_VIEW), pages::handleProtectedPage);
        context("/api/aliases", Access.api(MAIL_VIEW, DOMAINS), aliasHandlers::handleApiAliases);
        // How much of its limit each mailbox uses (DovecotQuota, doveadm quota get): read-only, from the root part.
        context("/api/mailbox-quota", Access.api(MAIL_VIEW), mailboxHandlers::handleApiMailboxQuota);
        // Entering a mailbox's webmail means reading its mail.
        context("/api/webmail/open", Access.api(MAILBOXES), webmailHandlers::handleApiWebmailOpen);
        context("/api/autoresponder", Access.api(MAIL_VIEW, MAILBOXES), mailRuleHandlers::handleApiAutoResponder);
        context("/api/sieve", Access.api(MAIL_VIEW, MAILBOXES), mailRuleHandlers::handleApiSieve);
        context("/api/forwarding", Access.api(MAIL_VIEW, MAILBOXES), mailRuleHandlers::handleApiForwarding);
        context("/queue", Access.page(QUEUE_VIEW), pages::handleProtectedPage);
        // The content of a queued message is someone's mail: ?action=message requires queue.manage.
        context("/api/queue", Access.api(QUEUE_VIEW, QUEUE_MANAGE, Access.actions(QUEUE_MANAGE, "message")), mailTrafficHandlers::handleApiQueue);
        context("/ratelimits", Access.page(MAIL_VIEW), pages::handleProtectedPage);
        context("/api/ratelimits", Access.api(MAIL_VIEW, DOMAINS), mailRuleHandlers::handleApiRateLimits);
        context("/statistics", Access.page(MAIL_VIEW), pages::handleProtectedPage);
        context("/api/statistics", Access.api(MAIL_VIEW), mailTrafficHandlers::handleApiStatistics);
        context("/api/apple-profile", Access.api(MAIL_VIEW, DNS_MANAGE, Access.actions(MAIL_VIEW, "status", "preview")), certificateHandlers::handleApiAppleProfile);
        context("/apple-profile", Access.api(MAIL_VIEW), certificateHandlers::handleDownloadAppleProfile);

        // ---------- DNS and certificates ----------
        context("/dns", Access.page(DNS_VIEW), pages::handleProtectedPage);
        context("/api/dns", Access.api(DNS_VIEW, DNS_MANAGE), dnsHandlers::handleApiDns);
        // The actions that only read (checked method by method: no writes): they pass even during a scheduled
        // restart. rotate_check and verify_active_dns write the state or the log of the rotation: they change things.
        context("/api/dkim", Access.api(DNS_VIEW, DNS_MANAGE).reading("domains_summary", "orphans_scan", "rotate_status", "schedule_get"),
                dnsHandlers::handleApiDkim);
        context("/ssl", Access.page(DNS_VIEW), pages::handleProtectedPage);
        // install_acme installs a package and registers an account: the system's, not the DNS's.
        context("/api/ssl", Access.api(DNS_VIEW, DNS_MANAGE, Access.actions(DNS_VIEW, "get_auto_renewal_settings", "check_self_signed",
                SYSTEM_MANAGE, "install_acme")), certificateHandlers::handleApiSsl);
        context("/cloudflare", Access.page(DNS_VIEW), pages::handleProtectedPage);
        context("/api/cloudflare", Access.api(DNS_VIEW, DNS_MANAGE), dnsHandlers::handleApiCloudflare);
        context("/api/autodns", Access.api(DNS_VIEW, DNS_MANAGE, Access.actions(
                DNS_VIEW, "status", "mtasts_status", "job_status",
                MAIL_VIEW, "mailboxes",
                MAILBOXES, "mailbox_create",
                DOMAINS, "alias_create")), dnsHandlers::handleApiAutoDns);
        context("/api/autoconfig", Access.api(DNS_VIEW, DNS_MANAGE, Access.actions(DNS_VIEW, "status", "preview")), certificateHandlers::handleApiAutoconfig);

        // ---------- Security ----------
        context("/security", Access.page(SECURITY_VIEW), pages::handleProtectedPage);
        context("/firewall", Access.page(SECURITY_VIEW), pages::handleProtectedPage);
        context("/api/fail2ban", Access.api(SECURITY_VIEW, SECURITY_MANAGE, Access.actions(SECURITY_VIEW, "verify_filter", "pf_comparison"))
                .reading("banned", "get_jail_config", "ip_info", "jail", "live_state", "live_state_all", "permaban_list", "status"), fail2banHandlers::handleApiFail2ban);
        context("/api/fail2ban_health", Access.api(SECURITY_VIEW, SECURITY_MANAGE), fail2banHealthHandlers::handleApiFail2banHealth);
        context("/api/clamav_health", Access.api(SECURITY_VIEW, SECURITY_MANAGE, Access.actions(SECURITY_VIEW, "test_eicar")), clamavHandlers::handleApiClamavHealth);
        context("/api/unbound_health", Access.api(SECURITY_VIEW, SECURITY_MANAGE, Access.actions(SECURITY_VIEW, "test_query")), unboundHandlers::handleApiUnboundHealth);
        context("/api/blacklist_check", Access.api(SECURITY_VIEW), filterHandlers::handleApiBlacklistCheck);
        context("/api/firewall", Access.api(SECURITY_VIEW, SECURITY_MANAGE), filterHandlers::handleApiFirewall);
        context("/api/rspamd", Access.api(SECURITY_VIEW), filterHandlers::handleApiRspamd);

        // ---------- Sistema ----------
        context("/updates", Access.page(SYSTEM_VIEW), pages::handleProtectedPage);
        context("/diagnostics", Access.page(SYSTEM_VIEW), pages::handleProtectedPage);
        context("/api/updates", Access.api(SYSTEM_VIEW, SYSTEM_MANAGE, UPDATES_ACTIONS).reading("service_users"), updateHandlers::handleApiUpdates);
        context("/logs", Access.page(SYSTEM_VIEW), pages::handleProtectedPage);
        context("/api/logs", Access.api(SYSTEM_VIEW, SYSTEM_MANAGE).reading("search"), systemHandlers::handleApiLogs);
        context("/paths", Access.page(SYSTEM_VIEW), pages::handleProtectedPage);
        context("/api/system_paths", Access.api(SYSTEM_VIEW), systemHandlers::handleApiSystemPaths);
        // The panel card at the top of the dashboard (finding 183): since it runs for whoever sees the
        // dashboard, the technical details (version, build, jar fingerprint, process) require system.view.
        context("/api/panel_info", Access.api(HOME, HOME, Access.actions(SYSTEM_VIEW, "details")), systemHandlers::handleApiPanelInfo);
        context("/api/service", Access.api(SYSTEM_MANAGE), systemHandlers::handleApiService);
        context("/api/timezone-diag", Access.api(SYSTEM_VIEW, SYSTEM_MANAGE), systemHandlers::handleApiTimezoneDiag);
        context("/api/postfix-aliases-health", Access.api(SYSTEM_VIEW, SYSTEM_MANAGE), aliasHandlers::handleApiPostfixAliases);
        context("/admins", Access.page(ADMINS), pages::handleProtectedPage);
        // The vault key: exporting or changing it requires vault.manage (and a recent confirmation).
        context("/api/admins", Access.api(ADMINS, ADMINS, Access.actions(VAULT, "vault_backup_key", "vault_rotate_key")), adminHandlers::handleApiAdmins);
        context("/settings", Access.page(SETTINGS), pages::handleProtectedPage);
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
        context("/api/panel-door", Access.api(SETTINGS).reading("check"), new PanelDoorHandler(this)::handle);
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
            served = exchange -> partsRelay.forwardToRoot(exchange, path);
        else if (mode == Mode.WEB_PART && path.equals("/api/login"))
            served = partsRelay::forwardSignIn;
        else if (mode == Mode.WEB_PART && WEBMAIL_ROUTES.contains(path))
            served = exchange -> partsRelay.forwardWebmail(exchange, path);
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
                    if (filters.hostAllowed(exchange)) chain.doFilter(exchange);
                    else filters.sendMisdirected(exchange);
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
                    if (filters.accessAllowed(exchange, access)) chain.doFilter(exchange);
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
                    if (filters.csrfAllowed(exchange)) chain.doFilter(exchange);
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
                    if (!filters.restartLocked(exchange, access, path)) chain.doFilter(exchange);
                }

                @Override
                public String description() {
                    return "no change while a restart of the server is scheduled";
                }
            });
            context.getFilters().add(new Filter() {
                @Override
                public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                    if (!filters.confirmationMissing(exchange, access)) chain.doFilter(exchange);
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
            closePreviousSessions();
            bootSequence.initializeManagers();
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
        if (mode != Mode.WEB_PART) closePreviousSessions();
        server.start();
        if (mode == Mode.WEB_PART) {
            // The web part's handlers that use it (the blacklist check): MySQL and network, no root.
            if (Main.mailDatabase != null && Main.mysqlAvailable) this.dnsGenerator = new DnsRecordsGenerator(Main.mailDatabase);
            LOGGER.info(org.daemoxcp.mail.system.Product.NAME + " web part started on port " + port + " as " + System.getProperty("user.name")
                    + ": the signed-in API go to the root part");
            return;
        }
        bootSequence.initializeManagers();
        LOGGER.info(org.daemoxcp.mail.system.Product.NAME + " server started on port " + port + " (virtual threads enabled)");
    }

    private boolean previousSessionsClosed;

    /**
     * The sessions of the previous start removed, once. The root part does it before it starts the web part: the sign-in
     * page answers from then on, and until 25/12/2026 who signed in during the next seconds was signed out again with them.
     */
    public synchronized void closePreviousSessions() {
        if (previousSessionsClosed || !Main.mysqlAvailable || Main.setupRequired || Main.sessions == null) return;
        previousSessionsClosed = true;
        int closed = Main.sessions.beginRun();
        if (closed > 0) LOGGER.info("Closed " + closed + " panel session(s) of the previous start: every administrator signs in again");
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
                LOGGER.info("Forcing exit...");
                System.exit(0);
            } catch (InterruptedException e) {
                // Ignore
            }
        }).start();
    }

    // ============== AUTH HELPERS ==============

    /** The session of the current request, looked up only once: {exchange, result}. */
    static final ThreadLocal<Object[]> CURRENT_SESSION = new ThreadLocal<>();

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

    String getCsrfToken(HttpExchange exchange) {
        return currentSession(exchange).map(s -> WebSessions.csrfToken(s.token())).orElse(null);
    }

    /** A path the panel does not have: 404, JSON under /api/, a page elsewhere. */
    private void sendNotFound(HttpExchange exchange) throws IOException {
        if (exchange.getRequestURI().getPath().startsWith("/api/")) sendJsonError(exchange, 404, I18n.tr("server.routeNotFound"));
        else sendHtml(exchange, 404, PageServing.pageNotFound());
    }

    void sendHtml(HttpExchange exchange, int status, String html) throws IOException {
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
    void databaseUnavailable(HttpExchange exchange, boolean page) throws IOException {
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

    void redirect(HttpExchange exchange, String location) throws IOException {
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

    String getJarDirectory() {
        try {
            String jarPath = SSLMailServer.class.getProtectionDomain().getCodeSource().getLocation().toURI().getPath();
            return new File(jarPath).getParent();
        } catch (Exception e) {
            return System.getProperty("user.dir");
        }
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

    /**
     * Rewrites the mailbox's Sieve rules from the database: automatic reply, forwards and filters, all
     * together. False if they were not written: the mailbox does not exist, or SieveGenerator refuses (the
     * address, or a folder on the path from / to the mailbox's one that others can change, RootOnlyPath of
     * finding 221), with the reason in the panel log. Then Dovecot carries on with the previous rules.
     */
    boolean regenerateSieveScript(int mailboxId) {
        return regenerateSieveScript(mailboxId, new ArrayList<>());
    }

    /** The same, with the names of the rules sievec refuses, which are left out (SieveGenerator.acceptedScript). */
    boolean regenerateSieveScript(int mailboxId, List<String> leftOut) {
        if (sieveGenerator == null) {
            LOGGER.warning("Sieve rules of mailbox " + mailboxId + " not written: no Sieve generator (MySQL was not there at start)");
            return false;
        }
        MailDatabase.Mailbox mailbox = Main.mailDatabase.mailboxStore.getMailboxById(mailboxId);
        if (mailbox == null) {
            LOGGER.warning("Sieve rules of mailbox " + mailboxId + " not written: no such mailbox");
            return false;
        }
        String script = sieveGenerator.acceptedScript(mailboxId, Main.mailDatabase.mailRuleStore, leftOut);
        if (!leftOut.isEmpty()) LOGGER.warning("Sieve rules of mailbox " + mailboxId + ": sievec refuses " + leftOut.size() + " of them, left out");
        return sieveGenerator.saveSieveScript(mailbox.email, script);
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
        audit.logAudit("CSRF_FAILURE", getClientIp(exchange), "Invalid CSRF token attempt");
    }

    String getClientIp(HttpExchange exchange) {
        // The TCP address cannot be made up; CF-Connecting-IP can, and it counts only if the connection
        // really comes from Cloudflare (r18, TrustedProxy.clientAddress). X-Forwarded-For and X-Real-IP never.
        return org.daemoxcp.mail.security.TrustedProxy.clientAddress(
                exchange.getRemoteAddress().getAddress().getHostAddress(),
                exchange.getRequestHeaders().getFirst("CF-Connecting-IP"));
    }

    String getSessionUsername(HttpExchange exchange) {
        return currentSession(exchange).map(s -> s.admin().username()).orElse("anonymous");
    }
}
