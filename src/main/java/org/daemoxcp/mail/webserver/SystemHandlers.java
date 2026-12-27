package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.logging.Level;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.SqlCatalog;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.monitoring.LogManager;
import org.daemoxcp.mail.security.AcmeManager;
import org.daemoxcp.mail.security.AuthStore;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The system: the services' state and their commands, the versions, the logs, the paths, the panel's own details,
 * the time zone's diagnostics. The mail queue and the statistics are {@link MailTrafficHandlers}' (stage 4o).
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in systemHandlers.
 */
final class SystemHandlers {

    private final SSLMailServer server;

    SystemHandlers(SSLMailServer server) {
        this.server = server;
    }


    /**
     * Last reading of the versions (SoftwareVersions), when it was done and how many actions on the
     * services there had been when it started: an action arriving afterwards makes it stale.
     */
    private static final Object VERSIONS_LOCK = new Object();
    private static final java.util.concurrent.atomic.AtomicLong ACTION_VERSIONS = new java.util.concurrent.atomic.AtomicLong();
    private static JSONObject readVersions;
    private static long readVersionsMs;
    private static long readActionVersions;

    // ============== API HANDLERS ==============

    void handleApiStatus(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        // Sync installed components based on actual package presence
        syncInstalledComponents();

        JSONObject status = new JSONObject();

        // Service status (check if running)
        status.put("postfix", checkServiceRunning("postfix"));
        status.put("dovecot", checkServiceRunning("dovecot"));
        status.put("rspamd", checkServiceRunning("rspamd"));
        status.put("clamav", checkServiceRunning("clamav_clamd"));
        status.put("mysql", checkServiceRunning("mysql-server"));
        status.put("redis", checkServiceRunning("redis"));
        status.put("roundcube", checkServiceRunning("nginx") && checkServiceRunning("php_fpm"));

        // Installed components from database (now synced)
        if (Main.mysqlAvailable) {
            status.put("installed_postfix", Main.mailDatabase.isComponentInstalled("postfix"));
            status.put("installed_dovecot", Main.mailDatabase.isComponentInstalled("dovecot"));
            status.put("installed_rspamd", Main.mailDatabase.isComponentInstalled("rspamd"));
            status.put("installed_roundcube", Main.mailDatabase.isComponentInstalled("roundcube"));
            status.put("installed_clamav", Main.mailDatabase.isComponentInstalled("clamav"));
            status.put("installed_redis", Main.mailDatabase.isComponentInstalled("redis"));

            // Stats
            // A count not read is null: put leaves it out, and the page shows "-" (never 0 in its place)
            status.put("domains", Main.mailDatabase.getDomainCount());
            status.put("mailboxes", Main.mailDatabase.getMailboxCount());
            status.put("aliases", Main.mailDatabase.getAliasCount());

            // Mail server hostname and IP for DNS warning on home page
            String mailHostname = Main.mailDatabase.getSetting("mail_hostname", "");
            status.put("mail_hostname", mailHostname);

            // Get server IP
            String serverIp = server.dnsGenerator != null ? server.dnsGenerator.detectServerIp() : "";
            status.put("server_ip", serverIp);

            // SSL certificate mismatch check
            if (server.acmeManager != null && !mailHostname.isEmpty()) {
                AcmeManager.CertificateInfo certInfo = server.acmeManager.inPlace.getCertificateInfo();
                if (certInfo != null && certInfo.installed) {
                    String certCn = certInfo.commonName != null ? certInfo.commonName : "";
                    boolean sslMatch = certCn.equalsIgnoreCase(mailHostname);
                    // Also check SAN (Subject Alternative Names)
                    if (!sslMatch && certInfo.subjectAltNames != null) {
                        for (String san : certInfo.subjectAltNames) {
                            if (san.equalsIgnoreCase(mailHostname)) {
                                sslMatch = true;
                                break;
                            }
                        }
                    }
                    status.put("ssl_cn", certCn);
                    status.put("ssl_match", sslMatch);
                    status.put("ssl_self_signed", server.acmeManager.inPlace.isSelfSigned());
                } else {
                    status.put("ssl_cn", "");
                    status.put("ssl_match", false);
                    status.put("ssl_self_signed", true);
                }
            }
        }

        server.sendJsonResponse(exchange, status);
    }

    void handleApiService(HttpExchange exchange) throws IOException {
        try {
            if (!server.isAuthenticated(exchange)) {
                server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
                return;
            }

            if (!"POST".equals(exchange.getRequestMethod())) {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }

            String body = server.readRequestBodyWithLimit(exchange);
            if (body == null) {
                server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            JSONObject req = new JSONObject(body);
            // Starting, stopping and restarting a service changes the server's state: without a token
            // a page from another site opened by the administrator could stop the mail.
            if (!server.validateCsrfForRequest(exchange, req)) {
                server.sendCsrfError(exchange);
                return;
            }
            String service = req.optString("service", "");
            String action = req.optString("action", "");

            SSLMailServer.LOGGER.info("[SERVICE] Request: " + action + " " + service);

            // Validate service name and normalize
            // Accept both "clamav" and "clamav_clamd" for ClamAV
            if (service.equals("clamav")) {
                service = "clamav_clamd";
            }
            if (!Set.of("postfix", "dovecot", "rspamd", "clamav_clamd", "redis", "mysql-server", "roundcube").contains(service)) {
                SSLMailServer.LOGGER.warning("[SERVICE] Invalid service: " + service);
                server.sendJsonError(exchange, 400, I18n.tr("server.service.invalid", Map.of("service", service)));
                return;
            }

            // Validate action
            if (!Set.of("start", "stop", "restart").contains(action)) {
                SSLMailServer.LOGGER.warning("[SERVICE] Invalid action: " + action);
                server.sendJsonError(exchange, 400, I18n.tr("server.badActionNamed", Map.of("action", action)));
                return;
            }

            boolean success;
            // Roundcube uses nginx + php_fpm, handle specially
            if (service.equals("roundcube")) {
                boolean phpSuccess = server.services.executeServiceCommand("php_fpm", action);
                boolean nginxSuccess = server.services.executeServiceCommand("nginx", action);
                success = phpSuccess && nginxSuccess;
            } else {
                success = server.services.executeServiceCommand(service, action);
            }
            SSLMailServer.LOGGER.info("[SERVICE] Result: " + (success ? "OK" : "FAILED"));
            server.audit.logAudit("SERVICE_" + action.toUpperCase(Locale.ROOT), server.getClientIp(exchange),
                    "service=" + service + (success ? "" : " (failed)"));
            // After a restart "needs restart" must disappear immediately, not in thirty seconds. Without
            // taking the reads lock: a read in progress must not hold back this response.
            ACTION_VERSIONS.incrementAndGet();

            JSONObject response = new JSONObject();
            response.put("success", success);
            if (!success) {
                response.put("error", I18n.tr("server.service.commandFailed", Map.of("command", "service " + service + " " + action)));
            }
            server.sendJsonResponse(exchange, response);
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "[SERVICE] the request failed", e);
            server.sendJsonError(exchange, 500, I18n.tr("server.internalErrorWith", Map.of("error", ErrorText.detail("handleApiService", e))));
        }
    }

    /**
     * The software versions for the Home page (Version column of "Mail Services" and "Other software").
     * A reading launches about fifteen short commands: it is kept for thirty seconds, so that several
     * open or reloaded tabs do not relaunch them every time. "?fresh=1" (the "Reload" button)
     * reads again immediately, but not more than once every three seconds; after an action on a service
     * it reads again anyway. Readings go one at a time.
     */
    void handleApiVersions(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        if (!"GET".equals(exchange.getRequestMethod())) {
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        String fresh = QueryParameters.queryParameter(exchange.getRequestURI().getRawQuery(), "fresh");
        if (fresh != null && !fresh.equals("1")) {
            server.sendJsonError(exchange, 400, I18n.tr("server.badParameter"));
            return;
        }
        JSONObject r;
        try {
            synchronized (VERSIONS_LOCK) {
                long age = System.currentTimeMillis() - readVersionsMs;
                long actions = ACTION_VERSIONS.get();
                if (readVersions == null || actions != readActionVersions || age > 30_000 || (fresh != null && age > 3_000)) {
                    readVersions = org.daemoxcp.mail.system.SoftwareVersions.read(org.daemoxcp.mail.system.SoftwareVersions.real(
                            () -> Main.mysqlAvailable && Main.mailDatabase != null ? Main.mailDatabase.serverVersion() : null));
                    // The branch next to the versions: which versions arrive depends on it.
                    JSONObject branch = org.daemoxcp.mail.system.PkgBranch.state(org.daemoxcp.mail.system.PkgBranch.real());
                    if (branch.optBoolean("success")) readVersions.put("branch", branch.getString("branch"));
                    readVersionsMs = System.currentTimeMillis();
                    readActionVersions = actions;
                }
                r = readVersions;
            }
        } catch (RuntimeException e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Reading the software versions failed", e);
            server.sendJsonError(exchange, 500, I18n.tr("server.versions.readFailed"));
            return;
        }
        server.sendJsonResponse(exchange, r);
    }

    /** Is the service running (ServiceState: its status exits with 0 within 5 seconds)? */
    private static boolean checkServiceRunning(String serviceName) {
        return org.daemoxcp.mail.system.ServiceState.running(serviceName);
    }

    /**
     * Check if a package is installed on FreeBSD using pkg info
     */
    private boolean checkPackageInstalled(String packageName) {
        // 5 seconds: pkg itself gives up on a locked database after about as long
        return org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5), "pkg", "info", "-e", packageName).success();
    }

    /**
     * Is a package whose name starts with this prefix installed (flavored packages like roundcube-php84)? Until
     * 15/12/2026 it ran "pkg info | grep -q '^prefix'" through a shell, where the prefix was a regular expression: no
     * shell now, and the prefix is compared as text.
     */
    static boolean packageWithPrefix(String pkgInfo, String prefix) {
        for (String line : pkgInfo.split("\n")) if (line.startsWith(prefix)) return true;
        return false;
    }

    private boolean checkPackageInstalledByPrefix(String prefix) {
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5), "pkg", "info");
        return r.success() && packageWithPrefix(r.output(), prefix);
    }

    /**
     * Sync installed components based on actual package presence on the system.
     * This ensures the database reflects reality when installation was done via terminal.
     *
     * IMPORTANT: For Postfix, we also check postfix-mysql because without it,
     * Postfix cannot use MySQL for virtual mailboxes and will fail with
     * "unsupported dictionary type: mysql"
     */
    private void syncInstalledComponents() {
        if (!Main.mysqlAvailable) return;

        // Standard packages (exact name match)
        // Format: {componentName, packageName}
        String[][] components = {
            {"rspamd", "rspamd"},
            {"clamav", "clamav"},
            {"redis", "redis"}
        };

        for (String[] comp : components) {
            String componentName = comp[0];
            String packageName = comp[1];

            boolean isInstalled = checkPackageInstalled(packageName);
            boolean markedInstalled = Main.mailDatabase.isComponentInstalled(componentName);

            if (isInstalled && !markedInstalled) {
                Main.mailDatabase.markComponentInstalled(componentName, "auto-detected");
                SSLMailServer.LOGGER.info("[SYNC] Marked " + componentName + " as installed (detected via pkg)");
            }
        }

        // Dovecot: check for dovecot-mysql (required for SQL auth) or base dovecot
        // On FreeBSD, dovecot-mysql REPLACES dovecot package
        // After the guided move to 2.4 (finding 213) the MySQL flavor is dovecot24-mysql.
        boolean dovecotInstalled = checkPackageInstalled("dovecot") || checkPackageInstalled("dovecot24");
        boolean dovecotMysqlInstalled = checkPackageInstalled("dovecot-mysql") || checkPackageInstalled("dovecot24-mysql");
        boolean dovecotMarked = Main.mailDatabase.isComponentInstalled("dovecot");

        // dovecot-mysql is preferred as it includes SQL authentication support
        if (dovecotMysqlInstalled && !dovecotMarked) {
            Main.mailDatabase.markComponentInstalled("dovecot", "auto-detected");
            SSLMailServer.LOGGER.info("[SYNC] Marked dovecot as installed (dovecot-mysql detected)");
        } else if (dovecotInstalled && !dovecotMysqlInstalled) {
            // Plain dovecot without MySQL support - SQL auth won't work!
            SSLMailServer.LOGGER.warning("[SYNC] dovecot installed but dovecot-mysql is MISSING!");
            SSLMailServer.LOGGER.warning("[SYNC] SQL authentication will fail. Run: pkg install dovecot-mysql");
            if (dovecotMarked) {
                Main.mailDatabase.markComponentUninstalled("dovecot");
                SSLMailServer.LOGGER.info("[SYNC] Unmarked dovecot as installed (dovecot-mysql missing)");
            }
        }

        // Special handling for Postfix:
        // On FreeBSD, postfix-mysql REPLACES postfix package, so we need to check for either.
        // If only postfix is installed (without mysql), virtual mailbox lookups will fail.
        boolean postfixInstalled = checkPackageInstalled("postfix");
        boolean postfixMysqlInstalled = checkPackageInstalled("postfix-mysql");
        boolean postfixMarked = Main.mailDatabase.isComponentInstalled("postfix");

        // postfix-mysql includes full postfix functionality + MySQL support
        if (postfixMysqlInstalled && !postfixMarked) {
            Main.mailDatabase.markComponentInstalled("postfix", "auto-detected");
            SSLMailServer.LOGGER.info("[SYNC] Marked postfix as installed (postfix-mysql detected)");
        } else if (postfixInstalled && !postfixMysqlInstalled) {
            // Plain postfix without MySQL support - this won't work for virtual mailboxes!
            SSLMailServer.LOGGER.warning("[SYNC] postfix installed but postfix-mysql is MISSING!");
            SSLMailServer.LOGGER.warning("[SYNC] Virtual mailbox lookups will fail. Run: pkg install postfix-mysql");
            // Do NOT mark as installed since it's incomplete for our use case
            if (postfixMarked) {
                Main.mailDatabase.markComponentUninstalled("postfix");
                SSLMailServer.LOGGER.info("[SYNC] Unmarked postfix as installed (postfix-mysql missing)");
            }
        }

        // Roundcube is a flavored package (roundcube-php81, roundcube-php82, roundcube-php83, etc.)
        boolean roundcubeInstalled = checkPackageInstalledByPrefix("roundcube-php");
        boolean roundcubeMarked = Main.mailDatabase.isComponentInstalled("roundcube");
        if (roundcubeInstalled && !roundcubeMarked) {
            Main.mailDatabase.markComponentInstalled("roundcube", "auto-detected");
            SSLMailServer.LOGGER.info("[SYNC] Marked roundcube as installed (detected via pkg pattern)");
        }
    }

    // ============== Server clock diagnostics ==============

    /**
     * Endpoint /api/timezone-diag, GET: the clocks of the operating system, Java and MySQL side by side, and whether
     * MySQL's agrees with Java's within a minute ("alignment").
     *
     * <p>Until 12/12/2026 a POST set MySQL's global and session time zone to Java's offset of the moment ("+01:00"),
     * offered as the fix for wrong DKIM rotation dates. It fixed nothing: the dates were wrong because the panel's
     * sessions were not in UTC (CatalogGuard.utcSession fixes that), and the verdict compares the two clocks, which no
     * time zone moves; and a fixed offset in MySQL's global zone is wrong half the year for whoever else uses MySQL
     * (Roundcube). Gone.
     */
    void handleApiTimezoneDiag(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        if (!"GET".equals(exchange.getRequestMethod())) {
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        try {
            org.json.JSONObject response = new org.json.JSONObject();
            fillTimezoneDiagnostics(response);
            server.sendJsonResponse(exchange, response);
        } catch (Exception e) {
            server.sendJsonError(exchange, 500, I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("handleApiTimezoneDiag", e))));
        }
    }

    /** Fills response with the timezone diagnostic fields. */
    private void fillTimezoneDiagnostics(org.json.JSONObject response) {
        response.put("success", true);

        // 1) JVM / OS Java
        long jvmNowMs = System.currentTimeMillis();
        response.put("jvm_now_ms", jvmNowMs);
        response.put("jvm_now_iso", java.time.Instant.ofEpochMilli(jvmNowMs).toString());
        response.put("jvm_default_zone", java.util.TimeZone.getDefault().getID());
        java.time.ZoneOffset off = java.time.ZonedDateTime.now().getOffset();
        response.put("jvm_offset", off.getId().equals("Z") ? "+00:00" : off.getId());

        // 2) OS clock via the "date" command (FreeBSD/Linux): more reliable when the JVM
        //    is set to a different tz than the OS
        String[] parts = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5), "/bin/date", "+%s|%z|%Z")
                .outputTrim().split("\\|");
        if (parts.length == 3 && parts[0].matches("\\d{1,12}")) {
            response.put("os_now_ms", Long.parseLong(parts[0]) * 1000L);
            response.put("os_offset", parts[1]);
            response.put("os_tz", parts[2]);
        }

        // 3) MySQL: @@global.time_zone, @@session.time_zone, NOW(), UTC_TIMESTAMP()
        try (java.sql.Statement stmt = Main.mailDatabase.getConnection().createStatement();
             java.sql.ResultSet rs = stmt.executeQuery(SqlCatalog.SERVER_FILL_TIMEZONE_DIAGNOSTICS)) {
            if (rs.next()) {
                response.put("mysql_global_tz", rs.getString(1));
                response.put("mysql_session_tz", rs.getString(2));
                response.put("mysql_now", rs.getString(3));
                response.put("mysql_utc_now", rs.getString(4));
                response.put("mysql_system_tz", rs.getString(5));
                long unixTs = rs.getLong(6);
                response.put("mysql_now_ms", unixTs * 1000L);

                // Skew = mysql_now_ms - jvm_now_ms
                long skewMs = (unixTs * 1000L) - jvmNowMs;
                response.put("skew_mysql_vs_jvm_ms", skewMs);
                response.put("alignment", Math.abs(skewMs) < 60_000 ? "OK" : "MISMATCH");
            }
        } catch (Exception e) {
            response.put("mysql_error", ErrorText.forPage("fillTimezoneDiagnostics", e));
        }
    }

    // ============== LOGS API ==============

    void handleApiLogs(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        if (server.logManager == null) {
            server.logManager = new LogManager();
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                String query = exchange.getRequestURI().getQuery();
                String logId = QueryParameters.extractParamFromQuery(query, "log");
                String filter = QueryParameters.extractParamFromQuery(query, "filter");
                String linesStr = QueryParameters.extractParamFromQuery(query, "lines");
                int lines = 100;
                try {
                    if (linesStr != null) lines = Integer.parseInt(linesStr);
                } catch (NumberFormatException e) {
                    // use default
                }

                if (logId == null || logId.isEmpty()) {
                    // Return list of available logs
                    response.put("success", true);
                    JSONArray logsArray = new JSONArray();
                    for (LogManager.LogFile logFile : server.logManager.getAvailableLogFiles()) {
                        JSONObject logJson = new JSONObject();
                        logJson.put("id", logFile.id);
                        logJson.put("path", logFile.path);
                        logJson.put("description", org.daemoxcp.mail.i18n.I18n.tr(logFile.description));
                        logJson.put("type", logFile.type.toString());
                        logJson.put("exists", logFile.exists);
                        logsArray.put(logJson);
                    }
                    response.put("logs", logsArray);

                } else {
                    // Return log entries
                    List<LogManager.LogEntry> entries = server.logManager.readLog(logId, lines, filter);

                    response.put("success", true);
                    response.put("log_id", logId);
                    response.put("count", entries.size());

                    JSONArray entriesArray = new JSONArray();
                    DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
                    for (LogManager.LogEntry entry : entries) {
                        JSONObject entryJson = new JSONObject();
                        if (entry.timestamp != null) {
                            entryJson.put("timestamp", entry.timestamp.format(formatter));
                        }
                        entryJson.put("level", entry.level != null ? entry.level.toString() : "INFO");
                        entryJson.put("message", entry.message);
                        if (entry.process != null) {
                            entryJson.put("process", entry.process);
                        }
                        if (entry.eventType != null) {
                            entryJson.put("event_type", entry.eventType);
                        }
                        if (entry.from != null) {
                            entryJson.put("from", entry.from);
                        }
                        if (entry.to != null) {
                            entryJson.put("to", entry.to);
                        }
                        entriesArray.put(entryJson);
                    }
                    response.put("entries", entriesArray);
                }

            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                JSONObject req = new JSONObject(body);
                String action = req.optString("action", "search");

                if ("search".equals(action)) {
                    String logId = req.optString("log_id", "maillog");
                    String pattern = req.optString("pattern", "");
                    int maxResults = req.optInt("max_results", 100);

                    List<LogManager.LogEntry> results = server.logManager.searchLogs(logId, pattern, maxResults, null, null);

                    response.put("success", true);
                    response.put("count", results.size());

                    JSONArray resultsArray = new JSONArray();
                    for (LogManager.LogEntry entry : results) {
                        JSONObject entryJson = new JSONObject();
                        entryJson.put("raw", entry.raw);
                        if (entry.timestamp != null) {
                            entryJson.put("timestamp", entry.timestamp.format(DateTimeFormatter.ISO_LOCAL_DATE_TIME));
                        }
                        entryJson.put("level", entry.level != null ? entry.level.toString() : "INFO");
                        resultsArray.put(entryJson);
                    }
                    response.put("results", resultsArray);

                } else {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.badAction"));
                }

            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiLogs", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    void handleApiPanelInfo(HttpExchange exchange) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        String action = QueryParameters.extractParamFromQuery(exchange.getRequestURI().getQuery(), "action");
        switch (action == null ? "" : action) {
            case "uptime" -> {
                boolean details = server.currentSession(exchange).map(s -> AuthStore.may(s.admin(), SSLMailServer.SYSTEM_VIEW)).orElse(false);
                JSONObject r = org.daemoxcp.mail.system.PanelInfo.uptime(java.time.Instant.now(), details);
                // A new version on GitHub (ReleaseCheck), for whoever sees the system pages: the last saved
                // result, without the network.
                if (details) r.put("release", org.daemoxcp.mail.system.ReleaseCheck.available());
                server.sendJsonResponse(exchange, r);
            }
            case "details" -> server.sendJsonResponse(exchange, org.daemoxcp.mail.system.PanelInfo.details(server.port));
            default -> server.sendJsonError(exchange, 400, I18n.tr("server.unknownAction"));
        }
    }

    /**
     * Diagnostic endpoint: returns all the paths the panel is using,
     * grouped by category, each one with a status (exists / size / mtime).
     * Useful for debugging and for quick copy/paste during troubleshooting.
     */
    void handleApiSystemPaths(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        if (!"GET".equals(exchange.getRequestMethod())) {
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        JSONObject response = new JSONObject();
        try {
            JSONArray categories = new JSONArray();

            // === Roundcube (auto-detect) ===
            JSONArray rcEntries = new JSONArray();
            String rcInstall = server.fail2banManager.setup.detectRoundcubeInstallPath();
            if (rcInstall != null) {
                rcEntries.put(pathEntry(I18n.tr("server.paths.install"), rcInstall, I18n.tr("server.paths.installDesc")));
                rcEntries.put(pathEntry(I18n.tr("server.paths.configFile"), rcInstall + "/config/config.inc.php", I18n.tr("server.paths.configFileDesc")));
                rcEntries.put(pathEntry(I18n.tr("server.paths.logsDir"), rcInstall + "/logs", I18n.tr("server.paths.logsDirDesc")));
                rcEntries.put(pathEntry(I18n.tr("server.paths.loginLog"), rcInstall + "/logs/userlogins", I18n.tr("server.paths.loginLogDesc")));
                rcEntries.put(pathEntry(I18n.tr("server.paths.errorsLog"), rcInstall + "/logs/errors", I18n.tr("server.paths.errorsLogDesc")));
            } else {
                rcEntries.put(new JSONObject().put("label", I18n.tr("server.paths.rcNotFound"))
                    .put("path", I18n.tr("server.paths.rcNotFoundDesc"))
                    .put("exists", false));
            }
            categories.put(new JSONObject().put("name", "Roundcube").put("entries", rcEntries));

            // === Fail2ban ===
            JSONArray f2bEntries = new JSONArray();
            f2bEntries.put(pathEntry(I18n.tr("server.paths.f2bClient"), "/usr/local/bin/fail2ban-client", I18n.tr("server.paths.f2bClientDesc")));
            f2bEntries.put(pathEntry(I18n.tr("server.paths.jailMain"), "/usr/local/etc/fail2ban/jail.local", I18n.tr("server.paths.jailMainDesc")));
            f2bEntries.put(pathEntry(I18n.tr("server.paths.jailMail"), "/usr/local/etc/fail2ban/jail.d/mail.local", I18n.tr("server.paths.jailMailDesc")));
            f2bEntries.put(pathEntry(I18n.tr("server.paths.filterDir"), "/usr/local/etc/fail2ban/filter.d", I18n.tr("server.paths.filterDirDesc")));
            f2bEntries.put(pathEntry(I18n.tr("server.paths.filterPanel"), "/usr/local/etc/fail2ban/filter.d/daemoxcp-mail-auth.conf", I18n.tr("server.paths.filterPanelDesc")));
            f2bEntries.put(pathEntry(I18n.tr("server.paths.filterRc"), "/usr/local/etc/fail2ban/filter.d/roundcube-auth.local", I18n.tr("server.paths.filterRcDesc")));
            f2bEntries.put(pathEntry(I18n.tr("server.paths.banned"), "/var/db/daemoxcp-mail/banned", I18n.tr("server.paths.bannedDesc")));
            f2bEntries.put(pathEntry(I18n.tr("server.paths.f2bLog"), "/var/log/fail2ban.log", I18n.tr("server.paths.f2bLogDesc")));
            categories.put(new JSONObject().put("name", "Fail2ban").put("entries", f2bEntries));

            // === DaemoxCP Mail ===
            JSONArray panelEntries = new JSONArray();
            panelEntries.put(pathEntry(I18n.tr("server.paths.panelAuthLog"), "/var/log/daemoxcp-mail-auth.log", I18n.tr("server.paths.panelAuthLogDesc")));
            panelEntries.put(pathEntry(I18n.tr("server.paths.newsyslog"), "/usr/local/etc/newsyslog.conf.d/daemoxcp-mail-auth.conf", I18n.tr("server.paths.newsyslogDesc")));
            // The separated panel (PanelSeparation): the web part's log and the root's socket.
            panelEntries.put(pathEntry(I18n.tr("server.paths.panelWebLog"), "/var/db/daemoxcp-mail/panel-web.log", I18n.tr("server.paths.panelWebLogDesc")));
            panelEntries.put(pathEntry(I18n.tr("server.paths.rootSocket"), org.daemoxcp.mail.system.PanelSeparation.socket().toString(), I18n.tr("server.paths.rootSocketDesc")));
            categories.put(new JSONObject().put("name", I18n.tr("brand.name")).put("entries", panelEntries));

            // === pf (firewall) ===
            JSONArray pfEntries = new JSONArray();
            pfEntries.put(pathEntry(I18n.tr("server.paths.pfConf"), "/etc/pf.conf", I18n.tr("server.paths.pfConfDesc")));
            pfEntries.put(pathEntry(I18n.tr("server.paths.pfctl"), "/sbin/pfctl", I18n.tr("server.paths.pfctlDesc")));
            pfEntries.put(pathEntry(I18n.tr("server.paths.rcConf"), "/etc/rc.conf", I18n.tr("server.paths.rcConfDesc")));
            pfEntries.put(pathEntry(I18n.tr("server.paths.loaderConf"), "/boot/loader.conf", I18n.tr("server.paths.loaderConfDesc")));
            categories.put(new JSONObject().put("name", "pf (firewall)").put("entries", pfEntries));

            // === Mail services ===
            JSONArray mailEntries = new JSONArray();
            mailEntries.put(pathEntry(I18n.tr("server.paths.postfixConf"), "/usr/local/etc/postfix/main.cf", I18n.tr("server.paths.postfixConfDesc")));
            mailEntries.put(pathEntry(I18n.tr("server.paths.postfixMaster"), "/usr/local/etc/postfix/master.cf", I18n.tr("server.paths.postfixMasterDesc")));
            mailEntries.put(pathEntry(I18n.tr("server.paths.dovecotConf"), "/usr/local/etc/dovecot/dovecot.conf", I18n.tr("server.paths.dovecotConfDesc")));
            mailEntries.put(pathEntry(I18n.tr("server.paths.maillog"), "/var/log/maillog", I18n.tr("server.paths.maillogDesc")));
            mailEntries.put(pathEntry(I18n.tr("server.paths.rspamdLog"), "/var/log/rspamd/rspamd.log", I18n.tr("server.paths.rspamdLogDesc")));
            mailEntries.put(pathEntry(I18n.tr("server.paths.rspamdConf"), "/usr/local/etc/rspamd/local.d", I18n.tr("server.paths.rspamdConfDesc")));
            categories.put(new JSONObject().put("name", I18n.tr("server.paths.mailServices")).put("entries", mailEntries));

            // === SSL ===
            JSONArray sslEntries = new JSONArray();
            sslEntries.put(pathEntry(I18n.tr("server.paths.certChain"), "/usr/local/etc/ssl/mail/fullchain.pem", I18n.tr("server.paths.certChainDesc")));
            sslEntries.put(pathEntry(I18n.tr("server.paths.privKey"), "/usr/local/etc/ssl/mail/privkey.pem", I18n.tr("server.paths.privKeyDesc")));
            // Where it really is: in /var/db/acme as acme, in /root/.acme.sh until the migration has moved it.
            org.daemoxcp.mail.security.AcmeUser.Layout acmeAt = org.daemoxcp.mail.security.AcmeUser.layout();
            sslEntries.put(pathEntry(I18n.tr("server.paths.acmeHome"), acmeAt == null ? org.daemoxcp.mail.security.AcmeUser.HOME : acmeAt.home(), I18n.tr("server.paths.acmeHomeDesc")));
            sslEntries.put(pathEntry(I18n.tr("server.paths.acmeBin"), acmeAt == null ? org.daemoxcp.mail.security.AcmeUser.SCRIPT : acmeAt.script(), I18n.tr("server.paths.acmeBinDesc")));
            sslEntries.put(pathEntry(I18n.tr("server.paths.acmeCerts"), acmeAt == null ? org.daemoxcp.mail.security.AcmeUser.CERT_HOME : acmeAt.certHome(), I18n.tr("server.paths.acmeCertsDesc")));
            categories.put(new JSONObject().put("name", "SSL/TLS").put("entries", sslEntries));

            // === Web server (nginx) ===
            JSONArray webEntries = new JSONArray();
            webEntries.put(pathEntry(I18n.tr("server.paths.nginxConf"), "/usr/local/etc/nginx/nginx.conf", I18n.tr("server.paths.nginxConfDesc")));
            webEntries.put(pathEntry(I18n.tr("server.paths.sitesEnabled"), "/usr/local/etc/nginx/sites-enabled", I18n.tr("server.paths.sitesEnabledDesc")));
            webEntries.put(pathEntry(I18n.tr("server.paths.rcVhost"), "/usr/local/etc/nginx/sites-enabled/roundcube.conf", I18n.tr("server.paths.rcVhostDesc")));
            webEntries.put(pathEntry(I18n.tr("server.paths.nginxAccess"), "/var/log/nginx/access.log", I18n.tr("server.paths.nginxAccessDesc")));
            webEntries.put(pathEntry(I18n.tr("server.paths.nginxError"), "/var/log/nginx/error.log", I18n.tr("server.paths.nginxErrorDesc")));
            categories.put(new JSONObject().put("name", "Nginx / Web").put("entries", webEntries));

            // === Database (panel) ===
            // SQLite path of the panel: relative to the execution CWD, usually /home/panel/
            JSONArray dbEntries = new JSONArray();
            String sqliteDbPath = "./database/daemoxcp-mail.db";
            try {
                java.nio.file.Path abs = java.nio.file.Paths.get(sqliteDbPath).toAbsolutePath().normalize();
                sqliteDbPath = abs.toString();
            } catch (Exception ignored) {}
            dbEntries.put(pathEntry(I18n.tr("server.paths.sqlite"), sqliteDbPath, I18n.tr("server.paths.sqliteDesc")));
            dbEntries.put(pathEntry(I18n.tr("server.paths.mycnf"), "/usr/local/etc/mysql/my.cnf", I18n.tr("server.paths.mycnfDesc")));
            dbEntries.put(pathEntry(I18n.tr("server.paths.mysqlData"), "/var/db/mysql", I18n.tr("server.paths.mysqlDataDesc")));
            categories.put(new JSONObject().put("name", "Database").put("entries", dbEntries));

            response.put("success", true);
            response.put("categories", categories);
            // Hostname: multiple attempts, never blocking
            String hostname = I18n.tr("server.notAvailable");
            try {
                hostname = java.net.InetAddress.getLocalHost().getHostName();
            } catch (Exception ignoredEx) {
                // Fallback 1: HOSTNAME environment variable
                String envHost = System.getenv("HOSTNAME");
                if (envHost != null && !envHost.isEmpty()) {
                    hostname = envHost;
                } else {
                    // Fallback 2: hostname command
                    org.daemoxcp.mail.util.Shell.Result named = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(3), "/bin/hostname");
                    if (named.success() && !named.outputTrim().isEmpty()) hostname = named.outputTrim();
                }
            }
            response.put("hostname", hostname);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiSystemPaths", e));
        }
        server.sendJsonResponse(exchange, response);
    }

    /** Builds a JSON entry with the metadata of the file/directory. */
    private JSONObject pathEntry(String label, String path, String description) {
        JSONObject e = new JSONObject();
        e.put("label", label);
        e.put("path", path);
        e.put("description", description);
        try {
            java.nio.file.Path p = java.nio.file.Paths.get(path);
            boolean exists = java.nio.file.Files.exists(p);
            e.put("exists", exists);
            if (exists) {
                e.put("is_directory", java.nio.file.Files.isDirectory(p));
                e.put("readable", java.nio.file.Files.isReadable(p));
                try {
                    java.nio.file.attribute.BasicFileAttributes attrs =
                        java.nio.file.Files.readAttributes(p, java.nio.file.attribute.BasicFileAttributes.class);
                    if (!attrs.isDirectory()) {
                        e.put("size", attrs.size());
                    }
                    e.put("modified", attrs.lastModifiedTime().toString());
                } catch (Exception ignored) {}
                try {
                    java.util.Set<java.nio.file.attribute.PosixFilePermission> perms =
                        java.nio.file.Files.getPosixFilePermissions(p);
                    e.put("perms", java.nio.file.attribute.PosixFilePermissions.toString(perms));
                } catch (Exception ignored) {}
            }
        } catch (Exception ex) {
            e.put("exists", false);
            e.put("error", ErrorText.forPage("pathEntry", ex));
        }
        return e;
    }
}
