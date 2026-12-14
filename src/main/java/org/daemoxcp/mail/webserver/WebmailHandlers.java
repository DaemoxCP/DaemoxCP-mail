package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.integration.RoundcubeSsoManager;
import org.daemoxcp.mail.security.ServiceFolderFile;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The webmail: Roundcube's state, opening it signed in, its own domain and nginx's configuration for it.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in webmailHandlers.
 */
final class WebmailHandlers {

    private final SSLMailServer server;

    WebmailHandlers(SSLMailServer server) {
        this.server = server;
    }

    void handleApiWebmail(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
        JSONObject req = new JSONObject(body);
        int mailboxId = req.optInt("mailbox_id", 0);

        JSONObject response = new JSONObject();

        try {
            if (mailboxId > 0) {
                String token = Main.mailDatabase.createAutoLoginToken(mailboxId);
                response.put("success", true);
                response.put("url", "/roundcube/?_autologin=" + token);
            } else {
                response.put("success", false);
                response.put("error", I18n.tr("server.mailbox.badId"));
            }
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiWebmail", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    // ============== ROUNDCUBE SSO API ==============

    void handleApiSso(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        if (server.ssoManager == null && Main.mailDatabase != null) {
            server.ssoManager = new RoundcubeSsoManager(Main.mailDatabase);
            server.ssoManager.setPanelPort(server.port);
        }

        String method = exchange.getRequestMethod();
        String query = exchange.getRequestURI().getQuery();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                String action = server.extractParamFromQuery(query, "action");

                if ("status".equals(action)) {
                    // Get SSO status
                    RoundcubeSsoManager.SsoStatus status = server.ssoManager.getStatus();
                    response.put("success", true);
                    response.put("configured", status.configured);
                    response.put("roundcube_installed", status.roundcubeInstalled);
                    response.put("roundcube_path", status.roundcubePath);
                    response.put("plugin_installed", status.pluginInstalled);
                    response.put("plugin_path", status.pluginPath);
                    response.put("secret_configured", status.secretConfigured);
                    response.put("plugin_enabled", status.pluginEnabled);
                    response.put("roundcube_url", status.roundcubeUrl);
                    if (status.error != null) {
                        response.put("error", status.error);
                    }
                } else {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.unknownAction"));
                }

            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                JSONObject json = new JSONObject(body);
                String action = json.optString("action", "");

                switch (action) {
                    case "install" -> {
                        RoundcubeSsoManager.InstallResult result = server.ssoManager.installPlugin();
                        response.put("success", result.success);
                        response.put("message", result.message);
                        if (result.pluginPath != null) {
                            response.put("plugin_path", result.pluginPath);
                        }
                        if (result.error != null) {
                            response.put("error", result.error);
                        }
                    }
                    case "uninstall" -> {
                        boolean success = server.ssoManager.uninstallPlugin();
                        response.put("success", success);
                        response.put("message", success ? "SSO plugin uninstalled" : "Failed to uninstall plugin");
                    }
                    case "set_url" -> {
                        String url = json.getString("url");
                        server.ssoManager.setRoundcubeUrl(url);
                        response.put("success", true);
                        response.put("message", I18n.tr("server.rcUrlUpdated"));
                    }
                    default -> {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badActionNamed", Map.of("action", String.valueOf(action))));
                    }
                }
            }

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiSso", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    void handleApiWebmailOpen(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        if (server.ssoManager == null && Main.mailDatabase != null) {
            server.ssoManager = new RoundcubeSsoManager(Main.mailDatabase);
            server.ssoManager.setPanelPort(server.port);
        }

        JSONObject response = new JSONObject();

        try {
            String body = server.readRequestBodyWithLimit(exchange);
            if (body == null) {
                server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            JSONObject json = new JSONObject(body);
            String email = json.getString("email");

            // Get client IP for token binding (use CF-Connecting-IP if available)
            String clientIp = server.getClientIp(exchange);

            // Generate SSO token using master user (no password needed)
            RoundcubeSsoManager.SsoToken token = server.ssoManager.generateToken(email, clientIp);

            response.put("success", token.success);
            response.put("sso", token.success);
            if (token.success) {
                response.put("redirect_url", token.redirectUrl);
                response.put("expires_at", token.expiresAt);
            } else {
                response.put("error", token.error);
            }

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiWebmailOpen", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    /**
     * Handle Roundcube domain GET (read) and POST (change)
     */
    void handleApiRoundcubeDomain(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                // Return current Roundcube domain + DNS check
                String rcDomain = Main.dbManager != null ? Main.dbManager.getRoundcubeDomain() : "";
                if (rcDomain == null) rcDomain = "";
                String rcPort = Main.dbManager != null ? Main.dbManager.getRoundcubePort() : "8443";
                if (rcPort == null) rcPort = "8443";

                String serverIp = server.dnsGenerator != null ? server.dnsGenerator.detectServerIp() : "";

                // Check DNS for Roundcube domain
                // For webmail, Cloudflare proxy (orange cloud) is perfectly fine
                boolean dnsOk = false;
                boolean dnsProxied = false;
                String dnsResult = "";
                if (!rcDomain.isEmpty()) {
                    dnsResult = server.digRecord(rcDomain, "A");
                    if (!dnsResult.isEmpty()) {
                        if (!serverIp.isEmpty() && dnsResult.contains(serverIp)) {
                            dnsOk = true;  // Direct IP match
                        } else {
                            // Check if it resolves to known CDN/proxy IPs (Cloudflare etc.)
                            // If it resolves to ANY IP, the domain is configured (might be proxied)
                            dnsProxied = true;
                            dnsOk = true;
                        }
                    }
                }

                // Read actual SSL paths from nginx.conf
                String[] nginxSslPaths = readNginxRoundcubeSslPaths();
                String certPath = nginxSslPaths[0].isEmpty() ? "/usr/local/etc/ssl/mail/fullchain.pem" : nginxSslPaths[0];
                String keyPath = nginxSslPaths[1].isEmpty() ? "/usr/local/etc/ssl/mail/privkey.pem" : nginxSslPaths[1];

                // The certificate and its chain are public and shown in the card. The private key never leaves the
                // server: the page is told only that one is in place, and an empty key field keeps it. Before, its
                // text went to every page that asked (Home did, at every visit, to show a DNS line), and by default it
                // is the mail server's own key.
                String certContent = "";
                String chainContent = "";
                try {
                    if (Files.exists(Path.of(certPath))) certContent = Files.readString(Path.of(certPath));
                } catch (Exception ignored) {}
                boolean keySet = Files.isRegularFile(Path.of(keyPath));
                // Chain: check if separate chain file exists in same dir
                String rcSslChain = Main.dbManager != null ? Main.dbManager.getRoundcubeSslChain() : "";
                if (rcSslChain != null && !rcSslChain.isEmpty()) {
                    try {
                        if (Files.exists(Path.of(rcSslChain))) chainContent = Files.readString(Path.of(rcSslChain));
                    } catch (Exception ignored) {}
                }

                response.put("success", true);
                response.put("domain", rcDomain);
                response.put("port", rcPort);
                response.put("server_ip", serverIp);
                response.put("dns_result", dnsResult.isEmpty() ? I18n.tr("server.dns.notFound") : dnsResult);
                response.put("dns_ok", dnsOk);
                response.put("dns_proxied", dnsProxied);
                response.put("nginx_ssl_cert", certPath);
                response.put("nginx_ssl_key", keyPath);
                response.put("ssl_cert_content", certContent);
                response.put("ssl_key_set", keySet);
                response.put("ssl_chain_content", chainContent);

            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
                if (body == null) {
                    server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                    return;
                }
                JSONObject req = new JSONObject(body);

                // Validate CSRF token
                if (!server.validateCsrfForRequest(exchange, req)) {
                    server.sendCsrfError(exchange);
                    return;
                }

                String action = req.optString("action", "");

                if ("change".equals(action)) {
                    String newDomain = req.optString("domain", "").trim().toLowerCase();

                    // Validate domain format
                    if (newDomain.isEmpty() || !newDomain.contains(".") || newDomain.length() > 253) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.rcdomain.invalid"));
                        server.sendJsonResponse(exchange, response);
                        return;
                    }
                    if (!newDomain.matches("^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$")) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.rcdomain.badChars"));
                        server.sendJsonResponse(exchange, response);
                        return;
                    }

                    // Get old domain
                    String oldDomain = Main.dbManager != null ? Main.dbManager.getRoundcubeDomain() : "";
                    if (oldDomain == null) oldDomain = "";

                    JSONArray steps = new JSONArray();

                    // Read current settings before updating
                    String currentPort = Main.dbManager != null ? Main.dbManager.getRoundcubePort() : "8443";
                    String currentCert = Main.dbManager != null ? Main.dbManager.getRoundcubeSslCert() : "";
                    String currentKey = Main.dbManager != null ? Main.dbManager.getRoundcubeSslKey() : "";
                    String currentChain = Main.dbManager != null ? Main.dbManager.getRoundcubeSslChain() : "";

                    // Step 1: Update SQLite roundcube_domain
                    boolean sqliteOk = false;
                    if (Main.dbManager != null) {
                        sqliteOk = Main.dbManager.updateRoundcubeConfig(
                            newDomain,
                            currentPort != null ? currentPort : "8443",
                            currentCert != null ? currentCert : "",
                            currentKey != null ? currentKey : "",
                            currentChain != null ? currentChain : ""
                        );
                    }
                    steps.put(new JSONObject()
                            .put("step", "SQLite config.roundcube_domain")
                            .put("success", sqliteOk)
                            .put("detail", sqliteOk ? oldDomain + " -> " + newDomain : I18n.tr("server.sqliteUpdateFailed")));

                    // Step 2: Regenerate entire nginx.conf with new domain
                    String rcCert = currentCert != null && !currentCert.isEmpty() ? currentCert : "/usr/local/etc/ssl/mail/fullchain.pem";
                    String rcKey = currentKey != null && !currentKey.isEmpty() ? currentKey : "/usr/local/etc/ssl/mail/privkey.pem";
                    boolean nginxOk = regenerateNginxRoundcubeConfig(newDomain, currentPort, rcCert, rcKey);
                    steps.put(new JSONObject()
                            .put("step", I18n.tr("server.rcdomain.stepNginx"))
                            .put("success", nginxOk)
                            .put("detail", nginxOk ? I18n.tr("server.rcdomain.nginxOnly", Map.of("domain", newDomain)) : I18n.tr("server.nginxConfWriteFailed")));

                    // Step 3: Reload Nginx
                    boolean nginxReload = server.executeServiceCommand("nginx", "reload");
                    steps.put(new JSONObject()
                            .put("step", "Reload Nginx")
                            .put("success", nginxReload)
                            .put("detail", nginxReload ? I18n.tr("server.hostname.reloaded", Map.of("service", "Nginx")) : I18n.tr("server.nginxReloadFailed")));

                    // Step 4: Refresh SSO manager URL
                    boolean ssoOk = false;
                    if (server.ssoManager != null) {
                        try {
                            String rcPort = currentPort != null ? currentPort : "8443";
                            String newUrl = "https://" + newDomain;
                            if (rcPort != null && !rcPort.isEmpty() && !rcPort.equals("443")) {
                                newUrl += ":" + rcPort;
                            }
                            server.ssoManager.setRoundcubeUrl(newUrl);
                            ssoOk = true;
                        } catch (Exception e) {
                            // best effort
                        }
                    }
                    steps.put(new JSONObject()
                            .put("step", I18n.tr("server.rcdomain.stepSso"))
                            .put("success", ssoOk)
                            .put("detail", ssoOk ? I18n.tr("server.rcdomain.ssoUpdated", Map.of("domain", newDomain)) : I18n.tr("server.rcdomain.ssoFailed")));

                    boolean overallSuccess = sqliteOk;

                    // Manual actions
                    JSONArray manualActions = new JSONArray();
                    manualActions.put(new JSONObject()
                            .put("action", I18n.tr("server.rcdomain.actA"))
                            .put("detail", I18n.tr("server.hostname.actADetail", Map.of("name", newDomain)))
                            .put("type", "dns"));
                    manualActions.put(new JSONObject()
                            .put("action", I18n.tr("server.rcdomain.actCert"))
                            .put("detail", I18n.tr("server.rcdomain.actCertDetail", Map.of("domain", newDomain)))
                            .put("type", "ssl"));

                    response.put("success", overallSuccess);
                    response.put("steps", steps);
                    response.put("manual_actions", manualActions);
                    response.put("old_domain", oldDomain);
                    response.put("new_domain", newDomain);

                    // Audit log
                    server.logAudit("ROUNDCUBE_DOMAIN_CHANGED", server.getClientIp(exchange),
                            "Roundcube domain changed: " + oldDomain + " -> " + newDomain);

                } else if ("update_ssl".equals(action)) {
                    // Receive PEM content, save to disk, update nginx
                    String certContent = req.optString("ssl_cert", "").trim();
                    String keyContent = req.optString("ssl_key", "").trim();
                    String chainContent = req.optString("ssl_chain", "").trim();

                    // A certificate with no key keeps the key in place (the page never has it: see the GET above),
                    // read here and checked against the certificate like a pasted one.
                    if (!certContent.isEmpty() && keyContent.isEmpty()) {
                        String[] current = readNginxRoundcubeSslPaths();
                        Path currentKey = Path.of(current[1].isEmpty() ? "/usr/local/etc/ssl/mail/privkey.pem" : current[1]);
                        if (!Files.isRegularFile(currentKey)) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.rcdomain.keyMissing"));
                            server.sendJsonResponse(exchange, response);
                            return;
                        }
                        // As it is, byte for byte: the copy is the same file, not a key with its last newline taken off.
                        keyContent = Files.readString(currentKey);
                    }

                    // Validate PEM format
                    if (!certContent.isEmpty() && !certContent.contains("BEGIN")) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.rcdomain.certPem"));
                        server.sendJsonResponse(exchange, response);
                        return;
                    }
                    if (!keyContent.isEmpty() && !keyContent.contains("BEGIN")) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.rcdomain.keyPem"));
                        server.sendJsonResponse(exchange, response);
                        return;
                    }

                    // The same check as menu option 3 (PemTls): the certificate can be read, is valid now, covers the
                    // webmail's name, and the key really is its own. Before, files and database were saved even with
                    // a wrong key, and only nginx noticed (live test on the VM, 2026-11-20): the database was left
                    // with certificates that do not work. Nothing is written until the check passes.
                    if (!certContent.isEmpty() || !keyContent.isEmpty()) {
                        String rcDomain = Main.dbManager != null ? Main.dbManager.getRoundcubeDomain() : null;
                        org.daemoxcp.mail.security.PemTls.Check pair = org.daemoxcp.mail.security.PemTls.check("webmail",
                                rcDomain == null ? "" : rcDomain,
                                chainContent.isEmpty() ? certContent : certContent + "\n" + chainContent, keyContent, java.time.Instant.now());
                        if (!pair.ok()) {
                            response.put("success", false);
                            response.put("error", String.join(" ", pair.errors()));
                            server.sendJsonResponse(exchange, response);
                            return;
                        }
                    }

                    JSONArray steps = new JSONArray();

                    // Determine file paths
                    String sslDir = "/usr/local/etc/ssl/roundcube";
                    String certPath, keyPath, chainPath;

                    if (certContent.isEmpty() && keyContent.isEmpty()) {
                        // Use mail server certs
                        certPath = "/usr/local/etc/ssl/mail/fullchain.pem";
                        keyPath = "/usr/local/etc/ssl/mail/privkey.pem";
                        chainPath = "";
                        steps.put(new JSONObject()
                                .put("step", I18n.tr("server.rcdomain.stepUseMailCert"))
                                .put("success", true)
                                .put("detail", I18n.tr("server.rcdomain.mailCertFiles")));
                    } else {
                        // Save PEM content to /usr/local/etc/ssl/roundcube/
                        certPath = sslDir + "/fullchain.pem";
                        keyPath = sslDir + "/privkey.pem";
                        chainPath = chainContent.isEmpty() ? "" : sslDir + "/chain.pem";

                        try {
                            Files.createDirectories(Path.of(sslDir));

                            // If chain provided, concatenate cert + chain into fullchain.pem
                            // This is how fullchain works: cert first, then intermediate CA(s)
                            String fullchainContent = certContent;
                            if (!chainContent.isEmpty()) {
                                fullchainContent = certContent + "\n" + chainContent;
                                // Also save chain separately for reference
                                ServiceFolderFile.put(Path.of(chainPath), chainContent, "root", "wheel", "644", null);
                            }

                            // Each file put whole, with its owner and mode from the first byte (install -S). The key was
                            // written with the panel's umask and closed to 600 afterwards: readable by everyone in between,
                            // and half written while nginx could read it.
                            ServiceFolderFile.put(Path.of(certPath), fullchainContent, "root", "wheel", "644", null);
                            ServiceFolderFile.put(Path.of(keyPath), keyContent, "root", "wheel", "600", null);

                            String detail = I18n.tr("server.rcdomain.savedIn", Map.of("dir", sslDir + "/"));
                            if (!chainContent.isEmpty()) {
                                detail += " " + I18n.tr("server.rcdomain.chainIncluded");
                            }

                            steps.put(new JSONObject()
                                    .put("step", I18n.tr("server.rcdomain.stepSaved"))
                                    .put("success", true)
                                    .put("detail", detail));
                        } catch (Exception e) {
                            steps.put(new JSONObject()
                                    .put("step", I18n.tr("server.rcdomain.stepSaving"))
                                    .put("success", false)
                                    .put("detail", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("handleApiRoundcubeDomain", e)))));
                            response.put("success", false);
                            response.put("steps", steps);
                            server.sendJsonResponse(exchange, response);
                            return;
                        }
                    }

                    // Step 2: Update SQLite (preserve domain and port, update SSL paths)
                    boolean sqliteOk = false;
                    if (Main.dbManager != null) {
                        String currentDomain = Main.dbManager.getRoundcubeDomain();
                        String currentPort = Main.dbManager.getRoundcubePort();
                        sqliteOk = Main.dbManager.updateRoundcubeConfig(
                            currentDomain != null ? currentDomain : "",
                            currentPort != null ? currentPort : "8443",
                            certPath, keyPath, chainPath
                        );
                    }
                    steps.put(new JSONObject()
                            .put("step", I18n.tr("server.rcdomain.stepSqlite"))
                            .put("success", sqliteOk)
                            .put("detail", sqliteOk ? I18n.tr("server.rcdomain.pathsSaved") : I18n.tr("server.sqliteUpdateFailed")));

                    // Step 3: Regenerate nginx.conf
                    String currentDomainForSsl = Main.dbManager != null ? Main.dbManager.getRoundcubeDomain() : "";
                    String currentPortForSsl = Main.dbManager != null ? Main.dbManager.getRoundcubePort() : "8443";
                    boolean nginxOk = regenerateNginxRoundcubeConfig(
                        currentDomainForSsl != null ? currentDomainForSsl : "",
                        currentPortForSsl != null ? currentPortForSsl : "8443",
                        certPath, keyPath
                    );
                    steps.put(new JSONObject()
                            .put("step", I18n.tr("server.rcdomain.stepNginxRegen"))
                            .put("success", nginxOk)
                            .put("detail", nginxOk ? I18n.tr("server.rcdomain.nginxNewCerts") : I18n.tr("server.nginxConfWriteFailed")));

                    // Step 4: Reload Nginx
                    boolean nginxReload = server.executeServiceCommand("nginx", "reload");
                    steps.put(new JSONObject()
                            .put("step", "Reload Nginx")
                            .put("success", nginxReload)
                            .put("detail", nginxReload ? I18n.tr("server.hostname.reloaded", Map.of("service", "Nginx")) : I18n.tr("server.nginxReloadFailed")));

                    response.put("success", sqliteOk && nginxOk);
                    response.put("steps", steps);

                    server.logAudit("ROUNDCUBE_SSL_UPDATED", server.getClientIp(exchange),
                            "Roundcube SSL updated: cert=" + certPath + " key=" + keyPath);

                } else if ("check_dns".equals(action)) {
                    String domain = req.optString("domain", "");
                    if (domain.isEmpty() && Main.dbManager != null) {
                        domain = Main.dbManager.getRoundcubeDomain();
                    }
                    if (domain == null || domain.isEmpty()) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.rcdomain.none"));
                        server.sendJsonResponse(exchange, response);
                        return;
                    }

                    String serverIp = server.dnsGenerator != null ? server.dnsGenerator.detectServerIp() : "";
                    String aResult = server.digRecord(domain, "A");
                    boolean aOk = false;
                    boolean aProxied = false;
                    if (!aResult.isEmpty()) {
                        if (!serverIp.isEmpty() && aResult.contains(serverIp)) {
                            aOk = true;
                        } else {
                            // Resolves to different IP = likely CDN/proxy, fine for web traffic
                            aProxied = true;
                            aOk = true;
                        }
                    }

                    response.put("success", true);
                    response.put("domain", domain);
                    response.put("server_ip", serverIp);
                    response.put("a_record", aResult.isEmpty() ? I18n.tr("server.dns.notFound") : aResult);
                    response.put("a_ok", aOk);
                    response.put("a_proxied", aProxied);

                } else {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.hostname.badAction"));
                }

            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiRoundcubeDomain", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    /**
     * Read current ssl_certificate and ssl_certificate_key from Nginx config.
     * Checks sites-enabled/roundcube.conf first (RoundcubeScript), then nginx.conf (FullMailServerScript).
     */
    private String[] readNginxRoundcubeSslPaths() {
        String[] result = {"", ""};
        Path nginxConf = Path.of("/usr/local/etc/nginx/sites-enabled/roundcube.conf");
        if (!Files.exists(nginxConf)) {
            nginxConf = Path.of("/usr/local/etc/nginx/nginx.conf");
        }
        if (!Files.exists(nginxConf)) return result;

        try {
            List<String> lines = Files.readAllLines(nginxConf);
            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.startsWith("ssl_certificate ") && !trimmed.startsWith("ssl_certificate_key")) {
                    result[0] = trimmed.replace("ssl_certificate", "").replace(";", "").trim();
                } else if (trimmed.startsWith("ssl_certificate_key ")) {
                    result[1] = trimmed.replace("ssl_certificate_key", "").replace(";", "").trim();
                }
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("Could not read Nginx SSL paths: " + e.getMessage());
        }
        return result;
    }

    /**
     * Regenerate the entire /usr/local/etc/nginx/nginx.conf from current SQLite settings.
     * Produces a config identical to FullMailServerScript but with a default_server block
     * that rejects requests on non-matching hostnames (returns 444 = close connection).
     */
    private boolean regenerateNginxRoundcubeConfig(String domain, String port, String sslCert, String sslKey) {
        try {
            // Defaults
            if (port == null || port.isEmpty()) port = "8443";
            if (sslCert == null || sslCert.isEmpty()) sslCert = "/usr/local/etc/ssl/mail/fullchain.pem";
            if (sslKey == null || sslKey.isEmpty()) sslKey = "/usr/local/etc/ssl/mail/privkey.pem";

            // Since 1.7 Roundcube no longer serves the files from the application's root but from the
            // public_html subfolder: it is a deliberate protection, and with the old root the
            // webmail answers 404 to everything. The choice is not made on the version number but on
            // what is really on disk, so the same line holds before and after the jump.
            String rcRoot = "/usr/local/www/roundcube";
            if (Files.isDirectory(Path.of(rcRoot, "public_html"))) rcRoot = rcRoot + "/public_html";

            // The whole file from a single source (NginxMain, the same as the installer's). Before, there was
            // another template here: it rewrote the file from scratch removing the include of the 443 (MTA-STS,
            // autoconfig), and wrote it without nginx -t and without a copy (install from the README, 2026-11-20).
            String config = org.daemoxcp.mail.system.NginxMain.content(domain, port, sslCert, sslKey, rcRoot,
                    // The Roundcube pool: its socket, or the previous one if the migration is not there yet.
                    org.daemoxcp.mail.system.RoundcubeUser.fastcgiPass());
            // The listen lines of the family chosen in the Settings (IpFamily); with no choice they stay as they are.
            if (port.trim().matches("[0-9]{1,5}"))
                config = org.daemoxcp.mail.system.IpFamily.withNginxListen(config, Integer.parseInt(port.trim()),
                        org.daemoxcp.mail.system.IpFamily.chosen());

            Path nginxConf = Path.of("/usr/local/etc/nginx/nginx.conf");
            String current = Files.exists(nginxConf) ? Files.readString(nginxConf) : null;
            config = org.daemoxcp.mail.system.NginxMain.keepIncludes(config, current);
            String problem = org.daemoxcp.mail.system.NginxMain.write(config);
            if (problem != null) {
                SSLMailServer.LOGGER.warning("Nginx roundcube config not written: " + problem);
                return false;
            }
            return true;
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("Could not regenerate Nginx roundcube config: " + e.getMessage());
            return false;
        }
    }
}
