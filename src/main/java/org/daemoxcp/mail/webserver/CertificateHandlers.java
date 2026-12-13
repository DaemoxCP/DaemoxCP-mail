package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AcmeManager;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Certificates and what clients read to set themselves up: the TLS certificates, autoconfig, the Apple profile,
 * MTA-STS.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in certificateHandlers.
 */
final class CertificateHandlers {

    private final SSLMailServer server;

    CertificateHandlers(SSLMailServer server) {
        this.server = server;
    }

    /**
     * Serves the static files from the jar's resources: Font Awesome under /fa, Bootstrap and
     * Chart.js under /vendor.
     *
     * Before, they came from a CDN, stuck at 6.0.0-beta3, where two of the icons used did not
     * exist at all. Now they travel inside the jar (356 KB in all): the panel no longer
     * depends on an external site, and the version is the chosen one, not the one that
     * the CDN address carries with it.
     *
     * The requested path is cleaned before being used: it is the only place in the
     * panel where a string coming from the network becomes the name of a resource to
     * read, so "../" and strange names must not get through.
     */
    /**
     * The file that Thunderbird looks for by itself. No authentication: it is the client that asks
     * for it before knowing anything about the user.
     *
     * The domain is taken from the emailaddress parameter, and failing that from the Host header
     * that nginx forwards. In both cases it is compared with the list of managed
     * domains: if it is not one of them, 404. So the value that comes from outside never ends up
     * inside the file: what gets written is always the name taken from the database.
     */
    void handlePublicAutoconfig(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            if (!"/autoconfig/mail/config-v1.1.xml".equals(path)) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }

            String address = parameter(exchange.getRequestURI().getRawQuery(), "emailaddress");
            String candidate = org.daemoxcp.mail.system.Autoconfig.domainFromAddress(address);
            if (candidate == null) {
                java.util.List<String> host = exchange.getRequestHeaders().get("Host");
                if (host != null && !host.isEmpty()) candidate = host.get(0);
            }

            String domain = org.daemoxcp.mail.system.Autoconfig.managedDomain(candidate);
            String mailHost2 = org.daemoxcp.mail.system.Autoconfig.mailHost();
            if (domain == null || mailHost2 == null || mailHost2.isBlank()) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }

            byte[] data = org.daemoxcp.mail.system.Autoconfig.xml(domain, mailHost2)
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/xml; charset=UTF-8");
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=3600");
            exchange.sendResponseHeaders(200, data.length);
            try (java.io.OutputStream os = exchange.getResponseBody()) { os.write(data); }
        } catch (Exception e) {
            try { exchange.sendResponseHeaders(500, -1); } catch (Exception ignore) {}
        } finally {
            exchange.close();
        }
    }

    /** A parameter from the query, without dragging in a library to do it. */
    private static String parameter(String query, String name) {
        if (query == null || query.isEmpty()) return null;
        for (String pair : query.split("&")) {
            int i = pair.indexOf('=');
            if (i <= 0) continue;
            if (!java.net.URLDecoder.decode(pair.substring(0, i),
                    java.nio.charset.StandardCharsets.UTF_8).equals(name)) continue;
            return java.net.URLDecoder.decode(pair.substring(i + 1),
                    java.nio.charset.StandardCharsets.UTF_8);
        }
        return null;
    }

    /**
     * The MTA-STS policy, as a sending server asks for it. The domain is taken
     * from the Host header that nginx forwards, and it is compared with the list of
     * managed domains: if it is not one of them, 404.
     */
    void handlePublicMtaSts(HttpExchange exchange) throws IOException {
        try {
            if (!"/mta-sts/policy".equals(exchange.getRequestURI().getPath())) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            java.util.List<String> host = exchange.getRequestHeaders().get("Host");
            String domain = org.daemoxcp.mail.system.MtaSts.managedDomain(
                    host == null || host.isEmpty() ? null : host.get(0));
            String mail = org.daemoxcp.mail.system.MtaSts.mailHost();
            if (domain == null || mail == null || mail.isBlank()) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            String mode = org.daemoxcp.mail.system.MtaSts.currentMode();
            byte[] data = org.daemoxcp.mail.system.MtaSts
                    .policy(mail, mode, org.daemoxcp.mail.system.MtaSts.recommendedMaxAge(mode))
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=UTF-8");
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=3600");
            exchange.sendResponseHeaders(200, data.length);
            try (java.io.OutputStream os = exchange.getResponseBody()) { os.write(data); }
        } catch (Exception e) {
            try { exchange.sendResponseHeaders(500, -1); } catch (Exception ignore) {}
        } finally {
            exchange.close();
        }
    }

    void handleApiAutoconfig(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) { server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized")); return; }
        if (!"POST".equals(exchange.getRequestMethod())) { server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed")); return; }
        String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) { server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge")); return; }
        String ip = server.getClientIp(exchange);
        JSONObject req;
        try { req = new JSONObject(body); }
        catch (Exception e) { server.sendJsonError(exchange, 400, I18n.tr("server.badJson")); return; }

        JSONObject response;
        switch (req.optString("action", "")) {
            case "status" -> response = org.daemoxcp.mail.system.Autoconfig.state();
            case "preview" -> response = org.daemoxcp.mail.system.Autoconfig.preview();
            case "install" -> {
                if (!"INSTALL".equals(req.optString("confirm", ""))) {
                    response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                    break;
                }
                response = org.daemoxcp.mail.system.Autoconfig.install();
                server.logAudit("AUTOCONFIG_INSTALL", ip, response.optBoolean("success")
                        ? "nginx configured" : "NOT configured: " + response.optString("error", "?"));
            }
            default -> response = new JSONObject().put("success", false).put("error", I18n.tr("server.unknownAction"));
        }
        server.sendJsonResponse(exchange, response);
    }

    /**
     * Downloads the configuration profile for Apple Mail. It is a GET because it must be a
     * link that the browser downloads, but it requires the session: the profile contains the name
     * of a mailbox, and has no reason to be public. It does not contain the password.
     */
    void handleDownloadAppleProfile(HttpExchange exchange) throws IOException {
        try {
            if (!server.isAuthenticated(exchange)) {
                exchange.sendResponseHeaders(401, -1);
                return;
            }
            String email = parameter(exchange.getRequestURI().getRawQuery(), "email");
            var mailbox = org.daemoxcp.mail.system.AppleProfile.mailbox(email);
            String host = org.daemoxcp.mail.system.AppleProfile.mailHost();
            if (mailbox == null || host == null || host.isBlank()) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }

            String profile = org.daemoxcp.mail.system.AppleProfile
                    .mobileconfig(mailbox.email(), mailbox.name(), host, host);
            if (!org.daemoxcp.mail.system.AppleProfile.wellFormed(profile)) {
                // A broken file is not delivered: Mail would reject it without explaining why.
                exchange.sendResponseHeaders(500, -1);
                return;
            }
            byte[] data = profile.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            // Signed with the mail certificate when a phone trusts it (AppleProfile.signer): the iPhone shows
            // it as "Verified". If signing fails the unsigned one is delivered, and the log says so.
            boolean signed = false;
            if (org.daemoxcp.mail.system.AppleProfile.signer(host).ok()) {
                byte[] der = org.daemoxcp.mail.system.AppleProfile.sign(data);
                if (der != null) { data = der; signed = true; }
                else SSLMailServer.LOGGER.warning("[AppleProfile] signing the profile for " + mailbox.email()
                        + " failed: it goes out unsigned");
            }
            String name = org.daemoxcp.mail.system.AppleProfile.fileName(mailbox.email());
            exchange.getResponseHeaders().set("Content-Type", "application/x-apple-aspen-config");
            exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + name + "\"");
            exchange.sendResponseHeaders(200, data.length);
            try (java.io.OutputStream os = exchange.getResponseBody()) { os.write(data); }
            server.logAudit("APPLE_PROFILE", server.getClientIp(exchange), "downloaded for " + mailbox.email() + (signed ? ", signed" : ", unsigned"));
        } catch (Exception e) {
            try { exchange.sendResponseHeaders(500, -1); } catch (Exception ignore) {}
        } finally {
            exchange.close();
        }
    }

    void handleApiAppleProfile(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) { server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized")); return; }
        if (!"POST".equals(exchange.getRequestMethod())) { server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed")); return; }
        String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) { server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge")); return; }
        JSONObject req;
        try { req = new JSONObject(body); }
        catch (Exception e) { server.sendJsonError(exchange, 400, I18n.tr("server.badJson")); return; }

        JSONObject response = switch (req.optString("action", "")) {
            case "status" -> org.daemoxcp.mail.system.AppleProfile.state();
            case "preview" -> org.daemoxcp.mail.system.AppleProfile.preview(req.optString("email", ""));
            default -> new JSONObject().put("success", false).put("error", I18n.tr("server.unknownAction"));
        };
        server.sendJsonResponse(exchange, response);
    }

    // ============== SSL/Let's Encrypt API ==============

    void handleApiSsl(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        if (server.acmeManager == null) {
            server.sendJsonError(exchange, 503, I18n.tr("server.partNotReady", Map.of("part", "ACME")));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                // Get certificate status
                response.put("success", true);
                response.put("acme_installed", server.acmeManager.isAcmeInstalled());
                response.put("acme_account", server.acmeManager.hasAccount());

                AcmeManager.CertificateInfo certInfo = server.acmeManager.getCertificateInfo();
                if (certInfo != null && certInfo.installed) {
                    response.put("certificate_installed", true);
                    response.put("common_name", certInfo.commonName);
                    response.put("issuer", certInfo.issuer);
                    response.put("lets_encrypt", certInfo.letsEncrypt);
                    response.put("self_signed", server.acmeManager.isSelfSigned());
                    response.put("days_until_expiry", certInfo.daysUntilExpiry);
                    response.put("expired", certInfo.expired);
                    response.put("expiring_soon", certInfo.expiringSoon);
                    if (certInfo.issuedAt != null) {
                        response.put("issued_at", certInfo.issuedAt.format(DateTimeFormatter.ISO_LOCAL_DATE_TIME));
                        response.put("valid_from", certInfo.issuedAt.format(DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm")));
                    }
                    if (certInfo.expiresAt != null) {
                        response.put("expires_at", certInfo.expiresAt.format(DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm")));
                    }
                    if (certInfo.subjectAltNames != null) {
                        response.put("san", new JSONArray(certInfo.subjectAltNames));
                    }
                    if (certInfo.algorithm != null) {
                        response.put("algorithm", certInfo.algorithm);
                    }
                    if (certInfo.serial != null) {
                        response.put("serial", certInfo.serial);
                    }
                } else {
                    response.put("certificate_installed", false);
                    response.put("self_signed", false);
                }

            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                JSONObject req = new JSONObject(body);
                String action = req.optString("action", "");

                switch (action) {
                    case "install_acme" -> {
                        String email = req.optString("email", "");
                        if (email.isEmpty() || !email.contains("@")) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.acme.emailRequired"));
                        } else {
                            // installAcme runs "pkg install curl socat": it waits for the package turn.
                            JSONObject outcome = SSLMailServer.onPackageTurn(I18n.tr("server.install.jobName", Map.of("component", "acme.sh")), () -> {
                                AcmeManager.InstallResult result = server.acmeManager.installAcme(email);
                                JSONObject r = new JSONObject().put("success", result.success).put("message", result.message);
                                if (result.output != null) r.put("output", result.output);
                                return r;
                            });
                            for (String k : outcome.keySet()) response.put(k, outcome.get(k));
                        }
                    }
                    case "renew" -> {
                        String mailHostname = req.optString("mail_hostname", "");
                        if (mailHostname.isEmpty()) {
                            // Get from certificate
                            AcmeManager.CertificateInfo info = server.acmeManager.getCertificateInfo();
                            if (info != null) {
                                mailHostname = info.commonName;
                            }
                        }

                        if (mailHostname == null || mailHostname.isEmpty()) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.hostnameRequired"));
                        } else {
                            AcmeManager.CertificateResult result = server.acmeManager.renewCertificate(mailHostname);
                            response.put("success", result.success);
                            response.put("message", result.message);
                            if (result.output != null) {
                                response.put("output", result.output);
                            }
                            server.logAudit(result.success ? "SSL_CERT_RENEWED" : "SSL_CERT_RENEW_FAILED",
                                server.getClientIp(exchange), "hostname=" + mailHostname + " msg=" + result.message);
                        }
                    }

                    // ============== AUTO-RENEWAL ==============

                    case "get_auto_renewal_settings" -> {
                        try {
                            response.put("success", true);
                            response.put("enabled", server.acmeManager.isAutoRenewalEnabled());
                            response.put("threshold_days", server.acmeManager.getRenewalThresholdDays());

                            String lastCheck = server.acmeManager.getLastCheckTime();
                            String lastResult = server.acmeManager.getLastCheckResult();
                            String lastRenewal = server.acmeManager.getLastRenewalTime();

                            response.put("last_check", lastCheck);
                            response.put("last_check_human", SSLMailServer.humanizeDateTime(lastCheck));
                            response.put("last_renewal", lastRenewal);
                            response.put("last_renewal_human", SSLMailServer.humanizeDateTime(lastRenewal));

                            // Format last result as colored badge
                            if (lastResult != null && !lastResult.isEmpty()) {
                                int sep = lastResult.indexOf('|');
                                String code = sep > 0 ? lastResult.substring(0, sep) : "";
                                String msg  = sep > 0 ? lastResult.substring(sep + 1) : lastResult;
                                String cls  = switch (code) {
                                    case "OK"   -> "bg-success";
                                    case "FAIL" -> "bg-danger";
                                    case "SKIP" -> "bg-secondary";
                                    case "INFO" -> "bg-info text-dark";
                                    default     -> "bg-secondary";
                                };
                                response.put("last_result_html", "<span class=\"badge " + cls + "\">" + code + "</span> " + SSLMailServer.escapeHtmlSimple(msg));
                            } else {
                                response.put("last_result_html", "<span class=\"text-muted\">-</span>");
                            }

                            // Compute the next check (if enabled): 24h after the last one
                            if (server.acmeManager.isAutoRenewalEnabled() && lastCheck != null && !lastCheck.isEmpty()) {
                                try {
                                    java.time.LocalDateTime last = java.time.LocalDateTime.parse(lastCheck);
                                    java.time.LocalDateTime next = last.plusHours(24);
                                    response.put("next_check_human", next.format(java.time.format.DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm")));
                                } catch (Exception ignored) {
                                    response.put("next_check_human", I18n.tr("server.ssl.within24h"));
                                }
                            } else if (server.acmeManager.isAutoRenewalEnabled()) {
                                response.put("next_check_human", I18n.tr("server.ssl.within24h"));
                            } else {
                                response.put("next_check_human", I18n.tr("server.ssl.autoOff"));
                            }
                        } catch (Exception e) {
                            response.put("success", false);
                            response.put("error", ErrorText.forPage("handleApiSsl", e));
                        }
                    }

                    case "set_auto_renewal_settings" -> {
                        try {
                            boolean enabled = req.optBoolean("enabled", true);
                            int thresholdDays = req.optInt("threshold_days", 30);
                            server.acmeManager.setAutoRenewalEnabled(enabled);
                            server.acmeManager.setRenewalThresholdDays(thresholdDays);
                            response.put("success", true);
                            response.put("message", I18n.tr("server.settingsSaved"));
                            server.logAudit("SSL_AUTO_RENEWAL_SETTINGS_CHANGED", server.getClientIp(exchange),
                                "enabled=" + enabled + " threshold=" + thresholdDays);
                        } catch (Exception e) {
                            response.put("success", false);
                            response.put("error", ErrorText.forPage("handleApiSsl", e));
                        }
                    }

                    case "trigger_manual_check" -> {
                        try {
                            AcmeManager.CertificateResult res = server.acmeManager.checkAndRenewCertificates(true);
                            response.put("success", res.success);
                            response.put("message", res.message);
                            server.logAudit("SSL_MANUAL_CHECK_TRIGGERED", server.getClientIp(exchange),
                                "success=" + res.success + " msg=" + res.message);
                        } catch (Exception e) {
                            response.put("success", false);
                            response.put("error", ErrorText.forPage("handleApiSsl", e));
                        }
                    }

                    // ============== NEW SSL OPTIONS ==============

                    case "issue_http01" -> {
                        // Let's Encrypt HTTP-01: port 80 opened by the panel for the order
                        String hostname = req.optString("hostname", "");
                        if (hostname.isEmpty()) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.ssl.hostnameRequired"));
                        } else {
                            AcmeManager.CertificateResult result = server.acmeManager.issueHttp(hostname);
                            response.put("success", result.success);
                            response.put("message", result.message);
                            if (result.output != null) {
                                response.put("output", result.output);
                            }
                            server.logAudit(result.success ? "SSL_CERT_ISSUED_HTTP01" : "SSL_CERT_ISSUE_FAILED",
                                server.getClientIp(exchange), "hostname=" + hostname + " msg=" + result.message);
                        }
                    }

                    case "generate_dns_challenge" -> {
                        // Let's Encrypt DNS-01 Step 1: Generate TXT record
                        String hostname = req.optString("hostname", "");
                        boolean forceRegenerate = req.optBoolean("force", false);
                        if (hostname.isEmpty()) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.ssl.hostnameRequired"));
                        } else {
                            AcmeManager.DnsChallengeResult result = server.acmeManager.generateDnsChallenge(hostname, forceRegenerate);
                            response.put("success", result.success);
                            response.put("message", result.message);
                            JSONArray records = new JSONArray();
                            for (var t : result.records) records.put(new JSONObject().put("name", t.name()).put("value", t.value()));
                            if (!records.isEmpty()) response.put("records", records);
                        }
                    }

                    case "deploy_existing_cert" -> {
                        // Deploy existing certificate without regenerating
                        String hostname = req.optString("hostname", "");
                        if (hostname.isEmpty()) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.hostnameRequired"));
                        } else {
                            AcmeManager.DeployResult result = server.acmeManager.deployCertificate(hostname);
                            response.put("success", result.success);
                            response.put("message", result.message);
                            if (result.output != null) {
                                response.put("output", result.output);
                            }
                            server.logAudit(result.success ? "SSL_CERT_DEPLOYED" : "SSL_CERT_DEPLOY_FAILED",
                                server.getClientIp(exchange), "hostname=" + hostname + " msg=" + result.message);
                        }
                    }

                    case "verify_dns_and_issue" -> {
                        // Let's Encrypt DNS-01 Step 2: Verify TXT and issue certificate
                        String hostname = req.optString("hostname", "");
                        if (hostname.isEmpty()) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.ssl.hostnameRequired"));
                        } else {
                            AcmeManager.CertificateResult result = server.acmeManager.verifyDnsAndIssue(hostname);
                            response.put("success", result.success);
                            response.put("message", result.message);
                            if (result.output != null) {
                                response.put("output", result.output);
                            }
                            server.logAudit(result.success ? "SSL_CERT_ISSUED_DNS01" : "SSL_CERT_ISSUE_FAILED",
                                server.getClientIp(exchange), "hostname=" + hostname + " msg=" + result.message);
                        }
                    }

                    case "upload_manual" -> {
                        // Manual certificate upload
                        String cert = req.optString("certificate", "");
                        String key = req.optString("private_key", "");
                        String hostname = req.optString("hostname", "");

                        if (cert.isEmpty() || key.isEmpty()) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.ssl.certKeyRequired"));
                        } else {
                            AcmeManager.CertificateResult result = server.acmeManager.installManualCertificate(cert, key, hostname);
                            response.put("success", result.success);
                            response.put("message", result.message);
                            if (result.output != null) {
                                response.put("output", result.output);
                            }
                            server.logAudit(result.success ? "SSL_CERT_INSTALLED_MANUAL" : "SSL_CERT_MANUAL_FAILED",
                                server.getClientIp(exchange), "hostname=" + hostname + " msg=" + result.message);
                        }
                    }

                    case "check_self_signed" -> {
                        // Check if current certificate is self-signed
                        boolean selfSigned = server.acmeManager.isSelfSigned();
                        response.put("success", true);
                        response.put("self_signed", selfSigned);
                    }

                    default -> {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badAction"));
                    }
                }

            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiSsl", e));
        }

        server.sendJsonResponse(exchange, response);
    }
}
