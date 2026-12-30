package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.util.*;
import java.util.logging.Level;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The mail's addresses: the domains, the mailboxes and their passwords and quotas (a mailbox made an alias included),
 * the mail configuration written from them. The aliases are {@link AliasHandlers}'.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2; the aliases out at stage 4n). Made with it, which it
 * holds in server; it holds this in mailboxHandlers.
 */
final class MailboxHandlers {

    private final SSLMailServer server;

    MailboxHandlers(SSLMailServer server) {
        this.server = server;
    }

    void handleApiDomains(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            switch (method) {
                case "GET" -> {
                    JSONArray domains = new JSONArray();
                    for (MailDatabase.Domain d : Main.mailDatabase.domainStore.getDomains()) {
                        JSONObject domainJson = new JSONObject();
                        domainJson.put("id", d.id);
                        domainJson.put("domain", d.domain);
                        domainJson.put("description", d.description != null ? d.description : "");
                        domainJson.put("active", d.active);
                        domainJson.put("mailbox_count", d.mailboxCount);
                        domainJson.put("alias_count", d.aliasCount);
                        domainJson.put("has_dkim", d.hasDkim);
                        domainJson.put("created_at", d.createdAt != null ? d.createdAt.toString() : "");
                        domains.put(domainJson);
                    }
                    response.put("success", true);
                    response.put("domains", domains);
                }
                case "POST" -> {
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

                    String domain = req.optString("domain", "").toLowerCase().trim();
                    String description = req.optString("description", "");

                    if (!SecurityUtils.isValidDomain(domain)) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.domain.invalid"));
                    } else {
                        int id = Main.mailDatabase.domainStore.addDomain(domain, description);
                        if (id > 0) {
                            response.put("success", true);
                            response.put("id", id);
                            server.audit.logAudit("DOMAIN_CREATED", server.getClientIp(exchange), "Domain: " + domain);
                            // Regenerate configs
                            server.services.regenerateMailConfigs();
                        } else {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.domain.exists"));
                        }
                    }
                }
                case "PUT" -> {
                    String body = server.readRequestBodyWithLimit(exchange);
                    if (body == null) {
                        server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                        return;
                    }
                    JSONObject req = new JSONObject(body);

                    if (!server.validateCsrfForRequest(exchange, req)) {
                        server.sendCsrfError(exchange);
                        return;
                    }

                    int id = req.optInt("id", 0);
                    String description = req.optString("description", "");

                    if (id > 0) {
                        boolean updated = Main.mailDatabase.domainStore.updateDomainDescription(id, description);
                        response.put("success", updated);
                        if (updated) {
                            server.audit.logAudit("DOMAIN_UPDATED", server.getClientIp(exchange), "Domain ID: " + id);
                        }
                    } else {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badId"));
                    }
                }
                case "DELETE" -> {
                    String query = exchange.getRequestURI().getQuery();
                    int id = QueryParameters.extractIdFromQuery(query);
                    if (id > 0) {
                        boolean deleted = Main.mailDatabase.domainStore.deleteDomain(id);
                        response.put("success", deleted);
                        if (deleted) {
                            server.audit.logAudit("DOMAIN_DELETED", server.getClientIp(exchange), "Domain ID: " + id);
                            server.services.regenerateMailConfigs();
                        }
                    } else {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badId"));
                    }
                }
                default -> {
                    server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                    return;
                }
            }
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiDomains", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    void handleApiMailboxes(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            switch (method) {
                case "GET" -> {
                    String transform = QueryParameters.queryParameter(exchange.getRequestURI().getRawQuery(), "transform");
                    if (transform != null) {
                        // Preview of "mailbox -> alias": what is lost, what remains. It changes nothing.
                        int tid;
                        try { tid = Integer.parseInt(transform); } catch (NumberFormatException e) { tid = 0; }
                        MailDatabase.Mailbox tm = tid > 0 ? Main.mailDatabase.mailboxStore.getMailbox(tid) : null;
                        if (tm == null) {
                            response.put("success", false).put("error", I18n.tr("server.mailbox.notFound"));
                        } else {
                            response = org.daemoxcp.mail.system.AddressTransform.previewToAlias(
                                    org.daemoxcp.mail.system.AddressTransform.state(Main.mailDatabase, tm.email.toLowerCase(java.util.Locale.ROOT)),
                                    java.time.ZoneId.systemDefault()).put("success", true).put("id", tm.id);
                        }
                        break;
                    }
                    // Check if requesting a single mailbox by ID
                    String query = exchange.getRequestURI().getQuery();
                    int singleId = QueryParameters.extractIdFromQuery(query);

                    if (singleId > 0) {
                        // Return single mailbox for editing
                        MailDatabase.Mailbox m = Main.mailDatabase.mailboxStore.getMailbox(singleId);
                        if (m != null) {
                            JSONObject mbox = new JSONObject();
                            mbox.put("id", m.id);
                            mbox.put("email", m.email);
                            mbox.put("name", m.name != null ? m.name : "");
                            mbox.put("domain", m.domainName);
                            mbox.put("quota_mb", m.quotaMb);
                            mbox.put("active", m.active);
                            mbox.put("receive_enabled", m.receiveEnabled);
                            mbox.put("junk_expunge_days", m.junkExpungeDays);
                            mbox.put("trash_expunge_days", m.trashExpungeDays);
                            mbox.put("last_login", m.lastLogin != null ? m.lastLogin.toString() : I18n.tr("server.never"));
                            // Flag: does the mailbox have a password stored in the vault?
                            // Used by the UI to show/hide the "reveal password" icon.
                            try {
                                mbox.put("has_encrypted_password", org.daemoxcp.mail.security.PasswordCopies.kept()
                                    && Main.mailDatabase.mailboxStore.mailboxHasEncryptedPassword(m.id));
                            } catch (Exception ignore) {
                                mbox.put("has_encrypted_password", false);
                            }
                            response.put("success", true);
                            response.put("mailbox", mbox);
                        } else {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.mailbox.notFound"));
                        }
                    } else {
                        // Return all mailboxes
                        JSONArray mailboxes = new JSONArray();
                        for (MailDatabase.Mailbox m : Main.mailDatabase.mailboxStore.getAllMailboxes()) {
                            JSONObject mbox = new JSONObject();
                            mbox.put("id", m.id);
                            mbox.put("email", m.email);
                            mbox.put("name", m.name != null ? m.name : "");
                            mbox.put("domain", m.domainName);
                            mbox.put("quota_mb", m.quotaMb);
                            mbox.put("active", m.active);
                            mbox.put("receive_enabled", m.receiveEnabled);
                            mbox.put("junk_expunge_days", m.junkExpungeDays);
                            mbox.put("trash_expunge_days", m.trashExpungeDays);
                            mbox.put("last_login", m.lastLogin != null ? m.lastLogin.toString() : I18n.tr("server.never"));
                            mbox.put("autoresponder_enabled", m.autoresponderEnabled);
                            mbox.put("forwarding_count", m.forwardingCount);
                            mbox.put("filters_count", m.filtersCount);
                            mailboxes.put(mbox);
                        }
                        response.put("success", true);
                        response.put("mailboxes", mailboxes);
                    }
                }
                case "POST" -> {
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

                    // Sub-routing for specific actions (no email/password required)
                    String action = req.optString("action", "");

                    if ("transform_to_alias".equals(action)) {
                        server.sendJsonResponse(exchange, mailboxToAlias(req, server.getClientIp(exchange)));
                        return;
                    }

                    if ("bulk_rotate_passwords".equals(action)) {
                        // Generates + bulk-updates the passwords of N mailboxes.
                        // The plain-text passwords come back ONLY ONCE in the response
                        // (because they are then encrypted in the vault with the current master key).
                        //
                        // INPUT:
                        //   mailbox_ids: array of INT (or "all" as a string for "all of them")
                        //   length:      password length (default 20)
                        //
                        // OUTPUT:
                        //   results: array of {id, email, password, success, error?}
                        //   summary: {total, succeeded, failed}
                        Object ids = req.opt("mailbox_ids");
                        java.util.List<Integer> idList = new java.util.ArrayList<>();
                        // Pattern matching for instanceof (Java 16+): the variable 'idsArr'
                        // is typed and in scope only in the branch where it is needed.
                        if ("all".equals(ids)) {
                            for (MailDatabase.Mailbox m : Main.mailDatabase.mailboxStore.getAllMailboxes()) idList.add(m.id);
                        } else if (ids instanceof org.json.JSONArray idsArr) {
                            for (int i = 0; i < idsArr.length(); i++) idList.add(idsArr.getInt(i));
                        }
                        if (idList.isEmpty()) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.mailbox.noneGiven"));
                            server.sendJsonResponse(exchange, response);
                            return;
                        }
                        int length = req.optInt("length", 20);
                        // Advanced options (same scheme as generate_password)
                        String type = req.optString("type", "easy_to_read");
                        boolean inclLocal = req.optBoolean("include_lowercase", true);
                        boolean inclUpdated = req.optBoolean("include_uppercase", true);
                        boolean inclNew = req.optBoolean("include_numbers", true);
                        boolean inclSystem = req.optBoolean("include_symbols", true);
                        org.daemoxcp.mail.security.PasswordVault vault = org.daemoxcp.mail.security.PasswordVault.getInstance();
                        org.json.JSONArray results = new org.json.JSONArray();
                        int succeeded = 0, failed = 0;
                        for (int mid : idList) {
                            org.json.JSONObject r = new org.json.JSONObject();
                            r.put("id", mid);
                            try {
                                MailDatabase.Mailbox mb = Main.mailDatabase.mailboxStore.getMailbox(mid);
                                if (mb == null) {
                                    r.put("success", false);
                                    r.put("error", I18n.tr("server.mailbox.notFound"));
                                    results.put(r);
                                    failed++;
                                    continue;
                                }
                                r.put("email", mb.email);
                                String pw = vault.generatePassword(length, type, inclLocal, inclUpdated, inclNew, inclSystem);
                                boolean ok = Main.mailDatabase.mailboxStore.updateMailboxPassword(mid, pw);
                                if (ok) {
                                    r.put("success", true);
                                    r.put("password", pw);
                                    succeeded++;
                                    server.audit.logAudit("MAILBOX_PASSWORD_BULK_ROTATED", server.getClientIp(exchange),
                                        "mailbox_id=" + mid + " email=" + mb.email);
                                } else {
                                    r.put("success", false);
                                    r.put("error", I18n.tr("server.mailbox.updateFailed"));
                                    failed++;
                                }
                            } catch (Exception ex) {
                                r.put("success", false);
                                r.put("error", ErrorText.forPage("handleApiMailboxes", ex));
                                failed++;
                            }
                            results.put(r);
                        }
                        try { server.services.regenerateMailConfigs(); } catch (Exception ignore) {}
                        response.put("success", true);
                        response.put("results", results);
                        org.json.JSONObject summary = new org.json.JSONObject();
                        summary.put("total", idList.size());
                        summary.put("succeeded", succeeded);
                        summary.put("failed", failed);
                        response.put("summary", summary);
                        response.put("warning", I18n.tr(
                                org.daemoxcp.mail.security.PasswordCopies.kept() ? "server.mailbox.bulkKept" : "server.mailbox.bulkNotKept"));
                        server.sendJsonResponse(exchange, response);
                        return;
                    }

                    if ("generate_password".equals(action)) {
                        // Generates a secure random password -- does not save it, only returns it to the UI.
                        // Accepts advanced options (type, include lower/upper/numbers/symbols).
                        int len = req.optInt("length", 20);
                        String type = req.optString("type", "easy_to_read"); // easy_to_say / easy_to_read / all_chars
                        boolean lo = req.optBoolean("include_lowercase", true);
                        boolean up = req.optBoolean("include_uppercase", true);
                        boolean nu = req.optBoolean("include_numbers", true);
                        boolean sy = req.optBoolean("include_symbols", true);
                        String pw = org.daemoxcp.mail.security.PasswordVault.getInstance()
                            .generatePassword(len, type, lo, up, nu, sy);
                        response.put("success", true);
                        response.put("password", pw);
                        response.put("length", pw.length());
                        response.put("type", type);
                        // Entropy estimate, on the same sets that the generator has just used.
                        // The level is a code (weak, fair, strong, very_strong): the name to
                        // show is set by the page, in the viewer's language.
                        int poolSize = org.daemoxcp.mail.security.PasswordVault.poolSize(type, lo, up, nu, sy);
                        double entropy = org.daemoxcp.mail.security.PasswordVault.estimateEntropy(pw.length(), poolSize);
                        response.put("entropy_bits", Math.round(entropy * 10.0) / 10.0);
                        String strength;
                        if (entropy < 50) strength = "weak";
                        else if (entropy < 75) strength = "fair";
                        else if (entropy < 100) strength = "strong";
                        else strength = "very_strong";
                        response.put("strength", strength);
                        server.sendJsonResponse(exchange, response);
                        return;
                    }


                    // Default: mailbox creation (existing code)
                    String email = req.optString("email", "").toLowerCase().trim();
                    String password = req.optString("password", "");
                    String name = req.optString("name", "");
                    int quotaMb = req.optInt("quota_mb", 1024);
                    boolean receiveEnabled = req.optBoolean("receive_enabled", true);

                    if (!SecurityUtils.isValidEmail(email)) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badEmail"));
                    } else if (!SecurityUtils.isValidMailboxPassword(password)) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.mailbox.badPassword", Map.of("rule", SecurityUtils.passwordRule())));
                    } else {
                        // Extract domain from email
                        String domainName = email.substring(email.indexOf("@") + 1);
                        MailDatabase.Domain domain = Main.mailDatabase.domainStore.getDomainByName(domainName);

                        if (domain == null) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.domain.unknown", Map.of("domain", domainName)));
                        } else {
                            int id = Main.mailDatabase.mailboxStore.addMailbox(domain.id, email, password, name, quotaMb, receiveEnabled);
                            if (id > 0) {
                                response.put("success", true);
                                response.put("id", id);
                                server.services.regenerateMailConfigs();
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.mailbox.exists"));
                            }
                        }
                    }
                }
                case "PUT" -> {
                    // Update existing mailbox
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

                    int id = req.optInt("id", 0);
                    if (id <= 0) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.mailbox.badId"));
                    } else {
                        String name = req.optString("name", "");
                        int quotaMb = req.optInt("quota_mb", 1024);  // 0 = unlimited
                        boolean active = req.optBoolean("active", true);
                        boolean receiveEnabled = req.optBoolean("receive_enabled", true);
                        String newPassword = req.optString("password", "");
                        // Automatic emptying: only the days in the list (0 = never); if the request does not carry
                        // them, the current ones remain, so an older client does not reset them.
                        MailDatabase.Mailbox current = Main.mailDatabase.mailboxStore.getMailboxById(id);
                        int junkDays = req.has("junk_expunge_days") ? req.optInt("junk_expunge_days", -1) : current != null ? current.junkExpungeDays : 0;
                        int trashDays = req.has("trash_expunge_days") ? req.optInt("trash_expunge_days", -1) : current != null ? current.trashExpungeDays : 0;
                        if (!MailDatabase.cleanupDaysAllowed(junkDays) || !MailDatabase.cleanupDaysAllowed(trashDays)) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.mailbox.badCleanupDays"));
                            server.sendJsonResponse(exchange, response);
                            return;
                        }

                        // Update mailbox
                        boolean updated = Main.mailDatabase.mailboxStore.updateMailbox(id, name, quotaMb, active, receiveEnabled, junkDays, trashDays);

                        // If password provided, update it too
                        if (updated && !newPassword.isEmpty()) {
                            if (SecurityUtils.isValidMailboxPassword(newPassword)) {
                                Main.mailDatabase.mailboxStore.updateMailboxPassword(id, newPassword);
                            } else {
                                response.put("warning", I18n.tr("server.mailbox.passwordNotUpdated", Map.of("rule", SecurityUtils.passwordRule())));
                            }
                        }

                        if (updated) {
                            response.put("success", true);
                            response.put("message", I18n.tr("server.mailbox.updated"));
                            // Automatic emptying in the audit log, with the before and after (r22)
                            if (current != null && (current.junkExpungeDays != junkDays || current.trashExpungeDays != trashDays))
                                server.audit.logAudit("MAILBOX_CLEANUP_CHANGED", server.getClientIp(exchange), "mailbox_id=" + id + " email=" + current.email
                                        + " junk_days=" + current.junkExpungeDays + "->" + junkDays + " trash_days=" + current.trashExpungeDays + "->" + trashDays);
                            server.services.regenerateMailConfigs();
                        } else {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.mailbox.updateFailed"));
                        }
                    }
                }
                case "DELETE" -> {
                    // Deleting changes state: same CSRF check as creation and modification (it was missing before).
                    String body = server.readRequestBodyWithLimit(exchange);
                    if (body == null) {
                        server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                        return;
                    }
                    if (!server.validateCsrfForRequest(exchange, body.isBlank() ? new JSONObject() : new JSONObject(body))) {
                        server.sendCsrfError(exchange);
                        return;
                    }
                    String query = exchange.getRequestURI().getQuery();
                    int id = QueryParameters.extractIdFromQuery(query);
                    if (id > 0) {
                        MailDatabase.Mailbox via = Main.mailDatabase.mailboxStore.getMailbox(id);
                        boolean deleted = Main.mailDatabase.mailboxStore.deleteMailbox(id);
                        response.put("success", deleted);
                        if (deleted) {
                            server.audit.logAudit("MAILBOX_DELETED", server.getClientIp(exchange), via != null ? via.email : "Mailbox ID: " + id);
                            server.services.regenerateMailConfigs();
                        }
                    } else {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badId"));
                    }
                }
                default -> {
                    server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                    return;
                }
            }
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiMailboxes", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    /**
     * API endpoint for mail client configuration info
     * Returns IMAP/SMTP settings for configuring email clients, and POP3 when the administrator turned it on (Pop3)
     */
    void handleApiMailConfig(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        JSONObject response = new JSONObject();

        try {
            // Get mail server hostname from SQLite config
            String mailServer = Main.dbManager.getMailHostname();
            if (mailServer == null || mailServer.isEmpty()) {
                mailServer = "mail.example.com";
            }

            response.put("success", true);
            response.put("server", mailServer);

            // IMAP Configuration
            JSONObject imap = new JSONObject();
            imap.put("server", mailServer);
            imap.put("port_ssl", 993);
            imap.put("port_starttls", 143);
            imap.put("security", "SSL/TLS");
            imap.put("auth_method", I18n.tr("server.autoconf.normalPassword"));
            response.put("imap", imap);

            // POP3 only if the administrator has turned it on (Settings): when off, its ports are closed.
            if (org.daemoxcp.mail.system.Pop3.wanted()) {
                JSONObject pop3 = new JSONObject();
                pop3.put("server", mailServer);
                pop3.put("port_ssl", 995);
                pop3.put("port_starttls", 110);
                pop3.put("security", "SSL/TLS");
                pop3.put("auth_method", I18n.tr("server.autoconf.normalPassword"));
                response.put("pop3", pop3);
            }

            // SMTP Configuration
            JSONObject smtp = new JSONObject();
            smtp.put("server", mailServer);
            smtp.put("port_ssl", 465);
            smtp.put("port_starttls", 587);
            smtp.put("security", "STARTTLS");
            smtp.put("auth_method", I18n.tr("server.autoconf.normalPassword"));
            response.put("smtp", smtp);

            // General info
            response.put("username_format", I18n.tr("server.mailconfig.usernameFormat"));
            response.put("password_info", I18n.tr("server.mailconfig.passwordInfo"));

            // Client-specific instructions
            JSONObject clients = new JSONObject();

            // Outlook
            JSONObject outlook = new JSONObject();
            outlook.put("name", "Microsoft Outlook");
            outlook.put("imap_port", 993);
            outlook.put("smtp_port", 587);
            outlook.put("security", I18n.tr("server.mailconfig.securityTls"));
            clients.put("outlook", outlook);

            // Thunderbird
            JSONObject thunderbird = new JSONObject();
            thunderbird.put("name", "Mozilla Thunderbird");
            thunderbird.put("imap_port", 993);
            thunderbird.put("smtp_port", 587);
            thunderbird.put("security", I18n.tr("server.mailconfig.securityTls"));
            thunderbird.put("note", I18n.tr("server.mailconfig.thunderbirdNote"));
            clients.put("thunderbird", thunderbird);

            // Apple Mail
            JSONObject appleMail = new JSONObject();
            appleMail.put("name", "Apple Mail (macOS/iOS)");
            appleMail.put("imap_port", 993);
            appleMail.put("smtp_port", 587);
            appleMail.put("security", I18n.tr("server.mailconfig.securitySsl"));
            clients.put("apple", appleMail);

            // Android
            JSONObject android = new JSONObject();
            android.put("name", "Gmail App / Android");
            android.put("imap_port", 993);
            android.put("smtp_port", 587);
            android.put("security", "SSL/TLS");
            android.put("note", I18n.tr("server.mailconfig.androidNote"));
            clients.put("android", android);

            response.put("clients", clients);

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiMailConfig", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    /**
     * Mailbox -> alias (AddressTransform): the address typed for confirmation, destinations
     * checked (valid, existing if they are yours, no loops), one database transaction.
     * The mail that has already arrived stays on disk.
     */
    private JSONObject mailboxToAlias(JSONObject req, String ip) throws Exception {
        JSONObject r = new JSONObject();
        int id = req.optInt("id", 0);
        MailDatabase.Mailbox m = id > 0 ? Main.mailDatabase.mailboxStore.getMailbox(id) : null;
        if (m == null) return r.put("success", false).put("error", I18n.tr("server.mailbox.notFound"));
        String address = m.email.toLowerCase(java.util.Locale.ROOT);
        if (!address.equals(req.optString("confirmation", "").trim().toLowerCase(java.util.Locale.ROOT)))
            return r.put("success", false).put("error", I18n.tr("server.convert.typeAddress", Map.of("address", address)));
        org.daemoxcp.mail.system.AddressTransform.AddressState s = org.daemoxcp.mail.system.AddressTransform.state(Main.mailDatabase, address);
        if (!org.daemoxcp.mail.system.AddressTransform.fingerprint(s).equals(req.optString("fingerprint", "")))
            return r.put("success", false).put("changed", true).put("error",
                    I18n.tr("server.convert.changedToAlias"));
        List<String> destinations;
        try {
            destinations = org.daemoxcp.mail.system.AddressTransform.destinations(s, req.optJSONArray("destinations"),
                    org.daemoxcp.mail.system.AddressTransform.network(Main.mailDatabase));
        } catch (IllegalArgumentException e) {
            return r.put("success", false).put("error", ErrorText.forPage("mailboxToAlias", e));
        }
        try {
            Main.mailDatabase.aliasStore.transformMailboxToAlias(m.id, m.domainId, address, destinations);
        } catch (java.sql.SQLException e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Mailbox -> alias failed for " + address, e);
            return r.put("success", false).put("error", I18n.tr("server.convert.failed", Map.of("error", ErrorText.detail("mailboxToAlias", e))));
        }
        server.audit.logAudit("MAILBOX_TO_ALIAS", ip, address + " -> " + String.join(", ", destinations));
        server.services.regenerateMailConfigs();
        String msg = I18n.tr("server.convert.nowAlias", Map.of("address", address, "targets", String.join(", ", destinations)));
        if (s.mail().present())
            msg += " " + I18n.tr("server.convert.mailStaysOnDisk", Map.of("path", String.valueOf(org.daemoxcp.mail.system.AddressTransform.mailFolder(address))));
        return r.put("success", true).put("message", msg);
    }

    /**
     * GET /api/panel_info?action=uptime|details: the panel card at the top of the dashboard
     * (PanelInfo, finding 183). The filter (Access) has already checked the permission: uptime with
     * home.view, details with system.view. The uptime response says whether the viewer can also
     * ask for the details, so that the page shows the eye only to them.
     */
    void handleApiMailboxQuota(HttpExchange exchange) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        server.sendJsonResponse(exchange, org.daemoxcp.mail.system.DovecotQuota.usage());
    }

    // ============== HOSTNAME CHANGE API ==============

    /**
     * "Show password" (POST {id}): the copy of the password from the vault, only if it is still the
     * mailbox's password (compared with the current hash), because an old copy is not shown. The root
     * serves it: the web part does not have the private key of the vault.
     * Every reveal goes into the audit log.
     */
    void handleApiMailboxPassword(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            exchange.getResponseHeaders().set("Allow", "POST");
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        JSONObject response = new JSONObject();
        try {
            String body = server.readRequestBodyWithLimit(exchange);
            if (body == null) {
                server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            int mid = new JSONObject(body).optInt("id", 0);
            MailDatabase.Mailbox mbox = mid > 0 ? Main.mailDatabase.mailboxStore.getMailbox(mid) : null;
            String ip = server.getClientIp(exchange);
            if (mbox == null) {
                response.put("success", false).put("error", I18n.tr(mid > 0 ? "server.mailbox.notFound" : "server.mailbox.missingId"));
            } else if (!org.daemoxcp.mail.security.PasswordCopies.kept()) {
                response.put("success", false).put("error", I18n.tr("server.mailbox.copiesOff"));
                server.audit.logAudit("MAILBOX_PASSWORD_REVEAL_NOT_AVAILABLE", ip, "mailbox_id=" + mid + " email=" + mbox.email + " reason=no_copies_kept");
            } else {
                String encrypted = Main.mailDatabase.mailboxStore.getMailboxPasswordEncrypted(mid);
                String plain = null;
                if (encrypted == null || encrypted.isEmpty()) {
                    response.put("success", false).put("error", I18n.tr("server.mailbox.noCopy"));
                    server.audit.logAudit("MAILBOX_PASSWORD_REVEAL_NOT_AVAILABLE", ip, "mailbox_id=" + mid + " email=" + mbox.email);
                } else {
                    try {
                        plain = org.daemoxcp.mail.security.PasswordVault.getInstance().decrypt(encrypted);
                    } catch (RuntimeException e) {
                        response.put("success", false).put("error", I18n.tr("server.mailbox.unreadableCopy"));
                        server.audit.logAudit("MAILBOX_PASSWORD_REVEAL_FAILED", ip, "mailbox_id=" + mid + " email=" + mbox.email + " reason=decrypt");
                    }
                }
                if (plain != null && !Main.mailDatabase.mailboxStore.mailboxPasswordMatches(mid, plain)) {
                    response.put("success", false).put("error", I18n.tr("server.mailbox.staleCopy"));
                    server.audit.logAudit("MAILBOX_PASSWORD_REVEAL_FAILED", ip, "mailbox_id=" + mid + " email=" + mbox.email + " reason=stale");
                } else if (plain != null) {
                    // The line first: without it the password is not shown.
                    if (server.audit.logAudit("MAILBOX_PASSWORD_REVEALED", ip, "mailbox_id=" + mid + " email=" + mbox.email))
                        response.put("success", true).put("password", plain);
                    else response.put("success", false).put("error", I18n.tr("server.mailbox.notLogged"));
                }
            }
        } catch (org.json.JSONException e) {
            server.sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
            return;
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Password reveal failed", e);
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.requestFailed"));
        }
        server.sendJsonResponse(exchange, response);
    }
}
