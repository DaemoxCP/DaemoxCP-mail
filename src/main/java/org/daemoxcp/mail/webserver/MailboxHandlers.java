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
 * The mail's addresses: the domains, the mailboxes and their passwords and quotas, the aliases (the catch-all
 * included) and Postfix's own aliases, the mail configuration written from them.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in mailboxHandlers.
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
                            server.logAudit("DOMAIN_CREATED", server.getClientIp(exchange), "Domain: " + domain);
                            // Regenerate configs
                            server.regenerateMailConfigs();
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
                            server.logAudit("DOMAIN_UPDATED", server.getClientIp(exchange), "Domain ID: " + id);
                        }
                    } else {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badId"));
                    }
                }
                case "DELETE" -> {
                    String query = exchange.getRequestURI().getQuery();
                    int id = server.extractIdFromQuery(query);
                    if (id > 0) {
                        boolean deleted = Main.mailDatabase.domainStore.deleteDomain(id);
                        response.put("success", deleted);
                        if (deleted) {
                            server.logAudit("DOMAIN_DELETED", server.getClientIp(exchange), "Domain ID: " + id);
                            server.regenerateMailConfigs();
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
                    String transform = SSLMailServer.queryParameter(exchange.getRequestURI().getRawQuery(), "transform");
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
                    int singleId = server.extractIdFromQuery(query);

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
                                mbox.put("has_encrypted_password",
                                    Main.mailDatabase.mailboxStore.mailboxHasEncryptedPassword(m.id));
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
                                    server.logAudit("MAILBOX_PASSWORD_BULK_ROTATED", server.getClientIp(exchange),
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
                        try { server.regenerateMailConfigs(); } catch (Exception ignore) {}
                        response.put("success", true);
                        response.put("results", results);
                        org.json.JSONObject summary = new org.json.JSONObject();
                        summary.put("total", idList.size());
                        summary.put("succeeded", succeeded);
                        summary.put("failed", failed);
                        response.put("summary", summary);
                        response.put("warning", I18n.tr("server.mailbox.bulkKept"));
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
                                server.regenerateMailConfigs();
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
                                server.logAudit("MAILBOX_CLEANUP_CHANGED", server.getClientIp(exchange), "mailbox_id=" + id + " email=" + current.email
                                        + " junk_days=" + current.junkExpungeDays + "->" + junkDays + " trash_days=" + current.trashExpungeDays + "->" + trashDays);
                            server.regenerateMailConfigs();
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
                    int id = server.extractIdFromQuery(query);
                    if (id > 0) {
                        MailDatabase.Mailbox via = Main.mailDatabase.mailboxStore.getMailbox(id);
                        boolean deleted = Main.mailDatabase.mailboxStore.deleteMailbox(id);
                        response.put("success", deleted);
                        if (deleted) {
                            server.logAudit("MAILBOX_DELETED", server.getClientIp(exchange), via != null ? via.email : "Mailbox ID: " + id);
                            server.regenerateMailConfigs();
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
     * Why an "address -> itself" alias is refused when the address is not a mailbox.
     * On a mailbox it is allowed: it is precisely the way to keep a copy (review:
     * the note recommended it and the check refused it).
     */
    private static String aliasOnItself(String address) {
        return I18n.tr("server.alias.selfOnlyMailbox", Map.of("address", address));
    }

    /**
     * What happens now to the mail for {@code address}, when it is worth knowing; null otherwise.
     *
     * Postfix reads only the aliases with active=1, and applies them before the mailboxes: a mailbox with
     * active aliases but without an active "itself -> itself" no longer receives anything, and an address
     * that is not a mailbox exists only as long as it has an active alias (or the domain a catch-all).
     * Needed after every change: create, modify, deactivate, delete.
     */
    private static String afterAliases(String address, int domainId) throws java.sql.SQLException {
        return SSLMailServer.afterAliases(address, Main.mailDatabase.mailboxStore.getMailboxByEmail(address) != null,
                Main.mailDatabase.aliasStore.getAliases(domainId));
    }

    /**
     * Why a catch-all cannot be created or pointed there, or null if it can.
     * <ul>
     *   <li>Postfix must have the mailbox map after the aliases (MailboxAddressMap): without it, the
     *       catch-all would take the mailboxes' mail too;</li>
     *   <li>a destination in the same domain must be an active mailbox that receives: an address that
     *       does not exist, or a mailbox that is off or does not receive, would go back to the catch-all
     *       itself, and Postfix would stop the mail for the endless loop.</li>
     * </ul>
     */
    private static String catchAllRefused(String source, String destination) throws java.sql.SQLException {
        String notReady = org.daemoxcp.mail.system.MailboxAddressMap.notReady();
        if (notReady != null) return I18n.tr("server.alias.catchAllNotReady", Map.of("reason", notReady));
        MailDatabase.Mailbox m = Main.mailDatabase.mailboxStore.getMailboxByEmail(destination);
        return SSLMailServer.catchAllLoop(source, destination, m != null && m.active && m.receiveEnabled);
    }

    /**
     * An address for an alias: the characters allowed by isValidEmail and the limits of RFC 5321
     * (254 in total, 64 before the @).
     */
    private static boolean validAliasAddress(String email) {
        return email != null && email.length() <= 254 && SecurityUtils.isValidEmail(email) && email.indexOf('@') <= 64;
    }

    /**
     * Modifies an alias: the destination ({@code destination}) and/or whether it is active
     * ({@code active}).
     *
     * Before, the page did not allow it: the only way was to delete and recreate it, and between the two
     * operations the source was left without an alias. Here it is a single UPDATE, and Postfix, which reads
     * the table at every message, follows the new rule from the next message. Deactivating
     * leaves the row where it is: Postfix considers only the aliases with active=1.
     */
    private JSONObject editAlias(JSONObject req, String ip) throws java.sql.SQLException {
        JSONObject r = new JSONObject();
        int id = req.optInt("id", 0);
        MailDatabase.Alias alias = id > 0 ? Main.mailDatabase.aliasStore.getAliasById(id) : null;
        if (alias == null) return r.put("success", false).put("error", I18n.tr("server.aliasNotFound"));

        boolean changeDestination = req.has("destination");
        Object state = req.opt("active");
        if (!changeDestination && state == null) return r.put("success", false).put("error", I18n.tr("server.alias.nothingToChange"));
        if (state != null && !(state instanceof Boolean)) return r.put("success", false).put("error", I18n.tr("server.alias.badState"));

        String destination = changeDestination ? req.optString("destination", "").toLowerCase().trim() : alias.destination;
        if (changeDestination && !validAliasAddress(destination))
            return r.put("success", false).put("error", I18n.tr("server.badEmail"));
        if (changeDestination && destination.equals(alias.source) && Main.mailDatabase.mailboxStore.getMailboxByEmail(alias.source) == null)
            return r.put("success", false).put("error", aliasOnItself(alias.source));
        if (changeDestination && alias.source.startsWith("@")) {
            String refused = catchAllRefused(alias.source, destination);
            if (refused != null) return r.put("success", false).put("error", refused);
        }

        boolean newDestination = !destination.equals(alias.destination);
        if (newDestination) {
            try {
                if (!Main.mailDatabase.aliasStore.updateAliasDestination(id, destination))
                    return r.put("success", false).put("error", I18n.tr("server.aliasNotFound"));
            } catch (java.sql.SQLIntegrityConstraintViolationException dup) {
                return r.put("success", false).put("error", I18n.tr("server.alias.exists", Map.of("source", alias.source, "target", destination)));
            }
            server.logAudit("ALIAS_UPDATED", ip, alias.source + ": " + alias.destination + " -> " + destination);
        }

        boolean active = state == null ? alias.active : (Boolean) state;
        boolean newState = active != alias.active;
        if (newState) {
            if (!Main.mailDatabase.aliasStore.updateAliasStatus(id, active))
                return r.put("success", false).put("error", I18n.tr("server.aliasNotFound"));
            server.logAudit(active ? "ALIAS_ENABLED" : "ALIAS_DISABLED", ip, alias.source + " -> " + destination);
        }
        if (!newDestination && !newState) return r.put("success", true);

        server.regenerateMailConfigs();
        String note = afterAliases(alias.source, alias.domainId);
        if (note != null)
            r.put("note", I18n.tr(newState ? (active ? "server.alias.reactivated" : "server.alias.deactivated") : "server.alias.modified") + " " + note);
        return r.put("success", true);
    }

    void handleApiAliases(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            switch (method) {
                case "GET" -> {
                    String transform = SSLMailServer.queryParameter(exchange.getRequestURI().getRawQuery(), "transform");
                    if (transform != null) {
                        // Preview of "alias -> mailbox": what happens, or why it cannot be done. It changes nothing.
                        String address = transform.trim().toLowerCase(java.util.Locale.ROOT);
                        if (address.length() > 254) {
                            response.put("success", false).put("error", I18n.tr("server.badAddress"));
                        } else {
                            response = org.daemoxcp.mail.system.AddressTransform.previewToMailbox(
                                    org.daemoxcp.mail.system.AddressTransform.state(Main.mailDatabase, address),
                                    java.time.ZoneId.systemDefault()).put("success", true);
                        }
                        break;
                    }
                    JSONArray aliases = new JSONArray();
                    for (MailDatabase.Alias a : Main.mailDatabase.aliasStore.getAllAliases()) {
                        JSONObject alias = new JSONObject();
                        alias.put("id", a.id);
                        alias.put("source", a.source);
                        alias.put("destination", a.destination);
                        alias.put("domain", a.domainName);
                        alias.put("active", a.active);
                        aliases.put(alias);
                    }
                    response.put("success", true);
                    response.put("aliases", aliases);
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

                    if ("transform_to_mailbox".equals(req.optString("action", ""))) {
                        response = aliasToMailbox(req, server.getClientIp(exchange));
                        break;
                    }

                    String source = req.optString("source", "").toLowerCase().trim();
                    String destination = req.optString("destination", "").toLowerCase().trim();
                    // A catch-all is an alias with source @domain: the mail of every address of the domain that is
                    // neither an alias nor a mailbox (MailboxAddressMap).
                    boolean catchAll = source.startsWith("@");
                    String catchAllRefused = null;

                    if (!(catchAll ? SSLMailServer.validCatchAllSource(source) : validAliasAddress(source)) || !validAliasAddress(destination)) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badEmail"));
                    } else if (catchAll && (catchAllRefused = catchAllRefused(source, destination)) != null) {
                        response.put("success", false);
                        response.put("error", catchAllRefused);
                    } else if (source.equals(destination) && Main.mailDatabase.mailboxStore.getMailboxByEmail(source) == null) {
                        // "mailbox -> itself" is the way to keep a copy when the mail is
                        // forwarded elsewhere; on an address that is not a mailbox it leads nowhere.
                        response.put("success", false);
                        response.put("error", aliasOnItself(source));
                    } else {
                        String domainName = source.substring(source.indexOf("@") + 1);
                        MailDatabase.Domain domain = Main.mailDatabase.domainStore.getDomainByName(domainName);

                        if (domain == null) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.domain.unknown", Map.of("domain", domainName)));
                        } else {
                            int id;
                            try {
                                id = Main.mailDatabase.aliasStore.addAlias(domain.id, source, destination);
                            } catch (java.sql.SQLIntegrityConstraintViolationException dup) {
                                // UNIQUE constraint (source, destination): before, MySQL's text came back.
                                id = -1;
                            }
                            if (id > 0) {
                                response.put("success", true);
                                response.put("id", id);
                                server.logAudit("ALIAS_CREATED", server.getClientIp(exchange), source + " -> " + destination);
                                server.regenerateMailConfigs();
                                // If the source is also a mailbox, from now on its mail goes only to the destinations.
                                String note = afterAliases(source, domain.id);
                                if (note != null) response.put("note", I18n.tr("server.alias.created") + " " + note);
                                // A catch-all also collects spam to made-up addresses: say so right away.
                                if (catchAll) response.put("note", I18n.tr("server.alias.catchAllCreated",
                                        Map.of("domain", domainName, "destination", destination)));
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.alias.alreadyExists"));
                            }
                        }
                    }
                }
                case "PUT" -> {
                    // Edit: new target and/or active yes/no, same CSRF check.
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
                    response = editAlias(req, server.getClientIp(exchange));
                }
                case "DELETE" -> {
                    // Deleting also changes state: same CSRF check as creation.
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
                    int id = server.extractIdFromQuery(query);
                    if (id > 0) {
                        // Read before: afterwards it is gone, and it is needed to say what remains for the source.
                        MailDatabase.Alias via = Main.mailDatabase.aliasStore.getAliasById(id);
                        boolean deleted = Main.mailDatabase.aliasStore.deleteAlias(id);
                        response.put("success", deleted);
                        if (deleted) {
                            server.logAudit("ALIAS_DELETED", server.getClientIp(exchange),
                                    via != null ? via.source + " -> " + via.destination + " (ID " + id + ")" : "Alias ID: " + id);
                            server.regenerateMailConfigs();
                            String note = via != null ? afterAliases(via.source, via.domainId) : null;
                            if (note != null) response.put("note", I18n.tr("server.alias.deleted") + " " + note);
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
            response.put("error", ErrorText.forPage("handleApiAliases", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    /**
     * Alias -> mailbox (AddressTransform): checks, earlier mail set aside if requested,
     * one database transaction, the leftover filters of an earlier mailbox rewritten empty.
     * If something fails, nothing changes.
     */
    private JSONObject aliasToMailbox(JSONObject req, String ip) throws Exception {
        JSONObject r = new JSONObject();
        String address = req.optString("source", "").trim().toLowerCase(java.util.Locale.ROOT);
        if (address.length() > 254) return r.put("success", false).put("error", I18n.tr("server.badAddress"));
        org.daemoxcp.mail.system.AddressTransform.AddressState s = org.daemoxcp.mail.system.AddressTransform.state(Main.mailDatabase, address);
        String no = org.daemoxcp.mail.system.AddressTransform.noMailboxReason(s);
        if (no != null) return r.put("success", false).put("error", no);
        if (!org.daemoxcp.mail.system.AddressTransform.fingerprint(s).equals(req.optString("fingerprint", "")))
            return r.put("success", false).put("changed", true).put("error",
                    I18n.tr("server.convert.changedToMailbox"));
        String password = req.optString("password", "");
        if (!SecurityUtils.isValidMailboxPassword(password))
            return r.put("success", false).put("error", I18n.tr("server.mailbox.badPassword", Map.of("rule", SecurityUtils.passwordRule())));
        String name = req.optString("name", "").trim();
        if (name.length() > 100 || !org.daemoxcp.mail.system.AddressTransform.printable(name))
            return r.put("success", false).put("error", I18n.tr("server.convert.badName"));
        int quota = req.opt("quota_mb") instanceof Number n ? n.intValue() : 1024;
        if (quota < 0 || quota > 1_048_576) return r.put("success", false).put("error", I18n.tr("server.convert.badQuota"));
        if (!(req.opt("keep_forwards") instanceof Boolean keep))
            return r.put("success", false).put("error", I18n.tr("server.convert.keepMissing"));
        String old = req.optString("old_mail", "");
        boolean archive = false;
        if (s.mail().present()) {
            if (!old.equals("recover") && !old.equals("archive"))
                return r.put("success", false).put("error",
                        I18n.tr("server.convert.oldMailChoice"));
            archive = old.equals("archive");
        }
        MailDatabase.Domain domain = Main.mailDatabase.domainStore.getDomainByName(address.substring(address.lastIndexOf('@') + 1));
        if (domain == null) return r.put("success", false).put("error", I18n.tr("server.convert.domainNotInPanel"));

        List<java.nio.file.Path[]> moved = List.of();
        if (archive) {
            try {
                moved = org.daemoxcp.mail.system.AddressTransform.archive(address, System.currentTimeMillis());
            } catch (IOException e) {
                return r.put("success", false).put("error", I18n.tr("server.convert.archiveFailed", Map.of("error", ErrorText.detail("aliasToMailbox", e))));
            }
        }
        int id;
        try {
            id = Main.mailDatabase.aliasStore.transformAliasToMailbox(domain.id, address, password, name, quota, keep);
        } catch (java.sql.SQLException e) {
            org.daemoxcp.mail.system.AddressTransform.restore(moved);
            SSLMailServer.LOGGER.log(Level.WARNING, "Alias -> mailbox failed for " + address, e);
            return r.put("success", false).put("error", I18n.tr("server.convert.failed", Map.of("error", ErrorText.detail("aliasToMailbox", e))));
        }
        server.logAudit("ALIAS_TO_MAILBOX", ip, address + (keep ? " (forwards kept, copy in the mailbox)" : " (aliases removed)")
                + (archive ? ", old mail set aside" : s.mail().present() ? ", old mail found again" : ""));
        server.regenerateMailConfigs();
        // The compiled filters of an earlier mailbox must not apply to this one: they are rewritten, empty.
        // If they cannot be written the mailbox exists anyway, but those filters still apply and the page
        // must say so, not answer that it is done (finding 223).
        boolean oldFiltersKept = !archive && s.mail().filters() && !server.regenerateSieveScript(id);
        StringBuilder msg = new StringBuilder(I18n.tr("server.convert.nowMailbox", Map.of("address", address)));
        if (keep) msg.append(' ').append(I18n.tr("server.convert.forwardsKept"));
        if (!moved.isEmpty()) msg.append(' ').append(I18n.tr("server.convert.oldMailIn", Map.of("path", String.valueOf(moved.get(0)[1]))));
        else if (s.mail().present()) msg.append(' ').append(I18n.tr("server.convert.oldMailFound"));
        if (oldFiltersKept) {
            msg.append(' ').append(I18n.tr("server.convert.oldFiltersKept"));
            return r.put("success", false).put("saved", true).put("id", id).put("error", msg.toString());
        }
        return r.put("success", true).put("id", id).put("message", msg.toString());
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
        server.logAudit("MAILBOX_TO_ALIAS", ip, address + " -> " + String.join(", ", destinations));
        server.regenerateMailConfigs();
        String msg = I18n.tr("server.convert.nowAlias", Map.of("address", address, "targets", String.join(", ", destinations)));
        if (s.mail().present())
            msg += " " + I18n.tr("server.convert.mailStaysOnDisk", Map.of("path", String.valueOf(org.daemoxcp.mail.system.AddressTransform.mailFolder(address))));
        return r.put("success", true).put("message", msg);
    }

    // ============== Postfix Aliases Health / Fix ==============

    /**
     * Endpoint /api/postfix-aliases-health.
     *   GET                       -> diagnose
     *   POST { action: "fix" }    -> auto-fix (create source + postalias + reload)
     *   POST { action: "set_root_forward", forward_to: "..." } -> update root forward
     */
    void handleApiPostfixAliases(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        String method = exchange.getRequestMethod();
        org.json.JSONObject response = new org.json.JSONObject();
        try {
            org.daemoxcp.mail.security.PostfixAliasesManager mgr = new org.daemoxcp.mail.security.PostfixAliasesManager();

            if ("GET".equals(method)) {
                org.daemoxcp.mail.security.PostfixAliasesManager.AliasesStatus s = mgr.diagnose();
                fillAliasesStatus(response, s);
                server.sendJsonResponse(exchange, response);
                return;
            }
            if (!"POST".equals(method)) {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
            String body = server.readRequestBodyWithLimit(exchange);
            if (body == null) { server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge")); return; }
            org.json.JSONObject req = new org.json.JSONObject(body);
            String action = req.optString("action", "");

            if ("fix".equals(action)) {
                org.daemoxcp.mail.security.PostfixAliasesManager.FixResult r = mgr.fix();
                response.put("success", r.success);
                response.put("message", r.message);
                response.put("log", r.log.toString());
                if (r.aliasFile != null)   response.put("alias_file",    r.aliasFile);
                if (r.aliasDbFile != null) response.put("alias_db_file", r.aliasDbFile);
                server.logAudit(r.success ? "POSTFIX_ALIASES_FIXED" : "POSTFIX_ALIASES_FIX_FAILED",
                    server.getClientIp(exchange), "msg=" + r.message);
                // Also include the updated status
                fillAliasesStatus(response, mgr.diagnose());
                server.sendJsonResponse(exchange, response);
                return;
            }

            if ("set_root_forward".equals(action)) {
                String forwardTo = req.optString("forward_to", "").trim();
                org.daemoxcp.mail.security.PostfixAliasesManager.FixResult r = mgr.setRootForward(forwardTo);
                response.put("success", r.success);
                response.put("message", r.message);
                response.put("log", r.log.toString());
                server.logAudit(r.success ? "POSTFIX_ROOT_FORWARD_SET" : "POSTFIX_ROOT_FORWARD_FAILED",
                    server.getClientIp(exchange), "forward_to=" + forwardTo + " msg=" + r.message);
                fillAliasesStatus(response, mgr.diagnose());
                server.sendJsonResponse(exchange, response);
                return;
            }

            response.put("success", false);
            response.put("error", I18n.tr("server.aliasesHealth.badAction"));
            server.sendJsonResponse(exchange, response);
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiPostfixAliases", e));
            server.sendJsonResponse(exchange, response);
        }
    }

    private void fillAliasesStatus(org.json.JSONObject obj,
                                    org.daemoxcp.mail.security.PostfixAliasesManager.AliasesStatus s) {
        if (s == null) return;
        obj.put("success", s.success);
        if (s.error != null) obj.put("error", s.error);
        if (s.overall != null) obj.put("overall", s.overall);
        if (s.summary != null) obj.put("summary", s.summary);
        if (s.aliasFile != null) obj.put("alias_file", s.aliasFile);
        if (s.aliasDbFile != null) obj.put("alias_db_file", s.aliasDbFile);
        if (s.aliasMapsRaw != null) obj.put("alias_maps_raw", s.aliasMapsRaw);
        if (s.aliasDatabaseRaw != null) obj.put("alias_database_raw", s.aliasDatabaseRaw);
        obj.put("source_exists", s.sourceExists);
        obj.put("db_exists", s.dbExists);
        obj.put("db_stale_vs_source", s.dbStaleVsSource);
        if (s.rootForward != null) obj.put("root_forward", s.rootForward);
        if (s.sourceContent != null) obj.put("source_content", s.sourceContent);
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
     * API endpoint for changing the mail server hostname.
     *
     * GET  /api/hostname           - Returns current hostname state and consistency checks
     * POST /api/hostname           - Performs the hostname change with full orchestration
     *
     * The change process:
     *   1. Validate the new hostname format
     *   2. Read the old hostname from both SQLite and MySQL
     *   3. Update SQLite config.mail_hostname
     *   4. Update MySQL panel_settings.mail_hostname
     *   5. Update Postfix main.cf (myhostname, mydomain)
     *   6. Clean stale SSL/DNS settings in MySQL
     *   7. Reload Postfix, Dovecot, Nginx
     *   8. Return a checklist of what was done and what the user must do manually (DNS, SSL cert)
     */
    /**
     * GET: whether POP3 is on. POST {"enabled": true|false}: turns it on or off (Pop3.choose), then the
     * country rules, if active, are redone with the current ports. A choice that cannot be applied
     * leaves everything as it was.
     */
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
            } else {
                String encrypted = Main.mailDatabase.mailboxStore.getMailboxPasswordEncrypted(mid);
                String plain = null;
                if (encrypted == null || encrypted.isEmpty()) {
                    response.put("success", false).put("error", I18n.tr("server.mailbox.noCopy"));
                    server.logAudit("MAILBOX_PASSWORD_REVEAL_NOT_AVAILABLE", ip, "mailbox_id=" + mid + " email=" + mbox.email);
                } else {
                    try {
                        plain = org.daemoxcp.mail.security.PasswordVault.getInstance().decrypt(encrypted);
                    } catch (RuntimeException e) {
                        response.put("success", false).put("error", I18n.tr("server.mailbox.unreadableCopy"));
                        server.logAudit("MAILBOX_PASSWORD_REVEAL_FAILED", ip, "mailbox_id=" + mid + " email=" + mbox.email + " reason=decrypt");
                    }
                }
                if (plain != null && !Main.mailDatabase.mailboxStore.mailboxPasswordMatches(mid, plain)) {
                    response.put("success", false).put("error", I18n.tr("server.mailbox.staleCopy"));
                    server.logAudit("MAILBOX_PASSWORD_REVEAL_FAILED", ip, "mailbox_id=" + mid + " email=" + mbox.email + " reason=stale");
                } else if (plain != null) {
                    response.put("success", true).put("password", plain);
                    server.logAudit("MAILBOX_PASSWORD_REVEALED", ip, "mailbox_id=" + mid + " email=" + mbox.email);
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
