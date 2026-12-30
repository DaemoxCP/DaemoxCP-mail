package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.util.*;
import java.util.logging.Level;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AuthStore;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The administrators, the periodic report and the page's theme.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in adminHandlers.
 */
final class AdminHandlers {

    private final SSLMailServer server;

    AdminHandlers(SSLMailServer server) {
        this.server = server;
    }

    /**
     * The periodic report belongs to the SETTINGS, not to the updates: recipient,
     * sender and frequency are choices, not diagnosis. It had ended up in the Updates
     * page only because the call plumbing already existed there -- convenient for
     * whoever writes the code, not for whoever uses it -- and on top of that the email
     * footer already said to look for it in the Settings.
     */
    void handleApiReport(HttpExchange exchange) throws IOException {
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
            case "status" -> response = org.daemoxcp.mail.system.PeriodicReport.state();
            case "identity" -> response = org.daemoxcp.mail.system.ReportSender.identityState();
            case "preview" -> response = org.daemoxcp.mail.system.PeriodicReport.preview();
            case "save" -> {
                response = org.daemoxcp.mail.system.PeriodicReport.saveSettings(
                        req.optString("recipient", ""), req.optString("sender", ""),
                        req.optString("frequency", ""), req.optString("now", ""),
                        req.optBoolean("active", false));
                // The recipient and the sender of the report (and of the codes): every change in the audit log (r22).
                if (response.optBoolean("success"))
                    server.audit.logAudit("REPORT_SETTINGS", ip, "sender " + response.optString("sender") + ", recipient " + response.optString("recipient")
                            + ", " + response.optString("frequency") + " at " + response.optString("now") + ", "
                            + (response.optBoolean("active") ? "on" : "off"));
            }
            case "send_status" -> response = org.daemoxcp.mail.system.PeriodicReport.manualState();
            case "identity_create" -> {
                if (!"CREATE".equals(req.optString("confirm", ""))) {
                    response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                    break;
                }
                response = org.daemoxcp.mail.system.ReportSender.createIdentity(req.optString("address", ""));
                server.audit.logAudit("REPORT_IDENTITY", ip, req.optString("address", "")
                        + (response.optBoolean("success") ? " - created" : " - NOT created"));
            }
            case "send" -> {
                if (!"SEND".equals(req.optString("confirm", ""))) {
                    response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                    break;
                }
                // In the background: the page follows it with send_status (behind Cloudflare a request ends at 100 s).
                response = org.daemoxcp.mail.system.PeriodicReport.startManualSend(req.optString("recipient", ""));
                server.audit.logAudit("REPORT_SEND", ip, req.optString("recipient", "")
                        + (response.optBoolean("success") ? " - started" : " - NOT started"));
            }
            default -> response = new JSONObject().put("success", false).put("error", I18n.tr("server.unknownAction"));
        }
        server.sendJsonResponse(exchange, response);
    }

    /**
     * /api/admins: the administrators (permission admins.manage) and the key of the mailbox password
     * vault (permission vault.manage).
     *
     * No passwords: a new administrator has a name, an email and a role, and gets in with a
     * code sent to that email. The two vault operations used to ask for the current password;
     * now they want a recent confirmation with a passkey or with a code (REAUTH_SECONDS).
     *
     *  GET  ?action=list
     *  POST {action: create, username, email, role} | {action: update, id, role, email}
     *       | {action: delete, id} | {action: vault_backup_key} | {action: vault_rotate_key} | {action: vault_copies, keep}
     */
    void handleApiAdmins(HttpExchange exchange) throws IOException {
        Optional<WebSessions.Current> session = server.currentSession(exchange);
        if (session.isEmpty()) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        AuthStore.Admin me = session.get().admin();
        String ip = server.getClientIp(exchange);
        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();
        try {
            if ("GET".equals(method)) {
                if (!AuthStore.may(me, "admins.manage")) {
                    server.sendJsonError(exchange, 403, I18n.tr("server.admins.forbidden"));
                    return;
                }
                JSONArray admins = new JSONArray();
                for (AuthStore.Admin a : AuthStore.admins()) {
                    admins.put(new JSONObject().put("id", a.id()).put("username", a.username()).put("role", a.role())
                            .put("active", a.active()).put("email", a.email())
                            .put("passkeys", AuthStore.passkeysOf(a.id()).size())
                            .put("created_at", AuthHandlers.iso(a.createdAt()))
                            .put("last_login", AuthHandlers.iso(a.lastLogin()))
                            .put("is_current", a.id() == me.id()));
                }
                server.sendJsonResponse(exchange, response.put("success", true).put("admins", admins));
                return;
            }
            if (!"POST".equals(method)) {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
            String body = server.readRequestBodyWithLimit(exchange);
            if (body == null) {
                server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            JSONObject req = new JSONObject(body);
            String action = req.optString("action", "");

            if ("vault_backup_key".equals(action) || "vault_rotate_key".equals(action) || "vault_copies".equals(action)) {
                if (!AuthStore.may(me, "vault.manage")) {
                    server.sendJsonError(exchange, 403, I18n.tr("server.admins.forbidden"));
                    return;
                }
                // The recent confirmation was already asked for by the route's filter (Access.needsConfirmation).
                if ("vault_copies".equals(action)) vaultCopies(req, response, me, ip);
                else if ("vault_backup_key".equals(action)) vaultBackupKey(response, me, ip);
                else vaultRotateKey(response, me, ip);
                server.sendJsonResponse(exchange, response);
                return;
            }

            if (!AuthStore.may(me, "admins.manage")) {
                server.sendJsonError(exchange, 403, I18n.tr("server.admins.forbidden"));
                return;
            }
            switch (action) {
                case "create" -> {
                    String username = req.optString("username", "").trim();
                    String email = req.optString("email", "").trim();
                    String role = req.optString("role", "admin");
                    if (!SecurityUtils.isValidUsername(username)) {
                        response.put("success", false).put("error", I18n.tr("server.account.badUsername"));
                    } else if (!org.daemoxcp.mail.security.LoginCodes.validEmail(email)) {
                        response.put("success", false).put("error", I18n.tr("server.login.badEmail"));
                    } else if (!AuthStore.ROLES.contains(role)) {
                        response.put("success", false).put("error", I18n.tr("server.admins.badRole"));
                    } else {
                        AuthStore.Created created = AuthStore.createAdmin(username, email, role);
                        switch (created.result()) {
                            case CREATED -> {
                                server.audit.logAudit("ADMIN_CREATED", ip, "by=" + me.username() + " admin_id=" + created.id() + " role=" + role);
                                response.put("success", true).put("id", created.id());
                            }
                            case NAME_TAKEN -> response.put("success", false).put("error", I18n.tr("server.account.usernameTaken"));
                            case EMAIL_TAKEN -> response.put("success", false).put("error", I18n.tr("server.account.emailTaken"));
                            default -> response.put("success", false).put("error", I18n.tr("server.requestFailed"));
                        }
                    }
                }
                case "update" -> {
                    long id = req.optLong("id", 0);
                    String role = req.optString("role", "");
                    String email = req.optString("email", "").trim();
                    Optional<AuthStore.Admin> target = AuthStore.admins().stream().filter(a -> a.id() == id).findFirst();
                    if (target.isEmpty()) {
                        response.put("success", false).put("error", I18n.tr("server.account.badId"));
                    } else if (!AuthStore.ROLES.contains(role)) {
                        response.put("success", false).put("error", I18n.tr("server.admins.badRole"));
                    } else if (id == me.id() && !role.equals(me.role())) {
                        response.put("success", false).put("error", I18n.tr("server.admins.notSelf"));
                    } else if ("superadmin".equals(target.get().role()) && !"superadmin".equals(role)
                            && AuthStore.activeSuperadmins() <= 1) {
                        response.put("success", false).put("error", I18n.tr("server.admins.lastSuperadmin"));
                    } else if (!email.isEmpty() && !org.daemoxcp.mail.security.LoginCodes.validEmail(email)) {
                        response.put("success", false).put("error", I18n.tr("server.login.badEmail"));
                    } else {
                        AuthStore.CreateResult emailResult = AuthStore.CreateResult.CREATED;
                        if (!email.isEmpty() && !email.equalsIgnoreCase(target.get().email()))
                            emailResult = AuthStore.setEmail(id, email);
                        if (emailResult == AuthStore.CreateResult.EMAIL_TAKEN) {
                            response.put("success", false).put("error", I18n.tr("server.account.emailTaken"));
                        } else if (emailResult != AuthStore.CreateResult.CREATED || !AuthStore.setRole(id, role)) {
                            response.put("success", false).put("error", I18n.tr("server.requestFailed"));
                        } else {
                            server.audit.logAudit("ADMIN_UPDATED", ip, "by=" + me.username() + " admin_id=" + id + " role=" + role);
                            response.put("success", true);
                        }
                    }
                }
                case "delete" -> {
                    long id = req.optLong("id", 0);
                    Optional<AuthStore.Admin> target = AuthStore.admins().stream().filter(a -> a.id() == id).findFirst();
                    if (target.isEmpty()) {
                        response.put("success", false).put("error", I18n.tr("server.account.badId"));
                    } else if (id == me.id()) {
                        response.put("success", false).put("error", I18n.tr("server.admins.notSelf"));
                    } else if ("superadmin".equals(target.get().role()) && AuthStore.activeSuperadmins() <= 1) {
                        response.put("success", false).put("error", I18n.tr("server.admins.lastSuperadmin"));
                    } else if (AuthStore.deleteAdmin(id)) {
                        // Along with them go, via ON DELETE CASCADE, their passkeys, sessions and codes.
                        server.audit.logAudit("ADMIN_DELETED", ip, "by=" + me.username() + " admin_id=" + id);
                        response.put("success", true);
                    } else {
                        response.put("success", false).put("error", I18n.tr("server.requestFailed"));
                    }
                }
                default -> response.put("success", false).put("error", I18n.tr("server.unknownAction"));
            }
        } catch (org.json.JSONException e) {
            server.sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
            return;
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Admin request failed", e);
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.requestFailed"));
        }
        server.sendJsonResponse(exchange, response);
    }

    /** Whether a readable copy of the mailboxes' passwords is kept (PasswordCopies): without them the keys go too. */
    private void vaultCopies(JSONObject req, JSONObject response, AuthStore.Admin me, String ip) {
        if (!(req.opt("keep") instanceof Boolean keep)) {
            response.put("success", false).put("error", I18n.tr("server.badRequest"));
            return;
        }
        try {
            int deleted = org.daemoxcp.mail.security.PasswordCopies.set(keep, Main.mailDatabase);
            response.put("success", true).put("deleted", deleted).put("message", keep ? I18n.tr("server.copies.kept")
                    : I18n.tr("server.copies.notKept", java.util.Map.of("n", deleted)));
            server.audit.logAudit("MAILBOX_PASSWORD_COPIES_CHANGED", ip, "admin_id=" + me.id() + (keep ? " a readable copy is kept from now on"
                    : " no readable copy is kept: " + deleted + " deleted, with their keys"));
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "The choice on the password copies failed", e);
            response.put("success", false).put("error", I18n.tr("server.copies.failed", java.util.Map.of(
                    "file", String.valueOf(org.daemoxcp.mail.security.PasswordCopies.file()))));
        }
    }

    /** Exports the private key of the vault in base64, for the backup copy. Only the root (the route is its own). */
    private void vaultBackupKey(JSONObject response, AuthStore.Admin me, String ip) {
        try {
            org.daemoxcp.mail.security.PasswordVault vault = org.daemoxcp.mail.security.PasswordVault.getInstance();
            response.put("success", true)
                    .put("key_base64", vault.exportPrivateKeyBase64())
                    .put("key_file_path", org.daemoxcp.mail.security.PasswordVault.privateKeyLocation())
                    .put("message", I18n.tr("server.vault.exported"));
            server.audit.logAudit("VAULT_KEY_EXPORTED", ip, "admin_id=" + me.id());
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Vault key export failed", e);
            response.put("success", false).put("error", I18n.tr("server.vault.exportFailed"));
        }
    }

    /**
     * Rotation of the vault keys: a new pair, all the password copies re-encrypted with its public key,
     * the previous private key kept alongside in root's file (PasswordVault.rotate).
     */
    private void vaultRotateKey(JSONObject response, AuthStore.Admin me, String ip) {
        try {
            org.daemoxcp.mail.security.PasswordVault.Reencrypted r = org.daemoxcp.mail.security.PasswordVault.getInstance().rotate(Main.mailDatabase);
            if (r.reencrypted() == 0 && r.total() > 0) {
                // None can be decrypted: the current keys are already broken. The new pair is not saved.
                response.put("success", false).put("error", I18n.tr("server.vault.allFailed", java.util.Map.of("total", r.total())));
                return;
            }
            response.put("success", true)
                    .put("summary", new JSONObject().put("total", r.total()).put("reencrypted", r.reencrypted()).put("failed", r.failed()))
                    .put("message", I18n.tr("server.vault.rotated", java.util.Map.of(
                            "path", org.daemoxcp.mail.security.PasswordVault.privateKeyLocation())));
            server.audit.logAudit("VAULT_KEY_ROTATED", ip, "admin_id=" + me.id() + " total=" + r.total()
                    + " reencrypted=" + r.reencrypted() + " failed=" + r.failed());
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Vault key rotation failed", e);
            response.put("success", false).put("error", I18n.tr("server.vault.rotateFailed"));
        }
    }

    void handleApiTheme(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            String username = server.getSessionUsername(exchange);
            if (username == null || username.isEmpty()) {
                response.put("success", false);
                response.put("error", I18n.tr("server.userNotFound"));
                server.sendJsonResponse(exchange, response);
                return;
            }

            if ("GET".equals(method)) {
                // Get current theme preference
                String theme = Main.mailDatabase.getAdminTheme(username);
                response.put("success", true);
                response.put("theme", theme);
            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
                if (body == null) {
                    server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                    return;
                }
                JSONObject req = new JSONObject(body);
                // Changes a saved preference: same CSRF check as every other change.
                if (!server.validateCsrfForRequest(exchange, req)) {
                    server.sendCsrfError(exchange);
                    return;
                }

                String theme = req.optString("theme", "auto");
                boolean saved = Main.mailDatabase.setAdminTheme(username, theme);

                response.put("success", saved);
                if (saved) {
                    response.put("theme", theme);
                    response.put("message", I18n.tr("server.themeSaved"));
                } else {
                    response.put("error", I18n.tr("server.themeSaveFailed"));
                }
            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiTheme", e));
        }

        server.sendJsonResponse(exchange, response);
    }
}
