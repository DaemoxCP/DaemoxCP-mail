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
 * The aliases: the mail's (the catch-all included, an alias made a mailbox), checked against the mailboxes and the
 * other aliases, and Postfix's own aliases, the system users' mail sent on to an address.
 *
 * <p>Split out of {@link MailboxHandlers} (CLASS-SPLIT.md, stage 4n). Made with {@link SSLMailServer}, which it holds
 * in server; it holds this in aliasHandlers, beside the mailboxes' handlers.
 */
final class AliasHandlers {

    private final SSLMailServer server;

    AliasHandlers(SSLMailServer server) {
        this.server = server;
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
        return AliasRules.afterAliases(address, Main.mailDatabase.mailboxStore.getMailboxByEmail(address) != null,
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
        return AliasRules.catchAllLoop(source, destination, m != null && m.active && m.receiveEnabled);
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
            server.audit.logAudit("ALIAS_UPDATED", ip, alias.source + ": " + alias.destination + " -> " + destination);
        }

        boolean active = state == null ? alias.active : (Boolean) state;
        boolean newState = active != alias.active;
        if (newState) {
            if (!Main.mailDatabase.aliasStore.updateAliasStatus(id, active))
                return r.put("success", false).put("error", I18n.tr("server.aliasNotFound"));
            server.audit.logAudit(active ? "ALIAS_ENABLED" : "ALIAS_DISABLED", ip, alias.source + " -> " + destination);
        }
        if (!newDestination && !newState) return r.put("success", true);

        server.services.regenerateMailConfigs();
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
                    String transform = QueryParameters.queryParameter(exchange.getRequestURI().getRawQuery(), "transform");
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
                    // For the Domains page: postmaster@ and abuse@, where they are missing. Here, and not with the domains: the
                    // web part answers those by itself, and may not read these tables.
                    if (QueryParameters.queryParameter(exchange.getRequestURI().getRawQuery(), "duty") != null) {
                        response.put("success", true).put("duty", org.daemoxcp.mail.system.DutyAddresses.state());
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

                    if ("duty_addresses".equals(req.optString("action", ""))) {
                        response = org.daemoxcp.mail.system.DutyAddresses.create(req.optString("destination", ""));
                        for (Object made : response.optJSONArray("created") == null ? new JSONArray() : response.getJSONArray("created"))
                            server.audit.logAudit("ALIAS_CREATED", server.getClientIp(exchange), made + " -> " + req.optString("destination", "").trim());
                        break;
                    }

                    String source = req.optString("source", "").toLowerCase().trim();
                    String destination = req.optString("destination", "").toLowerCase().trim();
                    // A catch-all is an alias with source @domain: the mail of every address of the domain that is
                    // neither an alias nor a mailbox (MailboxAddressMap).
                    boolean catchAll = source.startsWith("@");
                    String catchAllRefused = null;

                    if (!(catchAll ? AliasRules.validCatchAllSource(source) : validAliasAddress(source)) || !validAliasAddress(destination)) {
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
                                server.audit.logAudit("ALIAS_CREATED", server.getClientIp(exchange), source + " -> " + destination);
                                server.services.regenerateMailConfigs();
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
                    int id = QueryParameters.extractIdFromQuery(query);
                    if (id > 0) {
                        // Read before: afterwards it is gone, and it is needed to say what remains for the source.
                        MailDatabase.Alias via = Main.mailDatabase.aliasStore.getAliasById(id);
                        boolean deleted = Main.mailDatabase.aliasStore.deleteAlias(id);
                        response.put("success", deleted);
                        if (deleted) {
                            server.audit.logAudit("ALIAS_DELETED", server.getClientIp(exchange),
                                    via != null ? via.source + " -> " + via.destination + " (ID " + id + ")" : "Alias ID: " + id);
                            server.services.regenerateMailConfigs();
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
        server.audit.logAudit("ALIAS_TO_MAILBOX", ip, address + (keep ? " (forwards kept, copy in the mailbox)" : " (aliases removed)")
                + (archive ? ", old mail set aside" : s.mail().present() ? ", old mail found again" : ""));
        server.services.regenerateMailConfigs();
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
                server.audit.logAudit(r.success ? "POSTFIX_ALIASES_FIXED" : "POSTFIX_ALIASES_FIX_FAILED",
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
                server.audit.logAudit(r.success ? "POSTFIX_ROOT_FORWARD_SET" : "POSTFIX_ROOT_FORWARD_FAILED",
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
}
