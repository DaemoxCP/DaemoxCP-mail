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
 * What happens to a mailbox's mail: the autoresponder, the Sieve filters, forwarding, the sending limits.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in mailRuleHandlers.
 */
final class MailRuleHandlers {

    private final SSLMailServer server;

    MailRuleHandlers(SSLMailServer server) {
        this.server = server;
    }

    // ============== AUTO-RESPONDER API ==============

    void handleApiAutoResponder(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            switch (method) {
                case "GET" -> {
                    String mailboxIdStr = QueryParameters.extractParamFromQuery(exchange.getRequestURI().getQuery(), "mailbox_id");
                    if (mailboxIdStr != null) {
                        int mailboxId = Integer.parseInt(mailboxIdStr);
                        MailDatabase.AutoResponder ar = Main.mailDatabase.mailRuleStore.getAutoResponder(mailboxId);

                        response.put("success", true);
                        if (ar != null) {
                            response.put("enabled", ar.enabled);
                            response.put("subject", ar.subject);
                            response.put("body", ar.body);
                            response.put("start_date", ar.startDate != null ? ar.startDate.toString() : "");
                            response.put("end_date", ar.endDate != null ? ar.endDate.toString() : "");
                            response.put("interval_hours", ar.intervalHours);
                        } else {
                            response.put("enabled", false);
                        }
                    } else {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.mailbox.idRequired"));
                    }
                }
                case "POST" -> {
                    String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                    JSONObject req = new JSONObject(body);
                    String action = req.optString("action", "save");

                    if ("reset_tracking".equals(action)) {
                        // Clears the memory of the automatic replies: only .dovecot.lda-dupes in the mailbox's home.
                        // No longer the compiled rules (Dovecot cannot save them again in root's folder, and it
                        // recompiled them on every delivery with an error in the maillog) nor the restart of the
                        // whole of Dovecot (the memory is reread on every delivery): VacationTracking, finding 219.
                        int mailboxId = req.optInt("mailbox_id", 0);
                        MailDatabase.Mailbox mailbox = Main.mailDatabase.mailboxStore.getMailboxById(mailboxId);
                        if (mailbox != null) {
                            String[] parts = mailbox.email.split("@");
                            if (parts.length == 2) {
                                try {
                                    if (org.daemoxcp.mail.system.VacationTracking.reset(mailbox.email)) {
                                        response.put("success", true);
                                    } else {
                                        response.put("success", false);
                                        response.put("error", I18n.tr("server.badEmail"));
                                    }
                                } catch (Exception e) {
                                    response.put("success", false);
                                    response.put("error", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("handleApiAutoResponder", e))));
                                }
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.badEmail"));
                            }
                        } else {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.mailbox.notFound"));
                        }
                    } else {
                        // Save auto-responder
                        int mailboxId = req.optInt("mailbox_id", 0);
                        boolean enabled = req.optBoolean("enabled", false);
                        String subject = req.optString("subject", "Out of Office");
                        String bodyText = req.optString("body", "");
                        String startDateStr = req.optString("start_date", "");
                        String endDateStr = req.optString("end_date", "");
                        int intervalHours = req.optInt("interval_hours", 24);

                        java.sql.Date startDate = startDateStr.isEmpty() ? null : java.sql.Date.valueOf(startDateStr);
                        java.sql.Date endDate = endDateStr.isEmpty() ? null : java.sql.Date.valueOf(endDateStr);

                        MailDatabase.AutoResponder next = new MailDatabase.AutoResponder();
                        next.enabled = enabled;
                        next.subject = subject;
                        next.body = bodyText;
                        next.startDate = startDate;
                        next.endDate = endDate;
                        next.intervalHours = intervalHours;
                        if (refused(response, enabled, g -> g.refusal(next))) {
                            // said
                        } else if (Main.mailDatabase.mailRuleStore.saveAutoResponder(mailboxId, enabled, subject, bodyText, startDate, endDate, intervalHours)) {
                            putRulesOutcome(response, mailboxId);
                        } else {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.autoresponder.saveFailed"));
                        }
                    }
                }
                default -> {
                    server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                    return;
                }
            }
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiAutoResponder", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    // ============== SIEVE FILTERS API ==============

    /**
     * The Sieve filters of a mailbox. Until finding 224 the filters dialog could not do anything: it
     * sent conditions and actions as JSON text, which optJSONArray reads as null (NullPointerException,
     * with its English message in the page); to edit, it asked for ?id=, which the GET did not know,
     * and it sent id instead of filter_id. Now conditions and actions are arrays of objects, and
     * whatever is not is rejected with a message, before touching the database. Edit and delete
     * rewrite the rules of the ROW's mailbox, read from the database: the mailbox named by the
     * request does not count (with a wrong number another mailbox was rewritten, and the filter's
     * mailbox kept its old rules).
     */
    void handleApiSieve(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            switch (method) {
                case "GET" -> {
                    String query = exchange.getRequestURI().getQuery();
                    String filterIdStr = QueryParameters.extractParamFromQuery(query, "id");
                    String mailboxIdStr = QueryParameters.extractParamFromQuery(query, "mailbox_id");
                    if (filterIdStr != null) {
                        // A single filter: the one the dialog opens to edit it.
                        MailDatabase.SieveFilter f = Main.mailDatabase.mailRuleStore.getSieveFilter(positiveId(filterIdStr));
                        if (f != null) {
                            response.put("success", true);
                            response.put("filter", sieveFilterJson(f));
                        } else {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.filter.notFound"));
                        }
                    } else if (mailboxIdStr != null) {
                        JSONArray filters = new JSONArray();
                        for (MailDatabase.SieveFilter f : Main.mailDatabase.mailRuleStore.getSieveFilters(positiveId(mailboxIdStr))) {
                            filters.put(sieveFilterJson(f));
                        }
                        response.put("success", true);
                        response.put("filters", filters);
                    } else {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.mailbox.idRequired"));
                    }
                }
                case "POST" -> {
                    String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                    JSONObject req = new JSONObject(body);
                    String action = req.optString("action", "create");

                    switch (action) {
                        case "create" -> {
                            int mailboxId = req.optInt("mailbox_id", 0);
                            String name = req.optString("name", "");
                            int priority = req.optInt("priority", 0);
                            boolean enabled = req.optBoolean("enabled", true);
                            JSONArray conditions = sieveRules(req.optJSONArray("conditions"));
                            JSONArray actions = sieveRules(req.optJSONArray("actions"));

                            if (conditions == null || actions == null) {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.filter.badRules"));
                            } else if (badAddress(response, actions) || refused(response, enabled, g -> g.refusal(filter(name, conditions, actions)))) {
                                // said
                            } else if (Main.mailDatabase.mailRuleStore.createSieveFilter(mailboxId, name, priority, enabled,
                                    conditions.toString(), actions.toString())) {
                                // The mailbox of the row just created: the one that exists (the table's constraint).
                                putRulesOutcome(response, mailboxId);
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.filter.createFailed"));
                            }
                        }
                        case "update" -> {
                            int filterId = req.optInt("filter_id", 0);
                            String name = req.optString("name", "");
                            int priority = req.optInt("priority", 0);
                            boolean enabled = req.optBoolean("enabled", true);
                            JSONArray conditions = sieveRules(req.optJSONArray("conditions"));
                            JSONArray actions = sieveRules(req.optJSONArray("actions"));
                            MailDatabase.SieveFilter row = Main.mailDatabase.mailRuleStore.getSieveFilter(filterId);

                            if (row == null) {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.filter.notFound"));
                            } else if (conditions == null || actions == null) {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.filter.badRules"));
                            } else if (enabled && badAddress(response, actions) || refused(response, enabled, g -> g.refusal(filter(name, conditions, actions)))) {
                                // said
                            } else if (Main.mailDatabase.mailRuleStore.updateSieveFilter(filterId, name, priority, enabled,
                                    conditions.toString(), actions.toString())) {
                                putRulesOutcome(response, row.mailboxId);
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.filter.updateFailed"));
                            }
                        }
                        case "delete" -> {
                            int filterId = req.optInt("filter_id", 0);
                            // Read before deleting it: afterwards we could no longer tell which mailbox it was.
                            MailDatabase.SieveFilter row = Main.mailDatabase.mailRuleStore.getSieveFilter(filterId);

                            if (row == null) {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.filter.notFound"));
                            } else if (Main.mailDatabase.mailRuleStore.deleteSieveFilter(filterId)) {
                                putRulesOutcome(response, row.mailboxId);
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.filter.deleteFailed"));
                            }
                        }
                        default -> {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.unknownAction"));
                        }
                    }
                }
                default -> {
                    server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                    return;
                }
            }
        } catch (Exception e) {
            // The exception's message is in English and talks about the code: in the log, not in the page.
            SSLMailServer.LOGGER.log(Level.WARNING, "Sieve filters request failed", e);
            response = new JSONObject();
            response.put("success", false);
            response.put("error", I18n.tr("server.internalError"));
        }

        server.sendJsonResponse(exchange, response);
    }

    /** A filter as the dialog reads it: conditions and actions as arrays, not as the column's text. */
    private static JSONObject sieveFilterJson(MailDatabase.SieveFilter f) {
        JSONObject filter = new JSONObject();
        filter.put("id", f.id);
        filter.put("mailbox_id", f.mailboxId);
        filter.put("name", f.name);
        filter.put("priority", f.priority);
        filter.put("enabled", f.enabled);
        filter.put("conditions", new JSONArray(f.conditions));
        filter.put("actions", new JSONArray(f.actions));
        return filter;
    }

    /**
     * The conditions or the actions of a filter as the page sends them: a non-empty array of objects.
     * Null for everything else, including the same array written as text (what the page sent before
     * finding 224, and which optJSONArray gives as null): SieveGenerator does not write a filter
     * without conditions or without actions, and the panel would report as saved a filter that does
     * nothing.
     */
    static JSONArray sieveRules(JSONArray rules) {
        if (rules == null || rules.isEmpty()) return null;
        for (int i = 0; i < rules.length(); i++) {
            if (!(rules.opt(i) instanceof JSONObject)) return null;
        }
        return rules;
    }

    /** A filter as it would be saved, to ask about it. */
    private static MailDatabase.SieveFilter filter(String name, JSONArray conditions, JSONArray actions) {
        MailDatabase.SieveFilter f = new MailDatabase.SieveFilter();
        f.name = name;
        f.enabled = true;
        f.conditions = conditions.toString();
        f.actions = actions.toString();
        return f;
    }

    /** A forwarding rule as it would be saved, to ask about it. */
    private static MailDatabase.ForwardingRule forward(String destination, boolean keepCopy) {
        MailDatabase.ForwardingRule r = new MailDatabase.ForwardingRule();
        r.destination = destination;
        r.keepCopy = keepCopy;
        r.enabled = true;
        return r;
    }

    /** The number of a row from the query: 0 (no row) if it is not a positive integer, instead of an exception. */
    private static int positiveId(String value) {
        try {
            int id = Integer.parseInt(value.trim());
            return id > 0 ? id : 0;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /**
     * The response of a save that has already changed the database and then rewrote the Sieve rules.
     * Before, the outcome of the write was lost and the page said it was done, while Dovecot carried on
     * with the previous rules (finding 223). The database stays as it is and the response says so
     * ("saved"): the page shows the saved row, and whoever retries does not create it twice. The rules
     * are rewritten in full at the next successful save of the mailbox.
     */
    private void putRulesOutcome(JSONObject response, int mailboxId) {
        List<String> leftOut = new ArrayList<>();
        SSLMailServer.Rules rules = server.regenerateSieveScript(mailboxId, leftOut, false);
        if (rules == SSLMailServer.Rules.WRITTEN && leftOut.isEmpty()) {
            response.put("success", true);
            return;
        }
        response.put("success", false);
        response.put("saved", true);
        response.put("error", switch (rules) {
            case WRITTEN -> I18n.tr("server.sieve.leftOut", Map.of("names", String.join(", ", leftOut)));
            case NOT_WRITTEN -> I18n.tr("server.sieve.notWritten");
            case BY_HAND -> I18n.tr("server.sieve.byHand");
        });
    }

    /**
     * A rule Dovecot's compiler refuses is not saved (25/12/2026; until then it was, and the page said it was done): the
     * answer says why, and nothing changed. A rule that is switched off is not asked about: nothing runs it.
     */
    private boolean refused(JSONObject response, boolean enabled, java.util.function.Function<org.daemoxcp.mail.integration.SieveGenerator, String> ask) {
        String why = !enabled || server.sieveGenerator == null ? null : ask.apply(server.sieveGenerator);
        if (why == null) return false;
        response.put("success", false);
        response.put("error", I18n.tr("server.sieve.refused", Map.of("why", why)));
        return true;
    }

    /** Where a filter forwards the mail to must be an address, as in the forwarding rules: said in the page's words. */
    private static boolean badAddress(JSONObject response, JSONArray actions) {
        for (int i = 0; i < actions.length(); i++) {
            JSONObject a = actions.getJSONObject(i);
            if (List.of("forward", "redirect").contains(a.optString("type").toLowerCase(Locale.ROOT)) && badAddress(response, a.optString("value"))) return true;
        }
        return false;
    }

    private static boolean badAddress(JSONObject response, String destination) {
        if (org.daemoxcp.mail.security.SafeNames.address(destination)) return false;
        response.put("success", false);
        response.put("error", I18n.tr("server.badEmail"));
        return true;
    }

    // ============== FORWARDING API ==============

    void handleApiForwarding(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            switch (method) {
                case "GET" -> {
                    String mailboxIdStr = QueryParameters.extractParamFromQuery(exchange.getRequestURI().getQuery(), "mailbox_id");
                    if (mailboxIdStr != null) {
                        int mailboxId = positiveId(mailboxIdStr);
                        JSONArray rules = new JSONArray();
                        for (MailDatabase.ForwardingRule r : Main.mailDatabase.mailRuleStore.getForwardingRules(mailboxId)) {
                            JSONObject rule = new JSONObject();
                            rule.put("id", r.id);
                            rule.put("destination", r.destination);
                            rule.put("keep_copy", r.keepCopy);
                            rule.put("enabled", r.enabled);
                            rules.put(rule);
                        }
                        response.put("success", true);
                        response.put("rules", rules);
                    } else {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.mailbox.idRequired"));
                    }
                }
                case "POST" -> {
                    String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                    JSONObject req = new JSONObject(body);
                    String action = req.optString("action", "create");

                    // Edit and delete rewrite the rules of the ROW's mailbox, read from the database, not
                    // of the one the request names (finding 224: the page, when deleting, did not even send it).
                    switch (action) {
                        case "create" -> {
                            int mailboxId = req.optInt("mailbox_id", 0);
                            String destination = req.optString("destination", "");
                            boolean keepCopy = req.optBoolean("keep_copy", true);

                            if (badAddress(response, destination) || refused(response, true, g -> g.refusal(forward(destination, keepCopy)))) {
                                // said
                            } else if (Main.mailDatabase.mailRuleStore.createForwardingRule(mailboxId, destination, keepCopy)) {
                                putRulesOutcome(response, mailboxId);
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.forward.createFailed"));
                            }
                        }
                        case "update" -> {
                            int ruleId = req.optInt("rule_id", 0);
                            String destination = req.optString("destination", "");
                            boolean keepCopy = req.optBoolean("keep_copy", true);
                            boolean enabled = req.optBoolean("enabled", true);
                            MailDatabase.ForwardingRule row = Main.mailDatabase.mailRuleStore.getForwardingRule(ruleId);

                            if (row == null) {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.forward.notFound"));
                            } else if (enabled && badAddress(response, destination)
                                    || refused(response, enabled, g -> g.refusal(forward(destination, keepCopy)))) {
                                // said
                            } else if (Main.mailDatabase.mailRuleStore.updateForwardingRule(ruleId, destination, keepCopy, enabled)) {
                                putRulesOutcome(response, row.mailboxId);
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.forward.updateFailed"));
                            }
                        }
                        case "delete" -> {
                            int ruleId = req.optInt("rule_id", 0);
                            // Read before deleting it: afterwards we could no longer tell which mailbox it was.
                            MailDatabase.ForwardingRule row = Main.mailDatabase.mailRuleStore.getForwardingRule(ruleId);

                            if (row == null) {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.forward.notFound"));
                            } else if (Main.mailDatabase.mailRuleStore.deleteForwardingRule(ruleId)) {
                                putRulesOutcome(response, row.mailboxId);
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.forward.deleteFailed"));
                            }
                        }
                        default -> {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.unknownAction"));
                        }
                    }
                }
                default -> {
                    server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                    return;
                }
            }
        } catch (Exception e) {
            // The exception's message is in English and talks about the code: in the log, not in the page.
            SSLMailServer.LOGGER.log(Level.WARNING, "Forwarding request failed", e);
            response = new JSONObject();
            response.put("success", false);
            response.put("error", I18n.tr("server.internalError"));
        }

        server.sendJsonResponse(exchange, response);
    }

    // ============== RATE LIMITS API ==============

    void handleApiRateLimits(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            switch (method) {
                case "GET" -> {
                    // The page read "limits.hourly" from what was an ARRAY, and the fields
                    // of the rows with names the server never produced: the table
                    // showed "undefined" and the form filled up with default values.
                    // Here the response takes the shape the page really reads.
                    JSONArray limits = new JSONArray();
                    JSONObject global = null;
                    for (MailDatabase.RateLimit rl : Main.mailDatabase.trafficStore.getRateLimits()) {
                        if ("global".equalsIgnoreCase(rl.targetType)) {
                            global = new JSONObject()
                                    .put("hourly", rl.maxPerHour)
                                    .put("daily", rl.maxPerDay)
                                    .put("max_recipients", rl.maxRecipients);
                            continue;
                        }
                        limits.put(new JSONObject()
                                .put("id", rl.id)
                                .put("email", rl.targetName == null ? "" : rl.targetName)
                                .put("target_id", rl.targetId)
                                .put("hourly_limit", rl.maxPerHour)
                                .put("daily_limit", rl.maxPerDay)
                                .put("max_recipients", rl.maxRecipients)
                                .put("enabled", rl.enabled)
                                // Which limit applies (20/12/2026): its own, none at all, or the global one because its
                                // own is switched off (saved before the three choices; "Inactive" read as "no limit").
                                .put("mode", !rl.enabled ? "off" : rl.noLimit ? "none" : "own")
                                .put("tell_above", rl.noLimit ? rl.maxPerHour : 0));
                    }
                    if (global == null)
                        global = new JSONObject().put("hourly", 50).put("daily", 500)
                                                 .put("max_recipients", 50).put("notSet", true);
                    // The maximum size is not in the database: it is a Postfix parameter,
                    // and it is read from there instead of keeping a copy of it that diverges.
                    int mb = org.daemoxcp.mail.system.MessageSizeLimit.readMegabytes();
                    global.put("max_size_mb", mb < 0 ? JSONObject.NULL : mb);
                    if (mb < 0) global.put("max_size_note", I18n.tr("server.rl.sizeUnreadable"));

                    response.put("success", true);
                    response.put("limits", limits);
                    response.put("global", global);
                    // Whether the limits apply, how much each mailbox sent in the last hour and in the last 24, and
                    // which ones were stopped, with when the latest refusal was (SendingLimits).
                    JSONObject enforcement = org.daemoxcp.mail.system.SendingLimits.status();
                    JSONObject refusals = enforcement.optJSONObject("refused");
                    if (refusals != null) for (String mailbox : refusals.keySet()) {
                        JSONObject x = refusals.getJSONObject(mailbox);
                        long last = x.optLong("last", 0);
                        if (last > 0) x.put("last_human", SSLMailServer.humanizeDateTime(java.time.LocalDateTime.ofInstant(
                                java.time.Instant.ofEpochSecond(last), java.time.ZoneId.systemDefault()).toString()));
                    }
                    response.put("enforcement", enforcement);
                }
                case "POST" -> {
                    String body = server.readRequestBodyWithLimit(exchange);
                    if (body == null) {
                        server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                        return;
                    }
                    JSONObject req = body.isBlank() ? new JSONObject() : new JSONObject(body);
                    if (!server.validateCsrfForRequest(exchange, req)) {
                        server.sendCsrfError(exchange);
                        return;
                    }
                    String action = req.optString("action", "");

                    switch (action) {
                        case "save_mailbox" -> {
                            // Which limit a mailbox has (20/12/2026, the owner's choice): "global" (the row goes, the
                            // global limit applies), "own" (its hourly, daily and per-message maximums), or "none" (no
                            // limit at all, the administrator told above a count of the last hour; saved only once the
                            // risk has been said and confirmed). The row (mailbox, id) is unique: saving the same
                            // mailbox again updates it.
                            int mailboxId = req.optInt("mailbox_id", 0);
                            String mode = req.optString("mode", "own");
                            MailDatabase.RateLimit row = null;
                            for (MailDatabase.RateLimit rl : Main.mailDatabase.trafficStore.getRateLimits())
                                if ("mailbox".equalsIgnoreCase(rl.targetType) && rl.targetId != null && rl.targetId == mailboxId) row = rl;
                            MailDatabase.Mailbox box = mailboxId < 1 ? null : Main.mailDatabase.mailboxStore.getMailboxById(mailboxId);
                            if (box == null) {
                                response.put("success", false).put("error", I18n.tr("server.rl.chooseMailbox"));
                                break;
                            }
                            switch (mode) {
                                case "global" -> {
                                    boolean ok = row == null || Main.mailDatabase.trafficStore.deleteRateLimit(row.id);
                                    org.daemoxcp.mail.system.SendingLimits.invalidate();
                                    response.put("success", ok);
                                    if (ok) {
                                        response.put("message", I18n.tr("server.rl.mailboxGlobal"));
                                        if (row != null) server.audit.logAudit("RATELIMIT_MAILBOX", server.getClientIp(exchange),
                                                "Mailbox " + mailboxId + ": the global limit applies (its own removed)");
                                    } else {
                                        response.put("error", I18n.tr("server.rl.deleteFailed"));
                                    }
                                }
                                case "own" -> {
                                    int hourly = req.optInt("hourly", 0);
                                    int daily = req.optInt("daily", 0);
                                    int recipients = req.optInt("recipients", row != null && row.maxRecipients > 0 ? row.maxRecipients : 50);
                                    String problem = rateLimitProblem(hourly, daily);
                                    if (problem == null) problem = recipientsProblem(recipients);
                                    if (problem != null) {
                                        response.put("success", false).put("error", problem);
                                        break;
                                    }
                                    boolean ok = Main.mailDatabase.trafficStore.saveRateLimit("mailbox", mailboxId, hourly, daily, recipients, true, false);
                                    org.daemoxcp.mail.system.SendingLimits.invalidate();
                                    response.put("success", ok);
                                    if (ok) {
                                        response.put("message", I18n.tr("server.rl.mailboxSaved"));
                                        server.audit.logAudit("RATELIMIT_MAILBOX", server.getClientIp(exchange), "Mailbox " + mailboxId
                                                + ": its own limit, " + hourly + " per hour, " + daily + " per day, " + recipients + " recipients per message");
                                    } else {
                                        response.put("error", I18n.tr("server.rl.saveFailed"));
                                    }
                                }
                                case "none" -> {
                                    int tellAbove = req.optInt("tell_above", -1);
                                    if (tellAbove < 0 || tellAbove > 1_000_000) {
                                        response.put("success", false).put("error", I18n.tr("server.rl.tellAboveRange"));
                                        break;
                                    }
                                    // The risk said before saving, by the server: the page shows it and sends again
                                    // with confirmed only after the administrator has read it and said yes.
                                    if (!req.optBoolean("confirmed", false)) {
                                        response.put("success", false).put("confirm", I18n.tr("server.rl.noLimitRisk", Map.of("mailbox", box.email)));
                                        break;
                                    }
                                    boolean ok = Main.mailDatabase.trafficStore.saveRateLimit("mailbox", mailboxId, tellAbove, 0, 0, true, true);
                                    org.daemoxcp.mail.system.SendingLimits.invalidate();
                                    response.put("success", ok);
                                    if (ok) {
                                        response.put("message", I18n.tr(tellAbove > 0 ? "server.rl.noLimitSaved" : "server.rl.noLimitSavedNoNotice",
                                                Map.of("n", tellAbove)));
                                        server.audit.logAudit("RATELIMIT_MAILBOX", server.getClientIp(exchange), "Mailbox " + mailboxId
                                                + ": NO sending limit" + (tellAbove > 0 ? ", told above " + tellAbove + " per hour" : ", never told"));
                                    } else {
                                        response.put("error", I18n.tr("server.rl.saveFailed"));
                                    }
                                }
                                default -> response.put("success", false).put("error", I18n.tr("server.queue.unknownAction"));
                            }
                        }
                        case "save_global" -> {
                            int hourly = req.optInt("hourly", 0);
                            int daily = req.optInt("daily", 0);
                            int maxSize = req.optInt("max_size_mb", 0);
                            String problem = rateLimitProblem(hourly, daily);
                            if (problem == null && req.has("recipients")) problem = recipientsProblem(req.optInt("recipients", 0));
                            if (problem != null) {
                                response.put("success", false).put("error", problem);
                                break;
                            }
                            // Mailboxes that sent more than these limits in the last hour or day, without a limit of
                            // their own: said before saving, because a site sending through one of them would lose
                            // its messages from the next one on. Saved only once confirmed.
                            if (!req.optBoolean("confirmed", false)) {
                                List<org.daemoxcp.mail.system.SendingLimits.Usage> stop = org.daemoxcp.mail.system.SendingLimits.wouldStop(hourly, daily);
                                if (!stop.isEmpty()) {
                                    // The first 10, and how many more: a list that stops without saying so hides some
                                    String list = stop.stream().limit(10).map(u -> I18n.tr("server.rl.usageItem",
                                            Map.of("mailbox", u.mailbox(), "hour", u.hour(), "day", u.day()))).collect(java.util.stream.Collectors.joining(", "));
                                    if (stop.size() > 10) list += ", " + I18n.tr("server.rl.andMore", Map.of("n", stop.size() - 10));
                                    response.put("success", false).put("confirm", I18n.tr("server.rl.wouldStop", Map.of("list", list)));
                                    break;
                                }
                            }
                            // The recipients per message, from the form since 20/12/2026; without it the one already
                            // saved is kept instead of being silently reset.
                            int recipients = 50;
                            for (MailDatabase.RateLimit rl : Main.mailDatabase.trafficStore.getRateLimits())
                                if ("global".equalsIgnoreCase(rl.targetType)) recipients = rl.maxRecipients;
                            if (req.has("recipients")) recipients = req.optInt("recipients", recipients);

                            boolean okDb = Main.mailDatabase.trafficStore.saveRateLimit("global", null, hourly, daily, recipients, true);
                            org.daemoxcp.mail.system.SendingLimits.invalidate();
                            response.put("success", okDb);
                            if (!okDb) {
                                response.put("error", I18n.tr("server.rl.saveFailed"));
                                break;
                            }
                            String note = I18n.tr("server.rl.globalSaved", Map.of("hourly", hourly, "daily", daily, "recipients", recipients));
                            if (maxSize > 0) {
                                JSONObject dim = org.daemoxcp.mail.system.MessageSizeLimit.set(maxSize);
                                response.put("size", dim);
                                if (dim.optBoolean("success", false)) {
                                    note += " " + dim.optString("note", "");
                                } else {
                                    // The limits are saved, the size is not: we say exactly
                                    // this, instead of a generic "error" that would make people
                                    // believe that nothing was saved.
                                    response.put("success", false).put("error", note + " "
                                            + I18n.tr("server.rl.sizeNotChanged", Map.of("error", dim.optString("error", ""))));
                                    break;
                                }
                            }
                            response.put("message", note);
                            server.audit.logAudit("RATELIMIT_GLOBAL", server.getClientIp(exchange), "Global limits: " + hourly
                                    + " per hour, " + daily + " per day, " + recipients + " recipients per message"
                                    + (maxSize > 0 ? ", max size " + maxSize + " MB" : ""));
                        }
                        case "delete" -> {
                            int limitId = req.optInt("id", 0);
                            boolean ok = limitId > 0 && Main.mailDatabase.trafficStore.deleteRateLimit(limitId);
                            org.daemoxcp.mail.system.SendingLimits.invalidate();
                            response.put("success", ok);
                            if (ok) server.audit.logAudit("RATELIMIT_DELETE", server.getClientIp(exchange), "Deleted rate limit " + limitId);
                            else response.put("error", I18n.tr("server.rl.deleteFailed"));
                        }
                        default -> response.put("success", false).put("error", I18n.tr("server.queue.unknownAction"));
                    }
                }
                default -> {
                    server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                    return;
                }
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Rate limit request failed", e);
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.requestFailed"));
        }

        server.sendJsonResponse(exchange, response);
    }

    /**
     * What is wrong with an hourly and daily limit, or null. Zero does not mean "no limit":
     * it would mean that nothing goes out any more. And a daily limit lower than the hourly one
     * would make the hourly one unreachable.
     */
    static String rateLimitProblem(int hourly, int daily) {
        if (hourly < 1 || daily < 1 || hourly > 1_000_000 || daily > 10_000_000) return I18n.tr("server.rl.atLeastOne");
        if (daily < hourly) return I18n.tr("server.rl.dailyBelowHourly", Map.of("hourly", hourly, "daily", daily));
        return null;
    }

    /** What is wrong with a maximum of recipients per message, or null: from 1 to 10,000. */
    static String recipientsProblem(int recipients) {
        return recipients < 1 || recipients > 10_000 ? I18n.tr("server.rl.recipientsRange") : null;
    }
}
