package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.util.*;
import java.util.logging.Level;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.integration.RspamdManager;
import org.daemoxcp.mail.monitoring.MailQueueManager;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The mail's traffic: the queue (its messages, their details, sent again, held, released, deleted), the statistics
 * per day and per domain, and the counts the logs page shows (spam found, mailboxes).
 *
 * <p>Split out of {@link SystemHandlers} (CLASS-SPLIT.md, stage 4o), which had it from {@link SSLMailServer} (stage 2).
 * Made with the server, which it holds in server; the server holds this in mailTrafficHandlers.
 */
final class MailTrafficHandlers {

    private final SSLMailServer server;

    MailTrafficHandlers(SSLMailServer server) {
        this.server = server;
    }


    // ============== STATS API ==============

    // The answer kept for 60 s: Rspamd's controller is asked at most once a minute
    private static volatile JSONObject CACHED_STATS = null;
    private static volatile long CACHED_STATS_AT = 0;
    private static final long STATS_CACHE_TTL_MS = 60_000;

    /** The logs page's two counts ({@link #statsJson}): it only reads them, with GET. */
    void handleApiStats(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        if (!"GET".equals(exchange.getRequestMethod())) {
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }

        // Cache hit?
        long now = System.currentTimeMillis();
        if (CACHED_STATS != null && (now - CACHED_STATS_AT) < STATS_CACHE_TTL_MS) {
            server.sendJsonResponse(exchange, CACHED_STATS);
            return;
        }

        JSONObject response;
        try {
            RspamdManager.RspamdStats rspamdStats =
                    server.rspamdManager != null ? server.rspamdManager.getStatistics() : null;
            Integer mailboxes =
                    Main.mysqlAvailable && Main.mailDatabase != null ? Main.mailDatabase.getMailboxCount() : null;
            response = statsJson(rspamdStats, mailboxes);
        } catch (Exception e) {
            response = new JSONObject().put("success", false).put("error", ErrorText.forPage("handleApiStats", e));
        }

        // Cache updated
        CACHED_STATS = response;
        CACHED_STATS_AT = System.currentTimeMillis();

        server.sendJsonResponse(exchange, response);
    }

    /**
     * The logs page's two counts: the spam Rspamd found (its messages with a spam action since its statistics began,
     * rejected or delivered to Junk) and the active mailboxes. null where it was not read, Rspamd's controller or the
     * database silent: the page shows "-", never a 0 in its place. Until 16/12/2026 a silent one gave 0, the page
     * said "spam blocked", and the answer carried counts nobody made (IMAP logins, failed sign-ins, viruses found:
     * always 0, and the spam again as "SMTP rejected").
     */
    static JSONObject statsJson(RspamdManager.RspamdStats rspamd, Integer mailboxes) {
        return new JSONObject()
                .put("success", true)
                .put("spam_found", rspamd != null ? (Object) rspamd.spamCount : JSONObject.NULL)
                .put("active_mailboxes", mailboxes != null ? (Object) mailboxes : JSONObject.NULL);
    }

    // ============== MAIL QUEUE API ==============

    void handleApiQueue(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        if (server.queueManager == null) {
            server.queueManager = new MailQueueManager();
        }

        String method = exchange.getRequestMethod();
        String query = exchange.getRequestURI().getQuery();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                String action = QueryParameters.extractParamFromQuery(query, "action");

                if ("stats".equals(action)) {
                    MailQueueManager.QueueStats stats = server.queueManager.getStats();
                    response.put("success", true);
                    response.put("total", stats.totalMessages);
                    response.put("total_size", stats.totalSize);
                    response.put("active", stats.active);
                    response.put("deferred", stats.deferred);
                    response.put("hold", stats.hold);
                    response.put("incoming", stats.incoming);
                    response.put("permanent", stats.permanent);
                    // UTC with the Z: the local time is added by the viewer's browser
                    if (stats.oldestMessage != null) response.put("oldest_message", stats.oldestMessage.toString());
                    response.put("top_senders", topFive(stats.topSenders));
                    response.put("top_destinations", topFive(stats.topDestinations));

                } else if ("message".equals(action)) {
                    MailQueueManager.MessageContent content = server.queueManager.getMessage(QueryParameters.extractParamFromQuery(query, "id"));
                    response.put("success", content.found);
                    if (content.found) {
                        response.put("from", content.fromHeader == null ? "" : content.fromHeader);
                        response.put("to", content.toHeader == null ? "" : content.toHeader);
                        response.put("subject", content.subject == null ? "" : content.subject);
                        response.put("date", content.dateHeader == null ? "" : content.dateHeader);
                        response.put("body_preview", content.bodyPreview);
                        response.put("body_truncated", content.bodyTruncated);
                    } else {
                        response.put("error", content.error);
                    }

                } else {
                    java.util.List<MailQueueManager.QueuedMessage> messages = server.queueManager.getQueue();
                    response.put("success", true);
                    response.put("count", messages.size());
                    JSONArray list = new JSONArray();
                    for (MailQueueManager.QueuedMessage msg : messages) list.put(queueMessageJson(msg));
                    response.put("messages", list);
                }

            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
                if (body == null) {
                    server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                    return;
                }
                JSONObject json = body.isBlank() ? new JSONObject() : new JSONObject(body);
                // Every action changes the queue: without the session token nothing starts.
                if (!server.validateCsrfForRequest(exchange, json)) {
                    server.sendCsrfError(exchange);
                    return;
                }
                String action = json.optString("action", "");
                String ip = server.getClientIp(exchange);
                MailQueueManager.QueueAction result = null;

                switch (action) {
                    case "remove" -> {
                        String id = json.optString("id", "");
                        result = server.queueManager.removeMessage(id);
                        if (result.success) server.audit.logAudit("QUEUE_REMOVE", ip, "Deleted queued message " + id);
                    }
                    case "schedule" -> {
                        String id = json.optString("id", "");
                        result = server.queueManager.scheduleMessage(id);
                        if (result.success) server.audit.logAudit("QUEUE_REQUEUE", ip, "Requeued message " + id);
                    }
                    case "flush" -> {
                        result = server.queueManager.flushQueue();
                        if (result.success) server.audit.logAudit("QUEUE_FLUSH", ip, "Asked Postfix to retry the whole queue");
                    }
                    case "hold" -> {
                        result = server.queueManager.holdAll();
                        if (result.success) server.audit.logAudit("QUEUE_HOLD", ip, "Put every queued message on hold");
                    }
                    case "release" -> {
                        result = server.queueManager.releaseAll();
                        if (result.success) server.audit.logAudit("QUEUE_RELEASE", ip, "Released every held message");
                    }
                    case "purge_permfails" -> {
                        // First show WHAT would be deleted, then delete. Deleting mail is
                        // irreversible: a confirmation dialog that does not say how many and
                        // which messages it touches is not a confirmation, it is a button. The
                        // confirmation carries the identifiers seen and their number, typed by hand.
                        JSONArray ids = json.optJSONArray("ids");
                        if (ids == null) {
                            java.util.List<MailQueueManager.QueuedMessage> perm = server.queueManager.permanentFailures();
                            JSONArray list = new JSONArray();
                            for (MailQueueManager.QueuedMessage m : perm) list.put(queueMessageJson(m));
                            response.put("success", true).put("preview", true)
                                    .put("count", perm.size()).put("messages", list)
                                    .put("message", perm.isEmpty() ? I18n.tr("server.queue.noPermanent")
                                            : I18n.trn("server.queue.permanentPreview", perm.size(), Map.of()));
                            break;
                        }
                        java.util.List<String> confirmed = new java.util.ArrayList<>();
                        for (int i = 0; i < ids.length() && i < 10000; i++) confirmed.add(ids.optString(i, ""));
                        if (confirmed.isEmpty() || !String.valueOf(confirmed.size()).equals(json.optString("confirm", ""))) {
                            response.put("success", false).put("error", I18n.tr("server.queue.confirmMismatch"));
                            break;
                        }
                        result = server.queueManager.purgePermanentFailures(confirmed);
                        server.audit.logAudit("QUEUE_PURGE_PERMFAILS", ip, result.count + " of " + confirmed.size()
                                + " confirmed messages deleted" + (result.success ? "" : ", some failed"));
                    }
                    default -> response.put("success", false).put("error", I18n.tr("server.queue.unknownAction"));
                }
                if (result != null) {
                    response.put("success", result.success);
                    response.put("message", result.message);
                }
            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }

        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Mail queue request failed", e);
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.queue.unreadable"));
        }

        server.sendJsonResponse(exchange, response);
    }

    /** A queue message for the page: every field is text, the page passes it through escHtml. */
    private static JSONObject queueMessageJson(MailQueueManager.QueuedMessage msg) {
        JSONArray recipients = new JSONArray();
        for (MailQueueManager.Recipient r : msg.recipients) {
            recipients.put(new JSONObject().put("address", r.address()).put("reason", r.reason() == null ? "" : r.reason()));
        }
        String error = msg.errorReason();
        return new JSONObject()
                .put("id", msg.id)
                .put("state", msg.state.name())
                .put("sender", msg.sender == null ? "" : msg.sender)
                .put("recipients", recipients)
                .put("size", msg.size)
                .put("arrival", msg.arrival == null ? "" : msg.arrival.toString())
                .put("error", error == null ? "" : error)
                .put("permanent", msg.isPermanentFailure());
    }

    /** The five most frequent entries, in order. */
    private static JSONArray topFive(Map<String, Integer> counts) {
        JSONArray out = new JSONArray();
        counts.entrySet().stream()
            .sorted(Map.Entry.<String, Integer>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
            .limit(5)
            .forEach(e -> out.put(new JSONObject().put("name", e.getKey()).put("count", e.getValue())));
        return out;
    }

    // ============== EMAIL STATISTICS API ==============

    void handleApiStatistics(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                // Only the periods the page offers: any number (negative, huge, not a
                // number) went straight into the query or into an exception shown as it was.
                String daysStr = QueryParameters.extractParamFromQuery(exchange.getRequestURI().getQuery(), "days");
                int days = switch (daysStr == null ? "7" : daysStr) {
                    case "1" -> 1;
                    case "7" -> 7;
                    case "30" -> 30;
                    case "365" -> 365;
                    default -> -1;
                };
                if (days < 0) {
                    server.sendJsonError(exchange, 400, I18n.tr("server.stats.badPeriod"));
                    return;
                }

                response = statisticsJson(Main.mailDatabase.trafficStore.getEmailStatistics(days));
                response.put("success", true);
                response.put("days", days);
                response.put("spam_trained", Main.mailDatabase.trafficStore.getTrainingCount("spam", days));
                response.put("ham_trained", Main.mailDatabase.trafficStore.getTrainingCount("ham", days));
            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Statistics request failed", e);
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.requestFailed"));
        }

        server.sendJsonResponse(exchange, response);
    }

    /**
     * What the Statistics page shows of email_statistics, which has the counts of each day by mailbox and domain: the rows
     * with neither mailbox nor domain are the whole server's, those with only the domain are the domain's. They are summed
     * here, once, instead of in the page. A domain deleted since then has a number and no name: all of them in one row.
     */
    static JSONObject statisticsJson(java.util.List<MailDatabase.EmailStat> stats) {
        long[] totals = new long[5];
        java.util.TreeMap<String, long[]> daily = new java.util.TreeMap<>();
        java.util.TreeMap<String, long[]> perDomain = new java.util.TreeMap<>();
        long[] deleted = null;
        for (MailDatabase.EmailStat stat : stats) {
            long[] v = {stat.sentCount, stat.receivedCount, stat.spamCount, stat.virusCount, stat.bouncedCount};
            if (stat.mailboxId == null && stat.domainId == null) {
                for (int i = 0; i < 5; i++) totals[i] += v[i];
                long[] d = daily.computeIfAbsent(stat.statDate == null ? "" : stat.statDate.toString(), k -> new long[5]);
                for (int i = 0; i < 5; i++) d[i] += v[i];
            } else if (stat.mailboxId == null) {
                if (stat.name == null && deleted == null) deleted = new long[5];
                long[] d = stat.name == null ? deleted : perDomain.computeIfAbsent(stat.name, k -> new long[5]);
                for (int i = 0; i < 5; i++) d[i] += v[i];
            }
        }
        JSONArray dailyJson = new JSONArray();
        daily.forEach((date, v) -> dailyJson.put(statJson(v).put("date", date)));
        JSONArray domainsJson = new JSONArray();
        perDomain.forEach((domain, v) -> domainsJson.put(statJson(v).put("domain", domain)));
        if (deleted != null) domainsJson.put(statJson(deleted).put("domain", I18n.tr("st.deletedDomains")));
        return new JSONObject().put("totals", statJson(totals)).put("daily", dailyJson).put("domains", domainsJson);
    }

    /** The five counts of email_statistics, in the order of statisticsJson. */
    private static JSONObject statJson(long[] v) {
        return new JSONObject().put("sent", v[0]).put("received", v[1]).put("spam", v[2]).put("virus", v[3]).put("bounced", v[4]);
    }
}
