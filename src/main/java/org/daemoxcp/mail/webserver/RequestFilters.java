package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AuthStore;
import org.json.JSONObject;

/**
 * The filters every route's request passes before its handler: the permission (with the action read from the
 * request), CSRF, the host the request names, the recent confirmation a dangerous operation needs, and the lock a
 * scheduled restart puts on every change.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4r). Made with it, which it holds in server; it holds
 * this in filters.
 */
final class RequestFilters {

    private final SSLMailServer server;

    RequestFilters(SSLMailServer server) {
        this.server = server;
    }


    /**
     * The header of the 403 for a dangerous operation without a recent confirmation: the pages' fetch wrapper
     * opens the common confirmation window (panel-confirm.js) and repeats the request.
     */
    static final String CONFIRMATION_HEADER = "X-Panel-Confirmation";

    /** Where accessAllowed leaves the action of the request it has read (from the body, for a POST). */
    static final String ACTION_ATTRIBUTE = "daemoxcp.mail.action";

    /** The header of the response that refuses a change during a scheduled restart: the pages reread the banner. */
    static final String RESTART_HEADER = "X-Panel-Restart";

    /**
     * A dangerous operation without a recent confirmation (Access.needsConfirmation): true, and the response
     * has already been sent (sendConfirmationNeeded). The confirmation date is written only by the root part,
     * which verifies passkeys and codes (A); the root part rereads it from the database for every request that
     * reaches it and checks it too, so a web part that skipped this check would gain nothing. It comes after
     * the permission, and in the web part also after the CSRF: a request from another site does not get this
     * far.
     */
    boolean confirmationMissing(HttpExchange exchange, Access access) throws IOException {
        Object action = exchange.getAttribute(ACTION_ATTRIBUTE);
        if (!access.needsConfirmation(exchange.getRequestMethod(), action instanceof String a ? a : null)) return false;
        Optional<WebSessions.Current> session = server.currentSession(exchange);
        if (session.isPresent() && session.get().reauthenticatedWithin(AuthHandlers.REAUTH_SECONDS)) return false;
        sendConfirmationNeeded(exchange);
        return true;
    }

    /**
     * A server restart is scheduled and this request would change something (Access.changes): true, and the
     * response has already been sent (409). Reads, cancelling the restart and restarting now remain allowed
     * (RestartLock.exempt). Whoever knows decides: the root part and the single-piece panel look at the
     * shutdown process; the web part, which cannot see the root's processes, asks the root part, for every
     * change (before the recent confirmation, which otherwise would ask for the passkey for a request that the
     * root part will refuse); the root part checks again for those it is passed. If it cannot be known, the
     * request is refused: a change postponed by a minute costs less than one left half-done.
     */
    boolean restartLocked(HttpExchange exchange, Access access, String route) throws IOException {
        if (access.kind() != Access.Kind.API) return false;
        Object a = exchange.getAttribute(ACTION_ATTRIBUTE);
        String action = a instanceof String x ? x : null;
        if (!access.changes(exchange.getRequestMethod(), action)
                || org.daemoxcp.mail.system.RestartLock.exempt(route, action)) return false;
        org.daemoxcp.mail.system.RestartLock.State st = server.mode == SSLMailServer.Mode.WEB_PART ? askRootRestartState()
                : org.daemoxcp.mail.system.RestartLock.current();
        if (st.known() && !st.scheduled()) return false;
        server.audit.logAudit("RESTART_LOCK_REFUSED", server.getClientIp(exchange), "route=" + route + (action == null ? "" : " action=" + action)
                + (st.known() ? "" : " (restart state unknown)"));
        JSONObject body = new JSONObject().put("success", false).put("restart_scheduled", st.scheduled())
                .put("error", I18n.tr(st.known() ? "server.restartLock.refused" : "server.restartLock.unknown"));
        if (st.at() > 0) body.put("restart_at", st.at());
        byte[] json = body.toString().getBytes(StandardCharsets.UTF_8);
        server.addSecurityHeaders(exchange);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.getResponseHeaders().set(RESTART_HEADER, "scheduled");
        exchange.sendResponseHeaders(409, json.length);
        try (OutputStream os = exchange.getResponseBody()) { os.write(json); }
        return true;
    }

    /**
     * The web part asks the root part whether a restart is scheduled, on behalf of whoever made the current
     * request.
     */
    @SuppressWarnings("unchecked")
    private org.daemoxcp.mail.system.RestartLock.State askRootRestartState() {
        Object[] cached = SSLMailServer.CURRENT_SESSION.get();
        Optional<WebSessions.Current> s = cached == null ? Optional.empty() : (Optional<WebSessions.Current>) cached[1];
        if (s.isEmpty()) return org.daemoxcp.mail.system.RestartLock.State.UNKNOWN;
        HttpExchange ex = (HttpExchange) cached[0];
        String route = "/op/restart-state";
        RootChannel.Request req = new RootChannel.Request(route, "POST", route, null, Map.of(), server.getClientIp(ex), I18n.current(),
                s.get().admin().id(), s.get().id(), null);
        try (RootChannel.Exchange answer = RootChannel.send(org.daemoxcp.mail.system.PanelSeparation.socket(), req)) {
            JSONObject j = new JSONObject(new String(answer.body().readAllBytes(), StandardCharsets.UTF_8));
            if (answer.head().status() != 200 || !j.optBoolean("success")) return org.daemoxcp.mail.system.RestartLock.State.UNKNOWN;
            return new org.daemoxcp.mail.system.RestartLock.State(j.optBoolean("scheduled"), j.optLong("at"), true);
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("Web part: the root part did not say whether a restart is scheduled: " + e.getMessage());
            return org.daemoxcp.mail.system.RestartLock.State.UNKNOWN;
        }
    }

    /**
     * 403 with needs_reauth: a recent confirmation is needed (passkey or code by email), then the request is
     * repeated.
     */
    private void sendConfirmationNeeded(HttpExchange exchange) throws IOException {
        byte[] json = new JSONObject().put("success", false).put("needs_reauth", true)
                .put("error", I18n.tr("server.reauth.needed")).toString().getBytes(StandardCharsets.UTF_8);
        server.addSecurityHeaders(exchange);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.getResponseHeaders().set(CONFIRMATION_HEADER, "needed");
        exchange.sendResponseHeaders(403, json.length);
        try (OutputStream os = exchange.getResponseBody()) { os.write(json); }
    }

    /**
     * The route's permission for this request. True if the request can go on; false if
     * the response has already been sent: without a session a page redirects to the login and an API says
     * 401; without the permission a page shows "access denied" (403) in the panel frame and
     * an API answers 403 with forbidden: true. For action-based APIs the action comes from ?action= or
     * from the JSON body, which is put back in its place for the handler.
     */
    boolean accessAllowed(HttpExchange exchange, Access access) throws IOException {
        Optional<WebSessions.Current> session = server.currentSession(exchange);
        boolean pageGet = access.kind() == Access.Kind.PAGE && "GET".equals(exchange.getRequestMethod());
        if (session.isEmpty() && Main.mysqlAvailable && !Main.setupRequired && WebSessions.lastCheckFailed()) {
            server.databaseUnavailable(exchange, pageGet);
            return false;
        }
        if (session.isEmpty()) {
            // A session cookie that is not valid (the jar has restarted, or the session has expired): it is
            // removed, and the login page says why you are there again (finding 184).
            // With the database down nobody knows: the cookie stays, and when the database comes back the
            // session is still valid. Down also means a read that has just failed (MySQL restarting, or shutting
            // down before the panel during a server restart: finding 185).
            boolean known = Main.mysqlAvailable && !Main.setupRequired && !WebSessions.lastCheckFailed();
            boolean ended = known && WebSessions.wellFormed(SSLMailServer.cookieValue(exchange, WebSessions.COOKIE));
            if (ended) exchange.getResponseHeaders().add("Set-Cookie", WebSessions.clearCookieHeader());
            if (pageGet) {
                server.redirect(exchange, ended ? "/index?session=ended" : "/index");
            } else {
                // The signal for the open pages (the fetch wrapper in the head): this 401 is the
                // session that no longer exists, not a wrong confirmation code (that is 401 too).
                if (known) exchange.getResponseHeaders().set(SSLMailServer.SESSION_ENDED_HEADER, "ended");
                server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            }
            return false;
        }
        String method = exchange.getRequestMethod();
        String action = null;
        if (access.byAction()) {
            if ("GET".equals(method) || "HEAD".equals(method)) {
                action = QueryParameters.extractParamFromQuery(exchange.getRequestURI().getQuery(), "action");
            } else {
                String body = server.readRequestBodyWithLimit(exchange);
                if (body == null) {
                    server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                    return false;
                }
                exchange.setStreams(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)), null);
                try {
                    if (body.trim().startsWith("{")) action = new JSONObject(body).optString("action", null);
                } catch (org.json.JSONException e) {
                    // It is not JSON: no action, the method's permission applies. The handler will answer 400.
                }
            }
        }
        String permission = access.permissionFor(method, action);
        AuthStore.Admin admin = session.get().admin();
        if (AuthStore.may(admin, permission)) {
            // The action read here is also used by the recent confirmation (confirmationMissing), which comes
            // after the CSRF.
            if (action != null) exchange.setAttribute(ACTION_ATTRIBUTE, action);
            return true;
        }
        SSLMailServer.LOGGER.info("Permission " + permission + " denied to " + admin.username() + " (" + admin.role() + ") on "
                + method + " " + exchange.getRequestURI().getPath());
        server.audit.logAudit("PERMISSION_DENIED", server.getClientIp(exchange), "user=" + admin.username() + " permission=" + permission
                + " path=" + exchange.getRequestURI().getPath());
        if (pageGet) {
            server.addSecurityHeaders(exchange);
            // Built here as before, with the scripts in files (PageAssets): they are the ones that
            // generateAllContent has already written at startup (it also writes forbidden.html).
            byte[] html = server.pages.renderPage(exchange, server.pages.withTheme(exchange, org.daemoxcp.mail.content.PageAssets.externalize(
                    org.daemoxcp.mail.content.PanelContent.getForbiddenHtml(), false)), server.getCsrfToken(exchange)).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
            exchange.sendResponseHeaders(403, html.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(html); }
        } else {
            byte[] json = new JSONObject().put("success", false).put("forbidden", true)
                    .put("error", I18n.tr("server.access.forbidden")).toString().getBytes(StandardCharsets.UTF_8);
            server.addSecurityHeaders(exchange);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(403, json.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(json); }
        }
        return false;
    }

    /**
     * Does the request's Host reach this panel? See {@link HostCheck} for why the comparison
     * is exact, why the port is left out of it and why DNS is never queried.
     *
     * <p>Also from Cloudflare: Cloudflare passes the Host as it is, so whoever opens the panel with
     * its name gets through. Before, any Host was accepted if the request came from Cloudflare (or
     * from a private network with Cloudflare's headers): any Cloudflare zone pointed at this server
     * was enough to reach the panel under another name.
     */
    boolean hostAllowed(HttpExchange exchange) {
        String host = exchange.getRequestHeaders().getFirst("Host");
        String configured = "";
        try (java.sql.ResultSet r = Main.dbManager.get_data_config()) {
            if (r.next()) configured = r.getString("panel_host");
        } catch (Exception e) {
            // It is not known which name the panel answers to: only the loopback is let through,
            // so the machine stays manageable and no outside name gets in.
            SSLMailServer.LOGGER.warning("Cannot read the configured panel host: " + e.getMessage());
            String name = HostCheck.hostName(host);
            return name.equals("localhost") || "127.0.0.1".equals(HostCheck.literalIp(name))
                    || "0:0:0:0:0:0:0:1".equals(HostCheck.literalIp(name));
        }
        if (HostCheck.allowed(host, configured)) return true;
        // INFO: what a request did, not what is wrong with the panel. The update program goes back at every WARNING of a
        // start, and a scanner's request in those seconds is no reason to (31/12/2026; DaemoxCP Web does so since 23/12).
        SSLMailServer.LOGGER.info(HostCheck.why(host, configured));
        return false;
    }

    /** 421: this server is not the one for the requested name. No details to the requester. */
    void sendMisdirected(HttpExchange exchange) throws IOException {
        byte[] body = "Misdirected request: this server does not answer to this name.\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=UTF-8");
        exchange.sendResponseHeaders(421, body.length);
        try (java.io.OutputStream os = exchange.getResponseBody()) { os.write(body); }
        exchange.close();
    }

    /**
     * An address a ban keeps out gets nothing from the panel, sign-in pages included (BannedVisitors): behind
     * Cloudflare's proxy pf only sees Cloudflare's addresses, so its block never stopped the visitor. A 403 that says
     * why and how an administrator lifts it, in the request's language.
     */
    void sendBanned(HttpExchange exchange, String address) throws IOException {
        String text = I18n.tr("server.banned", java.util.Map.of("ip", address));
        boolean api = exchange.getRequestURI().getPath().startsWith("/api") || "POST".equals(exchange.getRequestMethod());
        byte[] body = (api ? new JSONObject().put("success", false).put("error", text).put("message", text).toString()
                : "<!doctype html><html lang=\"" + I18n.current() + "\"><meta charset=\"utf-8\"><meta name=\"viewport\""
                        + " content=\"width=device-width, initial-scale=1\"><title>403</title><p>" + I18n.escapeHtml(text) + "</p></html>")
                .getBytes(StandardCharsets.UTF_8);
        server.addSecurityHeaders(exchange);
        exchange.getResponseHeaders().set("Content-Type", api ? "application/json; charset=UTF-8" : "text/html; charset=UTF-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(403, body.length);
        try (java.io.OutputStream os = exchange.getResponseBody()) { os.write(body); }
    }

    /**
     * The CSRF token for every request that changes something, in a single place instead of handler by
     * handler: twenty-five authenticated routes accepted POSTs without asking for it. The pages
     * send it in the X-CSRF-Token header (the script in getHead adds it to every fetch); a
     * JSON body with csrf_token works as well, and the body read to look at it is put back in its
     * place for the handler. Without a valid session the request is let through: the handler answers,
     * with its 401.
     */
    boolean csrfAllowed(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        if ("GET".equals(method) || "HEAD".equals(method) || "OPTIONS".equals(method)) return true;
        Optional<WebSessions.Current> session = server.currentSession(exchange);
        if (session.isEmpty()) return true;
        String expected = WebSessions.csrfToken(session.get().token());
        if (expected == null) return false;
        String header = exchange.getRequestHeaders().getFirst("X-CSRF-Token");
        if (header != null) return SecurityUtils.validateCsrfToken(expected, header);
        String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) return false;
        exchange.setStreams(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)), null);
        try {
            JSONObject json = body.isBlank() ? new JSONObject() : new JSONObject(body);
            return SecurityUtils.validateCsrfToken(expected, json.optString("csrf_token", ""));
        } catch (org.json.JSONException e) {
            return false;
        }
    }
}
