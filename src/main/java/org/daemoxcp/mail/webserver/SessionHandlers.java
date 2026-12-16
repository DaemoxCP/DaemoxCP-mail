package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.util.logging.Level;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONObject;

/**
 * The routes of the session itself: the language it reads the panel in, staying signed in, and signing out.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4r). Made with it, which it holds in server; it holds
 * this in sessionHandlers.
 */
final class SessionHandlers {

    private final SSLMailServer server;

    SessionHandlers(SSLMailServer server) {
        this.server = server;
    }

    /**
     * POST /api/language: changes the language. For a logged-in user it is saved in the account (it
     * follows them on every browser) and in the cookie; on the login and installation pages only in the
     * cookie. Always with the CSRF token: the session's one, or before login the page's one.
     */
    void handleApiLanguage(HttpExchange exchange) throws IOException {
        try {
            if (!"POST".equals(exchange.getRequestMethod())) {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
            String body = server.readRequestBodyWithLimit(exchange);
            if (body == null) {
                server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            JSONObject request;
            try {
                request = new JSONObject(body);
            } catch (Exception e) {
                server.sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                return;
            }
            String lang = request.optString("language", "");
            if (!I18n.LANGUAGES.contains(lang)) {
                server.sendJsonError(exchange, 400, I18n.tr("server.unknownLanguage"));
                return;
            }
            if (server.isAuthenticated(exchange)) {
                if (!server.validateCsrfForRequest(exchange, request)) {
                    server.sendCsrfError(exchange);
                    return;
                }
                Main.mailDatabase.setAdminLanguage(server.getSessionUsername(exchange), lang);
            } else if (!WebSessions.validPreLoginCsrf(SSLMailServer.cookieValue(exchange, WebSessions.PRE_COOKIE), request.optString("csrf_token", ""))) {
                server.sendCsrfError(exchange);
                return;
            }
            exchange.getResponseHeaders().add("Set-Cookie", I18n.cookieHeader(lang));
            server.sendJsonResponse(exchange, new JSONObject().put("success", true).put("language", lang));
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.SEVERE, "Error in handleApiLanguage", e);
            server.sendJsonError(exchange, 500, I18n.tr("server.internalError"));
        }
    }

    /**
     * "Stay signed in" (panel-session.js): a request of the administrator's and nothing else. The filters have
     * already found the session and moved its last activity (currentSession), as for every request that is not a
     * page's own refresh; here there is nothing left to do but say so.
     */
    void handleSessionStay(HttpExchange exchange) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        server.sendJsonResponse(exchange, new JSONObject().put("success", true));
    }

    /** POST /api/logout: closes the session, in the database too, and removes the cookie. */
    void handleLogout(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
            return;
        }
        server.currentSession(exchange).ifPresent(s -> {
            // With the separated panel the session is removed by the root part, which alone writes sessions (A);
            // the cookie is removed below anyway, even if the root part does not answer.
            if (server.mode == SSLMailServer.Mode.WEB_PART) {
                server.partsRelay.askRoot("logout");
                return;
            }
            Main.sessions.revoke(s.token());
            server.audit.logAudit("LOGOUT", server.getClientIp(exchange), "user=" + s.admin().username());
        });
        SSLMailServer.forgetCurrentSession();
        exchange.getResponseHeaders().add("Set-Cookie", WebSessions.clearCookieHeader());
        // r14: on logout the browser also forgets the cache and data of the panel's pages. Not
        // "cookies": it would apply to the whole domain, the webmail on neighbouring names included.
        exchange.getResponseHeaders().add("Clear-Site-Data", "\"cache\", \"storage\"");
        // Cookies with the earlier names (before __Host-, then the panel's old name), if a browser still has
        // them: the names are in the data file, section "sessionCookies"
        for (String[] old : org.daemoxcp.mail.system.LegacyNames.pairs("sessionCookies"))
            exchange.getResponseHeaders().add("Set-Cookie", old[0] + "=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
        server.sendJsonResponse(exchange, new JSONObject().put("success", true));
    }
}
