package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.logging.Level;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AuthStore;
import org.json.JSONObject;

/**
 * The forwarding between the panel's two parts: the web part sends a request that needs root (an API call, the
 * sign-in, the webmail's password) over the root channel, and the root part serves it as if it had come to it, with
 * the session the web part checked; the operations the root part runs by name; the session key it hands out.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4l). Made with it, which it holds in server; it holds
 * this in partsRelay.
 */
public final class PartsRelay {

    private final SSLMailServer server;

    PartsRelay(SSLMailServer server) {
        this.server = server;
    }

    /** How large a login request can be (like AuthHandlers). */
    private static final int SIGN_IN_MAX_BODY = 32 * 1024;

    // /apple-profile (the download) has been gone since 2026-11-23: the profile is signed with the key of the
    // mail certificate, which only root can read (AppleProfile.sign). The status and the preview
    // (/api/apple-profile) stay here.

    /**
     * The operations that the web part asks the root part for by name, without parameters, instead of passing
     * it a request: the name, who can ask for it (one of the permissions), what it does. The root part rereads
     * the session and the role from the database, as for forwarded requests.
     */
    private record RootOperation(java.util.Set<String> anyOf,
                                 java.util.function.BiConsumer<WebSessions.Current, RootChannel.Request> work) {}

    private Map<String, RootOperation> rootOperations() {
        return Map.of(
                // The mail folders of the mailboxes (from the names in MySQL, rechecked by SafeNames) and the reload
                // of Postfix and Dovecot, after adding or removing a domain or a mailbox.
                "mail-folders", new RootOperation(java.util.Set.of(SSLMailServer.DOMAINS, SSLMailServer.MAILBOXES), (s, r) -> server.services.regenerateMailConfigs()),
                // Logout: the session of whoever asks for it, and no other. Sessions are removed only by the root
                // part (A).
                "logout", new RootOperation(java.util.Set.of(SSLMailServer.ACCOUNT), (s, r) -> {
                    Main.sessions.revokeById(s.id(), s.admin().id());
                    server.audit.logAudit("LOGOUT", r.clientIp(), "user=" + s.admin().username());
                }));
    }

    // ============== THE SEPARATED PANEL: FORWARDING ==============

    /**
     * The root part: a request that the web part passed to it on the socket (RootChannel). Only an API of
     * a logged-in user is accepted, and not one of those that stay in the web part. The logged-in user is
     * reread from the database: the session must still exist and belong to that administrator, and role,
     * permissions and recent confirmation are those in the database, not those the web part claims. Then
     * the same permission check as for every request (accessAllowed) and the same handler as today.
     */
    public void serveForwarded(RootChannel.Request r, ForwardedExchange exchange) throws IOException {
        if (r.route().startsWith("/op/")) {
            serveOperation(r, exchange);
            return;
        }
        if (r.route().equals("/api/login")) {
            serveSignIn(r, exchange);
            return;
        }
        if (SSLMailServer.WEBMAIL_ROUTES.contains(r.route())) {
            serveWebmail(r, exchange);
            return;
        }
        Access access = server.routes.get(r.route());
        HttpHandler handler = server.handlers.get(r.route());
        I18n.setCurrent(I18n.LANGUAGES.contains(r.lang()) ? r.lang() : I18n.FALLBACK_LANGUAGE);
        try {
            if (server.mode != SSLMailServer.Mode.ROOT_PART || access == null || handler == null || access.kind() != Access.Kind.API
                    || SSLMailServer.WEB_LOCAL_API.contains(r.route()) || !r.route().equals(r.path())) {
                SSLMailServer.LOGGER.warning("Root part: forwarded request refused (route " + r.route() + ", path " + r.path() + ")");
                server.audit.logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " path=" + r.path());
                server.sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                return;
            }
            // The closed list (RootGate): the route's method, the shape of each value, the strict one for
            // parameters that end up in commands and configurations. The reason goes in the log, never the value.
            String refused = RootGate.check(r);
            if (refused != null) {
                SSLMailServer.LOGGER.warning("Root part: forwarded request refused: " + refused);
                server.audit.logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " " + refused);
                server.sendJsonError(exchange, 400, I18n.tr("server.rootPart.refused"));
                return;
            }
            Optional<WebSessions.Current> session = Main.sessions.forwarded(r.sessionId(), r.adminId());
            if (session.isEmpty() && WebSessions.lastCheckFailed()) {
                server.databaseUnavailable(exchange, false);
                return;
            }
            if (session.isEmpty()) {
                if (!WebSessions.lastCheckFailed()) exchange.getResponseHeaders().set(SSLMailServer.SESSION_ENDED_HEADER, "ended");
                server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
                return;
            }
            // As on the port (HeadExchange): the handler serves a HEAD like a GET, and the body is discarded.
            // The web part already passes them as GET; a HEAD arrives here only if someone writes it on the
            // socket.
            HttpExchange ex = "HEAD".equals(r.method()) ? new HeadExchange(exchange) : exchange;
            SSLMailServer.CURRENT_SESSION.set(new Object[]{ex, session});
            if (!server.filters.accessAllowed(ex, access)) return;
            if (server.filters.restartLocked(ex, access, r.route())) return;
            if (server.filters.confirmationMissing(ex, access)) return;
            handler.handle(ex);
            // What a page has just written is the panel's, not somebody's by hand.
            if (access.changes(ex.getRequestMethod(), ex.getAttribute(RequestFilters.ACTION_ATTRIBUTE) instanceof String a ? a : null))
                org.daemoxcp.mail.system.HandPlaces.soon();
        } finally {
            I18n.clearCurrent();
            SSLMailServer.forgetCurrentSession();
        }
    }

    /**
     * The root part: the login (POST /api/login), which the web part passes to it without an administrator
     * (A). The web part has already checked Host and the CSRF token of the login page, which is bound to its
     * cookie __Host-DaemoxCPMailPre: that cookie does not arrive here. The rest is decided by the root part:
     * passkeys and codes with the challenges in its memory, the session in the database, the cookie in the
     * response, which the web part lets through only from here.
     */
    private void serveSignIn(RootChannel.Request r, ForwardedExchange exchange) throws IOException {
        I18n.setCurrent(I18n.LANGUAGES.contains(r.lang()) ? r.lang() : I18n.FALLBACK_LANGUAGE);
        try {
            if (server.mode != SSLMailServer.Mode.ROOT_PART || !r.route().equals(r.path()) || r.query() != null || r.adminId() != 0 || r.sessionId() != 0) {
                SSLMailServer.LOGGER.warning("Root part: sign-in request refused (" + r.method() + " " + r.path() + ")");
                server.audit.logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " path=" + r.path());
                server.sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                return;
            }
            String refused = RootGate.check(r);
            if (refused != null) {
                SSLMailServer.LOGGER.warning("Root part: sign-in request refused: " + refused);
                server.audit.logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " " + refused);
                server.sendJsonError(exchange, 400, I18n.tr("server.rootPart.refused"));
                return;
            }
            server.auth.handleLogin(exchange, false);
        } finally {
            I18n.clearCurrent();
            SSLMailServer.forgetCurrentSession();
        }
    }

    /**
     * The root part: one of the two webmail routes (password change, copy into the vault), which the web
     * part passes to it without an administrator after checking that the caller is the webmail on the same
     * machine. The root part does not see that check and does not need it: it changes or copies a password
     * only if the current one matches the hash (bcrypt), with its own attempt limit per mailbox. Whoever had
     * taken over the web part gets no more than someone who already knows the mailbox's password.
     */
    private void serveWebmail(RootChannel.Request r, ForwardedExchange exchange) throws IOException {
        I18n.setCurrent(I18n.LANGUAGES.contains(r.lang()) ? r.lang() : I18n.FALLBACK_LANGUAGE);
        try {
            if (server.mode != SSLMailServer.Mode.ROOT_PART || !r.route().equals(r.path()) || r.query() != null || r.adminId() != 0
                    || r.sessionId() != 0 || !"POST".equals(r.method())) {
                SSLMailServer.LOGGER.warning("Root part: webmail request refused (" + r.method() + " " + r.path() + ")");
                server.audit.logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " path=" + r.path());
                server.sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                return;
            }
            String refused = RootGate.check(r);
            if (refused != null) {
                SSLMailServer.LOGGER.warning("Root part: webmail request refused: " + refused);
                server.audit.logAudit("FORWARD_REFUSED", r.clientIp(), "route=" + r.route() + " " + refused);
                server.sendJsonError(exchange, 400, I18n.tr("server.rootPart.refused"));
                return;
            }
            if (r.route().equals(org.daemoxcp.mail.integration.WebmailPasswordConfig.PATH)) server.webmail.handlePasswordChange(exchange, false);
            else if (r.route().equals(org.daemoxcp.mail.integration.WebmailPasswordConfig.CLEANUP_PATH)) server.webmail.handleCleanup(exchange, false);
            else server.webmail.handleVaultCopy(exchange, false);
        } finally {
            I18n.clearCurrent();
            SSLMailServer.forgetCurrentSession();
        }
    }

    /**
     * The root part: a closed operation (rootOperations) requested by the web part. POST only, no body,
     * the path equal to the name; the session must still exist, and the role from the database must have
     * one of the operation's permissions. Without a session there is only session-key: the session key of
     * this boot, which the web part asks for at startup (only the web part's user gets into the socket,
     * SO_PEERCRED).
     */
    private void serveOperation(RootChannel.Request r, ForwardedExchange exchange) throws IOException {
        I18n.setCurrent(I18n.LANGUAGES.contains(r.lang()) ? r.lang() : I18n.FALLBACK_LANGUAGE);
        try {
            if (r.route().equals("/op/session-key")) {
                if (server.mode != SSLMailServer.Mode.ROOT_PART || !"POST".equals(r.method()) || !r.route().equals(r.path())
                        || r.body().length > 0 || r.query() != null || r.adminId() != 0 || r.sessionId() != 0) {
                    server.sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                    return;
                }
                byte[] key = WebSessions.runKeyForWebPart();
                server.sendJsonResponse(exchange, new JSONObject().put("success", true).put("key", Base64.getEncoder().encodeToString(key)));
                java.util.Arrays.fill(key, (byte) 0);
                return;
            }
            if (r.route().equals("/op/restart-state")) {
                // The web part cannot see the root's processes (see_other_uids=0): it asks here, for its routes.
                // A valid session is enough: it is the same fact that the banner shows to whoever can see the
                // system.
                if (server.mode != SSLMailServer.Mode.ROOT_PART || !"POST".equals(r.method()) || !r.route().equals(r.path())
                        || r.body().length > 0 || r.query() != null) {
                    server.sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                    return;
                }
                if (Main.sessions.forwarded(r.sessionId(), r.adminId()).isEmpty()) {
                    server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
                    return;
                }
                org.daemoxcp.mail.system.RestartLock.State st = org.daemoxcp.mail.system.RestartLock.current();
                server.sendJsonResponse(exchange, new JSONObject().put("success", st.known())
                        .put("scheduled", st.scheduled()).put("at", st.at()));
                return;
            }
            RootOperation op = rootOperations().get(r.route().substring("/op/".length()));
            if (server.mode != SSLMailServer.Mode.ROOT_PART || op == null || !"POST".equals(r.method()) || !r.route().equals(r.path())
                    || r.body().length > 0 || r.query() != null) {
                SSLMailServer.LOGGER.warning("Root part: operation refused (" + r.method() + " " + r.route() + ")");
                server.audit.logAudit("FORWARD_REFUSED", r.clientIp(), "operation=" + r.route());
                server.sendJsonError(exchange, 404, I18n.tr("server.access.forbidden"));
                return;
            }
            Optional<WebSessions.Current> session = Main.sessions.forwarded(r.sessionId(), r.adminId());
            if (session.isEmpty()) {
                server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
                return;
            }
            SSLMailServer.CURRENT_SESSION.set(new Object[]{exchange, session});   // who, in the log's lines
            if (op.anyOf().stream().noneMatch(p -> AuthStore.may(session.get().admin(), p))) {
                server.audit.logAudit("PERMISSION_DENIED", r.clientIp(), "user=" + session.get().admin().username() + " operation=" + r.route());
                server.sendJsonError(exchange, 403, I18n.tr("server.access.forbidden"));
                return;
            }
            op.work().accept(session.get(), r);
            server.sendJsonResponse(exchange, new JSONObject().put("success", true));
        } finally {
            I18n.clearCurrent();
            SSLMailServer.forgetCurrentSession();
        }
    }

    /**
     * The web part asks the root part for a closed operation, on behalf of whoever made the current request
     * (the thread's session). If the root part does not answer, the log says so: the change in MySQL is
     * there anyway, and Dovecot creates the folders at the first login.
     */
    @SuppressWarnings("unchecked")
    void askRoot(String operation) {
        Object[] cached = SSLMailServer.CURRENT_SESSION.get();
        Optional<WebSessions.Current> s = cached == null ? Optional.empty() : (Optional<WebSessions.Current>) cached[1];
        if (s.isEmpty()) {
            SSLMailServer.LOGGER.warning("Web part: root operation " + operation + " asked outside a signed-in request: not sent");
            return;
        }
        HttpExchange ex = (HttpExchange) cached[0];
        String route = "/op/" + operation;
        RootChannel.Request req = new RootChannel.Request(route, "POST", route, null, Map.of(), server.getClientIp(ex), I18n.current(),
                s.get().admin().id(), s.get().id(), null);
        try (RootChannel.Exchange answer = RootChannel.send(org.daemoxcp.mail.system.PanelSeparation.socket(), req)) {
            String body = new String(answer.body().readAllBytes(), StandardCharsets.UTF_8);
            if (answer.head().status() != 200)
                SSLMailServer.LOGGER.warning("Web part: the root part refused " + operation + " (" + answer.head().status() + " " + body + ")");
        } catch (IOException e) {
            SSLMailServer.LOGGER.warning("Web part: the root part did not do " + operation + ": " + e.getMessage());
        }
    }

    /**
     * The web part: an API of a logged-in user, which has already passed Host, language, permission and
     * CSRF, goes to the root part with who asked for it (administrator and session id), the IP and the
     * language. Never the cookies nor the token: see RootChannel. The response comes back as it is,
     * without Set-Cookie.
     */
    void forwardToRoot(HttpExchange exchange, String route) throws IOException {
        try {
            Optional<WebSessions.Current> session = server.currentSession(exchange);
            if (session.isEmpty()) {
                server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
                return;
            }
            byte[] body = RootChannel.readBody(exchange.getRequestBody());
            if (body == null) {
                server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            relay(exchange, route, session.get().admin().id(), session.get().id(), body, false);
        } catch (IOException e) {
            if (exchange.getResponseCode() == -1) {
                try { server.sendJsonError(exchange, 502, I18n.tr("server.rootPart.unavailable")); } catch (IOException ignored) { }
            }
            SSLMailServer.LOGGER.log(Level.FINE, "Web part: forwarding " + route + " failed", e);
        } finally {
            exchange.close();
        }
    }

    /**
     * The web part: one of the two webmail routes. Here only what the root part cannot see, i.e. that the
     * caller is the webmail on the same machine (loopback without a proxy, with its key), and a POST;
     * otherwise 404 or 405 as today, without bothering the root part. Then the request goes to the root
     * part without an administrator.
     */
    void forwardWebmail(HttpExchange exchange, String route) throws IOException {
        try {
            if (WebmailPasswordHandler.callerRefused(exchange)) return;
            byte[] body = RootChannel.readBody(exchange.getRequestBody());
            if (body == null || body.length > WebmailPasswordHandler.maxBody()) {
                server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
                return;
            }
            relay(exchange, route, 0, 0, body, false);
        } catch (IOException e) {
            if (exchange.getResponseCode() == -1) {
                try { server.sendJsonError(exchange, 502, I18n.tr("server.rootPart.unavailable")); } catch (IOException ignored) { }
            }
            SSLMailServer.LOGGER.log(Level.FINE, "Web part: forwarding " + route + " failed", e);
        } finally {
            exchange.close();
        }
    }

    /**
     * The web part: the login (POST /api/login) is decided by the root part (A). Here only what the root
     * part cannot see: the CSRF token of the login page, bound to this browser's __Host-DaemoxCPMailPre
     * cookie. Then the request goes to the root part without an administrator, and from its response only
     * one cookie passes, the one of the session that the root part created.
     */
    void forwardSignIn(HttpExchange exchange) throws IOException {
        try {
            server.addSecurityHeaders(exchange);
            if (!"POST".equals(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set("Allow", "POST");
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
            byte[] body = RootChannel.readBody(exchange.getRequestBody());
            if (body == null || body.length > SIGN_IN_MAX_BODY) {
                server.sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                return;
            }
            JSONObject req;
            try {
                req = new JSONObject(new String(body, StandardCharsets.UTF_8));
            } catch (org.json.JSONException e) {
                server.sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                return;
            }
            if (!WebSessions.validPreLoginCsrf(SSLMailServer.cookieValue(exchange, WebSessions.PRE_COOKIE), req.optString("csrf_token", ""))) {
                server.audit.logAudit("CSRF_FAILURE", server.getClientIp(exchange), "login page token");
                server.sendJsonError(exchange, 403, I18n.tr("server.csrfInvalid"));
                return;
            }
            relay(exchange, "/api/login", 0, 0, body, true);
            SSLMailServer.forgetCurrentSession();
        } catch (IOException e) {
            if (exchange.getResponseCode() == -1) {
                try { server.sendJsonError(exchange, 502, I18n.tr("server.rootPart.unavailable")); } catch (IOException ignored) { }
            }
            SSLMailServer.LOGGER.log(Level.FINE, "Web part: forwarding the sign-in failed", e);
        } finally {
            exchange.close();
        }
    }

    /**
     * The request to the root part and its response to the browser. No Set-Cookie passes from the root
     * part, except, if sessionCookie, the session's one (the login).
     */
    private void relay(HttpExchange exchange, String route, long adminId, long sessionId, byte[] body,
                       boolean sessionCookie) throws IOException {
        Map<String, String> headers = new java.util.LinkedHashMap<>();
        for (String h : RootChannel.HEADERS) {
            String v = exchange.getRequestHeaders().getFirst(h);
            if (v == null) continue;
            if (v.length() > 512) v = v.substring(0, 512);
            // A value outside printable ASCII would be refused by the root part: it is not sent, and that is it.
            if (v.matches("[\\x20-\\x7E]*")) headers.put(h, v);
        }
        java.net.URI uri = exchange.getRequestURI();
        RootChannel.Request request = new RootChannel.Request(route, exchange.getRequestMethod(), uri.getRawPath(),
                uri.getRawQuery(), headers, server.getClientIp(exchange), I18n.current(), adminId, sessionId, body);
        RootChannel.Exchange answer;
        try {
            answer = RootChannel.send(org.daemoxcp.mail.system.PanelSeparation.socket(), request);
        } catch (IOException e) {
            SSLMailServer.LOGGER.warning("Web part: the root part does not answer on " + org.daemoxcp.mail.system.PanelSeparation.socket()
                    + ": " + e.getMessage());
            server.sendJsonError(exchange, 503, I18n.tr("server.rootPart.unavailable"));
            return;
        }
        try (answer) {
            // The root part's headers replace those with the same name that the web part may have already set
            // (the root part sets the security headers too): no duplicates.
            Headers out = exchange.getResponseHeaders();
            Set<String> fromRoot = new HashSet<>();
            for (String[] kv : answer.head().headers()) {
                String k = kv[0].toLowerCase(java.util.Locale.ROOT);
                if (ForwardedExchange.HOP_BY_HOP.contains(k)) continue;
                if (k.equals("set-cookie") && !(sessionCookie && kv[1].startsWith(WebSessions.COOKIE + "="))) {
                    SSLMailServer.LOGGER.warning("Web part: a Set-Cookie from the root part on " + route + " was dropped");
                    continue;
                }
                if (fromRoot.add(k)) out.set(kv[0], kv[1]);
                else out.add(kv[0], kv[1]);
            }
            long length = answer.head().length();
            exchange.sendResponseHeaders(answer.head().status(), length);
            if (length == -1) return;
            try (OutputStream os = exchange.getResponseBody()) {
                if (length > 0) {
                    long copied = answer.body().transferTo(os);
                    if (copied != length) SSLMailServer.LOGGER.warning("Web part: " + route + " answered " + copied + " bytes of " + length);
                } else {
                    answer.body().transferTo(os);
                }
            }
        }
    }

    /**
     * The web part, at startup: the session key of this boot of the root part (A). It tries for a while,
     * because the root part opens the socket before starting the web part but may still be busy. Null if it
     * does not answer: then the web part does not start (daemon restarts it).
     */
    public static byte[] sessionKeyFromRoot(long waitMs) {
        long until = System.currentTimeMillis() + waitMs;
        String last = "";
        while (true) {
            RootChannel.Request req = new RootChannel.Request("/op/session-key", "POST", "/op/session-key", null, Map.of(),
                    "127.0.0.1", "en", 0, 0, null);
            try (RootChannel.Exchange answer = RootChannel.send(org.daemoxcp.mail.system.PanelSeparation.socket(), req)) {
                String body = new String(answer.body().readAllBytes(), StandardCharsets.UTF_8);
                if (answer.head().status() == 200) {
                    byte[] key = Base64.getDecoder().decode(new JSONObject(body).getString("key"));
                    if (key.length == 32) return key;
                }
                last = "status " + answer.head().status();
            } catch (Exception e) {
                last = e.getMessage();
            }
            if (System.currentTimeMillis() > until) {
                SSLMailServer.LOGGER.warning("Web part: no session key from the root part (" + last + ")");
                return null;
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
    }
}
