package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.logging.Level;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.content.Layout;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AuthStore;

/**
 * The panel's pages and files: the sign-in and first-setup pages, each page behind its permission with the viewer's
 * language and theme written in, the assets and translations the pages load, and the page for a path that is none.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4l). Made with it, which it holds in server; it holds
 * this in pages.
 */
final class PageServing {

    private final SSLMailServer server;

    PageServing(SSLMailServer server) {
        this.server = server;
    }

    /**
     * The CSRF token of the pages before login (login, installation): the HMAC of the cookie
     * __Host-DaemoxCPMailPre, which is created here if missing. Nothing on the server: before, every
     * visit to the login page opened a session in memory.
     */
    private String preLoginToken(HttpExchange exchange) {
        String current = SSLMailServer.cookieValue(exchange, WebSessions.PRE_COOKIE);
        String value = WebSessions.preLoginCookieValue(current);
        if (!value.equals(current)) exchange.getResponseHeaders().add("Set-Cookie", WebSessions.preCookieHeader(value));
        return WebSessions.preLoginCsrf(value);
    }

    // ============== PAGE HANDLERS ==============

    /**
     * What to show when MySQL does not answer: the panel cannot read domains, mailboxes and
     * administrators. It says what is happening and how to fix it, in the requester's language.
     */
    private void pageUnavailable(HttpExchange exchange) throws IOException {
        String lang = I18n.current();
        String html = "<!doctype html><html lang=\"" + lang + "\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + I18n.escapeHtml(I18n.tr("server.unavailable.title")) + "</title>"
                + org.daemoxcp.mail.content.PanelContent.UNAVAILABLE_STYLE
                + "</head><body><main class=\"c\">"
                + "<h1>" + I18n.escapeHtml(I18n.tr("server.unavailable.title")) + "</h1>"
                + "<p>" + I18n.escapeHtml(I18n.tr("server.unavailable.mysql")) + "</p>"
                + "<p>" + I18n.escapeHtml(I18n.tr("server.unavailable.mysqlFix")) + "</p>"
                + "</main></body></html>";
        byte[] data = html.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        server.addSecurityHeaders(exchange);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        exchange.getResponseHeaders().set("Content-Language", lang);
        exchange.sendResponseHeaders(503, data.length);
        try (java.io.OutputStream os = exchange.getResponseBody()) { os.write(data); }
        exchange.close();
    }

    /**
     * Where the front door leads: MySQL down -> the page that says so; no administrator
     * -> /setup, which explains how to create one from the console. True if the response has already
     * been sent.
     */
    private boolean notReady(HttpExchange exchange) throws IOException {
        Main.refreshSetupState();
        if (!Main.mysqlAvailable) {
            pageUnavailable(exchange);
            return true;
        }
        if (Main.setupRequired) {
            server.redirect(exchange, "/setup");
            return true;
        }
        return false;
    }

    void handleRoot(HttpExchange exchange) throws IOException {
        try {
            if (notReady(exchange)) return;
            server.redirect(exchange, server.isAuthenticated(exchange) ? "/home" : "/index");
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.SEVERE, "Error in handleRoot", e);
            server.redirect(exchange, "/index");
        }
    }

    void handleIndex(HttpExchange exchange) throws IOException {
        try {
            if (notReady(exchange)) return;
            if (server.isAuthenticated(exchange)) {
                server.redirect(exchange, "/home");
                return;
            }
            sendHtml(exchange, renderPage(exchange, readHtmlFile("index.html"), preLoginToken(exchange)));
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.SEVERE, "Error in handleIndex", e);
            server.sendJsonError(exchange, 500, I18n.tr("server.requestFailed"));
        }
    }

    /**
     * /setup: the panel has no administrator yet. It is not created from here (whoever arrived
     * first would become administrator): the page shows the command to run on the server,
     * --create-admin. With an administrator already present it goes to the login.
     */
    void handleSetup(HttpExchange exchange) throws IOException {
        Main.refreshSetupState();
        if (!Main.mysqlAvailable) {
            pageUnavailable(exchange);
            return;
        }
        if (!Main.setupRequired) {
            server.redirect(exchange, "/index");
            return;
        }
        // The page token is only needed for the language switch.
        sendHtml(exchange, renderPage(exchange, readHtmlFile("setup.html"), preLoginToken(exchange)));
    }

    void handleProtectedPage(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            if (!server.isAuthenticated(exchange)) {
                server.redirect(exchange, "/index");
                return;
            }
            // The page is one of the routes declared as pages, never a name taken from the request: the server hands
            // "/home/../../x" to the route "/home" (the longest prefix), and before the path's own text became the file
            // name, ".." included, so any .html file the panel could read was shown to a signed-in administrator.
            Access route = server.routes.get(path);
            if (!path.equals("/") && (route == null || route.kind() != Access.Kind.PAGE)) {
                server.sendHtml(exchange, 404, pageNotFound());
                return;
            }
            String pageName = path.equals("/") ? "home" : path.substring(1);
            String csrfToken = server.getCsrfToken(exchange);

            String html = readHtmlFile(pageName + ".html");
            // The theme chosen by the admin, inside the page: the <head> applies it before the first
            // paint, instead of finding it out later with /api/theme (that was the white flash).
            html = withTheme(exchange, html);
            // Replace system info placeholders
            html = html.replace("{{PANEL_VERSION}}", I18n.escapeHtml(org.daemoxcp.mail.system.PanelInfo.build().version()));
            html = html.replace("{{JAVA_VERSION}}", "Java " + System.getProperty("java.version") + " (OpenJDK)");
            html = html.replace("{{PLATFORM}}", System.getProperty("os.name") + " " + System.getProperty("os.version"));
            html = html.replace("{{DATABASE}}", Main.mysqlAvailable ? "MySQL" : I18n.tr("server.notConnected"));
            // The mail server's name (configured at installation) and the webmail's domain,
            // escaped: they end up in the page's text and inside script strings.
            String notConfigured = I18n.tr("server.notConfigured");
            String mailHostname = Main.dbManager != null ? Main.dbManager.getMailHostname() : null;
            html = html.replace("{{MAIL_HOSTNAME}}", I18n.escapeHtml(mailHostname != null && !mailHostname.isEmpty() ? mailHostname : notConfigured));
            // The Home's second line, as in DaemoxCP Web: the server's name, when it has one, the system, the panel's version. No command.
            String system = (System.getProperty("os.name", "") + " " + System.getProperty("os.version", "")).trim()
                    + " \u00b7 " + org.daemoxcp.mail.system.PanelInfo.named();
            html = html.replace("{{SERVER_LINE}}", I18n.escapeHtml(mailHostname != null && !mailHostname.isEmpty()
                    ? mailHostname + " \u00b7 " + system : system));
            String rcDomain = Main.dbManager != null ? Main.dbManager.getRoundcubeDomain() : "";
            html = html.replace("{{ROUNDCUBE_DOMAIN}}", I18n.escapeHtml(rcDomain != null && !rcDomain.isEmpty() ? rcDomain : notConfigured));
            sendHtml(exchange, renderPage(exchange, html, csrfToken));
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.SEVERE, "Error in handleProtectedPage", e);
            server.sendJsonError(exchange, 500, I18n.tr("server.internalError"));
        }
    }

    /**
     * The theme chosen by the admin, inside the page: the <head> applies it before the first paint,
     * instead of finding it out later with /api/theme (that was the white flash). With it, whether a readable copy of the
     * mailboxes' passwords is kept (PasswordCopies): the pages show the sentences and the buttons that are true here.
     */
    String withTheme(HttpExchange exchange, String html) {
        String theme = savedTheme(exchange);
        return html.replace("{{PASSWORD_COPIES}}", org.daemoxcp.mail.security.PasswordCopies.kept() ? "on" : "off").replace("{{THEME}}", theme).replace("{{COLOR_SCHEME}}", "auto".equals(theme) ? "light dark" : theme);
    }

    // ============== LANGUAGE ==============

    /**
     * The step common to every HTML page, on every request: the CSRF token, the frame (sidebar
     * and top bar) and the texts in the requester's language. The language: the one saved
     * in the account, then this browser's cookie, then the browser's own; for a browser that
     * asks for neither Italian nor English, English.
     */
    String renderPage(HttpExchange exchange, String html, String csrfToken) {
        String saved = savedLanguage(exchange);
        String lang = I18n.languageOf(exchange, saved);
        // The choice saved in the account also applies to the scripts' calls, which read the
        // cookie: if the cookie says otherwise (a new browser), it is aligned.
        if (saved != null && !saved.equals(I18n.fromCookie(exchange.getRequestHeaders().get("Cookie")))) {
            exchange.getResponseHeaders().add("Set-Cookie", I18n.cookieHeader(saved));
        }
        exchange.getResponseHeaders().set("Content-Language", lang);
        String page = html.replace("{{CSRF_TOKEN}}", I18n.escapeHtml(csrfToken == null ? "" : csrfToken));
        page = Layout.expand(page, lang, viewer(exchange));
        return I18n.render(page, lang);
    }

    /**
     * Who is looking at the page: name, role and permissions of the session's administrator; before login,
     * nobody.
     */
    private Layout.Viewer viewer(HttpExchange exchange) {
        return server.currentSession(exchange).map(s -> new Layout.Viewer(s.admin().username(), s.admin().role(),
                AuthStore.permissionsOf(s.admin().role()))).orElse(Layout.Viewer.NOBODY);
    }

    /** The language saved by this session's administrator, or null (before login, or never chosen). */
    private String savedLanguage(HttpExchange exchange) {
        try {
            if (Main.mailDatabase == null || !server.isAuthenticated(exchange)) return null;
            return Main.mailDatabase.getAdminLanguage(server.getSessionUsername(exchange));
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.FINE, "admin language", e);
            return null;
        }
    }

    /**
     * GET /assets/...: a script or stylesheet of a page (PageAssets). The name is the
     * fingerprint of the content, so the file never changes and is cached for a year.
     * Those of the protected pages only to logged-in users: to the others 404, as if they did not exist.
     */
    void handleAsset(HttpExchange exchange) throws IOException {
        try (exchange) {
            Path f = "GET".equals(exchange.getRequestMethod())
                    ? org.daemoxcp.mail.content.PageAssets.resolve(Paths.get(server.getJarDirectory(), "admin"),
                            exchange.getRequestURI().getPath(), server.isAuthenticated(exchange))
                    : null;
            if (f == null) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            byte[] body = Files.readAllBytes(f);
            boolean open = exchange.getRequestURI().getPath().startsWith("/" + org.daemoxcp.mail.content.PageAssets.DIR + "/"
                    + org.daemoxcp.mail.content.PageAssets.OPEN + "/");
            server.addSecurityHeaders(exchange);
            exchange.getResponseHeaders().set("Content-Type", org.daemoxcp.mail.content.PageAssets.contentType(f));
            exchange.getResponseHeaders().set("Cache-Control", (open ? "public" : "private") + ", max-age=31536000, immutable");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }

    /**
     * GET /i18n/(language).js: the scripts' dictionary, with t() and tn(). Public (it holds only the
     * interface texts, and the login page needs it too) and cacheable:
     * the address changes with the texts (?v=fingerprint).
     */
    void handleI18nScript(HttpExchange exchange) throws IOException {
        try (exchange) {
            String path = exchange.getRequestURI().getPath();
            String lang = path.startsWith("/i18n/") && path.endsWith(".js") ? path.substring(6, path.length() - 3) : "";
            if (!"GET".equals(exchange.getRequestMethod()) || !I18n.LANGUAGES.contains(lang)) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            byte[] body = I18n.script(lang).getBytes(StandardCharsets.UTF_8);
            server.addSecurityHeaders(exchange);
            exchange.getResponseHeaders().set("Content-Type", "application/javascript; charset=UTF-8");
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=31536000, immutable");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }

    private String readHtmlFile(String filename) {
        try {
            String jarDir = server.getJarDirectory();
            Path filePath = Paths.get(jarDir, "admin", filename);
            if (Files.exists(filePath)) {
                return Files.readString(filePath);
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Could not read HTML file: " + filename, e);
        }
        return pageNotFound();
    }

    /**
     * The page of a path the panel does not have: in the request's language, with a title and the way back. Until
     * 14/12/2026 a bare heading, without a language, a title or a link.
     */
    static String pageNotFound() {
        String title = I18n.escapeHtml(I18n.tr("server.pageNotFound"));
        return "<!doctype html><html lang=\"" + I18n.current() + "\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + title + "</title>" + org.daemoxcp.mail.content.PanelContent.UNAVAILABLE_STYLE
                + "</head><body><main class=\"c\"><h1>" + title + "</h1>"
                + "<p><a href=\"/\">" + I18n.escapeHtml(I18n.tr("server.backToPanel")) + "</a></p>"
                + "</main></body></html>";
    }

    /**
     * Serves the static files from the jar's resources: Font Awesome under /fa, Bootstrap and
     * Chart.js (and the pages' icon) under /vendor.
     *
     * Before, they came from a CDN, stuck at 6.0.0-beta3, where two of the icons used did not
     * exist at all. Now they travel inside the jar: the panel no longer
     * depends on an external site, and the version is the chosen one, not the one that
     * the CDN address carries with it.
     *
     * The requested path is checked before being used: a string coming from the network
     * becomes the name of a resource to read, so "../" and strange names must not get through.
     */
    void handleStatic(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        String resource = null;
        if (path.startsWith("/fa/")) {
            String rel = path.substring(4);                        // css/... or webfonts/...
            if (rel.matches("(css|webfonts)/[A-Za-z0-9._-]{1,64}")) resource = "/fa/" + rel;
        } else if (path.startsWith("/vendor/")) {
            String rel = path.substring(8);                        // one level only, no folders
            if (rel.matches("[A-Za-z0-9._-]{1,64}")) resource = "/vendor/" + rel;
        }
        if (resource == null) {
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
            return;
        }
        String type = resource.endsWith(".css") ? "text/css; charset=UTF-8"
                    : resource.endsWith(".js") ? "application/javascript; charset=UTF-8"
                    : resource.endsWith(".woff2") ? "font/woff2"
                    : resource.endsWith(".woff") ? "font/woff"
                    : resource.endsWith(".ttf") ? "font/ttf"
                    // The pages' icon and the mark (vendor/favicon.svg, vendor/mark.svg): files of our own, without scripts.
                    : resource.endsWith(".svg") ? "image/svg+xml"
                    // The icon of a panel added to an iPhone's or iPad's home screen (vendor/apple-touch-icon.png).
                    : resource.endsWith(".png") ? "image/png"
                    : "application/octet-stream";
        byte[] data;
        try (java.io.InputStream in = SSLMailServer.class.getResourceAsStream(resource)) {
            if (in == null) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            data = in.readAllBytes();
        }
        exchange.getResponseHeaders().add("Content-Type", type);
        exchange.getResponseHeaders().add("X-Content-Type-Options", "nosniff");
        // The content changes only when the jar changes: it can be cached for a long time.
        exchange.getResponseHeaders().add("Cache-Control", "public, max-age=604800");
        exchange.sendResponseHeaders(200, data.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(data);
        }
    }

    private void sendHtml(HttpExchange exchange, String html) throws IOException {
        server.sendHtml(exchange, 200, html);
    }

    // ============== THEME API ==============

    /** The theme preference of this session's admin, to write into the page: auto, light or dark, never anything else. */
    private String savedTheme(HttpExchange exchange) {
        try {
            String theme = Main.mailDatabase != null ? Main.mailDatabase.getAdminTheme(server.getSessionUsername(exchange)) : null;
            return "light".equals(theme) || "dark".equals(theme) ? theme : "auto";
        } catch (Exception e) {
            return "auto";
        }
    }
}
