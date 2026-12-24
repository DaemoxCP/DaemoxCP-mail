package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.HttpExchange;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.PemTls;
import org.daemoxcp.mail.system.OutsideCheck;
import org.daemoxcp.mail.system.ServerAddresses;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * /api/panel-door, "Who can open this panel" on the Settings page (panel-door.js). GET: the administrator's address and
 * what is needed to write the Cloudflare rule for it. POST, action "check": what a stranger gets from the panel's name
 * (OutsideCheck). Both only read, and nothing about the administrator's addresses is kept. The same in DaemoxCP Web.
 */
final class PanelDoorHandler {

    private final SSLMailServer server;

    PanelDoorHandler(SSLMailServer server) { this.server = server; }

    void handle(HttpExchange exchange) throws IOException {
        JSONObject response;
        try {
            switch (exchange.getRequestMethod()) {
                case "GET" -> response = status(server.getClientIp(exchange));
                case "POST" -> {
                    JSONObject req = new JSONObject(server.readRequestBodyWithLimit(exchange));
                    response = "check".equals(req.optString("action")) ? check()
                            : new JSONObject().put("success", false).put("error", I18n.tr("server.hostname.badAction"));
                }
                default -> {
                    exchange.getResponseHeaders().set("Allow", "GET, POST");
                    server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                    return;
                }
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("[PanelDoor] request failed: " + e.getMessage());
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.requestFailed"));
        }
        server.sendJsonResponse(exchange, response);
    }

    /** The panel's name and port, from its own configuration. */
    private record Panel(String name, int port, String mail, String webmail) {}

    private static Panel panel() throws java.sql.SQLException {
        try (ResultSet r = Main.dbManager.get_data_config()) {
            if (!r.next()) return new Panel("", 0, "", "");
            String port = lower(r.getString("panel_port"));
            return new Panel(lower(r.getString("panel_host")), port.matches("[0-9]{1,5}") ? Integer.parseInt(port) : 0,
                    lower(r.getString("mail_hostname")), lower(r.getString("roundcube_domain")));
        }
    }

    private static String lower(String s) {
        return s == null ? "" : s.trim().toLowerCase(Locale.ROOT);
    }

    private static JSONObject status(String administrator) throws java.sql.SQLException {
        Panel p = panel();
        ServerAddresses.State s = ServerAddresses.read();
        JSONArray own = new JSONArray();
        for (String a : s.v4().addresses()) own.put(a);
        for (String a : s.v6().addresses()) own.put(a);
        List<String> others = new ArrayList<>(List.of(p.mail(), p.webmail()));
        for (org.daemoxcp.mail.database.MailDatabase.Domain d : Main.mailDatabase.domainStore.getDomains()) others.add(lower(d.domain));
        return new JSONObject().put("success", true).put("name", p.name()).put("named", PemTls.dnsName(p.name()))
                .put("port", String.valueOf(p.port())).put("address", administrator).put("server", own)
                .put("shared", shared(p.name(), others));
    }

    private static JSONObject check() throws java.sql.SQLException {
        Panel p = panel();
        return OutsideCheck.check(p.name(), p.port()).json();
    }

    /**
     * Whether the mail, the webmail or a mail domain is in the panel's own domain: then a rule for the whole domain would
     * close the webmail too, and the guide proposes the one for the panel's name. Pure.
     */
    static boolean shared(String name, List<String> others) {
        int dot = name.indexOf('.');
        if (dot < 0) return false;
        String domain = name.substring(dot + 1);
        return others.stream().map(s -> s.toLowerCase(Locale.ROOT)).anyMatch(s -> s.equals(domain) || s.endsWith("." + domain));
    }
}
