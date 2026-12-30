package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AcmeManager;
import org.daemoxcp.mail.security.AuthStore;
import org.daemoxcp.mail.security.DnsRecordsGenerator;
import org.daemoxcp.mail.util.ErrorText;
import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.WholeFile;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The server's settings: its name, POP3, the address family, the server's addresses and their guide, the SSH keys.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in settingsHandlers.
 */
final class SettingsHandlers {

    private final SSLMailServer server;

    SettingsHandlers(SSLMailServer server) {
        this.server = server;
    }


    /** The administrator has looked at the provider's firewall and lets IPv6 in (UTC instant), empty if not. */
    private static final String ADDRESS_V6_FIREWALL = "address_v6_firewall_confirmed";

    /**
     * GET: whether POP3 is on. POST {"enabled": true|false}: turns it on or off (Pop3.choose), then the
     * panel's firewall rules (lists, countries), if active, are redone with the current ports. A choice that
     * cannot be applied leaves everything as it was.
     */
    void handleApiPop3(HttpExchange exchange) throws IOException {
        JSONObject response = new JSONObject();
        try {
            String method = exchange.getRequestMethod();
            if ("GET".equals(method)) {
                org.daemoxcp.mail.system.HandPlaces.follow("pop3");
                response.put("success", true).put("enabled", org.daemoxcp.mail.system.Pop3.wanted());
            } else if ("POST".equals(method)) {
                JSONObject req = new JSONObject(server.readRequestBodyWithLimit(exchange));
                if (!(req.opt("enabled") instanceof Boolean on)) {
                    server.sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                    return;
                }
                String problem = org.daemoxcp.mail.system.Pop3.choose(on);
                if (problem == null) {
                    if (server.firewallManager != null) {
                        org.daemoxcp.mail.security.PfFirewallManager.FirewallState fw = server.firewallManager.getState();
                        if (fw.enabled && fw.mode != org.daemoxcp.mail.security.PfFirewallManager.Mode.DISABLED) server.firewallManager.applyConfiguration();
                    }
                    server.audit.logAudit(on ? "POP3_ENABLED" : "POP3_DISABLED", server.getClientIp(exchange), "");
                    response.put("success", true).put("enabled", on);
                } else {
                    SSLMailServer.LOGGER.warning("[Pop3] the administrator's choice was not applied: " + problem);
                    server.audit.logAudit("POP3_CHANGE_FAILED", server.getClientIp(exchange), on ? "on" : "off");
                    response.put("success", false).put("enabled", org.daemoxcp.mail.system.Pop3.wanted())
                            .put("error", I18n.tr("server.pop3.notApplied"));
                }
            } else {
                exchange.getResponseHeaders().set("Allow", "GET, POST");
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("[Pop3] request failed: " + e.getMessage());
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.requestFailed"));
        }
        server.sendJsonResponse(exchange, response);
    }

    /**
     * GET: what Postfix does with the mail while Rspamd is stopped, as main.cf says now (SpamFilterStopped).
     * POST {"waits": bool}: the administrator's choice.
     */
    void handleApiFilterStopped(HttpExchange exchange) throws IOException {
        JSONObject response = new JSONObject();
        try {
            String method = exchange.getRequestMethod();
            if ("POST".equals(method)) {
                JSONObject req = new JSONObject(server.readRequestBodyWithLimit(exchange));
                if (!(req.opt("waits") instanceof Boolean waits)) {
                    server.sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                    return;
                }
                String problem = org.daemoxcp.mail.system.SpamFilterStopped.choose(waits);
                server.audit.logAudit(problem == null ? "FILTER_STOPPED_CHOICE" : "FILTER_STOPPED_CHOICE_FAILED", server.getClientIp(exchange),
                        waits ? "mail=waits" : "mail=passes_unchecked");
                if (problem != null) {
                    SSLMailServer.LOGGER.warning("[SpamFilterStopped] the administrator's choice was not applied: " + problem);
                    response.put("error", org.daemoxcp.mail.system.SpamFilterStopped.notApplied());
                }
            } else if (!"GET".equals(method)) {
                exchange.getResponseHeaders().set("Allow", "GET, POST");
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
            response.put("success", !response.has("error"))
                    .put("now", org.daemoxcp.mail.system.SpamFilterStopped.status(server.rspamdManager.isRunning()));
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("[SpamFilterStopped] request failed: " + e.getMessage());
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.filterStopped.notRead"));
        }
        server.sendJsonResponse(exchange, response);
    }

    /**
     * GET: the chosen family (or null) and the one in use. POST {"family": "both"|"ipv4"|"ipv6", "confirmed": bool}:
     * applies it (IpFamily.choose). Without confirmation, if there are warnings, it returns them and changes nothing.
     */
    void handleApiIpFamily(HttpExchange exchange) throws IOException {
        JSONObject response = new JSONObject();
        try {
            String method = exchange.getRequestMethod();
            // Who chooses, as the panel sees it: with the separated panel it is the IP that the web part derived
            // (r18, behind Cloudflare the browser's one).
            String via = exchange.getRemoteAddress() == null || exchange.getRemoteAddress().getAddress() == null
                    ? null : exchange.getRemoteAddress().getAddress().getHostAddress();
            if ("GET".equals(method)) {
                org.daemoxcp.mail.system.IpFamily.Family c = org.daemoxcp.mail.system.IpFamily.chosen();
                response.put("success", true).put("byHand", c != null && org.daemoxcp.mail.system.HandPlaces.theirs("families"))
                        .put("chosen", c == null ? JSONObject.NULL : c.key)
                        .put("effective", org.daemoxcp.mail.system.IpFamily.effective().key);
                // ?family=...: the warnings that choice would give, without making it. The guide's checkbox "Mail
                // also comes in over IPv6" puts them in its single confirmation, before applying.
                String asked = QueryParameters.extractParamFromQuery(exchange.getRequestURI().getQuery(), "family");
                if (asked != null) {
                    org.daemoxcp.mail.system.IpFamily.Family f = org.daemoxcp.mail.system.IpFamily.Family.of(asked);
                    if (f == null) {
                        server.sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                        return;
                    }
                    response.put("family", f.key).put("warnings", new JSONArray(org.daemoxcp.mail.system.IpFamily.preview(f, via)));
                }
            } else if ("POST".equals(method)) {
                JSONObject req = new JSONObject(server.readRequestBodyWithLimit(exchange));
                org.daemoxcp.mail.system.IpFamily.Family f = org.daemoxcp.mail.system.IpFamily.Family.of(req.optString("family", ""));
                if (f == null) {
                    server.sendJsonError(exchange, 400, I18n.tr("server.badRequest"));
                    return;
                }
                org.daemoxcp.mail.system.IpFamily.Outcome o = org.daemoxcp.mail.system.IpFamily.choose(f, req.optBoolean("confirmed", false), via);
                if (o.done()) {
                    if (server.firewallManager != null) {
                        org.daemoxcp.mail.security.PfFirewallManager.FirewallState fw = server.firewallManager.getState();
                        if (fw.enabled && fw.mode != org.daemoxcp.mail.security.PfFirewallManager.Mode.DISABLED) server.firewallManager.applyConfiguration();
                    }
                    server.audit.logAudit("IP_FAMILY_CHANGED", server.getClientIp(exchange), f.key);
                }
                else if (!o.confirm()) {
                    SSLMailServer.LOGGER.warning("[IpFamily] the administrator's choice was not applied: " + o.errorForLog());
                    server.audit.logAudit("IP_FAMILY_CHANGE_FAILED", server.getClientIp(exchange), f.key);
                }
                response.put("success", o.done()).put("confirm", o.confirm()).put("warnings", new JSONArray(o.warnings()))
                        .put("effective", org.daemoxcp.mail.system.IpFamily.effective().key);
                if (o.error() != null) response.put("error", o.error());
            } else {
                exchange.getResponseHeaders().set("Allow", "GET, POST");
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("[IpFamily] request failed: " + e.getMessage());
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.requestFailed"));
        }
        server.sendJsonResponse(exchange, response);
    }

    /**
     * /api/server-addresses: the server's addresses and the guide for switching between IPv4 and IPv6, IPv4
     * only, IPv6 only, in both directions (ServerAddresses, AddressGuide, HostRecords, ReverseDns). Permission
     * settings.manage: every change wants a recent confirmation (Access.CONFIRMED). SSH is never touched.
     *
     *  GET  ?goal=both|ipv4|ipv6|send6  the state, the facts and the guide's steps towards that goal
     *  POST {action: add-ipv6 (address, prefix, gateway) | remove-ipv6 | add-ipv4 | clean-ipv4 | confirm-firewall |
     *        dns (type A|AAAA, op add|remove) | web-aaaa | web-a}
     */
    void handleApiServerAddresses(HttpExchange exchange) throws IOException {
        JSONObject response;
        try {
            String method = exchange.getRequestMethod();
            String via = exchange.getRemoteAddress() == null || exchange.getRemoteAddress().getAddress() == null
                    ? null : exchange.getRemoteAddress().getAddress().getHostAddress();
            org.daemoxcp.mail.system.IpFamily.Family viaFamily = org.daemoxcp.mail.system.IpFamily.connectionFamily(via);
            if ("GET".equals(method)) {
                org.daemoxcp.mail.system.AddressGuide.Goal goal =
                        org.daemoxcp.mail.system.AddressGuide.Goal.of(String.valueOf(QueryParameters.extractParamFromQuery(exchange.getRequestURI().getQuery(), "goal")));
                response = addressGuideState(goal == null ? org.daemoxcp.mail.system.AddressGuide.Goal.BOTH : goal, viaFamily);
            } else if ("POST".equals(method)) {
                JSONObject req = new JSONObject(server.readRequestBodyWithLimit(exchange));
                response = addressGuideAction(req, viaFamily, server.getClientIp(exchange));
            } else {
                exchange.getResponseHeaders().set("Allow", "GET, POST");
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("[ServerAddresses] request failed: " + e.getMessage());
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.requestFailed"));
        }
        server.sendJsonResponse(exchange, response);
    }

    /** The state of the addresses, the DNS facts and the guide's steps towards the goal. */
    private JSONObject addressGuideState(org.daemoxcp.mail.system.AddressGuide.Goal goal,
                                         org.daemoxcp.mail.system.IpFamily.Family viaFamily) throws Exception {
        org.daemoxcp.mail.system.ServerAddresses.State s = org.daemoxcp.mail.system.ServerAddresses.readForGuide();
        boolean v4Out = s.v4().present() && org.daemoxcp.mail.system.ServerAddresses.goesOut("ipv4");
        boolean v6Out = !s.v6().addresses().isEmpty() && s.v6().route() && org.daemoxcp.mail.system.ServerAddresses.goesOut("ipv6");
        String host = Main.mailDatabase == null ? "" : Main.mailDatabase.getSetting("mail_hostname", "");
        boolean hostOk = host != null && host.matches("[A-Za-z0-9.-]{1,253}") && host.contains(".");
        String ip4 = v4Out && server.dnsGenerator != null ? server.dnsGenerator.detectServerIp() : "";
        String ip6 = s.v6().addresses().isEmpty() ? "" : s.v6().addresses().get(0);
        Boolean a = hostOk && !ip4.isEmpty() ? org.daemoxcp.mail.security.HostRecords.published(host, "A", ip4)
                : hostOk ? org.daemoxcp.mail.security.HostRecords.hasAny(host, "A") : null;
        Boolean aaaa = hostOk && !ip6.isEmpty() ? org.daemoxcp.mail.security.HostRecords.published(host, "AAAA", ip6)
                : hostOk ? org.daemoxcp.mail.security.HostRecords.hasAny(host, "AAAA") : null;
        // The reverse DNS step is done when the PTR gives the mail name (givesName): the way back to the address
        // (A or AAAA) is the next step, the panel's, and mail in that family waits for both (AddressGuide).
        org.daemoxcp.mail.security.ReverseDns.Check ptr4Check = hostOk && !ip4.isEmpty() ? org.daemoxcp.mail.security.ReverseDns.check(ip4, host) : null;
        Boolean ptr4 = ptr4Check == null ? null : ptr4Check.givesName();
        org.daemoxcp.mail.security.ReverseDns.Check ptr6Check = hostOk && !ip6.isEmpty()
                ? org.daemoxcp.mail.security.ReverseDns.check(ip6, host) : null;
        Boolean ptr6 = ptr6Check == null ? null : ptr6Check.givesName();
        Boolean webAaaa = webNamesOn(true, ip4, ip6);
        Boolean webA = webNamesOn(false, ip4, ip6);
        org.daemoxcp.mail.system.IpFamily.Family mail = org.daemoxcp.mail.system.IpFamily.effective();
        boolean v6Firewall = Main.mailDatabase != null && !Main.mailDatabase.getSetting(ADDRESS_V6_FIREWALL, "").isEmpty();
        org.daemoxcp.mail.system.AddressGuide.Facts f = new org.daemoxcp.mail.system.AddressGuide.Facts(
                s.v4().present(), v4Out, !s.v4().rcLine().isEmpty(), !s.v6().addresses().isEmpty(), v6Out, v6Firewall,
                a, aaaa, ptr4, ptr6, webAaaa, webA, mail, viaFamily, s.sshOnV6());
        java.util.List<org.daemoxcp.mail.system.AddressGuide.Step> plan = org.daemoxcp.mail.system.AddressGuide.plan(f, goal);

        JSONArray steps = new JSONArray();
        for (org.daemoxcp.mail.system.AddressGuide.Step st : plan)
            steps.put(new JSONObject().put("id", st.id()).put("who", st.who()).put("status", st.status())
                    .put("blocked", st.blocked() == null ? JSONObject.NULL : I18n.tr(st.blocked())));
        JSONObject state = new JSONObject()
                .put("iface", s.iface() == null ? JSONObject.NULL : s.iface())
                .put("v4", new JSONObject().put("addresses", new JSONArray(s.v4().addresses())).put("route", s.v4().route()).put("internet", v4Out)
                        .put("public", ip4))
                .put("v6", new JSONObject().put("addresses", new JSONArray(s.v6().addresses())).put("route", s.v6().route()).put("internet", v6Out)
                        .put("hostPart", org.daemoxcp.mail.system.ServerAddresses.hostPartNow(s) == null ? JSONObject.NULL
                                : org.daemoxcp.mail.system.ServerAddresses.hostPartNow(s)));
        JSONObject dns = new JSONObject().put("host", hostOk ? host : JSONObject.NULL)
                .put("a", a == null ? JSONObject.NULL : a).put("aaaa", aaaa == null ? JSONObject.NULL : aaaa)
                .put("ptr4", ptr4 == null ? JSONObject.NULL : ptr4).put("ptr6", ptr6 == null ? JSONObject.NULL : ptr6)
                .put("ptr6Found", ptr6Check == null || ptr6Check.ptr() == null ? JSONObject.NULL : ptr6Check.ptr())
                .put("ptr4Found", ptr4Check == null || ptr4Check.ptr() == null ? JSONObject.NULL : ptr4Check.ptr())
                .put("webAaaa", webAaaa == null ? JSONObject.NULL : webAaaa)
                .put("webA", webA == null ? JSONObject.NULL : webA)
                .put("cloudflare", hostOk && org.daemoxcp.mail.security.HostRecords.canWrite(Main.mailDatabase, server.cloudflareManager, host));
        org.daemoxcp.mail.system.ServerAddresses.Suggestion sg = s.suggestion();
        // Recommended: the way mail already is if it also receives over IPv6 (or IPv6 only), otherwise
        // IPv6 outbound only.
        String recommended = mail == org.daemoxcp.mail.system.IpFamily.Family.BOTH ? "both"
                : mail == org.daemoxcp.mail.system.IpFamily.Family.IPV6 ? "ipv6" : "send6";
        return new JSONObject().put("success", true).put("goal", goal.key).put("recommended", recommended)
                .put("provider", org.daemoxcp.mail.system.ServerAddresses.provider())
                .put("reached", org.daemoxcp.mail.system.AddressGuide.reached(plan))
                .put("state", state).put("dns", dns).put("mail", mail.key)
                .put("via", viaFamily == null ? JSONObject.NULL : viaFamily.key).put("sshOnV6", s.sshOnV6())
                .put("suggestion", sg == null ? JSONObject.NULL
                        : new JSONObject().put("address", sg.address()).put("prefix", sg.prefix()).put("gateway", sg.gateway()).put("source", sg.source()))
                .put("steps", steps);
    }

    /**
     * Whether the names of the panel and the webmail, on Cloudflare, reach the server over IPv6 (v6 true:
     * AAAA towards the IPv6 and no A towards the IPv4) or over IPv4 (v6 false: A towards the IPv4 and no
     * AAAA towards the IPv6). With A and AAAA together Cloudflare uses IPv4. No names: TRUE (nothing to
     * do). No account that sees the zone: null.
     */
    private Boolean webNamesOn(boolean v6, String ip4, String ip6) {
        String want = v6 ? ip6 : ip4, other = v6 ? ip4 : ip6;
        if (want == null || want.isEmpty()) return null;
        java.util.List<String> names = webNames();
        if (names.isEmpty()) return true;
        for (String n : names) {
            org.daemoxcp.mail.security.HostRecords.Outcome has =
                    org.daemoxcp.mail.security.HostRecords.check(Main.mailDatabase, server.cloudflareManager, n, v6 ? "AAAA" : "A", want);
            if (has == null) return null;
            if (!has.ok()) return false;
            if (other != null && !other.isEmpty()) {
                org.daemoxcp.mail.security.HostRecords.Outcome also =
                        org.daemoxcp.mail.security.HostRecords.check(Main.mailDatabase, server.cloudflareManager, n, v6 ? "A" : "AAAA", other);
                if (also != null && also.ok()) return false;
            }
        }
        return true;
    }

    /** The panel and webmail names, from the configuration (those that go through Cloudflare with the proxy). */
    private java.util.List<String> webNames() {
        java.util.List<String> names = new java.util.ArrayList<>();
        if (Main.dbManager == null) return names;
        try (java.sql.ResultSet r = Main.dbManager.get_data_config()) {
            if (r.next()) {
                for (String col : java.util.List.of("panel_host", "roundcube_domain")) {
                    String h = r.getString(col);
                    if (h != null && h.trim().matches("[A-Za-z0-9.-]{3,253}") && h.contains(".") && !h.endsWith(".example.com"))
                        names.add(h.trim().toLowerCase(java.util.Locale.ROOT));
                }
            }
        } catch (Exception ignored) {
            // no configuration: no name
        }
        return names;
    }

    /** A step of the guide: who asks for it, what it does, and the log of the actions. */
    private JSONObject addressGuideAction(JSONObject req, org.daemoxcp.mail.system.IpFamily.Family viaFamily, String clientIp) throws Exception {
        String action = req.optString("action", "");
        org.daemoxcp.mail.system.ServerAddresses.Result r;
        switch (action) {
            case "add-ipv6" -> r = org.daemoxcp.mail.system.ServerAddresses.addIpv6(req.optString("address", "").trim(),
                    req.optInt("prefix", 64), req.optString("gateway", "").trim());
            case "remove-ipv6" -> {
                if (viaFamily == org.daemoxcp.mail.system.IpFamily.Family.IPV6)
                    return new JSONObject().put("success", false).put("error", I18n.tr("guide.blocked.viaV6"));
                r = org.daemoxcp.mail.system.ServerAddresses.removeIpv6();
            }
            case "add-ipv4" -> r = org.daemoxcp.mail.system.ServerAddresses.addIpv4();
            case "confirm-firewall" -> {
                // The provider's firewall cannot be seen from the server: the administrator confirms it, and it
                // stays as long as there is IPv6.
                if (Main.mailDatabase == null) return new JSONObject().put("success", false).put("error", I18n.tr("server.requestFailed"));
                Main.mailDatabase.setSetting(ADDRESS_V6_FIREWALL, java.time.Instant.now().toString());
                server.audit.logAudit("SERVER_ADDRESSES_V6_FIREWALL_CONFIRMED", clientIp, "provider firewall lets IPv6 in");
                return new JSONObject().put("success", true).put("message", I18n.tr("server.addr.firewallConfirmed"));
            }
            case "clean-ipv4" -> r = org.daemoxcp.mail.system.ServerAddresses.cleanIpv4();
            case "dns" -> {
                return addressDnsAction(req.optString("type", ""), req.optString("op", ""), clientIp);
            }
            case "web-aaaa" -> {
                return addressWebNames(true, clientIp);
            }
            case "web-a" -> {
                return addressWebNames(false, clientIp);
            }
            default -> {
                return new JSONObject().put("success", false).put("error", I18n.tr("server.badRequest"));
            }
        }
        // Without IPv6 the firewall confirmation is no longer valid: if it comes back, it is looked at again.
        if (r.ok() && "remove-ipv6".equals(action) && Main.mailDatabase != null) Main.mailDatabase.setSetting(ADDRESS_V6_FIREWALL, "");
        server.audit.logAudit(r.ok() ? "SERVER_ADDRESSES_" + action.toUpperCase(java.util.Locale.ROOT).replace('-', '_')
                : "SERVER_ADDRESSES_" + action.toUpperCase(java.util.Locale.ROOT).replace('-', '_') + "_FAILED", clientIp, r.journal());
        return new JSONObject().put("success", r.ok()).put(r.ok() ? "message" : "error", I18n.tr(r.message())).put("journal", r.journal());
    }

    /** The A or AAAA record of the mail name: create it (without proxy) or remove it. */
    private JSONObject addressDnsAction(String type, String op, String clientIp) {
        if (!"A".equals(type) && !"AAAA".equals(type)) return new JSONObject().put("success", false).put("error", I18n.tr("server.badRequest"));
        if (!"add".equals(op) && !"remove".equals(op)) return new JSONObject().put("success", false).put("error", I18n.tr("server.badRequest"));
        String host = Main.mailDatabase == null ? "" : Main.mailDatabase.getSetting("mail_hostname", "");
        org.daemoxcp.mail.system.ServerAddresses.State s = org.daemoxcp.mail.system.ServerAddresses.read();
        String ip = "A".equals(type) ? (server.dnsGenerator != null ? server.dnsGenerator.detectServerIp() : "")
                : s.v6().addresses().isEmpty() ? "" : s.v6().addresses().get(0);
        if ("remove".equals(op) && ip.isEmpty()) {
            // Without that address the server no longer knows which one it was: the record of the name that the
            // public DNS shows is removed.
            ip = org.daemoxcp.mail.security.FreshDns.query(type, host).split("\n")[0].trim();
        }
        if (ip.isEmpty()) return new JSONObject().put("success", false).put("error", I18n.tr("server.hr.noIp", Map.of("t", type)));
        org.daemoxcp.mail.security.HostRecords.Outcome o = "add".equals(op)
                ? org.daemoxcp.mail.security.HostRecords.ensure(Main.mailDatabase, server.cloudflareManager, host, type, ip, false)
                : org.daemoxcp.mail.security.HostRecords.remove(Main.mailDatabase, server.cloudflareManager, host, type, ip);
        server.audit.logAudit("SERVER_ADDRESSES_DNS_" + type + "_" + op.toUpperCase(java.util.Locale.ROOT) + (o.ok() ? "" : "_FAILED"), clientIp, host + " " + ip);
        return new JSONObject().put("success", o.ok()).put(o.ok() ? "message" : "error", I18n.tr(o.key(), o.args()));
    }

    /**
     * The names of the panel and the webmail on Cloudflare (with the proxy) towards a single family: v6
     * true AAAA towards the IPv6 and away with the A records towards the IPv4 (for a server that will stay
     * IPv6 only), v6 false the opposite (to go back to IPv4 only). First the new record is created, then
     * the other one is removed: in between the names always work.
     */
    private JSONObject addressWebNames(boolean v6, String clientIp) {
        org.daemoxcp.mail.system.ServerAddresses.State s = org.daemoxcp.mail.system.ServerAddresses.read();
        String ip6 = s.v6().addresses().isEmpty() ? "" : s.v6().addresses().get(0);
        String ip4 = s.v4().present() && server.dnsGenerator != null ? server.dnsGenerator.detectServerIp() : "";
        String want = v6 ? ip6 : ip4, other = v6 ? ip4 : ip6;
        String type = v6 ? "AAAA" : "A", otherType = v6 ? "A" : "AAAA";
        if (want.isEmpty()) return new JSONObject().put("success", false).put("error", I18n.tr("server.hr.noIp", Map.of("t", type)));
        java.util.List<String> names = webNames();
        if (names.isEmpty()) return new JSONObject().put("success", false).put("error", I18n.tr("server.hr.noWebNames"));
        StringBuilder done = new StringBuilder();
        for (String n : names) {
            org.daemoxcp.mail.security.HostRecords.Outcome o =
                    org.daemoxcp.mail.security.HostRecords.ensure(Main.mailDatabase, server.cloudflareManager, n, type, want, true);
            if (o.ok() && !other.isEmpty())
                o = org.daemoxcp.mail.security.HostRecords.remove(Main.mailDatabase, server.cloudflareManager, n, otherType, other);
            if (!o.ok()) {
                server.audit.logAudit("SERVER_ADDRESSES_WEB_" + type + "_FAILED", clientIp, n);
                return new JSONObject().put("success", false).put("error", I18n.tr(o.key(), o.args()));
            }
            done.append(done.length() == 0 ? "" : ", ").append(n);
        }
        server.audit.logAudit("SERVER_ADDRESSES_WEB_" + type, clientIp, done.toString());
        return new JSONObject().put("success", true)
                .put("message", I18n.tr(v6 ? "server.hr.webDone" : "server.hr.webDoneV4", Map.of("names", done.toString())));
    }

    /**
     * /api/ssh-keys: root's SSH keys (RootSshKeys), permission ssh.manage. Adding and removing also want
     * a recent confirmation with a passkey or with a code (REAUTH_SECONDS), like the vault: a root
     * key is full access to the server. Only root's authorized_keys file: sshd_config, port 22 and
     * pf are not touched.
     *
     *  GET  the keys: type, fingerprint, comment, whether it has options written by hand
     *  POST {action: add, key} | {action: remove, fingerprint}
     */
    void handleApiSshKeys(HttpExchange exchange) throws IOException {
        Optional<WebSessions.Current> session = server.currentSession(exchange);
        if (session.isEmpty()) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        AuthStore.Admin me = session.get().admin();
        String ip = server.getClientIp(exchange);
        JSONObject response = new JSONObject();
        try {
            String method = exchange.getRequestMethod();
            if ("GET".equals(method)) {
                JSONArray keys = new JSONArray();
                for (org.daemoxcp.mail.system.RootSshKeys.Key k : org.daemoxcp.mail.system.RootSshKeys.list())
                    keys.put(new JSONObject().put("type", k.type()).put("fingerprint", k.fingerprint())
                            .put("comment", k.comment()).put("has_options", !k.options().isEmpty()));
                server.sendJsonResponse(exchange, response.put("success", true).put("keys", keys));
                return;
            }
            if (!"POST".equals(method)) {
                exchange.getResponseHeaders().set("Allow", "GET, POST");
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
            if (!action.equals("add") && !action.equals("remove")) {
                server.sendJsonError(exchange, 400, I18n.tr("server.unknownAction"));
                return;
            }
            // The recent confirmation was already asked for by the route's filter (Access.needsConfirmation).
            org.daemoxcp.mail.system.RootSshKeys.Outcome o = action.equals("add")
                    ? org.daemoxcp.mail.system.RootSshKeys.add(req.optString("key", ""))
                    : org.daemoxcp.mail.system.RootSshKeys.remove(req.optString("fingerprint", ""));
            if (o.success()) {
                server.audit.logAudit(action.equals("add") ? "SSH_KEY_ADDED" : "SSH_KEY_REMOVED", ip, "user=" + me.username()
                        + " fingerprint=" + o.key().fingerprint() + " type=" + o.key().type());
                response.put("success", true).put("fingerprint", o.key().fingerprint());
            } else {
                server.audit.logAudit("SSH_KEY_REFUSED", ip, "user=" + me.username() + " action=" + action + " reason=" + o.errorKey());
                response.put("success", false).put("error", I18n.tr(o.errorKey(), o.params()));
            }
        } catch (java.io.IOException | org.json.JSONException e) {
            SSLMailServer.LOGGER.warning("[RootSshKeys] request failed: " + e.getMessage());
            response = new JSONObject().put("success", false).put("error", I18n.tr("server.ssh.failed"));
        }
        server.sendJsonResponse(exchange, response);
    }

    /**
     * API endpoint for changing the mail server hostname.
     *
     * GET  /api/hostname                  - Returns current hostname state and consistency checks
     * POST /api/hostname action=change    - Performs the hostname change with full orchestration
     * POST /api/hostname action=check_dns - Checks the A/AAAA, MX and PTR records of a hostname
     *
     * The change process:
     *   1. Validate the new hostname format
     *   2. Read the old hostname from SQLite
     *   3. Update SQLite config.mail_hostname
     *   4. Update MySQL panel_settings.mail_hostname
     *   5. Update Postfix main.cf (myhostname, mydomain)
     *   6. Clean stale SSL/DNS settings in MySQL
     *   7. Reload Postfix, Dovecot, Nginx
     *   8. Return a checklist of what was done and what the user must do manually (DNS, SSL cert)
     */
    void handleApiHostname(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                // Return current hostname state and consistency info
                String sqliteHostname = Main.dbManager != null ? Main.dbManager.getMailHostname() : "";
                if (sqliteHostname == null) sqliteHostname = "";

                String mysqlHostname = "";
                if (Main.mailDatabase != null && Main.mysqlAvailable) {
                    mysqlHostname = Main.mailDatabase.getSetting("mail_hostname", "");
                }

                // Read Postfix myhostname from main.cf
                String postfixHostname = readPostfixHostname();

                // Read current SSL certificate CN
                String sslHostname = "";
                if (Main.mailDatabase != null && Main.mysqlAvailable) {
                    sslHostname = Main.mailDatabase.getSetting("ssl_hostname", "");
                }

                // Detect server IP
                String serverIp = server.dnsGenerator != null ? server.dnsGenerator.detectServerIp() : "";

                // Consistency check
                boolean allConsistent = !sqliteHostname.isEmpty()
                        && sqliteHostname.equals(mysqlHostname)
                        && (postfixHostname.isEmpty() || sqliteHostname.equals(postfixHostname));

                response.put("success", true);
                response.put("sqlite_hostname", sqliteHostname);
                response.put("mysql_hostname", mysqlHostname);
                response.put("postfix_hostname", postfixHostname);
                response.put("ssl_hostname", sslHostname);
                response.put("server_ip", serverIp);
                response.put("consistent", allConsistent);

                // Current SSL cert info
                if (server.acmeManager != null) {
                    AcmeManager.CertificateInfo certInfo = server.acmeManager.inPlace.getCertificateInfo();
                    if (certInfo != null && certInfo.installed) {
                        response.put("ssl_cn", certInfo.commonName);
                        response.put("ssl_self_signed", server.acmeManager.inPlace.isSelfSigned());
                        response.put("ssl_days_until_expiry", certInfo.daysUntilExpiry);
                    }
                }

            } else if ("POST".equals(method)) {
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

                String action = req.optString("action", "");

                if ("change".equals(action)) {
                    // Full hostname change orchestration
                    String newHostname = req.optString("hostname", "").trim().toLowerCase();

                    // Validate hostname format
                    if (newHostname.isEmpty() || !newHostname.contains(".") || newHostname.length() > 253) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.hostname.invalid"));
                        server.sendJsonResponse(exchange, response);
                        return;
                    }
                    // Must match domain pattern (allow subdomain.domain.tld)
                    if (!newHostname.matches("^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$")) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.hostname.badChars"));
                        server.sendJsonResponse(exchange, response);
                        return;
                    }

                    // Get old hostname
                    String oldHostname = Main.dbManager != null ? Main.dbManager.getMailHostname() : "";
                    if (oldHostname == null) oldHostname = "";

                    JSONArray steps = new JSONArray();

                    // Step 1: Update SQLite
                    boolean sqliteOk = false;
                    if (Main.dbManager != null) {
                        sqliteOk = Main.dbManager.setMailHostname(newHostname);
                    }
                    steps.put(new JSONObject()
                            .put("step", "SQLite config.mail_hostname")
                            .put("success", sqliteOk)
                            .put("detail", sqliteOk ? oldHostname + " -> " + newHostname : I18n.tr("server.sqliteUpdateFailed")));

                    // Step 2: Update MySQL
                    boolean mysqlOk = false;
                    if (Main.mailDatabase != null && Main.mysqlAvailable) {
                        try {
                            Main.mailDatabase.setSetting("mail_hostname", newHostname);
                            mysqlOk = true;
                        } catch (Exception e) {
                            // setSetting does not throw, but handle just in case
                        }
                    }
                    steps.put(new JSONObject()
                            .put("step", "MySQL panel_settings.mail_hostname")
                            .put("success", mysqlOk)
                            .put("detail", mysqlOk ? oldHostname + " -> " + newHostname : I18n.tr("server.hostname.mysqlFailed")));

                    // Step 3: Update Postfix main.cf
                    boolean postfixOk = updatePostfixHostname(newHostname);
                    steps.put(new JSONObject()
                            .put("step", "Postfix main.cf (myhostname)")
                            .put("success", postfixOk)
                            .put("detail", postfixOk ? I18n.tr("server.hostname.postfixUpdated", Map.of("name", newHostname)) : I18n.tr("server.hostname.fileWriteFailed")));
                    // The MTA-STS policy names this server: with the old name, senders that keep to it would not deliver.
                    JSONObject policy = org.daemoxcp.mail.system.WebProtection.policyRenamed(oldHostname);
                    if (policy != null) steps.put(new JSONObject()
                            .put("step", "MTA-STS policy (mx)")
                            .put("success", policy.optBoolean("success", false))
                            .put("detail", policy.optBoolean("success", false) ? I18n.tr("server.hostname.policyUpdated", Map.of("name", newHostname)) : policy.optString("error")));

                    // Step 4: Clean stale MySQL settings
                    boolean cleanOk = false;
                    if (Main.mailDatabase != null && Main.mysqlAvailable) {
                        try {
                            Main.mailDatabase.deleteSetting("ssl_hostname");
                            Main.mailDatabase.deleteSetting("ssl_domain");
                            Main.mailDatabase.deleteSetting("dns_challenge_hostname");
                            cleanOk = true;
                        } catch (Exception e) {
                            // best effort
                        }
                    }
                    steps.put(new JSONObject()
                            .put("step", I18n.tr("server.hostname.stepCleanup"))
                            .put("success", cleanOk)
                            .put("detail", cleanOk ? I18n.tr("server.hostname.cleaned") : I18n.tr("server.hostname.cleanFailed")));

                    // Step 5: Reload services
                    boolean postfixReload = server.services.executeServiceCommand("postfix", "reload");
                    steps.put(new JSONObject()
                            .put("step", "Reload Postfix")
                            .put("success", postfixReload)
                            .put("detail", postfixReload ? I18n.tr("server.hostname.reloaded", Map.of("service", "Postfix")) : I18n.tr("server.hostname.reloadFailed", Map.of("service", "Postfix"))));

                    boolean dovecotReload = server.services.executeServiceCommand("dovecot", "reload");
                    steps.put(new JSONObject()
                            .put("step", "Reload Dovecot")
                            .put("success", dovecotReload)
                            .put("detail", dovecotReload ? I18n.tr("server.hostname.reloaded", Map.of("service", "Dovecot")) : I18n.tr("server.hostname.reloadFailed", Map.of("service", "Dovecot"))));

                    boolean nginxReload = server.services.executeServiceCommand("nginx", "reload");
                    steps.put(new JSONObject()
                            .put("step", "Reload Nginx")
                            .put("success", nginxReload)
                            .put("detail", nginxReload ? I18n.tr("server.hostname.reloaded", Map.of("service", "Nginx")) : I18n.tr("server.nginxReloadFailed")));

                    // Determine overall success (core steps must succeed)
                    boolean overallSuccess = sqliteOk && mysqlOk;

                    // Build manual actions needed
                    String domain = newHostname.contains(".") ? newHostname.substring(newHostname.indexOf('.') + 1) : newHostname;
                    JSONArray manualActions = new JSONArray();

                    manualActions.put(new JSONObject()
                            .put("action", I18n.tr("server.hostname.actA"))
                            .put("detail", I18n.tr("server.hostname.actADetail", Map.of("name", newHostname)))
                            .put("type", "dns"));
                    manualActions.put(new JSONObject()
                            .put("action", I18n.tr("server.hostname.actMx"))
                            .put("detail", I18n.tr("server.hostname.actMxDetail", Map.of("domain", domain, "name", newHostname)))
                            .put("type", "dns"));
                    manualActions.put(new JSONObject()
                            .put("action", I18n.tr("server.hostname.actPtr"))
                            .put("detail", I18n.tr("server.hostname.actPtrDetail", Map.of("name", newHostname)))
                            .put("type", "dns"));
                    manualActions.put(new JSONObject()
                            .put("action", I18n.tr("server.hostname.actAutoconfig"))
                            .put("detail", I18n.tr("server.hostname.actAutoconfigDetail", Map.of("domain", domain, "name", newHostname)))
                            .put("type", "dns"));
                    manualActions.put(new JSONObject()
                            .put("action", I18n.tr("server.hostname.actCert"))
                            .put("detail", oldHostname.isEmpty() ? I18n.tr("server.hostname.actCertDetail", Map.of("name", newHostname)) : I18n.tr("server.hostname.actCertDetailOld", Map.of("name", newHostname, "old", oldHostname)))
                            .put("type", "ssl"));
                    manualActions.put(new JSONObject()
                            .put("action", I18n.tr("server.hostname.actVerify"))
                            .put("detail", I18n.tr("server.hostname.actVerifyDetail"))
                            .put("type", "verify"));

                    // Roundcube domain reminder
                    String rcDomain = Main.dbManager != null ? Main.dbManager.getRoundcubeDomain() : "";
                    if (rcDomain != null && !rcDomain.isEmpty()) {
                        manualActions.put(new JSONObject()
                                .put("action", I18n.tr("server.hostname.actRc"))
                                .put("detail", I18n.tr("server.hostname.actRcDetail", Map.of("domain", rcDomain)))
                                .put("type", "roundcube"));
                    }

                    response.put("success", overallSuccess);
                    response.put("steps", steps);
                    response.put("manual_actions", manualActions);
                    response.put("old_hostname", oldHostname);
                    response.put("new_hostname", newHostname);

                    // Audit log
                    server.audit.logAudit("HOSTNAME_CHANGED", server.getClientIp(exchange),
                            "Hostname changed: " + oldHostname + " -> " + newHostname);

                } else if ("check_dns".equals(action)) {
                    // Quick DNS consistency check for the current hostname
                    String hostname = req.optString("hostname", "");
                    if (hostname.isEmpty()) {
                        hostname = Main.dbManager != null ? Main.dbManager.getMailHostname() : "";
                    }
                    if (hostname == null || hostname.isEmpty()) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.hostname.none"));
                        server.sendJsonResponse(exchange, response);
                        return;
                    }

                    JSONArray checks = new JSONArray();

                    // A and AAAA according to the family chosen in the Settings (IpFamily): with IPv6 only the A is
                    // not needed; with both, the AAAA is checked when the server has a public IPv6, with IPv6 only
                    // always.
                    org.daemoxcp.mail.system.IpFamily.Family family = org.daemoxcp.mail.system.IpFamily.effective();
                    boolean aOk = true, aaaaOk = true;
                    String serverIp = "";
                    if (family.v4()) {
                        java.util.List<String> aResult = DnsAnswers.dig(hostname, "A");
                        serverIp = server.dnsGenerator != null ? server.dnsGenerator.detectServerIp() : "";
                        aOk = aResult != null && !serverIp.isEmpty()
                                && DnsRecordsGenerator.containsAddress(String.join(" ", aResult), serverIp);
                        checks.put(new JSONObject()
                                .put("type", "A").put("name", hostname)
                                .put("passed", aOk)
                                .put("current", DnsAnswers.shown(aResult))
                                .put("expected", serverIp.isEmpty() ? I18n.tr("server.dns.serverIp") : serverIp));
                    }
                    String serverIp6 = family.v6() && server.dnsGenerator != null ? server.dnsGenerator.detectServerIpv6() : "";
                    if (family == org.daemoxcp.mail.system.IpFamily.Family.IPV6 || !serverIp6.isEmpty()) {
                        java.util.List<String> aaaaResult = DnsAnswers.dig(hostname, "AAAA");
                        aaaaOk = aaaaResult != null && !serverIp6.isEmpty()
                                && DnsRecordsGenerator.containsAddress(String.join(" ", aaaaResult), serverIp6);
                        checks.put(new JSONObject()
                                .put("type", "AAAA").put("name", hostname)
                                .put("passed", aaaaOk)
                                .put("current", DnsAnswers.shown(aaaaResult))
                                .put("expected", serverIp6.isEmpty() ? I18n.tr("server.dns.serverIp") : serverIp6));
                    }

                    // Check MX record
                    String domain = hostname.contains(".") ? hostname.substring(hostname.indexOf('.') + 1) : hostname;
                    // The MX's target is the name, not a text that contains it: "xmail.esempio.it" contains
                    // "mail.esempio.it", and passed until 15/12/2026
                    java.util.List<String> mxResult = DnsAnswers.dig(domain, "MX");
                    boolean mxOk = DnsAnswers.answersName(mxResult, hostname);
                    checks.put(new JSONObject()
                            .put("type", "MX").put("name", domain)
                            .put("passed", mxOk)
                            .put("current", DnsAnswers.shown(mxResult))
                            .put("expected", "10 " + hostname + "."));

                    // The reverse DNS of every address the server uses: IPv4 and/or IPv6, as above.
                    boolean ptrOk = true;
                    java.util.List<String> ptrIps = new java.util.ArrayList<>();
                    if (family.v4()) ptrIps.add(serverIp);
                    if (family == org.daemoxcp.mail.system.IpFamily.Family.IPV6 || !serverIp6.isEmpty()) ptrIps.add(serverIp6);
                    for (String ip : ptrIps) {
                        java.util.List<String> ptrResult = ip.isEmpty() ? java.util.List.of() : DnsAnswers.dig("-x", ip);
                        boolean ok = DnsAnswers.answersName(ptrResult, hostname);
                        ptrOk &= ok;
                        checks.put(new JSONObject()
                                .put("type", "PTR").put("name", ip.isEmpty() ? I18n.tr("server.dns.serverIp") : ip)
                                .put("passed", ok)
                                .put("current", DnsAnswers.shown(ptrResult))
                                .put("expected", hostname + "."));
                    }

                    response.put("success", true);
                    response.put("hostname", hostname);
                    response.put("checks", checks);
                    response.put("all_passed", aOk && aaaaOk && mxOk && ptrOk);

                } else {
                    response.put("success", false);
                    response.put("error", I18n.tr("server.hostname.badAction"));
                }

            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiHostname", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    /**
     * Read the current 'myhostname' value from Postfix main.cf
     */
    private String readPostfixHostname() {
        try {
            Path mainCf = Path.of("/usr/local/etc/postfix/main.cf");
            if (!Files.exists(mainCf)) return "";
            List<String> lines = FileText.lines(mainCf);
            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.startsWith("myhostname") && trimmed.contains("=")) {
                    String value = trimmed.substring(trimmed.indexOf('=') + 1).trim();
                    // Remove possible inline comments
                    if (value.contains("#")) {
                        value = value.substring(0, value.indexOf('#')).trim();
                    }
                    return value;
                }
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("Could not read Postfix hostname: " + e.getMessage());
        }
        return "";
    }

    /**
     * Update 'myhostname' and 'mydomain' in Postfix main.cf
     */
    private boolean updatePostfixHostname(String newHostname) {
        try {
            Path mainCf = Path.of("/usr/local/etc/postfix/main.cf");
            if (!Files.exists(mainCf)) return false;

            List<String> lines = FileText.lines(mainCf);
            List<String> updated = new ArrayList<>();
            boolean foundMyhostname = false;
            boolean foundMydomain = false;

            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.startsWith("myhostname") && trimmed.contains("=")) {
                    updated.add("myhostname = " + newHostname);
                    foundMyhostname = true;
                } else if (trimmed.startsWith("mydomain") && trimmed.contains("=") && !trimmed.startsWith("mydestination")) {
                    updated.add("mydomain = " + newHostname);
                    foundMydomain = true;
                } else {
                    updated.add(line);
                }
            }

            // If not found, append them
            if (!foundMyhostname) {
                updated.add("myhostname = " + newHostname);
            }
            if (!foundMydomain) {
                updated.add("mydomain = " + newHostname);
            }

            WholeFile.write(mainCf, updated);
            return true;
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("Could not update Postfix hostname: " + e.getMessage());
            return false;
        }
    }

}
