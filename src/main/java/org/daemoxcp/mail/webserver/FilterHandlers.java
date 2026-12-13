package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.util.*;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.integration.RspamdManager;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The filters in front of the mail: the firewall's lists, Rspamd, the check of the server's address against the
 * blacklists.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in filterHandlers.
 */
final class FilterHandlers {

    private final SSLMailServer server;

    FilterHandlers(SSLMailServer server) {
        this.server = server;
    }

    // ============== FAIL2BAN HEALTH CHECK ==============

    /** Endpoint for Fail2ban diagnosis and automatic setup. */
    // ============== UNBOUND HEALTH CHECK (Resolver DNS locale) ==============
    // ============== FIREWALL API ==============

    /**
     * Endpoint /api/firewall -- pf firewall management with CIDR + GeoIP.
     *
     * GET  /api/firewall                -> returns the current state (mode, lists, selected countries,
     *                                     size of the pf tables at runtime, country catalogue)
     * POST /api/firewall  action=...    -> mutations
     *      Supported actions:
     *        - set_mode           {mode: DISABLED|CIDR_ONLY|GEO_WHITELIST|GEO_BLACKLIST}
     *        - set_port25_geo     {value: true|false}    (applies geo to port 25 too)
     *        - add_cidr_wl        {cidr: "..."}
     *        - remove_cidr_wl     {cidr: "..."}
     *        - add_cidr_bl        {cidr: "..."}
     *        - remove_cidr_bl     {cidr: "..."}
     *        - add_country        {country: "it"}
     *        - remove_country     {country: "it"}
     *        - sync_geo           {country: "it"}        (downloads the zone file from ipdeny)
     *        - sync_geo_all       (downloads the zone files for all the selected countries)
     *        - apply              (regenerates the anchor + syntax check + loads it into the kernel)
     */
    void handleApiFirewall(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) { server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized")); return; }
        if (server.firewallManager == null) {
            server.firewallManager = new org.daemoxcp.mail.security.PfFirewallManager();
        }
        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();
        try {
            if ("GET".equals(method)) {
                response = buildFirewallStatusJson();
            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
                if (body == null) { server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge")); return; }
                JSONObject req = new JSONObject(body);
                if (!server.validateCsrfForRequest(exchange, req)) { server.sendCsrfError(exchange); return; }
                String action = req.optString("action", "");
                String clientIp = server.getClientIp(exchange);

                switch (action) {
                    case "set_mode" -> {
                        String modeStr = req.optString("mode", "CIDR_ONLY");
                        try {
                            org.daemoxcp.mail.security.PfFirewallManager.Mode m =
                                org.daemoxcp.mail.security.PfFirewallManager.Mode.valueOf(modeStr);
                            server.firewallManager.setMode(m);
                            response.put("success", true);
                            response.put("message", I18n.tr("server.fw.modeSet", Map.of("mode", String.valueOf(m))));
                            server.logAudit("FW_MODE_CHANGED", clientIp, "mode=" + m);
                        } catch (IllegalArgumentException e) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.fw.badMode", Map.of("mode", modeStr)));
                        }
                    }
                    case "set_port25_geo" -> {
                        boolean v = req.optBoolean("value", false);
                        server.firewallManager.setApplyGeoToPort25(v);
                        response.put("success", true);
                        response.put("message", I18n.tr(v ? "server.fw.geo25On" : "server.fw.geo25Off"));
                        server.logAudit("FW_PORT25_GEO_TOGGLED", clientIp, "value=" + v);
                    }
                    case "add_cidr_wl" -> {
                        String cidr = req.optString("cidr", "").trim();
                        boolean ok = server.firewallManager.addCidrWhitelist(cidr);
                        response.put("success", ok);
                        response.put("message", ok ? I18n.tr("server.fw.whitelistAdded", Map.of("cidr", cidr))
                                                   : I18n.tr("server.fw.cidrInvalidOrPresent"));
                        if (ok) server.logAudit("FW_CIDR_WL_ADD", clientIp, "cidr=" + cidr);
                    }
                    case "remove_cidr_wl" -> {
                        String cidr = req.optString("cidr", "").trim();
                        boolean ok = server.firewallManager.removeCidrWhitelist(cidr);
                        response.put("success", ok);
                        response.put("message", ok ? I18n.tr("server.fw.whitelistRemoved", Map.of("cidr", cidr)) : I18n.tr("server.fw.notPresent"));
                        if (ok) server.logAudit("FW_CIDR_WL_REMOVE", clientIp, "cidr=" + cidr);
                    }
                    case "add_cidr_bl" -> {
                        String cidr = req.optString("cidr", "").trim();
                        boolean ok = server.firewallManager.addCidrBlacklist(cidr);
                        response.put("success", ok);
                        response.put("message", ok ? I18n.tr("server.fw.blacklistAdded", Map.of("cidr", cidr))
                                                   : I18n.tr("server.fw.cidrInvalidOrPresent"));
                        if (ok) server.logAudit("FW_CIDR_BL_ADD", clientIp, "cidr=" + cidr);
                    }
                    case "remove_cidr_bl" -> {
                        String cidr = req.optString("cidr", "").trim();
                        boolean ok = server.firewallManager.removeCidrBlacklist(cidr);
                        response.put("success", ok);
                        response.put("message", ok ? I18n.tr("server.fw.blacklistRemoved", Map.of("cidr", cidr)) : I18n.tr("server.fw.notPresent"));
                        if (ok) server.logAudit("FW_CIDR_BL_REMOVE", clientIp, "cidr=" + cidr);
                    }
                    case "add_country" -> {
                        String cc = req.optString("country", "").trim().toLowerCase();
                        boolean ok = server.firewallManager.addGeoCountry(cc);
                        response.put("success", ok);
                        response.put("message", ok ? I18n.tr("server.fw.countryAdded", Map.of("cc", cc)) : I18n.tr("server.fw.codeInvalidOrPresent"));
                        if (ok) server.logAudit("FW_COUNTRY_ADD", clientIp, "cc=" + cc);
                    }
                    case "remove_country" -> {
                        String cc = req.optString("country", "").trim().toLowerCase();
                        boolean ok = server.firewallManager.removeGeoCountry(cc);
                        response.put("success", ok);
                        response.put("message", ok ? I18n.tr("server.fw.countryRemoved", Map.of("cc", cc)) : I18n.tr("server.fw.notPresent"));
                        if (ok) server.logAudit("FW_COUNTRY_REMOVE", clientIp, "cc=" + cc);
                    }
                    case "bulk_add_countries" -> {
                        JSONArray arr = req.optJSONArray("countries");
                        java.util.List<String> codes = new java.util.ArrayList<>();
                        if (arr != null) for (int i = 0; i < arr.length(); i++) codes.add(arr.getString(i));
                        int added = server.firewallManager.bulkAddCountries(codes);
                        response.put("success", true);
                        response.put("added", added);
                        response.put("total_requested", codes.size());
                        response.put("message", I18n.tr("server.fw.countriesAdded", Map.of("n", added, "requested", codes.size())));
                        server.logAudit("FW_BULK_COUNTRY_ADD", clientIp, "added=" + added + " requested=" + codes.size());
                    }
                    case "bulk_remove_countries" -> {
                        JSONArray arr = req.optJSONArray("countries");
                        java.util.List<String> codes = new java.util.ArrayList<>();
                        if (arr != null) for (int i = 0; i < arr.length(); i++) codes.add(arr.getString(i));
                        int removed = server.firewallManager.bulkRemoveCountries(codes);
                        response.put("success", true);
                        response.put("removed", removed);
                        response.put("message", I18n.tr("server.fw.countriesRemoved", Map.of("n", removed)));
                        server.logAudit("FW_BULK_COUNTRY_REMOVE", clientIp, "removed=" + removed);
                    }
                    case "clear_countries" -> {
                        int n = server.firewallManager.clearCountries();
                        response.put("success", true);
                        response.put("removed", n);
                        response.put("message", I18n.tr("server.fw.countriesCleared", Map.of("n", n)));
                        server.logAudit("FW_CLEAR_COUNTRIES", clientIp, "removed=" + n);
                    }
                    case "set_auto_sync" -> {
                        boolean enabled = req.optBoolean("enabled", false);
                        int interval = Math.max(1, Math.min(req.optInt("interval_days", 7), 365));
                        server.firewallManager.setAutoSync(enabled, interval);
                        response.put("success", true);
                        response.put("message", I18n.tr(enabled ? "server.fw.autosyncOn" : "server.fw.autosyncOff", Map.of("days", interval)));
                        server.logAudit("FW_AUTOSYNC_SET", clientIp, "enabled=" + enabled + " interval=" + interval);
                    }
                    case "apply_preset_group" -> {
                        String groupId = req.optString("group_id", "");
                        org.daemoxcp.mail.security.CountryCatalog.CountryGroup grp = null;
                        for (var g : org.daemoxcp.mail.security.CountryCatalog.getGroups()) {
                            if (g.id().equals(groupId)) { grp = g; break; }
                        }
                        if (grp == null) {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.fw.unknownPreset", Map.of("group", groupId)));
                        } else {
                            // Completely replaces the current selection with the group's one
                            server.firewallManager.clearCountries();
                            int added = server.firewallManager.bulkAddCountries(grp.codes());
                            response.put("success", true);
                            response.put("group", groupId);
                            response.put("added", added);
                            response.put("message", I18n.tr("server.fw.presetApplied", Map.of("group", groupId, "n", added)));
                            server.logAudit("FW_PRESET_APPLIED", clientIp, "group=" + groupId + " added=" + added);
                        }
                    }
                    case "sync_geo" -> {
                        String cc = req.optString("country", "").trim().toLowerCase();
                        org.daemoxcp.mail.security.PfFirewallManager.SyncResult sr = server.firewallManager.syncCountry(cc);
                        response.put("success", sr.success);
                        response.put("message", sr.success ? sr.message : I18n.tr("server.errorWith", Map.of("error", String.valueOf(sr.error))));
                        response.put("country", sr.country);
                        response.put("cidr_count", sr.cidrCount);
                        server.logAudit(sr.success ? "FW_GEO_SYNC_OK" : "FW_GEO_SYNC_FAIL", clientIp,
                            "cc=" + cc + " count=" + sr.cidrCount);
                    }
                    case "sync_geo_all" -> {
                        java.util.List<org.daemoxcp.mail.security.PfFirewallManager.SyncResult> results =
                            server.firewallManager.syncAllSelectedCountries();
                        JSONArray arr = new JSONArray();
                        int ok = 0;
                        for (var sr : results) {
                            arr.put(new JSONObject()
                                .put("country", sr.country)
                                .put("success", sr.success)
                                .put("cidr_count", sr.cidrCount)
                                .put("message", sr.success ? sr.message : sr.error));
                            if (sr.success) ok++;
                        }
                        response.put("success", ok == results.size());
                        response.put("results", arr);
                        response.put("message", I18n.tr("server.fw.synced", Map.of("ok", ok, "total", results.size())));
                        server.logAudit("FW_GEO_SYNC_ALL", clientIp, "ok=" + ok + "/" + results.size());
                    }
                    case "apply" -> {
                        org.daemoxcp.mail.security.PfFirewallManager.ApplyResult ar =
                            server.firewallManager.applyConfiguration();
                        response.put("success", ar.success);
                        response.put("message", ar.message);
                        if (ar.backupPath != null) response.put("backup_path", ar.backupPath);
                        if (ar.anchorContent != null) response.put("anchor_content", ar.anchorContent);
                        server.logAudit(ar.success ? "FW_APPLY_OK" : "FW_APPLY_FAIL", clientIp, ar.message);
                    }
                    default -> {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badActionNamed", Map.of("action", action)));
                    }
                }
            }
            server.sendJsonResponse(exchange, response);
        } catch (Exception e) {
            server.sendJsonError(exchange, 500, I18n.tr("server.internalErrorWith", Map.of("error", ErrorText.detail("handleApiFirewall", e))));
        }
    }

    /** Builds the status JSON for /api/firewall GET. */
    private JSONObject buildFirewallStatusJson() {
        JSONObject out = new JSONObject();
        org.daemoxcp.mail.security.PfFirewallManager.FirewallState s = server.firewallManager.getState();
        out.put("success", true);
        out.put("mode", s.mode.name());
        out.put("enabled", s.enabled);
        out.put("apply_geo_to_port25", s.applyGeoToPort25);
        out.put("whitelist_cidrs", new JSONArray(s.whitelistCidrs));
        out.put("blacklist_cidrs", new JSONArray(s.blacklistCidrs));
        out.put("geo_countries", new JSONArray(s.geoCountries));

        // For each selected country: last sync + number of CIDRs + freshness
        JSONArray geoDetail = new JSONArray();
        for (String cc : s.geoCountries) {
            JSONObject c = new JSONObject();
            c.put("code", cc);
            c.put("cidr_count", server.firewallManager.getCountryCidrCount(cc));
            Long last = s.geoLastSync.get(cc);
            long lastMs = last == null ? 0L : last;
            c.put("last_sync_ms", lastMs);
            org.daemoxcp.mail.security.PfFirewallManager.Freshness fresh =
                org.daemoxcp.mail.security.PfFirewallManager.computeFreshness(lastMs, s.autoSyncIntervalDays);
            c.put("freshness", fresh.name());
            // ago_seconds: useful for the UI ("3 days ago")
            c.put("ago_seconds", lastMs > 0 ? (System.currentTimeMillis() - lastMs) / 1000 : 0);
            org.daemoxcp.mail.security.CountryCatalog.Country meta =
                org.daemoxcp.mail.security.CountryCatalog.byCode(cc);
            if (meta != null) {
                c.put("name", meta.localName());
                c.put("flag", meta.flag());
            }
            geoDetail.put(c);
        }
        out.put("geo_detail", geoDetail);

        // Auto-sync settings + statistics
        JSONObject autoSync = new JSONObject();
        autoSync.put("enabled", s.autoSyncEnabled);
        autoSync.put("interval_days", s.autoSyncIntervalDays);
        autoSync.put("last_check_ms", s.lastAutoSyncCheck);
        autoSync.put("last_run_ms", s.lastAutoSyncRun);
        // Count stale countries (needing an update)
        int staleCount = 0;
        for (String cc : s.geoCountries) {
            long lm = s.geoLastSync.getOrDefault(cc, 0L);
            org.daemoxcp.mail.security.PfFirewallManager.Freshness f =
                org.daemoxcp.mail.security.PfFirewallManager.computeFreshness(lm, s.autoSyncIntervalDays);
            if (f != org.daemoxcp.mail.security.PfFirewallManager.Freshness.FRESH) staleCount++;
        }
        autoSync.put("stale_countries_count", staleCount);
        out.put("auto_sync", autoSync);

        // pf tables at runtime
        java.util.Map<String, Integer> sizes = server.firewallManager.getTableSizes();
        JSONObject tableSizes = new JSONObject();
        sizes.forEach(tableSizes::put);
        out.put("table_sizes", tableSizes);

        // Country catalog (for the UI)
        out.put("country_catalog", org.daemoxcp.mail.security.CountryCatalog.toJsonArray());

        // Preset groups (EU, G7, `NATO`, etc.) for the UI
        out.put("preset_groups", org.daemoxcp.mail.security.CountryCatalog.groupsToJsonArray());

        return out;
    }

    // ============== BLACKLIST CHECK (DNSBL + RHSBL) ==============
    void handleApiBlacklistCheck(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) { server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized")); return; }
        if (!"GET".equals(exchange.getRequestMethod())) {
            server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed")); return;
        }
        JSONObject response = new JSONObject();
        try {
            String query = exchange.getRequestURI().getQuery();
            String ip = server.extractParamFromQuery(query, "ip");
            String domain = server.extractParamFromQuery(query, "domain");

            org.daemoxcp.mail.security.BlacklistChecker checker = new org.daemoxcp.mail.security.BlacklistChecker();
            JSONArray reports = new JSONArray();

            // If not specified, use the server IP + all the domains in the DB
            if ((ip == null || ip.isEmpty()) && (domain == null || domain.isEmpty())) {
                String serverIp = server.dnsGenerator != null ? server.dnsGenerator.detectServerIp() : null;
                if (serverIp != null && !serverIp.isEmpty()) {
                    reports.put(reportToJson(checker.checkIp(serverIp)));
                }
                // Domains configured in the panel
                try {
                    java.util.List<MailDatabase.Domain> domains = Main.mailDatabase.getDomains();
                    for (MailDatabase.Domain d : domains) {
                        if (d.domain != null && !d.domain.isEmpty()) {
                            reports.put(reportToJson(checker.checkDomain(d.domain)));
                        }
                    }
                } catch (Exception ignored) {}
            } else {
                if (ip != null && !ip.isEmpty()) {
                    if (!org.daemoxcp.mail.security.InputValidator.isValidIp(ip)) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badIp"));
                        server.sendJsonResponse(exchange, response); return;
                    }
                    reports.put(reportToJson(checker.checkIp(ip)));
                }
                if (domain != null && !domain.isEmpty()) {
                    if (!org.daemoxcp.mail.security.InputValidator.isValidDomain(domain)) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.domain.invalid"));
                        server.sendJsonResponse(exchange, response); return;
                    }
                    reports.put(reportToJson(checker.checkDomain(domain)));
                }
            }

            response.put("success", true);
            response.put("reports", reports);
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiBlacklistCheck", e));
        }
        server.sendJsonResponse(exchange, response);
    }

    private JSONObject reportToJson(org.daemoxcp.mail.security.BlacklistChecker.BlacklistReport rep) {
        JSONObject jo = new JSONObject();
        jo.put("target", rep.target);
        jo.put("type", rep.type);
        jo.put("listed_count", rep.listedCount);
        jo.put("clean_count", rep.cleanCount);
        jo.put("error_count", rep.errorCount);
        jo.put("web_only_count", rep.webOnlyCount);
        jo.put("elapsed_ms", rep.elapsedMs);
        JSONArray arr = new JSONArray();
        for (org.daemoxcp.mail.security.BlacklistChecker.CheckResult cr : rep.results) {
            JSONObject e = new JSONObject();
            e.put("blacklist", cr.blacklistName);
            e.put("zone", cr.blacklistZone);
            e.put("lookup_url", cr.lookupUrl);
            e.put("listed", cr.listed);
            e.put("error", cr.error);
            e.put("web_only", cr.webOnly);
            if (cr.responseCode != null) e.put("response_code", cr.responseCode);
            e.put("message", cr.message);
            arr.put(e);
        }
        jo.put("results", arr);
        return jo;
    }

    // ============== RSPAMD TRAINING API ==============

    void handleApiRspamd(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();

        try {
            switch (method) {
                case "GET" -> {
                    String action = server.extractParamFromQuery(exchange.getRequestURI().getQuery(), "action");

                    if ("stats".equals(action)) {
                        RspamdManager.RspamdStats stats = server.rspamdManager.getStatistics();
                        if (stats != null) {
                            response.put("success", true);
                            response.put("scanned", stats.scanned);
                            response.put("learned", stats.learned);
                            response.put("spam_count", stats.spamCount);
                            response.put("ham_count", stats.hamCount);
                            response.put("spam_percent", stats.spamPercent);
                            response.put("uptime", stats.uptime);
                            response.put("version", stats.version);
                        } else {
                            response.put("success", false);
                            response.put("error", I18n.tr("server.stats.rspamdUnreachable"));
                        }
                    } else if ("quarantine".equals(action)) {
                        JSONArray messages = new JSONArray();
                        for (RspamdManager.QuarantinedMessage msg : server.rspamdManager.getQuarantinedMessages(100)) {
                            JSONObject m = new JSONObject();
                            m.put("id", msg.id);
                            m.put("from", msg.from);
                            m.put("to", msg.to);
                            m.put("subject", msg.subject);
                            m.put("score", msg.score);
                            m.put("timestamp", msg.timestamp);
                            messages.put(m);
                        }
                        response.put("success", true);
                        response.put("messages", messages);
                    } else {
                        response.put("success", true);
                        response.put("running", server.rspamdManager.isRunning());
                    }
                }
                case "POST" -> {
                    String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                    JSONObject req = new JSONObject(body);
                    String action = req.optString("action", "");

                    int adminId = getSessionAdminId(exchange);

                    switch (action) {
                        case "train_spam" -> {
                            String content = req.optString("content", "");
                            RspamdManager.TrainingResult result = server.rspamdManager.trainSpam(content);
                            response.put("success", result.success);
                            response.put("message", result.message);
                            if (result.success) {
                                Main.mailDatabase.logRspamdTraining("manual", "spam", adminId);
                            }
                        }
                        case "train_ham" -> {
                            String content = req.optString("content", "");
                            RspamdManager.TrainingResult result = server.rspamdManager.trainHam(content);
                            response.put("success", result.success);
                            response.put("message", result.message);
                            if (result.success) {
                                Main.mailDatabase.logRspamdTraining("manual", "ham", adminId);
                            }
                        }
                        case "release" -> {
                            String messageId = req.optString("message_id", "");
                            boolean released = server.rspamdManager.releaseFromQuarantine(messageId);
                            response.put("success", released);
                        }
                        case "delete_quarantine" -> {
                            String messageId = req.optString("message_id", "");
                            boolean deleted = server.rspamdManager.deleteFromQuarantine(messageId);
                            response.put("success", deleted);
                        }
                        case "scan" -> {
                            String content = req.optString("content", "");
                            RspamdManager.ScanResult result = server.rspamdManager.scanMessage(content);
                            if (result != null) {
                                response.put("success", true);
                                response.put("is_spam", result.isSpam);
                                response.put("score", result.score);
                                response.put("required_score", result.requiredScore);
                                response.put("action", result.action);
                                response.put("symbols", new JSONArray(result.symbols));
                            } else {
                                response.put("success", false);
                                response.put("error", I18n.tr("server.scanFailed"));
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
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiRspamd", e));
        }

        server.sendJsonResponse(exchange, response);
    }

    private int getSessionAdminId(HttpExchange exchange) {
        return server.currentSession(exchange).map(s -> (int) s.admin().id()).orElse(0);
    }
}
