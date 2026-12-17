package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.Fail2banManager;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * fail2ban: its jails, the addresses they ban and the lists the administrator keeps.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in fail2banHandlers.
 */
final class Fail2banHandlers {

    private final SSLMailServer server;

    Fail2banHandlers(SSLMailServer server) {
        this.server = server;
    }

    /**
     * Helper: fills a JSONObject with the structured output of a JailLiveState.
     */
    private void fillJailLiveStateJson(org.json.JSONObject obj, Fail2banManager.JailLiveState s) {
        if (s == null) return;
        obj.put("name", s.name == null ? "" : s.name);
        if (s.error != null) obj.put("error", s.error);
        // Raw output of the "get" commands
        obj.put("maxretry", s.maxretry == null ? "" : s.maxretry);
        obj.put("findtime", s.findtime == null ? "" : s.findtime);
        obj.put("bantime", s.bantime == null ? "" : s.bantime);
        obj.put("logpath", s.logpath == null ? "" : s.logpath);
        obj.put("ignoreip", s.ignoreip == null ? "" : s.ignoreip);
        obj.put("filter", s.filter == null ? "" : s.filter);
        // Full output of "fail2ban-client status <jail>"
        obj.put("status_raw", s.statusRaw == null ? "" : s.statusRaw);
        // Parsed fields
        obj.put("currently_failed", s.currentlyFailed);
        obj.put("total_failed", s.totalFailed);
        obj.put("currently_banned", s.currentlyBanned);
        obj.put("total_banned", s.totalBanned);
        if (s.bannedIpsRaw != null) obj.put("banned_ips_raw", s.bannedIpsRaw);
        if (s.fileListRaw != null) obj.put("file_list_raw", s.fileListRaw);
    }

    // ============== FAIL2BAN API ==============

    void handleApiFail2ban(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }

        if (server.fail2banManager == null) {
            server.fail2banManager = new Fail2banManager();
        }

        String method = exchange.getRequestMethod();
        String query = exchange.getRequestURI().getQuery();
        JSONObject response = new JSONObject();

        try {
            if ("GET".equals(method)) {
                String action = QueryParameters.extractParamFromQuery(query, "action");

                if ("status".equals(action)) {
                    // Get overall status
                    Fail2banManager.Fail2banStatus status = server.fail2banManager.getStatus();
                    response.put("success", true);
                    response.put("installed", status.installed);
                    response.put("running", status.running);
                    response.put("total_banned", status.totalBanned);
                    response.put("total_banned_total", status.totalBannedTotal);

                    // Active jails
                    JSONArray jailsArray = new JSONArray();
                    for (String jail : status.activeJails) {
                        jailsArray.put(jail);
                    }
                    response.put("active_jails", jailsArray);

                    // Jail details
                    JSONArray jailDetails = new JSONArray();
                    for (Fail2banManager.JailStatus jail : status.jails) {
                        JSONObject jailJson = new JSONObject();
                        jailJson.put("name", jail.name);
                        jailJson.put("enabled", jail.enabled);
                        jailJson.put("currently_banned", jail.currentlyBanned);
                        jailJson.put("total_banned", jail.totalBanned);
                        jailJson.put("currently_failed", jail.currentlyFailed);
                        jailJson.put("total_failed", jail.totalFailed);
                        jailJson.put("ports", jail.ports);
                        jailJson.put("declared_port", jail.declaredPort);
                        jailJson.put("ban_uses_port", jail.banUsesPort);
                        jailJson.put("ban_command", jail.banCommand);
                        if (jail.logFile != null) jailJson.put("log", jail.logFile);

                        JSONArray bannedIps = new JSONArray();
                        for (String ip : jail.bannedIps) {
                            bannedIps.put(ip);
                        }
                        jailJson.put("banned_ips", bannedIps);
                        jailDetails.put(jailJson);
                    }
                    response.put("jails", jailDetails);

                    // Recent bans
                    JSONArray recentBans = new JSONArray();
                    for (Fail2banManager.BanEvent event : status.recentBans) {
                        JSONObject eventJson = new JSONObject();
                        eventJson.put("action", event.action());
                        eventJson.put("jail", event.jail());
                        eventJson.put("ip", event.ip());
                        if (event.timestamp() != null) {
                            eventJson.put("timestamp", event.timestamp().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME));
                        }
                        recentBans.put(eventJson);
                    }
                    response.put("recent_bans", recentBans);

                    if (status.error != null) {
                        response.put("error", status.error);
                    }

                } else if ("jail".equals(action)) {
                    // Get specific jail status
                    String jailName = QueryParameters.extractParamFromQuery(query, "name");
                    if (jailName == null) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.jailNameRequired"));
                    } else if (!org.daemoxcp.mail.security.InputValidator.isValidJailName(jailName)) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.f2b.badJail"));
                    } else {
                        Fail2banManager.JailStatus jail = server.fail2banManager.getJailStatus(jailName);
                        response.put("success", jail.exists);
                        response.put("name", jail.name);
                        response.put("enabled", jail.enabled);
                        response.put("currently_banned", jail.currentlyBanned);
                        response.put("total_banned", jail.totalBanned);
                        response.put("currently_failed", jail.currentlyFailed);
                        response.put("total_failed", jail.totalFailed);

                        JSONArray bannedIps = new JSONArray();
                        for (String ip : jail.bannedIps) {
                            bannedIps.put(ip);
                        }
                        response.put("banned_ips", bannedIps);
                    }

                } else if ("live_state".equals(action)) {
                    // For ONE single jail: output of fail2ban-client get maxretry/findtime/bantime/...
                    // + fail2ban-client status <jail>. We return both the raw output and the parsed fields.
                    String jailName = QueryParameters.extractParamFromQuery(query, "name");
                    if (jailName == null || !org.daemoxcp.mail.security.InputValidator.isValidJailName(jailName)) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.f2b.badJail"));
                    } else {
                        Fail2banManager.JailLiveState s = server.fail2banManager.liveState.getJailLiveState(jailName);
                        response.put("success", s.success);
                        if (s.error != null) response.put("error", s.error);
                        fillJailLiveStateJson(response, s);
                    }

                } else if ("live_state_all".equals(action)) {
                    // For ALL the active jails: the live state of each one, the jails and the six fail2ban-client
                    // get of each asked together. Every fail2ban-client waits for its place (Fail2banClient.PARALLEL),
                    // since fail2ban answers one at a time: all together, most were refused and tried again later.
                    // The list of jails is the light one: the full status asked four more things of every jail and
                    // read the log, for a list of names.
                    Fail2banManager.Fail2banStatus overall = server.fail2banManager.getJailList();
                    response.put("success", true);
                    response.put("installed", overall.installed);
                    response.put("running", overall.running);
                    JSONArray arr = new JSONArray();
                    try (var exec = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
                        java.util.List<java.util.concurrent.CompletableFuture<Fail2banManager.JailLiveState>> futures
                            = new java.util.ArrayList<>();
                        for (String jail : overall.activeJails) {
                            futures.add(java.util.concurrent.CompletableFuture.supplyAsync(
                                I18n.withCurrentSupplier(() -> server.fail2banManager.liveState.getJailLiveState(jail)), exec));
                        }
                        for (var f : futures) {
                            Fail2banManager.JailLiveState s = f.get(20, java.util.concurrent.TimeUnit.SECONDS);
                            JSONObject one = new JSONObject();
                            fillJailLiveStateJson(one, s);
                            arr.put(one);
                        }
                    }
                    response.put("jails", arr);

                } else if ("banned".equals(action)) {
                    // Get all banned IPs
                    java.util.List<Fail2banManager.BannedIp> banned = server.fail2banManager.bans.getAllBannedIps();
                    response.put("success", true);
                    response.put("count", banned.size());

                    JSONArray bannedArray = new JSONArray();
                    for (Fail2banManager.BannedIp ban : banned) {
                        JSONObject banJson = new JSONObject();
                        banJson.put("ip", ban.ip());
                        banJson.put("jail", ban.jail());
                        banJson.put("active", ban.active());
                        bannedArray.put(banJson);
                    }
                    response.put("banned", bannedArray);

                } else if ("permaban_list".equals(action)) {
                    // Get permaban list (read-only, GET-friendly)
                    java.util.List<String> fileList = server.fail2banManager.permanent.listPermanentBans();
                    java.util.Set<String> runtimeSet = server.fail2banManager.permanent.listPermanentBanRuntime();
                    JSONArray arr = new JSONArray();
                    for (String ip : fileList) {
                        arr.put(new JSONObject()
                            .put("ip", ip)
                            .put("at_runtime", runtimeSet.contains(ip)));
                    }
                    response.put("success", true);
                    response.put("permabans", arr);
                    response.put("count", fileList.size());
                    response.put("runtime_count", runtimeSet.size());
                } else if ("ip_info".equals(action)) {
                    // Get IP whois info
                    String ip = QueryParameters.extractParamFromQuery(query, "ip");
                    if (ip == null) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.ipRequired"));
                    } else if (!org.daemoxcp.mail.security.InputValidator.isValidIp(ip)) {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badIp"));
                    } else {
                        Fail2banManager.IpInfo info = server.fail2banManager.ipLookup.getIpInfo(ip);
                        response.put("success", info.found);
                        response.put("ip", info.ip);
                        response.put("country", info.country);
                        if (info.countryName != null) response.put("country_name", info.countryName);
                        if (info.region != null) response.put("region", info.region);
                        if (info.city != null) response.put("city", info.city);
                        response.put("organization", info.organization);
                        if (info.isp != null) response.put("isp", info.isp);
                        if (info.asn != null) response.put("asn", info.asn);
                        response.put("net_range", info.netRange);
                        if (info.latitude != null) response.put("latitude", info.latitude);
                        if (info.longitude != null) response.put("longitude", info.longitude);
                        if (info.geoSource != null) response.put("geo_source", info.geoSource);
                    }

                } else {
                    // Default: return status
                    Fail2banManager.Fail2banStatus status = server.fail2banManager.getStatus();
                    response.put("success", true);
                    response.put("installed", status.installed);
                    response.put("running", status.running);
                    response.put("total_banned", status.totalBanned);
                }

            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
        if (body == null) {
            server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge"));
            return;
        }
                JSONObject json = new JSONObject(body);
                String action = json.optString("action", "");

                switch (action) {
                    // Read-only: runs fail2ban-regex on the jail's log and says whether the
                    // filter matches anything. It tells "nobody attacked" apart from
                    // "the jail sees nothing", which on screen are the same zero.
                    case "verify_filter" -> {
                        String jail = json.optString("jail", "");
                        Fail2banManager.FilterCheck c = server.fail2banManager.logChecks.verifyFilter(jail);
                        response.put("success", true)
                                .put("jail", c.jail).put("log", c.log)
                                .put("verified", c.verified).put("hooks", c.hooks)
                                .put("log_lines", c.logLines2).put("messageText", c.message)
                                .put("output", c.output);
                    }
                    // Read-only: compares the addresses Fail2ban believes are
                    // banned with the ones pf really blocks. "Currently banned" says that the
                    // ban command was run, not that the address is blocked.
                    case "pf_comparison" -> {
                        Fail2banManager.PfComparison c = server.fail2banManager.pfCheck.compareBansWithPf();
                        JSONArray jj = new JSONArray();
                        for (Fail2banManager.JailPf j : c.jails) {
                            jj.put(new JSONObject()
                                .put("jail", j.jail).put("anchor", j.anchor).put("table", j.table)
                                .put("read", j.read).put("missing_table", j.missingTable)
                                .put("rule_present", j.rulePresent)
                                .put("note", j.note)
                                .put("believed_banned", new JSONArray(j.believedBanned))
                                .put("in_firewall", new JSONArray(j.inFirewall))
                                .put("only_in_fail2ban", new JSONArray(j.onlyInFail2ban))
                                .put("only_in_pf", new JSONArray(j.onlyInPf))
                                .put("ban_commands", new JSONArray(j.banCommands))
                                .put("actions_output", j.actionsOutput)
                                .put("log", j.logFail2ban)
                                .put("sections", j.sections)
                                .put("dump", j.dump));
                        }
                        response.put("success", true).put("jails", jj)
                                .put("not_applied", c.totalNotApplied())
                                .put("unmeasured", c.totalUnmeasured())
                                .put("unverified_bans", c.unverifiedBans())
                                .put("without_rule", c.totalWithoutRule());
                    }
                    case "ban" -> {
                        String ip = json.getString("ip");
                        String jail = json.getString("jail");
                        // SECURITY: validate before passing them to the shell
                        if (!org.daemoxcp.mail.security.InputValidator.isValidIp(ip)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.badIp"));
                            break;
                        }
                        if (!org.daemoxcp.mail.security.InputValidator.isValidJailName(jail)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.badJail"));
                            break;
                        }
                        Fail2banManager.BanAction result = server.fail2banManager.bans.banIp(ip, jail);
                        response.put("success", result.success);
                        response.put("message", result.message);
                        server.audit.logAudit(result.success ? "FAIL2BAN_IP_BANNED" : "FAIL2BAN_BAN_FAILED",
                            server.getClientIp(exchange), "target_ip=" + ip + " jail=" + jail);
                    }
                    case "unban" -> {
                        String ip = json.getString("ip");
                        String jail = json.optString("jail", null);
                        if (!org.daemoxcp.mail.security.InputValidator.isValidIp(ip)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.badIp"));
                            break;
                        }
                        if (jail != null && !jail.isEmpty() && !org.daemoxcp.mail.security.InputValidator.isValidJailName(jail)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.badJail"));
                            break;
                        }
                        Fail2banManager.BanAction result;
                        if (jail != null && !jail.isEmpty()) {
                            result = server.fail2banManager.bans.unbanIp(ip, jail);
                        } else {
                            result = server.fail2banManager.bans.unbanIpFromAll(ip);
                        }
                        response.put("success", result.success);
                        response.put("message", result.message);
                        server.audit.logAudit(result.success ? "FAIL2BAN_IP_UNBANNED" : "FAIL2BAN_UNBAN_FAILED",
                            server.getClientIp(exchange), "target_ip=" + ip + " jail=" + (jail != null ? jail : "ALL"));
                    }
                    case "reload" -> {
                        Fail2banManager.BanAction result = server.fail2banManager.reload();
                        response.put("success", result.success);
                        response.put("message", result.message);
                    }
                    case "start" -> {
                        Fail2banManager.BanAction result = server.fail2banManager.start();
                        response.put("success", result.success);
                        response.put("message", result.message);
                    }
                    case "stop" -> {
                        Fail2banManager.BanAction result = server.fail2banManager.stop();
                        response.put("success", result.success);
                        response.put("message", result.message);
                    }
                    case "install_mail_jails" -> {
                        Fail2banManager.InstallResult result = server.fail2banManager.setup.installMailJails();
                        response.put("success", result.success);
                        response.put("message", result.message);
                        if (result.configPath != null) {
                            response.put("config_path", result.configPath);
                        }
                        if (result.error != null) {
                            response.put("error", result.error);
                        }
                    }
                    case "update_jail_config" -> {
                        String jailName = json.getString("jail");
                        // SECURITY: validate jail name (concatenated into a shell command)
                        if (!org.daemoxcp.mail.security.InputValidator.isValidJailName(jailName)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.badJail"));
                            break;
                        }
                        int maxRetry = json.optInt("max_retry", 5);
                        int findTime = json.optInt("find_time", 600);
                        int banTime = json.optInt("ban_time", 3600);
                        // Sane ranges to avoid nonsense config
                        if (maxRetry < 1 || maxRetry > 100 ||
                            findTime < 30 || findTime > 86400 ||
                            banTime  < 60 || banTime  > 31_536_000) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.outOfRange"));
                            break;
                        }
                        Fail2banManager.BanAction result = server.fail2banManager.settings.updateJailConfig(jailName, maxRetry, findTime, banTime);
                        response.put("success", result.success);
                        response.put("message", result.message);
                        server.audit.logAudit(result.success ? "FAIL2BAN_JAIL_UPDATED" : "FAIL2BAN_JAIL_UPDATE_FAILED",
                            server.getClientIp(exchange),
                            "jail=" + jailName + " maxRetry=" + maxRetry + " findTime=" + findTime + " banTime=" + banTime);
                    }
                    case "update_all_jails_config" -> {
                        int maxRetry = json.optInt("max_retry", 5);
                        int findTime = json.optInt("find_time", 600);
                        int banTime  = json.optInt("ban_time", 3600);
                        if (maxRetry < 1 || maxRetry > 100 ||
                            findTime < 30 || findTime > 86400 ||
                            banTime  < 60 || banTime  > 31_536_000) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.outOfRange"));
                            break;
                        }
                        Fail2banManager.BulkJailConfigResult bulk =
                            server.fail2banManager.settings.updateAllJailsConfig(maxRetry, findTime, banTime);
                        response.put("success", bulk.success);
                        response.put("success_count", bulk.successCount);
                        response.put("fail_count", bulk.failCount);
                        if (bulk.error != null) response.put("error", bulk.error);
                        JSONArray jarr = new JSONArray();
                        for (Fail2banManager.JailConfigOutcome o : bulk.results) {
                            JSONObject jo = new JSONObject();
                            jo.put("jail", o.jail());
                            jo.put("success", o.success());
                            jo.put("message", o.message());
                            jarr.put(jo);
                        }
                        response.put("results", jarr);
                        response.put("message", bulk.error != null
                            ? bulk.error
                            : (I18n.tr("server.f2b.appliedTo", Map.of("n", bulk.successCount))
                               + (bulk.failCount > 0 ? " " + I18n.tr("server.f2b.errors", Map.of("n", bulk.failCount)) : "")));
                        server.audit.logAudit(bulk.success ? "FAIL2BAN_ALL_JAILS_UPDATED" : "FAIL2BAN_ALL_JAILS_UPDATE_PARTIAL",
                            server.getClientIp(exchange),
                            "maxRetry=" + maxRetry + " findTime=" + findTime + " banTime=" + banTime
                            + " ok=" + bulk.successCount + " fail=" + bulk.failCount);
                    }
                    case "permaban_add" -> {
                        String ip = json.optString("ip", "");
                        if (!org.daemoxcp.mail.security.InputValidator.isValidIp(ip)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.badIp"));
                            break;
                        }
                        try {
                            boolean added = server.fail2banManager.permanent.addPermanentBan(ip);
                            response.put("success", true);
                            response.put("added", added);
                            response.put("message", I18n.tr(added ? "server.f2b.permabanAdded" : "server.f2b.permabanPresent"));
                            server.audit.logAudit(added ? "PERMABAN_ADDED" : "PERMABAN_ALREADY_PRESENT",
                                server.getClientIp(exchange), "target_ip=" + ip);
                            // Also unban from all the Fail2ban jails (the user might already be temporarily banned)
                            try { server.fail2banManager.bans.unbanIpFromAll(ip); } catch (Exception ignored) {}
                        } catch (Exception e) {
                            response.put("success", false);
                            response.put("message", ErrorText.forPage("handleApiFail2ban", e));
                        }
                    }
                    case "permaban_remove" -> {
                        String ip = json.optString("ip", "");
                        if (!org.daemoxcp.mail.security.InputValidator.isValidIp(ip)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.badIp"));
                            break;
                        }
                        try {
                            boolean removed = server.fail2banManager.permanent.removePermanentBan(ip);
                            response.put("success", true);
                            response.put("removed", removed);
                            response.put("message", I18n.tr(removed ? "server.f2b.permabanRemoved" : "server.f2b.permabanAbsent"));
                            server.audit.logAudit(removed ? "PERMABAN_REMOVED" : "PERMABAN_NOT_FOUND",
                                server.getClientIp(exchange), "target_ip=" + ip);
                        } catch (Exception e) {
                            response.put("success", false);
                            response.put("message", ErrorText.forPage("handleApiFail2ban", e));
                        }
                    }
                    case "permaban_list" -> {
                        java.util.List<String> fileList = server.fail2banManager.permanent.listPermanentBans();
                        java.util.Set<String> runtimeSet = server.fail2banManager.permanent.listPermanentBanRuntime();
                        JSONArray arr = new JSONArray();
                        for (String ip : fileList) {
                            arr.put(new JSONObject()
                                .put("ip", ip)
                                .put("at_runtime", runtimeSet.contains(ip)));
                        }
                        response.put("success", true);
                        response.put("permabans", arr);
                        response.put("count", fileList.size());
                        response.put("runtime_count", runtimeSet.size());
                    }
                    case "permaban_reload" -> {
                        boolean ok = server.fail2banManager.permanent.reloadPermanentBanFromFile();
                        response.put("success", ok);
                        response.put("message", ok
                            ? I18n.tr("server.f2b.permabanReloaded")
                            : I18n.tr("server.f2b.permabanReloadFailed"));
                        server.audit.logAudit(ok ? "PERMABAN_RELOADED" : "PERMABAN_RELOAD_FAILED",
                            server.getClientIp(exchange), "");
                    }
                    case "get_jail_config" -> {
                        String jailName = json.getString("jail");
                        if (!org.daemoxcp.mail.security.InputValidator.isValidJailName(jailName)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.badJail"));
                            break;
                        }
                        Fail2banManager.JailConfig cfg = server.fail2banManager.settings.getJailConfig(jailName);
                        if (cfg == null || !cfg.found) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.jailNotFound"));
                        } else {
                            response.put("success", true);
                            response.put("jail", cfg.name);
                            response.put("max_retry", cfg.maxRetry);
                            response.put("find_time", cfg.findTime);
                            response.put("ban_time", cfg.banTime);
                            response.put("enabled", cfg.enabled);
                            response.put("filter", cfg.filter == null ? "" : cfg.filter);
                            response.put("logpath", cfg.logpath == null ? "" : cfg.logpath);
                            // List of the ignoreip entries at runtime (more reliable than from the file)
                            JSONArray ignArr = new JSONArray();
                            for (String s : server.fail2banManager.settings.getIgnoreIps(jailName)) ignArr.put(s);
                            response.put("ignoreip", ignArr);
                        }
                    }
                    case "set_jail_filter" -> {
                        String jailName = json.getString("jail");
                        String filter = json.optString("filter", "");
                        if (!org.daemoxcp.mail.security.InputValidator.isValidJailName(jailName)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.badJail"));
                            break;
                        }
                        Fail2banManager.BanAction r = server.fail2banManager.settings.setJailFilter(jailName, filter);
                        response.put("success", r.success);
                        response.put("message", r.message);
                        server.audit.logAudit(r.success ? "FAIL2BAN_FILTER_CHANGED" : "FAIL2BAN_FILTER_CHANGE_FAILED",
                            server.getClientIp(exchange),
                            "jail=" + jailName + " filter=" + filter);
                    }
                    case "add_jail_ignoreip" -> {
                        String jailName = json.getString("jail");
                        String ip = json.optString("ip", "").trim();
                        if (!org.daemoxcp.mail.security.InputValidator.isValidJailName(jailName)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.badJail"));
                            break;
                        }
                        Fail2banManager.BanAction r = server.fail2banManager.settings.addIgnoreIp(jailName, ip);
                        response.put("success", r.success);
                        response.put("message", r.message);
                        server.audit.logAudit(r.success ? "FAIL2BAN_IGNOREIP_ADDED" : "FAIL2BAN_IGNOREIP_ADD_FAILED",
                            server.getClientIp(exchange),
                            "jail=" + jailName + " ip=" + ip);
                    }
                    case "remove_jail_ignoreip" -> {
                        String jailName = json.getString("jail");
                        String ip = json.optString("ip", "").trim();
                        if (!org.daemoxcp.mail.security.InputValidator.isValidJailName(jailName)) {
                            response.put("success", false);
                            response.put("message", I18n.tr("server.f2b.badJail"));
                            break;
                        }
                        Fail2banManager.BanAction r = server.fail2banManager.settings.removeIgnoreIp(jailName, ip);
                        response.put("success", r.success);
                        response.put("message", r.message);
                        server.audit.logAudit(r.success ? "FAIL2BAN_IGNOREIP_REMOVED" : "FAIL2BAN_IGNOREIP_REMOVE_FAILED",
                            server.getClientIp(exchange),
                            "jail=" + jailName + " ip=" + ip);
                    }
                    default -> {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badActionNamed", Map.of("action", String.valueOf(action))));
                    }
                }
            }

        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiFail2ban", e));
        }

        server.sendJsonResponse(exchange, response);
    }
}
