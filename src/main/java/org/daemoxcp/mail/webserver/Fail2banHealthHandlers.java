package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.util.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.Fail2banManager;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * fail2ban's health: the report of what works and what does not, with pf, and the repairs it offers.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in fail2banHealthHandlers.
 */
final class Fail2banHealthHandlers {

    private final SSLMailServer server;

    Fail2banHealthHandlers(SSLMailServer server) {
        this.server = server;
    }


    /**
     * The fail2ban package is named by ORIGIN, not by name.
     *
     * <p>The name carries the Python version of the moment in front, and it changes by itself under
     * your feet: here {@code py311-fail2ban} was written in three places, and on FreeBSD 15.1 today
     * that package no longer exists -- {@code pkg install -y py311-fail2ban} answers "No
     * packages available to install matching", while the good one is called
     * {@code py312-fail2ban}. That is, the "install fail2ban" button of the Firewall page could
     * not work. The origin, instead, never changes.
     */
    private static final String FAIL2BAN_ORIGIN = "security/py-fail2ban";

    /** To ASK for the installed version: pkg query wants a name, and here it goes by pattern. */
    private static final String FAIL2BAN_PACKAGE_GLOB = "py*-fail2ban";

    void handleApiFail2banHealth(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();
        try {
            if ("GET".equals(method)) {
                response = buildFail2banHealthReport();
            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
                if (body == null) { server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge")); return; }
                JSONObject req = new JSONObject(body);
                if (!server.validateCsrfForRequest(exchange, req)) { server.sendCsrfError(exchange); return; }
                String action = req.optString("action", "");
                String clientIp = server.getClientIp(exchange);
                switch (action) {
                    case "install_fail2ban" -> {
                        JSONObject r = installFail2ban();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_INSTALLED" : "FAIL2BAN_INSTALL_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "enable_at_boot" -> {
                        JSONObject r = enableFail2banAtBoot();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_ENABLED_AT_BOOT" : "FAIL2BAN_ENABLE_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "start_service" -> {
                        JSONObject r = startFail2banService();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_STARTED" : "FAIL2BAN_START_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "setup_mail_jail" -> {
                        org.daemoxcp.mail.security.Fail2banAutoSetup.run();
                        response.put("success", true);
                        response.put("message", I18n.tr("server.f2b.setupDone"));
                        server.logAudit("FAIL2BAN_AUTOSETUP_TRIGGERED", clientIp, "manual trigger from health page");
                    }
                    case "install_mail_jails" -> {
                        Fail2banManager.InstallResult res = server.fail2banManager.setup.installMailJails();
                        response.put("success", res.success);
                        response.put("message", res.success ? res.message : (res.error != null ? res.error : I18n.tr("server.install.failed")));
                        if (res.configPath != null) response.put("config_path", res.configPath);
                        server.logAudit(res.success ? "FAIL2BAN_MAIL_JAILS_INSTALLED" : "FAIL2BAN_MAIL_JAILS_FAILED",
                            clientIp, res.success ? res.configPath : (res.error != null ? res.error : ""));
                    }
                    case "repair_ban_action" -> {
                        JSONObject rr = org.daemoxcp.mail.security.BanActionRepair.repair();
                        response = rr;
                        server.logAudit(rr.optBoolean("success", false) ? "FAIL2BAN_BANACTION_REPAIRED"
                                                                 : "FAIL2BAN_BANACTION_REPAIR_FAILED",
                            clientIp, rr.optString("message", ""));
                    }
                    case "start_pf" -> {
                        JSONObject r = startPfService();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "PF_STARTED" : "PF_START_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "enable_pf_at_boot" -> {
                        JSONObject r = enablePfAtBoot();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "PF_ENABLED_AT_BOOT" : "PF_ENABLE_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "add_pf_anchor" -> {
                        JSONObject r = addPfAnchorF2b();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "PF_ANCHOR_ADDED" : "PF_ANCHOR_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "create_pf_conf_minimal" -> {
                        JSONObject r = createPfConfMinimal();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "PF_CONF_CREATED" : "PF_CONF_CREATE_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "load_pf_module" -> {
                        JSONObject r = loadPfModule();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "PF_MODULE_LOADED" : "PF_MODULE_LOAD_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "reload_fail2ban" -> {
                        JSONObject r = reloadFail2banAction();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_RELOADED" : "FAIL2BAN_RELOAD_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "restart_service" -> {
                        JSONObject r = restartFail2banService();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_RESTARTED" : "FAIL2BAN_RESTART_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "fix_all" -> {
                        JSONObject r = runFixAll();
                        response = r;
                        server.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_FIX_ALL_OK" : "FAIL2BAN_FIX_ALL_PARTIAL",
                            clientIp, r.optString("message", ""));
                    }
                    default -> {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badActionNamed", Map.of("action", action)));
                    }
                }
            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiFail2banHealth", e));
        }
        server.sendJsonResponse(exchange, response);
    }

    private JSONObject buildFail2banHealthReport() {
        JSONObject r = new JSONObject();
        JSONArray checks = new JSONArray();
        boolean f2bInstalled = java.nio.file.Files.exists(java.nio.file.Paths.get("/usr/local/bin/fail2ban-client"));
        checks.put(server.makeCheck("fail2ban-installed",
            I18n.tr("server.f2b.checkInstalled"),
            f2bInstalled,
            f2bInstalled ? (I18n.tr("server.f2b.pkgPresent") + " " + fail2banVersion())
                         : I18n.tr("server.f2b.pkgMissing"),
            f2bInstalled ? null : I18n.tr("server.f2b.impactInstalled"),
            f2bInstalled ? null : "install_fail2ban",
            f2bInstalled ? null : I18n.tr("server.runs", Map.of("command", "pkg install -y " + FAIL2BAN_ORIGIN))));
        boolean enabledAtBoot = isFail2banEnabledAtBoot();
        checks.put(server.makeCheck("fail2ban-enabled-boot",
            I18n.tr("server.f2b.checkBoot"),
            enabledAtBoot,
            enabledAtBoot ? "fail2ban_enable=YES in rc.conf" : I18n.tr("server.f2b.noBoot"),
            enabledAtBoot ? null : I18n.tr("server.f2b.impactBoot"),
            (enabledAtBoot || !f2bInstalled) ? null : "enable_at_boot",
            I18n.tr("server.runs", Map.of("command", "sysrc fail2ban_enable=YES"))));
        boolean f2bRunning = isFail2banRunning();
        checks.put(server.makeCheck("fail2ban-running",
            I18n.tr("server.f2b.checkRunning"),
            f2bRunning,
            f2bRunning ? I18n.tr("server.serviceRunning") : I18n.tr("server.serviceStopped"),
            f2bRunning ? null : I18n.tr("server.f2b.impactRunning"),
            (f2bRunning || !f2bInstalled) ? null : "start_service",
            I18n.tr("server.runs", Map.of("command", "service fail2ban start"))));
        boolean filterPresent = java.nio.file.Files.exists(java.nio.file.Paths.get("/usr/local/etc/fail2ban/filter.d/daemoxcp-mail-auth.conf"));
        boolean logPresent = java.nio.file.Files.exists(java.nio.file.Paths.get("/var/log/daemoxcp-mail-auth.log"));
        boolean jailPresent = false;
        try {
            java.nio.file.Path jl = java.nio.file.Paths.get("/usr/local/etc/fail2ban/jail.local");
            if (java.nio.file.Files.exists(jl)) {
                String c = java.nio.file.Files.readString(jl);
                jailPresent = c.contains("[daemoxcp-mail-auth]");
            }
        } catch (Exception ignored) {}
        boolean panelSetupOk = filterPresent && logPresent && jailPresent;
        String missingDetails = I18n.tr("server.f2b.missing", Map.of("items", ((filterPresent ? "" : "filter ") + (jailPresent ? "" : "jail ") + (logPresent ? "" : "log-file")).trim()));
        checks.put(server.makeCheck("panel-jail-configured",
            I18n.tr("server.f2b.checkPanelJail"),
            panelSetupOk,
            panelSetupOk ? I18n.tr("server.f2b.panelJailOk") : missingDetails.trim(),
            panelSetupOk ? null : I18n.tr("server.f2b.impactPanelJail"),
            (panelSetupOk || !f2bInstalled) ? null : "setup_mail_jail",
            I18n.tr("server.f2b.fixPanelJail")));

        // Jails for the mail services (Postfix, Dovecot, Roundcube, Rspamd)
        // DOUBLE check: the file exists AND the jails are really active in the Fail2ban runtime
        java.util.List<String> expectedMailJails = java.util.Arrays.asList("dovecot", "postfix-auth", "roundcube-auth", "rspamd");
        boolean mailFileExists = false;
        java.util.Set<String> jailsInFile = new java.util.HashSet<>();
        try {
            java.nio.file.Path mailLocal = java.nio.file.Paths.get("/usr/local/etc/fail2ban/jail.d/mail.local");
            if (java.nio.file.Files.exists(mailLocal)) {
                mailFileExists = true;
                String c = java.nio.file.Files.readString(mailLocal);
                for (String j : expectedMailJails) {
                    if (c.contains("[" + j + "]")) jailsInFile.add(j);
                }
            }
        } catch (Exception ignored) {}

        // Which jails are ACTIVE at runtime?
        // FIX (regression of the previous check): we used to parse the "Jail list:" line
        // of the global `fail2ban-client status` output. That parsing was fragile --
        // if the output format changes (whitespace, tab, encoding), ALL the jails
        // were marked as "not active" even if they were actually running normally.
        //
        // Robust approach: for each expected jail we run `status <jail>` --
        // if it returns normal output (not "does not exist") it means that the jail
        // IS loaded and active in the Fail2ban runtime.
        java.util.Set<String> activeJails = new java.util.HashSet<>();
        if (f2bRunning) {
            for (String jail : expectedMailJails) {
                var statusRes = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5),
                    "/usr/local/bin/fail2ban-client", "status", jail);
                String statusOut = statusRes.output();
                boolean notExists = statusOut.contains("does not exist") || statusOut.contains("not found")
                                 || statusOut.contains("Sorry, but the jail");
                if (statusRes.success() && !notExists) {
                    activeJails.add(jail);
                }
            }
        }

        // For every jail missing at runtime, find out WHY
        java.util.List<String> missingActive = new java.util.ArrayList<>();
        java.util.List<String> reasons = new java.util.ArrayList<>();
        for (String jail : expectedMailJails) {
            if (!activeJails.contains(jail)) {
                missingActive.add(jail);
                reasons.add(jail + ": " + diagnoseMailJailIssue(jail, jailsInFile.contains(jail)));
            }
        }

        boolean mailJailsActive = mailFileExists && missingActive.isEmpty();
        String detailStatus;
        if (mailJailsActive) {
            detailStatus = I18n.tr("server.f2b.mailJailsAll", Map.of("jails", String.join(", ", expectedMailJails)));
        } else if (mailFileExists) {
            detailStatus = I18n.tr("server.f2b.mailJailsSome", Map.of("n", missingActive.size(), "reasons", String.join(" | ", reasons)));
        } else {
            detailStatus = I18n.tr("server.f2b.mailJailsNone");
        }
        String impact = mailJailsActive ? null
            : I18n.tr("server.f2b.impactMailJails");

        // Appropriate fix:
        //   - missing file or jails not active at runtime -> install_mail_jails (regenerates mail.local
        //     with the correct paths, creates missing log files, rewrites filters, reload)
        //   - install_mail_jails is idempotent and handles all the cases, so it is always the
        //     safer choice compared with a reload alone
        String fixAction = null;
        String fixDesc = null;
        if (f2bInstalled && (!mailFileExists || !missingActive.isEmpty())) {
            fixAction = "install_mail_jails";
            fixDesc = I18n.tr("server.f2b.fixMailJails");
        }

        checks.put(server.makeCheck("mail-services-jails",
            I18n.tr("server.f2b.checkMailJails"),
            mailJailsActive,
            detailStatus,
            impact,
            fixAction,
            fixDesc));

        // ========== Are the jails watching files that can tell them something? ==========
        // The check above asks "is the jail loaded". roundcube-auth was, and the page
        // showed green while it was watching "userlogins" instead of the "userlogins.log" written
        // next to it: it would not have banned anyone, and precisely because the diagnosis saw
        // nothing wrong the "Fix all" button stayed hidden. This is the second question.
        // The green of this check must say "I looked at N jails and they are fine", never
        // "I found no problems" when the reason is that I looked at nothing: an empty list
        // as a result and an empty list from a failure are indistinguishable, and that
        // ambiguity is exactly the shape of the defect this check exists to
        // uncover. So we count, and the count ends up on screen.
        Fail2banManager.LogReview review = null;
        String reviewError = null;
        try {
            if (f2bRunning) review = server.fail2banManager.logChecks.reviewWatchedLogs();
        } catch (Exception e) { reviewError = ErrorText.detail("buildFail2banHealthReport", e); }

        boolean logOk;
        StringBuilder logDetail = new StringBuilder();
        if (!f2bRunning) {
            logOk = false;
            logDetail.append(I18n.tr("server.f2b.log.notRunning"));
        } else if (review == null) {
            logOk = false;
            logDetail.append(I18n.tr("server.f2b.log.examFailed"))
                        .append(reviewError != null ? (": " + reviewError) : "")
                        .append(". ").append(I18n.tr("server.f2b.log.lookedAtNothing"));
        } else if (review.reviewed.isEmpty()) {
            logOk = false;
            logDetail.append(I18n.tr("server.f2b.log.noFiles"));
        } else if (review.issues.isEmpty()) {
            logOk = true;
            logDetail.append(I18n.tr("server.f2b.log.allOk", Map.of("n", review.reviewed.size(), "jails", String.join(", ", review.reviewed))));
            if (!review.withoutLog.isEmpty())
                logDetail.append(". ").append(I18n.tr("server.f2b.log.withoutLog", Map.of("jails", String.join(", ", review.withoutLog))));
        } else {
            logOk = false;
            logDetail.append(I18n.tr("server.f2b.log.someBlind", Map.of("total", review.reviewed.size(), "n", review.issues.size()))).append(" ");
            boolean first = true;
            for (Fail2banManager.WrongLog sb : review.issues) {
                if (!first) logDetail.append(" | ");
                logDetail.append(sb.jail).append(": ").append(sb.reason);
                first = false;
            }
        }
        // ========== Does the command that bans exist on this system? ==========
        // The real cause of the most serious fault found so far. Five jails declared
        // "action = pf[...]", two did not: by not declaring it they inherited the default value of
        // jail.conf, built on iptables, which does not exist on FreeBSD. Those two detected,
        // counted the attempts and incremented the bans -- 14,370 and 46 on the 443 jail --
        // without blocking anything, and no screen could notice it because none of them
        // checked whether the ban command was a command. This one checks it.
        JSONObject diagBan = new JSONObject().put("broken", new JSONArray());
        boolean banRunnable = true;
        String banDetail;
        try {
            if (f2bRunning) diagBan = org.daemoxcp.mail.security.BanActionRepair.diagnosis();
        } catch (Exception ignored) { }
        JSONArray broken = diagBan.optJSONArray("broken");
        if (broken == null) broken = new JSONArray();
        if (!f2bRunning) {
            banRunnable = false;
            banDetail = I18n.tr("server.f2b.ban.notRunning");
        } else if (broken.length() == 0) {
            int reviewedBans = diagBan.optInt("reviewed", 0);
            JSONArray notJudged = diagBan.optJSONArray("not_judged");
            if (reviewedBans == 0) {
                banRunnable = false;
                banDetail = I18n.tr("server.f2b.ban.noneJudged");
            } else {
                banDetail = I18n.tr("server.f2b.ban.allOk", Map.of("n", reviewedBans));
                if (notJudged != null && notJudged.length() > 0) {
                    // Not judged is not passed. If a jail does not report its own action,
                    // most of the time it is because that action did not load -- that is, it
                    // does not ban at all -- and leaving the check green for the others would
                    // hide exactly the worst case behind the healthy majority.
                    banRunnable = false;
                    StringBuilder ng = new StringBuilder();
                    for (int i = 0; i < notJudged.length(); i++) {
                        JSONObject x = notJudged.getJSONObject(i);
                        if (ng.length() > 0) ng.append(" | ");
                        ng.append(x.optString("jail")).append(": ").append(x.optString("why"));
                        // The evidence next to the verdict: what fail2ban answered, and what it
                        // wrote in its own log. Without it, the line only says that it is not known.
                        String u = x.optString("output", "");
                        if (!u.isEmpty()) ng.append(" [").append(I18n.tr("server.f2b.ban.answers", Map.of("answer", u))).append("]");
                        String lg = x.optString("log", "");
                        if (!lg.isEmpty()) ng.append(" [fail2ban.log: ").append(lg.replace("\n", " ⏎ ")).append("]");
                    }
                    banDetail += ". " + I18n.tr("server.f2b.ban.notJudged", Map.of("jails", ng.toString()));
                }
            }
        } else {
            banRunnable = false;
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < broken.length(); i++) {
                JSONObject x = broken.getJSONObject(i);
                if (b.length() > 0) b.append(" | ");
                b.append(x.optString("jail")).append(": ").append(I18n.tr("server.f2b.ban.missingCommand", Map.of("command", x.optString("runnable"))));
            }
            banDetail = b.toString();
        }
        checks.put(server.makeCheck("ban-runnable",
            I18n.tr("server.f2b.ban.check"),
            banRunnable,
            banDetail,
            banRunnable ? null
                : I18n.tr("server.f2b.ban.impact"),
            (banRunnable || !f2bRunning) ? null : "repair_ban_action",
            I18n.tr("server.f2b.ban.fix")));

        // ========== Do the bans really reach pf? ==========
        // It is the deepest check the panel can do, and until now it lived only
        // in the comparison card: the verdict at the top said "All OK" while recidive
        // had a table that no rule reads. A summary that does not include the
        // most severe check is not a summary: it is the same half-truth that kept
        // a blind jail, and two that banned into thin air, hidden for months.
        boolean appliedBans = true;
        // Only jails that could not be read, and no fault found: it is not a fault, it is an "I could not
        // look" (2026-11-09: on the production server mailpanel-public "not measured" for a moment, with
        // the mail jails remedy, which does not touch it, and "if you do not fix it"). The reason is given
        // and a retry is asked for.
        boolean appliedBansUnmeasured = false;
        String appliedBansDetail;
        try {
            if (!f2bRunning) {
                appliedBans = false;
                appliedBansDetail = I18n.tr("server.f2b.pf.notRunning");
            } else {
                Fail2banManager.PfComparison cf = server.fail2banManager.pfCheck.compareBansWithPf();
                if (cf.totalUnmeasured() > 0) {
                    // Fail2ban not answering in time (a reload, a big log to reread) lasts a moment:
                    // a second read after a few seconds, before saying anything.
                    try { Thread.sleep(3000); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
                    cf = server.fail2banManager.pfCheck.compareBansWithPf();
                }
                int withoutRule = cf.totalWithoutRule();
                int notApplied = cf.totalNotApplied();
                int unmeasured = cf.totalUnmeasured();
                int ok = 0;
                for (Fail2banManager.JailPf j : cf.jails)
                    if (j.read && j.ruleVerified && j.rulePresent && !j.missingTable) ok++;

                StringBuilder d = new StringBuilder();
                if (withoutRule == 0 && notApplied == 0 && unmeasured == 0) {
                    d.append(I18n.tr("server.f2b.pf.allOk", Map.of("n", ok)));
                } else {
                    appliedBans = false;
                    appliedBansUnmeasured = withoutRule == 0 && notApplied == 0;
                    d.append(I18n.tr("server.f2b.pf.someOk", Map.of("ok", ok, "total", cf.jails.size())));
                    for (Fail2banManager.JailPf j : cf.jails) {
                        if (!j.read) {
                            d.append(" | ").append(j.jail).append(": ").append(j.note == null || j.note.isBlank()
                                    ? I18n.tr("server.f2b.pf.notMeasured")
                                    : I18n.tr("server.f2b.pf.notMeasuredWhy", Map.of("why", j.note.strip())));
                            continue;
                        }
                        if (j.missingTable) { d.append(" | ").append(j.jail).append(": ").append(I18n.tr("server.f2b.pf.noTable")); continue; }
                        if (j.ruleVerified && !j.rulePresent) {
                            d.append(" | ").append(j.jail).append(": ").append(I18n.tr("server.f2b.pf.noRule", Map.of("table", String.valueOf(j.table))));
                            continue;
                        }
                        if (!j.onlyInFail2ban.isEmpty())
                            d.append(" | ").append(j.jail).append(": ").append(I18n.tr("server.f2b.pf.notInFirewall", Map.of("ips", String.join(", ", j.onlyInFail2ban))));
                    }
                }
                appliedBansDetail = d.toString();
            }
        } catch (Exception e) {
            appliedBans = false;
            appliedBansDetail = I18n.tr("server.f2b.pf.compareFailed", Map.of("error", ErrorText.detail("buildFail2banHealthReport", e)));
        }
        if (appliedBansUnmeasured) {
            // No remedy to offer: regenerating the mail jails does not touch a jail that could not be read.
            checks.put(server.makeCheck("bans-applied-in-pf", I18n.tr("server.f2b.pf.check"), false, appliedBansDetail,
                    I18n.tr("server.f2b.pf.unmeasuredImpact"), null, null).put("unknown", true));
        } else {
            checks.put(server.makeCheck("bans-applied-in-pf",
                I18n.tr("server.f2b.pf.check"),
                appliedBans,
                appliedBansDetail,
                appliedBans ? null
                    : I18n.tr("server.f2b.pf.impact"),
                (appliedBans || !f2bInstalled) ? null : "install_mail_jails",
                I18n.tr("server.f2b.pf.fix")));
        }

        checks.put(server.makeCheck("mail-jails-logpath",
            I18n.tr("server.f2b.log.check"),
            logOk,
            logDetail.toString(),
            logOk ? null
                  : I18n.tr("server.f2b.log.impact"),
            (logOk || !f2bInstalled) ? null : "install_mail_jails",
            I18n.tr("server.f2b.log.fix")));

        // ========== pf check (FreeBSD firewall) ==========
        boolean pfEnabledAtBoot = isPfEnabledAtBoot();
        boolean pfRunning = isPfRunning();
        boolean pfConfExists = java.nio.file.Files.exists(java.nio.file.Paths.get("/etc/pf.conf"));
        boolean pfAnchorPresent = false;
        try {
            if (pfConfExists) {
                String pfConf = java.nio.file.Files.readString(java.nio.file.Paths.get("/etc/pf.conf"));
                pfAnchorPresent = org.daemoxcp.mail.security.Fail2banAutoSetup.hasF2bAnchor(pfConf);
            }
        } catch (Exception ignored) {}

        // Check of the pf kernel module (must come BEFORE all the rest of pf)
        boolean pfModuleLoaded = isPfModuleLoaded();
        boolean inJail = isRunningInsideFreebsdJail();
        checks.put(server.makeCheck("pf-module-loaded",
            I18n.tr("server.pf.checkModule"),
            pfModuleLoaded,
            pfModuleLoaded ? I18n.tr("server.pf.moduleLoaded")
                           : (inJail ? I18n.tr("server.pf.inJail")
                                     : I18n.tr("server.pf.moduleMissing")),
            pfModuleLoaded ? null
                : (inJail ? I18n.tr("server.pf.impactInJail")
                          : I18n.tr("server.pf.impactModule")),
            (pfModuleLoaded || inJail) ? null : "load_pf_module",
            I18n.tr("server.pf.fixModule")));

        // ========== Is the Fail2ban anchor reached? ==========
        // pf evaluates the rules in order and "quick" stops the evaluation at the first one that
        // matches. The Fail2ban rules are "block quick", but a "pass ... quick" that
        // comes BEFORE the f2b anchor wins: from those sources you do not get banned, and the bans
        // look executed. The panel writes its own anchor panel-fw at the end of pf.conf,
        // and that anchor contains "pass in quick from <panel_wl_cidrs>" and the geographic list:
        // if it ends up before f2b, the whitelist is no longer an intended precedence but an
        // exemption from bans that nobody knows about. Here the real order of the file is checked.
        boolean orderOk = true;
        String detailOrder;
        java.util.List<String> beforeF2b = new java.util.ArrayList<>();
        int f2bLine = -1;
        try {
            if (pfConfExists && pfAnchorPresent) {
                String[] lines = java.nio.file.Files.readString(
                    java.nio.file.Paths.get("/etc/pf.conf")).split("\n", -1);
                for (int i = 0; i < lines.length; i++) {
                    String t = lines[i].trim();
                    if (t.isEmpty() || t.startsWith("#")) continue;
                    if (f2bLine < 0 && (t.contains("anchor \"f2b/*\"") || t.contains("anchor f2b/*"))) {
                        f2bLine = i;
                        break;
                    }
                    // Only what can really make an inbound ban be bypassed.
                    // "pass out ... quick" concerns outbound traffic and is irrelevant:
                    // flagging it would turn a healthy pf.conf red, and a check that
                    // cries wolf stops being read.
                    if (t.startsWith("pass") && t.contains("quick")
                            && !t.matches("^pass\\s+out\\b.*")) {
                        beforeF2b.add(I18n.tr("server.pf.line", Map.of("n", i + 1)) + ": " + t);
                        continue;
                    }
                    // A preceding anchor counts only if it really contains a pass quick: we
                    // ask pf instead of assuming it from the name. If it cannot be read,
                    // we say so -- we do not acquit it.
                    if (t.startsWith("anchor ")) {
                        String name = t.substring(7).trim().replace("\"", "");
                        int sp = name.indexOf(' ');
                        if (sp > 0) name = name.substring(0, sp);
                        if (name.isEmpty() || name.equals("f2b/*")) continue;
                        var reg = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(10),
                            "/sbin/pfctl", "-a", name.replace("/*", ""), "-sr");
                        if (!reg.success()) {
                            beforeF2b.add(I18n.tr("server.pf.line", Map.of("n", i + 1)) + ": " + I18n.tr("server.pf.anchorUnreadable", Map.of("anchor", name)));
                            continue;
                        }
                        for (String rr : reg.output().split("\n")) {
                            String u = rr.trim();
                            if (u.startsWith("pass") && u.contains("quick")
                                    && !u.matches("^pass\\s+out\\b.*")) {
                                beforeF2b.add(I18n.tr("server.pf.line", Map.of("n", i + 1)) + ": " + I18n.tr("server.pf.anchorContains", Map.of("anchor", name, "rule", u)));
                                break;
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) { }

        if (!pfConfExists || !pfAnchorPresent) {
            detailOrder = I18n.tr("server.pf.order.noAnchor");
            orderOk = pfAnchorPresent;
        } else if (f2bLine < 0) {
            orderOk = false;
            detailOrder = I18n.tr("server.pf.order.lineNotFound");
        } else if (beforeF2b.isEmpty()) {
            detailOrder = I18n.tr("server.pf.order.ok", Map.of("n", f2bLine + 1));
        } else {
            orderOk = false;
            detailOrder = I18n.tr("server.pf.order.blocked", Map.of("n", f2bLine + 1, "count", beforeF2b.size(), "rules", String.join(" | ", beforeF2b)));
        }
        checks.put(server.makeCheck("pf-anchor-order",
            I18n.tr("server.pf.order.check"),
            orderOk,
            detailOrder,
            orderOk ? null
                : I18n.tr("server.pf.order.impact"),
            null,
            null));

        // Separate check for the existence of pf.conf (must come first)
        checks.put(server.makeCheck("pf-conf-exists",
            I18n.tr("server.pf.checkConf"),
            pfConfExists,
            pfConfExists ? I18n.tr("server.pf.confFound")
                         : I18n.tr("server.pf.confMissing"),
            pfConfExists ? null
                : I18n.tr("server.pf.impactConf"),
            pfConfExists ? null : "create_pf_conf_minimal",
            I18n.tr("server.pf.fixConf")));

        checks.put(server.makeCheck("pf-running",
            I18n.tr("server.pf.checkRunning"),
            pfRunning,
            pfRunning ? I18n.tr("server.pf.running")
                      : (pfConfExists ? I18n.tr("server.pf.confButStopped")
                                      : I18n.tr("server.pf.confMissingCannotStart")),
            pfRunning ? null
                : I18n.tr("server.pf.impactRunning"),
            (pfRunning || !pfConfExists) ? null : "start_pf",
            pfConfExists ? I18n.tr("server.pf.fixRunning") : null));

        checks.put(server.makeCheck("pf-enabled-boot",
            I18n.tr("server.pf.checkBoot"),
            pfEnabledAtBoot,
            pfEnabledAtBoot ? "pf_enable=YES in rc.conf" : I18n.tr("server.pf.noBoot"),
            pfEnabledAtBoot ? null : I18n.tr("server.pf.impactBoot"),
            (pfEnabledAtBoot || !pfConfExists) ? null : "enable_pf_at_boot",
            I18n.tr("server.runs", Map.of("command", "sysrc pf_enable=YES"))));

        checks.put(server.makeCheck("pf-anchor-f2b",
            I18n.tr("server.pf.checkAnchor"),
            pfAnchorPresent,
            pfAnchorPresent ? I18n.tr("server.pf.anchorPresent")
                            : (pfConfExists ? I18n.tr("server.pf.anchorMissing")
                                            : I18n.tr("server.pf.confNotExists")),
            pfAnchorPresent ? null
                : I18n.tr("server.pf.impactAnchor"),
            (pfAnchorPresent || !pfConfExists) ? null : "add_pf_anchor",
            I18n.tr("server.pf.fixAnchor")));

        // The overall verdict is read from the checks, not from a list of booleans written
        // by hand. That list was a second version of the same truth, and the two
        // diverged as soon as a check was added: the new check appeared red in the
        // list while at the top "All OK" remained and the button to fix it stayed hidden,
        // because nobody had remembered to name it here as well. By counting the red rows
        // the oversight is no longer possible.
        boolean allOk = true;
        boolean somethingToRepair = false;
        int unchecked = 0;
        for (int i = 0; i < checks.length(); i++) {
            JSONObject c = checks.getJSONObject(i);
            if (c.optBoolean("ok", false)) continue;
            // A check that could not look is not a fault: it does not ask for remedies, it asks for a retry.
            if (c.optBoolean("unknown", false)) { unchecked++; continue; }
            allOk = false;
            if (c.has("fix_action")) somethingToRepair = true;
        }
        r.put("can_fix_all", somethingToRepair);
        r.put("success", true);
        r.put("all_ok", allOk);
        r.put("unchecked", unchecked);
        r.put("checks", checks);
        // CSRF token state for the following POSTs
        try {
            // we reuse the exchange's session token -- it is obtained outside. Here we generate the check.
        } catch (Exception ignored) {}
        return r;
    }

    /**
     * Exact version of Fail2ban and of the package, as text.
     *
     * It serves to read the right documentation. The options of an action change between versions,
     * and a page read for the wrong version leads to writing a configuration that the
     * system rejects -- made worse by the fact that the rejection can be silent, as when a
     * jail is loaded without any action and keeps counting the attempts.
     */
    private String fail2banVersion() {
        StringBuilder b = new StringBuilder();
        try {
            var v = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(10),
                "/usr/local/bin/fail2ban-client", "--version");
            if (v.success() && v.output() != null && !v.output().isBlank())
                b.append(I18n.tr("server.f2b.versionIs", java.util.Map.of("v", String.valueOf(v.output().trim().split("\n")[0]))));
        } catch (Exception ignored) { }
        try {
            var p2 = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(10),
                "/usr/sbin/pkg", "query", "-g", "%n-%v", FAIL2BAN_PACKAGE_GLOB);
            if (p2.success() && p2.output() != null && !p2.output().isBlank()) {
                if (b.length() > 0) b.append(" — ");
                b.append(I18n.tr("server.f2b.packageIs", java.util.Map.of("p", String.valueOf(p2.output().trim().split("\n")[0]))));
            }
        } catch (Exception ignored) { }
        return b.length() == 0 ? I18n.tr("server.f2b.versionUnknown") : b.toString();
    }

    private boolean isFail2banEnabledAtBoot() {
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/sysrc", "-n", "fail2ban_enable");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).trim();
            p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
            return out.equalsIgnoreCase("YES");
        } catch (Exception e) {
            return false;
        }
    }

    private boolean isFail2banRunning() {
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/service", "fail2ban", "status");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
            return out.toLowerCase().contains("is running");
        } catch (Exception e) {
            return false;
        }
    }

    private JSONObject installFail2ban() {
        return SSLMailServer.onPackageTurn(I18n.tr("server.install.jobName", Map.of("component", "fail2ban")), this::runInstallFail2ban);
    }

    private JSONObject runInstallFail2ban() {
        JSONObject r = new JSONObject();
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/pkg", "install", "-y", FAIL2BAN_ORIGIN);
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            boolean done = p.waitFor(180, java.util.concurrent.TimeUnit.SECONDS);
            if (!done) { p.destroyForcibly(); r.put("success", false); r.put("message", I18n.tr("server.install.timeout")); return r; }
            int exit = p.exitValue();
            r.put("success", exit == 0);
            r.put("message", exit == 0 ? I18n.tr("server.f2b.installed") : "pkg install exit=" + exit);
            r.put("output", out.length() > 4000 ? out.substring(out.length() - 4000) : out);
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("runInstallFail2ban", e))));
            return r;
        }
    }

    private JSONObject enableFail2banAtBoot() {
        JSONObject r = new JSONObject();
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/sysrc", "fail2ban_enable=YES");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            p.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            r.put("success", p.exitValue() == 0);
            r.put("message", p.exitValue() == 0 ? I18n.tr("server.bootEnabled") : "sysrc exit=" + p.exitValue());
            r.put("output", out);
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("enableFail2banAtBoot", e))));
            return r;
        }
    }

    /** Checks whether the pf kernel module is loaded (kldstat). */
    /** The pf module in the kernel. Same implementation as Fail2banAutoSetup. */
    private boolean isPfModuleLoaded() {
        return org.daemoxcp.mail.security.Fail2banAutoSetup.pfModuleLoaded();
    }

    /** Checks whether the panel is running inside a FreeBSD jail (security.jail.jailed). */
    /** Inside a FreeBSD jail modules cannot be loaded. Same implementation. */
    private boolean isRunningInsideFreebsdJail() {
        return org.daemoxcp.mail.security.Fail2banAutoSetup.insideFreebsdJail();
    }

    /** Loads the pf kernel module with kldload. */
    private JSONObject loadPfModule() {
        JSONObject r = new JSONObject();
        try {
            if (isRunningInsideFreebsdJail()) {
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.loadInJail"));
                return r;
            }
            if (isPfModuleLoaded()) {
                r.put("success", true);
                r.put("message", I18n.tr("server.pf.alreadyLoaded"));
                return r;
            }
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/sbin/kldload", "pf");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            p.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            boolean ok = p.exitValue() == 0 && isPfModuleLoaded();
            r.put("success", ok);
            r.put("message", ok ? I18n.tr("server.pf.loaded") : I18n.tr("server.pf.loadFailed", Map.of("exit", p.exitValue())));
            r.put("output", out);

            // Persistence: add pf_load=YES to /boot/loader.conf if missing
            if (ok) {
                try {
                    java.nio.file.Path loaderConf = java.nio.file.Paths.get("/boot/loader.conf");
                    String content = java.nio.file.Files.exists(loaderConf)
                        ? java.nio.file.Files.readString(loaderConf) : "";
                    if (!content.contains("pf_load=")) {
                        java.nio.file.Files.writeString(loaderConf,
                            content + (content.endsWith("\n") || content.isEmpty() ? "" : "\n") + "pf_load=\"YES\"\n",
                            java.nio.file.StandardOpenOption.CREATE,
                            java.nio.file.StandardOpenOption.WRITE);
                    }
                } catch (Exception ignored) {}
            }
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("loadPfModule", e))));
            return r;
        }
    }

    private boolean isPfEnabledAtBoot() {
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/sysrc", "-n", "pf_enable");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).trim();
            p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
            return out.equalsIgnoreCase("YES");
        } catch (Exception e) { return false; }
    }

    /** pf on. The implementation lives in Fail2banAutoSetup, a single one for the whole panel. */
    private boolean isPfRunning() {
        return org.daemoxcp.mail.security.Fail2banAutoSetup.pfEnabled();
    }

    private JSONObject startPfService() {
        JSONObject r = new JSONObject();
        try {
            // PRE-FLIGHT 1: check that pf.conf exists
            java.nio.file.Path pfConfPath = java.nio.file.Paths.get("/etc/pf.conf");
            if (!java.nio.file.Files.exists(pfConfPath)) {
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.startNoConf"));
                return r;
            }

            // PRE-FLIGHT 2: pfctl -nf checks the syntax without loading the rules.
            // If the syntax is invalid, we do not start the service.
            // TODO: migrate to Shell.run when touched
            ProcessBuilder testPb = new ProcessBuilder("/sbin/pfctl", "-nf", "/etc/pf.conf");
            org.daemoxcp.mail.util.Shell.applyPath(testPb);
            testPb.redirectErrorStream(true);
            Process tp = testPb.start();
            String testOut = new String(tp.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            tp.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            if (tp.exitValue() != 0) {
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.startBadSyntax", Map.of("errors", testOut.trim())));
                r.put("output", testOut);
                return r;
            }

            // OK -- start
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/service", "pf", "start");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            p.waitFor(15, java.util.concurrent.TimeUnit.SECONDS);
            boolean ok = p.exitValue() == 0;
            // Check that it is now really in the "Enabled" state
            if (ok && !isPfRunning()) {
                ok = false;
                out += "\n\n" + I18n.tr("server.pf.stillDisabled");
            }
            r.put("success", ok);
            r.put("message", ok ? I18n.tr("server.pf.started") : I18n.tr("server.pf.startFailed", Map.of("exit", p.exitValue())));
            r.put("output", out);
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("startPfService", e))));
            return r;
        }
    }

    private JSONObject enablePfAtBoot() {
        JSONObject r = new JSONObject();
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/sysrc", "pf_enable=YES");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            p.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            r.put("success", p.exitValue() == 0);
            r.put("message", p.exitValue() == 0 ? I18n.tr("server.pf.bootEnabled") : "sysrc exit=" + p.exitValue());
            r.put("output", out);
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("enablePfAtBoot", e))));
            return r;
        }
    }

    /**
     * Creates /etc/pf.conf from scratch with MINIMAL and SAFE rules:
     *   - skip on lo (loopback is not filtered)
     *   - anchor "f2b/*" (Fail2ban can insert its block-quick rules here)
     *   - pass (permissive default: nothing is blocked apart from the banned IPs)
     *
     * The pf.conf of PfPolicy: SSH (the ports sshd listens on, and 22), mail, web, webmail
     * and the panel get in; the rest is dropped. The fail2ban blocks come first.
     *
     * Refused if pf.conf already exists (so as not to overwrite custom configs).
     */
    private JSONObject createPfConfMinimal() {
        JSONObject r = new JSONObject();
        try {
            java.nio.file.Path pfConfPath = java.nio.file.Paths.get("/etc/pf.conf");
            if (java.nio.file.Files.exists(pfConfPath)) {
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.confExistsUseAnchor"));
                return r;
            }
            // The same pf.conf the panel keeps at every start (PfPolicy): only what is needed gets in,
            // SSH included on the ports sshd listens on.
            String content = org.daemoxcp.mail.security.PfPolicy.renderNow();

            // Syntax test before writing to /etc/pf.conf:
            // we first write to a temp file, validate, then copy.
            java.nio.file.Path tmp = java.nio.file.Files.createTempFile("pf-conf-", ".tmp");
            java.nio.file.Files.writeString(tmp, content, java.nio.charset.StandardCharsets.UTF_8);
            // TODO: migrate to Shell.run when touched
            ProcessBuilder testPb = new ProcessBuilder("/sbin/pfctl", "-nf", tmp.toString());
            org.daemoxcp.mail.util.Shell.applyPath(testPb);
            testPb.redirectErrorStream(true);
            Process tp = testPb.start();
            String testOut = new String(tp.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            tp.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            if (tp.exitValue() != 0) {
                java.nio.file.Files.deleteIfExists(tmp);
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.badSyntax", Map.of("output", testOut)));
                return r;
            }
            // All OK, write
            java.nio.file.Files.move(tmp, pfConfPath);
            try { java.nio.file.Files.setPosixFilePermissions(pfConfPath,
                java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--")); } catch (Exception ignored) {}
            r.put("success", true);
            r.put("message", I18n.tr("server.pf.confCreated"));
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("createPfConfMinimal", e))));
            return r;
        }
    }

    /**
     * Runs all the necessary fixes in the correct order.
     * Returns a step-by-step report of what was done and what went wrong.
     *
     * Order:
     *  1. Install Fail2ban
     *  2. Enable Fail2ban at boot
     *  3. Setup daemoxcp-mail-auth jail
     *  4. Install mail jails (Postfix/Dovecot/Roundcube/Rspamd)
     *  5. Create a minimal /etc/pf.conf if missing
     *  6. Add anchor "f2b/*" to pf.conf if missing
     *  7. Enable pf at boot
     *  8. Start pf service
     *  9. Start Fail2ban service
     */
    private JSONObject runFixAll() {
        JSONObject r = new JSONObject();
        org.json.JSONArray steps = new org.json.JSONArray();
        boolean anyFailed = false;

        // Step 1: install Fail2ban
        boolean f2bInstalled = java.nio.file.Files.exists(java.nio.file.Paths.get("/usr/local/bin/fail2ban-client"));
        if (!f2bInstalled) {
            JSONObject res = installFail2ban();
            steps.put(server.buildStep("install_fail2ban", I18n.tr("server.f2bfix.installPkg"), res));
            if (!res.optBoolean("success")) anyFailed = true;
            f2bInstalled = res.optBoolean("success");
        } else {
            steps.put(server.buildSkipStep("install_fail2ban", I18n.tr("server.f2bfix.installed")));
        }

        // Step 2: enable at boot
        if (f2bInstalled && !isFail2banEnabledAtBoot()) {
            JSONObject res = enableFail2banAtBoot();
            steps.put(server.buildStep("enable_fail2ban_at_boot", I18n.tr("server.step.enableBoot", Map.of("service", "Fail2ban")), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else if (f2bInstalled) {
            steps.put(server.buildSkipStep("enable_fail2ban_at_boot", I18n.tr("server.f2bfix.bootAlready")));
        }

        // Step 3: setup daemoxcp-mail-auth jail (filter, log, jail entry)
        org.daemoxcp.mail.security.Fail2banAutoSetup.run();
        steps.put(server.buildStep("setup_panel_jail", I18n.tr("server.f2bfix.panelJail"),
            new JSONObject().put("success", true).put("message", I18n.tr("server.f2bfix.doneIdempotent"))));

        // Step 4: install mail jails (check file + runtime)
        try {
            java.nio.file.Path mailLocal = java.nio.file.Paths.get("/usr/local/etc/fail2ban/jail.d/mail.local");
            boolean mailFileOk = false;
            if (java.nio.file.Files.exists(mailLocal)) {
                String c = java.nio.file.Files.readString(mailLocal);
                mailFileOk = c.contains("[dovecot]") && c.contains("[postfix-auth]");
            }
            // Runtime check: all 4 jails active?
            java.util.Set<String> activeJailsNow = new java.util.HashSet<>();
            if (isFail2banRunning()) {
                try {
                    // TODO: migrate to Shell.run when touched
                    ProcessBuilder pb = new ProcessBuilder("/usr/local/bin/fail2ban-client", "status");
                    org.daemoxcp.mail.util.Shell.applyPath(pb);
                    pb.redirectErrorStream(true);
                    Process p = pb.start();
                    String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                    p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
                    java.util.regex.Matcher m = java.util.regex.Pattern.compile("Jail list:\\s*(.*)").matcher(out);
                    if (m.find()) for (String n : m.group(1).split(",")) activeJailsNow.add(n.trim());
                } catch (Exception ignored) {}
            }
            boolean allActive = activeJailsNow.contains("dovecot") && activeJailsNow.contains("postfix-auth");

            // "The file names the jails" and "the jails are on" do not say that they are watching
            // anything. With roundcube-auth both were true while the jail was watching an
            // empty file next to the one being written: here the step was skipped with the reason
            // "already configured and active", and the wrong path would have stayed forever.
            boolean wrongLogs = false;
            try {
                wrongLogs = !server.fail2banManager.logChecks.reviewWatchedLogs(activeJailsNow).issues.isEmpty();
            } catch (Exception ignored) { }

            // And not even "the jails are there and watch the right file" is enough: recidive had the
            // pf table and no rule reading it, so it banned into thin air, and this step
            // was skipped because the file named it and it was active. Every time the
            // gate looked at something easier than what matters, the fault got through.
            boolean withoutRule = false;
            try {
                withoutRule = server.fail2banManager.pfCheck.compareBansWithPf().totalWithoutRule() > 0;
            } catch (Exception ignored) { }

            if (f2bInstalled && (!mailFileOk || !allActive || wrongLogs || withoutRule)) {
                // Missing file OR runtime not aligned -> install (regenerates everything: correct
                // paths from the auto-detect, missing log files, updated filters, reload).
                // install_mail_jails is idempotent: safe to call even if almost everything is OK.
                Fail2banManager.InstallResult res = server.fail2banManager.setup.installMailJails();
                JSONObject jres = new JSONObject().put("success", res.success)
                    .put("message", res.success ? res.message : (res.error != null ? res.error : I18n.tr("server.operationFailed")));
                steps.put(server.buildStep("install_mail_jails",
                    I18n.tr("server.f2bfix.mailJails"), jres));
                if (!res.success) anyFailed = true;
            } else if (mailFileOk) {
                steps.put(server.buildSkipStep("install_mail_jails",
                    I18n.tr("server.f2bfix.mailJailsOk")));
            }
        } catch (Exception e) {
            steps.put(server.buildErrorStep("install_mail_jails", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("runFixAll", e)))));
            anyFailed = true;
        }

        // Step 4b: do the jails ban with a command that exists on this system?
        // Installing them is not enough: two of them inherited an action based on iptables, which
        // does not exist on FreeBSD, and banned into thin air, counting the bans as successful.
        try {
            JSONObject diag = org.daemoxcp.mail.security.BanActionRepair.diagnosis();
            JSONArray broken = diag.optJSONArray("broken");
            JSONArray notJudged = diag.optJSONArray("not_judged");
            boolean toRepair = (broken != null && broken.length() > 0)
                              || (notJudged != null && notJudged.length() > 0);
            if (toRepair) {
                JSONObject rr = org.daemoxcp.mail.security.BanActionRepair.repair();
                steps.put(server.buildStep("repair_ban_action",
                    I18n.tr("server.f2bfix.banAction"), rr));
                if (!rr.optBoolean("success", false)) anyFailed = true;
            } else {
                steps.put(server.buildSkipStep("repair_ban_action",
                    I18n.tr("server.f2bfix.banActionOk")));
            }
        } catch (Exception e) {
            steps.put(server.buildErrorStep("repair_ban_action", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("runFixAll", e)))));
            anyFailed = true;
        }

        // Step 5a: PRE-step -- check that we are NOT in a jail, and load the pf module
        boolean inJail = isRunningInsideFreebsdJail();
        if (inJail) {
            steps.put(server.buildErrorStep("load_pf_module",
                I18n.tr("server.f2bfix.inJail")));
            // skip all the pf steps
            r.put("success", false);
            r.put("steps", steps);
            r.put("message", I18n.tr("server.f2bfix.inJailDone"));
            return r;
        }
        boolean pfModuleLoaded = isPfModuleLoaded();
        if (!pfModuleLoaded) {
            JSONObject res = loadPfModule();
            steps.put(server.buildStep("load_pf_module", I18n.tr("server.f2bfix.loadModule"), res));
            if (!res.optBoolean("success")) {
                anyFailed = true;
                // Without the pf module, all the following steps would fail: stop here
                r.put("success", false);
                r.put("steps", steps);
                r.put("message", I18n.tr("server.f2bfix.moduleFailed"));
                return r;
            }
            pfModuleLoaded = true;
        } else {
            steps.put(server.buildSkipStep("load_pf_module", I18n.tr("server.pf.alreadyLoaded")));
        }

        // Step 5b: create /etc/pf.conf if missing
        boolean pfConfExists = java.nio.file.Files.exists(java.nio.file.Paths.get("/etc/pf.conf"));
        if (!pfConfExists) {
            JSONObject res = createPfConfMinimal();
            steps.put(server.buildStep("create_pf_conf", I18n.tr("server.f2bfix.createConf"), res));
            if (!res.optBoolean("success")) anyFailed = true;
            pfConfExists = res.optBoolean("success");
        } else {
            steps.put(server.buildSkipStep("create_pf_conf", I18n.tr("server.f2bfix.confExists")));
        }

        // Step 6: add anchor f2b if missing
        if (pfConfExists) {
            boolean anchorPresent = false;
            try {
                String c = java.nio.file.Files.readString(java.nio.file.Paths.get("/etc/pf.conf"));
                anchorPresent = org.daemoxcp.mail.security.Fail2banAutoSetup.hasF2bAnchor(c);
            } catch (Exception ignored) {}
            if (!anchorPresent) {
                JSONObject res = addPfAnchorF2b();
                steps.put(server.buildStep("add_pf_anchor", I18n.tr("server.f2bfix.addAnchor"), res));
                if (!res.optBoolean("success")) anyFailed = true;
            } else {
                steps.put(server.buildSkipStep("add_pf_anchor", I18n.tr("server.f2bfix.anchorPresent")));
            }
        }

        // Step 7: enable pf at boot
        if (pfConfExists && !isPfEnabledAtBoot()) {
            JSONObject res = enablePfAtBoot();
            steps.put(server.buildStep("enable_pf_at_boot", I18n.tr("server.step.enableBoot", Map.of("service", "pf")), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else if (pfConfExists) {
            steps.put(server.buildSkipStep("enable_pf_at_boot", I18n.tr("server.unbound.step.bootAlready", Map.of("service", "pf"))));
        }

        // Step 8: start pf
        if (pfConfExists && !isPfRunning()) {
            JSONObject res = startPfService();
            steps.put(server.buildStep("start_pf", I18n.tr("server.f2bfix.startPf"), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else if (pfConfExists) {
            steps.put(server.buildSkipStep("start_pf", I18n.tr("server.unbound.step.running", Map.of("service", "pf"))));
        }

        // Step 9: start Fail2ban
        if (f2bInstalled && !isFail2banRunning()) {
            JSONObject res = startFail2banService();
            steps.put(server.buildStep("start_fail2ban", I18n.tr("server.unbound.step.start", Map.of("service", "Fail2ban")), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else if (f2bInstalled) {
            steps.put(server.buildSkipStep("start_fail2ban", I18n.tr("server.unbound.step.running", Map.of("service", "Fail2ban"))));
        }

        r.put("success", !anyFailed);
        r.put("steps", steps);
        r.put("message", I18n.tr(anyFailed ? "server.unbound.someFailed" : "server.f2bfix.allDone"));
        return r;
    }

    /**
     * Adds the f2b anchor to /etc/pf.conf if missing. Safe operation:
     *  - does not remove existing rules
     *  - adds a single line "anchor \"f2b/*\""
     *  - backs up the file with a timestamp
     *  - if added, reloads pf with pfctl -f /etc/pf.conf
     */
    private JSONObject addPfAnchorF2b() {
        JSONObject r = new JSONObject();
        try {
            java.nio.file.Path pfConfPath = java.nio.file.Paths.get("/etc/pf.conf");
            if (!java.nio.file.Files.exists(pfConfPath)) {
                r.put("success", false);
                r.put("message", I18n.tr("server.f2bfix.anchorNoConf"));
                return r;
            }
            String content = java.nio.file.Files.readString(pfConfPath);
            if (org.daemoxcp.mail.security.Fail2banAutoSetup.hasF2bAnchor(content)) {
                r.put("success", true);
                r.put("message", I18n.tr("server.f2bfix.anchorAlready"));
                return r;
            }
            // Backup
            String bakPath = org.daemoxcp.mail.system.ConfigBackups.copy(pfConfPath).toString();
            // The anchor should go BEFORE the pass/block rules. The recommended position
            // is right after the tables, before the filter rules. Safe approach:
            // we append it at the end with a comment -- pf evaluates the anchors in order,
            // and for fail2ban (which blocks) at the end is fine anyway.
            String append = "\n# Fail2ban anchor (added by the panel)\nanchor \"f2b/*\"\n";
            java.nio.file.Files.writeString(pfConfPath,
                content + append,
                java.nio.charset.StandardCharsets.UTF_8);

            // Syntax test before reloading
            // TODO: migrate to Shell.run when touched
            ProcessBuilder testPb = new ProcessBuilder("/sbin/pfctl", "-nf", "/etc/pf.conf");
            org.daemoxcp.mail.util.Shell.applyPath(testPb);
            testPb.redirectErrorStream(true);
            Process tp = testPb.start();
            String testOut = new String(tp.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            tp.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            if (tp.exitValue() != 0) {
                // Rollback
                java.nio.file.Files.copy(java.nio.file.Paths.get(bakPath), pfConfPath,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                r.put("success", false);
                r.put("message", I18n.tr("server.f2bfix.anchorBadSyntax", Map.of("output", testOut)));
                return r;
            }
            // Live reload (only if pf is running, otherwise the anchor will be
            // loaded at the next start)
            String loadOut = "";
            if (isPfRunning()) {
                // TODO: migrate to Shell.run when touched
                ProcessBuilder loadPb = new ProcessBuilder("/sbin/pfctl", "-f", "/etc/pf.conf");
                org.daemoxcp.mail.util.Shell.applyPath(loadPb);
                loadPb.redirectErrorStream(true);
                Process lp = loadPb.start();
                loadOut = new String(lp.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                lp.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
                if (lp.exitValue() != 0) {
                    // Rollback if the load fails at runtime (the config was valid but the reload is refused?)
                    java.nio.file.Files.copy(java.nio.file.Paths.get(bakPath), pfConfPath,
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    // Re-load the backup version
                    // TODO: migrate to Shell.run when touched
                    new ProcessBuilder("/sbin/pfctl", "-f", "/etc/pf.conf").redirectErrorStream(true).start().waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
                    r.put("success", false);
                    r.put("message", I18n.tr("server.f2bfix.anchorReloadFailed", Map.of("output", loadOut)));
                    return r;
                }
            } else {
                loadOut = I18n.tr("server.f2bfix.anchorPfStopped");
            }

            r.put("success", true);
            r.put("message", I18n.tr("server.f2bfix.anchorAdded", Map.of("backup", bakPath)));
            r.put("output", loadOut);
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("addPfAnchorF2b", e))));
            return r;
        }
    }

    /**
     * Diagnoses why a mail jail is not active at runtime.
     * Checks in order: file, existing logpath, existing filter, errors from fail2ban-client.
     */
    private String diagnoseMailJailIssue(String jailName, boolean inFile) {
        if (!inFile) return I18n.tr("server.f2bfix.diag.notInFile");

        // Expected logpath for each mail jail (roundcube path auto-detected)
        String logpath = switch (jailName) {
            case "dovecot", "postfix-auth" -> "/var/log/maillog";
            case "roundcube-auth" -> {
                String detected = server.fail2banManager.setup.getRoundcubeUserloginsPath();
                yield detected != null ? detected : "/usr/local/www/roundcube/logs/userlogins";
            }
            case "rspamd" -> "/var/log/rspamd/rspamd.log";
            default -> null;
        };
        if (logpath != null && !java.nio.file.Files.exists(java.nio.file.Paths.get(logpath))) {
            return I18n.tr("server.f2bfix.diag.noLogpath", Map.of("path", logpath));
        }

        // Filter file
        String filterName = switch (jailName) {
            case "postfix-auth" -> "postfix-sasl";
            default -> jailName;
        };
        java.nio.file.Path filterPath = java.nio.file.Paths.get("/usr/local/etc/fail2ban/filter.d/" + filterName + ".conf");
        if (!java.nio.file.Files.exists(filterPath)) {
            return I18n.tr("server.f2bfix.diag.noFilter", Map.of("filter", filterName));
        }

        // Ask fail2ban-client for the specific reason
        var r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5),
            "/usr/local/bin/fail2ban-client", "status", jailName);
        String out = r.output();
        if (out.contains("does not exist") || out.contains("not found")
                || out.contains("Sorry, but the jail")) {
            return I18n.tr("server.f2bfix.diag.notLoaded");
        }
        if (!r.success()) {
            return "exit=" + r.exitCode() + " (" + (out.isBlank() ? I18n.tr("server.f2bfix.diag.noOutput") : out.trim().replace('\n', ' ')) + ")";
        }
        // If we are here, the status command answered normally (with the counters
        // "Currently failed", "Banned IP list", etc). The jail IS loaded and active,
        // but for some reason the calling check did not detect it. It is not an error
        // of the jail: we return a string that makes clear it is a false alarm.
        return I18n.tr("server.f2bfix.diag.activeAfterAll");
    }

    /**
     * Reloads Fail2ban with fail2ban-client reload.
     * Before the reload it ensures the prerequisites that could make the loading of
     * some jails fail (e.g. Roundcube's userlogins file).
     * If a single jail fails, fail2ban rejects the WHOLE reload -- so
     * it is always better to be proactive.
     */
    /**
     * Helper: converts a {@link org.daemoxcp.mail.util.Shell.Result} into a JSONObject
     * with success/message/output fields, reducing boilerplate.
     */
    private JSONObject shellResultToJson(org.daemoxcp.mail.util.Shell.Result r, String okMessage, String failPrefix) {
        return new JSONObject()
            .put("success", r.success())
            .put("message", r.success() ? okMessage
                : (r.timedOut() ? "TIMEOUT: " + failPrefix
                                : failPrefix + " exit=" + r.exitCode()))
            .put("output", r.output());
    }

    private JSONObject reloadFail2banAction() {
        // Prereq: Roundcube log file (if missing, the roundcube-auth jail makes the whole reload fail)
        try { server.fail2banManager.setup.ensureRoundcubeLoggingEnabled(); } catch (Exception ignored) {}
        var r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(15),
            "/usr/local/bin/fail2ban-client", "reload");
        return shellResultToJson(r, "Fail2ban reload OK", "Reload");
    }

    private JSONObject startFail2banService() {
        var r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(20),
            "/usr/sbin/service", "fail2ban", "start");
        return shellResultToJson(r, I18n.tr("server.f2bfix.serviceStarted"), "service start");
    }

    /**
     * Clean restart of the fail2ban service (equivalent of `service fail2ban restart`).
     * Unlike "reload", this kills the daemon and restarts it from scratch -- useful to
     * get out of confused states (e.g. after many consecutive reloads).
     * NB: it also resets the "Currently failed" and "Total failed" counters of all the jails.
     */
    private JSONObject restartFail2banService() {
        var r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30),
            "/usr/sbin/service", "fail2ban", "restart");
        return shellResultToJson(r, I18n.tr("server.f2bfix.restarted"), "service restart");
    }
}
