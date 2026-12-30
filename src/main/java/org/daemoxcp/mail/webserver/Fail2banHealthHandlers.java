package org.daemoxcp.mail.webserver;

import org.daemoxcp.mail.security.Fail2banClient;
import com.sun.net.httpserver.*;
import java.io.*;
import java.util.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.Fail2banManager;
import org.daemoxcp.mail.security.PfPolicy;
import org.daemoxcp.mail.util.ErrorText;
import org.daemoxcp.mail.util.FileText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * fail2ban's health: the report of what works and what does not, with pf, and the repairs it offers, which
 * {@link Fail2banRepairs} makes.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in fail2banHealthHandlers.
 */
final class Fail2banHealthHandlers {
    // The groups split out of this class (CLASS-SPLIT.md, stage 4j), each made with it
    final Fail2banRepairs repairs = new Fail2banRepairs(this);

    final SSLMailServer server;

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
    static final String FAIL2BAN_ORIGIN = "security/py-fail2ban";

    /** To ASK for the installed version: pkg query wants a name, and here it goes by pattern. */
    private static final String FAIL2BAN_PACKAGE_GLOB = "py*-fail2ban";

    /** Endpoint for Fail2ban diagnosis and automatic setup. */
    void handleApiFail2banHealth(HttpExchange exchange) throws IOException {
        try (org.daemoxcp.mail.security.PfTurnedOn.Hold page = org.daemoxcp.mail.security.PfTurnedOn.hold()) {
            answer(exchange);
        }
    }

    private void answer(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) {
            server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized"));
            return;
        }
        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();
        boolean turnedOn = false;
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
                turnedOn = Set.of("fix_all", "start_pf").contains(action) && !isPfRunning();
                switch (action) {
                    case "install_fail2ban" -> {
                        JSONObject r = repairs.installFail2ban();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_INSTALLED" : "FAIL2BAN_INSTALL_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "enable_at_boot" -> {
                        JSONObject r = repairs.enableFail2banAtBoot();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_ENABLED_AT_BOOT" : "FAIL2BAN_ENABLE_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "start_service" -> {
                        JSONObject r = repairs.startFail2banService();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_STARTED" : "FAIL2BAN_START_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "setup_mail_jail" -> {
                        org.daemoxcp.mail.security.Fail2banAutoSetup.run();
                        List<String> missing = org.daemoxcp.mail.security.Fail2banAutoSetup.missing();
                        response.put("success", missing.isEmpty());
                        response.put("message", missing.isEmpty() ? I18n.tr("server.f2b.setupDone")
                                : I18n.tr("server.f2b.setupMissing", Map.of("list", String.join(", ", missing))));
                        server.audit.logAudit("FAIL2BAN_AUTOSETUP_TRIGGERED", clientIp, "manual trigger from health page"
                                + (missing.isEmpty() ? "" : ": not there: " + String.join(", ", missing)));
                    }
                    case "install_mail_jails" -> {
                        Fail2banManager.InstallResult res = server.fail2banManager.setup.installMailJails();
                        response.put("success", res.success);
                        response.put("message", res.success ? res.message : (res.error != null ? res.error : I18n.tr("server.install.failed")));
                        if (res.configPath != null) response.put("config_path", res.configPath);
                        server.audit.logAudit(res.success ? "FAIL2BAN_MAIL_JAILS_INSTALLED" : "FAIL2BAN_MAIL_JAILS_FAILED",
                            clientIp, res.success ? res.configPath : (res.error != null ? res.error : ""));
                    }
                    case "repair_ban_action" -> {
                        JSONObject rr = org.daemoxcp.mail.security.BanActionRepair.repair();
                        response = rr;
                        server.audit.logAudit(rr.optBoolean("success", false) ? "FAIL2BAN_BANACTION_REPAIRED"
                                                                 : "FAIL2BAN_BANACTION_REPAIR_FAILED",
                            clientIp, rr.optString("message", ""));
                    }
                    case "start_pf" -> {
                        JSONObject r = repairs.startPfService();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "PF_STARTED" : "PF_START_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "enable_pf_at_boot" -> {
                        JSONObject r = repairs.enablePfAtBoot();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "PF_ENABLED_AT_BOOT" : "PF_ENABLE_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "add_pf_anchor" -> {
                        JSONObject r = repairs.addPfAnchorF2b();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "PF_ANCHOR_ADDED" : "PF_ANCHOR_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "create_pf_conf_minimal" -> {
                        JSONObject r = repairs.createPfConfMinimal();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "PF_CONF_CREATED" : "PF_CONF_CREATE_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "load_pf_module" -> {
                        JSONObject r = repairs.loadPfModule();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "PF_MODULE_LOADED" : "PF_MODULE_LOAD_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "reload_fail2ban" -> {
                        JSONObject r = repairs.reloadFail2banAction();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_RELOADED" : "FAIL2BAN_RELOAD_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "restart_service" -> {
                        JSONObject r = repairs.restartFail2banService();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_RESTARTED" : "FAIL2BAN_RESTART_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "fix_all" -> {
                        JSONObject r = repairs.runFixAll();
                        response = r;
                        server.audit.logAudit(r.optBoolean("success", false) ? "FAIL2BAN_FIX_ALL_OK" : "FAIL2BAN_FIX_ALL_PARTIAL",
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
        if (turnedOn && isPfRunning()) PfPolicy.closeWhatWasOpen();
    }

    /**
     * The expected mail jails fail2ban has loaded: `status <jail>` answers with the jail's status, not with "does
     * not exist".
     */
    private static java.util.Set<String> activeMailJails(java.util.List<String> expected) {
        java.util.Set<String> active = new java.util.HashSet<>();
        for (String jail : expected) {
            var statusRes = Fail2banClient.run(java.time.Duration.ofSeconds(5), "status", jail);
            String statusOut = statusRes.output();
            boolean notExists = statusOut.contains("does not exist") || statusOut.contains("not found")
                             || statusOut.contains("Sorry, but the jail");
            if (statusRes.success() && !notExists) active.add(jail);
        }
        return active;
    }

    /** A read started together with the others: its value, or the exception it ended with, as if read here. */
    private static <T> T joined(java.util.concurrent.CompletableFuture<T> read) {
        try {
            return read.join();
        } catch (java.util.concurrent.CompletionException e) {
            if (e.getCause() instanceof RuntimeException re) throw re;
            if (e.getCause() instanceof Error er) throw er;
            throw e;
        }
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
        // The four reads that ask fail2ban, started together and read below in the report's order: one after the
        // other they took 24 seconds on the VM (17/12/2026), about sixty fail2ban-client of 0.4 s each, and the
        // page waited for the slowest card. Each one keeps the request's language, for the texts it writes.
        java.util.concurrent.Executor together = job -> Thread.ofVirtual().name("fail2ban-health").start(job);
        java.util.List<String> expectedMailJails = java.util.Arrays.asList("dovecot", "postfix-auth", "roundcube-auth", "rspamd");
        java.util.concurrent.CompletableFuture<java.util.Set<String>> activeJailsRead = !f2bRunning
            ? java.util.concurrent.CompletableFuture.completedFuture(new java.util.HashSet<>())
            : java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> activeMailJails(expectedMailJails)), together);
        java.util.concurrent.CompletableFuture<Fail2banManager.LogReview> reviewRead = !f2bRunning
            ? java.util.concurrent.CompletableFuture.completedFuture(null)
            : java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(server.fail2banManager.logChecks::reviewWatchedLogs), together);
        java.util.concurrent.CompletableFuture<JSONObject> banRead = !f2bRunning
            ? java.util.concurrent.CompletableFuture.completedFuture(null)
            : java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(org.daemoxcp.mail.security.BanActionRepair::diagnosis), together);
        java.util.concurrent.CompletableFuture<Fail2banManager.PfComparison> pfRead = !f2bRunning
            ? java.util.concurrent.CompletableFuture.completedFuture(null)
            : java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(server.fail2banManager.pfCheck::compareBansWithPf), together);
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
                String c = FileText.read(jl);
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
        boolean mailFileExists = false;
        java.util.Set<String> jailsInFile = new java.util.HashSet<>();
        try {
            java.nio.file.Path mailLocal = java.nio.file.Paths.get("/usr/local/etc/fail2ban/jail.d/mail.local");
            if (java.nio.file.Files.exists(mailLocal)) {
                mailFileExists = true;
                String c = FileText.read(mailLocal);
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
        // IS loaded and active in the Fail2ban runtime (activeMailJails).
        java.util.Set<String> activeJails = joined(activeJailsRead);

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
            if (f2bRunning) review = joined(reviewRead);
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
            if (f2bRunning) diagBan = joined(banRead);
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
                Fail2banManager.PfComparison cf = joined(pfRead);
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

        pfChecks(checks);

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

    /** Somebody keeps pf's rules in a file of their own: which, and the lines the bans need in it, when they are not there. */
    String theirRules(String file) {
        java.util.List<String> lines = org.daemoxcp.mail.security.Fail2banAutoSetup.missingBanLines();
        String said = I18n.tr("server.pf.otherFile", Map.of("file", file));
        return lines.isEmpty() ? said : said + " " + I18n.tr("server.pf.otherLines", Map.of("lines", String.join("  |  ", lines)));
    }

    /** The rows of the firewall. With ipfw, and pf off, one only: the panel neither turns pf on beside it, nor offers to. */
    private void pfChecks(JSONArray checks) {
        if (!isPfRunning() && org.daemoxcp.mail.system.InTheWay.ipfw()) {
            checks.put(server.makeCheck("pf-ipfw", I18n.tr("server.pf.checkIpfw"), false, I18n.tr("server.installCheck.ipfw.text"),
                I18n.tr("server.pf.impactIpfw"), null, null));
            return;
        }
        String theirs = org.daemoxcp.mail.security.PfPolicy.theirFile();
        if (theirs != null) {
            boolean applied = isPfRunning() && org.daemoxcp.mail.security.Fail2banAutoSetup.missingBanLines().isEmpty();
            checks.put(server.makeCheck("pf-other-file", I18n.tr("server.pf.checkOther"), applied, theirRules(theirs), applied ? null : I18n.tr(isPfRunning() ? "server.pf.impactAnchor" : "server.pf.impactRunning"), null, null));
            return;
        }
        // ========== pf check (FreeBSD firewall) ==========
        boolean pfEnabledAtBoot = isPfEnabledAtBoot();
        boolean pfRunning = isPfRunning();
        boolean pfConfExists = java.nio.file.Files.exists(java.nio.file.Paths.get("/etc/pf.conf"));
        java.util.List<String> banLines = org.daemoxcp.mail.security.Fail2banAutoSetup.missingBanLines();
        boolean pfLinesPresent = banLines.isEmpty();
        boolean pfAnchorPresent = banLines.stream().noneMatch(l -> l.startsWith("anchor"));
        Map<String, String> missingLines = Map.of("lines", String.join("  |  ", banLines));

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
                String[] lines = FileText.read(java.nio.file.Paths.get("/etc/pf.conf")).split("\n", -1);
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
            !pfConfExists ? null : PfPolicy.whose() == PfPolicy.Whose.OTHERS ? I18n.tr("server.pf.fixRunningYours") : I18n.tr("server.pf.fixRunning")));

        checks.put(server.makeCheck("pf-enabled-boot",
            I18n.tr("server.pf.checkBoot"),
            pfEnabledAtBoot,
            pfEnabledAtBoot ? "pf_enable=YES in rc.conf" : I18n.tr("server.pf.noBoot"),
            pfEnabledAtBoot ? null : I18n.tr("server.pf.impactBoot"),
            (pfEnabledAtBoot || !pfConfExists) ? null : "enable_pf_at_boot",
            I18n.tr("server.runs", Map.of("command", "sysrc pf_enable=YES"))));

        checks.put(server.makeCheck("pf-anchor-f2b",
            I18n.tr("server.pf.checkAnchor"),
            pfLinesPresent,
            pfLinesPresent ? I18n.tr("server.pf.anchorPresent")
                           : (pfConfExists ? I18n.tr("server.pf.anchorMissing", missingLines)
                                           : I18n.tr("server.pf.confNotExists")),
            pfLinesPresent ? null
                : I18n.tr("server.pf.impactAnchor"),
            (pfLinesPresent || !pfConfExists) ? null : "add_pf_anchor",
            I18n.tr("server.pf.fixAnchor", missingLines)));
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
            var v = Fail2banClient.run(java.time.Duration.ofSeconds(10), "--version");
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

    boolean isFail2banEnabledAtBoot() {
        return org.daemoxcp.mail.util.RcValue.on(run(5, "/usr/sbin/sysrc", "-n", "fail2ban_enable").output());
    }

    /**
     * A command of this page, with its time limit. Until 15/12/2026 every call here read the command's output to its
     * end and only then waited with a limit: a command that hung held the page's request for good, and the limit never
     * fired. Out of time the command is stopped, and the exit is -1.
     */
    static org.daemoxcp.mail.util.Shell.Result run(int seconds, String... cmd) {
        return org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(seconds), cmd);
    }

    boolean isFail2banRunning() {
        return org.daemoxcp.mail.system.ServiceState.running("fail2ban");
    }

    /** The pf module in the kernel (kldstat). Same implementation as Fail2banAutoSetup. */
    boolean isPfModuleLoaded() {
        return org.daemoxcp.mail.security.Fail2banAutoSetup.pfModuleLoaded();
    }

    /** Inside a FreeBSD jail (security.jail.jailed) modules cannot be loaded. Same implementation. */
    boolean isRunningInsideFreebsdJail() {
        return org.daemoxcp.mail.security.Fail2banAutoSetup.insideFreebsdJail();
    }

    boolean isPfEnabledAtBoot() {
        return org.daemoxcp.mail.util.RcValue.on(run(5, "/usr/sbin/sysrc", "-n", "pf_enable").output());
    }

    /** pf on. The implementation lives in Fail2banAutoSetup, a single one for the whole panel. */
    boolean isPfRunning() {
        return org.daemoxcp.mail.security.Fail2banAutoSetup.pfEnabled();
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
                yield detected != null ? detected : "/usr/local/www/roundcube/logs/userlogins.log";
            }
            case "rspamd" -> "/var/log/rspamd/rspamd.log";
            default -> null;
        };
        if (logpath != null && !java.nio.file.Files.exists(java.nio.file.Paths.get(logpath))) {
            return I18n.tr("server.f2bfix.diag.noLogpath", Map.of("path", logpath));
        }

        // Filter file: the one the jail has now, which the page lets change
        String filterName = org.daemoxcp.mail.security.Fail2banJailSetup.filterOf(jailName);
        if (!org.daemoxcp.mail.security.Fail2banJailSetup.filterThere(filterName)) {
            return I18n.tr("server.f2bfix.diag.noFilter", Map.of("filter", filterName));
        }

        // Ask fail2ban-client for the specific reason
        var r = Fail2banClient.run(java.time.Duration.ofSeconds(5), "status", jailName);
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
}
