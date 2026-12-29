package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.util.logging.Level;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.BootEnvironments;
import org.daemoxcp.mail.system.BranchChange;
import org.daemoxcp.mail.system.CompatibilityChecks;
import org.daemoxcp.mail.system.ConfigJobs;
import org.daemoxcp.mail.system.Dovecot24Move;
import org.daemoxcp.mail.system.EverythingUpdate;
import org.daemoxcp.mail.system.ForeignClientCleanup;
import org.daemoxcp.mail.system.FreebsdPatches;
import org.daemoxcp.mail.system.FreebsdRelease;
import org.daemoxcp.mail.system.GuidedUpdate;
import org.daemoxcp.mail.system.JavaUpdate;
import org.daemoxcp.mail.system.Mysql84Move;
import org.daemoxcp.mail.system.PackageLocks;
import org.daemoxcp.mail.system.PackageMaintenance;
import org.daemoxcp.mail.system.PackageOverview;
import org.daemoxcp.mail.system.PackageRemoval;
import org.daemoxcp.mail.system.PanelBootStart;
import org.daemoxcp.mail.system.PanelUsage;
import org.daemoxcp.mail.system.PythonTransition;
import org.daemoxcp.mail.system.Relinking;
import org.daemoxcp.mail.system.RoundcubeDiagnostics;
import org.daemoxcp.mail.system.RoundcubeUpdate;
import org.daemoxcp.mail.system.RspamdCacheCleanup;
import org.daemoxcp.mail.system.ServerReboot;
import org.daemoxcp.mail.system.SystemChecks;
import org.daemoxcp.mail.system.UpdateManager;
import org.daemoxcp.mail.system.VersionJump;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The Updates page: the packages, FreeBSD, the jobs it starts and their logs.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in updateHandlers.
 */
final class UpdateHandlers {

    private final SSLMailServer server;

    UpdateHandlers(SSLMailServer server) {
        this.server = server;
    }

    // ============== CLAMAV HEALTH CHECK ==============
    /**
     * Package protection, updates and vulnerabilities.
     *
     * GET returns the state of the packages, which is the lightest read. Everything else
     * goes through POST with a CSRF token: even the pure reads, because they query the network
     * and last tens of seconds, and because the real actions (unlock, update) must not be
     * triggerable by a request prepared elsewhere.
     */
    void handleApiUpdates(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) { server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized")); return; }
        try {
            if ("GET".equals(exchange.getRequestMethod())) {
                server.sendJsonResponse(exchange, PackageOverview.packagesStatus());
                return;
            }
            if (!"POST".equals(exchange.getRequestMethod())) {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
            String body = server.readRequestBodyWithLimit(exchange);
            if (body == null) { server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge")); return; }
            JSONObject req = new JSONObject(body);
            if (!server.validateCsrfForRequest(exchange, req)) { server.sendCsrfError(exchange); return; }
            String action = req.optString("action", "");
            String ip = server.getClientIp(exchange);
            JSONObject response;

            switch (action) {
                case "packages_status" -> response = PackageOverview.packagesStatus();
                case "packages_overview" -> response = PackageOverview.packagesOverview();
                case "updates_status" -> response = PackageOverview.updatesStatus();
                case "compatibility" -> response = CompatibilityChecks.compatibilityReport();
                case "dovecot_config_dump" -> response = CompatibilityChecks.dumpDovecotConfig();
                case "dovecot_config_regen" -> {
                    // Rewrites only the configuration, without touching the packages. The
                    // confirmation typed by hand is there because the operation reloads a live service.
                    if (!"REGENERATE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = ConfigJobs.startDovecotRegeneration();
                    server.audit.logAudit("DOVECOT_CONFIG_REGEN", ip, response.optString("jobId", ""));
                }
                case "maintenance_preview" -> {
                    String now = org.daemoxcp.mail.system.PackageQueue.planNotNow();
                    response = now != null ? new JSONObject().put("success", false).put("error", now)
                             : PackageOverview.maintenancePreview();
                }
                case "plan" -> response = PackageMaintenance.maintenancePlan();
                case "mysql84_preflight" -> response = Mysql84Move.mysql84Preflight();
                case "dovecot24_preflight" -> response = Dovecot24Move.dovecot24Preflight();
                case "broken_libs" -> response = PackageRemoval.packagesWithMissingLibraries();
                case "mysql_client_diag" -> response = PanelUsage.mysqlClientDiagnostics();
                case "defaults_check" -> response = SystemChecks.defaultsConsistency();
                case "branch_status" -> response = BranchChange.branchStatus();
                case "package_turn" -> response = UpdateManager.packageTurn();
                case "branch_preview" -> response = BranchChange.branchPreview(req.optString("destination", ""));
                case "branch_change" -> {
                    // The confirmation is the name of the branch typed by hand, and the fingerprint is the
                    // one of the preview: only what was seen gets changed.
                    String target = req.optString("destination", "");
                    if (target.isEmpty() || !target.equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.updates.typeBranch"));
                        break;
                    }
                    response = BranchChange.startBranchChange(target, req.optString("fingerprint", ""));
                    server.audit.logAudit("PKG_BRANCH_CHANGE", ip, "to " + target + (response.optBoolean("success")
                            ? " (started, job " + response.optString("jobId") + ")" : " (not started: " + response.optString("error") + ")"));
                }
                // The panel version and the GitHub releases (ReleaseCheck): reading, checking now, the
                // daily check on or off; and the update with one click (PanelUpdate): where it is, and the start.
                case "panel_release" -> response = org.daemoxcp.mail.system.ReleaseCheck.status()
                        .put("update", org.daemoxcp.mail.system.PanelUpdate.status());
                case "panel_update_status" -> response = org.daemoxcp.mail.system.PanelUpdate.status();
                case "panel_update_start" -> {
                    if (!"INSTALL".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    String version = req.optString("version", "");
                    response = org.daemoxcp.mail.system.PanelUpdate.start(version);
                    server.audit.logAudit("PANEL_UPDATE", ip, response.optBoolean("success")
                            ? "to " + version + " started, log " + response.optString("log")
                            : "to " + (org.daemoxcp.mail.system.PanelUpdate.VERSION.matcher(version).matches() ? version : "?")
                              + " NOT started: " + response.optString("error", "?"));
                }
                case "panel_release_check" -> response = org.daemoxcp.mail.system.ReleaseCheck.checkNow();
                case "panel_release_auto" -> {
                    boolean on = req.optBoolean("enabled", true);
                    response = org.daemoxcp.mail.system.ReleaseCheck.setEnabled(on);
                    server.audit.logAudit(on ? "RELEASE_CHECK_ON" : "RELEASE_CHECK_OFF", ip, "daily check of " + org.daemoxcp.mail.system.ReleaseCheck.REPOSITORY + " releases");
                }
                case "system_report" -> response = SystemChecks.systemReport();
                case "os_status" -> response = SystemChecks.operatingSystem();
                case "reboot_preview" -> response = ServerReboot.restartServer(false, 1);
                // For the strip at the top of every page: is a restart needed? (finding 185)
                case "reboot_state" -> response = ServerReboot.rebootState();
                case "reboot_cancel" -> {
                    response = ServerReboot.cancelReboot();
                    server.audit.logAudit("SERVER_REBOOT_CANCEL", ip, response.optString("pid", ""));
                }
                case "reboot_now" -> {
                    if (!"REBOOT THE SERVER".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    server.audit.logAudit("SERVER_REBOOT", ip, "requested from the panel");
                    response = ServerReboot.restartServer(true, req.optInt("minutes", 1));
                }
                case "rc_state" -> response = PanelBootStart.autoStart();
                case "system_summary" -> response = SystemChecks.systemSummary();
                // Cloudflare's addresses (CloudflareRanges): "cf_intervals" shows the list in use without the network,
                // "cf_check" downloads the official lists and takes them if they pass the checks, as the daily check
                // does; "panel_port_from" chooses where the panel's port is let in from (PfPolicy).
                case "cf_intervals" -> response = org.daemoxcp.mail.security.CloudflareRanges.status()
                        .put("panelPort", org.daemoxcp.mail.security.PfPolicy.panelPortStatus());
                case "cf_check" -> response = org.daemoxcp.mail.security.CloudflareRanges.checkNow()
                        .put("panelPort", org.daemoxcp.mail.security.PfPolicy.panelPortStatus());
                case "cf_accept" -> {
                    response = org.daemoxcp.mail.security.CloudflareRanges.acceptPending()
                            .put("panelPort", org.daemoxcp.mail.security.PfPolicy.panelPortStatus());
                    server.audit.logAudit("CLOUDFLARE_LIST_TAKEN", ip, response.optBoolean("success")
                            ? "Cloudflare's lists kept aside (more than half of a family gone) taken by hand"
                            : "NOT taken: " + response.optString("error", "?"));
                }
                case "panel_port_from" -> {
                    String from = req.optString("from", "");
                    response = org.daemoxcp.mail.security.PfPolicy.setPanelFrom(from);
                    if (response.optBoolean("success"))
                        server.audit.logAudit("PANEL_PORT_FROM", ip, from + (response.optBoolean("cloudflareOnly") ? ": only Cloudflare's addresses reach the panel's port"
                                : ": the panel's port open to every address"));
                }
                // The provider's firewall: the Cloudflare list to put in it, and whether it is the
                // confirmed one (finding 245).
                case "provider_firewall" -> response = org.daemoxcp.mail.security.ProviderFirewall.state();
                // Outbound port 25 (finding 246): only the greeting of a big mail server is read.
                case "smtp_out" -> response = org.daemoxcp.mail.system.OutboundSmtp.check();
                // The installation from its beginning to its end; it also asks for the panel through Cloudflare.
                case "install_check" -> response = org.daemoxcp.mail.system.InstallCheck.report();
                // The server's clock, its time zone and the ones there are; and the zone alone changed, from the list.
                case "time_status" -> response = org.daemoxcp.mail.system.TimeSetup.status();
                case "time_zone" -> {
                    String before = org.daemoxcp.mail.system.SystemTimeZone.current(), zone = req.optString("zone", "");
                    response = org.daemoxcp.mail.system.TimeSetup.change(zone);
                    if (response.optBoolean("success")) server.audit.logAudit("SERVER_TIME_ZONE", ip, before + " -> " + zone);
                }
                case "time_clock" -> {
                    response = org.daemoxcp.mail.system.TimeSetup.clock();
                    if (response.optBoolean("success")) server.audit.logAudit("SERVER_CLOCK", ip, "ntpd on");
                }
                // Whom the server asks for names; the change begins here and goes on by itself.
                case "dns_status" -> response = org.daemoxcp.mail.system.DnsSetup.status();
                case "dns_check" -> response = org.daemoxcp.mail.system.DnsSetup.startCheck();
                case "dns_change" -> {
                    String before = String.valueOf(org.daemoxcp.mail.system.DnsSetup.now());
                    response = org.daemoxcp.mail.system.DnsSetup.start(req.optString("kind", ""), req.optString("servers", ""),
                            (done, now) -> server.audit.logAudit(done ? "SERVER_DNS" : "SERVER_DNS_NOT_CHANGED", ip, before + " -> " + now));
                }
                case "provider_firewall_ack" -> {
                    if (!"UPDATED".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    // "none": the provider has no firewall (true), or has one after all (false).
                    boolean about = req.has("none"), none = req.optBoolean("none", false);
                    response = about ? org.daemoxcp.mail.security.ProviderFirewall.noFirewall(none)
                            : org.daemoxcp.mail.security.ProviderFirewall.acknowledge(req.optString("fingerprint", ""));
                    server.audit.logAudit("PROVIDER_FIREWALL", ip, response.optBoolean("success")
                            ? !about ? "Cloudflare list confirmed in the provider firewall"
                                    : none ? "The provider has no firewall" : "The provider has a firewall"
                            : "NOT confirmed: " + response.optString("error", "?"));
                }
                case "rc_remove_preview" -> response = PanelBootStart.removePanelRcScript(false);
                case "rc_remove" -> {
                    if (!"REMOVE RC".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = PanelBootStart.removePanelRcScript(true);
                    server.audit.logAudit("RC_REMOVE", ip, response.optBoolean("success")
                            ? "boot start removed" : "NOT removed: " + response.optString("error", "?"));
                }
                case "rc_preview" -> response = PanelBootStart.panelRcScript(false);
                case "rc_install" -> {
                    if (!"INSTALL RC".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = PanelBootStart.panelRcScript(true);
                    server.audit.logAudit("RC_SCRIPT_INSTALL", ip, response.optString("path", ""));
                }
                case "os_upgrade_targets" -> response = FreebsdRelease.targetVersions();
                case "os_upgrade_preflight" -> response = FreebsdRelease.systemUpgradePreflight(
                        req.optString("target", "15.1"));
                case "os_upgrade_instructions" -> response = FreebsdRelease.systemUpgradeInstructions(
                        req.optString("target", "15.1"));
                case "os_upgrade_verify" -> response = SystemChecks.verifyAfterUpdate();
                case "jump_state" -> response = VersionJump.versionJumpStatus();
                case "be_list" -> response = BootEnvironments.bootEnvironments();
                // An interrupted package job: the warning, and closing it after checking.
                case "interruption_status" -> response = org.daemoxcp.mail.system.PackageRecovery.status();
                // Going back to the server as it was before a full reinstall (ReinstallReturn): the
                // current mail merged into it, bectl activate, and the restart in one minute.
                case "reinstall_way_back" -> {
                    if (!"GO BACK".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    String name = req.optString("name", "");
                    org.json.JSONArray lines = new org.json.JSONArray();
                    response = org.daemoxcp.mail.system.ReinstallReturn.goBack(name, lines::put);
                    response.put("log", lines);
                    server.audit.logAudit("REINSTALL_WAY_BACK", ip, (response.optBoolean("success") ? "activated " : "refused ")
                            + name + (response.optBoolean("success") ? ", " + response.optInt("merged") + " mail files merged" : ": " + response.optString("error")));
                    if (response.optBoolean("success")) response.put("reboot", ServerReboot.restartServer(true, 1));
                }
                case "interruption_dismiss" -> {
                    response = org.daemoxcp.mail.system.PackageRecovery.dismiss();
                    server.audit.logAudit("PKG_INTERRUPTION_CHECKED", ip, response.optBoolean("success")
                            ? "interrupted package job notice closed" : "close refused: packages still unprotected");
                }
                case "ssl_usage" -> response = PanelUsage.opensslUsage();
                case "removal_candidates" -> response = PackageRemoval.removalCandidates();
                case "panel_uses" -> response = PanelUsage.panelUsage(req.optString("name", ""));
                case "deep_scan" -> response = PackageRemoval.deepAnalysis(req.optString("name", ""));
                case "panel_env" -> response = BootEnvironments.panelBootEnvironment();
                case "dovecot24_preview" -> response = Dovecot24Move.dovecot24Preview();
                case "rspamd_timeout" -> response = CompatibilityChecks.rspamdTimeoutDiagnostics();
                case "web_diagnosis" -> response = org.daemoxcp.mail.system.WebDiagnostics.state();
                case "service_users" -> response = org.daemoxcp.mail.system.ServiceUsers.state();
                case "web443_status" -> response = org.daemoxcp.mail.system.WebProtection.state();
                case "web443_config" -> response = new JSONObject().put("success", true)
                        .put("configuration", org.daemoxcp.mail.system.WebProtection.configuration(
                                "/usr/local/etc/ssl/mail/fullchain.pem",
                                "/usr/local/etc/ssl/mail/privkey.pem"))
                        .put("filter", org.daemoxcp.mail.system.WebProtection.filter())
                        .put("jail", org.daemoxcp.mail.system.WebProtection.jail());
                case "mtasts_plan" -> response = org.daemoxcp.mail.system.MtaStsPlan.plan();
                case "mtasts_enable" -> {
                    if (!"ENABLE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = ConfigJobs.startMtaStsActivation();
                    server.audit.logAudit("MTASTS_ENABLE", ip, "started as job " + response.optString("jobId", ""));
                }
                case "web443_include" -> {
                    if (!"ADD".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = org.daemoxcp.mail.system.WebProtection.addInclude();
                    server.audit.logAudit("NGINX_INCLUDE", ip, response.optBoolean("success")
                            ? "include added" : "NOT added: " + response.optString("error", "?"));
                }
                case "web443_install" -> {
                    if (!"OPEN".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = org.daemoxcp.mail.system.WebProtection.install("", "");
                    server.audit.logAudit("WEB443_INSTALL", ip, response.optBoolean("success")
                            ? "443 open with minimal surface" : "NOT open: " + response.optString("error", "?"));
                }
                case "web443_jail" -> {
                    if (!"ENABLE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = org.daemoxcp.mail.system.WebProtection.installJail();
                    server.audit.logAudit("WEB443_JAIL", ip, response.optBoolean("success")
                            ? "jail active" : "NOT active: " + response.optString("error", "?"));
                }
                case "watch" -> response = org.daemoxcp.mail.system.StandardsWatch.check();
                case "watch_changes" -> response = org.daemoxcp.mail.system.StandardsWatch.whatChanged(
                        req.optString("rfc", ""),
                        // For an update, the new document and the panel's specification
                        // are two different numbers: the identifiers to cross-check are those
                        // of the specification, not of the document that updates it.
                        req.optString("reference", req.optString("rfc", "")));
                case "openssl_expiry" -> response = org.daemoxcp.mail.system.OpensslExpiry.state();
                case "port465_status" -> response = org.daemoxcp.mail.system.SubmissionPort.state();
                case "port465_apply" -> {
                    if (!"APPLY".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = org.daemoxcp.mail.system.SubmissionPort.apply();
                    server.audit.logAudit("PORT_465", ip, response.optBoolean("success")
                            ? "restriction applied" : "NOT applied: " + response.optString("error", "?"));
                }
                case "postfix_level" -> {
                    if (!"RAISE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = CompatibilityChecks.raisePostfixCompatibilityLevel(req.optString("level", ""));
                    server.audit.logAudit("POSTFIX_LEVEL", ip, req.optString("level", "")
                            + (response.optBoolean("success") ? " - done" : " - NOT done: "
                               + response.optString("error", "?")));
                }
                case "pkg_remove" -> {
                    if (!"REMOVE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = PackageRemoval.removePackage(req.optString("name", ""));
                    server.audit.logAudit("PKG_REMOVE", ip, req.optString("name", "")
                            + (response.optBoolean("success") ? " - removed" : " - NOT removed: "
                               + response.optString("error", "?")));
                }
                case "be_destroy" -> {
                    if (!"DELETE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = BootEnvironments.deleteBootEnvironment(req.optString("name", ""));
                    server.audit.logAudit("BE_DESTROY", ip, req.optString("name", "")
                            + (response.optBoolean("success") ? " - deleted"
                               : " - NOT deleted: " + response.optString("error", "?")));
                }
                case "jump_continue" -> {
                    if (!"CONTINUE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = VersionJump.startResumeVersionJump(req.optString("target", ""));
                    server.audit.logAudit("RELEASE_JUMP_CONTINUE", ip, response.optString("jobId", ""));
                }
                case "jump_cancel" -> {
                    if (!"CANCEL".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = VersionJump.cancelVersionJump();
                    server.audit.logAudit("RELEASE_JUMP_CANCELLED", ip, response.optBoolean("success") ? "cancelled" : "refused");
                }
                case "os_upgrade_prepare" -> {
                    if (!"PREPARE UPGRADE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = FreebsdRelease.startSystemPreparation(req.optString("target", ""));
                    server.audit.logAudit("OS_UPGRADE_PREPARE", ip, req.optString("target", ""));
                }
                case "updates_search" -> {
                    // Downloads catalogues, vulnerabilities and patches: installs nothing (finding 186).
                    if (!"SEARCH".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = FreebsdPatches.startUpdatesSearch();
                    server.audit.logAudit("UPDATES_SEARCH", ip, response.optString("jobId", response.optString("error", "")));
                }
                case "os_patch_install" -> {
                    // Downloads and installs the base system patches, with a boot environment first (finding 185).
                    if (!"INSTALL PATCHES".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = FreebsdPatches.startOsPatchInstall();
                    server.audit.logAudit("OS_PATCH_INSTALL", ip, response.optString("jobId", response.optString("error", "")));
                }
                case "os_fetch" -> {
                    if (!"FETCH UPDATES".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = FreebsdPatches.startSystemUpdateSearch();
                    server.audit.logAudit("OS_UPDATE_FETCH", ip, response.optString("jobId", ""));
                }
                case "python_preflight" -> response = PythonTransition.pythonPreflight();
                case "python_leftovers" -> response = PythonTransition.pythonLeftovers(false);
                case "python_leftovers_clean" -> {
                    if (!"CLEAN PYTHON".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = PythonTransition.pythonLeftovers(true);
                    server.audit.logAudit("PYTHON_LEFTOVERS_CLEAN", ip, response.optString("removed", ""));
                }
                case "python_move" -> {
                    if (!"MOVE PYTHON".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = PythonTransition.startPythonTransition(req.optString("signature", ""));
                    server.audit.logAudit("PYTHON_MOVE_STARTED", ip, response.optString("jobId", ""));
                }
                case "java_preflight" -> response = JavaUpdate.javaPreflight();
                case "java_status" -> response = JavaUpdate.javaUpdateStatus();
                case "java_update" -> {
                    if (!"UPGRADE JAVA".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    server.audit.logAudit("JAVA_UPDATE_STARTED", ip, "the panel will shut down");
                    response = JavaUpdate.startJavaUpdate(req.optString("signature", ""));
                }
                case "roundcube_preflight" -> response = RoundcubeUpdate.roundcubePreflight();
                case "roundcube_diag" -> response = RoundcubeDiagnostics.roundcubeDiagnostics();
                case "roundcube_nginx_preview" -> response = RoundcubeDiagnostics.repairNginxPathInfo(false);
                case "roundcube_nginx_fix" -> {
                    if (!"FIX NGINX".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = RoundcubeDiagnostics.repairNginxPathInfo(true);
                    server.audit.logAudit("ROUNDCUBE_NGINX_FIX", ip, response.optString("backup", ""));
                }
                case "roundcube_update" -> {
                    if (!"UPGRADE ROUNDCUBE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = RoundcubeUpdate.startRoundcubeUpdate(req.optString("signature", ""));
                    server.audit.logAudit("ROUNDCUBE_UPDATE_STARTED", ip, response.optString("jobId", ""));
                }
                case "clean_client" -> {
                    if (!"REMOVE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = ForeignClientCleanup.startForeignClientCleanup(
                            req.optString("foreign", ""), req.optString("correct", ""));
                    server.audit.logAudit("MYSQL_CLIENT_CLEANUP", ip, req.optString("foreign", ""));
                }
                case "relink" -> {
                    if (!"RELINK".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = Relinking.startRelinking();
                    server.audit.logAudit("RELINK_STARTED", ip, response.optString("jobId", ""));
                }
                case "rspamd_clean_cache" -> {
                    // It is a deletion: the confirmation is typed by hand, and the path does not
                    // come from the request but is fixed in the code.
                    if (!"DELETE CACHE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = RspamdCacheCleanup.startRspamdCacheCleanup();
                    server.audit.logAudit("RSPAMD_CACHE_CLEANED", ip, response.optString("jobId", ""));
                }
                case "mysql84_migrate" -> {
                    if (!"MIGRATE TO 8.4".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = Mysql84Move.startMysql84Migration(req.optString("signature", ""));
                    server.audit.logAudit("MYSQL84_MIGRATION_STARTED", ip, response.optString("jobId", ""));
                }
                case "dovecot24_move" -> {
                    if (!"MOVE TO DOVECOT 2.4".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = Dovecot24Move.startDovecot24Move(req.optString("signature", ""));
                    server.audit.logAudit("DOVECOT24_MOVE_STARTED", ip, response.optString("jobId", ""));
                }
                case "package_preflight" -> {
                    String now = org.daemoxcp.mail.system.PackageQueue.planNotNow();
                    response = now != null ? new JSONObject().put("success", false).put("error", now)
                             : GuidedUpdate.packagePreflight(req.optString("package", ""));
                }
                case "package_update" -> {
                    // The confirmation is the PACKAGE NAME typed by hand: that way you cannot
                    // update the wrong one by mistake after reading the report of
                    // another. An "are you sure?" would not prevent it.
                    String pk = req.optString("package", "");
                    if (!pk.equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false)
                                .put("error", I18n.tr("server.updates.typePackage"));
                        break;
                    }
                    response = GuidedUpdate.startGuidedUpdate(pk, req.optString("signature", ""));
                    server.audit.logAudit("GUIDED_UPDATE_STARTED", ip, pk + " -> " + response.optString("jobId", ""));
                }
                case "update_everything" -> {
                    // "Update all" (finding 207): the steps in order, each one with the fingerprint of the plan
                    // read, and the changes that the confirmation showed. The confirmation is the panel dialog
                    // that lists them all; the page sends the word, as for the plan of the other packages.
                    if (!"UPDATE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    java.util.List<EverythingUpdate.EverythingStep> steps = new java.util.ArrayList<>();
                    JSONArray list = req.optJSONArray("steps");
                    for (int i = 0; list != null && i < list.length(); i++) {
                        JSONObject st = list.optJSONObject(i);
                        steps.add(st == null ? null : new EverythingUpdate.EverythingStep(st.optString("kind", ""),
                                st.optString("package", ""), st.optString("signature", "")));
                    }
                    java.util.Map<String, String> approved = new java.util.HashMap<>();
                    JSONArray shown = req.optJSONArray("approved");
                    for (int i = 0; shown != null && i < shown.length(); i++) {
                        JSONObject a = shown.optJSONObject(i);
                        if (a != null) approved.put(a.optString("name", ""), a.optString("to", ""));
                    }
                    response = EverythingUpdate.startEverything(steps, approved);
                    java.util.List<String> names = new java.util.ArrayList<>();
                    for (EverythingUpdate.EverythingStep st : steps) if (st != null) names.add(st.name().isEmpty() ? st.kind() : st.name());
                    server.audit.logAudit("UPDATE_EVERYTHING_STARTED", ip, String.join(", ", names) + " -> " + response.optString("jobId", ""));
                }
                case "packages_lock" -> {
                    boolean lock = req.optBoolean("lock", true);
                    String only = req.optString("package", "");
                    response = PackageLocks.packagesLock(lock, only);
                    server.audit.logAudit(lock ? "PACKAGES_LOCKED" : "PACKAGES_UNLOCKED", ip,
                            (only.isEmpty() ? "all" : only) + " -> " + response.optInt("changed", 0) + " changed");
                }
                case "updates_apply" -> {
                    // The confirmation typed by hand is not red tape: it tells a reflex click
                    // apart from a decision. Here a live mail server is being modified.
                    if (!"UPDATE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = PackageMaintenance.startUnlockedPackagesUpdate(req.optString("signature", ""));
                    server.audit.logAudit("UPDATES_APPLY_STARTED", ip, response.optString("jobId", ""));
                }
                case "maintenance_run" -> {
                    if (!"MAINTENANCE".equals(req.optString("confirm", ""))) {
                        response = new JSONObject().put("success", false).put("error", I18n.tr("server.confirmMissing"));
                        break;
                    }
                    response = PackageMaintenance.startMaintenance(req.optString("signature", ""));
                    server.audit.logAudit("MAINTENANCE_STARTED", ip, response.optString("jobId", ""));
                }
                case "job_status" -> response = UpdateManager.jobStatus(req.optString("jobId", ""));
                // The on-disk logs of the jobs (JobJournal): they survive restarts, and are read from Diagnostics.
                case "journal_list" -> response = org.daemoxcp.mail.system.JobJournal.list(40);
                case "journal_read" -> response = org.daemoxcp.mail.system.JobJournal.read(req.optString("name", ""));
                default -> response = new JSONObject().put("success", false).put("error", I18n.tr("server.unknownAction"));
            }
            server.sendJsonResponse(exchange, response);
        } catch (java.io.IOException e) {
            // "Broken pipe" is not a server fault: it is the browser that closed before the
            // response was written, typically because the operation was taking long. The job
            // was done, the response was lost. Logging it as SEVERE with the whole stack trace
            // makes people believe something crashed, and that is exactly what happened on
            // 2026-08-31: an alarming message for a client that had gone away.
            String m = e.getMessage() == null ? "" : e.getMessage().toLowerCase();
            if (m.contains("broken pipe") || m.contains("insufficient bytes")
                    || m.contains("connection reset")) {
                SSLMailServer.LOGGER.info("/api/updates: the client closed the connection before the answer "
                        + "(the operation had already run). " + e.getMessage());
            } else {
                SSLMailServer.LOGGER.log(Level.SEVERE, "I/O error in /api/updates", e);
                try { server.sendJsonError(exchange, 500, I18n.tr("server.internalError")); } catch (Exception ignored) { }
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.SEVERE, "Error in /api/updates", e);
            server.sendJsonError(exchange, 500, I18n.tr("server.internalError"));
        }
    }
}
