package org.daemoxcp.mail.webserver;

import org.daemoxcp.mail.security.Fail2banClient;
import java.util.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.Fail2banManager;
import org.daemoxcp.mail.util.ErrorText;
import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.WholeFile;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The repairs the fail2ban health page offers, one by one and all together (fix_all): fail2ban installed, on at
 * boot, started or restarted, its ban action reloaded; pf's module loaded, pf started and on at boot, a minimal
 * pf.conf, the fail2ban anchor in it. Each answers a step the page shows.
 *
 * <p>Split out of {@link Fail2banHealthHandlers} (CLASS-SPLIT.md, stage 4j). Made with it, which it holds in health;
 * it holds this in repairs.
 */
final class Fail2banRepairs {

    private final Fail2banHealthHandlers health;

    Fail2banRepairs(Fail2banHealthHandlers health) {
        this.health = health;
    }

    /** "exit=N" for a page, or that the command ran out of its time. */
    private static String exitText(String what, org.daemoxcp.mail.util.Shell.Result r, int seconds) {
        return r.timedOut() ? I18n.tr("server.cmd.timedOut", Map.of("what", what, "s", String.valueOf(seconds)))
                : what + " exit=" + r.exitCode();
    }

    JSONObject installFail2ban() {
        return ServiceControl.onPackageTurn(I18n.tr("server.install.jobName", Map.of("component", "fail2ban")), this::runInstallFail2ban);
    }

    private JSONObject runInstallFail2ban() {
        JSONObject r = new JSONObject();
        try {
            org.daemoxcp.mail.util.Shell.Result run = Fail2banHealthHandlers.run(180, "/usr/sbin/pkg", "install", "-y", Fail2banHealthHandlers.FAIL2BAN_ORIGIN);
            String out = run.output();
            if (run.timedOut()) { r.put("success", false); r.put("message", I18n.tr("server.install.timeout")); return r; }
            int exit = run.exitCode();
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

    JSONObject enableFail2banAtBoot() {
        JSONObject r = new JSONObject();
        try {
            org.daemoxcp.mail.util.Shell.Result run = Fail2banHealthHandlers.run(10, "/usr/sbin/sysrc", "fail2ban_enable=YES");
            r.put("success", run.success());
            r.put("message", run.success() ? I18n.tr("server.bootEnabled") : exitText("sysrc", run, 10));
            r.put("output", run.output());
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("enableFail2banAtBoot", e))));
            return r;
        }
    }

    /** Loads the pf kernel module with kldload. */
    JSONObject loadPfModule() {
        JSONObject r = new JSONObject();
        try {
            if (health.isRunningInsideFreebsdJail()) {
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.loadInJail"));
                return r;
            }
            if (health.isPfModuleLoaded()) {
                r.put("success", true);
                r.put("message", I18n.tr("server.pf.alreadyLoaded"));
                return r;
            }
            org.daemoxcp.mail.util.Shell.Result run = Fail2banHealthHandlers.run(10, "/sbin/kldload", "pf");
            boolean ok = run.success() && health.isPfModuleLoaded();
            r.put("success", ok);
            r.put("message", ok ? I18n.tr("server.pf.loaded") : I18n.tr("server.pf.loadFailed", Map.of("exit", run.exitCode())));
            r.put("output", run.timedOut() ? exitText("kldload", run, 10) : run.output());

            // Persistence: add pf_load=YES to /boot/loader.conf if missing
            if (ok) {
                try {
                    java.nio.file.Path loaderConf = java.nio.file.Paths.get("/boot/loader.conf");
                    String content = java.nio.file.Files.exists(loaderConf)
                        ? FileText.read(loaderConf) : "";
                    if (!content.contains("pf_load=")) {
                        WholeFile.write(loaderConf,
                            content + (content.endsWith("\n") || content.isEmpty() ? "" : "\n") + "pf_load=\"YES\"\n");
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

    JSONObject startPfService() {
        JSONObject r = new JSONObject();
        try {
            if (!health.isPfRunning() && org.daemoxcp.mail.system.InTheWay.ipfw()) return r.put("success", false).put("message", I18n.tr("server.installCheck.ipfw.text"));
            String theirs = org.daemoxcp.mail.security.PfPolicy.theirFile();
            if (theirs != null) return r.put("success", false).put("message", I18n.tr("server.pf.otherFile", Map.of("file", theirs)));
            // PRE-FLIGHT 1: check that pf.conf exists
            java.nio.file.Path pfConfPath = java.nio.file.Paths.get("/etc/pf.conf");
            if (!java.nio.file.Files.exists(pfConfPath)) {
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.startNoConf"));
                return r;
            }

            // PRE-FLIGHT 2: pfctl -nf checks the syntax without loading the rules.
            // If the syntax is invalid, we do not start the service.
            org.daemoxcp.mail.util.Shell.Result test = Fail2banHealthHandlers.run(10, "/sbin/pfctl", "-nf", "/etc/pf.conf");
            String testOut = test.timedOut() ? exitText("pfctl -nf", test, 10) : test.output();
            if (!test.success()) {
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.startBadSyntax", Map.of("errors", testOut.trim())));
                r.put("output", testOut);
                return r;
            }

            // OK -- start
            org.daemoxcp.mail.util.Shell.Result start = Fail2banHealthHandlers.run(15, "/usr/sbin/service", "pf", "start");
            String out = start.timedOut() ? exitText("service pf start", start, 15) : start.output();
            boolean ok = start.success();
            // Check that it is now really in the "Enabled" state
            if (ok && !health.isPfRunning()) {
                ok = false;
                out += "\n\n" + I18n.tr("server.pf.stillDisabled");
            }
            // The panel's file is as it was when pf was last on: the ports and the choices of now go in.
            if (ok) org.daemoxcp.mail.security.PfPolicy.ensureAtBoot();
            r.put("success", ok);
            r.put("message", ok ? I18n.tr("server.pf.started") : I18n.tr("server.pf.startFailed", Map.of("exit", start.exitCode())));
            r.put("output", out);
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("startPfService", e))));
            return r;
        }
    }

    JSONObject enablePfAtBoot() {
        JSONObject r = new JSONObject();
        try {
            if (!health.isPfRunning() && org.daemoxcp.mail.system.InTheWay.ipfw()) return r.put("success", false).put("message", I18n.tr("server.installCheck.ipfw.text"));
            String theirs = org.daemoxcp.mail.security.PfPolicy.theirFile();
            if (theirs != null) return r.put("success", false).put("message", I18n.tr("server.pf.otherFile", Map.of("file", theirs)));
            org.daemoxcp.mail.util.Shell.Result run = Fail2banHealthHandlers.run(10, "/usr/sbin/sysrc", "pf_enable=YES");
            r.put("success", run.success());
            r.put("message", run.success() ? I18n.tr("server.pf.bootEnabled") : exitText("sysrc", run, 10));
            r.put("output", run.output());
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("enablePfAtBoot", e))));
            return r;
        }
    }

    /**
     * Creates /etc/pf.conf, the pf.conf of PfPolicy: SSH (the ports sshd listens on, and 22), mail, web, webmail and
     * the panel get in; the rest is dropped. The fail2ban blocks come first. Written through PfConfFile: only if pfctl
     * accepts it, in one step, 0644.
     *
     * Refused if pf.conf already exists (so as not to overwrite custom configs).
     */
    JSONObject createPfConfMinimal() {
        JSONObject r = new JSONObject();
        try {
            if (!health.isPfRunning() && org.daemoxcp.mail.system.InTheWay.ipfw()) return r.put("success", false).put("message", I18n.tr("server.installCheck.ipfw.text"));
            String theirs = org.daemoxcp.mail.security.PfPolicy.theirFile();
            if (theirs != null) return r.put("success", false).put("message", I18n.tr("server.pf.otherFile", Map.of("file", theirs)));
            if (java.nio.file.Files.exists(org.daemoxcp.mail.security.PfConfFile.path(), java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.confExistsUseAnchor"));
                return r;
            }
            // The same pf.conf the panel keeps at every start (PfPolicy): only what is needed gets in,
            // SSH included on the ports sshd listens on.
            String content = org.daemoxcp.mail.security.PfPolicy.renderNow();
            org.daemoxcp.mail.security.PfConfFile.Replaced replaced = org.daemoxcp.mail.security.PfConfFile.replace(content);
            if (!replaced.done()) {
                r.put("success", false);
                r.put("message", I18n.tr("server.pf.badSyntax", Map.of("output", replaced.refused())));
                return r;
            }
            r.put("success", true);
            r.put("message", I18n.tr("server.pf.confCreated"));
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("createPfConfMinimal", e))));
            return r;
        }
    }

    /** What came of the firewall's steps: whether one failed, and what is to be said of them, or null. */
    private record Firewall(boolean failed, String said) {}

    /** The firewall's part of {@link #runFixAll()}: the module, pf.conf, the lines of the bans, pf on. */
    private Firewall firewallSteps(org.json.JSONArray steps) {
        boolean anyFailed = false;
        // Step 5a: PRE-step -- check that we are NOT in a jail, and load the pf module
        if (health.isRunningInsideFreebsdJail()) {
            steps.put(health.server.services.buildErrorStep("load_pf_module",
                I18n.tr("server.f2bfix.inJail")));
            return new Firewall(true, I18n.tr("server.f2bfix.inJailDone"));
        }
        // ipfw is somebody's choice: pf is not turned on beside it, as at the installation. Until 29/12/2026 this did.
        if (!health.isPfRunning() && org.daemoxcp.mail.system.InTheWay.ipfw()) {
            steps.put(health.server.services.buildSkipStep("start_pf", I18n.tr("server.f2bfix.startPf")).put("message", I18n.tr("server.installCheck.ipfw.text")));
            return new Firewall(false, I18n.tr("server.installCheck.ipfw.text"));
        }
        // Their rules are in a file of their own: as with ipfw, what to add is said, and nothing is turned on or written.
        String otherFile = org.daemoxcp.mail.security.PfPolicy.theirFile();
        if (otherFile != null) {
            String said = health.theirRules(otherFile);
            steps.put(health.server.services.buildSkipStep("start_pf", I18n.tr("server.f2bfix.startPf")).put("message", said));
            return new Firewall(false, said);
        }
        if (!health.isPfModuleLoaded()) {
            JSONObject res = loadPfModule();
            steps.put(health.server.services.buildStep("load_pf_module", I18n.tr("server.f2bfix.loadModule"), res));
            if (!res.optBoolean("success")) {
                // Without the pf module, all the following steps would fail: stop here
                return new Firewall(true, I18n.tr("server.f2bfix.moduleFailed"));
            }
        } else {
            steps.put(health.server.services.buildSkipStep("load_pf_module", I18n.tr("server.pf.alreadyLoaded")));
        }

        // Step 5b: create /etc/pf.conf if missing
        boolean pfConfExists = java.nio.file.Files.exists(java.nio.file.Paths.get("/etc/pf.conf"));
        if (!pfConfExists) {
            JSONObject res = createPfConfMinimal();
            steps.put(health.server.services.buildStep("create_pf_conf", I18n.tr("server.f2bfix.createConf"), res));
            if (!res.optBoolean("success")) anyFailed = true;
            pfConfExists = res.optBoolean("success");
        } else {
            steps.put(health.server.services.buildSkipStep("create_pf_conf", I18n.tr("server.f2bfix.confExists")));
        }

        // Step 6: the lines of the bans
        if (pfConfExists) {
            boolean linesPresent = org.daemoxcp.mail.security.Fail2banAutoSetup.missingBanLines().isEmpty();
            if (!linesPresent) {
                JSONObject res = addPfAnchorF2b();
                steps.put(health.server.services.buildStep("add_pf_anchor", I18n.tr("server.f2bfix.addAnchor"), res));
                if (!res.optBoolean("success")) anyFailed = true;
            } else {
                steps.put(health.server.services.buildSkipStep("add_pf_anchor", I18n.tr("server.f2bfix.anchorPresent")));
            }
        }

        // Rules nobody here has read, and pf off: whoever wrote them turns it on, from its own row or from a terminal (as in DaemoxCP Web).
        // Until 29/12/2026 this turned it on, with the rules that might leave SSH out.
        boolean theirs = pfConfExists && !health.isPfRunning()
                && org.daemoxcp.mail.security.PfPolicy.whose() == org.daemoxcp.mail.security.PfPolicy.Whose.OTHERS;
        if (theirs) {
            steps.put(health.server.services.buildSkipStep("start_pf", I18n.tr("server.f2bfix.startPf")).put("message", I18n.tr("server.f2bfix.pfYours")));
            return new Firewall(anyFailed, I18n.tr("server.f2bfix.pfYours"));
        }

        // Step 7: enable pf at boot
        if (pfConfExists && !health.isPfEnabledAtBoot()) {
            JSONObject res = enablePfAtBoot();
            steps.put(health.server.services.buildStep("enable_pf_at_boot", I18n.tr("server.step.enableBoot", Map.of("service", "pf")), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else if (pfConfExists) {
            steps.put(health.server.services.buildSkipStep("enable_pf_at_boot", I18n.tr("server.repair.step.bootAlready", Map.of("service", "pf"))));
        }

        // Step 8: start pf
        if (pfConfExists && !health.isPfRunning()) {
            JSONObject res = startPfService();
            steps.put(health.server.services.buildStep("start_pf", I18n.tr("server.f2bfix.startPf"), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else if (pfConfExists) {
            steps.put(health.server.services.buildSkipStep("start_pf", I18n.tr("server.repair.step.running", Map.of("service", "pf"))));
        }
        return new Firewall(anyFailed, null);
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
     *  6. Add the lines of the bans to pf.conf, those that are missing
     *  7. Enable pf at boot
     *  8. Start pf service
     *  9. Start Fail2ban service
     */
    JSONObject runFixAll() {
        JSONObject r = new JSONObject();
        org.json.JSONArray steps = new org.json.JSONArray();
        boolean anyFailed = false;

        // Step 1: install Fail2ban
        boolean f2bInstalled = java.nio.file.Files.exists(java.nio.file.Paths.get("/usr/local/bin/fail2ban-client"));
        if (!f2bInstalled) {
            JSONObject res = installFail2ban();
            steps.put(health.server.services.buildStep("install_fail2ban", I18n.tr("server.f2bfix.installPkg"), res));
            if (!res.optBoolean("success")) anyFailed = true;
            f2bInstalled = res.optBoolean("success");
        } else {
            steps.put(health.server.services.buildSkipStep("install_fail2ban", I18n.tr("server.f2bfix.installed")));
        }

        // Step 2: enable at boot
        if (f2bInstalled && !health.isFail2banEnabledAtBoot()) {
            JSONObject res = enableFail2banAtBoot();
            steps.put(health.server.services.buildStep("enable_fail2ban_at_boot", I18n.tr("server.step.enableBoot", Map.of("service", "Fail2ban")), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else if (f2bInstalled) {
            steps.put(health.server.services.buildSkipStep("enable_fail2ban_at_boot", I18n.tr("server.f2bfix.bootAlready")));
        }

        // Step 3: setup daemoxcp-mail-auth jail (filter, log, jail entry)
        org.daemoxcp.mail.security.Fail2banAutoSetup.run();
        java.util.List<String> jailMissing = org.daemoxcp.mail.security.Fail2banAutoSetup.missing();
        steps.put(health.server.services.buildStep("setup_panel_jail", I18n.tr("server.f2bfix.panelJail"),
            new JSONObject().put("success", jailMissing.isEmpty()).put("message", jailMissing.isEmpty() ? I18n.tr("server.f2bfix.doneIdempotent")
                : I18n.tr("server.f2b.setupMissing", Map.of("list", String.join(", ", jailMissing))))));
        if (!jailMissing.isEmpty()) anyFailed = true;

        // Step 4: install mail jails (check file + runtime)
        try {
            java.nio.file.Path mailLocal = java.nio.file.Paths.get("/usr/local/etc/fail2ban/jail.d/mail.local");
            boolean mailFileOk = false;
            if (java.nio.file.Files.exists(mailLocal)) {
                String c = FileText.read(mailLocal);
                mailFileOk = c.contains("[dovecot]") && c.contains("[postfix-auth]");
            }
            // Runtime check: all 4 jails active?
            java.util.Set<String> activeJailsNow = new java.util.HashSet<>();
            if (health.isFail2banRunning()) {
                String out = Fail2banClient.run(java.time.Duration.ofSeconds(5), "status").output();
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("Jail list:\\s*(.*)").matcher(out);
                if (m.find()) for (String n : m.group(1).split(",")) activeJailsNow.add(n.trim());
            }
            boolean allActive = activeJailsNow.contains("dovecot") && activeJailsNow.contains("postfix-auth");

            // "The file names the jails" and "the jails are on" do not say that they are watching
            // anything. With roundcube-auth both were true while the jail was watching an
            // empty file next to the one being written: here the step was skipped with the reason
            // "already configured and active", and the wrong path would have stayed forever.
            boolean wrongLogs = false;
            try {
                wrongLogs = !health.server.fail2banManager.logChecks.reviewWatchedLogs(activeJailsNow).issues.isEmpty();
            } catch (Exception ignored) { }

            // And not even "the jails are there and watch the right file" is enough: recidive had the
            // pf table and no rule reading it, so it banned into thin air, and this step
            // was skipped because the file named it and it was active. Every time the
            // gate looked at something easier than what matters, the fault got through.
            boolean withoutRule = false;
            try {
                withoutRule = health.server.fail2banManager.pfCheck.compareBansWithPf().totalWithoutRule() > 0;
            } catch (Exception ignored) { }

            if (f2bInstalled && (!mailFileOk || !allActive || wrongLogs || withoutRule)) {
                // Missing file OR runtime not aligned -> install (regenerates everything: correct
                // paths from the auto-detect, missing log files, updated filters, reload).
                // install_mail_jails is idempotent: safe to call even if almost everything is OK.
                Fail2banManager.InstallResult res = health.server.fail2banManager.setup.installMailJails();
                JSONObject jres = new JSONObject().put("success", res.success)
                    .put("message", res.success ? res.message : (res.error != null ? res.error : I18n.tr("server.operationFailed")));
                steps.put(health.server.services.buildStep("install_mail_jails",
                    I18n.tr("server.f2bfix.mailJails"), jres));
                if (!res.success) anyFailed = true;
            } else if (mailFileOk) {
                steps.put(health.server.services.buildSkipStep("install_mail_jails",
                    I18n.tr("server.f2bfix.mailJailsOk")));
            }
        } catch (Exception e) {
            steps.put(health.server.services.buildErrorStep("install_mail_jails", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("runFixAll", e)))));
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
                steps.put(health.server.services.buildStep("repair_ban_action",
                    I18n.tr("server.f2bfix.banAction"), rr));
                if (!rr.optBoolean("success", false)) anyFailed = true;
            } else {
                // No active jail (Fail2ban stopped: it is started as the last step) is not "every jail is right".
                steps.put(health.server.services.buildSkipStep("repair_ban_action",
                    I18n.tr(diag.optInt("reviewed") > 0 ? "server.f2bfix.banActionOk" : "server.f2bfix.banActionNone")));
            }
        } catch (Exception e) {
            steps.put(health.server.services.buildErrorStep("repair_ban_action", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("runFixAll", e)))));
            anyFailed = true;
        }

        // Steps 5 to 8: the firewall
        Firewall firewall = firewallSteps(steps);
        if (firewall.failed()) anyFailed = true;

        // Step 9: start Fail2ban
        if (f2bInstalled && !health.isFail2banRunning()) {
            JSONObject res = startFail2banService();
            steps.put(health.server.services.buildStep("start_fail2ban", I18n.tr("server.repair.step.start", Map.of("service", "Fail2ban")), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else if (f2bInstalled) {
            steps.put(health.server.services.buildSkipStep("start_fail2ban", I18n.tr("server.repair.step.running", Map.of("service", "Fail2ban"))));
        }

        r.put("success", !anyFailed);
        r.put("steps", steps);
        if (firewall.said() != null && (firewall.failed() || !anyFailed)) r.put("message", firewall.said());
        else if (anyFailed) r.put("message", I18n.tr("server.repair.someFailed"));
        else r.put("message", I18n.tr("server.f2bfix.allDone"));
        return r;
    }

    /**
     * Adds to /etc/pf.conf the lines of the bans it does not have ({@code Fail2banAutoSetup.missingBanLines}). Safe operation:
     *  - does not remove existing rules
     *  - adds them above the first rule: below one of somebody's own with "quick" they would not be looked at
     *  - only a text pfctl accepts replaces pf.conf, in one step, with a copy of the one before (PfConfFile)
     *  - if pf is running it loads it, and if pf refuses it the pf.conf of before goes back
     */
    JSONObject addPfAnchorF2b() {
        JSONObject r = new JSONObject();
        try {
            String theirs = org.daemoxcp.mail.security.PfPolicy.theirFile();
            if (theirs != null) return r.put("success", false).put("message", I18n.tr("server.pf.otherFile", Map.of("file", theirs)));
            java.nio.file.Path pfConfPath = org.daemoxcp.mail.security.PfConfFile.path();
            if (!java.nio.file.Files.exists(pfConfPath)) {
                r.put("success", false);
                r.put("message", I18n.tr("server.f2bfix.anchorNoConf"));
                return r;
            }
            String content = FileText.read(pfConfPath);
            java.util.List<String> missing = org.daemoxcp.mail.security.Fail2banAutoSetup.missingBanLines(content);
            if (missing.isEmpty()) {
                r.put("success", true);
                r.put("message", I18n.tr("server.f2bfix.anchorAlready"));
                return r;
            }
            org.daemoxcp.mail.security.PfConfFile.Replaced replaced = org.daemoxcp.mail.security.PfConfFile.replace(
                    org.daemoxcp.mail.security.Fail2banAutoSetup.withBanLines(content, missing));
            if (!replaced.done()) {
                r.put("success", false);
                r.put("message", I18n.tr("server.f2bfix.anchorBadSyntax", Map.of("output", replaced.refused())));
                return r;
            }
            // Live reload (only if pf is running, otherwise the anchor will be
            // loaded at the next start)
            String loadOut = "";
            if (health.isPfRunning()) {
                String refused = org.daemoxcp.mail.security.PfConfFile.loadOrPutBack(content);
                if (refused != null) {
                    r.put("success", false);
                    r.put("message", I18n.tr("server.f2bfix.anchorReloadFailed", Map.of("output", refused)));
                    return r;
                }
            } else {
                loadOut = I18n.tr("server.f2bfix.anchorPfStopped");
            }

            r.put("success", true);
            r.put("message", I18n.tr("server.f2bfix.anchorAdded", Map.of("backup", String.valueOf(replaced.backup()))));
            r.put("output", loadOut);
            return r;
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("addPfAnchorF2b", e))));
            return r;
        }
    }

    /**
     * A command's answer for the page: success, the message (okMessage, else the command's exit or that it ran out of
     * its time, in the panel's language: {@link #exitText}) and its output.
     */
    private static JSONObject shellResultToJson(org.daemoxcp.mail.util.Shell.Result r, String okMessage, String what,
                                                int seconds) {
        return new JSONObject()
            .put("success", r.success())
            .put("message", r.success() ? okMessage : exitText(what, r, seconds))
            .put("output", r.output());
    }

    /**
     * Reloads Fail2ban with fail2ban-client reload.
     * Before the reload it ensures the prerequisites that could make the loading of
     * some jails fail (e.g. Roundcube's userlogins file).
     * If a single jail fails, fail2ban rejects the WHOLE reload -- so
     * it is always better to be proactive.
     */
    JSONObject reloadFail2banAction() {
        // Prereq: Roundcube log file (if missing, the roundcube-auth jail makes the whole reload fail)
        try { health.server.fail2banManager.setup.ensureRoundcubeLoggingEnabled(); } catch (Exception ignored) {}
        var r = Fail2banClient.run(java.time.Duration.ofSeconds(15), "reload");
        return shellResultToJson(r, I18n.tr("server.f2bm.reloaded"), "fail2ban-client reload", 15);
    }

    JSONObject startFail2banService() {
        var r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(20),
            "/usr/sbin/service", "fail2ban", "start");
        return shellResultToJson(r, I18n.tr("server.f2bfix.serviceStarted"), "service fail2ban start", 20);
    }

    /**
     * Clean restart of the fail2ban service (equivalent of `service fail2ban restart`).
     * Unlike "reload", this kills the daemon and restarts it from scratch -- useful to
     * get out of confused states (e.g. after many consecutive reloads).
     * NB: it also resets the "Currently failed" and "Total failed" counters of all the jails.
     */
    JSONObject restartFail2banService() {
        var r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30),
            "/usr/sbin/service", "fail2ban", "restart");
        return shellResultToJson(r, I18n.tr("server.f2bfix.restarted"), "service fail2ban restart", 30);
    }
}
