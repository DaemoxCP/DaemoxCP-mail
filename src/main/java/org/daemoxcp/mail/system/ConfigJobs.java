package org.daemoxcp.mail.system;

import java.util.LinkedHashMap;
import java.util.Map;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.TemporaryFiles;
import org.json.JSONObject;

/**
 * The jobs that write the mail configuration again: MTA-STS switched on, a domain set up, Dovecot's configuration
 * regenerated and checked.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class ConfigJobs {

    private ConfigJobs() {}

    // ===================== the two jobs =====================

    /**
     * The MTA-STS activation as a background job.
     *
     * Issuing the certificate takes longer than a proxy's time limit: kept inside
     * an HTTP request, the browser receives an error page while on the server
     * the operation continues, and whoever is watching is left not knowing what happened to a
     * production certificate. Here the request returns immediately with an identifier and the
     * page follows the progress, as for the package updates.
     */
    public static JSONObject startMtaStsActivation() {
        String id = "mtasts-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "mtasts");
        UpdateManager.JOBS.put(id, j);
        Thread t = UpdateManager.localizedThread(j, () -> {
            j.status = "running";
            try {
                org.json.JSONObject outcome = org.daemoxcp.mail.system.MtaStsSetup.run(j);
                j.write("");
                j.write(outcome.optString("note", outcome.optString("error", "")));
                j.write("");
                j.write("--- " + I18n.tr("server.um.x.fullResult") + " ---");
                j.write(outcome.toString(2));
                j.status = outcome.optBoolean("success", false) ? "completed" : "error";
                if (!outcome.optBoolean("success", false))
                    j.errorMessage = outcome.optString("error", I18n.tr("server.um.x.seqInterrupted"));
            } catch (Exception e) {
                j.status = "error";
                j.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("ConfigJobs", e);
                j.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
            } finally {
                j.finish();
            }
        }, "mtasts-enable");
        t.setDaemon(true);
        t.start();
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    /**
     * "Set up everything" for a domain, as a background job.
     *
     * Before, it was a synchronous call, and that was fine as long as the sequence only
     * wrote a few records. Now it includes waiting for DNS propagation and, if needed,
     * issuing the certificate: minutes, not seconds. Behind a proxy that request
     * would time out, and whoever is watching would be left not knowing what happened.
     */
    public static JSONObject startDomainSetup(int domainId) {
        String id = "domain-" + domainId + "-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "configure_domain");
        UpdateManager.JOBS.put(id, j);
        Thread t = UpdateManager.localizedThread(j, () -> {
            j.status = "running";
            try {
                org.json.JSONObject outcome =
                        org.daemoxcp.mail.system.DomainSetup.run(domainId, j);
                j.write("");
                j.write(outcome.optString("note", outcome.optString("error", "")));
                j.write("");
                j.write("--- " + I18n.tr("server.um.x.fullResult") + " ---");
                j.write(outcome.toString(2));
                j.status = outcome.optBoolean("success", false) ? "completed" : "error";
                if (!outcome.optBoolean("success", false))
                    j.errorMessage = outcome.optString("error", I18n.tr("server.um.x.confInterrupted"));
                // Reached the end with some steps not in order: the page says so, not "Setup completed" in green
                // with one step out of ten (finding 250).
                else if (outcome.optInt("succeeded", 0) < outcome.optInt("total", 0))
                    j.outcome = I18n.tr("server.cfgdom.partial", java.util.Map.of("ok", String.valueOf(outcome.optInt("succeeded", 0)),
                            "tot", String.valueOf(outcome.optInt("total", 0))));
            } catch (Exception e) {
                j.status = "error";
                j.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("ConfigJobs", e);
                j.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
            } finally {
                j.finish();
            }
        }, "configure-domain");
        t.setDaemon(true);
        t.start();
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    /**
     * Rewrites ONLY the Dovecot configuration from the single source, without touching the
     * packages. It was needed: before, to apply a fix to the configuration one had to go
     * through the reinstallation of the package -- `pkg delete` and reinstallation -- which is
     * out of proportion for rewriting some text files and introduces unrelated risks.
     *
     * The reload happens only if doveconf accepted: if it refuses, the fragment has
     * already put back the previous configuration and exits non-zero, so here nothing is
     * reloaded and the service carries on as it was.
     */
    public static JSONObject startDovecotRegeneration() {
        String id = "dovecot-cfg-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "dovecot_config");
        UpdateManager.JOBS.put(id, j);
        Thread t = UpdateManager.localizedThread(j, () -> runDovecotRegeneration(j), "dovecot-config");
        t.setDaemon(true);
        t.start();
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    private static void runDovecotRegeneration(UpdateManager.Job job) {
        job.status = "running";
        java.nio.file.Path script = null;
        try {
            job.advance(1, 3);
            job.write(I18n.tr("server.um.runDovecotRegeneration.1"));
            job.write("");

            boolean activeBefore = UpdateManager.ok("service dovecot status", 15);
            job.write(activeBefore ? I18n.tr("server.um.x.dcBeforeUp") : I18n.tr("server.um.x.dcBeforeDown"));

            String fragment = org.daemoxcp.mail.scripts.DovecotConfig.fromPanelConfig().scriptFragment();
            script = TemporaryFiles.file(TemporaryFiles.system(), "dovecot-config-", ".sh");
            java.nio.file.Files.writeString(script, "#!/bin/sh\nset -e\n" + fragment + "\n");
            java.nio.file.Files.setPosixFilePermissions(script,
                    java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));

            job.advance(2, 3);
            job.write("");
            job.write(I18n.tr("server.um.runDovecotRegeneration.2"));
            // The password goes through the ENVIRONMENT: not in the text of the script (which ends
            // up on disk) nor on the command line (visible in the process list).
            Map<String, String> environment = new LinkedHashMap<>();
            String pw = UpdateManager.panelDbPassword();
            if (!pw.isEmpty()) environment.put("DB_PASS", pw);
            job.write("    " + (environment.containsKey("DB_PASS")
                    ? I18n.tr("server.um.x.dbPassFromPanel")
                    : I18n.tr("server.um.x.dbPassScript")));
            int code = UpdateManager.runLoggedWith(job, "sh \"$1\"", 300, null, environment, script.toString());
            if (code != 0) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runDovecotRegeneration.3");
                job.write("");
                job.write(job.errorMessage);
                return;
            }

            // The rule that moves spam was written again with the rest: its compiled file must be newer than it
            SieveBinaries.Result rules = SieveBinaries.refreshNow();
            job.write("    " + I18n.tr("server.um.dv24move.sieveBinaries", Map.of("done", String.valueOf(rules.recompiled()), "same", String.valueOf(rules.unchanged()))));
            if (!rules.failed().isEmpty()) job.write("    " + I18n.tr("server.um.x.sieveNotCompiled", Map.of("n", String.valueOf(rules.failed().size()))));

            job.advance(3, 3);
            job.write("");
            job.write(I18n.tr("server.um.x.dcReload33"));
            if (!activeBefore) {
                job.write(I18n.tr("server.um.runDovecotRegeneration.4"));
                job.status = "completed";
                return;
            }
            boolean ok1 = UpdateManager.ok("service dovecot reload", 60);
            job.write("    reload: " + (ok1 ? I18n.tr("server.um.x.done") : I18n.tr("server.um.runDovecotRegeneration.5")));
            if (!ok1) UpdateManager.ok("service dovecot restart", 60);

            boolean activeAfter = UpdateManager.ok("service dovecot status", 20);
            job.write("    " + (activeAfter ? I18n.tr("server.um.x.dcAfterUp") : I18n.tr("server.um.x.dcAfterDown")));
            if (!activeAfter) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runDovecotRegeneration.6");
                return;
            }
            // The configuration just written delivers from the socket into the Postfix queue: Postfix is brought
            // in line (finding 234).
            String lmtp = LmtpSocket.alignPostfix();
            if (!lmtp.isEmpty()) job.write("    " + lmtp);

            // === Functional test: does authentication still work? ===
            // This step rewrites dovecot-sql.conf, that is, the file with which Dovecot queries
            // the database to authenticate. "The service is running" says nothing about that:
            // Dovecot stays running even with wrong credentials, and it is the users who notice.
            // The SAME query that the panel has just written in the configuration is run,
            // with the SAME credentials, on a real mailbox.
            job.write("");
            job.write(I18n.tr("server.um.x.authTest"));
            String mailbox = UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_FIRST_ACTIVE_MAILBOX).trim();
            if (mailbox.isEmpty()) {
                job.write(I18n.tr("server.um.runDovecotRegeneration.7"));
                job.status = "completed";
                job.write("");
                job.write(I18n.tr("server.um.runDovecotRegeneration.8"));
                return;
            }
            if (!mailbox.matches("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}")) {
                job.write(I18n.tr("server.um.runDovecotRegeneration.9"));
                job.status = "completed";
                return;
            }
            // The same condition as the password_query written in the file, without extracting the
            // password: what matters is that the row is there and reachable, not its content.
            String found = UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_ACTIVE_MAILBOX_COUNT, mailbox).trim();
            if ("1".equals(found)) {
                job.write(I18n.tr("server.um.runDovecotRegeneration.10", java.util.Map.of("mailbox", String.valueOf(mailbox))));
                job.status = "completed";
                job.write("");
                job.write(I18n.tr("server.um.runDovecotRegeneration.11"));
            } else {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runDovecotRegeneration.12", java.util.Map.of("mailbox", String.valueOf(mailbox), "foundOnes", String.valueOf(found)));
                job.write("    " + I18n.tr("server.um.x.alarm", java.util.Map.of("m", String.valueOf(job.errorMessage))));
            }
        } catch (Exception e) {
            job.status = "error";
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("ConfigJobs", e);
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            if (script != null) try { java.nio.file.Files.deleteIfExists(script); } catch (Exception ignored) {}
            // The regeneration writes the connection with the panel's user: we go back to Dovecot's
            // (MailDbUsers), which reads only address, hash and state of the mailboxes.
            if ("completed".equals(job.status)) MailDbUsers.ensureAtBoot();
            job.finish();
        }
    }
}
