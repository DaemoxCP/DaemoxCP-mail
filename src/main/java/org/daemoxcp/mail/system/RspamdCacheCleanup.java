package org.daemoxcp.mail.system;

import java.time.Duration;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

/**
 * Rspamd's cache emptied in a job.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class RspamdCacheCleanup {

    private RspamdCacheCleanup() {}

    /** Rspamd's data folder, where its cache files (*.unser) are. */
    private static final String CACHE_DIR = "/var/db/rspamd";

    /**
     * Deletes ONLY the rspamd Hyperscan caches and restarts the service.
     *
     * It is a deletion, that is the category of operation that can make something disappear:
     * the path and the criterion are written here and do not come from the request, and at the
     * end the panel PROVES it touched nothing else by counting the remaining files before and after.
     * "I deleted only those" is a claim, and claims get verified.
     */
    public static JSONObject startRspamdCacheCleanup() {
        String id = "rspamd-cache-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "rspamd_cache");
        UpdateManager.JOBS.put(id, j);
        Thread t = UpdateManager.localizedThread(j, () -> {
            j.status = "running";
            try {
                j.advance(1, 4);
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.1"));
                j.write("");
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.2"));
                long unserBefore = UpdateManager.number(UpdateManager.sh("find " + CACHE_DIR + " -type f -name '*.unser' 2>/dev/null | wc -l", 60));
                long othersBefore = UpdateManager.number(UpdateManager.sh("find " + CACHE_DIR + " -type f ! -name '*.unser' 2>/dev/null | wc -l", 60));
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.3", java.util.Map.of("unserBefore", String.valueOf(unserBefore))));
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.4", java.util.Map.of("othersBefore", String.valueOf(othersBefore))));
                if (unserBefore == 0) {
                    j.status = "completed";
                    j.write(I18n.tr("server.um.startRspamdCacheCleanup.5"));
                    return;
                }
                for (String f : UpdateManager.sh("find " + CACHE_DIR + " -type f -name '*.unser' 2>/dev/null", 60).split("\n")) {
                    if (!f.trim().isEmpty()) j.write("      " + f.trim());
                }

                j.advance(2, 4);
                j.write("");
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.6"));
                UpdateManager.ok("find " + CACHE_DIR + " -type f -name '*.unser' -delete", 120);

                j.advance(3, 4);
                j.write("");
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.7"));
                long unserAfter = UpdateManager.number(UpdateManager.sh("find " + CACHE_DIR + " -type f -name '*.unser' 2>/dev/null | wc -l", 60));
                long othersAfter = UpdateManager.number(UpdateManager.sh("find " + CACHE_DIR + " -type f ! -name '*.unser' 2>/dev/null | wc -l", 60));
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.8", java.util.Map.of("unserAfter", String.valueOf(unserAfter))));
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.9", java.util.Map.of("othersBefore", String.valueOf(othersBefore), "othersAfter", String.valueOf(othersAfter))));
                if (othersAfter != othersBefore) {
                    j.status = "error";
                    j.errorMessage = I18n.tr("server.um.startRspamdCacheCleanup.10", java.util.Map.of("othersBefore", String.valueOf(othersBefore), "othersAfter", String.valueOf(othersAfter)));
                    j.write("    " + I18n.tr("server.um.x.alarm", java.util.Map.of("m", String.valueOf(j.errorMessage))));
                    return;
                }
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.11"));

                j.advance(4, 4);
                j.write("");
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.12"));
                Shell.Result pr = Shell.runShell(Duration.ofSeconds(60), "rspamadm configtest 2>&1");
                if (!pr.success()) {
                    j.status = "error";
                    j.errorMessage = I18n.tr("server.um.startRspamdCacheCleanup.13");
                    j.write("    " + pr.outputTrim());
                    return;
                }
                j.write(I18n.tr("server.um.startRspamdCacheCleanup.14"));
                String pidBefore = ServiceChecks.servicePid("rspamd");
                UpdateManager.ok("service rspamd restart", 120);
                boolean active = UpdateManager.ok("service rspamd status", 30);
                String pidAfter = ServiceChecks.servicePid("rspamd");
                j.write("    rspamd: " + (active ? I18n.tr("server.um.x.running") : I18n.tr("server.um.runMigration84.26"))
                        + (pidBefore.isEmpty() || pidAfter.isEmpty() ? "" : "  (pid " + pidBefore + " -> " + pidAfter + ")"));
                if (!active) {
                    j.status = "error";
                    j.errorMessage = I18n.tr("server.um.startRspamdCacheCleanup.15");
                } else {
                    j.status = "completed";
                    j.write("");
                    j.write(I18n.tr("server.um.startRspamdCacheCleanup.16"));
                }
            } catch (Exception e) {
                j.status = "error";
                j.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("RspamdCacheCleanup", e);
                j.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
            } finally {
                j.finish();
            }
        }, "rspamd-cache");
        t.setDaemon(true);
        t.start();
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }
}
