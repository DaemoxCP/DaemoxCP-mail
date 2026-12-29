package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The maintenance of the packages: the plan of what it updates, and the jobs that update everything or only what is
 * not locked.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class PackageMaintenance {

    private PackageMaintenance() {}

    // ===================== guided maintenance plan =====================

    /**
     * The grep arguments for the dovecot.conf signature, the current one and the previous ones: "-e", signature, ...
     * They reach grep as arguments of their own, after the script's "$@" (SHELL-VALUES.md).
     */
    static java.util.List<String> dovecotSignatureArgs() {
        java.util.List<String> a = new ArrayList<>();
        for (String f : PanelMarker.forms("dovecotSignature", org.daemoxcp.mail.scripts.DovecotConfig.SIGNATURE)) {
            a.add("-e");
            a.add(f);
        }
        return a;
    }

    /** The dovecot.conf at {@code file} has the panel's signature, today's or an earlier one: the panel wrote it. */
    static boolean dovecotConfByPanel(String file) {
        return UpdateManager.ok("f=$1; shift; grep -qF \"$@\" \"$f\" 2>/dev/null", 15,
                Shell.values(file, dovecotSignatureArgs()));
    }

    /** @param approvedSignature the signature of the plan read in the tab: that one is run, or nothing. */
    public static JSONObject startUnlockedPackagesUpdate(String approvedSignature) {
        if (approvedSignature == null || !approvedSignature.matches("[0-9a-f]{16}"))
            return new JSONObject().put("success", false)
                    .put("error", I18n.tr("server.um.startUnlockedPackagesUpdate.2"));
        String id = "upd-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "update");
        return UpdateManager.startResumable(id, j, I18n.tr("server.um.startUnlockedPackagesUpdate.1"), "update-plain",
                EverythingUpdate.resumeOne("plain", "", approvedSignature),
                () -> runUpdateJob(j, approvedSignature));
    }

    /** Updates only what is not locked: it is pkg itself that skips the locked packages. */
    private static void runUpdateJob(UpdateManager.Job job, String approvedSignature) {
        try {
            updateJobSteps(job, approvedSignature);
        } finally {
            job.finish();
        }
    }

    /** The exact plan of the packages nobody protects, as the page reads it and the job runs it. */
    private static JSONObject plainPlan() {
        return PackagePlan.fullPlan(java.util.Set.of(), UpdateManager.lockedNames(), b -> I18n.tr("server.um.x.staysLockedHere"));
    }

    /** Nothing nobody protects is left to update: read from the plan, false when it cannot be read. */
    static boolean nothingPlain() {
        JSONObject plan = plainPlan();
        return plan.optBoolean("measured") && plan.optJSONArray("changes") != null && plan.getJSONArray("changes").isEmpty()
                && (plan.optJSONArray("pkgErrors") == null || plan.getJSONArray("pkgErrors").isEmpty());
    }

    /** The steps of the job on the other packages, without closing the log: "Update all" uses them too (finding 207). */
    static void updateJobSteps(UpdateManager.Job job, String approvedSignature) {
        job.status = "running";
        // The state of the services BEFORE the update: it is the only way to tell a
        // service that went down from one that was not active even before.
        Map<String, Boolean> servicesBefore = UpdateManager.servicesState();
        // As in the other two: what the scripts do to the configuration and addresses.
        InstallSideEffects.Watch sideEffects = new InstallSideEffects.Watch();
        final int TOTAL_STEPS = 4;
        job.advance(1, TOTAL_STEPS);
        job.write(I18n.tr("server.um.runUpdateJob.1"));
        job.write(I18n.tr("server.um.runUpdateJob.2"));
        job.write("");
        try {
            // The plan that was read is run, or nothing: like the other two jobs.
            JSONObject plan = plainPlan();
            if (!plan.optBoolean("measured"))
                throw new IllegalStateException("I could not work out the exact plan: "
                        + plan.optString("error", "?"));
            String currentSignature = plan.optString("signature");
            if (!SignedPlans.planAccepted(approvedSignature, currentSignature, plan)) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runUpdateJob.7");
                job.write(I18n.tr("server.um.runGuidedUpdate.3", java.util.Map.of("approvedSignature", String.valueOf(approvedSignature), "currentSignature", String.valueOf(currentSignature))));
                job.write(I18n.tr("server.um.runUpdateJob.8"));
                return;
            }
            // Like the maintenance: a plan that cannot be run is not run, and the reason
            // is given. Without this, pressing the button on an up-to-date machine
            // launched a pkg upgrade that did nothing and declared itself successful.
            if (!plan.optBoolean("runnable")) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.x.planNotRunnable", java.util.Map.of("errors", String.valueOf(String.join(" | ", UpdateManager.jsonArrayToList(plan.getJSONArray("pkgErrors"))))))
                        + (plan.getJSONArray("changes").isEmpty() ? " " + I18n.tr("server.um.x.nothingToUpdate") : "");
                job.write(I18n.tr("server.um.runMaintenanceJob.8", java.util.Map.of("errorMessage", String.valueOf(job.errorMessage))));
                return;
            }
            // The same rule as the other two: no removals, no downgrades.
            String destructive = SignedPlans.destructivePlanReason(SignedPlans.judged(plan));
            if (destructive != null) {
                job.status = "error";
                job.errorMessage = destructive;
                job.write(I18n.tr("server.um.runMaintenanceJob.8", java.util.Map.of("errorMessage", String.valueOf(destructive))));
                job.write(I18n.tr("server.um.x.destructiveByHand"));
                return;
            }
            job.write("  " + I18n.tr("server.um.x.exactPlan", java.util.Map.of("f", String.valueOf(currentSignature))));
            PackageQueue.planInTrace(job.id, plan);
            JSONArray planChanges = plan.getJSONArray("changes");
            for (int i = 0; i < planChanges.length(); i++) {
                JSONObject c = planChanges.getJSONObject(i);
                job.write("    " + PackagePlan.typeName(c.getString("type")) + " " + c.getString("name") + " " + c.getString("from")
                        + (c.getString("to").isEmpty() || c.getString("to").equals(c.getString("from")) ? "" : " -> " + c.getString("to")));
            }

            job.advance(2, TOTAL_STEPS);
            job.write("");
            // As in the other two: first download and recalculate, because the plan depends
            // on what is in pkg's cache (see fetchAndRecheck).
            SignedPlans.Recheck grown = SignedPlans.fetchAndRecheck(job, "pkg upgrade -F -y -U 2>&1", java.util.List.of(), plan,
                    () -> PackagePlan.fullPlan(java.util.Set.of(), UpdateManager.lockedNames(),
                            b -> I18n.tr("server.um.x.staysLockedHere")));
            if (grown.stop() != null) throw org.daemoxcp.mail.util.ShownException.translated(grown.stop());
            plan = grown.plan();

            Map<String, String> inventoryBefore = UpgradeOutcome.versionsOnly(PackagePlan.installed());
            sideEffects.takeBefore();

            job.advance(3, TOTAL_STEPS);
            job.write("");
            // The output is kept here too, to fish out the scripts' messages at the end.
            StringBuilder captured = new StringBuilder();
            // Who reads each type of Postfix map, and the content of the maps that are not regenerated
            // from text, beforehand: if the library has changed afterwards, the maps are regenerated as before.
            PostfixMaps.Before mapsBefore = PostfixMaps.before();
            // -U: the same catalog the plan was calculated on. Before, it was missing, that is
            // it downloaded the catalog again and could install versions different from those shown.
            int code = UpdateManager.runLogged(job, "pkg upgrade -y -U 2>&1", 3600, captured);
            // 4 = EX_NEEDRESTART: pkg has updated itself. Recent versions relaunch themselves
            // and do the rest; if this one stopped there, it is relaunched once, unchanged.
            if (code == 4) {
                job.write(I18n.tr("server.um.runUpdateJob.3"));
                code = UpdateManager.runLogged(job, "pkg upgrade -y -U 2>&1", 3600, captured);
            }

            job.write("");
            job.write(I18n.tr("server.um.runMaintenanceJob.13"));
            boolean planNotFollowed = false;
            JSONArray verification = UpgradeOutcome.verifyOutcome(plan);
            for (int i = 0; i < verification.length(); i++) {
                JSONObject v2 = verification.getJSONObject(i);
                job.write("    " + (v2.getBoolean("ok") ? "ok  " : "NO  ") + I18n.tr("server.um.x.expectedFound", java.util.Map.of("name", String.valueOf(v2.getString("name")), "expected", String.valueOf(v2.getString("expected")), "found", String.valueOf(v2.getString("found")))));
                if (!v2.getBoolean("ok")) planNotFollowed = true;
            }
            JSONArray outsidePlan = SignedPlans.compareWithInventory(job, inventoryBefore, plan,
                    "Update of the unprotected packages");
            // This job restarts nothing: what a script has written takes
            // effect at the next restart of the service, and that must be said beforehand.
            sideEffects.checkConfig(job, plan, outsidePlan, false);
            // The maps AFTER the configuration check, as in the guided update: a map that
            // the panel rebuilds from its content, without its text next to it, would be taken by the
            // check for a file changed by a script (measured on the VM on 2026-10-31). And even
            // if pkg exited with an error: that is exactly when the machine may have been left halfway.
            String mapsProblem = PostfixMaps.afterUpgrade(mapsBefore, l -> job.write("  " + l)).problem();
            SieveBinaries.afterUpdate(SignedPlans.changedNames(plan), job::write);
            PkgMessages.writeActionMessages(job, captured.toString());

            job.advance(4, TOTAL_STEPS);
            job.write("");
            job.write(I18n.tr("server.um.runUpdateJob.4", java.util.Map.of("code", String.valueOf(code))));
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.31"));
            boolean fallen = UpdateManager.fallenServices(job, servicesBefore);
            sideEffects.checkListening(job);
            java.util.List<String> problems = new ArrayList<>();
            if (code != 0) problems.add(I18n.tr("server.um.runUpdateJob.5", java.util.Map.of("code", String.valueOf(code))));
            if (planNotFollowed) problems.add(I18n.tr("server.um.runMaintenanceJob.14"));
            if (!outsidePlan.isEmpty()) problems.add(SignedPlans.divergenceMessage(outsidePlan));
            if (fallen) problems.add(I18n.tr("server.um.runUpdateJob.6"));
            if (mapsProblem != null) problems.add(mapsProblem);
            problems.addAll(sideEffects.problems());
            job.status = problems.isEmpty() ? "completed" : "error";
            job.errorMessage = String.join(" ", problems);
        } catch (Exception e) {
            job.status = "error"; job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("PackageMaintenance", e);
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        }
    }
}
