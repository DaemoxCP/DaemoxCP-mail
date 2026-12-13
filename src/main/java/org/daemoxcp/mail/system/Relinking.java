package org.daemoxcp.mail.system;

import java.time.Duration;
import java.util.ArrayList;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The packages built against an old library reinstalled, in a job.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class Relinking {

    private Relinking() {}

    public static JSONObject startRelinking() {
        String id = "relink-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "relink");
        return UpdateManager.startOnTurn(id, j, I18n.tr("server.um.startRelinking.1"), "relink", () -> runRelinking(j));
    }

    /**
     * Reinstalls from the repository the packages left without the library they require, so that
     * they are linked again to the one present, and puts back into service what depends on them.
     */
    private static void runRelinking(UpdateManager.Job job) {
        job.status = "running";
        java.util.List<String> unlockedPackages = new ArrayList<>();
        try {
            job.advance(1, 5);
            job.write(I18n.tr("server.um.runRelinking.1"));
            job.write("");
            job.write(I18n.tr("server.um.runRelinking.2"));
            JSONObject d = PackageRemoval.packagesWithMissingLibraries();
            JSONArray broken = d.getJSONArray("packages");
            if (broken.length() == 0) {
                job.write(I18n.tr("server.um.runRelinking.3"));
                job.status = "completed";
                return;
            }
            java.util.LinkedHashSet<String> names = new java.util.LinkedHashSet<>();
            for (int i = 0; i < broken.length(); i++) {
                JSONObject o = broken.getJSONObject(i);
                job.write("    " + I18n.tr("server.um.x.requiresMissing", java.util.Map.of("name", String.valueOf(o.getString("name")), "lib", String.valueOf(o.getString("lib")))));
                names.add(o.getString("name"));
            }

            job.advance(2, 5);
            job.write("");
            job.write("[2/5] " + I18n.tr("server.um.x.tempUnlock"));
            String lock = UpdateManager.sh("pkg lock -l 2>/dev/null");
            java.util.List<String> toUnlock = new ArrayList<>();
            for (String n : names) if (PackageLocks.locked(lock, n)) toUnlock.add(n);
            if (!toUnlock.isEmpty()) {
                // First the list on disk, then the unlock: if the list cannot be written, nothing is unlocked.
                String stateError = PackageQueue.writeState(toUnlock);
                if (stateError != null)
                    throw new IllegalStateException("I could not save the list for the restore, so I did not unlock anything: " + stateError);
                // All of them must be re-locked, even a failed unlock: that way the list on disk is closed.
                unlockedPackages.addAll(toUnlock);
                for (String n : toUnlock)
                    job.write("    " + n + ": " + (UpdateManager.ok("pkg unlock -y " + n, 30) ? I18n.tr("server.um.x.unlocked") : I18n.tr("server.um.runRelinking.4")));
            } else job.write(I18n.tr("server.um.runRelinking.5"));

            job.advance(3, 5);
            job.write("");
            job.write(I18n.tr("server.um.runRelinking.6"));
            StringBuilder el = new StringBuilder();
            for (String n : names) el.append(' ').append(n);
            // FIRST a dry run: if pkg reports file conflicts, we stop.
            // "-f" serves to force the REINSTALLATION, but it also forces going over the
            // conflicts - and those are two different things. Confusing them got the
            // files of the MySQL 8.4 client overwritten with those of another package.
            String simulation = UpdateManager.sh("pkg install -f -n" + el + " 2>&1", 600);
            if (simulation.toLowerCase().contains("conflicts with")) {
                job.write(I18n.tr("server.um.runRelinking.7"));
                for (String l : simulation.split("\n")) {
                    if (l.toLowerCase().contains("conflict")) job.write("      " + l.trim());
                }
                throw new IllegalStateException("the operation would overwrite files of another package: "
                        + "which package must stay has to be decided by hand, not forced.");
            }
            int code = UpdateManager.runLogged(job, "pkg install -f -y" + el + " 2>&1", 1800);
            if (code != 0) throw new IllegalStateException("pkg install exited with code " + code);

            job.advance(4, 5);
            job.write("");
            job.write(I18n.tr("server.um.runRelinking.8"));
            java.util.LinkedHashSet<String> services = new java.util.LinkedHashSet<>();
            for (String n : names) services.addAll(PackageFamilies.servicesToRestart(n));
            for (String logical : services) {
                String real = PackageFamilies.realServiceName(logical);
                if (real == null) continue;
                String test = ServiceChecks.testConfigOf(real);
                if (test != null && !Shell.runShell(Duration.ofSeconds(60), test + " 2>&1").success()) {
                    job.write(I18n.tr("server.um.runRelinking.9", java.util.Map.of("real", String.valueOf(real))));
                    continue;
                }
                UpdateManager.ok("service " + real + " restart", 120);
                job.write("    " + real + ": " + (UpdateManager.ok("service " + real + " status", 20) ? I18n.tr("server.um.x.running") : I18n.tr("server.um.runMigration84.26")));
            }

            job.advance(5, 5);
            job.write("");
            job.write(I18n.tr("server.um.runRelinking.10"));
            JSONArray still = PackageRemoval.packagesWithMissingLibraries().getJSONArray("packages");
            if (still.length() == 0) {
                job.write(I18n.tr("server.um.runRelinking.11"));
                job.status = "completed";
                job.write("");
                job.write(I18n.tr("server.um.runRelinking.12"));
            } else {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runRelinking.13", java.util.Map.of("length", String.valueOf(still.length())));
                for (int i = 0; i < still.length(); i++) {
                    JSONObject o = still.getJSONObject(i);
                    job.write("    " + I18n.tr("server.um.x.stillBroken", java.util.Map.of("name", String.valueOf(o.getString("name")), "lib", String.valueOf(o.getString("lib")))));
                }
            }
        } catch (Exception e) {
            job.status = "error";
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("UpdateManager", e);
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            if (!unlockedPackages.isEmpty()) {
                job.write("");
                job.write(I18n.tr("server.um.x.reprotecting", java.util.Map.of("n", String.valueOf(unlockedPackages.size()))));
                int n = 0;
                for (String p2 : unlockedPackages) if (UpdateManager.ok("pkg info -e " + p2, 15) && UpdateManager.ok("pkg lock -y " + p2, 30)) n++;
                job.write("  " + I18n.tr("server.um.x.reprotectedCount", java.util.Map.of("n", String.valueOf(n), "tot", String.valueOf(unlockedPackages.size()))));
                if (n == unlockedPackages.size()) UpdateManager.clearState();
            }
            job.finish();
        }
    }
}
