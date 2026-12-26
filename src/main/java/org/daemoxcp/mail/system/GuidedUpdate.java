package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * One package updated on its own, guided: the checks before, its plan for the card, and the job's steps.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class GuidedUpdate {

    private GuidedUpdate() {}


    /** Packages that are shared libraries: here a "no dependents" must be taken with caution. */
    private static final String SHARED_LIBRARIES =
            "^(openssl[0-9]*|expat|libxml2|zlib|libiconv|pcre2?|curl|libssh2|nghttp2|icu|libsodium)$";

    /**
     * Preliminary checks for the update of ONE locked package. All read-only: it says
     * what would happen, which vulnerabilities would be closed and which services will
     * have to be restarted, before anyone presses anything.
     */
    public static JSONObject packagePreflight(String name) {
        JSONObject r = new JSONObject();
        if (!UpdateManager.isValidName(name)) return r.put("success", false).put("error", I18n.tr("server.um.changeLocks.1"));
        JSONArray checks = new JSONArray();
        boolean block = false;

        // The packages that must move together are unlocked and updated together:
        // otherwise a dependency left locked blocks the whole operation. It must be known
        // right away, because the services to restart also depend on this.
        java.util.List<String> family = PackageFamilies.familyMembers(name);

        String version = UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 20, name);
        if (version.isEmpty()) {
            UpdateManager.addCheck(checks, "installed", I18n.tr("server.um.packagePreflight.1"), "block",
                    I18n.tr("server.um.packagePreflight.2", java.util.Map.of("name", String.valueOf(name))));
            block = true;
        } else {
            UpdateManager.addCheck(checks, "installed", I18n.tr("server.um.packagePreflight.1"), "ok", name + " " + version);
        }
        r.put("name", name).put("current", version).put("role", UpdateManager.roleOf(name) == null ? "" : UpdateManager.roleOf(name));

        String available = UpdateManager.sh("pkg rquery -U %v \"$1\" 2>/dev/null", 30, name);
        r.put("available", available);
        boolean major = !version.isEmpty() && !available.isEmpty()
                && PackageOverview.significantJump(name, version, available);
        r.put("majorJump", major);
        if (available.isEmpty() || available.equals(version)) {
            UpdateManager.addCheck(checks, "update", I18n.tr("server.um.packagePreflight.3"), "block",
                    I18n.tr("server.um.packagePreflight.4"));
            block = true;
        } else {
            UpdateManager.addCheck(checks, "update", I18n.tr("server.um.packagePreflight.3"), "ok",
                    version + " -> " + available + (major ? I18n.tr("server.um.packagePreflight.5") : I18n.tr("server.um.packagePreflight.6")));
        }

        JSONObject warning = PackageOverview.warningFor(name, major);
        if (warning != null) {
            r.put("advisory", warning);
            if ("wait".equals(warning.getString("level"))) {
                UpdateManager.addCheck(checks, "warning", I18n.tr("server.um.packagePreflight.7"), "block", warning.getString("text"));
                block = true;
            } else {
                UpdateManager.addCheck(checks, "warning", I18n.tr("server.um.packagePreflight.7"), warning.getString("level"), warning.getString("text"));
            }
        }

        // Does the new package require a MySQL family different from the installed one?
        // It is the case of postfix-mysql 3.11, which in the repository depends on mysql84-client:
        // on the system there is still mysql80-client, and the two conflict. Updating it before
        // having migrated MySQL means either a failure or an unwanted library replacement,
        // with mysql80-server still depending on it.
        String mysqlInstalled = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^mysql[0-9]+-client$' | head -1", 20);
        if (!available.isEmpty()) {
            String required = SignedPlans.mysqlFamilyConflict(name);
            if (required != null) {
                StringBuilder who = new StringBuilder();
                for (String member : family) {
                    if (!UpdateManager.isValidName(member)) continue;
                    if (UpdateManager.sh("pkg rquery -U %dn \"$1\" 2>/dev/null", 30, member).contains(required)) {
                        if (who.length() > 0) who.append(", ");
                        who.append(member);
                    }
                }
                UpdateManager.addCheck(checks, "mysqlfamily", I18n.tr("server.um.packagePreflight.8"), "block",
                        I18n.tr("server.um.x.mysqlFamilyBlock", java.util.Map.of("who", String.valueOf(who.length() > 0 ? who.toString() : name), "required", String.valueOf(required), "installedValue", String.valueOf(mysqlInstalled), "version", String.valueOf(required.replace("-client", "")))));
                block = true;
                r.put("mysqlFamilyConflict", required);
            }
        }

        // Vulnerabilities that this update would close: it is the reason to do it. It is
        // asked for the INSTALLED version, and a report is required: the reason for both
        // things is on auditReport.
        JSONObject report = PackageOverview.auditReport(name, version);
        r.put("cve", report.getJSONArray("cve")).put("vulnDescription", report.getString("description"))
         .put("references", report.getJSONArray("references")).put("vulnChecked", report.optBoolean("done"));
        int problems = report.optInt("problems");
        if (!report.optBoolean("done"))
            UpdateManager.addCheck(checks, "vulnerabilities", I18n.tr("server.um.x.knownVulns"), "review",
                    report.optString("error"));
        else
            UpdateManager.addCheck(checks, "vulnerabilities", I18n.tr("server.um.x.knownVulns"), problems > 0 ? "review" : "ok",
                    problems > 0 ? I18n.tr("server.um.x.openCves", java.util.Map.of("n", String.valueOf(problems), "d", String.valueOf(report.getString("description"))))
                                 : I18n.tr("server.um.packagePreflight.9"));

        // Services to restart. The sore point: without a restart the fix does not go into
        // service. And they must be computed on the WHOLE family, not on the named package alone:
        // updating mysql80-server together with mysql80-client, it is the programs linked to the
        // CLIENT (Postfix, Dovecot, php-fpm) that keep the old library in memory. Looking only at
        // the name written in the step would leave them out, and it is exactly the case in which
        // the fix appears installed without being in service.
        java.util.LinkedHashSet<String> logicalNames = new java.util.LinkedHashSet<>();
        for (String member : family) logicalNames.addAll(PackageFamilies.servicesToRestart(member));
        JSONArray services = new JSONArray();
        for (String logical : logicalNames) {
            String real = PackageFamilies.realServiceName(logical);
            if (real == null) continue;
            services.put(new JSONObject().put("name", real)
                    .put("running", UpdateManager.ok("service \"$1\" status", 15, real))
                    .put("pid", ServiceChecks.servicePid(real)));
        }
        r.put("services", services);
        // What pkg answered, in full: a "none" without the evidence is not information,
        // and on a shared library it is the error that defeats the update.
        JSONArray foundDeps = new JSONArray();
        for (String member : family) {
            for (String line : UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 30, member).split("\n")) {
                String d = line.trim();
                if (UpdateManager.isValidName(d) && !family.contains(d)) foundDeps.put(d);
            }
        }
        r.put("reverseDeps", foundDeps);
        UpdateManager.addCheck(checks, "services", I18n.tr("server.um.packagePreflight.10"), "review",
                services.length() == 0
                    ? (foundDeps.length() == 0
                       ? I18n.tr("server.um.x.noSvcZero")
                       : I18n.tr("server.um.x.noSvcSome", java.util.Map.of("n", String.valueOf(foundDeps.length()), "list", String.valueOf(String.join(", ", UpdateManager.jsonArrayToList(foundDeps))))))
                    : I18n.tr("server.um.packagePreflight.11", java.util.Map.of("length", String.valueOf(services.length()))));

        if (Files.exists(Paths.get(UpdateManager.MAINTENANCE_STATE))) {
            UpdateManager.addCheck(checks, "state", I18n.tr("server.um.packagePreflight.12"), "block",
                    I18n.tr("server.um.packagePreflight.13", java.util.Map.of("stateFile", String.valueOf(UpdateManager.MAINTENANCE_STATE))));
            block = true;
        }

        r.put("family", new JSONArray(family));
        if (family.size() > 1) {
            UpdateManager.addCheck(checks, "family", I18n.tr("server.um.packagePreflight.14"), "review",
                    I18n.tr("server.um.x.familyTogether", java.util.Map.of("n", String.valueOf(family.size()), "reason", String.valueOf(PackageFamilies.familyReason(name)), "list", String.valueOf(String.join(", ", family)))));
        }

        String lockList = UpdateManager.sh("pkg lock -l 2>/dev/null");
        java.util.List<String> lockedNow = new ArrayList<>();
        for (String m : family) if (PackageLocks.locked(lockList, m)) lockedNow.add(m);
        r.put("wasLocked", !lockedNow.isEmpty());
        r.put("lockedMembers", new JSONArray(lockedNow));

        // The EXACT plan. Up to here there was only "name version -> catalog version", but
        // to update, pkg can also change dependencies, install new ones, remove some: pkg
        // is asked, on a copy of its database in which the same locks are removed that the
        // real update will remove. The real database is not touched.
        JSONObject plan = SignedPlans.judged(PackagePlan.planFor(family, UpdateManager.lockedNames(lockList),
                GuidedUpdate::reasonNotToUnlock, PackageFamilies::installedFamilyTwin));
        if (SignedPlans.addPlanChecks(checks, plan, java.util.List.of(name), family, block)) block = true;
        if (plan.optBoolean("success") && plan.optBoolean("measured")) {
            JSONArray changes = plan.getJSONArray("changes");
            // The services to restart are computed on everything the plan changes, not only
            // on the family: a dependency like openssl stays in the memory of its users.
            java.util.LinkedHashSet<String> serviceNames = new java.util.LinkedHashSet<>();
            for (int i = 0; i < services.length(); i++) serviceNames.add(services.getJSONObject(i).getString("name"));
            java.util.List<String> forDependencies = new ArrayList<>();
            for (int i = 0; i < changes.length(); i++) {
                JSONObject c = changes.getJSONObject(i);
                if ("remove".equals(c.getString("type")) || family.contains(c.getString("name"))) continue;
                for (String logical : PackageFamilies.servicesToRestart(c.getString("name"))) {
                    String real = PackageFamilies.realServiceName(logical);
                    if (real == null || !serviceNames.add(real)) continue;
                    services.put(new JSONObject().put("name", real)
                            .put("running", UpdateManager.ok("service \"$1\" status", 15, real))
                            .put("pid", ServiceChecks.servicePid(real)));
                    forDependencies.add(real + " " + I18n.tr("server.um.x.forPkg", java.util.Map.of("name", String.valueOf(c.getString("name")))));
                }
            }
            if (!forDependencies.isEmpty()) {
                UpdateManager.addCheck(checks, "plan-services", I18n.tr("server.um.packagePreflight.24"), "review",
                        I18n.tr("server.um.x.depsServices", java.util.Map.of("list", String.valueOf(String.join(", ", forDependencies)))));
            }
        }
        r.put("plan", planForCard(plan)).put("signature", plan.optString("signature", ""));

        java.util.List<String> toUnlock = UpdateManager.jsonArrayToList(plan.optJSONArray("unlockedPackages") == null
                ? new JSONArray() : plan.getJSONArray("unlockedPackages"));
        UpdateManager.addCheck(checks, "protection", I18n.tr("server.um.packagePreflight.25"), "ok",
                toUnlock.isEmpty()
                    ? I18n.tr("server.um.packagePreflight.26")
                    : I18n.tr("server.um.x.willUnlock", java.util.Map.of("list", String.valueOf(String.join(", ", toUnlock)))));

        // If among those to unlock there is a package nobody asked for, the reason must be
        // said: it is there because otherwise pkg would install another member of its
        // family in its place (PackagePlan.familyAddition).
        JSONArray family2 = plan.optJSONArray("familyUnlocked");
        for (int i = 0; family2 != null && i < family2.length(); i++) {
            JSONObject f = family2.getJSONObject(i);
            UpdateManager.addCheck(checks, "unlockedfamily", I18n.tr("server.um.x.familyUnlockedLabel"), "review",
                    I18n.tr("server.um.x.familyUnlockedWhy", java.util.Map.of(
                            "twin", String.valueOf(f.optString("installed")),
                            "version", String.valueOf(f.optString("version")),
                            "newer", String.valueOf(f.optString("wouldInstall")))));
        }

        r.put("success", true).put("checks", checks).put("canProceed", !block).put("blocked", block);
        return r;
    }

    /**
     * Can the lock be removed from a package that pkg must change to make room for the chosen
     * one? Not if its warning says to wait: it is the rule that keeps it out of the full
     * maintenance, and it must apply also when it comes in through the back door, as a
     * dependency of another one.
     */
    static String reasonNotToUnlock(JSONObject isProtected) {
        String n = isProtected.optString("name"), from = isProtected.optString("version"), to = isProtected.optString("destination");
        // If pkg does not say which version it would go to, the worst case is assumed.
        boolean major = to.isEmpty() || PackageOverview.significantJump(n, from, to);
        JSONObject av = PackageOverview.warningFor(n, major);
        if (av != null && "wait".equals(av.optString("level")))
            return I18n.tr("server.um.x.protectedWait", java.util.Map.of("t", String.valueOf(av.optString("text"))));
        return null;
    }

    /** The plan as the tab shows it: the pkg output is shortened, the rest stays as it is. */
    static JSONObject planForCard(JSONObject plan) {
        JSONObject p = new JSONObject(plan.toString());
        String u = p.optString("output", "");
        if (u.length() > 6000) p.put("output", "...\n" + u.substring(u.length() - 6000));
        return p;
    }

    /**
     * @param approvedSignature the signature of the plan that whoever presses has read in the tab. The job
     *                          recomputes the plan and starts only if it is the same: between the reading
     *                          and the click the catalog may have changed, and then a plan that nobody
     *                          has seen would be executed.
     */
    public static JSONObject startGuidedUpdate(String name, String approvedSignature) {
        if (!UpdateManager.isValidName(name)) return new JSONObject().put("success", false).put("error", I18n.tr("server.um.changeLocks.1"));
        if (approvedSignature == null || !approvedSignature.matches("[0-9a-f]{16}"))
            return new JSONObject().put("success", false)
                    .put("error", I18n.tr("server.um.startGuidedUpdate.1"));
        String id = "guid-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "guided_update");
        // The turn is taken here, before the checks and any unlocking: two updates
        // approved from two tabs cannot start together.
        final String pkgName2 = name;
        return UpdateManager.startResumable(id, j, I18n.tr("server.um.startGuidedUpdate.2", java.util.Map.of("name", String.valueOf(name))), "guided-update",
                EverythingUpdate.resumeOne("package", name, approvedSignature),
                () -> runGuidedUpdate(j, pkgName2, approvedSignature));
    }

    /**
     * Updates ONE locked package and puts back into service what depends on it.
     *
     * The order is the one we learned the hard way yesterday, on the other server:
     * unlock, update, ALWAYS RE-LOCK (even on error), then restart the
     * services and verify that they REALLY came back by comparing the pid. A package
     * updated with the process still on the old files is an open vulnerability that
     * shows as closed: the worst way of standing still.
     */
    private static void runGuidedUpdate(UpdateManager.Job job, String name, String approvedSignature) {
        try {
            guidedUpdateSteps(job, name, approvedSignature);
        } finally {
            job.finish();
        }
    }

    /**
     * True when the catalogue has nothing newer for the package and its family: an earlier step of "Update everything", or
     * the same one before an interruption, updated them already. False when that could not be read.
     */
    static boolean nothingNewer(String name) {
        java.util.List<String> family = PackageFamilies.familyMembers(name);
        String[] names = family.toArray(String[]::new);
        java.util.Set<String> here = new java.util.TreeSet<>(), there = new java.util.TreeSet<>();
        for (String l : UpdateManager.sh("pkg query '%n %v' \"$@\" 2>/dev/null", 60, names).split("\n")) if (!l.isBlank()) here.add(l.trim());
        for (String l : UpdateManager.sh("pkg rquery -U '%n %v' \"$@\" 2>/dev/null", 60, names).split("\n")) if (!l.isBlank()) there.add(l.trim());
        return here.stream().anyMatch(l -> l.startsWith(name + " ")) && !there.isEmpty() && there.containsAll(here);
    }

    /**
     * The steps of the guided update of ONE package (with its family), without closing the job: they are used by
     * the job for one package and by the "Update all" job, which runs more than one, one after the other, in the
     * same log (finding 205). At the end job.status says how it went: "completed", or "error" with the reason in
     * errorMessage.
     */
    static void guidedUpdateSteps(UpdateManager.Job job, String name, String approvedSignature) {
        job.status = "running";
        final int TOT = 6;
        boolean planNotFollowed = false;
        JSONArray outsidePlan = new JSONArray();
        JSONObject plan;
        java.util.List<String> toRelock2 = new ArrayList<>();
        java.util.List<String> pkgFamily = new ArrayList<>();
        boolean manualRecheck = false;
        java.util.List<String> services = new ArrayList<>();
        Map<String, String> pidBefore = new LinkedHashMap<>();
        Map<String, Boolean> activeBefore = new LinkedHashMap<>();
        // activeBefore covers only the services that will be restarted; the final picture
        // needs the state of ALL of them, taken before touching anything.
        Map<String, Boolean> servicesBefore = UpdateManager.servicesState();
        // What the plan cannot tell: what the install scripts do to the live
        // configuration and to the listening addresses (see InstallSideEffects).
        InstallSideEffects.Watch sideEffects = new InstallSideEffects.Watch();
        // The services that this job did NOT restart because a script changed the
        // configuration: they go into the outcome, with the command to restart them after looking at it.
        java.util.List<String> heldRestarts = new ArrayList<>();
        try {
            job.advance(1, TOT);
            job.write(I18n.tr("server.um.runGuidedUpdate.1", java.util.Map.of("name", String.valueOf(name))));
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.1", java.util.Map.of("total", String.valueOf(TOT))));
            JSONObject pf = packagePreflight(name);
            if (!pf.optBoolean("canProceed", false)) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runMigration84.3");
                JSONArray ck = pf.optJSONArray("checks");
                for (int i = 0; ck != null && i < ck.length(); i++) {
                    JSONObject c = ck.getJSONObject(i);
                    if (!"ok".equals(c.optString("level"))) {
                        job.write("  [" + c.optString("level").toUpperCase() + "] "
                                + c.optString("label") + ": " + c.optString("detail"));
                    }
                }
                job.write(I18n.tr("server.um.runMigration84.4"));
                return;
            }
            String versionBefore = pf.optString("current", "");
            String wait = pf.optString("available", "");
            pkgFamily = UpdateManager.jsonArrayToList(pf.optJSONArray("family") == null
                    ? new JSONArray().put(name) : pf.getJSONArray("family"));

            // The plan that was read is run, or nothing. The preflight above has just
            // recalculated it: if the fingerprint is not the approved one, something has changed in
            // the meantime (usually the catalog) and nobody has seen the plan that would run.
            plan = pf.getJSONObject("plan");
            String currentSignature = pf.optString("signature", "");
            if (!SignedPlans.planAccepted(approvedSignature, currentSignature, plan)) {
                job.status = "error";
                job.errorMessage = SignedPlans.planRefused(job, plan, approvedSignature, currentSignature, "server.um.runGuidedUpdate.2");
                return;
            }
            job.write("  " + I18n.tr("server.um.x.exactPlan", java.util.Map.of("f", String.valueOf(currentSignature))));
            PackageQueue.planInTrace(job.id, plan);
            JSONArray planChanges = plan.getJSONArray("changes");
            for (int i = 0; i < planChanges.length(); i++) {
                JSONObject c = planChanges.getJSONObject(i);
                job.write("    " + PackagePlan.typeName(c.getString("type")) + " " + c.getString("name") + " "
                        + (c.getString("from").isEmpty() ? "" : c.getString("from"))
                        + (c.getString("to").isEmpty() || c.getString("to").equals(c.getString("from")) ? "" : " -> " + c.getString("to")));
            }
            // Exactly what the plan unlocked in the copy is unlocked: not one less
            // (pkg would stop), not one more (it would stay unprotected for no reason).
            java.util.List<String> protectedNames = UpdateManager.jsonArrayToList(plan.getJSONArray("unlockedPackages"));
            JSONArray sv = pf.optJSONArray("services");
            for (int i = 0; sv != null && i < sv.length(); i++) {
                JSONObject o = sv.getJSONObject(i);
                String n = o.getString("name");
                services.add(n);
                pidBefore.put(n, o.optString("pid", ""));
                activeBefore.put(n, o.optBoolean("running", false));
            }
            job.write("  " + name + " " + versionBefore + " -> " + wait);
            if (pkgFamily.size() > 1) {
                job.write(I18n.tr("server.um.runGuidedUpdate.5", java.util.Map.of("p", String.valueOf((pkgFamily.size() - 1)), "p2", String.valueOf(PackageFamilies.familyReason(name)))));
            }
            job.write("  " + I18n.tr("server.um.x.svcInvolvedList", java.util.Map.of("list", String.valueOf(services.isEmpty() ? I18n.tr("server.um.x.none") : String.join(", ", services)))));

            job.advance(2, TOT);
            job.write("");
            job.write("[2/" + TOT + "] " + I18n.tr("server.um.x.tempUnlock"));
            if (protectedNames.isEmpty()) {
                job.write(I18n.tr("server.um.runGuidedUpdate.6"));
            } else {
                // The list is saved BEFORE unlocking: if the panel dies now, the
                // restore at startup knows what to re-lock. If it cannot be written, nothing
                // is unlocked: an interruption would leave them unlocked without a trace.
                for (String m : protectedNames)
                    if (!UpdateManager.isValidName(m)) throw new IllegalStateException("invalid package name in the plan: " + m);
                String stateError = PackageQueue.writeState(protectedNames);
                if (stateError != null)
                    throw new IllegalStateException("I could not save the list for the restore, so I did not unlock anything: " + stateError);
                job.write(I18n.tr("server.um.runGuidedUpdate.7", java.util.Map.of("stateFile", String.valueOf(UpdateManager.MAINTENANCE_STATE))));
                // All of them must be re-locked, even an unlock that failed or timed out halfway: pkg lock on an
                // already locked package changes nothing, and this way the list on disk is closed
                // only when all of them show as locked.
                toRelock2.addAll(protectedNames);
                for (String m : protectedNames) {
                    boolean u = UpdateManager.ok("pkg unlock -y \"$1\"", 30, m);
                    job.write("    " + m + ": " + (u ? I18n.tr("server.um.x.unlocked") : I18n.tr("server.um.runGuidedUpdate.8")));
                    if (!u) throw new IllegalStateException("I could not unlock " + m);
                }
            }

            job.advance(3, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runGuidedUpdate.9", java.util.Map.of("total", String.valueOf(TOT))));
            java.util.List<String> list = new ArrayList<>();
            for (String m : pkgFamily) if (UpdateManager.isValidName(m)) list.add(m);

            // First the packages are downloaded and the plan is recalculated: until they are downloaded,
            // pkg does not see the file conflicts and the plan can grow during the run.
            // The full reason, with the measurement, is on fetchAndRecheck.
            final java.util.List<String> family = pkgFamily;
            SignedPlans.Recheck grown = SignedPlans.fetchAndRecheck(job, "pkg upgrade -F -y -U \"$@\" 2>&1", list, plan,
                    () -> PackagePlan.planFor(family, UpdateManager.lockedNames(), GuidedUpdate::reasonNotToUnlock,
                            PackageFamilies::installedFamilyTwin));
            if (grown.stop() != null) throw org.daemoxcp.mail.util.ShownException.translated(grown.stop());
            plan = grown.plan();
            // The output is needed twice: shown as it scrolls by, and read again at the end to
            // fish out the messages that ask for an action.
            StringBuilder captured = new StringBuilder();
            // The inventory BEFORE: it is the only way to notice a package that changes
            // without being in the plan. The line-by-line comparison of the plan cannot see it.
            Map<String, String> inventoryBefore = UpgradeOutcome.versionsOnly(PackagePlan.installed());
            // And the configuration with the listening addresses, at the same moment: the plan
            // says which packages change, not what their scripts rewrite.
            sideEffects.takeBefore();
            // Who reads each type of Postfix map, and the content of the maps that are not regenerated
            // from text, beforehand: if the library has changed afterwards, the maps are regenerated as before.
            PostfixMaps.Before mapsBefore = PostfixMaps.before();
            // -U: the same catalog the plan was calculated on. Downloading it again now could
            // bring versions different from the approved ones.
            int code = UpdateManager.runLoggedWith(job, "pkg upgrade -y -U \"$@\" 2>&1", 1800, captured, null, list.toArray(String[]::new));
            // 4 = EX_NEEDRESTART: pkg has updated itself. Recent versions relaunch themselves
            // and do the rest; if this one stopped there, it is relaunched once, unchanged.
            if (code == 4) {
                job.write(I18n.tr("server.um.runGuidedUpdate.10"));
                code = UpdateManager.runLoggedWith(job, "pkg upgrade -y -U \"$@\" 2>&1", 1800, captured, null, list.toArray(String[]::new));
            }

            // The comparison with the inventory is done RIGHT AWAY, before deciding whether to stop: a
            // pkg that exits non-zero is exactly the case in which the machine may have been
            // left halfway, and then knowing what changed matters more, not
            // less. Measured on the VM on 2026-10-23: a guided update of
            // postfix-mysql stopped halfway with exit 3 (mysql97-client in conflict
            // with mysql84-client over the same files) after the solver had added to the
            // plan a removal that the signed plan did not have.
            outsidePlan = SignedPlans.compareWithInventory(job, inventoryBefore, plan,
                    "Guided update of " + name);
            // This too before deciding whether to stop, for the same reason. The restart of the
            // services below puts into effect what a script has written.
            sideEffects.checkConfig(job, plan, outsidePlan, !services.isEmpty());
            // The maps before the services are restarted, and even if pkg exited with an error: that is
            // exactly when the machine may have been left halfway.
            String mapsProblem = PostfixMaps.afterUpgrade(mapsBefore, l -> job.write("  " + l)).problem();
            SieveBinaries.afterUpdate(SignedPlans.changedNames(plan), job::write);

            if (code != 0) throw new IllegalStateException("pkg upgrade exited with code " + code);
            if (mapsProblem != null) throw org.daemoxcp.mail.util.ShownException.translated(mapsProblem);

            String versionAfter = UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 20, name);
            job.write(I18n.tr("server.um.runGuidedUpdate.11", java.util.Map.of("versionAfter", String.valueOf(versionAfter))));
            if (versionAfter.equals(versionBefore)) {
                throw new IllegalStateException("the version did not change: the update had no effect");
            }
            // Every line of the plan, checked: not "pkg exited with 0", but "every package is
            // at the version the plan said".
            job.write(I18n.tr("server.um.runGuidedUpdate.12"));
            JSONArray verification = UpgradeOutcome.verifyOutcome(plan);
            for (int i = 0; i < verification.length(); i++) {
                JSONObject v = verification.getJSONObject(i);
                job.write("    " + (v.getBoolean("ok") ? "ok  " : "NO  ") + I18n.tr("server.um.x.expectedFound", java.util.Map.of("name", String.valueOf(v.getString("name")), "expected", String.valueOf(v.getString("expected")), "found", String.valueOf(v.getString("found")))));
                if (!v.getBoolean("ok")) planNotFollowed = true;
            }
            if (planNotFollowed) job.write(I18n.tr("server.um.runGuidedUpdate.13"));


            job.advance(4, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runGuidedUpdate.14", java.util.Map.of("total", String.valueOf(TOT), "name", String.valueOf(name))));
            job.write(I18n.tr("server.um.runGuidedUpdate.15"));
            boolean servicesProblem = false;
            if (services.isEmpty()) {
                JSONArray rd = pf.optJSONArray("reverseDeps");
                job.write("  " + (rd == null || rd.length() == 0
                        ? I18n.tr("server.um.x.noRestartZero")
                        : I18n.tr("server.um.x.noRestartSome", java.util.Map.of("n", String.valueOf(rd.length()), "list", String.valueOf(String.join(", ", UpdateManager.jsonArrayToList(rd)))))));
                if (name.matches(SHARED_LIBRARIES)) {
                    job.write(I18n.tr("server.um.runGuidedUpdate.16", java.util.Map.of("name", String.valueOf(name))));
                    job.write(I18n.tr("server.um.runGuidedUpdate.17"));
                    job.write(I18n.tr("server.um.runGuidedUpdate.18"));
                    job.write(I18n.tr("server.um.runGuidedUpdate.19"));
                    job.write(I18n.tr("server.um.runGuidedUpdate.20"));
                    manualRecheck = true;
                }
            }
            // A script changed the configuration and the plan did not say so: restarting
            // would put into effect a change that nobody has read. It is finding 42 -
            // inet_protocols = ipv4 written into main.cf, and the restart that takes IPv6 away from a
            // mail server that showed as "in service". So there is no restart: the services keep
            // the previous configuration, still in memory, and whoever reads decides. The cost is
            // written below, and it is the same state in which the full maintenance always leaves
            // the machine: updated, with the old processes until someone restarts
            // them.
            boolean holdRestarts = sideEffects.configChangedByScript() && !services.isEmpty();
            if (holdRestarts) {
                job.write(I18n.tr("server.drift.restartHeld", java.util.Map.of("list", String.join(", ", services))));
                job.write(I18n.tr("server.drift.restartHeldCost"));
            }
            for (String s : services) {
                if (holdRestarts) {
                    heldRestarts.add(s);
                    job.write("      service " + s + " restart");
                    continue;
                }
                if (!Boolean.TRUE.equals(activeBefore.get(s))) {
                    job.write(I18n.tr("server.um.runGuidedUpdate.21", java.util.Map.of("s", String.valueOf(s))));
                    continue;
                }
                // The service is asked whether it accepts its own configuration BEFORE
                // restarting it: if it does not, restarting it would just shut it down. Better
                // to leave it up with the old one and say so.
                Shell.Result pr = ServiceChecks.configTest(s);
                if (pr != null) {
                    if (!pr.success()) {
                        job.write(I18n.tr("server.um.runGuidedUpdate.22", java.util.Map.of("s", String.valueOf(s))));
                        for (String l : pr.outputTrim().split("\n")) if (!l.trim().isEmpty()) job.write("      " + l);
                        job.write(I18n.tr("server.um.runGuidedUpdate.23"));
                        servicesProblem = true;
                        continue;
                    }
                    job.write(I18n.tr("server.um.runGuidedUpdate.24", java.util.Map.of("s", String.valueOf(s))));
                }
                String dataLabel = ServiceChecks.dataLabel(s);
                long heldBefore = dataLabel == null ? -1 : ServiceChecks.held(s);
                boolean r1 = UpdateManager.ok("service \"$1\" restart", ServiceChecks.RESTART_SECONDS, s);
                boolean active = ServiceChecks.cameUp(s);
                String pidAfter = ServiceChecks.servicePid(s);
                String pidP = pidBefore.getOrDefault(s, "");
                String note = "";
                if (!pidP.isEmpty() && !pidAfter.isEmpty()) {
                    note = pidP.equals(pidAfter)
                        ? I18n.tr("server.um.runGuidedUpdate.25", java.util.Map.of("pidAfter", String.valueOf(pidAfter)))
                        : "  (pid " + pidP + " -> " + pidAfter + ")";
                    if (pidP.equals(pidAfter)) servicesProblem = true;
                }
                job.write("    " + s + ": " + (r1 ? I18n.tr("server.um.x.restarted") : I18n.tr("server.um.runGuidedUpdate.26"))
                        + ", " + (active ? I18n.tr("server.um.x.nowRunning") : I18n.tr("server.um.x.nowNotRunning")) + note);
                if (!active) servicesProblem = true;

                // Did it find its data again, or did it start back up empty?
                if (dataLabel != null && active) {
                    long n = ServiceChecks.heldAfterStart(s);
                    job.write("      " + I18n.tr(dataLabel) + ": " + (n < 0 ? I18n.tr("server.um.runGuidedUpdate.27") : String.valueOf(n))
                            + (heldBefore < 0 ? "" : " " + I18n.tr("server.um.runGuidedUpdate.heldBefore", java.util.Map.of("n", String.valueOf(heldBefore)))));
                    if (ServiceChecks.lostData(heldBefore, n)) {
                        job.write(I18n.tr("server.um.runGuidedUpdate.28"));
                        job.write(I18n.tr("server.um.runGuidedUpdate.29"));
                        job.write("      " + I18n.tr("server.um.x.rsGreyLimits"));
                        servicesProblem = true;
                    }
                }
            }

            job.advance(5, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runGuidedUpdate.30", java.util.Map.of("total", String.valueOf(TOT))));
            // On the NEW version, the one just installed: asking with the name alone
            // would answer a different question (see auditReport).
            JSONObject reportAfter = PackageOverview.auditReport(name, versionAfter);
            if (!reportAfter.optBoolean("done")) {
                // "I could not check" is not "there are no vulnerabilities".
                job.write("  " + reportAfter.optString("error"));
                job.write("  " + I18n.tr("server.um.x.auditUncertain"));
            } else if (reportAfter.optInt("problems") == 0) {
                job.write(I18n.tr("server.um.runGuidedUpdate.31", java.util.Map.of("name", String.valueOf(name))));
            } else {
                job.write("  " + I18n.tr("server.um.x.cvesLeft", java.util.Map.of("n", String.valueOf(reportAfter.optInt("problems")), "name", String.valueOf(name), "d", String.valueOf(reportAfter.getString("description")))));
                job.write(I18n.tr("server.um.runGuidedUpdate.32"));
            }

            PkgMessages.writeActionMessages(job, captured.toString());

            job.advance(6, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runGuidedUpdate.35", java.util.Map.of("total", String.valueOf(TOT))));
            boolean fallen = UpdateManager.fallenServices(job, servicesBefore);
            sideEffects.checkListening(job);
            java.util.List<String> effects = sideEffects.problems();
            if (!heldRestarts.isEmpty())
                effects.add(I18n.tr("server.drift.restartHeldProblem", java.util.Map.of("list", String.join(", ", heldRestarts))));

            if (planNotFollowed || !outsidePlan.isEmpty()) {
                // Two different failures, and the message tells them apart: "plan not followed" is
                // a package of the plan that did not get where it should have, the divergence is
                // something that changed without being in the plan. They can show up
                // together, so both are reported.
                job.status = "error";
                java.util.List<String> problems = new ArrayList<>();
                if (planNotFollowed) problems.add(I18n.tr("server.um.runGuidedUpdate.36"));
                if (!outsidePlan.isEmpty()) problems.add(SignedPlans.divergenceMessage(outsidePlan));
                problems.addAll(effects);
                job.errorMessage = String.join(" ", problems);
            } else if (servicesProblem || fallen) {
                job.status = "error";
                java.util.List<String> problems = new ArrayList<>();
                problems.add(I18n.tr("server.um.runGuidedUpdate.37"));
                problems.addAll(effects);
                job.errorMessage = String.join(" ", problems);
            } else if (!effects.isEmpty()) {
                // Every step succeeded - plan, restart, pid, services - and it is exactly the case
                // of finding 42: the package is in service, but with a configuration that
                // nobody approved, or without an address that answered before.
                job.status = "error";
                job.errorMessage = String.join(" ", effects);
            } else if (manualRecheck) {
                // It is not an error, but not a "done and verified" either: calling it completed
                // would be asserting something that the panel could not check.
                job.status = "completed";
                job.write("");
                job.write(I18n.tr("server.um.runGuidedUpdate.38", java.util.Map.of("name", String.valueOf(name), "versionAfter", String.valueOf(versionAfter))));
                job.write(I18n.tr("server.um.runGuidedUpdate.39"));
                job.write(I18n.tr("server.um.runGuidedUpdate.40"));
            } else {
                job.status = "completed";
                job.write("");
                job.write("=== " + I18n.tr("server.um.x.inService", java.util.Map.of("name", String.valueOf(name), "v", String.valueOf(versionAfter))) + " ===");
            }
        } catch (Exception e) {
            job.status = "error";
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("GuidedUpdate", e);
            // pkg stopped halfway after a script has already written: both are reported.
            for (String p : sideEffects.problems()) job.errorMessage += " " + p;
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            // The re-lock ALWAYS happens, whatever went wrong above.
            if (!toRelock2.isEmpty()) {
                job.write("");
                job.write(I18n.tr("server.um.x.reprotecting", java.util.Map.of("n", String.valueOf(toRelock2.size()))));
                int relockedCount = 0;
                for (String m : toRelock2) {
                    boolean relocked = UpdateManager.ok("pkg info -e \"$1\"", 15, m) && UpdateManager.ok("pkg lock -y \"$1\"", 30, m);
                    if (relocked) relockedCount++;
                    else job.write(I18n.tr("server.um.runGuidedUpdate.41", java.util.Map.of("m", String.valueOf(m))));
                }
                job.write("  " + I18n.tr("server.um.x.reprotectedCount", java.util.Map.of("n", String.valueOf(relockedCount), "tot", String.valueOf(toRelock2.size()))));
                if (relockedCount == toRelock2.size()) UpdateManager.clearState();
                else {
                    job.write(I18n.tr("server.um.runPythonTransition.21", java.util.Map.of("stateFile", String.valueOf(UpdateManager.MAINTENANCE_STATE))));
                    if ("completed".equals(job.status)) {
                        job.status = "error";
                        job.errorMessage = I18n.tr("server.um.runGuidedUpdate.42");
                    }
                }
            }
        }
    }
}
