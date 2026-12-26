package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The plan pkg will follow, signed when the page shows it: read again before the job, refused when it removes or
 * changes what it must not, compared with what was approved, and checked against what really happened after.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
final class SignedPlans {

    private SignedPlans() {}


    /**
     * The changes that the confirmation of "Update everything" showed, name -> target version: they exist only in
     * the thread of its job (finding 207). The steps of that job compute their plan when their turn comes, and
     * often find it different from the one read before: the previous steps have already updated something it
     * would have updated (postfix-mysql and lmdb, nginx and pcre2). With the fingerprint alone the step would
     * stop; this way it starts if each of its changes is among those shown, at the same version, and nothing
     * is removed or goes back.
     */
    static final ThreadLocal<Map<String, String>> APPROVED_CHANGES = new ThreadLocal<>();

    /** What fetchAndRecheck decided: stop (stop not null) or go ahead with the given plan. */
    record Recheck(String stop, JSONObject plan) {}

    /**
     * Downloads the packages that the update will install and recomputes the plan: the plan
     * depends on what is in the pkg CACHE.
     *
     * Measured on the FreeBSD 15.1 VM on 2026-10-23, twice on the same package and on the
     * same catalog, two minutes apart:
     *
     *   without the files in /var/cache/pkg -> 3 changes: installs lmdb0, installs mysql97-client,
     *                                          upgrades postfix-mysql
     *   with the files in /var/cache/pkg    -> 4 changes: the same PLUS "removes lmdb 1.0.2,1"
     *
     * The integrity check of pkg finds file conflicts only when the packages are
     * downloaded: without them, `pkg upgrade -n` cannot see that lmdb0 and lmdb both claim
     * /usr/local/bin/mdb_copy, and the removal that follows does not appear in the plan. It
     * appears during the run, when the solver redoes its sums.
     *
     * It is not a detail: the panel REFUSES the plans that remove packages, harmless replacements aside ("The plan
     * removes packages: pkg would remove lmdb 1.0.2,1. The panel does not run updates
     * that take packages off the server"), and that refusal was bypassed every time the
     * packages had not been downloaded yet -- that is, at the first attempt, always. It is the
     * explanation of finding 14: the signed plan 465385a9d669def8 contained no removals and
     * the run removed lmdb.
     *
     * The download does not add work: it is the same bytes that would be needed an instant
     * later. What it adds is the chance to stop before.
     *
     * @return the Recheck: stop is null if pkg would do the same things (or only harmless replacements were added,
     *         and then with the new plan), otherwise the reason to stop
     */
    static Recheck fetchAndRecheck(UpdateManager.Job job, String fetchScript, java.util.List<String> values, JSONObject approved,
                                              java.util.function.Supplier<JSONObject> recompute) throws Exception {
        job.write("  " + I18n.tr("server.um.x.fetchFirst"));
        int fetchCode = UpdateManager.runLoggedWith(job, fetchScript, 1800, null, null, values.toArray(String[]::new));
        if (fetchCode != 0) {
            // Without the files, the plan remains the incomplete one: that is said, instead of
            // carrying on pretending the check was done.
            job.write("  " + I18n.tr("server.um.x.fetchFailed", java.util.Map.of("code", String.valueOf(fetchCode))));
            return new Recheck(I18n.tr("server.um.x.fetchFailed", java.util.Map.of("code", String.valueOf(fetchCode))), approved);
        }
        JSONObject now = recompute.get();
        if (!now.optBoolean("measured")) {
            job.write("  " + I18n.tr("server.um.x.replanFailed"));
            return new Recheck(I18n.tr("server.um.x.replanFailed"), approved);
        }
        String before = PackagePlan.changesSignature(approved), after = PackagePlan.changesSignature(now);
        if (before.equals(after)) {
            job.write("  " + I18n.tr("server.um.x.planUnchanged", java.util.Map.of("f", String.valueOf(after))));
            return new Recheck(null, approved);
        }
        // Grown by removals only: it is the case of lmdb -> lmdb0, where pkg sees the file conflict
        // only after downloading. If each one is a harmless replacement we go ahead with the
        // new plan, and the evidence is written here, in the job's log.
        java.util.List<String> added = onlyAddedRemovals(approved, now);
        if (added != null && !added.isEmpty()) {
            judged(now);
            String mapsNow = PostfixMaps.planBlocker(now);
            if (mapsNow != null) {
                job.write("  " + mapsNow);
                return new Recheck(mapsNow, approved);
            }
            if (removalsRefused(now).isEmpty()) {
                job.write("  " + I18n.tr("server.um.x.planGrewReplacement", java.util.Map.of("list", String.join(", ", added))));
                JSONArray v = now.getJSONArray("replacements");
                for (int i = 0; i < v.length(); i++) {
                    JSONObject x = v.getJSONObject(i);
                    job.write("    " + x.optString("name") + " " + x.optString("version"));
                    for (String e : UpdateManager.jsonArrayToList(x.optJSONArray("evidence"))) job.write("      ok  " + e);
                    for (String e : UpdateManager.jsonArrayToList(x.optJSONArray("problems"))) job.write("      !!  " + e);
                }
                UpdateManager.LOGGER.info("Plan grew after fetching only by replacements, going on: " + before + " -> " + after
                        + "; " + v);
                return new Recheck(null, now);
            }
            // The reason for the stop is this one, not the generic "the plan has changed": it tells
            // whoever reads which removals the panel does not carry out.
            String why = removalsReason(now);
            job.write("  " + why);
            UpdateManager.LOGGER.warning("Plan grew after fetching by removals the panel refuses: " + before + " -> " + after + "; " + now.getJSONArray("replacements"));
            return new Recheck(why, approved);
        }
        // pkg 2.9 holds back the update (a file conflict that shows only with the packages downloaded): that
        // is the reason, and it is said; if something else remains in the plan, it must be approved again anyway.
        String held = heldBackReason(now);
        if (held != null) {
            JSONArray left = now == null ? null : now.optJSONArray("changes");
            String why = (left == null || left.isEmpty()) ? held : held + " " + I18n.tr("server.um.x.planGrewStop");
            job.write("  " + why);
            UpdateManager.LOGGER.warning("pkg held back after fetching the packages: " + before + " -> " + after + "; " + now.optJSONArray("heldBack"));
            return new Recheck(why, approved);
        }
        job.write("  " + I18n.tr("server.um.x.planGrew", java.util.Map.of("before", String.valueOf(before), "after", String.valueOf(after))));
        job.write("  " + I18n.tr("server.um.x.planApproved"));
        for (String r : PackagePlan.changesInLines(approved)) job.write("      " + r);
        job.write("  " + I18n.tr("server.um.x.planNow"));
        for (String r : PackagePlan.changesInLines(now)) job.write("      " + r);
        UpdateManager.LOGGER.warning("Plan changed after fetching the packages: " + before + " -> " + after
                + "; approved=" + PackagePlan.changesInLines(approved) + "; now=" + PackagePlan.changesInLines(now));
        return new Recheck(I18n.tr("server.um.x.planGrewStop"), approved);
    }

    /**
     * "name version" of the removals that the new plan adds to the approved one; null if
     * something else changes too (one more installation or update, a different version).
     */
    static java.util.List<String> onlyAddedRemovals(JSONObject approved, JSONObject now) {
        java.util.Set<String> a = changeKeys(approved);
        if (!changeKeys(now).containsAll(a)) return null;
        java.util.List<String> added = new ArrayList<>();
        JSONArray c = now == null ? null : now.optJSONArray("changes");
        for (int i = 0; c != null && i < c.length(); i++) {
            JSONObject x = c.getJSONObject(i);
            if (a.contains(changeKey(x))) continue;
            if (!"remove".equals(x.optString("type"))) return null;
            added.add(x.optString("name") + " " + x.optString("from"));
        }
        return added;
    }

    private static java.util.Set<String> changeKeys(JSONObject plan) {
        java.util.Set<String> keys = new java.util.HashSet<>();
        JSONArray c = plan == null ? null : plan.optJSONArray("changes");
        for (int i = 0; c != null && i < c.length(); i++) keys.add(changeKey(c.getJSONObject(i)));
        return keys;
    }

    /** The packages the plan installs, updates or reinstalls. Pure. */
    static java.util.Set<String> changedNames(JSONObject plan) {
        java.util.Set<String> names = new java.util.TreeSet<>();
        JSONArray c = plan == null ? null : plan.optJSONArray("changes");
        for (int i = 0; c != null && i < c.length(); i++)
            if (!"remove".equals(c.getJSONObject(i).optString("type"))) names.add(c.getJSONObject(i).optString("name"));
        return names;
    }

    private static String changeKey(JSONObject x) {
        return x.optString("type") + "|" + x.optString("name") + "|" + x.optString("from") + "|" + x.optString("to");
    }

    /**
     * The changes that the panel does NOT carry out: removals and downgrades.
     *
     * It is a rule of the panel, not a fact of pkg: an update that takes a
     * package off a mail server, or takes its version back, must be decided by
     * a person who knows who uses it. It was written in one place only -- the card of a
     * locked package -- and was missing from the other two jobs that run a plan.
     *
     * Measured on the FreeBSD 15.1 VM on 2026-10-23, on the same machine and on the same
     * package: the guided update of postfix-mysql stops ("The plan removes
     * packages: pkg would remove lmdb 1.0.2,1"), while the full maintenance gave
     * runnable=true on a plan that contained "removes lmdb 1.0.2,1" and no obstacle.
     * Two opposite answers to the same question, and the permissive one was on the button
     * "Full maintenance", that is, on the one pressed to update everything.
     *
     * @return {@code removes} and {@code downgrades}: the changes, already in readable form
     */
    static JSONObject destructiveChanges(JSONObject plan) {
        JSONArray removed = new JSONArray(), downgrades = new JSONArray();
        JSONArray c = plan == null ? null : plan.optJSONArray("changes");
        for (int i = 0; c != null && i < c.length(); i++) {
            JSONObject x = c.getJSONObject(i);
            String n = x.optString("name");
            // The removals that the job itself declares (MySQL 8.0 in the migration, the old
            // Python in the switch) are the job, not a side effect: they are in the signed plan,
            // whoever presses reads them, and the inventory checks them. The others follow the rule.
            if (x.optBoolean("intended")) continue;
            switch (x.optString("type")) {
                case "remove" -> removed.put(n + " " + x.optString("from"));
                case "downgrade" -> downgrades.put(n + " " + x.optString("from") + " -> " + x.optString("to"));
                default -> { }
            }
        }
        return new JSONObject().put("removes", removed).put("downgrades", downgrades);
    }

    /**
     * The plan with the verdict on each removal (PackageReplacement), put once only in the
     * "replacements" key: it is read by the rule below, by the page and by the job's log.
     */
    static JSONObject judged(JSONObject plan) {
        if (plan == null || plan.has("replacements")) return plan;
        if (destructiveChanges(plan).getJSONArray("removes").isEmpty()) return plan.put("replacements", new JSONArray());
        return plan.put("replacements", PackageReplacement.judgePlan(plan));
    }

    /** The verdict on each removal of the plan, by "name version". */
    private static Map<String, JSONObject> verdictsByKey(JSONObject plan) {
        Map<String, JSONObject> m = new LinkedHashMap<>();
        JSONArray v = plan == null ? null : plan.optJSONArray("replacements");
        for (int i = 0; v != null && i < v.length(); i++) {
            JSONObject x = v.getJSONObject(i);
            m.put(x.optString("name") + " " + x.optString("version"), x);
        }
        return m;
    }

    /**
     * "name version" of the plan's removals that the panel does not carry out: all those that are not
     * a harmless replacement. Something that stays installed would disappear or stop working, or it
     * could not be measured (a removal without a verdict counts as such). There is no way to confirm
     * them: see PackageReplacement.
     */
    static java.util.List<String> removalsRefused(JSONObject plan) {
        Map<String, JSONObject> v = verdictsByKey(plan);
        java.util.List<String> refused = new ArrayList<>();
        for (String r : UpdateManager.jsonArrayToList(destructiveChanges(plan).getJSONArray("removes"))) {
            JSONObject x = v.get(r);
            if (x == null || !x.optBoolean("safe")) refused.add(r);
        }
        return refused;
    }

    /** The reason for the removals that stop the plan, or null if there are none. */
    static String removalsReason(JSONObject plan) {
        java.util.List<String> refused = removalsRefused(plan);
        return refused.isEmpty() ? null
                : I18n.tr("server.um.x.planRemovesNever", java.util.Map.of("list", String.join(", ", refused)));
    }

    /**
     * Why pkg holds back some updates (pkg 2.9, "is held back to solve the problem": PackagePlan.readPlan),
     * in words, or null if it holds none back. For each conflict the new package, the installed one that is
     * in the way with the shared file, and who still needs the installed one (pkg query %rn: it is the reason
     * why pkg does not remove it). Measured on the VM on 2026-11-22 with pkg 2.9.2: without this the card
     * showed an empty plan without saying why, and the job stopped with the generic "the plan has changed".
     */
    static String heldBackReason(JSONObject plan) {
        JSONArray held = plan == null ? null : plan.optJSONArray("heldBack");
        if (held == null || held.isEmpty()) return null;
        java.util.List<String> heldShown = new ArrayList<>();
        java.util.Set<String> heldNames = new java.util.HashSet<>();
        for (int i = 0; i < held.length(); i++) {
            JSONObject h = held.getJSONObject(i);
            heldShown.add(h.optString("name") + " " + h.optString("version"));
            heldNames.add(h.optString("name"));
        }
        java.util.List<String> parts = new ArrayList<>();
        JSONArray conflicts = plan.optJSONArray("conflicts");
        for (int i = 0; conflicts != null && i < conflicts.length(); i++) {
            JSONObject c = conflicts.getJSONObject(i);
            String installed = c.optString("installed");
            java.util.List<String> users = new ArrayList<>();
            if (UpdateManager.isValidName(installed))
                for (String u : UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 30, installed).split("\n"))
                    if (!u.isBlank() && !heldNames.contains(u.trim()) && !u.trim().equals(installed)) users.add(u.trim());
            java.util.Map<String, String> v = java.util.Map.of(
                    "new", c.optString("name") + " " + c.optString("version"),
                    "installed", installed + " " + c.optString("installedVersion"),
                    "file", c.optString("file"),
                    "users", String.join(", ", users));
            parts.add(I18n.tr(users.isEmpty() ? "server.um.x.pkgHeldBackConflict" : "server.um.x.pkgHeldBackConflictUsers", v));
        }
        String heldList = String.join(", ", heldShown);
        return parts.isEmpty()
                ? I18n.tr("server.um.x.pkgHeldBackPlain", java.util.Map.of("held", heldList))
                : I18n.tr("server.um.x.pkgHeldBack", java.util.Map.of("held", heldList, "conflicts", String.join("; ", parts)));
    }

    /**
     * The reason to show in the cards of the unlocked packages and of the maintenance: the one of the
     * destructive changes; if there is none and the plan has nothing to do because pkg holds everything
     * back, the one from pkg.
     */
    static String cardBlockedReason(JSONObject plan) {
        String destructive = destructivePlanReason(plan);
        if (destructive != null) return destructive;
        JSONArray ch = plan == null ? null : plan.optJSONArray("changes");
        return ch == null || ch.isEmpty() ? heldBackReason(plan) : null;
    }

    /**
     * The reason why a plan is not run, or null if it touches nothing in that way.
     * The three jobs that run a plan ask for it, so there is only one rule.
     *
     * A removal passes only if it is a harmless replacement (the verdict is in the plan, see
     * judged); downgrades never pass.
     */
    static String destructivePlanReason(JSONObject plan) {
        JSONObject d = destructiveChanges(plan);
        java.util.List<String> reasons = new ArrayList<>();
        String removals = removalsReason(plan);
        if (removals != null) reasons.add(removals);
        // A plan that can change the library of a Postfix map type, if a map of that
        // type could not be rebuilt identical to before (PostfixMaps).
        String maps = PostfixMaps.planBlocker(plan);
        if (maps != null) reasons.add(maps);
        if (!d.getJSONArray("downgrades").isEmpty())
            reasons.add(I18n.tr("server.um.x.planDowngrades", java.util.Map.of("list",
                    String.valueOf(String.join(", ", UpdateManager.jsonArrayToList(d.getJSONArray("downgrades")))))));
        return reasons.isEmpty() ? null : String.join(" ", reasons);
    }

    /** The names of the divergences, for the error message of a job. */
    private static String divergenceList(JSONArray divergences) {
        java.util.List<String> names = new ArrayList<>();
        for (int i = 0; i < divergences.length(); i++) names.add(divergences.getJSONObject(i).optString("name"));
        return String.join(", ", names);
    }

    /** The error message of a job that found changes outside the plan. */
    static String divergenceMessage(JSONArray d) {
        return d.length() == 1
            ? I18n.tr("server.um.x.divergenceFound.one", java.util.Map.of("list", String.valueOf(divergenceList(d))))
            : I18n.tr("server.um.x.divergenceFound.other", java.util.Map.of(
                    "n", String.valueOf(d.length()), "list", String.valueOf(divergenceList(d))));
    }

    /**
     * Compares the package inventory with the one from before the update and writes
     * in the job's log what REALLY changed.
     *
     * It lives in one place only because two jobs do it (the guided update and the
     * full maintenance) and a decision written twice becomes two decisions.
     *
     * @param who for the panel log: which job found the divergence
     * @return the divergences, empty if everything that changed was in the plan
     */
    static JSONArray compareWithInventory(UpdateManager.Job job, Map<String, String> before,
                                                     JSONObject plan, String who) {
        JSONArray outside = UpgradeOutcome.divergences(before,
                UpgradeOutcome.versionsOnly(PackagePlan.installed()), plan);
        job.write("  " + I18n.tr("server.um.x.divergenceHeader"));
        if (outside.isEmpty()) {
            job.write("    ok  " + I18n.tr("server.plan.d.none"));
            return outside;
        }
        for (int i = 0; i < outside.length(); i++)
            job.write("    NO  " + UpgradeOutcome.divergenceInLine(outside.getJSONObject(i)));
        job.write("  " + I18n.tr("server.um.x.divergenceNote"));
        // Outside the job's log, which lives in memory and goes away with the panel: a
        // change that nobody approved on a mail server must stay written down.
        // Only package names and versions, no secrets (r19).
        UpdateManager.LOGGER.warning(who + ": " + outside.length() + " change(s) outside the signed plan: " + outside);
        return outside;
    }

    // ===================== the signed plan, in every job that runs pkg =====================
    //
    // The guided update, the Roundcube update, the Python switch and the migration to
    // MySQL 8.4 run pkg, and they must give the same guarantees: an exact plan computed on a
    // copy of the pkg database, signed and approved by whoever presses; recomputed at the start
    // and after downloading the packages; the inventory before and after, every line of the plan
    // checked. The rules live here once: written in four jobs they would become four rules.

    /**
     * The checks on the plan, the same for every job that runs one: obstacles, pkg errors,
     * removals (except those the job declares, see PackagePlan.planRemoveThenInstall),
     * Postfix maps, downgrades, requested packages that would not change.
     *
     * @param asked        the packages the job asks pkg for: if one does not change, the plan does not do its job
     * @param family       the job's packages: locks to be removed outside these are reported
     * @param blockedBefore true if an earlier check has already stopped the job: then the green
     *                     "exact plan" line is not written, because the job will not start
     * @return true if the plan cannot be run
     */
    static boolean addPlanChecks(JSONArray checks, JSONObject plan, java.util.List<String> asked,
                                 java.util.Collection<String> family, boolean blockedBefore) {
        boolean block = false;
        if (!plan.optBoolean("success") || !plan.optBoolean("measured")) {
            UpdateManager.addCheck(checks, "plan", I18n.tr("server.um.packagePreflight.15"), "block",
                    I18n.tr("server.um.x.noPlan", java.util.Map.of("e", String.valueOf(plan.optString("error", "?")))));
            block = true;
        } else {
            JSONArray changes = plan.getJSONArray("changes");
            // Removals and downgrades from the shared function: the rule is the same for the
            // two jobs, and written twice it would become two rules (and it did).
            JSONObject destructive = destructiveChanges(plan);
            java.util.List<String> removed = UpdateManager.jsonArrayToList(destructive.getJSONArray("removes"));
            java.util.List<String> downgrades = UpdateManager.jsonArrayToList(destructive.getJSONArray("downgrades"));
            java.util.List<String> stillVulnerable = new ArrayList<>(), lines = new ArrayList<>();
            for (int i = 0; i < changes.length(); i++) {
                JSONObject c = changes.getJSONObject(i);
                String n = c.getString("name");
                if (c.optBoolean("stillVulnerable")) stillVulnerable.add(n + " " + c.getString("to"));
                lines.add(n + " " + (c.getString("from").isEmpty() ? I18n.tr("server.um.x.newPkg") : c.getString("from"))
                        + (c.getString("to").isEmpty() ? " " + I18n.tr("server.um.x.removedPkg") : " -> " + c.getString("to")));
            }
            JSONArray blockerList = plan.getJSONArray("blockers");
            for (int i = 0; i < blockerList.length(); i++) {
                JSONObject x = blockerList.getJSONObject(i);
                UpdateManager.addCheck(checks, "plan-blocker", I18n.tr("server.um.packagePreflight.16"), "block",
                        I18n.tr("server.um.x.blockedBy", java.util.Map.of("name", String.valueOf(x.getString("name")), "reason", String.valueOf(x.getString("reason")))));
                block = true;
            }
            JSONArray err = plan.getJSONArray("pkgErrors");
            if (err.length() > 0 || plan.optBoolean("hasConflicts")) {
                UpdateManager.addCheck(checks, "plan-errors", I18n.tr("server.um.packagePreflight.17"), "block",
                        String.join(" | ", UpdateManager.jsonArrayToList(err)) + (plan.optBoolean("hasConflicts") ? " " + I18n.tr("server.um.x.pkgConflicts") : ""));
                block = true;
            }
            if (!removed.isEmpty()) {
                // A harmless replacement is a warning; the others stop, and the page shows the evidence.
                if (removalsRefused(plan).isEmpty()) {
                    UpdateManager.addCheck(checks, "plan-removals", I18n.tr("server.um.packagePreflight.18"), "review",
                            I18n.tr("server.um.x.removalsAccepted", java.util.Map.of("list", String.join(", ", removed))));
                } else {
                    UpdateManager.addCheck(checks, "plan-removals", I18n.tr("server.um.packagePreflight.18"), "block",
                            removalsReason(plan));
                    block = true;
                }
            }
            String mapsBlocker = PostfixMaps.planBlocker(plan);
            if (mapsBlocker != null) {
                UpdateManager.addCheck(checks, "plan-maps", I18n.tr("server.um.x.mapsCheck"), "block", mapsBlocker);
                block = true;
            }
            if (!downgrades.isEmpty()) {
                UpdateManager.addCheck(checks, "plan-downgrades", I18n.tr("server.um.packagePreflight.19"), "block",
                        I18n.tr("server.um.x.planDowngrades", java.util.Map.of("list", String.valueOf(String.join(", ", downgrades)))));
                block = true;
            }
            java.util.List<String> stoppedAsked = new ArrayList<>(asked);
            stoppedAsked.retainAll(UpdateManager.jsonArrayToList(plan.getJSONArray("unchangedPackages")));
            // pkg 2.9 holding back the update because of a file conflict: the why instead of "does not change".
            String heldBack = heldBackReason(plan);
            if (heldBack != null) {
                UpdateManager.addCheck(checks, "plan-held-back", I18n.tr("server.um.x.pkgHeldBackCheck"), "block", heldBack);
                block = true;
                JSONArray hb = plan.getJSONArray("heldBack");
                for (int i = 0; i < hb.length(); i++) stoppedAsked.remove(hb.getJSONObject(i).optString("name"));
            }
            if (!stoppedAsked.isEmpty()) {
                UpdateManager.addCheck(checks, "plan-stopped", I18n.tr("server.um.packagePreflight.20"), "block",
                        I18n.tr("server.um.packagePreflight.21", java.util.Map.of("name", String.join(", ", stoppedAsked))));
                block = true;
            }
            if (!stillVulnerable.isEmpty()) {
                UpdateManager.addCheck(checks, "plan-vulnerable", I18n.tr("server.um.packagePreflight.22"), "review",
                        I18n.tr("server.um.x.stillVulnerable", java.util.Map.of("list", String.valueOf(String.join(", ", stillVulnerable)))));
            }
            java.util.List<String> extra = new ArrayList<>(UpdateManager.jsonArrayToList(plan.getJSONArray("unlockedPackages")));
            extra.removeAll(family);
            // The ones pkg changes, and the ones it uses as they are but only without a lock (mysql84-client for
            // Dovecot 2.4, finding 213): saying that pkg "changes" them was false.
            java.util.List<String> asTheyAre = new ArrayList<>();
            for (String n : extra) {
                boolean changed = false;
                for (int i = 0; i < changes.length(); i++) if (n.equals(changes.getJSONObject(i).optString("name"))) changed = true;
                if (!changed) asTheyAre.add(n);
            }
            extra.removeAll(asTheyAre);
            if (!extra.isEmpty()) {
                UpdateManager.addCheck(checks, "plan-dependencies", I18n.tr("server.um.packagePreflight.23"), "review",
                        I18n.tr("server.um.x.depsProtected", java.util.Map.of("list", String.valueOf(String.join(", ", extra)))));
            }
            if (!asTheyAre.isEmpty()) {
                UpdateManager.addCheck(checks, "plan-dependencies-kept", I18n.tr("server.um.packagePreflight.23"), "review",
                        I18n.tr("server.um.x.depsAsTheyAre", java.util.Map.of("list", String.join(", ", asTheyAre))));
            }
            if (!block && !blockedBefore) {
                UpdateManager.addCheck(checks, "plan", I18n.tr("server.um.packagePreflight.15"), "ok",
                        (changes.length() == 1
                         ? I18n.tr("server.um.x.pkgChanges.one", java.util.Map.of("lines", String.valueOf(String.join("; ", lines))))
                         : I18n.tr("server.um.x.pkgChanges.other", java.util.Map.of("n", String.valueOf(changes.length()), "lines", String.valueOf(String.join("; ", lines))))));
            }
        }
        return block;
    }

    /**
     * Is the plan run? If the fingerprint is the one read, yes; inside "Update everything", also if it stays
     * within what was shown.
     */
    static boolean planAccepted(String approvedSignature, String currentSignature, JSONObject plan) {
        if (currentSignature != null && !currentSignature.isEmpty() && currentSignature.equals(approvedSignature)) return true;
        return withinApproved(plan, APPROVED_CHANGES.get());
    }

    /** Is every change of the plan among the approved ones, at the same version? No removals and no going back. */
    static boolean withinApproved(JSONObject plan, Map<String, String> approved) {
        if (approved == null || plan == null || !plan.optBoolean("measured", false)) return false;
        JSONArray changes = plan.optJSONArray("changes");
        if (changes == null) return false;
        for (int i = 0; i < changes.length(); i++) if (changes.optJSONObject(i) == null) return false;
        return outsideApproved(plan, approved).isEmpty();
    }

    /**
     * The changes of the plan that the confirmation did not show, as log lines ("install lmdb0 -> 0.9.36_1"):
     * empty if they were all there. On the production server, on 2026-11-09, postfix-mysql was waiting for
     * mysql84-client and its complete plan was not known: when its turn came it also installed lmdb0, a new
     * library, and the step stopped saying only "the plan has changed" (finding 208). Now it says which line.
     */
    static List<String> outsideApproved(JSONObject plan, Map<String, String> approved) {
        List<String> out = new ArrayList<>();
        JSONArray changes = plan == null ? null : plan.optJSONArray("changes");
        for (int i = 0; changes != null && i < changes.length(); i++) {
            JSONObject c = changes.optJSONObject(i);
            if (c == null) continue;
            String type = c.optString("type"), name = c.optString("name"), to = c.optString("to");
            String version = approved == null ? null : approved.get(name);
            boolean shown = version != null && (type.equals("reinstall")
                    || ((type.equals("upgrade") || type.equals("install")) && version.equals(to)));
            if (!shown) out.addAll(PackagePlan.changesInLines(new JSONObject().put("changes", new JSONArray().put(c))));
        }
        return out;
    }

    /**
     * The refusal of a plan that is not the one read, written in full in the log: the two fingerprints, the
     * plan as it is now, and inside "Update everything" the changes that the confirmation did not show.
     * Returns the reason: inside the chain, those changes; outside, 'standaloneKey'.
     */
    static String planRefused(UpdateManager.Job job, JSONObject plan, String approvedSignature, String currentSignature, String standaloneKey) {
        job.write(I18n.tr("server.um.runGuidedUpdate.3", java.util.Map.of("approvedSignature", String.valueOf(approvedSignature),
                "currentSignature", String.valueOf(currentSignature))));
        List<String> lines = PackagePlan.changesInLines(plan);
        if (!lines.isEmpty()) {
            job.write("  " + I18n.tr("server.um.x.planNow"));
            for (String line : lines) job.write("    " + line);
        }
        job.write(I18n.tr("server.um.runGuidedUpdate.4"));
        Map<String, String> shown = APPROVED_CHANGES.get();
        List<String> outside = shown == null || plan == null || !plan.optBoolean("measured", false) ? List.of() : outsideApproved(plan, shown);
        if (outside.isEmpty()) return I18n.tr(standaloneKey);
        String list = String.join("; ", outside);
        job.write("  " + I18n.tr("server.um.everything.notShown", java.util.Map.of("changes", list)));
        return I18n.tr("server.um.everything.outsideShown", java.util.Map.of("changes", list));
    }

    /**
     * Is the plan recomputed at the start of the job the approved one? null if yes, and then it
     * writes it in the log line by line; otherwise the reason not to start.
     */
    static String approvedPlanMismatch(UpdateManager.Job job, JSONObject plan, String currentSignature, String approvedSignature) {
        if (plan == null || !planAccepted(approvedSignature, currentSignature, plan))
            return planRefused(job, plan, approvedSignature, currentSignature, "server.um.plan.changedSinceRead");
        job.write("  " + I18n.tr("server.um.x.exactPlan", java.util.Map.of("f", String.valueOf(currentSignature))));
        PackageQueue.planInTrace(job.id, plan);
        for (String line : PackagePlan.changesInLines(plan)) job.write("    " + line);
        return null;
    }

    /** The format of the fingerprint that comes from the page: sixteen hexadecimal digits, or nothing. */
    static boolean validSignature(String s) {
        return s != null && s.matches("[0-9a-f]{16}");
    }

    /**
     * What is snapshotted right before running the plan: the package inventory, the
     * configuration with the listening addresses (InstallSideEffects), the Postfix maps.
     */
    record PlanWatch(Map<String, String> inventoryBefore, InstallSideEffects.Watch sideEffects,
                     PostfixMaps.Before mapsBefore) {
        /**
         * Only for the tests (SignedJobsE2ETest, -Doutside): a real change between the snapshot and pkg, like
         * someone installing a package from SSH while the job is running. Only whoever controls the process sets
         * it: in the panel in service it is always null.
         */
        static volatile Runnable afterTaken;

        static PlanWatch take(InstallSideEffects.Watch sideEffects) {
            Map<String, String> inventory = UpgradeOutcome.versionsOnly(PackagePlan.installed());
            sideEffects.takeBefore();
            PlanWatch w = new PlanWatch(inventory, sideEffects, PostfixMaps.before());
            Runnable r = afterTaken;
            if (r != null) r.run();
            return w;
        }
    }

    /**
     * How the run of the plan went: the changes outside the plan, the lines of the plan not
     * respected, the Postfix maps problem (null if there is none).
     */
    record PlanOutcome(JSONArray outsidePlan, boolean planNotFollowed, String mapsProblem) {
        boolean clean() { return outsidePlan.isEmpty() && !planNotFollowed && mapsProblem == null; }
    }

    /**
     * After pkg, even if it exited with an error (that is precisely the case in which the machine may
     * have been left halfway): inventory against plan, configuration touched by the scripts, Postfix
     * maps, and every line of the plan at the version it stated.
     *
     * @param restartFollows true if the job restarts the services right afterwards (see InstallSideEffects)
     */
    // The stop reasons already translated (the maps text, PostfixMaps.Outcome.problem, and the one of
    // fetchAndRecheck, Recheck.stop) reach the page with ShownException.translated: with IllegalStateException
    // ErrorText replaced them with "the details are in the panel log", and the page no longer said which map
    // nor that the plan had changed (found by PostfixMapsJobsE2ETest and PackageReplacementE2ETest on 1.0.0
    // build 793, 2026-11-22).
    static PlanOutcome checkPlanOutcome(UpdateManager.Job job, PlanWatch watch, JSONObject plan, String who, boolean restartFollows) {
        JSONArray outside = compareWithInventory(job, watch.inventoryBefore(), plan, who);
        watch.sideEffects().checkConfig(job, plan, outside, restartFollows);
        String maps = PostfixMaps.afterUpgrade(watch.mapsBefore(), l -> job.write("  " + l)).problem();
        // The move to Dovecot 2.4 does it itself, once 2.4 has started: there a rule that does not compile stops it.
        if (!Dovecot24Move.WHO.equals(who)) SieveBinaries.afterUpdate(changedNames(plan), job::write);
        job.write(I18n.tr("server.um.runGuidedUpdate.12"));
        boolean notFollowed = false;
        JSONArray verification = UpgradeOutcome.verifyOutcome(plan);
        for (int i = 0; i < verification.length(); i++) {
            JSONObject v = verification.getJSONObject(i);
            job.write("    " + (v.getBoolean("ok") ? "ok  " : "NO  ") + I18n.tr("server.um.x.expectedFound", java.util.Map.of(
                    "name", String.valueOf(v.getString("name")), "expected", String.valueOf(v.getString("expected")),
                    "found", String.valueOf(v.getString("found")))));
            if (!v.getBoolean("ok")) notFollowed = true;
        }
        if (notFollowed) job.write(I18n.tr("server.um.runGuidedUpdate.13"));
        return new PlanOutcome(outside, notFollowed, maps);
    }

    /** The outcome sentences for a plan not respected or with changes outside the plan; empty if it went as it said. */
    static java.util.List<String> planProblems(PlanOutcome o) {
        java.util.List<String> p = new ArrayList<>();
        if (o == null) return p;
        if (o.planNotFollowed()) p.add(I18n.tr("server.um.plan.notFollowed"));
        if (!o.outsidePlan().isEmpty()) p.add(divergenceMessage(o.outsidePlan()));
        if (o.mapsProblem() != null) p.add(o.mapsProblem());
        return p;
    }

    /**
     * The installed and downloadable packages that the plan installs, upgrades or reinstalls: the ones
     * pkg will download. For pkg fetch, before recomputing the plan (see fetchAndRecheck).
     */
    static java.util.List<String> planDownloads(JSONObject plan) {
        java.util.List<String> out = new ArrayList<>();
        JSONArray c = plan == null ? null : plan.optJSONArray("changes");
        for (int i = 0; c != null && i < c.length(); i++) {
            JSONObject x = c.getJSONObject(i);
            String t = x.optString("type"), n = x.optString("name");
            if (("install".equals(t) || "upgrade".equals(t) || "reinstall".equals(t) || "downgrade".equals(t))
                    && UpdateManager.isValidName(n) && !out.contains(n)) out.add(n);
        }
        return out;
    }

    /**
     * Locks again the packages in the list that are installed now; those that the job removed
     * (or that never arrived) are skipped, as the startup restore does. The list on disk
     * is closed only if all the installed ones turn out locked.
     *
     * @return the packages that could not be locked again
     */
    static java.util.List<String> relockListed(UpdateManager.Job job, java.util.List<String> names) {
        java.util.List<String> failed = new ArrayList<>();
        int done = 0;
        for (String n : names) {
            if (!UpdateManager.isValidName(n) || !UpdateManager.ok("pkg info -e \"$1\"", 15, n)) continue;
            if (UpdateManager.ok("pkg lock -y \"$1\"", 30, n)) done++; else failed.add(n);
        }
        job.write("");
        job.write(failed.isEmpty()
                ? I18n.tr("server.um.x.reprotectAll", java.util.Map.of("n", String.valueOf(done)))
                : I18n.tr("server.um.x.reprotectSome", java.util.Map.of("list", String.valueOf(String.join(", ", failed)))));
        if (failed.isEmpty()) UpdateManager.clearState();
        else job.write(I18n.tr("server.um.runPythonTransition.21", java.util.Map.of("stateFile", String.valueOf(UpdateManager.MAINTENANCE_STATE))));
        return failed;
    }

    /**
     * Removes the locks that the plan removes, after writing the list on disk (with 'alsoListed',
     * the packages that the job locks at the end). If the list is not written nothing is unlocked.
     *
     * @return the list written, to be passed to relockListed in the finally even if the unlock fails halfway
     */
    static java.util.List<String> unlockForPlan(UpdateManager.Job job, JSONObject plan, java.util.List<String> alsoListed) {
        java.util.List<String> toUnlock = UpdateManager.jsonArrayToList(plan.optJSONArray("unlockedPackages"));
        java.util.List<String> listed = new ArrayList<>(toUnlock);
        for (String n : alsoListed) if (!listed.contains(n)) listed.add(n);
        for (String m : listed)
            if (!UpdateManager.isValidName(m)) throw new IllegalStateException("invalid package name in the plan: " + m);
        if (listed.isEmpty()) return listed;
        String stateError = PackageQueue.writeState(listed);
        if (stateError != null)
            throw new IllegalStateException("I could not save the list for the restore, so I did not unlock anything: " + stateError);
        for (String m : toUnlock) {
            boolean u = UpdateManager.ok("pkg unlock -y \"$1\"", 30, m);
            job.write("    " + m + ": " + (u ? I18n.tr("server.um.x.unlocked") : I18n.tr("server.um.runGuidedUpdate.8")));
            if (!u) throw new IllegalStateException("I could not unlock " + m);
        }
        return listed;
    }

    /**
     * The MySQL family that the version IN THE REPOSITORY of a package requires, when it is
     * different from the installed one; null if there is no conflict.
     *
     * It lives in a single method because both the preflight and the plan use it: if the constraint
     * lived in only one of them, the plan would propose a step that the preflight then refuses,
     * and a guide that proposes what it then denies guides nothing.
     */
    static String mysqlFamilyConflict(String name) {
        if (!UpdateManager.isValidName(name)) return null;
        String installed = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^mysql[0-9]+-client$' | head -1", 20);
        if (installed.isEmpty()) return null;
        // The WHOLE family is looked at, not only the named package: php84 does not depend on
        // MySQL, but php84-mysqli and php84-pdo_mysql do, and they are updated together with it.
        // Checking only the name written in the step would let through exactly the same
        // trap as postfix, with the difference that here nobody would see it coming.
        for (String member : PackageFamilies.familyMembers(name)) {
            if (!UpdateManager.isValidName(member)) continue;
            String deps = UpdateManager.sh("pkg rquery -U %dn \"$1\" 2>/dev/null", 30, member);
            Matcher m = Pattern.compile("mysql([0-9]+)-client").matcher(deps);
            if (!m.find()) continue;
            String required = "mysql" + m.group(1) + "-client";
            if (!required.equals(installed)) return required;
        }
        return null;
    }
}
