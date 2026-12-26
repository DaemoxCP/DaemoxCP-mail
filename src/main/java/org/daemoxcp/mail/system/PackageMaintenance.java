package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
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


    /**
     * The letter of each phase, tied to its KEY and not to the order of appearance.
     *
     * Assigning them while going through the list looked stable as long as the phases were
     * always the same four. But a phase that appears only when needed -- like the cleanup of
     * the rspamd caches -- would shift all the ones after it, and "Phase C" would again mean
     * different things at different moments: exactly the defect of the numbers, only slower to
     * show.
     */
    private static final java.util.Map<String, String> PHASE_LETTER = java.util.Map.of(
        "phase-protection",   "A",
        "phase-unprotected",  "B",
        "phase-mysql84",      "C",
        "phase-dovecot",      "D",
        "phase-rspamd-cache", "E",
        "phase-roundcube",    "F",
        "phase-python",       "G",
        "phase-jvm",          "H"
    );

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

    /**
     * The plan: what must be done on THIS machine, in which order, and where you are.
     *
     * The state of each step is not stored anywhere: it is DERIVED every time
     * from the real state of the system. A flag saved on disk could say "done" for a
     * step that someone has undone, or lag behind after a restore; a check
     * derived from the facts cannot lie. It costs a few more seconds and it is worth it.
     */
    public static JSONObject maintenancePlan() {
        CatalogRefresh.refresh(CatalogRefresh.PAGE_WAIT_SECONDS);
        JSONArray steps = new JSONArray();

        // Data collected only ONCE: pkg audit and the simulation are slow, and repeating them
        // for every step would turn the plan into a wait of minutes.
        String audit = UpdateManager.sh("pkg audit -F 2>&1", 180);
        // -U: the catalog is CatalogRefresh's, refreshed above or still downloading; without it the simulation would
        // start a catalog update of its own, under the same 180 seconds, and wait for pkg's lock.
        String dry = UpdateManager.sh("pkg upgrade -n -U 2>&1", 180);
        String lock = UpdateManager.sh("pkg lock -l 2>/dev/null");
        JSONObject state = PackageOverview.packagesStatus();
        JSONArray packages = state.getJSONArray("packages");

        // What already has a dedicated procedure (phases F, G, H) must not appear ALSO as a package
        // step: it would be the same operation written twice with different words, and the reader
        // cannot know whether they are one or two. They are decided here, once, and apply to
        // both lists further down and to the phases.
        final String rcPkg = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^roundcube' | head -1", 20).trim();
        final String jvmPkg = JavaUpdate.jvmPackage();
        final String pyNew = PythonTransition.pyDefault();
        java.util.function.Predicate<String> covered = n ->
                   (!rcPkg.isEmpty() && rcPkg.equals(n))
                || (!jvmPkg.isEmpty() && jvmPkg.equals(n))
                || (n.matches("^py3[0-9]{2}-.*") && !n.startsWith("py" + pyNew + "-"));

        // --- Step 1: the whole locked stack ---
        int installed = state.getInt("installedCount"), protectedNames = state.getInt("lockedCount");
        boolean allLocked = installed > 0 && protectedNames == installed;
        steps.put(repeatable(step("phase-protection", "phase", I18n.tr("server.um.x.stepProtect"),
                allLocked ? "done" : "todo",
                I18n.tr("server.um.maintenancePlan.1", java.util.Map.of("lockedNames", String.valueOf(protectedNames), "installedNames", String.valueOf(installed))),
                I18n.tr("server.um.maintenancePlan.2"),
                allLocked ? null : new JSONObject().put("type", "packages_lock_all")),
                new JSONObject().put("type", "packages_lock_all")));

        // --- Step 2: upgrade what is not locked ---
        Matcher mUp = Pattern.compile("Number of packages to be upgraded:\\s*([0-9]+)").matcher(dry);
        int toUpdate = mUp.find() ? Integer.parseInt(mUp.group(1)) : 0;
        Matcher mIn = Pattern.compile("Number of packages to be installed:\\s*([0-9]+)").matcher(dry);
        int toInstall = mIn.find() ? Integer.parseInt(mIn.group(1)) : 0;
        boolean updatedContext = (toUpdate + toInstall) == 0;
        steps.put(step("phase-unprotected", "phase", I18n.tr("server.um.maintenancePlan.3"),
                updatedContext ? "done" : "todo",
                updatedContext ? I18n.tr("server.um.maintenancePlan.4")
                        : I18n.tr("server.um.maintenancePlan.5", java.util.Map.of("toUpdate", String.valueOf(toUpdate), "toInstall", String.valueOf(toInstall))),
                I18n.tr("server.um.maintenancePlan.6"),
                updatedContext ? null : new JSONObject().put("type", "updates_apply")));

        // --- Steps 3..N: one step for each locked vulnerable package with a fix ---
        // The order is by number of CVEs closed: first what brings the most benefit.
        java.util.List<JSONObject> vulnerable = new ArrayList<>();
        Matcher mv = Pattern.compile("(?m)^(\\S+?)-[0-9][^\\s]* is vulnerable:").matcher(audit);
        java.util.LinkedHashSet<String> seen = new java.util.LinkedHashSet<>();
        while (mv.find()) seen.add(mv.group(1));
        for (String name : seen) {
            if (UpdateManager.roleOf(name) == null) continue;              // not part of the mail stack
            if (covered.test(name)) continue;                 // already has its dedicated phase
            String cur = UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 20, name);
            String av  = UpdateManager.sh("pkg rquery -U %v \"$1\" 2>/dev/null", 20, name);
            if (cur.isEmpty() || av.isEmpty() || av.equals(cur)) continue;   // no fix available
            boolean major = PackageOverview.significantJump(name, cur, av);
            JSONObject warning = PackageOverview.warningFor(name, major);
            int nCve = PackageOverview.vulnerabilityDetail(audit, name).getJSONArray("cve").length();
            JSONObject o = new JSONObject().put("name", name).put("cur", cur).put("av", av)
                    .put("cve", nCve).put("major", major);
            if (warning != null) o.put("warning", warning);
            vulnerable.add(o);
        }
        vulnerable.sort((x, y) -> Integer.compare(y.getInt("cve"), x.getInt("cve")));
        // A single step per family: proposing "upgrade mysql80-server" and then "upgrade
        // mysql80-client" would mean proposing the same operation twice, and the first
        // would not even succeed because the other half stays locked.
        java.util.LinkedHashSet<String> seenFamilies = new java.util.LinkedHashSet<>();
        java.util.List<JSONObject> unique = new ArrayList<>();
        for (JSONObject v : vulnerable) {
            String fam = PackageFamilies.familyOf(v.getString("name"));
            String key = fam == null ? v.getString("name") : fam;
            if (seenFamilies.add(key)) unique.add(v);
        }
        vulnerable = unique;
        for (JSONObject v : vulnerable) {
            String name = v.getString("name");
            boolean wait = v.has("warning") && "wait".equals(v.getJSONObject("warning").getString("level"));
            java.util.List<String> mem = PackageFamilies.familyMembers(name);
            String title = mem.size() > 1
                    ? I18n.tr("server.um.x.updLinkedCve", java.util.Map.of("name", String.valueOf(name), "n", String.valueOf((mem.size() - 1)), "cve", String.valueOf(v.getInt("cve"))))
                    : I18n.tr("server.um.x.updCve", java.util.Map.of("name", String.valueOf(name), "cve", String.valueOf(v.getInt("cve"))));
            steps.put(step("pkg-" + name, "package", title,
                    wait ? "manual" : "todo",
                    name + " " + v.getString("cur") + " -> " + v.getString("av")
                        + (v.getBoolean("major") ? I18n.tr("server.um.maintenancePlan.7") : I18n.tr("server.um.maintenancePlan.8")),
                    wait ? v.getJSONObject("warning").getString("text")
                            : I18n.tr("server.um.maintenancePlan.9"),
                    wait ? null : new JSONObject().put("type", "package_update").put("package", name)));
        }

        // --- MySQL migration, if needed: it is HERE because it is a prerequisite of some
        //     later steps (Postfix requires the 8.4 library) and because it comes after the
        //     independent security updates, which are more urgent and less invasive.
        //     A plan that says "first do X" without containing X does not guide: it sends you searching.
        String srvMysql = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^mysql[0-9]+-server$' | head -1", 20);
        if (!srvMysql.isEmpty()) {
            boolean already84 = srvMysql.startsWith("mysql84");
            String available84 = already84 ? "" : UpdateManager.sh("pkg rquery -U %v mysql84-server 2>/dev/null", 30);
            if (already84) {
                steps.put(step("phase-mysql84", "phase", I18n.tr("server.um.maintenancePlan.10"), "done",
                        I18n.tr("server.um.maintenancePlan.11", java.util.Map.of("srvMysql", String.valueOf(srvMysql))),
                        I18n.tr("server.um.maintenancePlan.12"), null));
            } else if (!available84.isEmpty()) {
                steps.put(step("phase-mysql84", "phase", I18n.tr("server.um.maintenancePlan.10"), "manual",
                        I18n.tr("server.um.maintenancePlan.13", java.util.Map.of("srvMysql", String.valueOf(srvMysql), "available84", String.valueOf(available84))),
                        I18n.tr("server.um.maintenancePlan.14"), null));
            }
        }

        // --- Steps for the locked packages that have an update but no CVE ---
        // They are not urgent, but "update everything that can be updated" is a legitimate request
        // and the plan must be able to represent it, otherwise they would stay invisible forever.
        for (int i = 0; i < packages.length(); i++) {
            JSONObject p = packages.getJSONObject(i);
            String name = p.getString("name");
            if (seen.contains(name)) continue;               // already covered as vulnerable
            if (covered.test(name)) continue;                 // already has its dedicated phase
            String fam = PackageFamilies.familyOf(name);
            String key = fam == null ? name : fam;
            if (!seenFamilies.add(key)) continue;         // already covered by its family
            String cur = p.optString("version", "");
            String av = UpdateManager.sh("pkg rquery -U %v \"$1\" 2>/dev/null", 20, name);
            if (cur.isEmpty() || av.isEmpty() || av.equals(cur)) continue;
            boolean major = PackageOverview.significantJump(name, cur, av);
            JSONObject warning = PackageOverview.warningFor(name, major);
            boolean wait = warning != null && "wait".equals(warning.getString("level"));
            // If the new package requires another MySQL family, the step is not "to do":
            // it is blocked until MySQL has been migrated. Offering it would mean proposing
            // an operation that the preflight refuses a second later.
            String conflict = SignedPlans.mysqlFamilyConflict(name);
            if (conflict != null) {
                java.util.List<String> memC = PackageFamilies.familyMembers(name);
                steps.put(step("pkg-" + name, "package", memC.size() > 1
                            ? I18n.tr("server.um.maintenancePlan.17", java.util.Map.of("name", String.valueOf(name), "p", String.valueOf(memC.size() - 1)))
                            : I18n.tr("server.um.maintenancePlan.18", java.util.Map.of("name", String.valueOf(name))),
                        "manual",
                        I18n.tr("server.um.maintenancePlan.15", java.util.Map.of("name", String.valueOf(name), "cur", String.valueOf(cur), "av", String.valueOf(av))),
                        I18n.tr("server.um.maintenancePlan.16", java.util.Map.of("conflict", String.valueOf(conflict))),
                        null));
                continue;
            }
            java.util.List<String> mem = PackageFamilies.familyMembers(name);
            String title = mem.size() > 1
                    ? I18n.tr("server.um.maintenancePlan.17", java.util.Map.of("name", String.valueOf(name), "p", String.valueOf((mem.size() - 1))))
                    : I18n.tr("server.um.maintenancePlan.18", java.util.Map.of("name", String.valueOf(name)));
            steps.put(step("pkg-" + name, "package", title, wait ? "manual" : "todo",
                    name + " " + cur + " -> " + av
                        + (major ? I18n.tr("server.um.maintenancePlan.7") : I18n.tr("server.um.maintenancePlan.8"))
                        + " " + I18n.tr("server.um.x.noKnownVuln"),
                    wait ? warning.getString("text")
                            : (warning != null ? warning.getString("text")
                                           : I18n.tr("server.um.maintenancePlan.19")),
                    wait ? null : new JSONObject().put("type", "package_update").put("package", name)));
        }

        // --- rspamd caches left over from a previous update ---
        // It exists as a step only as long as those files are there: it is the same principle as
        // the derived state, and it disappears by itself when it is no longer needed.
        // A "zero files found" can mean two opposite things: that they have already been
        // deleted, or that I looked in the wrong place. They are told apart by looking at whether
        // the folder exists and contains something: an absence is proven, not presumed.
        boolean rspamdPresent = UpdateManager.ok("pkg info -e rspamd", 20);
        boolean rspamdFolder = UpdateManager.ok("test -d /var/db/rspamd", 15);
        long fileRspamd = rspamdFolder
                ? UpdateManager.number(UpdateManager.sh("find /var/db/rspamd -type f 2>/dev/null | wc -l", 60)) : 0;
        long unser = rspamdFolder
                ? UpdateManager.number(UpdateManager.sh("find /var/db/rspamd -type f -name '*.unser' 2>/dev/null | wc -l", 60)) : 0;
        if (rspamdPresent && !rspamdFolder) {
            steps.put(step("phase-rspamd-cache", "phase", I18n.tr("server.um.maintenancePlan.20"), "manual",
                    I18n.tr("server.um.maintenancePlan.21"),
                    I18n.tr("server.um.maintenancePlan.22"), null));
        } else if (unser > 0) {
            steps.put(step("phase-rspamd-cache", "phase", I18n.tr("server.um.maintenancePlan.23"), "todo",
                    I18n.tr("server.um.maintenancePlan.24", java.util.Map.of("unser", String.valueOf(unser))),
                    I18n.tr("server.um.maintenancePlan.25"),
                    new JSONObject().put("type", "rspamd_clean_cache")));
        } else if (rspamdPresent && rspamdFolder) {
            steps.put(step("phase-rspamd-cache", "phase", I18n.tr("server.um.maintenancePlan.26"), "done",
                    I18n.tr("server.um.maintenancePlan.27", java.util.Map.of("rspamdFile", String.valueOf(fileRspamd))),
                    I18n.tr("server.um.maintenancePlan.28"), null));
        }

        // --- Final step: Dovecot configuration from the single source ---
        // The state is derived from the live file: the header is written only by the new generator.
        // The previous one too: a server that has not yet changed signature is already regenerated.
        boolean regenerated = dovecotConfByPanel(UpdateManager.DOVECOT_DIR + "/dovecot.conf");
        boolean sieveActive = UpdateManager.ok("grep -qE '^protocols.*sieve' \"$1\"/dovecot.conf 2>/dev/null", 15, UpdateManager.DOVECOT_DIR);
        steps.put(repeatable(step("phase-dovecot", "phase", I18n.tr("server.um.maintenancePlan.30"),
                regenerated ? "done" : "todo",
                regenerated ? (sieveActive
                        ? I18n.tr("server.um.x.dcSingleSieve")
                        : I18n.tr("server.um.x.dcSingleNoSieve"))
                    : I18n.tr("server.um.maintenancePlan.31"),
                I18n.tr("server.um.maintenancePlan.32"),
                regenerated ? null : new JSONObject().put("type", "dovecot_config_regen")),
                new JSONObject().put("type", "dovecot_config_regen")));

        // --- The three operations that a simple "pkg upgrade" cannot do ---
        // They are in the plan even if the action lives in a dedicated tab: a plan that is silent
        // about what is left to do implicitly says "you are fine", and that is not true. The state
        // is derived with light queries -- no simulations, which here would cost minutes.

        // Roundcube: the package would upgrade by itself, but the major version jump
        // changes the database SCHEMA, and without bin/updatedb.sh the webmail does not work.
        if (!rcPkg.isEmpty() && UpdateManager.isValidName(rcPkg)) {
            String cur = UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 20, rcPkg);
            String av  = UpdateManager.sh("pkg rquery -U %v \"$1\" 2>/dev/null", 20, rcPkg);
            boolean rcUnknown = cur.isEmpty() || av.isEmpty();
            boolean toDoRc = !rcUnknown && !av.equals(cur);
            // A webmail already on 1.7 with the old root is broken NOW: if the plan
            // looked only at the version it would say "done" while the webmail does not answer.
            String crookedRoot = null;
            if (RoundcubeUpdate.wantsPublicHtml(cur) || RoundcubeUpdate.wantsPublicHtml(av)) {
                JSONArray rd = RoundcubeUpdate.nginxRoundcubeRoots();
                for (int i = 0; i < rd.length(); i++)
                    if (!rd.getJSONObject(i).getBoolean("already"))
                        crookedRoot = rd.getJSONObject(i).getString("file");
            }
            if (crookedRoot != null) { toDoRc = true; rcUnknown = false; }
            int cveRc = PackageOverview.vulnerabilityDetail(audit, rcPkg).getJSONArray("cve").length();
            steps.put(step("phase-roundcube", "phase", I18n.tr("server.um.x.stepRoundcube")
                        + (cveRc > 0 ? " (" + cveRc + " CVE)" : ""),
                    (toDoRc || rcUnknown) ? "manual" : "done",
                    rcUnknown ? I18n.tr("server.um.x.rcRepoUnknown", java.util.Map.of("pkg", String.valueOf(rcPkg), "cur", String.valueOf(cur.isEmpty() ? I18n.tr("server.um.x.unknownF") : cur)))
                        : !toDoRc ? I18n.tr("server.um.x.rcLatest", java.util.Map.of("pkg", String.valueOf(rcPkg), "cur", String.valueOf(cur)))
                        : (av.equals(cur)
                           ? I18n.tr("server.um.maintenancePlan.33", java.util.Map.of("rcPkg", String.valueOf(rcPkg), "cur", String.valueOf(cur), "crookedRoot", String.valueOf(crookedRoot)))
                           : rcPkg + " " + cur + " -> " + av
                             + (crookedRoot != null ? I18n.tr("server.um.maintenancePlan.34") : "")),
                    toDoRc
                    ? I18n.tr("server.um.maintenancePlan.35")
                    : I18n.tr("server.um.maintenancePlan.36"), null));
        }

        // Python: py311 and py312 are different packages, not two versions of the same one.
        java.util.LinkedHashSet<String> pyOld = new java.util.LinkedHashSet<>();
        for (String n : UpdateManager.sh("pkg query %n 2>/dev/null").split("\n")) {
            Matcher m = Pattern.compile("^py(3[0-9]{2})-").matcher(n.trim());
            if (m.find() && !m.group(1).equals(pyNew)) pyOld.add(m.group(1));
        }
        if (!pyOld.isEmpty()) {
            String list = String.join(", ", PythonTransition.pythonToMove(pyOld.iterator().next()));
            steps.put(step("phase-python", "phase", I18n.tr("server.um.maintenancePlan.37"),
                    "manual",
                    I18n.tr("server.um.x.pyInstalled", java.util.Map.of("oldOnes", String.valueOf(String.join("/py", pyOld)), "newer", String.valueOf(pyNew)))
                    + (list.isEmpty() ? "." : ": " + list),
                    I18n.tr("server.um.maintenancePlan.38", java.util.Map.of("p", String.valueOf(pyOld.iterator().next()), "pyNew", String.valueOf(pyNew))), null));
        } else {
            steps.put(step("phase-python", "phase", I18n.tr("server.um.maintenancePlan.37"),
                    "done", I18n.tr("server.um.maintenancePlan.39", java.util.Map.of("pyNew", String.valueOf(pyNew))),
                    I18n.tr("server.um.runPythonTransition.2"), null));
        }

        // JVM: the panel runs on it, so it cannot update it while staying up.
        if (!jvmPkg.isEmpty()) {
            String cur = UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 20, jvmPkg);
            String av  = UpdateManager.sh("pkg rquery -U %v \"$1\" 2>/dev/null", 20, jvmPkg);
            // Three states, not two. The repository not answering does NOT mean "you are fine":
            // it means I do not know, and saying so is the only honest answer.
            boolean unknownJv = cur.isEmpty() || av.isEmpty();
            boolean toDoJv = !unknownJv && !av.equals(cur);
            int cveJv = PackageOverview.vulnerabilityDetail(audit, jvmPkg).getJSONArray("cve").length();
            steps.put(step("phase-jvm", "phase", I18n.tr("server.um.x.stepJvm")
                        + (cveJv > 0 ? " (" + cveJv + " CVE)" : ""),
                    (toDoJv || unknownJv) ? "manual" : "done",
                    unknownJv ? I18n.tr("server.um.x.jvRepoUnknown", java.util.Map.of("pkg", String.valueOf(jvmPkg), "cur", String.valueOf(cur.isEmpty() ? I18n.tr("server.um.x.unknownF") : cur)))
                        : toDoJv ? jvmPkg + " " + cur + " -> " + av
                             : I18n.tr("server.um.x.jvLatest", java.util.Map.of("pkg", String.valueOf(jvmPkg), "cur", String.valueOf(cur))),
                    unknownJv
                    ? I18n.tr("server.um.maintenancePlan.40")
                    : toDoJv
                    ? I18n.tr("server.um.maintenancePlan.41")
                    : I18n.tr("server.um.maintenancePlan.42"), null));
        }

        // Vulnerabilities without an available fix: they are not a step, but they must be known.
        JSONArray withoutRemedy = new JSONArray();
        for (String name : seen) {
            String cur = UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 20, name);
            String av  = UpdateManager.sh("pkg rquery -U %v \"$1\" 2>/dev/null", 20, name);
            if (!cur.isEmpty() && (av.isEmpty() || av.equals(cur))) withoutRemedy.put(name);
        }

        int toDo = 0;
        for (int i = 0; i < steps.length(); i++) if ("todo".equals(steps.getJSONObject(i).getString("state"))) toDo++;
        return new JSONObject().put("success", true).put("steps", steps)
                .put("toDo", toDo).put("total", steps.length())
                .put("withoutRemedy", withoutRemedy);
    }

    /**
     * Marks a step as REDOABLE: already done, but repeatable without harm.
     *
     * It applies only to the steps that rewrite something idempotently -- the Dovecot
     * configuration, the locking of packages -- and it is needed because the derived state, on
     * its own, makes it impossible to repeat what appears already done. After an improvement of
     * the generator one wants to regenerate, and not being able to is a limitation, not a
     * safeguard.
     *
     * It does NOT apply to package updates (redoing them means nothing) nor to the MySQL
     * migration, which rewrites the data dictionary and is not repeatable by definition.
     */
    private static JSONObject repeatable(JSONObject step, JSONObject action) {
        if ("done".equals(step.optString("state")) && action != null) step.put("redoAction", action);
        return step;
    }

    /**
     * A step of the plan, identified by a stable KEY and not by a number.
     *
     * The numbers shifted: the steps on single packages disappear when the package has nothing
     * left to do -- it is the consequence of the state being derived instead of stored -- and
     * what was "number 3" became another one. Whoever follows a guide must be able to say "I
     * did openssl", not "I did number three" and then discover that three is now nginx.
     */
    private static JSONObject step(String key, String group, String title, String state,
                                    String situation, String why, JSONObject action) {
        JSONObject o = new JSONObject().put("key", key).put("group", group)
                .put("title", title).put("state", state)
                .put("situation", situation).put("why", why);
        if ("phase".equals(group)) o.put("letter", PHASE_LETTER.getOrDefault(key, "?"));
        if (action != null) o.put("action", action);
        return o;
    }

    /** @param approvedSignature the fingerprint of the plan shown by the preview: that one is run, or nothing. */
    public static JSONObject startMaintenance(String approvedSignature) {
        if (approvedSignature == null || !approvedSignature.matches("[0-9a-f]{16}"))
            return new JSONObject().put("success", false)
                    .put("error", I18n.tr("server.um.startMaintenance.1"));
        String id = "maint-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "maintenance");
        return UpdateManager.startOnTurn(id, j, I18n.tr("server.um.x.turnMaintenance"), "update-maintenance", () -> runMaintenanceJob(j, approvedSignature));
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

    /**
     * Who stays locked during the full maintenance, and why; and the exact plan that
     * results. The preview and the real job call THIS function: if the decision were
     * written twice, sooner or later it would become two different decisions, and the preview
     * would show a plan that the job does not run.
     */
    static JSONObject maintenancePlan(JSONArray lockedPackages) {
        Map<String, String> why = new LinkedHashMap<>();
        for (int i = 0; i < lockedPackages.length(); i++) {
            JSONObject o = lockedPackages.getJSONObject(i);
            if (o.has("advisory") && "wait".equals(o.getJSONObject("advisory").getString("level")))
                why.put(o.getString("name"), I18n.tr("server.um.x.waitAdvisory"));
        }
        // Evidence from the field beats the generic warning: if the LIVE Dovecot configuration
        // contains constructs that the new version does not accept, that package is not
        // unlocked, full stop. It is not an assumption about the version, it is what is on the disk.
        JSONObject dc = CompatibilityChecks.dovecotCompatibility();
        if (dc.optBoolean("scanned", false) && !dc.optBoolean("compatible24", true)) {
            for (String n : UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^dovecot' ", 20).split("\n")) {
                String t = n.trim();
                if (UpdateManager.isValidName(t))
                    why.put(t, I18n.tr("server.um.x.diskConfConstructs", java.util.Map.of("n", String.valueOf(dc.optJSONArray("issues").length()))));
            }
        }
        Set<String> protectedNames = UpdateManager.lockedNames();
        Set<String> toUnlock = new TreeSet<>(protectedNames);
        toUnlock.removeAll(why.keySet());
        JSONObject plan = PackagePlan.fullPlan(toUnlock, protectedNames,
                b -> why.containsKey(b.optString("name"))
                        ? I18n.tr("server.um.x.staysProtected", java.util.Map.of("reason", String.valueOf(why.get(b.optString("name")))))
                        : GuidedUpdate.reasonNotToUnlock(b),
                PackageFamilies::installedFamilyTwin);
        return new JSONObject().put("plan", plan).put("heldBack", new JSONObject(why))
                .put("protectedNames", new JSONArray(new ArrayList<>(protectedNames)));
    }

    /**
     * Unlocks -> updates -> re-locks EXACTLY what it unlocked.
     * The re-lock is in a finally: it must happen even if the update fails or
     * throws an exception. Leaving the packages unlocked after an error is the worst
     * scenario, because nobody notices until a later upgrade takes away
     * a service.
     */
    private static void runMaintenanceJob(UpdateManager.Job job, String approvedSignature) {
        job.status = "running";
        List<String> toRelock = new ArrayList<>();
        JSONObject plan = null;
        boolean planNotFollowed = false;
        // The state file is deleted only if THIS run wrote it. Before, it was deleted
        // when "all the packages to re-lock" were re-locked - and with the empty list of a
        // refusal to start they always were: a maintenance that refused because an
        // interrupted one existed deleted its state, that is the list that startup uses to re-lock.
        boolean stateWritten = false;
        Set<String> lockedBefore = new TreeSet<>();
        Map<String, Boolean> servicesBefore = new LinkedHashMap<>();
        // As in the other two: what the scripts do to the configuration and addresses. If the
        // job stops before pkg upgrade it takes no snapshot, and at the end it says nothing.
        InstallSideEffects.Watch sideEffects = new InstallSideEffects.Watch();
        // The end is written ONLY by the finally, as its last line. The refusals to start below
        // also exit through the finally, which still writes the re-lock and the verification:
        // with the end written before the return, their outcome became visible (see
        // Job.visibleStatus) while the job was still writing.
        try {
            if (Files.exists(Paths.get(UpdateManager.MAINTENANCE_STATE))) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runMaintenanceJob.1", java.util.Map.of("stateFile", String.valueOf(UpdateManager.MAINTENANCE_STATE)));
                job.write(I18n.tr("server.um.runMaintenanceJob.2", java.util.Map.of("errorMessage", String.valueOf(job.errorMessage))));
                job.write(I18n.tr("server.um.runMaintenanceJob.3"));
                return;
            }

            job.advance(1, 4);
            job.write(I18n.tr("server.um.runMaintenanceJob.4"));
            job.write("");
            lockedBefore = UpdateManager.lockedNames();
            servicesBefore = UpdateManager.servicesState();
            job.write(I18n.tr("server.um.x.initialState", java.util.Map.of("n", String.valueOf(lockedBefore.size()))));
            job.write(I18n.tr("server.um.x.svcRunningList", java.util.Map.of("list", String.valueOf(servicesBefore.entrySet().stream()
                    .filter(Map.Entry::getValue).map(Map.Entry::getKey)
                    .collect(java.util.stream.Collectors.joining(", "))))));
            job.write("");
            job.write(I18n.tr("server.um.runMaintenanceJob.5"));

            // --- Who stays locked, and why: the same function as the preview ---
            JSONObject decision = maintenancePlan(PackageOverview.lockedUpdates());
            plan = decision.getJSONObject("plan");
            JSONObject why = decision.getJSONObject("heldBack");
            for (String n : new TreeSet<>(why.keySet()))
                job.write("    " + n + "  -> " + I18n.tr("server.um.x.heldBack", java.util.Map.of("reason", String.valueOf(why.getString(n)))));

            // The plan that was read is run, or nothing.
            if (!plan.optBoolean("measured")) {
                throw new IllegalStateException("I could not work out the exact plan: "
                        + plan.optString("error", "?"));
            }
            if (!plan.optString("signature", "").equals(approvedSignature)) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runMaintenanceJob.6");
                job.write(I18n.tr("server.um.runGuidedUpdate.3", java.util.Map.of("approvedSignature", String.valueOf(approvedSignature), "currentSignature", String.valueOf(plan.optString("signature")))));
                job.write(I18n.tr("server.um.runMaintenanceJob.7"));
                return;
            }
            if (!plan.optBoolean("runnable")) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.x.planNotRunnable", java.util.Map.of("errors", String.valueOf(String.join(" | ", UpdateManager.jsonArrayToList(plan.getJSONArray("pkgErrors"))))))
                        + (plan.getJSONArray("changes").isEmpty() ? " " + I18n.tr("server.um.x.nothingToUpdate") : "");
                job.write(I18n.tr("server.um.runMaintenanceJob.8", java.util.Map.of("errorMessage", String.valueOf(job.errorMessage))));
                return;
            }
            // The same rule as a package's tab: the panel does not run plans
            // that remove or downgrade packages. It was missing here, and this is the job that
            // gets pressed to update everything.
            String destructive = SignedPlans.destructivePlanReason(SignedPlans.judged(plan));
            if (destructive != null) {
                job.status = "error";
                job.errorMessage = destructive;
                job.write(I18n.tr("server.um.runMaintenanceJob.8", java.util.Map.of("errorMessage", String.valueOf(destructive))));
                job.write(I18n.tr("server.um.x.destructiveByHand"));
                return;
            }
            toRelock.addAll(UpdateManager.jsonArrayToList(plan.getJSONArray("unlockedPackages")));
            job.write("  " + I18n.tr("server.um.x.exactPlan", java.util.Map.of("f", String.valueOf(plan.getString("signature")))));
            PackageQueue.planInTrace(job.id, plan);
            JSONArray planChanges = plan.getJSONArray("changes");
            for (int i = 0; i < planChanges.length(); i++) {
                JSONObject c = planChanges.getJSONObject(i);
                job.write("    " + PackagePlan.typeName(c.getString("type")) + " " + c.getString("name") + " " + c.getString("from")
                        + (c.getString("to").isEmpty() || c.getString("to").equals(c.getString("from")) ? "" : " -> " + c.getString("to")));
            }
            job.write("  " + I18n.tr("server.um.x.willRelock", java.util.Map.of("n", String.valueOf(toRelock.size()))));
            if (why.length() > 0) {
                job.write("  " + I18n.tr("server.um.x.heldBackN", java.util.Map.of("n", String.valueOf(why.length()))));
                job.write(I18n.tr("server.um.runMaintenanceJob.9"));
            }

            job.advance(2, 4);
            job.write("");
            job.write("[2/4] " + I18n.tr("server.um.x.tempUnlock"));
            // The list is saved BEFORE unlocking: if the panel dies now, the restore
            // at startup knows what to re-lock. If it cannot be written, nothing is unlocked.
            if (!toRelock.isEmpty()) {
                String stateError = PackageQueue.writeState(toRelock);
                if (stateError != null) {
                    toRelock.clear();   // nothing was unlocked: nothing to re-lock
                    job.status = "error";
                    job.errorMessage = I18n.tr("server.um.runMaintenanceJob.10", java.util.Map.of("stateError", String.valueOf(stateError)));
                    job.write(I18n.tr("server.um.runMaintenanceJob.11", java.util.Map.of("errorMessage", String.valueOf(job.errorMessage))));
                    return;
                }
                stateWritten = true;
                job.write(I18n.tr("server.um.runGuidedUpdate.7", java.util.Map.of("stateFile", String.valueOf(UpdateManager.MAINTENANCE_STATE))));
            }
            for (String n : toRelock) UpdateManager.ok("pkg unlock -y \"$1\"", 30, n);

            job.advance(3, 4);
            job.write("");
            job.write(I18n.tr("server.um.runMaintenanceJob.12"));
            // As in the guided update: first download and recalculate, because the
            // plan depends on what is in pkg's cache (see fetchAndRecheck).
            SignedPlans.Recheck grown = SignedPlans.fetchAndRecheck(job, "pkg upgrade -F -y -U 2>&1", java.util.List.of(), plan,
                    () -> maintenancePlan(PackageOverview.lockedUpdates()).getJSONObject("plan"));
            if (grown.stop() != null) throw org.daemoxcp.mail.util.ShownException.translated(grown.stop());
            plan = grown.plan();

            // The inventory BEFORE, to notice what changes without being in the plan.
            // It is taken after the download, right before the update: the download
            // installs nothing, but the inventory must capture the exact moment.
            Map<String, String> inventoryBefore = UpgradeOutcome.versionsOnly(PackagePlan.installed());
            sideEffects.takeBefore();
            // The output is kept here too, to fish out the scripts' messages at the end.
            StringBuilder captured = new StringBuilder();
            // Who reads each type of Postfix map, and the content of the maps that are not regenerated
            // from text, beforehand: if the library has changed afterwards, the maps are regenerated as before.
            PostfixMaps.Before mapsBefore = PostfixMaps.before();
            // -U: the same catalog the plan was calculated on.
            int code = UpdateManager.runLogged(job, "pkg upgrade -y -U 2>&1", 3600, captured);
            // 4 = EX_NEEDRESTART: pkg has updated itself. Recent versions relaunch themselves
            // and do the rest; if this one stopped there, it is relaunched once, unchanged.
            if (code == 4) {
                job.write(I18n.tr("server.um.runUpdateJob.3"));
                code = UpdateManager.runLogged(job, "pkg upgrade -y -U 2>&1", 3600, captured);
            }
            job.write(I18n.tr("server.um.runUpdateJob.4", java.util.Map.of("code", String.valueOf(code))));
            if (code != 0) { job.status = "error"; job.errorMessage = I18n.tr("server.um.runUpdateJob.5", java.util.Map.of("code", String.valueOf(code))); }
            else job.status = "completed";

            job.write("");
            job.write(I18n.tr("server.um.runMaintenanceJob.13"));
            JSONArray verification = UpgradeOutcome.verifyOutcome(plan);
            for (int i = 0; i < verification.length(); i++) {
                JSONObject v = verification.getJSONObject(i);
                job.write("    " + (v.getBoolean("ok") ? "ok  " : "NO  ") + I18n.tr("server.um.x.expectedFound", java.util.Map.of("name", String.valueOf(v.getString("name")), "expected", String.valueOf(v.getString("expected")), "found", String.valueOf(v.getString("found")))));
                if (!v.getBoolean("ok")) planNotFollowed = true;
            }

            // And from the other direction: every difference between the earlier inventory and the
            // current one that the plan does not explain. The comparison above walks the PLAN and
            // cannot see a changed package that was not in the plan.
            JSONArray outsidePlan = SignedPlans.compareWithInventory(job, inventoryBefore, plan, "Maintenance");
            // The maintenance restarts nothing: what a script has written takes effect
            // at the next restart, which is what whoever reads the list below is about to do.
            sideEffects.checkConfig(job, plan, outsidePlan, false);
            // The maps AFTER the configuration check, as in the guided update: a map that
            // the panel rebuilds from its content, without its text next to it, would be taken by the
            // check for a file changed by a script (measured on the VM on 2026-10-31). And even
            // if pkg exited with an error: that is exactly when the machine may have been left halfway.
            String mapsProblem = PostfixMaps.afterUpgrade(mapsBefore, l -> job.write("  " + l)).problem();
            SieveBinaries.afterUpdate(SignedPlans.changedNames(plan), job::write);

            // The problems are added to the message already there (for example pkg's non-zero
            // exit): none of the three must hide the others.
            java.util.List<String> problems = new ArrayList<>();
            if (planNotFollowed) problems.add(I18n.tr("server.um.runMaintenanceJob.14"));
            if (!outsidePlan.isEmpty()) problems.add(SignedPlans.divergenceMessage(outsidePlan));
            if (mapsProblem != null) problems.add(mapsProblem);
            if (!problems.isEmpty()) {
                job.status = "error";
                job.errorMessage = (job.errorMessage == null || job.errorMessage.isEmpty()
                        ? "" : job.errorMessage + " ") + String.join(" ", problems);
            }

            // Updating a package does not update the process that uses it: until it restarts it runs
            // on the old files, and the fix shows as installed without being in service. The
            // full maintenance restarts nothing on its own (the guided update does, one
            // package at a time), but it says exactly what needs restarting.
            java.util.LinkedHashSet<String> toRestart = new java.util.LinkedHashSet<>();
            for (int i = 0; i < planChanges.length(); i++) {
                JSONObject c = planChanges.getJSONObject(i);
                if ("remove".equals(c.getString("type"))) continue;
                for (String logical : PackageFamilies.servicesToRestart(c.getString("name"))) {
                    String real = PackageFamilies.realServiceName(logical);
                    if (real != null) toRestart.add(real);
                }
            }
            if (!toRestart.isEmpty()) {
                job.write("");
                job.write(I18n.tr("server.um.x.toRestart", java.util.Map.of("list", String.valueOf(String.join(", ", toRestart)))));
                job.write(I18n.tr("server.um.runMaintenanceJob.15"));
            }
            PkgMessages.writeActionMessages(job, captured.toString());

        } catch (Exception e) {
            job.status = "error"; job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("PackageMaintenance", e);
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            // The re-lock ALWAYS happens, whatever went wrong above.
            job.advance(4, 4);
            job.write("");
            job.write(I18n.tr("server.um.runMaintenanceJob.16"));
            int done = 0;
            for (String n : toRelock) {
                if (UpdateManager.ok("pkg info -e \"$1\"", 15, n) && UpdateManager.ok("pkg lock -y \"$1\"", 30, n)) done++;
                else job.write(I18n.tr("server.um.runMaintenanceJob.17", java.util.Map.of("n", String.valueOf(n))));
            }
            job.write("  " + I18n.tr("server.um.x.reprotectedCount", java.util.Map.of("n", String.valueOf(done), "tot", String.valueOf(toRelock.size()))));
            if (done == toRelock.size()) { if (stateWritten) UpdateManager.clearState(); }
            else {
                job.write(I18n.tr("server.um.runMaintenanceJob.18"));
                job.write(I18n.tr("server.um.runPythonTransition.21", java.util.Map.of("stateFile", String.valueOf(UpdateManager.MAINTENANCE_STATE))));
            }

            // === Checking its own work: having run the steps is not enough. ===
            job.write("");
            job.write(I18n.tr("server.um.runMaintenanceJob.19"));
            boolean alarm = false;

            Set<String> lockedAfter = UpdateManager.lockedNames();
            Set<String> missing = new TreeSet<>(lockedBefore);
            missing.removeAll(lockedAfter);
            if (missing.isEmpty()) {
                job.write(I18n.tr("server.um.runMaintenanceJob.20", java.util.Map.of("size", String.valueOf(lockedAfter.size()))));
            } else {
                alarm = true;
                job.write("  " + I18n.tr("server.um.x.protLost", java.util.Map.of("list", String.valueOf(String.join(", ", missing)))));
            }

            // This comparison was right only here, and hand-written: now it is the same
            // one the other three jobs use.
            if (UpdateManager.fallenServices(job, servicesBefore)) alarm = true;

            // And the configuration and the addresses: neither of the two counts above sees them.
            sideEffects.checkListening(job);
            java.util.List<String> effects = sideEffects.problems();
            if (!effects.isEmpty()) {
                alarm = true;
                job.errorMessage = (job.errorMessage == null || job.errorMessage.isEmpty()
                        ? "" : job.errorMessage + " ") + String.join(" ", effects);
            }

            if (alarm) {
                job.status = "error";
                if (job.errorMessage == null || job.errorMessage.isEmpty()) {
                    job.errorMessage = I18n.tr("server.um.runMaintenanceJob.24");
                }
            } else if ("completed".equals(job.status)) {
                job.write("");
                job.write(I18n.tr("server.um.runMaintenanceJob.25"));
            }
            job.finish();
        }
    }
}
