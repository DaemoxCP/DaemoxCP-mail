package org.daemoxcp.mail.system;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * What the Updates page shows of the packages: the installed ones and their updates, the warnings for a big jump,
 * the ones held back by a lock, the vulnerabilities pkg audit knows and the preview of the maintenance.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class PackageOverview {

    private PackageOverview() {}


    // ===================== mail stack specific warnings =====================

    /**
     * Columns: name expression, level on a major version jump, text.
     *
     * The "wait" level is not decorative: the automatic maintenance does NOT unlock the
     * packages that carry it. A warning that merely appears while the button next to it
     * updates anyway is not a warning.
     */
    private static final String[][] WARNINGS = {
        {"^dovecot.*", "wait",
         "server.um.changeLocks.2"},
        {"^roundcube.*", "wait",
         "server.um.changeLocks.3"},
        {"^php[0-9]+.*", "wait",
         "server.um.changeLocks.4"},
        {"^mysql[0-9]+-server$", "wait",
         "server.um.changeLocks.5"},
        {"^mysql[0-9]+-client$", "wait",
         "server.um.changeLocks.6"},
        {"^postfix.*", "review",
         "server.um.changeLocks.7"},
        {"^rspamd$", "review",
         "server.um.changeLocks.8"},
        {"^redis.*", "review",
         "server.um.changeLocks.9"},
        {"^clamav.*", "review",
         "server.um.changeLocks.10"},
        {"^nginx.*", "review",
         "server.um.changeLocks.11"},
        {"^py[0-9]+-fail2ban$", "review",
         "server.um.changeLocks.12"},
        {"^(py[0-9]+-)?certbot$", "review",
         "server.um.changeLocks.13"},
        {"^unbound$", "review",
         "server.um.changeLocks.14"},
        {"^openjdk[0-9]*$", "wait",
         "server.um.changeLocks.15"},
        {"^openssl[0-9]*$", "review",
         "server.um.changeLocks.16"},
    };

    /**
     * How many version digits mark a breaking change, per package.
     *
     * Looking only at the first digit is the mistake that makes everything else useless: Dovecot
     * 2.3 -> 2.4 rewrites the configuration format and PHP 8.4 -> 8.5 changes paths
     * and sockets, but for both the first digit does not move. Treating them as "minor
     * updates, normally safe" would be false precisely on the two most dangerous cases.
     */
    private static final String[][] VERSION_DEPTH = {
        {"^dovecot.*",           "2"},   // 2.3 -> 2.4: incompatible configuration
        {"^php[0-9]+.*",         "2"},   // 8.4 -> 8.5: paths, socket, package names
        {"^mysql[0-9]+-.*",      "2"},   // 8.0 -> 8.4: data dictionary, removed options
        {"^roundcube.*",         "2"},   // 1.5 -> 1.6: database schema
        {"^rspamd$",             "2"},   // minor versions change options and keys in Redis
        {"^postfix.*",           "2"},   // 3.10 -> 3.11 changes the compatibility_level defaults
    };

    /**
     * Packages whose risk does NOT depend on the version number, and for which the
     * warning therefore always applies, even on an update of only the trailing digits.
     *
     * The case is openjdk: the problem is not what changes between two versions, it is that the panel
     * is running on it. As soon as the JVM files are replaced, the process in memory
     * can no longer launch commands: the job that is doing the update cannot even
     * lock the package again and stops halfway, leaving everything exposed.
     * Treating it with the general rule "minor jumps are safe" means cancelling the
     * protection precisely in the case it was written for.
     */
    private static final String[] ALWAYS_WAIT = { "^openjdk[0-9]*$" };

    /** The line with which pkg audit closes the report. It is the proof that the check took place. */
    private static final Pattern FULL_AUDIT = Pattern.compile(
            "(\\d+)\\s+problem\\(s\\)\\s+in\\s+(\\d+)\\s+[^\\n]*package\\(s\\)\\s+found");

    public static JSONObject packagesStatus() {
        JSONObject r = new JSONObject();
        String lock = UpdateManager.sh("pkg lock -l 2>/dev/null");

        // Name and version of ALL packages in a single query: querying them one by one
        // would mean dozens of fork+exec at every click.
        Map<String, String> versions = new LinkedHashMap<>();
        for (String line : UpdateManager.sh("pkg query '%n %v' 2>/dev/null", 30).split("\n")) {
            int sp = line.indexOf(' ');
            if (sp > 0) versions.put(line.substring(0, sp).trim(), line.substring(sp + 1).trim());
        }

        JSONArray arr = new JSONArray();
        int protectedNames = 0, totals = 0;
        for (Map.Entry<String, String> e : versions.entrySet()) {
            String name = e.getKey();
            if (!UpdateManager.isValidName(name)) continue;
            String role = UpdateManager.roleOf(name);
            if (role == null) continue;
            boolean lk = PackageLocks.locked(lock, name);
            totals++;
            if (lk) protectedNames++;
            arr.put(new JSONObject()
                    .put("name", name).put("role", role)
                    .put("version", e.getValue()).put("locked", lk).put("installed", true));
        }
        r.put("success", true).put("packages", arr)
         .put("installedCount", totals).put("lockedCount", protectedNames);
        return r;
    }

    // ===================== the packages overview =====================

    /**
     * The single overview of the packages for the Updates page: for each one the installed and
     * catalog version, lock, vulnerabilities with the verdict on the fix, and whether it
     * can be updated from here. Read-only and without network. Inside: the mail stack
     * packages, plus every other vulnerable or locked package; the others with an update
     * (libraries, dependencies) only listed separately.
     */
    public static JSONObject packagesOverview() {
        JSONObject r = new JSONObject();
        Map<String, String[]> inst = PackagePlan.installed();
        if (inst.isEmpty()) return r.put("success", false).put("error", I18n.tr("server.um.ov.noPkgDb"));
        Shell.Result ev = PackagePlan.readToUpdate();
        Map<String, String> update = PackagePlan.toUpdate(ev.output());
        if (ev.exitCode() != 0 && update.isEmpty())
            r.put("catalogError", "pkg version -U -vRL= (" + ev.exitCode() + ")" + (ev.output().isBlank() ? "" : ": " + ev.output().trim()));
        JSONObject fixes = VulnerabilityFixes.fixes();
        JSONObject vuln = fixes.optBoolean("success") ? fixes.getJSONObject("packages") : new JSONObject();
        if (!fixes.optBoolean("success")) r.put("vulnError", fixes.optString("error"));

        String jvm = JavaUpdate.jvmPackage();
        java.util.LinkedHashSet<String> names = new java.util.LinkedHashSet<>();
        for (Map.Entry<String, String[]> e : inst.entrySet())
            if (UpdateManager.roleOf(e.getKey()) != null) names.add(e.getKey());
        for (Map.Entry<String, String[]> e : inst.entrySet())
            if (vuln.has(e.getKey()) || "1".equals(e.getValue()[1])) names.add(e.getKey());

        JSONArray rows = new JSONArray();
        int updatable = 0, vulnerable = 0, resolvable = 0, lockedPackages = 0, unlockedStack = 0;
        boolean panelRestart = false;
        for (String n : names) {
            String[] iv = inst.get(n);
            String role = UpdateManager.roleOf(n);
            boolean locked = "1".equals(iv[1]);
            String available = update.getOrDefault(n, "");
            JSONObject row = new JSONObject().put("name", n).put("installed", iv[0]).put("available", available)
                    .put("update", !available.isEmpty()).put("locked", locked).put("stack", role != null)
                    .put("role", role == null ? "" : role);
            // The family (FAMILIES): its packages are updated together, so the page makes ONE step of them. On
            // the production server the row said "1 of 30", 27 of which were php84 and its extensions (finding 203).
            String fam = PackageFamilies.familyOf(n);
            if (fam != null) row.put("family", fam).put("familyReason", PackageFamilies.familyReason(n));
            if (locked) lockedPackages++;
            if (role != null && !locked) unlockedStack++;
            String why = "";
            boolean eJvm = n.equals(jvm);
            if (!available.isEmpty()) {
                updatable++;
                boolean jump = significantJump(n, iv[0], available);
                row.put("majorJump", jump);
                JSONObject ad = warningFor(n, jump);
                if (ad != null) {
                    row.put("advisory", ad);
                    if ("wait".equals(ad.optString("level"))) why = ad.optString("text");
                }
            }
            if (eJvm) {
                row.put("panelRuntime", true).put("inUse", I18n.tr("server.um.ov.panelRuns"));
                // The panel's JDK has its own procedure: stop the panel, update, start it again.
                if (!available.isEmpty()) { why = I18n.tr("server.um.ov.javaFlow"); row.put("javaFlow", true); }
                String inUse = System.getProperty("java.version", "");
                String pkgName = iv[0].replaceAll("[+_].*$", "");
                if (!inUse.isEmpty() && !pkgName.isEmpty() && !pkgName.equals(inUse)) {
                    panelRestart = true;
                    row.put("panelRestart", I18n.tr("server.um.ov.panelRestart", java.util.Map.of("running", inUse, "installed", iv[0])));
                }
            }
            row.put("canUpdate", !available.isEmpty() && why.isEmpty()).put("whyNot", why);
            JSONObject v = vuln.optJSONObject(n);
            if (v != null) {
                vulnerable++;
                if ("fixed-by-upgrade".equals(v.optString("verdict"))) resolvable++;
                row.put("vuln", v);
            }
            rows.put(row);
        }
        JSONArray others = new JSONArray();
        for (Map.Entry<String, String> e : update.entrySet()) {
            if (names.contains(e.getKey()) || !inst.containsKey(e.getKey())) continue;
            others.put(new JSONObject().put("name", e.getKey()).put("installed", inst.get(e.getKey())[0]).put("available", e.getValue()));
        }
        // The dedicated procedures needed now, read from the same data: the page shows a row for each one
        // only when there is something to do (finding 193). Nothing slow: names and versions already read above.
        JSONObject procedures = new JSONObject();
        procedures.put("java", jvm != null && !jvm.isEmpty() && update.containsKey(jvm));
        String webmail = null;
        for (String n : inst.keySet()) if (n.matches("roundcube(-php[0-9]+)?")) webmail = n;
        procedures.put("roundcube", webmail != null && update.containsKey(webmail)).put("roundcubePackage", webmail == null ? "" : webmail);
        boolean olderMysql = false;
        for (String n : inst.keySet()) {
            Matcher mm = Pattern.compile("^mysql([0-9]+)-server$").matcher(n);
            if (mm.find() && Integer.parseInt(mm.group(1)) < 84) olderMysql = true;
        }
        procedures.put("mysql84", olderMysql);
        String python = PythonTransition.pyDefault();
        boolean olderPython = false;
        for (String n : inst.keySet()) {
            Matcher mp = Pattern.compile("^(?:py|python)(3[0-9]{2})(?:-|$)").matcher(n);
            if (mp.find() && !mp.group(1).equals(python)) olderPython = true;
        }
        procedures.put("python", olderPython);
        // Dovecot 2.4, a separate package in the latest branch: the row is there as long as 2.3 with the MySQL
        // flavor is installed and the catalog offers 2.4 (finding 213). The switch is not mandatory: 2.3 still
        // receives the critical fixes.
        procedures.put("dovecot24", inst.containsKey("dovecot-mysql") && !inst.containsKey("dovecot24-mysql")
                && !UpdateManager.sh("pkg rquery -U %v dovecot24-mysql 2>/dev/null", 30).isBlank());
        r.put("procedures", procedures);
        return r.put("success", true).put("packages", rows).put("others", others)
                .put("summary", new JSONObject().put("updates", updatable + others.length()).put("stackUpdates", updatable)
                        .put("vulnerable", fixes.optBoolean("success") ? vulnerable : JSONObject.NULL).put("fixable", resolvable).put("locked", lockedPackages)
                        .put("stackUnlocked", unlockedStack).put("panelRestart", panelRestart));
    }

    /** Compares the first N digits of two versions: true if they changed. */
    static boolean significantJump(String name, String from, String to) {
        int digits = 1;
        for (String[] r : VERSION_DEPTH) if (name.matches(r[0])) { digits = Integer.parseInt(r[1]); break; }
        return !versionPrefix(from, digits).equals(versionPrefix(to, digits));
    }

    /** The first n numeric components of a version, e.g. ("2.3.21", 2) -> "2.3". */
    static String versionPrefix(String v, int n) {
        if (v == null) return "";
        String[] parts = v.split("[._,+~]");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n && i < parts.length; i++) {
            if (i > 0) sb.append('.');
            sb.append(parts[i]);
        }
        return sb.toString();
    }

    private static boolean versionIndependentRisk(String name) {
        for (String r : ALWAYS_WAIT) if (name.matches(r)) return true;
        return false;
    }

    /** Warning for a package, or null if it has no specific one. */
    static JSONObject warningFor(String name, boolean majorJump) {
        for (String[] a : WARNINGS) {
            if (!name.matches(a[0])) continue;
            if (!majorJump && "wait".equals(a[1]) && !versionIndependentRisk(name)) {
                return new JSONObject().put("level", "ok").put("text",
                        I18n.tr("server.um.warningFor.1"));
            }
            // A warning written for the worst case, shown on an update of only the
            // trailing digits, says something false: it speaks of a "major change" when there
            // is no jump. Whoever reads it either gets alarmed for nothing or stops
            // trusting the text.
            String text = majorJump ? I18n.tr(a[2])
                    : I18n.tr("server.um.warningFor.2", java.util.Map.of("p", I18n.tr(a[2])));
            return new JSONObject().put("level", a[1]).put("text", text);
        }
        if (majorJump) {
            return new JSONObject().put("level", "review").put("text",
                    I18n.tr("server.um.warningFor.3"));
        }
        return null;
    }

    /**
     * Available versions for the LOCKED packages. It needs a command other than
     * `pkg upgrade -n`: that one skips the locked ones and does not say what version they
     * would go to, so on its own it would suggest that they have no updates.
     */
    public static JSONArray lockedUpdates() {
        String v = UpdateManager.sh("pkg version -U -vRL= 2>/dev/null", 60);
        String lock = UpdateManager.sh("pkg lock -l 2>/dev/null");
        JSONArray arr = new JSONArray();
        Pattern p = Pattern.compile("^(\\S+)-([^\\s-]+)\\s+<\\s+.*\\(.*has ([^)]+)\\)");
        for (String line : v.split("\n")) {
            Matcher m = p.matcher(line.trim());
            if (!m.find()) continue;
            String name = m.group(1), current = m.group(2), available = m.group(3);
            if (UpdateManager.roleOf(name) == null) continue;
            if (!PackageLocks.locked(lock, name)) continue;
            boolean major = significantJump(name, current, available);
            JSONObject row = new JSONObject().put("name", name).put("current", current)
                    .put("available", available).put("majorJump", major)
                    .put("role", UpdateManager.roleOf(name));
            JSONObject a = warningFor(name, major);
            if (a != null) row.put("advisory", a);
            arr.put(row);
        }
        return arr;
    }

    /**
     * Update and vulnerability status. All read-only: `pkg upgrade -n` is
     * a simulation and `pkg audit` only queries the vulnerability database.
     */
    public static JSONObject updatesStatus() {
        JSONObject r = new JSONObject();
        CatalogRefresh.refresh(CatalogRefresh.PAGE_WAIT_SECONDS);

        // The simulation must be read in FULL. The "is locked" lines of the locked packages
        // take up dozens of them, and an early cut would fall in the middle of the list, making
        // packages that do have updates show up as "without updates". Only what is shown
        // on screen is cut, never what is analysed.
        // The plan of the update of the UNLOCKED packages, with its signature. Before, there was a
        // raw "pkg upgrade -n" here and the text ended up on the page as it was: whoever pressed
        // "Upgrade unlocked" approved a text, not a plan, and nothing tied that
        // text to what would be executed. It was the only one of the three package jobs
        // without plan or signature -- and the only one that compared nothing at the end.
        //
        // No unlocking: that is the point of this update, so the rule always refuses,
        // and the locked ones stay in the plan with their reason (pkg skips them). And no
        // family twin to unlock, for the same reason: here nothing is unlocked.
        JSONObject unprotectedPlan = SignedPlans.judged(PackagePlan.fullPlan(java.util.Set.of(), UpdateManager.lockedNames(),
                b -> I18n.tr("server.um.x.staysLockedHere")));
        String blocked = SignedPlans.cardBlockedReason(unprotectedPlan);
        r.put("plan", GuidedUpdate.planForCard(unprotectedPlan))
         .put("signature", unprotectedPlan.optString("signature"))
         .put("blockedReason", blocked == null ? "" : blocked);
        String fullSimulation = unprotectedPlan.optString("output");
        StringBuilder shown = new StringBuilder();
        int omitted = 0;
        for (String l : fullSimulation.split("\n")) {
            if (l.contains("is locked and may not be modified") || l.startsWith("Checking for upgrades")) { omitted++; continue; }
            shown.append(l).append("\n");
        }
        r.put("dryRun", shown.toString().trim()
                + (omitted > 0 ? I18n.tr("server.um.updatesStatus.1", java.util.Map.of("omitted", String.valueOf(omitted))) : ""));
        r.put("upToDate", fullSimulation.contains("Your packages are up to date"));

        // Which MAIL packages would be touched, and whether they are locked.
        JSONArray involved = new JSONArray();
        JSONArray st = packagesStatus().getJSONArray("packages");
        for (int i = 0; i < st.length(); i++) {
            JSONObject p = st.getJSONObject(i);
            if (fullSimulation.contains(p.getString("name") + ":")) {
                involved.put(new JSONObject().put("name", p.getString("name"))
                        .put("role", p.getString("role")).put("locked", p.getBoolean("locked")));
            }
        }
        r.put("affectedMailPackages", involved);
        r.put("lockedUpdates", lockedUpdates());

        // --- Known vulnerabilities ---
        VulnerabilityList.Audit looked = VulnerabilityList.newest();
        String audit = looked.text();
        r.put("vulnRead", looked.read());
        if (!looked.download().done()) r.put("vulnListWhy", looked.download().why());
        r.put("audit", audit.length() > 4000 ? audit.substring(audit.length() - 4000) : audit);

        // Vulnerability <-> lock cross-check. That is the point: a locked package does NOT
        // receive security fixes. The lock protects from unexpected changes, it is not
        // a state to stay in forever, and whoever sets it must be able to see that.
        JSONArray vulnerable = new JSONArray();
        String lock = UpdateManager.sh("pkg lock -l 2>/dev/null");

        // Which packages have a more recent version in the catalog, LOCKED ONES INCLUDED.
        //
        // It is needed because "pkg upgrade -n" skips the locked ones: from the simulation one
        // cannot know whether a fix exists for a locked package. "pkg version", instead,
        // compares the versions and does not care about the lock, so it answers for those too.
        Set<String> updatable = new java.util.LinkedHashSet<>();
        for (String line : UpdateManager.sh("pkg version -U -vRL= 2>/dev/null", 60).split("\n")) {
            String t = line.trim();
            if (t.isEmpty()) continue;
            // "name-1.2.3    <   needs updating (index has 1.2.4)"
            //
            // Only "<" means that a more recent version exists. ">" (installed newer
            // than the catalog), "?" (not in the catalog) and "!" (comparison failed) are
            // differences, not updates: taking them as such would tell whoever reads that
            // a fix exists for a vulnerable package when it does not.
            String[] fields = t.split("\\s+");
            if (fields.length < 2 || !"<".equals(fields[1])) continue;
            String pv = fields[0];
            int dash = pv.lastIndexOf('-');
            if (dash > 0) updatable.add(pv.substring(0, dash));
        }
        Matcher m = Pattern.compile("(?m)^(\\S+?)-[0-9][^\\s]* is vulnerable:").matcher(audit);
        Set<String> seen = new java.util.LinkedHashSet<>();
        while (m.find()) seen.add(m.group(1));
        for (String name : seen) {
            boolean lk = PackageLocks.locked(lock, name);
            String role = UpdateManager.roleOf(name);
            // Does a more recent version exist? It is a different question from "the update
            // would apply it", and it must be kept separate: for a locked package the second
            // is always no, but the first can be yes.
            boolean hasUpdate = updatable.contains(name);
            JSONObject v = new JSONObject().put("name", name).put("locked", lk)
                    .put("mailPackage", role != null).put("role", role == null ? "" : role)
                    .put("updateAvailable", hasUpdate)
                    // Before, there was "!lk && simulazione.contains(nome)" here, and for a
                    // locked package it was always false -- while the card wrote "locked,
                    // so it does NOT receive the fix", that is, it stated that a fix
                    // existed. Nobody had checked it: the simulation skips the locked
                    // ones, so that information simply cannot be derived from there.
                    .put("fixedByUpgrade", !lk && (hasUpdate
                            || fullSimulation.contains(name + ":")));
            // The detail is needed to decide: "has a vulnerability" does not say whether it is a
            // remote code execution or a denial of service that does not concern you.
            JSONObject d = vulnerabilityDetail(audit, name);
            v.put("cve", d.getJSONArray("cve"));
            v.put("description", d.getString("description"));
            v.put("references", d.getJSONArray("references"));
            vulnerable.put(v);
        }
        // "There is a more recent version" does not answer "is there a fix?": the more recent
        // version may still be vulnerable, and the fix may exist in a version that your
        // catalog does not have. The VuXML ranges say so.
        if (vulnerable.length() > 0) {
            JSONObject fixes = VulnerabilityFixes.fixes();
            if (fixes.optBoolean("success")) {
                JSONObject per = fixes.getJSONObject("packages");
                for (int i = 0; i < vulnerable.length(); i++) {
                    JSONObject v = vulnerable.getJSONObject(i);
                    if (per.has(v.getString("name"))) v.put("fix", per.getJSONObject(v.getString("name")));
                }
            } else {
                r.put("fixesError", fixes.optString("error"));
            }
        }
        r.put("vulnerable", vulnerable);
        // Lesson paid for on the other server on 30 August: mysql80-server had been updated to
        // 8.0.46 but the process kept running on the 8.0.45 binaries, so the fix was not
        // in service although it showed as installed. It applies to every shared library.
        r.put("restartNote",
            I18n.tr("server.um.updatesStatus.2"));

        // --- Base system: kernel and userland compared. If they differ, a reboot is missing. ---
        String k = UpdateManager.sh("freebsd-version -k", 15), run = UpdateManager.sh("freebsd-version -r", 15), u = UpdateManager.sh("freebsd-version -u", 15);
        r.put("kernel", k).put("running", run).put("userland", u);
        r.put("rebootPending", !k.isEmpty() && !run.isEmpty() && !k.equals(run));

        r.put("success", true);
        return r;
    }

    /**
     * The pkg audit report for ONE precise version of a package.
     *
     * Two traps, measured on the FreeBSD 15.1 VM on 2026-10-23, which together made
     * this check unable to say anything at all.
     *
     * 1. `pkg audit name`, with the name alone, does not answer "is the installed version
     *    vulnerable?" but "does VuXML have entries for this name?". On nginx 1.30.6,3, just
     *    updated and not vulnerable, it answered "nginx is vulnerable" with 25 problems,
     *    listing ranges like "< 1.8.1_3,2" that have nothing to do with it; `pkg audit` without
     *    arguments, which looks at the installed versions, did not name it at all at the
     *    same moment. And the header of that report is "nginx is vulnerable:", WITHOUT the
     *    version, so vulnerabilityDetail -- which looks for "name-version is vulnerable:"
     *    -- never entered the block: always zero CVEs, in both directions.
     *    On php84 8.4.26, truly vulnerable, the panel's report was "[ok] No known
     *    vulnerability recorded for this package", while pkg said
     *    "php84 is vulnerable" and VulnerabilityFixes.fixes, which asks the question correctly,
     *    found the fix in 8.4.27.
     *    The form that answers the right question is `pkg audit name-version`: with
     *    "nginx-1.30.6,3" it says "0 problem(s)", with "php84-8.4.26" it finds the only real problem.
     *
     * 2. If the vulnerability database is not there, pkg answers "vulnxml file vuln.xml
     *    does not exist" and whoever looks only for the "is vulnerable" lines concludes "no
     *    vulnerabilities". It is the worst case: a reassurance instead of an "I could not
     *    check". The exit code does not help to tell them apart -- measured: 1
     *    without the database, 0 both with problems found and without. What tells a
     *    report that was done from one that was not is the final line "N problem(s) in M package(s)
     *    found.", and that one is required.
     *
     * The count shown is the one in the final line, not the number of CVEs: a VuXML entry
     * may have no CVE identifier at all, and counting the CVEs would lose it.
     */
    static JSONObject auditReport(String name, String version) {
        JSONObject r = emptyAuditReport(name, version);
        if (!UpdateManager.isValidName(name) || !PackagePlan.validVersion(version))
            return r.put("done", false).put("problems", 0)
                    .put("error", I18n.tr("server.um.x.auditNoVersion"));
        return readAuditReport(UpdateManager.sh("pkg audit \"$1\"'-'\"$2\" 2>&1", 120, name, version), name, r);
    }

    /** Reading the report, separate from the command: pure function, tested with real outputs. */
    static JSONObject readAuditReport(String out, String name, JSONObject r) {
        Matcher m = FULL_AUDIT.matcher(out == null ? "" : out);
        if (!m.find())
            return r.put("done", false).put("problems", 0)
                    .put("error", I18n.tr("server.um.x.auditNotDone", java.util.Map.of("out", String.valueOf(RoundcubeDiagnostics.summarizeOutput(out)))));
        JSONObject detail = vulnerabilityDetail(out, name);
        int problems;
        try { problems = Integer.parseInt(m.group(1)); } catch (NumberFormatException e) { problems = 0; }
        return r.put("done", true).put("problems", problems)
                .put("cve", detail.getJSONArray("cve")).put("description", detail.getString("description"))
                .put("references", detail.getJSONArray("references"));
    }

    /** An empty report to fill in, for whoever reads an output already in hand. */
    static JSONObject emptyAuditReport(String name, String version) {
        return new JSONObject().put("name", name == null ? "" : name)
                .put("version", version == null ? "" : version)
                .put("cve", new JSONArray()).put("references", new JSONArray()).put("description", "");
    }

    /**
     * Extracts from the `pkg audit` report the block about a package: description,
     * CVE identifiers and references. Without this the panel would only say "it is
     * vulnerable", which is not enough to decide whether it is worth unlocking and updating.
     */
    static JSONObject vulnerabilityDetail(String audit, String pkgName) {
        JSONArray cve = new JSONArray();
        JSONArray references = new JSONArray();
        StringBuilder description = new StringBuilder();
        boolean inside = false;
        java.util.LinkedHashSet<String> seenCves = new java.util.LinkedHashSet<>();
        for (String line : audit.split("\n")) {
            String t = line.trim();
            // Start of the block: "<name>-<version> is vulnerable:"
            if (t.matches("^" + java.util.regex.Pattern.quote(pkgName) + "-[0-9]\\S* is vulnerable:.*")) {
                inside = true;
                continue;
            }
            if (!inside) continue;
            // The block ends when another one starts or at the first empty line after the text.
            if (t.endsWith("is vulnerable:") || (t.isEmpty() && description.length() > 0)) break;
            if (t.startsWith("CVE:")) {
                for (String c : t.substring(4).trim().split("[\\s,]+")) {
                    if (c.matches("CVE-[0-9]{4}-[0-9]+")) seenCves.add(c);
                }
            } else if (t.startsWith("WWW:")) {
                String u = t.substring(4).trim();
                if (u.startsWith("https://") || u.startsWith("http://")) references.put(u);
            } else if (!t.isEmpty()) {
                if (description.length() > 0) description.append(' ');
                description.append(t);
            }
        }
        for (String c : seenCves) cve.put(c);
        String desc = description.toString();
        if (desc.length() > 600) desc = desc.substring(0, 600) + "...";
        return new JSONObject().put("cve", cve).put("references", references).put("description", desc);
    }

    public static JSONObject maintenancePreview() {
        CatalogRefresh.refresh(CatalogRefresh.PAGE_WAIT_SECONDS);
        JSONArray arr = lockedUpdates();
        int majors = 0, expectedOnes = 0;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.getJSONObject(i);
            if (o.getBoolean("majorJump")) majors++;
            if (o.has("advisory") && "wait".equals(o.getJSONObject("advisory").getString("level"))) expectedOnes++;
        }
        // The exact plan of the whole maintenance, computed on a copy of the pkg database
        // with the same unlocks the real job will make. The table above gives the locked
        // packages; this one gives EVERYTHING that will change, dependencies included.
        JSONObject plan = SignedPlans.judged(PackageMaintenance.maintenancePlan(arr).getJSONObject("plan"));
        String blocked = SignedPlans.cardBlockedReason(plan);
        return new JSONObject().put("success", true).put("packages", arr)
                .put("blockedReason", blocked == null ? "" : blocked)
                .put("plan", GuidedUpdate.planForCard(plan)).put("signature", plan.optString("signature", ""))
                .put("majorCount", majors).put("waitCount", expectedOnes)
                .put("generalNote",
                    I18n.tr("server.um.maintenancePreview.1"));
    }
}
