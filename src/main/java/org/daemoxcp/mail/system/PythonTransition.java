package org.daemoxcp.mail.system;

import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The move to the next Python: the packages that need it, the checks before, the move in a job and what is left of
 * the old one.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class PythonTransition {

    private PythonTransition() {}

    // ===================== switch py311 -> py312 =====================

    /**
     * Reads the list of what "pkg autoremove" would remove.
     *
     * The point is not counting: it is being able to say NO. autoremove reasons about the whole
     * system, not only about Python, and once launched it asks nothing more. So either the list
     * is read in full and every name is recognized, or the cleanup is skipped. "readable" is
     * false also when the names read are fewer than those pkg declares: it would mean that
     * something escapes the reading, and it is exactly the line that escaped that would do damage.
     */
    static JSONObject analyzeAutoremove(String out, String expectedPrefix) {
        // The prefix arrives as "py311-": the version is derived from it to also recognize
        // the interpreter "python311", which is as much part of the family as the others.
        final String verPy = expectedPrefix != null && expectedPrefix.startsWith("py")
                ? expectedPrefix.replaceAll("[^0-9]", "") : "";
        JSONObject r = new JSONObject();
        java.util.List<String> removed = new ArrayList<>(), foreign = new ArrayList<>();
        String o = out == null ? "" : out;
        if (o.toLowerCase().contains("nothing to do")) {
            return r.put("readable", true).put("howMany", 0)
                    .put("removed", new JSONArray()).put("foreign", new JSONArray());
        }
        int declared = -1;
        java.util.regex.Matcher mn = Pattern.compile(
                "(?i)number of packages to be removed:\\s*([0-9]+)").matcher(o);
        if (mn.find()) declared = Integer.parseInt(mn.group(1));

        boolean inside = false;
        for (String line : o.split("\n")) {
            if (line.matches("(?i).*packages to be REMOVED:\\s*")) { inside = true; continue; }
            if (!inside) continue;
            if (line.trim().isEmpty()) { inside = false; continue; }
            java.util.regex.Matcher m = Pattern.compile(
                    "^[ \\t]+([A-Za-z0-9._+-]+):[ \\t]").matcher(line);
            if (!m.find()) { inside = false; continue; }
            removed.add(m.group(1));
            if (!(m.group(1).startsWith(expectedPrefix)
                    || (!verPy.isEmpty() && m.group(1).equals("python" + verPy))))
                foreign.add(m.group(1));
        }
        boolean readable = declared >= 0 && removed.size() == declared;
        return r.put("readable", readable)
                .put("howMany", declared < 0 ? removed.size() : declared)
                .put("removed", new JSONArray(removed))
                .put("foreign", new JSONArray(foreign));
    }


    /** Default Python version according to bsd.default-versions.mk, without the dot: "312". */
    static String pyDefault() {
        // A single source: the same table that feeds the "Defaults consistency" tab.
        // If tomorrow the ports default moves to 3.13, this procedure follows it by itself.
        for (String[] line : UpdateManager.DEFAULTS) {
            if ("Python".equals(line[0])) return line[1].replace(".", "");
        }
        return "312";
    }

    /**
     * Does a package belong to the old Python family?
     *
     * The "py311-" prefix is not enough: the interpreter is called "python311", without a hyphen,
     * and looking only for the prefix the panel declared it "unrelated to Python" -- an absurd
     * sentence for anyone reading it, and the symptom of a wrong classification. The family is
     * both.
     */
    static boolean pythonFamily(String name, String version) {
        return name != null && (name.startsWith("py" + version + "-") || name.equals("python" + version));
    }

    /** The py3XX-* installed on request (not pulled in as a dependency). They are the ones to move. */
    static java.util.List<String> pythonToMove(String old) {
        java.util.List<String> l = new ArrayList<>();
        for (String r : UpdateManager.sh("pkg query '%n %a' 2>/dev/null").split("\n")) {
            String[] c = r.trim().split("\\s+");
            if (c.length != 2) continue;
            if (c[0].startsWith("py" + old + "-") && "0".equals(c[1])) l.add(c[0]);
        }
        java.util.Collections.sort(l);
        return l;
    }

    /**
     * Preliminary checks, all read-only.
     *
     * py311 and py312 are not two versions of the same package: they are DIFFERENT packages, so
     * "pkg upgrade" will never touch them and they would stay on a Python that sooner or later
     * goes out of support. The move is done by hand, and has two points where something breaks:
     *  - the commands in /usr/local/bin (certbot, fail2ban-server) belong to ONE of the two, so
     *    they collide: they must be seen BEFORE, with a simulation;
     *  - "pkg autoremove" at the end can take away more than expected, because it reasons about
     *    the whole system and not only about Python. Here the list is looked at before running it.
     */
    public static JSONObject pythonPreflight() {
        JSONObject r = new JSONObject();
        JSONArray checks = new JSONArray();
        boolean lock = false;
        try {
            String fresh = pyDefault();
            String old = null;
            for (String r2 : UpdateManager.sh("pkg query %n 2>/dev/null").split("\n")) {
                java.util.regex.Matcher m = Pattern.compile("^py(3[0-9]{2})-").matcher(r2.trim());
                if (m.find() && !m.group(1).equals(fresh)) {
                    if (old == null || m.group(1).compareTo(old) < 0) old = m.group(1);
                }
            }
            r.put("newVersion", fresh);
            if (old == null) {
                UpdateManager.addCheck(checks, "ver", I18n.tr("server.um.pythonPreflight.1"), "ok",
                        I18n.tr("server.um.pythonPreflight.2", java.util.Map.of("newer", String.valueOf(fresh))));
                return r.put("success", true).put("checks", checks)
                        .put("canProceed", false).put("blocked", false).put("already", true);
            }
            r.put("old", old);
            UpdateManager.addCheck(checks, "ver", I18n.tr("server.um.pythonPreflight.1"), "wait",
                    I18n.tr("server.um.pythonPreflight.3", java.util.Map.of("old", String.valueOf(old), "newer", String.valueOf(fresh))));

            final String vec = old;
            java.util.List<String> leaf = pythonToMove(vec);
            long tot = UpdateManager.sh("pkg query %n 2>/dev/null").lines().filter(x -> x.startsWith("py" + vec + "-")).count();
            if (leaf.isEmpty()) {
                UpdateManager.addCheck(checks, "leaf", I18n.tr("server.um.pythonPreflight.4"), "block",
                        I18n.tr("server.um.pythonPreflight.5", java.util.Map.of("tot", String.valueOf(tot), "old", String.valueOf(old))));
                lock = true;
            } else {
                UpdateManager.addCheck(checks, "leaf", I18n.tr("server.um.pythonPreflight.4"), "ok",
                        String.join(", ", leaf) + "  " + I18n.tr("server.um.x.pyDepsFollow", java.util.Map.of("n", String.valueOf((tot - leaf.size())))));
            }
            r.put("leaf", new JSONArray(leaf));

            // Is there a matching py312 for each one? Without it, the move would leave a hole.
            java.util.List<String> newOnes = new ArrayList<>(), missing = new ArrayList<>();
            for (String v : leaf) {
                String n = "py" + fresh + "-" + v.substring(("py" + old + "-").length());
                if (!UpdateManager.isValidName(n)) continue;
                if (UpdateManager.sh("pkg rquery -U %n \"$1\" 2>/dev/null", 60, n).trim().isEmpty()) missing.add(n);
                else newOnes.add(n);
            }
            r.put("newPackages", new JSONArray(newOnes));
            if (!missing.isEmpty()) {
                UpdateManager.addCheck(checks, "repo", I18n.tr("server.um.pythonPreflight.6"), "block",
                        I18n.tr("server.um.x.pyNoCounterpart", java.util.Map.of("newer", String.valueOf(fresh), "list", String.valueOf(String.join(", ", missing)))));
                lock = true;
            } else if (!newOnes.isEmpty()) {
                UpdateManager.addCheck(checks, "repo", I18n.tr("server.um.pythonPreflight.6"), "ok",
                        I18n.tr("server.um.x.pyAllCounterparts", java.util.Map.of("list", String.valueOf(String.join(", ", newOnes)))));
            }

            // Who depends on the packages I am about to remove? If someone depends on them, removing
            // them would take it away too: that is exactly the case not to discover after the fact.
            // Beware of the obvious that is not obvious: py311-certbot-nginx DEPENDS on py311-certbot,
            // and they move together. A dependent that belongs to the same py<old> family is not a
            // problem, because it too disappears and is reborn. The problem is only an EXTERNAL
            // dependent, which would be left without what it depends on.
            java.util.List<String> withDependents = new ArrayList<>();
            for (String v : leaf) {
                if (!UpdateManager.isValidName(v)) continue;
                java.util.List<String> external = new ArrayList<>();
                for (String d : UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 60, v).split("\n")) {
                    String t = d.trim();
                    if (t.isEmpty() || t.startsWith("py" + vec + "-")) continue;
                    external.add(t);
                }
                if (!external.isEmpty()) withDependents.add(v + " <- " + String.join(", ", external));
            }
            if (!withDependents.isEmpty()) {
                UpdateManager.addCheck(checks, "dependents", I18n.tr("server.um.pythonPreflight.7"), "block",
                        I18n.tr("server.um.x.rmPullsOthers", java.util.Map.of("list", String.valueOf(String.join(" ; ", withDependents)))));
                lock = true;
            } else {
                UpdateManager.addCheck(checks, "dependents", I18n.tr("server.um.pythonPreflight.7"), "ok",
                        I18n.tr("server.um.pythonPreflight.8"));
            }

            // A real simulation: it is the only way to know which files collide.
            if (!newOnes.isEmpty()) {
                String sim = UpdateManager.sh("pkg install -n \"$@\" 2>&1", 300, newOnes.toArray(String[]::new));
                boolean conflicts = sim.toLowerCase().contains("conflicts with");
                r.put("conflict", conflicts);
                if (conflicts) {
                    java.util.List<String> lines = new ArrayList<>();
                    for (String l2 : sim.split("\n")) if (l2.toLowerCase().contains("conflict")) lines.add(l2.trim());
                    UpdateManager.addCheck(checks, "sim", I18n.tr("server.um.pythonPreflight.9"), "wait",
                            I18n.tr("server.um.x.pyCollide", java.util.Map.of("lines", String.valueOf(String.join(" | ", lines)), "old", String.valueOf(old))));
                } else {
                    UpdateManager.addCheck(checks, "sim", I18n.tr("server.um.pythonPreflight.9"), "ok",
                            I18n.tr("server.um.pythonPreflight.10"));
                }
            }

            // Services involved: those must be stopped and restarted, and checked afterwards.
            java.util.List<String> touchedServices = new ArrayList<>();
            for (String v : leaf) {
                String base = v.substring(("py" + old + "-").length());
                String svc = PackageFamilies.realServiceName(base);
                if (svc != null) touchedServices.add(svc);
            }
            r.put("services", new JSONArray(touchedServices));
            UpdateManager.addCheck(checks, "svc", I18n.tr("server.um.x.servicesInvolved"), "ok", touchedServices.isEmpty()
                    ? I18n.tr("server.um.pythonPreflight.11")
                    : I18n.tr("server.um.x.svcStopStart", java.util.Map.of("list", String.valueOf(String.join(", ", touchedServices)))));

            // What autoremove would remove. If it touches stuff that is not py<old>, it is not run.
            JSONObject an = analyzeAutoremove(UpdateManager.sh("pkg autoremove -n 2>&1", 180), "py" + vec + "-");
            java.util.List<String> foreign = UpdateManager.jsonArrayToList(an.optJSONArray("foreign"));
            r.put("autoremoveForeign", new JSONArray(foreign));
            if (!an.optBoolean("readable", false)) {
                UpdateManager.addCheck(checks, "auto", I18n.tr("server.um.x.autoremoveTitle"), "wait",
                        I18n.tr("server.um.pythonPreflight.12"));
            } else {
                UpdateManager.addCheck(checks, "auto", I18n.tr("server.um.x.autoremoveTitle"), foreign.isEmpty() ? "ok" : "wait",
                        foreign.isEmpty()
                        ? (an.optInt("howMany", 0) == 0 ? I18n.tr("server.um.x.noOrphans")
                           : I18n.tr("server.um.x.onlyPyOrphans", java.util.Map.of("oldVer", String.valueOf(vec), "n", String.valueOf(an.optInt("howMany", 0)))))
                        : I18n.tr("server.um.x.foreignOrphans", java.util.Map.of("list", String.valueOf(String.join(", ", foreign)))));
            }

            UpdateManager.addCheck(checks, "backup", I18n.tr("server.um.pythonPreflight.13"), "ok",
                    I18n.tr("server.um.pythonPreflight.14"));

            // The EXACT plan of the move, as in the guided update: on a copy of the pkg
            // database, what pkg delete will remove (the packages and whoever depends on
            // them) is forgotten and pkg is asked what it would install. It is signed and approved.
            if (!lock && !newOnes.isEmpty()) {
                java.util.List<String> removed = reverseClosure(leaf);
                JSONObject plan = pythonPlan(removed, newOnes);
                java.util.List<String> family = new ArrayList<>(removed);
                family.addAll(newOnes);
                // A counterpart already installed (py312-packaging, a dependency of another one)
                // does not change in the plan, and that is right: the job only has to remove the
                // old one. The "would not change" check applies to the ones the job really installs.
                java.util.List<String> toInstall = new ArrayList<>();
                for (String n : newOnes) if (!UpdateManager.ok("pkg info -e \"$1\"", 15, n)) toInstall.add(n);
                if (SignedPlans.addPlanChecks(checks, plan, toInstall, family, lock)) lock = true;
                r.put("plan", GuidedUpdate.planForCard(plan)).put("signature", plan.optString("signature", ""))
                 .put("removedFirst", new JSONArray(removed));
            }

            r.put("success", true).put("checks", checks)
             .put("blocked", lock).put("canProceed", !lock && !newOnes.isEmpty());
            return r;
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("pythonPreflight", e));
        }
    }

    /**
     * Who refers to the old interpreter, among the things that WILL REMAIN.
     *
     * pkg knows the dependencies between packages, not a file written by hand with
     * "#!/usr/local/bin/python3.11" at the top. That is the only thing the removal could
     * break without any automatic check noticing, and it is the reason why
     * this check exists.
     *
     * The right question is not "does anyone name python3.11?" -- the py311 themselves do, and
     * they are about to disappear -- but "does something that will survive name it?". For each
     * file found pkg is asked whose it is: if it belongs to the family being removed, it
     * disappears with it and is not a problem; if it belongs to ANOTHER package, or to none
     * because a person wrote it, then it is exactly the case to report.
     */
    static JSONObject interpreterReferences(String old) {
        JSONObject r = new JSONObject();
        JSONArray issues = new JSONArray(), harmless = new JSONArray(), quotes = new JSONArray();
        // 311 -> 3\.11 : the dot must be escaped, otherwise in the regex it matches any
        // character and "python3x11" would be counted as a reference.
        String escapedOld = old.length() == 3
                ? old.charAt(0) + "\\." + old.substring(1) : old;

        // I look for whoever EXECUTES the interpreter, not whoever names it. The difference is not
        // theoretical: the first version of this check found /home/panel/admin/updates.html, that
        // is the panel page -- and the line that triggered it was the warning I wrote myself,
        // which contains "#!/usr/local/bin/python3.11" as an example. A text that talks about
        // the interpreter does not execute it.
        //
        // The three forms that really execute it:
        //   - the #! line at the top of a script
        //   - the full path of the binary, which is how cron and the rc scripts invoke it
        //   - "env python3.11", the other common form of shebang
        String[] modes = {
            "^#!.*python" + escapedOld,
            "/usr/local/bin/python" + escapedOld,
            "env[[:space:]]+python" + escapedOld,
        };
        StringBuilder e = new StringBuilder();
        for (String m : modes) e.append("-e '").append(m).append("' ");
        // The same patterns as grep's arguments: "-e", the pattern, for each one.
        java.util.List<String> patterns = new ArrayList<>();
        for (String m : modes) patterns.addAll(java.util.List.of("-e", m));

        String where = "/etc /usr/local/etc /usr/local/bin /usr/local/sbin /usr/local/libexec "
                + "/usr/local/www /root /var/cron /var/spool/cron /home";
        // Left out: the files of the Python packages (they disappear with them) and the pages the panel
        // generates by itself. Those are nobody's scripts: I write them at every startup.
        String mineOutside = "";
        try {
            String jar = JavaUpdate.jarPath();
            if (!jar.isEmpty()) mineOutside = Paths.get(jar).getParent().toString() + "/admin/";
        } catch (Exception ignored) { }

        // The names end with a zero byte (--null), not with a new line: a file's name is the name its owner gave it,
        // and /home and Roundcube's temp folder are written by others than root. "a<newline>b" is one name, and
        // "x;reboot;y" is a name like any other: it reaches the commands below as an argument of its own, never inside
        // their text (before, it went into "pkg which -q " + file, run by sh as root).
        // The command as the page shows it; it runs with the patterns and the folders as grep's own arguments.
        String cmd = "grep -rIl --null " + e.toString().trim() + " " + where + " 2>/dev/null";
        java.util.List<String> grepArgs = new ArrayList<>(patterns);
        grepArgs.addAll(java.util.Arrays.asList(where.split(" ")));
        String out = Shell.runShellWith(Duration.ofSeconds(300), "grep -rIl --null \"$@\" 2>/dev/null",
                grepArgs.toArray(String[]::new)).output();
        java.util.List<String> found = new ArrayList<>();
        for (String file : out.split("\0")) {
            if (!file.startsWith("/") || file.startsWith("/usr/local/lib/python")) continue;
            if (file.toLowerCase(java.util.Locale.ROOT).matches("(?s).*\\.(html?|md|log|bak|orig|sample)")) continue;
            if (!mineOutside.isEmpty() && file.startsWith(mineOutside)) continue;
            found.add(file);
            if (found.size() == 300) break;
        }
        int reviewed = 0;
        for (String file : found) {
            reviewed++;
            String prop = Shell.run(Duration.ofSeconds(20), "sh", "-c", "pkg which -q -- \"$1\" 2>/dev/null", "sh", file)
                    .output().trim();
            String name = prop.isEmpty() || !UpdateManager.isValidName(prop) ? ""
                    : Shell.run(Duration.ofSeconds(20), "sh", "-c", "pkg query %n -- \"$1\" 2>/dev/null", "sh", prop)
                    .output().trim();
            boolean ofFamily = !name.isEmpty() && pythonFamily(name, old);

            // A file that NAMES the path of the interpreter does not necessarily execute it: a text
            // that quotes it matches just like a script that launches it, and grep cannot tell them
            // apart. The difference is made by two verifiable facts: the file is executable, or it
            // is where the system goes to fetch things to execute (cron, rc.d). Everything else is
            // very probably prose, and must not block a legitimate removal -- but it still ends
            // up in a separate list, because "probable" is not "certain".
            boolean runnable = java.nio.file.Files.isExecutable(Paths.get(file));
            boolean executionPlace = file.startsWith("/var/cron/") || file.startsWith("/var/spool/cron/")
                    || file.startsWith("/usr/local/etc/rc.d/") || file.startsWith("/etc/rc.d/")
                    || file.startsWith("/etc/periodic/") || file.startsWith("/usr/local/etc/periodic/")
                    || file.equals("/etc/crontab") || file.startsWith("/etc/rc.conf");
            // The line that triggered the check: without it, the reader cannot judge
            // whether it is a real execution or a quotation.
            String line = Shell.runShellWith(Duration.ofSeconds(20),
                    "f=$1; shift; grep -m1 -hIE \"$@\" -- \"$f\" 2>/dev/null | head -c 160",
                    Shell.values(file, patterns)).output().trim();
            JSONObject v = new JSONObject().put("file", file).put("line", line)
                    .put("owner", name.isEmpty()
                            ? (prop.isEmpty() ? I18n.tr("server.um.interpreterReferences.1") : prop) : name);
            v.put("runnable", runnable).put("executionPlace", executionPlace);
            if (ofFamily) harmless.put(v);
            else if (runnable || executionPlace) issues.put(v);
            else quotes.put(v);
        }
        return r.put("reviewed", reviewed).put("issues", issues).put("harmless", harmless)
                .put("quotes", quotes).put("command", cmd);
    }

    /** The leftovers of the old Python; with execute, it removes them, in the package turn. */
    public static JSONObject pythonLeftovers(boolean run) {
        if (!run) return pythonLeftoversNow(false);
        String id = "restipy-" + System.nanoTime();
        String refusal = PackageQueue.take(id, I18n.tr("server.um.pythonLeftovers.1"));
        if (refusal != null) return new JSONObject().put("success", false).put("error", refusal);
        try { return pythonLeftoversNow(true); }
        finally { PackageLocks.refreshLockTrace(); PackageQueue.release(id); }
    }

    /**
     * The leftovers of the old Python family, removed one by one instead of with autoremove.
     *
     * autoremove reasons about the whole system: here it would also take away capstone, which has
     * nothing to do with Python, and for this reason it is rightly skipped. But that way the old
     * interpreter stays installed with its vulnerabilities. The way out is not to run autoremove
     * turning a blind eye: it is to remove ONLY the packages of the family, one at a time, each
     * after checking that nobody requires it any more. That way the list of what disappears is
     * written in full before starting, and contains no surprises.
     *
     * In repeated passes because dependencies free up in a chain: as long as py311-pyinotify
     * is there, python311 has a dependent and cannot be removed; once that is removed, it can be.
     */
    private static JSONObject pythonLeftoversNow(boolean run) {
        JSONObject r = new JSONObject();
        try {
            String fresh = pyDefault();
            java.util.LinkedHashSet<String> old = new java.util.LinkedHashSet<>();
            for (String n : UpdateManager.sh("pkg query %n 2>/dev/null").split("\n")) {
                Matcher m = Pattern.compile("^(?:py|python)(3[0-9]{2})(?:-|$)").matcher(n.trim());
                if (m.find() && !m.group(1).equals(fresh)) old.add(m.group(1));
            }
            if (old.isEmpty())
                return r.put("success", true).put("nothing", true)
                        .put("note", I18n.tr("server.um.pythonLeftoversNow.1", java.util.Map.of("newer", String.valueOf(fresh))));
            r.put("old", new JSONArray(old));

            java.util.List<String> family = new ArrayList<>();
            for (String v : old)
                for (String n : UpdateManager.sh("pkg query %n 2>/dev/null").split("\n"))
                    if (pythonFamily(n.trim(), v)) family.add(n.trim());

            JSONArray detail = new JSONArray();
            java.util.List<String> removable = new ArrayList<>(), heldBack = new ArrayList<>();
            for (String n : family) {
                if (!UpdateManager.isValidName(n)) continue;
                String ver = UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 20, n).trim();
                long kb = UpdateManager.number(UpdateManager.sh("pkg query %sb \"$1\" 2>/dev/null", 20, n)) / 1024;
                java.util.List<String> who = new ArrayList<>();
                for (String d : UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 60, n).split("\n")) {
                    String t = d.trim();
                    if (!t.isEmpty()) who.add(t);
                }
                // A dependent that also belongs to the family will disappear first: it does not hold back.
                java.util.List<String> external = new ArrayList<>();
                for (String c : who) if (!family.contains(c)) external.add(c);
                boolean free = external.isEmpty();
                (free ? removable : heldBack).add(n);
                detail.put(new JSONObject().put("name", n).put("version", ver).put("kb", kb)
                        .put("free", free).put("heldBackBy", new JSONArray(external)));
            }
            r.put("detail", detail).put("removable", new JSONArray(removable))
             .put("heldBack", new JSONArray(heldBack));

            // Who names the old interpreter among what remains: pkg does not know, it must be searched for.
            JSONObject ref = interpreterReferences(old.iterator().next());
            r.put("references", ref);
            if (!run || removable.isEmpty()) return r.put("success", true).put("executed", false);
            if (ref.getJSONArray("issues").length() > 0)
                return r.put("success", false).put("executed", false)
                        .put("error", I18n.tr("server.um.x.pyRefsLeft", java.util.Map.of("n", String.valueOf(ref.getJSONArray("issues").length()))));

            // Repeated passes: at each round the ones removed are those that at THAT moment no
            // longer have anyone requiring them.
            JSONArray removed = new JSONArray(), failed = new JSONArray();
            java.util.List<String> remaining = new ArrayList<>(family);
            for (int round = 0; round < 6 && !remaining.isEmpty(); round++) {
                boolean something = false;
                for (String n : new ArrayList<>(remaining)) {
                    if (!UpdateManager.isValidName(n) || !UpdateManager.ok("pkg info -e \"$1\"", 15, n)) { remaining.remove(n); continue; }
                    String dependents = UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 60, n).trim();
                    if (!dependents.isEmpty()) continue;                      // still required: on the next round
                    boolean wasLocked = PackageLocks.locked(UpdateManager.sh("pkg lock -l 2>/dev/null"), n);
                    if (wasLocked) UpdateManager.ok("pkg unlock -y \"$1\"", 30, n);
                    if (UpdateManager.ok("pkg delete -y \"$1\"", 300, n)) { removed.put(n); something = true; }
                    else {
                        failed.put(n);
                        // If the removal does not succeed, the package stays: and then it must stay
                        // as it was, locked. Unlocking it and leaving it like that would be worse
                        // than not having tried, because the next update could touch it.
                        if (wasLocked) UpdateManager.ok("pkg lock -y \"$1\"", 30, n);
                    }
                    remaining.remove(n);
                }
                if (!something) break;
            }
            r.put("executed", true).put("removed", removed).put("failed", failed)
             .put("remain", new JSONArray(remaining));
            // Check: how many packages of the old family are still installed.
            long still = 0;
            for (String v : old)
                still += UpdateManager.sh("pkg query %n 2>/dev/null").lines().filter(x -> pythonFamily(x, v)).count();
            r.put("stillPresent", still);
            return r.put("success", true);
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("pythonLeftoversNow", e));
        }
    }

    /**
     * What {@code pkg delete -y nomi} without -f really removes: those packages and, in a chain,
     * whoever depends on them. Read with pkg query, which does not look at locks: pkg delete -n on a
     * locked package refuses, and here they are all locked.
     */
    static java.util.List<String> reverseClosure(java.util.List<String> names) {
        java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
        java.util.ArrayDeque<String> todo = new java.util.ArrayDeque<>();
        for (String n : names) if (UpdateManager.isValidName(n) && out.add(n)) todo.add(n);
        while (!todo.isEmpty()) {
            String n = todo.poll();
            for (String d : UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 60, n).split("\n")) {
                String t = d.trim();
                if (UpdateManager.isValidName(t) && out.add(t)) todo.add(t);
            }
        }
        return new ArrayList<>(out);
    }

    /** The exact plan of the Python move: remove 'removed', then install 'newOnes'. */
    private static JSONObject pythonPlan(java.util.List<String> removed, java.util.List<String> newOnes) {
        return SignedPlans.judged(PackagePlan.planRemoveThenInstall(removed, newOnes, UpdateManager.lockedNames(), GuidedUpdate::reasonNotToUnlock));
    }

    /**
     * @param approvedSignature the signature of the plan that whoever presses has read: the job recomputes the
     *                          plan and starts only if it is the same (see startGuidedUpdate)
     */
    public static JSONObject startPythonTransition(String approvedSignature) {
        if (!SignedPlans.validSignature(approvedSignature))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.plan.signatureMissing"));
        String id = "py-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "python");
        return UpdateManager.startOnTurn(id, j, I18n.tr("server.um.startPythonTransition.1"), "python-move",
                () -> runPythonTransition(j, approvedSignature));
    }

    private static void runPythonTransition(UpdateManager.Job job, String approvedSignature) {
        job.status = "running";
        final int TOT = 7;
        boolean installedNew = false;
        // The list written to disk by this run: empty until it is written.
        java.util.List<String> listOnDisk = new ArrayList<>();
        Map<String, Boolean> servicesBefore = UpdateManager.servicesState();
        InstallSideEffects.Watch sideEffects = new InstallSideEffects.Watch();
        SignedPlans.PlanOutcome outcome = null;
        try {
            job.advance(1, TOT);
            job.write(I18n.tr("server.um.runPythonTransition.1"));
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.1", java.util.Map.of("total", String.valueOf(TOT))));
            JSONObject pf = pythonPreflight();
            if (!pf.optBoolean("canProceed", false)) {
                job.status = "error";
                job.errorMessage = pf.optBoolean("already", false)
                        ? I18n.tr("server.um.runPythonTransition.2") : I18n.tr("server.um.runMigration84.3");
                JSONArray ck = pf.optJSONArray("checks");
                for (int i = 0; ck != null && i < ck.length(); i++) {
                    JSONObject c = ck.getJSONObject(i);
                    if (!"ok".equals(c.optString("level")))
                        job.write("  [" + c.optString("level").toUpperCase() + "] " + c.optString("label")
                                + ": " + c.optString("detail"));
                }
                job.write(I18n.tr("server.um.runMigration84.4"));
                return;
            }
            String old = pf.getString("old"), fresh = pf.getString("newVersion");
            java.util.List<String> leaf = UpdateManager.jsonArrayToList(pf.optJSONArray("leaf"));
            java.util.List<String> newOnes = UpdateManager.jsonArrayToList(pf.optJSONArray("newPackages"));
            java.util.List<String> services = UpdateManager.jsonArrayToList(pf.optJSONArray("services"));
            job.write("  py" + old + " -> py" + fresh);
            job.write("  " + String.join(", ", leaf));
            // The plan that was read is carried out, or nothing is: before the copies and before
            // stopping any service.
            JSONObject plan = pf.optJSONObject("plan");
            String mismatch = SignedPlans.approvedPlanMismatch(job, plan, pf.optString("signature", null), approvedSignature);
            if (mismatch != null) {
                job.status = "error";
                job.errorMessage = mismatch;
                return;
            }
            // The packages the plan installs are downloaded and the plan is computed again: until they
            // are in the cache pkg does not see the file conflicts (see fetchAndRecheck).
            java.util.List<String> downloads = SignedPlans.planDownloads(plan);
            if (!downloads.isEmpty()) {
                SignedPlans.Recheck grown = SignedPlans.fetchAndRecheck(job, "pkg fetch -y -U \"$@\" 2>&1", downloads, plan,
                        () -> pythonPlan(reverseClosure(leaf), newOnes));
                if (grown.stop() != null) throw org.daemoxcp.mail.util.ShownException.translated(grown.stop());
                plan = grown.plan();
            }
            // The inventory, the configuration and the addresses listening now, before stopping the
            // services: it is what the administrator left, and what the end is compared against.
            SignedPlans.PlanWatch watch = SignedPlans.PlanWatch.take(sideEffects);

            job.advance(2, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runPythonTransition.3", java.util.Map.of("total", String.valueOf(TOT))));
            String ts = UpdateManager.sh("date '+%Y%m%d-%H%M%S'", 15);
            if (!ts.matches("[0-9]{8}-[0-9]{6}")) throw new IllegalStateException("invalid date");
            String bk = "/var/db/daemoxcp-mail/python/" + ts;
            if (!UpdateManager.ok("mkdir -p \"$1\"", 30, bk)) throw new IllegalStateException("cannot create " + bk);
            UpdateManager.sh("pkg query '%n %v' > \"$1\"/packages-before.txt 2>/dev/null", 60, bk);
            for (String d : new String[]{"/usr/local/etc/fail2ban", "/usr/local/etc/letsencrypt"}) {
                if (!UpdateManager.ok("test -d \"$1\"", 10, d)) { job.write(I18n.tr("server.um.runPythonTransition.5", java.util.Map.of("d", String.valueOf(d)))); continue; }
                String name = d.substring(d.lastIndexOf('/') + 1);
                if (!UpdateManager.ok("tar -cf \"$1\"/\"$2\".tar -C \"$3\" . 2>/dev/null && fsync \"$1\"/\"$2\".tar", 300, bk, name, d))
                    throw new IllegalStateException("copy of " + d + " failed");
                long n = UpdateManager.number(UpdateManager.sh("tar -tf \"$1\"/\"$2\".tar 2>/dev/null | wc -l", 60, bk, name));
                if (n < 1) throw new IllegalStateException("the copy of " + d + " is empty");
                job.write("    " + d + " -> " + name + ".tar " + I18n.tr("server.um.x.entries", java.util.Map.of("n", String.valueOf(n))));
            }
            job.write("    " + I18n.tr("server.um.x.copiesIn", java.util.Map.of("dir", String.valueOf(bk))));

            job.advance(3, TOT);
            job.write("");
            job.write("[3/" + TOT + "] " + I18n.tr("server.um.x.stoppingSvcs"));
            if (services.isEmpty()) job.write("    " + I18n.tr("server.um.x.none"));
            for (String s : services) {
                boolean wasActive = UpdateManager.ok("service \"$1\" status", 20, s);
                if (wasActive) { UpdateManager.ok("service \"$1\" stop", 120, s); job.write(I18n.tr("server.um.runPythonTransition.6", java.util.Map.of("s", String.valueOf(s)))); }
                else job.write("    " + s + ": " + I18n.tr("server.um.x.wasStopped"));
            }

            job.advance(4, TOT);
            job.write("");
            job.write("[4/" + TOT + "] " + I18n.tr("server.um.x.pySwap", java.util.Map.of("old", String.valueOf(old), "newer", String.valueOf(fresh))));
            // The on-disk list BEFORE unlocking: the locks the plan removes (the old ones, which
            // must be locked again if they remain, and the dependencies) and the new ones, which
            // must be locked at the end. If the panel dies in the middle, the startup locks those
            // it finds installed. If the list cannot be written, nothing is touched.
            listOnDisk.addAll(SignedPlans.unlockForPlan(job, plan, newOnes));
            // The order matters: first remove, then install. That way no file has to be forced,
            // which is exactly the error that broke the MySQL client.
            StringBuilder catDel = new StringBuilder();
            int cd = UpdateManager.runLoggedWith(job, "pkg delete -y \"$@\" 2>&1", 900, catDel, null, leaf.toArray(String[]::new));
            StringBuilder catIns = new StringBuilder();
            int ci = -1;
            if (cd == 0) {
                // -U: the same catalog the plan was computed on.
                ci = UpdateManager.runLoggedWith(job, "pkg install -y -U \"$@\" 2>&1", 1800, catIns, null, newOnes.toArray(String[]::new));
                // 4 = EX_NEEDRESTART: pkg upgraded itself and stopped there.
                if (ci == 4) {
                    job.write(I18n.tr("server.um.runGuidedUpdate.10"));
                    ci = UpdateManager.runLoggedWith(job, "pkg install -y -U \"$@\" 2>&1", 1800, catIns, null, newOnes.toArray(String[]::new));
                }
            }
            // The comparison with the plan before deciding whether to stop: a pkg that ended badly is
            // exactly the case in which the machine may have been left halfway. The services restart
            // further down.
            outcome = SignedPlans.checkPlanOutcome(job, watch, plan, "Python transition", !services.isEmpty());
            if (cd != 0) throw new IllegalStateException("pkg delete exited with code " + cd);
            if (ci != 0) {
                job.write("");
                job.write(I18n.tr("server.um.runPythonTransition.7"));
                job.write(I18n.tr("server.um.x.toGoBack", java.util.Map.of("cmd", String.valueOf("pkg install -y " + String.join(" ", leaf)))));
                throw new IllegalStateException("pkg install exited with code " + ci);
            }
            if (outcome.mapsProblem() != null) throw org.daemoxcp.mail.util.ShownException.translated(outcome.mapsProblem());
            installedNew = true;
            for (String m : PkgMessages.messagesAskingForAction(catIns.toString()))
                job.write("    " + I18n.tr("server.um.x.pkgAsks", java.util.Map.of("m", String.valueOf(m.replace("\n", " | ")))));

            job.advance(5, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runPythonTransition.8", java.util.Map.of("total", String.valueOf(TOT))));
            String ar = UpdateManager.sh("pkg autoremove -n 2>&1", 180);
            JSONObject an = analyzeAutoremove(ar, "py" + old + "-");
            java.util.List<String> foreign = UpdateManager.jsonArrayToList(an.optJSONArray("foreign"));
            if (!an.optBoolean("readable", false)) {
                job.write(I18n.tr("server.um.runPythonTransition.9"));
                job.write(I18n.tr("server.um.runPythonTransition.10"));
                for (String l2 : ar.split("\n")) if (!l2.trim().isEmpty()) job.write("      " + l2);
            } else if (!foreign.isEmpty()) {
                job.write("    " + I18n.tr("server.um.x.skippedForeign", java.util.Map.of("list", String.valueOf(String.join(", ", foreign)))));
                job.write(I18n.tr("server.um.runPythonTransition.11", java.util.Map.of("old", String.valueOf(old))));
            } else if (an.optInt("howMany", 0) == 0) {
                job.write(I18n.tr("server.um.runPythonTransition.12"));
            } else {
                // The autoremove has its exact plan too: the list just read, all of it from
                // the old family. It is run and the inventory is compared with that list: one
                // extra package removed is a divergence, as in the signed plan.
                JSONObject autoremovePlan = PackagePlan.readPlan(ar);
                if (!autoremovePlan.optBoolean("measured")) {
                    job.write(I18n.tr("server.um.runPythonTransition.9"));
                    job.write(I18n.tr("server.um.runPythonTransition.10"));
                } else {
                    job.write("    " + I18n.tr("server.um.x.toRemove", java.util.Map.of("list", String.valueOf(String.join(", ", UpdateManager.jsonArrayToList(an.optJSONArray("removed")))))));
                    Map<String, String> beforeAutoremove = UpgradeOutcome.versionsOnly(PackagePlan.installed());
                    UpdateManager.runLogged(job, "pkg autoremove -y 2>&1", 900);
                    JSONArray outsideAutoremove = SignedPlans.compareWithInventory(job, beforeAutoremove, autoremovePlan,
                            "Python transition autoremove");
                    boolean autoremoveFollowed = true;
                    for (Object v : UpgradeOutcome.verifyOutcome(autoremovePlan))
                        if (!((JSONObject) v).getBoolean("ok")) autoremoveFollowed = false;
                    if (!outsideAutoremove.isEmpty() || !autoremoveFollowed)
                        outcome = new SignedPlans.PlanOutcome(merge(outcome.outsidePlan(), outsideAutoremove),
                                outcome.planNotFollowed() || !autoremoveFollowed, outcome.mapsProblem());
                }
            }

            job.advance(6, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runPythonTransition.13", java.util.Map.of("total", String.valueOf(TOT))));
            boolean servicesOk = true;
            for (String s : services) {
                UpdateManager.ok("service \"$1\" start", 120, s);
                boolean su = UpdateManager.ok("service \"$1\" status", 30, s);
                job.write("    " + s + ": " + (su ? I18n.tr("server.um.x.running") : I18n.tr("server.um.runPythonTransition.14")));
                if (!su) servicesOk = false;
            }
            if (services.isEmpty()) job.write("    " + I18n.tr("server.um.x.none"));

            job.advance(7, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runPythonTransition.15", java.util.Map.of("total", String.valueOf(TOT))));
            // That the package is installed does not say that the command starts: it is the lesson
            // of the MySQL client, where everything looked fine and postmap did not find the library.
            // I do not guess the name of the command from the name of the package: for py311-fail2ban
            // I would get it wrong (the commands are fail2ban-server and fail2ban-client, not
            // "fail2ban"). I ask pkg which executable files it really installed.
            boolean commandsOk = true;
            for (String n : newOnes) {
                if (!UpdateManager.isValidName(n)) continue;
                int tested = 0;
                for (String f : UpdateManager.sh("pkg query %Fp \"$1\" 2>/dev/null", 60, n).split("\n")) {
                    String t = f.trim();
                    if (!t.startsWith("/usr/local/bin/") && !t.startsWith("/usr/local/sbin/")) continue;
                    if (t.contains("test")) continue;   // no test suites launched by mistake
                    if (!UpdateManager.ok("test -x \"$1\"", 10, t)) continue;
                    if (++tested > 4) break;
                    String o = UpdateManager.sh("\"$1\" --version 2>&1", 120, t);
                    String ol = o.toLowerCase();
                    boolean good = !o.trim().isEmpty() && !ol.contains("not found") && !ol.contains("traceback")
                            && !ol.contains("importerror") && !ol.contains("modulenotfound")
                            && !ol.contains("no module named");
                    job.write("    " + t + " --version: "
                            + (good ? o.split("\n")[0].trim() : I18n.tr("server.um.x.failedArrow", java.util.Map.of("o", String.valueOf(o.trim())))));
                    if (!good) commandsOk = false;
                }
                if (tested == 0) job.write(I18n.tr("server.um.runPythonTransition.16", java.util.Map.of("n", String.valueOf(n))));
            }
            long left = UpdateManager.sh("pkg query %n 2>/dev/null").lines().filter(x -> x.startsWith("py" + old + "-")).count();
            job.write(I18n.tr("server.um.runPythonTransition.17", java.util.Map.of("old", String.valueOf(old), "left", String.valueOf(left))));

            job.write("");
            boolean fallen = UpdateManager.fallenServices(job, servicesBefore);
            sideEffects.checkListening(job);
            java.util.List<String> problems = SignedPlans.planProblems(outcome);
            problems.addAll(sideEffects.problems());
            if (!problems.isEmpty() || fallen) {
                job.status = "error";
                if (problems.isEmpty()) problems.add(I18n.tr("server.um.runGuidedUpdate.37"));
                problems.add(I18n.tr("server.um.runPythonTransition.20", java.util.Map.of("backup", String.valueOf(bk))));
                job.errorMessage = String.join(" ", problems);
            } else if (servicesOk && commandsOk) {
                job.status = "completed";
                job.write("");
                job.write(I18n.tr("server.um.runPythonTransition.18", java.util.Map.of("newer", String.valueOf(fresh))));
                job.write(I18n.tr("server.um.runPythonTransition.19", java.util.Map.of("backup", String.valueOf(bk))));
            } else {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runPythonTransition.20", java.util.Map.of("backup", String.valueOf(bk)));
            }
        } catch (Exception e) {
            job.status = "error";
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("PythonTransition", e);
            // The comparison with the plan and the scripts that wrote are stated here too: pkg stopped
            // halfway is exactly the case in which they matter.
            for (String p : sideEffects.problems()) job.errorMessage += " " + p;
            if (outcome != null && !outcome.outsidePlan().isEmpty()) job.errorMessage += " " + SignedPlans.divergenceMessage(outcome.outsidePlan());
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            // Every package on the list that is installed now gets locked: the newcomers and,
            // if the move stopped before removing them, the old ones.
            if (!listOnDisk.isEmpty()) {
                java.util.List<String> failed = SignedPlans.relockListed(job, listOnDisk);
                if (!failed.isEmpty() && "completed".equals(job.status)) {
                    job.status = "error";
                    job.errorMessage = I18n.tr("server.um.runGuidedUpdate.42");
                }
                if (!installedNew) {
                    java.util.List<String> stillThere = new ArrayList<>();
                    for (String n : listOnDisk) if (UpdateManager.ok("pkg info -e \"$1\"", 15, n) && n.startsWith("py")) stillThere.add(n);
                    if (!stillThere.isEmpty())
                        job.write(I18n.tr("server.um.x.unlockedNotReplaced", java.util.Map.of("list", String.join(", ", stillThere))));
                }
            }
            job.finish();
        }
    }

    /** Two lists of divergences in one. */
    private static JSONArray merge(JSONArray a, JSONArray b) {
        JSONArray out = new JSONArray();
        for (int i = 0; a != null && i < a.length(); i++) out.put(a.get(i));
        for (int i = 0; b != null && i < b.length(); i++) out.put(b.get(i));
        return out;
    }
}
