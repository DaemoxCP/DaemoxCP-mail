package org.daemoxcp.mail.system;

import java.util.ArrayList;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The packages that can be removed: those left without a library, those nothing uses (with what the panel's jar
 * says of each), and their removal.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class PackageRemoval {

    private PackageRemoval() {}


    /**
     * The places where the panel, the packages and the administrator leave things that get
     * run LATER: renewal scripts, cron, rc.d, periodic, configurations. The jar does not
     * contain them, so searching only in there is not enough.
     */
    private static final String[][] PLACES = {
        {"/etc",                    "server.um.removalCandidates.5"},
        {"/usr/local/etc",          "server.um.removalCandidates.6"},
        {"/var/cron/tabs",          "server.um.place.userCrontabs"},
        {"/var/db/daemoxcp-mail",       "server.um.removalCandidates.7"},
        {"/root",                   "server.um.place.root"},
        {"/usr/local/bin",          "server.um.removalCandidates.8"},
        {"/usr/local/sbin",         "server.um.removalCandidates.9"},
        {"/usr/local/www/roundcube","server.um.removalCandidates.10"},
    };

    /**
     * Packages that require a shared library that is NO longer on the disk.
     *
     * It is the hole that stopped the mail: after replacing mysql80-client with
     * mysql84-client, postfix-mysql and dovecot-mysql stayed built against
     * libmysqlclient.so.21 and no longer loaded. The preflight had verified that the
     * REPOSITORY provided them compatible with 8.4 - and that was true - but not that the
     * INSTALLED ones were. They are two different things and I had treated them as one.
     *
     * Here there is no guessing: pkg is asked which libraries each package requires (%B) and
     * we look at whether they really exist.
     */
    public static JSONObject packagesWithMissingLibraries() {
        JSONArray broken = new JSONArray();
        java.util.LinkedHashSet<String> missingLibraries = new java.util.LinkedHashSet<>();
        for (String line : UpdateManager.sh("pkg query '%n %B' 2>/dev/null", 120).split("\n")) {
            String t = line.trim();
            int sp = t.indexOf(' ');
            if (sp <= 0) continue;
            String name = t.substring(0, sp).trim();
            String lib = t.substring(sp + 1).trim();
            if (!UpdateManager.isValidName(name) || lib.isEmpty()) continue;
            if (!lib.matches("[A-Za-z0-9._+-]{1,128}")) continue;
            if (missingLibraries.contains(lib)) { broken.put(new JSONObject().put("name", name).put("lib", lib)); continue; }
            // A library is there if the linker can find it among those known to the system.
            if (!UpdateManager.ok("ldconfig -r 2>/dev/null | grep -q ' " + lib + "$' || " +
                    "find /lib /usr/lib /usr/local/lib -name '" + lib + "' -maxdepth 3 2>/dev/null | grep -q .", 30)) {
                missingLibraries.add(lib);
                broken.put(new JSONObject().put("name", name).put("lib", lib));
            }
        }
        return new JSONObject().put("success", true).put("packages", broken)
                .put("missingLibs", new JSONArray(new ArrayList<>(missingLibraries)));
    }

    /**
     * "openssl: no package requires it, it can be removed" was a conclusion too
     * confident for the way it was calculated. `pkg query %rn` says who DECLARES it in the
     * pkg registry; it does not say who is really opening it.
     *
     * The difference matters because there are TWO OpenSSLs on the disk: the base system one in
     * /usr/lib, which is not a package, does not appear in pkg and is not touched, and the port in
     * /usr/local/lib. If the two copies carry the same soname, no reading of the registry
     * can tell which of the two gets opened, because the two names are identical.
     *
     * So three distinct things are measured, and the third is the only one that decides:
     *   1. who declares the package                        -> pkg query %rn
     *   2. who requires its sonames                        -> pkg query %B  (ambiguous if the
     *      sonames of the port and those of base coincide)
     *   3. which LIVE processes have mapped a library in /usr/local/lib -> procstat -v
     *
     * procstat(1) shows "process virtual memory mappings, including [...] mapped object
     * information": it is what is open now, not what someone declared when
     * the package was built. However, it requires being the owner of the process
     * or root; if one is not, the list comes back empty and would look like "nobody uses it".
     * That is why the number of processes mapping any libssl/libcrypto is also counted: if
     * that total is zero on a mail server with TLS enabled, the measurement did not work
     * and that must be said, instead of passing silence off as an answer.
     */
    /**
     * The openssl case came up thanks to the owner's intuition, not because the panel
     * knew how to look for it: nobody declared the port, but a panel script installs it
     * and the panel runs its command. Asking intuition to repeat itself at
     * every removal is exactly the way to get it wrong the time nobody thinks of it.
     *
     * Here the question becomes a measurement, and it holds for ANY package: before removing it,
     * does the panel use it in its own scripts?
     *
     * No hand-written list is consulted, which would go stale at the first change:
     * the jar THAT IS RUNNING is read. The names of the commands the panel invokes are
     * string constants inside its classes, so the panel's classes are extracted from
     * the jar and searched for the names of the executables that the package installs.
     *
     * Two precautions, because a search can fail in ways that look like an answer:
     *  - the bytes read from the jar are counted: if they are zero, the read did not
     *    succeed and that must be said, instead of concluding "it does not use it";
     *  - very short names (tr, cut, ls) would appear everywhere by chance, so below
     *    four characters no decision is made and that is declared.
     */
    /**
     * Which packages are even CANDIDATES for removal: those installed
     * explicitly (not pulled in as a dependency) and that no other package
     * declares. They are the only ones on which it makes sense to ask the question, and
     * it is the list that the "does the panel use it?" check must go through before
     * removing anything.
     *
     * It is obtained with two reads instead of one query per package:
     * the list of the explicit ones, and the set of all the names that appear as a dependency
     * of something. The difference between the two is the answer.
     */
    public static JSONObject removalCandidates() {
        java.util.LinkedHashSet<String> explicit = new java.util.LinkedHashSet<>();
        for (String n : UpdateManager.sh("pkg query -e '%a = 0' '%n' 2>/dev/null", 60).split("\n"))
            if (UpdateManager.isValidName(n.trim())) explicit.add(n.trim());

        java.util.HashSet<String> required = new java.util.HashSet<>();
        for (String line : UpdateManager.sh("pkg query '%n %dn' 2>/dev/null", 120).split("\n")) {
            String t = line.trim();
            int sp = t.indexOf(' ');
            if (sp > 0) required.add(t.substring(sp + 1).trim());
        }

        String lock = UpdateManager.sh("pkg lock -l 2>/dev/null", 30);

        JSONArray outside = new JSONArray();
        int withRole = 0;
        for (String n : explicit) {
            if (required.contains(n)) continue;
            String role = UpdateManager.roleOf(n);
            if (role != null) withRole++;
            boolean essential = n.equals("pkg") || n.equals("pkg-devel");
            outside.put(new JSONObject().put("name", n)
                    .put("version", UpdateManager.sh("pkg query %v " + n + " 2>/dev/null", 20))
                    .put("isProtected", PackageLocks.locked(lock, n))
                    .put("role", role == null ? "" : role)
                    .put("essential", essential)
                    .put("warning", essential
                            ? I18n.tr("server.um.removalCandidates.1")
                            : (role == null ? "" : I18n.tr("server.um.removalCandidates.2"))));
        }
        return new JSONObject().put("success", true).put("candidates", outside)
                .put("explicitTotal", explicit.size()).put("withRole", withRole)
                .put("caution", I18n.tr("server.um.removalCandidates.3"))
                .put("explanation", I18n.tr("server.um.removalCandidates.4"));
    }

    /**
     * The in-depth analysis before removing a package. It comes from a precise request:
     * "I don't want scripts or anything else to stop working afterwards".
     *
     * The check on the jar answered only one question - does the panel invoke its commands? -
     * and that question is the least dangerous, because a command invoked by its bare name
     * falls back on its own to the other copy in the PATH. What really breaks is a reference
     * that CANNOT fall back:
     *
     *   - an absolute path inside the package (/usr/local/bin/openssl): the file disappears,
     *     and whoever names it fails;
     *   - a soname provided by the package (libssl.so.12): the library disappears, and
     *     whoever links to it no longer starts.
     *
     * So two lists are kept strictly apart: the references that BREAK and those that
     * HOLD. And the search covers three different places, because two out of three are enough
     * to be misled: inside the jar, among the installed packages (who declares those sonames),
     * and in the text files of the system, where the scripts that run later live.
     *
     * Every search declares how many text files it examined. A search that finds
     * nothing because it looked nowhere is indistinguishable, in the result, from
     * one that looked and found nothing: the count is what tells them apart.
     */
    public static JSONObject deepAnalysis(String pkgName) {
        if (!UpdateManager.isValidName(pkgName))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.deepAnalysis.1"));
        if (!UpdateManager.ok("pkg info -e " + pkgName, 20))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.deepAnalysis.2", java.util.Map.of("pkg", String.valueOf(pkgName))));

        JSONObject r = new JSONObject().put("success", true).put("pkgName", pkgName);

        // --- what the package puts on the disk: absolute paths and sonames ---
        String list = UpdateManager.sh("pkg query '%Fp' " + pkgName + " 2>/dev/null", 60);
        if (list.isBlank()) list = UpdateManager.sh("pkg info -l " + pkgName + " 2>/dev/null", 60);
        java.util.LinkedHashSet<String> paths = new java.util.LinkedHashSet<>();
        java.util.LinkedHashSet<String> bases = new java.util.LinkedHashSet<>();
        for (String line : list.split("\n")) {
            String f = line.trim();
            if (!f.matches("(/usr)?(/local)?/(s?bin|libexec)(/[A-Za-z0-9._+-]{1,64}){1,2}")) continue;
            paths.add(f);
            bases.add(f.substring(f.lastIndexOf('/') + 1));
        }
        java.util.LinkedHashSet<String> soname = new java.util.LinkedHashSet<>();
        for (String l : UpdateManager.sh("pkg query %b " + pkgName + " 2>/dev/null", 30).split("\n"))
            if (l.trim().matches("[A-Za-z0-9._+-]{1,128}")) soname.add(l.trim());
        r.put("paths", new JSONArray(new ArrayList<>(paths)))
         .put("soname", new JSONArray(new ArrayList<>(soname)));

        // The reasons why a removal breaks something: absolute path, or soname.
        java.util.LinkedHashSet<String> breakOnes = new java.util.LinkedHashSet<>(paths);
        breakOnes.addAll(soname);
        for (String sn : soname) { breakOnes.add("/usr/local/lib/" + sn); }
        r.put("searched", new JSONArray(new ArrayList<>(breakOnes)));

        // --- 1. which of the installed packages declare those sonames ---
        JSONArray declareSoname = new JSONArray();
        if (!soname.isEmpty()) {
            for (String line : UpdateManager.sh("pkg query '%n %B' 2>/dev/null", 120).split("\n")) {
                String t = line.trim();
                int sp = t.indexOf(' ');
                if (sp <= 0) continue;
                String n = t.substring(0, sp).trim(), lib = t.substring(sp + 1).trim();
                if (!n.equals(pkgName) && soname.contains(lib))
                    declareSoname.put(new JSONObject().put("pkgName", n).put("library", lib));
            }
        }
        r.put("declareSoname", declareSoname);

        // --- 2. the running jar: absolute paths and sonames, not just the bare names ---
        String jar = JavaUpdate.jarPath();
        JSONArray inJar = new JSONArray();
        long jarBytes = 0;
        int blockingJars = 0;
        String myFile = UpdateManager.class.getSimpleName();
        if (jar != null && !jar.isBlank() && UpdateManager.ok("test -r " + jar, 15)) {
            String n = UpdateManager.sh("tar -xOf " + jar + " 'org/daemoxcp/mail/*' 2>/dev/null | wc -c", 120)
                    .trim().replaceAll("[^0-9]", "");
            if (!n.isEmpty()) jarBytes = Long.parseLong(n);
            if (jarBytes > 0) {
                StringBuilder pat = new StringBuilder();
                for (String x : breakOnes) pat.append(" -e '").append(x).append("'");
                // Extraction into a temporary folder: only that way can grep tell WHICH class.
                String output = UpdateManager.sh("d=$(mktemp -d) && tar -xf " + jar + " -C \"$d\" 'org/daemoxcp/mail/*' "
                        + "2>/dev/null; grep -rlaF" + pat + " \"$d\" 2>/dev/null "
                        + "| sed \"s|^$d/||\"; rm -rf \"$d\"", 240);
                for (String line : output.split("\n")) {
                    String f = line.trim();
                    if (f.isEmpty() || !f.endsWith(".class")) continue;
                    String className = f.substring(f.lastIndexOf('/') + 1).replace(".class", "");
                    boolean mine = className.equals(myFile) || className.startsWith(myFile + "$");
                    if (!mine) blockingJars++;
                    inJar.put(new JSONObject().put("className", className).put("file", f)
                            .put("selfReference", mine));
                }
            }
        }
        r.put("jar", jar == null ? "" : jar).put("jarBytes", jarBytes)
         .put("jarRead", jarBytes > 0).put("inJar", inJar).put("blockingJars", blockingJars)
         .put("checkClass", myFile);

        // --- 3. the text files of the system: where the scripts that run later live ---
        JSONArray places = new JSONArray();
        int totalBreak = 0, totalHold = 0;
        StringBuilder patternsBreak = new StringBuilder();
        for (String x : breakOnes) patternsBreak.append(" -e '").append(x).append("'");
        StringBuilder patternsHold = new StringBuilder();
        for (String b : bases) if (b.length() >= 4) patternsHold.append(" -e '").append(b).append("'");

        for (String[] L : PLACES) {
            if (!UpdateManager.ok("test -d " + L[0], 15)) continue;
            JSONObject u = new JSONObject().put("where", L[0]).put("whatItContains", I18n.tr(L[1]));
            // How many text files exist here: it is the proof that the search looked.
            String cnt = UpdateManager.sh("grep -rIl '' " + L[0] + " 2>/dev/null | wc -l", 180).trim().replaceAll("[^0-9]", "");
            int reviewed = cnt.isEmpty() ? 0 : Integer.parseInt(cnt);
            u.put("filesReviewed", reviewed);

            JSONArray breaks = new JSONArray();
            if (patternsBreak.length() > 0) {
                for (String line : UpdateManager.sh("grep -rInIF" + patternsBreak + " " + L[0]
                        + " 2>/dev/null | head -40", 240).split("\n")) {
                    if (line.isBlank()) continue;
                    breaks.put(line.length() > 300 ? line.substring(0, 300) + "..." : line);
                }
            }
            int hold = 0;
            if (patternsHold.length() > 0) {
                String q = UpdateManager.sh("grep -rIwoF" + patternsHold + " " + L[0] + " 2>/dev/null | wc -l", 240)
                        .trim().replaceAll("[^0-9]", "");
                if (!q.isEmpty()) hold = Integer.parseInt(q);
            }
            u.put("breakOnes", breaks).put("hold", hold);
            totalBreak += breaks.length();
            totalHold += hold;
            places.put(u);
        }
        r.put("places", places).put("totalBreak", totalBreak).put("totalHold", totalHold);

        // --- the verdict ---
        // The reference in the class that RUNS this check does not block: it is
        // the analysis naming what it must inspect, not a use that would break.
        boolean blocking = totalBreak > 0 || blockingJars > 0 || declareSoname.length() > 0;
        r.put("blocking", blocking);
        r.put("verdict", blocking ? "REFS_WOULD_BREAK" : "NO_REF_BREAKS");
        int auto = inJar.length() - blockingJars;
        r.put("explanation", blocking
                ? I18n.tr("server.um.deepAnalysis.5", java.util.Map.of("pkg", String.valueOf(pkgName)))
                : I18n.tr("server.um.x.deepClean", java.util.Map.of("pkg", String.valueOf(pkgName), "n", String.valueOf(totalHold)))
                  + (auto > 0
                     ? " " + (auto == 1
                        ? I18n.tr("server.um.x.deepSelf.one", java.util.Map.of("file", String.valueOf(myFile)))
                        : I18n.tr("server.um.x.deepSelf.other", java.util.Map.of("n", String.valueOf(auto), "file", String.valueOf(myFile))))
                     : ""));
        r.put("caveat", I18n.tr("server.um.deepAnalysis.6"));
        return r;
    }

    /**
     * The jar's verdict lets the removal go ahead: the panel does not use its commands (even if it is a
     * library: who requires it is told by pkg query %rn, checked before, and the files on the disk are looked
     * at by deepAnalysis, after), or it names them but they are not this package's. On 2026-10-25 the verdicts
     * switched to English, and the Italian prefix of the library verdict had stayed here: the removal of an
     * unused library was refused. Pure function.
     */
    static boolean removableByJarVerdict(String v) {
        return "PANEL_DOES_NOT_USE".equals(v) || "NAMES_NOT_THEIRS".equals(v) || "LIBRARY_ONLY".equals(v);
    }

    /**
     * The removal of a package, done by the panel and not dictated as a command to run over SSH.
     *
     * It is not a button that runs "pkg delete": it is the check that decides whether to run it.
     * It refuses on its own in the cases where the removal would do damage, and in those where it
     * could not establish that it would not - which is the same thing. Then it verifies the outcome
     * by looking at the system, not at pkg's exit code: the package is really gone,
     * no other package has been left without a library, the services are still up.
     *
     * It waits for the package turn (see PackageQueue).
     */
    public static JSONObject removePackage(String name) {
        String id = "remove-" + System.nanoTime();
        String refusal = PackageQueue.take(id, I18n.tr("server.um.removePackage.1", java.util.Map.of("name", String.valueOf(name))));
        if (refusal != null) return new JSONObject().put("success", false).put("error", refusal);
        StringBuilder wayBack = new StringBuilder();
        PackageWayBack.Prepared wb;
        try { wb = PackageWayBack.before(l -> wayBack.append(l).append('\n'), "remove-" + name); }
        catch (IllegalStateException e) {
            PackageQueue.release(id);
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("removePackage", e));
        }
        JSONObject r = null;
        try { return r = removePackageNow(name); }
        finally {
            PackageWayBack.after(l -> wayBack.append(l).append('\n'), wb);
            if (r != null) r.put("log", wayBack + r.optString("log", ""));
            PackageLocks.refreshLockTrace();
            PackageQueue.release(id);
        }
    }

    private static JSONObject removePackageNow(String name) {
        if (!UpdateManager.isValidName(name))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.deepAnalysis.1"));
        StringBuilder log = new StringBuilder();
        JSONObject r = new JSONObject().put("pkgName", name);

        if (!UpdateManager.ok("pkg info -e " + name, 20)) {
            log.append(I18n.tr("server.um.x.rmNotInstalled", java.util.Map.of("name", String.valueOf(name)))).append("\n")
               .append(I18n.tr("server.um.x.rmChecksAnyway")).append("\n");
            JSONObject lib0 = packagesWithMissingLibraries();
            JSONArray broken0 = lib0.optJSONArray("packages");
            boolean fault0 = broken0 != null && broken0.length() > 0;
            r.put("missingLibraries", lib0).put("services", UpdatesReport.servicesJson())
             .put("removed", true).put("alreadyAbsent", true).put("fault", fault0)
             .put("after", UpdatesReport.countLines(UpdateManager.sh("pkg query %n 2>/dev/null", 60)));
            log.append("--- ").append(I18n.tr("server.um.x.check")).append(" ---\n")
               .append(fault0 ? I18n.tr("server.um.removePackageNow.1", java.util.Map.of("length", String.valueOf(broken0.length())))
                               : I18n.tr("server.um.removePackageNow.2")).append("\n");
            return r.put("success", true).put("log", log.toString())
                    .put("note", fault0
                            ? I18n.tr("server.um.removePackageNow.3", java.util.Map.of("name", String.valueOf(name), "name2", String.valueOf(name)))
                            : I18n.tr("server.um.removePackageNow.4", java.util.Map.of("name", String.valueOf(name))));
        }

        // --- who declares it: if anyone does, it is not touched ---
        String declare = UpdateManager.sh("pkg query %rn " + name + " 2>/dev/null", 30).trim();
        if (!declare.isEmpty())
            return new JSONObject().put("success", false)
                    .put("error", I18n.tr("server.um.x.rmDeclaredDep", java.util.Map.of("list", String.valueOf(declare.replace("\n", ", ")))));

        // --- and the panel? the same measurement as the tab, redone now ---
        JSONObject use = PanelUsage.panelUsage(name);
        r.put("use", use);
        String v = use.optString("verdict", "");
        if (!removableByJarVerdict(v))
            return new JSONObject().put("success", false).put("use", use)
                    .put("error", I18n.tr("server.um.x.rmJarSays", java.util.Map.of("v", String.valueOf(v))) + " "
                            + use.optString("explanation", ""));

        // --- and the references on the disk? the jar is only one of the three places ---
        JSONObject deepResult = deepAnalysis(name);
        r.put("deep", deepResult);
        if (deepResult.optBoolean("blocking"))
            return new JSONObject().put("success", false).put("deep", deepResult)
                    .put("error", I18n.tr("server.um.removePackageNow.5", java.util.Map.of("name", String.valueOf(name))));

        // --- snapshot before, to be able to compare after ---
        int before = UpdatesReport.countLines(UpdateManager.sh("pkg query %n 2>/dev/null", 60));
        log.append(I18n.tr("server.um.x.pkgsBefore", java.util.Map.of("n", String.valueOf(before)))).append("\n");

        boolean isProtected = PackageLocks.locked(UpdateManager.sh("pkg lock -l 2>/dev/null", 30), name);
        log.append(isProtected ? I18n.tr("server.um.x.protBeforeYes") : I18n.tr("server.um.x.protBeforeNo")).append("\n");
        if (isProtected) {
            log.append("--- ").append(I18n.tr("server.um.x.unlockSection")).append(" ---\n")
               .append(UpdateManager.sh("pkg unlock -y " + name + " 2>&1", 60)).append("\n");
            if (PackageLocks.locked(UpdateManager.sh("pkg lock -l 2>/dev/null", 30), name)) {
                log.append(I18n.tr("server.um.x.stillProtected")).append("\n");
                return r.put("success", false).put("log", log.toString())
                        .put("error", I18n.tr("server.um.removePackageNow.6", java.util.Map.of("name", String.valueOf(name))));
            }
            log.append(I18n.tr("server.um.x.protRemoved")).append("\n");
        }

        String deleteOutput = UpdateManager.sh("pkg delete -y " + name + " 2>&1", 180);
        log.append("--- ").append(I18n.tr("server.um.x.removalSection")).append(" ---\n").append(deleteOutput).append("\n");

        // The outcome is told by the system, not by the exit code.
        boolean via = !UpdateManager.ok("pkg info -e " + name, 20);
        int after = UpdatesReport.countLines(UpdateManager.sh("pkg query %n 2>/dev/null", 60));
        log.append(I18n.tr("server.um.x.pkgsAfter", java.util.Map.of("n", String.valueOf(after)))).append("\n");
        r.put("before", before).put("after", after).put("removed", via);

        if (!via) {
            if (isProtected) log.append("--- ").append(I18n.tr("server.um.x.relockSection")).append(" ---\n").append(UpdateManager.sh("pkg lock -y " + name + " 2>&1", 60));
            // pkg states the reason in its output: report it instead of leaving
            // the user to read the log to understand why.
            String why = deleteOutput.contains("locked")
                    ? I18n.tr("server.um.removePackageNow.7")
                    : (deleteOutput.contains("vital") ? I18n.tr("server.um.x.markedVital") : "");
            return r.put("success", false).put("log", log.toString())
                    .put("error", I18n.tr("server.um.x.stillInstalled")
                            + why + (isProtected ? ". " + I18n.tr("server.um.x.reprotectedAsBefore") : "."));
        }

        // --- the check that matters: has anything been left without a library? ---
        JSONObject lib = packagesWithMissingLibraries();
        JSONArray broken = lib.optJSONArray("packages");
        r.put("missingLibraries", lib);
        r.put("services", UpdatesReport.servicesJson());

        boolean fault = broken != null && broken.length() > 0;
        log.append("--- ").append(I18n.tr("server.um.x.check")).append(" ---\n")
           .append(fault ? I18n.tr("server.um.removePackageNow.1", java.util.Map.of("length", String.valueOf(broken.length())))
                          : I18n.tr("server.um.removePackageNow.2")).append("\n");
        return r.put("success", true).put("log", log.toString()).put("fault", fault)
                .put("note", fault
                        ? I18n.tr("server.um.removePackageNow.8", java.util.Map.of("name", String.valueOf(name), "name2", String.valueOf(name)))
                        : I18n.tr("server.um.removePackageNow.9"));
    }
}
