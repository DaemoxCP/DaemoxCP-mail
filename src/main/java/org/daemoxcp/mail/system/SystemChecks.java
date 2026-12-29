package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The system as the Updates page sees it: the release and its support, a summary, the checks after an update and
 * the report of the defaults.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class SystemChecks {

    private SystemChecks() {}


    /**
     * State of the base operating system: version, patch level, restart needed,
     * end of support, updates already downloaded.
     *
     * The packages are one half of the server; the other is the system underneath, which pkg does not
     * touch and which none of the tabs looked at until now. All read-only: "freebsd-update fetch"
     * DOWNLOADS, so it lives in a separate, declared action, not in here.
     */
    public static JSONObject operatingSystem() {
        JSONObject r = new JSONObject();
        try {
            String kernel = UpdateManager.sh("freebsd-version -k 2>/dev/null", 20).trim();     // installed kernel
            String running = UpdateManager.sh("freebsd-version -r 2>/dev/null", 20).trim();     // running kernel
            String userland = UpdateManager.sh("freebsd-version -u 2>/dev/null", 20).trim();   // userland
            String uname = UpdateManager.sh("uname -r 2>/dev/null", 20).trim();
            String arch = UpdateManager.sh("uname -mi 2>/dev/null", 20).trim();
            r.put("installedKernel", kernel).put("runningKernel", running)
             .put("userland", userland).put("uname", uname).put("arch", arch);

            // The Handbook: if freebsd-version -k and uname -r differ, the installed kernel
            // is not the running one - that is, a restart is missing.
            boolean restart = !kernel.isEmpty() && !uname.isEmpty() && !kernel.equals(uname);
            r.put("restartNeeded", restart);

            // End of support: the X.Y part of the userland is looked for in FreeBSD's own list (FreebsdSupport).
            Matcher m = Pattern.compile("^([0-9]+\\.[0-9]+)").matcher(userland);
            String series = m.find() ? m.group(1) : "";
            FreebsdSupport.Release known = FreebsdSupport.of(series);
            String eol = known == null ? "" : known.end().toString();
            String eolNotes = known == null ? "" : I18n.tr("server.freebsdSupport.released", java.util.Map.of("date", known.releasedShown()));
            // "I do not know this series" is a piece of information, and it must be said.
            //
            // Before, if the series was not in the table, eol stayed empty and the tab showed
            // nothing: a silence that reads as "nothing to report". But the case in which the
            // series is missing is exactly the one in which the system is NEWER than the snapshot,
            // that is the one in which the table should be reread. The defect hid exactly
            // where it wanted to be noticed.
            r.put("series", series).put("endOfSupport", eol).put("supportNotes", eolNotes)
             .put("knownSeries", !eol.isEmpty())
             .put("supportSourceRead", FreebsdSupport.readOn())
             .put("supportSource", FreebsdSupport.sourceShown());

            boolean release = userland.contains("-RELEASE");
            r.put("updatableWithFreebsdUpdate", release);
            if (!release) {
                r.put("updatesNote", I18n.tr("server.um.operatingSystem.1", java.util.Map.of("userland", String.valueOf(userland))));
            } else {
                // updatesready does NOT download: it only says whether something is already ready to install.
                String ready = UpdateManager.sh("freebsd-update updatesready 2>&1", 60).trim();
                r.put("alreadyReady", ready);
                // Left halfway: no new patch arrives until it is finished ("Update everything" does it).
                FreebsdHalfway.Left left = FreebsdHalfway.left(kernel, uname);
                boolean halfway = left != FreebsdHalfway.Left.NOTHING;
                boolean readyExist = halfway || !ready.toLowerCase().contains("no updates are available");
                r.put("readyExist", readyExist).put("halfway", halfway).put("beforeRestart", left.beforeRestart());
                // What they would bring, if installed: the version (from the tag file) and whether the kernel
                // is included, that is whether a restart will be needed afterwards (finding 185).
                if (readyExist && !halfway) {
                    r.put("readyTarget", OsPatch.target(UpdateManager.sh("cat /var/db/freebsd-update/tag 2>/dev/null", 10)));
                    r.put("readyKernel", OsPatchSteps.kernelInside());
                }
            }
            return r.put("success", true);
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("operatingSystem", e));
        }
    }

    /**
     * The summary for the Home page: versions, restart needed, how many updates, how many
     * vulnerabilities. FAST - and speed here is a requirement, not a whim.
     *
     * updatesStatus() answers the same questions but runs "pkg update" and "pkg upgrade -n":
     * up to five minutes, with the network in the middle. In a page that is opened all the time it
     * would be a Home page that keeps spinning. Here the catalog ALREADY downloaded and the vulnerability
     * database ALREADY present are read: no network request.
     *
     * The price of that choice is that the numbers can be old, and that must be said instead of
     * hidden: the AGE of the catalog and of the database is reported too. A precise count
     * derived from three-week-old data is a number that looks like a measurement and is not one -
     * for the real simulation there is still the Updates page, which does it on purpose.
     */
    public static JSONObject systemSummary() {
        JSONObject r = new JSONObject();
        try {
            r.put("os", operatingSystem());

            // How many packages differ from the local catalog, BROKEN DOWN BY REASON.
            //
            // "pkg version -L=" shows everything that is not "=" , and the manual (pkg-version(8))
            // lists four different cases: "<" installed is older, ">" installed is newer
            // than the catalog, "?" not present in the catalog, "!" comparison failed.
            // Only the first means "there is an update".
            //
            // Counting them all together and calling them "newer version available" gave a
            // number that matched nothing: here it said 5 while "pkg upgrade -n"
            // answered "Your packages are up to date", that is zero. A number that no
            // other screen confirms casts doubt on all the others.
            String list = UpdateManager.sh("pkg version -U -vRL= 2>/dev/null", 60);
            int toUpdate = 0, mostRecent = 0, outsideCatalog = 0, notComparable = 0;
            for (String line : list.split("\n")) {
                String t = line.trim();
                if (t.isEmpty()) continue;
                String[] fields = t.split("\\s+");
                String state = fields.length > 1 ? fields[1] : "";
                switch (state) {
                    case "<" -> toUpdate++;
                    case ">" -> mostRecent++;
                    case "?" -> outsideCatalog++;
                    case "!" -> notComparable++;
                    default -> { }
                }
            }
            r.put("toUpdate", toUpdate)
             .put("newerThanCatalog", mostRecent)
             .put("outsideCatalog", outsideCatalog)
             .put("notComparable", notComparable);

            // The age of the catalog: without it, the number above looks more precise than it is.
            // It is the publication date on the server (see PkgCatalog).
            JSONObject cat = PkgCatalog.read();
            r.put("catalogDays", cat.optLong("days", -1)).put("catalogDate", cat.optString("data"))
             .put("catalogNote", cat.optString("note"));

            // Vulnerabilities from the local database: "pkg audit" without -F does not download.
            // Without a list there is no number: not there (the page says so), never 0.
            VulnerabilityList.Audit looked = VulnerabilityList.audit(null);
            if (looked.read()) {
                Matcher found = Pattern.compile("(?m)^\\S+ is vulnerable:").matcher(looked.text());
                int vuln = 0;
                while (found.find()) vuln++;
                r.put("vulnerable", vuln);
            }
            r.put("vulnDbHours", UpdateManager.hoursSince("/var/db/pkg/vuln.xml"));

            return r.put("success", true);
        } catch (Exception e) {
            return r.put("success", false).put("error", ErrorText.forPage("systemSummary", e));
        }
    }

    /**
     * Verification after the release jump, comparing with what had been noted down BEFORE.
     *
     * "The system switched on" is not a verification: a service may not have restarted and
     * nobody notice it until someone tries to send a mail. Here the comparison is with
     * the inventory taken during the preparation - version, packages, services - because a
     * comparison needs two terms, and the first must be taken when things were working.
     */
    public static JSONObject verifyAfterUpdate() {
        JSONObject r = new JSONObject();
        JSONArray checks = new JSONArray();
        try {
            String dir = UpdateManager.sh("ls -1dt /var/db/daemoxcp-mail/system/*/ 2>/dev/null | head -1", 30).trim();
            if (dir.isEmpty())
                return r.put("success", false)
                        .put("error", I18n.tr("server.um.verifyAfterUpdate.1"));
            r.put("inventory", dir);

            JSONObject os = operatingSystem();
            String before = VersionJump.inventoryRead(dir, "version.txt").replace('\n', ' ').trim();
            UpdateManager.addCheck(checks, "ver", I18n.tr("server.um.x.version"), "ok",
                    I18n.tr("server.um.x.versionBeforeNow", java.util.Map.of("before", String.valueOf(before), "k", String.valueOf(os.optString("installedKernel")), "l", String.valueOf(os.optString("userland")))));
            if (os.optBoolean("restartNeeded")) {
                UpdateManager.addCheck(checks, "restart", I18n.tr("server.um.x.restartTitle"), "wait",
                        I18n.tr("server.um.x.restartMissing", java.util.Map.of("k", String.valueOf(os.optString("installedKernel")), "u", String.valueOf(os.optString("uname")))));
            } else {
                UpdateManager.addCheck(checks, "restart", I18n.tr("server.um.x.restartTitle"), "ok",
                        I18n.tr("server.um.verifyAfterUpdate.2"));
            }

            // Services: those that were active before must be active now.
            java.util.List<String> off = new ArrayList<>(), absent = new ArrayList<>();
            int checked = 0;
            // A copy made before 2026-10-24 has the file and the state with the earlier names.
            for (String line : VersionJump.inventoryRead(dir, "services.txt").trim().split("\n")) {
                String[] c = line.trim().split("\\s+");
                if (c.length != 2 || !"active".equals(LegacyNames.current("inventoryServiceStates", c[1]))) continue;
                checked++;
                if (!UpdateManager.ok("test -f /usr/local/etc/rc.d/\"$1\" -o -f /etc/rc.d/\"$1\"", 10, c[0])) { absent.add(c[0]); continue; }
                if (!UpdateManager.ok("service \"$1\" status", 20, c[0])) off.add(c[0]);
            }
            UpdateManager.addCheck(checks, "services", I18n.tr("server.um.verifyAfterUpdate.3"),
                    (off.isEmpty() && absent.isEmpty()) ? "ok" : "block",
                    (off.isEmpty() && absent.isEmpty())
                    ? I18n.tr("server.um.verifyAfterUpdate.4", java.util.Map.of("checked", String.valueOf(checked)))
                    : I18n.tr("server.um.x.svcMissing", java.util.Map.of("n", String.valueOf(checked))) + " "
                      + (off.isEmpty() ? "" : I18n.tr("server.um.x.svcOff", java.util.Map.of("list", String.valueOf(String.join(", ", off)))) + "  ")
                      + (absent.isEmpty() ? "" : I18n.tr("server.um.x.svcGone", java.util.Map.of("list", String.valueOf(String.join(", ", absent))))));

            // Packages: none must have disappeared.
            java.util.Map<String, String> now = new java.util.HashMap<>();
            for (String line : UpdateManager.sh("pkg query '%n %v' 2>/dev/null", 120).split("\n")) {
                String[] c = line.trim().split("\\s+");
                if (c.length == 2) now.put(c[0], c[1]);
            }
            java.util.List<String> missing = new ArrayList<>(), different = new ArrayList<>();
            int totalBefore = 0;
            // A copy made before 2026-10-29 has the file with the earlier name.
            for (String line : VersionJump.inventoryRead(dir, "packages.txt").trim().split("\n")) {
                String[] c = line.trim().split("\\s+");
                if (c.length != 2) continue;
                totalBefore++;
                String v = now.get(c[0]);
                if (v == null) missing.add(c[0]);
                else if (!v.equals(c[1])) different.add(c[0] + " " + c[1] + " -> " + v);
            }
            UpdateManager.addCheck(checks, "pkg", I18n.tr("server.um.x.packages"), missing.isEmpty() ? "ok" : "block",
                    missing.isEmpty()
                    ? I18n.tr("server.um.x.pkgsNoneGone", java.util.Map.of("before", String.valueOf(totalBefore), "now", String.valueOf(now.size())))
                      + (different.isEmpty() ? "" : ". " + I18n.tr("server.um.x.pkgsChanged", java.util.Map.of("list", String.valueOf(String.join(", ", different)))))
                    : I18n.tr("server.um.x.pkgsGone", java.util.Map.of("n", String.valueOf(missing.size()), "list", String.valueOf(String.join(", ", missing)))));

            // Locks: after an operation of this scale they must be confirmed again.
            JSONObject st = PackageOverview.packagesStatus();
            int inst = st.optInt("installedCount"), lock = st.optInt("lockedCount");
            UpdateManager.addCheck(checks, "lock", I18n.tr("server.um.packagePreflight.25"), inst == lock ? "ok" : "wait",
                    I18n.tr("server.um.x.lockOfInst", java.util.Map.of("lock", String.valueOf(lock), "inst", String.valueOf(inst)))
                    + (inst == lock ? "" : ": " + I18n.tr("server.um.x.someUnlocked")));

            // The boot environments: the old one must be kept until you are sure.
            JSONObject be = BootEnvironments.bootEnvironments();
            if (be.optBoolean("success")) {
                r.put("environments", be);
                JSONArray el = be.getJSONArray("environments");
                int free = 0;
                for (int i = 0; i < el.length(); i++) if (el.getJSONObject(i).getBoolean("deletable")) free++;
                UpdateManager.addCheck(checks, "be", I18n.tr("server.um.verifyAfterUpdate.5"), "ok",
                        I18n.tr("server.um.verifyAfterUpdate.6", java.util.Map.of("length", String.valueOf(el.length()), "free", String.valueOf(free))));
            }

            boolean fault = false;
            for (int i = 0; i < checks.length(); i++)
                if ("block".equals(checks.getJSONObject(i).getString("level"))) fault = true;
            return r.put("success", true).put("checks", checks).put("allGood", !fault);
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("verifyAfterUpdate", e));
        }
    }

    /**
     * A single report, in text, to copy and paste.
     *
     * The data is all already there, but scattered across six tabs: when it has to be sent to someone
     * one ends up copying pieces by hand, and the pieces that get forgotten are always the ones that
     * were needed. Here they are together, in the order in which one would ask for them.
     *
     * Two deliberate choices:
     *  - the installed versions and the repository ones are read with only TWO queries
     *    (pkg query and pkg rquery -U on everything) and joined here: querying pkg 41 times for 41
     *    packages would take minutes for the same information.
     *  - NOTHING secret goes in: names, versions, states and warnings. No configuration
     *    file, no password, no key. A report made to be
     *    pasted must be pasteable without rereading it line by line.
     */
    public static JSONObject systemReport() {
        StringBuilder t = new StringBuilder();
        try {
            CatalogRefresh.refresh(CatalogRefresh.PAGE_WAIT_SECONDS);
            t.append("=== ").append(I18n.tr("server.um.x.repTitle")).append(" ===\n");
            t.append("data: ").append(UpdateManager.sh("date '+%Y-%m-%d %H:%M:%S %Z'", 15)).append('\n');
            t.append("host: ").append(UpdateManager.sh("hostname", 15)).append('\n');
            t.append("FreeBSD: ").append(UpdateManager.sh("freebsd-version -kru 2>/dev/null | tr '\n' ' '", 20)).append('\n');
            t.append("ABI pkg: ").append(UpdateManager.sh("pkg config abi 2>/dev/null", 20)).append('\n');

            JSONObject branch = BranchChange.branchRepositories();
            JSONObject os = operatingSystem();
            t.append("\n--- ").append(I18n.tr("server.um.x.repOs")).append(" ---\n");
            t.append(I18n.tr("server.um.x.repKernel", java.util.Map.of("k", String.valueOf(os.optString("installedKernel")), "u", String.valueOf(os.optString("uname"))))).append('\n');
            t.append(I18n.tr("server.um.x.repUserland", java.util.Map.of("u", String.valueOf(os.optString("userland")), "a", String.valueOf(os.optString("arch"))))).append('\n');
            if (os.optBoolean("restartNeeded"))
                t.append(I18n.tr("server.um.x.repRestartNeeded")).append('\n');
            if (!os.optString("endOfSupport").isEmpty())
                t.append(I18n.tr("server.um.x.repEol", java.util.Map.of("series", String.valueOf(os.optString("series")), "end", FreebsdSupport.shown(os.optString("endOfSupport")), "note", String.valueOf(os.optString("supportNotes"))))).append('\n');
            else
                t.append(I18n.tr("server.um.x.repEolUnknown")).append('\n');
            t.append(I18n.tr("server.um.x.repSource", java.util.Map.of("f", String.valueOf(os.optString("supportSource"))))).append('\n');
            if (os.has("alreadyReady"))
                t.append(I18n.tr("server.um.x.repFetched", java.util.Map.of("v", String.valueOf(os.optString("alreadyReady"))))).append('\n');
            if (os.has("updatesNote"))
                t.append(os.optString("updatesNote")).append('\n');

            t.append("\n--- ").append(I18n.tr("server.um.x.repBranch")).append(" ---\n");
            t.append(branch.optString("branch")).append("   ").append(branch.optString("url")).append('\n');
            t.append(branch.optString("explanation")).append('\n');

            t.append("\n--- ").append(I18n.tr("server.um.x.repDefaults")).append(" ---\n");
            JSONArray lines = defaultsConsistency().optJSONArray("lines");
            for (int i = 0; lines != null && i < lines.length(); i++) {
                JSONObject x = lines.getJSONObject(i);
                t.append(String.format(I18n.tr("server.um.systemReport.1"),
                        x.optString("component"), x.optString("defaultValue"),
                        x.optString("installed"), x.optString("outcome")));
                if (x.has("outsideDefault"))
                    t.append("           ").append(I18n.tr("server.um.x.repOutside", java.util.Map.of("v", String.valueOf(x.getString("outsideDefault"))))).append('\n');
            }

            // Only two queries, then they are joined: it is the only way not to take minutes.
            java.util.Map<String, String> inst = new java.util.LinkedHashMap<>(), repo = new java.util.HashMap<>();
            for (String r2 : UpdateManager.sh("pkg query '%n %v' 2>/dev/null", 120).split("\n")) {
                String[] c = r2.trim().split("\\s+");
                if (c.length == 2) inst.put(c[0], c[1]);
            }
            for (String r2 : UpdateManager.sh("pkg rquery -U '%n %v' 2>/dev/null", 180).split("\n")) {
                String[] c = r2.trim().split("\\s+");
                if (c.length == 2) repo.put(c[0], c[1]);
            }
            String lock = UpdateManager.sh("pkg lock -l 2>/dev/null");

            t.append("\n--- ").append(I18n.tr("server.um.x.repStack")).append(" ---\n");
            t.append(String.format("%-28s %-22s %-22s %-9s %s%n",
                    I18n.tr("server.um.x.colPackage"), I18n.tr("server.um.x.colInstalled"), I18n.tr("server.um.systemReport.2"), I18n.tr("server.um.x.colProtected"), I18n.tr("server.um.x.colRole")));
            int different = 0;
            for (java.util.Map.Entry<String, String> e : inst.entrySet()) {
                String role = UpdateManager.roleOf(e.getKey());
                if (role == null) continue;
                String available = repo.getOrDefault(e.getKey(), I18n.tr("server.um.x.absentInRepo"));
                boolean diff = !available.equals(e.getValue()) && !I18n.tr("server.um.x.absentInRepo").equals(available);
                if (diff) different++;
                t.append(String.format("%-28s %-22s %-22s %-9s %s%s%n",
                        e.getKey(), e.getValue(), available,
                        PackageLocks.locked(lock, e.getKey()) ? I18n.tr("server.um.x.yes") : "NO", role, diff ? I18n.tr("server.um.systemReport.3") : ""));
            }
            t.append(I18n.tr("server.um.x.repNewer", java.util.Map.of("n", String.valueOf(different)))).append('\n');

            t.append("\n--- ").append(I18n.tr("server.um.x.repVulns")).append(" ---\n");
            VulnerabilityList.Audit looked = VulnerabilityList.newest();
            String audit = looked.text();
            t.append(audit.isEmpty() ? I18n.tr("server.um.systemReport.4") : audit + "\n");
            t.append("\n").append(I18n.tr("server.um.x.repFixPerPkg")).append('\n');
            Matcher mv = Pattern.compile("(?m)^(\\S+?)-[0-9][^\\s]* is vulnerable:").matcher(audit);
            java.util.LinkedHashSet<String> seen = new java.util.LinkedHashSet<>();
            while (mv.find()) seen.add(mv.group(1));
            if (seen.isEmpty() && looked.read()) t.append("  ").append(I18n.tr("server.um.x.repNoPkg")).append('\n');
            for (String n : seen) {
                String cur = inst.getOrDefault(n, "?"), av = repo.getOrDefault(n, I18n.tr("server.um.x.absentInRepo"));
                t.append(String.format(I18n.tr("server.um.systemReport.5"), n, cur, av,
                        I18n.tr("server.um.x.absentInRepo").equals(av) ? I18n.tr("server.um.x.repoUnknownPkg")
                        : av.equals(cur) ? I18n.tr("server.um.x.noFixSameVersion")
                        : I18n.tr("server.um.systemReport.6", java.util.Map.of("av", String.valueOf(av)))));
            }

            t.append("\n--- ").append(I18n.tr("server.um.x.repMissingLibs")).append(" ---\n");
            JSONObject lib = PackageRemoval.packagesWithMissingLibraries();
            JSONArray broken = lib.optJSONArray("packages");
            if (broken == null || broken.length() == 0) {
                t.append(I18n.tr("server.um.x.repLibsOk")).append('\n');
            } else {
                t.append(I18n.tr("server.um.x.repLibsLost", java.util.Map.of("n", String.valueOf(broken.length())))).append('\n');
                for (int i = 0; i < broken.length(); i++)
                    t.append("  ").append(broken.getJSONObject(i).optString("name"))
                     .append("  ->  ").append(broken.getJSONObject(i).optString("lib")).append('\n');
            }

            t.append("\n--- ").append(I18n.tr("server.um.x.repBe")).append(" ---\n");
            JSONObject be2 = BootEnvironments.bootEnvironments();
            if (!be2.optBoolean("success")) t.append(I18n.tr("server.um.x.notAvailable")).append('\n');
            else {
                JSONArray aa = be2.getJSONArray("environments");
                for (int i = 0; i < aa.length(); i++) {
                    JSONObject x = aa.getJSONObject(i);
                    t.append(String.format("  %-40s %-12s %-8s %s%n", x.getString("name"),
                            x.getBoolean("inUse") ? I18n.tr("server.um.x.inUseCaps") : x.getBoolean("atRestart") ? I18n.tr("server.um.systemReport.7") : I18n.tr("server.um.systemReport.8"),
                            x.getString("space"), x.getString("origin")));
                }
            }

            t.append("\n--- ").append(I18n.tr("server.um.x.repServices")).append(" ---\n");
            for (String[] cand : UpdateManager.SERVICES) {
                String svc = null;
                for (String c : cand)
                    if (UpdateManager.ok("test -f /usr/local/etc/rc.d/\"$1\" -o -f /etc/rc.d/\"$1\"", 10, c)) { svc = c; break; }
                if (svc == null) continue;
                t.append(String.format("  %-18s %s%n", svc, UpdateManager.ok("service \"$1\" status", 20, svc) ? I18n.tr("server.um.x.running") : I18n.tr("server.um.runPythonTransition.14")));
            }

            t.append("\n--- ").append(I18n.tr("server.um.x.repSpace")).append(" ---\n");
            t.append(UpdateManager.sh("df -h / /var /usr 2>/dev/null | sort -u", 30)).append('\n');
            t.append("\n=== ").append(I18n.tr("server.um.x.repEnd")).append(" ===\n");
            return new JSONObject().put("success", true).put("text", t.toString());
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("systemReport", e))
                    .put("partial", t.toString());
        }
    }

    /** How what is installed of a component stands against its default: the outcome's code, and the names outside the default. */
    static String[] outcomeOf(String component, String defaultValue, String installed) {
        String outcome, outside = "";
        if (installed.isEmpty()) {
            outcome = "absent";
        } else if ("base".equals(defaultValue)) {
            // The default is the base system: the installed port is the anomaly.
            outcome = "port-beside-base";
        } else {
            // ALL the installed values are compared, one by one. Looking for whether the
            // default appears "somewhere" in the string was wrong: with
            // py311 and py312 together it found py312 and declared everything consistent, hiding
            // exactly the divergence the tab exists to show. The presence of the
            // default does not prove the absence of anything else.
            String expectedDigits = defaultValue.replaceAll("[^0-9]", "");
            java.util.List<String> nonconforming = new ArrayList<>();
            int conforming = 0;
            for (String tok : installed.split("\\s+")) {
                if (tok.isBlank()) continue;
                if (tok.replaceAll("[^0-9]", "").contains(expectedDigits)) conforming++;
                else nonconforming.add(tok);
            }
            if (nonconforming.isEmpty() && conforming > 0) outcome = "consistent";
            else if (conforming == 0 && "PHP".equals(component) && nonconforming.size() == 1 && UpdateManager.PHP_BUILT.contains(nonconforming.getFirst()))
                outcome = "built-too";
            else if (conforming == 0) outcome = "DIVERGES";
            else { outcome = "MIXED"; outside = String.join(", ", nonconforming); }
        }
        return new String[] {outcome, outside};
    }

    /**
     * Compares the official defaults with what is really installed.
     * The "installed" column comes from the system, the "default" one from the official source:
     * the comparison is the point, because it is the divergence that breaks things.
     */
    public static JSONObject defaultsConsistency() {
        JSONArray lines = new JSONArray();
        for (String[] d : UpdateManager.DEFAULTS) {
            String installed = UpdateManager.installedOf(d[0]).trim().replace("\n", " ");
            String[] found = outcomeOf(d[0], d[1], installed);
            String outcome = found[0], outside = found[1];
            JSONObject line = new JSONObject().put("component", d[0]).put("defaultValue", d[1])
                    .put("installed", installed).put("outcome", outcome).put("why", I18n.tr(d[2]));
            if (!outside.isEmpty()) line.put("outsideDefault", outside);

            // "Port installed next to the base system" describes, it does not answer. The question
            // one asks when reading it is just one: can I remove it? It depends on who requires it,
            // and the panel can ask that instead of leaving it to guesswork.
            // Only for the inconsistent rows, and only for the values that really are package
            // names: for Python the column contains prefixes (py311), not packages, and
            // querying them would give an empty result that would look like "nobody requires it".
            if (!"consistent".equals(outcome) && !"absent".equals(outcome) && !"built-too".equals(outcome)) {
                JSONArray who = new JSONArray();
                for (String tok : installed.split("\\s+")) {
                    if (tok.isBlank() || !UpdateManager.isValidName(tok)) continue;
                    if (!UpdateManager.ok("pkg info -e \"$1\"", 15, tok)) continue;   // it is a prefix, not a package
                    String dependents = UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 30, tok).trim();
                    who.put(new JSONObject().put("pkgName", tok)
                            .put("requiredBy", dependents.isEmpty() ? new JSONArray()
                                    : new JSONArray(java.util.List.of(dependents.split("\n")))));
                }
                if (who.length() > 0) line.put("dependents", who);
            }
            lines.put(line);
        }
        return new JSONObject().put("success", true).put("lines", lines)
                .put("branch", BranchChange.branchRepositories())
                .put("source", I18n.tr("server.um.defaultsConsistency.2"))
                .put("caveat", I18n.tr("server.um.defaultsConsistency.3"));
    }
}
