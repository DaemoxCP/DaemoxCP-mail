package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The move to another FreeBSD release: the versions there are, the checks and the preparation before, and the steps
 * done on the console.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class FreebsdRelease {

    private FreebsdRelease() {}

    /**
     * How the installed version relates to the chosen one.
     *
     * A function of its own because it must be TESTABLE. Inside the preflight it was unreachable by
     * any test: the first check looks at whether the system is a -RELEASE, and on a
     * machine that is not FreeBSD it stops there. A test that does not get to exercise what it
     * must verify passes and proves nothing.
     *
     * Returns: "backward", "same", "minor", "major", "unreadable".
     */
    static String updateDirection(String current, String target) {
        Matcher a = Pattern.compile("^([0-9]+)\\.([0-9]+)").matcher(current == null ? "" : current);
        Matcher b = Pattern.compile("^([0-9]+)\\.([0-9]+)").matcher(target == null ? "" : target);
        if (!a.find() || !b.find()) return "unreadable";
        int a1 = Integer.parseInt(a.group(1)), a2 = Integer.parseInt(a.group(2));
        int b1 = Integer.parseInt(b.group(1)), b2 = Integer.parseInt(b.group(2));
        if (b1 < a1 || (b1 == a1 && b2 < a2)) return "backward";
        if (b1 == a1 && b2 == a2) return "same";
        return b1 == a1 ? "minor" : "major";
    }

    /**
     * Which versions it makes sense to go to, starting from the installed one.
     *
     * A free text field let one write 16.0 (major jump, all packages to be
     * rebuilt), 15.9 (does not exist), or 14.4 (backwards). The panel knows which releases are
     * supported and knows where it starts from: it can offer only the sensible choices instead of
     * accepting anything and then complaining about it.
     */
    public static JSONObject targetVersions() {
        try {
            JSONObject os = SystemChecks.operatingSystem();
            String series = os.optString("series");
            Matcher m = Pattern.compile("^([0-9]+)\\.([0-9]+)$").matcher(series);
            if (!m.find())
                return new JSONObject().put("success", false)
                        .put("error", I18n.tr("server.um.targetVersions.1", java.util.Map.of("series", String.valueOf(series))));
            int majorExpected = Integer.parseInt(m.group(1)), minorExpected = Integer.parseInt(m.group(2));
            JSONArray outside = new JSONArray();
            for (String[] e : UpdateManager.END_OF_SUPPORT) {
                Matcher m2 = Pattern.compile("^([0-9]+)\\.([0-9]+)$").matcher(e[0]);
                if (!m2.find()) continue;
                int ma = Integer.parseInt(m2.group(1)), mi = Integer.parseInt(m2.group(2));
                if (ma != majorExpected) continue;          // major jumps do not go through here
                if (mi <= minorExpected) continue;          // if same or backward: it is not an update
                outside.put(new JSONObject().put("version", e[0])
                        .put("endOfSupport", e[1]).put("note", I18n.tr(e[2])));
            }
            return new JSONObject().put("success", true).put("current", series)
                    .put("versions", outside)
                    .put("source", I18n.tr(UpdateManager.SUPPORT_SOURCE))
                    .put("note", outside.length() == 0
                        ? I18n.tr("server.um.targetVersions.2", java.util.Map.of("series", String.valueOf(series)))
                        : I18n.tr("server.um.targetVersions.3", java.util.Map.of("majorNow", String.valueOf(majorExpected), "p", String.valueOf((majorExpected + 1)))));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("targetVersions", e));
        }
    }

    /**
     * Preliminary checks for the release jump of the base system. All read-only.
     *
     * Sources: FreeBSD Handbook, chapter "Updating and Upgrading FreeBSD" (the
     * freebsd-update upgrade procedure), the bectl(8) manual for boot environments, and the page
     * https://www.FreeBSD.org/security/ for the end-of-support dates.
     *
     * The point that decides everything: 15.0 and 15.1 have the SAME package ABI
     * (FreeBSD:15:arch), because the ABI carries only the major number. The Handbook requires
     * "pkg-static upgrade -f" only for MAJOR version jumps, precisely because of the
     * ABI change. Here the ABI does not change: the locked packages must not be touched. A major
     * jump is a different procedure, and this check blocks it.
     */
    public static JSONObject systemUpgradePreflight(String targetVersion) {
        JSONObject r = new JSONObject();
        JSONArray checks = new JSONArray();
        boolean lock = false;
        try {
            if (targetVersion == null || !targetVersion.matches("[0-9]{1,2}\\.[0-9]{1,2}"))
                return r.put("success", false).put("error", I18n.tr("server.um.systemUpgradePreflight.1"));
            String target = targetVersion + "-RELEASE";
            r.put("target", target);

            JSONObject os = SystemChecks.operatingSystem();
            String userland = os.optString("userland"), uname = os.optString("uname");
            r.put("current", userland).put("uname", uname).put("arch", os.optString("arch"));

            if (!userland.contains("-RELEASE")) {
                UpdateManager.addCheck(checks, "kind", I18n.tr("server.um.systemUpgradePreflight.2"), "block",
                        I18n.tr("server.um.systemUpgradePreflight.3", java.util.Map.of("userland", String.valueOf(userland))));
                return r.put("success", true).put("checks", checks).put("blocked", true).put("canProceed", false);
            }
            UpdateManager.addCheck(checks, "current", I18n.tr("server.um.x.currentVersion"), "ok",
                    I18n.tr("server.um.x.userlandKernel", java.util.Map.of("u", String.valueOf(userland), "k", String.valueOf(uname)))
                    + (os.optBoolean("restartNeeded")
                       ? I18n.tr("server.um.systemUpgradePreflight.4") : ""));
            if (os.optBoolean("restartNeeded")) {
                UpdateManager.addCheck(checks, "restartPending", I18n.tr("server.um.systemUpgradePreflight.5"), "block",
                        I18n.tr("server.um.systemUpgradePreflight.6"));
                lock = true;
            }

            // Minor or major jump? It changes whether the packages must be rebuilt.
            String majorExpected = userland.replaceAll("[^0-9.].*$", "").replaceAll("\\..*$", "");
            String majorNew = targetVersion.replaceAll("\\..*$", "");
            boolean minor = majorExpected.equals(majorNew);

            // Direction: decided by a separate function, which can be put to the test.
            String direction = updateDirection(os.optString("series"), targetVersion);
            r.put("direction", direction);
            if ("backward".equals(direction) || "same".equals(direction)) {
                UpdateManager.addCheck(checks, "direction", I18n.tr("server.um.systemUpgradePreflight.7"), "block",
                        "same".equals(direction)
                        ? I18n.tr("server.um.systemUpgradePreflight.8", java.util.Map.of("target", String.valueOf(targetVersion)))
                        : I18n.tr("server.um.x.targetOlder", java.util.Map.of("target", String.valueOf(targetVersion), "series", String.valueOf(os.optString("series")))));
                return r.put("success", true).put("checks", checks)
                        .put("blocked", true).put("canProceed", false);
            }
            r.put("minorJump", minor);
            String abiName = UpdateManager.sh("pkg config abi 2>/dev/null", 20).trim();
            r.put("abiName", abiName);
            if (!minor) lock = true;
            UpdateManager.addCheck(checks, "abi", I18n.tr("server.um.systemUpgradePreflight.9"), minor ? "ok" : "block",
                    minor
                    ? I18n.tr("server.um.systemUpgradePreflight.10", java.util.Map.of("abi", String.valueOf(abiName), "majorNow", String.valueOf(majorExpected), "majorNew", String.valueOf(majorNew)))
                    : I18n.tr("server.um.systemUpgradePreflight.11", java.util.Map.of("majorNow", String.valueOf(majorExpected), "majorNew", String.valueOf(majorNew))));

            // End of support of the target version: moving to something that expires soon
            // solves nothing.
            String eolNew = "", noteNew = "";
            for (String[] e : UpdateManager.END_OF_SUPPORT) if (e[0].equals(targetVersion)) { eolNew = e[1]; noteNew = I18n.tr(e[2]); }
            r.put("targetEndOfSupport", eolNew);
            UpdateManager.addCheck(checks, "eol", I18n.tr("server.um.systemUpgradePreflight.12"), eolNew.isEmpty() ? "wait" : "ok",
                    eolNew.isEmpty()
                    ? I18n.tr("server.um.systemUpgradePreflight.13", java.util.Map.of("target", String.valueOf(targetVersion)))
                    : I18n.tr("server.um.x.supportedUntil", java.util.Map.of("target", String.valueOf(target), "eol", String.valueOf(eolNew), "note", String.valueOf(noteNew), "series", String.valueOf(os.optString("series")), "end", String.valueOf(os.optString("endOfSupport")))));

            // Custom kernel: the Handbook warns that it is not updated.
            String kconf = UpdateManager.sh("sysctl -n kern.conftxt 2>/dev/null | head -1", 20).trim();
            boolean generic = os.optString("arch").contains("GENERIC");
            UpdateManager.addCheck(checks, "kernel", "Kernel", generic ? "ok" : "wait",
                    generic
                    ? I18n.tr("server.um.systemUpgradePreflight.14")
                    : I18n.tr("server.um.x.notGeneric", java.util.Map.of("arch", String.valueOf(os.optString("arch")))));

            // Boot environments: they are the real way back from a base update.
            boolean be = UpdateManager.ok("bectl check", 30);
            r.put("bootEnvironment", be);
            if (be) {
                String list = UpdateManager.sh("bectl list -H 2>/dev/null | awk '{print $1\" (\"$2\") \"$4}'", 30);
                r.put("existingBes", list);
                UpdateManager.addCheck(checks, "be", I18n.tr("server.um.systemUpgradePreflight.15"), "ok",
                        I18n.tr("server.um.x.beSupported", java.util.Map.of("list", String.valueOf(list.replace("\n", " | ")))));
            } else {
                UpdateManager.addCheck(checks, "be", I18n.tr("server.um.systemUpgradePreflight.15"), "wait",
                        I18n.tr("server.um.systemUpgradePreflight.16"));
            }

            // Space: the boot environment is a clone, but the downloaded files and the old libraries
            // take up space anyway.
            long freeMb = UpdateManager.number(UpdateManager.sh("df -m / | tail -1 | awk '{print $4}'", 30));
            r.put("freeMb", freeMb);
            UpdateManager.addCheck(checks, "space", I18n.tr("server.um.x.spaceRoot"), freeMb > 5000 ? "ok" : "block",
                    I18n.tr("server.um.x.mbFreeRoot", java.util.Map.of("n", String.valueOf(freeMb))) + " " + (freeMb > 5000
                        ? I18n.tr("server.um.systemUpgradePreflight.17")
                        : I18n.tr("server.um.systemUpgradePreflight.18")));
            if (freeMb <= 5000) lock = true;

            // The panel itself: two restarts, and it does not come back up on its own.
            // Careful about what is asserted. The file is there and sysrc says YES: those are facts. That
            // the panel COMES BACK UP is a prediction, and the only proof is having started it once
            // with "service daemoxcp_mail start". Saying "it will come back up on its own" because a file
            // exists is the same gap between "installed" and "works" that I keep getting wrong.
            boolean rc = UpdateManager.ok("test -f \"$1\" -o -f /etc/rc.d/\"$2\"", 10, PanelRcScript.PATH, UpdateManager.RC_NAME);
            String enabledBy = UpdateManager.sh("sysrc -n \"$1\"_enable 2>/dev/null", 20, UpdateManager.RC_NAME).trim();
            boolean enabled = "YES".equalsIgnoreCase(enabledBy) || "yes".equalsIgnoreCase(enabledBy)
                    || "true".equalsIgnoreCase(enabledBy) || "1".equals(enabledBy);
            boolean tested = UpdateManager.ok("test -f \"$1\"", 10, PanelRcScript.PIDFILE);
            r.put("rcPanel", rc).put("rcEnabled", enabled).put("rcTested", tested);
            UpdateManager.addCheck(checks, "panel", I18n.tr("server.um.systemUpgradePreflight.19"),
                    (rc && enabled && tested) ? "ok" : "wait",
                    !rc
                    ? I18n.tr("server.um.systemUpgradePreflight.20")
                    : !enabled
                    ? I18n.tr("server.um.systemUpgradePreflight.21", java.util.Map.of("enabled", String.valueOf(enabledBy)))
                    : tested
                    ? I18n.tr("server.um.systemUpgradePreflight.22")
                    : I18n.tr("server.um.systemUpgradePreflight.23"));

            // The services that must come back up: they are noted down NOW so they can be compared AFTERWARDS.
            JSONArray services = new JSONArray();
            for (String[] cand : UpdateManager.SERVICES) {
                String svc = null;
                for (String c : cand)
                    if (UpdateManager.ok("test -f /usr/local/etc/rc.d/\"$1\" -o -f /etc/rc.d/\"$1\"", 10, c)) { svc = c; break; }
                if (svc == null) continue;
                services.put(new JSONObject().put("name", svc).put("active", UpdateManager.ok("service \"$1\" status", 20, svc)));
            }
            r.put("services", services);
            UpdateManager.addCheck(checks, "services", I18n.tr("server.um.systemUpgradePreflight.24"), "ok",
                    I18n.tr("server.um.systemUpgradePreflight.25", java.util.Map.of("length", String.valueOf(services.length()))));

            // Pending security patches: the Handbook says to apply them BEFORE upgrading.
            String pl = uname.contains("-p") ? uname.replaceAll(".*-p", "p") : "p0 " + I18n.tr("server.um.x.noPatch");
            UpdateManager.addCheck(checks, "patch", I18n.tr("server.um.systemUpgradePreflight.26"), "wait",
                    I18n.tr("server.um.systemUpgradePreflight.27", java.util.Map.of("pl", String.valueOf(pl))));

            r.put("success", true).put("checks", checks)
             .put("blocked", lock).put("canProceed", !lock);
            return r;
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("systemUpgradePreflight", e));
        }
    }

    public static JSONObject startSystemPreparation(String target) {
        if (target == null || !target.matches("[0-9]{1,2}\\.[0-9]{1,2}"))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.systemUpgradePreflight.1"));
        String id = "sys-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "system");
        UpdateManager.JOBS.put(id, j);
        final String b = target;
        Thread t = UpdateManager.localizedThread(j, () -> runSystemPreparation(j, b), "system-prep");
        t.setDaemon(true);
        t.start();
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    /**
     * Prepares the release jump: copy of /etc, boot environment, pending patches.
     *
     * It does not upgrade the release: it puts the system in the condition the Handbook says it
     * must be in before starting, and creates the way back. The real jump is interactive
     * (it asks for confirmation, it may open an editor to merge the files in /etc) and involves two
     * restarts during which this page does not exist: that part is done by a person, with the
     * instructions that the panel generates from the real values of this server.
     */
    private static void runSystemPreparation(UpdateManager.Job job, String target) {
        job.status = "running";
        final int TOT = 4;
        try {
            job.advance(1, TOT);
            job.write(I18n.tr("server.um.runSystemPreparation.1", java.util.Map.of("target", String.valueOf(target))));
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.1", java.util.Map.of("total", String.valueOf(TOT))));
            JSONObject pf = systemUpgradePreflight(target);
            if (!pf.optBoolean("canProceed", false)) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runMigration84.3");
                JSONArray ck = pf.optJSONArray("checks");
                for (int i = 0; ck != null && i < ck.length(); i++) {
                    JSONObject c = ck.getJSONObject(i);
                    if ("block".equals(c.optString("level")))
                        job.write("  [" + I18n.tr("server.um.x.blockTag") + "] " + c.optString("label") + ": " + c.optString("detail"));
                }
                job.write(I18n.tr("server.um.runMigration84.4"));
                return;
            }
            job.write("  " + pf.optString("current") + " -> " + pf.optString("target")
                    + "   " + (pf.optBoolean("minorJump") ? I18n.tr("server.um.x.jumpMinor")
                                                          : I18n.tr("server.um.x.jumpMajor")));

            String ts = UpdateManager.sh("date '+%Y%m%d-%H%M%S'", 15);
            if (!ts.matches("[0-9]{8}-[0-9]{6}")) throw new IllegalStateException("invalid date");
            String bk = "/var/db/daemoxcp-mail/system/" + ts;
            if (!UpdateManager.ok("mkdir -p \"$1\"", 30, bk)) throw new IllegalStateException("cannot create " + bk);

            job.advance(2, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runSystemPreparation.2", java.util.Map.of("total", String.valueOf(TOT))));
            if (!UpdateManager.ok("tar -cf \"$1\"/etc.tar -C /etc . 2>/dev/null", 600, bk))
                throw new IllegalStateException("copy of /etc failed");
            long entries = UpdateManager.number(UpdateManager.sh("tar -tf \"$1\"/etc.tar 2>/dev/null | wc -l", 120, bk));
            if (entries < 50) throw new IllegalStateException("the copy of /etc has only " + entries
                    + " entries: not credible, I stop");
            job.write("    /etc -> " + bk + "/etc.tar " + I18n.tr("server.um.x.entries", java.util.Map.of("n", String.valueOf(entries))));
            UpdateManager.sh("pkg query '%n %v' > \"$1\"/packages.txt 2>/dev/null", 120, bk);
            UpdateManager.sh("freebsd-version -kru > \"$1\"/version.txt 2>/dev/null", 30, bk);
            StringBuilder el = new StringBuilder();
            JSONArray sv = pf.optJSONArray("services");
            for (int i = 0; sv != null && i < sv.length(); i++)
                el.append(sv.getJSONObject(i).getString("name")).append(' ')
                  .append(sv.getJSONObject(i).getBoolean("active") ? "active" : "stopped").append('\n');
            Files.writeString(Paths.get(bk + "/services.txt"), el.toString());
            job.write(I18n.tr("server.um.runSystemPreparation.3"));

            job.advance(3, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runSystemPreparation.4", java.util.Map.of("total", String.valueOf(TOT))));
            String beName = BootEnvironments.BE_PREFIX + target.replace(".", "") + "-" + ts;
            if (!pf.optBoolean("bootEnvironment", false)) {
                job.write(I18n.tr("server.um.runSystemPreparation.5"));
                job.write(I18n.tr("server.um.runSystemPreparation.6"));
            } else if (UpdateManager.ok("bectl create \"$1\"", 300, beName)) {
                boolean c1 = UpdateManager.ok("bectl list -H 2>/dev/null | awk -v b=\"$1\" '$1 == b {f = 1} END {exit !f}'", 30, beName);
                job.write("    " + (c1 ? I18n.tr("server.um.x.beCreatedOk", java.util.Map.of("be", String.valueOf(beName))) : I18n.tr("server.um.x.beCreatedMissing", java.util.Map.of("be", String.valueOf(beName)))));
                if (!c1) throw new IllegalStateException("the boot environment does not appear to have been created: I stop");
                job.write(I18n.tr("server.um.runSystemPreparation.8", java.util.Map.of("beName", String.valueOf(beName))));
                job.write("");
                for (String l : UpdateManager.sh("bectl list 2>/dev/null", 60).split("\n")) job.write("      " + l);
            } else throw new IllegalStateException("bectl create failed: without a way back I do not go on");

            job.advance(4, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runSystemPreparation.9", java.util.Map.of("total", String.valueOf(TOT))));
            job.write(I18n.tr("server.um.runSystemPreparation.10"));
            String fetch = UpdateManager.sh("freebsd-update --not-running-from-cron fetch 2>&1", 1800);
            for (String l : fetch.split("\n")) if (!l.trim().isEmpty()) job.write("      " + l);
            boolean none = fetch.toLowerCase().contains("no updates needed")
                    || fetch.toLowerCase().contains("has no updates available");
            if (none) {
                job.write(I18n.tr("server.um.runSystemPreparation.11"));
            } else {
                StringBuilder cat = new StringBuilder();
                UpdateManager.runLogged(job, "freebsd-update install 2>&1", 1800, cat);
                // The criterion is the Handbook's: INSTALLED kernel versus RUNNING
                // kernel. Looking for the word "kernel" in the output was a guess, and
                // on 2026-08-31 it missed a case in which the restart was really needed: the
                // panel printed "p13 / p0 / p13" and said nothing. Having the data
                // and not drawing the conclusion is like not having it.
                JSONObject afterJ = SystemChecks.operatingSystem();
                job.write("    " + I18n.tr("server.um.x.kernelInstalled", java.util.Map.of("k", String.valueOf(afterJ.optString("installedKernel")))));
                job.write("    " + I18n.tr("server.um.x.kernelRunning", java.util.Map.of("k", String.valueOf(afterJ.optString("uname")))));
                job.write("    userland:             " + afterJ.optString("userland"));
                if (afterJ.optBoolean("restartNeeded")) {
                    job.write("");
                    job.write(I18n.tr("server.um.runSystemPreparation.12"));
                    job.write(I18n.tr("server.um.runSystemPreparation.13"));
                    job.write(I18n.tr("server.um.runSystemPreparation.14"));
                    job.write(I18n.tr("server.um.runSystemPreparation.15"));
                    job.write(I18n.tr("server.um.runSystemPreparation.16"));
                } else {
                    job.write(I18n.tr("server.um.runSystemPreparation.17"));
                }
            }

            // The preparation done is remembered: the page guides the next step (the command over SSH) even if
            // it is reopened tomorrow, and a jump prepared but not started can be canceled (cancelVersionJump).
            VersionJump.writeJumpState(new JSONObject().put("phase", "prepared").put("target", target)
                    .put("preparedUtc", java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString())
                    .put("bootEnvironment", beName).put("steps", new JSONArray()));
            job.status = "completed";
            job.write("");
            job.write("=== " + I18n.tr("server.um.x.prepDone") + " ===");
            job.write(I18n.tr("server.um.runSystemPreparation.18", java.util.Map.of("backup", String.valueOf(bk), "beName", String.valueOf(beName))));
            job.write(I18n.tr("server.um.runSystemPreparation.19"));
            job.write(I18n.tr("server.um.runSystemPreparation.20"));
        } catch (Exception e) {
            job.status = "error";
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("FreebsdRelease", e);
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            job.finish();
        }
    }

    /**
     * The instructions for the part a person must do over SSH, on the real values.
     *
     * It is not a deferral: it is the recognition that that part requires decisions. freebsd-update
     * can open an editor to merge files in /etc - on this server they are master.passwd,
     * rc.conf, the Postfix files - and a merge decided by an automatism is the way to break
     * something without anyone noticing. The sequence is the Handbook's, chapter
     * "Updating and Upgrading FreeBSD".
     */
    public static JSONObject systemUpgradeInstructions(String target) {
        try {
            if (target == null || !target.matches("[0-9]{1,2}\\.[0-9]{1,2}"))
                return new JSONObject().put("success", false).put("error", I18n.tr("server.um.systemUpgradeInstructions.1"));
            JSONObject pf = systemUpgradePreflight(target);
            String be = BootEnvironments.lastPanelBootEnvironment(UpdateManager.sh("bectl list -H 2>/dev/null", 30));
            String startup = JavaUpdate.startCommand(false);
            String dir = System.getProperty("user.dir", "/home/panel");
            boolean minor = pf.optBoolean("minorJump", true);

            // The instructions must know whether the panel comes back up on its own, otherwise they say
            // the opposite of the tab next to them. Three states, not two: the script exists, it is enabled,
            // and it has been tested at least once (the pidfile proves it).
            boolean rcC = pf.optBoolean("rcPanel", false);
            boolean rcA = pf.optBoolean("rcEnabled", false);
            boolean rcP = pf.optBoolean("rcTested", false);
            boolean returnsOnly = rcC && rcA;

            JSONArray steps = new JSONArray();
            steps.put(new JSONObject().put("n", 1)
                .put("title", I18n.tr("server.um.systemUpgradeInstructions.3"))
                .put("cmd", "freebsd-update -r " + target + "-RELEASE upgrade")
                .put("note", I18n.tr("server.um.systemUpgradeInstructions.4")));
            steps.put(new JSONObject().put("n", 2)
                .put("title", I18n.tr("server.um.systemUpgradeInstructions.5"))
                .put("cmd", "freebsd-update install")
                .put("note", I18n.tr("server.um.systemUpgradeInstructions.6")));
            steps.put(new JSONObject().put("n", 3)
                .put("title", I18n.tr("server.um.x.restart"))
                .put("cmd", "shutdown -r now")
                .put("note", returnsOnly
                    ? (rcP
                       ? I18n.tr("server.um.x.rcBackTested")
                       : I18n.tr("server.um.x.rcBackUntested", java.util.Map.of("dir", String.valueOf(dir), "startup", String.valueOf(startup))))
                    : I18n.tr("server.um.systemUpgradeInstructions.7")));
            steps.put(new JSONObject().put("n", 4)
                .put("title", I18n.tr("server.um.systemUpgradeInstructions.8"))
                .put("cmd", "freebsd-update install")
                .put("note", I18n.tr("server.um.systemUpgradeInstructions.9")));
            if (minor) {
                steps.put(new JSONObject().put("n", 5)
                    .put("title", I18n.tr("server.um.systemUpgradeInstructions.10"))
                    .put("cmd", I18n.tr("server.um.systemUpgradeInstructions.11"))
                    .put("note", I18n.tr("server.um.x.abiStays", java.util.Map.of("abi", String.valueOf(pf.optString("abiName"))))));
            } else {
                steps.put(new JSONObject().put("n", 5)
                    .put("title", I18n.tr("server.um.x.reinstallAll"))
                    .put("cmd", "pkg-static upgrade -f")
                    .put("note", I18n.tr("server.um.systemUpgradeInstructions.12")));
            }
            steps.put(new JSONObject().put("n", 6)
                .put("title", I18n.tr("server.um.x.lastFuCall"))
                .put("cmd", "freebsd-update install")
                .put("note", I18n.tr("server.um.systemUpgradeInstructions.13")));
            steps.put(new JSONObject().put("n", 7)
                .put("title", I18n.tr("server.um.systemUpgradeInstructions.14"))
                .put("cmd", "shutdown -r now")
                .put("note", I18n.tr("server.um.systemUpgradeInstructions.15", java.util.Map.of("target", String.valueOf(target)))));
            steps.put(new JSONObject().put("n", 8)
                .put("title", returnsOnly ? I18n.tr("server.um.x.checkTitle") : I18n.tr("server.um.systemUpgradeInstructions.16"))
                .put("cmd", returnsOnly ? I18n.tr("server.um.systemUpgradeInstructions.17") : "cd " + dir + " && " + startup)
                .put("note", returnsOnly
                    ? I18n.tr("server.um.systemUpgradeInstructions.18", java.util.Map.of("dir", String.valueOf(dir), "startup", String.valueOf(startup)))
                    : I18n.tr("server.um.systemUpgradeInstructions.19")));

            return new JSONObject().put("success", true).put("steps", steps)
                .put("target", target)
                .put("rcActive", returnsOnly).put("rcTested", rcP)
                .put("returnInfo", be.isEmpty()
                    ? I18n.tr("server.um.systemUpgradeInstructions.20")
                    : I18n.tr("server.um.systemUpgradeInstructions.21", java.util.Map.of("be", String.valueOf(be))))
                .put("source", I18n.tr("server.um.systemUpgradeInstructions.22"));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("systemUpgradeInstructions", e));
        }
    }
}
