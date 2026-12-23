package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The update of the Java the panel runs on: the checks before, the script that replaces it and starts the panel
 * again with the new one, followed while it runs.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class JavaUpdate {

    private JavaUpdate() {}


    // ===================== update of the panel JVM =====================

    static final String JDK_DIR = "/var/db/daemoxcp-mail/jdk";
    /** Where what the panel writes ends up when it restarts detached from the terminal. */
    private static final String PANEL_LOG = "/var/db/daemoxcp-mail/panel.log";

    /** True if this process was started by the service: the script is there and its pidfile holds our pid. */
    static boolean startedByService(long pid) {
        try {
            return Files.isRegularFile(Paths.get(UpdateManager.rcScript))
                    && Files.readString(Paths.get(UpdateManager.rcPidfile)).trim().equals(String.valueOf(pid));
        } catch (java.io.IOException | RuntimeException e) {
            return false;
        }
    }

    /**
     * The command line that restarts THIS panel, rebuilt from the live process.
     *
     * It is not read from a script on disk: that might be old, missing, or not be the
     * one the panel was really started with. What is taken is the java in use, the
     * options this virtual machine started with and the jar file this class was
     * loaded from. If the panel was started with just "java -jar x.jar", the rebuilt
     * line is just as bare -- and that is how it should be: it restarts as it was.
     */
    public static String startCommand(boolean webOnly) {
        // Each word as sh reads it back: run.sh and the restart line are scripts, and a folder or an option with a
        // space or a quote would have been two words, or a broken script.
        StringBuilder c = new StringBuilder(word(System.getProperty("java.home", "") + "/bin/java"));
        for (String a : java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments()) {
            // The measurement options are not carried over: they belong to whoever was observing.
            if (a.startsWith("-agentlib") || a.startsWith("-javaagent") || a.startsWith("-Xdebug")) continue;
            c.append(' ').append(word(a));
        }
        String jar = jarPath();
        if (!jar.isEmpty()) c.append(" -jar ").append(word(jar));
        return webOnly ? c.append(" --web").toString() : c.toString();
    }

    /** The jar file this panel runs from, or an empty string if it is not a jar. */
    public static String jarPath() {
        try {
            java.io.File f = new java.io.File(
                    UpdateManager.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            // The jar moved to the new name by this process (PanelServiceRename): the virtual machine still
            // knows it by the previous name, the disk by the current one.
            java.io.File now = new java.io.File(PanelServiceRename.current(f.getAbsolutePath()));
            return now.isFile() ? now.getAbsolutePath() : "";
        } catch (Exception e) { return ""; }
    }

    /**
     * Writes run.sh next to the jar, if it is not already there.
     *
     * It is not a file to distribute: it is a convenience the panel creates for itself, and for
     * that reason it mirrors the REAL startup instead of a line written by hand months ago. If it
     * already exists it does not touch it: it might have been adapted, and overwriting it would
     * erase the adaptation without saying anything.
     */
    public static String createRunSh() {
        try {
            String jar = jarPath();
            if (jar.isEmpty()) return "";
            Path f = Paths.get(jar).getParent().resolve("run.sh");
            if (Files.exists(f)) return "";
            Files.writeString(f, runShText(System.getProperty("user.dir", "."), startCommand(false)));
            UpdateManager.ok("chmod 700 \"$1\"", 15, f.toString());
            return I18n.tr("server.um.createRunSh.1", java.util.Map.of("f", String.valueOf(f)));
        } catch (Exception e) { return ""; }
    }

    /**
     * run.sh's text: into the folder, then the panel's own start command with the arguments given to run.sh.
     *
     * <p>The folder is not the jar's but the one the panel STARTED from: "./database" and "./install_scripts" are
     * relative to it. In the normal case they coincide, but if they did not, a run.sh that enters the jar's folder
     * would create a second empty database next to the first, without saying anything. Until 16/12/2026 the folder
     * went between two single quotes as it was: one with a quote in its name broke the script.
     */
    static String runShText(String dir, String command) {
        return "#!/bin/sh\n"
                + "# Created by the panel: it mirrors how the panel was really started.\n"
                + "# Without arguments: the on-screen menu (a terminal is needed).\n"
                + "# With --web: only the web server, without menu and without terminal.\n"
                + "cd " + word(dir) + " || exit 1\n"
                + "exec " + command + " \"$@\"\n";
    }

    /**
     * The command that starts the panel again in its folder, under daemon(8): one sh script, the folder and the
     * command's words each as sh reads them back (until 16/12/2026 the folder went between single quotes inside
     * double quotes, as it was).
     */
    static String daemonLine(String log, String name, String dir, String command) {
        return "/usr/sbin/daemon -f -o " + word(log) + " -t " + word(name)
                + " -- /bin/sh -c " + shellQuote("cd " + word(dir) + " && exec " + command);
    }

    /** A word for a script written to a file: as it is when every character is plain, otherwise quoted for sh. */
    static String word(String s) {
        return s.matches("[A-Za-z0-9_./=:+,@%-]+") ? s : shellQuote(s);
    }

    /**
     * How the panel is relaunched after stopping it.
     *
     * It is not guessed: the command line of THIS process is rebuilt -- same java,
     * same virtual machine options, same jar file -- and --web is added to it.
     *
     * The --web is the key to everything. The panel has an on-screen interface that requires a
     * terminal, and a detached script does not have one: relaunching it normally would make it die
     * an instant later, leaving the web panel off. In web-only mode the terminal is not
     * needed, so the return is certain. What is lost is the on-screen MENU, not the panel: to
     * get it back it is enough to stop the process and restart it from SSH without --web.
     */
    private static JSONObject restartStrategy() {
        String dir = System.getProperty("user.dir", "");
        // Started by the service (/usr/local/etc/rc.d/daemoxcp_mail, as at machine boot): it is started again
        // with the service. With the rebuilt daemon(8) line the panel came back up without the service's
        // pidfile: "service daemoxcp_mail status" reported it stopped, a stop did not stop it and a start
        // started a second one (finding 195). The service redoes the same line as always, with its pidfile
        // and its log.
        if (startedByService(ProcessHandle.current().pid())) {
            String command = "/usr/sbin/service " + UpdateManager.RC_NAME + " onestart";
            return new JSONObject()
                    .put("dir", dir)
                    .put("menuCommand", startCommand(false))
                    .put("jar", jarPath())
                    .put("command", command)
                    .put("log", PANEL_LOG)
                    .put("line", command)
                    .put("service", true)
                    .put("note", I18n.tr("server.um.restartStrategy.service", java.util.Map.of("p", command)))
                    .put("ok", true);
        }
        String binJava = System.getProperty("java.home", "") + "/bin/java";
        String jar = jarPath();

        String command = startCommand(true);

        return new JSONObject()
                .put("dir", dir)
                .put("menuCommand", startCommand(false))
                .put("jar", jar)
                .put("command", command)
                // -f sends the three descriptors to /dev/null, and on its own throws away
                // EVERYTHING the panel writes: it happened on 2026-08-31, panel started again
                // and silent, with no way of knowing what it was doing. -o brings stdout and
                // stderr back into a file, and for daemon(8) the two options combine exactly
                // like this: first /dev/null, then the redirection to the file. -t gives the
                // process a recognizable name in ps, so it is found without looking for
                // "java" among all the javas.
                .put("log", PANEL_LOG)
                .put("line", daemonLine(PANEL_LOG, UpdateManager.RC_NAME, dir, command))
                .put("note", jar.isEmpty()
                        ? I18n.tr("server.um.restartStrategy.1")
                        : I18n.tr("server.um.restartStrategy.2", java.util.Map.of("p", String.valueOf(startCommand(false)))))
                .put("ok", !jar.isEmpty());
    }

    /**
     * The port the panel is listening on NOW, asked of the operating system.
     *
     * It could be read from the configuration, but the configuration says what had been
     * requested, not what is happening. Here we need to know where to knock again after the
     * restart, so only the fact counts: which port this PID has opened. If it cannot be
     * established 0 is returned, and the script skips the check instead of checking the
     * wrong port and declaring a fault that does not exist.
     */
    private static int listeningPort(long pid) {
        for (String line : UpdateManager.sh("sockstat -46l 2>/dev/null").split("\n")) {
            String[] c = line.trim().split("\\s+");
            if (c.length < 6 || !c[2].equals(String.valueOf(pid))) continue;
            String address = c[5];
            int i = Math.max(address.lastIndexOf(':'), address.lastIndexOf('.'));
            if (i < 0) continue;
            try {
                int port = Integer.parseInt(address.substring(i + 1));
                if (port > 0 && port < 65536) return port;
            } catch (NumberFormatException ignored) { }
        }
        return 0;
    }

    /** The package that owns the JVM THIS process runs on. Not deduced from the name. */
    static String jvmPackage() {
        String home = System.getProperty("java.home", "");
        if (home.isEmpty()) return "";
        // "pkg which -q" answers NAME-VERSION (openjdk25-25.0.2+10.f.1_2), not the name.
        // With that "pkg rquery" finds nothing, and an empty answer looks like "you are fine".
        // The normalization is done by pkg itself: it is the only one that knows where the name
        // ends, given that versions contain + . _ and names contain digits and hyphens.
        String nv = UpdateManager.sh("pkg which -q \"$1\"/bin/java 2>/dev/null", 60, home).trim();
        if (!nv.matches("[A-Za-z0-9._+-]{1,80}")) return "";
        // I do not take even pkg's answer for granted: I accept it only if the package
        // with that name really exists. That is what distinguishes a name from a string.
        String name = UpdateManager.sh("pkg query %n \"$1\" 2>/dev/null", 60, nv).trim();
        if (name.matches("[A-Za-z0-9._+-]{1,64}") && UpdateManager.ok("pkg info -e \"$1\"", 15, name)) return name;
        // Fallback: I cut at the last hyphen followed by a digit, where the version begins,
        // and I accept the result only if pkg confirms that that package really exists.
        Matcher m = Pattern.compile("^(.+)-[0-9][^-]*$").matcher(nv);
        return m.find() && UpdateManager.ok("pkg info -e \"$1\"", 15, m.group(1)) ? m.group(1) : "";
    }

    /**
     * Preliminary checks for the JVM update. All read-only.
     *
     * This update is different from all the others for one reason only: the panel RUNS ON
     * IT. Replacing the JVM files under a live process breaks the startup of subprocesses
     * (jspawnhelper stops matching the JVM in memory), so from that moment every
     * command would fail and every state reported by the panel would be false. That is why the
     * job is done by a detached script: first the panel stops, then it is updated, then it restarts.
     */
    public static JSONObject javaPreflight() {
        JSONObject r = new JSONObject();
        JSONArray checks = new JSONArray();
        boolean lock = false;
        try {
            String pkg = jvmPackage();
            String home = System.getProperty("java.home", "");
            if (pkg.isEmpty()) {
                UpdateManager.addCheck(checks, "pkg", I18n.tr("server.um.x.jvmInUse"), "block",
                        I18n.tr("server.um.javaPreflight.1", java.util.Map.of("home", String.valueOf(home))));
                return r.put("success", true).put("checks", checks)
                        .put("blocked", true).put("canProceed", false);
            }
            r.put("pkg", pkg);
            String vIns = UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 60, pkg).trim();
            String vRepo = UpdateManager.sh("pkg rquery -U %v \"$1\" 2>/dev/null", 60, pkg).trim();
            r.put("current", vIns).put("available", vRepo).put("home", home);
            UpdateManager.addCheck(checks, "pkg", I18n.tr("server.um.x.jvmInUse"), "ok",
                    I18n.tr("server.um.javaPreflight.2", java.util.Map.of("pkg", String.valueOf(pkg), "vIns", String.valueOf(vIns), "home", String.valueOf(home))));
            if (vRepo.isEmpty()) {
                UpdateManager.addCheck(checks, "ver", I18n.tr("server.um.x.versionAvail"), "block",
                        I18n.tr("server.um.javaPreflight.3", java.util.Map.of("pkg", String.valueOf(pkg))));
                lock = true;
            } else if (vRepo.equals(vIns)) {
                UpdateManager.addCheck(checks, "ver", I18n.tr("server.um.x.versionAvail"), "ok",
                        I18n.tr("server.um.javaPreflight.4", java.util.Map.of("vIns", String.valueOf(vIns))));
                return r.put("success", true).put("checks", checks)
                        .put("blocked", false).put("canProceed", false).put("already", true);
            } else {
                UpdateManager.addCheck(checks, "ver", I18n.tr("server.um.x.versionAvail"), "wait",
                        I18n.tr("server.um.javaPreflight.5", java.util.Map.of("vIns", String.valueOf(vIns), "vRepo", String.valueOf(vRepo), "home", String.valueOf(home))));
            }

            JSONObject st = restartStrategy();
            r.put("restart", st);
            if (!st.optBoolean("ok")) {
                UpdateManager.addCheck(checks, "start", I18n.tr("server.um.javaPreflight.6"), "block", st.getString("note"));
                lock = true;
            } else {
                UpdateManager.addCheck(checks, "start", I18n.tr("server.um.javaPreflight.6"), "wait", st.getString("note"));
                UpdateManager.addCheck(checks, "cmd", I18n.tr("server.um.javaPreflight.7"), "ok",
                        st.optBoolean("service") ? st.getString("command") : "in " + st.getString("dir") + ":  " + st.getString("command"));
            }

            if (!UpdateManager.ok("test -x /usr/sbin/daemon", 10)) {
                UpdateManager.addCheck(checks, "daemon", I18n.tr("server.um.x.scriptDetach"), "block",
                        I18n.tr("server.um.javaPreflight.8"));
                lock = true;
            } else {
                UpdateManager.addCheck(checks, "daemon", I18n.tr("server.um.x.scriptDetach"), "ok",
                        I18n.tr("server.um.javaPreflight.9"));
            }

            // Way back: a package rebuilt from the INSTALLED files, not downloaded from the
            // repository. If the repository no longer has the old version, it is the only way.
            long free = UpdateManager.number(UpdateManager.sh("df -k /var/db | tail -1 | awk '{print $4}'", 30)) / 1024;
            long large = UpdateManager.number(UpdateManager.sh("pkg query %sb \"$1\" 2>/dev/null", 30, pkg)) / 1024 / 1024;
            r.put("spaceMb", free).put("jdkMb", large);
            if (large > 0 && free < large * 2) {
                UpdateManager.addCheck(checks, "space", I18n.tr("server.um.javaPreflight.10"), "block",
                        I18n.tr("server.um.javaPreflight.11", java.util.Map.of("p", String.valueOf((large * 2)), "free", String.valueOf(free))));
                lock = true;
            } else {
                UpdateManager.addCheck(checks, "space", I18n.tr("server.um.javaPreflight.10"), "ok",
                        I18n.tr("server.um.javaPreflight.12", java.util.Map.of("size", String.valueOf(large), "jdkDir", String.valueOf(JDK_DIR), "free", String.valueOf(free))));
            }

            UpdateManager.addCheck(checks, "down", I18n.tr("server.um.x.downtime"), "wait",
                    I18n.tr("server.um.javaPreflight.13"));

            // The EXACT plan, as for Roundcube, Python and MySQL: what pkg would do upgrading the JVM,
            // computed on a copy of its database with the same locks removed. Before, the page said only
            // "25.0.4 -> 25.0.5", and pkg also upgraded four X11 libraries without anyone having
            // read it (finding 195). The job starts only with the signature of this plan.
            if (!vRepo.isEmpty()) {
                JSONObject plan = javaPlan(pkg);
                if (SignedPlans.addPlanChecks(checks, plan, java.util.List.of(pkg), java.util.List.of(pkg), lock)) lock = true;
                r.put("plan", GuidedUpdate.planForCard(plan)).put("signature", plan.optString("signature", ""))
                 .put("unlock", plan.optJSONArray("unlockedPackages") == null ? new JSONArray() : plan.getJSONArray("unlockedPackages"));
            }

            r.put("success", true).put("checks", checks)
             .put("blocked", lock).put("canProceed", !lock);
            return r;
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("javaPreflight", e));
        }
    }

    /**
     * Prepares the script, checks it and launches it detached. Then the panel dies: from that
     * moment on the only witness is the log file, which is read again when the panel starts again.
     */
    public static JSONObject startJavaUpdate(String approvedSignature) {
        if (!SignedPlans.validSignature(approvedSignature))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.plan.signatureMissing"));
        // The turn covers the preparation and the launch. Then the script works outside the panel:
        // from there on it is covered by the on-disk list, which stops any other package job
        // until the restarted panel closes it.
        String id = "jdk-" + System.nanoTime();
        String refusal = PackageQueue.take(id, I18n.tr("server.um.startJavaUpdate.1"));
        if (refusal != null) return new JSONObject().put("success", false).put("error", refusal);
        try { return startJavaUpdateNow(approvedSignature); }
        finally { PackageQueue.release(id); }
    }

    /** The exact plan to upgrade the JVM: the same computation as for Roundcube and the guided update. */
    private static JSONObject javaPlan(String pkg) {
        return SignedPlans.judged(PackagePlan.planFor(java.util.List.of(pkg), UpdateManager.lockedNames(),
                GuidedUpdate::reasonNotToUnlock, PackageFamilies::installedFamilyTwin));
    }

    /**
     * What the script must know, decided by the panel before shutting down.
     *
     * @param unlock       the locks the plan removes (the JVM and the locked dependencies): removed before
     *                     downloading, put back after, and written into the on-disk list that the restarted
     *                     panel reads again
     * @param service      true if the panel was started by the service: then it is started again with the service
     * @param port         the port the panel answers on now (of the web part, if separated); 0 if unknown
     * @param listenerUser the user that must hold that port after the restart (daemoxcp_mail if separated), or empty
     * @param webSupervisorPidFile the pidfile of the web part's supervisor, or empty if the panel is not separated
     * @param panelLog     the panel log (PANEL_LOG; another one only in the tests)
     */
    record JavaScriptPlan(String pkg, String home, String backupDir, String log, long pid, java.util.List<String> unlock,
                          String startLine, String dir, boolean service, int port, String listenerUser,
                          String webSupervisorPidFile, String panelLog) { }

    static JSONObject startJavaUpdateNow(String approvedSignature) {
        try {
            JSONObject pf = javaPreflight();
            if (!pf.optBoolean("canProceed", false))
                return new JSONObject().put("success", false)
                        .put("error", pf.optBoolean("already", false)
                                ? I18n.tr("server.um.x.alreadyLatest") : I18n.tr("server.um.startJavaUpdateNow.1"));
            // Is the plan recomputed now the one read on the page? Otherwise we do not start.
            if (!SignedPlans.planAccepted(approvedSignature, pf.optString("signature", ""), pf.optJSONObject("plan")))
                return new JSONObject().put("success", false).put("error", I18n.tr("server.um.plan.changedSinceRead"));
            String pkg = pf.getString("pkg");
            if (!UpdateManager.isValidName(pkg)) return new JSONObject().put("success", false).put("error", I18n.tr("server.um.changeLocks.1"));
            // Cut in the middle, what pkg had taken away and not put back is brought back (InterruptedJobRecovery).
            PackageQueue.planInTrace(String.valueOf(PackageQueue.holderId()), pf.optJSONObject("plan"));
            // The locks to remove are exactly those of the plan (the JVM, if locked, and the locked
            // dependencies): put back at the end, not one more nor one fewer.
            java.util.List<String> unlock = new ArrayList<>();
            for (String n : UpdateManager.jsonArrayToList(pf.optJSONArray("unlock") == null ? new JSONArray() : pf.getJSONArray("unlock"))) {
                if (!UpdateManager.isValidName(n)) return new JSONObject().put("success", false).put("error", I18n.tr("server.um.changeLocks.1"));
                if (!unlock.contains(n)) unlock.add(n);
            }
            JSONObject st = pf.getJSONObject("restart");
            // In UTC, like every date that is written (the name of the folder and of the report too).
            String ts = UpdateManager.sh("date -u '+%Y%m%d-%H%M%S'", 15);
            if (!ts.matches("[0-9]{8}-[0-9]{6}"))
                return new JSONObject().put("success", false).put("error", I18n.tr("server.um.repairNginxPathInfo.10"));
            String bk = JDK_DIR + "/" + ts;
            String log = bk + ".log";
            if (!UpdateManager.ok("mkdir -p \"$1\"", 30, bk))
                return new JSONObject().put("success", false).put("error", I18n.tr("server.um.startJavaUpdateNow.2", java.util.Map.of("backup", String.valueOf(bk))));

            long pid = ProcessHandle.current().pid();
            // When separated, the port is held by the web part (user daemoxcp_mail), not by this process: asked
            // of this one, the port was 0 and the script skipped the check, declaring successful a panel that was
            // never checked (finding 195). And after the restart daemoxcp_mail must still hold it: if root held
            // it, the separation would not have come back.
            int port = listeningPort(pid);
            String listenerUser = "", webSupervisor = "";
            if (PanelSeparation.active()) {
                int webPort = listeningPort(PanelSeparation.readPid(PanelSeparation.webPid()));
                if (webPort > 0) port = webPort;
                listenerUser = PanelSeparation.USER;
                webSupervisor = PanelSeparation.supervisorPid().toString();
            }

            String script = javaUpdateScript(new JavaScriptPlan(pkg, pf.optString("home"), bk, log, pid, unlock,
                    st.getString("line"), st.getString("dir"), st.optBoolean("service"), port, listenerUser, webSupervisor, PANEL_LOG));
            String path = bk + "/upgrade-jdk.sh";
            Files.writeString(Paths.get(path), script);
            UpdateManager.ok("chmod 700 \"$1\"", 15, path);

            // A script that cannot be parsed is not run: better to find out now than with the panel off.
            String syntaxCheck = UpdateManager.sh("sh -n \"$1\" 2>&1", 30, path);
            if (!syntaxCheck.trim().isEmpty())
                return new JSONObject().put("success", false)
                        .put("error", I18n.tr("server.um.startJavaUpdateNow.4", java.util.Map.of("trim", String.valueOf(syntaxCheck.trim()))));

            // The panel marks the unlocked packages: if the script died halfway, at the next
            // startup restoreLocksAfterCrash() locks them again by itself. If the list cannot be
            // written, the script does not start. As long as the list is there, no other package job
            // starts: the script works outside the panel, and the panel's turn does not see it.
            String stateError = PackageQueue.writeStateForRestart(unlock);
            if (stateError != null)
                return new JSONObject().put("success", false)
                        .put("error", I18n.tr("server.um.startJavaUpdateNow.5", java.util.Map.of("stateError", String.valueOf(stateError))));
            if (!UpdateManager.ok("/usr/sbin/daemon -f -- /bin/sh \"$1\"", 30, path)) {
                UpdateManager.clearState();
                return new JSONObject().put("success", false)
                        .put("error", I18n.tr("server.um.startJavaUpdateNow.6", java.util.Map.of("path", String.valueOf(path))));
            }
            return new JSONObject().put("success", true).put("log", log)
                    .put("note", st.getString("note"));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("startJavaUpdateNow", e));
        }
    }

    /**
     * The Java update in progress now, or null: the list of unlocked packages written for the script (which
     * waits for the panel restart), and the script's log without its end, touched less than 30 minutes ago. An
     * older log without an end is a dead script: then the usual warning about the list applies.
     */
    static JSONObject javaUpdateInProgress() {
        if (!PackageQueue.statePresent() || !PackageQueue.jobRecord().optBoolean("expectsRestart")) return null;
        JSONObject st = javaUpdateStatus();
        if (!st.optBoolean("present") || st.optBoolean("finished")) return null;
        try {
            long age = System.currentTimeMillis() - Files.getLastModifiedTime(Paths.get(st.getString("file"))).toMillis();
            return age < 30 * 60_000L ? st : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** How the last Java upgrade's script is: it said its outcome (or there was none), it works, or it was cut. */
    enum Script { ENDED, WORKING, CUT }

    static Script script() {
        String last = UpdateManager.sh("ls -1t \"$1\"/*.log 2>/dev/null | head -1", 60, JDK_DIR).trim();
        if (last.isEmpty()) return Script.ENDED;
        String text = UpdateManager.sh("cat \"$1\" 2>/dev/null", 30, last);
        for (String[] m : LegacyNames.pairs("javaScriptOutcomes")) text = text.replace(m[0], m[1]);
        return script(text, UpdateManager.ok("pgrep -qf \"^/bin/sh $1/.*/upgrade-jdk[.]sh\"", 15, JDK_DIR));
    }

    /** Pure. */
    static Script script(String log, boolean alive) {
        return alive ? Script.WORKING : log.contains("=== OUTCOME:") ? Script.ENDED : Script.CUT;
    }

    /** The last report left by the script, to be read again once the panel is back up. */
    public static JSONObject javaUpdateStatus() {
        try {
            String last = UpdateManager.sh("ls -1t \"$1\"/*.log 2>/dev/null | head -1", 60, JDK_DIR).trim();
            if (last.isEmpty())
                return new JSONObject().put("success", true).put("present", false);
            String text = UpdateManager.sh("cat \"$1\" 2>/dev/null", 30, last);
            // The log of a script written before 2026-10-29 has the old markers: they
            // are brought to the current names (data file), then only those are looked at.
            for (String[] m : LegacyNames.pairs("javaScriptOutcomes")) text = text.replace(m[0], m[1]);
            boolean finished = text.contains("=== OUTCOME:");
            boolean succeeded = text.contains("=== OUTCOME: SUCCEEDED");
            // The markers stay fixed in the file (they are read again above); to the reader they are
            // shown in their language
            String shown = text.replace("=== OUTCOME: SUCCEEDED", "=== " + I18n.tr("server.um.jvs.outcomeOk"))
                    .replace("=== OUTCOME: CANCELLED", "=== " + I18n.tr("server.um.jvs.outcomeCancelled"))
                    .replace("=== OUTCOME: TO CHECK", "=== " + I18n.tr("server.um.jvs.outcomeCheck"));
            return new JSONObject().put("success", true).put("present", true)
                    .put("file", last).put("text", shown).put("finished", finished)
                    .put("succeeded", succeeded);
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("javaUpdateStatus", e));
        }
    }

    /**
     * The detached script that updates the JVM. In order: the way back, the download with the panel still
     * running, the stop (root part and web part), the update from the packages already downloaded, the java
     * test, the locks put back and the restart, then the check that the panel really answers.
     *
     * The lines it prints are in the language of whoever started the update; the "=== OUTCOME: ... ===" lines
     * stay fixed, because javaUpdateStatus reads them again. An {UPPERCASE} placeholder in the texts is a
     * variable of this script (echo): JavaUpdateScriptTest checks that each one is assigned here.
     */
    static String javaUpdateScript(JavaScriptPlan p) {
        // The title of the web supervisor, and the previous ones: the web part was started by the version that is
        // running.
        String title = "(" + String.join("|", PanelSeparation.titles()) + ")";
        StringBuilder s = new StringBuilder();
        java.util.function.Consumer<String> line = l -> s.append(l).append('\n');
        line.accept("#!/bin/sh");
        line.accept("# Generated by the panel: it updates the JVM the panel itself runs on.");
        line.accept("exec >> " + shellQuote(p.log()) + " 2>&1");
        line.accept("echo \"=== $(date -u '+%Y-%m-%d %H:%M:%S UTC') ===\"");
        line.accept(echo(I18n.tr("server.um.jvs.title")));
        line.accept("PKG=" + shellQuote(p.pkg()));
        line.accept("BACKUP_DIR=" + shellQuote(p.backupDir()));
        line.accept("JAVA=" + shellQuote(p.home() + "/bin/java"));
        line.accept("UNLOCK=" + shellQuote(String.join(" ", p.unlock())));
        line.accept("PANEL_PID=" + p.pid());
        line.accept("PORT=" + Math.max(0, p.port()));
        line.accept("LISTENER_USER=" + shellQuote(p.listenerUser()));
        line.accept("SERVICE=" + (p.service() ? 1 : 0));
        line.accept("WEB_SUPERVISOR_PIDFILE=" + shellQuote(p.webSupervisorPidFile()));
        line.accept("WAY_BACK=''");
        line.accept("UPGRADE_RC=1");
        line.accept("DO_UPGRADE=1");
        line.accept("");
        line.accept("# The protections the plan removes, put back on what is still installed.");
        line.accept("relock() {");
        line.accept("  for NAME in $UNLOCK; do");
        line.accept("    pkg info -e \"$NAME\" || continue");
        line.accept("    if pkg lock -y \"$NAME\" >/dev/null 2>&1; then " + echo(I18n.tr("server.um.jvs.relocked"))
                + "; else " + echo(I18n.tr("server.um.jvs.relockFailed")) + "; fi");
        line.accept("  done");
        line.accept("}");
        line.accept("");
        line.accept(echo(I18n.tr("server.um.jvs.s1")));
        line.accept("# The fast compression: the usual one took over nine minutes for this package on a slow machine, instead of");
        line.accept("# seven seconds, with the update standing halfway all that time.");
        line.accept("if pkg create -l fast -o \"$BACKUP_DIR\" \"$PKG\" || pkg create -o \"$BACKUP_DIR\" \"$PKG\"; then");
        line.accept("  # pkg create makes .pkg on recent versions and .txz on older ones: the way back is not");
        line.accept("  # tied to an extension, otherwise it would disappear for no reason.");
        line.accept("  WAY_BACK=$(ls -1 \"$BACKUP_DIR\"/\"$PKG\"-* 2>/dev/null | head -1)");
        line.accept("  if [ -n \"$WAY_BACK\" ]; then " + echo(I18n.tr("server.um.jvs.wayBack"))
                + "; else " + echo(I18n.tr("server.um.jvs.noFile")) + "; DO_UPGRADE=0; fi");
        line.accept("else");
        line.accept("  " + echo(I18n.tr("server.um.jvs.createFailed")) + "; DO_UPGRADE=0");
        line.accept("fi");
        line.accept("");
        line.accept(echo(I18n.tr("server.um.jvs.s2")));
        line.accept("if [ $DO_UPGRADE -eq 1 ]; then");
        line.accept("  for NAME in $UNLOCK; do pkg unlock -y \"$NAME\"; done");
        line.accept("  # Only the download (-F): the panel still answers, and the packages stay as they are.");
        line.accept("  if ! pkg upgrade -F -y \"$PKG\"; then " + echo(I18n.tr("server.um.jvs.fetchFailed")) + "; DO_UPGRADE=0; fi");
        line.accept("fi");
        line.accept("if [ $DO_UPGRADE -eq 0 ]; then");
        line.accept("  relock");
        line.accept("  " + echo(I18n.tr("server.um.jvs.cancelRestart")));
        line.accept("fi");
        line.accept("");
        line.accept(echo(I18n.tr("server.um.jvs.s3")));
        line.accept("kill \"$PANEL_PID\" 2>/dev/null");
        line.accept("i=0");
        line.accept("while kill -0 \"$PANEL_PID\" 2>/dev/null; do");
        line.accept("  i=$((i+1)); [ $i -ge 45 ] && break; sleep 1");
        line.accept("done");
        line.accept("if kill -0 \"$PANEL_PID\" 2>/dev/null; then");
        line.accept("  " + echo(I18n.tr("server.um.jvs.forceKill")));
        line.accept("  kill -9 \"$PANEL_PID\" 2>/dev/null; sleep 2");
        line.accept("fi");
        line.accept(echo(I18n.tr("server.um.jvs.stopped")));
        line.accept("# The root part stops the web part on its way out; killed by force it cannot, and a web part left");
        line.accept("# running would keep the port and the old JVM. Its supervisor is recognised by its title.");
        line.accept("if [ -n \"$WEB_SUPERVISOR_PIDFILE\" ]; then");
        line.accept("  WEB_SUPERVISOR=$(cat \"$WEB_SUPERVISOR_PIDFILE\" 2>/dev/null)");
        // Its owner too: the pidfile is in daemoxcp_mail's folder, so a pid in it is believed only if the process is
        // a supervisor run by daemoxcp_mail (never a process of root's).
        line.accept("  if [ -n \"$WEB_SUPERVISOR\" ] && ps -o user= -o command= -p \"$WEB_SUPERVISOR\" 2>/dev/null | grep -qE '^"
                + PanelSeparation.USER + " +daemon: " + title + "\\['; then");
        line.accept("    kill \"$WEB_SUPERVISOR\" 2>/dev/null");
        line.accept("    k=0; while kill -0 \"$WEB_SUPERVISOR\" 2>/dev/null && [ $k -lt 30 ]; do k=$((k+1)); sleep 1; done");
        line.accept("    kill -0 \"$WEB_SUPERVISOR\" 2>/dev/null && kill -9 \"$WEB_SUPERVISOR\" 2>/dev/null");
        line.accept("    " + echo(I18n.tr("server.um.jvs.webStopped")));
        line.accept("  fi");
        line.accept("fi");
        line.accept("");
        line.accept(echo(I18n.tr("server.um.jvs.s4")));
        line.accept("if [ $DO_UPGRADE -eq 1 ]; then");
        line.accept("  if pkg upgrade -y \"$PKG\"; then UPGRADE_RC=0; else " + echo(I18n.tr("server.um.jvs.upgradeFailed")) + "; fi");
        line.accept("fi");
        line.accept("");
        line.accept(echo(I18n.tr("server.um.jvs.s5")));
        line.accept("if \"$JAVA\" -version 2>&1; then");
        line.accept("  " + echo(I18n.tr("server.um.jvs.javaOk")));
        line.accept("elif [ -n \"$WAY_BACK\" ]; then");
        line.accept("  " + echo(I18n.tr("server.um.jvs.javaKo")));
        line.accept("  if pkg add -f \"$WAY_BACK\"; then " + echo(I18n.tr("server.um.jvs.prevBack"))
                + "; else " + echo(I18n.tr("server.um.jvs.restoreFailed")) + "; fi");
        line.accept("  \"$JAVA\" -version 2>&1 || " + echo(I18n.tr("server.um.jvs.javaStillKo")));
        line.accept("  UPGRADE_RC=1");
        line.accept("else");
        line.accept("  " + echo(I18n.tr("server.um.jvs.javaStillKo")));
        line.accept("fi");
        line.accept("");
        line.accept(echo(I18n.tr("server.um.jvs.s6")));
        line.accept("relock");
        line.accept("mkdir -p " + shellQuote(java.nio.file.Paths.get(p.panelLog()).getParent().toString()));
        line.accept("# The log is appended forever: above 10 MB it is set aside, so it does not grow");
        line.accept("# without end and a copy of what was there before still remains.");
        line.accept("if [ -f " + shellQuote(p.panelLog()) + " ] && [ $(stat -f %z " + shellQuote(p.panelLog()) + ") -gt 10485760 ]; then");
        line.accept("  mv " + shellQuote(p.panelLog()) + " " + shellQuote(p.panelLog() + ".1"));
        line.accept("fi");
        line.accept("cd " + shellQuote(p.dir()) + " || " + echo(I18n.tr("server.um.jvs.noCd", java.util.Map.of("d", String.valueOf(p.dir())))));
        line.accept(p.startLine());
        line.accept("");
        line.accept(echo(I18n.tr("server.um.jvs.s7")));
        line.accept("PANEL_UP=1");
        line.accept("if [ \"$PORT\" -gt 0 ]; then");
        line.accept("  # Who holds the port, and whether an HTTPS server answers there (any status: the panel answers only");
        line.accept("  # to its name). -46l and not -4l: the JVM can open the socket in IPv6. The sixth column is the");
        line.accept("  # local address; its end is the port.");
        line.accept("  j=0; USER_NOW=''");
        line.accept("  while [ $j -lt 180 ]; do");
        line.accept("    USER_NOW=$(sockstat -46l -p \"$PORT\" 2>/dev/null | awk -v p=\"$PORT\" 'NR > 1 && $6 ~ (\"[:.]\" p \"$\") { print $1; exit }')");
        line.accept("    if [ -n \"$USER_NOW\" ] && curl -sk -m 5 -o /dev/null \"https://127.0.0.1:$PORT/index\"; then PANEL_UP=0; break; fi");
        line.accept("    j=$((j+1)); sleep 1");
        line.accept("  done");
        line.accept("  if [ $PANEL_UP -eq 0 ]; then " + echo(I18n.tr("server.um.jvs.listening", java.util.Map.of("port", String.valueOf(p.port()))))
                + "; else " + echo(I18n.tr("server.um.jvs.notListening", java.util.Map.of("port", String.valueOf(p.port())))) + "; fi");
        line.accept("  # Separated, the port must be held by the web part's user again: held by root, the panel came back");
        line.accept("  # without the separation, and that is not the state it was in.");
        line.accept("  if [ $PANEL_UP -eq 0 ] && [ -n \"$LISTENER_USER\" ] && [ \"$USER_NOW\" != \"$LISTENER_USER\" ]; then");
        line.accept("    " + echo(I18n.tr("server.um.jvs.wrongUser", java.util.Map.of("port", String.valueOf(p.port())))) + "; PANEL_UP=1");
        line.accept("  fi");
        line.accept("else");
        line.accept("  " + echo(I18n.tr("server.um.jvs.noPort")) + "; PANEL_UP=2");
        line.accept("fi");
        line.accept("# Started by the service, the service must see it again (its pidfile): otherwise a stop would not");
        line.accept("# stop it and a start would start a second one.");
        line.accept("if [ $SERVICE -eq 1 ] && ! /usr/sbin/service " + UpdateManager.RC_NAME + " status >/dev/null 2>&1; then");
        line.accept("  " + echo(I18n.tr("server.um.jvs.serviceBlind")) + "; PANEL_UP=1");
        line.accept("fi");
        line.accept("");
        line.accept("if [ $DO_UPGRADE -eq 0 ]; then");
        line.accept("  echo \"=== OUTCOME: CANCELLED ($(date -u '+%Y-%m-%d %H:%M:%S UTC')) ===\"");
        line.accept("elif [ $UPGRADE_RC -eq 0 ] && [ $PANEL_UP -eq 0 ]; then");
        line.accept("  echo \"=== OUTCOME: SUCCEEDED ($(date -u '+%Y-%m-%d %H:%M:%S UTC')) ===\"");
        line.accept("  " + echo(I18n.tr("server.um.jvs.keepBack")));
        line.accept("  " + echo(I18n.tr("server.um.jvs.panelLog", java.util.Map.of("f", String.valueOf(p.panelLog())))));
        line.accept("else");
        line.accept("  echo \"=== OUTCOME: TO CHECK ($(date -u '+%Y-%m-%d %H:%M:%S UTC')) ===\"");
        line.accept("  echo \"upgrade=$UPGRADE_RC  panel_up=$PANEL_UP  way_back=$WAY_BACK\"");
        line.accept("fi");
        return s.toString();
    }

    /**
     * An "echo" line for a script: the text in single quotes, so the shell expands
     * nothing inside it; the {UPPERCASE} placeholders become shell variables.
     */
    private static String echo(String text) {
        StringBuilder sb = new StringBuilder("echo ");
        Matcher m = Pattern.compile("\\{([A-Z_]{1,20})\\}").matcher(text);
        int last = 0;
        while (m.find()) {
            sb.append(shellQuote(text.substring(last, m.start()))).append("\"$").append(m.group(1)).append('"');
            last = m.end();
        }
        return sb.append(shellQuote(text.substring(last))).toString();
    }

    private static String shellQuote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }
}
