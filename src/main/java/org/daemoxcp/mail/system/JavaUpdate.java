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
    /**
     * Names the copy of the Java of before, from the moment the panel stops for the new one until it has answered on it:
     * there at the server's start, that copy is put back (PanelRcScript.JAVA_BACK).
     */
    static final String WAY_BACK = JDK_DIR + "/way-back";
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
        // Each word as sh reads it back: the restart line is a script, and a folder or an option with a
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
            // The copy, the packages downloaded and the new files beside the old ones until pkg changes them over.
            long needed = large * 2 + 512;
            if (large > 0 && free < needed) {
                UpdateManager.addCheck(checks, "space", I18n.tr("server.um.javaPreflight.10"), "block",
                        I18n.tr("server.um.javaPreflight.11", java.util.Map.of("p", String.valueOf(needed), "free", String.valueOf(free))));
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
     * @param from         the version installed now, and {@code to} the one of the approved plan
     * @param wayBackFile  names the copy of the Java of now while the new one has not been answered on (WAY_BACK_FILE)
     * @param list         the on-disk list of unlocked packages, which the script takes away when they are protected
     *                     again, and {@code listRecord} the file next to it
     * @param jarName      the name of the panel's jar: its processes are recognised by it
     * @param port         the port the panel answers on now (of the web part, if separated)
     * @param startedFile  where a panel whose start is complete writes its pid (StartedMark); empty if it cannot
     * @param listenerUser the user that must hold that port after the restart (daemoxcp_mail if separated), or empty
     * @param webSupervisorPidFile the pidfile of the web part's supervisor, or empty if the panel is not separated
     * @param panelLog     the panel log (PANEL_LOG; another one only in the tests)
     * @param stopWait     how many seconds a process has to stop by itself, and {@code startWait} the panel to answer
     */
    record JavaScriptPlan(String pkg, String from, String to, String home, String backupDir, String wayBackFile, String log,
                          String list, String listRecord, long pid, String jarName, java.util.List<String> unlock,
                          String startLine, String dir, boolean service, int port, String startedFile, String listenerUser,
                          String webSupervisorPidFile, String panelLog, int stopWait, int startWait) { }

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

            // Without it the script could not tell whether the panel answers on the new Java, and would not know when to go back.
            if (port <= 0) return new JSONObject().put("success", false).put("error", I18n.tr("server.um.startJavaUpdateNow.7"));

            String script = javaUpdateScript(new JavaScriptPlan(pkg, pf.optString("current"), pf.optString("available"),
                    pf.optString("home"), bk, WAY_BACK, log, PackageQueue.list.toString(), PackageQueue.jobRecordPath().toString(),
                    pid, Paths.get(st.getString("jar")).getFileName().toString(), unlock, st.getString("line"), st.getString("dir"),
                    st.optBoolean("service"), port, StartedMark.present() ? StartedMark.file().toString() : "", listenerUser, webSupervisor, PANEL_LOG, 45, 180));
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
            // The turn is given back once the script is seen at work (its log is its first act): between the two, the panel's
            // own round would find a list that nobody holds and close it.
            for (int i = 0; i < 100 && !Files.exists(Paths.get(log)); i++) Thread.sleep(100);
            return new JSONObject().put("success", true).put("log", log)
                    .put("note", st.getString("note"));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("startJavaUpdateNow", e));
        }
    }

    /**
     * The Java update in progress now, or null: the list of unlocked packages written for the script, and the script at
     * work. The list stays until the script ends, also while the panel started on the new Java is asked for an answer:
     * no other job may begin, because the panel may be stopped again to go back.
     */
    static JSONObject javaUpdateInProgress() {
        if (!PackageQueue.statePresent() || !PackageQueue.jobRecord().optBoolean("expectsRestart")
                || PackageQueue.javaScript.get() != Script.WORKING) return null;
        JSONObject st = javaUpdateStatus();
        return st.optBoolean("present") && !st.optBoolean("finished") ? st : null;
    }

    /** How the last Java upgrade's script is: it said its outcome (or there was none), it works, or it was cut. */
    enum Script { ENDED, WORKING, CUT }

    static Script script() {
        // At work first: in its first moment it has no log of its own yet, and the last one is an earlier update's.
        if (UpdateManager.ok("pgrep -qa -U 0 -f \"^/bin/sh $1/.*/upgrade-jdk[.]sh\"", 15, JDK_DIR)) return Script.WORKING;
        Path log = lastLog();
        return log == null ? Script.ENDED : script(textOf(log), false);
    }

    /** Where the scripts' folders and logs are; a test may put another in its place. */
    static Path logs = Path.of(JDK_DIR);

    /**
     * At the start: of the Java of before the last copy is kept, the one of the way back. Until 1.0.9 every update left its
     * package, some 185 MB, for ever (740 MB on a real server, 28/12/2026). The logs stay; so does a folder with anything the
     * panel did not put there. Nothing is done while an update works, was cut, or has not been answered on.
     */
    public static void forgetOldCopies() {
        try {
            if (!Files.isDirectory(logs, java.nio.file.LinkOption.NOFOLLOW_LINKS) || script() != Script.ENDED
                    || Files.exists(logs.resolve(Path.of(WAY_BACK).getFileName()), java.nio.file.LinkOption.NOFOLLOW_LINKS)) return;
            java.util.List<Path> copies = new ArrayList<>();
            try (var all = Files.list(logs)) {
                for (Path d : all.filter(f -> f.getFileName().toString().matches("[0-9]{8}-[0-9]{6}") && Files.isDirectory(f, java.nio.file.LinkOption.NOFOLLOW_LINKS)).toList())
                    if (!packages(d).isEmpty()) copies.add(d);
            }
            copies.sort(java.util.Comparator.comparing((Path d) -> d.getFileName().toString()).reversed());
            int gone = 0;
            for (Path d : copies.subList(Math.min(1, copies.size()), copies.size())) {
                for (Path p : packages(d)) Files.delete(p);
                Files.deleteIfExists(d.resolve("upgrade-jdk.sh"));
                try (var left = Files.list(d)) { if (left.findAny().isEmpty()) Files.delete(d); }
                gone++;
            }
            if (gone > 0) UpdateManager.LOGGER.info("[JavaUpdate] DONE: " + gone + " packages of older Java removed, the last one stays for the way back: " + copies.getFirst());
        } catch (java.io.IOException | RuntimeException e) {
            UpdateManager.LOGGER.log(java.util.logging.Level.WARNING, "[JavaUpdate] the older copies of Java were not removed", e);
        }
    }

    private static java.util.List<Path> packages(Path folder) throws java.io.IOException {
        try (var all = Files.list(folder)) {
            return all.filter(f -> f.getFileName().toString().endsWith(".pkg") && Files.isRegularFile(f, java.nio.file.LinkOption.NOFOLLOW_LINKS)).toList();
        }
    }

    /** The log written last, or null. */
    private static Path lastLog() {
        try (var all = Files.list(logs)) {
            return all.filter(f -> f.getFileName().toString().endsWith(".log") && Files.isRegularFile(f, java.nio.file.LinkOption.NOFOLLOW_LINKS))
                    .max(java.util.Comparator.comparingLong(f -> f.toFile().lastModified())).orElse(null);
        } catch (java.io.IOException e) {
            return null;     // no folder: no update of Java yet
        }
    }

    /**
     * What the script wrote. A log from before 2026-10-29 has the old markers: they are brought to the current names (data
     * file), then only those are looked at. The bytes are read as they are: pkg's output is not the panel's.
     */
    private static String textOf(Path log) {
        String text;
        try { text = new String(Files.readAllBytes(log), java.nio.charset.StandardCharsets.UTF_8); }
        catch (java.io.IOException e) { return ""; }
        for (String[] m : LegacyNames.pairs("javaScriptOutcomes")) text = text.replace(m[0], m[1]);
        return text;
    }

    /** Pure. */
    static Script script(String log, boolean alive) {
        return alive ? Script.WORKING : log.contains("=== OUTCOME:") ? Script.ENDED : Script.CUT;
    }

    /** The outcomes as the script writes them, and the text the reader sees in their place. */
    private static final java.util.Map<String, String> OUTCOMES = java.util.Map.of(
            "SUCCEEDED", "server.um.jvs.outcomeOk", "CANCELLED", "server.um.jvs.outcomeCancelled",
            "BACK", "server.um.jvs.outcomeBack", "TO CHECK", "server.um.jvs.outcomeCheck");
    private static final Pattern OUTCOME = Pattern.compile("(?m)^=== OUTCOME: (" + String.join("|", OUTCOMES.keySet()) + ")\\b"),
            VERSIONS = Pattern.compile("(?m)^package=([A-Za-z0-9._+-]+) from=(\\S+) to=(\\S+)$"),
            RESULT = Pattern.compile("(?m)^result=([a-z_]*)$");

    private static String outcomeOf(String text) {
        Matcher m = OUTCOME.matcher(text);
        return m.find() ? m.group(1) : "";
    }

    /** The last report left by the script, to be read again once the panel is back up. */
    public static JSONObject javaUpdateStatus() {
        try {
            Path last = lastLog();
            if (last == null) return new JSONObject().put("success", true).put("present", false);
            String text = textOf(last), outcome = outcomeOf(text);
            // The markers stay fixed in the file; to the reader they are shown in their language
            String shown = OUTCOME.matcher(text).replaceAll(m -> Matcher.quoteReplacement("=== " + I18n.tr(OUTCOMES.get(m.group(1)))));
            return new JSONObject().put("success", true).put("present", true)
                    .put("file", last.toString()).put("text", shown).put("finished", !outcome.isEmpty())
                    .put("succeeded", outcome.equals("SUCCEEDED")).put("outcome", outcome);
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("javaUpdateStatus", e));
        }
    }

    /** How long the Updates page tells how the last update of Java went: one that went well, any other. */
    static final java.time.Duration TOLD_DONE = java.time.Duration.ofHours(1), TOLD = java.time.Duration.ofDays(3);

    /** Why it did not go as asked, as the script writes it after "result=": the page has the words. */
    static final java.util.Set<String> REASONS = java.util.Set.of("copy", "download", "install", "broken", "panel", "not_started",
            "no_java", "interrupted");

    /**
     * How the last update of the panel's Java went, for the top of the Updates page: whoever started it was signed out by
     * the panel's restart. null while one is at work, if there was none, if it is too long ago, or if its log is of a
     * version that did not write what is needed.
     */
    static JSONObject last() { return last(java.time.Instant.now()); }

    static JSONObject last(java.time.Instant now) {
        Path log = lastLog();
        if (log == null) return null;
        String text = textOf(log), outcome = outcomeOf(text);
        Matcher v = VERSIONS.matcher(text), r = RESULT.matcher(text);
        if (!v.find() || (outcome.isEmpty() && PackageQueue.javaScript.get() == Script.WORKING)) return null;
        String reason = r.find() && REASONS.contains(r.group(1)) ? r.group(1) : "";
        String state = switch (outcome) {
            case "SUCCEEDED" -> "done";
            case "CANCELLED" -> "unchanged";
            case "BACK" -> "back";
            case "TO CHECK" -> "failed";
            default -> "interrupted";
        };
        boolean well = state.equals("done") && reason.isEmpty();
        java.time.Instant at = java.time.Instant.ofEpochMilli(log.toFile().lastModified());
        if (at.plus(well ? TOLD_DONE : TOLD).isBefore(now)) return null;
        JSONObject o = new JSONObject().put("state", state).put("reason", reason).put("from", v.group(2)).put("to", v.group(3))
                .put("updatedUtc", at.truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString());
        if (!well) {
            String shown = javaUpdateStatus().optString("text");
            o.put("log", shown.length() > 60_000 ? shown.substring(shown.length() - 60_000) : shown);
        }
        return o;
    }

    /**
     * The end of an update whose script was cut (the power, the whole script killed), once the panel in service has put the
     * packages in order: its log says how it ended, in the script's own way. The panel answers on the Java that is there,
     * so the copy is no longer to be put back at the server's next start. What a killed pkg had unpacked beside the real
     * files, and not yet put in their place, goes too. Called with the package turn held and no pkg at work.
     */
    static void closeCut() {
        String home = System.getProperty("java.home", "");
        closeCut(home.startsWith("/usr/local/openjdk") ? home : "");
    }

    static void closeCut(String home) {
        Path log = lastLog();
        if (log == null) return;
        String text = textOf(log);
        if (!outcomeOf(text).isEmpty()) return;
        try {
            Files.deleteIfExists(logs.resolve(Path.of(WAY_BACK).getFileName()));
            Matcher v = VERSIONS.matcher(text);
            String now = v.find() ? UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 60, v.group(1)).trim() : "";
            boolean done = !now.isEmpty() && now.equals(v.group(3));
            if (!home.isEmpty())
                UpdateManager.sh("find \"$1\" ! -type d -name '.pkgtemp.*' -delete 2>&1", 120, home);
            Files.writeString(log, "\n" + I18n.tr("server.um.jvs.closed") + "\nresult=interrupted\n=== OUTCOME: " + (done ? "SUCCEEDED" : "CANCELLED")
                    + " (" + java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString().replace('T', ' ').replace("Z", " UTC")
                    + ") ===\n", java.nio.file.StandardOpenOption.APPEND);
        } catch (java.io.IOException e) {
            UpdateManager.LOGGER.log(java.util.logging.Level.WARNING, "[JavaUpdate] the interrupted update's log could not be closed", e);
        }
    }

    /** The script inside the jar: {{values}}, {{start}} and one {{say:key}} for each line it prints. */
    static final String RESOURCE = "/upgrade/daemoxcp-mail-java.sh";

    private static final Pattern SAY = Pattern.compile("\\{\\{say:([A-Za-z0-9_.]+)\\}\\}");

    /**
     * The detached script that updates the JVM ({@value #RESOURCE}, which says what it does and in which order), with
     * this update's values and texts in it.
     *
     * The lines it prints are in the language of whoever started the update; the "package=", "result=" and
     * "=== OUTCOME: ... ===" lines stay fixed, because last() and javaUpdateStatus() read them again. An {UPPERCASE}
     * placeholder in the texts is a variable of the script (echo): JavaUpdateScriptTest checks that each one is
     * assigned in it.
     */
    static String javaUpdateScript(JavaScriptPlan p) {
        // The title of the web supervisor, and the previous ones: the web part was started by the version that is
        // running.
        String supervisor = "^" + PanelSeparation.USER + " +daemon: (" + String.join("|", PanelSeparation.titles()) + ")\\[";
        StringBuilder v = new StringBuilder();
        java.util.function.BiConsumer<String, String> value = (name, text) -> v.append(name).append('=').append(shellQuote(text)).append('\n');
        value.accept("PKG", p.pkg());
        value.accept("FROM", p.from());
        value.accept("TO", p.to());
        value.accept("UNLOCK", String.join(" ", p.unlock()));
        value.accept("JAVA_HOME_DIR", p.home());
        value.accept("JAVA", p.home() + "/bin/java");
        value.accept("BACKUP_DIR", p.backupDir());
        value.accept("WAY_BACK", "");
        value.accept("WAY_BACK_FILE", p.wayBackFile());
        value.accept("LOG", p.log());
        value.accept("LIST", p.list());
        value.accept("LIST_RECORD", p.listRecord());
        value.accept("PANEL_PID", String.valueOf(p.pid()));
        value.accept("PANEL_DIR", p.dir());
        value.accept("PANEL_LOG", p.panelLog());
        value.accept("JAR_NAME", p.jarName());
        value.accept("PORT", String.valueOf(p.port()));
        value.accept("STARTED_FILE", p.startedFile());
        value.accept("LISTENER_USER", p.listenerUser());
        value.accept("SERVICE", p.service() ? "1" : "0");
        value.accept("WEB_SUPERVISOR_PIDFILE", p.webSupervisorPidFile());
        value.accept("WEB_SUPERVISOR_IS", supervisor);
        value.accept("STOP_WAIT", String.valueOf(p.stopWait()));
        value.accept("START_WAIT", String.valueOf(p.startWait()));
        String text = resource().replace("{{values}}\n", v).replace("{{start}}", p.startLine());
        return SAY.matcher(text).replaceAll(m -> Matcher.quoteReplacement(echo(I18n.tr(m.group(1)))));
    }

    private static String resource() {
        try (java.io.InputStream in = JavaUpdate.class.getResourceAsStream(RESOURCE)) {
            if (in == null) throw new IllegalStateException(RESOURCE + " is not in the jar");
            return new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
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
