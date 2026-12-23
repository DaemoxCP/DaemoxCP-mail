package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Paths;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.daemoxcp.mail.util.WholeFile;
import org.json.JSONObject;

/**
 * Whether the panel starts with the server, and its start script written or removed.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class PanelBootStart {

    private PanelBootStart() {}

    /** Two sentences in a note, without blank lines if the second one is missing. */
    private static String joinNotes(String a, String b) {
        return b == null || b.isEmpty() ? a : a + "\n\n" + b;
    }

    /**
     * Does the panel come back up on its own after a server restart?
     *
     * The answer already existed, but only INSIDE restartServer(): it served to refuse a
     * restart, and it was never told to anyone. So the most important fact - whether the
     * panel switches back on or not - was discovered only by trying to restart, that is at the
     * worst moment to discover it.
     *
     * It matters more than it seems: inside the web server live the DKIM rotation
     * scheduler, the automatic certificate renewal and the periodic report. If the panel does not
     * restart, those things do not break - they stop where they are, and nobody reports it.
     */
    public static JSONObject autoStart() {
        JSONObject r = new JSONObject();
        try {
            String path = UpdateManager.ok("test -f \"$1\"", 10, PanelRcScript.PATH)
                    ? PanelRcScript.PATH
                    : (UpdateManager.ok("test -f /etc/rc.d/\"$1\"", 10, UpdateManager.RC_NAME) ? "/etc/rc.d/" + UpdateManager.RC_NAME : null);
            boolean installed = path != null;
            String enabledBy = UpdateManager.sh("sysrc -n \"$1\"_enable 2>/dev/null", 20, UpdateManager.RC_NAME).trim();
            boolean enabled = "YES".equalsIgnoreCase(enabledBy) || "yes".equalsIgnoreCase(enabledBy)
                    || "true".equalsIgnoreCase(enabledBy) || "1".equals(enabledBy);
            r.put("success", true)
             .put("installed", installed)
             .put("enabled", enabled)
             .put("active", installed && enabled)
             .put("path", path == null ? "" : path)
             .put("sysrcValue", enabledBy);
            r.put("reason", installed && enabled
                ? I18n.tr("server.um.autoStart.1")
                : !installed
                  ? I18n.tr("server.um.autoStart.2")
                  : I18n.tr("server.um.x.rcNotEnabled", java.util.Map.of("v", String.valueOf(enabledBy.isEmpty() ? I18n.tr("server.um.x.notSet") : enabledBy))));
            return r;
        } catch (Exception e) {
            // "I could not check" is not "all is well": whoever reads must see it.
            return r.put("success", false).put("active", false)
                    .put("reason", I18n.tr("server.um.autoStart.3", java.util.Map.of("message", ErrorText.detail("autoStart", e))));
        }
    }

    /**
     * Removes the automatic start: disables daemoxcp_mail_enable and removes the rc.d script.
     *
     * It does NOT stop the panel. If you are reading these lines from a panel started by the
     * service, that process keeps running: slamming the door in its face while you press the
     * button would be absurd. The only change is that at the next restart it does not come back up -
     * and with it the DKIM rotation scheduler, the certificate renewal and the
     * periodic report do not come back up either.
     *
     * Three precautions, all learned at someone else's expense:
     *
     *  - Before deleting, a COPY is made, and if the copy fails nothing is deleted. An
     *    rc.d script deleted without a copy can only be rewritten by reinstalling it.
     *  - "sysrc -x" on a variable that does not exist has an undocumented outcome: in that case
     *    it is not even called. No blind commands are given to a boot
     *    configuration file.
     *  - The verdict is NOT read from exit codes: "sysrc -n" is read again and the file is
     *    checked again. A command that "succeeds" without having done the thing is the most
     *    common way of telling oneself that it went well.
     *
     * @param run false = preview, touches nothing.
     */
    public static JSONObject removePanelRcScript(boolean run) {
        JSONObject r = new JSONObject();
        try {
            JSONObject before = autoStart();
            r.put("before", before);
            String path = before.optString("path", "");
            boolean installed = before.optBoolean("installed", false);
            String value = before.optString("sysrcValue", "").trim();
            boolean variableExists = !value.isEmpty();

            String copy = DataFolderRename.NEW + "/" + UpdateManager.RC_NAME + ".rc.removed";
            r.put("path", path).put("copy", copy)
             .put("installed", installed).put("variableExists", variableExists);

            // Whoever is removing the panel's automatic start must know that the locks
            // stay: it is the only point where the question arises by itself.
            String locksWarning = PackageLocks.locksStayWarning();
            if (!locksWarning.isEmpty()) r.put("locksStay", locksWarning);

            if (!installed && !variableExists)
                return r.put("success", true).put("executed", false).put("nothingToDo", true)
                        .put("note", joinNotes(I18n.tr("server.um.removePanelRcScript.1"), locksWarning));

            if (!run)
                return r.put("success", true).put("executed", false)
                        .put("note", joinNotes(I18n.tr("server.um.x.rcRmPreview", java.util.Map.of("actions", String.valueOf((variableExists ? I18n.tr("server.um.x.rcRmVar") : "")
                                + (variableExists && installed ? " " + I18n.tr("server.um.x.and") + " " : "")
                                + (installed ? I18n.tr("server.um.x.rcRmFile", java.util.Map.of("file", String.valueOf(path), "copy", String.valueOf(copy))) : "")))), locksWarning));

            UpdateManager.ok("mkdir -p /var/db/daemoxcp-mail", 20);

            // 1. The copy BEFORE everything: if it fails, nothing goes on.
            if (installed) {
                UpdateManager.ok("cp -p \"$1\" \"$2\"", 20, path, copy);
                if (!UpdateManager.ok("test -s \"$1\"", 10, copy))
                    return r.put("success", false)
                            .put("error", I18n.tr("server.um.removePanelRcScript.2", java.util.Map.of("path", String.valueOf(path), "copy", String.valueOf(copy))));
                r.put("copyDone", true);
            }

            // 2. The variable, only if it really exists.
            if (variableExists) UpdateManager.ok("sysrc -x \"$1\"_enable", 30, UpdateManager.RC_NAME);

            // 3. Lo script.
            if (installed) UpdateManager.ok("rm -f \"$1\"", 20, path);

            // 4. The verdict: it is READ AGAIN, not inferred from the exit codes.
            JSONObject after = autoStart();
            r.put("after", after);
            boolean fileStays = after.optBoolean("installed", false);
            boolean varStays = !after.optString("sysrcValue", "").trim().isEmpty();
            if (fileStays || varStays) {
                java.util.List<String> stays = new java.util.ArrayList<>();
                if (fileStays) stays.add(I18n.tr("server.um.removePanelRcScript.3", java.util.Map.of("path", String.valueOf(path))));
                if (varStays) stays.add(I18n.tr("server.um.x.rcVarStill", java.util.Map.of("v", String.valueOf(after.optString("sysrcValue", "")))));
                return r.put("success", false)
                        .put("error", I18n.tr("server.um.x.rcRmIncomplete", java.util.Map.of("stays", String.valueOf(String.join("; ", stays)), "copy", String.valueOf(copy))));
            }

            return r.put("success", true).put("executed", true)
                    .put("note", joinNotes(I18n.tr("server.um.removePanelRcScript.4", java.util.Map.of("copy", String.valueOf(copy))), locksWarning));
        } catch (Exception e) {
            return r.put("success", false).put("error", I18n.tr("server.um.removePanelRcScript.5", java.util.Map.of("message", ErrorText.detail("removePanelRcScript", e))));
        }
    }

    /**
     * The panel's rc.d script: content, and installation on request.
     *
     * It is needed because today, if the server restarts for any reason, the panel stays
     * off and nobody reports it. With this it comes back up on its own, in --web mode.
     *
     * Structure taken from the official article "Practical rc.d scripting in BSD" in the
     * FreeBSD documentation: the PROVIDE/REQUIRE/KEYWORD lines for rcorder, the inclusion of
     * /etc/rc.subr, name, rcvar, load_rc_config and run_rc_command.
     *
     * Two choices that the documentation itself suggests:
     *  - the panel is NOT a daemon: it stays in the foreground. The documentation says that in such
     *    cases one defines a custom start_cmd, and here daemon(8) is used to detach it, with -p
     *    for the pidfile and -o for the log.
     *  - procname is the path of java, not /usr/sbin/daemon: rc.subr compares the pid in the
     *    pidfile with procname, and daemon -p writes the pid of the CHILD - which after the exec is
     *    java. Getting this wrong, "service daemoxcp_mail status" would always say it is not running.
     *
     * REQUIRE stays LOGIN and nothing else: the panel tolerates MySQL being down (it reports it and
     * carries on), so tying it to mysql would make it more fragile without gaining anything.
     */
    public static JSONObject panelRcScript(boolean run) {
        JSONObject r = new JSONObject();
        try {
            String dir = System.getProperty("user.dir", "");
            String jar = JavaUpdate.jarPath();
            String binJava = System.getProperty("java.home", "") + "/bin/java";
            if (jar.isEmpty())
                return r.put("success", false)
                        .put("error", I18n.tr("server.um.panelRcScript.1"));
            StringBuilder option = new StringBuilder();
            for (String o : java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments()) {
                if (o.startsWith("-agentlib") || o.startsWith("-javaagent") || o.startsWith("-Xdebug")) continue;
                option.append(' ').append(o);
            }
            String path = PanelRcScript.PATH;
            r.put("path", path).put("dir", dir).put("jar", jar).put("java", binJava);
            String text = PanelRcScript.text(dir, binJava, jar, option.toString().trim());
            r.put("text", text);

            boolean exists = UpdateManager.ok("test -f \"$1\"", 10, path);
            String enabled = UpdateManager.sh("sysrc -n \"$1\"_enable 2>/dev/null", 20, UpdateManager.RC_NAME).trim();
            r.put("exists", exists).put("enabled", enabled);
            if (!run) return r.put("success", true).put("executed", false);

            // Checks the syntax BEFORE putting it where the system will run it at startup:
            // a broken rc.d script can stop the boot sequence.
            String tmp = DataFolderRename.NEW + "/" + UpdateManager.RC_NAME + ".rc.test";
            UpdateManager.ok("mkdir -p /var/db/daemoxcp-mail", 20);
            Files.writeString(Paths.get(tmp), text);
            String syntaxCheck = UpdateManager.sh("sh -n \"$1\" 2>&1", 30, tmp).trim();
            if (!syntaxCheck.isEmpty()) {
                UpdateManager.ok("rm -f \"$1\"", 15, tmp);
                return r.put("success", false)
                        .put("error", I18n.tr("server.um.panelRcScript.3", java.util.Map.of("syntax", String.valueOf(syntaxCheck))));
            }
            if (exists) UpdateManager.ok("cp -p \"$1\" \"$2\"/\"$3\".rc.previous", 20, path, DataFolderRename.NEW, UpdateManager.RC_NAME);
            WholeFile.write(Paths.get(path), text);
            UpdateManager.ok("chmod 755 \"$1\"", 15, path);
            UpdateManager.ok("rm -f \"$1\"", 15, tmp);
            boolean sysrc = UpdateManager.ok("sysrc \"$1\"_enable=YES", 30, UpdateManager.RC_NAME);

            // The test that matters: does rc.subr load it without errors?
            String test = UpdateManager.sh("service \"$1\" rcvar 2>&1", 30, UpdateManager.RC_NAME).trim();
            boolean loaded = test.contains(UpdateManager.RC_NAME + "_enable");
            return r.put("success", true).put("executed", true)
                    .put("enabledNow", sysrc ? UpdateManager.sh("sysrc -n \"$1\"_enable 2>/dev/null", 20, UpdateManager.RC_NAME).trim() : "?")
                    .put("loaded", loaded).put("rcvar", test)
                    .put("note", I18n.tr("server.um.panelRcScript.4"));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("panelRcScript", e));
        }
    }
}
