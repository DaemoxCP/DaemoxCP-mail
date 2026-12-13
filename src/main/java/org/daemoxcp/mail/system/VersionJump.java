package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Paths;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The release jump guided across its restarts: where it is, kept on disk, and the continuation after each restart.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class VersionJump {

    private VersionJump() {}


    /**
     * Verification after the release jump, comparing with what had been noted down BEFORE.
     *
     * "The system switched on" is not a verification: a service may not have restarted and
     * nobody notice it until someone tries to send a mail. Here the comparison is with
     * the inventory taken during the preparation - version, packages, services - because a
     * comparison needs two terms, and the first must be taken when things were working.
     */
    // ===================== guided continuation of the release jump =====================

    /** Where the panel remembers how far along the jump it is, to find it again after a restart. */
    private static final String VERSION_JUMP_STATE = "/var/db/daemoxcp-mail/system/version-jump.json";

    /**
     * What freebsd-update says to do, read by whoever runs it instead of by the user.
     *
     * freebsd-update has no exit code that distinguishes "finished" from "reboot and call me again":
     * it writes it in English, at the end of the output, and until now that line was read by the owner. The
     * three sentences below are the ones it really prints, seen on the server on 2026-08-31:
     *   - "Kernel updates have been installed.  Please reboot and run ... again"
     *   - "No updates are available to install."
     *   - "Installing updates... done."
     * When in doubt "again" is returned, that is it is run again: rerunning when it is not needed costs
     * a command and does no harm, stopping too early leaves the system halfway.
     */
    static String whatFreebsdUpdateAsks(String output) {
        String u = output == null ? "" : output.toLowerCase();
        if (u.contains("please reboot")) return "restart";
        // This is a DIFFERENT request from the "run me again", and it is in the same message:
        // "Completing this upgrade requires removing old shared object files. Please rebuild
        // all installed 3rd party software ... and then run 'freebsd-update install' again."
        // On 2026-08-31 the panel saw only the second half and carried on silently,
        // while the first half asked for the packages to be rebuilt. Two instructions in one
        // sentence: reading only one is worse than reading neither.
        if (u.contains("rebuild all installed 3rd party software")
                || u.contains("removing old shared object files")) return "rebuild";
        if (u.contains("no updates are available to install")
                || u.contains("no updates needed")) return "finished";
        if (u.contains("run '/usr/sbin/freebsd-update install'")
                || u.contains("run 'freebsd-update")) return "again";
        return "again";
    }

    private static JSONObject readJumpState() {
        try {
            if (!UpdateManager.ok("test -f " + VERSION_JUMP_STATE, 10)) return new JSONObject();
            return upgradeOldJumpState(new JSONObject(Files.readString(Paths.get(VERSION_JUMP_STATE))));
        } catch (Exception e) { return new JSONObject(); }
    }

    /**
     * "cat" of a file of the inventory taken before a jump: the current name and, if it is missing,
     * those of the copies made by the earlier versions (data file).
     */
    static String inventoryCat(String dir, String name) {
        StringBuilder c = new StringBuilder("cat " + dir + "/" + name + " 2>/dev/null");
        for (String old : LegacyNames.oldNamesOf("inventoryFiles", name))
            c.append(" || cat ").append(dir).append('/').append(old).append(" 2>/dev/null");
        return c.toString();
    }

    /**
     * The state of a jump written by the earlier panel, read with the current names.
     *
     * A version jump spans a restart, and the panel may be updated right
     * in the middle: the file was written by the old code, with the Italian keys, and the new
     * code reads it back. Without this translation the phase would look empty, and the jump would
     * declare itself never started. A new key already present wins: it is not overwritten.
     */
    static JSONObject upgradeOldJumpState(JSONObject st) {
        for (String[] k : LegacyNames.pairs("jumpKeys"))
            if (st.has(k[0]) && !st.has(k[1])) st.put(k[1], st.remove(k[0]));
        if (st.has("phase")) st.put("phase", LegacyNames.current("jumpPhases", st.optString("phase")));
        JSONArray steps = st.optJSONArray("steps");
        for (int i = 0; steps != null && i < steps.length(); i++) {
            JSONObject s = steps.optJSONObject(i);
            if (s == null) continue;
            for (String[] k : LegacyNames.pairs("jumpStepKeys"))
                if (s.has(k[0]) && !s.has(k[1])) s.put(k[1], s.remove(k[0]));
            if (s.has("asks")) s.put("asks", LegacyNames.current("jumpAsks", s.optString("asks")));
        }
        return st;
    }

    static void writeJumpState(JSONObject st) {
        try {
            UpdateManager.ok("mkdir -p /var/db/daemoxcp-mail/system", 20);
            Files.writeString(Paths.get(VERSION_JUMP_STATE), st.toString(2));
        } catch (Exception ignored) { }
    }

    /** The state of the jump, for the tab: where we are and what is needed now. */
    public static JSONObject versionJumpStatus() {
        JSONObject st = readJumpState();
        JSONObject os = SystemChecks.operatingSystem();
        JSONObject r = new JSONObject()
                .put("success", true)
                .put("inProgress", st.has("phase"))
                .put("phase", st.optString("phase", ""))
                .put("target", st.optString("target", ""))
                .put("steps", st.optJSONArray("steps") == null ? new JSONArray() : st.getJSONArray("steps"))
                .put("installedKernel", os.optString("installedKernel"))
                .put("runningKernel", os.optString("uname"))
                .put("userland", os.optString("userland"))
                .put("restartNeeded", os.optBoolean("restartNeeded"))
                .put("bootEnvironment", st.optString("bootEnvironment", ""))
                // SSH step done: freebsd-update has downloaded the chosen release and awaits installation.
                .put("upgradeFetched", !st.optString("target", "").isEmpty() && os.optBoolean("readyExist")
                        && os.optString("readyTarget", "").startsWith(st.optString("target") + "-"));
        // If we were waiting for a restart and the kernel now matches, the restart has happened.
        if ("awaiting-restart".equals(st.optString("phase")) && !os.optBoolean("restartNeeded"))
            r.put("restartHappened", true);
        return r;
    }

    /**
     * Cancels a release jump that was prepared and not started: only its state is removed. Not after
     * freebsd-update has installed something: from there one goes forward, or back with the boot environment.
     */
    public static JSONObject cancelVersionJump() {
        JSONObject st = readJumpState();
        if (!"prepared".equals(st.optString("phase")))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.jumpCancel.started"));
        try {
            Files.deleteIfExists(Paths.get(VERSION_JUMP_STATE));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("cancelVersionJump", e));
        }
        return new JSONObject().put("success", true)
                .put("note", I18n.tr("server.um.jumpCancel.done", java.util.Map.of("be", st.optString("bootEnvironment", "?"))));
    }

    public static JSONObject startResumeVersionJump(String target) {
        String id = "jump-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "jump");
        UpdateManager.JOBS.put(id, j);
        final String b = target == null || target.isEmpty()
                ? readJumpState().optString("target", "") : target;
        Thread t = UpdateManager.localizedThread(j, () -> runJumpContinuation(j, b), "jump-release");
        t.setDaemon(true);
        t.start();
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    /**
     * Runs "freebsd-update install" as many times as needed, reading what it asks to do.
     *
     * It is not a blind loop: after each run it looks at what freebsd-update wrote and
     * acts accordingly - if it asks for a restart, it stops, notes it on disk and schedules
     * the restart; if it says there is nothing else, it finishes; otherwise it runs again. The cap of
     * six rounds is a safety net, not a forecast: if it reaches it, it means something is happening
     * that I had not foreseen, and at that point it is right to stop and show it.
     */
    private static void runJumpContinuation(UpdateManager.Job job, String target) {
        job.status = "running";
        try {
            boolean rebuildRequested = false;
            JSONObject st = readJumpState();
            JSONArray steps = st.optJSONArray("steps") == null ? new JSONArray() : st.getJSONArray("steps");
            if (!target.isEmpty()) st.put("target", target);

            job.write(I18n.tr("server.um.runJumpContinuation.1"));
            JSONObject before = SystemChecks.operatingSystem();
            job.write(I18n.tr("server.um.x.kernelLine", java.util.Map.of("k", String.valueOf(before.optString("installedKernel")), "u", String.valueOf(before.optString("uname")), "l", String.valueOf(before.optString("userland")))));
            job.write("");

            if (before.optBoolean("restartNeeded")) {
                job.write(I18n.tr("server.um.runJumpContinuation.2"));
                job.write(I18n.tr("server.um.runJumpContinuation.3"));
                st.put("phase", "awaiting-restart").put("steps", steps);
                writeJumpState(st);
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runJumpContinuation.4");
                return;
            }

            for (int round = 1; round <= 6; round++) {
                job.advance(round, 6);
                job.write("--- freebsd-update install " + I18n.tr("server.um.x.round", java.util.Map.of("n", String.valueOf(round))) + " ---");
                StringBuilder cat = new StringBuilder();
                int code = UpdateManager.runLogged(job, "freebsd-update install 2>&1", 3600, cat);
                String asks = whatFreebsdUpdateAsks(cat.toString());
                JSONObject after = SystemChecks.operatingSystem();
                steps.put(new JSONObject().put("round", round).put("code", code)
                        .put("asks", asks).put("kernel", after.optString("installedKernel"))
                        .put("userland", after.optString("userland")));
                job.write("");
                job.write("    " + I18n.tr("server.um.x.fuAsks") + " " + (
                        "restart".equals(asks) ? I18n.tr("server.um.x.fuAsksRestart")
                      : "finished".equals(asks)  ? I18n.tr("server.um.x.fuAsksNothing")
                      : "rebuild".equals(asks)
                        ? I18n.tr("server.um.runJumpContinuation.5")
                      : I18n.tr("server.um.runJumpContinuation.6")));
                if ("rebuild".equals(asks)) {
                    rebuildRequested = true;
                    job.write("");
                    job.write(I18n.tr("server.um.runJumpContinuation.7"));
                    job.write(I18n.tr("server.um.runJumpContinuation.8"));
                    job.write(I18n.tr("server.um.runJumpContinuation.9"));
                    job.write(I18n.tr("server.um.runJumpContinuation.10"));
                }
                job.write("    " + I18n.tr("server.um.x.kernelNow", java.util.Map.of("k", String.valueOf(after.optString("installedKernel")), "u", String.valueOf(after.optString("uname")), "l", String.valueOf(after.optString("userland")))));

                if (code != 0 && !"finished".equals(asks)) {
                    st.put("phase", "error").put("steps", steps);
                    writeJumpState(st);
                    job.status = "error";
                    job.errorMessage = I18n.tr("server.um.runJumpContinuation.11", java.util.Map.of("code", String.valueOf(code)));
                    job.write(I18n.tr("server.um.runJumpContinuation.12", java.util.Map.of("errorMessage", String.valueOf(job.errorMessage))));
                    return;
                }
                if ("restart".equals(asks)) {
                    st.put("phase", "awaiting-restart").put("steps", steps);
                    writeJumpState(st);
                    job.write("");
                    job.write(I18n.tr("server.um.runJumpContinuation.13"));
                    job.write(I18n.tr("server.um.runJumpContinuation.14"));
                    job.write(I18n.tr("server.um.runJumpContinuation.15"));
                    job.status = "completed";
                    return;
                }
                if ("finished".equals(asks)) {
                    st.put("phase", "finished").put("steps", steps);
                    writeJumpState(st);
                    job.write("");
                    job.write(I18n.tr("server.um.runJumpContinuation.16"));
                    if (after.optBoolean("restartNeeded")) {
                        job.write(I18n.tr("server.um.runJumpContinuation.17"));
                        job.write(I18n.tr("server.um.runJumpContinuation.18"));
                        st.put("phase", "awaiting-final-restart");
                        writeJumpState(st);
                    } else {
                        job.write(I18n.tr("server.um.x.youAreOn", java.util.Map.of("v", String.valueOf(after.optString("userland")))));
                    }
                    // The question "do the packages need rebuilding?" is not answered with an opinion
                    // on the ABI: pkg is asked which libraries each package requires and we look at
                    // whether they exist. It is the only direct proof.
                    if (rebuildRequested) {
                        job.write("");
                        job.write("--- " + I18n.tr("server.um.x.fuRebuildCheck") + " ---");
                        JSONObject lib = PackageRemoval.packagesWithMissingLibraries();
                        JSONArray broken = lib.optJSONArray("packages");
                        int howMany = broken == null ? 0 : broken.length();
                        if (howMany == 0) {
                            job.write(I18n.tr("server.um.runJumpContinuation.19"));
                            job.write(I18n.tr("server.um.runJumpContinuation.20"));
                            job.write(I18n.tr("server.um.runJumpContinuation.21"));
                        } else {
                            job.write(I18n.tr("server.um.runJumpContinuation.22", java.util.Map.of("howMany", String.valueOf(howMany))));
                            for (int i = 0; i < Math.min(howMany, 20); i++)
                                job.write("      " + broken.getJSONObject(i).optString("name")
                                        + "  ->  " + broken.getJSONObject(i).optString("missing"));
                            job.write(I18n.tr("server.um.runJumpContinuation.23"));
                            job.write(I18n.tr("server.um.runJumpContinuation.24"));
                        }
                        st.put("rebuild", howMany == 0 ? I18n.tr("server.um.runJumpContinuation.25") : I18n.tr("server.um.x.neededN", java.util.Map.of("n", String.valueOf(howMany))));
                    }
                    job.write(I18n.tr("server.um.runJumpContinuation.26"));
                    job.status = "completed";
                    return;
                }
            }
            st.put("phase", "too-many-rounds").put("steps", steps);
            writeJumpState(st);
            job.status = "error";
            job.errorMessage = I18n.tr("server.um.runJumpContinuation.27");
            job.write(I18n.tr("server.um.startSystemUpdateSearch.3", java.util.Map.of("errorMessage", String.valueOf(job.errorMessage))));
        } catch (Exception e) {
            job.status = "error";
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("UpdateManager", e);
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            job.finish();
        }
    }
}
