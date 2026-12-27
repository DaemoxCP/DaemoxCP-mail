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


    // ===================== guided continuation of the release jump =====================

    /** Where the panel remembers how far along the jump it is, to find it again after a restart. */
    static java.nio.file.Path jumpState = Paths.get("/var/db/daemoxcp-mail/system/version-jump.json");

    /** The phases of a jump that stopped halfway. */
    static final java.util.Set<String> JUMP_HALF_WAY = java.util.Set.of("installing", "awaiting-restart", "too-many-rounds", "error");
    /** At most this many times a jump goes on by itself: one that never ends waits for a person. */
    static final int BY_ITSELF = 3;
    /** The phases from which a jump goes on by itself: the others wait for a person, or for nothing. */
    private static final java.util.Set<String> GOES_ON = java.util.Set.of("awaiting-restart", "installing");

    /**
     * True while a jump is halfway (at work, its restart, too many rounds): the panel's update waits for it, since a boot
     * environment made then would hold a system between two versions. It only reads.
     */
    static boolean halfWay() {
        return JUMP_HALF_WAY.contains(readJumpState().optString("phase", ""));
    }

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
            if (!Files.isRegularFile(jumpState)) return new JSONObject();
            return upgradeOldJumpState(new JSONObject(Files.readString(jumpState)));
        } catch (Exception e) { return new JSONObject(); }
    }

    /**
     * The text of a file of the inventory taken before a jump: the current name and, if it is missing,
     * those of the copies made by the earlier versions (data file); "" when none is there. Read here, not with cat:
     * the folder's name never goes into a script (SHELL-VALUES.md).
     */
    static String inventoryRead(String dir, String name) {
        java.util.List<String> names = new java.util.ArrayList<>(java.util.List.of(name));
        names.addAll(LegacyNames.oldNamesOf("inventoryFiles", name));
        for (String n : names) {
            try {
                return new String(Files.readAllBytes(Paths.get(dir, n)), java.nio.charset.StandardCharsets.UTF_8);
            } catch (java.io.IOException | RuntimeException e) {
                // not there, or not readable: the earlier name, if any
            }
        }
        return "";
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

    /** Written whole or not at all: the power cut while it was written would have left a jump nobody goes on with. */
    static void writeJumpState(JSONObject st) {
        PackageQueue.writeJson(jumpState, st);
    }

    /** The state of the jump, for the tab: where we are and what is needed now. */
    public static JSONObject versionJumpStatus() {
        JSONObject st = readJumpState();
        JSONObject os = SystemChecks.operatingSystem();
        if (falseEnd(st, os.optString("userland"))) st.remove("phase");
        JSONObject r = new JSONObject()
                .put("success", true)
                .put("inProgress", st.has("phase"))
                .put("phase", st.optString("phase", ""))
                .put("target", st.optString("target", ""))
                .put("steps", st.optJSONArray("steps") == null ? new JSONArray() : st.getJSONArray("steps"))
                .put("installedKernel", os.optString("installedKernel"))
                .put("runningKernel", os.optString("uname"))
                .put("userland", os.optString("userland"))
                .put("restartNeeded", restartFirst(st, os))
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
            Files.deleteIfExists(jumpState);
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("cancelVersionJump", e));
        }
        String be = st.optString("bootEnvironment", "");
        return new JSONObject().put("success", true)
                .put("note", be.isEmpty() ? I18n.tr("server.um.jumpCancel.doneNoBe") : I18n.tr("server.um.jumpCancel.done", java.util.Map.of("be", be)));
    }

    /**
     * Starts the jump's next part, holding the package turn: no package job, and no patches, meanwhile. Refused, before
     * anything is written, when the release is not here to be installed.
     */
    public static JSONObject startResumeVersionJump(String target) {
        String notNow = nothingToInstall(readJumpState(), target, VersionJump::installable, () -> version().optString("userland"));
        if (notNow != null) return new JSONObject().put("success", false).put("error", notNow);
        return startResumeVersionJump(target, false);
    }

    // ---------- is the new release here to be installed? ----------

    /**
     * Has freebsd-update something of a new release here, downloaded or half installed? The download is a person's step at
     * the terminal (freebsd-update asks its questions there): without it "Continue" ran freebsd-update install on nothing,
     * and the panel wrote "finished" with the server still on the release of before (found on 23/12/2026).
     */
    private static boolean installable() {
        return OsPatchSteps.halfway() != FreebsdHalfway.Left.NOTHING || releaseBegun();
    }

    /** Is a server on that userland still behind the release it was to move to? Not known: no. */
    static boolean behind(String userland, String target) {
        return java.util.Set.of("minor", "major").contains(FreebsdRelease.updateDirection(release(userland), release(target)));
    }

    /** "Finished", written by a panel before 1.0.6 with nothing downloaded: the server is still on the release of before. */
    static boolean falseEnd(JSONObject st, String userland) {
        return "finished".equals(st.optString("phase", "")) && behind(userland, st.optString("target"));
    }

    /** The words for a move that cannot go on because its release is not here. */
    private static String notHere(String target, String userland) {
        return I18n.tr("server.um.jump.notHere", java.util.Map.of("target", release(target), "now", userland));
    }

    /**
     * Why a move that has not begun cannot begin now, in words, or null. One already begun is never refused here: from there
     * one only goes forward, or back with the boot environment.
     */
    static String nothingToInstall(JSONObject st, String asked, java.util.function.BooleanSupplier installable,
                                   java.util.function.Supplier<String> userland) {
        if (JUMP_HALF_WAY.contains(st.optString("phase", "")) || installable.getAsBoolean()) return null;
        String now = userland.get(), target = release(asked).isEmpty() ? release(st.optString("target")) : release(asked);
        java.util.List<FreebsdSupport.Release> newer = target.isEmpty() ? FreebsdSupport.targets(release(now)) : java.util.List.of();
        if (!newer.isEmpty()) target = newer.get(0).series();
        return behind(now, target) ? notHere(target, now) : null;
    }

    private static JSONObject startResumeVersionJump(String target, boolean byItself) {
        String id = "jump-" + System.currentTimeMillis();
        String busy = PackageQueue.take(id, I18n.tr("server.um.jump.turn"));
        if (busy != null) return new JSONObject().put("success", false).put("error", busy);
        // Counted once the turn is held: a turn refused is not a try.
        if (byItself) countByItself();
        UpdateManager.Job j = new UpdateManager.Job(id, "jump");
        UpdateManager.JOBS.put(id, j);
        final String b = target == null || target.isEmpty()
                ? readJumpState().optString("target", "") : target;
        PackageQueue.start(id, "jump-release", UpdateManager.withEndMarked(j, () -> runJumpContinuation(j, b)));
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    /**
     * Must the jump go on by itself now? Yes when it waited for a restart that has been made, or was interrupted while it
     * installed: a server between two versions gets no patches, and nobody may come back to press "Continue" (the owner's
     * rule, 23/12/2026).
     */
    static boolean goesOnByItself() {
        JSONObject st = readJumpState();
        return goesOnByItself(st, JobResume.bootEnvironment, VersionJump::begun, () -> restartFirst(st, version()));
    }

    /**
     * Must the server restart before anything else is installed? Yes when the installed kernel is not the running one, except
     * when that kernel was stopped while it was being installed: freebsd-update compares every file again and finishes it,
     * and a restart now would start a kernel with only part of its modules.
     */
    private static boolean restartFirst(JSONObject st, JSONObject version) {
        return version.optBoolean("restartNeeded") && !kernelHalfway(st);
    }

    /** The jump had begun ("half way", and not waiting for its restart) and freebsd-update has not finished the new kernel. */
    static boolean kernelHalfway(JSONObject st) {
        String phase = st.optString("phase", "");
        return JUMP_HALF_WAY.contains(phase) && !"awaiting-restart".equals(phase) && releaseBegun()
                && !java.nio.file.Files.exists(FreebsdHalfway.pending().resolve("kerneldone"));
    }

    /** Is what freebsd-update has downloaded a new release, not patches? */
    private static boolean releaseBegun() {
        return java.nio.file.Files.exists(FreebsdHalfway.pending().resolve("kernelfirst"));
    }

    /** The three versions, light: this is asked at every round of the watch while a jump waits. */
    private static JSONObject version() {
        String kernel = UpdateManager.sh("freebsd-version -k 2>/dev/null", 15).trim(), running = UpdateManager.sh("uname -r 2>/dev/null", 15).trim();
        return new JSONObject().put("userland", UpdateManager.sh("freebsd-version -u 2>/dev/null", 15).trim()).put("kernel", kernel)
                .put("restartNeeded", kernel.isEmpty() || running.isEmpty() || !kernel.equals(running));
    }

    /**
     * The decision, from the state on the disk; the system is asked only when it matters. Never on another boot environment
     * than the one the jump was changing: freebsd-update makes one of its own before it installs, with this state inside,
     * and whoever goes back to it does not want the new release. A state that does not say which one (older panels) waits
     * for a person.
     *
     * @param begun is that release really there to be finished? The phase alone does not say it: a jump finished at the
     *              terminal leaves it as it was, and the patches downloaded since would be installed unasked
     */
    static boolean goesOnByItself(JSONObject st, java.util.function.Supplier<String> booted,
                                  java.util.function.Predicate<String> begun, java.util.function.BooleanSupplier restartNeeded) {
        return GOES_ON.contains(st.optString("phase", "")) && st.optInt("byItself", 0) < BY_ITSELF
                && st.has("runsIn") && st.optString("runsIn").equals(booted.get())
                && !restartNeeded.getAsBoolean() && begun.test(st.optString("target"));
    }

    /** Is an upgrade to that release begun here: halfway, or stopped before its kernel was whole ("kernelfirst")? */
    static boolean begun(String target) {
        if (OsPatchSteps.halfway() != FreebsdHalfway.Left.NOTHING) return true;
        String ready = readyRelease();
        return releaseBegun() && !ready.isEmpty() && ready.equals(release(target));
    }

    /** The release freebsd-update has downloaded ("15.2"), "" if it does not say. */
    private static String readyRelease() {
        return release(OsPatch.target(OsPatchSteps.read(OsPatchSteps.workDir.resolve("tag"))));
    }

    private static String release(String version) {
        return version == null ? "" : version.replaceAll("-RELEASE.*$", "");
    }

    /**
     * The state says "half way" and the system says otherwise: someone went back to another boot environment, where the jump
     * has not begun and the state is the copy that environment was made with; or finished the jump at the terminal; or has
     * freebsd-update hold something else by now. Left as it was, the state would stop the panel's own updates for ever, and
     * "Continue" would install whatever has been downloaded since.
     */
    private static void settle() {
        JSONObject st = readJumpState(), before = new JSONObject(st.toString());
        String now = outside(st, VersionJump::begun, VersionJump::version);
        if (now.isEmpty() && wentBack(st, JobResume.bootEnvironment, () -> OsPatchSteps.halfway() != FreebsdHalfway.Left.NOTHING)) now = "not-begun";
        if (now.isEmpty()) return;
        if (now.equals("finished")) st.put("phase", "finished");
        else {
            // As "Prepare the jump" left it, if it was made from the page: its way back is still there.
            if (st.optString("bootEnvironment").isEmpty()) st.remove("phase"); else st.put("phase", "prepared");
        }
        // The system was asked for some seconds: if someone has pressed "Continue" meanwhile, that state is the true one.
        if (!readJumpState().similar(before)) return;
        UpdateManager.LOGGER.info("[VersionJump] the state said \"" + before.optString("phase") + "\" (" + before.optString("target") + ", boot environment "
                + before.optString("runsIn", "not said") + "), the system says: " + now);
        writeJumpState(st);
    }

    /**
     * What the system says of a jump whose state says "half way": "finished" (the server is on that release or a newer one),
     * "not-begun" (still on the old one, kernel included, and freebsd-update has nothing of the new one), or "": it is half
     * way, or it cannot be said.
     */
    static String outside(JSONObject st, java.util.function.Predicate<String> begun, java.util.function.Supplier<JSONObject> version) {
        String target = release(st.optString("target"));
        if (!JUMP_HALF_WAY.contains(st.optString("phase", "")) || begun.test(target)) return "";
        JSONObject now = version.get();
        String userland = release(now.optString("userland"));
        if (now.optBoolean("restartNeeded", true) || userland.isEmpty() || !userland.equals(release(now.optString("kernel")))) return "";
        return switch (FreebsdRelease.updateDirection(userland, target)) {
            case "same", "backward" -> "finished";
            case "minor", "major" -> "not-begun";
            default -> target.isEmpty() ? "finished" : "";      // an old state that does not say which release: nothing is half way
        };
    }

    /** The decision: the system is asked only when the state says a jump goes on by itself. */
    static boolean wentBack(JSONObject st, java.util.function.Supplier<String> booted, java.util.function.BooleanSupplier halfway) {
        if (!GOES_ON.contains(st.optString("phase", "")) || st.optString("runsIn").isEmpty()) return false;
        String now = booted.get();
        return !now.isEmpty() && !now.equals(st.optString("runsIn")) && !halfway.getAsBoolean();
    }

    /** One more time by itself, written before it starts. */
    private static void countByItself() {
        JSONObject st = readJumpState();
        writeJumpState(st.put("byItself", st.optInt("byItself", 0) + 1));
    }

    /** At a round of the panel's watch: the jump goes on, each time counted before it starts. "" when there is nothing to go on with. */
    static String continueByItself() {
        if (PackageQueue.holder() != null || !PackageQueue.runningRecord().isEmpty()) return "";
        settle();
        if (!goesOnByItself()) return "";
        JSONObject r = I18n.inLanguage(readJumpState().optString("language", I18n.current()), () -> startResumeVersionJump("", true));
        if (!r.optBoolean("success")) return "";
        if (org.daemoxcp.mail.Main.mailDatabase != null)
            org.daemoxcp.mail.Main.mailDatabase.logAuditEvent("RELEASE_JUMP_CONTINUED_BY_ITSELF", "", r.optString("jobId"), "");
        String line = "the jump to a new FreeBSD goes on by itself: " + r.optString("jobId");
        UpdateManager.LOGGER.info("[VersionJump] " + line);
        return line;
    }

    /**
     * The patches' step installed the kernel of a new release (someone had prepared it with freebsd-update) and waits for a
     * restart: from there it goes on by itself, as a jump made from the page does.
     */
    static void goOnAfterRestart(String target) {
        JSONObject st = readJumpState();
        if (!JUMP_HALF_WAY.contains(st.optString("phase", ""))) st = new JSONObject().put("steps", new JSONArray());
        writeJumpState(st.put("phase", "awaiting-restart").put("byItself", 0).put("target", release(target))
                .put("runsIn", JobResume.bootEnvironment.get()).put("language", I18n.current()));
    }

    /** The jump that waited was finished by the patches' step (FreebsdHalfway): nothing waits any more. */
    static void finishedElsewhere() {
        JSONObject st = readJumpState();
        if (JUMP_HALF_WAY.contains(st.optString("phase", ""))) writeJumpState(st.put("phase", "finished"));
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
            // What freebsd-update holds says which release it is; the page's choice only before that.
            String ready = releaseBegun() ? readyRelease() : "";
            if (!ready.isEmpty()) st.put("target", ready);
            else if (!target.isEmpty()) st.put("target", target);

            job.write(I18n.tr("server.um.runJumpContinuation.1"));
            JSONObject before = SystemChecks.operatingSystem();
            job.write(I18n.tr("server.um.x.kernelLine", java.util.Map.of("k", String.valueOf(before.optString("installedKernel")), "u", String.valueOf(before.optString("uname")), "l", String.valueOf(before.optString("userland")))));
            job.write("");

            if (restartFirst(st, before)) {
                job.write(I18n.tr("server.um.runJumpContinuation.2"));
                job.write(I18n.tr("server.um.runJumpContinuation.3"));
                // After it the jump goes on by itself, as the words above say.
                st.put("phase", "awaiting-restart").put("steps", steps).put("byItself", 0).put("language", I18n.current())
                        .put("runsIn", JobResume.bootEnvironment.get());
                writeJumpState(st);
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runJumpContinuation.4");
                return;
            }

            // Interrupted from here on, it goes on by itself (goesOnByItself); a new jump counts from the beginning.
            if (!GOES_ON.contains(st.optString("phase"))) st.put("byItself", 0);
            if (st.optString("target").isEmpty()) st.put("target", readyRelease());
            st.put("phase", "installing").put("steps", steps).put("language", I18n.current())
                    .put("runsIn", JobResume.bootEnvironment.get());
            writeJumpState(st);
            for (int round = 1; round <= 6; round++) {
                job.advance(round, 6);
                // The next run takes the old release's libraries away, whoever uses them: those in use are kept first.
                if (OsPatchSteps.halfway() == FreebsdHalfway.Left.LIBRARIES) {
                    String why = FreebsdHalfway.keepWanted(job::write);
                    if (why != null) {
                        st.put("phase", "error").put("steps", steps);
                        writeJumpState(st);
                        job.status = "error";
                        job.errorMessage = why;
                        job.write(why);
                        return;
                    }
                }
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
                // "Nothing to install" is the end only on the new release: otherwise the move is still to begin
                if ("finished".equals(asks) && behind(after.optString("userland"), st.optString("target"))) {
                    st.put("phase", "prepared").put("steps", steps);
                    writeJumpState(st);
                    job.status = "error";
                    job.errorMessage = notHere(st.optString("target"), after.optString("userland"));
                    job.write("");
                    job.write(job.errorMessage);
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
                                        + "  ->  " + broken.getJSONObject(i).optString("lib"));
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
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("VersionJump", e);
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            job.finish();
        }
    }
}
