package org.daemoxcp.mail.system;

import org.json.JSONObject;

/**
 * The state of a version jump written by the old panel reads back.
 *
 * On 24/10/2026 the keys of version-jump.json moved to English, on 29/10 the values of "asks". A
 * jump goes across a reboot, and the panel can be updated in between: the old code wrote the file
 * and the new one reads it. The old names are not written here: they come from the data file
 * (LegacyNames), and the file in the old format is built from today's.
 */
public class JumpStateCompatTest {

    private static int failures = 0;

    /** The old name of {@code current} in the section, or current itself if it has none. */
    static String old(String section, String current) {
        java.util.List<String> o = LegacyNames.oldNamesOf(section, current);
        return o.isEmpty() ? current : o.get(0);
    }

    public static void main(String[] args) throws Exception {
        check("the data file has the four sections of the jump state",
              !LegacyNames.pairs("jumpKeys").isEmpty() && !LegacyNames.pairs("jumpStepKeys").isEmpty()
              && !LegacyNames.pairs("jumpAsks").isEmpty() && !LegacyNames.pairs("jumpPhases").isEmpty());

        // The file as writeJumpState wrote it before 24/10/2026.
        JSONObject step = new JSONObject()
                .put(old("jumpStepKeys", "round"), 1).put(old("jumpStepKeys", "code"), 0)
                .put(old("jumpStepKeys", "asks"), "reboot")
                .put("kernel", "15.1-RELEASE").put("userland", "15.0-RELEASE-p3");
        JSONObject oldState = new JSONObject()
                .put(old("jumpKeys", "target"), "15.1-RELEASE")
                .put(old("jumpKeys", "phase"), old("jumpPhases", "awaiting-restart"))
                .put(old("jumpKeys", "rebuild"), "-")
                .put(old("jumpKeys", "steps"), new org.json.JSONArray().put(step));
        check("  and the test file really is in the old format",
              !oldState.has("phase") && !oldState.has("target") && !step.has("round"));

        JSONObject st = VersionJump.upgradeOldJumpState(new JSONObject(oldState.toString()));
        check("the phase reads with the new name", "awaiting-restart".equals(st.optString("phase")));
        check("  and the old key does not stay", !st.has(old("jumpKeys", "phase")));
        check("the target version", "15.1-RELEASE".equals(st.optString("target")));
        check("the rebuild", "-".equals(st.optString("rebuild")));
        check("the steps", st.optJSONArray("steps") != null && st.getJSONArray("steps").length() == 1);
        JSONObject s = st.optJSONArray("steps") == null || st.getJSONArray("steps").isEmpty()
                ? new JSONObject() : st.getJSONArray("steps").getJSONObject(0);
        check("  a step: round, code and request with the new names",
              s.optInt("round") == 1 && s.has("code") && s.optInt("code", -1) == 0 && "reboot".equals(s.optString("asks")));
        check("  and kernel and userland stay", "15.1-RELEASE".equals(s.optString("kernel")) && s.has("userland"));

        // Every old phase reads with its name of today.
        boolean phases = true;
        for (String[] p : LegacyNames.pairs("jumpPhases"))
            phases &= p[1].equals(VersionJump.upgradeOldJumpState(new JSONObject().put("phase", p[0])).optString("phase"));
        check("all " + LegacyNames.pairs("jumpPhases").size() + " old phases", phases);

        // The "asks" values written before 29/10/2026, also under the old key.
        JSONObject asks = VersionJump.upgradeOldJumpState(new JSONObject()
                .put("phase", "awaiting-restart").put("steps", new org.json.JSONArray()
                        .put(new JSONObject().put("round", 1).put("code", 0).put("asks", old("jumpAsks", "again")))
                        .put(new JSONObject().put("round", 2).put("code", 0).put(old("jumpStepKeys", "asks"), old("jumpAsks", "rebuild")))
                        .put(new JSONObject().put("round", 3).put("code", 0).put("asks", "restart"))));
        org.json.JSONArray ss = asks.getJSONArray("steps");
        check("old asks: again and rebuild, and restart stays",
              "again".equals(ss.getJSONObject(0).optString("asks"))
              && "rebuild".equals(ss.getJSONObject(1).optString("asks"))
              && "restart".equals(ss.getJSONObject(2).optString("asks")));

        // A file that is already new does not change
        JSONObject fresh = new JSONObject().put("phase", "finished").put("target", "15.1-RELEASE");
        check("a file that is already new stays as it is", VersionJump.upgradeOldJumpState(new JSONObject(fresh.toString())).similar(fresh));

        // If both are there, the new one wins
        JSONObject both = VersionJump.upgradeOldJumpState(new JSONObject()
                .put(old("jumpKeys", "phase"), "error").put("phase", "finished"));
        check("with both keys the new one wins", "finished".equals(both.optString("phase")));

        // What goes on by itself, and what waits for a person (23/12/2026).
        java.util.function.BiFunction<String, Integer, JSONObject> state = (phase, times) -> new JSONObject().put("phase", phase).put("byItself", times)
                .put("runsIn", "default").put("target", "15.2");
        java.util.function.Supplier<String> here = () -> "default";
        java.util.function.Predicate<String> begun = t -> true;
        check("after its restart the jump goes on by itself", VersionJump.goesOnByItself(state.apply("awaiting-restart", 0), here, begun, () -> false));
        check("  and so does one interrupted while it installed", VersionJump.goesOnByItself(state.apply("installing", 0), here, begun, () -> false));
        check("  not before the restart it asks for", !VersionJump.goesOnByItself(state.apply("awaiting-restart", 0), here, begun, () -> true));
        check("  three times at most: one that never ends waits for a person",
                VersionJump.goesOnByItself(state.apply("installing", 2), here, begun, () -> false) && !VersionJump.goesOnByItself(state.apply("installing", 3), here, begun, () -> false));
        boolean[] asked = new boolean[1];
        boolean others = false;
        for (String phase : new String[]{"", "prepared", "finished", "too-many-rounds", "error", "awaiting-final-restart"})
            others |= VersionJump.goesOnByItself(state.apply(phase, 0), () -> { asked[0] = true; return "default"; }, x -> asked[0] = true, () -> { asked[0] = true; return false; });
        check("  every other phase stays where it is, and the system is not even asked", !others && !asked[0]);
        check("  never on another boot environment: whoever went back to it does not want the new release",
                !VersionJump.goesOnByItself(state.apply("installing", 0), () -> "15.1-RELEASE_2026-12-23_020000", begun, () -> false));
        JSONObject older = state.apply("awaiting-restart", 0);
        older.remove("runsIn");
        check("  nor when the state does not say which one it was (written by an older panel)", !VersionJump.goesOnByItself(older, here, begun, () -> false)
                && !VersionJump.goesOnByItself(older, () -> "", begun, () -> false));
        check("  nor when freebsd-update has nothing of that release to finish: only patches, that nobody approved",
                !VersionJump.goesOnByItself(state.apply("awaiting-restart", 0), here, t -> !t.equals("15.2"), () -> false));

        // Gone back: the state copied into that boot environment is not a jump half way.
        check("gone back to a boot environment where the jump has not begun: its state is no longer half way",
                VersionJump.wentBack(state.apply("installing", 0), () -> "before", () -> false));
        check("  not where the jump runs, nor where freebsd-update is really half way, nor when the boot environment is not known",
                !VersionJump.wentBack(state.apply("installing", 0), here, () -> false) && !VersionJump.wentBack(state.apply("installing", 0), () -> "before", () -> true)
                        && !VersionJump.wentBack(state.apply("installing", 0), () -> "", () -> false) && !VersionJump.wentBack(older, () -> "before", () -> false));
        check("  and the phases that wait for a person stay", !VersionJump.wentBack(state.apply("error", 0), () -> "before", () -> false)
                && !VersionJump.wentBack(state.apply("finished", 0), () -> "before", () -> false));

        // The state says half way, the system otherwise: from every phase, or the panel's own updates would wait for ever.
        java.util.function.BiFunction<String, Boolean, java.util.function.Supplier<JSONObject>> runs = (userland, restart) ->
                () -> new JSONObject().put("userland", userland).put("kernel", userland).put("restartNeeded", restart);
        java.util.function.Predicate<String> nothing = t -> false;
        boolean closed = true, stopped = true;
        for (String phase : new String[]{"installing", "awaiting-restart", "too-many-rounds", "error"}) {
            closed &= VersionJump.outside(state.apply(phase, 0), nothing, runs.apply("15.2-RELEASE-p1", false)).equals("finished");
            stopped &= VersionJump.outside(state.apply(phase, 0), nothing, runs.apply("15.1-RELEASE-p8", false)).equals("not-begun");
        }
        check("finished at the terminal, from every phase: on that release, no restart needed, nothing left", closed);
        check("  on a newer one too", VersionJump.outside(state.apply("installing", 0), nothing, runs.apply("15.3-RELEASE", false)).equals("finished"));
        check("  and an old state that does not say which release", VersionJump.outside(new JSONObject().put("phase", "too-many-rounds"), nothing, runs.apply("15.2-RELEASE", false)).equals("finished"));
        check("still whole on the old release, and freebsd-update holds something else: not begun", stopped);
        check("  not before the restart, nor while freebsd-update has something of it left, nor when the system cannot be read",
                VersionJump.outside(state.apply("awaiting-restart", 0), nothing, runs.apply("15.2-RELEASE", true)).isEmpty()
                        && VersionJump.outside(state.apply("installing", 0), begun, runs.apply("15.2-RELEASE", false)).isEmpty()
                        && VersionJump.outside(state.apply("installing", 0), nothing, JSONObject::new).isEmpty());
        check("  nor with a new kernel under the old programs: that is half way", VersionJump.outside(state.apply("installing", 0), nothing,
                () -> new JSONObject().put("userland", "15.1-RELEASE-p8").put("kernel", "15.2-RELEASE").put("restartNeeded", false)).isEmpty());
        check("  and nobody asks the system for a jump that is finished, or only prepared", VersionJump.outside(state.apply("finished", 0), nothing, () -> { throw new IllegalStateException(); }).isEmpty()
                && VersionJump.outside(state.apply("prepared", 0), nothing, () -> { throw new IllegalStateException(); }).isEmpty());

        // "Continue" without the release downloaded: refused with what to do, never "finished" (23/12/2026).
        java.util.function.Supplier<String> on151 = () -> "15.1-RELEASE-p8";
        JSONObject none = new JSONObject();
        String why = VersionJump.nothingToInstall(none, "15.2", () -> false, on151);
        check("the release not downloaded: said, with the command and where the server is", why != null
                && why.contains("freebsd-update -r 15.2-RELEASE upgrade") && why.contains("15.1-RELEASE-p8"));
        check("  also when the page does not say which: the state's, or the newest there is",
                String.valueOf(VersionJump.nothingToInstall(new JSONObject().put("phase", "prepared").put("target", "15.2"), "", () -> false, on151)).contains("-r 15.2-RELEASE")
                        && String.valueOf(VersionJump.nothingToInstall(none, "", () -> false, on151)).contains("-r 15."));
        check("  after a jump that is finished, the next one too", String.valueOf(VersionJump.nothingToInstall(
                new JSONObject().put("phase", "finished").put("target", "15.2"), "15.3", () -> false, () -> "15.2-RELEASE")).contains("-r 15.3-RELEASE"));
        check("  not with the release here, nor for a jump already begun, nor on that release",
                VersionJump.nothingToInstall(none, "15.2", () -> true, () -> { throw new IllegalStateException(); }) == null
                        && VersionJump.nothingToInstall(state.apply("installing", 0), "15.2", () -> false, () -> { throw new IllegalStateException(); }) == null
                        && VersionJump.nothingToInstall(none, "15.2", () -> false, () -> "15.2-RELEASE") == null);
        check("the end is only on the new release", VersionJump.behind("15.1-RELEASE-p8", "15.2") && VersionJump.behind("14.4-RELEASE", "15.1-RELEASE")
                && !VersionJump.behind("15.2-RELEASE", "15.2") && !VersionJump.behind("15.3-RELEASE", "15.2") && !VersionJump.behind("", "15.2") && !VersionJump.behind("15.1-RELEASE", ""));
        check("a \"finished\" of a panel of before, with the server still on the old release, is not the end",
                VersionJump.falseEnd(state.apply("finished", 0), "15.1-RELEASE-p8") && !VersionJump.falseEnd(state.apply("finished", 0), "15.2-RELEASE")
                        && !VersionJump.falseEnd(state.apply("finished", 0), "") && !VersionJump.falseEnd(state.apply("installing", 0), "15.1-RELEASE-p8"));

        // Is there an upgrade to that release to finish? Only one freebsd-update began.
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("jump-begun"), wasDir = OsPatchSteps.workDir;
        OsPatchSteps.workDir = dir;
        try {
            java.nio.file.Path pending = java.nio.file.Files.createDirectories(FreebsdHalfway.pending());
            java.nio.file.Files.writeString(dir.resolve("tag"), "freebsd-update|arm64|15.2-RELEASE|1|abc|1790000000\n");
            check("patches downloaded, no release begun: nothing to finish", !VersionJump.begun("15.2"));
            java.nio.file.Files.createFile(pending.resolve("kernelfirst"));
            check("stopped before its kernel was whole: to finish, if it is that release", VersionJump.begun("15.2") && VersionJump.begun("15.2-RELEASE") && !VersionJump.begun("15.3") && !VersionJump.begun(""));
            check("  the kernel stopped halfway is finished before any restart, whatever the phase", VersionJump.kernelHalfway(state.apply("installing", 0))
                    && VersionJump.kernelHalfway(state.apply("error", 0)) && !VersionJump.kernelHalfway(state.apply("awaiting-restart", 0))
                    && !VersionJump.kernelHalfway(state.apply("prepared", 0)) && !VersionJump.kernelHalfway(new JSONObject()));
            java.nio.file.Files.createFile(pending.resolve("kerneldone"));
            check("its kernel installed: to finish", VersionJump.begun("15.2") && VersionJump.begun(""));
        } finally {
            OsPatchSteps.workDir = wasDir;
            try (var files = java.nio.file.Files.walk(dir)) {
                for (java.nio.file.Path f : files.sorted(java.util.Comparator.reverseOrder()).toList()) java.nio.file.Files.delete(f);
            }
        }

        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        if (failures > 0) System.exit(1);
    }

    private static void check(String name, boolean ok) {
        System.out.println((ok ? "  ok   " : "  NO   ") + name);
        if (!ok) failures++;
    }
}
