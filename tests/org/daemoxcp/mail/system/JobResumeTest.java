package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * JobResume: "Update everything", interrupted, goes on by itself, once, with the steps and the changes approved; never
 * after going back to another boot environment; and the notice says how it ended. The trace is a dead process's.
 */
public class JobResumeTest {

    static int failed;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final JSONArray STEPS = new JSONArray().put(new JSONObject().put("kind", "os").put("name", "").put("signature", ""))
            .put(new JSONObject().put("kind", "package").put("name", "nginx").put("signature", ""));

    static JSONObject trace(String id, JSONObject resume) throws Exception {
        Process p = new ProcessBuilder("true").start();
        p.waitFor();
        JSONObject t = new JSONObject().put("id", id).put("description", "update everything").put("startedUtc", java.time.Instant.now().toString())
                .put("startedEpoch", 1_000_000).put("pid", p.pid()).put("inventory", new JSONObject().put("nginx", "1.28"))
                .put("services", new JSONObject().put("nginx", true));
        return resume == null ? t : t.put("resume", resume);
    }

    static String watch(InterruptedJobRecovery.Machine m, java.util.function.Function<JSONObject, JSONObject> starter) {
        InterruptedJobRecovery.completeIfInterrupted(m);
        return JobResume.once(starter);
    }

    static String state() {
        JSONObject s = PackageRecovery.notice().optJSONObject("resume");
        return s == null ? "" : s.optString("state");
    }

    static void clean() throws Exception {
        for (Path p : List.of(PackageQueue.running(), JobResume.file(), PackageRecovery.notice)) Files.deleteIfExists(p);
    }

    public static void main(String[] args) throws Exception {
        I18n.setProcessLanguage("en");
        Path d = Files.createTempDirectory("job-resume");
        PackageQueue.turnLock = d.resolve("package-turn.lock");
        PackageQueue.list = d.resolve("list");
        PackageRecovery.notice = d.resolve("interrupted.json");
        JobJournal.dir = d.resolve("jobs");
        Map<String, Boolean> services = new TreeMap<>(Map.of("nginx", true));
        PackageQueue.snapshot = () -> new JSONObject().put("inventory", new JSONObject().put("nginx", "1.28")).put("services", new JSONObject().put("nginx", true));
        String[] booted = {"default"};
        JobResume.bootEnvironment = () -> booted[0];
        InterruptedJobRecoveryTest.Fake m = new InterruptedJobRecoveryTest.Fake();
        m.inventory.put("nginx", "1.28");
        m.service("nginx", true, 10);
        List<JSONObject> asked = new ArrayList<>();
        java.util.function.Function<JSONObject, JSONObject> starts = left -> {
            asked.add(left);
            return new JSONObject().put("success", true).put("jobId", "all-2");
        };

        System.out.println("== 1. The trace keeps what is needed ==");
        JSONObject kept = JobResume.of(STEPS, new JSONObject().put("nginx", "1.29"), 0);
        PackageQueue.take("all-1", "update everything");
        PackageQueue.addToTrace("all-1", "resume", kept);
        JSONObject[] during = {PackageQueue.runningRecord()};
        PackageQueue.release("all-1");
        check("while the job runs, its trace holds the steps, the approved changes and the boot environment", during[0].optString("id").equals("all-1")
                && during[0].getJSONObject("resume").getJSONArray("steps").length() == 2 && during[0].getJSONObject("resume").optString("bootEnvironment").equals("default")
                && during[0].getJSONObject("resume").getJSONObject("approved").optString("nginx").equals("1.29"));
        check("  when it ends by itself, well or not, nothing is left to resume", PackageQueue.runningRecord().isEmpty()
                && JobResume.once(starts).isEmpty() && asked.isEmpty());

        // What follows a job's end is told how it ended, also when the job breaks, and cannot break the job's end.
        String[] told = {"", ""};
        UpdateManager.Job well = new UpdateManager.Job("all-1", "everything"), broken = new UpdateManager.Job("all-2", "everything");
        UpdateManager.endedAfter(well, () -> well.status = "completed", x -> told[0] = x.id + " " + x.status).run();
        boolean thrown = false;
        try { UpdateManager.endedAfter(broken, () -> { broken.status = "error"; throw new IllegalStateException("broken"); }, x -> told[1] = x.id + " " + x.status).run(); }
        catch (IllegalStateException e) { thrown = true; }
        UpdateManager.endedAfter(well, () -> { }, x -> { throw new IllegalStateException("what follows is broken"); }).run();
        check("  and what follows its end was told how it ended, also when it broke", told[0].equals("all-1 completed") && told[1].equals("all-2 error") && thrown);

        System.out.println("== 2. Interrupted ==");
        clean();
        PackageQueue.writeJson(PackageQueue.running(), trace("all-1", kept));
        String said = watch(m, starts);
        check("interrupted before any package changed (FreeBSD's patches): it goes on (" + said + ")", asked.size() == 1
                && asked.get(0).getJSONObject("resume").getJSONArray("steps").length() == 2 && said.contains("all-1 goes on as all-2"));
        check("  with what tells, at the end, whether a package is missing", asked.get(0).optJSONObject("inventory") != null
                && asked.get(0).getJSONObject("inventory").optString("nginx").equals("1.28"));
        check("  the trace and what was kept are gone, the notice says it runs", PackageQueue.runningRecord().isEmpty() && !Files.exists(JobResume.file())
                && state().equals("running") && !PackageRecovery.completed(PackageRecovery.notice())
                && PackageRecovery.text(PackageRecovery.notice()).contains("is going on with what was left"));
        check("  once only", JobResume.once(starts).isEmpty() && asked.size() == 1);
        // A job that ends before its start has even been noted (its boot environment could not be made): how it ended stays.
        clean();
        PackageQueue.writeJson(PackageQueue.running(), trace("all-1", kept));
        watch(m, x -> {
            JobResume.ended(x, false, "no space for the way back.");
            return new JSONObject().put("success", true).put("jobId", "all-3");
        });
        check("a resumed job that ends at once: its end is not covered by \"it is going on\"", state().equals("failed")
                && PackageRecovery.text(PackageRecovery.notice()).contains("no space for the way back."));
        clean();
        PackageQueue.writeJson(PackageQueue.running(), trace("all-1", kept));
        watch(m, x -> new JSONObject().put("success", false).put("error", "another job holds the turn"));
        check("one that cannot start only now: it still waits, and what is left is kept", state().equals("waiting") && Files.exists(JobResume.file())
                && !JobResume.left().isEmpty() && String.valueOf(ServerReboot.runningWork()).contains("(all-1)"));
        JobResume.forget();
        check("  with nothing left, no restart of the server waits for it", JobResume.left().isEmpty() && ServerReboot.runningWork() == null);
        PackageQueue.writeJson(PackageQueue.running(), trace("all-1", kept));
        check("  and one waits for a job just interrupted, before the panel has looked at it", String.valueOf(ServerReboot.runningWork()).contains("(all-1)"));
        PackageQueue.writeJson(PackageQueue.running(), trace("all-1", kept).put("startedUtc", java.time.Instant.now().minusSeconds(7 * 3600).toString()));
        check("    not for ever: after six hours the restart is often the cure", ServerReboot.runningWork() == null);
        PackageQueue.deleteRunning();
        JSONObject left = asked.get(0);
        left.put("services", new JSONObject());
        JobResume.ended(left, true, "");
        check("ended well: something to read, nothing to do", state().equals("done") && PackageRecovery.completed(PackageRecovery.notice())
                && PackageRecovery.text(PackageRecovery.notice()).contains("nothing to do"));
        JobResume.ended(left.put("services", new JSONObject().put("no-such-service", true)), true, "");
        check("ended well with a service that ran at the start and does not now: to do, and it is named", state().equals("failed")
                && PackageRecovery.text(PackageRecovery.notice()).contains("no-such-service is not running"));
        JobResume.inventory = () -> new TreeMap<>(Map.of("pkg", "2.9"));
        JobResume.ended(new JSONObject(left.toString()).put("services", new JSONObject()).put("targets", new JSONObject().put("nginx", "1.29")), true, "");
        check("ended well with a package missing that was there at the start: to do, and it is named", state().equals("failed")
                && PackageRecovery.text(PackageRecovery.notice()).contains("nginx is missing"));
        JobResume.ended(left, false, "the plan changed.");
        check("ended badly: to do, with the reason", !PackageRecovery.completed(PackageRecovery.notice())
                && PackageRecovery.text(PackageRecovery.notice()).contains("the plan changed. Once that is solved, press"));

        System.out.println("== 3. When it does not go on ==");
        clean();
        asked.clear();
        PackageQueue.writeJson(PackageQueue.running(), trace("all-3", JobResume.of(STEPS, new JSONObject(), 1)));
        check("interrupted a second time: not by itself, and the notice says it", watch(m, starts).isEmpty() && asked.isEmpty() && state().equals("twice")
                && PackageQueue.runningRecord().isEmpty() && PackageRecovery.text(PackageRecovery.notice()).contains("does not try again by itself"));
        clean();
        booted[0] = "packages-before-2026-12-22";
        PackageQueue.writeJson(PackageQueue.running(), trace("all-4", kept));
        check("the server went back to another boot environment: not resumed, and no notice for who went back on purpose", watch(m, starts).isEmpty() && asked.isEmpty()
                && PackageRecovery.notice().isEmpty() && PackageQueue.runningRecord().isEmpty()
                && !Files.exists(JobResume.file()));
        booted[0] = "default";
        clean();
        PackageQueue.writeJson(PackageQueue.running(), trace("guided-1", null));
        check("a job with nothing to go on with: only the recovery, no notice", watch(m, starts).isEmpty() && asked.isEmpty()
                && PackageRecovery.notice().isEmpty() && PackageQueue.runningRecord().isEmpty());

        System.out.println("== 4. Not lost, not repeated ==");
        clean();
        PackageQueue.writeJson(PackageQueue.running(), trace("all-5", kept));
        check("the turn is another's at that moment: kept for the next round", watch(m, x -> new JSONObject().put("success", false)).isEmpty()
                && Files.exists(JobResume.file()) && state().equals("waiting"));
        check("  then it goes on", !JobResume.once(starts).isEmpty() && !Files.exists(JobResume.file()));
        clean();
        PackageQueue.writeJson(PackageQueue.running(), trace("all-6", kept));
        check("a step that is no longer possible: said, not tried at every round", watch(m, x -> new JSONObject().put("success", false).put("never", true)
                .put("error", "nginx has no signature.")).isEmpty() && !Files.exists(JobResume.file()) && state().equals("failed")
                && PackageRecovery.text(PackageRecovery.notice()).contains("nginx has no signature."));
        clean();
        Files.writeString(JobResume.file(), "{ broken");
        check("a file that cannot be read is removed", JobResume.once(starts).isEmpty() && !Files.exists(JobResume.file()));
        clean();
        PackageQueue.writeJson(PackageQueue.running(), trace("all-9", new JSONObject(kept.toString()).put("language", "it")));
        String[] spoken = {""};
        watch(m, x -> { spoken[0] = I18n.current(); return new JSONObject().put("success", false); });
        check("what goes on speaks the language of who started it", spoken[0].equals("it") && I18n.current().equals("en"));
        asked.clear();
        PackageQueue.take("other-1", "another job");
        PackageQueue.deleteRunning();      // its trace could not be written: the turn alone says it
        check("not while another job holds the turn", JobResume.once(starts).isEmpty() && asked.isEmpty() && Files.exists(JobResume.file()));
        PackageQueue.release("other-1");
        check("  then it goes on", !JobResume.once(starts).isEmpty() && asked.size() == 1);

        clean();
        // Each run its own number: two runs of this test at once must not see each other's.
        String number = String.valueOf(100_000 + ProcessHandle.current().pid());
        String pattern = PackageRecovery.installers;
        PackageRecovery.installers = "sleep " + number;
        Process outlives = new ProcessBuilder("sleep", number).start();
        for (int i = 0; i < 50 && PackageRecovery.installing().isEmpty(); i++) Thread.sleep(100);
        check("a freebsd-update that outlived the panel still installs, and is seen", !PackageRecovery.installing().isEmpty());
        outlives.destroyForcibly().waitFor();
        check("  once it has ended, no more", PackageRecovery.installing().isEmpty());
        // What a round of the watch goes on with: here a file it only has to remove, to see whether it looked at it.
        VersionJump.jumpState = JobResume.file().resolveSibling("no-jump.json");
        ServerStart.going = () -> false;
        boolean[] looked = new boolean[3];
        RestartLock.State[] restarts = {new RestartLock.State(true, System.currentTimeMillis() + 60_000, true), RestartLock.State.UNKNOWN, RestartLock.State.NONE};
        for (int i = 0; i < 3; i++) {
            RestartLock.State s = restarts[i];
            Files.writeString(JobResume.file(), "{ broken");
            RestartLock.reader = now -> s;
            RestartLock.forget();
            LockRecovery.watchOnce();
            looked[i] = !Files.exists(JobResume.file());
        }
        RestartLock.reader = now -> restarts[0];
        RestartLock.forget();
        PackageQueue.writeJson(PackageQueue.running(), trace("guided-2", null).put("inventory", new JSONObject()).put("services", new JSONObject()));
        LockRecovery.watchOnce();
        boolean untouched = !PackageQueue.runningRecord().isEmpty();
        PackageQueue.deleteRunning();
        int[] times = {0};
        RestartLock.ttlMs = 0;
        RestartLock.reader = now -> restarts[times[0]++ == 0 ? 2 : 0];
        Files.writeString(JobResume.file(), "{ broken");
        LockRecovery.watchOnce();
        boolean late = Files.exists(JobResume.file()) && times[0] == 2;
        RestartLock.reader = now -> RestartLock.State.NONE;
        RestartLock.forget();
        ServerStart.going = () -> true;
        PackageQueue.writeJson(PackageQueue.running(), trace("guided-3", null).put("inventory", new JSONObject()).put("services", new JSONObject()));
        LockRecovery.watchOnce();
        check("while the server still starts its services nothing is done: one not running yet has not fallen",
                !PackageQueue.runningRecord().isEmpty() && Files.exists(JobResume.file()));
        PackageQueue.deleteRunning();
        ServerStart.going = () -> false;
        // As ps wrote them on the server two minutes after its start (23/12/2026), and once it had ended.
        String rc = "    1 Is+  /bin/sh -o verify /etc/rc autoboot\n   18 I+   /bin/sh -o verify /etc/rc autoboot\n87319 S    /usr/local/sbin/clamd\n";
        java.time.Duration two = java.time.Duration.ofMinutes(2);
        check("the server still starts its services: rc is at work", ServerStart.going(rc, two));
        check("  what a script left in the background is not the start", !ServerStart.going("    1 I    /bin/sh -o verify /etc/rc autoboot\n    1 Ss   /usr/sbin/cron -s\n", two));
        check("  nor what only names it, nor the start of a jail", !ServerStart.going("    1 Is   vi /etc/rc\n  700 Is   /bin/sh /etc/rc autoboot\n    1 Is   /bin/sh /etc/rc\n", two));
        check("  a start that never ends is not waited for ever", !ServerStart.going(rc, java.time.Duration.ofMinutes(16)) && !ServerStart.going(rc, null));
        java.time.Instant at = java.time.Instant.ofEpochSecond(1_794_062_283);
        check("  how long it has been up, from kern.boottime", two.equals(ServerStart.sinceBoot("{ sec = 1794062163, usec = 48178 } Sat Nov  7 15:36:03 2026", at))
                && ServerStart.sinceBoot("", at) == null);
        check("with a restart of the server scheduled the interrupted job is completed after it, not before", untouched);
        check("  and nothing goes on when it was scheduled while the interrupted job was being completed", late);
        check("nothing goes on with a restart of the server scheduled: it would be cut once more", !looked[0]);
        check("  nor when nobody can say whether one is", !looked[1]);
        check("  without one it does", looked[2]);
        PackageRecovery.installers = pattern;
        java.util.regex.Pattern whole = java.util.regex.Pattern.compile(pattern);
        check("what installs: pkg by name and by path, and freebsd-update", List.of("pkg upgrade -y -U", "/usr/sbin/pkg upgrade -y",
                "/usr/local/sbin/pkg-static add x", "/bin/sh /usr/sbin/freebsd-update install").stream().allMatch(c -> whole.matcher(c).matches())
                && List.of("vi pkg notes", "/home/someone/pkg upgrade", "pkgsearch x").stream().noneMatch(c -> whole.matcher(c).matches()));

        System.out.println("== 5. The notice ==");
        clean();
        PackageRecovery.recordResume(trace("old-1", null), "done", "");
        PackageQueue.writeJson(PackageQueue.running(), trace("all-7", kept));
        watch(m, starts);
        JSONObject n = PackageRecovery.notice();
        check("another job's notice, not closed, is kept inside the new one", n.optString("turnId").equals("all-7") && n.getJSONObject("earlier").optString("turnId").equals("old-1"));
        clean();
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
