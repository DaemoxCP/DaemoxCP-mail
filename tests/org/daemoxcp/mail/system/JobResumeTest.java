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
        JSONObject t = new JSONObject().put("id", id).put("description", "update everything").put("startedUtc", "2026-12-23T00:00:00Z")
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
        PackageRecovery.installers = "sleep 4711";
        Process outlives = new ProcessBuilder("sleep", "4711").start();
        for (int i = 0; i < 50 && PackageRecovery.installing().isEmpty(); i++) Thread.sleep(100);
        check("a freebsd-update that outlived the panel still installs, and is seen", !PackageRecovery.installing().isEmpty());
        outlives.destroyForcibly().waitFor();
        check("  once it has ended, no more", PackageRecovery.installing().isEmpty());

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
