package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * "Update everything", interrupted by a power cut or by the panel's own end, goes on by itself with what was left
 * (the owner's rule, 23/12/2026: no update stays halfway). InterruptedJobRecovery first puts back in order what the job
 * had already changed; then this starts the same steps again, with the changes the administrator approved and nothing
 * else: a step already done finds nothing to do.
 *
 * <p>Once only: a job interrupted twice may be what stops the server, and waits for a person. Never on another boot
 * environment than the one being updated: whoever went back to before the update did not want it.
 */
public final class JobResume {

    private static final Logger LOGGER = Logger.getLogger(JobResume.class.getName());

    private JobResume() {}

    /** The packages installed now, name and version. A variable only for the tests. */
    static volatile Supplier<Map<String, String>> inventory = () -> {
        Map<String, String> m = new java.util.HashMap<>();
        PackagePlan.installed().forEach((name, v) -> m.put(name, v[0]));
        return m;
    };

    /** The name of the boot environment the server runs now, "" if there is none or it cannot be read. */
    static volatile Supplier<String> bootEnvironment = JobResume::bootedNow;

    /** The work left, between the end of the recovery and the start of the new job; next to the turn's files. */
    static Path file() {
        return PackageQueue.turnLock.resolveSibling("package-job-resume.json");
    }

    private static String bootedNow() {
        for (String line : UpdateManager.sh("bectl list -H 2>/dev/null", 30).split("\n")) {
            String[] c = line.split("\t", -1);
            if (c.length >= 5 && c[1].contains("N")) return c[0];
        }
        return "";
    }

    /** What the job's trace keeps to be able to go on: the steps, the approved changes, how many times already resumed. */
    public static JSONObject of(JSONArray steps, JSONObject approved, int attempt) {
        return new JSONObject().put("steps", steps).put("approved", approved).put("attempt", attempt)
                .put("bootEnvironment", bootEnvironment.get()).put("language", I18n.current());
    }

    /**
     * The recovery has finished with a dead job, whose trace is about to go: what was left is kept for the next round,
     * or the notice says why the panel does not go on. Another boot environment than the job's: someone went back, and the
     * trace is only the one that environment holds, written just before it was made, whatever became of the job. Nothing
     * goes on, and there is nothing to say to who went back on purpose.
     */
    static void keep(JSONObject trace) {
        forget();
        JSONObject r = trace.optJSONObject("resume");
        if (r == null) return;
        String now = bootEnvironment.get();
        if (!r.optString("bootEnvironment").equals(now)) {
            LOGGER.info("[JobResume] job " + trace.optString("id") + " is not resumed: it was updating the boot environment "
                    + r.optString("bootEnvironment") + ", and the server now runs " + now);
            return;
        }
        if (r.optInt("attempt", 0) > 0) {
            PackageRecovery.recordResume(trace, "twice", "");
            LOGGER.warning("[JobResume] job " + trace.optString("id") + " is not resumed: it had already been interrupted once");
            return;
        }
        PackageQueue.writeJson(file(), new JSONObject().put("id", trace.optString("id"))
                .put("description", trace.optString("description")).put("startedUtc", trace.optString("startedUtc"))
                .put("services", trace.optJSONObject("services") == null ? new JSONObject() : trace.getJSONObject("services"))
                .putOpt("inventory", trace.optJSONObject("inventory")).putOpt("targets", trace.optJSONObject("targets"))
                .put("resume", r));
        PackageRecovery.recordResume(trace, "waiting", "");
    }

    /** What waits to be gone on with, empty if nothing does. */
    static JSONObject left() {
        try {
            return Files.exists(file()) ? new JSONObject(Files.readString(file())) : new JSONObject();
        } catch (Exception e) {
            return new JSONObject();      // the next round removes it (once)
        }
    }

    /** Another "Update everything" was started: nothing is left to resume. */
    public static void forget() {
        try {
            Files.deleteIfExists(file());
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Cannot remove " + file(), e);
        }
    }

    /**
     * At each round of the watch: the work left, if any, started again.
     *
     * @param starter starts the job from what was kept; its answer has "success", or "never" when it cannot start at all
     *                (not only now, because another job holds the turn)
     */
    public static String once(Function<JSONObject, JSONObject> starter) {
        if (!Files.exists(file()) || PackageQueue.holder() != null || !PackageQueue.runningRecord().isEmpty()) return "";
        JSONObject left;
        try {
            left = new JSONObject(Files.readString(file()));
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "[JobResume] " + file() + " cannot be read: removed", e);
            forget();
            return "";
        }
        JSONObject r = left.optJSONObject("resume");
        // Said before it starts: a job that ends at once writes how it went (ended), and this must not cover it.
        PackageRecovery.recordResume(left, "running", "");
        JSONObject started = r == null ? new JSONObject().put("never", true)
                : I18n.inLanguage(I18n.normalize(r.optString("language")), () -> starter.apply(left));
        if (started.optBoolean("success")) {
            forget();
            String line = "job " + left.optString("id") + " goes on as " + started.optString("jobId");
            LOGGER.info("[JobResume] " + line);
            return line;
        }
        if (started.optBoolean("never")) {
            forget();
            PackageRecovery.recordResume(left, "failed", started.optString("error"));
            LOGGER.warning("[JobResume] job " + left.optString("id") + " cannot be resumed");
        } else {
            PackageRecovery.recordResume(left, "waiting", "");
        }
        return "";
    }

    /**
     * The resumed job has ended: the notice says how. "Done" only if the services that ran when the interrupted job
     * started run now.
     */
    public static void ended(JSONObject left, boolean well, String why) {
        List<String> stopped = new ArrayList<>();
        JSONObject before = left.optJSONObject("services");
        if (before != null && well) {
            Map<String, Boolean> now = UpdateManager.servicesAfter();
            for (String s : before.keySet()) if (before.optBoolean(s) && !Boolean.TRUE.equals(now.get(s))) stopped.add(s);
        }
        List<String> missing = well ? InterruptedJobRecovery.missing(left, inventory.get()) : List.of();
        if (!missing.isEmpty())
            PackageRecovery.recordResume(left, "failed", I18n.tr("server.recovery.complete.missing", Map.of("list", String.join(" ", missing), "err", "pkg")));
        else if (!stopped.isEmpty())
            PackageRecovery.recordResume(left, "failed", I18n.tr("server.recovery.complete.notRunning", Map.of("s", String.join(", ", stopped))));
        else PackageRecovery.recordResume(left, well ? "done" : "failed", well ? "" : why);
        LOGGER.info("[JobResume] " + (well && stopped.isEmpty() && missing.isEmpty() ? "DONE: job " + left.optString("id") + " completed after its interruption"
                : "job " + left.optString("id") + " did not end well after its interruption"));
    }
}
