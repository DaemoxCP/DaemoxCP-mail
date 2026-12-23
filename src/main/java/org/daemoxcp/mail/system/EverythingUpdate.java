package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.Map;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * "Update everything": the steps the page lists, each with its approved plan, run one after the other in one job.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class EverythingUpdate {

    private EverythingUpdate() {}


    private static final java.util.List<String> EVERYTHING_ORDER = java.util.List.of("os", "plain", "package", "roundcube", "java");
    private static final java.util.regex.Pattern VERSION = java.util.regex.Pattern.compile("[A-Za-z0-9._,+-]{1,64}");

    /**
     * "Update all" (finding 207): everything there is to update, in a single job, in this order: the FreeBSD
     * patches, the other packages (one plan), the mail server steps (one package, or a family with its main
     * one), Roundcube with its procedure (database copy, schema), and last the panel's Java, which stops the
     * panel and starts it again with its script. The owner, 2026-11-09: "there is still disorganization [...]
     * you must substantially rethink everything in a logical and simple way, why do I have Webmail (Roundcube)
     * separate, with a separate update of its own?".
     *
     * Each step is the usual job (the same checks, the same re-locking, the same restarts), and it runs if its
     * plan is the one that was read (the signature) or, if it has changed in the meantime because an earlier
     * step has already updated something, if each of its changes is among those shown in the confirmation
     * (APPROVED_CHANGES). One turn and one way back for all; at the first step that fails the job stops, and
     * says which one and which ones did not start.
     *
     * @param steps    the steps, in order; kind: os, plain, package (with the name of the main one), roundcube, java
     * @param approved the changes shown in the confirmation: name -> target version
     */
    public static JSONObject startEverything(java.util.List<EverythingStep> steps, Map<String, String> approved) {
        String bad = everythingProblem(steps, approved);
        if (bad != null) return new JSONObject().put("success", false).put("error", bad);
        return start(steps, approved, 0, j -> { });
    }

    private static JSONObject start(java.util.List<EverythingStep> steps, Map<String, String> approved, int attempt,
                                    java.util.function.Consumer<UpdateManager.Job> atTheEnd) {
        String id = "all-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "update_everything");
        java.util.List<EverythingStep> list = new ArrayList<>(steps);
        Map<String, String> ok = new java.util.HashMap<>(approved);
        JSONObject r = UpdateManager.startResumable(id, j, I18n.tr("server.um.everything.job", java.util.Map.of("n", String.valueOf(list.size()))),
                "update-everything", JobResume.of(kept(list), new JSONObject(ok), attempt), () -> {
                    try { runEverything(j, list, ok, attempt > 0); }
                    finally { atTheEnd.accept(j); }
                });
        // Whatever an older interruption had left, this one covers it: the page plans it on the server as it is now.
        if (r.optBoolean("success")) JobResume.forget();
        return r;
    }

    private static JSONArray kept(java.util.List<EverythingStep> steps) {
        JSONArray out = new JSONArray();
        for (EverythingStep st : steps) out.put(new JSONObject().put("kind", st.kind()).put("name", st.name()).put("signature", st.signature()));
        return out;
    }

    /**
     * What a job for one thing only (a package, the other packages, the webmail) keeps to go on after an interruption:
     * itself as the only step. The changes it was approved for are those of its plan, which its trace holds.
     */
    static JSONObject resumeOne(String kind, String name, String signature) {
        return JobResume.of(kept(java.util.List.of(new EverythingStep(kind, name, signature))), new JSONObject(), 0);
    }

    /**
     * The rest of an interrupted update (JobResume): the same steps and the same approved changes. "never" in the answer
     * when it cannot start at all.
     */
    static JSONObject resume(JSONObject left) {
        JSONObject kept = left.optJSONObject("resume");
        java.util.List<EverythingStep> steps = new ArrayList<>();
        Map<String, String> approved = new java.util.HashMap<>();
        JSONArray list = kept == null ? null : kept.optJSONArray("steps");
        JSONObject shown = kept == null ? null : kept.optJSONObject("approved");
        if (shown == null || shown.isEmpty()) shown = left.optJSONObject("targets");
        for (int i = 0; list != null && i < list.length(); i++) {
            JSONObject st = list.optJSONObject(i);
            steps.add(st == null ? null : new EverythingStep(st.optString("kind"), st.optString("name"), st.optString("signature")));
        }
        if (shown != null) for (String k : shown.keySet()) approved.put(k, shown.optString(k));
        String bad = everythingProblem(steps, approved);
        if (bad != null) return new JSONObject().put("success", false).put("never", true).put("error", bad);
        JSONObject r = start(steps, approved, kept.optInt("attempt", 0) + 1,
                j -> JobResume.ended(left, "completed".equals(j.status), j.errorMessage));
        if (r.optBoolean("success") && org.daemoxcp.mail.Main.mailDatabase != null)
            org.daemoxcp.mail.Main.mailDatabase.logAuditEvent("UPDATE_EVERYTHING_RESUMED", "", left.optString("id") + " -> " + r.optString("jobId"), "");
        return r;
    }

    /**
     * FreeBSD first, except when all that is left of it is an older update's last run and a package still asks for a
     * library that run takes away: then after the packages, whose new versions no longer ask for it (FreebsdHalfway).
     */
    static java.util.List<EverythingStep> packagesFirst(java.util.List<EverythingStep> steps) {
        boolean packages = steps.stream().anyMatch(s -> "plain".equals(s.kind()) || "package".equals(s.kind()));
        if (!packages || !"os".equals(steps.get(0).kind()) || !oldLibrariesInUse.getAsBoolean()) return steps;
        java.util.List<EverythingStep> out = new ArrayList<>(steps.subList(1, steps.size()));
        // Java stays last: it restarts the panel.
        out.add("java".equals(out.get(out.size() - 1).kind()) ? out.size() - 1 : out.size(), steps.get(0));
        return out;
    }

    /** FreebsdHalfway.waitsForPackages; a test may put another in its place. */
    static java.util.function.BooleanSupplier oldLibrariesInUse = FreebsdHalfway::waitsForPackages;

    /** Has this step nothing left to do? An earlier step, or the same job before its interruption, did it already. */
    private static boolean already(EverythingStep st, boolean resumed, boolean first) {
        return switch (st.kind()) {
            case "plain" -> resumed && PackageMaintenance.nothingPlain();
            case "package" -> (resumed || !first) && GuidedUpdate.nothingNewer(st.name());
            case "roundcube" -> resumed && RoundcubeUpdate.nothingNewer();
            case "java" -> resumed && JavaUpdate.javaPreflight().optBoolean("already");
            default -> false;
        };
    }

    /** One step of "Update all": what it is (kind), the main package for the steps of a package, the fingerprint. */
    public record EverythingStep(String kind, String name, String signature) { }

    /**
     * Null if the steps can be run; otherwise the reason. From 1 to 30 steps, in the fixed order (patches, other
     * packages, mail server steps, Roundcube, Java), each at most once except packages, a family only once, valid
     * names and fingerprints; the approved changes with valid names and versions, at most 2000.
     */
    static String everythingProblem(java.util.List<EverythingStep> steps, Map<String, String> approved) {
        String bad = I18n.tr("server.um.everything.bad");
        if (steps == null || approved == null || steps.isEmpty() || steps.size() > 30 || approved.size() > 2000) return bad;
        int last = -1;
        java.util.Set<String> families = new java.util.HashSet<>();
        for (EverythingStep st : steps) {
            if (st == null) return bad;
            int at = EVERYTHING_ORDER.indexOf(st.kind());
            if (at < 0 || at < last || (at == last && !"package".equals(st.kind()))) return bad;
            last = at;
            switch (st.kind()) {
                case "os" -> { if (!st.name().isEmpty() || !st.signature().isEmpty()) return bad; }
                case "package" -> {
                    // The empty fingerprint: a step that the checks stopped only because of a package that an
                    // earlier step updates (postfix-mysql after mysql84-client). It is checked when its turn comes,
                    // and it runs only if its plan stays among the changes shown (APPROVED_CHANGES).
                    if (!UpdateManager.isValidName(st.name()) || !(st.signature().isEmpty() || SignedPlans.validSignature(st.signature()))) return bad;
                    String family = PackageFamilies.familyOf(st.name());
                    if (!families.add(family == null ? st.name() : family)) return bad;
                }
                default -> { if (!st.name().isEmpty() || !SignedPlans.validSignature(st.signature())) return bad; }
            }
        }
        for (Map.Entry<String, String> e : approved.entrySet())
            if (!UpdateManager.isValidName(e.getKey()) || e.getValue() == null || !VERSION.matcher(e.getValue()).matches()) return bad;
        return null;
    }

    /** @param resumed the steps of an interrupted job: those it had already done have nothing left to do */
    private static void runEverything(UpdateManager.Job job, java.util.List<EverythingStep> asked, Map<String, String> approved, boolean resumed) {
        java.util.List<EverythingStep> steps = packagesFirst(asked);
        int total = steps.size();
        boolean javaHanded = false;
        SignedPlans.APPROVED_CHANGES.set(approved);
        // The outcome of the FreeBSD patches ("Installed: ... a restart is needed"): the outcome of the chain
        // would replace it, and the missing restart could no longer be read under the line. It is appended to
        // the outcome, whether successful or stopped.
        String osNote = "";
        try {
            for (int i = 0; i < total; i++) {
                EverythingStep st = steps.get(i);
                String label = everythingLabel(st);
                job.status = "running";
                job.errorMessage = "";
                job.write("");
                job.write("=== " + I18n.tr("server.um.everything.step", java.util.Map.of(
                        "i", String.valueOf(i + 1), "n", String.valueOf(total), "name", label)) + " ===");
                if (already(st, resumed, i == 0)) {
                    job.write(I18n.tr("server.um.everything.already", java.util.Map.of("name", label)));
                    job.status = "completed";
                } else switch (st.kind()) {
                    case "os" -> {
                        OsPatchSteps.steps(job);
                        if ("completed".equals(job.status) && job.outcome != null) osNote = job.outcome;
                    }
                    case "plain" -> PackageMaintenance.updateJobSteps(job, st.signature());
                    case "package" -> GuidedUpdate.guidedUpdateSteps(job, st.name(), st.signature());
                    case "roundcube" -> RoundcubeUpdate.roundcubeSteps(job, st.signature());
                    case "java" -> {
                        // Last: the script for Java stops the panel and starts it again, outside this job.
                        JSONObject r = JavaUpdate.startJavaUpdateNow(st.signature());
                        if (r.optBoolean("success")) {
                            job.status = "completed";
                            javaHanded = true;
                            job.write("  " + I18n.tr("server.um.everything.javaHanded"));
                        } else {
                            job.status = "error";
                            job.errorMessage = r.optString("error", "");
                        }
                    }
                    default -> { job.status = "error"; job.errorMessage = I18n.tr("server.um.everything.bad"); }
                }
                if (!"completed".equals(job.status)) {
                    java.util.List<String> rest = new ArrayList<>();
                    for (EverythingStep after : steps.subList(i + 1, total)) rest.add(everythingLabel(after));
                    String why = job.errorMessage == null ? "" : job.errorMessage;
                    job.status = "error";
                    job.errorMessage = I18n.tr(rest.isEmpty() ? "server.um.everything.stoppedLast" : "server.um.everything.stopped",
                            java.util.Map.of("i", String.valueOf(i + 1), "n", String.valueOf(total), "name", label,
                                    "why", why, "rest", String.join(", ", rest)))
                            + (osNote.isEmpty() ? "" : " " + osNote);
                    job.write("");
                    job.write("=== " + job.errorMessage + " ===");
                    return;
                }
            }
            job.status = "completed";
            job.outcome = I18n.tr(javaHanded ? "server.um.everything.doneJava" : "server.um.everything.done",
                    java.util.Map.of("n", String.valueOf(total))) + (osNote.isEmpty() ? "" : " " + osNote);
            job.write("");
            job.write("=== " + job.outcome + " ===");
        } catch (Exception e) {
            job.status = "error";
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("EverythingUpdate", e);
        } finally {
            SignedPlans.APPROVED_CHANGES.remove();
            job.finish();
        }
    }

    /** The name of a step, for the log and for the messages. */
    private static String everythingLabel(EverythingStep st) {
        return switch (st.kind()) {
            case "os" -> I18n.tr("server.um.everything.patches");
            case "plain" -> I18n.tr("server.um.everything.plain");
            case "roundcube" -> I18n.tr("server.um.everything.roundcube");
            case "java" -> I18n.tr("server.um.everything.java");
            default -> st.name();
        };
    }
}
