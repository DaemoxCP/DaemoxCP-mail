package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.Map;
import org.daemoxcp.mail.i18n.I18n;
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
        String id = "all-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "update_everything");
        java.util.List<EverythingStep> list = new ArrayList<>(steps);
        Map<String, String> ok = new java.util.HashMap<>(approved);
        return UpdateManager.startOnTurn(id, j, I18n.tr("server.um.everything.job", java.util.Map.of("n", String.valueOf(list.size()))),
                "update-everything", () -> runEverything(j, list, ok));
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

    private static void runEverything(UpdateManager.Job job, java.util.List<EverythingStep> steps, Map<String, String> approved) {
        int total = steps.size();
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
                switch (st.kind()) {
                    case "os" -> {
                        FreebsdPatches.osPatchSteps(job);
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
            boolean javaLast = "java".equals(steps.get(total - 1).kind());
            job.status = "completed";
            job.outcome = I18n.tr(javaLast ? "server.um.everything.doneJava" : "server.um.everything.done",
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
