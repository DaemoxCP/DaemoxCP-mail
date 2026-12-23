package org.daemoxcp.mail.system;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * "Update everything" (finding 207): what may start, and when a step's plan, worked out again when its turn comes, may
 * still run. Each step is the job of always (the patches, the other packages, a mail server package or family,
 * Roundcube, the panel's Java last), tested elsewhere; here only the two rules of the chain:
 *  - the steps the page sends: in the fixed order, each kind once (the packages one per family), valid names and
 *    signatures, valid changes shown in the confirmation;
 *  - a plan whose signature is not the one read runs only inside the chain, and only if every change it makes was shown
 *    in the confirmation, at the same version, with nothing removed or downgraded. On the real server postfix-mysql's
 *    plan included lmdb, which the other packages update first: with the signature alone the step would stop.
 *
 * Usage (from the project root, after mvn package):
 *   javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/system/EverythingTest.java
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.EverythingTest
 */
public class EverythingTest {

    private static int failed = 0;

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    private static final String SIG = "0123456789abcdef";

    private static EverythingUpdate.EverythingStep step(String kind, String name, String sig) {
        return new EverythingUpdate.EverythingStep(kind, name, sig);
    }

    private static boolean starts(List<EverythingUpdate.EverythingStep> steps, Map<String, String> approved) {
        return EverythingUpdate.everythingProblem(steps, approved) == null;
    }

    private static JSONObject plan(String... changes) {
        JSONArray a = new JSONArray();
        for (String c : changes) {
            String[] f = c.split(" ");
            a.put(new JSONObject().put("type", f[0]).put("name", f[1]).put("from", f.length > 3 ? f[3] : "").put("to", f[2]));
        }
        return new JSONObject().put("measured", true).put("changes", a);
    }

    public static void main(String[] args) {
        Map<String, String> shown = new HashMap<>(Map.of("lmdb", "1.0.3,1", "postfix-mysql", "3.11.7_5,1", "nginx", "1.30.6_10,3",
                "pcre2", "10.47_2", "php84", "8.4.27_2", "php84-ctype", "8.4.27_2"));
        System.out.println("== What may start ==");
        List<EverythingUpdate.EverythingStep> real = List.of(step("os", "", ""), step("plain", "", SIG), step("package", "nginx", SIG),
                step("package", "php84", SIG), step("package", "postfix-mysql", SIG), step("roundcube", "", SIG), step("java", "", SIG));
        check("the real server's: patches, the other packages, three mail server steps, Roundcube, Java", starts(real, shown));
        check("one step alone", starts(List.of(step("package", "nginx", SIG)), shown));
        check("a package step without a signature: held only by a package an earlier step updates, checked at its turn",
                starts(List.of(step("package", "mysql84-client", SIG), step("package", "postfix-mysql", "")), shown));
        check("nothing approved is fine when the steps change nothing yet (only the patches)", starts(List.of(step("os", "", "")), Map.of()));

        System.out.println("\n== What does not ==");
        check("no step, or missing lists", !starts(List.of(), shown) && !starts(null, shown) && !starts(real, null));
        check("out of order: Java before Roundcube, packages before the patches",
                !starts(List.of(step("java", "", SIG), step("roundcube", "", SIG)), shown)
                && !starts(List.of(step("package", "nginx", SIG), step("os", "", "")), shown));
        check("a kind twice (the other packages twice), or one not known",
                !starts(List.of(step("plain", "", SIG), step("plain", "", SIG)), shown) && !starts(List.of(step("shell", "", SIG)), shown));
        check("the same family twice: php84 and php84-ctype are one step",
                !starts(List.of(step("package", "php84", SIG), step("package", "php84-ctype", SIG)), shown));
        check("a signature that is not one, or a name with a dash first (an option of pkg)",
                !starts(List.of(step("package", "nginx", "abc")), shown) && !starts(List.of(step("package", "-r", SIG)), shown)
                && !starts(List.of(step("roundcube", "", "")), shown));
        check("the patches with a name or a signature", !starts(List.of(step("os", "x", "")), shown));
        Map<String, String> badVersion = new HashMap<>(shown);
        badVersion.put("nginx", "1.30;rm");
        check("a change shown with a version that is not one", !starts(List.of(step("package", "nginx", SIG)), badVersion));
        List<EverythingUpdate.EverythingStep> many = new ArrayList<>();
        for (int i = 0; i < 31; i++) many.add(step("package", "p" + i, SIG));
        check("more than 30 steps", !starts(many, shown));

        System.out.println("\n== A plan worked out again: within what was shown ==");
        JSONObject postfix = plan("upgrade postfix-mysql 3.11.7_5,1 3.11.7_1,1");
        check("the signature read: runs, as always", SignedPlans.planAccepted(SIG, SIG, postfix));
        check("another signature outside the chain: does not run (as before)", !SignedPlans.planAccepted(SIG, "ffffffffffffffff", postfix));
        SignedPlans.APPROVED_CHANGES.set(shown);
        try {
            check("inside the chain, postfix-mysql without lmdb (done by the step before): runs",
                    SignedPlans.planAccepted(SIG, "ffffffffffffffff", postfix));
            check("  a package that was not shown: does not run",
                    !SignedPlans.planAccepted(SIG, "ffffffffffffffff", plan("upgrade postfix-mysql 3.11.7_5,1", "install mysql97-client 9.7.2")));
            check("  a version other than the one shown: does not run",
                    !SignedPlans.planAccepted(SIG, "ffffffffffffffff", plan("upgrade nginx 1.30.6_11,3")));
            check("  a removal or a downgrade, even of a package shown: does not run",
                    !SignedPlans.planAccepted(SIG, "ffffffffffffffff", plan("remove lmdb 1.0.3,1"))
                    && !SignedPlans.planAccepted(SIG, "ffffffffffffffff", plan("downgrade nginx 1.30.6_10,3")));
            check("  a reinstall of a package shown: runs (its dependencies changed)",
                    SignedPlans.planAccepted(SIG, "ffffffffffffffff", plan("reinstall php84 8.4.27_2")));
            check("  a plan that could not be measured: does not run",
                    !SignedPlans.planAccepted(SIG, "ffffffffffffffff", new JSONObject().put("measured", false).put("changes", new JSONArray())));
        } finally {
            SignedPlans.APPROVED_CHANGES.remove();
        }
        check("after the chain, outside it again: does not run", !SignedPlans.planAccepted(SIG, "ffffffffffffffff", postfix));
        check("a step checked at its turn (no signature) runs inside the chain only within what was shown",
                !SignedPlans.planAccepted("", "ffffffffffffffff", postfix));

        System.out.println("\n== What was not shown, said by name (finding 208) ==");
        // The real server: postfix-mysql waited for mysql84-client; at its turn its plan also installed lmdb0.
        JSONObject withLmdb0 = plan("install lmdb0 0.9.36_1", "upgrade postfix-mysql 3.11.7_5,1 3.11.7_1,1");
        java.util.List<String> outside = SignedPlans.outsideApproved(withLmdb0, shown);
        check("the new library not shown is named: " + outside, outside.size() == 1 && outside.get(0).contains("lmdb0") && outside.get(0).contains("0.9.36_1")
                && !SignedPlans.withinApproved(withLmdb0, shown));
        Map<String, String> withIt = new HashMap<>(shown);
        withIt.put("lmdb0", "0.9.36_1");
        check("  shown in the confirmation: nothing outside, it runs", SignedPlans.outsideApproved(withLmdb0, withIt).isEmpty()
                && SignedPlans.withinApproved(withLmdb0, withIt));
        check("  a version other than the one shown is named too, a removal as well",
                SignedPlans.outsideApproved(plan("upgrade nginx 1.30.6_11,3", "remove lmdb 1.0.3,1"), shown).size() == 2);
        // What the step says when it stops, and what its log says (the real server's case, with its fingerprint).
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        try {
            JobJournal.dir = java.nio.file.Files.createTempDirectory("everything-test").resolve("jobs");
        } catch (java.io.IOException e) { throw new RuntimeException(e); }
        UpdateManager.Job job = new UpdateManager.Job("all-9", "update_everything");
        String why;
        SignedPlans.APPROVED_CHANGES.set(shown);
        try { why = SignedPlans.planRefused(job, withLmdb0, "", "ff78b7795ec38548", "server.um.runGuidedUpdate.2"); }
        finally { SignedPlans.APPROVED_CHANGES.remove(); }
        String log = job.toJson().getString("consoleLog");
        System.out.println("    " + why + "\n    " + log.trim().replace("\n", "\n    "));
        check("  the reason names it and says nothing of the step was done", why.contains("lmdb0") && why.contains("nothing of this step was done")
                && !why.contains("Prepare"));
        check("  the log has the plan as it is now and the line not shown", log.contains("what pkg would do now:") && log.contains("install lmdb0")
                && log.contains("not in what the confirmation showed: install lmdb0"));
        UpdateManager.Job alone = new UpdateManager.Job("guid-9", "guided_update");
        String whyAlone = SignedPlans.planRefused(alone, withLmdb0, "0123456789abcdef", "ff78b7795ec38548", "server.um.runGuidedUpdate.2");
        check("  outside the chain: «the plan has changed», with the plan in the log, and no button that is not there any more",
                whyAlone.startsWith("The plan has changed since you read it") && !whyAlone.contains("Prepare")
                && alone.toJson().getString("consoleLog").contains("install lmdb0"));

        System.out.println("\n== A service that takes a while to start ==");
        // MySQL 8.4.11 -> 8.4.13 on the VM: "not running" for 24 seconds after the restart, while it updates its data.
        int[] asked = {0};
        check("up at the third look: it is up (asked 3 times)", ServiceChecks.waitUp(() -> ++asked[0] >= 3, () -> false, 5, 5, 50) && asked[0] == 3);
        long t0 = System.currentTimeMillis();
        check("down, with no sign of starting: no, after the short time", !ServiceChecks.waitUp(() -> false, () -> false, 1, 60, 100)
                && System.currentTimeMillis() - t0 < 4000);
        int[] looks = {0};
        check("starting: waited for past the short time", ServiceChecks.waitUp(() -> ++looks[0] >= 4, () -> true, 0, 60, 50) && looks[0] == 4);
        long t1 = System.currentTimeMillis();
        check("starting for ever: no, after the long time", !ServiceChecks.waitUp(() -> false, () -> true, 0, 1, 100)
                && System.currentTimeMillis() - t1 < 4000);
        int[] once = {0};
        check("only a look, for one that is down: asked once", !ServiceChecks.waitUp(() -> { once[0]++; return false; }, () -> false, 0, 60, 50) && once[0] == 1);
        check("MySQL's programs are starting while they are young: one at work for longer is not waited for",
                ServiceChecks.young("  700\n   12\n", 600) && !ServiceChecks.young("  700\n 86400\n", 600) && !ServiceChecks.young("", 600) && !ServiceChecks.young(null, 600));

        System.out.println("\n== FreeBSD left halfway: the order, and going on after an interruption ==");
        List<EverythingUpdate.EverythingStep> asks = List.of(step("os", "", ""), step("plain", "", SIG), step("package", "nginx", SIG), step("java", "", SIG));
        EverythingUpdate.oldLibrariesInUse = () -> false;
        check("FreeBSD first, as always", EverythingUpdate.packagesFirst(asks).equals(asks));
        EverythingUpdate.oldLibrariesInUse = () -> true;
        check("a package still asks for an old library: the packages, then FreeBSD, then Java, which stops the panel", EverythingUpdate.packagesFirst(asks).stream()
                .map(EverythingUpdate.EverythingStep::kind).toList().equals(List.of("plain", "package", "os", "java")));
        check("  with no package to update the order does not change",
                EverythingUpdate.packagesFirst(List.of(step("os", "", ""), step("java", "", SIG))).get(0).kind().equals("os"));
        EverythingUpdate.oldLibrariesInUse = () -> false;
        JSONObject never = EverythingUpdate.resume(new JSONObject().put("resume", new JSONObject().put("approved", new JSONObject())
                .put("steps", new org.json.JSONArray().put(new JSONObject().put("kind", "something").put("name", "x").put("signature", "")))));
        check("going on with something that is not a step: refused for good, with the reason", never.optBoolean("never") && !never.optBoolean("success")
                && !never.optString("error").isEmpty());
        check("  and so is what has no steps", EverythingUpdate.resume(new JSONObject()).optBoolean("never"));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
