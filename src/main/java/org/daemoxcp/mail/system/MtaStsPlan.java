package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.List;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Where the setup stands, as the page shows it before the button is pressed: each step done, to do or uncertain,
 * and what is missing.
 *
 * <p>Split out of {@link MtaStsSetup} (CLASS-SPLIT.md, stage 4h).
 */
public final class MtaStsPlan {

    private MtaStsPlan() {}

    public static class Step {
        public String key, title, detail, state, reason;
        public JSONObject json() {
            return new JSONObject().put("key", key).put("title", title)
                    .put("detail", detail == null ? "" : detail)
                    .put("state", state).put("reason", reason == null ? "" : reason);
        }
    }

    private static Step step(String c, String t, String d, String s, String m) {
        Step p = new Step();
        p.key = c; p.title = t; p.detail = d; p.state = s; p.reason = m;
        return p;
    }

    /*
     * ===================================================================
     * Where we stand
     * ===================================================================
     */

    public static JSONObject plan() {
        JSONObject r = new JSONObject().put("success", true);
        List<Step> steps = new ArrayList<>();

        // 1-2-3: the surface on 443
        JSONObject web = WebProtection.state();
        JSONObject inclusion = web.optJSONObject("include");
        boolean includeOk = inclusion != null && inclusion.optBoolean("ok", false);
        steps.add(step("include", I18n.tr("server.sts.stepInclude"),
                inclusion == null ? "" : inclusion.optString("reason", ""),
                includeOk ? "done" : "todo", null));
        steps.add(step("config443", I18n.tr("server.sts.step443"),
                web.optString("file", ""),
                web.optBoolean("installed", false) ? "done" : "todo", null));
        steps.add(step("jail", I18n.tr("server.sts.stepJail"), "",
                MtaStsSetup.jailActive() ? "done" : "todo", null));

        // 4 and 4-bis: the CNAMEs. A single read of the zone for both steps, so they
        // cannot contradict each other as happened with domain-d.test.
        List<MtaStsDns.NameReview> reviews = MtaStsDns.reviewCname();
        // If the examination does not cover all the domains, it means it stopped because of a fault:
        // without this line the lists would stay empty and the plan would say "all in place"
        // precisely because it looked at nothing. It is the error I am removing from the panel:
        // it must not come back through the back door.
        int domainCount = MtaStsSetup.domains().size();
        MtaStsSetup.Breakdown breakdown = MtaStsSetup.split(reviews);
        List<String> absent = breakdown.absent, crooked = breakdown.crooked, proxied = breakdown.proxied,
                     blindOnes = breakdown.blind, propagating = breakdown.propagating;
        boolean proxyFromWildcard = breakdown.proxyFromWildcard;
        if (reviews.size() < domainCount)
            blindOnes.add(I18n.tr("server.sts.notExamined", java.util.Map.of("n", String.valueOf((domainCount - reviews.size())))));
        List<String> cnameTroubles = new ArrayList<>(absent); cnameTroubles.addAll(crooked);
        String cnameDetail;
        if (!cnameTroubles.isEmpty()) cnameDetail = I18n.tr("server.sts.toFix", java.util.Map.of("list", String.valueOf(String.join("; ", cnameTroubles))));
        else if (!blindOnes.isEmpty()) cnameDetail = I18n.tr("server.sts.unverifiable", java.util.Map.of("list", String.valueOf(String.join("; ", blindOnes))));
        else if (!propagating.isEmpty())
            cnameDetail = I18n.tr("server.sts.propagating", java.util.Map.of("list", String.valueOf(String.join(", ", propagating))));
        else if (!proxied.isEmpty())
            cnameDetail = I18n.tr("server.sts.allPresentProxy");
        else cnameDetail = I18n.tr("server.sts.allPresentOk");
        steps.add(step("cname", I18n.tr("server.sts.stepCname"), cnameDetail,
                !cnameTroubles.isEmpty() ? "todo" : (blindOnes.isEmpty() ? "done" : "uncertain"),
                blindOnes.isEmpty() ? null
                    : I18n.tr("server.sts.blindDns")));

        // 4-bis: the records that must point STRAIGHT to the server
        boolean blind = !blindOnes.isEmpty();
        steps.add(step("proxy", I18n.tr("server.sts.stepProxy"),
                !proxied.isEmpty() ? I18n.tr("server.sts.viaCf", java.util.Map.of("list", String.valueOf(String.join(", ", proxied))))
                        : (blind ? I18n.tr("server.sts.checkedVisible")
                                 : I18n.tr("server.sts.noneViaCf")),
                !proxied.isEmpty() ? "todo" : (blind ? "uncertain" : "done"),
                proxied.isEmpty() ? null
                    : I18n.tr("server.sts.proxyWhy")
                    + (proxyFromWildcard
                        ? " " + I18n.tr("server.sts.wildcardWhy")
                        : "")));

        // 5: the certificate
        List<String> servedNames = MtaStsSetup.namesToCover();
        List<String> uncovered = new ArrayList<>();
        for (String n : servedNames) if (!MtaStsSetup.certificateCovers(n)) uncovered.add(n);
        List<String> excluded = MtaStsSetup.domainsOnOtherAccount();
        steps.add(step("certificate", I18n.tr("server.sts.stepCert"),
                uncovered.isEmpty() ? I18n.tr("server.sts.allCovered") : I18n.tr("server.sts.uncovered", java.util.Map.of("list", String.valueOf(String.join(", ", uncovered)))),
                uncovered.isEmpty() ? "done" : "todo",
                excluded.isEmpty() ? null
                    : I18n.tr("server.sts.otherAccount", java.util.Map.of("list", String.valueOf(String.join(", ", excluded))))));

        // 6-7: the test and the record
        List<TxtReview> txtReviews = new ArrayList<>();
        for (String d : MtaStsSetup.domains()) {
            boolean answers = MtaSts.publicTest(d).optBoolean("ok", false);
            // The TXT is ALWAYS read, and above all when the policy does NOT answer: that is exactly
            // the combination to discover, a record already published that sends the world's
            // senders against an error. Before, there was an "else if" here and that branch was
            // never reached: on domain-d.test the panel wrote "waiting for the previous steps"
            // while the record was published, with an old id, and the policy gave 526. Blind
            // exactly to the thing this tab exists to watch over.
            txtReviews.add(new TxtReview(d, answers, MtaStsDns.readTxt(d)));
        }
        steps.addAll(testAndTxtSteps(txtReviews, expectedTxt()));

        JSONArray a = new JSONArray();
        int toDo = 0, uncertain = 0;
        for (Step p : steps) {
            a.put(p.json());
            if ("todo".equals(p.state)) toDo++;
            else if ("uncertain".equals(p.state)) uncertain++;
        }
        r.put("steps", a).put("toDo", toDo).put("uncertain", uncertain);
        // "complete" turns on the green tick and makes the button disappear, so it cannot be
        // enough that there is nothing TO DO: there must also be nothing left to VERIFY.
        // With the condition toDo==0 alone, an "uncertain" step (that is, one the panel
        // could not check) would have been enough on its own to declare "active on all domains".
        boolean complete = toDo == 0 && uncertain == 0;
        r.put("complete", complete);
        String uncertainCount = uncertain == 1 ? I18n.tr("server.sts.steps.one") : I18n.tr("server.sts.steps.other", java.util.Map.of("n", String.valueOf(uncertain)));
        r.put("note", complete
                ? I18n.tr("server.sts.complete")
                : toDo == 0
                  ? I18n.tr("server.sts.onlyUncertain", java.util.Map.of("steps", String.valueOf(uncertainCount)))
                  : (toDo == 1 ? I18n.tr("server.sts.missing.one") : I18n.tr("server.sts.missing.other", java.util.Map.of("n", String.valueOf(toDo))))
                    + (uncertain > 0 ? ", " + I18n.tr("server.sts.plusUncertain", java.util.Map.of("steps", String.valueOf(uncertainCount))) : "")
                    + ". " + I18n.tr("server.sts.buttonRuns"));
        return r;
    }

    /** What was seen of a domain for the test step and the record step. */
    static final class TxtReview {
        final String domain; final boolean answers; final MtaStsDns.TxtReading txt;
        TxtReview(String domain, boolean answers, MtaStsDns.TxtReading txt) {
            this.domain = domain; this.answers = answers; this.txt = txt;
        }
    }

    /**
     * The "test" and "txt" steps of the plan, from what was seen domain by domain. It is here
     * that the record step becomes "done", and it stands alone so that the tests can verify it
     * with constructed readings, without DNS and without the real policy: two v=STSv1 records
     * must not be able to make it "done".
     */
    static List<Step> testAndTxtSteps(List<TxtReview> reviews, String expected) {
        List<String> notAnswering = new ArrayList<>(), withoutTxt = new ArrayList<>(),
                     unmaintained = new ArrayList<>(), unknownTxt = new ArrayList<>(),
                     tooMany = new ArrayList<>();
        for (TxtReview e : reviews) {
            String d = e.domain;
            MtaStsDns.TxtReading txt = e.txt;
            if (!e.answers) {
                notAnswering.add(d);
                // Even with several records: if one is malformed, the senders that discard it
                // count only the other, and that one sends them against the policy that does
                // not answer.
                if (txt.outcome == MtaStsDns.TxtOutcome.PRESENT || txt.outcome == MtaStsDns.TxtOutcome.TOO_MANY)
                    unmaintained.add(d + " -> " + String.join("  ||  ", txt.values));
                continue;
            }
            switch (txt.outcome) {
                case NOT_ASKED -> unknownTxt.add(d + " (" + txt.reason + ")");
                case ABSENT -> withoutTxt.add(d);
                case TOO_MANY -> tooMany.add(d + " (" + txt.values.size() + " record: "
                        + String.join("  ||  ", txt.values) + ")");
                case PRESENT -> {
                    if (!expected.equals(txt.content)) withoutTxt.add(d + " " + I18n.tr("server.sts.idToUpdate"));
                }
            }
        }
        List<Step> steps = new ArrayList<>();
        steps.add(step("test", I18n.tr("server.sts.stepTest"),
                notAnswering.isEmpty()
                    ? I18n.tr("server.sts.answersAll")
                    : I18n.tr("server.sts.noAnswerFor", java.util.Map.of("list", String.valueOf(String.join(", ", notAnswering)))),
                notAnswering.isEmpty() ? "done" : "todo", null));

        String txtDetail, txtState, txtReason = null;
        if (!unmaintained.isEmpty()) {
            txtDetail = I18n.tr("server.sts.notKept", java.util.Map.of("list", String.valueOf(String.join("; ", unmaintained))));
            txtState = "todo";
            txtReason = I18n.tr("server.sts.notKeptWhy");
        } else if (!tooMany.isEmpty()) {
            txtDetail = I18n.tr("server.sts.moreThanOne", java.util.Map.of("list", String.valueOf(String.join(", ", tooMany))));
            txtState = "todo";
            txtReason = I18n.tr("server.sts.moreThanOneWhy");
        } else if (!unknownTxt.isEmpty()) {
            txtDetail = I18n.tr("server.sts.unknownFor", java.util.Map.of("list", String.join(", ", unknownTxt)));
            txtState = "uncertain";
            txtReason = I18n.tr("server.sts.notMarkedDone");
        } else if (!notAnswering.isEmpty()) {
            txtDetail = I18n.tr("server.sts.waitingPrev"); txtState = "todo";
        } else if (!withoutTxt.isEmpty()) {
            txtDetail = I18n.tr("server.sts.missingList", java.util.Map.of("list", String.valueOf(String.join(", ", withoutTxt)))); txtState = "todo";
        } else {
            txtDetail = I18n.tr("server.sts.allPublished"); txtState = "done";
        }
        steps.add(step("txt", I18n.tr("server.sts.stepTxt"), txtDetail, txtState, txtReason));
        return steps;
    }

    /**
     * The TXT record this panel would write now.
     *
     * It is not enough that the record exists: the id must match the served policy, otherwise
     * senders will not notice future changes. The records created by the old panel have a
     * fixed id (a clock reading written once only) that would never change. A plan that took
     * them as "done" would hide exactly the thing to fix.
     */
    private static String expectedTxt() {
        // It is not recomputed here: MtaSts knows it, and it is also what serves the policy.
        // Three places that compose the same string are three strings that one day diverge,
        // and it has already happened, with the clock-based id of the DNS summary.
        return MtaSts.currentTxtRecord();
    }
}
