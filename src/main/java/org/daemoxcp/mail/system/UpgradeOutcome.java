package org.daemoxcp.mail.system;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * After the real upgrade, what happened against the signed plan: every package of the plan where the plan said, and
 * every change in the inventory that the plan does not explain.
 *
 * <p>Split out of {@link PackagePlan} (CLASS-SPLIT.md, stage 4g).
 */
final class UpgradeOutcome {

    private UpgradeOutcome() {}

    /** The installed versions without the lock state: {@code name -> version}. */
    public static Map<String, String> versionsOnly(Map<String, String[]> installed) {
        Map<String, String> r = new java.util.TreeMap<>();
        if (installed != null)
            for (Map.Entry<String, String[]> e : installed.entrySet())
                if (e.getValue() != null && e.getValue().length > 0) r.put(e.getKey(), e.getValue()[0]);
        return r;
    }

    /**
     * What REALLY changed, compared with the signed plan.
     *
     * {@link #verifyOutcome} walks through the lines of the PLAN: it sees a package of the plan
     * that did not get where it should, and it cannot see a changed package that was not in
     * the plan. On 2026-10-18, on the VM, it happened: the signed plan (465385a9d669def8) had
     * ten changes and no removal; during the execution pkg found a conflict
     * (lmdb0 against lmdb on /usr/local/bin/mdb_copy), redid the computation and REMOVED
     * lmdb. The comparison checked its ten, found them all "ok" and concluded
     * "verification passed". The removal was in pkg's log and in no verdict.
     *
     * Here we look from the other direction: the inventory of the installed packages before
     * and after. Every difference the plan does not explain is a divergence. The plan's
     * signature exists to guarantee that what was shown is what gets executed, and on a mail
     * server an unexpected removal is precisely the case it must catch.
     *
     * A reinstallation leaves no trace in the inventory (same version) and so cannot
     * appear here: that case is covered by {@link #verifyOutcome}. The two checks are
     * complementary and both are needed.
     *
     * Pure function: it receives the two inventories and the plan, so it can be tested with real outputs.
     *
     * @return one entry per divergence: {@code name}, {@code happened}
     *         ("removed", "installed", "changed"), {@code from}, {@code to}, {@code why}
     */
    public static JSONArray divergences(Map<String, String> before, Map<String, String> after,
                                       JSONObject plan) {
        Map<String, String> a = before == null ? Map.of() : before;
        Map<String, String> b = after == null ? Map.of() : after;

        // The plan's lines by name. A name can appear only once: if it appeared twice the
        // plan would be ambiguous, and the first is kept because it is the one shown.
        Map<String, JSONObject> planned = new HashMap<>();
        JSONArray c = plan == null ? null : plan.optJSONArray("changes");
        for (int i = 0; c != null && i < c.length(); i++) {
            JSONObject x = c.getJSONObject(i);
            planned.putIfAbsent(x.optString("name"), x);
        }

        Set<String> names = new java.util.TreeSet<>(a.keySet());
        names.addAll(b.keySet());
        JSONArray outside = new JSONArray();
        for (String name : names) {
            String versionA = a.get(name), versionB = b.get(name);
            String happened = versionA == null ? "installed" : versionB == null ? "removed"
                            : versionA.equals(versionB) ? null : "changed";
            if (happened == null) continue;   // nothing changed for this package

            JSONObject p = planned.get(name);
            if (p == null) {
                outside.put(divergenceEntry(name, happened, versionA, versionB,
                        I18n.tr("server.plan.d.notInPlan")));
                continue;
            }
            // It was in the plan: the type and the target version must match.
            String type = p.optString("type"), expected = p.optString("to");
            boolean matches = switch (happened) {
                case "removed" -> "remove".equals(type);
                case "installed" -> "install".equals(type) && expected.equals(versionB);
                default -> ("upgrade".equals(type) || "downgrade".equals(type)) && expected.equals(versionB);
            };
            if (matches) continue;
            outside.put(divergenceEntry(name, happened, versionA, versionB,
                    I18n.tr("server.plan.d.planSaid", java.util.Map.of(
                            "kind", String.valueOf(PackagePlan.typeName(type)),
                            "expected", String.valueOf(expected.isEmpty() ? I18n.tr("server.plan.removed") : expected)))));
        }
        return outside;
    }

    private static JSONObject divergenceEntry(String name, String happened, String from, String a, String why) {
        return new JSONObject().put("name", name).put("happened", happened)
                .put("from", from == null ? "" : from).put("to", a == null ? "" : a)
                .put("why", why);
    }

    /** A divergence stated in one line, in the reader's language. */
    public static String divergenceInLine(JSONObject d) {
        String name = d.optString("name");
        String text = switch (d.optString("happened")) {
            case "removed" -> I18n.tr("server.plan.d.removed", java.util.Map.of("name", name, "version", String.valueOf(d.optString("from"))));
            case "installed" -> I18n.tr("server.plan.d.installed", java.util.Map.of("name", name, "version", String.valueOf(d.optString("to"))));
            default -> I18n.tr("server.plan.d.changed", java.util.Map.of("name", name,
                    "from", String.valueOf(d.optString("from")), "to", String.valueOf(d.optString("to"))));
        };
        return text + " — " + d.optString("why");
    }

    /**
     * After the real upgrade: is every package of the plan where the plan said?
     * One line per change, with what was expected and what is there.
     */
    public static JSONArray verifyOutcome(JSONObject plan) {
        JSONArray outcome = new JSONArray();
        JSONArray c = plan.optJSONArray("changes");
        for (int i = 0; c != null && i < c.length(); i++) {
            JSONObject x = c.getJSONObject(i);
            String name = x.optString("name");
            if (!PackagePlan.isValidName(name)) continue;
            String now = PackagePlan.sh("pkg query %v \"$1\" 2>/dev/null", 30, name);
            String expected = "remove".equals(x.optString("type")) ? "" : x.optString("to");
            outcome.put(new JSONObject().put("name", name).put("type", x.optString("type"))
                    .put("expected", expected.isEmpty() ? I18n.tr("server.plan.removed") : expected)
                    .put("found", now.isEmpty() ? I18n.tr("server.plan.notInstalled") : now)
                    .put("ok", expected.equals(now)));
        }
        return outcome;
    }
}
