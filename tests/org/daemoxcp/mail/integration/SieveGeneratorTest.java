package org.daemoxcp.mail.integration;

import org.daemoxcp.mail.database.MailDatabase.AutoResponder;
import org.daemoxcp.mail.database.MailDatabase.ForwardingRule;
import org.daemoxcp.mail.database.MailDatabase.SieveFilter;
import org.daemoxcp.mail.database.MailRules;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * The panel's Sieve rules do what they say: no keep forced at the end of the script (finding 216).
 *
 * Until 09/11/2026 SieveGenerator ended every script with "# Default action" and an explicit "keep;". The message then
 * always stayed in INBOX: a "move" filter left it in the folder AND in INBOX (measured on the VM: doveadm search gave
 * INBOX 1, Junk 1), a forward without a copy kept one, "delete" deleted nothing. The implicit keep (RFC 5228, 2.10.2)
 * already keeps the message when no rule takes it away.
 *
 *  1. The scripts the generator writes, rule by rule: no top-level keep, the action as Sieve means it (fileinto,
 *     redirect, redirect :copy, fileinto :copy, discard), a script without rules is just the require line.
 *  2. With -De2e.vm=yes, on the VM: every one of those scripts compiles with the real sievec.
 *
 *   java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.integration.SieveGeneratorTest
 */
public class SieveGeneratorTest {

    private static int failures = 0;

    /** The three things the generator reads from the database, given by hand. */
    public static final class Rules implements MailRules {
        AutoResponder autoResponder;
        final List<ForwardingRule> forwards = new ArrayList<>();
        final List<SieveFilter> filters = new ArrayList<>();

        @Override public AutoResponder getAutoResponder(int mailboxId) { return autoResponder; }
        @Override public List<ForwardingRule> getForwardingRules(int mailboxId) { return forwards; }
        @Override public List<SieveFilter> getSieveFilters(int mailboxId) { return filters; }

        public Rules filter(String token, String type, String value) {
            SieveFilter f = new SieveFilter();
            f.name = type + " " + token;
            f.enabled = true;
            f.conditions = "[{\"field\":\"subject\",\"operator\":\"contains\",\"value\":\"" + token + "\"}]";
            f.actions = "[{\"type\":\"" + type + "\",\"value\":\"" + value + "\"}]";
            filters.add(f);
            return this;
        }

        /** A filter with everything of its own, as the page's window makes it. */
        public Rules filter(String name, String field, String operator, String value, String type, String actionValue) {
            SieveFilter f = new SieveFilter();
            f.name = name;
            f.enabled = true;
            f.conditions = new org.json.JSONArray().put(new org.json.JSONObject().put("field", field).put("operator", operator).put("value", value)).toString();
            f.actions = new org.json.JSONArray().put(new org.json.JSONObject().put("type", type).put("value", actionValue)).toString();
            filters.add(f);
            return this;
        }

        public Rules forward(String destination, boolean keepCopy) {
            ForwardingRule r = new ForwardingRule();
            r.destination = destination;
            r.keepCopy = keepCopy;
            r.enabled = true;
            forwards.add(r);
            return this;
        }

        public Rules away(String subject, String body) {
            AutoResponder a = new AutoResponder();
            a.enabled = true;
            a.subject = subject;
            a.body = body;
            a.intervalHours = 24;
            autoResponder = a;
            return this;
        }
    }

    public static void main(String[] args) throws Exception {
        SieveGenerator generator = new SieveGenerator();
        List<String[]> generated = new ArrayList<>();

        System.out.println("== 1. What the generator writes ==");
        String none = generator.generateSieveScript(1, new Rules());
        generated.add(new String[]{"no rules", none});
        check("no rules: just the require line, the implicit keep does the rest", none.equals(SieveGenerator.REQUIRE));

        String move = generator.generateSieveScript(1, new Rules().filter("spam", "move", "Junk"));
        generated.add(new String[]{"move", move});
        print(move);
        check("move: fileinto :create without :copy (a missing folder is created, finding 229)", move.contains("  fileinto :create \"Junk\";\n"));
        check("the require line asks for mailbox (fileinto :create), the one of before did not",
                SieveGenerator.REQUIRE.contains("\"mailbox\"") && !SieveGenerator.REQUIRE_BEFORE_MAILBOX.contains("\"mailbox\"")
                        && SieveGenerator.REQUIRE.replace(", \"mailbox\"", "").equals(SieveGenerator.REQUIRE_BEFORE_MAILBOX));
        check("  and no keep anywhere, so the message leaves INBOX", !move.contains("keep"));

        String copy = generator.generateSieveScript(1, new Rules().filter("work", "copy", "Work"));
        generated.add(new String[]{"copy", copy});
        check("copy: fileinto :copy :create, the implicit keep stays", copy.contains("  fileinto :copy :create \"Work\";\n") && !hasTopLevelKeep(copy));

        String delete = generator.generateSieveScript(1, new Rules().filter("junk", "delete", ""));
        generated.add(new String[]{"delete", delete});
        check("delete: discard, and no keep that would undo it", delete.contains("  discard;\n") && !delete.contains("keep"));

        String forward = generator.generateSieveScript(1, new Rules().forward("bob@example.test", false));
        generated.add(new String[]{"forward without a copy", forward});
        print(forward);
        check("forward without a copy: redirect without :copy", forward.contains("redirect \"bob@example.test\";\n"));
        check("  and no keep anywhere, so no copy stays", !forward.contains("keep"));

        String forwardCopy = generator.generateSieveScript(1, new Rules().forward("bob@example.test", true));
        generated.add(new String[]{"forward with a copy", forwardCopy});
        check("forward with a copy: redirect :copy, the implicit keep stays",
                forwardCopy.contains("redirect :copy \"bob@example.test\";\n") && !hasTopLevelKeep(forwardCopy));

        String filterForward = generator.generateSieveScript(1, new Rules().filter("boss", "forward", "carol@example.test"));
        generated.add(new String[]{"filter forward", filterForward});
        check("a filter's forward: redirect without :copy, no keep",
                filterForward.contains("  redirect \"carol@example.test\";\n") && !filterForward.contains("keep"));

        String away = generator.generateSieveScript(1, new Rules().away("Away", "Back on Monday"));
        generated.add(new String[]{"autoresponder", away});
        check("autoresponder: vacation, and the message stays through the implicit keep",
                away.contains("vacation :days 1") && !hasTopLevelKeep(away));

        String all = generator.generateSieveScript(1, new Rules().away("Away", "Back").forward("bob@example.test", true)
                .filter("spam", "move", "Junk").filter("news", "mark_read", "").filter("x", "reject", "No thanks"));
        generated.add(new String[]{"everything together", all});
        check("everything together: still no top-level keep", !hasTopLevelKeep(all) && all.startsWith(SieveGenerator.REQUIRE));
        check("  the script ends with the last rule, not with the old default action",
                !all.contains("# Default action") && all.endsWith("}\n\n"));

        String size = generator.generateSieveScript(1, new Rules().filter("big", "size", "greater", "10M", "move", "Big")
                .filter("small", "size", "less", "2048", "move", "Small").filter("odd", "size", "greater", "ten", "move", "Odd"));
        generated.add(new String[]{"size", size.replace("size :over \"ten\"", "size :over 10")});
        check("size: :over and :under, a number as a number, anything else as a text sievec refuses", size.contains("if size :over 10M {")
                && size.contains("if size :under 2048 {") && size.contains("if size :over \"ten\" {"));
        String lines = generator.generateSieveScript(1, new Rules().filter("one\nkeep;", "subject", "is", "x", "move", "Junk").forward("bob@example.test\nstop;", true));
        check("a line break in a name or an address stays in its comment", lines.contains("# Filter: one keep;\n") && lines.contains("# Forwarding to bob@example.test stop;\n"));
        check("sievec's words, without the script's name and line", "invalid regular expression".equals(SieveGenerator.words(
                "rules: line 3: error: invalid regular expression\nrules: line 9: error: another\n")) && !SieveGenerator.words("").isEmpty());

        // sievec here is what the rules make it say: a rule whose text has "refused" in it.
        SieveGenerator judged = new SieveGenerator() {
            @Override public ValidationResult validateScript(String script) {
                return script.contains("refused") ? new ValidationResult(false, "rules: line 2: error: refused it is") : new ValidationResult(true, null);
            }
        };
        Rules some = new Rules().away("Away", "Back").forward("bob@example.test", true).filter("good", "move", "Junk").filter("bad", "move", "refused");
        List<String> leftOut = new ArrayList<>();
        String without = judged.acceptedScript(1, some, leftOut);
        check("a filter it refuses is left out, by name; everything else stays " + leftOut, leftOut.equals(List.of("move bad")) && !without.contains("refused")
                && without.contains("vacation") && without.contains("bob@example.test") && without.contains("\"Junk\""));
        leftOut.clear();
        without = judged.acceptedScript(1, new Rules().away("Away", "refused").forward("refused@example.test", true).filter("good", "move", "Junk"), leftOut);
        check("  the auto-reply and a forward the same " + leftOut, leftOut.equals(List.of("Away", "refused@example.test")) && !without.contains("refused") && without.contains("\"Junk\""));
        leftOut.clear();
        check("  with nothing to refuse, the script as it is", judged.acceptedScript(1, new Rules().filter("spam", "move", "Junk"), leftOut).equals(move) && leftOut.isEmpty());
        Rules off = new Rules().filter("good", "move", "Junk").filter("bad", "move", "refused");
        off.filters.get(1).enabled = false;
        check("  one that is switched off is not in it, and not named", judged.acceptedScript(1, off, leftOut).contains("\"Junk\"") && leftOut.isEmpty());

        System.out.println("\n== 2. sievec accepts every script ==");
        boolean e2e = "yes".equals(System.getProperty("e2e.vm"));
        Path sievec = Path.of("/usr/local/bin/sievec");
        if (e2e && Files.isExecutable(sievec)) {
            Path dir = Files.createTempDirectory(Path.of("/var/tmp"), "sieve-generator-test");
            try {
                int n = 0;
                for (String[] g : generated) {
                    Path f = dir.resolve("s" + (n++) + ".sieve");
                    Files.writeString(f, g[1]);
                    Process p = new ProcessBuilder(sievec.toString(), f.toString()).redirectErrorStream(true).start();
                    String out = new String(p.getInputStream().readAllBytes()).trim();
                    int code = p.waitFor();
                    check("sievec: " + g[0] + (code == 0 ? "" : " -> " + out), code == 0);
                }
                // And what it refuses is said before saving, with its own words (25/12/2026).
                String[][] wrong = {{"subject", "regex", "(", "move", "Junk"}, {"size", "greater", "ten", "move", "Junk"},
                        {"subject", "is", "x", "forward", "not an address"}, {"subject", "is", "x", "forward", ""}};
                for (String[] w : wrong) {
                    Rules r = new Rules().filter("w", w[0], w[1], w[2], w[3], w[4]).filter("good", "move", "Junk");
                    String why = generator.refusal(r.filters.get(0));
                    List<String> out = new ArrayList<>();
                    String rest = generator.acceptedScript(1, r, out);
                    System.out.println("    " + String.join(" ", w) + ": " + why);
                    check("refused, and left out of a script it then takes", why != null && !why.contains("line ") && out.equals(List.of("w"))
                            && generator.validateScript(rest).valid && rest.contains("move good"));
                }
                check("the good ones are not refused", generator.refusal(new Rules().filter("spam", "move", "Junk").filters.get(0)) == null
                        && generator.refusal(new Rules().filter("s", "size", "greater", "10M", "move", "Big").filters.get(0)) == null
                        && generator.refusal(new Rules().away("Away \"for\" a week", "Back on Monday.\nBye.").autoResponder) == null
                        && generator.refusal(new Rules().forward("bob@example.test", true).forwards.get(0)) == null);
            } finally {
                new ProcessBuilder("rm", "-rf", dir.toString()).start().waitFor();
            }
        } else {
            System.out.println("  (skipped: needs sievec, turned on with -De2e.vm=yes on the VM)");
        }

        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }

    /** A keep at the top level of the script (not inside a rule's braces), as the old generator wrote it. */
    static boolean hasTopLevelKeep(String script) {
        return script.lines().anyMatch(l -> l.equals("keep;"));
    }

    static void print(String script) {
        System.out.println(script.stripTrailing().replaceAll("(?m)^", "    | "));
    }

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failures++;
    }
}
