package org.daemoxcp.mail.system;

import org.daemoxcp.mail.integration.SieveGenerator;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The panel's Sieve rules compiled by the Pigeonhole installed now (finding 241). After the move to Dovecot 2.4 the
 * binaries next to the panel's rules were still 2.3's: Dovecot compiled the rules again at every message and logged two
 * errors each time, and neither the move nor the panel's start noticed. Without sievec, against a fake compiler and a
 * folder made here:
 *  1. every rule is compiled; the binary is replaced only where it differs (COMPILED), kept where it is the same
 *     (UNCHANGED); a rule that does not compile is counted with its status, never with its path;
 *  2. rules that cannot be listed: nothing compiled, the reason given;
 *  3. which files are the panel's rules: domain/name/.dovecot.sieve starting with the panel's require lines; a script
 *     written by hand, a link to a folder or to a file, a file too big, a missing root: left out.
 *  4. the three rules of the whole server are among those compiled, the two that teach Rspamd with the options sievec
 *     needs (until 26/12/2026 they waited for the panel's next start);
 *  5. after an update: compiled only when Pigeonhole is among the packages it changed, a line in the job's log, one that
 *     does not compile said; and every update that looks at Postfix's maps after pkg does this too.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveBinariesTest
 */
public class SieveBinariesTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** A compiler that answers from a table, and remembers what it was asked. */
    static final class Fake implements SieveBinaries.Compiler {
        final List<Path> scripts;
        final Map<Path, SieveCompiler.Status> answers;
        final List<Path> asked = new ArrayList<>();
        boolean unreadable = false;

        Fake(List<Path> scripts, Map<Path, SieveCompiler.Status> answers) { this.scripts = scripts; this.answers = answers; }

        @Override public List<Path> scripts() throws IOException {
            if (unreadable) throw new IOException("Permission denied");
            return scripts;
        }
        @Override public SieveCompiler.Outcome refresh(Path script) {
            asked.add(script);
            return new SieveCompiler.Outcome(answers.get(script), "");
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. Compiled where the binary differs, kept where it is the same");
        Path a = Path.of("/var/mail/sieve/example.test/alice/.dovecot.sieve");
        Path b = Path.of("/var/mail/sieve/example.test/bob/.dovecot.sieve");
        Path c = Path.of("/var/mail/sieve/example.test/carol/.dovecot.sieve");
        Fake f = new Fake(List.of(a, b, c), Map.of(a, SieveCompiler.Status.COMPILED, b, SieveCompiler.Status.UNCHANGED,
                c, SieveCompiler.Status.REFUSED));
        SieveBinaries.Result r = SieveBinaries.run(f);
        check("every rule asked, once", f.asked.equals(List.of(a, b, c)));
        check("1 compiled again, 1 already right", r.recompiled() == 1 && r.unchanged() == 1);
        check("the one that does not compile counted with its status, without its path",
                r.failed().equals(List.of("refused")) && !String.join(" ", r.failed()).contains("carol"));
        Fake same = new Fake(List.of(a, b), Map.of(a, SieveCompiler.Status.UNCHANGED, b, SieveCompiler.Status.UNCHANGED));
        r = SieveBinaries.run(same);
        check("all already right (the second start): nothing compiled, nothing failed",
                r.recompiled() == 0 && r.unchanged() == 2 && r.failed().isEmpty());

        System.out.println("\n== 2. Rules that cannot be listed");
        Fake locked = new Fake(List.of(a), Map.of(a, SieveCompiler.Status.COMPILED));
        locked.unreadable = true;
        r = SieveBinaries.run(locked);
        check("nothing compiled, the reason given", locked.asked.isEmpty() && r.recompiled() == 0
                && r.failed().size() == 1 && r.failed().get(0).contains("could not be listed"));

        System.out.println("\n== 3. Which files are the panel's rules");
        Path root = Files.createTempDirectory("sieve-binaries-test");
        Path other = Files.createTempDirectory("sieve-binaries-elsewhere");
        try {
            Path mine = write(root.resolve("example.test/alice/.dovecot.sieve"), SieveGenerator.REQUIRE + "keep;\n");
            write(root.resolve("example.test/bob/.dovecot.sieve"), "require \"fileinto\";\nkeep;\n");   // by hand
            Path elsewhere = write(other.resolve("carol/.dovecot.sieve"),
                    SieveGenerator.REQUIRE + "keep;\n");
            Files.createSymbolicLink(root.resolve("example.test/carol"), elsewhere.getParent());          // a folder link
            Files.createDirectories(root.resolve("example.test/dave"));
            Files.createSymbolicLink(root.resolve("example.test/dave/.dovecot.sieve"), mine);             // a file link
            Files.createSymbolicLink(root.resolve("linked.test"), root.resolve("example.test"));          // a domain link
            write(root.resolve("example.test/erin/.dovecot.sieve"), SieveGenerator.REQUIRE + "#".repeat(70_000) + "\n");
            List<Path> found = SieveBinaries.panelScripts(root);
            check("only the panel's own rule: " + found, found.equals(List.of(mine)));
            check("a missing root: nothing", SieveBinaries.panelScripts(root.resolve("missing")).isEmpty());
        } finally {
            deleteTree(root);
            deleteTree(other);
        }

        System.out.println("\n== 4. The rules of the whole server");
        Map<Path, List<String>> server = SieveBinaries.serverScripts();
        check("spam into Junk and the two that teach Rspamd: " + server.keySet(), server.keySet().equals(java.util.Set.of(
                SpecialFolders.SCRIPT, SpamLearning.spamScriptPath(), SpamLearning.hamScriptPath())));
        check("the two that teach Rspamd with sievec's options, the other without", server.get(SpecialFolders.SCRIPT).isEmpty()
                && server.get(SpamLearning.spamScriptPath()).equals(SpamLearning.SIEVEC_OPTIONS)
                && server.get(SpamLearning.hamScriptPath()).equals(SpamLearning.SIEVEC_OPTIONS));

        System.out.println("\n== 5. After an update");
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        List<String> log = new ArrayList<>();
        Fake after = new Fake(List.of(a, b, c), f.answers);
        SieveBinaries.afterUpdate(java.util.Set.of("dovecot-mysql", "postfix-mysql"), log::add, after);
        check("Pigeonhole not touched: nothing compiled, nothing said", after.asked.isEmpty() && log.isEmpty());
        for (String p : List.of("dovecot-pigeonhole-mysql", "dovecot24-pigeonhole-mysql", "dovecot24-pigeonhole")) {
            log.clear(); after.asked.clear();
            SieveBinaries.afterUpdate(java.util.Set.of("postfix-mysql", p), log::add, after);
            check(p + " changed: every rule compiled, how many said, and the one that does not compile",
                    after.asked.equals(List.of(a, b, c)) && log.size() == 2 && log.get(0).contains("1 compiled again, 1 already right")
                            && log.get(1).contains("1 Sieve rule file(s)") && !String.join(" ", log).contains("carol"));
        }
        check("what a plan changes: not what it removes", SignedPlans.changedNames(new org.json.JSONObject().put("changes", new org.json.JSONArray()
                .put(new org.json.JSONObject().put("type", "remove").put("name", "dovecot-pigeonhole-mysql"))
                .put(new org.json.JSONObject().put("type", "upgrade").put("name", "rspamd")))).equals(java.util.Set.of("rspamd")));
        Path src = Path.of("src/main/java/org/daemoxcp/mail/system");
        int places = 0, without = 0;
        try (var s = Files.list(src)) {
            for (Path p : s.filter(x -> x.toString().endsWith(".java") && !x.endsWith("PostfixMaps.java")).toList()) {
                String[] t = Files.readString(p).split("PostfixMaps\\.afterUpgrade\\(", -1);
                for (int i = 1; i < t.length; i++) {
                    places++;
                    if (!t[i].substring(0, Math.min(500, t[i].length())).contains("SieveBinaries.afterUpdate(")) { without++; System.out.println("    without: " + p.getFileName()); }
                }
            }
        }
        check("the " + places + " places that look at Postfix's maps after pkg do it too", places >= 3 && without == 0);

        System.out.println("\n== 6. Whoever writes Dovecot's configuration again");
        // The rule that moves spam is written with it: its compiled file would be the older one, and Dovecot wants it newer
        List<String> who = new ArrayList<>(), forget = new ArrayList<>();
        try (var s = Files.list(src)) {
            for (Path p : s.filter(x -> x.toString().endsWith(".java")).toList()) {
                String t = Files.readString(p);
                int at = t.indexOf(".scriptFragment()");
                if (at < 0) continue;
                who.add(p.getFileName().toString());
                if (t.indexOf("SieveBinaries.refreshNow()", at) < 0) forget.add(p.getFileName().toString());
            }
        }
        // How many were compiled is said together with how many could not be: these scripts stay without their filter
        List<String> says = new ArrayList<>(), silent = new ArrayList<>();
        try (var s = Files.list(src)) {
            for (Path p : s.filter(x -> x.toString().endsWith(".java")).toList()) {
                String t = Files.readString(p);
                for (int at = t.indexOf("\"server.um.dv24move.sieveBinaries\""); at >= 0; at = t.indexOf("\"server.um.dv24move.sieveBinaries\"", at + 1)) {
                    says.add(p.getFileName().toString());
                    String next = t.substring(at, Math.min(t.length(), at + 1200));
                    if (!next.contains(".failed().isEmpty()")) silent.add(p.getFileName().toString());
                }
            }
        }
        check("says the rules that did not compile too: " + says + (silent.isEmpty() ? "" : ", NOT " + silent), says.size() >= 3 && silent.isEmpty());
        check("compiles the rules after it: " + who + (forget.isEmpty() ? "" : ", NOT " + forget), who.size() >= 2 && forget.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static Path write(Path p, String text) throws IOException {
        Files.createDirectories(p.getParent());
        Files.writeString(p, text);
        return p;
    }

    static void deleteTree(Path p) throws IOException {
        if (!Files.exists(p, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return;
        if (Files.isDirectory(p, java.nio.file.LinkOption.NOFOLLOW_LINKS))
            try (var s = Files.list(p)) { for (Path q : s.toList()) deleteTree(q); }
        Files.delete(p);
    }
}
