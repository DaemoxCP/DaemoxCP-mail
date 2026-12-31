package org.daemoxcp.mail.scripts;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The shell scripts that end at the first error (set -e): a question whose "no" is an answer must not be that error.
 *
 * <p>In December 2026 two scripts ended there, without a word: Kafka's installation, when curl asked Kafka Connect a moment too
 * early ({@code CODE="$(curl ...)"}), said to have failed with everything installed; and Dovecot's configuration written
 * anew, when Dovecot refused it ({@code ERR=$(doveconf -n ...)}), before the lines that put the one of before back.
 *
 * <ol>
 * <li>the scripts with set -e are the ones known here: a new one has to be added, and is then read;</li>
 * <li>in each one, a value read from a command that can say no has "||" after it, or is a condition; and such a command is
 *     never alone on its line;</li>
 * <li>the check finds the two lines it is written against.</li>
 * </ol>
 */
public class SetETest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** What ends with an error only when the script really has to stop, or never does. */
    static final Set<String> SURE = Set.of("cut", "head", "tail", "sed", "tr", "awk", "wc", "sort", "uniq", "echo", "printf", "date", "hostname",
            "mktemp", "cat", "sysctl", "id", "sha512", "sha256", "dirname", "basename", "uname", "stat", "openssl");
    /** What answers with its exit code: alone on a line, a "no" ends the script. Not nginx -t: refused, it has to stop there. */
    static final Pattern ANSWERS = Pattern.compile("^(grep|pkg info -e|pkg query|service \\S+ (?:one)?status|nc|kldstat|curl|fetch|pgrep|test|\\[|sysrc -n|sysrc -c|cmp|diff|doveconf|postconf|drill|host) ?");
    static final Pattern VALUE = Pattern.compile("^(?:local |export )?[A-Za-z_][A-Za-z0-9_]*=\"?\\$\\((?!\\()(.*)$");

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. The scripts with set -e ==");
        TreeSet<String> found = new TreeSet<>();
        try (Stream<Path> all = Files.walk(Path.of("src/main"))) {
            for (Path p : (Iterable<Path>) all.filter(x -> x.toString().matches(".*\\.(java|sh|js|html)"))::iterator)
                if (Pattern.compile("set -e[u\\\\\\n\"]").matcher(Files.readString(p)).find() || Files.readString(p).lines().anyMatch(l -> l.strip().equals("set -e")))
                    found.add(p.getFileName().toString());
        }
        Map<String, String> scripts = scripts();
        check("the files with set -e are the ones known here " + found, found.equals(KNOWN));

        System.out.println("\n== 2. Every question with its answer ==");
        for (Map.Entry<String, String> e : scripts.entrySet()) {
            List<String> bad = unsure(e.getValue());
            for (String b : bad) System.out.println("         " + b);
            check(e.getKey() + ": " + e.getValue().lines().count() + " lines, no question that ends it by saying no", bad.isEmpty());
        }

        System.out.println("\n== 3. It finds what it looks for ==");
        check("curl's refused connection", unsure("CODE=\"$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8083/ 2>/dev/null)\"").size() == 1);
        check("Dovecot's refusal", unsure("    ERR=$(doveconf -n 2>&1 >/dev/null)").size() == 1);
        check("a grep alone", unsure("grep -q kafka /etc/hosts").size() == 1);
        check("a value over two lines", unsure("V=\"$(pkg query \\\n %v kafka)\"").size() == 1);
        check("and leaves the ones that are right", unsure("""
                CODE="$(curl -s http://127.0.0.1/ || true)"
                V="$(pkg query %v kafka 2>/dev/null)" || V=none
                N=$(pkg query %v kafka | cut -d. -f1)
                if ! grep -q x /etc/hosts; then
                pkg info -e kafka || MISSING=yes
                MB=$(( $(sysctl -n hw.physmem) / 1048576 ))
                while grep -q x y; do
                # grep -q in a comment
                W=$(mktemp -d /tmp/x.XXXXXX)
                """).isEmpty());
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    /** The lines where a command that can say no would end the script. The texts written in files (<<WORD) are not commands. */
    static List<String> unsure(String script) {
        List<String> bad = new ArrayList<>();
        String until = null;
        for (String raw : script.replace("\\\n", " ").split("\n")) {
            String line = raw.strip();
            if (until != null) { if (line.equals(until)) until = null; continue; }
            Matcher here = Pattern.compile("<<-?['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?").matcher(line);
            if (!line.startsWith("#") && here.find()) until = here.group(1);
            if (line.isEmpty() || line.startsWith("#") || line.contains("||")) continue;
            Matcher v = VALUE.matcher(line);
            if (v.find()) {
                String[] parts = v.group(1).split(" \\| ");
                String last = parts[parts.length - 1].strip().split("[\\s)]+")[0];
                if (!SURE.contains(last.substring(last.lastIndexOf('/') + 1)) && !OWN.contains(last)) bad.add(line);
            } else if (ANSWERS.matcher(line).find() && !line.contains("&&")) {
                bad.add(line);
            }
        }
        return bad;
    }

    static final TreeSet<String> KNOWN = new TreeSet<>(Set.of("DovecotConfig.java", "ConfigJobs.java", "Dovecot24Move.java"));
    static final Set<String> OWN = Set.of();

    static Map<String, String> scripts() {
        Map<String, String> out = new LinkedHashMap<>();
        // The other two run this one after their "set -e"
        out.put("DovecotConfig", DovecotConfig.fromPanelConfig().scriptFragment());
        return out;
    }
}
