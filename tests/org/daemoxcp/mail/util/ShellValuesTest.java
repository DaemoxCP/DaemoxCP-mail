package org.daemoxcp.mail.util;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Values out of the shell's text (SHELL-VALUES.md): a script given to {@code sh -c} is text written in the source,
 * and every value goes in as a positional parameter, read as "$1", "$2" or "$@". Until 16/12/2026, 358 calls pasted
 * a value into the script: a package's name, a path, a regular expression, a list of files. Each was checked before,
 * but the line was safe only as long as every way to reach it checked the value first; a value with a quote, a ";"
 * or a "$(" that got past one check would have been shell code, run as root.
 *
 * <p>Part 1: the check can fail. Part 2: {@link Shell#runShellWith} gives back values that would be code in a line,
 * as they were, and runs none of them. Part 3: in the files of {@link #DONE} no script has anything but literals and
 * constants made of literals; the lines left in the other files are counted.
 *
 * <p>On the VM (part 2 runs sh), from the repository's folder:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.ShellValuesTest
 */
public class ShellValuesTest {

    /** The files whose shell scripts are all fixed text: the list grows with each group of SHELL-VALUES.md. */
    static final List<String> DONE = List.of(
            "system/CompatibilityChecks.java",
            "system/PythonTransition.java", "system/RoundcubeDiagnostics.java",
            "system/Mysql84Move.java", "system/RoundcubeUpdate.java", "system/ServiceChecks.java",
            "system/PanelUsage.java", "system/PackageRemoval.java", "system/Dovecot24Move.java",
            "system/LockRecovery.java", "system/GuidedUpdate.java", "system/JavaUpdate.java",
            "system/PackageMaintenance.java",
            "system/ServerReboot.java", "system/SystemChecks.java", "system/FreebsdRelease.java",
            "system/PanelBootStart.java", "system/VersionJump.java");

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /**
     * Where a script starts: the helpers that take one as their first argument, runShell (its last), runShellWith
     * (its second), and "sh", "-c" followed by the script.
     */
    static final Pattern CALL = Pattern.compile("(?<![\\w.])(UpdateManager\\.sh|UpdateManager\\.ok|PackagePlan\\.sh"
            + "|Shell\\.runShellWith|Shell\\.runShell|runShellWith|runShell|sh|ok)\\s*\\("
            + "|\"(?:/bin/)?sh\",\\s*\"-c\",\\s*");

    /** A method's declaration, not a call: "static String sh(", "public static Result runShell(". */
    static final Pattern DECLARATION = Pattern.compile("(?:String|boolean|Result|void)\\s+$");

    static final Pattern CONSTANT = Pattern.compile("static\\s+final\\s+String\\s+([A-Z][A-Z0-9_]*)\\s*=");

    /** The end of the expression that starts at i: a "," or a closing bracket at its own depth, or a ";". */
    static int end(String s, int i) {
        int depth = 0;
        for (int j = i; j < s.length(); j++) {
            char c = s.charAt(j);
            if (s.startsWith("\"\"\"", j)) {
                int close = s.indexOf("\"\"\"", j + 3);
                while (close > 0 && s.charAt(close - 1) == '\\') close = s.indexOf("\"\"\"", close + 3);
                if (close < 0) return s.length();
                j = close + 2;
            } else if (c == '"' || c == '\'') {
                for (j++; j < s.length() && s.charAt(j) != c; j++) if (s.charAt(j) == '\\') j++;
            } else if (c == '(' || c == '[' || c == '{') {
                depth++;
            } else if (c == ')' || c == ']' || c == '}') {
                if (depth == 0) return j;
                depth--;
            } else if ((c == ',' || c == ';') && depth == 0) {
                return j;
            }
        }
        return s.length();
    }

    /** The arguments of the call whose "(" is just before i. */
    static List<String> arguments(String s, int i) {
        List<String> out = new ArrayList<>();
        for (int j = i; j < s.length(); ) {
            int e = end(s, j);
            String a = s.substring(j, e).trim();
            if (!a.isEmpty() || out.size() > 0) out.add(a);
            if (e >= s.length() || s.charAt(e) != ',') break;
            j = e + 1;
        }
        return out;
    }

    /** The text with its literals (text blocks, strings, chars) and comments taken out. */
    static String code(String expr) {
        return expr.replaceAll("(?s)\"\"\".*?(?<!\\\\)\"\"\"", " ")
                .replaceAll("\"(?:\\\\.|[^\"\\\\])*\"", " ")
                .replaceAll("'(?:\\\\.|[^'\\\\])*'", " ")
                .replaceAll("(?s)/\\*.*?\\*/", " ")
                .replaceAll("//[^\\n]*", " ");
    }

    /**
     * Whether an expression is fixed text: literals joined by "+", parentheses, and constants whose own value is
     * fixed text. {@code self} is the class the expression is in; {@code constants} maps "Class.NAME" to the
     * expression it is declared with.
     */
    static boolean fixed(String expr, String self, Map<String, String> constants, int depth) {
        if (depth > 8) return false;
        String rest = code(expr).replaceAll("[+()\\s]", " ");
        for (String token : rest.trim().split("\\s+")) {
            if (token.isEmpty()) continue;
            if (!token.matches("(?:[A-Z][A-Za-z0-9]*\\.)?[A-Z][A-Z0-9_]*")) return false;
            String key = token.contains(".") ? token : self + "." + token;
            String value = constants.get(key);
            if (value == null || !fixed(value, key.substring(0, key.indexOf('.')), constants, depth + 1)) return false;
        }
        return true;
    }

    /** The constants a source declares, as "Class.NAME" -> expression. */
    static Map<String, String> constants(String className, String source) {
        Map<String, String> out = new HashMap<>();
        for (Matcher m = CONSTANT.matcher(source); m.find(); )
            out.put(className + "." + m.group(1), source.substring(m.end(), end(source, m.end())).trim());
        return out;
    }

    /** The scripts of a source, each as "line: script". */
    static List<String> scripts(String fileName, String source) {
        List<String> out = new ArrayList<>();
        String self = fileName.replace(".java", "");
        boolean ownHelpers = fileName.equals("UpdateManager.java") || fileName.equals("PackagePlan.java");
        for (Matcher m = CALL.matcher(source); m.find(); ) {
            String name = m.group(1);
            if (name != null && DECLARATION.matcher(source.substring(Math.max(0, m.start() - 40), m.start())).find())
                continue;
            if (("sh".equals(name) || "ok".equals(name)) && !ownHelpers) continue;
            String script;
            if (name == null) {
                script = source.substring(m.end(), end(source, m.end())).trim();
            } else {
                List<String> args = arguments(source, m.end());
                if (args.isEmpty()) continue;
                int at = name.endsWith("runShellWith") ? 1 : name.endsWith("runShell") ? args.size() - 1 : 0;
                if (at >= args.size()) continue;
                script = args.get(at);
            }
            out.add(source.substring(0, m.start()).split("\n", -1).length + ": " + script.replaceAll("\\s+", " "));
        }
        return out;
    }

    /** The scripts of a source that are not fixed text. */
    static List<String> valued(String fileName, String source, Map<String, String> constants) {
        String self = fileName.replace(".java", "");
        List<String> out = new ArrayList<>();
        for (String s : scripts(fileName, source)) {
            String script = s.substring(s.indexOf(": ") + 2);
            if (!fixed(script, self, constants, 0)) out.add(s);
        }
        return out;
    }

    static List<String> valued(String source, Map<String, String> constants) {
        return valued("A.java", source, constants);
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. The check can fail");
        Map<String, String> none = Map.of();
        check("a value pasted into the script: found",
                valued("x = UpdateManager.sh(\"pkg query %v \" + pkg, 20);", none).size() == 1);
        check("the value as a parameter: not found",
                valued("x = UpdateManager.sh(\"pkg query %v \\\"$1\\\"\", 20, pkg);", none).isEmpty());
        check("literals joined by +: fixed text",
                valued("x = UpdateManager.sh(\"grep a \"\n    + \"| sort\", 20);", none).isEmpty());
        check("UpdateManager.ok: found",
                valued("if (UpdateManager.ok(\"test -f \" + root, 10)) { }", none).size() == 1);
        check("runShell: its last argument is the script",
                valued("Shell.runShell(Duration.ofSeconds(5), \"ls \" + dir);", none).size() == 1
                        && valued("Shell.runShell(Duration.ofSeconds(5 + n), \"ls\");", none).isEmpty());
        check("runShellWith: its second argument is the script",
                valued("Shell.runShellWith(T, \"ls \\\"$1\\\"\", dir);", none).isEmpty()
                        && valued("Shell.runShellWith(T, \"ls \" + dir, dir);", none).size() == 1);
        check("\"sh\", \"-c\" followed by a value: found",
                valued("Shell.run(T, \"sh\", \"-c\", \"ls \" + dir);", none).size() == 1
                        && valued("new ProcessBuilder(\"/bin/sh\", \"-c\", script);", none).size() == 1);
        check("a method's result in the script: found",
                valued("UpdateManager.sh(\"grep -lE \\\"\" + outsideComments(re) + \"\\\" f\", 20);", none)
                        .size() == 1);
        check("a text block: fixed text", valued("Shell.run(T, \"sh\", \"-c\", \"\"\"\n    ls\n    \"\"\");", none)
                .isEmpty());
        Map<String, String> consts = Map.of("A.READER", "\"for f in \\\"$1\\\"; do cat \\\"$f\\\"; done\"",
                "A.MIXED", "\"ls \" + dir", "B.DIR", "\"/usr/local/etc\"");
        check("a constant made of literals: fixed text",
                valued("UpdateManager.sh(\"(\" + READER + \") | wc -l\", 20, log);", consts).isEmpty()
                        && valued("UpdateManager.sh(\"ls \" + B.DIR, 20);", consts).isEmpty());
        check("a constant built from a value: found",
                valued("UpdateManager.sh(\"(\" + MIXED + \") | wc -l\", 20);", consts).size() == 1);
        check("a constant that is not declared as a String literal: found",
                valued("UpdateManager.sh(\"ls \" + C.DIR, 20);", consts).size() == 1);
        check("a helper's declaration is not a call; the call in it is, with its script a value",
                valued("UpdateManager.java",
                "static String sh(String cmd, int seconds) { return Shell.runShell(T, cmd).outputTrim(); }", none)
                .size() == 1);

        System.out.println("\n== 2. Shell.runShellWith: a value is never shell code");
        Path touched = Path.of("/var/tmp", "shell-values-" + ProcessHandle.current().pid());
        Files.deleteIfExists(touched);
        String[] values = {"a; touch " + touched, "$(touch " + touched + ")", "`touch " + touched + "`",
                "it's \"quoted\"", "*", "two words", "line\nbreak", "", "-n"};
        Shell.Result r = Shell.runShellWith(Duration.ofSeconds(10), "for v in \"$@\"; do printf '[%s]' \"$v\"; done",
                values);
        StringBuilder expected = new StringBuilder();
        for (String v : values) expected.append('[').append(v).append(']');
        check("every value comes back as it was", r.success() && r.output().equals(expected.toString()));
        check("  and none was run: nothing touched", !Files.exists(touched));
        check("$0 is sh, $1 the first value, $# their number",
                Shell.runShellWith(Duration.ofSeconds(10), "printf '%s|%s|%s' \"$0\" \"$1\" \"$#\"", "x y", "z")
                        .output().equals("sh|x y|2"));
        check("no values: \"$@\" is empty",
                Shell.runShellWith(Duration.ofSeconds(10), "printf '%s' \"$#\"").output().equals("0"));
        boolean refused = false;
        try {
            Shell.runShellWith(Duration.ofSeconds(10), "true", "a", null);
        } catch (NullPointerException e) {
            refused = true;
        }
        check("a null value is refused (by ProcessBuilder), not passed as \"null\"", refused);
        check("a glob after a quoted value still works",
                Shell.runShellWith(Duration.ofSeconds(10), "ls -d \"$1\"/b*", "/").output().contains("/bin"));

        System.out.println("\n== 3. The sources");
        Map<String, String> all = new HashMap<>();
        Map<String, String> sources = new HashMap<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            for (Path p : s.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                String source = Files.readString(p, StandardCharsets.UTF_8);
                sources.put(p.toString(), source);
                all.putAll(constants(p.getFileName().toString().replace(".java", ""), source));
            }
        }
        int calls = 0, left = 0;
        Map<String, Integer> byFile = new java.util.TreeMap<>();
        for (Map.Entry<String, String> e : sources.entrySet()) {
            String name = Path.of(e.getKey()).getFileName().toString();
            calls += scripts(name, e.getValue()).size();
            int n = valued(name, e.getValue(), all).size();
            left += n;
            if (n > 0) byFile.put(e.getKey().replace("src/main/java/org/daemoxcp/mail/", ""), n);
        }
        check("the scripts found in the sources (" + calls + ")", calls > 600);
        for (String f : DONE) {
            String path = "src/main/java/org/daemoxcp/mail/" + f;
            String source = sources.get(path);
            check(f + " read", source != null);
            if (source == null) continue;
            List<String> found = valued(Path.of(path).getFileName().toString(), source, all);
            for (String v : found) System.out.println("    " + f + ":" + v);
            check(f + ": every script is fixed text (" + found.size() + " not)", found.isEmpty());
        }
        System.out.println("    left in the other files: " + left + " scripts with a value, in " + byFile.size()
                + " files:");
        byFile.entrySet().stream().sorted((x, y) -> y.getValue() - x.getValue())
                .forEach(e -> System.out.println("      " + e.getValue() + " " + e.getKey()));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
