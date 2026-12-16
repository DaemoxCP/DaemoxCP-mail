package org.daemoxcp.mail.util;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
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
 * <p>Where a script reaches the shell: {@code Shell.runShell} (its last argument), {@code Shell.runShellWith} (its
 * second), {@code "sh", "-c"} followed by the script, and every method that passes one of its own parameters, whole,
 * to one of these as the script. Those methods are found by reading the sources, not listed: {@code UpdateManager.sh},
 * {@code runLogged}, {@code SignedPlans.fetchAndRecheck}, a class's private {@code run}. Inside such a method its
 * parameter is no finding; every call of it is checked instead. Comments and texts are not code: a call written in
 * one is no call.
 *
 * <p>Part 1: the check can fail. Part 2: {@link Shell#runShellWith} gives back values that would be code in a line,
 * as they were, and runs none of them. Part 3: in every source of the panel no script has anything but literals and
 * constants made of literals.
 *
 * <p>On the VM (part 2 runs sh), from the repository's folder:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.ShellValuesTest
 */
public class ShellValuesTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** A script in a source: where its call starts, and the script's expression as written. */
    record Script(int at, String expr) {}

    /** A method that gives one of its parameters to the shell as the script: which class, which method, which one. */
    record Taker(String owner, String name, int params, boolean varargs, int index) {
        boolean fits(int arguments) {
            return varargs ? arguments >= params - 1 : arguments == params;
        }

        @Override public String toString() {
            return owner + "." + name + "(" + params + (varargs ? "+" : "") + " parameters, the script is #" + index
                    + ")";
        }
    }

    /** A method's declaration: its name, its parameters' names, and its body, from "{" to "}". */
    record Declaration(String name, List<String> params, boolean varargs, int open, int close) {}

    /** A call or a declaration: a name and "(", with the class before it when written ("Shell.", "a.b.Shell."). */
    static final Pattern NAME = Pattern.compile("(?<![\\w$.])((?:[a-z]\\w*\\.)*[A-Z]\\w*\\.)?([a-z]\\w*)\\s*\\(");

    /** "sh", "-c" followed by the script, as ProcessBuilder, Shell.run and List.of take it. */
    static final Pattern SH_C = Pattern.compile("\"(?:/bin/)?sh\",\\s*\"-c\",\\s*");

    /** Words followed by "(" that are not methods. */
    static final Set<String> KEYWORDS = Set.of("if", "for", "while", "switch", "catch", "synchronized", "return",
            "new", "try", "else", "do", "throw", "case", "assert", "yield", "super", "this");

    static final Pattern CONSTANT = Pattern.compile("static\\s+final\\s+String\\s+([A-Z][A-Z0-9_]*)\\s*=");

    /** The methods of the panel that take a script, read from the sources before part 1. */
    static List<Taker> known = List.of();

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

    /**
     * The source with the inside of its texts and the whole of its comments turned into spaces: the same length and
     * the same lines, so a place in one is the same place in the other. The quotes of a text stay.
     */
    static String blank(String s) {
        StringBuilder b = new StringBuilder(s);
        for (int i = 0; i < s.length(); i++) {
            if (s.startsWith("//", i)) {
                int e = s.indexOf('\n', i);
                if (e < 0) e = s.length();
                fill(b, i, e);
                i = e;
            } else if (s.startsWith("/*", i)) {
                int e = s.indexOf("*/", i + 2);
                e = e < 0 ? s.length() : e + 2;
                fill(b, i, e);
                i = e - 1;
            } else if (s.startsWith("\"\"\"", i)) {
                int e = s.indexOf("\"\"\"", i + 3);
                while (e > 0 && s.charAt(e - 1) == '\\') e = s.indexOf("\"\"\"", e + 3);
                if (e < 0) e = s.length();
                fill(b, i + 3, e);
                i = e + 2;
            } else if (s.charAt(i) == '"' || s.charAt(i) == '\'') {
                char q = s.charAt(i);
                int j = i + 1;
                while (j < s.length() && s.charAt(j) != q) j += s.charAt(j) == '\\' ? 2 : 1;
                fill(b, i + 1, Math.min(j, s.length()));
                i = j;
            }
        }
        return b.toString();
    }

    static void fill(StringBuilder b, int from, int to) {
        for (int k = from; k < to; k++) if (b.charAt(k) != '\n') b.setCharAt(k, ' ');
    }

    /** The ")" that closes the "(" just before i, in blanked code; -1 if none. */
    static int closing(String code, int i) {
        int depth = 0;
        for (int j = i; j < code.length(); j++) {
            char c = code.charAt(j);
            if (c == '(') depth++;
            else if (c == ')' && depth-- == 0) return j;
        }
        return -1;
    }

    /** The "}" that closes the "{" at open, in blanked code. */
    static int blockEnd(String code, int open) {
        int depth = 0;
        for (int j = open; j < code.length(); j++) {
            char c = code.charAt(j);
            if (c == '{') depth++;
            else if (c == '}' && --depth == 0) return j;
        }
        return code.length();
    }

    /** After the ")" a body or a throws: a declaration, not a call. */
    static boolean declarationAfter(String code, int close) {
        String after = code.substring(close + 1, Math.min(code.length(), close + 300)).stripLeading();
        return after.startsWith("{") || after.startsWith("throws ");
    }

    /** The arguments of a call, as [start, end] in the code, between its "(" (from) and its ")" (close). */
    static List<int[]> argumentSpans(String code, int from, int close) {
        List<int[]> out = new ArrayList<>();
        if (code.substring(from, close).isBlank()) return out;
        for (int j = from; j <= close; ) {
            int e = Math.min(end(code, j), close);
            out.add(new int[]{j, e});
            if (e >= close || code.charAt(e) != ',') break;
            j = e + 1;
        }
        return out;
    }

    /** A parameter list cut at its commas, those inside a type's brackets excepted. */
    static List<String> splitTop(String params) {
        List<String> out = new ArrayList<>();
        int depth = 0, from = 0;
        for (int j = 0; j < params.length(); j++) {
            char c = params.charAt(j);
            if (c == '<' || c == '(' || c == '[') depth++;
            else if (c == '>' || c == ')' || c == ']') depth--;
            else if (c == ',' && depth == 0) {
                out.add(params.substring(from, j));
                from = j + 1;
            }
        }
        out.add(params.substring(from));
        return out;
    }

    /** The methods declared in blanked code. */
    static List<Declaration> declarations(String code) {
        List<Declaration> out = new ArrayList<>();
        Pattern lastWord = Pattern.compile("(\\w+)\\s*$");
        for (Matcher m = NAME.matcher(code); m.find(); ) {
            if (m.group(1) != null || KEYWORDS.contains(m.group(2))) continue;
            int close = closing(code, m.end());
            if (close < 0 || !declarationAfter(code, close)) continue;
            int open = code.indexOf('{', close);
            List<String> names = new ArrayList<>();
            boolean varargs = false;
            for (String p : splitTop(code.substring(m.end(), close))) {
                String q = p.replaceAll("@[\\w.]+(?:\\([^)]*\\))?", " ").trim();
                if (q.isEmpty()) continue;
                varargs |= q.contains("...");
                Matcher w = lastWord.matcher(q);
                names.add(w.find() ? w.group(1) : "");
            }
            out.add(new Declaration(m.group(2), names, varargs, open, blockEnd(code, open)));
        }
        return out;
    }

    /** The innermost method whose body holds the place at. */
    static Declaration inside(List<Declaration> declarations, int at) {
        Declaration best = null;
        for (Declaration d : declarations)
            if (d.open() < at && at < d.close() && (best == null || d.open() > best.open())) best = d;
        return best;
    }

    /** The scripts of a source, in order. */
    static List<Script> scripts(String owner, String source, String code, List<Taker> takers) {
        List<Script> out = new ArrayList<>();
        for (Matcher m = NAME.matcher(code); m.find(); ) {
            String q = m.group(1);
            String of = q == null ? owner : q.substring(0, q.length() - 1).replaceAll(".*\\.", "");
            String name = m.group(2);
            int close = closing(code, m.end());
            if (close < 0 || declarationAfter(code, close)) continue;
            List<int[]> args = argumentSpans(code, m.end(), close);
            int at = -1;
            if (of.equals("Shell") && name.equals("runShellWith")) at = 1;
            else if (of.equals("Shell") && name.equals("runShell")) at = args.size() - 1;
            else for (Taker t : takers)
                if (t.owner().equals(of) && t.name().equals(name) && t.fits(args.size())) {
                    at = t.index();
                    break;
                }
            if (at < 0 || at >= args.size()) continue;
            out.add(new Script(m.start(), source.substring(args.get(at)[0], args.get(at)[1]).trim()));
        }
        for (Matcher m = SH_C.matcher(source); m.find(); ) {
            if (code.charAt(m.start()) != '"') continue;          // inside a comment or a text
            out.add(new Script(m.start(), source.substring(m.end(), end(code, m.end())).trim()));
        }
        out.sort(Comparator.comparingInt(Script::at));
        return out;
    }

    static String owner(String file) {
        return Path.of(file).getFileName().toString().replace(".java", "");
    }

    /**
     * The methods that take a script: those that pass a parameter of theirs, whole, where a script goes; then those
     * that pass one to these, until no new one is found.
     */
    static List<Taker> learn(Map<String, String> sources, List<Taker> seed) {
        List<Taker> takers = new ArrayList<>(seed);
        Map<String, String> codes = new HashMap<>();
        Map<String, List<Declaration>> declared = new HashMap<>();
        for (Map.Entry<String, String> e : sources.entrySet()) {
            String code = blank(e.getValue());
            codes.put(e.getKey(), code);
            declared.put(e.getKey(), declarations(code));
        }
        for (boolean grew = true; grew; ) {
            grew = false;
            for (Map.Entry<String, String> e : sources.entrySet()) {
                String owner = owner(e.getKey());
                for (Script s : scripts(owner, e.getValue(), codes.get(e.getKey()), takers)) {
                    Declaration d = inside(declared.get(e.getKey()), s.at());
                    int k = d == null ? -1 : d.params().indexOf(s.expr());
                    if (k < 0) continue;
                    Taker t = new Taker(owner, d.name(), d.params().size(), d.varargs(), k);
                    if (!takers.contains(t)) {
                        takers.add(t);
                        grew = true;
                    }
                }
            }
        }
        return takers;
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

    /** The scripts of a source that are not fixed text, each as "line: script". */
    static List<String> valued(String file, String source, Map<String, String> constants, List<Taker> takers) {
        String owner = owner(file);
        String code = blank(source);
        List<Declaration> declared = declarations(code);
        List<String> out = new ArrayList<>();
        for (Script s : scripts(owner, source, code, takers)) {
            Declaration d = inside(declared, s.at());
            if (d != null && d.params().contains(s.expr())) continue;   // passed on whole: its callers are checked
            if (!fixed(s.expr(), owner, constants, 0))
                out.add(source.substring(0, s.at()).split("\n", -1).length + ": " + s.expr().replaceAll("\\s+", " "));
        }
        return out;
    }

    /** For part 1: a piece of source, read with the panel's methods that take a script and its own. */
    static List<String> valued(String file, String source, Map<String, String> constants) {
        return valued(file, source, constants, learn(Map.of(file, source), known));
    }

    static List<String> valued(String source, Map<String, String> constants) {
        return valued("A.java", source, constants);
    }

    public static void main(String[] a) throws Exception {
        Map<String, String> all = new HashMap<>();
        Map<String, String> sources = new TreeMap<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            for (Path p : s.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                String source = Files.readString(p, StandardCharsets.UTF_8);
                sources.put(p.toString(), source);
                all.putAll(constants(owner(p.toString()), source));
            }
        }
        known = learn(sources, List.of());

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
        check("a method passing its own parameter on as the script: no finding in it, one in its call",
                valued("static int go(String what, int s) { return Shell.runShell(T, what).exitCode(); }\n"
                        + "void f() { go(\"ls \" + dir, 5); go(\"ls\", 5); }", none).size() == 1);
        check("  and a method passing it to that one: the same",
                valued("static R a(String x) { return b(x); }\nstatic R b(String y) { return Shell.runShell(T, y); }\n"
                        + "void f() { a(\"rm \" + p); a(\"true\"); }", none).size() == 1);
        check("the parameter as a piece of the script: found in the method",
                valued("static R go(String what) { return Shell.runShell(T, \"ls \" + what); }", none).size() == 1);
        check("a call with its package written out: found",
                valued("org.daemoxcp.mail.util.Shell.runShell(T, \"ls \" + dir);", none).size() == 1);
        check("a call in a comment or in a text: no call",
                valued("// Shell.runShell(T, \"ls \" + dir);\nString s = \"Shell.runShell(T, x + y)\";\n"
                        + "/* new ProcessBuilder(\"sh\", \"-c\", x) */ char c = '\"';", none).isEmpty());
        check("a method with a helper's name in another class: no call",
                valued("B.java", "void f() { run(\"ls \" + dir); }\nstatic void run(String... words) { }", none)
                        .isEmpty());
        check("  the same name in the class whose method takes a script: a call",
                valued("PackageWayBack.java", "void f() { run(\"du -sk \" + path, 600); }", none).size() == 1);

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
        System.out.println("    the methods that take a script, read from the sources:");
        for (Taker t : known) System.out.println("      " + t);
        for (String m : List.of("UpdateManager.sh", "UpdateManager.ok", "UpdateManager.runLogged",
                "UpdateManager.runLoggedWith", "PackagePlan.sh", "SignedPlans.fetchAndRecheck", "PackageWayBack.run",
                "ReinstallReturn.run", "PackageLocks.ok"))
            check("  " + m + " is one", known.stream().anyMatch(t -> (t.owner() + "." + t.name()).equals(m)));
        int calls = 0;
        Map<String, List<String>> found = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : sources.entrySet()) {
            String code = blank(e.getValue());
            calls += scripts(owner(e.getKey()), e.getValue(), code, known).size();
            List<String> v = valued(e.getKey(), e.getValue(), all, known);
            if (!v.isEmpty()) found.put(e.getKey().replace("src/main/java/org/daemoxcp/mail/", ""), v);
        }
        check("the scripts found in the sources (" + calls + ")", calls > 600);
        int left = found.values().stream().mapToInt(List::size).sum();
        found.forEach((f, v) -> v.forEach(x -> System.out.println("    " + f + ":" + x)));
        check("every script of the panel is fixed text (" + left + " not, in " + found.size() + " files)", left == 0);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
