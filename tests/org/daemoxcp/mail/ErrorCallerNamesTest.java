package org.daemoxcp.mail;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Every name an error line of the panel carries ({@code ErrorText.detail("...", e)} and {@code ErrorText.forPage}) is
 * found in the file that writes it: the name is there to find the line's code from the log ("[ConfigJobs] request
 * failed"). On 15/12/2026 59 of them in 30 files named another class: the class split moved their code out of
 * UpdateManager, DkimManager, PeriodicReport, Fail2banManager, DnsRecordsGenerator and PackagePlan, and the text kept
 * the old name, so the log sent the reader to a file without the line.
 *
 * <p>A name is right when it is a class, record, enum or interface declared in the file, a method declared in it, or
 * {@code Type.method} with both declared in it; the name is a literal, never a variable.
 *
 * <p>Anywhere (it only reads files), from the repository's folder:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.ErrorCallerNamesTest
 */
public class ErrorCallerNamesTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final Pattern CALL = Pattern.compile("ErrorText\\.(?:detail|forPage)\\(\\s*([^,]+?)\\s*,");
    static final Pattern TYPE = Pattern.compile("\\b(?:class|record|enum|interface)\\s+([A-Z]\\w*)");
    // A declaration: modifiers, a type, the name and "(". Not a statement such as "return helper(x)" or "new A(x)".
    static final Pattern METHOD = Pattern.compile("(?m)^\\s+(?!(?:return|new|throw|else|case|yield)\\b)"
            + "(?:(?:public|private|protected|static|final|synchronized|abstract|default)\\s+)*"
            + "(?:<[^>]+>\\s+)?[\\w<>\\[\\], .?]+\\s+(\\w+)\\s*\\(");

    /** The callers of a source that are not found in it, each as "line: name". */
    static List<String> wrong(String source) {
        Set<String> types = new HashSet<>(), methods = new HashSet<>();
        for (Matcher m = TYPE.matcher(source); m.find(); ) types.add(m.group(1));
        for (Matcher m = METHOD.matcher(source); m.find(); ) methods.add(m.group(1));
        List<String> out = new ArrayList<>();
        for (Matcher m = CALL.matcher(source); m.find(); ) {
            String arg = m.group(1);
            boolean ok = false;
            if (arg.length() > 1 && arg.startsWith("\"") && arg.endsWith("\"")) {
                String name = arg.substring(1, arg.length() - 1);
                int dot = name.indexOf('.');
                ok = dot < 0 ? types.contains(name) || methods.contains(name)
                        : name.indexOf('.', dot + 1) < 0 && types.contains(name.substring(0, dot))
                          && methods.contains(name.substring(dot + 1));
            }
            if (!ok) out.add((source.substring(0, m.start()).split("\n", -1).length) + ": " + arg);
        }
        return out;
    }

    /** A class Jobs whose method run returns that expression, on line 3. */
    static String in(String expression) {
        return "class Jobs {\n    static String run(Exception e) {\n        return " + expression + ";\n    }\n}\n";
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. The check can fail");
        check("the class's own name: right", wrong(in("ErrorText.detail(\"Jobs\", e)")).isEmpty());
        check("a method of the file: right", wrong(in("ErrorText.forPage(\"run\", e)")).isEmpty());
        check("Type.method of the file: right", wrong(in("ErrorText.detail(\"Jobs.run\", e)")).isEmpty());
        check("another class's name: wrong",
                wrong(in("ErrorText.detail(\"UpdateManager\", e)")).equals(List.of("3: \"UpdateManager\"")));
        check("a method the file does not declare: wrong", wrong(in("ErrorText.detail(\"Jobs.gone\", e)")).size() == 1);
        check("a method the file only calls is not declared", wrong(in("ErrorText.detail(\"helper\", e)")
                .replace("\n}\n", "\n    static String other() { return helper(1); }\n}\n")).size() == 1);
        check("a variable in place of the name: wrong",
                wrong(in("ErrorText.forPage(name, e)")).equals(List.of("3: name")));
        check("a nested record's name: right",
                wrong("class Jobs {\n    record Step(int n) {}\n    String s = ErrorText.detail(\"Step\", null);\n}\n")
                        .isEmpty());

        System.out.println("\n== 2. The sources");
        int read = 0, calls = 0;
        List<String> found = new ArrayList<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            for (Path p : s.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                String source = Files.readString(p, StandardCharsets.UTF_8);
                read++;
                for (Matcher m = CALL.matcher(source); m.find(); ) calls++;
                for (String w : wrong(source)) found.add(p + ":" + w);
            }
        }
        check("the sources read (" + read + " files, " + calls + " error lines)", read > 250 && calls > 150);
        for (String f : found) System.out.println("    " + f);
        check("every error line names its own file's class or method (" + found.size() + " not)", found.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
