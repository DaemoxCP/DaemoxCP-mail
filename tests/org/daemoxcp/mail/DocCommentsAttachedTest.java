package org.daemoxcp.mail;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/**
 * Every doc comment ({@code /** ... *}{@code /}) stands above the member it describes. On 15/12/2026 63 of them in
 * src/main/java, two in the tests and one in tools stood above another doc comment: their member had been moved, to
 * another class by the class split or elsewhere in its file long before it, and the doc stayed behind, where javadoc
 * attaches it to nothing and a reader takes it for the doc of the member below. They were moved to their member or
 * merged into its doc.
 *
 * <p>A doc comment is an orphan when what follows it, past blank lines and line comments, is another doc comment, the
 * brace that closes the class, or the end of the file. Text blocks are not read: a page's script in one can hold
 * {@code /**} lines of its own.
 *
 * <p>Anywhere (it only reads files), from the repository's folder:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.DocCommentsAttachedTest
 */
public class DocCommentsAttachedTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** The first lines (counted from 1) of the orphan doc comments of a source. */
    static List<Integer> orphans(String source) {
        String[] lines = source.split("\n", -1);
        List<Integer> found = new ArrayList<>();
        boolean textBlock = false;
        for (int i = 0; i < lines.length; i++) {
            if (count(lines[i], "\"\"\"") % 2 == 1) {
                textBlock = !textBlock;
                continue;
            }
            if (textBlock || !lines[i].strip().startsWith("/**")) continue;
            int end = i;
            while (end < lines.length && !lines[end].contains("*/")) end++;
            // "/** The limit. */ static final int LIMIT = 10;": the member on the same line
            if (end < lines.length && !lines[end].substring(lines[end].indexOf("*/") + 2).isBlank()) {
                i = end;
                continue;
            }
            int next = end + 1;
            while (next < lines.length && (lines[next].isBlank() || lines[next].strip().startsWith("//"))) next++;
            if (next >= lines.length || lines[next].strip().startsWith("/**") || lines[next].strip().equals("}")) found.add(i + 1);
            i = end;
        }
        return found;
    }

    static int count(String s, String part) {
        int n = 0;
        for (int at = s.indexOf(part); at >= 0; at = s.indexOf(part, at + part.length())) n++;
        return n;
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. The check can fail");
        check("two doc comments in a row: the first is an orphan",
                orphans("class A {\n    /** gone */\n    /** kept */\n    void m() {}\n}\n").equals(List.of(2)));
        check("a line comment and blank lines in between do not hide it",
                orphans("class A {\n    /** gone */\n\n    // section\n\n    /** kept */\n    int x;\n}\n").equals(List.of(2)));
        check("a doc comment of several lines, then the class's closing brace",
                orphans("class A {\n    void m() {}\n    /**\n     * gone\n     */\n}\n").equals(List.of(3)));
        check("a doc comment at the end of the file", orphans("/** gone */\n").equals(List.of(1)));
        check("a doc comment on one line, before the closing brace", orphans("class A {\n    int x;\n    /** gone */\n}\n").equals(List.of(3)));
        check("above an annotation, a member, a class, a member on the same line: not orphans",
                orphans("/** c */\nclass A {\n    /** m */\n    @Override\n    public String toString() { return \"\"; }\n"
                        + "    /** f */ int x;\n}\n").isEmpty());
        check("a /** line inside a text block is not read",
                orphans("class A {\n    String s = \"\"\"\n        /** a script's own */\n        /** comment */\n        \"\"\";\n}\n")
                        .isEmpty());

        System.out.println("\n== 2. The sources");
        int read = 0;
        List<String> found = new ArrayList<>();
        for (String top : List.of("src/main/java", "tests", "tools")) {
            if (!Files.isDirectory(Path.of(top))) continue;
            try (Stream<Path> s = Files.walk(Path.of(top))) {
                for (Path p : s.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                    read++;
                    for (int line : orphans(Files.readString(p, StandardCharsets.UTF_8))) found.add(p + ":" + line);
                }
            }
        }
        check("the sources read (" + read + " files)", read > 500);
        for (String f : found) System.out.println("    " + f);
        check("every doc comment stands above its member (" + found.size() + " orphans)", found.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
