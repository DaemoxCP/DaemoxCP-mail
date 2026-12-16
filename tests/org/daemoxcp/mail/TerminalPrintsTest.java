package org.daemoxcp.mail;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The panel speaks through its logger (java.util.logging), never by printing: System.out, System.err and
 * printStackTrace() are left to the classes that talk to the person at the terminal (the console, the installation,
 * the start of the two parts).
 *
 * <p>The service's standard output and error go to panel.log (daemon -o), so a print does reach the log, but without
 * the time and the level of every other line, and the logger's level does not hold it back. On 16/12/2026 there were
 * 60 prints in 15 classes of the service: "Error updating MySQL password: ..." with no date, an "[EXEC] Exit code"
 * for every service command, two yellow lines with their escape codes written into the log, stack traces.
 *
 * <p>A line is read only outside the comments (a line that starts with "//" or "*" is skipped); a print in a string is
 * reported too, which is generous: no file of the panel has one.
 *
 * <p>Anywhere (it only reads files), from the repository's folder:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.TerminalPrintsTest
 */
public class TerminalPrintsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** The classes that talk to the person at the terminal: their prints are their job. */
    static final Set<String> TERMINAL = Set.of("Main.java", "ConsoleCommands.java", "ServerInstallation.java",
            "RootPartStart.java", "WebPartMain.java");
    static final String TERMINAL_FOLDER = "org/daemoxcp/mail/gui/";

    static final Pattern PRINT = Pattern.compile("System\\s*\\.\\s*(out|err)\\s*\\.\\s*(print|println|printf|format)\\s*\\(|\\.printStackTrace\\s*\\(");

    /** The lines of a source that print, each as "line: text". */
    static List<String> prints(String source) {
        List<String> out = new ArrayList<>();
        String[] lines = source.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String t = lines[i].trim();
            if (t.startsWith("//") || t.startsWith("*") || t.startsWith("/*")) continue;
            if (PRINT.matcher(t).find()) out.add((i + 1) + ": " + t);
        }
        return out;
    }

    static boolean terminal(Path p) {
        String s = p.toString().replace('\\', '/');
        return TERMINAL.contains(p.getFileName().toString()) && s.contains("org/daemoxcp/mail/" + p.getFileName())
                || s.contains(TERMINAL_FOLDER);
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. The check can fail");
        check("a logger: nothing", prints("class A {\n  void f() { LOGGER.warning(\"x\"); }\n}\n").isEmpty());
        check("System.out.println: found with its line",
                prints("class A {\n  void f() {\n    System.out.println(\"x\");\n  }\n}\n").equals(List.of("3: System.out.println(\"x\");")));
        check("System.err.print, printf and a stack trace: found", prints("class A {\nSystem.err.print(1);\n"
                + "System.out.printf(\"%s\", 1);\ne.printStackTrace();\n}\n").size() == 3);
        check("in a comment: not a print", prints("class A {\n// System.out.println(1);\n * System.err.println(2);\n}\n").isEmpty());
        check("the terminal's classes are only those", terminal(Path.of("src/main/java/org/daemoxcp/mail/Main.java"))
                && terminal(Path.of("src/main/java/org/daemoxcp/mail/gui/ModifyData.java"))
                && !terminal(Path.of("src/main/java/org/daemoxcp/mail/system/Main.java"))
                && !terminal(Path.of("src/main/java/org/daemoxcp/mail/webserver/SSLMailServer.java")));

        System.out.println("\n== 2. The panel's sources");
        Path root = Path.of("src/main/java");
        if (!Files.isDirectory(root)) {
            System.out.println("  run it from the repository's folder");
            System.exit(2);
        }
        List<String> found = new ArrayList<>();
        int read = 0;
        try (Stream<Path> files = Files.walk(root)) {
            for (Path p : files.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                read++;
                if (terminal(p)) continue;
                for (String hit : prints(Files.readString(p, StandardCharsets.UTF_8)))
                    found.add(root.relativize(p) + ":" + hit);
            }
        }
        found.forEach(f -> System.out.println("    " + f));
        check(read + " sources read, outside the terminal's classes no print (" + found.size() + ")", read > 200 && found.isEmpty());

        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
