package org.daemoxcp.mail.database;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The database classes write what goes wrong with the logger: in the service's log with the time, the level and the
 * class, instead of a bare line or a stack trace printed without either. Until 14/12/2026 they had 44 such prints
 * (e.printStackTrace(), System.err.println, System.out.println): a failed query in the panel's log said neither when
 * nor where. Two prints stay, on purpose: connect() and connectAsRoot() tell the person at the console that MySQL does
 * not answer, as plain text.
 *
 *  1. The check can fail: a sample with printStackTrace and one with System.err are found, a logger call is not.
 *  2. In src/main/java/org/daemoxcp/mail/database, only the two console messages print.
 *
 * Usage (from the project root):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.database.DatabaseLogsTest
 */
public class DatabaseLogsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** A print that bypasses the logger. */
    static final Pattern PRINT = Pattern.compile("\\.printStackTrace\\s*\\(|System\\s*\\.\\s*(?:out|err)\\s*\\.");

    /** The two console messages: MySQL does not answer (connect), root cannot sign in to it (connectAsRoot). */
    static boolean console(String line) {
        return line.contains("System.err.println(unavailableMessage(") || line.contains("System.err.println(\"Cannot connect as root: ");
    }

    static List<String> prints(Path file, String text) {
        List<String> found = new ArrayList<>();
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String code = lines[i].replaceAll("//.*$", "");
            if (PRINT.matcher(code).find() && !console(code)) found.add(file.getFileName() + ":" + (i + 1) + " " + lines[i].trim());
        }
        return found;
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. The check can fail ==");
        Path sample = Path.of("Sample.java");
        check("e.printStackTrace() is found", prints(sample, "        } catch (SQLException e) {\n            e.printStackTrace();\n").size() == 1);
        check("System.err.println is found", prints(sample, "    System.err.println(\"Failed: \" + e.getMessage());\n").size() == 1);
        check("System.out.println is found", prints(sample, "    System.out.println(\"Added a column\");\n").size() == 1);
        check("a logger call is not", prints(sample, "    LOGGER.log(Level.WARNING, \"getX: the query failed\", e);\n").isEmpty());
        check("the console message of connect is not", prints(sample,
                "            System.err.println(unavailableMessage(java.nio.file.Files.isExecutable(x), e.getMessage()));\n").isEmpty());

        System.out.println("\n== 2. The database classes ==");
        Path dir = Path.of("src/main/java/org/daemoxcp/mail/database");
        List<String> found = new ArrayList<>();
        int files = 0;
        try (Stream<Path> s = Files.list(dir)) {
            for (Path f : s.filter(p -> p.toString().endsWith(".java")).sorted().toList()) {
                files++;
                found.addAll(prints(f, Files.readString(f)));
            }
        }
        check("the folder was read (" + files + " classes)", files >= 10);
        check("no print outside the logger, but the two console messages" + (found.isEmpty() ? "" : ": " + found), found.isEmpty());
        String db = Files.readString(dir.resolve("MailDatabase.java"));
        check("the two console messages are still there (the exception is not stale)",
                db.contains("System.err.println(unavailableMessage(") && db.contains("System.err.println(\"Cannot connect as root: "));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
