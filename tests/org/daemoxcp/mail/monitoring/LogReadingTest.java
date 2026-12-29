package org.daemoxcp.mail.monitoring;

import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;

/**
 * The Logs page's reading and search (LogManager.readLog, searchLogs): what the request gives, a filter and a pattern,
 * is something to look for, never shell. Until 14/12/2026 readLog put the filter between single quotes in an sh -c
 * text, with {@code \'} for its quotes: sh does not take that as an escape inside single quotes, so the filter
 * {@code x'; touch FILE #} ran touch in the root part, for anyone allowed to see the system (GET /api/logs?filter=, the
 * page's Filter field). A filter or a pattern starting with a dash was taken by grep for an option, and the filter was
 * read as a basic expression, where the {@code |} and the parentheses of twelve of the page's thirteen ready filters
 * are plain characters: they found nothing.
 *
 * <p>The checks use only readLog and searchLogs, on a log written in a folder of the test (registered as the panel
 * registers its logs), so they run the same on the sources before the fix: there the commands written in the filter
 * leave their files behind.
 *
 * <p>On the VM (sh, tail and grep of FreeBSD):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.monitoring.LogReadingTest
 */
public class LogReadingTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static List<String> raw(List<LogManager.LogEntry> entries) {
        return entries.stream().map(e -> e.raw).collect(Collectors.toList());
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("log-reading-");
        Path log = dir.resolve("test.log");
        Files.writeString(log, String.join("\n",
                "alpha one",
                "Beta two",
                "-dash line",
                "a quote ' inside",
                "-v is not an option here",
                "dollar $HOME and `backticks`",
                "gamma three") + "\n");

        LogManager manager = new LogManager();
        Method register = LogManager.class.getDeclaredMethod("registerLogFile",
                String.class, String.class, String.class, LogManager.LogType.class);
        register.setAccessible(true);
        register.invoke(manager, "test", log.toString(), "test", LogManager.LogType.SYSTEM);

        System.out.println("== 1. Reading, with and without a filter");
        check("without a filter: the last lines, in order",
                raw(manager.readLog("test", 2, null)).equals(List.of("dollar $HOME and `backticks`", "gamma three")));
        check("a filter without minding case", raw(manager.readLog("test", 100, "beta")).equals(List.of("Beta two")));
        check("a filter starting with a dash is looked for, not taken for an option",
                raw(manager.readLog("test", 100, "-dash")).equals(List.of("-dash line")));
        check("a filter with a quote is looked for", raw(manager.readLog("test", 100, "quote ' in")).equals(List.of("a quote ' inside")));
        check("a filter with a dollar and backticks is looked for, not expanded",
                raw(manager.readLog("test", 100, "\\$HOME and `backticks`")).equals(List.of("dollar $HOME and `backticks`")));
        check("a filter is an extended expression, like the page's ready filters (postfix/anvil|max connection)",
                raw(manager.readLog("test", 100, "^(alpha|gamma) ")).equals(List.of("alpha one", "gamma three")));

        check("more found than asked: the last ones, the newest", raw(manager.readLog("test", 4, "a")).equals(raw(manager.readLog("test", 100, "a")).subList(3, 7))
                && raw(manager.readLog("test", 100, "a")).size() == 7);

        System.out.println("\n== 2. A filter is never shell");
        String[] marks = { "quote", "dollar", "backtick", "newline" };
        String[] filters = {
                "x'; touch " + dir.resolve("quote") + " #",
                "$(touch " + dir.resolve("dollar") + ")",
                "`touch " + dir.resolve("backtick") + "`",
                "x\ntouch " + dir.resolve("newline") };
        for (int i = 0; i < filters.length; i++) {
            List<String> got = raw(manager.readLog("test", 100, filters[i]));
            check("reading, " + marks[i] + ": nothing found, nothing run", got.isEmpty() && !Files.exists(dir.resolve(marks[i])));
        }

        System.out.println("\n== 3. The search");
        check("an extended expression", raw(manager.searchLogs("test", "^(alpha|gamma) ", 100, null, null))
                .equals(List.of("alpha one", "gamma three")));
        check("without minding case, as the filter does", raw(manager.searchLogs("test", "beta", 100, null, null)).equals(List.of("Beta two")));
        check("the last results only", raw(manager.searchLogs("test", "o", 2, null, null))
                .equals(List.of("-v is not an option here", "dollar $HOME and `backticks`")));
        check("a pattern starting with a dash is looked for, not taken for an option",
                raw(manager.searchLogs("test", "-v", 100, null, null)).equals(List.of("-v is not an option here")));
        for (int i = 0; i < filters.length; i++) {
            Path mark = dir.resolve("search-" + marks[i]);
            String pattern = filters[i].replace(dir.resolve(marks[i]).toString(), mark.toString());
            List<String> got = raw(manager.searchLogs("test", pattern, 100, null, null));
            check("search, " + marks[i] + ": nothing found, nothing run", got.isEmpty() && !Files.exists(mark));
        }

        System.out.println("\n== 4. How many lines");
        check("no line asked: one, not an error", raw(manager.readLog("test", 0, null)).equals(List.of("gamma three")));
        check("a negative number: one, not an error", raw(manager.readLog("test", -5, "a")).size() == 1);
        check("a huge number: the whole log, not an overflow", raw(manager.readLog("test", Integer.MAX_VALUE, "e")).size() == 7);
        check("a log the panel does not have: nothing", manager.readLog("nosuchlog", 10, null).isEmpty());

        try (var files = Files.list(dir)) {
            List<String> left = files.map(p -> p.getFileName().toString()).filter(n -> !n.equals("test.log")).toList();
            check("nothing but the log in the test's folder: " + left, left.isEmpty());
        }
        Files.deleteIfExists(log);
        try (var files = Files.list(dir)) { for (Path p : files.toList()) Files.deleteIfExists(p); }
        Files.deleteIfExists(dir);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
