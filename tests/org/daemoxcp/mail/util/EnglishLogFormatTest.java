package org.daemoxcp.mail.util;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Locale;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;

/**
 * The log lines in English whatever the default language (EnglishLogFormat, 21/12/2026): on DaemoxCP Web's test
 * machine a console command run from a terminal in Italian printed the month and the level of its log lines in Italian,
 * and this panel logs the same way.
 *
 *  1. The checks can fail: with Italian as the default language Java's own SimpleFormatter writes a line that is not
 *     the English one (another month, another level), and a number argument another way.
 *  2. With Italian as the default language, EnglishLogFormat writes exactly what SimpleFormatter writes in English:
 *     INFO, WARNING and SEVERE lines, a line with an exception, a line with a number argument.
 *  3. install() puts it on every handler of the root logger, and Main.main installs it before anything else, before
 *     the web part starts.
 *
 * Usage (from the project root):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.EnglishLogFormatTest
 */
public class EnglishLogFormatTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** A line of 21/12/2026 at 12:11:17 UTC (the 21st in every time zone a server keeps), from a method of the panel's. */
    static LogRecord record(Level level, String message, Object[] arguments, Throwable thrown) {
        LogRecord r = new LogRecord(level, message);
        r.setInstant(Instant.parse("2026-12-21T12:11:17Z"));
        r.setLoggerName("org.daemoxcp.mail.security.Fail2ban");
        r.setSourceClassName("org.daemoxcp.mail.security.Fail2ban");
        r.setSourceMethodName("apply");
        r.setParameters(arguments);
        r.setThrown(thrown);
        return r;
    }

    /** What Java's SimpleFormatter writes with this default language. */
    static String simple(Locale language, LogRecord r) {
        Locale before = Locale.getDefault();
        try {
            Locale.setDefault(language);
            return new SimpleFormatter().format(r);
        } finally {
            Locale.setDefault(before);
        }
    }

    /** What EnglishLogFormat writes with this default language. */
    static String english(Locale language, LogRecord r) {
        Locale before = Locale.getDefault();
        try {
            Locale.setDefault(language);
            return new EnglishLogFormat().format(r);
        } finally {
            Locale.setDefault(before);
        }
    }

    public static void main(String[] args) throws Exception {
        Locale italian = Locale.ITALY;
        LogRecord info = record(Level.INFO, "[Fail2ban] DONE: the jail reads the panel's log", null, null);
        LogRecord number = record(Level.INFO, "[Report] {0} lines read", new Object[] { 1234 }, null);

        System.out.println("== 1. The checks can fail: Java's own format follows the default language ==");
        String italianLine = simple(italian, info);
        check("SimpleFormatter in Italian is not the English line (" + italianLine.lines().findFirst().orElse("") + ")",
                !italianLine.equals(simple(Locale.US, info)));
        String italianLevel = italianLine.lines().skip(1).findFirst().orElse("");
        check("  its level is not INFO (" + italianLevel.substring(0, Math.max(0, italianLevel.indexOf(':'))) + ")",
                !italianLevel.startsWith("INFO:"));
        check("  a number argument is not written the English way (" + simple(italian, number).lines().skip(1).findFirst().orElse("") + ")",
                !simple(italian, number).equals(simple(Locale.US, number)));

        System.out.println("== 2. EnglishLogFormat in Italian writes what Java writes in English ==");
        check("an INFO line: the same as SimpleFormatter in English", english(italian, info).equals(simple(Locale.US, info)));
        check("  its first line has the English month (" + english(italian, info).lines().findFirst().orElse("") + ")",
                english(italian, info).startsWith("Dec 21, 2026 "));
        check("  its second line starts with INFO:", english(italian, info).lines().skip(1).findFirst().orElse("").startsWith("INFO: [Fail2ban]"));
        for (Level level : new Level[] { Level.WARNING, Level.SEVERE }) {
            LogRecord r = record(level, "[Kafka] Connect does not answer", null, null);
            check("a " + level.getName() + " line: the same as in English", english(italian, r).equals(simple(Locale.US, r)));
        }
        LogRecord withException = record(Level.SEVERE, "[Backup] not done", null, new IllegalStateException("disk full"));
        check("a line with an exception: the same as in English, the stack trace included",
                english(italian, withException).equals(simple(Locale.US, withException))
                        && english(italian, withException).contains("java.lang.IllegalStateException: disk full"));
        check("a number argument: 1,234 as in English (" + english(italian, number).lines().skip(1).findFirst().orElse("") + ")",
                english(italian, number).equals(simple(Locale.US, number)) && english(italian, number).contains("1,234 lines read"));
        LogRecord noArgument = record(Level.INFO, "[Sites] {name} is a word in braces, not an argument", new Object[] { 1 }, null);
        check("a text whose braces hold no argument number stays as written",
                english(italian, noArgument).equals(simple(Locale.US, noArgument)));
        LogRecord noSource = record(Level.INFO, "[Main] started", null, null);
        noSource.setSourceClassName(null);
        check("a line without its source class names the logger, as Java does", english(italian, noSource).equals(simple(Locale.US, noSource)));

        System.out.println("== 3. Installed on the root logger, first thing in every process ==");
        EnglishLogFormat.install();
        Handler[] handlers = Logger.getLogger("").getHandlers();
        boolean all = handlers.length > 0;
        for (Handler h : handlers) all &= h.getFormatter() instanceof EnglishLogFormat;
        check("install(): every handler of the root logger (" + handlers.length + ") uses it", all);
        String main = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/Main.java"));
        int start = main.indexOf("public static void main(String[] args)");
        int install = main.indexOf("EnglishLogFormat.install();", start);
        int webPart = main.indexOf("\"--web-part\"", start);
        check("Main.main installs it before the web part starts", start > 0 && install > start && webPart > install);
        // From the method's brace to the start of the line that installs it
        String between = install > start ? main.substring(main.indexOf('{', start) + 1, main.lastIndexOf('\n', install) + 1) : "";
        check("  as its first statement (nothing but comments before it)",
                between.lines().map(String::strip).allMatch(l -> l.isEmpty() || l.startsWith("//")));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
