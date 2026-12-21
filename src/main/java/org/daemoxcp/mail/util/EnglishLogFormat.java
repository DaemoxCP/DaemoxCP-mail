package org.daemoxcp.mail.util;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.text.MessageFormat;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.Locale;
import java.util.logging.Formatter;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * The panel's log lines in English whatever the language of the machine or of the terminal: the format panel.log has
 * always had (Java's SimpleFormatter with its default format), with the month, the level and the numbers of a
 * message's arguments in English.
 *
 * SimpleFormatter writes them in the default language. Under the service it is English (service(8) starts it with an
 * empty environment), but a console command run as root from a terminal in another language (LANG=it_IT.UTF-8, or the
 * console's language, which Main makes the default one for Lanterna's buttons) printed the month and the level of
 * each log line in that language, before an English message: measured on DaemoxCP Web's test machine, 21/12/2026,
 * with the same Java logging. Installed on the root logger's handlers by install(), first thing in every process of
 * the panel (Main.main: the root part, the web part, the console commands).
 */
public final class EnglishLogFormat extends Formatter {

    /** SimpleFormatter's default format: date and source on the first line, level and message on the second. */
    static final String FORMAT = "%1$tb %1$td, %1$tY %1$tl:%1$tM:%1$tS %1$Tp %2$s%n%4$s: %5$s%6$s%n";

    @Override
    public String format(LogRecord record) {
        ZonedDateTime when = ZonedDateTime.ofInstant(record.getInstant(), ZoneId.systemDefault());
        String source = record.getLoggerName();
        if (record.getSourceClassName() != null) {
            source = record.getSourceClassName();
            if (record.getSourceMethodName() != null) source += " " + record.getSourceMethodName();
        }
        String thrown = "";
        if (record.getThrown() != null) {
            StringWriter text = new StringWriter();
            try (PrintWriter out = new PrintWriter(text)) {
                out.println();
                record.getThrown().printStackTrace(out);
            }
            thrown = text.toString();
        }
        return String.format(Locale.US, FORMAT, when, source, record.getLoggerName(), record.getLevel().getName(),
                message(record), thrown);
    }

    /**
     * The message with its arguments, as Formatter.formatMessage puts them (only when the text has {0} to {3}), but
     * with English numbers: formatMessage uses the default language, and 1234 became "1.234" in Italian.
     */
    static String message(LogRecord record) {
        String text = record.getMessage();
        Object[] arguments = record.getParameters();
        if (text == null || arguments == null || arguments.length == 0) return text;
        if (!text.contains("{0") && !text.contains("{1") && !text.contains("{2") && !text.contains("{3")) return text;
        try {
            return new MessageFormat(text, Locale.US).format(arguments);
        } catch (IllegalArgumentException e) {
            return text;
        }
    }

    /** On every handler of the root logger: Java's console handler, which writes to the terminal, or to panel.log. */
    public static void install() {
        for (Handler handler : Logger.getLogger("").getHandlers()) handler.setFormatter(new EnglishLogFormat());
    }
}
