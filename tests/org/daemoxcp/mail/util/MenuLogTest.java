package org.daemoxcp.mail.util;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.logging.ConsoleHandler;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.Logger;

/** The terminal menu's log lines (MenuLog): in the file, the warnings on the terminal too, all of them back with stop(). */
public class MenuLogTest {

    static int failures = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failures++;
    }

    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("menu-log"), folder = root.resolve("state"), file = folder.resolve("menu.log");
        PrintStream err = System.err;
        ByteArrayOutputStream terminal = new ByteArrayOutputStream();
        System.setErr(new PrintStream(terminal, true, StandardCharsets.UTF_8));
        // A console handler keeps the stream it was made with: a new one, on the stream read here.
        Logger top = Logger.getLogger("");
        for (Handler h : top.getHandlers()) top.removeHandler(h);
        top.addHandler(new ConsoleHandler());
        EnglishLogFormat.install();
        Logger log = Logger.getLogger("menu.log.test");
        try {
            log.info("before");
            check("before the menu: on the terminal", said(terminal).contains("INFO: before"));

            MenuLog.start(file);
            MenuLog.start(root.resolve("another"));
            log.info("a step done");
            log.fine("a detail");
            String shown = said(terminal);
            check("in the menu: nothing on the terminal (" + shown.strip() + ")", shown.isEmpty());
            check("  the line in the file, in the log's own form", Files.readString(file).matches("(?s)[A-Z][a-z]{2} [0-9]{2}, 20[0-9]{2} .*INFO: a step done\\R"));
            check("  a detail in neither", !Files.readString(file).contains("a detail"));
            check("  started twice: one file, one line", !Files.exists(root.resolve("another")) && Files.readString(file).split("a step done", -1).length == 2);
            check("  the file its owner's alone, its folder as the panel makes it",
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(file)).equals("rw-------")
                            && PosixFilePermissions.toString(Files.getPosixFilePermissions(folder)).equals("rwx------"));
            log.warning("something did not go");
            check("a warning: on the terminal and in the file", said(terminal).contains("WARNING: something did not go")
                    && Files.readString(file).contains("WARNING: something did not go"));

            Files.writeString(file, "x".repeat((int) MenuLog.LIMIT + 1));
            log.info("after a megabyte");
            check("past a megabyte: a new file, the one before kept as .1", Files.size(file) < 500 && Files.size(folder.resolve("menu.log.1")) == MenuLog.LIMIT + 1);

            MenuLog.stop();
            log.info("the panel runs here");
            check("the panel started in the terminal: the lines on it again", said(terminal).contains("INFO: the panel runs here")
                    && !Files.readString(file).contains("the panel runs here"));
            check("  each handler with the level it had", top.getHandlers().length == 1 && top.getHandlers()[0].getLevel() == Level.INFO);

            // A link in the file's place is never followed, and a line is never lost.
            MenuLog.start(file);
            Path other = Files.writeString(root.resolve("other"), "someone else's");
            Files.delete(file);
            Files.createSymbolicLink(file, other);
            log.info("with a link there");
            check("a link in the file's place: not followed, the line on the terminal", Files.readString(other).equals("someone else's")
                    && said(terminal).contains("INFO: with a link there"));
            log.info("and the next one");
            check("  and the next ones too", said(terminal).contains("INFO: and the next one"));
        } finally {
            MenuLog.stop();
            System.setErr(err);
        }
        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }

    /** What reached the terminal since the last time. */
    static String said(ByteArrayOutputStream terminal) {
        String s = terminal.toString(StandardCharsets.UTF_8);
        terminal.reset();
        return s;
    }
}
