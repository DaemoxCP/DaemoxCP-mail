package org.daemoxcp.mail.gui;

import org.daemoxcp.mail.i18n.I18n;

/**
 * The console's message window (Welcome): its text wrapped between words at Welcome.WIDTH columns, its own line breaks
 * kept, nothing lost. Found on a clean install from the README: the emergency code's instructions were cut at the
 * terminal's edge. Checked on that very text, in each language the console speaks, and on edge cases. Runs anywhere.
 */
public class WelcomeTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static boolean narrow(String s, int width) {
        for (String l : s.split("\n", -1)) if (l.length() > width && l.contains(" ")) return false;
        return true;
    }

    public static void main(String[] args) {
        System.out.println("== The console's message window ==");
        for (String lang : new String[]{"en", "it"}) {
            String text = I18n.t(lang, "console.code.line", java.util.Map.of("name", "admin", "code", "0512 1456")) + "\n"
                    + I18n.t(lang, "console.code.useFirst", java.util.Map.of("link", I18n.t(lang, "login.consoleLink")));
            String w = Welcome.wrap(text, Welcome.WIDTH);
            check(lang + ": the emergency code's text within " + Welcome.WIDTH + " columns, its first line kept, no word lost",
                    narrow(w, Welcome.WIDTH) && w.startsWith(text.split("\n")[0] + "\n") && w.replace("\n", " ").equals(text.replace("\n", " ")));
        }
        try {
            check("the window shows the wrapped text", java.nio.file.Files.readString(java.nio.file.Path.of("src/main/java/org/daemoxcp/mail/gui/Welcome.java"))
                    .contains(".setText(wrap(message, width(textGUI.getScreen().getTerminalSize().getColumns())))"));
            check("  at most " + Welcome.WIDTH + " columns, less in a narrow terminal (80: " + Welcome.width(80) + ")",
                    Welcome.width(200) == Welcome.WIDTH && Welcome.width(80) == 72 && Welcome.width(10) == 30);
        } catch (java.io.IOException e) {
            check("the window's source read (run from the project's folder): " + e, false);
        }
        // The wrap is nothing if a window is built elsewhere: until 12/12/2026 the emergency code's window (the very text
        // checked above), the time zone's refusal and the menu's confirmations were MessageDialogBuilders of their own.
        try (java.util.stream.Stream<java.nio.file.Path> all = java.nio.file.Files.walk(java.nio.file.Path.of("src/main/java"))) {
            java.util.List<String> elsewhere = all.filter(f -> f.toString().endsWith(".java") && !f.endsWith("gui/Welcome.java")).filter(f -> {
                try {
                    return java.nio.file.Files.readString(f).contains("MessageDialogBuilder");
                } catch (java.io.IOException e) {
                    return true;
                }
            }).map(f -> f.getFileName().toString()).sorted().toList();
            check("every message window of the console is Welcome's (no MessageDialogBuilder elsewhere" + (elsewhere.isEmpty() ? "" : ": " + elsewhere) + ")",
                    elsewhere.isEmpty());
            String commands = java.nio.file.Files.readString(java.nio.file.Path.of("src/main/java/org/daemoxcp/mail/ConsoleCommands.java"));
            int at = commands.indexOf("static void emergencyAccess(");
            check("  the emergency code's window among them", at > 0 && commands.indexOf("new org.daemoxcp.mail.gui.Welcome(title, text", at) > at);
        } catch (java.io.IOException e) {
            check("the console's sources read (run from the project's folder): " + e, false);
        }
        check("a short text left as it is", Welcome.wrap("Welcome to DaemoxCP Mail", 100).equals("Welcome to DaemoxCP Mail"));
        check("its own line breaks and empty lines kept, at the end too", Welcome.wrap("a\n\nb", 100).equals("a\n\nb")
                && Welcome.wrap("a\n", 100).equals("a\n") && Welcome.wrap("a\n\n", 100).equals("a\n\n"));
        check("wrapped between words", Welcome.wrap("aaa bbb ccc", 7).equals("aaa bbb\nccc"));
        check("a word longer than the width left whole, on its own line", Welcome.wrap("x " + "y".repeat(12) + " z", 5).equals("x\n" + "y".repeat(12) + "\nz"));
        check("a list's lines keep their indentation", Welcome.wrap("Here:\n\n  one\n  two\n", 40).equals("Here:\n\n  one\n  two\n"));
        check("  where they wrap too", Welcome.wrap("  aaa bbb ccc", 9).equals("  aaa bbb\n  ccc"));
        System.out.println("\n" + (failed == 0 ? "ALL GREEN" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
