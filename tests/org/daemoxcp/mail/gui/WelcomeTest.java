package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.input.KeyStroke;
import com.googlecode.lanterna.input.KeyType;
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

    /** Every window of the menu is one page (Page): none is built elsewhere, but the whole form's. */
    static void oneLook() throws java.io.IOException {
        try (java.util.stream.Stream<java.nio.file.Path> all = java.nio.file.Files.walk(java.nio.file.Path.of("src/main/java"))) {
            java.util.List<String> elsewhere = all.filter(f -> f.toString().endsWith(".java") && !f.endsWith("gui/Page.java") && !f.endsWith("gui/FormLayout.java")).filter(f -> {
                try {
                    String s = java.nio.file.Files.readString(f);
                    return s.contains("MessageDialogBuilder") || s.contains("new BasicWindow(") || s.contains("new TextBox(");
                } catch (java.io.IOException e) {
                    return true;
                }
            }).map(f -> f.getFileName().toString()).sorted().toList();
            check("every window of the menu is a Page" + (elsewhere.isEmpty() ? "" : ", but in " + elsewhere), elsewhere.isEmpty());
        }
    }

    /** The question with a field and the message, on a terminal that is not there, key by key. */
    static void windows() throws Exception {
        oneLook();
        var terminal = new com.googlecode.lanterna.terminal.virtual.DefaultVirtualTerminal(new com.googlecode.lanterna.TerminalSize(80, 24));
        var screen = new com.googlecode.lanterna.screen.TerminalScreen(terminal);
        screen.startScreen();
        var gui = new com.googlecode.lanterna.gui2.MultiWindowTextGUI(screen, new com.googlecode.lanterna.gui2.DefaultWindowManager(), new com.googlecode.lanterna.gui2.EmptySpace());
        KeyType enter = KeyType.Enter, tab = KeyType.Tab, esc = KeyType.Escape, back = KeyType.Backspace;
        press(terminal, "ab", enter);
        check("typed and Enter: taken", "ab".equals(MenuPages.write(gui, "T", "Write.", "")));
        press(terminal, "", enter);
        check("what it holds now, left as it is", "now".equals(MenuPages.write(gui, "T", "Write.", "now")));
        press(terminal, " x", tab, enter);
        check("Tab goes to Cancel first: nothing", MenuPages.write(gui, "T", "Write.", "now") == null);
        press(terminal, " x ", tab, tab, enter);
        check("the second button is OK: as typed, its blanks too", " x ".equals(MenuPages.write(gui, "T", "Write.", "")));
        press(terminal, "", esc);
        check("Esc: nothing", MenuPages.write(gui, "T", "Write.", "now") == null);
        press(terminal, "", back, enter);
        check("Backspace is the field's own", MenuPages.write(gui, "T", "Write.", "").isEmpty());
        // A text longer than the page: the field keeps its place, and Page down scrolls what is above it.
        String longer = java.util.stream.IntStream.range(1, 40).mapToObj(i -> "line " + i).collect(java.util.stream.Collectors.joining("\n"));
        press(terminal, "", KeyType.PageDown, KeyType.PageDown, KeyType.PageDown, KeyType.ArrowUp, enter);
        check("a long text scrolls above its field", "v".equals(MenuPages.write(gui, "T", longer, "v")));
        com.googlecode.lanterna.gui2.dialogs.MessageDialogButton ok = com.googlecode.lanterna.gui2.dialogs.MessageDialogButton.OK, no = com.googlecode.lanterna.gui2.dialogs.MessageDialogButton.Cancel;
        press(terminal, "", enter);
        check("a confirmation: Enter alone is not a yes", new Welcome("T", "Sure?", no, ok).show(gui) == no);
        whenSeen(terminal, "Sure?", KeyType.ArrowRight, enter);
        check("  the second button is", new Welcome("T", "Sure?", no, ok).show(gui) == ok);
        press(terminal, "", esc);
        check("  Esc is not", new Welcome("T", "Sure?", no, ok).show(gui) == null);
        press(terminal, "", KeyType.ArrowDown, enter);
        check("one of some answers: the second", MenuPages.pick(gui, "T", "Which?", "a", "b", "c") == 1);
        for (int tabs = 1; tabs <= 4; tabs++) {
            KeyType[] keys = new KeyType[tabs + 1];
            java.util.Arrays.fill(keys, tab);
            keys[tabs] = enter;
            press(terminal, "", keys);
            check("  Tab " + tabs + " times: the next one each time, then the first again", MenuPages.pick(gui, "T", "Which?", "a", "b", "c") == tabs % 3);
        }
        press(terminal, "", KeyType.ReverseTab, enter);
        check("  Tab backwards: the last", MenuPages.pick(gui, "T", "Which?", "a", "b", "c") == 2);
        press(terminal, "", esc);
        check("  Esc: none", MenuPages.pick(gui, "T", "Which?", "a", "b", "c") == -1);
        screen.stopScreen();
    }

    private static void press(com.googlecode.lanterna.terminal.virtual.VirtualTerminal t, String text, KeyType... keys) {
        for (char c : text.toCharArray()) t.addInput(new KeyStroke(c, false, false));
        for (KeyType k : keys) t.addInput(new KeyStroke(k));
    }

    /** The keys once the window is on the screen: the arrows go to what is beside, and before it is drawn nothing is. */
    private static void whenSeen(com.googlecode.lanterna.terminal.virtual.VirtualTerminal t, String words, KeyType... keys) {
        Thread typist = new Thread(() -> {
            for (int i = 0; i < 200 && !screen(t).contains(words); i++) java.util.concurrent.locks.LockSupport.parkNanos(25_000_000L);
            press(t, "", keys);
        });
        typist.setDaemon(true);
        typist.start();
    }

    private static String screen(com.googlecode.lanterna.terminal.virtual.VirtualTerminal t) {
        StringBuilder s = new StringBuilder();
        for (int y = 0; y < t.getTerminalSize().getRows(); y++)
            for (int x = 0; x < t.getTerminalSize().getColumns(); x++) s.append(t.getCharacter(x, y).getCharacterString());
        return s.toString();
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== The console's message window ==");
        for (String lang : new String[]{"en", "it"}) {
            String text = I18n.t(lang, "console.code.line", java.util.Map.of("name", "admin", "code", "0512 1456")) + "\n"
                    + I18n.t(lang, "console.code.useFirst", java.util.Map.of("link", I18n.t(lang, "login.consoleLink")));
            String w = Welcome.wrap(text, Welcome.WIDTH);
            check(lang + ": the emergency code's text within " + Welcome.WIDTH + " columns, its first line kept, no word lost",
                    narrow(w, Welcome.WIDTH) && w.startsWith(text.split("\n")[0] + "\n") && w.replace("\n", " ").equals(text.replace("\n", " ")));
        }
        check("a short text left as it is", Welcome.wrap("Welcome to DaemoxCP Mail", 100).equals("Welcome to DaemoxCP Mail"));
        check("its own line breaks and empty lines kept, at the end too", Welcome.wrap("a\n\nb", 100).equals("a\n\nb")
                && Welcome.wrap("a\n", 100).equals("a\n") && Welcome.wrap("a\n\n", 100).equals("a\n\n"));
        check("wrapped between words", Welcome.wrap("aaa bbb ccc", 7).equals("aaa bbb\nccc"));
        check("a word longer than the width left whole, on its own line", Welcome.wrap("x " + "y".repeat(12) + " z", 5).equals("x\n" + "y".repeat(12) + "\nz"));
        check("a list's lines keep their indentation", Welcome.wrap("Here:\n\n  one\n  two\n", 40).equals("Here:\n\n  one\n  two\n"));
        check("  where they wrap too", Welcome.wrap("  aaa bbb ccc", 9).equals("  aaa bbb\n  ccc"));
        windows();
        System.out.println("\n" + (failed == 0 ? "ALL GREEN" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
