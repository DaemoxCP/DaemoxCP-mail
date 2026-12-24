package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.gui2.DefaultWindowManager;
import com.googlecode.lanterna.gui2.EmptySpace;
import com.googlecode.lanterna.gui2.MultiWindowTextGUI;
import com.googlecode.lanterna.input.KeyStroke;
import com.googlecode.lanterna.input.KeyType;
import com.googlecode.lanterna.screen.TerminalScreen;
import com.googlecode.lanterna.terminal.virtual.DefaultVirtualTerminal;
import org.daemoxcp.mail.i18n.I18n;

import java.util.List;
import java.util.Map;

/**
 * The terminal menu in the smallest terminal the README asks for, 80 columns by 24 rows, in both languages: the line that
 * says the next step whole at the top, the eight entries whole and in the order the guides number them, the button to go
 * out. The last one, the check, closes the menu with its number, without a question, because it only reads; so do
 * options 2 and 3, whose forms ask before they save.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.gui.MenuTest
 */
public class MenuTest {

    static final int COLUMNS = 80, ROWS = 24;
    static final List<String> ENTRIES = List.of("1) time", "2) panel", "3) roundcube", "4) install", "5) code", "6) back", ">>> start", "7) check");
    static int failed = 0;
    static DefaultVirtualTerminal terminal;
    static volatile Throwable broken;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String screen() {
        StringBuilder b = new StringBuilder();
        for (int r = 0; r < ROWS; r++) {
            for (int c = 0; c < COLUMNS; c++) b.append(terminal.getCharacter(c, r).getCharacterString());
            b.append('\n');
        }
        return b.toString();
    }

    /** The words in one line, without the frames: a text is found however it is wrapped. */
    static String words(String s) {
        return s.replaceAll("[\\u2500-\\u257F]", " ").replaceAll("\\s+", " ").trim();
    }

    /** The menu's text of an entry: its number, then its words. */
    static String entry(String lang, String e) {
        String[] p = e.split(" ");
        return words(p[0] + " " + I18n.t(lang, "console.menu." + p[1], Map.of("product", org.daemoxcp.mail.system.Product.NAME)));
    }

    /** The menu opened with this line, read, and closed with these keys; the screen it drew, and the option chosen. */
    record Drawn(String screen, int option) {}

    static Drawn draw(String lang, String next, KeyType... keys) throws Exception {
        terminal = new DefaultVirtualTerminal(new TerminalSize(COLUMNS, ROWS));
        TerminalScreen screen = new TerminalScreen(terminal);
        screen.startScreen();
        Chooser.nextStep = () -> next;
        Chooser[] menu = new Chooser[1];
        Thread t = new Thread(() -> {
            try {
                I18n.setCurrent(lang);
                menu[0] = new Chooser();
                menu[0].run(new MultiWindowTextGUI(screen, new DefaultWindowManager(), new EmptySpace()));
            } catch (Throwable e) {
                broken = e;
            }
        }, "menu");
        t.setDaemon(true);
        t.start();
        String last = words(I18n.t(lang, "console.exit")), s = "";
        for (int i = 0; i < 200 && broken == null; i++) {
            s = screen();
            if (words(s).contains(last)) { Thread.sleep(80); s = screen(); break; }
            Thread.sleep(50);
        }
        for (KeyType k : keys) terminal.addInput(new KeyStroke(k));
        t.join(10_000);
        if (t.isAlive()) { System.out.println(screen()); broken = new IllegalStateException("the menu did not close"); }
        return new Drawn(s, menu[0] == null ? -1 : menu[0].option);
    }

    /** Only the window with this title, without the menu that shows beside it. */
    static String window(String screen, String title) {
        String[] lines = screen.split("\n");
        StringBuilder b = new StringBuilder();
        int from = -1, to = -1;
        for (String l : lines) {
            if (from < 0 && l.contains(title)) {
                from = l.lastIndexOf('\u250C', l.indexOf(title));
                to = l.indexOf('\u2510', l.indexOf(title));
                if (from < 0 || to < 0) return "";
            } else if (from >= 0) b.append(l, from, to + 1).append('\n');
        }
        return b.toString();
    }

    /** Option 4's question on the 80 x 24 screen, with this text; closed with Esc, which never starts anything. */
    static void question(String lang, String what, String text) throws Exception {
        terminal = new DefaultVirtualTerminal(new TerminalSize(COLUMNS, ROWS));
        TerminalScreen screen = new TerminalScreen(terminal);
        screen.startScreen();
        Chooser.nextStep = () -> "";
        Chooser.installQuestion = () -> text;
        Chooser[] menu = new Chooser[1];
        Thread t = new Thread(() -> {
            try {
                I18n.setCurrent(lang);
                menu[0] = new Chooser();
                menu[0].run(new MultiWindowTextGUI(screen, new DefaultWindowManager(), new EmptySpace()));
            } catch (Throwable e) {
                broken = e;
            }
        }, "menu");
        t.setDaemon(true);
        t.start();
        for (KeyType k : new KeyType[]{KeyType.Home, KeyType.ArrowDown, KeyType.ArrowDown, KeyType.ArrowDown, KeyType.Enter}) terminal.addInput(new KeyStroke(k));
        String title = words(I18n.t(lang, "console.menu.installTitle")), s = "";
        for (int i = 0; i < 200 && broken == null; i++) {
            s = screen();
            if (words(s).contains(title)) { Thread.sleep(80); s = screen(); break; }
            Thread.sleep(50);
        }
        String window = window(s, I18n.t(lang, "console.menu.installTitle"));
        boolean ok = words(window).contains(words(text)) && window.contains("OK") && window.contains("Cancel");
        check(lang + ", option 4, " + what + ": the whole question and its buttons on the screen", ok);
        if (!ok) System.out.println(s);
        for (KeyType k : new KeyType[]{KeyType.Escape, KeyType.End, KeyType.Enter}) { terminal.addInput(new KeyStroke(k)); Thread.sleep(120); }
        t.join(10_000);
        check(lang + ", option 4, " + what + ": Esc, and nothing is chosen but the entry after it", !t.isAlive() && menu[0].option == 7);
    }

    static void whole(String lang, String what, String next) throws Exception {
        Drawn d = draw(lang, next, KeyType.End, KeyType.Enter);
        String w = words(d.screen());
        boolean ok = true;
        int at = 0;
        for (String e : ENTRIES) {
            String text = entry(lang, e);
            int found = w.indexOf(text, at);
            if (found < 0) { ok = false; System.out.println("         not whole, or out of order: " + text); } else at = found + text.length();
        }
        check(lang + ", " + what + ": the eight entries, whole and in order", ok);
        check(lang + ", " + what + ": the button to go out", w.contains(words(I18n.t(lang, "console.exit"))));
        if (!next.isEmpty()) check(lang + ", " + what + ": the next step, whole and before the entries", w.contains(words(next))
                && w.indexOf(words(next)) < w.indexOf(entry(lang, ENTRIES.get(0))));
        check(lang + ", " + what + ": the check closes it with its number, without a question", d.option() == 7);
        if (failed > 0) System.out.println(d.screen());
    }

    public static void main(String[] args) throws Exception {
        for (String lang : new String[]{"en", "it"}) {
            System.out.println("== " + lang + " ==");
            whole(lang, "everything done", "");
            for (String k : new String[]{"name", "webmail", "install", "start", "boot"})
                whole(lang, "next step " + k, I18n.t(lang, "console.next." + k));
            String way = I18n.t(lang, "console.menu.installAgain.way"), no = I18n.t(lang, "console.menu.installAgain.noWay");
            String names = "  aaaaaaaa.example\n  bbbbbbbb.example\n  cccccccc.example\n  dddddddd.example\n  "
                    + I18n.t(lang, "console.menu.installAgain.more", Map.of("n", "12")) + "\n";
            question(lang, "a new server", I18n.t(lang, "console.menu.installAsk"));
            question(lang, "sixteen domains", I18n.t(lang, "console.menu.installAgain.other", Map.of("n", "16", "names", names, "way", way)));
            question(lang, "sixteen domains, no way back", I18n.t(lang, "console.menu.installAgain.other", Map.of("n", "16", "names", names, "way", no)));
            question(lang, "stopped halfway", I18n.t(lang, "console.menu.installAgain.empty", Map.of("way", way)));
            check(lang + ": the button closes it with 0", draw(lang, "", KeyType.Tab, KeyType.Enter).option() == 0);
            check(lang + ": option 2 opens at once", draw(lang, "", KeyType.Home, KeyType.ArrowDown, KeyType.Enter).option() == 2);
            check(lang + ": option 3 too, one below the last used", draw(lang, "", KeyType.ArrowDown, KeyType.Enter).option() == 3);
        }
        if (broken != null) { broken.printStackTrace(System.out); failed++; }
        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
