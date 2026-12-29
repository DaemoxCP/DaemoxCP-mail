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

import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The time zone chosen from the list of them all, in a terminal of 80 x 24, in both languages. The zones are all of
 * Java's here (which ones the server has is SystemTimeZone.all, tried on FreeBSD by the installation runs).
 *  1. no zone is lost: the areas together have them all, each once; the names people read, the distance from UTC;
 *  2. two Enters keep the zone the server has, wherever it is in the lists (Europe/Rome, a long name, UTC, an old name);
 *  3. another area and another city, with a letter or with the first letters; both pages whole on the screen;
 *  4. Esc in the cities goes back to the areas, Esc there gives up;
 *  5. the name written: a wrong one is said and asked again with what was typed, a right one is taken, Cancel goes back
 *     to the areas; with nothing to list only the name is asked.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.gui.ZoneListTest
 */
public class ZoneListTest {

    static final int COLUMNS = 80, ROWS = 24;
    static final List<String> ZONES = ZoneId.getAvailableZoneIds().stream().sorted().toList();
    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final class Session {
        final DefaultVirtualTerminal terminal = new DefaultVirtualTerminal(new TerminalSize(COLUMNS, ROWS));
        final List<String> proposed = new ArrayList<>();
        volatile String chosen = "(still open)";
        volatile Throwable broken;
        final Thread thread;

        Session(String lang, String current, List<String> zones, String... written) throws Exception {
            TerminalScreen screen = new TerminalScreen(terminal);
            screen.startScreen();
            Iterator<String> names = List.of(written).iterator();
            thread = new Thread(() -> {
                try {
                    I18n.setCurrent(lang);
                    chosen = ZoneList.choose(new MultiWindowTextGUI(screen, new DefaultWindowManager(), new EmptySpace()), current,
                            was -> { proposed.add(was); String n = names.next(); return n.isEmpty() ? null : n; }, zones,
                            n -> ZONES.contains(n) ? null : "no such zone: " + n);
                } catch (Throwable e) {
                    broken = e;
                }
            }, "zones");
            thread.setDaemon(true);
            thread.start();
        }

        String screen() {
            StringBuilder b = new StringBuilder();
            for (int r = 0; r < ROWS; r++) {
                for (int c = 0; c < COLUMNS; c++) b.append(terminal.getCharacter(c, r).getCharacterString());
                b.append('\n');
            }
            return b.toString();
        }

        /** Waits for these words, however they are wrapped; the screen, or null. */
        String sees(String words) throws InterruptedException {
            for (int i = 0; i < 200 && broken == null; i++) {
                String s = screen();
                if (words(s).contains(words(words))) {
                    // Drawn whole, and still there: the window of an instant is not the one waited for.
                    Thread.sleep(60);
                    s = screen();
                    if (words(s).contains(words(words))) return s;
                }
                Thread.sleep(30);
            }
            System.out.println("    not on the screen: " + words + "\n" + screen() + (broken == null ? "" : broken));
            return null;
        }

        Session keys(Object... keys) throws InterruptedException {
            for (Object k : keys) {
                terminal.addInput(k instanceof Character c ? new KeyStroke(c, false, false) : new KeyStroke((KeyType) k));
                Thread.sleep(120);
            }
            return this;
        }

        String end() throws InterruptedException {
            thread.join(5000);
            if (thread.isAlive()) System.out.println(screen());
            return broken != null ? String.valueOf(broken) : chosen;
        }
    }

    static String words(String s) {
        return s.replaceAll("[\\u2500-\\u257F\\u2190-\\u21FF\\u2580-\\u25FF]", " ").replaceAll("\\s+", " ").trim();
    }

    /** The frame of the window is whole: as many corners on top as below, none cut by the edge of the screen. */
    static boolean framed(String screen) {
        String s = screen == null ? "" : screen;
        long top = s.chars().filter(c -> c == '\u250C' || c == '\u2554').count(), bottom = s.chars().filter(c -> c == '\u2518' || c == '\u255D').count();
        return top > 0 && top == bottom;
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. No zone is lost");
        Map<String, List<String>> all = ZoneList.byArea(ZONES);
        List<String> together = all.values().stream().flatMap(List::stream).sorted().toList();
        check(ZONES.size() + " zones, each once, in " + all.size() + " groups: " + all.keySet(), together.equals(ZONES) && ZONES.size() > 400);
        Set<String> known = new TreeSet<>(ZoneList.AREAS);
        known.add(ZoneList.UTC);
        known.add(ZoneList.OTHER);
        check("no other group, and each has its text in both languages", known.containsAll(all.keySet()) && ZoneList.AREAS.stream().allMatch(a ->
                !I18n.t("en", "console.tz.area." + a).startsWith("console.") && !I18n.t("it", "console.tz.area." + a).startsWith("console.")));
        check("the names people read", ZoneList.city("Europe/Rome").equals("Rome") && ZoneList.city("America/New_York").equals("New York")
                && ZoneList.city("America/Argentina/Buenos_Aires").equals("Argentina / Buenos Aires") && ZoneList.city("Etc/GMT+5").equals("Etc/GMT+5"));
        Instant winter = Instant.parse("2026-12-26T12:00:00Z"), summer = Instant.parse("2026-07-01T12:00:00Z");
        check("the distance from UTC, of that moment", ZoneList.distance("Europe/Rome", winter).equals("UTC+01:00")
                && ZoneList.distance("Europe/Rome", summer).equals("UTC+02:00") && ZoneList.distance("America/St_Johns", winter).equals("UTC-03:30")
                && ZoneList.distance("Europe/London", winter).equals("UTC+00:00"));

        for (String lang : List.of("en", "it")) {
            String areas = I18n.t(lang, "console.tz.write"), cities = I18n.t(lang, "console.tz.chooseCity");
            System.out.println("\n== 2. " + lang + ": two Enters keep the server's zone");
            for (String z : List.of("Europe/Rome", "America/Argentina/ComodRivadavia", "Asia/Kolkata", "GB")) {
                Session s = new Session(lang, z, ZONES);
                String first = s.sees(areas);
                s.keys(KeyType.Enter);
                String second = s.sees(cities);
                s.keys(KeyType.Enter);
                String got = s.end();
                check(z + " kept; both windows whole, the zone in both", z.equals(got) && framed(first) && framed(second)
                        && first.contains(z) && second.contains(ZoneList.city(z)) && second.contains(I18n.t(lang, "console.cancel")));
            }
            Session utc = new Session(lang, "UTC", ZONES);
            utc.sees(areas);
            check("UTC: one Enter, it has no cities", "UTC".equals(utc.keys(KeyType.Enter).end()));

            System.out.println("== 3. " + lang + ": another area, another city");
            Session s = new Session(lang, "Europe/Rome", ZONES);
            s.sees(areas);
            s.keys(KeyType.Home, KeyType.ArrowDown, KeyType.Enter);
            String us = s.sees(cities);
            check("each city with its whole distance from UTC, beside the arrows too", us != null && us.lines()
                    .filter(l -> l.contains("UTC")).allMatch(l -> l.matches(".*UTC[+-]\\d\\d:\\d\\d[^0-9]+")));
            for (int i = 0; i < 12 && us != null && !words(s.screen()).contains("New York"); i++) s.keys('n');
            check("the letter N comes to New York", words(s.screen()).contains("New York"));
            // The list shows New York somewhere: on it when Enter takes it
            String got = null;
            for (int i = 0; i < 12 && got == null; i++) {
                Session t = new Session(lang, "America/Nassau", ZONES);
                t.sees(areas);
                t.keys(KeyType.Enter);
                t.sees(cities);
                for (int n = 0; n < i; n++) t.keys('n');
                String z = t.keys(KeyType.Enter).end();
                if ("America/New_York".equals(z)) got = z;
            }
            check("and Enter takes it", got != null);
            for (String[] w : new String[][]{{"tok", "Asia/Tokyo"}, {"kua", "Asia/Kuala_Lumpur"}, {"ho chi", "Asia/Ho_Chi_Minh"}}) {
                Session t = new Session(lang, "Asia/Dubai", ZONES);
                t.sees(areas);
                t.keys(KeyType.Enter);
                t.sees(cities);
                for (char c : w[0].toCharArray()) t.keys(c);
                String z = t.keys(KeyType.Enter).end();
                check("the letters \"" + w[0] + "\" come to " + w[1] + " (" + z + ")", w[1].equals(z));
            }
            s.keys(KeyType.Escape);
            check("== 4. Esc goes back to the areas", s.sees(areas) != null);
            s.keys(KeyType.Escape);
            check("   and Esc there gives up", s.end() == null);

            System.out.println("== 5. " + lang + ": the name written");
            s = new Session(lang, "Europe/Rome", ZONES, "Europa/Roma", "Europe/London");
            s.sees(areas);
            s.keys(KeyType.End, KeyType.Enter);
            check("a wrong one is said", s.sees("no such zone: Europa/Roma") != null);
            check("and asked again, what was typed in the field; the right one is taken", "Europe/London".equals(s.keys(KeyType.Enter).end())
                    && s.proposed.equals(List.of("Europe/Rome", "Europa/Roma")));
            s = new Session(lang, "Europe/Rome", ZONES, "");
            s.sees(areas);
            s.keys(KeyType.End, KeyType.Enter);
            check("Cancel there goes back to the areas", s.sees(areas) != null);
            s.keys(KeyType.Escape);
            check("   and nothing is chosen", s.end() == null);
            check("nothing to list: the name is asked at once", "UTC".equals(new Session(lang, "UTC", List.of(), "UTC").end()));
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
