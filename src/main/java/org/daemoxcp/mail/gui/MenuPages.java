package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.gui2.MultiWindowTextGUI;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.SetupState;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

/**
 * The pages of the terminal menu that are the same in both panels (28/12/2026): the language, a question, a wait, an
 * installation at work, an administrator to choose.
 */
public final class MenuPages {

    private MenuPages() {}

    /** The same words in every language of the panel, for a page where no language is chosen yet; at most the first four. */
    private static List<String> inEach(String key, String now) {
        List<String> all = new java.util.ArrayList<>(I18n.LANGUAGES);
        // The one of now first.
        all.remove(now);
        all.add(0, now);
        return all.stream().limit(4).map(l -> I18n.t(l, key)).toList();
    }

    /** The language of the menu, chosen from the panel's; {@code now} is the selected one. The one of now for Esc too. */
    public static String language(MultiWindowTextGUI gui, String product, String now) {
        Page p = new Page(product).on(gui).gap();
        inEach("console.language.choose", now).forEach(t -> p.text(t, Page.Look.STRONG));
        p.gap().gap();
        for (int i = 0; i < I18n.LANGUAGES.size(); i++) {
            String l = I18n.LANGUAGES.get(i);
            p.entry(i, '\0', "   " + I18n.nativeName(l), "", Page.Look.PLAIN);
            if (l.equals(now)) p.open(i);
        }
        p.gap().gap();
        inEach("console.language.anytime", now).forEach(p::text);
        int c = p.hint(String.join(" / ", inEach("console.language.keys", now))).show(gui);
        return c >= 0 && c < I18n.LANGUAGES.size() ? I18n.LANGUAGES.get(c) : now;
    }

    /** A text to read, and one button. */
    public static void say(MultiWindowTextGUI gui, String title, String text) {
        new Page(title).on(gui).gap().text(text).gap().buttons(I18n.tr("console.back")).show(gui);
    }

    /** A question whose answer is no unless the other button is chosen: Enter alone changes nothing. */
    public static boolean ask(MultiWindowTextGUI gui, String title, String text, String yes) {
        return new Page(title).on(gui).gap().text(text).gap().buttons(I18n.tr("console.no"), yes).show(gui) == Page.BUTTON + 1;
    }

    /** One of these answers, one below the other, the first selected: which, or -1 for Esc. */
    public static int pick(MultiWindowTextGUI gui, String title, String text, String... answers) {
        Page p = new Page(title).on(gui).gap().text(text).gap();
        for (int i = 0; i < answers.length; i++) p.entry(i, '\0', answers[i], "", Page.Look.PLAIN);
        return p.show(gui);
    }

    /**
     * Something to write, with what it holds now: as it was typed, or null for no. Enter in the field is OK: whoever typed
     * and pressed Enter twice, as in any form, cancelled what they had typed (20/11/2026).
     */
    public static String write(MultiWindowTextGUI gui, String title, String text, String now) {
        Page p = new Page(title).on(gui).gap().text(text).gap().field("", now, false, null).buttons(I18n.tr("console.cancel"), I18n.tr("console.ok")).enters(Page.BUTTON + 1);
        return p.show(gui) == Page.BUTTON + 1 ? p.typed(0) : null;
    }

    /** Work of some seconds, with a page that says so; {@code step} may change what it says. Esc does not cut it. */
    public static <T> T wait(MultiWindowTextGUI gui, String title, String text, Function<java.util.function.Consumer<String>, T> work) {
        AtomicReference<String> now = new AtomicReference<>(text);
        AtomicReference<T> made = new AtomicReference<>();
        AtomicReference<RuntimeException> broke = new AtomicReference<>();
        Thread t = new Thread(I18n.withCurrent(() -> {
            try {
                made.set(work.apply(now::set));
            } catch (RuntimeException e) {
                broke.set(e);
            }
        }), "menu-work");
        t.start();
        while (t.isAlive())
            new Page(title).on(gui).gap().text(text).live(gui, () -> t.isAlive() ? new Page(title).on(gui).gap().text(now.get()) : null);
        if (broke.get() != null) throw broke.get();
        return made.get();
    }

    /** What a page of an installation needs to know of it. */
    public interface Setup {
        /** A part's name, as the page that asked for it calls it. */
        String name(String part);
        /** How many minutes it usually takes; 0 for the ones of a few seconds. */
        int minutes(String part);
        /** The last line of its log. */
        String lastLine(int width);
        String log();
        /** After a failure in this part: what is already done, and from where it starts again. */
        String stays(String part);
        /** The parts that are left, started again. Null when they are, otherwise why not. */
        String again(List<String> left);
    }

    /** How a page of an installation was left: all done, back to the menu, or to the page where one chooses what to install. */
    public enum Left { DONE, MENU, CHOICES }

    /** The installation as it goes, until it ends; then what went wrong, with a button to try again. {@code choices}: with a way back to them. */
    public static Left follow(MultiWindowTextGUI gui, String title, Setup setup, boolean choices) {
        while (true) {
            if (SetupState.running()) {
                new Page(title).on(gui).live(gui, () -> SetupState.running() ? going(gui, title, setup) : null);
                // Esc: back to the menu, the installation goes on.
                if (SetupState.running()) return Left.MENU;
            }
            SetupState.Run r = SetupState.read();
            if (r == null) return Left.MENU;
            Page p = parts(new Page(title).on(gui).gap(), r, setup).gap();
            SetupState.Part bad = r.failed();
            if (bad == null) {
                p.text(I18n.tr("console.setup.done"), Page.Look.STRONG).buttons(I18n.tr("console.toMenu")).show(gui);
                return Left.DONE;
            }
            p.text(I18n.tr("console.setup.what"), Page.Look.STRONG).text(bad.why()).gap().text(I18n.tr("console.setup.todo"), Page.Look.STRONG);
            if (!bad.fix().isBlank()) p.text(bad.fix());
            p.text(setup.stays(bad.id()));
            p.gap().buttons(I18n.tr("console.retry"), I18n.tr("console.toMenu"));
            if (choices) p.buttons(I18n.tr("console.setup.choices"));
            int c = p.show(gui);
            if (c == Page.BUTTON + 2) return Left.CHOICES;
            if (c != Page.BUTTON) return Left.MENU;
            String why = wait(gui, title, I18n.tr("console.setup.starting"), say -> setup.again(r.left()));
            if (why != null) { say(gui, title, why); return Left.MENU; }
        }
    }

    private static Page going(MultiWindowTextGUI gui, String title, Setup setup) {
        SetupState.Run r = SetupState.read();
        Page p = new Page(title).on(gui).gap();
        if (r == null) return p;
        // A part that has said nothing yet: its place stays, and the lines below do not move.
        String last = setup.lastLine(Page.WIDE - 2);
        parts(p, r, setup).gap();
        if (last.isEmpty()) p.gap().gap();
        else p.text(I18n.tr("console.setup.now"), Page.Look.STRONG).line("  " + last, Page.Look.PLAIN, "", Page.Look.PLAIN);
        return p.gap().text(I18n.tr("console.setup.goesOn")).gap().text(I18n.tr("console.setup.log", Map.of("log", setup.log())));
    }

    /** The parts, one a line: done, at work since how long, failed, still to do. */
    static Page parts(Page p, SetupState.Run r, Setup setup) {
        for (SetupState.Part x : r.parts()) {
            String name = setup.name(x.id());
            switch (x.state()) {
                case DONE -> p.line("  \u2713 " + name, Page.Look.DONE, "", Page.Look.PLAIN);
                case FAILED -> p.line("  \u2717 " + name, Page.Look.BAD, "", Page.Look.PLAIN);
                case WAITING -> p.line("    " + name, Page.Look.PLAIN, "", Page.Look.PLAIN);
                case RUNNING -> {
                    long n = Math.max(0, Instant.now().getEpochSecond() - x.since()) / 60 + 1;
                    int usual = setup.minutes(x.id());
                    p.line("  \u25b8 " + name, Page.Look.STRONG, usual > 0 ? I18n.tr("console.setup.minute", Map.of("n", n, "usual", usual))
                            : n > 1 ? I18n.tr("console.setup.minuteOnly", Map.of("n", n)) : "", Page.Look.STRONG);
                }
            }
        }
        return p;
    }

    /** One of these names, or null; without a question when there is one only. */
    public static String choose(MultiWindowTextGUI gui, String title, String text, List<String> names) {
        if (names.size() == 1) return names.get(0);
        Page p = new Page(title).on(gui).gap().text(text).gap();
        for (int i = 0; i < names.size(); i++) p.entry(i, '\0', names.get(i), "", Page.Look.PLAIN);
        int c = p.gap().buttons(I18n.tr("console.back")).show(gui);
        return c >= 0 && c < names.size() ? names.get(c) : null;
    }
}
