package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.SGR;
import com.googlecode.lanterna.TerminalPosition;
import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.TextColor;
import com.googlecode.lanterna.graphics.ThemeDefinition;
import com.googlecode.lanterna.gui2.AbstractInteractableComponent;
import com.googlecode.lanterna.gui2.BasicWindow;
import com.googlecode.lanterna.gui2.Button;
import com.googlecode.lanterna.gui2.Direction;
import com.googlecode.lanterna.gui2.EmptySpace;
import com.googlecode.lanterna.gui2.GridLayout;
import com.googlecode.lanterna.gui2.InteractableRenderer;
import com.googlecode.lanterna.gui2.Interactable;
import com.googlecode.lanterna.gui2.Label;
import com.googlecode.lanterna.gui2.LinearLayout;
import com.googlecode.lanterna.gui2.MultiWindowTextGUI;
import com.googlecode.lanterna.gui2.Panel;
import com.googlecode.lanterna.gui2.TextBox;
import com.googlecode.lanterna.gui2.TextGUIGraphics;
import com.googlecode.lanterna.gui2.Window;
import com.googlecode.lanterna.gui2.WindowListenerAdapter;
import com.googlecode.lanterna.input.KeyStroke;
import com.googlecode.lanterna.input.KeyType;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * A page of the terminal menu (28/12/2026): lines of text, entries to choose from with their state beside them, buttons
 * below; whole in a terminal of 80 x 24, in the middle of a larger one, scrolled in a smaller one. The same class in both
 * panels.
 *
 * <p>Or something to write below the text: {@link #field}.
 *
 * <p>With the keyboard only: the arrows move, Enter opens, an entry's number or letter opens it at once, the space bar
 * ticks, Tab goes to the buttons, or to the next entry where there are none, Esc leaves; in a long list
 * ({@link #letters}) the first letters typed go to the entry. What a state is, is always written: the colour only repeats
 * it. The cursor stands on the entry one is on, for who reads the terminal with a screen reader.
 */
public final class Page {

    /** Esc, or the page closed by {@link #live}'s work. */
    public static final int NOTHING = -1;
    /** The first button; the others follow. */
    public static final int BUTTON = 1000;

    /** The page inside its frame, where the terminal has room. */
    static final int WIDE = 76, TALL = 24;

    public enum Look {
        PLAIN(null, false), STRONG(null, true), DONE(new TextColor.Indexed(22), true), NEXT(new TextColor.Indexed(18), true), BAD(new TextColor.Indexed(88), true);

        final TextColor colour;
        final boolean bold;

        Look(TextColor colour, boolean bold) {
            this.colour = colour;
            this.bold = bold;
        }
    }

    /** A line: text, or an entry ({@code id} of 0 or more) with its key, its state at the right, or its tick. */
    private static final class Row {
        final String text, right;
        final Look look, rightLook;
        final int id;
        final char key;
        Boolean ticked;

        Row(String text, Look look, String right, Look rightLook, int id, char key, Boolean ticked) {
            this.text = text;
            this.look = look;
            this.right = right;
            this.rightLook = rightLook;
            this.id = id;
            this.key = key;
            this.ticked = ticked;
        }
    }

    private final String title;
    private final List<Row> rows = new ArrayList<>();
    private final List<String> buttons = new ArrayList<>();
    private String hint = "";
    private int selected = NOTHING;
    private int width = WIDE;
    private boolean letters;
    private final List<Field> fields = new ArrayList<>();
    /** The button that empties the first field instead of closing the page, and the one that Enter in a field presses; or -1. */
    private int clears = -1, enters = -1;

    /** Something to write, with its name above it where there is one. */
    private record Field(String name, Box box) { }

    /** A field of one line, or of the lines that are left ({@code many}): there a pasted PEM keeps its own, and Enter makes one more. */
    private static final class Box extends TextBox {
        final boolean many;
        Runnable enter;

        Box(String value, boolean many) {
            super(new TerminalSize(WIDE, 1), value, many ? Style.MULTI_LINE : Style.SINGLE_LINE);
            this.many = many;
        }

        @Override
        public synchronized Interactable.Result handleKeyStroke(KeyStroke key) {
            if (many || enter == null || key.getKeyType() != KeyType.Enter) return super.handleKeyStroke(key);
            enter.run();
            return Interactable.Result.HANDLED;
        }
    }

    public Page(String title) { this.title = title; }

    /** The page for this terminal: its texts wrap at the columns there are. Before any text. */
    public Page on(MultiWindowTextGUI gui) {
        width = Math.max(20, Math.min(WIDE, gui.getScreen().getTerminalSize().getColumns() - 4));
        return this;
    }

    /**
     * Wrapped between words; one longer than the line, a web address, goes on in the next one, where it can after a "/":
     * past the frame its end would not be seen. Pure.
     */
    static String wrap(String text, int width) {
        StringBuilder out = new StringBuilder();
        for (String w : text.split("(?<=[ \n])|(?=[ \n])")) {
            while (w.length() > width) {
                int slash = w.lastIndexOf('/', width - 1);
                int cut = slash > width / 2 ? slash + 1 : width;
                out.append(w, 0, cut).append('\n');
                w = w.substring(cut);
            }
            out.append(w);
        }
        return Welcome.wrap(out.toString(), width);
    }

    /** A text, wrapped; its own line breaks and the blanks at the start of a line are kept. */
    public Page text(String text) { return text(text, Look.PLAIN); }

    public Page text(String text, Look look) {
        for (String line : wrap(text, width).split("\n", -1)) rows.add(new Row(line, look, "", Look.PLAIN, NOTHING, '\0', null));
        return this;
    }

    public Page gap() { return text(""); }

    /** A text of at most four lines: a reason that never ends does not push the entries out; the whole of it is in the log. */
    public Page few(String text, Look look) {
        String[] lines = wrap(text, width).split("\n");
        for (int i = 0; i < Math.min(4, lines.length); i++)
            text(i == 3 && lines.length > 4 ? lines[i].substring(0, Math.max(0, Math.min(lines[i].length(), width - 4))) + " ..." : lines[i], look);
        return this;
    }

    /** A line with something at its right: a step and how far it is. */
    public Page line(String text, Look look, String right, Look rightLook) {
        rows.add(new Row(text, look, right, rightLook, NOTHING, '\0', null));
        return this;
    }

    /** An entry that opens something: chosen with Enter, or with its key ('\0' for none). */
    public Page entry(int id, char key, String text, String state, Look look) {
        rows.add(new Row("  " + (key == '\0' ? "" : key + ") ") + text, Look.PLAIN, state, look, id, key, null));
        return this;
    }

    /** A thing to take or leave: the space bar changes it. */
    public Page tick(int id, String text, boolean on) {
        rows.add(new Row(text, Look.PLAIN, "", Look.PLAIN, id, '\0', on));
        return this;
    }

    public Page buttons(String... labels) {
        buttons.addAll(Arrays.asList(labels));
        return this;
    }

    /**
     * A field below the text, with what it holds now; {@code many}: of several lines. {@code allowed}: what can be typed in
     * it, null for anything. Not on a page with entries. Enter in one of one line goes on, as Tab does.
     */
    public Page field(String name, String value, boolean many, Pattern allowed) {
        Box box = new Box(value == null ? "" : value, many);
        if (allowed != null) box.setValidationPattern(allowed);
        fields.add(new Field(name, box));
        return this;
    }

    /** What is written in a field, as it was typed. */
    public String typed(int field) { return fields.get(field).box().getText(); }

    /** A button that empties the first field and stays on the page. */
    public Page clears(String label) {
        clears = buttons.size();
        return buttons(label);
    }

    /** Enter in a field presses this button ({@link #BUTTON} and more). */
    public Page enters(int button) {
        enters = button - BUTTON;
        return this;
    }

    /** The last line, below the buttons: how to move. */
    public Page hint(String text) {
        hint = text;
        return this;
    }

    /** The entry the page opens on; {@link #BUTTON}: its first button. */
    public Page open(int id) {
        selected = id;
        return this;
    }

    /** A long list: letters typed one after the other go to the entry that starts with them, one alone to the next with it. */
    public Page letters() {
        letters = true;
        return this;
    }

    public boolean ticked(int id) {
        return rows.stream().anyMatch(r -> r.id == id && Boolean.TRUE.equals(r.ticked));
    }

    /** The page until something is chosen: an entry's id, {@link #BUTTON} and more for the buttons, {@link #NOTHING} for Esc. */
    public int show(MultiWindowTextGUI gui) { return live(gui, null); }

    /**
     * The same with its lines written again every half a second: {@code again} gives the page of now, or null when there
     * is nothing more to look at, and the page closes by itself. It never runs on the window's own thread.
     */
    public int live(MultiWindowTextGUI gui, Supplier<Page> again) {
        int[] answer = {NOTHING};
        TerminalSize screen = gui.getScreen().getTerminalSize();
        String below = hint.isEmpty() ? "" : wrap(hint, width);
        int belowRows = below.isEmpty() ? 0 : 1 + below.split("\n", -1).length;
        BasicWindow window = new BasicWindow(title);
        int room = Math.max(1, Math.min(TALL, screen.getRows()) - 2 - 2 - belowRows);
        // The fields right below the text; a field of several lines takes what is left, three at least: there the text scrolls.
        int names = (int) fields.stream().filter(f -> !f.name().isEmpty()).count(), many = (int) fields.stream().filter(f -> f.box().many).count();
        int tall = many == 0 ? 0 : Math.max(3, (room - rows.size() - names - (fields.size() - many)) / many);
        int written = names + fields.size() - many + many * tall;
        int text = fields.isEmpty() ? room : Math.max(1, Math.min(rows.size(), room - written));
        Lines lines = new Lines(rows, new TerminalSize(width + 1, text), selected,
                id -> { answer[0] = id; window.close(); }, letters, buttons.isEmpty() && fields.isEmpty());
        // The margin at the right is the lines' own: the arrow that says there is more stands in it, and covers nothing.
        Panel all = new Panel(new GridLayout(1).setLeftMarginSize(1).setRightMarginSize(0).setVerticalSpacing(0));
        all.addComponent(lines);
        for (Field f : fields) {
            if (!f.name().isEmpty()) all.addComponent(new Label(f.name()));
            f.box().setPreferredSize(new TerminalSize(width, f.box().many ? tall : 1));
            f.box().enter = enters < 0 ? null : () -> { answer[0] = BUTTON + enters; window.close(); };
            all.addComponent(f.box());
        }
        all.addComponent(new EmptySpace(new TerminalSize(1, fields.isEmpty() ? 1 : Math.max(1, room - text - written + 1))));
        Panel row = new Panel(new LinearLayout(Direction.HORIZONTAL).setSpacing(3));
        Button first = null;
        for (int i = 0; i < buttons.size(); i++) {
            int n = BUTTON + i;
            Button b = i == clears ? new Button(buttons.get(i), () -> { fields.get(0).box().setText(""); fields.get(0).box().takeFocus(); })
                    : new Button(buttons.get(i), () -> { answer[0] = n; window.close(); });
            if (first == null) first = b;
            row.addComponent(b);
        }
        row.setLayoutData(GridLayout.createLayoutData(GridLayout.Alignment.CENTER, GridLayout.Alignment.CENTER));
        all.addComponent(row);
        if (belowRows > 0) {
            all.addComponent(new EmptySpace(new TerminalSize(1, 1)));
            all.addComponent(new Label(below));
        }
        window.setComponent(all);
        window.setHints(List.of(Window.Hint.CENTERED, Window.Hint.NO_POST_RENDERING));
        window.setCloseWindowWithEscape(true);
        // An entry's key works from the buttons too.
        window.addWindowListener(new WindowListenerAdapter() {
            /** A page to read, with nothing to choose in it: the keys that scroll it work with the buttons selected. */
            @Override
            public void onInput(Window w, KeyStroke key, AtomicBoolean deliver) {
                if (lines.isFocusable() || !fields.isEmpty() && (rows.size() <= text || key.getKeyType() != KeyType.PageUp && key.getKeyType() != KeyType.PageDown)) return;
                if (lines.scroll(key.getKeyType())) deliver.set(false);
            }

            @Override
            public void onUnhandledInput(Window w, KeyStroke key, AtomicBoolean handled) {
                if (key.getKeyType() == KeyType.Character && lines.open(key.getCharacter())) handled.set(true);
            }
        });
        if (!fields.isEmpty()) window.setFocusedInteractable(fields.get(0).box());
        else if ((!lines.isFocusable() || selected == BUTTON) && first != null) window.setFocusedInteractable(first);

        AtomicBoolean over = new AtomicBoolean();
        if (again != null) {
            Thread look = new Thread(org.daemoxcp.mail.i18n.I18n.withCurrent(() -> follow(gui, window, lines, again, over)), "menu-page");
            look.setDaemon(true);
            look.start();
        }
        try {
            open(gui, window);
        } finally {
            over.set(true);
        }
        return answer[0];
    }

    /**
     * A window shown until it is closed. Lanterna's own wait looks for a key a thousand times a second: a menu left open for the night
     * kept 6 % of a processor busy (measured on 29/12/2026). Fifty times a second nobody notices.
     */
    static void open(MultiWindowTextGUI gui, Window window) {
        gui.addWindow(window);
        while (window.getTextGUI() != null) {
            try {
                if (!gui.getGUIThread().processEventsAndUpdate()) Thread.sleep(20);
            } catch (java.io.EOFException e) {
                return;   // the terminal is gone
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            } catch (InterruptedException e) {
                // as Lanterna's: only the window's closing ends the wait
            }
        }
    }

    private static void follow(MultiWindowTextGUI gui, Window window, Lines lines, Supplier<Page> again, AtomicBoolean over) {
        try {
            while (!over.get()) {
                Page now = again.get();
                gui.getGUIThread().invokeLater(() -> {
                    if (over.get()) return;
                    if (now == null) window.close();
                    else lines.replace(now.rows);
                });
                if (now == null) return;
                Thread.sleep(500);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** What the page says, a line each, for the tests and for who has no terminal of windows. */
    List<String> said() {
        return rows.stream().map(r -> r.right.isEmpty() ? r.text : r.text + "  " + r.right).toList();
    }

    // ===================== The lines =====================

    /** All the lines of a page as one thing on the screen: the headings stay between the entries, and the arrows skip them. */
    private static final class Lines extends AbstractInteractableComponent<Lines> {
        private final TerminalSize size;
        private final java.util.function.IntConsumer chosen;
        /** The letters typed so far, and when the last one was; null where letters are the entries' keys. */
        private final StringBuilder typed;
        private long typedAt;
        /** Nothing else on the page takes the keys: Tab goes round the entries (until 29/12/2026 it did nothing there). */
        private final boolean alone;
        private List<Row> rows;
        /** The row one is on (an index), or -1; and the first one shown. */
        private int at = -1, top;

        Lines(List<Row> rows, TerminalSize size, int selected, java.util.function.IntConsumer chosen, boolean letters, boolean alone) {
            this.alone = alone;
            this.rows = List.copyOf(rows);
            this.size = size;
            this.chosen = chosen;
            this.typed = letters ? new StringBuilder() : null;
            for (int i = 0; i < rows.size(); i++)
                if (rows.get(i).id >= 0 && (at < 0 || rows.get(i).id == selected)) at = i;
            show();
        }

        void replace(List<Row> now) {
            rows = List.copyOf(now);
            if (at >= rows.size()) at = -1;
            show();
            invalidate();
        }

        /** Only where there is something to choose: on a page to read the buttons have the focus, and Enter is theirs. */
        @Override public boolean isFocusable() { return at >= 0; }

        /** The entry with this key, opened as if one were on it. */
        boolean open(char key) {
            for (Row r : rows) {
                if (r.id < 0 || r.key == '\0' || Character.toLowerCase(r.key) != Character.toLowerCase(key)) continue;
                chosen.accept(r.id);
                return true;
            }
            return false;
        }

        /** To the entry that starts with what was typed, the letters of the last second and a half together. */
        private void type(char letter) {
            long now = System.nanoTime();
            if (now - typedAt > 1_500_000_000L) typed.setLength(0);
            typedAt = now;
            typed.append(Character.toLowerCase(letter));
            if (typed.length() > 1 && to(typed.toString(), 0)) return;
            typed.setLength(0);
            typed.append(Character.toLowerCase(letter));
            to(typed.toString(), 1);
        }

        /** From the entry one is on, or the one after it, around the list. */
        private boolean to(String start, int from) {
            for (int i = from; i < rows.size() + from; i++) {
                int n = (Math.max(0, at) + i) % rows.size();
                if (rows.get(n).id < 0 || !rows.get(n).text.strip().toLowerCase(java.util.Locale.ROOT).startsWith(start)) continue;
                at = n;
                show();
                invalidate();
                return true;
            }
            return false;
        }

        /** The row one is on inside what is shown; the heading above the first entry too. */
        private void show() {
            int last = Math.max(0, rows.size() - size.getRows());
            if (at >= 0) {
                int from = at;
                while (from > 0 && rows.get(from - 1).id < 0) from--;
                if (from < top) top = Math.max(from, at - size.getRows() + 1);
                if (at >= top + size.getRows()) top = at - size.getRows() + 1;
            }
            top = Math.max(0, Math.min(top, last));
        }

        private boolean move(int by) {
            for (int i = at + by; at >= 0 && i >= 0 && i < rows.size(); i += by)
                if (rows.get(i).id >= 0) { at = i; show(); invalidate(); return true; }
            if (at >= 0) return false;
            int was = top;
            top = Math.max(0, Math.min(top + by, Math.max(0, rows.size() - size.getRows())));
            invalidate();
            return top != was;
        }

        /** True if this key goes up and down a page. */
        boolean scroll(KeyType key) {
            switch (key) {
                case ArrowDown: move(1); return true;
                case ArrowUp: move(-1); return true;
                case PageDown: for (int i = 1; i < size.getRows() && move(1); i++) { } return true;
                case PageUp: for (int i = 1; i < size.getRows() && move(-1); i++) { } return true;
                case Home: while (move(-1)) { } return true;
                case End: while (move(1)) { } return true;
                default: return false;
            }
        }

        @Override
        protected Interactable.Result handleKeyStroke(KeyStroke key) {
            Row here = at < 0 ? null : rows.get(at);
            if (key.getKeyType() == KeyType.ArrowDown) return move(1) ? Interactable.Result.HANDLED : Interactable.Result.MOVE_FOCUS_DOWN;
            if (scroll(key.getKeyType())) return Interactable.Result.HANDLED;
            switch (key.getKeyType()) {
                case Tab:
                    if (!alone || here == null) return super.handleKeyStroke(key);
                    if (!move(1)) scroll(KeyType.Home);
                    return Interactable.Result.HANDLED;
                case ReverseTab:
                    if (!alone || here == null) return super.handleKeyStroke(key);
                    if (!move(-1)) scroll(KeyType.End);
                    return Interactable.Result.HANDLED;
                case Enter:
                    // On a tick Enter goes on to the button, and does not press it.
                    if (here == null || here.ticked != null) return Interactable.Result.MOVE_FOCUS_NEXT;
                    chosen.accept(here.id);
                    return Interactable.Result.HANDLED;
                case Character:
                    if (key.getCharacter() == ' ' && here != null && here.ticked != null) {
                        here.ticked = !here.ticked;
                        invalidate();
                        return Interactable.Result.HANDLED;
                    }
                    if (typed != null) {
                        type(key.getCharacter());
                        return Interactable.Result.HANDLED;
                    }
                    return open(key.getCharacter()) ? Interactable.Result.HANDLED : Interactable.Result.UNHANDLED;
                default: return super.handleKeyStroke(key);
            }
        }

        @Override
        protected InteractableRenderer<Lines> createDefaultRenderer() {
            return new InteractableRenderer<>() {
                @Override
                public TerminalPosition getCursorLocation(Lines l) { return l.at < 0 ? null : new TerminalPosition(0, l.at - l.top); }

                @Override
                public TerminalSize getPreferredSize(Lines l) { return l.size; }

                @Override
                public void drawComponent(TextGUIGraphics g, Lines l) { l.draw(g, g.getSize().getColumns() - 1); }
            };
        }

        private void draw(TextGUIGraphics g, int columns) {
            ThemeDefinition theme = getThemeDefinition();
            g.applyThemeStyle(theme.getNormal());
            g.fill(' ');
            // The states one under the other, from the widest of them.
            int states = rows.stream().filter(r -> r.id >= 0).mapToInt(r -> r.right.length()).max().orElse(0);
            for (int y = 0; y < size.getRows() && top + y < rows.size(); y++) {
                Row r = rows.get(top + y);
                boolean on = top + y == at && isFocused();
                g.applyThemeStyle(on ? theme.getActive() : theme.getNormal());
                if (on) g.drawLine(0, y, columns - 1, y, ' ');
                String text = r.ticked == null ? r.text : "  [" + (r.ticked ? 'x' : ' ') + "] " + r.text;
                int from = r.right.isEmpty() ? columns : columns - Math.max(r.right.length(), r.id >= 0 ? states : 0);
                write(g, 0, y, text.length() > from ? text.substring(0, Math.max(0, from - 1)) : text, r.look, on);
                if (!r.right.isEmpty()) write(g, from, y, r.right, r.rightLook, on);
            }
            // More above or below than there is room for.
            g.applyThemeStyle(theme.getNormal());
            if (top > 0) g.putString(columns, 0, "\u2191");
            if (top + size.getRows() < rows.size()) g.putString(columns, size.getRows() - 1, "\u2193");
        }

        /** On the entry one is on, its colour is the selection's. */
        private static void write(TextGUIGraphics g, int x, int y, String text, Look look, boolean on) {
            TextColor before = g.getForegroundColor();
            if (look.colour != null && !on) g.setForegroundColor(look.colour);
            if (look.bold || on) g.enableModifiers(SGR.BOLD);
            g.putString(x, y, text);
            if (look.bold || on) g.disableModifiers(SGR.BOLD);
            g.setForegroundColor(before);
        }
    }

    /** A state's word with its sign: the done ones, the one to do. */
    public static String done(String word) { return "\u2713 " + word; }

}
