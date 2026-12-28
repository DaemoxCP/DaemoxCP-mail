package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.gui2.*;
import com.googlecode.lanterna.input.KeyStroke;
import com.googlecode.lanterna.input.KeyType;
import org.daemoxcp.mail.i18n.I18n;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The whole form of the menu's second step ("Everything on one page"), drawn to fit the terminal it is in, from 80 x 24 up. Until
 * 26/12/2026 it wanted 110 x 36: in a terminal as they come the longer names of the fields were cut, in Italian more than
 * in English, and the explanations lost their last lines. Now the names are always whole: the boxes take the columns that
 * are left, and the boxes for a PEM the rows that are left. What a field wants is said below, for the field one is in. The
 * same class in both panels.
 */
final class FormLayout {
    /** A box is this wide where there is room. */
    private static final int WIDE = 40;
    /** Left and right together: the window's edge, the double line, the group's edge, a column of margin for each grid. */
    private static final int SIDES = 10;
    /** The rows that are not fields nor text: the edges of the window, of the double line, of the two groups, the buttons. */
    private static final int EDGES = 9;
    private static final int GAP = 3;

    private record Field(String name, Box box, String hint) { }

    /** A box that says when one comes into it. More than one row: Enter and a pasted PEM keep their lines. */
    static final class Box extends TextBox {
        private final int rows;
        private Runnable entered = () -> { };

        Box(int rows) {
            super(new TerminalSize(WIDE, rows));
            this.rows = rows;
        }

        @Override
        protected void afterEnterFocus(Interactable.FocusChangeDirection direction, Interactable previous) {
            entered.run();
        }
    }

    private final List<Field> fields = new ArrayList<>();

    /** A field: its name, its box, and what it wants. */
    FormLayout add(String name, Box box, String hint) {
        fields.add(new Field(name, box, hint));
        return this;
    }

    /** The window with the fields, what the field one is in wants, and the buttons. Esc does what the way out does. */
    Window window(TerminalSize screen, String title, String above, String settings, String wants, Runnable wayOut, Button... buttons) {
        int names = fields.stream().mapToInt(f -> f.name().length()).max().orElse(0);
        int clear = clear(null).getPreferredSize().getColumns();
        int wide = Math.max(10, Math.min(WIDE, screen.getColumns() - SIDES - names - GAP - 1 - clear));
        int inside = names + GAP + wide + 1 + clear;
        int hintRows = fields.stream().mapToInt(f -> lines(Welcome.wrap(f.hint(), inside))).max().orElse(1);
        String first = above.isEmpty() ? "" : Welcome.wrap(above, inside);
        int tall = (int) fields.stream().filter(f -> f.box().rows > 1).count();
        int left = screen.getRows() - EDGES - (first.isEmpty() ? 0 : lines(first)) - hintRows - (fields.size() - tall);

        Label hint = new Label("");
        hint.setPreferredSize(new TerminalSize(inside, hintRows));
        Panel form = new Panel(new GridLayout(2).setHorizontalSpacing(GAP).setVerticalSpacing(0));
        for (Field f : fields) {
            int rows = 1;
            if (f.box().rows > 1) {
                rows = Math.min(f.box().rows, Math.max(1, left / tall));
                left -= rows;
                tall--;
            }
            String text = Welcome.wrap(f.hint(), inside);
            f.box().setPreferredSize(new TerminalSize(wide, rows));
            f.box().entered = () -> hint.setText(text);
            form.addComponent(new Label(f.name()));
            form.addComponent(Panels.horizontal(f.box(), clear(f.box())));   // a column between the two
        }

        Panel row = new Panel(new LinearLayout(Direction.HORIZONTAL));
        for (Button b : buttons) {
            if (row.getChildCount() > 0) row.addComponent(new EmptySpace(new TerminalSize(1, 0)));
            row.addComponent(b);
        }
        Panel all = new Panel(new GridLayout(1).setVerticalSpacing(0));
        if (!first.isEmpty()) all.addComponent(new Label(first));
        all.addComponent(form.withBorder(Borders.singleLine(settings)));
        Panel below = new Panel(new GridLayout(1).setVerticalSpacing(0));
        below.addComponent(hint);
        all.addComponent(below.withBorder(Borders.singleLine(wants)));
        all.addComponent(row);

        Window window = new BasicWindow(title);
        window.setComponent(all.withBorder(Borders.doubleLine()));
        window.setHints(List.of(Window.Hint.CENTERED));
        window.addWindowListener(new WindowListenerAdapter() {
            @Override
            public void onUnhandledInput(Window w, KeyStroke key, AtomicBoolean handled) {
                if (key.getKeyType() != KeyType.Escape) return;
                handled.set(true);
                wayOut.run();
            }
        });
        return window;
    }

    private static Button clear(Box box) {
        return new Button(I18n.tr("console.clear"), () -> { if (box != null) box.setText(""); });
    }

    private static int lines(String text) {
        return (int) text.lines().count();
    }
}
