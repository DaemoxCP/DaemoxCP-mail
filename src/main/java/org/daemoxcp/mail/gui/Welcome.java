package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.gui2.WindowBasedTextGUI;
import com.googlecode.lanterna.gui2.dialogs.MessageDialogBuilder;
import com.googlecode.lanterna.gui2.dialogs.MessageDialogButton;

public class Welcome {
    private String title;
    private String message;
    private MessageDialogButton[] buttons;

    public Welcome(String title, String message, MessageDialogButton... buttons) {
        this.title = title;
        this.message = message;
        this.buttons = buttons.length > 0 ? buttons : new MessageDialogButton[]{MessageDialogButton.OK};
    }

    /** How wide a window's text goes before it wraps, in a terminal that has room for it ({@link #width}). */
    static final int WIDTH = 100;

    /**
     * The text wrapped at {@code width} columns, between words, its own line breaks kept: Lanterna's message window
     * does not wrap, and a long sentence was cut at the terminal's edge (measured on a clean install: the emergency
     * code's instructions). A word longer than the width is left whole. Pure.
     */
    public static String wrap(String text, int width) {
        StringBuilder out = new StringBuilder();
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            if (i > 0) out.append('\n');
            // A list's lines keep their indentation, also where they wrap
            int lead = 0;
            while (lead < lines[i].length() && lines[i].charAt(lead) == ' ') lead++;
            String indent = " ".repeat(lead);
            out.append(indent);
            int col = lead;
            for (String w : lines[i].substring(lead).split(" ", -1)) {
                if (col > lead && col + 1 + w.length() > width) {
                    out.append('\n').append(indent);
                    col = lead;
                } else if (col > lead) {
                    out.append(' ');
                    col++;
                }
                out.append(w);
                col += w.length();
            }
        }
        return out.toString();
    }

    /** The text's width in a terminal of so many columns: the window's borders and margins are left free. Pure. */
    static int width(int columns) {
        return Math.max(30, Math.min(WIDTH, columns - 8));
    }

    /** The button pressed; null for Esc, which is never a yes. */
    public MessageDialogButton show(WindowBasedTextGUI textGUI) {
        MessageDialogBuilder builder = new MessageDialogBuilder()
                .setTitle(title)
                .setText(wrap(message, width(textGUI.getScreen().getTerminalSize().getColumns())));

        for (MessageDialogButton button : buttons) {
            builder.addButton(button);
        }

        com.googlecode.lanterna.gui2.dialogs.MessageDialog dialog = builder.build();
        dialog.setCloseWindowWithEscape(true);
        return dialog.showDialog(textGUI);
    }

}
