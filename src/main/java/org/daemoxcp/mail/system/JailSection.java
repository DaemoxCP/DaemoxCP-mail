package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * One section of fail2ban's jail.local, read and changed one value at a time (28/12/2026): every other line, comments
 * and hand-made changes included, stays as it is.
 *
 * <p>Pure: text in, text out. A value goes on in the lines after it that begin with a space, as Python's configparser,
 * which fail2ban reads its files with, wants them. DaemoxCP Web and DaemoxCP Mail have this same class.
 */
public final class JailSection {

    private JailSection() {}

    /** Where the section begins (its header) and ends (the line after its last), or null without it. */
    private static int[] bounds(List<String> lines, String section) {
        int from = -1;
        for (int i = 0; i < lines.size(); i++) {
            String l = lines.get(i).strip();
            if (from < 0) {
                if (l.equals("[" + section + "]")) from = i;
            } else if (lines.get(i).startsWith("[")) return new int[]{from, i};
        }
        return from < 0 ? null : new int[]{from, lines.size()};
    }

    /** Where the value of this key begins and ends in the file, or null without it. */
    private static int[] at(List<String> lines, String section, String key) {
        int[] b = bounds(lines, section);
        if (b == null) return null;
        for (int i = b[0] + 1; i < b[1]; i++) {
            if (!key.equals(key(lines.get(i)))) continue;
            int end = i + 1;
            while (end < b[1] && lines.get(end).matches("[ \\t]+\\S.*")) end++;
            // A comment inside or right after the value is not part of it, unless the value goes on below.
            while (end - 1 > i && lines.get(end - 1).strip().startsWith("#")) end--;
            return new int[]{i, end};
        }
        return null;
    }

    /** The key a line sets, in small letters; null when it sets none. */
    private static String key(String line) {
        if (line.isEmpty() || Character.isWhitespace(line.charAt(0)) || "#;[".indexOf(line.charAt(0)) >= 0) return null;
        int end = sign(line);
        return end < 0 ? null : line.substring(0, end).strip().toLowerCase(Locale.ROOT);
    }

    /** Where the first {@code =} or {@code :} of a line is, -1 without one. */
    private static int sign(String line) {
        int equals = line.indexOf('='), colon = line.indexOf(':');
        return equals < 0 ? colon : colon < 0 ? equals : Math.min(equals, colon);
    }

    public static boolean has(String text, String section) {
        return text != null && bounds(lines(text), section) != null;
    }

    private static List<String> lines(String text) {
        return new ArrayList<>(Arrays.asList(text.split("\n", -1)));
    }

    /** The value's lines, without the key, the spaces around and the comments among them; null when it is not set there. */
    public static List<String> value(String text, String section, String key) {
        List<String> lines = lines(text);
        int[] at = at(lines, section, key);
        if (at == null) return null;
        List<String> out = new ArrayList<>();
        String first = lines.get(at[0]);
        out.add(first.substring(sign(first) + 1).strip());
        for (int i = at[0] + 1; i < at[1]; i++) if (!lines.get(i).strip().startsWith("#")) out.add(lines.get(i).strip());
        return out;
    }

    /**
     * The text with this value in place of the one the section has, or as its first line when it has none. The key's own
     * way of writing ({@code maxretry = }, spaces included) stays. The text as it is without the section.
     */
    public static String with(String text, String section, String key, List<String> value) {
        List<String> lines = lines(text);
        int[] at = at(lines, section, key), b = bounds(lines, section);
        if (b == null) return text;
        List<String> written = new ArrayList<>();
        String start = key + " = ";
        if (at != null) {
            String first = lines.get(at[0]);
            int from = sign(first) + 1;
            while (from < first.length() && first.charAt(from) == ' ') from++;
            start = first.substring(0, from) + (first.charAt(from - 1) == ' ' ? "" : " ");
        }
        written.add(start + value.getFirst());
        for (String more : value.subList(1, value.size())) written.add(" ".repeat(start.length()) + more);
        if (at == null) lines.addAll(b[0] + 1, written);
        else {
            lines.subList(at[0], at[1]).clear();
            lines.addAll(at[0], written);
        }
        return String.join("\n", lines);
    }

    /**
     * The comment lines right above a value changed: the panel's own ones ({@code ours}), which told of the value of
     * before, out; {@code now} in. Lines written by hand stay.
     */
    public static String withComment(String text, String section, String key, java.util.function.Predicate<String> ours, List<String> now) {
        List<String> lines = lines(text);
        int[] at = at(lines, section, key);
        if (at == null) return text;
        int from = at[0];
        while (from > 0 && lines.get(from - 1).startsWith("#")) from--;
        List<String> kept = new ArrayList<>();
        for (String l : lines.subList(from, at[0])) if (!ours.test(l)) kept.add(l);
        kept.addAll(now);
        lines.subList(from, at[0]).clear();
        lines.addAll(from, kept);
        return String.join("\n", lines);
    }
}
