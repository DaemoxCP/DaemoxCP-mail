package org.daemoxcp.mail.security;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Rspamd's dkim_signing.conf when somebody changed it by hand: a new key, or a new domain, goes in it without touching the rest.
 * Until 29/12/2026 the whole file was written again at every key. Pure.
 */
final class DkimFile {

    /** What Rspamd signs a domain with. */
    record Key(String path, String selector) {}

    private record Block(String name, int from, int open, int close) {}

    private static final Pattern NAME = Pattern.compile("[\"']?([A-Za-z0-9][A-Za-z0-9.-]*)[\"']?\\s*$");

    private DkimFile() {}

    /** A domain's block, as the panel writes it. */
    static String block(String domain, Key k) {
        return "    " + domain + " {\n        path = \"" + k.path() + "\";\n        selector = \"" + k.selector() + "\";\n    }\n";
    }

    /**
     * The text with these keys in its "domain" part: in the block of a domain only the path and the selector change; a domain that
     * is not there is added at the end; a block of a domain no longer here goes only if it is exactly the panel's (its key in the
     * panel's folder, and nothing else in it). Null when the text is not read well enough to be changed.
     */
    static String merged(String text, Map<String, Key> keys, String folder) {
        Block part = null;
        for (Block b : blocks(text, 0, text.length())) if (b.name().equals("domain")) {
            if (part != null) return null;
            part = b;
        }
        if (part == null) return null;
        Map<String, Block> there = new LinkedHashMap<>();
        for (Block b : blocks(text, part.open() + 1, part.close())) if (there.put(b.name(), b) != null) return null;
        StringBuilder out = new StringBuilder(text.substring(0, part.open() + 1));
        int at = part.open() + 1;
        for (Block b : there.values()) {
            Key k = keys.get(b.name());
            String is = text.substring(b.from(), b.close() + 1), inside = text.substring(b.open() + 1, b.close());
            if (k == null) {
                String left = inside.replaceFirst("path = \"" + Pattern.quote(folder) + "/[^\"]*\";", "").replaceFirst("selector = \"[^\"]*\";", "");
                if (left.equals(inside) || !left.isBlank()) continue;
                int start = text.lastIndexOf('\n', b.from()) + 1, end = b.close() + 1;
                if (!text.substring(start, b.from()).isBlank()) start = b.from();
                else if (end < text.length() && text.charAt(end) == '\n') end++;
                if (start < at) return null;
                out.append(text, at, start);
                at = end;
                continue;
            }
            String next = value(value(is, "path", k.path()), "selector", k.selector());
            if (next == null) return null;
            out.append(text, at, b.from()).append(next);
            at = b.close() + 1;
        }
        StringBuilder more = new StringBuilder();
        for (Map.Entry<String, Key> k : keys.entrySet()) if (!there.containsKey(k.getKey())) more.append(block(k.getKey(), k.getValue()));
        String rest = text.substring(at, part.close());
        if (more.isEmpty()) return out.append(rest).append(text.substring(part.close())).toString();
        String kept = rest.stripTrailing();
        return out.append(kept).append('\n').append(more).append(text.substring(part.close())).toString();
    }

    /** The one value with this name in a block; null when there is none, or more than one. */
    private static String value(String block, String name, String to) {
        if (block == null) return null;
        Matcher m = Pattern.compile("(?m)((?:^|[{;\\s])" + name + "(?![A-Za-z0-9_-])\\s*[=:]?\\s*)(\"[^\"\\n]*\"|'[^'\\n]*'|[^\\s;\"']+)").matcher(block);
        if (!m.find()) return null;
        String out = block.substring(0, m.start(2)) + '"' + to + '"' + block.substring(m.end(2));
        return m.find() ? null : out;
    }

    /** The blocks "name { ... }" directly between two points; quotes and comments are skipped. Empty when the braces do not match. */
    private static java.util.List<Block> blocks(String t, int from, int to) {
        java.util.List<Block> out = new java.util.ArrayList<>();
        int depth = 0, open = -1, lineOf = from;
        for (int i = from; i < to; i++) {
            char c = t.charAt(i);
            if (c == '#') {
                while (i < to && t.charAt(i) != '\n') i++;
                if (depth == 0) lineOf = i + 1;
            } else if (c == '"' || c == '\'') {
                int end = i + 1;
                while (end < to && t.charAt(end) != c) end += t.charAt(end) == '\\' ? 2 : 1;
                i = end;
            } else if (c == '{') {
                if (depth++ == 0) open = i;
            } else if (c == '}') {
                if (--depth < 0) return java.util.List.of();
                if (depth > 0) continue;
                Matcher m = NAME.matcher(t.substring(lineOf, open));
                if (m.find()) out.add(new Block(m.group(1), lineOf + m.start(), open, i));
                lineOf = i + 1;
            } else if (depth == 0 && (c == ';' || c == '\n' && !NAME.matcher(t.substring(lineOf, i)).find())) lineOf = i + 1;
        }
        return depth == 0 ? out : java.util.List.of();
    }
}
