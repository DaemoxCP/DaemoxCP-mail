package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What fail2ban reads for its jails, from its own dump ({@code fail2ban-client -d}, 29/12/2026): all of its files
 * together, the defaults too, whether it is running or not. A line of it is
 * {@code ['set', 'dovecot', 'addignoreip', '198.51.100.7', '2001:db8:1:2::/64']}.
 *
 * <p>Pure: text in, values out. DaemoxCP Web and DaemoxCP Mail have this same class.
 */
public final class JailDump {

    private JailDump() {}

    private static final Pattern VALUE = Pattern.compile("'((?:[^'\\\\]|\\\\.)*)'|(-?[0-9]+)");

    private static List<String> values(String line) {
        List<String> out = new ArrayList<>();
        Matcher m = VALUE.matcher(line);
        while (m.find()) out.add(m.group(1) != null ? m.group(1) : m.group(2));
        return out;
    }

    /** What it would set for this jail, each value under the command that sets it; null when it has no such jail. */
    public static Map<String, List<String>> of(String dump, String jail) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        String start = "['set', '" + jail + "', '";
        for (String line : dump.split("\n")) {
            String l = line.strip();
            if (!l.startsWith(start) || !l.endsWith("]")) continue;
            List<String> parts = values(l.substring(start.length() - 1));
            if (!parts.isEmpty()) out.computeIfAbsent(parts.getFirst(), k -> new ArrayList<>()).addAll(parts.subList(1, parts.size()));
        }
        return out.containsKey("maxretry") ? out : null;
    }

    /** The jails it would start. */
    public static List<String> jails(String dump) {
        List<String> out = new ArrayList<>();
        for (String line : dump.split("\n")) {
            String l = line.strip();
            if (l.startsWith("['add', '") && l.endsWith("]")) out.add(values(l).get(1));
        }
        return out;
    }

    /** The addresses one jail or another never bans. */
    public static List<String> neverBanned(String dump) {
        List<String> out = new ArrayList<>();
        for (String jail : jails(dump)) {
            Map<String, List<String>> of = of(dump, jail);
            if (of != null) for (String a : of.getOrDefault("addignoreip", List.of())) if (!out.contains(a)) out.add(a);
        }
        return out;
    }
}
