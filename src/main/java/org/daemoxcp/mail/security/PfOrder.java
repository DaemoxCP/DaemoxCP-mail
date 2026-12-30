package org.daemoxcp.mail.security;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Where the bans stand among the rules of a pf.conf somebody else wrote (29/12/2026). pf goes through its rules in order,
 * and one with {@code quick} ends the reading: a {@code pass in quick} above the bans lets a banned address in, and nothing
 * shows it.
 *
 * <p>Pure: text in, text out. DaemoxCP Web and DaemoxCP Mail have this same class.
 */
public final class PfOrder {

    private PfOrder() {}

    /**
     * The pf.conf with these lines before its first rule, so that no {@code quick} comes first; at its end when it has no
     * rule. The comment right above that rule stays with it.
     */
    public static String beforeRules(String pfConf, String added) {
        List<String> lines = new ArrayList<>(Arrays.asList(pfConf.split("\n", -1)));
        for (int i = 0; i < lines.size(); i++) {
            if (!lines.get(i).strip().matches("(pass|block|match|antispoof|anchor|load\\s+anchor)\\b.*") || i > 0 && lines.get(i - 1).endsWith("\\")) continue;
            int at = i;
            while (at > 0 && lines.get(at - 1).strip().startsWith("#")) at--;
            // The comment the file begins with is the file's, not that rule's.
            if (at == 0) at = i;
            lines.add(at, added.stripTrailing() + "\n");
            return String.join("\n", lines);
        }
        return pfConf + (pfConf.isEmpty() || pfConf.endsWith("\n") ? "" : "\n") + "\n" + added.stripTrailing() + "\n";
    }

    private static final Pattern PROTO = Pattern.compile(" proto (\\S+)"), FROM = Pattern.compile(" from (! )?(\\S+)"),
            TO_PORT = Pattern.compile(" to (?:! )?(?:\\([^)]*\\)|\\S+) port (=|!=|<=|>=|<|>)? ?([0-9]+)(?:(:| >< | <> )([0-9]+))?");
    private static final Pattern BANS = Pattern.compile("anchor \"?f2b/\\*\"?( .*)?");

    /** Whether pf looks at fail2ban's rules, in the rules as {@code pfctl -sr} prints them. */
    public static boolean looksAtBans(String rules) {
        return rules.lines().anyMatch(l -> BANS.matcher(l.strip()).matches());
    }

    /**
     * The rules, as {@code pfctl -P -sr} prints them, that let anybody in to this port before pf looks at fail2ban's:
     * none is the good answer. A rule for a list of addresses is somebody's choice, and is not here. {@code inside}: the
     * rules of an anchor, by its name; null when they cannot be read, and then the anchor itself is in the answer.
     */
    public static List<String> letInBeforeBans(String rules, int port, Function<String, String> inside) {
        List<String> out = new ArrayList<>();
        for (String line : rules.split("\n")) {
            String l = line.strip();
            if (BANS.matcher(l).matches()) return out;
            if (letsAnybodyIn(l, port)) out.add(l);
            else if (l.startsWith("anchor \"")) {
                // One without a name is printed with its own rules below it: they are looked at as the others.
                String name = l.substring(8, l.indexOf('"', 8)), of = inside.apply(name);
                if (of == null) out.add("anchor \"" + name + "\"");
                else of.lines().map(String::strip).filter(r -> letsAnybodyIn(r, port)).findFirst().ifPresent(r -> out.add("anchor \"" + name + "\": " + r));
            }
        }
        return out;
    }

    private static boolean letsAnybodyIn(String rule, int port) {
        String r = rule + " ";
        if (!r.startsWith("pass ") || r.startsWith("pass out ") || !r.contains(" quick ") || r.contains(" on lo")) return false;
        Matcher proto = PROTO.matcher(r), from = FROM.matcher(r), to = TO_PORT.matcher(r);
        if (proto.find() && !proto.group(1).equals("tcp")) return false;
        if (from.find() && from.group(1) == null && !from.group(2).equals("any")) return false;
        if (!to.find()) return true;
        int first = Integer.parseInt(to.group(2)), last = to.group(4) == null ? first : Integer.parseInt(to.group(4));
        if (to.group(3) != null) return switch (to.group(3).strip()) {
            case ":" -> port >= first && port <= last;
            case "><" -> port > first && port < last;
            default -> port < first || port > last;
        };
        return switch (to.group(1) == null ? "=" : to.group(1)) {
            case "=" -> port == first;
            case "!=" -> port != first;
            case "<" -> port < first;
            case "<=" -> port <= first;
            case ">" -> port > first;
            default -> port >= first;
        };
    }
}
