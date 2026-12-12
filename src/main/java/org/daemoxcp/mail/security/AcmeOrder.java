package org.daemoxcp.mail.security;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What acme.sh's DNS manual mode asks for, read from its output: a pair of lines for each name whose authorization is not
 * valid yet (acme.sh 3.1):
 * <pre>
 * [date] Domain: '_acme-challenge.mail.example.com'
 * [date] TXT value: 'Q8w...43 characters...'
 * </pre>
 * The output is acme's, so a value from outside: a record is written, or asked of the administrator, only for
 * {@code _acme-challenge.} and one of the order's own names, with a value of 43 base64url characters (the SHA-256 of the
 * key authorization, RFC 8555 8.4). Anything else refuses the whole order: nothing is written. Pure.
 */
public final class AcmeOrder {

    private AcmeOrder() {}

    /** A TXT record the order needs. */
    public record Txt(String name, String value) {}

    public static final String PREFIX = "_acme-challenge.";
    private static final Pattern DOMAIN = Pattern.compile("Domain: '([^']*)'");
    private static final Pattern VALUE = Pattern.compile("TXT value: '([^']*)'");
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_-]{43}");

    /** True for a challenge's value: 43 base64url characters. Pure. */
    public static boolean challengeValue(String value) {
        return value != null && TOKEN.matcher(value).matches();
    }

    /**
     * The records the output asks for, in its order, each once. IllegalArgumentException when a line pair is broken or a
     * record is not one of the order's: a name outside {@code names}, a value that is not a key authorization's hash.
     */
    public static List<Txt> records(String output, Collection<String> names) {
        Set<String> allowed = new LinkedHashSet<>();
        for (String n : names) allowed.add(PREFIX + n.toLowerCase(Locale.ROOT));
        List<Txt> out = new ArrayList<>();
        String pending = null;
        for (String line : (output == null ? "" : output).split("\n")) {
            Matcher d = DOMAIN.matcher(line), v = VALUE.matcher(line);
            if (d.find()) {
                if (pending != null) throw new IllegalArgumentException("a name without its value: " + shown(pending));
                pending = d.group(1).toLowerCase(Locale.ROOT);
                if (pending.endsWith(".")) pending = pending.substring(0, pending.length() - 1);
                if (!allowed.contains(pending)) throw new IllegalArgumentException("a record for a name outside the order: " + shown(pending));
            } else if (v.find()) {
                if (pending == null) throw new IllegalArgumentException("a value without its name");
                String value = v.group(1);
                if (!TOKEN.matcher(value).matches()) throw new IllegalArgumentException("not a challenge's value for " + shown(pending));
                Txt t = new Txt(pending, value);
                if (!out.contains(t)) out.add(t);
                pending = null;
            }
        }
        if (pending != null) throw new IllegalArgumentException("a name without its value: " + shown(pending));
        return out;
    }

    /** A name for the log: printable characters only, at most 100. */
    static String shown(String s) {
        String p = s.replaceAll("[^\\x21-\\x7E]", "?");
        return p.length() > 100 ? p.substring(0, 100) + "..." : p;
    }
}
