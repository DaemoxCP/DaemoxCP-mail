package org.daemoxcp.mail.security;

import java.util.regex.Pattern;

/**
 * Centralized validators for user input that ends up in:
 *  - shell commands (Fail2banManager, AcmeManager, scripts)
 *  - file paths (Paths.get with a concatenated hostname)
 *  - SQL identifiers (DROP TABLE table_name)
 *
 * All methods are defensive: they return true ONLY if the input follows
 * a conservative pattern that certainly cannot contain characters dangerous
 * for shell, path or SQL identifier (`;`, `|`, `&`, backtick, `$`, `..`, ` `, etc.).
 *
 * If a legitimate input is rejected, widen the pattern conservatively,
 * do NOT remove the validation.
 */
public final class InputValidator {
    private InputValidator() {}

    // Hostname: letters, digits, dot, hyphen. RFC 1035 + tolerance for already normalized IDNs.
    // At most 253 chars in total (DNS limit). No shell special characters.
    private static final Pattern HOSTNAME = Pattern.compile(
        "^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$",
        Pattern.CASE_INSENSITIVE
    );

    // Domain: similar to hostname but must have at least 1 dot (TLD required).
    private static final Pattern DOMAIN = Pattern.compile(
        "^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$",
        Pattern.CASE_INSENSITIVE
    );

    // IPv4: four numbers 0-255, without leading zeros (01 is octal to some readers: until 16/12/2026 it passed).
    private static final String OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
    private static final Pattern IPV4 = Pattern.compile("^" + OCTET + "(\\." + OCTET + "){3}$");
    // One group of an IPv6 address: one to four hex digits.
    private static final Pattern IPV6_GROUP = Pattern.compile("[0-9a-fA-F]{1,4}");

    // Jail name (Fail2ban): only letters, digits, underscore, dash. Max 64 chars.
    private static final Pattern JAIL_NAME = Pattern.compile("^[a-zA-Z0-9_-]{1,64}$");

    // Email: conservative pattern, not RFC-complete but safe for shell and path.
    private static final Pattern EMAIL = Pattern.compile(
        "^[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$"
    );

    // SQL identifier (table/column): only letters, digits, underscore.
    private static final Pattern SQL_IDENT = Pattern.compile("^[a-zA-Z_][a-zA-Z0-9_]{0,63}$");

    // DKIM selector: letters, digits, dash, underscore. Max 50, the width of the selector columns: until 15/12/2026 it
    // was 63 (a DNS label), and a longer selector chosen for the first key reached the page as MySQL's "Data too long".
    private static final Pattern DKIM_SELECTOR = Pattern.compile("^[a-zA-Z0-9_-]{1,50}$");

    public static boolean isValidHostname(String s) {
        return s != null && !s.isEmpty() && HOSTNAME.matcher(s).matches() && !s.contains("..");
    }

    public static boolean isValidDomain(String s) {
        return s != null && !s.isEmpty() && DOMAIN.matcher(s).matches() && !s.contains("..");
    }

    /**
     * An address written as numbers, IPv4 or IPv6 ({@link #isIpv4}, {@link #isIpv6}); nothing else, no name, no zone,
     * no prefix. The one check of the panel: until 16/12/2026 an IPv6 was any string of hex digits and colons, so
     * ":::::", "abc:def" and words like "cafe" or "deadbeef" passed as addresses, and where one was then turned into
     * an address with InetAddress.getByName, a word without a colon became a DNS query.
     */
    public static boolean isValidIp(String s) {
        return isIpv4(s) || isIpv6(s);
    }

    /** An IPv4 address in dotted decimal: four numbers 0-255, without leading zeros. */
    public static boolean isIpv4(String s) {
        return s != null && s.length() <= 15 && IPV4.matcher(s).matches();
    }

    /**
     * An IPv6 address in a text form of RFC 4291 section 2.2: eight groups of one to four hex digits, or fewer with
     * "::" once in place of one or more groups of zeros, and the last 32 bits possibly written as an IPv4 address
     * (::ffff:192.0.2.1). No zone (%em0), no brackets, no prefix.
     */
    public static boolean isIpv6(String s) {
        if (s == null || s.length() < 2 || s.length() > 45 || s.indexOf(':') < 0) return false;
        int gap = s.indexOf("::");
        if (gap >= 0 && s.indexOf("::", gap + 1) >= 0) return false; // "::" once (":::" is twice)
        java.util.List<String> parts = new java.util.ArrayList<>();
        if (gap < 0) {
            parts.addAll(java.util.Arrays.asList(s.split(":", -1)));
        } else {
            String head = s.substring(0, gap), tail = s.substring(gap + 2);
            if (!head.isEmpty()) parts.addAll(java.util.Arrays.asList(head.split(":", -1)));
            if (!tail.isEmpty()) parts.addAll(java.util.Arrays.asList(tail.split(":", -1)));
        }
        int groups = 0;
        for (int i = 0; i < parts.size(); i++) {
            String p = parts.get(i);
            boolean last = i == parts.size() - 1 && (gap < 0 || !s.endsWith("::"));
            if (last && p.indexOf('.') >= 0) {
                if (!isIpv4(p)) return false;
                groups += 2;
            } else if (IPV6_GROUP.matcher(p).matches()) {
                groups++;
            } else {
                return false;
            }
        }
        return gap < 0 ? groups == 8 : groups <= 7;
    }

    public static boolean isValidJailName(String s) {
        return s != null && JAIL_NAME.matcher(s).matches();
    }

    public static boolean isValidEmail(String s) {
        return s != null && s.length() <= 254 && EMAIL.matcher(s).matches();
    }

    public static boolean isValidSqlIdentifier(String s) {
        return s != null && SQL_IDENT.matcher(s).matches();
    }

    public static boolean isValidDkimSelector(String s) {
        return s != null && DKIM_SELECTOR.matcher(s).matches();
    }

    /**
     * Sanitizes for shell: lets it through ONLY if it is a valid hostname/domain,
     * otherwise throws IllegalArgumentException.
     * To be used as a gate before putting a string in a shell command.
     */
    public static String requireHostname(String s) {
        if (!isValidHostname(s)) throw new IllegalArgumentException("Invalid hostname: " + s);
        return s;
    }

    public static String requireIp(String s) {
        if (!isValidIp(s)) throw new IllegalArgumentException("Invalid IP: " + s);
        return s;
    }

    public static String requireJailName(String s) {
        if (!isValidJailName(s)) throw new IllegalArgumentException("Invalid jail name: " + s);
        return s;
    }

    public static String requireSqlIdentifier(String s) {
        if (!isValidSqlIdentifier(s)) throw new IllegalArgumentException("Invalid SQL identifier: " + s);
        return s;
    }
}
